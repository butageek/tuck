//! Tuck core engine — decoupled from any GUI.
//!
//! Format (`.tuck`):
//! ```text
//! Header (53 bytes, plaintext but bound into every chunk's AAD):
//!   magic "TUCK" | version u8=1 | kind u8 (1=file, 2=folder) | reserved u16
//!   | m_cost u32le | t_cost u32le | p_cost u32le | salt_len u8=16 | salt[16]
//!   | nonce_prefix[16]
//! Chunks (repeated until a chunk flagged final in its AAD has been read):
//!   len u32le (= plaintext_len + 16 tag) | ciphertext+Poly1305 tag
//! Per-chunk nonce = nonce_prefix[16] || counter u64le
//! Per-chunk AAD   = header || counter u64le || is_final u8
//! ```
//! This binds chunk order and finality: reordering, tampering, insertion or
//! truncation all fail authentication or the final-chunk check.
//!
//! Plaintext payload:
//! ```text
//!   root_name_len u32le | root_name utf8 | body
//!   file body   = raw file bytes
//!   folder body = entry_count u64le | entries*
//!   entry = kind u8 (1=dir, 2=file) | path_len u32le | path utf8 ('/'-joined,
//!           relative to the folder root) | size u64le | raw bytes (files)
//! ```
//! Passwords and derived keys are held in `Zeroizing` buffers.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

pub const CHUNK_SIZE: usize = 64 * 1024;
const MAGIC: &[u8; 4] = b"TUCK";
const VERSION: u8 = 1;
const KIND_FILE: u8 = 1;
const KIND_FOLDER: u8 = 2;
const SALT_LEN: usize = 16;
const NONCE_PREFIX_LEN: usize = 16;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 4 + 1 + 1 + 2 + 4 + 4 + 4 + 1 + SALT_LEN + NONCE_PREFIX_LEN; // 53
const MAX_NAME_LEN: u32 = 1024;
const MAX_PATH_LEN: u32 = 4096;
const MAX_ENTRIES: u64 = 1_000_000;
// Sanity caps when reading an (untrusted) header, to bound KDF memory/time.
const MAX_M_COST: u32 = 262_144;
const MAX_T_COST: u32 = 20;
const MAX_P_COST: u32 = 16;

/// Argon2id parameters stored in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

/// Fast parameters for tests/benchmarks only. Never written by the GUI/CLI defaults.
pub const TEST_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 2_048,
    t_cost: 1,
    p_cost: 1,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
}

impl Kind {
    fn byte(self) -> u8 {
        match self {
            Kind::File => KIND_FILE,
            Kind::Folder => KIND_FOLDER,
        }
    }
    fn from_byte(b: u8) -> std::result::Result<Self, Error> {
        match b {
            KIND_FILE => Ok(Kind::File),
            KIND_FOLDER => Ok(Kind::Folder),
            other => Err(Error::InvalidFormat(format!("unknown kind byte {other}"))),
        }
    }
}

/// What to do when the output target already exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Never overwrite: return `Error::TargetExists` (the default).
    #[default]
    Fail,
    /// Explicitly replace the existing target (temp-then-replace).
    Overwrite,
    /// Keep both: write to the next free sibling (`name (1).ext`, `(2)`, …).
    Rename,
}

impl ConflictPolicy {
    pub fn from_overwrite(overwrite: bool) -> Self {
        if overwrite {
            Self::Overwrite
        } else {
            Self::Fail
        }
    }
    /// Parse `"fail" | "overwrite" | "rename"` (case-insensitive).
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fail" | "error" => Ok(Self::Fail),
            "overwrite" => Ok(Self::Overwrite),
            "rename" | "new" | "create-new" | "create_new" => Ok(Self::Rename),
            other => Err(Error::InvalidFormat(format!(
                "unknown conflict policy {other:?} (expected fail|overwrite|rename)"
            ))),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Overwrite => "overwrite",
            Self::Rename => "rename",
        }
    }
}

fn path_exists(p: &Path) -> bool {
    p.symlink_metadata().is_ok()
}

/// Next free sibling of `path` using file-extension splitting:
/// `report.pdf` -> `report (1).pdf`, `archive.tar.gz` -> `archive.tar (1).gz`,
/// `README` -> `README (1)`, `.gitignore` -> `.gitignore (1)`.
/// Returns `path` itself when free. For folders use
/// [`resolve_conflict_target_kind`] with `is_dir = true` so a dotted
/// folder name is numbered as a whole (`my.folder` -> `my.folder (1)`).
pub fn next_free_path(path: &Path) -> PathBuf {
    next_free_named(path, false)
}

fn next_free_named(path: &Path, is_dir: bool) -> PathBuf {
    if !path_exists(path) {
        return path.to_path_buf();
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let (stem, suffix) = if is_dir {
        (file_name.as_str(), String::new())
    } else {
        match file_name.rsplit_once('.') {
            // Leading dot (dotfile) or trailing dot: whole name is the stem.
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, format!(".{ext}")),
            _ => (file_name.as_str(), String::new()),
        }
    };
    for n in 1u32.. {
        let candidate = parent.join(format!("{stem} ({n}){suffix}"));
        if !path_exists(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Resolve the concrete target for `policy`.
/// `Fail` + existing -> `Error::TargetExists`; `Rename` -> next free sibling;
/// `Overwrite`/free -> `path` unchanged.
pub fn resolve_conflict_target(path: &Path, policy: ConflictPolicy) -> Result<PathBuf> {
    resolve_conflict_target_kind(path, policy, false)
}

/// [`resolve_conflict_target`] with folder-aware renaming.
pub fn resolve_conflict_target_kind(
    path: &Path,
    policy: ConflictPolicy,
    is_dir: bool,
) -> Result<PathBuf> {
    if !path_exists(path) {
        return Ok(path.to_path_buf());
    }
    match policy {
        ConflictPolicy::Fail => Err(Error::TargetExists(path.to_path_buf())),
        ConflictPolicy::Overwrite => Ok(path.to_path_buf()),
        ConflictPolicy::Rename => Ok(next_free_named(path, is_dir)),
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
}

#[derive(Debug)]
pub struct Inspect {
    pub kind: Kind,
    pub root_name: String,
    /// Parent dir of the `.tuck` file joined with `root_name`.
    pub target_path: PathBuf,
    /// Next free sibling if `target_path` exists (Rename display).
    pub renamed_target_path: PathBuf,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidFormat(String),
    /// AEAD authentication failed: wrong password or corrupted/tampered ciphertext.
    AuthFailed,
    Truncated(String),
    /// Target already exists and `overwrite` was false.
    TargetExists(PathBuf),
    /// Source changed size while it was being read (recorded size no longer
    /// matches what was read); the operation aborts unpublished.
    SourceChanged(PathBuf),
    Cancelled,
    EmptyPassword,
    SourceNotFound(PathBuf),
    SymlinkUnsupported(PathBuf),
    InvalidPath(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::InvalidFormat(m) => write!(f, "invalid .tuck file: {m}"),
            Error::AuthFailed => write!(f, "wrong password or corrupted .tuck file"),
            Error::Truncated(m) => write!(f, "truncated .tuck file: {m}"),
            Error::TargetExists(p) => write!(f, "target already exists: {}", p.display()),
            Error::SourceChanged(p) => {
                write!(f, "source changed while reading: {}", p.display())
            }
            Error::Cancelled => write!(f, "operation cancelled"),
            Error::EmptyPassword => write!(f, "password must not be empty"),
            Error::SourceNotFound(p) => write!(f, "source not found: {}", p.display()),
            Error::SymlinkUnsupported(p) => {
                write!(f, "symbolic links are not supported: {}", p.display())
            }
            Error::InvalidPath(m) => write!(f, "invalid path: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::Truncated("unexpected end of file".into())
        } else {
            Error::Io(e)
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn check_cancel(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

type OpenedTuck = (Header, Zeroizing<[u8; 32]>, PlainReader<File>, String);

fn derive_key(password: &[u8], salt: &[u8], params: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    if params.m_cost_kib > MAX_M_COST
        || params.t_cost > MAX_T_COST
        || params.p_cost > MAX_P_COST
        || params.t_cost == 0
        || params.p_cost == 0
        || params.m_cost_kib == 0
    {
        return Err(Error::InvalidFormat(
            "unreasonable KDF parameters in header".into(),
        ));
    }
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| Error::InvalidFormat(format!("bad KDF parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(password, salt, &mut *key)
        .map_err(|e| Error::InvalidFormat(format!("key derivation failed: {e}")))?;
    Ok(key)
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    Ok(buf)
}

fn chunk_nonce(prefix: &[u8; NONCE_PREFIX_LEN], counter: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[NONCE_PREFIX_LEN..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn chunk_aad(header: &[u8], counter: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 9);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&counter.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

struct Header {
    bytes: [u8; HEADER_LEN],
    kind: Kind,
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

fn build_header(
    kind: Kind,
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
) -> Header {
    let mut b = [0u8; HEADER_LEN];
    b[0..4].copy_from_slice(MAGIC);
    b[4] = VERSION;
    b[5] = kind.byte();
    b[8..12].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    b[12..16].copy_from_slice(&params.t_cost.to_le_bytes());
    b[16..20].copy_from_slice(&params.p_cost.to_le_bytes());
    b[20] = SALT_LEN as u8;
    b[21..21 + SALT_LEN].copy_from_slice(&salt);
    b[21 + SALT_LEN..21 + SALT_LEN + NONCE_PREFIX_LEN].copy_from_slice(&nonce_prefix);
    Header {
        bytes: b,
        kind,
        params,
        salt,
        nonce_prefix,
    }
}

fn parse_header(bytes: &[u8; HEADER_LEN]) -> Result<Header> {
    if &bytes[0..4] != MAGIC {
        return Err(Error::InvalidFormat("bad magic (not a .tuck file)".into()));
    }
    if bytes[4] != VERSION {
        return Err(Error::InvalidFormat(format!(
            "unsupported format version {}",
            bytes[4]
        )));
    }
    let kind = Kind::from_byte(bytes[5])?;
    let params = KdfParams {
        m_cost_kib: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        t_cost: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        p_cost: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
    };
    if bytes[20] as usize != SALT_LEN {
        return Err(Error::InvalidFormat("unsupported salt length".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[21..21 + SALT_LEN]);
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    nonce_prefix.copy_from_slice(&bytes[21 + SALT_LEN..21 + SALT_LEN + NONCE_PREFIX_LEN]);
    Ok(Header {
        bytes: *bytes,
        kind,
        params,
        salt,
        nonce_prefix,
    })
}

fn read_header<R: Read>(reader: &mut R) -> Result<Header> {
    let mut bytes = [0u8; HEADER_LEN];
    reader.read_exact(&mut bytes).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::Truncated("file shorter than .tuck header".into()),
        _ => Error::Io(e),
    })?;
    parse_header(&bytes)
}

/// Streaming chunk encryptor. Buffers plaintext up to CHUNK_SIZE.
struct ChunkWriter<W: Write> {
    inner: W,
    cipher: XChaCha20Poly1305,
    header: [u8; HEADER_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    counter: u64,
    buf: Vec<u8>,
    finished: bool,
}

impl<W: Write> ChunkWriter<W> {
    fn new(inner: W, key: &[u8], header: &Header) -> Self {
        Self {
            inner,
            cipher: XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            header: header.bytes,
            nonce_prefix: header.nonce_prefix,
            counter: 0,
            buf: Vec::with_capacity(CHUNK_SIZE),
            finished: false,
        }
    }

    fn flush_chunk(&mut self, is_final: bool) -> Result<()> {
        let aad = chunk_aad(&self.header, self.counter, is_final);
        let nonce = chunk_nonce(&self.nonce_prefix, self.counter);
        let ct = self
            .cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &self.buf,
                    aad: &aad,
                },
            )
            .map_err(|e| Error::InvalidFormat(format!("encryption failed: {e}")))?;
        let len =
            u32::try_from(ct.len()).map_err(|_| Error::InvalidFormat("chunk too large".into()))?;
        self.inner.write_all(&len.to_le_bytes())?;
        self.inner.write_all(&ct)?;
        self.buf.clear();
        self.counter += 1;
        if is_final {
            self.finished = true;
        }
        Ok(())
    }

    fn write_plain(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let space = CHUNK_SIZE - self.buf.len();
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == CHUNK_SIZE {
                self.flush_chunk(false)?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if !self.finished {
            self.flush_chunk(true)?;
        }
        self.inner.flush()?;
        Ok(())
    }
}

/// Streaming chunk decryptor.
struct ChunkReader<R: Read> {
    inner: R,
    cipher: XChaCha20Poly1305,
    header: [u8; HEADER_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    counter: u64,
    plain: Vec<u8>,
    pos: usize,
    at_end: bool, // final chunk consumed and drained
    ciphertext_read: u64,
}

impl<R: Read> ChunkReader<R> {
    fn new(inner: R, key: &[u8], header: &Header, already_read: u64) -> Self {
        Self {
            inner,
            cipher: XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            header: header.bytes,
            nonce_prefix: header.nonce_prefix,
            counter: 0,
            plain: Vec::new(),
            pos: 0,
            at_end: false,
            ciphertext_read: already_read,
        }
    }

    fn next_chunk(&mut self, is_final_guess: bool) -> Result<()> {
        // We do not know finality ahead; try non-final then final AAD.
        // The AAD distinction is exactly what prevents truncation/reordering.
        let mut len_buf = [0u8; 4];
        match self.inner.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(Error::Truncated(
                    "ciphertext ended before final chunk".into(),
                ));
            }
            Err(e) => return Err(Error::Io(e)),
        }
        self.ciphertext_read += 4;
        let len = u32::from_le_bytes(len_buf) as usize;
        if !(TAG_LEN..=CHUNK_SIZE + TAG_LEN).contains(&len) {
            return Err(Error::InvalidFormat(format!("invalid chunk length {len}")));
        }
        let mut ct = vec![0u8; len];
        self.inner.read_exact(&mut ct).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => Error::Truncated("chunk body truncated".into()),
            _ => Error::Io(e),
        })?;
        self.ciphertext_read += len as u64;

        let nonce = chunk_nonce(&self.nonce_prefix, self.counter);
        let mut last_err = None;
        for is_final in [false, true] {
            let aad = chunk_aad(&self.header, self.counter, is_final);
            match self.cipher.decrypt(
                &nonce.into(),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            ) {
                Ok(pt) => {
                    self.plain = pt;
                    self.pos = 0;
                    self.counter += 1;
                    let _ = is_final_guess;
                    if is_final {
                        self.at_end = true;
                    }
                    return Ok(());
                }
                Err(e) => last_err = Some(e),
            }
        }
        let _ = last_err;
        Err(Error::AuthFailed)
    }

    /// Returns 0 only after the final chunk has been fully consumed.
    fn read_into(&mut self, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.plain.len() {
            if self.at_end {
                return Ok(0);
            }
            self.next_chunk(false)?;
            if self.plain.is_empty() && self.at_end {
                return Ok(0);
            }
            // empty non-final chunk (never produced by our writer) -> loop
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Small buffered reader over a ChunkReader with exact-read semantics.
struct PlainReader<R: Read> {
    chunks: ChunkReader<R>,
    buf: [u8; 8192],
    pos: usize,
    len: usize,
}

impl<R: Read> PlainReader<R> {
    fn fill(&mut self) -> Result<usize> {
        if self.pos < self.len {
            return Ok(self.len - self.pos);
        }
        self.pos = 0;
        self.len = self.chunks.read_into(&mut self.buf)?;
        Ok(self.len)
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if self.fill()? == 0 {
                return Err(Error::Truncated("plaintext stream ended early".into()));
            }
            let n = (out.len() - filled).min(self.len - self.pos);
            out[filled..filled + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            filled += n;
        }
        Ok(())
    }
    fn read_u8(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b)?;
        Ok(b[0])
    }
    fn read_u32(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn read_u64(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        self.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    /// Copy exactly `n` plaintext bytes to `w`. Checks cancellation per block.
    fn copy_exact<W: Write>(&mut self, w: &mut W, mut n: u64, cancel: &AtomicBool) -> Result<()> {
        let mut block = [0u8; 8192];
        while n > 0 {
            check_cancel(cancel)?;
            if self.fill()? == 0 {
                return Err(Error::Truncated("plaintext stream ended early".into()));
            }
            let take = (n as usize).min((self.len - self.pos).min(block.len()));
            w.write_all(&self.buf[self.pos..self.pos + take])?;
            self.pos += take;
            n -= take as u64;
            let _ = &mut block;
        }
        Ok(())
    }
    fn check_no_trailing_ciphertext(&mut self) -> Result<()> {
        let mut b = [0u8; 1];
        match self.chunks.inner.read(&mut b) {
            Ok(0) => Ok(()),
            Ok(_) => Err(Error::InvalidFormat(
                "trailing data after final chunk".into(),
            )),
            Err(e) => Err(Error::Io(e)),
        }
    }

    /// Copy remaining plaintext (to final chunk) to `w`.
    fn copy_to_end<W: Write>(
        &mut self,
        w: &mut W,
        cancel: &AtomicBool,
        on_chunk: &mut dyn FnMut(u64),
    ) -> Result<()> {
        // Drain any plaintext buffered by earlier exact reads first.
        if self.pos < self.len {
            let data: Vec<u8> = self.buf[self.pos..self.len].to_vec();
            w.write_all(&data)?;
            self.pos = self.len;
            on_chunk(self.ciphertext_read());
        }
        loop {
            check_cancel(cancel)?;
            let n = self.chunks.read_into(&mut self.buf)?;
            if n == 0 {
                break;
            }
            self.pos = n;
            self.len = n;
            w.write_all(&self.buf[..n])?;
            self.pos = self.len;
            on_chunk(self.ciphertext_read());
        }
        self.check_no_trailing_ciphertext()
    }
    fn ensure_finished(&mut self) -> Result<()> {
        let mut b = [0u8; 1];
        // Any buffered plaintext left counts as unexpected trailing payload.
        if self.pos < self.len {
            return Err(Error::InvalidFormat(
                "trailing plaintext after archive end".into(),
            ));
        }
        match self.chunks.read_into(&mut b)? {
            0 => self.check_no_trailing_ciphertext(),
            _ => Err(Error::InvalidFormat(
                "trailing plaintext after archive end".into(),
            )),
        }
    }
    fn ciphertext_read(&self) -> u64 {
        self.chunks.ciphertext_read
    }
}

fn validate_single_name(name: &str) -> Result<()> {
    if name.len() > MAX_NAME_LEN as usize {
        return Err(Error::InvalidPath(format!("name too long: {name:?}")));
    }
    if name.is_empty() || name == "." || name == ".." {
        return Err(Error::InvalidPath(format!("unsafe name {name:?}")));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(Error::InvalidPath(format!("unsafe name {name:?}")));
    }
    Ok(())
}

fn safe_join(root: &Path, rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return Err(Error::InvalidPath(format!("unsafe entry path {rel:?}")));
    }
    let mut out = root.to_path_buf();
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::InvalidPath(format!("unsafe entry path {rel:?}")));
        }
        out.push(part);
    }
    Ok(out)
}

fn root_name_of(path: &Path) -> Result<String> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::InvalidPath(format!("path has no file name: {}", path.display())))?;
    let s = name
        .to_str()
        .ok_or_else(|| Error::InvalidPath(format!("non-UTF-8 file name: {}", path.display())))?;
    validate_single_name(s)?;
    Ok(s.to_string())
}

struct TempGuard {
    path: PathBuf,
    is_dir: bool,
    armed: bool,
}

impl TempGuard {
    fn file_in(dir: &Path, base: &str) -> Result<Self> {
        for _ in 0..16 {
            let rnd = random_bytes::<4>()?;
            let candidate = dir.join(format!(
                ".{base}.tuck-tmp-{}-{:08x}",
                std::process::id(),
                u32::from_le_bytes(rnd)
            ));
            if !candidate.exists() {
                return Ok(Self {
                    path: candidate,
                    is_dir: false,
                    armed: true,
                });
            }
        }
        Err(Error::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot allocate temp path",
        )))
    }
    fn dir_in(dir: &Path, base: &str) -> Result<Self> {
        for _ in 0..16 {
            let rnd = random_bytes::<4>()?;
            let candidate = dir.join(format!(
                ".{base}.tuck-tmpdir-{}-{:08x}",
                std::process::id(),
                u32::from_le_bytes(rnd)
            ));
            if !candidate.exists() {
                fs::create_dir(&candidate)?;
                return Ok(Self {
                    path: candidate,
                    is_dir: true,
                    armed: true,
                });
            }
        }
        Err(Error::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot allocate temp dir",
        )))
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

fn unused_sibling_path(dir: &Path, base: &str, tag: &str) -> Result<PathBuf> {
    for _ in 0..16 {
        let rnd = random_bytes::<4>()?;
        let candidate = dir.join(format!(
            ".{base}.tuck-{tag}-{}-{:08x}",
            std::process::id(),
            u32::from_le_bytes(rnd)
        ));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(Error::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate sibling path",
    )))
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            if self.is_dir {
                let _ = fs::remove_dir_all(&self.path);
            } else {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

pub fn encrypt_target_path(source: &Path) -> PathBuf {
    let mut s = source.as_os_str().to_os_string();
    s.push(".tuck");
    PathBuf::from(s)
}

struct WalkEntry {
    rel: String, // '/'-joined, relative to source folder; "" never used
    full: PathBuf,
    is_dir: bool,
    size: u64,
}

fn collect_folder(source: &Path) -> Result<Vec<WalkEntry>> {
    let mut out = Vec::new();
    fn walk(dir: &Path, rel_prefix: &str, out: &mut Vec<WalkEntry>) -> Result<()> {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(dir)? {
            entries.push(entry?.path());
        }
        entries.sort();
        for path in entries {
            let md = fs::symlink_metadata(&path)?;
            if md.file_type().is_symlink() {
                return Err(Error::SymlinkUnsupported(path));
            }
            let name = path
                .file_name()
                .ok_or_else(|| Error::InvalidPath(format!("bad entry {}", path.display())))?
                .to_str()
                .ok_or_else(|| Error::InvalidPath(format!("non-UTF-8 name: {}", path.display())))?
                .to_string();
            if name.contains('\\') || name.contains('\0') {
                return Err(Error::InvalidPath(format!(
                    "unsupported file name {name:?}: contains backslash or NUL"
                )));
            }
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            if rel.len() > MAX_PATH_LEN as usize {
                return Err(Error::InvalidPath(format!(
                    "entry path too long: {}",
                    path.display()
                )));
            }
            if out.len() as u64 >= MAX_ENTRIES {
                return Err(Error::InvalidFormat("too many entries".into()));
            }
            if md.is_dir() {
                out.push(WalkEntry {
                    rel: rel.clone(),
                    full: path.clone(),
                    is_dir: true,
                    size: 0,
                });
                walk(&path, &rel, out)?;
            } else if md.is_file() {
                out.push(WalkEntry {
                    rel,
                    full: path,
                    is_dir: false,
                    size: md.len(),
                });
            } else {
                return Err(Error::InvalidPath(format!(
                    "unsupported file type: {}",
                    path.display()
                )));
            }
        }
        Ok(())
    }
    walk(source, "", &mut out)?;
    Ok(out)
}

fn copy_source_to_chunks(
    writer: &mut ChunkWriter<impl Write>,
    path: &Path,
    size: u64,
    cancel: &AtomicBool,
    done: &mut u64,
    total: u64,
    progress: &mut dyn FnMut(Progress),
) -> Result<()> {
    let mut f = File::open(path)?;
    if f.metadata().map(|m| m.len()).unwrap_or(size) != size {
        return Err(Error::SourceChanged(path.to_path_buf()));
    }
    let mut remaining = size;
    let mut buf = [0u8; 8192];
    loop {
        check_cancel(cancel)?;
        if remaining == 0 {
            // Recorded size consumed: any extra byte means the source grew
            // past the size written into the archive header.
            let mut extra = [0u8; 1];
            if f.read(&mut extra)? > 0 {
                return Err(Error::SourceChanged(path.to_path_buf()));
            }
            break;
        }
        let want = (remaining as usize).min(buf.len());
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            return Err(Error::SourceChanged(path.to_path_buf()));
        }
        writer.write_plain(&buf[..n])?;
        *done += n as u64;
        remaining -= n as u64;
        progress(Progress { done: *done, total });
    }
    Ok(())
}

/// Encrypt a file or folder to `<source>.tuck` in the same directory.
/// Source is never modified or deleted. On any error/cancel no target or
/// temp file is left behind.
pub fn encrypt_path<F: FnMut(Progress)>(
    source: &Path,
    password: &[u8],
    overwrite: bool,
    params: KdfParams,
    cancel: &AtomicBool,
    progress: F,
) -> Result<PathBuf> {
    encrypt_path_with_policy(
        source,
        password,
        ConflictPolicy::from_overwrite(overwrite),
        params,
        cancel,
        progress,
    )
}

pub fn encrypt_path_with_policy<F: FnMut(Progress)>(
    source: &Path,
    password: &[u8],
    policy: ConflictPolicy,
    params: KdfParams,
    cancel: &AtomicBool,
    mut progress: F,
) -> Result<PathBuf> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    let md = fs::symlink_metadata(source).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Error::SourceNotFound(source.to_path_buf())
        } else {
            Error::Io(e)
        }
    })?;
    if md.file_type().is_symlink() {
        return Err(Error::SymlinkUnsupported(source.to_path_buf()));
    }
    let (kind, entries, total): (Kind, Vec<WalkEntry>, u64) = if md.is_dir() {
        let entries = collect_folder(source)?;
        let total = entries.iter().map(|e| e.size).sum();
        (Kind::Folder, entries, total)
    } else if md.is_file() {
        (Kind::File, Vec::new(), md.len())
    } else {
        return Err(Error::InvalidPath(format!(
            "unsupported source type: {}",
            source.display()
        )));
    };
    let root_name = root_name_of(source)?;
    let target = encrypt_target_path(source);
    // Fail fast before any KDF/write work on a known conflict.
    let target = resolve_conflict_target(&target, policy)?;
    let parent = source
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    // `.tuck` default derive uses current dir when source has no parent.
    let _ = &parent;

    let salt = random_bytes::<SALT_LEN>()?;
    let nonce_prefix = random_bytes::<NONCE_PREFIX_LEN>()?;
    let header = build_header(kind, params, salt, nonce_prefix);
    let password = Zeroizing::new(password.to_vec());
    let key = derive_key(&password, &header.salt, params)?;

    let base = root_name.clone();
    let mut temp = TempGuard::file_in(&parent, &base)?;
    let result = (|| -> Result<()> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp.path)?;
        let mut writer = ChunkWriter::new(
            io::BufWriter::with_capacity(CHUNK_SIZE, file),
            &*key,
            &header,
        );
        writer.inner.write_all(&header.bytes)?;

        let mut done: u64 = 0;
        // Payload: root name
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&(root_name.len() as u32).to_le_bytes());
        prefix.extend_from_slice(root_name.as_bytes());
        writer.write_plain(&prefix)?;

        match kind {
            Kind::File => {
                copy_source_to_chunks(
                    &mut writer,
                    source,
                    md.len(),
                    cancel,
                    &mut done,
                    total,
                    &mut progress,
                )?;
            }
            Kind::Folder => {
                writer.write_plain(&(entries.len() as u64).to_le_bytes())?;
                for entry in &entries {
                    check_cancel(cancel)?;
                    let mut eh = Vec::new();
                    eh.push(if entry.is_dir { 1u8 } else { 2u8 });
                    eh.extend_from_slice(&(entry.rel.len() as u32).to_le_bytes());
                    eh.extend_from_slice(entry.rel.as_bytes());
                    eh.extend_from_slice(&entry.size.to_le_bytes());
                    writer.write_plain(&eh)?;
                    if !entry.is_dir {
                        copy_source_to_chunks(
                            &mut writer,
                            &entry.full,
                            entry.size,
                            cancel,
                            &mut done,
                            total,
                            &mut progress,
                        )?;
                    }
                }
            }
        }
        check_cancel(cancel)?;
        writer.finish()?;
        writer.inner.flush()?;
        writer.inner.get_ref().sync_all()?;
        Ok(())
    })();
    result?; // TempGuard cleans up on drop on error.
    progress(Progress { done: total, total });

    let final_target = finish_replace(&mut temp, &target, policy, false, cancel)?;
    Ok(final_target)
}

/// Decrypt with default (strong) KDF parameters taken from the file header.
pub fn decrypt_path<F: FnMut(Progress)>(
    source: &Path,
    password: &[u8],
    overwrite: bool,
    cancel: &AtomicBool,
    progress: F,
) -> Result<PathBuf> {
    inspect_and_decrypt(
        source,
        password,
        ConflictPolicy::from_overwrite(overwrite),
        cancel,
        progress,
    )
}

pub fn decrypt_path_with_policy<F: FnMut(Progress)>(
    source: &Path,
    password: &[u8],
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: F,
) -> Result<PathBuf> {
    inspect_and_decrypt(source, password, policy, cancel, progress)
}

fn open_and_read_root_name(source: &Path, password: &[u8]) -> Result<OpenedTuck> {
    let mut file = File::open(source).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Error::SourceNotFound(source.to_path_buf())
        } else {
            Error::Io(e)
        }
    })?;
    let header = read_header(&mut file)?;
    let password = Zeroizing::new(password.to_vec());
    let key = derive_key(&password, &header.salt, header.params)?;
    let chunks = ChunkReader::new(file, &*key, &header, HEADER_LEN as u64);
    let mut reader = PlainReader {
        chunks,
        buf: [0u8; 8192],
        pos: 0,
        len: 0,
    };
    let name_len = reader.read_u32()?;
    if name_len == 0 || name_len > MAX_NAME_LEN {
        return Err(Error::InvalidFormat(format!(
            "invalid root name length {name_len}"
        )));
    }
    let mut name_bytes = vec![0u8; name_len as usize];
    reader.read_exact(&mut name_bytes)?;
    let root_name = String::from_utf8(name_bytes)
        .map_err(|_| Error::InvalidFormat("root name is not valid UTF-8".into()))?;
    validate_single_name(&root_name)?;
    Ok((header, key, reader, root_name))
}

/// Read only the header + first chunk to learn kind/root name/target.
/// The first chunk's AEAD tag also verifies the password early.
pub fn inspect_tuck(source: &Path, password: &[u8]) -> Result<Inspect> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    let (header, _key, _reader, root_name) = open_and_read_root_name(source, password)?;
    let parent = source
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let target_path = parent.join(&root_name);
    let renamed_target_path = next_free_named(&target_path, header.kind == Kind::Folder);
    Ok(Inspect {
        kind: header.kind,
        root_name: root_name.clone(),
        target_path,
        renamed_target_path,
    })
}

fn inspect_and_decrypt<F: FnMut(Progress)>(
    source: &Path,
    password: &[u8],
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    mut progress: F,
) -> Result<PathBuf> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    check_cancel(cancel)?;
    let file_len = fs::metadata(source).map(|m| m.len()).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Error::SourceNotFound(source.to_path_buf())
        } else {
            Error::Io(e)
        }
    })?;
    let total = file_len.saturating_sub(HEADER_LEN as u64);

    let (header, _key, mut reader, root_name) = open_and_read_root_name(source, password)?;
    let kind = header.kind;
    let parent = source
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let target = parent.join(&root_name);
    let target = resolve_conflict_target_kind(&target, policy, kind == Kind::Folder)?;

    match kind {
        Kind::File => {
            let mut temp = TempGuard::file_in(&parent, &root_name)?;
            let result = (|| -> Result<()> {
                let mut out = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&temp.path)?;
                reader.copy_to_end(&mut out, cancel, &mut |read| {
                    progress(Progress {
                        done: read.saturating_sub(HEADER_LEN as u64).min(total),
                        total,
                    });
                })?;
                out.flush()?;
                out.sync_all()?;
                Ok(())
            })();
            result?;
            let final_target = finish_replace(&mut temp, &target, policy, false, cancel)?;
            progress(Progress { done: total, total });
            Ok(final_target)
        }
        Kind::Folder => {
            let mut temp = TempGuard::dir_in(&parent, &root_name)?;
            let result = (|| -> Result<()> {
                let count = reader.read_u64()?;
                if count > MAX_ENTRIES {
                    return Err(Error::InvalidFormat(format!(
                        "entry count {count} too large"
                    )));
                }
                for _ in 0..count {
                    check_cancel(cancel)?;
                    let ekind = reader.read_u8()?;
                    let path_len = reader.read_u32()?;
                    if path_len == 0 || path_len > MAX_PATH_LEN {
                        return Err(Error::InvalidFormat(format!(
                            "invalid entry path length {path_len}"
                        )));
                    }
                    let mut pb = vec![0u8; path_len as usize];
                    reader.read_exact(&mut pb)?;
                    let rel = String::from_utf8(pb)
                        .map_err(|_| Error::InvalidFormat("entry path not valid UTF-8".into()))?;
                    let size = reader.read_u64()?;
                    let dest = safe_join(&temp.path, &rel)?;
                    // Component-wise safety double-check.
                    if !dest.starts_with(&temp.path) {
                        return Err(Error::InvalidPath(format!("entry escapes target: {rel:?}")));
                    }
                    match ekind {
                        1 => {
                            fs::create_dir_all(&dest)?;
                        }
                        2 => {
                            if let Some(p) = dest.parent() {
                                fs::create_dir_all(p)?;
                            }
                            let mut out = fs::OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(&dest)?;
                            reader.copy_exact(&mut out, size, cancel)?;
                            out.flush()?;
                            progress(Progress {
                                done: reader
                                    .ciphertext_read()
                                    .saturating_sub(HEADER_LEN as u64)
                                    .min(total),
                                total,
                            });
                        }
                        other => {
                            return Err(Error::InvalidFormat(format!("unknown entry kind {other}")))
                        }
                    }
                }
                reader.ensure_finished()?;
                Ok(())
            })();
            result?;
            let final_target = finish_replace(&mut temp, &target, policy, true, cancel)?;
            progress(Progress { done: total, total });
            Ok(final_target)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExistingKind {
    File,
    Dir,
    Other, // symlink or non-file/non-dir: never replaced
}

fn existing_kind(path: &Path) -> Option<ExistingKind> {
    let md = path.symlink_metadata().ok()?;
    Some(if md.file_type().is_symlink() {
        ExistingKind::Other
    } else if md.is_dir() {
        ExistingKind::Dir
    } else if md.is_file() {
        ExistingKind::File
    } else {
        ExistingKind::Other
    })
}

fn sibling_base(target: &Path) -> String {
    target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string())
}

fn sibling_parent(target: &Path) -> PathBuf {
    target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Publish a folder temp over an existing folder: move the original aside,
/// publish, then delete the backup. Successful publication is the commit
/// point: failures before it roll the original back, but once backup
/// deletion has started a failure never discards the new output or
/// restores the (possibly partially deleted) backup -- it reports that
/// the replacement completed and where the remnants remain.
fn publish_folder_overwrite(
    temp: &mut TempGuard,
    target: &Path,
    cancel: &AtomicBool,
) -> Result<PathBuf> {
    let parent = sibling_parent(target);
    let base = sibling_base(target);
    let backup = unused_sibling_path(&parent, &base, "tmpbackup")?;
    // Fails cleanly (original untouched) e.g. when a file inside is locked.
    fs::rename(target, &backup)?;
    let rollback = |target: &Path, backup: &Path| -> Result<()> {
        fs::rename(backup, target)?;
        Ok(())
    };
    if let Err(e) = check_cancel(cancel) {
        match rollback(target, &backup) {
            Ok(()) => return Err(e),
            Err(rb) => {
                return Err(Error::Io(io::Error::other(format!(
                    "cancelled; original preserved at {} (rollback failed: {rb})",
                    backup.display()
                ))))
            }
        }
    }
    match fs::rename(&temp.path, target) {
        Ok(()) => temp.disarm(),
        Err(e) => {
            return match rollback(target, &backup) {
                Ok(()) => Err(e.into()),
                Err(rb) => Err(Error::Io(io::Error::other(format!(
                    "publish failed ({e}); original preserved at {} (rollback failed: {rb})",
                    backup.display()
                )))),
            };
        }
    }
    // Commit point passed: the new folder is published. If retiring the
    // backup fails (possibly part-way), keep the new output and report
    // where the remnants are; rolling back now could only restore a
    // partially deleted original and discard the completed replacement.
    if let Err(e) = fs::remove_dir_all(&backup) {
        return Err(Error::Io(io::Error::other(format!(
            "replacement completed at {}; could not remove backup of the replaced folder, remnants remain at {}: {e}",
            target.display(),
            backup.display()
        ))));
    }
    Ok(target.to_path_buf())
}

fn finish_replace(
    temp: &mut TempGuard,
    target: &Path,
    policy: ConflictPolicy,
    is_dir: bool,
    cancel: &AtomicBool,
) -> Result<PathBuf> {
    check_cancel(cancel)?;
    // Re-resolve at publish time (per attempt): guards races between the
    // early check and the (potentially long) write.
    for _ in 0..64 {
        check_cancel(cancel)?;
        let final_target = resolve_conflict_target_kind(target, policy, is_dir)?;
        match policy {
            ConflictPolicy::Overwrite => {
                if let Some(existing) = existing_kind(&final_target) {
                    let same_type = matches!(
                        (is_dir, existing),
                        (false, ExistingKind::File) | (true, ExistingKind::Dir)
                    );
                    if !same_type {
                        // Never delete a directory (or file) to replace it
                        // with the other kind.
                        return Err(Error::TargetExists(final_target));
                    }
                    if is_dir {
                        return publish_folder_overwrite(temp, &final_target, cancel);
                    }
                }
                check_cancel(cancel)?;
                // Atomic same-volume replace (POSIX rename; Windows
                // MoveFileEx replace-existing). Fails without touching the
                // original when it is locked.
                fs::rename(&temp.path, &final_target)?;
                temp.disarm();
                return Ok(final_target);
            }
            ConflictPolicy::Fail | ConflictPolicy::Rename => {
                if path_exists(&final_target) {
                    if policy == ConflictPolicy::Fail {
                        return Err(Error::TargetExists(final_target));
                    }
                    continue;
                }
                check_cancel(cancel)?;
                if is_dir {
                    // Reserve the name with an empty dir we own, then rename
                    // onto it: a target appearing concurrently is not
                    // clobbered (create_dir loses that race atomically).
                    match fs::create_dir(&final_target) {
                        Ok(()) => {}
                        Err(e) => {
                            if path_exists(&final_target) {
                                if policy == ConflictPolicy::Fail {
                                    return Err(Error::TargetExists(final_target));
                                }
                                continue;
                            }
                            return Err(e.into());
                        }
                    }
                    if let Err(e) = check_cancel(cancel) {
                        let _ = fs::remove_dir(&final_target);
                        return Err(e);
                    }
                    match fs::rename(&temp.path, &final_target) {
                        Ok(()) => {
                            temp.disarm();
                            return Ok(final_target);
                        }
                        Err(e) => {
                            let _ = fs::remove_dir(&final_target);
                            return Err(e.into());
                        }
                    }
                }
                // Hard-link publishes atomically without replacing: link()
                // fails if the target appeared after the check above.
                match fs::hard_link(&temp.path, &final_target) {
                    Ok(()) => {
                        let _ = fs::remove_file(&temp.path);
                        temp.disarm();
                        return Ok(final_target);
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        if policy == ConflictPolicy::Fail {
                            return Err(Error::TargetExists(final_target));
                        }
                        continue;
                    }
                    Err(_) => {
                        // Filesystem without hard links etc: fall back to
                        // rename, still guarded by the existence re-check.
                        if path_exists(&final_target) {
                            if policy == ConflictPolicy::Fail {
                                return Err(Error::TargetExists(final_target));
                            }
                            continue;
                        }
                        check_cancel(cancel)?;
                        match fs::rename(&temp.path, &final_target) {
                            Ok(()) => {
                                temp.disarm();
                                return Ok(final_target);
                            }
                            Err(e) => {
                                if path_exists(&final_target) {
                                    if policy == ConflictPolicy::Fail {
                                        return Err(Error::TargetExists(final_target));
                                    }
                                    continue;
                                }
                                return Err(e.into());
                            }
                        }
                    }
                }
            }
        }
    }
    Err(Error::TargetExists(target.to_path_buf()))
}

/// Convenience: does `path` look like a Tuck file by extension?
pub fn is_tuck_path(path: &Path) -> bool {
    path.extension().map(|e| e == "tuck").unwrap_or(false)
}

pub fn target_exists(path: &Path) -> bool {
    path_exists(path)
}

#[allow(dead_code)]
fn _unused(_c: Component) {}
