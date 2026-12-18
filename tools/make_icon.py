#!/usr/bin/env python3
"""Generate Tuck app icons (PNG + ICO) with the stdlib only. Run from repo root.

Renders the Sealed Pocket Flap glyph (matching src-tauri/icons/icon.svg) using
analytic signed-distance anti-aliasing in 128x128 design space.
"""
import math
import os
import struct
import zlib

OUT = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "icons")


def clamp01(x):
    return 0.0 if x < 0.0 else 1.0 if x > 1.0 else x


def lerp(a, b, t):
    return a + (b - a) * t


def lerp_rgb(c0, c1, t):
    t = clamp01(t)
    return (
        lerp(c0[0], c1[0], t),
        lerp(c0[1], c1[1], t),
        lerp(c0[2], c1[2], t),
    )


def over(dst_r, dst_g, dst_b, dst_a, src_r, src_g, src_b, src_a):
    """Porter-Duff source-over compositing with straight-alpha RGB inputs."""
    if src_a <= 0.0:
        return dst_r, dst_g, dst_b, dst_a
    out_a = src_a + dst_a * (1.0 - src_a)
    if out_a <= 0.0:
        return 0.0, 0.0, 0.0, 0.0
    inv = 1.0 / out_a
    out_r = (src_r * src_a + dst_r * dst_a * (1.0 - src_a)) * inv
    out_g = (src_g * src_a + dst_g * dst_a * (1.0 - src_a)) * inv
    out_b = (src_b * src_a + dst_b * dst_a * (1.0 - src_a)) * inv
    return out_r, out_g, out_b, out_a


def sdf_rrect(x, y, x0, y0, x1, y1, r):
    """Exact signed distance to an axis-aligned rounded rectangle."""
    cx = (x0 + x1) * 0.5
    cy = (y0 + y1) * 0.5
    hx = (x1 - x0) * 0.5 - r
    hy = (y1 - y0) * 0.5 - r
    dx = abs(x - cx) - hx
    dy = abs(y - cy) - hy
    ox = dx if dx > 0.0 else 0.0
    oy = dy if dy > 0.0 else 0.0
    inside = dx if dx > dy else dy
    if inside > 0.0:
        inside = 0.0
    return math.hypot(ox, oy) + inside - r


def sdf_halfplane_down(x, y, x0, y0, x1, y1):
    """Signed distance <= 0 on the upper side of the line from (x0,y0) to (x1,y1)."""
    # Line direction (dx, dy); outward normal pointing downward-outward.
    dx = x1 - x0
    dy = y1 - y0
    inv = 1.0 / math.hypot(dx, dy)
    # Normal for left->right edge where interior is above (smaller y): (-dy, dx)
    nx = -dy * inv
    ny = dx * inv
    return (x - x0) * nx + (y - y0) * ny


def smooth_max(a, b, k):
    """Smooth maximum with radius k (rounds convex corners smoothly)."""
    h = max(k - abs(a - b), 0.0) / k
    return max(a, b) + h * h * k * 0.25


def render(size):
    scale = 128.0 / float(size)
    inv_px = 1.0 / scale  # design units -> pixels for 1px AA ramp

    # Palette (matches src-tauri/icons/icon.svg)
    bg_tl = (30.0, 41.0, 59.0)     # #1e293b
    bg_br = (9.0, 14.0, 26.0)      # #090e1a
    vault_bg = (15.0, 118.0, 110.0)  # #0f766e
    flap_top = (45.0, 212.0, 191.0)  # #2dd4bf
    flap_bot = (13.0, 148.0, 136.0)  # #0d9488
    pocket = (248.0, 250.0, 252.0)   # #f8fafc
    tongue = (20.0, 184.0, 166.0)    # #14b8a6
    pip = (15.0, 23.0, 42.0)         # #0f172a

    rows = []
    for yy in range(size):
        y = (yy + 0.5) * scale
        row = bytearray()
        for xx in range(size):
            x = (xx + 0.5) * scale

            # 1. Squircle background (x=6..122, y=6..122, r=28)
            d_bg = sdf_rrect(x, y, 6.0, 6.0, 122.0, 122.0, 28.0)
            bg_a = clamp01(0.5 - d_bg * inv_px)
            if bg_a <= 0.0:
                row += b"\x00\x00\x00\x00"
                continue

            t_bg = ((x - 6.0) + (y - 6.0)) / 232.0
            r, g, b = lerp_rgb(bg_tl, bg_br, t_bg)
            a = bg_a

            # Subtle inner highlight border (1.5 design units wide inside squircle)
            d_rim = abs(d_bg + 0.75) - 0.75
            rim_a = clamp01(0.5 - d_rim * inv_px) * 0.16 * bg_a
            if rim_a > 0.0:
                r, g, b, a = over(r, g, b, a, 255.0, 255.0, 255.0, rim_a)

            # 2. Vault body clip (x=22..106, y=32..98, r=16)
            d_vault = sdf_rrect(x, y, 22.0, 32.0, 106.0, 98.0, 16.0)
            vault_a = clamp01(0.5 - d_vault * inv_px)
            if vault_a > 0.0:
                # Translucent teal vault backing
                r, g, b, a = over(r, g, b, a, vault_bg[0], vault_bg[1], vault_bg[2], 0.45 * vault_a)

                # 3. Upper tucked-in V-flap: y <= V-sides (22,46)->(64,76.5)<-(106,46)
                d_v_left = sdf_halfplane_down(x, y, 22.0, 46.0, 64.0, 76.5)
                d_v_right = sdf_halfplane_down(x, y, 64.0, 76.5, 106.0, 46.0)
                d_flap = max(d_vault, smooth_max(d_v_left, d_v_right, 4.5))
                flap_a = clamp01(0.5 - d_flap * inv_px)
                if flap_a > 0.0:
                    ft = (y - 32.0) / 44.0
                    fr, fg, fb = lerp_rgb(flap_top, flap_bot, ft)
                    r, g, b, a = over(r, g, b, a, fr, fg, fb, flap_a)

                # 4. Crisp white front pocket lip (y >= 62 inside vault)
                d_pocket = max(d_vault, 62.0 - y)
                pocket_a = clamp01(0.5 - d_pocket * inv_px)
                if pocket_a > 0.0:
                    r, g, b, a = over(r, g, b, a, pocket[0], pocket[1], pocket[2], pocket_a)

                # 5. Tucked flap tongue peeking over pocket seam (48,62)-(80,62)-(64,77.2)
                d_t_left = sdf_halfplane_down(x, y, 48.0, 62.0, 64.0, 77.2)
                d_t_right = sdf_halfplane_down(x, y, 64.0, 77.2, 80.0, 62.0)
                d_tongue = max(62.0 - y, smooth_max(d_t_left, d_t_right, 3.8))
                tongue_a = clamp01(0.5 - d_tongue * inv_px) * vault_a
                if tongue_a > 0.0:
                    r, g, b, a = over(r, g, b, a, tongue[0], tongue[1], tongue[2], tongue_a)

                # 6. Center lock pip (cx=64, cy=65, r=4.6)
                d_pip = math.hypot(x - 64.0, y - 65.0) - 4.6
                pip_a = clamp01(0.5 - d_pip * inv_px) * vault_a
                if pip_a > 0.0:
                    r, g, b, a = over(r, g, b, a, pip[0], pip[1], pip[2], pip_a)

            row += bytes((
                min(255, max(0, int(round(r)))),
                min(255, max(0, int(round(g)))),
                min(255, max(0, int(round(b)))),
                min(255, max(0, int(round(a * 255.0)))),
            ))
        rows.append(b"\x00" + bytes(row))
    return b"".join(rows)


def png_bytes(size):
    raw = render(size)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def ico_bytes(sizes):
    images = [png_bytes(s) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = len(header) + 16 * len(sizes)
    entries = b""
    for size, data in zip(sizes, images):
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return header + entries + b"".join(images)


def main():
    os.makedirs(OUT, exist_ok=True)
    targets = {
        "icon.png": 512,
        "32x32.png": 32,
        "128x128.png": 128,
        "128x128@2x.png": 256,
    }
    for name, size in targets.items():
        path = os.path.join(OUT, name)
        with open(path, "wb") as f:
            f.write(png_bytes(size))
        print("wrote", path)
    ico_path = os.path.join(OUT, "icon.ico")
    with open(ico_path, "wb") as f:
        f.write(ico_bytes([16, 24, 32, 48, 64, 128, 256]))
    print("wrote", ico_path)


if __name__ == "__main__":
    main()
