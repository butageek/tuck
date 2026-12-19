; Tuck NSIS installer hooks — classic (right-click) context menu integration.
; Tauri's own NSIS template already provides: the .tuck file association,
; the Start Menu shortcut named after the product ("Tuck", searchable via
; Windows Search), and shortcut/association cleanup in the uninstaller.
; These hooks add the Explorer context-menu verbs and remove them on uninstall.
;
; NOTE: use SHCTX + "Software\Classes\..." rather than HKCR. Tauri's default
; install mode is per-user (HKCU), and SHCTX resolves to the right hive
; (HKCU for per-user, HKLM for per-machine) in both inst and uninst modes.

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Registering Tuck context menu entries..."

  ; Files (all files, *\shell)
  WriteRegStr SHCTX "Software\Classes\*\shell\Tuck" "" "Tuck"
  WriteRegStr SHCTX "Software\Classes\*\shell\Tuck" "Icon" "$INSTDIR\${MAINBINARYNAME}.exe"
  WriteRegStr SHCTX "Software\Classes\*\shell\Tuck" "MultiSelectModel" "Player"
  WriteRegStr SHCTX "Software\Classes\*\shell\Tuck\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'

  ; Folders (Directory\shell)
  WriteRegStr SHCTX "Software\Classes\Directory\shell\Tuck" "" "Tuck"
  WriteRegStr SHCTX "Software\Classes\Directory\shell\Tuck" "Icon" "$INSTDIR\${MAINBINARYNAME}.exe"
  WriteRegStr SHCTX "Software\Classes\Directory\shell\Tuck" "MultiSelectModel" "Player"
  WriteRegStr SHCTX "Software\Classes\Directory\shell\Tuck\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'

  ; Directory background (right-click inside a folder) — same verb, %V = folder path
  WriteRegStr SHCTX "Software\Classes\Directory\Background\shell\Tuck" "" "Tuck"
  WriteRegStr SHCTX "Software\Classes\Directory\Background\shell\Tuck" "Icon" "$INSTDIR\${MAINBINARYNAME}.exe"
  WriteRegStr SHCTX "Software\Classes\Directory\Background\shell\Tuck\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%V"'

  ; .tuck files: resolve the ProgId that the file association registered for
  ; the .tuck extension and add a dedicated verb under it.
  ReadRegStr $0 SHCTX "Software\Classes\.tuck" ""
  ${If} $0 != ""
    WriteRegStr SHCTX "Software\Classes\$0\shell\TuckDecrypt" "" "Decrypt with Tuck"
    WriteRegStr SHCTX "Software\Classes\$0\shell\TuckDecrypt" "Icon" "$INSTDIR\${MAINBINARYNAME}.exe"
    WriteRegStr SHCTX "Software\Classes\$0\shell\TuckDecrypt" "MultiSelectModel" "Player"
    WriteRegStr SHCTX "Software\Classes\$0\shell\TuckDecrypt\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'
  ${EndIf}

  ; Extension-key fallback (harmless if the ProgId verb above is the active one)
  WriteRegStr SHCTX "Software\Classes\.tuck\shell\TuckDecrypt" "" "Decrypt with Tuck"
  WriteRegStr SHCTX "Software\Classes\.tuck\shell\TuckDecrypt" "Icon" "$INSTDIR\${MAINBINARYNAME}.exe"
  WriteRegStr SHCTX "Software\Classes\.tuck\shell\TuckDecrypt" "MultiSelectModel" "Player"
  WriteRegStr SHCTX "Software\Classes\.tuck\shell\TuckDecrypt\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'

  ; Tell Explorer to refresh associations/context menus now (no reboot/logoff).
  ; 0x08000000 = SHCNE_ASSOCCHANGED.
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Removing Tuck context menu entries..."

  DeleteRegKey SHCTX "Software\Classes\*\shell\Tuck"
  DeleteRegKey SHCTX "Software\Classes\Directory\shell\Tuck"
  DeleteRegKey SHCTX "Software\Classes\Directory\Background\shell\Tuck"

  ReadRegStr $0 SHCTX "Software\Classes\.tuck" ""
  ${If} $0 != ""
    DeleteRegKey SHCTX "Software\Classes\$0\shell\TuckDecrypt"
  ${EndIf}
  DeleteRegKey SHCTX "Software\Classes\.tuck\shell\TuckDecrypt"

  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend
