; Installer hooks for the Windows installer.
;
; The app puts its folder on the user PATH when the person asks for the command line tool.
; Uninstalling takes that entry out again, but an update (which runs the old uninstaller
; first) keeps it, so the command keeps working across versions.
!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
    ExecWait '"$INSTDIR\keylatch-app.exe" --remove-cli-path'
  ${EndIf}
!macroend
