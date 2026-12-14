!define LANEPIVOT_BUNDLED_DRIVER "${__FILEDIR__}\..\resources\lanepivot-engine\WinDivert64.sys"

!macro NSIS_HOOK_PREINSTALL
  Push $0
  Push $1
  Push $2
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${LANEPIVOT_BUNDLED_DRIVER}"
  SetOutPath "$INSTDIR"

  ; A loaded driver may be readable even though Windows will not let us overwrite it.
  ${If} ${FileExists} "$INSTDIR\engine\WinDivert64.sys"
    nsExec::Exec /TIMEOUT=15000 '"$SYSDIR\fc.exe" /B "$INSTDIR\engine\WinDivert64.sys" "$PLUGINSDIR\WinDivert64.sys"'
    Pop $0
    ${If} $0 == "0"
      DetailPrint "Keeping the installed WinDivert driver. It matches the bundled driver."
      Goto lanepivot_driver_done
    ${ElseIf} $0 != "1"
      Goto lanepivot_driver_failed
    ${EndIf}
  ${EndIf}

  ; Stage on the destination volume so replacement is a single rename.
  CreateDirectory "$INSTDIR\engine"
  ClearErrors
  GetTempFileName $1 "$INSTDIR\engine"
  ${If} ${Errors}
    Goto lanepivot_driver_failed
  ${EndIf}
  System::Call 'kernel32::CopyFileW(w "$PLUGINSDIR\WinDivert64.sys", w "$1", i 0) i .r2'
  ${If} $2 != 0
    System::Call 'kernel32::MoveFileExW(w "$1", w "$INSTDIR\engine\WinDivert64.sys", i 1) i .r2'
  ${EndIf}
  ${If} $2 == 0
    Delete "$1"
    Goto lanepivot_driver_failed
  ${EndIf}
  Goto lanepivot_driver_done

  lanepivot_driver_failed:
    DetailPrint "The LanePivot WinDivert driver could not be verified or replaced."
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "Setup could not verify or replace the WinDivert driver. Quit LanePivot from the system tray. If Windows is still using the driver, restart Windows and run setup before starting an app that uses WinDivert."
    SetErrorLevel 1
    Abort

  lanepivot_driver_done:
    Pop $2
    Pop $1
    Pop $0
!macroend

; Compare against trusted setup resources without running installed code as admin.
!define LANEPIVOT_ENGINE_DIR "${__FILEDIR__}\..\resources\lanepivot-engine"
!macro LanePivotCompareInstalledFile RelativePath SourcePath
  SetOutPath "$PLUGINSDIR"
  File "/oname=lanepivot-check.bin" "${SourcePath}"
  SetOutPath "$INSTDIR"
  nsExec::Exec /TIMEOUT=15000 '"$SYSDIR\fc.exe" /B "$INSTDIR\${RelativePath}" "$PLUGINSDIR\lanepivot-check.bin"'
  Pop $0
  Delete "$PLUGINSDIR\lanepivot-check.bin"
  ${If} $0 != "0"
    DetailPrint "Could not verify ${RelativePath}"
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "Setup could not verify ${RelativePath}. Close LanePivot from the tray, check Windows Security protection history and run Setup again to repair the installation."
    SetErrorLevel 1
    Abort
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  Push $0
  !searchreplace LANEPIVOT_LOADER "${MAINBINARYSRCPATH}" "${MAINBINARYNAME}.exe" "WebView2Loader.dll"
  !insertmacro LanePivotCompareInstalledFile "${MAINBINARYNAME}.exe" "${MAINBINARYSRCPATH}"
  ; GNU targets ship a loader DLL. MSVC may link the loader statically.
  !if /FileExists "${LANEPIVOT_LOADER}"
    !insertmacro LanePivotCompareInstalledFile "WebView2Loader.dll" "${LANEPIVOT_LOADER}"
  !endif
  !insertmacro LanePivotCompareInstalledFile "engine\lanepivot.exe" "${LANEPIVOT_ENGINE_DIR}\lanepivot.exe"
  !insertmacro LanePivotCompareInstalledFile "engine\WinDivert.dll" "${LANEPIVOT_ENGINE_DIR}\WinDivert.dll"
  !insertmacro LanePivotCompareInstalledFile "engine\WinDivert64.sys" "${LANEPIVOT_BUNDLED_DRIVER}"
  Pop $0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Do not schedule deletion at reboot. A fresh install could already be there.
  Delete "$INSTDIR\engine\WinDivert64.sys"
  RMDir "$INSTDIR\engine"
  RMDir "$INSTDIR"
!macroend
