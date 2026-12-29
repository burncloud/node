; External official engine native Windows CPU installer pilot, not a formal signed release.
; No downloaded code at install time, no WSL, no elevation, no service or firewall.
; The installer never downloads or starts the engine; the user launches the shortcut.
; The verified payload and compiler are supplied by the separate build tool.

Unicode true
Target amd64-unicode
RequestExecutionLevel user
SetCompressor /SOLID zlib

!ifndef PILOT_ID
  !error "Missing exact candidate id"
!endif
!ifndef PAYLOAD
  !error "Missing verified payload directory"
!endif
!ifndef OUTPUT
  !error "Missing explicit output path"
!endif
!ifndef PILOT_VERSION
  !error "Missing candidate version"
!endif

 ; These are the exact two separately pinned same-version test candidates,
 ; not an arbitrary shortcut command or a signed release transition.
!if "${PILOT_ID}" == "05e8fb145832"
  !define PILOT_LAUNCH "serve"
!else if "${PILOT_ID}" == "a5307b0c00ec"
  !define PILOT_LAUNCH "engine serve --backend cpu"
!else
  !error "Unknown exact external engine setup pilot candidate"
!endif
!define ROOTNAME "BurnCloud-Node-External-Setup-Pilot"
!define DISPLAY "BurnCloud Node External Engine Pilot ${PILOT_ID}"
!define REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\BurnCloud-Node-External-Pilot-${PILOT_ID}"
!define SHORTCUT "${DISPLAY}.lnk"

Name "${DISPLAY}"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\${ROOTNAME}\${PILOT_ID}"
ShowInstDetails show
ShowUninstDetails show

Page instfiles
UninstPage instfiles

Var pilotRoot

Function .onInit
  SetShellVarContext current
  SetRegView 64
  StrCpy $pilotRoot "$LOCALAPPDATA\${ROOTNAME}"
  ; Refuse arbitrary /D paths; do not use a registry or untrusted installer path.
  StrCmp $INSTDIR "$pilotRoot\${PILOT_ID}" path_ok
    SetErrorLevel 10
    Quit
  path_ok:
  ReadRegStr $0 HKCU "${REGKEY}" "InstallLocation"
  StrCmp $0 "" reg_ok
    SetErrorLevel 11
    Quit
  reg_ok:
  IfFileExists "$SMPROGRAMS\${SHORTCUT}" collision
  ; A fixed private version-specific directory prevents overwriting an existing candidate.
  ; Refuse an existing root reparse point or non-directory. This is a test-only,
  ; no-elevation pilot, not a handle-pinned installer hardened for hostile same-user races.
  System::Call 'kernel32::GetFileAttributesW(w "$pilotRoot")i.r0'
  IntCmp $0 -1 create_root check_root check_root
  create_root:
    System::Call 'kernel32::CreateDirectoryW(w "$pilotRoot",p0)i.r0'
    StrCmp $0 0 collision
    System::Call 'kernel32::GetFileAttributesW(w "$pilotRoot")i.r0'
  check_root:
    IntCmp $0 -1 collision
    IntOp $1 $0 & 0x400
    StrCmp $1 0 +2
      Goto collision
    IntOp $1 $0 & 0x10
    StrCmp $1 16 +2
      Goto collision
    System::Call 'kernel32::CreateDirectoryW(w "$INSTDIR",p0)i.r0'
    StrCmp $0 0 collision
    Return
  collision:
    SetErrorLevel 11
    Quit
FunctionEnd

Section "Install verified CPU pilot"
  ClearErrors
  SetOverwrite off
  SetOutPath "$INSTDIR"
  IfErrors failed
  File "${PAYLOAD}/burncloud.exe"
  File "${PAYLOAD}/README.txt"
  File "${PAYLOAD}/THIRD-PARTY-NOTICES.txt"
  File "${PAYLOAD}/WINDOWS-THIRD-PARTY-NOTICES.txt"
  File "${PAYLOAD}/runtime-manifest.json"
  File "${PAYLOAD}/SHA256SUMS"
  File "${PAYLOAD}/NSIS-NOTICES.txt"
  IfErrors failed
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  IfErrors failed
  ; Only the current user's candidate-specific Start menu shortcut and uninstall entry.
  CreateShortCut "$SMPROGRAMS\${SHORTCUT}" "$INSTDIR\burncloud.exe" "${PILOT_LAUNCH}"
  IfErrors failed
  WriteRegStr HKCU "${REGKEY}" "DisplayName" "${DISPLAY}"
  WriteRegStr HKCU "${REGKEY}" "DisplayVersion" "${PILOT_VERSION}"
  WriteRegStr HKCU "${REGKEY}" "Publisher" "BurnCloud"
  WriteRegStr HKCU "${REGKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${REGKEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  WriteRegDWORD HKCU "${REGKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${REGKEY}" "NoRepair" 1
  IfErrors failed
  SetErrorLevel 0
  Goto done
  failed:
    ; No recursive cleanup or arbitrary deletion on any failure. Another run
    ; refuses this path so a failed staging directory remains inspectable.
    SetErrorLevel 12
    Quit
  done:
SectionEnd

Function un.onInit
  SetShellVarContext current
  SetRegView 64
  StrCpy $pilotRoot "$LOCALAPPDATA\${ROOTNAME}"
  StrCmp $INSTDIR "$pilotRoot\${PILOT_ID}" un_path_ok
    SetErrorLevel 10
    Quit
  un_path_ok:
  System::Call 'kernel32::GetFileAttributesW(w "$pilotRoot")i.r0'
  IntCmp $0 -1 un_bad
  IntOp $1 $0 & 0x400
  StrCmp $1 0 +2
    Goto un_bad
  IntOp $1 $0 & 0x10
  StrCmp $1 16 +2
    Goto un_bad
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR")i.r0'
  IntCmp $0 -1 un_bad
  IntOp $1 $0 & 0x400
  StrCmp $1 0 +2
    Goto un_bad
  IntOp $1 $0 & 0x10
  StrCmp $1 16 +2
    Goto un_bad
  ReadRegStr $0 HKCU "${REGKEY}" "InstallLocation"
  StrCmp $0 "$INSTDIR" un_ok
  un_bad:
    SetErrorLevel 13
    Quit
  un_ok:
FunctionEnd

Section "Uninstall"
  ClearErrors
  ; All deletions are explicit package-owned paths. Other candidates, user data,
  ; models, unknown files and the parent directory are never recursively removed.
  Delete "$INSTDIR\burncloud.exe"
  IfFileExists "$INSTDIR\burncloud.exe" un_failed
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\WINDOWS-THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\runtime-manifest.json"
  Delete "$INSTDIR\SHA256SUMS"
  Delete "$INSTDIR\NSIS-NOTICES.txt"
  IfFileExists "$INSTDIR\burncloud.exe" un_failed
  IfFileExists "$INSTDIR\README.txt" un_failed
  IfFileExists "$INSTDIR\THIRD-PARTY-NOTICES.txt" un_failed
  IfFileExists "$INSTDIR\WINDOWS-THIRD-PARTY-NOTICES.txt" un_failed
  IfFileExists "$INSTDIR\runtime-manifest.json" un_failed
  IfFileExists "$INSTDIR\SHA256SUMS" un_failed
  IfFileExists "$INSTDIR\NSIS-NOTICES.txt" un_failed
  Delete "$SMPROGRAMS\${SHORTCUT}"
  IfFileExists "$SMPROGRAMS\${SHORTCUT}" un_failed
  DeleteRegKey HKCU "${REGKEY}"
  Delete "$INSTDIR\Uninstall.exe"
  IfFileExists "$INSTDIR\Uninstall.exe" un_failed
  RMDir "$INSTDIR"
  ; Nonempty directory is expected if the user added unrelated files.
  SetErrorLevel 0
  Goto un_done
  un_failed:
    SetErrorLevel 14
    Quit
  un_done:
SectionEnd
