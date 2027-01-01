; First-edition Windows x64 side-by-side release packaging template.
; This file does not authorize a signing run or release. Production use
; requires an independently verified signed runtime payload and a pinned,
; operator-approved signer/verifier wrapper. No compilation of Node/CUDA,
; no network or driver action, no elevation, no automatic launch.
; A failed output is quarantine-only and must never be published.

Unicode true
Target amd64-unicode
RequestExecutionLevel user
SetCompressor /SOLID zlib

!ifndef RELEASE_VERSION
  !error "Missing approved frozen release version"
!endif
!ifndef PAYLOAD
  !error "Missing verified signed runtime payload directory"
!endif
!ifndef OUTPUT
  !error "Missing isolated staged output path"
!endif
!ifndef SIGNER_WRAPPER
  !error "Missing independently pinned signer/verifier wrapper"
!endif
!ifndef RELEASE_SIGNING_APPROVED
  !error "Missing explicit signing-stage authorization"
!endif
!if "${RELEASE_SIGNING_APPROVED}" != "1"
  !error "Signing-stage authorization missing"
!endif

; The operator-controlled wrapper must sign AND verify the supplied exact
; output using the approved signing service, role and timestamp policy. It
; must return nonzero on any signing or verification failure. Compile-time
; nonzero status is fatal at both stages. It receives no secret in these
; arguments. Independent actual installed AllThree verification is still
; mandatory; success of the wrapper itself is not a trusted signature proof.
!uninstfinalize '"${SIGNER_WRAPPER}" "%1" uninstaller' = 0
!finalize '"${SIGNER_WRAPPER}" "%1" setup' = 0

!define ROOTNAME "BurnCloud-Node"
!define DISPLAY "BurnCloud Node ${RELEASE_VERSION}"
!define REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\BurnCloud-Node-${RELEASE_VERSION}"
!define SHORTCUT "${DISPLAY}.lnk"
VIProductVersion "${RELEASE_VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "BurnCloud Node"
VIAddVersionKey /LANG=1033 "FileDescription" "BurnCloud Node Setup"
VIAddVersionKey /LANG=1033 "CompanyName" "BurnCloud"
VIAddVersionKey /LANG=1033 "FileVersion" "${RELEASE_VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "BurnCloud"

Name "${DISPLAY}"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\${ROOTNAME}\versions\${RELEASE_VERSION}"
ShowInstDetails show
ShowUninstDetails show

Page instfiles
UninstPage instfiles

Var releaseRoot
Var versionsRoot

Function .onInit
  SetShellVarContext current
  SetRegView 64
  StrCpy $releaseRoot "$LOCALAPPDATA\${ROOTNAME}"
  StrCpy $versionsRoot "$releaseRoot\versions"
  ; Refuse arbitrary /D paths; no registry-derived install destination.
  StrCmp $INSTDIR "$versionsRoot\${RELEASE_VERSION}" path_ok
    SetErrorLevel 10
    Quit
  path_ok:
  ReadRegStr $0 HKCU "${REGKEY}" "InstallLocation"
  StrCmp $0 "" reg_ok
    SetErrorLevel 11
    Quit
  reg_ok:
  IfFileExists "$SMPROGRAMS\${SHORTCUT}" collision
  ; Fixed ordinary user-local roots; refuse reparse points and existing
  ; version slots. This is not protection against concurrent hostile edits
  ; by the same account. Actual standard-user acceptance remains required.
  System::Call 'kernel32::GetFileAttributesW(w "$LOCALAPPDATA")i.r0'
  IntCmp $0 -1 collision
  IntOp $1 $0 & 0x400
  StrCmp $1 0 +2
    Goto collision
  IntOp $1 $0 & 0x10
  StrCmp $1 16 +2
    Goto collision
  System::Call 'kernel32::GetFileAttributesW(w "$releaseRoot")i.r0'
  IntCmp $0 -1 create_root check_root check_root
  create_root:
    System::Call 'kernel32::CreateDirectoryW(w "$releaseRoot",p0)i.r0'
    StrCmp $0 0 collision
    System::Call 'kernel32::GetFileAttributesW(w "$releaseRoot")i.r0'
  check_root:
    IntCmp $0 -1 collision
    IntOp $1 $0 & 0x400
    StrCmp $1 0 +2
      Goto collision
    IntOp $1 $0 & 0x10
    StrCmp $1 16 +2
      Goto collision
    System::Call 'kernel32::GetFileAttributesW(w "$versionsRoot")i.r0'
    IntCmp $0 -1 create_versions check_versions check_versions
  create_versions:
    System::Call 'kernel32::CreateDirectoryW(w "$versionsRoot",p0)i.r0'
    StrCmp $0 0 collision
    System::Call 'kernel32::GetFileAttributesW(w "$versionsRoot")i.r0'
  check_versions:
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

Section "Install BurnCloud Node"
  ClearErrors
  SetOverwrite off
  SetOutPath "$INSTDIR"
  IfErrors failed
  File "${PAYLOAD}/burncloud.exe"
  IfErrors failed
  File "${PAYLOAD}/README.txt"
  IfErrors failed
  File "${PAYLOAD}/THIRD-PARTY-NOTICES.txt"
  IfErrors failed
  File "${PAYLOAD}/WINDOWS-THIRD-PARTY-NOTICES.txt"
  IfErrors failed
  File "${PAYLOAD}/runtime-manifest.json"
  IfErrors failed
  File "${PAYLOAD}/SHA256SUMS"
  IfErrors failed
  File "${PAYLOAD}/NSIS-NOTICES.txt"
  IfErrors failed
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  IfErrors failed
  WriteRegStr HKCU "${REGKEY}" "DisplayVersion" "${RELEASE_VERSION}"
  IfErrors failed
  WriteRegStr HKCU "${REGKEY}" "Publisher" "BurnCloud"
  IfErrors failed
  WriteRegStr HKCU "${REGKEY}" "InstallLocation" "$INSTDIR"
  IfErrors failed
  WriteRegStr HKCU "${REGKEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  IfErrors failed
  WriteRegDWORD HKCU "${REGKEY}" "NoModify" 1
  IfErrors failed
  WriteRegDWORD HKCU "${REGKEY}" "NoRepair" 1
  IfErrors failed
  WriteRegStr HKCU "${REGKEY}" "DisplayName" "${DISPLAY}"
  IfErrors failed
  ReadRegStr $0 HKCU "${REGKEY}" "DisplayVersion"
  IfErrors failed
  StrCmpS $0 "${RELEASE_VERSION}" 0 failed
  ReadRegStr $0 HKCU "${REGKEY}" "Publisher"
  IfErrors failed
  StrCmpS $0 "BurnCloud" 0 failed
  ReadRegStr $0 HKCU "${REGKEY}" "InstallLocation"
  IfErrors failed
  StrCmpS $0 "$INSTDIR" 0 failed
  ReadRegStr $0 HKCU "${REGKEY}" "UninstallString"
  IfErrors failed
  StrCmpS $0 '$\"$INSTDIR\Uninstall.exe$\"' 0 failed
  ReadRegDWORD $0 HKCU "${REGKEY}" "NoModify"
  IfErrors failed
  StrCmpS $0 "1" 0 failed
  ReadRegDWORD $0 HKCU "${REGKEY}" "NoRepair"
  IfErrors failed
  StrCmpS $0 "1" 0 failed
  ReadRegStr $0 HKCU "${REGKEY}" "DisplayName"
  IfErrors failed
  StrCmpS $0 "${DISPLAY}" 0 failed
  CreateShortCut "$INSTDIR\StartMenu.pending.lnk" "$INSTDIR\burncloud.exe" "serve --open-ui"
  IfErrors failed
  IfFileExists "$INSTDIR\StartMenu.pending.lnk" +2
    Goto failed
  IfFileExists "$SMPROGRAMS\${SHORTCUT}" failed
  Rename "$INSTDIR\StartMenu.pending.lnk" "$SMPROGRAMS\${SHORTCUT}"
  IfErrors failed
  IfFileExists "$SMPROGRAMS\${SHORTCUT}" +2
    Goto failed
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
  StrCpy $releaseRoot "$LOCALAPPDATA\${ROOTNAME}"
  StrCpy $versionsRoot "$releaseRoot\versions"
  StrCmp $INSTDIR "$versionsRoot\${RELEASE_VERSION}" un_path_ok
    SetErrorLevel 10
    Quit
  un_path_ok:
  System::Call 'kernel32::GetFileAttributesW(w "$LOCALAPPDATA")i.r0'
  IntCmp $0 -1 un_bad
  IntOp $1 $0 & 0x400
  StrCmp $1 0 +2
    Goto un_bad
  IntOp $1 $0 & 0x10
  StrCmp $1 16 +2
    Goto un_bad
  System::Call 'kernel32::GetFileAttributesW(w "$releaseRoot")i.r0'
  IntCmp $0 -1 un_bad
  IntOp $1 $0 & 0x400
  StrCmp $1 0 +2
    Goto un_bad
  IntOp $1 $0 & 0x10
  StrCmp $1 16 +2
    Goto un_bad
  System::Call 'kernel32::GetFileAttributesW(w "$versionsRoot")i.r0'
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
  ; All deletions are explicit package-owned paths. Other versions, user data,
  ; models, unknown files and the parent directory are never recursively removed.
  Delete "$SMPROGRAMS\${SHORTCUT}"
  IfFileExists "$SMPROGRAMS\${SHORTCUT}" un_failed
  Delete "$INSTDIR\StartMenu.pending.lnk"
  IfFileExists "$INSTDIR\StartMenu.pending.lnk" un_failed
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
  ClearErrors
  DeleteRegKey HKCU "${REGKEY}"
  IfErrors un_failed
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
