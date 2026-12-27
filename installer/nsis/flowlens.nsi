; FlowLens NSIS installer (M8 W4 item 2, channel 1/2).
;
; Built by scripts/m8-build-installers.ps1:
;   makensis -DVERSION=x.y.z -DSTAGEDIR=<dir> -DOUTFILE=<exe> flowlens.nsi
;
; Contract (kept identical with installer/wix/flowlens.wxs so both
; channels install the same machine state):
;   * files            -> $INSTDIR (default $PROGRAMFILES64\FlowLens)
;   * service          -> flowlens-svc.exe install --engine auto
;                         (FlowLensSvc + failure-recovery policy; the
;                         kernel-driver half registers flowlens-wfp when
;                         flowlens-wfp.sys is staged)
;   * WebView2 runtime -> detected, non-fatal warning (the UI host is
;                         Tauri/WebView2; service/CLI work without it)
;   * uninstall        -> flowlens-svc.exe uninstall (service + driver),
;                         then the files and keys
; Silent install/uninstall (`/S`) is what CI's E2E drives.

!include "MUI2.nsh"
!include "LogicLib.nsh"

Name "FlowLens"
OutFile "${OUTFILE}"
!ifdef ARCH_X86
;32-bit product on64-bit Windows: $PROGRAMFILES resolves to the (x86)
; folder (plan §14.4/R5 redirection), which is where the x86 channel's
; payload list and E2E assertions expect it.
InstallDir "$PROGRAMFILES\FlowLens"
!else
InstallDir "$PROGRAMFILES64\FlowLens"
!endif
InstallDirRegKey HKLM "Software\FlowLens" "InstallDir"
RequestExecutionLevel admin
Unicode true

; VI*Version blocks need a four-part number; the build script passes one.
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=0 "ProductName" "FlowLens"
VIAddVersionKey /LANG=0 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "CompanyName" "FlowLens"
VIAddVersionKey /LANG=0 "FileDescription" "FlowLens capture installer"

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; The payload the build script staged (static list: a missing file is a
; build bug, not a runtime condition).
!macro InstallPayload
  SetOutPath "$INSTDIR"
  File "${STAGEDIR}\flowlens-svc.exe"
  File "${STAGEDIR}\flowlens-cli.exe"
  File "${STAGEDIR}\flowlens-mcp-bridge.exe"
  File "${STAGEDIR}\flowlens-ui.exe"
!ifdef ARCH_X64
  File "${STAGEDIR}\flowlens-wfp.sys"
!endif
!ifdef ARCH_ARM64
  ; arm64: own driver only - WinDivert ships no ARM64 driver (the
  ; `auto` selector has nothing to fall back to there by design).
!else
  ; x64/x86: the WinDivert fallback payload (per-arch binaries staged).
  File "${STAGEDIR}\WinDivert.dll"
!ifdef ARCH_X64
  File "${STAGEDIR}\WinDivert64.sys"
!else
  File "${STAGEDIR}\WinDivert32.sys"
!endif
  File "${STAGEDIR}\WinDivert-LICENSE.txt"
!endif
!macroend

; Best-effort WebView2 detection (both registry views; Server images and
; stripped-down hosts may lack the runtime - the service and CLI do not
; need it, so this warns instead of aborting). Silent installs skip the
; dialog entirely (native IfSilent - no LogicLib condition needed).
Function DetectWebView2
  IfSilent webview2_silent
  ReadRegStr $R0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${If} $R0 == ""
    ReadRegStr $R0 HKLM "SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${EndIf}
  ${If} $R0 == ""
    DetailPrint "WebView2 runtime: NOT FOUND (flowlens-ui will not start; service/CLI unaffected)"
    MessageBox MB_ICONEXCLAMATION|MB_OK \
      "Microsoft Edge WebView2 Runtime was not found.$\r$\n$\r$\nflowlens-ui needs it; the FlowLens service and CLI work without it.$\r$\nInstall the Evergreen WebView2 Runtime from Microsoft if you want the desktop UI." \
      /SD IDOK
  ${Else}
    DetailPrint "WebView2 runtime: $R0"
  ${EndIf}
  Return
webview2_silent:
  DetailPrint "WebView2 check skipped (silent)"
FunctionEnd

Section "FlowLens (required)" SEC_MAIN
  ; 64-bit product: pin the registry view so Software\FlowLens and the
  ; WebView2 keys are read/written in the native view (a32-bit installer
  ; would otherwise land them under WOW6432Node).
  SetRegView 64
  Call DetectWebView2
  !insertmacro InstallPayload

  ; Service registration goes through the same tested Rust path the CLI
  ; uses (flowlens-svc install: FlowLensSvc + failure policy, idempotent
  ; on repair/upgrade). No kernel-driver half: since the WFP backend
  ; removal (2026-12-25) capture runs on the bundled WinDivert payload.
  ExecWait '"$INSTDIR\flowlens-svc.exe" install --engine auto' $0
  ${If} $0 <> 0
    DetailPrint "flowlens-svc install failed (exit $0) - rolling files back"
    MessageBox MB_ICONEXCLAMATION|MB_OK \
      "Service registration failed (exit $0). The installer will roll back." /SD IDOK
    ExecWait '"$INSTDIR\flowlens-svc.exe" uninstall' $1 ; best-effort
    ; Manual rollback: NSIS has no transaction, so undo the extraction
    ; ourselves (the failure path must not leave a half-installed tree).
    Delete "$INSTDIR\flowlens-svc.exe"
    Delete "$INSTDIR\flowlens-cli.exe"
    Delete "$INSTDIR\flowlens-mcp-bridge.exe"
    Delete "$INSTDIR\flowlens-ui.exe"
!ifdef ARCH_X64
    Delete "$INSTDIR\flowlens-wfp.sys"
!endif
!ifndef ARCH_ARM64
    Delete "$INSTDIR\WinDivert.dll"
!ifdef ARCH_X64
    Delete "$INSTDIR\WinDivert64.sys"
!else
    Delete "$INSTDIR\WinDivert32.sys"
!endif
    Delete "$INSTDIR\WinDivert-LICENSE.txt"
!endif
    RMDir "$INSTDIR"
    SetErrorLevel $0
    Abort
  ${EndIf}
  DetailPrint "service registered: FlowLensSvc (engine=auto, WinDivert preferred)"

  WriteRegStr HKLM "Software\FlowLens" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\FlowLens" "Version" "${VERSION}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\FlowLens"
  CreateShortCut "$SMPROGRAMS\FlowLens\FlowLens.lnk" "$INSTDIR\flowlens-ui.exe"
  CreateShortCut "$SMPROGRAMS\FlowLens\Uninstall FlowLens.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  ; Same view as install: the key must be deleted where it was written.
  SetRegView 64
  ; Service + driver first: the exe must stay until SCM lets go of it.
  ExecWait '"$INSTDIR\flowlens-svc.exe" uninstall' $0
  DetailPrint "flowlens-svc uninstall exit $0"

  Delete "$INSTDIR\flowlens-svc.exe"
  Delete "$INSTDIR\flowlens-cli.exe"
  Delete "$INSTDIR\flowlens-mcp-bridge.exe"
  Delete "$INSTDIR\flowlens-ui.exe"
!ifdef ARCH_X64
  Delete "$INSTDIR\flowlens-wfp.sys"
!endif
!ifndef ARCH_ARM64
  Delete "$INSTDIR\WinDivert.dll"
!ifdef ARCH_X64
  Delete "$INSTDIR\WinDivert64.sys"
!else
  Delete "$INSTDIR\WinDivert32.sys"
!endif
  Delete "$INSTDIR\WinDivert-LICENSE.txt"
!endif
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\FlowLens\FlowLens.lnk"
  Delete "$SMPROGRAMS\FlowLens\Uninstall FlowLens.lnk"
  RMDir "$SMPROGRAMS\FlowLens"

  DeleteRegKey HKLM "Software\FlowLens"
SectionEnd
