; HoloNet NSIS installer (Windows 8.1+; Win7 uses the portable zip with the
; Qt 5.15 build). Bundles holonetd/holonetctl + the Qt frontend.
!define APPNAME "HoloNet"
Name "${APPNAME}"
OutFile "HoloNet-Setup.exe"
InstallDir "$PROGRAMFILES64\HoloNet"
Page directory
Page instfiles
Section
  SetOutPath $INSTDIR\bin
  File /oname=holonetd.exe ..\..\engine\target\release\holonetd.exe
  File /oname=holonetctl.exe ..\..\engine\target\release\holonetctl.exe
  File ..\README.md
  File ..\LICENSE
  ; Qt frontend binaries are added by the CI staging step.
  WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd
Section "Uninstall"
  Delete "$INSTDIR\bin\*"
  RMDir "$INSTDIR\bin"
  RMDir "$INSTDIR"
SectionEnd
