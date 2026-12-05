; MailForge installer (Inno Setup 6).

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
; package.ps1 passes these, so a build outside .\target (CARGO_TARGET_DIR) works too.
#ifndef AppExe
  #define AppExe "..\target\release\MailForge.exe"
#endif
#ifndef AppIcon
  #define AppIcon "..\dist\mailforge.ico"
#endif

[Setup]
AppId={{F18F0320-CE43-4ADD-A7B9-81C3982BFDE4}
AppName=MailForge
AppVersion={#AppVersion}
AppVerName=MailForge {#AppVersion}
AppPublisher=Zheer Khalid
AppPublisherURL=https://zheer.dev
AppSupportURL=https://github.com/zheerkhalid/mailforge
AppUpdatesURL=https://github.com/zheerkhalid/mailforge/releases
DefaultDirName={autopf}\MailForge
DefaultGroupName=MailForge
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=MailForge-Setup
SetupIconFile={#AppIcon}
UninstallDisplayIcon={app}\MailForge.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
LicenseFile=..\LICENSE
VersionInfoVersion={#AppVersion}
VersionInfoCompany=Zheer Khalid (zheer.dev)
VersionInfoDescription=MailForge Setup

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\MailForge"; Filename: "{app}\MailForge.exe"; AppUserModelID: "ZheerKhalid.MailForge"
Name: "{group}\Uninstall MailForge"; Filename: "{uninstallexe}"
Name: "{autodesktop}\MailForge"; Filename: "{app}\MailForge.exe"; Tasks: desktopicon; AppUserModelID: "ZheerKhalid.MailForge"

[Run]
Filename: "{app}\MailForge.exe"; Description: "{cm:LaunchProgram,MailForge}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "{cmd}"; Parameters: "/C taskkill /IM MailForge.exe /F"; Flags: runhidden; RunOnceId: "KillMailForge"

[Registry]
; Entries the program may add for the current user (start with Windows, the
; optional email-link handler, the notification name) are removed on uninstall.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "MailForge"; Flags: dontcreatekey uninsdeletevalue
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: none; ValueName: "MailForge"; Flags: dontcreatekey uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\MailForge.mailto"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Clients\Mail\MailForge"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\ZheerKhalid.MailForge"; Flags: dontcreatekey uninsdeletekey

; Mail, settings and keys in %LOCALAPPDATA%\MailForge are kept on uninstall:
; imported local folders may be the only copy. Delete that folder by hand to remove them.
