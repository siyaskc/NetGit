; NetGit Windows installer (Inno Setup 6.3 or newer)
; Build with:  python build.py --installer

#ifndef AppVersion
  #define AppVersion "5.2.7"
#endif
#define AppName "NetGit"
#define AppExe "netgit.exe"
#define AppPublisher "Siyas (siyaskc)"
#define AppURL "https://github.com/siyaskc/NetGit"

[Setup]
; AppId identifies the product across upgrades. Never change it.
AppId={{7E3B1C52-94A6-4F0D-8B2E-5D1A9C6F4E27}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableWelcomePage=no
; Shows the agreement with "I accept the agreement"; Next stays disabled until accepted
LicenseFile=LICENSE_AND_PRIVACY.txt
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=Output
OutputBaseFilename=NetGit-Setup-v{#AppVersion}
SetupIconFile=assets\netgit.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Upgrades: Setup sees the running app through this mutex (created by core/instance.py), offers to close it and
; waits, so netgit.exe is never locked when files are replaced ("DeleteFile failed; code 5").
AppMutex=NetGitRunning
CloseApplications=yes
CloseApplicationsFilter={#AppExe}
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
WizardLicense=License Agreement and Privacy Policy
LicenseLabel=Please read the License Agreement and Privacy Policy before continuing.
LicenseLabel3=Please read the following License Agreement and Privacy Policy. You must accept both before continuing with the installation.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
; the one-folder build that Setup copies to Program Files
Source: "dist\netgit\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "LICENSE_AND_PRIVACY.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "THIRD_PARTY_NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "Network Diagnostic & AI Troubleshooting Advisor"
Name: "{group}\License and Privacy Policy"; Filename: "{app}\LICENSE_AND_PRIVACY.txt"
Name: "{group}\Third-party notices"; Filename: "{app}\THIRD_PARTY_NOTICES.txt"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
; runasoriginaluser launches NetGit as the signed-in standard user (asInvoker) instead of keeping Setup's admin token
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser
