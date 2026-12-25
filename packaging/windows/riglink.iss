; RigLink Windows Installer (Inno Setup 6)
; Builds RigLink-<ver>-setup.exe with zero external runtime requirements.
; User configuration, TLS identity, pairing tokens, and job logs are NEVER
; removed during upgrades or uninstallation.

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef PortableExe
  #define PortableExe "..\..\dist\RigLink-" + AppVersion + "-portable.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
AppId={{B4E73E8F-7A1C-4B94-9E2E-8C24E7F19A51}}
AppName=RigLink
AppVersion={#AppVersion}
AppVerName=RigLink {#AppVersion}
AppPublisher=RigLink Contributors
AppPublisherURL=https://github.com/firstfaca/RigLink
AppSupportURL=https://github.com/firstfaca/RigLink/issues
AppUpdatesURL=https://github.com/firstfaca/RigLink/releases
DefaultDirName={autopf}\RigLink
DefaultGroupName=RigLink
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=RigLink-{#AppVersion}-setup
SetupIconFile=riglink.ico
UninstallDisplayIcon={app}\riglink.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=yes
RestartApplications=yes
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "startup"; Description: "Launch RigLink automatically when Windows starts"; GroupDescription: "Additional options:"; Flags: unchecked

[Files]
Source: "{#PortableExe}"; DestDir: "{app}"; DestName: "riglink.exe"; Flags: ignoreversion
Source: "riglink.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\RigLink"; Filename: "{app}\riglink.exe"; IconFilename: "{app}\riglink.ico"
Name: "{group}\Uninstall RigLink"; Filename: "{uninstallexe}"
Name: "{autodesktop}\RigLink"; Filename: "{app}\riglink.exe"; IconFilename: "{app}\riglink.ico"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RigLink"; ValueData: """{app}\riglink.exe"""; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\riglink.exe"; Description: "{cm:LaunchProgram,RigLink}"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  MarkerPath: String;
begin
  if CurStep = ssPostInstall then
  begin
    // Marker file tells RigLink's built-in updater to fetch setup.exe upgrades
    // instead of portable.exe in-place swaps.
    MarkerPath := ExpandConstant('{app}\.riglink-installed');
    SaveStringToFile(MarkerPath, '{#AppVersion}' + #13#10, False);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DeleteFile(ExpandConstant('{app}\.riglink-installed'));
    // Intentionally keep config.json, peer.json, identity.pem, devices.json,
    // ui-prefs.json, and jobs/ untouched so user credentials and data are safe.
  end;
end;
