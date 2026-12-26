; RigLink Windows Installer (Inno Setup 6)
; Builds RigLink-<ver>-setup.exe with zero external runtime requirements.
; User configuration, TLS identity, pairing tokens, and job logs are NEVER
; removed during upgrades or uninstallation.

#ifndef AppVersion
  #define AppVersion "0.3.2"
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
; Disable Restart Manager popups because headless `riglink.exe mcp` child
; processes cannot answer WM_CLOSE. Instead, [Code] gracefully exits any open
; RigLink UI window and atomically renames any still-locked riglink.exe aside.
CloseApplications=no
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
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RigLink"; ValueData: """{app}\riglink.exe"" ui --tray --autostart-host"; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\riglink.exe"; Description: "{cm:LaunchProgram,RigLink}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\riglink.exe"; Flags: nowait postinstall skipifnotsilent

[Code]
procedure CloseRigLinkWindowGracefully();
var
  Wnd: HWND;
  Retries: Integer;
begin
  Wnd := FindWindowByWindowName('RigLink');
  if Wnd <> 0 then
  begin
    // Send WM_ENDSESSION (wParam=1) so RigLink removes its tray icon and exits cleanly.
    PostMessage(Wnd, $0016, 1, 0);
    for Retries := 1 to 15 do
    begin
      Sleep(100);
      if FindWindowByWindowName('RigLink') = 0 then
        Break;
    end;
  end;
end;

procedure StageExistingExeAside();
var
  ExePath, OldPath, Stamp: String;
begin
  ExePath := ExpandConstant('{app}\riglink.exe');
  if not FileExists(ExePath) then
    Exit;

  // Windows allows renaming a running .exe even while `riglink.exe mcp` is
  // actively serving an AI IDE, avoiding any file-in-use or Restart Manager error.
  OldPath := ExpandConstant('{app}\riglink.old.exe');
  if FileExists(OldPath) then
    DeleteFile(OldPath);
  if not RenameFile(ExePath, OldPath) then
  begin
    Stamp := GetDateTimeString('yyyymmddhhnnss', '', '');
    OldPath := ExpandConstant('{app}\riglink.old.') + Stamp + '.exe';
    RenameFile(ExePath, OldPath);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  MarkerPath: String;
begin
  if CurStep = ssInstall then
  begin
    CloseRigLinkWindowGracefully();
    StageExistingExeAside();
  end
  else if CurStep = ssPostInstall then
  begin
    // Marker file tells RigLink's built-in updater to fetch setup.exe upgrades
    // instead of portable.exe in-place swaps.
    MarkerPath := ExpandConstant('{app}\.riglink-installed');
    SaveStringToFile(MarkerPath, '{#AppVersion}' + #13#10, False);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    CloseRigLinkWindowGracefully();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    DeleteFile(ExpandConstant('{app}\.riglink-installed'));
    // Intentionally keep config.json, peer.json, peers.json, identity.pem,
    // devices.json, audit.jsonl, ui-prefs.json, and jobs/ untouched.
  end;
end;
