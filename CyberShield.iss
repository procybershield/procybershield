#define MyAppName "CyberShield"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "CyberShield"
#define MyAppExeName "CyberShield.exe"

[Setup]
AppId={{7E4B2F9A-6C3D-4B8E-9A1F-5D2E8C4B0A11}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=installer_out
OutputBaseFilename=CyberShield_Setup_x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
CloseApplications=yes
#ifdef UseIcon
SetupIconFile=assets\icon.ico
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "dist\CyberShield\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "extension\*"; DestDir: "{app}\extension"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "scripts\*"; DestDir: "{app}\scripts"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "native_host_manifest.json"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\com.cybershield.host"; ValueType: string; ValueName: ""; ValueData: "{app}\com.cybershield.host.json"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Google\Chrome\NativeMessagingHosts\com.cybershield.host"; ValueType: string; ValueName: ""; ValueData: "{app}\com.cybershield.host.json"; Flags: uninsdeletekey

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: files; Name: "{app}\com.cybershield.host.json"
Type: filesandordirs; Name: "{app}\logs"
Type: filesandordirs; Name: "{app}\extension"
Type: filesandordirs; Name: "{app}\scripts"
Type: dirifempty; Name: "{app}"

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  ExePath: string;
  ManifestSrc: string;
  ManifestDst: string;
  Content: AnsiString;
  TextContent: string;
begin
  if CurStep = ssPostInstall then
  begin
    ExePath := ExpandConstant('{app}\CyberShieldHost.exe');
    StringChangeEx(ExePath, '\', '\\', True);
    ManifestSrc := ExpandConstant('{app}\native_host_manifest.json');
    ManifestDst := ExpandConstant('{app}\com.cybershield.host.json');
    if FileExists(ManifestSrc) and LoadStringFromFile(ManifestSrc, Content) then
    begin
      TextContent := String(Content);
      StringChangeEx(TextContent, '__EXE_PATH__', ExePath, True);
      SaveStringToFile(ManifestDst, AnsiString(TextContent), False);
    end;
  end;
end;
