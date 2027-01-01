[Setup]
AppId=org.arkret.inkson
AppName=Inkson
AppVersion={#AppVersion}
AppPublisher=Arkret
DefaultDirName={autopf}\Inkson
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\inkson.exe
SetupIconFile=arkret.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
RestartApplications=no
Uninstallable=not IsPortable
CreateUninstallRegKey=not IsPortable

[Files]
Source: "{#Stage}\inkson.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Stage}\assets\*"; DestDir: "{app}\assets"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Stage}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Stage}\NOTICE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Inkson"; Filename: "{app}\inkson.exe"; WorkingDir: "{app}"; Check: not IsPortable

[Code]
function IsPortable: Boolean;
begin
  Result := ExpandConstant('{param:INKSONPORTABLE|0}') = '1';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExpectedDir: String;
begin
  Result := '';
  ExpectedDir := ExpandConstant('{param:INKSONUPDATE|}');
  if ExpectedDir = '' then exit;
  if (CompareText(RemoveBackslashUnlessRoot(ExpectedDir), RemoveBackslashUnlessRoot(ExpandConstant('{app}'))) <> 0)
     or not FileExists(AddBackslash(ExpectedDir) + 'inkson.exe') then
    Result := 'Inkson update destination does not match the running installation.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    if CompareText(GetSHA256OfFile(ExpandConstant('{app}\inkson.exe')), '{#AppHash}') <> 0 then
      RaiseException('Installed Inkson executable failed SHA-256 verification.');
end;
