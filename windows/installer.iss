[Setup]
AppId=org.arkret.inkson
AppName=Inkson
AppVersion={#AppVersion}
AppPublisher=Arkret
DefaultDirName={localappdata}\Programs\Inkson
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\inkson.exe
SetupIconFile=arkret.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "{#Stage}\inkson.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Stage}\assets\*"; DestDir: "{app}\assets"; Flags: ignoreversion recursesubdirs
Source: "{#Stage}\LICENSE"; DestDir: "{app}"
Source: "{#Stage}\NOTICE"; DestDir: "{app}"

[Icons]
Name: "{autoprograms}\Inkson"; Filename: "{app}\inkson.exe"; WorkingDir: "{app}"
