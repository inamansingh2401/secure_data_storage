; Prototype installer. Code signing and background service are release gates.
#define AppName "Secure Pendrive Prototype"
#define AppVersion "0.1.0"
#define SourceDir "..\dist\SecurePendrivePrototype"

[Setup]
AppId={{6BCE6DF2-43A5-4C8D-A2E7-7BC759B5CA96}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\SecurePendrivePrototype
DefaultGroupName={#AppName}
OutputDir=..\dist
OutputBaseFilename=SecurePendrivePrototype-Setup
Compression=lzma
SolidCompression=yes
PrivilegesRequired=lowest
UninstallDisplayIcon={app}\SecurePendrivePrototype.exe

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\SecurePendrivePrototype.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\SecurePendrivePrototype.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"
