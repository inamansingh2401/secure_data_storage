; Development installer. Signing and admin-bypass-resistant uninstall remain release gates.
#define AppName "Safe Vault Prototype"
#define AppVersion "0.1.3"
#define SourceDir "..\dist\SecurePendrivePrototype"
#define ServiceDir "..\dist\SecurePendrivePrototypeService"

[Setup]
AppId={{6BCE6DF2-43A5-4C8D-A2E7-7BC759B5CA96}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Safe Vault
DefaultDirName={commonpf64}\SecurePendrivePrototype
DefaultGroupName={#AppName}
OutputDir=..\dist
OutputBaseFilename=SecurePendrivePrototype-Setup
Compression=lzma
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableDirPage=yes
UsePreviousAppDir=no
UninstallDisplayIcon={app}\SecurePendrivePrototype.exe
SetupIconFile=..\assets\safe_vault.ico

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#ServiceDir}\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "service_lifecycle.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\SecurePendrivePrototype.exe"; IconFilename: "{app}\SecurePendrivePrototype.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\SecurePendrivePrototype.exe"; IconFilename: "{app}\SecurePendrivePrototype.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"

[Run]
Filename: "{app}\SecurePendrivePrototype.exe"; Description: "Launch Safe Vault"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
function InitializeSetup: Boolean;
var
  ResultCode: Integer;
begin
  Result := False;
  if not Exec(ExpandConstant('{sys}\sc.exe'), 'query SecurePendrivePrototypeSvc',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    RaiseException('Could not check for an existing Safe Vault service.');
  if ResultCode = 0 then
    RaiseException('Remove the previous Safe Vault prototype installation before installing this build.');
  if ResultCode <> 1060 then
    RaiseException('Could not determine whether a Safe Vault service already exists.');
  Result := True;
end;

procedure RunServiceAction(Action: String);
var
  ResultCode: Integer;
  Parameters: String;
begin
  Parameters := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
    ExpandConstant('{app}\service_lifecycle.ps1') + '" -Action ' + Action;
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Parameters, ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated,
    ResultCode) then
    RaiseException('Could not run the Safe Vault service ' + Action +
      ' step: ' + SysErrorMessage(ResultCode));
  if ResultCode <> 0 then
    RaiseException('Safe Vault service ' + Action +
      ' failed. The application files were left in place.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    RunServiceAction('Install');
end;

function InitializeUninstall: Boolean;
var
  ResultCode: Integer;
  Parameters: String;
begin
  Result := False;
  Parameters := '--authorize-uninstall';
  if UninstallSilent then
    Parameters := Parameters + ' --noninteractive';
  if not Exec(ExpandConstant('{app}\SecurePendrivePrototype.exe'), Parameters,
    ExpandConstant('{app}'), SW_SHOWNORMAL, ewWaitUntilTerminated,
    ResultCode) then
    RaiseException('Could not launch the Safe Vault uninstall authorization.');
  Result := ResultCode = 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RunServiceAction('Remove');
end;
