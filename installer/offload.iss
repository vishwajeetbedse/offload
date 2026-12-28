#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif
#ifndef MyAppVersionInfo
  #define MyAppVersionInfo "0.1.0.0"
#endif
#define MyAppName "Offload"
#define MyAppPublisher "Vishwajeet Bedse"
#define MyAppURL "https://github.com/vishwajeetbedse/offload"
#define MyAppExeName "offload-gui.exe"

[Setup]
AppId={{8E74A2C1-4B9D-4F31-9C22-6D5A1F8E3B40}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\Offload
DefaultGroupName=Offload
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=Offload-Setup-{#MyAppVersion}-x64
Compression=lzma2/normal
SolidCompression=no
WizardStyle=modern
WizardImageFile=wizard-banner.bmp
WizardSmallImageFile=wizard-small.bmp
SetupIconFile=offload.ico
UninstallDisplayIcon={app}\offload.ico
LicenseFile=..\LICENSE
InfoBeforeFile=INFO_BEFORE.txt
VersionInfoVersion={#MyAppVersionInfo}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Offload Windows Storage Utility
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add Offload CLI directory to user PATH"; GroupDescription: "Command-line integration:"; Flags: unchecked

[Files]
Source: "..\target\release\offload.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\offload-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "offload.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Offload"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\offload.ico"
Name: "{group}\Uninstall Offload"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Offload"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\offload.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvironmentKey = 'Environment';

function TrimTrailingSlash(S: string): string;
begin
  Result := S;
  while (Length(Result) > 3) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

function NormalizePathList(Paths: string): string;
var
  Cleaned, Item, TrimItem: string;
  Sep: Integer;
begin
  Cleaned := '';
  while Paths <> '' do
  begin
    Sep := Pos(';', Paths);
    if Sep = 0 then
    begin
      Item := Paths;
      Paths := '';
    end
    else
    begin
      Item := Copy(Paths, 1, Sep - 1);
      Delete(Paths, 1, Sep);
    end;
    TrimItem := Trim(Item);
    if TrimItem <> '' then
    begin
      if Cleaned <> '' then
        Cleaned := Cleaned + ';';
      Cleaned := Cleaned + TrimItem;
    end;
  end;
  Result := Cleaned;
end;

function ExpandKnownUserVars(S: string): string;
begin
  Result := S;
  StringChangeEx(Result, '%LOCALAPPDATA%', ExpandConstant('{localappdata}'), True);
  StringChangeEx(Result, '%USERPROFILE%', ExpandConstant('{userprofile}'), True);
end;

function PathMatchesDir(Entry, NormDir: string): Boolean;
begin
  Result := UpperCase(TrimTrailingSlash(ExpandKnownUserVars(Trim(Entry)))) = NormDir;
end;

procedure AddToUserPath(Dir: string);
var
  Paths, NormDir, Remaining, Item: string;
  Sep: Integer;
begin
  NormDir := UpperCase(TrimTrailingSlash(Dir));
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Paths) then
    Paths := '';
  Remaining := Paths;
  while Remaining <> '' do
  begin
    Sep := Pos(';', Remaining);
    if Sep = 0 then
    begin
      Item := Remaining;
      Remaining := '';
    end
    else
    begin
      Item := Copy(Remaining, 1, Sep - 1);
      Delete(Remaining, 1, Sep);
    end;
    if PathMatchesDir(Item, NormDir) then
      Exit;
  end;
  Paths := NormalizePathList(Paths);
  if Paths <> '' then
    Paths := Paths + ';';
  Paths := Paths + TrimTrailingSlash(Dir);
  RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Paths);
end;

procedure RemoveFromUserPath(Dir: string);
var
  Paths, NormDir, Remaining, Item, Updated: string;
  Sep: Integer;
  Changed: Boolean;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Paths) then
    Exit;
  NormDir := UpperCase(TrimTrailingSlash(Dir));
  Remaining := Paths;
  Updated := '';
  Changed := False;
  while Remaining <> '' do
  begin
    Sep := Pos(';', Remaining);
    if Sep = 0 then
    begin
      Item := Remaining;
      Remaining := '';
    end
    else
    begin
      Item := Copy(Remaining, 1, Sep - 1);
      Delete(Remaining, 1, Sep);
    end;
    if PathMatchesDir(Item, NormDir) then
      Changed := True
    else if Trim(Item) <> '' then
    begin
      if Updated <> '' then
        Updated := Updated + ';';
      Updated := Updated + Trim(Item);
    end;
  end;
  if Changed then
    RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Updated);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddToUserPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  StateDir, AppDir: string;
begin
  if CurUninstallStep = usUninstall then
    RemoveFromUserPath(ExpandConstant('{app}'));
  if CurUninstallStep = usPostUninstall then
  begin
    AppDir := ExpandConstant('{app}');
    if DirExists(AppDir) then
      RemoveDir(AppDir);
    StateDir := ExpandConstant('{localappdata}\Offload');
    if DirExists(StateDir) and (not UninstallSilent) then
    begin
      if MsgBox('Remove Offload application state and logs in ' + StateDir + '?'#13#10 +
                'Your personal files and moved data will NOT be deleted.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(StateDir, True, True, True);
    end;
  end;
end;
