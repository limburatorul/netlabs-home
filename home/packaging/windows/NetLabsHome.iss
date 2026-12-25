; Net Labs Home for Windows: the same server as on Linux, run at every start of Windows as SYSTEM by a scheduled task
; (no Windows service: that would need another package), with a firewall rule that lets the home network ask it.
; Built by home\packaging\build.ps1, which passes AppVersion, PublishDir and OutputDir.

#define AppName "Net Labs Home"
#define AppExe "netlabs-home.exe"
#define TaskName "Net Labs Home"
; The task, made with PowerShell's ScheduledTasks (schtasks alone can't lift the 3-day limit on a task's running):
; at the start of Windows, as SYSTEM, never stopped for running long, started again a minute after a failure.
#define TaskScript "$a = New-ScheduledTaskAction -Execute '{app}\" + AppExe + "' -WorkingDirectory '{app}'; " + \
  "$t = New-ScheduledTaskTrigger -AtStartup; " + \
  "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; " + \
  "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; " + \
  "Register-ScheduledTask -TaskName '" + TaskName + "' -Action $a -Trigger $t -Settings $s -Principal $p -Force"
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
; Never change AppId: it is what ties an update to the installation it replaces.
AppId={{6F1B3C1E-8B5D-4A55-9E0C-2C7D9B4C61A7}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Protagonist Labs
AppPublisherURL=https://protagonistlabs.app/netlabs-home/
AppCopyright=Copyright (c) 2026 Protagonist Labs. GPL-3.0.
VersionInfoVersion={#AppVersion}
PrivilegesRequired=admin
DefaultDirName={autopf}\ProtagonistLabs\{#AppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; .NET 10 runs on Windows 10 and later
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename=netlabs-home-{#AppVersion}-windows-x64-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
; the build passes the "certum" sign tool when the certificate is there; Inno signs the installer and the uninstaller
#ifdef Signed
SignTool=certum
SignedUninstaller=yes
#endif
CloseApplications=no

[Languages]
; English only, like Net Labs Home's page for now.
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
Open=Open Net Labs Home's page
Kept=Net Labs Home's settings and numbers are kept in %1 for a later install.

[Files]
Source: "{#PublishDir}\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""{#TaskScript}"""; Flags: runhidden
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#AppName}"""; Flags: runhidden
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""{#AppName}"" dir=in action=allow program=""{app}\{#AppExe}"" profile=private,domain enable=yes"; Flags: runhidden
Filename: "{sys}\schtasks.exe"; Parameters: "/Run /TN ""{#TaskName}"""; Flags: runhidden
Filename: "http://localhost:3000/"; Description: "{cm:Open}"; Flags: shellexec postinstall nowait skipifsilent

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/End /TN ""{#TaskName}"""; RunOnceId: "EndTask"; Flags: runhidden
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""{#TaskName}"" /F"; RunOnceId: "DeleteTask"; Flags: runhidden
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#AppName}"""; RunOnceId: "DeleteRule"; Flags: runhidden

[Code]
// An update: the running server is stopped before its file is replaced (the task starts it again in [Run]).
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "{#TaskName}"', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(1500);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and not UninstallSilent then
    MsgBox(FmtMessage(CustomMessage('Kept'), [ExpandConstant('{commonappdata}\Net Labs Home')]), mbInformation, MB_OK);
end;
