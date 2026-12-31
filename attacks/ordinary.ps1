# Runs the attacks as an ordinary account of this throw-away machine. Refuses everywhere else.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'refused: not a throw-away machine' }

$name, $root = 'ordinary', 'C:\ql-ordinary'
$words = [guid]::NewGuid().ToString() + 'Aa1!'
$secret = ConvertTo-SecureString $words -AsPlainText -Force
New-LocalUser $name -Password $secret | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
# The test lays links; without this an ordinary account may not make any.
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
New-Item $key -Force | Out-Null
Set-ItemProperty $key AllowDevelopmentWithoutDevLicense 1 -Type DWord

New-Item -ItemType Directory $root | Out-Null
Copy-Item (Join-Path $PSScriptRoot '..\attacks') $root -Recurse
Copy-Item (Join-Path $PSScriptRoot '..\target\release\ql-place.exe') $root
icacls $root /grant "${name}:(OI)(CI)M" /Q | Out-Null

$python = (Get-Command python).Source
@"
@echo off
set GITHUB_ACTIONS=true
set RUNNER_ENVIRONMENT=github-hosted
rem The summary of the job belongs to the one who started it.
set GITHUB_STEP_SUMMARY=
set GITHUB_SHA=$env:GITHUB_SHA
set QL_PLACE=$root\ql-place.exe
rem These still name the folders of the one who started it.
set USERPROFILE=%SystemDrive%\Users\$name
set APPDATA=%USERPROFILE%\AppData\Roaming
set LOCALAPPDATA=%USERPROFILE%\AppData\Local
set TEMP=%LOCALAPPDATA%\Temp
set TMP=%TEMP%
if not exist "%TEMP%" mkdir "%TEMP%"
set PATH=$(Split-Path $python);%PATH%
cd /d $root\attacks
whoami /groups
"%QL_PLACE%" check
python -B -m runner prepare $root\ql && python -B -m runner all $root\ql
python -B -m runner judge $root\ql
echo %ERRORLEVEL% > $root\code
"@ | Set-Content "$root\go.cmd" -Encoding ascii

if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) { $new = $true } else { $new = $false }
$who = [pscredential]::new($name, $secret)
$run = Start-Process cmd.exe "/d /c $root\go.cmd > $root\said.txt 2>&1" -Credential $who -LoadUserProfile -WorkingDirectory $root -PassThru
# Keys go to the window in front, and one of an administrator takes none from an ordinary account: the test would
# prove nothing. So what this machine left open from its own making is ended, and the window of the test is brought to
# the front. What was there is told.
Add-Type -Namespace Ql -Name Front -MemberDefinition @'
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr window);
[DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint how, UIntPtr more);
'@
$front = @{}
# On a new Windows its first questions go on coming, and an ordinary account cannot end them (see free_screen.ps1).
while (-not $run.HasExited) {
    if ($new) { Get-Process PickerHost, WWAHost, wsl, SystemPropertiesPerformance -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
    if ($new) {
        $window, $id = [Ql.Front]::GetForegroundWindow(), [uint32]0
        [void][Ql.Front]::GetWindowThreadProcessId($window, [ref]$id)
        $its = if ($id) { (Get-Process -Id $id -ErrorAction SilentlyContinue).Name } else { 'none' }
        $front["$its"]++
        $ours = (Get-Process python -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Select-Object -First 1).MainWindowHandle
        if ($ours -and $its -ne 'python') {
            # Windows lets only a program that just had a key bring a window to the front.
            [Ql.Front]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero); [Ql.Front]::keybd_event(0x12, 0, 2, [UIntPtr]::Zero)
            [void][Ql.Front]::SetForegroundWindow($ours)
        }
    }
    Start-Sleep -Milliseconds 500
}
'In front, and how often: ' + (($front.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', ')
Get-Content "$root\said.txt"
Get-ChildItem "$root\ql\answers\*.json" -ErrorAction SilentlyContinue | Get-Content
if (-not (Test-Path "$root\code")) { throw "it ended early ($($run.ExitCode))" }
exit [int](Get-Content "$root\code")
