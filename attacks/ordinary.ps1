# Runs the attacks, or only the harmless programs, as an ordinary account of this throw-away machine. Refuses
# everywhere else.
param([ValidateSet('attacks', 'harmless')][string]$What = 'attacks',
      [string]$Helper = (Join-Path $PSScriptRoot '..\target\release\ql-place.exe'))
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\catch.ps1"
# One block: pasted into a console, a `throw` would not stop the lines after it.
if (Test-ThrowAway) {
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
    Copy-Item $PSScriptRoot "$root\attacks" -Recurse
    Copy-Item $Helper $root
    # A Windows without Microsoft's library for C programs: then it lies beside the helper.
    Copy-Item (Join-Path (Split-Path $Helper) 'vcruntime140*.dll') $root
    icacls $root /grant "${name}:(OI)(CI)M" /Q | Out-Null

    $python = (Get-Command python).Source
    if ($What -eq 'harmless') { $work = "python -B -m runner harmless $root\ql" }
    else { $work = "python -B -m runner all $root\ql`r`npython -B -m runner judge $root\ql" }
    @"
@echo off
set GITHUB_ACTIONS=$env:GITHUB_ACTIONS
set RUNNER_ENVIRONMENT=$env:RUNNER_ENVIRONMENT
set QL_THROW_AWAY=$env:QL_THROW_AWAY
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
python -I -B guard.py
python -B -m runner prepare $root\ql
if errorlevel 1 goto end
$work
:end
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
}
else { throw "refused: not a throw-away machine. $($CatchSaid -join '; ')" }
