# The first questions of a new Windows come back over every window, and here nobody answers them. They belong to
# the shell, so on this throw-away machine it is ended for good. Refuses everywhere else.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\catch.ps1"
# One block: pasted into a console, a `throw` would not stop the lines after it.
if (Test-ThrowAway) {
    Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoRestartShell 0 -Type DWord
    $shell = 'explorer', 'WWAHost', 'PickerHost', 'StartMenuExperienceHost', 'ShellExperienceHost', 'SearchHost'
    foreach ($round in 1..5) {
        Get-Process $shell -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep 2
    }
    'Still there: ' + ((Get-Process $shell -ErrorAction SilentlyContinue).Name -join ', ')
    exit 0
}
else { throw "refused: not a throw-away machine. $($CatchSaid -join '; ')" }
