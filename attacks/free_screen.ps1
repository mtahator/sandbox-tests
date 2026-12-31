# The first questions of a new Windows come back over every window, and here nobody answers them. They belong to
# the shell, so on this throw-away machine it is ended for good. Refuses everywhere else.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'refused: not a throw-away machine' }

Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoRestartShell 0 -Type DWord
$shell = 'explorer', 'WWAHost', 'PickerHost', 'StartMenuExperienceHost', 'ShellExperienceHost', 'SearchHost'
foreach ($round in 1..5) {
    Get-Process $shell -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep 2
}
'Still there: ' + ((Get-Process $shell -ErrorAction SilentlyContinue).Name -join ', ')
exit 0
