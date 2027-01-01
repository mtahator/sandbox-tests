# Runs inside Windows Sandbox when it opens. The step stands in `step.txt`, written by `open.ps1`. Everything that
# it says goes to C:\ql-results; then the sandbox closes itself and is gone. Windows PowerShell 5.1.
$ErrorActionPreference = 'Stop'
$programs, $results, $work = 'C:\ql-programs', 'C:\ql-results', 'C:\ql-work'
$env:QL_THROW_AWAY = 'windows-sandbox'
$env:PATH = "$programs\python;$env:PATH"

# First the catch. Where it is shut nothing is changed, and nothing is closed or switched off either.
. "$PSScriptRoot\..\catch.ps1"
$open = (Test-ThrowAway) -eq $true
if ((Test-VirtualMachine) -and (Test-Path $results)) {
    $CatchSaid | Set-Content "$results\catch.txt" -Encoding utf8
    if (-not $open) { 'shut' | Set-Content "$results\done.txt" }
}
# One block: pasted into a console, a `throw` would not stop the lines after it.
if ($open) {
    # Whatever hangs, the sandbox is gone after 45 minutes.
    Start-Process powershell.exe '-NoProfile -Command "Start-Sleep 2700; shutdown.exe /s /t 0"' -WindowStyle Hidden

    $code = 99
    try {
        $step = (Get-Content "$programs\step.txt").Trim()
        $env:GITHUB_SHA = (Get-Content "$programs\commit.txt").Trim()
        # An address that is not the loopback one, for the attack that needs it: there is no network here.
        New-NetIPAddress -InterfaceIndex 1 -IPAddress 10.77.0.1 -PrefixLength 32 -SkipAsSource $true -PolicyStore ActiveStore | Out-Null
        Copy-Item $programs $work -Recurse
        $env:PATH = "$work\python;$env:PATH"
        $env:QL_PLACE = "$work\ql-place.exe"
        $run = {
            'Windows: ' + (Get-CimInstance Win32_OperatingSystem | ForEach-Object { "$($_.Caption) $($_.Version) $($_.OSArchitecture)" })
            'Processor: ' + (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
            'Account: ' + (whoami) + ', administrator: ' + ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            Get-Service Spooler, LanmanServer, Schedule, Winmgmt, VaultSvc, seclogon, EventLog -ErrorAction SilentlyContinue | ForEach-Object { "Service $($_.Name): $($_.Status)" }
            'Free memory, MB: ' + [int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
            & $env:QL_PLACE check
            Set-Location "$work\attacks"
            switch ($step) {
                'harmless' {
                    python -B -m runner prepare $work\ql
                    python -B -m runner harmless $work\ql
                    $first = $LASTEXITCODE
                    '---- ordinary account'
                    & "$work\attacks\ordinary.ps1" -What harmless -Helper "$work\ql-place.exe"
                    $script:code = [Math]::Max($first, $LASTEXITCODE)
                }
                'administrator' {
                    & "$work\attacks\free_screen.ps1"
                    python -B -m runner prepare $work\ql
                    python -B -m runner all $work\ql
                    python -B -m runner judge $work\ql
                    $script:code = $LASTEXITCODE
                    Copy-Item $work\ql\answers, $work\ql\verdict.json $results -Recurse
                }
                'ordinary' {
                    & "$work\attacks\free_screen.ps1"
                    & "$work\attacks\ordinary.ps1" -Helper "$work\ql-place.exe"
                    $script:code = $LASTEXITCODE
                    Copy-Item C:\ql-ordinary\ql\answers, C:\ql-ordinary\ql\verdict.json $results -Recurse
                }
                default { throw "no such step: $step" }
            }
        }
        # What a program writes to its second stream is no error of ours.
        $ErrorActionPreference = 'Continue'
        & $run 2>&1 | ForEach-Object { "$_" } | Out-File "$results\said.txt" -Encoding utf8
    }
    catch { "broke: $_" | Out-File "$results\said.txt" -Append -Encoding utf8 }
    "$code" | Set-Content "$results\done.txt"
    Start-Sleep 3
    if (Test-VirtualMachine) { shutdown.exe /s /t 0 }
}
else { throw "refused: not a throw-away machine. $($CatchSaid -join '; ')" }
