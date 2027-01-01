# Opens Windows Sandbox for one step. Runs on the computer itself and starts no program of the tests there: it copies
# files, lets the helper check itself (it holds one empty program for a moment, as the app does), writes the settings
# and opens the window. It switches nothing on and ends nothing.
#
#   open.ps1 -Step harmless -Helper <ql-place.exe, built with `trial`> -Commit <commit> -Base <empty or own folder>
param(
    [Parameter(Mandatory)][ValidateSet('harmless', 'administrator', 'ordinary')][string]$Step,
    [Parameter(Mandatory)][string]$Helper,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Commit,
    [Parameter(Mandatory)][string]$Base,
    [string]$Python = (python -I -c 'import sys; print(sys.base_prefix)'),
    [int]$FreeMB = 5000,
    [switch]$PrepareOnly
)
$ErrorActionPreference = 'Stop'
$programs = Join-Path $Base 'programs'
$results = Join-Path $Base ("results-$Step-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
if ((Test-Path $Base) -and (Get-ChildItem $Base -Force) -and -not (Test-Path (Join-Path $Base 'made-by-open'))) { throw "not ours: $Base" }

$told = & $Helper check | ConvertFrom-Json
if (-not $told.trial) { throw 'this ql-place was not built for trials' }

New-Item -ItemType Directory -Force $Base, $programs, $results | Out-Null
'' | Set-Content (Join-Path $Base 'made-by-open')
robocopy (Split-Path $PSScriptRoot) "$programs\attacks" /MIR /XD __pycache__ /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw 'the suite was not copied' }
# Python as it comes; nothing that was added to it later.
robocopy $Python "$programs\python" /MIR /XD __pycache__ site-packages Doc test tcl Scripts share etc include libs /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw 'Python was not copied' }
New-Item -ItemType Directory -Force "$programs\python\Lib\site-packages" | Out-Null
Copy-Item $Helper "$programs\ql-place.exe"
Copy-Item "$Python\vcruntime140*.dll" $programs
$Step | Set-Content "$programs\step.txt"
$Commit | Set-Content "$programs\commit.txt"
$name = [Text.Encoding]::UTF8.GetBytes([Net.Dns]::GetHostName().Trim().ToLowerInvariant())
$hash = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($name) | ForEach-Object { $_.ToString('x2') })
"{`"computer`": `"$hash`"}" | Set-Content "$programs\outside.json" -Encoding ascii

$settings = Join-Path $Base "$Step.wsb"
$shown = { param($path) [Security.SecurityElement]::Escape((Resolve-Path -LiteralPath $path).Path) }
@"
<Configuration>
  <Networking>Disable</Networking>
  <VGpu>Disable</VGpu>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$(& $shown $programs)</HostFolder>
      <SandboxFolder>C:\ql-programs</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(& $shown $results)</HostFolder>
      <SandboxFolder>C:\ql-results</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ql-programs\attacks\sandbox\inside.ps1</Command>
  </LogonCommand>
</Configuration>
"@ | Set-Content $settings -Encoding utf8
"helper:   code $($told.code) for $($told.system)"
"settings: $settings"
"results:  $results"
if ($PrepareOnly) { 'prepared only'; exit 0 }

$program = Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe'
if (-not (Test-Path $program)) { throw 'Windows Sandbox is not switched on here' }
if (Get-Process WindowsSandbox* -ErrorAction SilentlyContinue) { throw 'a sandbox is open already' }
$free = [int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
if ($free -lt $FreeMB) { throw "only $free MB of memory are free; $FreeMB are needed" }
Start-Process $program -ArgumentList "`"$settings`""
'opened'
