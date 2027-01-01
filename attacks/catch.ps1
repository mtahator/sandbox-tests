# The catch for the scripts: `. catch.ps1`, then `if (-not (Test-ThrowAway)) { throw }`. True only when the firmware
# is that of a virtual machine AND `guard.py` gives its own code and repeats a word made here. No old exit code, no
# empty file, no missing Python and no variable left behind can open it.
function Test-VirtualMachine {
    try {
        $made = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction Stop
        return ($made.SystemManufacturer -ceq 'Microsoft Corporation') -and ($made.SystemProductName -ceq 'Virtual Machine')
    } catch { return $false }
}

function Test-ThrowAway {
    $script:CatchSaid = @('the firmware is not that of a virtual machine')
    if (-not (Test-VirtualMachine)) { return $false }
    $word = [guid]::NewGuid().ToString()
    $global:LASTEXITCODE = 1
    $before, $ErrorActionPreference = $ErrorActionPreference, 'Continue'  # a refusal comes on the second stream
    try {
        # `-I` shuts out every variable and folder of others, our own folder too: that one is given by name.
        $ask = 'import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module(''guard'', run_name=''__main__'')'
        $script:CatchSaid = @(python -I -B -c $ask $PSScriptRoot $word 2>&1 | ForEach-Object { "$_" })
        $code = $global:LASTEXITCODE
    } catch { $script:CatchSaid = @("$_"); return $false }
    finally { $ErrorActionPreference = $before; $global:LASTEXITCODE = 0 }
    return ($code -eq 77) -and ($script:CatchSaid.Count -gt 0) -and ($script:CatchSaid[-1] -ceq "a throw-away machine $word")
}
