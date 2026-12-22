# Run a file of commands one after the other, as a reader pastes them into this
# PowerShell, and record when each began and ended.
#
# Nothing is added between two commands but the bookkeeping below, so a command
# that needs the one before it to have taken effect gets no extra time. The
# commands run with PowerShell's default error handling: one that fails does
# not stop the ones after it.
#
# Usage: <powershell|pwsh> -File run-steps.ps1 -Steps <file> -Dir <folder> -Record <json>

param(
    [Parameter(Mandatory = $true)] [string]$Steps,
    [Parameter(Mandatory = $true)] [string]$Dir,
    [Parameter(Mandatory = $true)] [string]$Record
)

# Not Get-Content: Windows PowerShell 5.1 writes the properties it attaches to
# each line into the record.
$stepLines = @([System.IO.File]::ReadAllLines($Steps) | Where-Object { $_.Trim() })
$stepLog = New-Object System.Collections.ArrayList
Set-Location -LiteralPath $Dir
foreach ($stepLine in $stepLines) {
    $global:LASTEXITCODE = $null
    $Error.Clear()
    $stepBegin = [DateTime]::UtcNow.Ticks
    Invoke-Expression $stepLine
    $stepEnd = [DateTime]::UtcNow.Ticks
    $stepErrors = @($Error | ForEach-Object { "$($_.FullyQualifiedErrorId)" }) -join '; '
    [void]$stepLog.Add([pscustomobject]@{ line = $stepLine; begin = $stepBegin; end = $stepEnd; exit = $global:LASTEXITCODE; errors = $stepErrors })
}
ConvertTo-Json -InputObject $stepLog.ToArray() -Depth 3 | Set-Content -LiteralPath $Record -Encoding UTF8
exit 0
