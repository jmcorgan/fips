# Run install-service.ps1 in this PowerShell process and report how it ended.
#
# The installer stops on its first error ($ErrorActionPreference = "Stop"), and
# the default error view does not always name the exception type. Invoking it
# here, inside a try/catch, records the type, message and error id of whatever
# stopped it, so a Set-Acl failure can be told apart from a deliberate refusal.
#
# Usage: <powershell|pwsh> -File run-installer.ps1 -Installer <path> -Transcript <path>

param(
    [Parameter(Mandatory = $true)] [string]$Installer,
    [Parameter(Mandatory = $true)] [string]$Transcript
)

Start-Transcript -LiteralPath $Transcript -Force | Out-Null
Write-Host "RUNNER edition=$($PSVersionTable.PSEdition) version=$($PSVersionTable.PSVersion) installer=$Installer"

$code = 0
$global:LASTEXITCODE = 0
try {
    & $Installer
    if ($LASTEXITCODE) { $code = $LASTEXITCODE }
} catch {
    $err = $_
    $ex = $err.Exception
    Write-Host "INSTALLER_EXCEPTION type=$($ex.GetType().FullName)"
    Write-Host "INSTALLER_EXCEPTION message=$($ex.Message)"
    if ($ex.InnerException) {
        Write-Host "INSTALLER_EXCEPTION inner_type=$($ex.InnerException.GetType().FullName)"
        Write-Host "INSTALLER_EXCEPTION inner_message=$($ex.InnerException.Message)"
    }
    Write-Host "INSTALLER_EXCEPTION error_id=$($err.FullyQualifiedErrorId)"
    Write-Host "INSTALLER_EXCEPTION at=$($err.InvocationInfo.ScriptLineNumber): $($err.InvocationInfo.Line.Trim())"
    $code = 1
}

Write-Host "INSTALLER_EXIT=$code"
Stop-Transcript | Out-Null
exit $code
