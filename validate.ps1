$tokens = $null
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
    'C:\Users\user\Firewall\FirewallManager.ps1',
    [ref]$tokens,
    [ref]$errors
)
if ($errors.Count -gt 0) {
    Write-Output "ERRORS FOUND: $($errors.Count)"
    foreach ($e in $errors) {
        Write-Output "  Line $($e.Extent.StartLineNumber): $($e.Message)"
    }
} else {
    Write-Output "SYNTAX OK - No parse errors ($($tokens.Count) tokens)"
}
