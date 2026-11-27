# Reads the totals a test run printed (dot-sourced by verify_release.ps1; Windows
# PowerShell 5.1). It only parses text: it runs nothing and changes no file.
#
#   pytest:  "1905 passed, 31 skipped in 401.22s (0:06:41)"
#            "2 failed, 1903 passed, 31 skipped in 399.10s"
#   Vitest:  "      Tests  41 passed (41)"     "      Tests  1 failed | 40 passed (41)"
#
# Colour codes are removed first. The last summary line wins. Returns a hashtable with
# found, passed, skipped, failed and errors.

function Get-TestCounts([string[]]$Lines) {
    $esc = [string][char]27
    $result = @{ found = $false; passed = 0; skipped = 0; failed = 0; errors = 0 }
    foreach ($raw in $Lines) {
        if ($null -eq $raw) { continue }
        $line = ($raw -replace ([regex]::Escape($esc) + '\[[0-9;]*m'), '').Trim()
        $pytest = $line -match '^=*\s*\d+ (passed|failed|skipped|errors?|deselected)\b.* in [0-9.]+s'
        $vitest = $line -match '^Tests\s+\d+ (passed|failed|skipped)'
        if (-not ($pytest -or $vitest)) { continue }
        $result = @{ found = $true; passed = 0; skipped = 0; failed = 0; errors = 0 }
        foreach ($m in [regex]::Matches($line, '(\d+) (passed|skipped|failed|errors?)\b')) {
            $kind = $m.Groups[2].Value
            if ($kind -like 'error*') { $kind = 'errors' }
            $result[$kind] = [int]$m.Groups[1].Value
        }
    }
    return $result
}

# True when the run printed its totals, nothing failed or errored, and the passed and
# skipped counts are exactly the expected ones.
function Test-ExpectedCounts([hashtable]$Counts, [int]$Passed, [int]$Skipped) {
    return ($Counts.found -and $Counts.failed -eq 0 -and $Counts.errors -eq 0 -and
            $Counts.passed -eq $Passed -and $Counts.skipped -eq $Skipped)
}

function Format-TestCounts([hashtable]$Counts) {
    if (-not $Counts.found) { return 'no totals printed' }
    return ('{0} passed, {1} skipped, {2} failed, {3} errors' -f $Counts.passed,
            $Counts.skipped, $Counts.failed, $Counts.errors)
}
