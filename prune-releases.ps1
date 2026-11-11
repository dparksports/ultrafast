<#
Keep only the LATEST date-versioned release per day on the GitHub
releases page. Tags are kept - they anchor git history.

A date version is any tag matching vYYYY.MM.DD or vYYYY.MM.DD-N.
Semver tags (v0.1.0, v0.2.0) are untouched.

SAFE BY DEFAULT: without -Apply it only PRINTS what it would do.
Run after cutting a release:   powershell -File prune-releases.ps1 -Apply
Requires: gh CLI authenticated.
#>
param([switch]$Apply)

$ErrorActionPreference = "Stop"

# plain text output, tab-separated: TITLE \t(Latest mark)\tTAG \tdate
$lines = gh release list --limit 100
$tags = foreach ($line in $lines) {
    $cols = $line -split "`t"
    if ($cols.Count -ge 3) { $cols[2].Trim() }
}

$byDay = @{}
foreach ($tag in $tags) {
    if ($tag -notmatch '^v(\d{4}\.\d{2}\.\d{2})(?:-(\d+))?$') { continue }
    $day = $Matches[1]
    $n = if ($Matches[2]) { [int]$Matches[2] } else { 0 }
    if (-not $byDay.ContainsKey($day)) { $byDay[$day] = @{} }
    $byDay[$day][$n] = $tag
}

$removed = 0
foreach ($day in ($byDay.Keys | Sort-Object)) {
    $counts = $byDay[$day].Keys | Sort-Object
    $keepN = $counts[-1]
    $keep = $byDay[$day][$keepN]
    Write-Host ("day " + $day + ": keep " + $keep)
    foreach ($n in $counts) {
        if ($n -ne $keepN) {
            $tag = $byDay[$day][$n]
            if ($Apply) {
                gh release delete $tag --yes
                if ($LASTEXITCODE -eq 0) {
                    Write-Host ("  removed " + $tag) -ForegroundColor DarkGray
                    $removed++
                } else {
                    Write-Host ("  FAILED to remove " + $tag) -ForegroundColor Red
                }
            } else {
                Write-Host ("  would remove " + $tag + "  (dry run; use -Apply)") -ForegroundColor DarkYellow
            }
        }
    }
}
if ($removed -eq 0 -and -not $Apply) { Write-Host "(dry run - nothing deleted; add -Apply to delete)" }
if ($removed -eq 0 -and $Apply) { Write-Host "releases already tidy - one per day" }
