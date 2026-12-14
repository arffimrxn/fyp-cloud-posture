<#
ScopeX demo helper. It only checks things and starts the dashboard; it never deploys or destroys.
Deploy, Run scan and Destroy stay manual (buttons in the dashboard).

  start : sign in to AWS, check the read-only role, check nothing is deployed, run the unit tests,
          check the offline backup scans, then start the dashboard.
  end   : check that nothing is left deployed in AWS after the demo.

Run it with the two .bat files in the project folder (double-click), or in a terminal:
  powershell -ExecutionPolicy Bypass -File tools\scopex_demo.ps1 start
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("start", "end")]
    [string]$Mode
)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot          # the project folder (this file is in tools\)
Set-Location $Root
$Python = Join-Path $Root ".venv\Scripts\python.exe"
$StateFile = Join-Path $Root "infra\terraform.tfstate"
$ResultsDir = Join-Path $Root "results"

function Ok($msg)   { Write-Host "  [ OK ] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "  [WARN] $msg" -ForegroundColor Yellow }
function Halt($msg) {
    Write-Host "  [STOP] $msg" -ForegroundColor Red
    Write-Host ""
    exit 1
}
function Step($text) { Write-Host ""; Write-Host $text -ForegroundColor Cyan }

function Get-Deployed {
    # Reads Terraform's state file (same check as the dashboard sidebar). Returns $null if nothing is deployed.
    if (-not (Test-Path $StateFile)) { return $null }
    try {
        $state = Get-Content $StateFile -Raw | ConvertFrom-Json
    } catch {
        return [pscustomobject]@{ Variant = "unknown"; Resources = -1 }
    }
    $managed = @($state.resources | Where-Object { $_.mode -eq "managed" })
    $count = 0
    foreach ($r in $managed) { $count += @($r.instances).Count }
    if ($count -eq 0) { return $null }
    $variant = "unknown"
    foreach ($r in ($managed | Where-Object { $_.type -eq "aws_vpc" })) {
        foreach ($i in @($r.instances)) {
            $tags = $i.attributes.tags_all
            if (-not $tags) { $tags = $i.attributes.tags }
            if ($tags -and $tags.Variant) { $variant = $tags.Variant }
        }
    }
    return [pscustomobject]@{ Variant = $variant; Resources = $count }
}

function Get-SavedScans($variant) {
    if (-not (Test-Path $ResultsDir)) { return @() }
    return @(Get-ChildItem $ResultsDir -Filter "$variant-*.json" | Where-Object { $_.Name -notlike "*-snapshot.json" })
}

Write-Host ""
Write-Host "  ScopeX demo helper ($Mode)" -ForegroundColor White
Write-Host "  Project folder: $Root"

# ------------------------------------------------------------------ after the demo
if ($Mode -eq "end") {
    Step "Check that nothing is left in AWS"
    $d = Get-Deployed
    if (-not $d) {
        Ok "Nothing is deployed. You are safe to close."
        Write-Host "  Remember: check the AWS console for leftovers and add a line to the session log."
        Write-Host ""
        exit 0
    }
    if ($d.Resources -lt 0) {
        Halt "Could not read infra\terraform.tfstate. Run 'terraform state list' in the infra folder to check."
    }
    Write-Host "  [STOP] The $($d.Variant) variant is still deployed ($($d.Resources) resources)." -ForegroundColor Red
    Write-Host "         Open the dashboard and press Destroy, then Confirm destroy."
    Write-Host "         When the sidebar says 'Now: nothing deployed', run this file again."
    Write-Host ""
    exit 1
}

# ------------------------------------------------------------------ before the demo
if (-not (Test-Path $Python)) {
    Halt "The Python environment (.venv) was not found in $Root."
}

Step "Step 1 of 5: Sign in to AWS (a browser window opens)"
aws login --profile fyp
if ($LASTEXITCODE -ne 0) { Halt "AWS sign-in did not finish. Run this file again." }
Ok "Signed in to AWS"

Step "Step 2 of 5: Check the read-only scanner role"
$who = (aws sts get-caller-identity --profile fyp-scan --query Arn --output text 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -eq 0 -and $who -match "fyp-scanner-readonly") {
    Ok "The scanner uses the read-only role: $who"
} else {
    Halt "The read-only role check failed: $who"
}

Step "Step 3 of 5: Check that nothing is deployed yet"
$d = Get-Deployed
if (-not $d) {
    Ok "Nothing is deployed"
} elseif ($d.Resources -lt 0) {
    Warn "Could not read infra\terraform.tfstate. Check the sidebar status in the dashboard."
} else {
    Warn "The $($d.Variant) variant is still deployed ($($d.Resources) resources). Destroy it in the dashboard before you start."
}

Step "Step 4 of 5: Run the unit tests (no AWS needed)"
& $Python -m pytest tests -q
if ($LASTEXITCODE -eq 0) { Ok "Unit tests passed" } else { Warn "Some unit tests failed. The demo can still run." }

Step "Step 5 of 5: Check the offline backup scans"
foreach ($v in @("baseline", "secured")) {
    $n = (Get-SavedScans $v).Count
    if ($n -gt 0) { Ok "$n saved $v scan(s)" } else { Warn "No saved $v scan. If you deleted it, move it back from results\deleted." }
}

Step "Starting the ScopeX dashboard at http://localhost:8501"
Write-Host "  Keep this window open during the demo. To stop the dashboard, click here and press Ctrl+C."
Write-Host ""
& $Python -m streamlit run dashboard/app.py
