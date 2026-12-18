# Run in a fresh PowerShell process. All Windows data and actions are simulated.
$ErrorActionPreference = 'Stop'
$entry = Join-Path $PSScriptRoot '..\scripts\Protect.ps1'
$checks = 0
$state = @{}
function Assert-Case($condition, $label) {
    if (!$condition) { throw "Failed $label" }
    $script:checks++
}
function Get-MpComputerStatus {
    if ($scenario -eq 'missing') { throw 'Unavailable' }
    [pscustomobject]@{
        AntivirusEnabled = $true
        AMServiceEnabled = $true
        AMRunningMode = if ($scenario -eq 'passive') {'Passive Mode'} else {'Normal'}
        RealTimeProtectionEnabled = $true
        DefenderSignaturesOutOfDate = $scenario -eq 'stale'
        FullScanStartTime = $state.started
        FullScanEndTime = $state.finished
    }
}
function Get-MpThreat {
    $state.reads++
    if ($scenario -eq 'failure') { throw 'Denied private-file.txt' }
    [pscustomobject]@{ IsActive=$false; ThreatName='Past'; ThreatID=8 }
    if ($scenario -eq 'unknown') { [pscustomobject]@{ ThreatName='NoState' } }
    if ($scenario -in 'cancel','remove','changed','error' -and !$state.removed) {
        $id = if ($scenario -eq 'changed' -and $state.reads -gt 1) { 12 } else { 11 }
        [pscustomobject]@{ IsActive=$true; ThreatName='Synthetic'; ThreatID=$id }
    }
}
function Get-MpThreatDetection {
    [pscustomobject]@{ InitialDetectionTime = (Get-Date).AddDays(-1) }
    if ($scenario -eq 'complete') {
        [pscustomobject]@{ InitialDetectionTime = Get-Date; Resources = 'private-file.txt' }
    }
}
function Get-NetTCPConnection {
    if ($scenario -eq 'offline') { throw 'Network failed' }
    foreach ($i in 1..4) {
        [pscustomobject]@{
            State = if ($i -eq 2) {'Listen'} else {'Established'}
            OwningProcess = $i
            LocalAddress = '192.0.2.12'
            RemoteAddress = if ($i -eq 3) {'127.0.0.1'} else {'198.51.100.2'}
        }
    }
}
function Get-CimInstance {
    foreach ($i in 1..4) {
        [pscustomobject]@{
            ProcessId = $i
            Name = if ($i -eq 2) {'AnyDesk.exe'} else {'private-file.exe'}
            ExecutablePath = if ($i -ne 4) { 'C:\Users\Example\Downloads\private-file.exe' }
        }
    }
}
function Update-MpSignature {
    $state.updates++
    if ($scenario -eq 'stale') { throw 'Update failure' }
}
function Start-MpScan ($ScanType) {
    $state.scanType = $ScanType
    if ($scenario -eq 'failed') { throw 'Scan failed' }
    if ($scenario -eq 'complete') {
        $state.started = Get-Date
        $state.finished = Get-Date
    }
}
function Remove-MpThreat {
    if ($scenario -eq 'error') { throw 'Denied' }
    if ($scenario -ne 'remove') { throw 'Unexpected removal' }
    $state.removed = $true
}
function Read-Host { if ($scenario -ne 'cancel') { 'REMOVE ALL' } }
function Out-Host { process {} }
function Invoke-Case($scenario, $mode='Status', [switch]$update) {
    $state.started = (Get-Date).AddDays(-1)
    $state.finished = $state.started.AddMinutes(1)
    $state.reads = $state.updates = 0
    $state.removed = $false
    $state.scanType = ''
    $raw = & $entry -Mode $mode -Update:$update
    Assert-Case ($raw -notmatch 'private-file|198\.51|192\.0|Users|Past') "privacy $scenario"
    $raw | ConvertFrom-Json
}
$r = Invoke-Case default
Assert-Case (!$state.scanType -and !$state.updates -and !$state.removed -and $r.activeThreats.Count -eq 0) 'read only'
Assert-Case ($r.networkSnapshot.review.Count -eq 2 -and $r.networkSnapshot.networkProcessesWithoutPath -eq 1) 'filters'
Assert-Case ($r.networkSnapshot.review[1].listening -and $r.networkSnapshot.review[0].connected) 'TCP states'
foreach ($case in 'missing','passive') {
    $r = Invoke-Case $case Full -Update
    Assert-Case (!$state.scanType -and !$state.updates -and $null -eq $r.activeThreats -and $r.scan -eq 'Blocked') $case
}
$r = Invoke-Case complete Full -Update
Assert-Case ($state.updates -eq 1 -and $state.scanType -eq 'FullScan' -and $r.scan -like 'New scan*') 'full'
Assert-Case ($r.detectionsSinceRequest -eq 1 -and $r.activeThreats.Count -eq 0) 'history independent of active threats'
$r = Invoke-Case stale Quick -Update
Assert-Case ($r.update -eq 'Failed' -and $state.scanType -eq 'QuickScan' -and $r.warnings.Count -ge 2) 'stale'
$r = Invoke-Case incomplete Full
Assert-Case ($r.scan -like '*unverified') 'previous completion'
$r = Invoke-Case failed Full
Assert-Case ($r.scan -eq 'Scan command failed') 'scan failure'
$r = Invoke-Case offline
Assert-Case ($null -eq $r.networkSnapshot -and $r.warnings.Count -gt 0) 'no network data'
foreach ($case in 'failure','unknown') {
    $r = Invoke-Case $case Remediate
    Assert-Case ($null -eq $r.activeThreats -and $r.remediation -eq 'Blocked') $case
}
$r = Invoke-Case cancel Remediate
Assert-Case (!$state.removed -and $r.remediation -eq 'Cancelled') 'decline'
$r = Invoke-Case changed Remediate
Assert-Case (!$state.removed -and $r.remediation -like 'Cancelled,*') 'changed'
$r = Invoke-Case remove Remediate
Assert-Case ($state.removed -and $r.activeThreats.Count -eq 0 -and $state.reads -eq 3) 'confirmation and reread'
$r = Invoke-Case error Remediate
Assert-Case ($null -eq $r.activeThreats -and $r.remediation -like '*failed') 'removal error'
Write-Output "$checks checks passed with simulated Windows commands."

