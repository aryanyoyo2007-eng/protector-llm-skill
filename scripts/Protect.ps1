#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Status','Quick','Full','Remediate')]
    [string]$Mode = 'Status',
    [switch]$Update
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($Update -and $Mode -notin 'Quick','Full') { throw 'Use -Update with Quick or Full only.' }

function Read-ActiveThreats {
    foreach ($item in @(Get-MpThreat -ErrorAction Stop)) {
        if ($null -eq $item) { continue }
        if ($item.IsActive -isnot [bool]) { throw 'Unknown detection state.' }
        if ($item.IsActive) {
            [pscustomobject]@{
                id = [string]$item.ThreatID
                name = ([string]$item.ThreatName -replace '[^a-zA-Z0-9:._/! -]', '?')
            }
        }
    }
}

function Read-Exposure {
    # Join by PID in memory only. Never emit paths, addresses or command lines.
    $sockets = @{}
    foreach ($tcp in Get-NetTCPConnection -ErrorAction Stop) {
        if ($tcp.State -notin 'Listen','Established') { continue }
        if ($tcp.LocalAddress -match '^(127\.|::1$)') { continue }
        if ($tcp.State -eq 'Established' -and $tcp.RemoteAddress -match '^(127\.|::1$)') { continue }
        $key = [string]$tcp.OwningProcess
        if (!$sockets.ContainsKey($key)) { $sockets[$key] = @{} }
        $sockets[$key][[string]$tcp.State] = $true
    }
    $unreadable = 0
    $flags = @(
        foreach ($proc in Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ExecutablePath -ErrorAction Stop) {
            $key = [string]$proc.ProcessId
            $net = $sockets[$key]
            $path = [string]$proc.ExecutablePath
            if (!$path -and $net) { $unreadable++ }
            $remote = $proc.Name -match '^(anydesk|rustdesk|teamviewer(_service)?|tvnserver|winvnc|vncserver|remoting_host|screenconnect\.clientservice)\.exe$'
            $odd = $net -and $path -match '\\(Temp|Downloads|Recycle\.Bin|\$Recycle\.Bin)\\'
            if ($remote -or $odd) {
                [pscustomobject]@{
                    processId = [int]$proc.ProcessId
                    reason = if ($remote) { 'Remote support software name' } else { 'Network activity from Temp, Downloads or Recycle Bin' }
                    tool = if ($remote) { [string]$proc.Name } else { $null }
                    listening = [bool]($net -and $net.Listen)
                    connected = [bool]($net -and $net.Established)
                }
            }
        }
    )
    [pscustomobject]@{ review = $flags; networkProcessesWithoutPath = $unreadable }
}

$report = [ordered]@{
    mode = $Mode
    defender = $null
    update = 'Not requested'
    scan = 'Not requested'
    detectionsSinceRequest = $null
    remediation = 'Not requested'
    activeThreats = $null
    networkSnapshot = $null
    warnings = @()
}

try {
    $status = Get-MpComputerStatus -ErrorAction Stop
    if ($null -eq $status) { throw 'No status.' }
    $report.defender = [ordered]@{
        antivirus = $status.AntivirusEnabled
        realTime = $status.RealTimeProtectionEnabled
        signatureAgeDays = $status.AntivirusSignatureAge
        engineMode = $status.AMRunningMode
        rebootRequired = $status.RebootRequired
    }
    if (!$status.RealTimeProtectionEnabled) { $report.warnings += 'Real-time protection off or unknown.' }
    if ($status.DefenderSignaturesOutOfDate) { $report.warnings += 'Defender reports outdated signatures at startup.' }
    if (!$status.AntivirusEnabled -or !$status.AMServiceEnabled -or
        ($status.AMRunningMode -and $status.AMRunningMode -ne 'Normal')) {
        throw 'Defender is not active.'
    }
    $ready = $true
} catch {
    $ready = $false
    $report.warnings += 'Cannot verify active Defender. Check Windows Security, permissions and your antivirus provider.'
}

if ($Mode -in 'Quick','Full') {
    $report.scan = 'Blocked'
    if ($Update) { $report.update = 'Blocked' }
    if ($ready) {
        if ($Update) {
            try {
                Update-MpSignature -ErrorAction Stop | Out-Null
                $report.update = 'Update command returned'
            } catch {
                $report.update = 'Failed'
                $report.warnings += 'Update failed. Continuing with installed signatures.'
            }
        }
        try {
            $requested = Get-Date
            $start = $requested.AddSeconds(-2)
            Start-MpScan -ScanType ($Mode + 'Scan') -ErrorAction Stop | Out-Null
            $report.scan = 'Requested, completion unverified'
            $after = Get-MpComputerStatus -ErrorAction Stop
            $begin = $Mode + 'ScanStartTime'
            $end = $Mode + 'ScanEndTime'
            if ($after.$begin -and $after.$end -and $after.$begin -ge $start -and
                $after.$end -ge $after.$begin -and $after.$end -gt $status.$end -and
                $after.$end -le (Get-Date)) {
                $report.scan = 'New scan completion recorded'
            }
        } catch {
            if ($report.scan -eq 'Blocked') { $report.scan = 'Scan command failed' }
            $report.warnings += 'Check scan status in Windows Security.'
        }
        if ($requested) {
            try {
                $report.detectionsSinceRequest = @(Get-MpThreatDetection -ErrorAction Stop |
                    Where-Object { $_.InitialDetectionTime -ge $requested }).Count
            } catch {
                $report.warnings += 'Detection history unavailable. Check Protection history.'
            }
        }
    }
}

if ($ready) {
    try { $report.activeThreats = @(Read-ActiveThreats) }
    catch { $report.warnings += 'Active threat list unavailable.' }
}

if ($Mode -eq 'Remediate') {
    $report.remediation = 'Blocked'
    if ($null -ne $report.activeThreats) {
        $report.remediation = 'No active detections'
        if ($report.activeThreats.Count -gt 0) {
            $report.remediation = 'Cancelled'
            try {
                $report.activeThreats | Format-Table id,name | Out-Host
                $answer = Read-Host 'Defender may remove ALL active threats, including new ones, and affect files. Type REMOVE ALL to proceed'
                if ($answer -ceq 'REMOVE ALL') {
                    $current = @(Read-ActiveThreats)
                    if (($current.id | Sort-Object) -join ',' -cne (($report.activeThreats.id | Sort-Object) -join ',')) {
                        $report.remediation = 'Cancelled, detections changed'
                        $report.activeThreats = $current
                    } else {
                        $report.activeThreats = $null
                        Remove-MpThreat -ErrorAction Stop | Out-Null
                        $report.remediation = 'Removal requested, verify Protection history'
                        $report.activeThreats = @(Read-ActiveThreats)
                    }
                }
            } catch {
                $report.remediation = 'Action or verification failed'
                $report.activeThreats = $null
                $report.warnings += 'Review Protection history locally before retrying.'
            }
        }
    }
}
try { $report.networkSnapshot = Read-Exposure }
catch { $report.warnings += 'Network review unavailable or incomplete.' }
$report.capturedUtc = [DateTime]::UtcNow.ToString('o')
$report | ConvertTo-Json -Depth 6
