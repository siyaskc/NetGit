<#
  Windows Endpoint Check - LEGACY MODE (READ-ONLY)
  For OLD Windows where the full check cannot run:
  Windows XP / Vista / 7 / 8 / 8.1 and Windows Server 2003 / 2008 / 2012.
  - Works with PowerShell 2.0 and newer.
  - It only READS information. It changes NO Windows setting.
  - It does 6 quick checks and saves an HTML report in the same folder.
  - A check that cannot be read is listed as NOT CHECKED (never guessed as a problem).
  - Use only on systems you are authorized to assess.
#>

# ===== SETTINGS YOU CAN EDIT (optional) =====================================
$ApprovedShares = @()    # shares the client approved, e.g. 'Data'
$ClientName     = ''     # optional. Empty = the report shows only the PC's IP address as Client
$PreparedBy     = 'NetGit Endpoint Security'
# =============================================================================

$ErrorActionPreference = 'SilentlyContinue'
$scriptPath = $MyInvocation.MyCommand.Path

# ---------- Make sure we run as Administrator ----------
$isAdmin = $false
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $isAdmin = $false }
if (-not $isAdmin) {
    if ($scriptPath) {
        Write-Host 'Not Administrator. Asking Windows to restart this script as Administrator...' -ForegroundColor Yellow
        Start-Process powershell -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '"')
    } else {
        Write-Host 'Please open PowerShell as Administrator (right-click > Run as administrator) and run this again.' -ForegroundColor Red
    }
    exit
}

# ---------- Ask which system this is ----------
$SystemLabel = ''
try {
    Write-Host ''
    Write-Host 'Which system is this? Type a short name, for example: Front Office, Reception, Billing PC' -ForegroundColor Cyan
    $SystemLabel = ([string](Read-Host 'System name (press Enter to skip)')).Trim()
} catch { $SystemLabel = '' }
$SystemLabel = ($SystemLabel -replace '[\x00-\x1F]', '')
if ($SystemLabel.Length -gt 60) { $SystemLabel = $SystemLabel.Substring(0, 60) }
$labelFile = (($SystemLabel -replace '[^A-Za-z0-9]+', '_').Trim('_'))
if ($labelFile) { $labelFile = $labelFile + '_' }

# ---------- Where to save ----------
$outDir = $null
if ($scriptPath) { $outDir = Split-Path -Parent $scriptPath }
if (-not $outDir) { $outDir = [Environment]::GetFolderPath('Desktop') }
try {
    $t = Join-Path $outDir '.writetest'
    Set-Content -Path $t -Value 'x' -ErrorAction Stop
    Remove-Item $t -Force
} catch {
    $outDir = [Environment]::GetFolderPath('Desktop')
}
$html = Join-Path $outDir ('EndpointReport_LEGACY_' + $labelFile + $env:COMPUTERNAME + '_' + (Get-Date -Format 'yyyyMMdd_HHmm') + '.html')

# ---------- Helpers ----------
function Enc($t) {
    $s = [string]$t
    $s = $s.Replace('&', '&amp;')
    $s = $s.Replace('<', '&lt;')
    $s = $s.Replace('>', '&gt;')
    $s = $s.Replace('"', '&quot;')
    return $s
}
function RegVal($path, $name) {
    try { $o = Get-ItemProperty -Path $path -Name $name -ErrorAction Stop; return $o.$name } catch { return $null }
}
$findings   = New-Object System.Collections.ArrayList
$notChecked = New-Object System.Collections.ArrayList
function Add-Finding($sev, $title, $poc, $fix) {
    $o = New-Object PSObject
    Add-Member -InputObject $o -MemberType NoteProperty -Name Sev   -Value $sev
    Add-Member -InputObject $o -MemberType NoteProperty -Name Title -Value $title
    Add-Member -InputObject $o -MemberType NoteProperty -Name Poc   -Value $poc
    Add-Member -InputObject $o -MemberType NoteProperty -Name Fix   -Value $fix
    [void]$script:findings.Add($o)
}
function Add-NotChecked($name, $why) { [void]$script:notChecked.Add($name + ' - ' + $why) }

Write-Host ''
Write-Host 'Old Windows found. Running the LEGACY check (6 quick read-only checks)...' -ForegroundColor Cyan

# ---------- Device info ----------
$os = Get-WmiObject Win32_OperatingSystem
$ip = ''
$nics = @(Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')
foreach ($n in $nics) {
    if ($n.IPAddress -and $n.DefaultIPGateway) {
        foreach ($a in $n.IPAddress) { if ((-not $ip) -and ([string]$a -match '^\d+\.\d+\.\d+\.\d+$')) { $ip = [string]$a } }
    }
}
if (-not $ip) {
    foreach ($n in $nics) {
        if ($n.IPAddress) {
            foreach ($a in $n.IPAddress) { if ((-not $ip) -and ([string]$a -match '^\d+\.\d+\.\d+\.\d+$')) { $ip = [string]$a } }
        }
    }
}
if (-not $ip) { $ip = 'IP not found' }
$cap = ''
if ($os) { $cap = ([string]$os.Caption).Trim() }

# ---------- 1. Windows support ----------
Write-Host '[1/6] Windows version and support'
if (-not $os) {
    Add-NotChecked 'Windows version and support' 'Windows did not return the OS details.'
} else {
    $eolName = ''; $eolDate = ''
    if     ($cap -match 'Windows 2000')   { $eolName = 'Windows 2000';          $eolDate = '13 Jul 2010' }
    elseif ($cap -match 'Windows XP')     { $eolName = 'Windows XP';            $eolDate = '8 Apr 2014' }
    elseif ($cap -match 'Windows Vista')  { $eolName = 'Windows Vista';         $eolDate = '11 Apr 2017' }
    elseif ($cap -match 'Windows 7')      { $eolName = 'Windows 7';             $eolDate = '14 Jan 2020' }
    elseif ($cap -match 'Windows 8\.1')   { $eolName = 'Windows 8.1';           $eolDate = '10 Jan 2023' }
    elseif ($cap -match 'Windows 8')      { $eolName = 'Windows 8';             $eolDate = '12 Jan 2016' }
    elseif ($cap -match 'Server 2003')    { $eolName = 'Windows Server 2003';   $eolDate = '14 Jul 2015' }
    elseif ($cap -match 'Server 2008')    { $eolName = 'Windows Server 2008';   $eolDate = '14 Jan 2020' }
    elseif ($cap -match 'Server 2012')    { $eolName = 'Windows Server 2012';   $eolDate = '10 Oct 2023' }
    if ($eolName) {
        Add-Finding 'Critical' ('Windows is out of support (' + $eolName + '). Microsoft ended the free security updates on ' + $eolDate + ', so new security holes are never fixed on this PC.') ('OS: ' + $cap + "`nVersion: " + $os.Version) 'Upgrade to a supported Windows version. If the PC must stay (old billing / hospital software), keep it off the internet and away from other PCs.'
    }
}

# ---------- 2. SMBv1 ----------
Write-Host '[2/6] SMB1'
$lsvc = Get-Service -Name LanmanServer
if (-not $lsvc) {
    Add-NotChecked 'SMB1' 'Could not read the file sharing service.'
} elseif ($lsvc.Status -eq 'Running') {
    $smb1 = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
    if ($smb1 -ne 0) {
        $shown = 'not set (Windows default = ON)'
        if ($smb1 -ne $null) { $shown = [string]$smb1 }
        Add-Finding 'High' 'SMB1 (a very old and unsafe file sharing protocol) is turned on. Ransomware like WannaCry spread through it.' ('File sharing service (LanmanServer): Running' + "`nSMB1 registry value: " + $shown + '  (0 = off)') 'Turn off SMB1 after you confirm no old device or software needs it.'
    }
}

# ---------- 3. RDP ----------
Write-Host '[3/6] Remote Desktop'
$ts  = RegVal 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$nla = RegVal 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
if ($ts -eq $null) {
    Add-NotChecked 'Remote Desktop (RDP)' 'Could not read the RDP setting.'
} elseif ($ts -eq 0) {
    $pocR = 'fDenyTSConnections = 0   (0 = RDP on)' + "`nUserAuthentication (NLA) = " + $nla + '   (1 = NLA required)'
    if ($nla -eq 1) {
        Add-Finding 'Medium' 'RDP is ON (NLA is required).' $pocR 'Turn RDP off unless it is needed. If needed, allow only approved users and approved IP addresses.'
    } else {
        Add-Finding 'High' 'RDP is ON and NLA is not required.' $pocR 'Turn RDP off, or at least require NLA and limit who can connect.'
    }
}

# ---------- 4. Open ports ----------
Write-Host '[4/6] Open ports'
$lines = @(netstat -ano)
$riskyPorts = @{ 21 = 'FTP'; 23 = 'Telnet'; 5800 = 'VNC'; 5900 = 'VNC'; 5901 = 'VNC' }
$dbPorts    = @{ 1433 = 'SQL Server'; 3306 = 'MySQL / MariaDB'; 5432 = 'PostgreSQL'; 27017 = 'MongoDB'; 6379 = 'Redis'; 9200 = 'Elasticsearch'; 11211 = 'Memcached'; 1521 = 'Oracle'; 2375 = 'Docker API (no password)'; 5555 = 'Android debug (ADB)' }
$riskyHit = @{}; $dbHit = @{}
$seenListen = 0
foreach ($line in $lines) {
    if ([string]$line -match '^\s*TCP\s+(\S+):(\d+)\s+\S+:0\s+\S+\s+(\d+)\s*$') {
        $seenListen++
        $addr = $matches[1]; $port = [int]$matches[2]; $procId = [int]$matches[3]
        if (($addr -ne '127.0.0.1') -and ($addr -ne '[::1]')) {
            $pn = ''
            $pp = Get-Process -Id $procId
            if ($pp) { $pn = $pp.ProcessName }
            $row = 'Port ' + $port + ' is listening on ' + $addr + ' (process: ' + $pn + ')'
            if ($riskyPorts.ContainsKey($port) -and (-not $riskyHit.ContainsKey($port))) { $riskyHit[$port] = $row }
            if ($dbPorts.ContainsKey($port)    -and (-not $dbHit.ContainsKey($port)))    { $dbHit[$port] = $row }
        }
    }
}
if ($seenListen -eq 0) {
    Add-NotChecked 'Open ports' 'Could not read the list of listening ports.'
} else {
    if ($riskyHit.Count -gt 0) {
        $names = @(); $rows = @()
        foreach ($k in ($riskyHit.Keys | Sort-Object)) { $names += [string]$k; $rows += $riskyHit[$k] }
        Add-Finding 'High' ('Risky port(s) open: ' + ($names -join ', ') + ' (21 FTP, 23 Telnet, 5800/5900/5901 VNC).') ($rows -join "`n") 'Stop the service that uses these ports, or block the ports in the firewall.'
    }
    if ($dbHit.Count -gt 0) {
        $names = @(); $rows = @()
        foreach ($k in ($dbHit.Keys | Sort-Object)) { $names += ($dbPorts[$k] + ' (' + $k + ')'); $rows += $dbHit[$k] }
        Add-Finding 'Medium' ('Database or admin service(s) accept connections from other computers: ' + ($names -join ', ') + '. Fine only if this PC is meant to be a server.') ($rows -join "`n") 'Bind the service to 127.0.0.1 if only this PC needs it, or block the port in the firewall for everyone except the computers that need it.'
    }
}

# ---------- 5. Local accounts ----------
Write-Host '[5/6] Local accounts'
$users = @(Get-WmiObject Win32_UserAccount -Filter 'LocalAccount=True')
if ($users.Count -eq 0) {
    Add-NotChecked 'Local accounts' 'Could not read local users.'
} else {
    foreach ($u in $users) {
        if ((-not $u.Disabled) -and ([string]$u.SID -like '*-501')) {
            Add-Finding 'Medium' 'Guest account is enabled.' ('Account: ' + $u.Name + '  (enabled)') 'Disable the Guest account.'
        }
        if ((-not $u.Disabled) -and ([string]$u.SID -like '*-500')) {
            Add-Finding 'Medium' 'Built-in Administrator account is enabled.' ('Account: ' + $u.Name + '  (enabled)') 'Disable the built-in Administrator and use a named admin account.'
        }
    }
    $np = @()
    foreach ($u in $users) {
        if ((-not $u.Disabled) -and ($u.PasswordRequired -eq $false) -and ([string]$u.SID -notlike '*-501')) { $np += $u.Name }
    }
    if ($np.Count -gt 0) {
        Add-Finding 'Low' ('Enabled account(s) where Windows does not require a password, so a blank password is allowed (this script cannot prove it is blank): ' + ($np -join ', ') + '.') ('Accounts: ' + ($np -join ', ') + '   (PasswordRequired = False)') 'Set a strong password on every account.'
    }
}

# ---------- 6. Shared folders ----------
Write-Host '[6/6] Shared folders'
$shares = @(Get-WmiObject Win32_Share)
if ($shares.Count -eq 0) {
    Add-NotChecked 'Shared folders' 'Could not read shares.'
} else {
    $extra = @()
    foreach ($s in $shares) {
        if (($s.Type -eq 0) -and ($s.Name -ne 'ADMIN$') -and ($s.Name -ne 'IPC$') -and ($s.Name -ne 'print$') -and ($s.Name -notmatch '^[A-Za-z]\$$') -and ($ApprovedShares -notcontains $s.Name)) {
            $extra += ($s.Name + '  ->  ' + $s.Path)
        }
    }
    if ($extra.Count -gt 0) {
        Add-Finding 'Medium' ('Extra share(s) found: ' + $extra.Count + '.') ($extra -join "`n") 'Remove shares that are not needed.'
    }
}

# ---------- Build the report ----------
$rank = @{ 'Critical' = 0; 'High' = 1; 'Medium' = 2; 'Low' = 3 }
$sorted = @($findings | Sort-Object { $rank[$_.Sev] })
$cnt = @{ 'Critical' = 0; 'High' = 0; 'Medium' = 0; 'Low' = 0 }
foreach ($f in $sorted) { $cnt[$f.Sev] = $cnt[$f.Sev] + 1 }
$clientShown = $ClientName
if (-not $clientShown) { $clientShown = $ip }
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Endpoint Report - ' + (Enc $ip) + '</title>')
[void]$sb.AppendLine('<style>body{font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#222;margin:24px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;border-bottom:2px solid #1f3a5f;padding-bottom:4px;margin-top:22px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:6px 8px;text-align:left;vertical-align:top}th{background:#1f3a5f;color:#fff}pre{margin:0;white-space:pre-wrap;font-family:Consolas,monospace;font-size:12px}.Critical{background:#7b0d0d;color:#fff;font-weight:bold}.High{background:#d9480f;color:#fff;font-weight:bold}.Medium{background:#f2b705;font-weight:bold}.Low{background:#2f9e44;color:#fff;font-weight:bold}.note{background:#eef3fa;border-left:4px solid #1f3a5f;padding:8px 10px;margin-top:14px}.k{width:150px;background:#f1f1f1;font-weight:bold}</style></head><body>')
[void]$sb.AppendLine('<h1>Endpoint Security Report - Old Windows (Legacy Check)</h1>')
[void]$sb.AppendLine('<div>' + (Enc $PreparedBy) + ' | Confidential</div>')
[void]$sb.AppendLine('<h2>Device</h2><table>')
[void]$sb.AppendLine('<tr><td class="k">Client</td><td>' + (Enc $clientShown) + '</td></tr>')
[void]$sb.AppendLine('<tr><td class="k">PC IP address</td><td>' + (Enc $ip) + '</td></tr>')
[void]$sb.AppendLine('<tr><td class="k">System</td><td>' + (Enc $SystemLabel) + '</td></tr>')
[void]$sb.AppendLine('<tr><td class="k">Computer name</td><td>' + (Enc $env:COMPUTERNAME) + '</td></tr>')
[void]$sb.AppendLine('<tr><td class="k">Windows</td><td>' + (Enc $cap) + '</td></tr>')
[void]$sb.AppendLine('<tr><td class="k">Date</td><td>' + (Get-Date -Format 'yyyy-MM-dd HH:mm') + '</td></tr></table>')
[void]$sb.AppendLine('<h2>Summary</h2><table><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th></tr><tr><td>' + $cnt['Critical'] + '</td><td>' + $cnt['High'] + '</td><td>' + $cnt['Medium'] + '</td><td>' + $cnt['Low'] + '</td></tr></table>')
[void]$sb.AppendLine('<h2>Findings</h2>')
if ($sorted.Count -eq 0) {
    [void]$sb.AppendLine('<p>No problems were found by these 6 checks.</p>')
} else {
    [void]$sb.AppendLine('<table><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Proof</th><th>Fix</th></tr>')
    $i = 0
    foreach ($f in $sorted) {
        $i++
        [void]$sb.AppendLine('<tr><td>' + ('{0:00}' -f $i) + '</td><td class="' + $f.Sev + '">' + $f.Sev + '</td><td>' + (Enc $f.Title) + '</td><td><pre>' + (Enc $f.Poc) + '</pre></td><td>' + (Enc $f.Fix) + '</td></tr>')
    }
    [void]$sb.AppendLine('</table>')
}
if ($notChecked.Count -gt 0) {
    [void]$sb.AppendLine('<h2>Not checked</h2><ul>')
    foreach ($nc in $notChecked) { [void]$sb.AppendLine('<li>' + (Enc $nc) + '</li>') }
    [void]$sb.AppendLine('</ul>')
}
[void]$sb.AppendLine('<div class="note">This PC runs an old Windows, so only 6 quick read-only checks were possible here (Windows support, SMB1, Remote Desktop, open ports, local accounts, shared folders). The full 65-check scan needs Windows 10 / 11. Network scans (Nmap, OpenVAS, ZAP) are done separately. This script changed no Windows setting.</div>')
[void]$sb.AppendLine('</body></html>')
[System.IO.File]::WriteAllText($html, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))

Write-Host ''
Write-Host ('RESULT: Critical ' + $cnt['Critical'] + ' | High ' + $cnt['High'] + ' | Medium ' + $cnt['Medium'] + ' | Low ' + $cnt['Low'] + ' | Not checked ' + $notChecked.Count) -ForegroundColor Cyan
Write-Host ('DONE. Report saved here: ' + $html) -ForegroundColor Green
Write-Host 'To get a PDF: open this HTML file in Chrome or Edge on any PC, press Ctrl+P and choose Save as PDF.' -ForegroundColor Yellow
try { Start-Process explorer.exe -ArgumentList ('/select,"' + $html + '"') } catch { }
Write-Host ''
Read-Host 'Press Enter to close'
