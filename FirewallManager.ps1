<#
.SYNOPSIS
    Windows Firewall Manager - Analyse, Lockdown, Restrict & Expose
.DESCRIPTION
    Interactive PowerShell 5 tool for managing the local Windows Firewall.
    Features:
      - Analyse current firewall state (profiles, rules, open ports)
      - Lockdown mode (block all inbound, allow outbound)
      - Restrict management ports (RDP/WinRM/SSH) to specific IPs/subnets
      - Expose application ports (IIS, Apache, SQL, custom) to wide or scoped networks
.NOTES
    Requires elevation (Run as Administrator).
    PowerShell 5.x compatible. UTF-8 ASCII safe output.
#>

#Requires -Version 5.0

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.Encoding]::UTF8

# ─────────────────────────────────────────────
# Guard: must run elevated
# ─────────────────────────────────────────────
function Assert-Elevated {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "`n[ERROR] This script must be run as Administrator." -ForegroundColor Red
        Write-Host "Right-click PowerShell and select 'Run as Administrator'.`n" -ForegroundColor Yellow
        exit 1
    }
}

# ─────────────────────────────────────────────
# Utility helpers
# ─────────────────────────────────────────────

function Convert-SubnetMaskToCidr {
    <#
    .SYNOPSIS
        Converts a subnet-mask address (e.g. 10.0.0.0/255.0.0.0) to CIDR (10.0.0.0/8).
        Passes through addresses that are already CIDR, single IPs, or keywords.
    #>
    param([string]$Address)
    if ($Address -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,3}(?:\.\d{1,3}){3})$') {
        $ip   = $Matches[1]
        $mask = $Matches[2]
        # Count bits in the mask
        $bits = 0
        foreach ($octet in ($mask -split '\.')) {
            $val = [int]$octet
            while ($val -gt 0) {
                $bits += $val -band 1
                $val = [math]::Floor($val / 2)
            }
        }
        return "$ip/$bits"
    }
    return $Address
}

function Format-ScopeDisplay {
    <#
    .SYNOPSIS
        Formats a RemoteAddress value for human-readable display.
        Converts subnet masks to CIDR and joins multiple addresses.
    #>
    param([string]$RawScope)
    $parts = $RawScope -split ',' | ForEach-Object { Convert-SubnetMaskToCidr $_.Trim() }
    return ($parts -join ', ')
}

function Write-Banner {
    param([string]$Title)
    $line = '=' * 70
    Write-Host ""
    Write-Host $line -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor Cyan
}

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "--- $Title ---" -ForegroundColor Yellow
}

function Write-Ok {
    param([string]$Message)
    Write-Host "  [OK] $Message" -ForegroundColor Green
}

function Write-Info {
    param([string]$Message)
    Write-Host "  [i]  $Message" -ForegroundColor Gray
}

function Write-Warn {
    param([string]$Message)
    Write-Host "  [!]  $Message" -ForegroundColor Yellow
}

function Write-Progress-Bar {
    <#
    .SYNOPSIS
        Renders an inline progress bar that overwrites itself on one line.
        Call with -Complete to finalise and move to next line.
    #>
    param(
        [string]$Activity,
        [int]$Current,
        [int]$Total,
        [switch]$Complete
    )
    if ($Total -le 0) { $Total = 1 }
    $pct  = [math]::Min(100, [math]::Floor(($Current / $Total) * 100))
    $barW = 30
    $fill = [math]::Floor($pct / 100 * $barW)
    $empty= $barW - $fill
    $bar  = ('#' * $fill) + ('-' * $empty)

    if ($Complete) {
        $line = "`r  $Activity [$bar] 100% ($Total/$Total) Done.   "
        Write-Host $line -ForegroundColor Green
    }
    else {
        $line = "  $Activity [$bar] $pct% ($Current/$Total)   "
        Write-Host "`r$line" -NoNewline -ForegroundColor Cyan
    }
}

function Confirm-Action {
    param([string]$Prompt)
    Write-Host ""
    Write-Host "  $Prompt" -ForegroundColor Yellow
    $answer = Read-Host "  Type YES to confirm"
    return ($answer -eq 'YES')
}

function Read-Input {
    param([string]$Prompt, [string]$Default = '')
    if ($Default) {
        $val = Read-Host "  $Prompt [$Default]"
        if ([string]::IsNullOrWhiteSpace($val)) { return $Default }
        return $val.Trim()
    }
    else {
        $val = Read-Host "  $Prompt"
        return $val.Trim()
    }
}

function Parse-ScopeList {
    <#
    .SYNOPSIS
        Parses a comma-separated list of IPs/CIDRs into a clean array.
        Accepts: 10.0.0.5, 192.168.1.0/24, 172.16.0.0/16
        Returns: String array suitable for -RemoteAddress parameter.
        Always returns [string[]] (even for 0 or 1 items) for strict-mode safety.
        NOTE: Do NOT use $Input as a parameter name - it is a PS automatic variable.
    #>
    param([string]$RawInput)
    $items = $RawInput -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
    [System.Collections.Generic.List[string]]$valid = @()
    foreach ($item in $items) {
        if ($item -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') {
            $valid.Add($item)
        }
        else {
            Write-Warn "Skipping invalid entry: $item"
        }
    }
    [string[]]$result = $valid.ToArray()
    return $result
}

# ─────────────────────────────────────────────
# 1. ANALYSE - Current Firewall State
# ─────────────────────────────────────────────

# Known high-risk ports that should never be exposed broadly
$Script:HighRiskPorts = @(22,23,135,137,138,139,445,1433,1434,3306,3389,5432,5900,5985,5986,6379,27017)

# ── RMM / Remote Access tool detection ──
# These patterns match firewall rule DisplayNames for known RMM and remote-access
# tools. They typically need outbound (egress) connectivity to phone home to their
# cloud/relay services. Disabling their rules during lockdown would cut off
# legitimate management channels.
$Script:RmmPatterns = @(
    # VPN / Overlay networks
    'Tailscale*',
    '*Tailscale*',
    'Cloudflare WARP*',
    '*Cloudflare WARP*',
    '*WireGuard*',
    '*OpenVPN*',
    '*ZeroTier*',
    '*Nebula*',
    # Remote desktop / support
    'TeamViewer*',
    '*TeamViewer*',
    '*AnyDesk*',
    '*Splashtop*',
    '*LogMeIn*',
    '*GoToMyPC*',
    '*BeyondTrust*',
    '*Bomgar*',
    '*ScreenConnect*',
    '*ConnectWise*',
    # RMM platforms
    '*N-able*',
    '*N-central*',
    '*SolarWinds*',
    '*Datto*',
    '*Datto RMM*',
    '*Kaseya*',
    '*NinjaRMM*',
    '*NinjaOne*',
    '*Ninja*RMM*',
    '*Atera*',
    '*Syncro*',
    '*Huntress*',
    '*Continuum*',
    '*Automate*',
    '*LabTech*',
    '*Pulseway*',
    '*Action1*',
    '*Level.io*',
    '*Mesh Agent*',
    '*MeshCentral*',
    # MDM / Endpoint management
    '*Intune*',
    '*SCCM*',
    '*MECM*',
    '*Puppet*',
    '*Chef Client*',
    '*Ansible*',
    '*SaltStack*'
)

function Test-IsRmmRule {
    <#
    .SYNOPSIS
        Returns $true if a firewall rule DisplayName matches any known RMM pattern.
    #>
    param([string]$DisplayName)
    foreach ($pattern in $Script:RmmPatterns) {
        if ($DisplayName -like $pattern) { return $true }
    }
    return $false
}

function Get-RmmRules {
    <#
    .SYNOPSIS
        Returns all firewall rules (any direction, enabled or not) that match RMM patterns.
    #>
    param([array]$Rules)
    return @($Rules | Where-Object { Test-IsRmmRule $_.DisplayName })
}

# Classify a port into a risk bucket
function Get-PortRisk {
    param([string]$Port, [string]$RemoteAddr)
    # 'Any' port rules are always high risk
    if ($Port -eq 'Any') { return 'CRITICAL' }

    $portNum = 0
    $isNum = [int]::TryParse($Port, [ref]$portNum)

    # Scoped to specific IPs = lower risk
    $isScoped = ($RemoteAddr -and $RemoteAddr -ne 'Any' -and $RemoteAddr -ne '*' -and
                 $RemoteAddr -notmatch '^LocalSubnet$')

    if ($isNum -and $portNum -in $Script:HighRiskPorts) {
        if ($isScoped) { return 'MEDIUM' } else { return 'HIGH' }
    }

    # Well-known service ports open to any
    if ($isNum -and $portNum -lt 1024 -and -not $isScoped) { return 'MEDIUM' }

    return 'LOW'
}

function Format-RiskLabel {
    param([string]$Risk)
    switch ($Risk) {
        'CRITICAL' { Write-Host " CRITICAL " -BackgroundColor Red     -ForegroundColor White -NoNewline }
        'HIGH'     { Write-Host "   HIGH   " -BackgroundColor Red     -ForegroundColor White -NoNewline }
        'MEDIUM'   { Write-Host "  MEDIUM  " -BackgroundColor Yellow  -ForegroundColor Black -NoNewline }
        'LOW'      { Write-Host "   LOW    " -BackgroundColor Green   -ForegroundColor Black -NoNewline }
        'RMM'      { Write-Host "   RMM    " -BackgroundColor Magenta -ForegroundColor White -NoNewline }
    }
}

function Resolve-DefaultAction {
    <#
    .SYNOPSIS
        Resolves 'NotConfigured' to the Windows default behaviour.
        Windows defaults: Inbound=Block, Outbound=Allow when NotConfigured.
    #>
    param([string]$Action, [string]$Direction)
    if ($Action -eq 'NotConfigured') {
        if ($Direction -eq 'Inbound') { return 'Block (default)' }
        else { return 'Allow (default)' }
    }
    return $Action.ToString()
}

function Invoke-Analyse {
    Write-Banner "FIREWALL ANALYSIS"

    # ── Profile status ──
    Write-Section "Firewall Profiles"
    $profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
    $anyNotConfigured = $false
    foreach ($p in $profiles) {
        $state = if ($p.Enabled) { "ENABLED" } else { "DISABLED" }
        $stateColor = if ($p.Enabled) { "Green" } else { "Red" }

        $inLabel  = Resolve-DefaultAction $p.DefaultInboundAction  'Inbound'
        $outLabel = Resolve-DefaultAction $p.DefaultOutboundAction 'Outbound'
        $inColor  = if ($inLabel -match 'Block')  { "Green" } else { "Red" }
        $outColor = if ($outLabel -match 'Allow') { "Green" } else { "Yellow" }

        if ($p.DefaultInboundAction -eq 'NotConfigured' -or $p.DefaultOutboundAction -eq 'NotConfigured') {
            $anyNotConfigured = $true
        }

        Write-Host ("  {0,-12} " -f $p.Name) -NoNewline
        Write-Host $state -ForegroundColor $stateColor -NoNewline
        Write-Host "  In: " -NoNewline
        Write-Host ("{0,-18}" -f $inLabel) -ForegroundColor $inColor -NoNewline
        Write-Host " Out: " -NoNewline
        Write-Host $outLabel -ForegroundColor $outColor
    }
    if ($anyNotConfigured) {
        Write-Warn "'NotConfigured' means Windows uses its built-in default (Block inbound, Allow outbound)."
        Write-Warn "Recommend setting explicit Block/Allow via Lockdown [2] so policy is intentional."
    }

    # ── Rule summary counts ──
    Write-Section "Rule Summary"
    Write-Progress-Bar -Activity "Loading rules" -Current 0 -Total 1
    $allRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
    Write-Progress-Bar -Activity "Loading rules" -Current 1 -Total 1 -Complete

    $enabledIn   = @($allRules | Where-Object { $_.Enabled -eq 'True'  -and $_.Direction -eq 'Inbound'  }).Count
    $enabledOut  = @($allRules | Where-Object { $_.Enabled -eq 'True'  -and $_.Direction -eq 'Outbound' }).Count
    $disabledIn  = @($allRules | Where-Object { $_.Enabled -eq 'False' -and $_.Direction -eq 'Inbound'  }).Count
    $disabledOut = @($allRules | Where-Object { $_.Enabled -eq 'False' -and $_.Direction -eq 'Outbound' }).Count
    $total = $allRules.Count

    Write-Info "Total rules:            $total"
    Write-Info "Enabled  Inbound:       $enabledIn"
    Write-Info "Enabled  Outbound:      $enabledOut"
    Write-Info "Disabled Inbound:       $disabledIn"
    Write-Info "Disabled Outbound:      $disabledOut"

    # ── RMM / Remote Access tool detection ──
    $rmmRules = @(Get-RmmRules -Rules $allRules)
    if ($rmmRules.Count -gt 0) {
        Write-Section "RMM / Remote Access Tools Detected"
        Write-Warn "These tools need egress (outbound) access to their cloud services."
        Write-Warn "Lockdown [2] and Quick Secure [7] will auto-preserve these rules."
        Write-Host ""

        # Group by tool name (strip common suffixes for grouping)
        $rmmGrouped = $rmmRules | Group-Object {
            # Attempt to extract the tool name from the DisplayName
            $name = $_.DisplayName
            foreach ($p in $Script:RmmPatterns) {
                $keyword = ($p -replace '\*','').Trim()
                if ($keyword -and $name -match [regex]::Escape($keyword)) {
                    return $keyword
                }
            }
            return $name
        } | Sort-Object Name

        foreach ($g in $rmmGrouped) {
            $enabledCount  = @($g.Group | Where-Object Enabled -eq 'True').Count
            $inCount  = @($g.Group | Where-Object Direction -eq 'Inbound').Count
            $outCount = @($g.Group | Where-Object Direction -eq 'Outbound').Count
            Write-Host -NoNewline "  "
            Write-Host "   RMM    " -BackgroundColor Magenta -ForegroundColor White -NoNewline
            Write-Host (" {0,-25} {1,2} rule(s)  [{2} in / {3} out]  {4} enabled" -f `
                $g.Name, $g.Group.Count, $inCount, $outCount, $enabledCount)
        }

        # List individual rules
        Write-Host ""
        foreach ($rule in ($rmmRules | Sort-Object DisplayName)) {
            $dir   = if ($rule.Direction -eq 'Inbound') { 'IN ' } else { 'OUT' }
            $state = if ($rule.Enabled -eq 'True') { 'Enabled ' } else { 'Disabled' }
            $color = if ($rule.Enabled -eq 'True') { 'Green' } else { 'DarkGray' }
            Write-Host ("    {0} {1} {2}" -f $dir, $state, $rule.DisplayName) -ForegroundColor $color
        }
    }

    # ── Build enriched inbound-allow dataset ──
    $allowIn = @($allRules | Where-Object {
        $_.Enabled -eq 'True' -and
        $_.Direction -eq 'Inbound' -and
        $_.Action -eq 'Allow'
    })

    # Initialise risk counters (used in Recommendations even when 0 rules)
    $crit = 0; $high = 0; $medium = 0; $low = 0; $rmm = 0

    if ($allowIn.Count -eq 0) {
        Write-Section "Enabled Inbound ALLOW Rules"
        Write-Ok "No enabled inbound allow rules. Tight posture."
        # skip to listeners
    }
    else {
        # Enrich each rule with progress
        $enriched = @()
        $ruleIdx = 0
        foreach ($rule in $allowIn) {
            $ruleIdx++
            if ($ruleIdx % 5 -eq 0 -or $ruleIdx -eq $allowIn.Count) {
                Write-Progress-Bar -Activity "Analysing rules" -Current $ruleIdx -Total $allowIn.Count
            }
            $pf = $rule | Get-NetFirewallPortFilter  -ErrorAction SilentlyContinue
            $af = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue

            $localPort  = ($pf.LocalPort  -join ',')
            $rawRemote  = ($af.RemoteAddress -join ',')
            $remoteAddr = Format-ScopeDisplay $rawRemote
            $isRmm = Test-IsRmmRule $rule.DisplayName
            $risk = if ($isRmm) { 'RMM' } else { Get-PortRisk -Port $localPort -RemoteAddr $rawRemote }

            $enriched += [PSCustomObject]@{
                Name       = $rule.DisplayName
                Protocol   = $pf.Protocol
                LocalPort  = $localPort
                RemoteAddr = $remoteAddr
                Profile    = ($rule.Profile -replace 'Any','All')
                Risk       = $risk
                RiskOrder  = switch ($risk) { 'CRITICAL'{0} 'HIGH'{1} 'MEDIUM'{2} 'LOW'{3} 'RMM'{5} }
                IsRmm      = $isRmm
            }
        }
        Write-Progress-Bar -Activity "Analysing rules" -Current $allowIn.Count -Total $allowIn.Count -Complete

        # Count by risk
        $crit   = @($enriched | Where-Object Risk -eq 'CRITICAL').Count
        $high   = @($enriched | Where-Object Risk -eq 'HIGH').Count
        $medium = @($enriched | Where-Object Risk -eq 'MEDIUM').Count
        $low    = @($enriched | Where-Object Risk -eq 'LOW').Count
        $rmm    = @($enriched | Where-Object Risk -eq 'RMM').Count

        Write-Section "Risk Breakdown ($($allowIn.Count) inbound allow rules)"
        Write-Host -NoNewline "  "; Format-RiskLabel 'CRITICAL'; Write-Host " $crit rules  (any-port or wildcard)" -ForegroundColor White
        Write-Host -NoNewline "  "; Format-RiskLabel 'HIGH';     Write-Host " $high rules  (high-risk port, open to Any)" -ForegroundColor White
        Write-Host -NoNewline "  "; Format-RiskLabel 'MEDIUM';   Write-Host " $medium rules  (scoped high-risk or low port to Any)" -ForegroundColor White
        Write-Host -NoNewline "  "; Format-RiskLabel 'LOW';      Write-Host " $low rules  (scoped or high port)" -ForegroundColor White
        if ($rmm -gt 0) {
            Write-Host -NoNewline "  "; Format-RiskLabel 'RMM';  Write-Host " $rmm rules  (RMM/remote access - auto-preserved)" -ForegroundColor White
        }

        # ── CRITICAL + HIGH detail (excluding RMM) ──
        $serious = @($enriched | Where-Object { $_.RiskOrder -le 1 } | Sort-Object RiskOrder, Name)
        if ($serious.Count -gt 0) {
            Write-Section "CRITICAL + HIGH Risk Rules (review these first)"
            foreach ($r in $serious) {
                Write-Host -NoNewline "  "
                Format-RiskLabel $r.Risk
                Write-Host (" {0,-40} {1,-6} Port={2,-14} Scope={3}" -f `
                    $(if ($r.Name.Length -gt 40) { $r.Name.Substring(0,37) + '...' } else { $r.Name }),
                    $r.Protocol,
                    $r.LocalPort,
                    $(if ($r.RemoteAddr.Length -gt 40) { $r.RemoteAddr.Substring(0,37) + '...' } else { $r.RemoteAddr })
                )
            }
        }

        # ── MEDIUM detail ──
        $meds = @($enriched | Where-Object Risk -eq 'MEDIUM' | Sort-Object Name)
        if ($meds.Count -gt 0) {
            Write-Section "MEDIUM Risk Rules"
            foreach ($r in $meds) {
                Write-Host -NoNewline "  "
                Format-RiskLabel $r.Risk
                Write-Host (" {0,-40} {1,-6} Port={2,-14} Scope={3}" -f `
                    $(if ($r.Name.Length -gt 40) { $r.Name.Substring(0,37) + '...' } else { $r.Name }),
                    $r.Protocol,
                    $r.LocalPort,
                    $(if ($r.RemoteAddr.Length -gt 40) { $r.RemoteAddr.Substring(0,37) + '...' } else { $r.RemoteAddr })
                )
            }
        }

        # ── LOW summary (just count by port, don't list all 100+) ──
        if ($low -gt 0) {
            Write-Section "LOW Risk Rules ($low total - grouped by port)"
            $lowGroups = @($enriched | Where-Object Risk -eq 'LOW' | Group-Object LocalPort | Sort-Object Count -Descending)
            foreach ($g in $lowGroups | Select-Object -First 15) {
                $names = ($g.Group | Select-Object -ExpandProperty Name | Select-Object -First 3) -join ', '
                $extra = if ($g.Count -gt 3) { " (+$($g.Count - 3) more)" } else { '' }
                Write-Info ("Port {0,-10} {1,3} rule(s): {2}{3}" -f $g.Name, $g.Count, $names, $extra)
            }
            if ($lowGroups.Count -gt 15) {
                Write-Info "... and $($lowGroups.Count - 15) more port groups. Use Export [6] for full list."
            }
        }
    }

    # ── Active TCP listeners ──
    Write-Section "Active TCP Listening Ports"
    $listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort -Unique |
        Select-Object LocalPort,
            @{N='Address';E={$_.LocalAddress}},
            @{N='PID';E={$_.OwningProcess}},
            @{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}

    if ($listeners) {
        $listeners | Format-Table -AutoSize | Out-String | Write-Host
    }
    else {
        Write-Info "No TCP listeners found."
    }

    # ── Management port check ──
    Write-Section "Management Port Exposure Check"
    $mgmtPorts = @(
        @{Name='RDP';    Port=3389},
        @{Name='WinRM';  Port=5985},
        @{Name='WinRMS'; Port=5986},
        @{Name='SSH';    Port=22}
    )
    # Pre-fetch enabled inbound allow rules and their port filters once
    Write-Progress-Bar -Activity "Checking mgmt ports" -Current 0 -Total $mgmtPorts.Count
    $enabledAllowIn = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue)

    # Pre-resolve port + address filters for all rules (avoids re-querying per port)
    $ruleFilters = @{}
    $filterIdx = 0
    foreach ($r in $enabledAllowIn) {
        $filterIdx++
        if ($filterIdx % 20 -eq 0) {
            Write-Progress-Bar -Activity "Loading filters" -Current $filterIdx -Total $enabledAllowIn.Count
        }
        $pf = $r | Get-NetFirewallPortFilter   -ErrorAction SilentlyContinue
        $af = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        $ruleFilters[$r.Name] = @{
            LocalPort     = $pf.LocalPort
            RemoteAddress = $af.RemoteAddress
        }
    }
    if ($enabledAllowIn.Count -gt 0) {
        Write-Progress-Bar -Activity "Loading filters" -Current $enabledAllowIn.Count -Total $enabledAllowIn.Count -Complete
    }

    $mpIdx = 0
    foreach ($mp in $mgmtPorts) {
        $mpIdx++

        $listening = Get-NetTCPConnection -LocalPort $mp.Port -State Listen -ErrorAction SilentlyContinue
        $listenStatus = if ($listening) { "LISTENING" } else { "not listening" }

        # Separate rules into: direct (port-specific) vs wildcard (LocalPort=Any)
        $directRules   = @($enabledAllowIn | Where-Object { $ruleFilters[$_.Name].LocalPort -contains $mp.Port })
        $wildcardRules = @($enabledAllowIn | Where-Object { $ruleFilters[$_.Name].LocalPort -contains 'Any' })

        # For direct rules, check scoping
        $directScoped   = @($directRules | Where-Object {
            $ra = ($ruleFilters[$_.Name].RemoteAddress -join ',')
            $ra -ne 'Any' -and $ra -ne '*'
        })
        $directUnscoped = @($directRules | Where-Object {
            $ra = ($ruleFilters[$_.Name].RemoteAddress -join ',')
            $ra -eq 'Any' -or $ra -eq '*'
        })

        # For wildcard rules, separate RMM from non-RMM, then check scoping
        $wildcardRmm      = @($wildcardRules | Where-Object { Test-IsRmmRule $_.DisplayName })
        $wildcardNonRmm   = @($wildcardRules | Where-Object { -not (Test-IsRmmRule $_.DisplayName) })
        $wildcardUnscoped = @($wildcardNonRmm | Where-Object {
            $ra = ($ruleFilters[$_.Name].RemoteAddress -join ',')
            $ra -eq 'Any' -or $ra -eq '*'
        })

        # Build status line
        $totalRules = $directRules.Count + $wildcardRules.Count

        if ($totalRules -eq 0) {
            $color = if ($listening) { "Yellow" } else { "Green" }
            Write-Host ("  {0,-8} Port {1,5}: {2,-15} no allow rules" -f $mp.Name, $mp.Port, $listenStatus) -ForegroundColor $color
        }
        else {
            # Determine overall risk color (RMM wildcards don't raise risk)
            if ($directUnscoped.Count -gt 0 -or $wildcardUnscoped.Count -gt 0) {
                $color = if ($listening) { "Red" } else { "Yellow" }
            }
            elseif ($directScoped.Count -gt 0) {
                $color = if ($listening) { "Yellow" } else { "Green" }
            }
            else {
                $color = "Green"
            }

            Write-Host ("  {0,-8} Port {1,5}: {2,-15}" -f $mp.Name, $mp.Port, $listenStatus) -ForegroundColor $color -NoNewline

            # Direct rules summary
            if ($directRules.Count -gt 0) {
                if ($directScoped.Count -gt 0 -and $directUnscoped.Count -eq 0) {
                    # All direct rules are scoped - show the scopes
                    $scopeAddrs = @()
                    foreach ($dr in $directScoped) {
                        $scopeAddrs += Format-ScopeDisplay ($ruleFilters[$dr.Name].RemoteAddress -join ',')
                    }
                    $uniqueScopes = @($scopeAddrs | Select-Object -Unique)
                    Write-Host "$($directRules.Count) direct rule(s) " -ForegroundColor $color -NoNewline
                    Write-Host "-> scoped: $($uniqueScopes -join '; ')" -ForegroundColor Green -NoNewline
                }
                elseif ($directUnscoped.Count -gt 0) {
                    Write-Host "$($directRules.Count) direct rule(s) " -ForegroundColor $color -NoNewline
                    Write-Host "-> $($directUnscoped.Count) OPEN TO ALL" -ForegroundColor Red -NoNewline
                    if ($directScoped.Count -gt 0) {
                        Write-Host ", $($directScoped.Count) scoped" -ForegroundColor Green -NoNewline
                    }
                }
            }

            # Non-RMM wildcard rules summary
            if ($wildcardNonRmm.Count -gt 0) {
                if ($directRules.Count -gt 0) { Write-Host " + " -NoNewline }
                if ($wildcardUnscoped.Count -gt 0) {
                    Write-Host "$($wildcardNonRmm.Count) wildcard" -ForegroundColor DarkGray -NoNewline
                    Write-Host " ($($wildcardUnscoped.Count) open)" -ForegroundColor Red -NoNewline
                }
                else {
                    Write-Host "$($wildcardNonRmm.Count) wildcard (all scoped)" -ForegroundColor DarkGray -NoNewline
                }
            }

            # RMM wildcard rules (informational, not a risk)
            if ($wildcardRmm.Count -gt 0) {
                if ($directRules.Count -gt 0 -or $wildcardNonRmm.Count -gt 0) { Write-Host " + " -NoNewline }
                Write-Host "$($wildcardRmm.Count) RMM" -ForegroundColor Magenta -NoNewline
            }

            Write-Host "" # newline
        }
    }

    # ── Recommendations ──
    Write-Section "Recommendations"
    $hasIssues = $false

    if ($anyNotConfigured) {
        Write-Warn "Set explicit inbound/outbound policy -> use Lockdown [2]"
        $hasIssues = $true
    }
    if ($crit -gt 0 -or $high -gt 0) {
        Write-Warn "$($crit + $high) CRITICAL/HIGH risk rules found -> review and disable or scope them"
        $hasIssues = $true
    }
    # Reuse $enabledAllowIn + $ruleFilters from mgmt port check above
    $unscopedMgmt = foreach ($mp in $mgmtPorts) {
        # Check for direct-port rules open to Any
        $directOpen = $enabledAllowIn | Where-Object {
            $f = $ruleFilters[$_.Name]
            ($f.LocalPort -contains $mp.Port) -and
            (($f.RemoteAddress -join ',') -match 'Any|\*')
        }
        if ($directOpen) { $mp.Name }
    }
    $unscopedMgmt = @($unscopedMgmt | Select-Object -Unique)
    if ($unscopedMgmt.Count -gt 0) {
        Write-Warn "Management ports with direct OPEN rules: $($unscopedMgmt -join ', ') -> use Restrict Management [3]"
        $hasIssues = $true
    }
    # Check for wildcard (Any port) rules open to Any -- these expose everything
    # Exclude RMM rules since they are intentionally preserved
    $wildcardOpen = @($enabledAllowIn | Where-Object {
        $f = $ruleFilters[$_.Name]
        ($f.LocalPort -contains 'Any') -and
        (($f.RemoteAddress -join ',') -match 'Any|\*') -and
        (-not (Test-IsRmmRule $_.DisplayName))
    })
    if ($wildcardOpen.Count -gt 0) {
        Write-Warn "$($wildcardOpen.Count) wildcard rules allow ANY port from ANY source -> use Lockdown [2]"
        $hasIssues = $true
    }
    if (-not $hasIssues) {
        Write-Ok "No major issues detected."
    }

    Write-Host ""
}

# ─────────────────────────────────────────────
# 2. LOCKDOWN - Block all inbound, allow outbound
# ─────────────────────────────────────────────
function Invoke-Lockdown {
    Write-Banner "FIREWALL LOCKDOWN"
    Write-Host ""
    Write-Info "This will:"
    Write-Info "  - Set DefaultInboundAction  = Block on ALL profiles"
    Write-Info "  - Set DefaultOutboundAction  = Allow on ALL profiles"
    Write-Info "  - Enable the firewall on ALL profiles"
    Write-Info "  - Disable ALL existing inbound allow rules"
    Write-Info "  - Auto-preserve RMM/remote access tool rules (egress)"
    Write-Warn "Existing outbound rules are left intact."
    Write-Warn "You may lose remote access if management rules are not set first!"

    # Detect RMM rules before confirmation
    $allCurrentRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
    $rmmDetected = @(Get-RmmRules -Rules $allCurrentRules)
    if ($rmmDetected.Count -gt 0) {
        $rmmNames = @($rmmDetected | Select-Object -ExpandProperty DisplayName -Unique | Sort-Object)
        Write-Host ""
        Write-Info "Detected $($rmmDetected.Count) RMM/remote access rule(s) that will be PRESERVED:"
        foreach ($rn in $rmmNames) {
            Write-Host "    [RMM] $rn" -ForegroundColor Magenta
        }
    }

    if (-not (Confirm-Action "Proceed with full lockdown?")) {
        Write-Warn "Lockdown cancelled."
        return
    }

    # Enable all profiles, block inbound, allow outbound
    Set-NetFirewallProfile -Profile Domain,Public,Private `
        -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow

    Write-Ok "All profiles: Enabled, Inbound=Block, Outbound=Allow"

    # Disable all existing inbound allow rules EXCEPT RMM and FWM-managed rules
    $inboundAllow = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue)
    $count = 0
    $skippedRmm = 0
    $totalToProcess = $inboundAllow.Count
    foreach ($rule in $inboundAllow) {
        $count++
        if ($count % 5 -eq 0 -or $count -eq $totalToProcess) {
            Write-Progress-Bar -Activity "Disabling rules" -Current $count -Total $totalToProcess
        }
        if (Test-IsRmmRule $rule.DisplayName) {
            $skippedRmm++
            continue
        }
        Set-NetFirewallRule -Name $rule.Name -Enabled False
    }
    if ($totalToProcess -gt 0) {
        Write-Progress-Bar -Activity "Disabling rules" -Current $totalToProcess -Total $totalToProcess -Complete
    }
    $disabled = $count - $skippedRmm
    Write-Ok "Disabled $disabled inbound allow rules."
    if ($skippedRmm -gt 0) {
        Write-Ok "Preserved $skippedRmm RMM/remote access inbound rules."
    }
    Write-Info "Run option [3] to re-allow management access from trusted IPs."
}

# ─────────────────────────────────────────────
# 3. RESTRICT MANAGEMENT PORTS
# ─────────────────────────────────────────────
function Invoke-RestrictManagement {
    Write-Banner "RESTRICT MANAGEMENT PORTS"

    Write-Host ""
    Write-Info "This creates scoped inbound ALLOW rules for management protocols"
    Write-Info "restricted to the IP addresses/subnets you specify."
    Write-Host ""
    Write-Info "Select which management protocols to allow:"
    Write-Host "  [1] RDP          (TCP 3389)"
    Write-Host "  [2] WinRM HTTP   (TCP 5985)"
    Write-Host "  [3] WinRM HTTPS  (TCP 5986)"
    Write-Host "  [4] SSH          (TCP 22)"
    Write-Host "  [5] All of the above"
    Write-Host "  [6] Custom port"
    Write-Host ""

    $choice = Read-Input "Select option(s) comma-separated (e.g. 1,2,4)" "5"
    $selections = $choice -split ',' | ForEach-Object { $_.Trim() }

    $protocols = @()
    foreach ($s in $selections) {
        switch ($s) {
            '1' { $protocols += @{Name='RDP';      Port=3389} }
            '2' { $protocols += @{Name='WinRM-HTTP'; Port=5985} }
            '3' { $protocols += @{Name='WinRM-HTTPS';Port=5986} }
            '4' { $protocols += @{Name='SSH';       Port=22} }
            '5' {
                $protocols += @{Name='RDP';         Port=3389}
                $protocols += @{Name='WinRM-HTTP';  Port=5985}
                $protocols += @{Name='WinRM-HTTPS'; Port=5986}
                $protocols += @{Name='SSH';         Port=22}
            }
            '6' {
                $cName = Read-Input "Rule display name" "Custom-Mgmt"
                $cPort = Read-Input "TCP port number"
                if ($cPort -match '^\d+$') {
                    $protocols += @{Name=$cName; Port=[int]$cPort}
                }
                else {
                    Write-Warn "Invalid port: $cPort"
                }
            }
            default { Write-Warn "Unknown option: $s" }
        }
    }

    if ($protocols.Count -eq 0) {
        Write-Warn "No protocols selected."
        return
    }

    Write-Host ""
    $scopeInput = Read-Input "Enter trusted IPs/subnets (comma-separated, e.g. 10.0.0.0/8,192.168.1.50)"
    $scope = @(Parse-ScopeList $scopeInput)

    if ($scope.Count -eq 0) {
        Write-Warn "No valid addresses provided. Aborting."
        return
    }

    $profileChoice = Read-Input "Apply to profile (Domain/Private/Public/Any)" "Any"

    Write-Host ""
    Write-Info "Will create $($protocols.Count) rule(s) scoped to: $($scope -join ', ')"

    if (-not (Confirm-Action "Create these management rules?")) {
        Write-Warn "Cancelled."
        return
    }

    # Remove any existing rules with our naming prefix
    foreach ($proto in $protocols) {
        $ruleName = "FWM-Mgmt-$($proto.Name)"

        # Remove old rule if it exists
        $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        if ($existing) {
            Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
            Write-Info "Removed old rule: $ruleName"
        }

        # Create new scoped rule
        $params = @{
            DisplayName   = $ruleName
            Description   = "Firewall Manager - $($proto.Name) restricted to management scope"
            Direction     = 'Inbound'
            Action        = 'Allow'
            Protocol      = 'TCP'
            LocalPort     = $proto.Port
            RemoteAddress = $scope
            Enabled       = 'True'
            Profile       = $profileChoice
        }
        New-NetFirewallRule @params | Out-Null
        Write-Ok "Created rule: $ruleName  Port=$($proto.Port)  Scope=$($scope -join ',')"
    }

    Write-Host ""
    Write-Ok "Management rules applied."
}

# ─────────────────────────────────────────────
# 4. EXPOSE APPLICATION PORTS
# ─────────────────────────────────────────────

$AppPresets = @{
    '1' = @{ Name='IIS/HTTP';       Ports=@(80);           Protocol='TCP' }
    '2' = @{ Name='IIS/HTTPS';      Ports=@(443);          Protocol='TCP' }
    '3' = @{ Name='IIS-Full';       Ports=@(80,443);       Protocol='TCP' }
    '4' = @{ Name='Apache-HTTP';    Ports=@(80);           Protocol='TCP' }
    '5' = @{ Name='Apache-HTTPS';   Ports=@(443);          Protocol='TCP' }
    '6' = @{ Name='Apache-Full';    Ports=@(80,443);       Protocol='TCP' }
    '7' = @{ Name='SQL-Server';     Ports=@(1433);         Protocol='TCP' }
    '8' = @{ Name='SQL-Browser';    Ports=@(1434);         Protocol='UDP' }
    '9' = @{ Name='SQL-Full';       Ports=@(1433,1434);    Protocol='TCP' }
    '10'= @{ Name='MySQL';          Ports=@(3306);         Protocol='TCP' }
    '11'= @{ Name='PostgreSQL';     Ports=@(5432);         Protocol='TCP' }
    '12'= @{ Name='Redis';          Ports=@(6379);         Protocol='TCP' }
    '13'= @{ Name='MongoDB';        Ports=@(27017);        Protocol='TCP' }
    '14'= @{ Name='Elasticsearch';  Ports=@(9200,9300);    Protocol='TCP' }
    '15'= @{ Name='RabbitMQ';       Ports=@(5672,15672);   Protocol='TCP' }
    '16'= @{ Name='Docker-API';     Ports=@(2375,2376);    Protocol='TCP' }
    '17'= @{ Name='DNS';            Ports=@(53);           Protocol='UDP' }
    '18'= @{ Name='SMTP';           Ports=@(25,587);       Protocol='TCP' }
    '19'= @{ Name='FTP';            Ports=@(21);           Protocol='TCP' }
}

function Invoke-ExposeApp {
    Write-Banner "EXPOSE APPLICATION PORTS"

    Write-Host ""
    Write-Info "Select an application preset or define custom ports."
    Write-Host ""
    Write-Host "  Web Servers:"
    Write-Host "    [1]  HTTP only        (TCP 80)"
    Write-Host "    [2]  HTTPS only       (TCP 443)"
    Write-Host "    [3]  IIS Full         (TCP 80, 443)"
    Write-Host "    [4]  Apache HTTP      (TCP 80)"
    Write-Host "    [5]  Apache HTTPS     (TCP 443)"
    Write-Host "    [6]  Apache Full      (TCP 80, 443)"
    Write-Host ""
    Write-Host "  Databases:"
    Write-Host "    [7]  SQL Server       (TCP 1433)"
    Write-Host "    [8]  SQL Browser      (UDP 1434)"
    Write-Host "    [9]  SQL Full         (TCP 1433 + UDP 1434)"
    Write-Host "    [10] MySQL            (TCP 3306)"
    Write-Host "    [11] PostgreSQL       (TCP 5432)"
    Write-Host "    [12] Redis            (TCP 6379)"
    Write-Host "    [13] MongoDB          (TCP 27017)"
    Write-Host ""
    Write-Host "  Services:"
    Write-Host "    [14] Elasticsearch    (TCP 9200, 9300)"
    Write-Host "    [15] RabbitMQ         (TCP 5672, 15672)"
    Write-Host "    [16] Docker API       (TCP 2375, 2376)"
    Write-Host "    [17] DNS              (UDP 53)"
    Write-Host "    [18] SMTP             (TCP 25, 587)"
    Write-Host "    [19] FTP              (TCP 21)"
    Write-Host ""
    Write-Host "    [C]  Custom ports"
    Write-Host ""

    $choice = Read-Input "Select option"

    $appName   = $null
    $ports     = @()
    $protocol  = 'TCP'

    if ($choice -eq 'C' -or $choice -eq 'c') {
        $appName  = Read-Input "Rule display name" "Custom-App"
        $portsRaw = Read-Input "Port(s) comma-separated (e.g. 8080,8443)"
        $ports    = @($portsRaw -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
        $protocol = Read-Input "Protocol (TCP/UDP)" "TCP"
    }
    elseif ($AppPresets.ContainsKey($choice)) {
        $preset  = $AppPresets[$choice]
        $appName = $preset.Name
        $ports   = $preset.Ports
        $protocol= $preset.Protocol
    }
    else {
        Write-Warn "Invalid selection."
        return
    }

    if ($ports.Count -eq 0) {
        Write-Warn "No valid ports specified."
        return
    }

    # Scope selection
    Write-Host ""
    Write-Info "Network scope for this rule:"
    Write-Host "  [1] Any (0.0.0.0/0 - open to all)"
    Write-Host "  [2] Local subnet only (LocalSubnet)"
    Write-Host "  [3] Specific IPs/subnets"
    Write-Host ""
    $scopeChoice = Read-Input "Select scope" "1"

    $remoteAddr = @()
    switch ($scopeChoice) {
        '1' { $remoteAddr = @('Any') }
        '2' { $remoteAddr = @('LocalSubnet') }
        '3' {
            $scopeInput = Read-Input "Enter IPs/subnets (comma-separated)"
            $remoteAddr = @(Parse-ScopeList $scopeInput)
            if ($remoteAddr.Count -eq 0) {
                Write-Warn "No valid addresses. Aborting."
                return
            }
        }
        default {
            Write-Warn "Invalid scope choice."
            return
        }
    }

    $profileChoice = Read-Input "Apply to profile (Domain/Private/Public/Any)" "Any"

    Write-Host ""
    Write-Info "App: $appName  Ports: $($ports -join ',')  Protocol: $protocol"
    Write-Info "Scope: $($remoteAddr -join ',')  Profile: $profileChoice"

    if (-not (Confirm-Action "Create this application rule?")) {
        Write-Warn "Cancelled."
        return
    }

    $ruleName = "FWM-App-$appName"

    # Remove old rule if exists
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        Write-Info "Removed old rule: $ruleName"
    }

    # Handle SQL Full special case (TCP + UDP)
    if ($choice -eq '9') {
        # TCP 1433
        $tcpName = "FWM-App-SQL-Server-TCP"
        Remove-NetFirewallRule -DisplayName $tcpName -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName $tcpName `
            -Description "Firewall Manager - SQL Server TCP" `
            -Direction Inbound -Action Allow -Protocol TCP `
            -LocalPort 1433 -RemoteAddress $remoteAddr `
            -Enabled True -Profile $profileChoice | Out-Null
        Write-Ok "Created rule: $tcpName  Port=1433/TCP"

        # UDP 1434
        $udpName = "FWM-App-SQL-Browser-UDP"
        Remove-NetFirewallRule -DisplayName $udpName -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName $udpName `
            -Description "Firewall Manager - SQL Browser UDP" `
            -Direction Inbound -Action Allow -Protocol UDP `
            -LocalPort 1434 -RemoteAddress $remoteAddr `
            -Enabled True -Profile $profileChoice | Out-Null
        Write-Ok "Created rule: $udpName  Port=1434/UDP"
    }
    else {
        New-NetFirewallRule -DisplayName $ruleName `
            -Description "Firewall Manager - $appName" `
            -Direction Inbound -Action Allow -Protocol $protocol `
            -LocalPort $ports -RemoteAddress $remoteAddr `
            -Enabled True -Profile $profileChoice | Out-Null
        Write-Ok "Created rule: $ruleName  Ports=$($ports -join ',')/$protocol"
    }

    Write-Host ""
    Write-Ok "Application rule applied."
}

# ─────────────────────────────────────────────
# 5. VIEW / REMOVE MANAGED RULES
# ─────────────────────────────────────────────
function Invoke-ManageRules {
    Write-Banner "MANAGED RULES (FWM-*)"

    $fwmRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like 'FWM-*' })

    if ($fwmRules.Count -eq 0) {
        Write-Info "No rules created by this tool found."
        return
    }

    Write-Host ""
    $i = 1
    $ruleList = @()
    foreach ($rule in ($fwmRules | Sort-Object DisplayName)) {
        $pf = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
        $af = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        $state = if ($rule.Enabled -eq 'True') { "Enabled" } else { "Disabled" }

        Write-Host ("  [{0,2}] {1,-30} {2,-8} Port={3,-12} Scope={4,-20} {5}" -f `
            $i,
            $rule.DisplayName,
            $pf.Protocol,
            ($pf.LocalPort -join ','),
            (Format-ScopeDisplay ($af.RemoteAddress -join ',')),
            $state
        )
        $ruleList += $rule
        $i++
    }

    Write-Host ""
    Write-Host "  [D] Delete a rule by number"
    Write-Host "  [A] Delete ALL managed rules"
    Write-Host "  [T] Toggle enable/disable a rule"
    Write-Host "  [B] Back to main menu"
    Write-Host ""

    $action = Read-Input "Action" "B"

    switch ($action.ToUpper()) {
        'D' {
            $num = Read-Input "Rule number to delete"
            $idx = [int]$num - 1
            if ($idx -ge 0 -and $idx -lt $ruleList.Count) {
                $target = $ruleList[$idx]
                if (Confirm-Action "Delete rule '$($target.DisplayName)'?") {
                    Remove-NetFirewallRule -Name $target.Name
                    Write-Ok "Deleted: $($target.DisplayName)"
                }
            }
            else { Write-Warn "Invalid number." }
        }
        'A' {
            if (Confirm-Action "Delete ALL $($ruleList.Count) managed rules?") {
                foreach ($r in $ruleList) {
                    Remove-NetFirewallRule -Name $r.Name
                }
                Write-Ok "All managed rules deleted."
            }
        }
        'T' {
            $num = Read-Input "Rule number to toggle"
            $idx = [int]$num - 1
            if ($idx -ge 0 -and $idx -lt $ruleList.Count) {
                $target = $ruleList[$idx]
                $newState = if ($target.Enabled -eq 'True') { 'False' } else { 'True' }
                Set-NetFirewallRule -Name $target.Name -Enabled $newState
                $label = if ($newState -eq 'True') { 'Enabled' } else { 'Disabled' }
                Write-Ok "$($target.DisplayName) -> $label"
            }
            else { Write-Warn "Invalid number." }
        }
        'B' { return }
        default { Write-Warn "Unknown action." }
    }
}

# ─────────────────────────────────────────────
# 6. EXPORT REPORT
# ─────────────────────────────────────────────
function Invoke-ExportReport {
    Write-Banner "EXPORT FIREWALL REPORT"

    $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $reportPath = Join-Path $PSScriptRoot "FirewallReport_$timestamp.txt"

    $report = [System.Text.StringBuilder]::new()
    [void]$report.AppendLine("WINDOWS FIREWALL REPORT")
    [void]$report.AppendLine("Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    [void]$report.AppendLine("Computer:  $env:COMPUTERNAME")
    [void]$report.AppendLine(('=' * 70))

    # Profiles
    [void]$report.AppendLine("`nFIREWALL PROFILES:")
    $profiles = Get-NetFirewallProfile
    foreach ($p in $profiles) {
        $state = if ($p.Enabled) { "Enabled" } else { "Disabled" }
        [void]$report.AppendLine("  $($p.Name): $state  Inbound=$($p.DefaultInboundAction)  Outbound=$($p.DefaultOutboundAction)")
    }

    # Enabled inbound allow rules
    [void]$report.AppendLine("`nENABLED INBOUND ALLOW RULES:")
    $rules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue | Sort-Object DisplayName)
    $rIdx = 0
    foreach ($rule in $rules) {
        $rIdx++
        if ($rIdx % 10 -eq 0 -or $rIdx -eq $rules.Count) {
            Write-Progress-Bar -Activity "Exporting rules" -Current $rIdx -Total $rules.Count
        }
        $pf = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
        $af = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        [void]$report.AppendLine("  $($rule.DisplayName)  Proto=$($pf.Protocol)  Port=$($pf.LocalPort -join ',')  Remote=$(Format-ScopeDisplay ($af.RemoteAddress -join ','))")
    }
    if ($rules.Count -gt 0) {
        Write-Progress-Bar -Activity "Exporting rules" -Current $rules.Count -Total $rules.Count -Complete
    }

    # Managed rules
    [void]$report.AppendLine("`nMANAGED RULES (FWM-*):")
    $fwm = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'FWM-*' }
    if ($fwm) {
        foreach ($rule in $fwm) {
            $pf = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            $af = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
            [void]$report.AppendLine("  $($rule.DisplayName)  Proto=$($pf.Protocol)  Port=$($pf.LocalPort -join ',')  Remote=$(Format-ScopeDisplay ($af.RemoteAddress -join ','))")
        }
    }
    else {
        [void]$report.AppendLine("  (none)")
    }

    # Listeners
    [void]$report.AppendLine("`nACTIVE TCP LISTENERS:")
    $listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort -Unique
    foreach ($l in $listeners) {
        $proc = (Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        [void]$report.AppendLine("  Port=$($l.LocalPort)  Addr=$($l.LocalAddress)  Process=$proc")
    }

    $report.ToString() | Out-File -FilePath $reportPath -Encoding UTF8
    Write-Ok "Report saved to: $reportPath"
}

# ─────────────────────────────────────────────
# 7. QUICK LOCKDOWN + MANAGEMENT (combo)
# ─────────────────────────────────────────────
function Invoke-QuickSecure {
    Write-Banner "QUICK SECURE (Lockdown + Management Access)"

    Write-Host ""
    Write-Info "This performs a full lockdown and then immediately creates"
    Write-Info "management access rules for your trusted IPs."
    Write-Warn "You MUST provide your management IPs FIRST to avoid lockout!"
    Write-Host ""

    $scopeInput = Read-Input "Enter your management IPs/subnets (comma-separated)"
    $scope = @(Parse-ScopeList $scopeInput)

    if ($scope.Count -eq 0) {
        Write-Warn "No valid addresses. Aborting to prevent lockout."
        return
    }

    Write-Host ""
    Write-Info "Management scope: $($scope -join ', ')"
    Write-Info "Step 1: Create management rules (RDP + WinRM + SSH)"
    Write-Info "Step 2: Full lockdown (block all other inbound)"
    Write-Info "Step 3: Auto-preserve RMM/remote access tool rules"
    Write-Warn "This is a destructive operation!"

    # Detect RMM rules before confirmation
    $allCurrentRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
    $rmmDetected = @(Get-RmmRules -Rules $allCurrentRules)
    if ($rmmDetected.Count -gt 0) {
        Write-Host ""
        Write-Info "Detected $($rmmDetected.Count) RMM/remote access rule(s) that will be PRESERVED:"
        foreach ($rn in ($rmmDetected | Select-Object -ExpandProperty DisplayName -Unique | Sort-Object)) {
            Write-Host "    [RMM] $rn" -ForegroundColor Magenta
        }
    }

    if (-not (Confirm-Action "Proceed with Quick Secure?")) {
        Write-Warn "Cancelled."
        return
    }

    # Step 1: Create management rules FIRST (before lockdown)
    $mgmtProtocols = @(
        @{Name='RDP';         Port=3389},
        @{Name='WinRM-HTTP';  Port=5985},
        @{Name='WinRM-HTTPS'; Port=5986},
        @{Name='SSH';         Port=22}
    )

    foreach ($proto in $mgmtProtocols) {
        $ruleName = "FWM-Mgmt-$($proto.Name)"
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName $ruleName `
            -Description "Firewall Manager - $($proto.Name) management access" `
            -Direction Inbound -Action Allow -Protocol TCP `
            -LocalPort $proto.Port -RemoteAddress $scope `
            -Enabled True -Profile Any | Out-Null
        Write-Ok "Created: $ruleName -> $($scope -join ',')"
    }

    # Step 2: Lockdown - enable profiles, block inbound default
    Set-NetFirewallProfile -Profile Domain,Public,Private `
        -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow

    Write-Ok "All profiles: Enabled, Inbound=Block, Outbound=Allow"

    # Step 3: Disable non-FWM, non-RMM inbound allow rules
    $otherRules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -notlike 'FWM-*' })
    $count = 0
    $skippedRmm = 0
    $totalOther = $otherRules.Count
    foreach ($rule in $otherRules) {
        $count++
        if ($count % 5 -eq 0 -or $count -eq $totalOther) {
            Write-Progress-Bar -Activity "Disabling rules" -Current $count -Total $totalOther
        }
        if (Test-IsRmmRule $rule.DisplayName) {
            $skippedRmm++
            continue
        }
        Set-NetFirewallRule -Name $rule.Name -Enabled False
    }
    if ($totalOther -gt 0) {
        Write-Progress-Bar -Activity "Disabling rules" -Current $totalOther -Total $totalOther -Complete
    }
    $disabled = $count - $skippedRmm
    Write-Ok "Disabled $disabled non-managed inbound allow rules."
    if ($skippedRmm -gt 0) {
        Write-Ok "Preserved $skippedRmm RMM/remote access inbound rules."
    }
    Write-Host ""
    Write-Ok "Quick Secure complete. Management access preserved for: $($scope -join ', ')"
}

# ─────────────────────────────────────────────
# MAIN MENU
# ─────────────────────────────────────────────
function Show-MainMenu {
    Write-Host ""
    Write-Host "======================================" -ForegroundColor Cyan
    Write-Host "   WINDOWS FIREWALL MANAGER  v1.0"     -ForegroundColor White
    Write-Host "======================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  [1] Analyse       - Inspect current firewall state"
    Write-Host "  [2] Lockdown      - Block all inbound traffic"
    Write-Host "  [3] Management    - Restrict mgmt ports to trusted IPs"
    Write-Host "  [4] Expose App    - Open ports for applications"
    Write-Host "  [5] View Rules    - List/delete managed rules (FWM-*)"
    Write-Host "  [6] Export Report - Save firewall state to file"
    Write-Host "  [7] Quick Secure  - Lockdown + management in one step"
    Write-Host "  [Q] Quit"
    Write-Host ""
}

# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
Assert-Elevated

$running = $true
while ($running) {
    Show-MainMenu
    $selection = Read-Input "Select option"

    switch ($selection.ToUpper()) {
        '1' { Invoke-Analyse }
        '2' { Invoke-Lockdown }
        '3' { Invoke-RestrictManagement }
        '4' { Invoke-ExposeApp }
        '5' { Invoke-ManageRules }
        '6' { Invoke-ExportReport }
        '7' { Invoke-QuickSecure }
        'Q' {
            Write-Host "`nExiting Firewall Manager.`n" -ForegroundColor Cyan
            $running = $false
        }
        default { Write-Warn "Invalid option: $selection" }
    }
}
