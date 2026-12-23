Set-StrictMode -Version Latest

# This module spans four Microsoft Defender surfaces:
#   * Defender for Cloud   - Azure posture via the 'az security' CLI.
#   * Defender for Endpoint / XDR - the Graph Security API plus the Defender for Endpoint
#                            API (api.securitycenter.microsoft.com), via Invoke-LdoGraphRequest.
#   * Defender Antivirus    - the built-in Windows 'Defender' module cmdlets (Windows only).
#   * Defender for Endpoint on Linux - the 'mdatp' CLI (Linux only).

# ---------------------------------------------------------------------------------------------
# Defender for Cloud (az security)
# ---------------------------------------------------------------------------------------------

function ConvertFrom-LdoAzureReply {
    <#
    .SYNOPSIS
        Private. Reads the Azure CLI's JSON into objects, where ConvertFrom-Json would refuse it.

    .DESCRIPTION
        The Azure CLI gives an assessment's resourceDetails both an empty 'source' and a 'Source'
        that holds the value. An object's property names do not tell case apart, so ConvertFrom-Json
        refuses the whole reply. Two such keys become one property here, with the value that is set.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param([Parameter(Mandatory)][AllowEmptyString()][AllowEmptyCollection()][string[]]$Json)

    $toObject = {
        param($value)
        if ($value -is [System.Collections.IDictionary]) {
            $properties = [ordered]@{}
            foreach ($key in $value.Keys) {
                if ($null -eq $properties[$key]) { $properties[$key] = & $toObject $value[$key] }
            }
            return [pscustomobject]$properties
        }
        if ($value -is [System.Collections.IList]) {
            return , @(foreach ($item in $value) { & $toObject $item })
        }
        return $value
    }
    # Assigned first, so a list is returned item by item and not as one object.
    $reply = & $toObject (($Json -join "`n") | ConvertFrom-Json -AsHashtable -NoEnumerate)
    return $reply
}

function Get-LdoDefenderSecureScore {
    <#
    .SYNOPSIS
        Returns a Microsoft Defender for Cloud secure score.

    .DESCRIPTION
        Runs 'az security secure-scores show' and returns the parsed score object. Requires the
        Azure CLI to be signed in.

    .PARAMETER Name
        Secure score control name. Defaults to 'ascScore' (the overall subscription score).

    .EXAMPLE
        (Get-LdoDefenderSecureScore).percentage

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateNotNullOrEmpty()]
        [string]$Name = 'ascScore'
    )

    Assert-LdoCommand -Name 'az'
    Write-LdoLog -Level INFO -Message "Getting Defender for Cloud secure score '$Name'."
    $json = & az security secure-scores show --name $Name -o json
    Assert-LdoLastExitCode -Operation 'az security secure-scores show'
    return ($json | ConvertFrom-Json)
}

function Get-LdoDefenderRecommendation {
    <#
    .SYNOPSIS
        Returns Microsoft Defender for Cloud security assessments (recommendations).

    .DESCRIPTION
        Runs 'az security assessment list' and returns the assessments, optionally filtered to
        unhealthy ones. Requires the Azure CLI to be signed in.

    .PARAMETER UnhealthyOnly
        When set, returns only assessments with an unhealthy status.

    .EXAMPLE
        Get-LdoDefenderRecommendation -UnhealthyOnly

    .OUTPUTS
        System.Object[]
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [switch]$UnhealthyOnly
    )

    Assert-LdoCommand -Name 'az'
    Write-LdoLog -Level INFO -Message 'Listing Defender for Cloud assessments.'
    $json = & az security assessment list -o json
    Assert-LdoLastExitCode -Operation 'az security assessment list'

    $items = @(ConvertFrom-LdoAzureReply -Json $json)
    if ($UnhealthyOnly) {
        $items = @($items | Where-Object { $_.status.code -eq 'Unhealthy' })
    }
    return $items
}

function Get-LdoDefenderPlan {
    <#
    .SYNOPSIS
        Returns Microsoft Defender for Cloud plan (pricing) tiers.

    .DESCRIPTION
        Runs 'az security pricing list' (or 'show' for a single plan) and returns one object per plan.
        Requires the Azure CLI to be signed in.

    .PARAMETER Name
        Optional plan name (for example VirtualMachines, StorageAccounts). Lists all when omitted.

    .EXAMPLE
        Get-LdoDefenderPlan -Name StorageAccounts

    .EXAMPLE
        Get-LdoDefenderPlan | Where-Object pricingTier -EQ 'Standard'

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Name
    )

    Assert-LdoCommand -Name 'az'
    $azArgs = @('security', 'pricing')
    if ($Name) {
        $azArgs += @('show', '--name', $Name)
    }
    else {
        $azArgs += 'list'
    }
    $azArgs += @('-o', 'json')

    Write-LdoLog -Level INFO -Message "az $($azArgs -join ' ')"
    $json = & az @azArgs
    Assert-LdoLastExitCode -Operation 'az security pricing'
    $reply = $json | ConvertFrom-Json
    # The list comes as { "value": [...] }, one plan as itself.
    if ($Name) { return $reply }
    return $reply.value
}

function Set-LdoDefenderPlan {
    <#
    .SYNOPSIS
        Sets the tier of a Microsoft Defender for Cloud plan.

    .DESCRIPTION
        Runs 'az security pricing create' to set a plan to Free or Standard. Requires the Azure
        CLI to be signed in with permission to change Defender plans.

    .PARAMETER Name
        Plan name (for example VirtualMachines, StorageAccounts, KeyVaults).

    .PARAMETER Tier
        Free or Standard.

    .EXAMPLE
        Set-LdoDefenderPlan -Name StorageAccounts -Tier Standard

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Name,
        [Parameter(Mandatory)][ValidateSet('Free', 'Standard')][string]$Tier
    )

    Assert-LdoCommand -Name 'az'
    Write-LdoLog -Level INFO -Message "Setting Defender plan '$Name' to tier '$Tier'."
    & az security pricing create --name $Name --tier $Tier -o none
    Assert-LdoLastExitCode -Operation "az security pricing create ($Name)"
    Write-LdoLog -Level SUCCESS -Message "Defender plan '$Name' set to '$Tier'."
}

# ---------------------------------------------------------------------------------------------
# Defender for Endpoint / XDR (Graph Security API + Defender for Endpoint API)
# ---------------------------------------------------------------------------------------------

$script:LdoMdeApiResource = 'https://api.securitycenter.microsoft.com'

function Get-LdoDefenderAlert {
    <#
    .SYNOPSIS
        Returns Microsoft Defender XDR alerts from the Graph Security API.

    .DESCRIPTION
        Queries /security/alerts_v2, optionally filtered by severity and status. Requires an Az
        context with Graph permission to read security alerts (SecurityAlert.Read.All).

    .PARAMETER Severity
        Filter by severity: low, medium, high, or informational.

    .PARAMETER Status
        Filter by status: new, inProgress, or resolved.

    .PARAMETER Top
        Maximum number of alerts to return. Defaults to 50.

    .EXAMPLE
        Get-LdoDefenderAlert -Severity high -Status new

    .OUTPUTS
        System.Object[]
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [ValidateSet('low', 'medium', 'high', 'informational')][string]$Severity,
        [ValidateSet('new', 'inProgress', 'resolved')][string]$Status,
        [ValidateRange(1, 1000)][int]$Top = 50
    )

    $filters = @()
    if ($Severity) { $filters += "severity eq '$Severity'" }
    if ($Status) { $filters += "status eq '$Status'" }

    $uri = "https://graph.microsoft.com/v1.0/security/alerts_v2?`$top=$Top"
    if ($filters) {
        $uri += "&`$filter=" + [uri]::EscapeDataString($filters -join ' and ')
    }

    Write-LdoLog -Level INFO -Message 'Querying Defender XDR alerts.'
    $response = Invoke-LdoGraphRequest -Uri $uri
    return @($response.value)
}

function Invoke-LdoDefenderHuntingQuery {
    <#
    .SYNOPSIS
        Runs an advanced hunting (KQL) query against Microsoft Defender XDR.

    .DESCRIPTION
        Posts the query to /security/runHuntingQuery and returns the result rows. Requires an Az
        context with Graph permission to run hunting queries (ThreatHunting.Read.All).

    .PARAMETER Query
        The KQL hunting query.

    .PARAMETER Timespan
        Optional ISO 8601 lookback (PT1H, P7D, or start/end forms). The service default is
        30 days.

    .PARAMETER ApiVersion
        Graph API version. Defaults to v1.0, where runHuntingQuery is generally available.

    .PARAMETER MaxRetries
        Maximum attempts per call. Defaults to 5.

    .PARAMETER Raw
        Return the full Graph response (schema plus results) instead of just the result rows,
        for callers that need the result schema (for example query validation tooling).

    .EXAMPLE
        Invoke-LdoDefenderHuntingQuery -Query 'DeviceProcessEvents | take 10'

    .EXAMPLE
        Invoke-LdoDefenderHuntingQuery -Query $kql -Timespan 'PT1H' -Raw

    .OUTPUTS
        System.Object[] by default; the full response object with -Raw.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Query,
        [string]$Timespan,
        [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'v1.0',
        [int]$MaxRetries = 5,
        [switch]$Raw
    )

    $body = @{ query = $Query }
    if ($Timespan) { $body.timespan = $Timespan }

    Write-LdoLog -Level INFO -Message 'Running Defender advanced hunting query.'
    $response = Invoke-LdoGraphRequest -Method Post `
        -Uri "https://graph.microsoft.com/$ApiVersion/security/runHuntingQuery" `
        -Body $body -MaxRetries $MaxRetries
    if ($Raw) { return $response }
    return @($response.results)
}

function Invoke-LdoDefenderDeviceIsolation {
    <#
    .SYNOPSIS
        Isolates (or releases) a device in Microsoft Defender for Endpoint.

    .DESCRIPTION
        Calls the Defender for Endpoint API to isolate a machine, or release it from isolation
        with -Release. Requires an Az context with the Machine.Isolate permission on the Defender
        for Endpoint API.

    .PARAMETER DeviceId
        The Defender for Endpoint machine id.

    .PARAMETER Comment
        Reason recorded with the action.

    .PARAMETER IsolationType
        Full or Selective. Ignored when -Release is set.

    .PARAMETER Release
        When set, releases the device from isolation instead of isolating it.

    .EXAMPLE
        Invoke-LdoDefenderDeviceIsolation -DeviceId $id -Comment 'IR-1234 containment'

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$DeviceId,
        [string]$Comment = 'Action performed via LibreDevOpsHelpers',
        [ValidateSet('Full', 'Selective')][string]$IsolationType = 'Full',
        [switch]$Release
    )

    $action = if ($Release) { 'unisolate' } else { 'isolate' }
    $body = @{ Comment = $Comment }
    if (-not $Release) { $body['IsolationType'] = $IsolationType }

    # Escape the id into the path: these are destructive containment calls, so a value carrying a
    # slash or query character must not be allowed to reshape the target URI.
    $deviceSegment = [uri]::EscapeDataString($DeviceId)
    Write-LdoLog -Level INFO -Message "Defender for Endpoint $action on device $DeviceId."
    $response = Invoke-LdoGraphRequest -Method Post `
        -Uri "$script:LdoMdeApiResource/api/machines/$deviceSegment/$action" `
        -Resource $script:LdoMdeApiResource `
        -Body $body
    Write-LdoLog -Level SUCCESS -Message "Submitted $action for device $DeviceId."
    return $response
}

function Invoke-LdoDefenderAvScan {
    <#
    .SYNOPSIS
        Triggers an antivirus scan on a Microsoft Defender for Endpoint device.

    .DESCRIPTION
        Calls the Defender for Endpoint API to run a Quick or Full antivirus scan on a machine.
        Requires an Az context with the Machine.Scan permission on the Defender for Endpoint API.

    .PARAMETER DeviceId
        The Defender for Endpoint machine id.

    .PARAMETER ScanType
        Quick or Full. Defaults to Quick.

    .PARAMETER Comment
        Reason recorded with the action.

    .EXAMPLE
        Invoke-LdoDefenderAvScan -DeviceId $id -ScanType Full

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$DeviceId,
        [ValidateSet('Quick', 'Full')][string]$ScanType = 'Quick',
        [string]$Comment = 'Scan triggered via LibreDevOpsHelpers'
    )

    $deviceSegment = [uri]::EscapeDataString($DeviceId)
    Write-LdoLog -Level INFO -Message "Defender for Endpoint $ScanType AV scan on device $DeviceId."
    $response = Invoke-LdoGraphRequest -Method Post `
        -Uri "$script:LdoMdeApiResource/api/machines/$deviceSegment/runAntiVirusScan" `
        -Resource $script:LdoMdeApiResource `
        -Body @{ Comment = $Comment; ScanType = $ScanType }
    Write-LdoLog -Level SUCCESS -Message "Submitted $ScanType AV scan for device $DeviceId."
    return $response
}

# ---------------------------------------------------------------------------------------------
# Pivoting on an indicator (advanced hunting, the twin of the ldo CLI's xdr pivot)
# ---------------------------------------------------------------------------------------------

# Handed an address, a file's hash or a user, the first question is where it has been seen.
# Invoke-LdoDefenderPivot writes one advanced hunting query over every table with a column for
# it, and reads the reply. Tenants differ: a table comes with a product a tenant may not have,
# and Microsoft adds and renames columns. One name the service does not know fails a whole
# query, so this one is written to survive that. Each table is its own part of a
# 'union isfuzzy=true', which drops a part whose table is missing; each column is read through
# column_ifexists, which reads as empty when it is missing; and each table also answers with
# the columns it really has (getschema), so "not seen" can be told from "not searched".
#
# The query is fixed text around values checked first. The ldo CLI's microsoft.xdr.pivot does
# the same, and the two meet the same cases (tests/shared/pivot.json): the indicators read, the
# query written and the reply read are the same, character for character.

class LdoDefenderPivotError : System.Exception {
    # Something given that cannot be searched for: an indicator, a kind of one, a table.
    # Reason says what is wrong and Hint what to do; the message holds both, as ldo prints them.
    [string]$Reason
    [string]$Hint

    LdoDefenderPivotError([string]$reason) : base($reason) {
        $this.Reason = $reason
        $this.Hint = ''
    }

    LdoDefenderPivotError([string]$reason, [string]$hint) : base("$reason ($hint)") {
        $this.Reason = $reason
        $this.Hint = $hint
    }
}

# The most indicators one query looks for: a longer list is run in parts.
$script:PivotMaxIndicators = 1000
# How far back a pivot looks unless told. Every table is read once, and a week of them is
# kinder to the tenant's hunting quota than all that advanced hunting keeps, which is 30 days.
$script:PivotDefaultDays = 7
$script:PivotRetentionDays = 30
# What a person asks for, and the families of column it can be: a hash is told apart by its
# length.
$script:PivotKinds = [ordered]@{ ip = @('ip'); hash = @('sha256', 'sha1', 'md5'); user = @('user') }
# Each kind as an error message names it.
$script:PivotCalled = @{ ip = 'an IP address'; hash = 'a hash'; user = 'a user' }
$script:PivotHashLengths = @{ 32 = 'md5'; 40 = 'sha1'; 64 = 'sha256' }
# The columns every part of the query answers with, so a tenant with none of the tables still
# answers, with no rows.
$script:PivotAnswer = 'datatable(Indicator:string, Table:string, Column:string, Events:long, FirstSeen:datetime, LastSeen:datetime, Found:string)[]'
$script:PivotSummary = 'summarize Events = count(), FirstSeen = min(At), LastSeen = max(At)'
$script:PivotTables = $null

function Get-LdoDefenderPivotTable {
    # Internal: Defender's tables in the order of the ldo CLI's copy of the schema, read once
    # from pivot-tables.json beside this file: each table, the column its events are dated by
    # (nothing when it has none), the columns holding one value each with the family of each,
    # and the columns holding several values as text. Names go into the query as they are, so
    # each is checked as a name.
    [OutputType([object[]])]
    param()

    if ($null -eq $script:PivotTables) {
        $document = @(ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'pivot-tables.json'))[0]
        $tables = [System.Collections.Generic.List[object]]::new()
        foreach ($listed in $document['tables']) {
            $table = [pscustomobject]@{
                Table = [string]$listed['table']
                Time = $listed['time']
                Columns = @(foreach ($entry in $listed['columns'].GetEnumerator()) { [pscustomobject]@{ Name = [string]$entry.Key; Family = [string]$entry.Value } })
                Lists = @(foreach ($entry in $listed['lists'].GetEnumerator()) { [pscustomobject]@{ Name = [string]$entry.Key; Family = [string]$entry.Value } })
            }
            $names = @($table.Table; $table.Time) + @(foreach ($column in @($table.Columns) + @($table.Lists)) { $column.Name })
            foreach ($name in $names) {
                if ($null -ne $name -and $name -cnotmatch '\A[A-Za-z_][A-Za-z0-9_]*\z') { throw "not a table or column name: $name" }
            }
            $tables.Add($table)
        }
        $script:PivotTables = $tables.ToArray()
    }
    return $script:PivotTables
}

function ConvertTo-LdoDefenderPivotLower {
    # Internal: Text with A to Z in lower case and nothing else changed, which is how names are
    # compared here and in the ldo CLI. ToLower changes more: a Kelvin sign becomes a k.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Text)

    $letters = $Text.ToCharArray()
    for ($i = 0; $i -lt $letters.Length; $i++) {
        $code = [int]$letters[$i]
        if ($code -ge 65 -and $code -le 90) { $letters[$i] = [char]($code + 32) }
    }
    return [string]::new($letters)
}

function Get-LdoDefenderPivotCodePoint {
    # Internal: Text's code points, with A to Z lowered.
    [OutputType([int[]])]
    param([AllowEmptyString()][string]$Text)

    $points = [System.Collections.Generic.List[int]]::new()
    for ($i = 0; $i -lt $Text.Length; $i++) {
        if ([char]::IsSurrogatePair($Text, $i)) {
            $points.Add([char]::ConvertToUtf32($Text, $i))
            $i++
            continue
        }
        $code = [int]$Text[$i]
        if ($code -ge 65 -and $code -le 90) { $code += 32 }
        $points.Add($code)
    }
    return , $points.ToArray()
}

function Get-LdoDefenderPivotEditDistance {
    # Internal: how many letters to add, drop or change to make one text the other (Levenshtein).
    [OutputType([int])]
    param([AllowEmptyCollection()][int[]]$First, [AllowEmptyCollection()][int[]]$Second)

    $previous = [int[]](0..$Second.Count)
    for ($row = 1; $row -le $First.Count; $row++) {
        $current = [int[]]::new($Second.Count + 1)
        $current[0] = $row
        for ($column = 1; $column -le $Second.Count; $column++) {
            $cost = if ($First[$row - 1] -eq $Second[$column - 1]) { 0 } else { 1 }
            $current[$column] = [Math]::Min([Math]::Min($previous[$column] + 1, $current[$column - 1] + 1), $previous[$column - 1] + $cost)
        }
        $previous = $current
    }
    return $previous[$Second.Count]
}

function Get-LdoDefenderPivotClosest {
    # Internal: the name Word was most likely meant to be, as the ldo CLI's util.closest finds
    # it: the same but for case, else within a few letters (a third of its length, at least
    # one), the first of the nearest; nothing when none is that close.
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Word, [AllowEmptyCollection()][string[]]$Name = @())

    $lowered = Get-LdoDefenderPivotCodePoint -Text $Word
    $best = $null
    $nearest = [Math]::Max(1, [Math]::Floor($lowered.Count / 3)) + 1
    foreach ($candidate in $Name) {
        $distance = Get-LdoDefenderPivotEditDistance -First $lowered -Second (Get-LdoDefenderPivotCodePoint -Text $candidate)
        if ($distance -lt $nearest) {
            $best = $candidate
            $nearest = $distance
        }
    }
    return $best
}

function Get-LdoDefenderPivotOctet {
    # Internal: the four numbers of an IPv4 address, written as four decimal numbers of 0 to
    # 255 with no leading zero; nothing when Text is not one.
    [OutputType([int[]])]
    param([AllowEmptyString()][string]$Text)

    $parts = $Text.Split('.')
    if ($parts.Count -ne 4) { return $null }
    $octets = [int[]]::new(4)
    for ($i = 0; $i -lt 4; $i++) {
        if ($parts[$i] -cnotmatch '\A(?:0|[1-9][0-9]{0,2})\z') { return $null }
        $octets[$i] = [int]$parts[$i]
        if ($octets[$i] -gt 255) { return $null }
    }
    return , $octets
}

function Get-LdoDefenderPivotHextet {
    # Internal: the eight 16-bit numbers of an IPv6 address, which may end as an IPv4 one and
    # may write one run of zeros as ::; nothing when Text is not one.
    [OutputType([int[]])]
    param([AllowEmptyString()][string]$Text)

    $parts = [System.Collections.Generic.List[string]]::new([string[]]$Text.Split(':'))
    if ($parts.Count -lt 3) { return $null }
    $last = $parts[$parts.Count - 1]
    if ($last.Contains('.')) {
        $octets = Get-LdoDefenderPivotOctet -Text $last
        if ($null -eq $octets) { return $null }
        $parts.RemoveAt($parts.Count - 1)
        $parts.Add(('{0:x}' -f (($octets[0] -shl 8) -bor $octets[1])))
        $parts.Add(('{0:x}' -f (($octets[2] -shl 8) -bor $octets[3])))
    }
    if ($parts.Count -gt 9) { return $null }

    # An empty part that is not the first or the last is the ::, and there is at most one.
    $skip = -1
    for ($i = 1; $i -lt $parts.Count - 1; $i++) {
        if ($parts[$i] -ne '') { continue }
        if ($skip -ge 0) { return $null }
        $skip = $i
    }
    $high = $parts.Count
    $low = 0
    if ($skip -ge 0) {
        # A colon at either end is allowed only as part of the ::.
        $high = $skip
        $low = $parts.Count - $skip - 1
        if ($parts[0] -eq '') {
            $high--
            if ($high -gt 0) { return $null }
        }
        if ($parts[$parts.Count - 1] -eq '') {
            $low--
            if ($low -gt 0) { return $null }
        }
        if ($high + $low -gt 7) { return $null }
    }
    elseif ($parts.Count -ne 8) { return $null }

    $hextets = [int[]]::new(8)
    for ($i = 0; $i -lt $high + $low; $i++) {
        $from = if ($i -lt $high) { $i } else { $parts.Count - $high - $low + $i }
        $to = if ($i -lt $high) { $i } else { 8 - $high - $low + $i }
        if ($parts[$from] -cnotmatch '\A[0-9A-Fa-f]{1,4}\z') { return $null }
        $hextets[$to] = [Convert]::ToInt32($parts[$from], 16)
    }
    return , $hextets
}

function Format-LdoDefenderPivotHextet {
    # Internal: eight 16-bit numbers as an IPv6 address in its short form: hexadecimal in lower
    # case, with the longest run of two or more zeros, the first of equals, written as ::.
    [OutputType([string])]
    param([Parameter(Mandatory)][int[]]$Hextet)

    $bestStart = -1
    $bestLength = 0
    $start = -1
    $length = 0
    for ($i = 0; $i -lt 8; $i++) {
        if ($Hextet[$i] -ne 0) {
            $start = -1
            $length = 0
            continue
        }
        if ($start -lt 0) { $start = $i }
        $length++
        if ($length -gt $bestLength) {
            $bestStart = $start
            $bestLength = $length
        }
    }
    $written = @(foreach ($number in $Hextet) { '{0:x}' -f $number })
    if ($bestLength -lt 2) { return $written -join ':' }
    $before = @(for ($i = 0; $i -lt $bestStart; $i++) { $written[$i] })
    $after = @(for ($i = $bestStart + $bestLength; $i -lt 8; $i++) { $written[$i] })
    return ($before -join ':') + '::' + ($after -join ':')
}

function New-LdoDefenderPivotIndicator {
    # Internal: one value to look for: as it was given, the family of column that holds it, and
    # the spellings searched, in lower case.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Given, [Parameter(Mandatory)][string]$Family, [Parameter(Mandatory)][string[]]$Searched)

    return [pscustomobject]@{ Given = $Given; Family = $Family; Searched = $Searched }
}

function Get-LdoDefenderPivotAddress {
    # Internal: an address as an indicator: IPv4 as itself and as IPv6 writes it
    # (::ffff:203.0.113.7, which device events hold), IPv6 in its short form. An address is
    # read as the ldo CLI reads one, not by [System.Net.IPAddress], which takes 10.0.5,
    # 010.0.0.1 and 0x7f.0.0.1 for addresses and writes some IPv6 ones with a dotted end.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Text)

    $octets = $null
    $hextets = $null
    if ($Text -cmatch '\A[0-9A-Fa-f:.]{2,45}\z') {
        $octets = Get-LdoDefenderPivotOctet -Text $Text
        if ($null -eq $octets) { $hextets = Get-LdoDefenderPivotHextet -Text $Text }
    }
    if ($null -eq $octets -and $null -eq $hextets) {
        throw [LdoDefenderPivotError]::new("not an IP address: $Text", 'give one address, such as 203.0.113.7 or 2001:db8::1 (a range is not searched)')
    }
    if ($null -ne $hextets) {
        # ::ffff: and then an IPv4 address is that IPv4 address, as IPv6 writes it.
        $mapped = $hextets[5] -eq 0xFFFF -and @($hextets[0..4] | Where-Object { $_ -ne 0 }).Count -eq 0
        if (-not $mapped) {
            return New-LdoDefenderPivotIndicator -Given $Text -Family 'ip' -Searched @(Format-LdoDefenderPivotHextet -Hextet $hextets)
        }
        $octets = @(($hextets[6] -shr 8), ($hextets[6] -band 255), ($hextets[7] -shr 8), ($hextets[7] -band 255))
    }
    $plain = $octets -join '.'
    return New-LdoDefenderPivotIndicator -Given $Text -Family 'ip' -Searched @($plain, "::ffff:$plain")
}

function Get-LdoDefenderPivotHash {
    # Internal: a file's hash as an indicator: MD5, SHA-1 or SHA-256, by how long it is.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Text)

    $family = if ($Text -cmatch '\A[0-9A-Fa-f]+\z') { $script:PivotHashLengths[$Text.Length] } else { $null }
    if ($null -eq $family) {
        throw [LdoDefenderPivotError]::new("not an MD5, SHA-1 or SHA-256 hash: $Text", 'a hash is 32, 40 or 64 hexadecimal characters')
    }
    return New-LdoDefenderPivotIndicator -Given $Text -Family $family -Searched @($Text.ToLowerInvariant())
}

function Get-LdoDefenderPivotUser {
    # Internal: a user as an indicator, by user principal name, in the characters Entra ID
    # allows before the @ (and + and #, which guests' names have). Letters with accents are
    # left out: the query compares in lower case, and Kusto does not lower every letter as
    # .NET or Python does.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Text)

    if ($Text -cnotmatch '\A[A-Za-z0-9''._!#^~+-]{1,64}@[A-Za-z0-9.-]{1,255}\z') {
        throw [LdoDefenderPivotError]::new(
            "not a user principal name: $Text",
            "give the sign-in name, such as alice@contoso.example: letters without accents, digits and ' . _ - ! # ^ ~ + before the @")
    }
    return New-LdoDefenderPivotIndicator -Given $Text -Family 'user' -Searched @($Text.ToLowerInvariant())
}

function Get-LdoDefenderPivotIndicator {
    # Internal: the indicators Value names, each checked as Kind (ip, hash or user), without
    # repeats and in the order given. Refuses one that is not of the kind, none at all, and
    # more than one query takes.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][string]$Kind, [AllowEmptyCollection()][AllowEmptyString()][AllowNull()][string[]]$Value = @())

    if ($Kind -cnotin $script:PivotKinds.Keys) {
        throw [LdoDefenderPivotError]::new("unknown kind of indicator: $Kind", "use $($script:PivotKinds.Keys -join ', ')")
    }
    $found = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($given in $Value) {
        $text = "$given".Trim()
        if ($text -eq '') { continue }
        $indicator = switch -CaseSensitive ($Kind) {
            'ip' { Get-LdoDefenderPivotAddress -Text $text }
            'hash' { Get-LdoDefenderPivotHash -Text $text }
            'user' { Get-LdoDefenderPivotUser -Text $text }
        }
        if ($seen.Add($indicator.Searched[0])) { $found.Add($indicator) }
    }
    if ($found.Count -eq 0) { throw [LdoDefenderPivotError]::new('no indicators given') }
    if ($found.Count -gt $script:PivotMaxIndicators) {
        $invariant = [System.Globalization.CultureInfo]::InvariantCulture
        throw [LdoDefenderPivotError]::new(
            "$($found.Count.ToString('N0', $invariant)) indicators is more than one query looks for ($($script:PivotMaxIndicators.ToString('N0', $invariant)))",
            'split the list, and run it in parts')
    }
    return $found.ToArray()
}

function Get-LdoDefenderPivotSearch {
    # Internal: each table with a column for one of Family, in the tables' order: the table, the
    # column its events are dated by, its columns holding one value each, and those holding
    # several as text.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][string[]]$Family)

    foreach ($table in Get-LdoDefenderPivotTable) {
        $columns = @($table.Columns | Where-Object { $_.Family -cin $Family } | ForEach-Object { $_.Name })
        $lists = @($table.Lists | Where-Object { $_.Family -cin $Family } | ForEach-Object { $_.Name })
        if ($columns.Count + $lists.Count -gt 0) {
            [pscustomobject]@{ Table = $table.Table; Time = $table.Time; Columns = [string[]]$columns; Lists = [string[]]$lists }
        }
    }
}

function New-LdoDefenderPivotTableError {
    # Internal: what to say of a table named that cannot be searched: that it has no column of
    # this kind, or that there is no such table, with the one most likely meant.
    [OutputType([LdoDefenderPivotError])]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Kind, [AllowEmptyCollection()][string[]]$Searchable = @())

    $lowered = ConvertTo-LdoDefenderPivotLower -Text $Name
    $known = @(foreach ($table in Get-LdoDefenderPivotTable) { $table.Table })
    foreach ($table in $known) {
        if ((ConvertTo-LdoDefenderPivotLower -Text $table) -ceq $lowered) {
            return [LdoDefenderPivotError]::new("$table has no column for $($script:PivotCalled[$Kind])", "the tables that do: $($Searchable -join ', ')")
        }
    }
    $guess = Get-LdoDefenderPivotClosest -Word $Name -Name $Searchable
    if (-not $guess) { $guess = Get-LdoDefenderPivotClosest -Word $Name -Name $known }
    $hint = if ($guess) { "did you mean ${guess}?" } else { "use one of $($Searchable -join ', ')" }
    return [LdoDefenderPivotError]::new("no table called $Name", $hint)
}

function Select-LdoDefenderPivotSearch {
    # Internal: the searches for the tables Name names, whatever the case of A to Z, each once
    # and in the order named; all of them when none are named. Refuses a name that is no table,
    # and a table with no column of this kind.
    [OutputType([object[]])]
    param([AllowEmptyCollection()][object[]]$Search = @(), [AllowEmptyCollection()][string[]]$Name = @(), [Parameter(Mandatory)][string]$Kind)

    if ($Name.Count -eq 0) { return $Search }
    $byName = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    foreach ($candidate in $Search) { $byName[(ConvertTo-LdoDefenderPivotLower -Text $candidate.Table)] = $candidate }
    $wanted = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($given in $Name) {
        $found = $null
        if (-not $byName.TryGetValue((ConvertTo-LdoDefenderPivotLower -Text $given), [ref]$found)) {
            throw (New-LdoDefenderPivotTableError -Name $given -Kind $Kind -Searchable @(foreach ($candidate in $Search) { $candidate.Table }))
        }
        if ($seen.Add($found.Table)) { $wanted.Add($found) }
    }
    return $wanted.ToArray()
}

function ConvertTo-LdoDefenderPivotList {
    # Internal: values as a KQL dynamic array of strings. Each is written between double quotes
    # as it is, which is right only for what the readers above let through: printable ASCII
    # with no double quote and no backslash. Anything else is refused here too.
    [OutputType([string])]
    param([Parameter(Mandatory)][string[]]$Value)

    foreach ($text in $Value) {
        if ($text -cnotmatch '\A[\x20\x21\x23-\x5B\x5D-\x7E]+\z') { throw "not a value to put in a query: $text" }
    }
    return '[' + (@(foreach ($text in $Value) { '"' + $text + '"' }) -join ', ') + ']'
}

function ConvertTo-LdoDefenderPivotTime {
    # Internal: a moment as KQL writes one, in UTC.
    [OutputType([string])]
    param([Parameter(Mandatory)][datetime]$Moment)

    $written = $Moment.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    return "datetime($written)"
}

function Get-LdoDefenderPivotDated {
    # Internal: the lines giving each of a table's rows its time as At, and keeping those from
    # Start up to End. More is added to the first, for a column read beside the time.
    [OutputType([string[]])]
    param([Parameter(Mandatory)][object]$Search, [Nullable[datetime]]$Start, [Nullable[datetime]]$End, [string]$More = '')

    if ($null -eq $Search.Time) { return , @("| extend At = datetime(null)$More") }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(('| extend At = column_ifexists("{0}", datetime(null)){1}' -f $Search.Time, $More))
    $bounds = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $Start) { $bounds.Add("At >= $(ConvertTo-LdoDefenderPivotTime -Moment $Start)") }
    if ($null -ne $End) { $bounds.Add("At < $(ConvertTo-LdoDefenderPivotTime -Moment $End)") }
    if ($bounds.Count -gt 0) { $lines.Add("| where $($bounds -join ' and ')") }
    return , $lines.ToArray()
}

function Get-LdoDefenderPivotColumnPart {
    # Internal: the part of the query for one table's rows with an indicator in a column that
    # holds one value: a row for each indicator and column. The table is read once, however
    # many columns it has.
    [OutputType([string])]
    param([Parameter(Mandatory)][object]$Search, [Nullable[datetime]]$Start, [Nullable[datetime]]$End)

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add($Search.Table)
    $lines.AddRange([string[]](Get-LdoDefenderPivotDated -Search $Search -Start $Start -End $End))
    $read = @(foreach ($column in $Search.Columns) { 'column_ifexists("{0}", "")' -f $column })
    $lines.Add('| where ' + (@(foreach ($value in $read) { "$value in~ (indicators)" }) -join "`n            or "))
    if ($Search.Columns.Count -eq 1) {
        $lines.Add(('| {0} by Indicator = tolower({1}), Table = "{2}", Column = "{3}"' -f $script:PivotSummary, $read[0], $Search.Table, $Search.Columns[0]))
        return '(' + ($lines -join "`n        ") + ')'
    }
    $pairs = @(for ($i = 0; $i -lt $read.Count; $i++) { 'pack_array("{0}", {1})' -f $Search.Columns[$i], $read[$i] })
    $lines.Add("| mv-expand Hit = pack_array(`n            " + ($pairs -join ",`n            ") + ')')
    $lines.Add('| extend Column = tostring(Hit[0]), Indicator = tolower(tostring(Hit[1]))')
    $lines.Add('| where Indicator in (indicators)')
    $lines.Add(('| {0} by Indicator, Table = "{1}", Column' -f $script:PivotSummary, $Search.Table))
    return '(' + ($lines -join "`n        ") + ')'
}

function Get-LdoDefenderPivotListPart {
    # Internal: the part of the query for one table's rows with an indicator among the several
    # values Column holds as text: found by word, so 10.0.0.5 is not found in 10.0.0.50.
    [OutputType([string])]
    param([Parameter(Mandatory)][object]$Search, [Parameter(Mandatory)][string]$Column, [Nullable[datetime]]$Start, [Nullable[datetime]]$End)

    $more = ', Text = tostring(column_ifexists("{0}", ""))' -f $Column
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add($Search.Table)
    $lines.AddRange([string[]](Get-LdoDefenderPivotDated -Search $Search -Start $Start -End $End -More $more))
    $lines.Add('| where Text has_any (terms)')
    $lines.Add('| mv-apply Indicator = terms to typeof(string) on (where Text has Indicator)')
    $lines.Add(('| {0} by Indicator, Table = "{1}", Column = "{2}"' -f $script:PivotSummary, $Search.Table, $Column))
    return '(' + ($lines -join "`n        ") + ')'
}

function Get-LdoDefenderPivotQuery {
    # Internal: the KQL looking for the indicators in each of the searches from Start up to
    # End. Each table answers twice: once with the columns it has (Found), once with a row for
    # each indicator and column it was seen in.
    [OutputType([string])]
    param([Parameter(Mandatory)][object[]]$Indicator, [Parameter(Mandatory)][object[]]$Search, [Nullable[datetime]]$Start, [Nullable[datetime]]$End)

    $lines = [System.Collections.Generic.List[string]]::new()
    $spellings = @(foreach ($one in $Indicator) { $one.Searched })
    $lines.Add("let indicators = dynamic($(ConvertTo-LdoDefenderPivotList -Value $spellings));")
    if (@($Search | Where-Object { $_.Lists.Count -gt 0 }).Count -gt 0) {
        # Text holding several values is searched by word, which finds an address however it
        # is written, so each indicator's first spelling is enough there.
        $terms = @(foreach ($one in $Indicator) { $one.Searched[0] })
        $lines.Add("let terms = dynamic($(ConvertTo-LdoDefenderPivotList -Value $terms));")
    }
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add("($script:PivotAnswer)")
    foreach ($one in $Search) {
        $parts.Add(('({0} | getschema | summarize Found = strcat_array(make_list(ColumnName), ",") | project Table = "{0}", Found)' -f $one.Table))
        if ($one.Columns.Count -gt 0) { $parts.Add((Get-LdoDefenderPivotColumnPart -Search $one -Start $Start -End $End)) }
        foreach ($column in $one.Lists) { $parts.Add((Get-LdoDefenderPivotListPart -Search $one -Column $column -Start $Start -End $End)) }
    }
    $lines.Add('union isfuzzy=true')
    $lines.Add((@(foreach ($part in $parts) { "    $part" }) -join ",`n"))
    return $lines -join "`n"
}

function Get-LdoDefenderPivotPlan {
    # Internal: the search for Value of Kind from Start up to End, over the tables with a
    # column for it, or just the tables Table names: the indicators, each table's columns, the
    # window and the query.
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Kind,
        [AllowEmptyCollection()][AllowEmptyString()][AllowNull()][string[]]$Value = @(),
        [AllowEmptyCollection()][AllowNull()][string[]]$Table = @(),
        [Nullable[datetime]]$Start,
        [Nullable[datetime]]$End
    )

    $indicators = @(Get-LdoDefenderPivotIndicator -Kind $Kind -Value $Value)
    $families = @(foreach ($one in $indicators) { $one.Family }) | Select-Object -Unique
    $everywhere = @(Get-LdoDefenderPivotSearch -Family $families)
    $searches = @(Select-LdoDefenderPivotSearch -Search $everywhere -Name @($Table | Where-Object { $null -ne $_ }) -Kind $Kind)
    return [pscustomobject]@{
        Kind = $Kind
        Indicators = $indicators
        Searches = $searches
        Start = $Start
        End = $End
        Query = Get-LdoDefenderPivotQuery -Indicator $indicators -Search $searches -Start $Start -End $End
    }
}

function Get-LdoDefenderPivotField {
    # Internal: a row's value called Name, whether the row is an object, as Graph's replies
    # are read, or a dictionary; nothing when it has none.
    [OutputType([object])]
    param([Parameter(Mandatory)][object]$Row, [Parameter(Mandatory)][string]$Name)

    if ($Row -is [System.Collections.IDictionary]) {
        if ($Row.Contains($Name)) { return $Row[$Name] }
        return $null
    }
    $property = $Row.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function ConvertTo-LdoDefenderPivotMoment {
    # Internal: a time in a reply as a UTC [datetime], whether it came as text or was already
    # read as a date; nothing when it is missing, unreadable or a "not known" date before 1900.
    [OutputType([Nullable[datetime]])]
    param([AllowNull()][object]$Value)

    $moment = $null
    if ($Value -is [datetime]) {
        $moment = if ($Value.Kind -eq [System.DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc) } else { $Value.ToUniversalTime() }
    }
    elseif ($Value -is [datetimeoffset]) { $moment = $Value.UtcDateTime }
    elseif ($Value -is [string] -and $Value.Trim() -ne '') {
        $parsed = [datetimeoffset]::MinValue
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
        if ([datetimeoffset]::TryParse($Value.Trim(), [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { $moment = $parsed.UtcDateTime }
    }
    if ($null -eq $moment -or $moment.Year -lt 1900) { return $null }
    return $moment
}

function ConvertTo-LdoDefenderPivotCount {
    # Internal: a count in a reply as a whole number: a number, or digits as text; else 0.
    [OutputType([long])]
    param([AllowNull()][object]$Value)

    if ($Value -is [string]) {
        if ($Value.Trim() -cmatch '\A[0-9]+\z') { return [long]$Value.Trim() }
        return [long]0
    }
    foreach ($type in [byte], [int16], [int], [long], [single], [double], [decimal]) {
        if ($Value -is $type) { return [long][Math]::Truncate([decimal]$Value) }
    }
    return [long]0
}

function Get-LdoDefenderPivotNameKey {
    # Internal: a table's or a column's name as the parts it is ordered by, as the ldo CLI's
    # sorting orders a name: without the case of A to Z, and with each run of digits as a
    # number, so SHA1 comes before SHA256. The parts take turns: letters, then digits.
    [OutputType([string[]])]
    param([AllowEmptyString()][string]$Name)

    return , [regex]::Split((ConvertTo-LdoDefenderPivotLower -Text $Name.Trim()), '([0-9]+)')
}

function Compare-LdoDefenderPivotName {
    # Internal: which of two names' keys comes first: below 0 for First, above for Second.
    [OutputType([int])]
    param([AllowEmptyCollection()][string[]]$First, [AllowEmptyCollection()][string[]]$Second)

    for ($i = 0; $i -lt [Math]::Min($First.Count, $Second.Count); $i++) {
        $order = if ($i % 2 -eq 1) { [bigint]::Compare([bigint]::Parse($First[$i]), [bigint]::Parse($Second[$i])) }
        else { [string]::CompareOrdinal($First[$i], $Second[$i]) }
        if ($order -ne 0) { return $order }
    }
    return $First.Count - $Second.Count
}

function Compare-LdoDefenderPivotSighting {
    # Internal: which of two sightings comes first: in the order their indicators were given,
    # each indicator's newest first with those of no time after, then by table, then by column,
    # and last as they came.
    [OutputType([int])]
    param([Parameter(Mandatory)][object]$First, [Parameter(Mandatory)][object]$Second)

    if ($First.Order -ne $Second.Order) { return $First.Order - $Second.Order }
    $firstSeen = $First.Sighting.LastSeen
    $secondSeen = $Second.Sighting.LastSeen
    if ($null -eq $firstSeen -and $null -ne $secondSeen) { return 1 }
    if ($null -ne $firstSeen -and $null -eq $secondSeen) { return -1 }
    if ($null -ne $firstSeen -and $firstSeen -ne $secondSeen) { return [datetime]::Compare($secondSeen, $firstSeen) }
    $order = Compare-LdoDefenderPivotName -First $First.TableKey -Second $Second.TableKey
    if ($order -ne 0) { return $order }
    $order = Compare-LdoDefenderPivotName -First $First.ColumnKey -Second $Second.ColumnKey
    if ($order -ne 0) { return $order }
    return $First.Position - $Second.Position
}

function Get-LdoDefenderPivotSighting {
    # Internal: the rows of a reply that are sightings, one for each indicator, table and
    # column: the spellings of one indicator are added together. In the order the indicators
    # were given, each indicator's newest first.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][object[]]$Indicator, [AllowEmptyCollection()][AllowNull()][object[]]$Row = @())

    $bySpelling = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $order = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    foreach ($one in $Indicator) {
        $order[$one.Given] = $order.Count
        foreach ($spelling in $one.Searched) { $bySpelling[$spelling] = $one }
    }
    $merged = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($one in $Row) {
        if ($null -eq $one) { continue }
        $asked = $null
        # A row naming no indicator asked for is not a sighting: a table's answer about its
        # columns names none.
        if (-not $bySpelling.TryGetValue("$(Get-LdoDefenderPivotField -Row $one -Name 'Indicator')".ToLowerInvariant(), [ref]$asked)) { continue }
        $table = "$(Get-LdoDefenderPivotField -Row $one -Name 'Table')"
        $column = "$(Get-LdoDefenderPivotField -Row $one -Name 'Column')"
        $events = ConvertTo-LdoDefenderPivotCount -Value (Get-LdoDefenderPivotField -Row $one -Name 'Events')
        $first = ConvertTo-LdoDefenderPivotMoment -Value (Get-LdoDefenderPivotField -Row $one -Name 'FirstSeen')
        $last = ConvertTo-LdoDefenderPivotMoment -Value (Get-LdoDefenderPivotField -Row $one -Name 'LastSeen')
        $key = "$($asked.Given)`n$table`n$column"
        $entry = $null
        if ($merged.TryGetValue($key, [ref]$entry)) {
            $sighting = $entry.Sighting
            $sighting.Events += $events
            if ($null -ne $first -and ($null -eq $sighting.FirstSeen -or $first -lt $sighting.FirstSeen)) { $sighting.FirstSeen = $first }
            if ($null -ne $last -and ($null -eq $sighting.LastSeen -or $last -gt $sighting.LastSeen)) { $sighting.LastSeen = $last }
            continue
        }
        $entry = [pscustomobject]@{
            Sighting = [pscustomobject]@{ Indicator = $asked.Given; Kind = $asked.Family; Table = $table; Column = $column; Events = $events; FirstSeen = $first; LastSeen = $last }
            Order = $order[$asked.Given]
            TableKey = Get-LdoDefenderPivotNameKey -Name $table
            ColumnKey = Get-LdoDefenderPivotNameKey -Name $column
            Position = $entries.Count
        }
        $merged[$key] = $entry
        $entries.Add($entry)
    }
    $entries.Sort([System.Comparison[object]] { param($first, $second) Compare-LdoDefenderPivotSighting -First $first -Second $second })
    return @(foreach ($entry in $entries) { $entry.Sighting })
}

function Read-LdoDefenderPivotResult {
    # Internal: the rows the service answered a plan's query with, as what was found and what
    # was really searched: the sightings, each table the tenant answered for with the columns it
    # has, the tables it does not have, the columns its tables lack (as Table.Column), and the
    # indicators seen nowhere.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object]$Plan, [AllowEmptyCollection()][AllowNull()][object[]]$Row = @())

    $has = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.HashSet[string]]]::new([System.StringComparer]::Ordinal)
    foreach ($one in $Row) {
        if ($null -eq $one) { continue }
        $columns = "$(Get-LdoDefenderPivotField -Row $one -Name 'Found')"
        if ($columns -ne '') {
            $has["$(Get-LdoDefenderPivotField -Row $one -Name 'Table')"] = [System.Collections.Generic.HashSet[string]]::new([string[]]$columns.Split(','), [System.StringComparer]::Ordinal)
        }
    }
    $searched = [System.Collections.Generic.List[object]]::new()
    $missingTables = [System.Collections.Generic.List[string]]::new()
    $missingColumns = [System.Collections.Generic.List[string]]::new()
    foreach ($search in $Plan.Searches) {
        $there = $null
        if (-not $has.TryGetValue($search.Table, [ref]$there)) {
            $missingTables.Add($search.Table)
            continue
        }
        if ($null -ne $search.Time -and -not $there.Contains($search.Time)) {
            # Without its time no row is inside the window, so nothing here was searched.
            $missingColumns.Add("$($search.Table).$($search.Time)")
            continue
        }
        # A column the table has under another spelling (IpAddress for IPAddress) is not
        # lacking: the schema holds both, since Defender and a Sentinel workspace spell some
        # differently.
        $spelt = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($column in $there) { [void]$spelt.Add((ConvertTo-LdoDefenderPivotLower -Text $column)) }
        foreach ($column in @($search.Columns) + @($search.Lists)) {
            if (-not $there.Contains($column) -and -not $spelt.Contains((ConvertTo-LdoDefenderPivotLower -Text $column))) { $missingColumns.Add("$($search.Table).$column") }
        }
        $columns = [string[]]@($search.Columns | Where-Object { $there.Contains($_) })
        $lists = [string[]]@($search.Lists | Where-Object { $there.Contains($_) })
        if ($columns.Count + $lists.Count -gt 0) {
            $searched.Add([pscustomobject]@{ Table = $search.Table; Time = $search.Time; Columns = $columns; Lists = $lists })
        }
    }
    $sightings = @(Get-LdoDefenderPivotSighting -Indicator $Plan.Indicators -Row $Row)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($sighting in $sightings) { [void]$seen.Add($sighting.Indicator) }
    return [pscustomobject]@{
        Kind = $Plan.Kind
        Sightings = $sightings
        Searched = $searched.ToArray()
        MissingTables = $missingTables.ToArray()
        MissingColumns = $missingColumns.ToArray()
        NotSeen = [string[]]@(foreach ($one in $Plan.Indicators) { if (-not $seen.Contains($one.Given)) { $one.Given } })
        Start = $Plan.Start
        End = $Plan.End
        Query = $Plan.Query
    }
}

function Write-LdoDefenderPivotSummary {
    # Internal: says, through the log, what a pivot looked for, where, and how much of it was
    # found, and warns of what may have hidden a sighting: columns the tenant's tables lack, and
    # time before what advanced hunting keeps.
    [OutputType([void])]
    param([Parameter(Mandatory)][object]$Plan, [Parameter(Mandatory)][object]$Found, [Parameter(Mandatory)][datetime]$Now)

    $columns = 0
    foreach ($search in $Found.Searched) { $columns += $search.Columns.Count + $search.Lists.Count }
    $seen = $Plan.Indicators.Count - $Found.NotSeen.Count
    Write-LdoLog -Level INFO -Message "$seen of $($Plan.Indicators.Count) indicator(s) seen: searched $columns column(s) in $($Found.Searched.Count) table(s)."
    if ($Found.NotSeen.Count -gt 0) {
        $shown = @($Found.NotSeen | Select-Object -First 10) -join ', '
        $more = $Found.NotSeen.Count - 10
        if ($more -gt 0) { $shown = "$shown and $more more" }
        Write-LdoLog -Level INFO -Message "Not seen: $shown"
    }
    if ($Found.MissingTables.Count -gt 0) {
        Write-LdoLog -Level INFO -Message "Not in this tenant, so not searched: $($Found.MissingTables -join ', ')"
    }
    if ($Found.MissingColumns.Count -gt 0) {
        Write-LdoLog -Level WARN -Message "Not in this tenant's tables, so not searched: $($Found.MissingColumns -join ', ')"
    }
    # A window worked out a moment ago is a moment older than it was asked to be.
    $kept = $Now.ToUniversalTime().AddDays(-$script:PivotRetentionDays).AddMinutes(-5)
    if ($null -eq $Plan.Start -or $Plan.Start.ToUniversalTime() -lt $kept) {
        Write-LdoLog -Level WARN -Message "Advanced hunting keeps $script:PivotRetentionDays days of events, so nothing older is here."
    }
}

function Invoke-LdoDefenderPivot {
    <#
    .SYNOPSIS
        Says where an IP address, a file's hash or a user has been seen in Microsoft Defender XDR.

    .DESCRIPTION
        Writes and runs one advanced hunting query over every Defender XDR table with a column
        for the kind of indicator: an address in RemoteIP, IPAddress, SenderIPv4 and the rest,
        a hash in SHA256 and InitiatingProcessSHA256, a user in AccountUpn. Returns one object
        for each indicator, table and column it was seen in, with how many events and the first
        and last of them. Give several indicators to sweep a list with one query.

        An IPv4 address is also looked for as IPv6 writes it (::ffff:203.0.113.7), which device
        events hold, and the two are counted as one. Hashes and users match whatever their
        case. A table or a column the tenant does not have is skipped and named in the log, so
        "not seen" is never said of somewhere that was not searched; when none of the tables
        could be searched, it throws.

        It only reads. The query runs through Invoke-LdoDefenderHuntingQuery, so it needs an Az
        context with Graph permission to run hunting queries (ThreatHunting.Read.All), and it
        counts against the tenant's hunting quota. The twin of the ldo CLI's 'ldo xdr pivot',
        writing the same query.

    .PARAMETER Kind
        What the indicators are: ip, hash (MD5, SHA-1 or SHA-256, told apart by length) or user
        (a user principal name).

    .PARAMETER Indicator
        The indicators, up to 1000. Accepts pipeline input. One given twice is looked for once.

    .PARAMETER Table
        Only these tables. Defaults to every table with a column for the kind.

    .PARAMETER Start
        Look from this time. Defaults to 7 days ago; advanced hunting keeps 30 days. A time
        with no zone is read as local time.

    .PARAMETER End
        Look up to, and not including, this time. Defaults to no end.

    .PARAMETER ShowQuery
        Return the KQL query as text, and run nothing.

    .PARAMETER Detailed
        Return one object with the sightings and what was searched: Sightings, Searched (each
        table with the columns the tenant has), MissingTables, MissingColumns, NotSeen, and the
        Query that was run.

    .PARAMETER ApiVersion
        Graph API version. Defaults to v1.0.

    .PARAMETER MaxRetries
        Maximum attempts per call. Defaults to 5.

    .EXAMPLE
        Invoke-LdoDefenderPivot -Kind ip -Indicator 203.0.113.7

    .EXAMPLE
        Get-Content ./hashes.txt | Invoke-LdoDefenderPivot -Kind hash -Start (Get-Date).AddDays(-30)

    .EXAMPLE
        Invoke-LdoDefenderPivot -Kind user -Indicator alice@contoso.example -Table IdentityLogonEvents -ShowQuery

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each sighting, with Indicator,
        Kind, Table, Column, Events, FirstSeen and LastSeen (UTC); one object in all with
        -Detailed. System.String with -ShowQuery.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject], [string])]
    param(
        [Parameter(Mandatory, Position = 0)][ValidateSet('ip', 'hash', 'user')][string]$Kind,
        [Parameter(Mandatory, Position = 1, ValueFromPipeline)][AllowEmptyString()][string[]]$Indicator,
        [ValidateNotNullOrEmpty()][string[]]$Table = @(),
        [datetime]$Start,
        [datetime]$End,
        [switch]$ShowQuery,
        [switch]$Detailed,
        [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'v1.0',
        [int]$MaxRetries = 5
    )

    begin {
        $given = [System.Collections.Generic.List[string]]::new()
    }
    process {
        foreach ($value in $Indicator) { $given.Add($value) }
    }
    end {
        $now = Get-Date
        $window = @{ Start = $now.AddDays(-$script:PivotDefaultDays) }
        if ($PSBoundParameters.ContainsKey('Start')) { $window.Start = $Start }
        if ($PSBoundParameters.ContainsKey('End')) { $window.End = $End }
        $plan = Get-LdoDefenderPivotPlan -Kind $Kind.ToLowerInvariant() -Value $given.ToArray() -Table $Table @window
        if ($ShowQuery) { return $plan.Query }

        Write-LdoLog -Level INFO -Message "Looking for $($plan.Indicators.Count) indicator(s) in $($plan.Searches.Count) Defender table(s)."
        $rows = @(Invoke-LdoDefenderHuntingQuery -Query $plan.Query -ApiVersion $ApiVersion -MaxRetries $MaxRetries)
        $found = Read-LdoDefenderPivotResult -Plan $plan -Row $rows
        if ($found.Searched.Count -eq 0) {
            throw [LdoDefenderPivotError]::new(
                "none of the tables to search are in this tenant: $(@(foreach ($search in $plan.Searches) { $search.Table }) -join ', ')",
                'name a table it has with -Table, or check the Az context is for the right tenant')
        }
        Write-LdoDefenderPivotSummary -Plan $plan -Found $found -Now $now
        if ($Detailed) { return $found }
        return $found.Sightings
    }
}

# ---------------------------------------------------------------------------------------------
# Incidents (Graph security API): changing them
# ---------------------------------------------------------------------------------------------

class LdoDefenderIncidentError : System.Exception {
    # Something asked of an incident that cannot be done: a value that is not one, parts that do
    # not go together, more incidents than one run changes. Reason says what is wrong and Hint
    # what to do; the message holds both, as ldo prints them.
    [string]$Reason
    [string]$Hint

    LdoDefenderIncidentError([string]$reason) : base($reason) {
        $this.Reason = $reason
        $this.Hint = ''
    }

    LdoDefenderIncidentError([string]$reason, [string]$hint) : base("$reason ($hint)") {
        $this.Reason = $reason
        $this.Hint = $hint
    }
}

# The most incidents one run changes unless told: a slip in a list is caught before it is a
# hundred incidents closed.
$script:IncidentMaxChanges = 20
# Graph's value for a classification, or a determination, that has not been set.
$script:IncidentNotSet = 'unknown'
# The statuses a person may give an incident. Graph has two more: redirected, which it gives an
# incident merged into another, and awaitingAction, which only Defender Experts set.
$script:IncidentStatuses = @('active', 'inProgress', 'resolved')
# The determinations each classification takes, as the Defender portal offers them. The names
# are Graph's, letter for letter, so they are looked up with their case.
$script:IncidentDeterminations = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$script:IncidentDeterminations['truePositive'] = @('multiStagedAttack', 'maliciousUserActivity', 'compromisedAccount', 'malware', 'phishing', 'unwantedSoftware', 'other')
$script:IncidentDeterminations['informationalExpectedActivity'] = @('securityTesting', 'lineOfBusinessApplication', 'confirmedActivity', 'other')
$script:IncidentDeterminations['falsePositive'] = @('notMalicious', 'notEnoughDataToValidate', 'other')
# What Set-LdoDefenderIncident's -Classification takes, and Graph's value for each.
$script:IncidentClassifications = @{ TruePositive = 'truePositive'; InformationalExpectedActivity = 'informationalExpectedActivity'; FalsePositive = 'falsePositive'; NotSet = 'unknown' }
# The order a PATCH's properties are written in.
$script:IncidentSent = @('assignedTo', 'status', 'classification', 'determination', 'resolvingComment', 'customTags')
# How Graph wants a comment named when one is added.
$script:IncidentCommentType = 'microsoft.graph.security.alertComment'
# A body is sent as UTF-8 whatever the version of PowerShell, so a comment keeps its letters.
$script:IncidentContentType = 'application/json; charset=utf-8'
$script:IncidentWriteHint = 'changing an incident needs SecurityIncident.ReadWrite.All on the Graph token, and a role that may manage incidents, such as Security Operator'

function Get-LdoDefenderIncidentField {
    # Internal: one property of an incident, or of a comment, as Graph gave it: from the object a
    # reply is read into, or from a dictionary. Nothing when it is not there.
    [OutputType([object])]
    param($Record, [Parameter(Mandatory)][string]$Name)

    if ($null -eq $Record) { return $null }
    if ($Record -is [System.Collections.IDictionary]) {
        if ($Record.Contains($Name)) { return , $Record[$Name] }
        return $null
    }
    $property = $Record.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return , $property.Value
}

function ConvertTo-LdoDefenderIncident {
    # Internal: what changing an incident reads of it: who has it, where it stands, what it was,
    # the tags people gave it (not Defender's own), why it was resolved, what its comments say
    # and the incident it was merged into. Text that Graph leaves out is empty.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Record)

    $read = @{}
    foreach ($name in @('id', 'displayName', 'status', 'assignedTo', 'classification', 'determination', 'resolvingComment', 'redirectIncidentId')) {
        $value = Get-LdoDefenderIncidentField -Record $Record -Name $name
        $read[$name] = if ($null -eq $value) { '' } else { [string]$value }
    }
    $tags = [System.Collections.Generic.List[string]]::new()
    $given = Get-LdoDefenderIncidentField -Record $Record -Name 'customTags'
    if ($null -ne $given) { foreach ($tag in @($given)) { $tags.Add([string]$tag) } }
    $said = [System.Collections.Generic.List[string]]::new()
    $comments = Get-LdoDefenderIncidentField -Record $Record -Name 'comments'
    if ($null -ne $comments) {
        foreach ($comment in @($comments)) {
            $text = Get-LdoDefenderIncidentField -Record $comment -Name 'comment'
            $said.Add($(if ($null -eq $text) { '' } else { [string]$text }))
        }
    }
    return [pscustomobject]@{
        Id = $read['id']
        Title = $read['displayName']
        Status = $read['status']
        AssignedTo = $read['assignedTo']
        Classification = $read['classification']
        Determination = $read['determination']
        ResolvingComment = $read['resolvingComment']
        RedirectedTo = $read['redirectIncidentId']
        CustomTags = $tags.ToArray()
        Comments = $said.ToArray()
    }
}

function ConvertTo-LdoDefenderIncidentId {
    # Internal: an incident's id, once it is one: it goes into the address. Written one way, so
    # that 007 and 7 are the same incident.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Id)

    $text = $Id.Trim()
    if ($text -cnotmatch '\A[0-9]+\z') {
        throw [LdoDefenderIncidentError]::new("'$Id' is not an incident id (they are numbers)")
    }
    $number = $text.TrimStart('0')
    if ($number.Length -eq 0) { return '0' }
    return $number
}

function Get-LdoDefenderIncidentLine {
    # Internal: Value trimmed, when it is one line of text.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string]$What)

    $text = $Value.Trim()
    if ($text -cmatch '[\x00-\x1f\x7f]') { throw [LdoDefenderIncidentError]::new("$What is one line of text") }
    return $text
}

function Get-LdoDefenderIncidentText {
    # Internal: Value trimmed, when there is something in it.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string]$What)

    $text = $Value.Trim()
    if ($text.Length -eq 0) { throw [LdoDefenderIncidentError]::new("$What cannot be empty") }
    return $text
}

function Get-LdoDefenderIncidentTag {
    # Internal: the tags, trimmed, once each in the order given. A tag is matched as it is
    # written, capitals and all.
    [OutputType([string[]])]
    param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Tag = @())

    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $kept = [System.Collections.Generic.List[string]]::new()
    foreach ($one in $Tag) {
        $text = Get-LdoDefenderIncidentLine -Value $one -What 'a tag'
        if ($text.Length -eq 0) { throw [LdoDefenderIncidentError]::new('a tag cannot be empty') }
        if ($seen.Add($text)) { $kept.Add($text) }
    }
    return , $kept.ToArray()
}

function Assert-LdoDefenderIncidentClassification {
    # Internal: a classification and its determination go together, as the portal offers them.
    [OutputType([void])]
    param($Classification, $Determination)

    if ($null -eq $Classification) {
        if ($null -ne $Determination) { throw [LdoDefenderIncidentError]::new('a determination needs its classification') }
        return
    }
    if ($Classification -ceq $script:IncidentNotSet) {
        if ($null -ne $Determination -and $Determination -cne $script:IncidentNotSet) {
            throw [LdoDefenderIncidentError]::new('an incident with no classification has no determination')
        }
        return
    }
    if (-not $script:IncidentDeterminations.Contains([string]$Classification)) {
        throw [LdoDefenderIncidentError]::new("unknown classification '$Classification'")
    }
    $allowed = @($script:IncidentDeterminations[[string]$Classification])
    $hint = "it takes one of $($allowed -join ', ')"
    if ($null -eq $Determination) { throw [LdoDefenderIncidentError]::new("$Classification needs its determination", $hint) }
    if ($allowed -cnotcontains $Determination) {
        throw [LdoDefenderIncidentError]::new("'$Determination' is not a determination of $Classification", $hint)
    }
}

function Resolve-LdoDefenderIncidentAsk {
    # Internal: what is asked of an incident, with its text trimmed, once it is something Graph
    # would take. Asked holds, in Graph's values, assigned_to (empty for nobody), status,
    # classification, determination, resolving_comment, add_tags, remove_tags and comment, each
    # left out, or nothing, when it is not asked about. Throws for nothing asked, a value that is
    # not one, or parts that do not go together. The ldo CLI checks the same, in the same order.
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Asked)

    $given = @{}
    foreach ($name in @('assigned_to', 'status', 'classification', 'determination', 'resolving_comment', 'comment')) {
        $given[$name] = if ($Asked.Contains($name)) { $Asked[$name] } else { $null }
    }
    $add = @(if ($Asked.Contains('add_tags') -and $null -ne $Asked['add_tags']) { $Asked['add_tags'] })
    $remove = @(if ($Asked.Contains('remove_tags') -and $null -ne $Asked['remove_tags']) { $Asked['remove_tags'] })
    $anything = @($given.Values | Where-Object { $null -ne $_ }).Count + $add.Count + $remove.Count
    if ($anything -eq 0) { throw [LdoDefenderIncidentError]::new('nothing to change') }

    $wanted = [ordered]@{
        assigned_to = $null
        status = $given['status']
        classification = $given['classification']
        determination = $given['determination']
        resolving_comment = $null
        add_tags = @()
        remove_tags = @()
        comment = $null
    }
    if ($null -ne $given['assigned_to']) { $wanted['assigned_to'] = Get-LdoDefenderIncidentLine -Value ([string]$given['assigned_to']) -What 'an owner' }
    if ($null -ne $given['resolving_comment']) {
        $wanted['resolving_comment'] = Get-LdoDefenderIncidentText -Value ([string]$given['resolving_comment']) -What 'the reason an incident was resolved'
    }
    $wanted['add_tags'] = Get-LdoDefenderIncidentTag -Tag ([string[]]$add)
    $wanted['remove_tags'] = Get-LdoDefenderIncidentTag -Tag ([string[]]$remove)
    if ($null -ne $given['comment']) { $wanted['comment'] = Get-LdoDefenderIncidentText -Value ([string]$given['comment']) -What 'a comment' }

    if ($null -ne $wanted['status'] -and $script:IncidentStatuses -cnotcontains $wanted['status']) {
        throw [LdoDefenderIncidentError]::new("an incident cannot be given the status '$($wanted['status'])'")
    }
    Assert-LdoDefenderIncidentClassification -Classification $wanted['classification'] -Determination $wanted['determination']
    if ($null -ne $wanted['resolving_comment'] -and $wanted['status'] -cne 'resolved') {
        throw [LdoDefenderIncidentError]::new('only an incident being resolved takes the reason it was resolved')
    }
    $both = @(foreach ($tag in $wanted['add_tags']) { if ($wanted['remove_tags'] -ccontains $tag) { $tag } })
    if ($both.Count -gt 0) { throw [LdoDefenderIncidentError]::new("a tag cannot be both added and removed: $($both -join ', ')") }
    return $wanted
}

function Test-LdoDefenderIncidentSame {
    # Internal: whether a value of an incident is as asked already: both nothing, the same text
    # letter for letter, or the same tags in the same order.
    [OutputType([bool])]
    param($Before, $After)

    if ($null -eq $Before -or $null -eq $After) { return ($null -eq $Before -and $null -eq $After) }
    if ($Before -is [array] -or $After -is [array]) {
        $left = @($Before)
        $right = @($After)
        if ($left.Count -ne $right.Count) { return $false }
        for ($i = 0; $i -lt $left.Count; $i++) {
            if (-not [string]::Equals([string]$left[$i], [string]$right[$i], [System.StringComparison]::Ordinal)) { return $false }
        }
        return $true
    }
    return [string]::Equals([string]$Before, [string]$After, [System.StringComparison]::Ordinal)
}

function Get-LdoDefenderIncidentAskedValue {
    # Internal: each thing asked about: its name, the property Graph calls it, and its value as
    # the incident has it and as it was asked for. Something not asked about is not here.
    [OutputType([object[]])]
    param([Parameter(Mandatory)]$Found, [Parameter(Mandatory)][System.Collections.IDictionary]$Wanted)

    $values = [System.Collections.Generic.List[object]]::new()
    if ($null -ne $Wanted['assigned_to']) {
        $owner = if ($Found.AssignedTo.Length -gt 0) { $Found.AssignedTo } else { $null }
        $askedFor = if ($Wanted['assigned_to'].Length -gt 0) { $Wanted['assigned_to'] } else { $null }
        # The same name, whatever the case of its letters, is the owner it has.
        if ((ConvertTo-LdoDefenderPivotLower -Text "$owner") -ceq (ConvertTo-LdoDefenderPivotLower -Text "$askedFor")) { $askedFor = $owner }
        $values.Add([pscustomobject]@{ Field = 'assigned_to'; Sent = 'assignedTo'; Before = $owner; After = $askedFor })
    }
    if ($null -ne $Wanted['status']) {
        $values.Add([pscustomobject]@{ Field = 'status'; Sent = 'status'; Before = $Found.Status; After = $Wanted['status'] })
    }
    if ($null -ne $Wanted['classification']) {
        $classified = if ($Found.Classification.Length -gt 0) { $Found.Classification } else { $script:IncidentNotSet }
        $determined = if ($Found.Determination.Length -gt 0) { $Found.Determination } else { $script:IncidentNotSet }
        $determination = if ($null -ne $Wanted['determination']) { $Wanted['determination'] } else { $script:IncidentNotSet }
        $values.Add([pscustomobject]@{ Field = 'classification'; Sent = 'classification'; Before = $classified; After = $Wanted['classification'] })
        $values.Add([pscustomobject]@{ Field = 'determination'; Sent = 'determination'; Before = $determined; After = $determination })
    }
    if ($null -ne $Wanted['resolving_comment']) {
        $reason = $Found.ResolvingComment.Trim()
        $before = if ($reason.Length -gt 0) { $reason } else { $null }
        $values.Add([pscustomobject]@{ Field = 'resolving_comment'; Sent = 'resolvingComment'; Before = $before; After = $Wanted['resolving_comment'] })
    }
    if (@($Wanted['add_tags']).Count -gt 0 -or @($Wanted['remove_tags']).Count -gt 0) {
        # Without those to remove, then those to add that are not there.
        $kept = [System.Collections.Generic.List[string]]::new()
        foreach ($tag in $Found.CustomTags) { if (@($Wanted['remove_tags']) -cnotcontains $tag) { $kept.Add($tag) } }
        foreach ($tag in @($Wanted['add_tags'])) { if (-not $kept.Contains($tag)) { $kept.Add($tag) } }
        $values.Add([pscustomobject]@{ Field = 'tags'; Sent = 'customTags'; Before = [string[]]$Found.CustomTags; After = $kept.ToArray() })
    }
    return , $values.ToArray()
}

function Get-LdoDefenderIncidentPlan {
    # Internal: what Asked would change about an incident as it stands: the changes (each a field
    # with its value before and after), the body of the one PATCH that makes them (empty when
    # there is nothing to send), and a comment to add. Problem says why an incident cannot be
    # changed at all (it was merged into another). Only the difference is here, so asking twice
    # changes nothing the second time. What is asked is checked first, as the ldo CLI does.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Incident, [Parameter(Mandatory)][System.Collections.IDictionary]$Asked)

    $wanted = Resolve-LdoDefenderIncidentAsk -Asked $Asked
    $found = ConvertTo-LdoDefenderIncident -Record $Incident
    $plan = [pscustomobject]@{ Id = $found.Id; Title = $found.Title; Changes = @(); Body = [ordered]@{}; Comment = $null; Problem = '' }
    if ($found.Status -ceq 'redirected') {
        $into = if ($found.RedirectedTo.Length -gt 0) { $found.RedirectedTo } else { 'another incident' }
        $plan.Problem = "merged into $into"
        return $plan
    }
    $changes = [System.Collections.Generic.List[object]]::new()
    $send = @{}
    foreach ($value in (Get-LdoDefenderIncidentAskedValue -Found $found -Wanted $wanted)) {
        if (Test-LdoDefenderIncidentSame -Before $value.Before -After $value.After) { continue }
        $changes.Add([pscustomobject]@{ Field = $value.Field; From = $value.Before; To = $value.After })
        $send[$value.Sent] = $value.After
    }
    if ($send.ContainsKey('classification') -or $send.ContainsKey('determination')) {
        # The two are one choice, so Graph is sent both whenever either changes.
        $send['classification'] = $wanted['classification']
        $send['determination'] = if ($null -ne $wanted['determination']) { $wanted['determination'] } else { $script:IncidentNotSet }
    }
    foreach ($name in $script:IncidentSent) { if ($send.ContainsKey($name)) { $plan.Body[$name] = $send[$name] } }
    $comment = $wanted['comment']
    if ($null -ne $comment) {
        # Said already: a comment cannot be taken back, so a second run adds no second one.
        $said = @(foreach ($one in $found.Comments) { $one.Trim() })
        if ($said -ccontains $comment) { $comment = $null }
    }
    if ($null -ne $comment) { $changes.Add([pscustomobject]@{ Field = 'comment'; From = $null; To = $comment }) }
    $plan.Changes = $changes.ToArray()
    $plan.Comment = $comment
    return $plan
}

function Get-LdoDefenderIncidentStatusCode {
    # Internal: the HTTP status an error carries, or 0 when it carries none.
    [OutputType([int])]
    param($ErrorRecord)

    $exception = $ErrorRecord.Exception
    if ($null -eq $exception -or $null -eq $exception.PSObject.Properties['Response']) { return 0 }
    $response = $exception.Response
    if ($null -eq $response -or $null -eq $response.PSObject.Properties['StatusCode']) { return 0 }
    try { return [int]$response.StatusCode } catch { return 0 }
}

function Get-LdoDefenderIncidentRecord {
    # Internal: one incident as Graph returns it, without its alerts.
    [OutputType([object])]
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$ApiVersion, [int]$MaxRetries = 5)

    try {
        return Invoke-LdoGraphRequest -Uri "https://graph.microsoft.com/$ApiVersion/security/incidents/$Id" -MaxRetries $MaxRetries
    }
    catch {
        if ((Get-LdoDefenderIncidentStatusCode -ErrorRecord $_) -eq 404) { throw [LdoDefenderIncidentError]::new("no incident $Id") }
        throw
    }
}

function Get-LdoDefenderIncidentSignedInUser {
    # Internal: the user principal name of whoever the token is for: who "me" is, for assigning
    # an incident. Throws for a sign-in that is an app, which Graph has no /me for.
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$ApiVersion, [int]$MaxRetries = 5)

    $name = $null
    try {
        $me = Invoke-LdoGraphRequest -Uri "https://graph.microsoft.com/$ApiVersion/me?`$select=userPrincipalName" -MaxRetries $MaxRetries
        $name = Get-LdoDefenderIncidentField -Record $me -Name 'userPrincipalName'
    }
    catch {
        if ((Get-LdoDefenderIncidentStatusCode -ErrorRecord $_) -notin @(400, 404)) { throw }
    }
    if ([string]::IsNullOrWhiteSpace("$name")) {
        throw [LdoDefenderIncidentError]::new('this sign-in is an app, which is nobody to assign an incident to', 'name the owner with -AssignedTo')
    }
    return [string]$name
}

function Send-LdoDefenderIncidentPlan {
    # Internal: make the changes a plan holds: one PATCH for what the incident is given, then its
    # comment added. A comment sent twice is there twice, so it is sent once and never again on
    # a failure; a second run adds it if it is not there by then.
    [OutputType([void])]
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)][string]$ApiVersion, [int]$MaxRetries = 5)

    $uri = "https://graph.microsoft.com/$ApiVersion/security/incidents/$(ConvertTo-LdoDefenderIncidentId -Id $Plan.Id)"
    if ($Plan.Body.Count -gt 0) {
        Invoke-LdoGraphRequest -Method Patch -Uri $uri -Body $Plan.Body -ContentType $script:IncidentContentType -MaxRetries $MaxRetries | Out-Null
    }
    if ($null -ne $Plan.Comment) {
        $body = [ordered]@{ '@odata.type' = $script:IncidentCommentType; comment = $Plan.Comment }
        Invoke-LdoGraphRequest -Method Post -Uri "$uri/comments" -Body $body -ContentType $script:IncidentContentType -MaxRetries 1 | Out-Null
    }
}

function Get-LdoDefenderIncidentAsk {
    # Internal: what Set-LdoDefenderIncident was asked, in Graph's values, from the parameters it
    # was given. Throws for parameters that do not go together.
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound)

    $owners = @(@('AssignedTo', 'AssignToMe', 'Unassign') | Where-Object { $Bound.ContainsKey($_) -and ($Bound[$_] -isnot [switch] -or $Bound[$_].IsPresent) })
    if ($owners.Count -gt 1) { throw [LdoDefenderIncidentError]::new('give one of -AssignedTo, -AssignToMe or -Unassign') }
    $asked = [ordered]@{}
    if ($owners -contains 'AssignedTo') {
        if ([string]::IsNullOrWhiteSpace($Bound['AssignedTo'])) { throw [LdoDefenderIncidentError]::new('name the owner, or use -Unassign') }
        $asked['assigned_to'] = [string]$Bound['AssignedTo']
    }
    if ($owners -contains 'Unassign') { $asked['assigned_to'] = '' }
    if ($Bound.ContainsKey('Status')) {
        $asked['status'] = @($script:IncidentStatuses | Where-Object { $_ -eq $Bound['Status'] })[0]
    }
    if ($Bound.ContainsKey('Classification')) { $asked['classification'] = $script:IncidentClassifications[[string]$Bound['Classification']] }
    if ($Bound.ContainsKey('Determination')) {
        $known = @($script:IncidentDeterminations.Values | ForEach-Object { $_ })
        $asked['determination'] = @($known | Where-Object { $_ -eq $Bound['Determination'] })[0]
    }
    if ($asked.Contains('status') -and $asked['status'] -ceq 'resolved') {
        if (-not $asked.Contains('classification') -or $asked['classification'] -ceq $script:IncidentNotSet) {
            throw [LdoDefenderIncidentError]::new('resolving an incident records what it was', 'give -Classification and its -Determination')
        }
    }
    if ($Bound.ContainsKey('ResolvingComment')) { $asked['resolving_comment'] = [string]$Bound['ResolvingComment'] }
    if ($Bound.ContainsKey('AddTag')) { $asked['add_tags'] = @($Bound['AddTag']) }
    if ($Bound.ContainsKey('RemoveTag')) { $asked['remove_tags'] = @($Bound['RemoveTag']) }
    if ($Bound.ContainsKey('Comment')) { $asked['comment'] = [string]$Bound['Comment'] }
    return $asked
}

function Write-LdoDefenderIncidentSummary {
    # Internal: say how many incidents changed, or would, and what stands in the way.
    [OutputType([void])]
    param([AllowEmptyCollection()][object[]]$Outcome = @(), [Parameter(Mandatory)][int]$MaxChanges, [switch]$Write)

    $count = @{ 'to change' = 0; 'changed' = 0; 'as asked already' = 0 }
    foreach ($one in $Outcome) {
        if ($count.ContainsKey($one.Result)) { $count[$one.Result]++ }
        if ($one.Result -clike 'merged into *') { Write-LdoLog -Level WARN -Message "Incident $($one.Id) was $($one.Result): left alone." }
    }
    if ($Write) {
        Write-LdoLog -Level INFO -Message "Changed $($count['changed']) incident(s); $($count['as asked already']) as asked already."
        return
    }
    Write-LdoLog -Level INFO -Message "$($count['to change']) incident(s) to change, $($count['as asked already']) as asked already (-Write makes the changes)."
    if ($count['to change'] -gt $MaxChanges) {
        Write-LdoLog -Level WARN -Message "That is more than one run changes ($MaxChanges): -Write would change none without a higher -MaxChanges."
    }
}

function Set-LdoDefenderIncident {
    <#
    .SYNOPSIS
        Assigns, classifies, resolves, tags or comments on Microsoft Defender XDR incidents, and
        only says what it would change unless given -Write.

    .DESCRIPTION
        Reads each incident through the Graph security API and works out what would change about
        it: who has it, where it stands, what it was (a classification and its determination),
        the tags people gave it, and a comment to add. Without -Write nothing is changed: each
        incident is returned with the changes it would get. With -Write the changes are made,
        one PATCH for an incident and then its comment.

        An incident already as asked is left alone and nothing is sent for it, so running the
        same command twice changes nothing the second time; a comment saying exactly what one on
        the incident says is not added again. Every incident is read before any is changed, so
        one that cannot be found stops the run with nothing changed. One run changes 20
        incidents at most: with more to change, -Write changes none until -MaxChanges is raised.
        A change that fails stops the run: the incidents are still returned, saying which were
        changed, which failed and which were not attempted, and the error is written. An
        incident merged into another is left alone and named in a warning.

        A classification and its determination go together, as the Defender portal offers them.
        TruePositive takes MultiStagedAttack, MaliciousUserActivity, CompromisedAccount, Malware,
        Phishing, UnwantedSoftware or Other. InformationalExpectedActivity takes SecurityTesting,
        LineOfBusinessApplication, ConfirmedActivity or Other. FalsePositive takes NotMalicious,
        NotEnoughDataToValidate or Other. NotSet takes a classification away, and takes no
        determination. -Status Resolved needs a classification, so a resolved incident always
        says what it was.

        Needs an Az context whose Graph token carries SecurityIncident.ReadWrite.All, and a role
        that may manage incidents, such as Security Operator. The twin of the ldo CLI's
        'ldo xdr incidents' assign, status, classify, close, comment and tag, planning the same
        changes.

    .PARAMETER Id
        The incidents' numbers. Accepts pipeline input, and objects with an Id. An incident
        named twice is changed once.

    .PARAMETER AssignedTo
        The owner to give them, by user principal name. One already theirs, whatever the case of
        its letters, is left alone.

    .PARAMETER AssignToMe
        Assign them to whoever is signed in.

    .PARAMETER Unassign
        Take their owner away.

    .PARAMETER Status
        Where they stand: Active, InProgress or Resolved. Active and InProgress reopen a resolved
        incident.

    .PARAMETER Classification
        What they were: TruePositive, InformationalExpectedActivity, FalsePositive or NotSet.

    .PARAMETER Determination
        What sort of thing they were: one of the classification's own.

    .PARAMETER ResolvingComment
        Why they are resolved: the note the portal shows beside the resolution. Only with
        -Status Resolved.

    .PARAMETER Comment
        A comment to add to each. A comment cannot be taken back.

    .PARAMETER AddTag
        Tags to give them. A tag is matched as it is written, capitals and all.

    .PARAMETER RemoveTag
        Tags to take away, among those people gave: Defender's own are not changed. Graph takes
        an incident's tags as a whole list, so a tag someone else adds between this reading them
        and writing them is lost.

    .PARAMETER MaxChanges
        The most incidents one run changes. Defaults to 20. With more to change, -Write changes
        none.

    .PARAMETER Write
        Make the changes, rather than only say which.

    .PARAMETER ApiVersion
        Graph API version. Defaults to v1.0.

    .PARAMETER MaxRetries
        Maximum attempts per call. Defaults to 5. A comment is sent once whatever this is.

    .EXAMPLE
        Set-LdoDefenderIncident -Id 12345, 12346 -AssignToMe

        Says what assigning both incidents to you would change, and changes nothing.

    .EXAMPLE
        Set-LdoDefenderIncident -Id 12345 -Status Resolved -Classification FalsePositive -Determination NotMalicious -ResolvingComment 'A known scanner' -Write

    .EXAMPLE
        Get-Content ./incidents.txt | Set-LdoDefenderIncident -AddTag reviewed -Comment 'Seen in the weekly review' -Write

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each incident, with Id, Title,
        Result (to change, changed, as asked already, failed, not attempted, or merged into
        another incident) and Changes, each a Field with its value From and To.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'What to change is read from $PSBoundParameters, so that a parameter left out is told from one given as empty.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)][string[]]$Id,
        [string]$AssignedTo,
        [switch]$AssignToMe,
        [switch]$Unassign,
        [ValidateSet('Active', 'InProgress', 'Resolved')][string]$Status,
        [ValidateSet('TruePositive', 'InformationalExpectedActivity', 'FalsePositive', 'NotSet')][string]$Classification,
        [ValidateSet('MultiStagedAttack', 'MaliciousUserActivity', 'CompromisedAccount', 'Malware', 'Phishing', 'UnwantedSoftware',
            'SecurityTesting', 'LineOfBusinessApplication', 'ConfirmedActivity', 'NotMalicious', 'NotEnoughDataToValidate', 'Other')]
        [string]$Determination,
        [string]$ResolvingComment,
        [string]$Comment,
        [string[]]$AddTag,
        [string[]]$RemoveTag,
        [ValidateRange(1, 100000)][int]$MaxChanges = $script:IncidentMaxChanges,
        [switch]$Write,
        [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'v1.0',
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    begin {
        $given = [System.Collections.Generic.List[string]]::new()
    }
    process {
        foreach ($one in $Id) { $given.Add($one) }
    }
    end {
        $outcomes = [System.Collections.Generic.List[object]]::new()
        $stopped = $null
        try {
            $asked = Get-LdoDefenderIncidentAsk -Bound $PSBoundParameters
            # Each id written one way, so an incident named twice (7 and 007) is changed once.
            $numbers = [System.Collections.Generic.List[string]]::new()
            foreach ($one in $given) {
                $number = ConvertTo-LdoDefenderIncidentId -Id $one
                if (-not $numbers.Contains($number)) { $numbers.Add($number) }
            }
            if ($AssignToMe) { $asked['assigned_to'] = Get-LdoDefenderIncidentSignedInUser -ApiVersion $ApiVersion -MaxRetries $MaxRetries }
            # What is asked is checked before anything is read, and every incident is read before
            # any is changed.
            Resolve-LdoDefenderIncidentAsk -Asked $asked | Out-Null
            $plans = [System.Collections.Generic.List[object]]::new()
            foreach ($number in $numbers) {
                $record = Get-LdoDefenderIncidentRecord -Id $number -ApiVersion $ApiVersion -MaxRetries $MaxRetries
                $plans.Add((Get-LdoDefenderIncidentPlan -Incident $record -Asked $asked))
            }
            $toChange = @($plans | Where-Object { @($_.Changes).Count -gt 0 }).Count
            if ($Write -and $toChange -gt $MaxChanges) {
                throw [LdoDefenderIncidentError]::new(
                    "$toChange incidents would change, and the most in one run is $MaxChanges",
                    'run it without writing to see them, then raise the limit')
            }

            foreach ($plan in $plans) {
                $result = 'to change'
                if (@($plan.Changes).Count -eq 0) {
                    $result = if ($plan.Problem.Length -gt 0) { $plan.Problem } else { 'as asked already' }
                }
                elseif ($Write -and $null -ne $stopped) {
                    # After a failure the rest are not attempted.
                    $result = 'not attempted'
                }
                elseif ($Write) {
                    try {
                        Send-LdoDefenderIncidentPlan -Plan $plan -ApiVersion $ApiVersion -MaxRetries $MaxRetries
                        $result = 'changed'
                    }
                    catch {
                        $stopped = $_
                        $result = 'failed'
                    }
                }
                $outcomes.Add([pscustomobject]@{ Id = $plan.Id; Title = $plan.Title; Result = $result; Changes = $plan.Changes })
            }
        }
        catch {
            # Under -ErrorAction SilentlyContinue a bare throw is passed over and the function
            # carries on, past the check that refused. This always stops it.
            $PSCmdlet.ThrowTerminatingError($_)
        }
        Write-LdoDefenderIncidentSummary -Outcome $outcomes.ToArray() -MaxChanges $MaxChanges -Write:$Write
        $outcomes.ToArray()
        if ($null -ne $stopped) {
            if ((Get-LdoDefenderIncidentStatusCode -ErrorRecord $stopped) -in @(401, 403)) { Write-LdoLog -Level ERROR -Message $script:IncidentWriteHint }
            $PSCmdlet.WriteError($stopped)
        }
    }
}

# ---------------------------------------------------------------------------------------------
# Defender Antivirus (Windows, built-in Defender module)
# ---------------------------------------------------------------------------------------------

function Assert-LdoWindowsDefender {
    # Internal. Throws unless running on Windows with the Defender cmdlets available.
    [CmdletBinding()]
    [OutputType([void])]
    param()

    if ((Get-LdoOperatingSystem) -ne 'Windows') {
        throw 'Windows Defender Antivirus cmdlets are only available on Windows.'
    }
    Assert-LdoCommand -Name 'Get-MpComputerStatus'
}

function Get-LdoDefenderAvStatus {
    <#
    .SYNOPSIS
        Returns Windows Defender Antivirus status.

    .DESCRIPTION
        Wraps Get-MpComputerStatus. Windows only.

    .EXAMPLE
        (Get-LdoDefenderAvStatus).RealTimeProtectionEnabled

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    Assert-LdoWindowsDefender
    return Get-MpComputerStatus
}

function Start-LdoDefenderAvScan {
    <#
    .SYNOPSIS
        Starts a Windows Defender Antivirus scan.

    .DESCRIPTION
        Wraps Start-MpScan. Windows only.

    .PARAMETER ScanType
        Quick or Full. Defaults to Quick.

    .EXAMPLE
        Start-LdoDefenderAvScan -ScanType Full

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [ValidateSet('Quick', 'Full')][string]$ScanType = 'Quick'
    )

    Assert-LdoWindowsDefender
    Write-LdoLog -Level INFO -Message "Starting Windows Defender $ScanType scan."
    Start-MpScan -ScanType "${ScanType}Scan"
    Write-LdoLog -Level SUCCESS -Message "Windows Defender $ScanType scan started."
}

function Update-LdoDefenderAvSignature {
    <#
    .SYNOPSIS
        Updates Windows Defender Antivirus definitions.

    .DESCRIPTION
        Wraps Update-MpSignature. Windows only.

    .EXAMPLE
        Update-LdoDefenderAvSignature

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param()

    Assert-LdoWindowsDefender
    Write-LdoLog -Level INFO -Message 'Updating Windows Defender signatures.'
    Update-MpSignature
    Write-LdoLog -Level SUCCESS -Message 'Windows Defender signatures updated.'
}

function Add-LdoDefenderAvExclusion {
    <#
    .SYNOPSIS
        Adds one or more path exclusions to Windows Defender Antivirus.

    .DESCRIPTION
        Wraps Add-MpPreference -ExclusionPath. Windows only.

    .PARAMETER Path
        One or more paths to exclude.

    .EXAMPLE
        Add-LdoDefenderAvExclusion -Path 'C:\app', 'C:\cache'

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$Path
    )

    Assert-LdoWindowsDefender
    Write-LdoLog -Level INFO -Message "Adding Defender exclusion path(s): $($Path -join ', ')."
    Add-MpPreference -ExclusionPath $Path
    Write-LdoLog -Level SUCCESS -Message 'Defender exclusion(s) added.'
}

# ---------------------------------------------------------------------------------------------
# Defender for Endpoint on Linux (mdatp CLI)
# ---------------------------------------------------------------------------------------------

function Invoke-LdoMdatpCommand {
    # Internal. Asserts mdatp is available on Linux, runs it, throws on non-zero exit, and
    # returns the output.
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [string]$Operation
    )

    if ((Get-LdoOperatingSystem) -ne 'Linux') {
        throw 'mdatp (Defender for Endpoint on Linux) is only available on Linux.'
    }
    Assert-LdoCommand -Name 'mdatp'

    if (-not $Operation) {
        $Operation = "mdatp $($ArgumentList -join ' ')"
    }

    Write-LdoLog -Level INFO -Message "Running: mdatp $($ArgumentList -join ' ')"
    $output = & mdatp @ArgumentList
    Assert-LdoLastExitCode -Operation $Operation
    return $output
}

function Get-LdoMdatpHealth {
    <#
    .SYNOPSIS
        Returns Microsoft Defender for Endpoint on Linux health.

    .DESCRIPTION
        Runs 'mdatp health', optionally for a single field. Linux only.

    .PARAMETER Field
        Optional single health field to return (for example healthy, real_time_protection_enabled).

    .EXAMPLE
        Get-LdoMdatpHealth -Field healthy

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [string]$Field
    )

    $mdatpArgs = @('health')
    if ($Field) { $mdatpArgs += @('--field', $Field) }
    return Invoke-LdoMdatpCommand -ArgumentList $mdatpArgs -Operation 'mdatp health'
}

function Start-LdoMdatpScan {
    <#
    .SYNOPSIS
        Starts a Microsoft Defender for Endpoint on Linux scan.

    .DESCRIPTION
        Runs 'mdatp scan quick' or 'mdatp scan full'. Linux only.

    .PARAMETER ScanType
        Quick or Full. Defaults to Quick.

    .EXAMPLE
        Start-LdoMdatpScan -ScanType Full

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [ValidateSet('Quick', 'Full')][string]$ScanType = 'Quick'
    )

    $null = Invoke-LdoMdatpCommand -ArgumentList @('scan', $ScanType.ToLowerInvariant()) -Operation "mdatp scan $ScanType"
    Write-LdoLog -Level SUCCESS -Message "mdatp $ScanType scan completed."
}

function Update-LdoMdatpDefinition {
    <#
    .SYNOPSIS
        Updates Microsoft Defender for Endpoint on Linux definitions.

    .DESCRIPTION
        Runs 'mdatp definitions update'. Linux only.

    .EXAMPLE
        Update-LdoMdatpDefinition

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param()

    $null = Invoke-LdoMdatpCommand -ArgumentList @('definitions', 'update') -Operation 'mdatp definitions update'
    Write-LdoLog -Level SUCCESS -Message 'mdatp definitions updated.'
}

function Add-LdoMdatpExclusion {
    <#
    .SYNOPSIS
        Adds a folder exclusion to Microsoft Defender for Endpoint on Linux.

    .DESCRIPTION
        Runs 'mdatp exclusion folder add --path'. Linux only.

    .PARAMETER Path
        The folder path to exclude.

    .EXAMPLE
        Add-LdoMdatpExclusion -Path /opt/app

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path
    )

    $null = Invoke-LdoMdatpCommand -ArgumentList @('exclusion', 'folder', 'add', '--path', $Path) -Operation 'mdatp exclusion folder add'
    Write-LdoLog -Level SUCCESS -Message "mdatp folder exclusion added: $Path"
}

Export-ModuleMember -Function `
    Get-LdoDefenderSecureScore, `
    Get-LdoDefenderRecommendation, `
    Get-LdoDefenderPlan, `
    Set-LdoDefenderPlan, `
    Get-LdoDefenderAlert, `
    Invoke-LdoDefenderHuntingQuery, `
    Invoke-LdoDefenderPivot, `
    Set-LdoDefenderIncident, `
    Invoke-LdoDefenderDeviceIsolation, `
    Invoke-LdoDefenderAvScan, `
    Get-LdoDefenderAvStatus, `
    Start-LdoDefenderAvScan, `
    Update-LdoDefenderAvSignature, `
    Add-LdoDefenderAvExclusion, `
    Get-LdoMdatpHealth, `
    Start-LdoMdatpScan, `
    Update-LdoMdatpDefinition, `
    Add-LdoMdatpExclusion
