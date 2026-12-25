Set-StrictMode -Version Latest

# Privileged Identity Management for whoever is signed in: how their own roles stand, and
# activating and deactivating them. The twin of the ldo CLI's 'ldo pim activate' and
# 'ldo pim deactivate', planning the same requests. Nothing here assigns a role to anyone or
# approves a request.
#
# PIM has three areas, each with an API of its own:
#   * entra  - Entra roles, at a directory scope, through Microsoft Graph.
#   * groups - being a member or an owner of a group, through Microsoft Graph.
#   * azure  - Azure roles, at a resource scope, through Azure Resource Manager.
# Graph is read with the Graph module's token (an Az context), and Resource Manager with the
# Azure CLI's sign-in, as the other Azure modules are.

class LdoPimError : System.Exception {
    # Something asked of a role that cannot be done, or a request the service refused. Reason
    # says what is wrong and Hint what to do; the message holds both, as ldo prints them.
    [string]$Reason
    [string]$Hint

    LdoPimError([string]$reason) : base($reason) {
        $this.Reason = $reason
        $this.Hint = ''
    }

    LdoPimError([string]$reason, [string]$hint) : base($(if ($hint) { "$reason ($hint)" } else { $reason })) {
        $this.Reason = $reason
        $this.Hint = $hint
    }
}

# The most requests one run sends unless told: a slip in a list is caught before it is a
# hundred roles.
$script:PimMaxChanges = 20
$script:PimGraph = 'https://graph.microsoft.com'
# Written as Azure PowerShell writes it: it gives back a token handed to Connect-AzAccount for this
# exact address only.
$script:PimGraphResource = 'https://graph.microsoft.com/'
$script:PimArm = 'https://management.azure.com'
$script:PimRoles = "$script:PimGraph/v1.0/roleManagement/directory"
$script:PimGroups = "$script:PimGraph/v1.0/identityGovernance/privilegedAccess/group"
$script:PimAuthorization = 'providers/Microsoft.Authorization'
$script:PimApiVersion = '2020-10-01'
$script:PimRolesApiVersion = '2022-04-01'
# A body is sent as UTF-8 whatever the version of PowerShell, so a reason keeps its letters.
$script:PimContentType = 'application/json; charset=utf-8'
# What became of a role, beside the words every change shares, and why one that is held
# cannot be deactivated.
$script:PimWaiting = 'waiting for approval'
$script:PimStanding = 'assigned outright, not activated'
$script:PimTooSoon = 'activated less than five minutes ago'
# Why a role that is not held cannot be activated yet.
$script:PimJustEnded = 'deactivated too recently to be activated again'
# Microsoft refuses to deactivate a role in its first five minutes.
$script:PimSettle = [timespan]::FromMinutes(5)
# What a request can come back as that says it will not happen, and what it comes back as
# while an approver has yet to answer. A deactivation that worked comes back revoked, since it is
# the role that was.
$script:PimRefused = @('Denied', 'AdminDenied', 'Failed', 'FailedAsResourceIsLocked', 'Canceled', 'Revoked', 'TimedOut', 'Invalid')
$script:PimPending = @('PendingApproval', 'PendingAdminDecision')
# What the service says when it refuses a request, and what to do about each. Microsoft's
# reference lists none of these: they are what its answers have been seen to hold, and are
# only ever used to add a hint to the error it gave.
$script:PimRefusals = [ordered]@{
    'MfaRule' = 'the role wants MFA, and this sign-in has not done it: sign in again with MFA, then run this again'
    'AcrsValidationFailed' = 'the role wants a Conditional Access authentication context, which cannot be given from here: activate it in the portal'
    'ActiveDurationTooShort' = 'a role cannot be deactivated in its first five minutes: try again shortly'
    'RoleAssignmentExists' = 'the role is active already, or was deactivated moments ago: try again in a few minutes'
    'PendingRoleAssignmentRequest' = 'a request for this role is waiting already'
    'JustificationRule' = 'the role wants a reason it will accept'
    'TicketingRule' = 'the role wants a ticket: give its number with -Ticket'
    'ExpirationRule' = 'the role will not be active for that long: give less with -Duration'
}
$script:PimListHint = 'Get-LdoPimRole lists the roles that are yours'
$script:PimPortalOnly = 'which cannot be given from here: if the request is refused, activate it in the portal'

# ---------------------------------------------------------------------------------------------
# Reading what the APIs answer
# ---------------------------------------------------------------------------------------------

function Get-LdoPimField {
    # Internal: one property of a record as its API gave it, by a path of names. Nothing when
    # any of them is not there.
    [OutputType([object])]
    param($Record, [Parameter(Mandatory)][string[]]$Name)

    $value = $Record
    foreach ($one in $Name) {
        if ($null -eq $value) { return $null }
        # Each is assigned as it is: as what an if gives, a list would lose its shape.
        if ($value -is [System.Collections.IDictionary]) { $value = $value[$one]; continue }
        $property = $value.PSObject.Properties[$one]
        if ($null -eq $property) { return $null }
        $value = $property.Value
    }
    return , $value
}

function Get-LdoPimText {
    # Internal: one property as text: empty when it is not there.
    [OutputType([string])]
    param($Record, [Parameter(Mandatory)][string[]]$Name)

    $value = Get-LdoPimField -Record $Record -Name $Name
    if ($null -eq $value) { return '' }
    return [string]$value
}

function Get-LdoPimItem {
    # Internal: what a property that is a list holds, one by one.
    [OutputType([object])]
    param($Record, [Parameter(Mandatory)][string[]]$Name)

    $value = Get-LdoPimField -Record $Record -Name $Name
    foreach ($one in @($value)) { if ($null -ne $one) { $one } }
}

function Get-LdoPimMoment {
    # Internal: a property that is a time, in UTC. Nothing when it is not there, is not a time,
    # or is one of Microsoft's "not known" dates (0001-01-01).
    [OutputType([datetime])]
    param($Record, [Parameter(Mandatory)][string[]]$Name)

    $value = Get-LdoPimField -Record $Record -Name $Name
    if ($null -eq $value) { return $null }
    $moment = [datetime]::MinValue
    if ($value -is [datetime]) { $moment = if ($value.Kind -eq [System.DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($value, [System.DateTimeKind]::Utc) } else { $value.ToUniversalTime() } }
    else {
        $style = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
        if (-not [datetime]::TryParse([string]$value, [cultureinfo]::InvariantCulture, $style, [ref]$moment)) { return $null }
    }
    if ($moment.Year -lt 1900) { return $null }
    return $moment
}

function Test-LdoPimSame {
    # Internal: whether two ids or names are one, whatever the case of their letters.
    [OutputType([bool])]
    param([AllowEmptyString()][string]$First, [AllowEmptyString()][string]$Second)

    return [string]::Equals($First.Trim(), $Second.Trim(), [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-LdoPimGuid {
    # Internal: whether text is a GUID in the 8-4-4-4-12 form.
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Text)

    return $Text.Trim() -match '\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z'
}

function Get-LdoPimDistinct {
    # Internal: each value once, in the order met, whatever the case of its letters.
    [OutputType([string[]])]
    param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Value = @())

    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    return , [string[]]@(foreach ($one in $Value) { if ($one.Length -gt 0 -and $seen.Add($one)) { $one } })
}

function Get-LdoPimSome {
    # Internal: the first ten of the values, for a hint.
    [OutputType([string])]
    param([AllowEmptyCollection()][string[]]$Value = @())

    $more = if ($Value.Count -gt 10) { ', ...' } else { '' }
    return "$(@($Value | Select-Object -First 10) -join ', ')$more"
}

function Get-LdoPimLastName {
    # Internal: the last name in a resource id, or the text itself when it is not one. A role's
    # definition is written under whichever scope it was read at, so it is this name that says
    # two records are for one role.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Id)

    $text = $Id.Trim()
    if ($text -match '\A/?(subscriptions|providers)/') { return $text.TrimEnd('/').Split('/')[-1] }
    return $text
}

function Get-LdoPimScope {
    # Internal: an Azure scope as it goes into an address, checked part by part first: a
    # subscription, anything in one, or a management group.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Value)

    $part = '[^/?#%\\\s]+'
    $guid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
    $resource = "(/providers/$part(/(?!providers/)$part/$part)+)*"
    $id = '/' + $Value.Trim().Trim('/')
    $roots = "/subscriptions/$guid(/resourceGroups/$part)?", "/providers/Microsoft\.Management/managementGroups/$part"
    $fits = $id -match "\A($($roots -join '|'))$resource\z"
    if (-not $fits -or @($id.Split('/') | Where-Object { $_ -in @('.', '..') }).Count -gt 0) {
        throw [LdoPimError]::new("not an Azure scope: '$Value'", 'use /subscriptions/ID[/resourceGroups/NAME...] or a management group''s id')
    }
    return $id
}

# ---------------------------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------------------------

function Get-LdoPimStatusCode {
    # Internal: the HTTP status an error carries, or 0 when it carries none.
    [OutputType([int])]
    param($ErrorRecord)

    $code = Get-LdoPimField -Record $ErrorRecord.Exception -Name 'Response', 'StatusCode'
    if ($null -eq $code) { return 0 }
    try { return [int]$code } catch { return 0 }
}

function Get-LdoPimServiceText {
    # Internal: what a service said went wrong, in a line: its code and its message. Graph's
    # PIM errors hold a JSON document in the message, which is read too.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Body)

    $said = [System.Collections.Generic.List[string]]::new()
    try { $read = $Body | ConvertFrom-Json -ErrorAction Stop } catch { $read = $null }
    $record = Get-LdoPimField -Record $read -Name 'error'
    if ($null -eq $record -or $record -is [string]) { return ($Body -replace '\s+', ' ').Trim() }
    $code = Get-LdoPimText -Record $record -Name 'code'
    if ($code.Length -gt 0) { $said.Add($code) }
    $message = (Get-LdoPimText -Record $record -Name 'message').Trim()
    if ($message.StartsWith('{')) {
        try { $inner = $message | ConvertFrom-Json -ErrorAction Stop } catch { $inner = $null }
        $innerCode = Get-LdoPimText -Record $inner -Name 'errorCode'
        if ($innerCode.Length -gt 0) {
            $said.Add($innerCode)
            $message = Get-LdoPimText -Record $inner -Name 'message'
        }
    }
    $message = ($message -replace '\s+', ' ').Trim()
    if ($message.Length -gt 0) { $said.Add($message) }
    return $said -join ': '
}

function Get-LdoPimRefusalHint {
    # Internal: what to do about a refusal, when its text says why: the first reason it gives.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Text)

    foreach ($marker in $script:PimRefusals.Keys) {
        if ($Text.Contains($marker, [System.StringComparison]::OrdinalIgnoreCase)) { return $script:PimRefusals[$marker] }
    }
    return ''
}

function Get-LdoPimAreaHint {
    # Internal: what to do about an error from one of the areas, when its text says: a tenant
    # without the licence, or a token without the scopes.
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Area, [AllowEmptyString()][string]$Text, [int]$Status)

    if ($Text -match 'AadPremiumLicenseRequired|TenantNotOnboarded') { return 'PIM needs Microsoft Entra ID P2 or ID Governance in the tenant' }
    if ($Area -cne 'azure' -and ($Status -eq 403 -or $Text -match 'PermissionScopeNotGranted')) {
        return 'the Graph token needs the PIM scopes, which Azure PowerShell''s own sign-in may not have: get a token as yourself through an app registration that has them, and give it to Connect-AzAccount with -MicrosoftGraphAccessToken, beside -AccessToken and -AccountId'
    }
    return ''
}

function ConvertTo-LdoPimError {
    # Internal: a failed call as an error that says which API, what it said and what to do.
    # Sending is for a request that changes something: one that got no answer was not sent
    # again, in case it was taken.
    [OutputType([LdoPimError])]
    param([Parameter(Mandatory)]$ErrorRecord, [Parameter(Mandatory)][string]$Area, [switch]$Sending)

    if ($ErrorRecord.Exception -is [LdoPimError]) { return $ErrorRecord.Exception }
    $name = if ($Area -ceq 'azure') { 'Azure PIM' } else { 'Graph PIM' }
    $status = Get-LdoPimStatusCode -ErrorRecord $ErrorRecord
    $said = Get-LdoPimServiceText -Body (Get-LdoPimText -Record $ErrorRecord -Name 'ErrorDetails', 'Message')
    if ($said.Length -eq 0) { $said = "$($ErrorRecord.Exception.Message)" }
    $reason = if ($status -gt 0) { "${name}: HTTP $status $said" } else { "${name}: $said" }
    $hint = if ($Sending) { Get-LdoPimRefusalHint -Text $said } else { '' }
    if ($hint.Length -eq 0) { $hint = Get-LdoPimAreaHint -Area $Area -Text $said -Status $status }
    if ($hint.Length -eq 0 -and $Sending -and ($status -eq 0 -or $status -ge 500)) { $hint = 'it was not sent again, in case it was taken: see how the role stands with Get-LdoPimRole first' }
    return [LdoPimError]::new($reason, $hint)
}

# ---------------------------------------------------------------------------------------------
# Who is signed in, and calling the APIs
# ---------------------------------------------------------------------------------------------

function Get-LdoPimAzureToken {
    # Internal: a Resource Manager token from the Azure CLI's sign-in. It is never written out.
    [OutputType([string])]
    param()

    Assert-LdoCommand -Name 'az'
    $json = & az account get-access-token --resource $script:PimArm -o json
    Assert-LdoLastExitCode -Operation 'az account get-access-token'
    return Get-LdoPimText -Record (($json -join "`n") | ConvertFrom-Json) -Name 'accessToken'
}

function Get-LdoPimPrincipal {
    # Internal: the object id of whoever a token is for: the one person whose roles a request
    # made with it can activate. Throws for an app's token, which has no roles to activate, and
    # for one that does not say who it is for.
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Token)

    $claims = $null
    $parts = $Token.Split('.')
    if ($parts.Count -eq 3) {
        $text = $parts[1].Replace('-', '+').Replace('_', '/')
        $text = $text.PadRight($text.Length + ((4 - $text.Length % 4) % 4), '=')
        try { $claims = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($text)) | ConvertFrom-Json -ErrorAction Stop } catch { $claims = $null }
    }
    $kind = Get-LdoPimText -Record $claims -Name 'idtyp'
    if ($kind.Length -eq 0 -and (Get-LdoPimText -Record $claims -Name 'scp').Trim().Length -eq 0 -and @(Get-LdoPimItem -Record $claims -Name 'roles').Count -gt 0) { $kind = 'app' }
    if ($kind -ceq 'app') {
        throw [LdoPimError]::new('this sign-in is an app, which has no roles of its own to activate', 'sign in as yourself')
    }
    $id = Get-LdoPimText -Record $claims -Name 'oid'
    if (-not (Test-LdoPimGuid -Text $id)) {
        throw [LdoPimError]::new('the sign-in''s token does not say who it is for', 'sign in as yourself')
    }
    return $id.Trim().ToLowerInvariant()
}

function New-LdoPimRun {
    # Internal: one area's sign-in and what has been read through it: whose it is (Me), the
    # Azure CLI's token for Resource Manager, and the names of roles and groups, each read once.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string]$Area, [int]$MaxRetries = 5)

    $run = @{ Area = $Area; MaxRetries = $MaxRetries; Token = ''; Me = ''; RoleNames = $null; GroupNames = @{} }
    if ($Area -ceq 'azure') {
        $run.Token = Get-LdoPimAzureToken
        $run.Me = Get-LdoPimPrincipal -Token $run.Token
    }
    else {
        $run.Me = Get-LdoPimPrincipal -Token (Get-LdoGraphToken -Resource $script:PimGraphResource)
    }
    return $run
}

function Invoke-LdoPimRequest {
    # Internal: one request to the area's API. A Body makes it one that changes something,
    # which is sent once whatever MaxRetries is: it may have been taken without an answer.
    [OutputType([object])]
    param([Parameter(Mandatory)][hashtable]$Run, [Parameter(Mandatory)][string]$Uri, [string]$Method = 'Get', $Body)

    $changing = $null -ne $Body
    $tries = if ($changing) { 1 } else { $Run.MaxRetries }
    try {
        if ($Run.Area -cne 'azure') {
            if (-not $changing) { return Invoke-LdoGraphRequest -Uri $Uri -Resource $script:PimGraphResource -MaxRetries $tries }
            return Invoke-LdoGraphRequest -Method $Method -Uri $Uri -Resource $script:PimGraphResource -Body $Body -ContentType $script:PimContentType -MaxRetries $tries
        }
        # The web cmdlet's debug output holds the token, so it is always off.
        $request = @{ Method = $Method; Uri = $Uri; Headers = @{ Authorization = "Bearer $($Run.Token)" }; ErrorAction = 'Stop'; Debug = $false; Verbose = $false }
        if ($changing) {
            $request.Body = $Body | ConvertTo-Json -Depth 10
            $request.ContentType = $script:PimContentType
        }
        return Invoke-LdoWithRetry -OperationName "Azure PIM $Method $(([uri]$Uri).AbsolutePath)" -MaxRetries $tries -ScriptBlock { Invoke-RestMethod @request }
    }
    catch {
        throw (ConvertTo-LdoPimError -ErrorRecord $_ -Area $Run.Area -Sending:$changing)
    }
}

function Get-LdoPimCollection {
    # Internal: every item of a paged list. A next link is followed only on the API's own host,
    # so a token goes nowhere else.
    [OutputType([object])]
    param([Parameter(Mandatory)][hashtable]$Run, [Parameter(Mandatory)][string]$Uri)

    $link = if ($Run.Area -ceq 'azure') { 'nextLink' } else { '@odata.nextLink' }
    $first = [uri]$Uri
    $next = $Uri
    while ($next.Length -gt 0) {
        $at = [uri]$next
        if ($at.Scheme -cne $first.Scheme -or $at.Host -ne $first.Host -or $at.Port -ne $first.Port) {
            throw [LdoPimError]::new("refusing to send a token to $($at.Scheme)://$($at.Host)")
        }
        $page = Invoke-LdoPimRequest -Run $Run -Uri $next
        if ($null -eq (Get-LdoPimField -Record $page -Name 'value')) { throw [LdoPimError]::new("the answer from $($at.AbsolutePath) holds no list") }
        Get-LdoPimItem -Record $page -Name 'value'
        $next = Get-LdoPimText -Record $page -Name $link
    }
}

# ---------------------------------------------------------------------------------------------
# The signed-in user's roles
# ---------------------------------------------------------------------------------------------

function Get-LdoPimRoleName {
    # Internal: every directory role's name by its id, read once.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][hashtable]$Run)

    if ($null -eq $Run.RoleNames) {
        $names = @{}
        foreach ($item in (Get-LdoPimCollection -Run $Run -Uri "$script:PimRoles/roleDefinitions?`$select=id,displayName")) {
            $names[(Get-LdoPimText -Record $item -Name 'id')] = Get-LdoPimText -Record $item -Name 'displayName'
        }
        $Run.RoleNames = $names
    }
    return $Run.RoleNames
}

function Get-LdoPimGroupName {
    # Internal: a group's name, read once; its id when the name cannot be read.
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Run, [AllowEmptyString()][string]$Id)

    # An address is never built from something that is not an object id.
    if (-not (Test-LdoPimGuid -Text $Id)) { return $Id }
    if (-not $Run.GroupNames.ContainsKey($Id)) {
        $name = ''
        try { $name = Get-LdoPimText -Record (Invoke-LdoPimRequest -Run $Run -Uri "$script:PimGraph/v1.0/groups/${Id}?`$select=displayName") -Name 'displayName' }
        catch { Write-LdoLog -Level DEBUG -Message "The name of group $Id could not be read." }
        $Run.GroupNames[$Id] = if ($name.Length -gt 0) { $name } else { $Id }
    }
    return $Run.GroupNames[$Id]
}

function ConvertTo-LdoPimRecord {
    # Internal: one role as the area's API lists it, in one shape for all three. Role and Scope
    # are as a person is shown them; RoleId and Place as the API has them (for a group, member
    # or owner, and the group's id); Key says which records are for one role. A request has an
    # Action and a Status, and an assignment how it is held.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Run, [Parameter(Mandatory)]$Item, [Parameter(Mandatory)][string]$State)

    $from = if ($Run.Area -ceq 'azure') { Get-LdoPimField -Record $Item -Name 'properties' } else { $Item }
    switch -CaseSensitive ($Run.Area) {
        'entra' {
            $roleId = Get-LdoPimText -Record $from -Name 'roleDefinitionId'
            $place = Get-LdoPimText -Record $from -Name 'directoryScopeId'
            if ($place.Length -eq 0) { $place = '/' }
            $names = Get-LdoPimRoleName -Run $Run
            $role = if ($names.ContainsKey($roleId)) { $names[$roleId] } else { $roleId }
            $scope = $place
            $key = $roleId
        }
        'groups' {
            $roleId = Get-LdoPimText -Record $from -Name 'accessId'
            $place = Get-LdoPimText -Record $from -Name 'groupId'
            $role = $roleId
            $scope = Get-LdoPimGroupName -Run $Run -Id $place
            $key = $roleId
        }
        'azure' {
            $roleId = Get-LdoPimText -Record $from -Name 'roleDefinitionId'
            $place = Get-LdoPimText -Record $from -Name 'scope'
            $role = Get-LdoPimText -Record $from -Name 'expandedProperties', 'roleDefinition', 'displayName'
            if ($role.Length -eq 0) { $role = $roleId }
            $scope = Get-LdoPimText -Record $from -Name 'expandedProperties', 'scope', 'displayName'
            if ($scope.Length -eq 0) { $scope = $place }
            $key = Get-LdoPimLastName -Id $roleId
        }
    }
    $held = Get-LdoPimText -Record $from -Name 'assignmentType'
    return [pscustomobject]@{
        State = $State
        Role = $role
        Scope = $scope
        RoleId = $roleId
        Place = $place
        Key = $key
        MemberType = Get-LdoPimText -Record $from -Name 'memberType'
        AssignmentType = $held
        Activated = $held -eq 'Activated'
        Starts = Get-LdoPimMoment -Record $from -Name 'startDateTime'
        Ends = Get-LdoPimMoment -Record $from -Name 'endDateTime'
        Action = Get-LdoPimText -Record $from -Name $(if ($Run.Area -ceq 'azure') { 'requestType' } else { 'action' })
        Status = Get-LdoPimText -Record $from -Name 'status'
        Raw = $Item
    }
}

function Get-LdoPimListed {
    # Internal: what the area's API lists for whoever is signed in: their eligible roles, their
    # active ones and, unless left out, the requests made for them. An Azure role listed at Scope
    # as assigned outright has them read all the same: they say whether it was just given back.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Run, [switch]$WithoutRequest, [string]$Scope)

    $mine = '/filterByCurrentUser(on=''principal'')'
    $address = switch -CaseSensitive ($Run.Area) {
        'entra' {
            @{
                eligible = "$script:PimRoles/roleEligibilityScheduleInstances$mine"
                active = "$script:PimRoles/roleAssignmentScheduleInstances$mine"
                request = "$script:PimRoles/roleAssignmentScheduleRequests$mine"
            }
        }
        'groups' {
            @{
                eligible = "$script:PimGroups/eligibilityScheduleInstances$mine"
                active = "$script:PimGroups/assignmentScheduleInstances$mine"
                request = "$script:PimGroups/assignmentScheduleRequests$mine"
            }
        }
        'azure' {
            $root = "$script:PimArm/$script:PimAuthorization"
            $asked = "?api-version=$script:PimApiVersion&`$filter="
            # Requests too: at the root Azure refuses asRequestor() to everyone.
            @{
                eligible = "$root/roleEligibilityScheduleInstances${asked}asTarget()"
                active = "$root/roleAssignmentScheduleInstances${asked}asTarget()"
                request = "$root/roleAssignmentScheduleRequests${asked}asTarget()"
            }
        }
    }
    $read = {
        param($state)
        $found = @(foreach ($item in (Get-LdoPimCollection -Run $Run -Uri $address[$state])) { ConvertTo-LdoPimRecord -Run $Run -Item $item -State $state })
        $found | Sort-Object -Property Role, Scope -Stable
    }
    $items = @(& $read 'eligible') + @(& $read 'active')
    $outright = $Run.Area -ceq 'azure' -and $Scope.Length -gt 0 -and
        @($items | Where-Object { $_.State -ceq 'active' -and -not $_.Activated -and (Test-LdoPimSame -First $_.Place -Second $Scope) }).Count -gt 0
    return [pscustomobject]@{
        Items = $items
        Requests = @(if (-not $WithoutRequest -or $outright) { & $read 'request' })
    }
}

function Test-LdoPimGivenBack {
    # Internal: whether an Azure role listed as assigned outright was in fact activated, and has
    # been deactivated since. For some minutes after a role is deactivated Resource Manager lists
    # it as assigned, with no end, though the role assignment behind it has gone, and refuses to
    # activate it again (RoleAssignmentExists). Such a role began with an activation of theirs,
    # which a role that was assigned did not. Request is the person's own for that role at that
    # scope.
    [OutputType([bool])]
    param([Parameter(Mandatory)]$Item, [AllowEmptyCollection()][object[]]$Request = @())

    if ($Item.State -cne 'active' -or $Item.Activated -or $null -eq $Item.Starts) { return $false }
    $began = $false
    $ended = $false
    foreach ($one in $Request) {
        $properties = Get-LdoPimField -Record $one.Raw -Name 'properties'
        if ($one.Action -eq 'SelfActivate') {
            $starts = Get-LdoPimMoment -Record (Get-LdoPimField -Record $properties -Name 'scheduleInfo') -Name 'startDateTime'
            # The two starts may be written a moment apart.
            if ($null -ne $starts -and ($starts - $Item.Starts).Duration().TotalSeconds -le 2) { $began = $true }
        }
        elseif ($one.Action -eq 'SelfDeactivate' -and $one.Status -in 'Revoked', 'Provisioned') {
            $created = Get-LdoPimMoment -Record $properties -Name 'createdOn'
            if ($null -ne $created -and $created -gt $Item.Starts) { $ended = $true }
        }
    }
    return $began -and $ended
}

function New-LdoPimStanding {
    # Internal: one role as it stands for whoever is signed in, out of what the API listed.
    # Eligible is set when it can be activated, Active when it is held now, Waiting when an
    # activation has been asked for and not yet approved, GivenBack for an Azure role deactivated
    # so recently that Azure will not activate it again yet. Name is what to call it in a sentence:
    # for a group 'member of' it, since 'member' alone does not say which.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Area, [Parameter(Mandatory)]$Listed, [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Place)

    $here = @($Listed.Items | Where-Object { (Test-LdoPimSame -First $_.Key -Second $Key) -and (Test-LdoPimSame -First $_.Place -Second $Place) })
    $eligible = @($here | Where-Object { $_.State -ceq 'eligible' })
    $own = @($Listed.Requests | Where-Object { (Test-LdoPimSame -First $_.Key -Second $Key) -and (Test-LdoPimSame -First $_.Place -Second $Place) })
    # Held by having been activated, when it is held that way at all: that one can be undone.
    $left = @($here | Where-Object { $Area -ceq 'azure' -and (Test-LdoPimGivenBack -Item $_ -Request $own) })
    $active = @($here | Where-Object { $_.State -ceq 'active' -and $_ -notin $left } | Sort-Object -Property { -not $_.Activated } -Stable)
    $waiting = @($own | Where-Object { $_.Action -eq 'selfActivate' -and $_.Status -eq 'PendingApproval' })
    return [pscustomobject]@{
        Area = $Area
        Role = $here[0].Role
        Scope = $here[0].Scope
        RoleId = $here[0].RoleId
        Place = $here[0].Place
        Name = if ($Area -ceq 'groups') { "$($here[0].Role) of $($here[0].Scope)" } else { $here[0].Role }
        Eligible = if ($eligible.Count -gt 0) { $eligible[0] } else { $null }
        Active = if ($active.Count -gt 0) { $active[0] } else { $null }
        Waiting = if ($waiting.Count -gt 0) { $waiting[0] } else { $null }
        GivenBack = $left.Count -gt 0 -and $active.Count -eq 0
        Settings = $null
    }
}

function Find-LdoPimEntraRole {
    # Internal: the Entra role a name or an id means, among those listed, at the one directory
    # scope it is meant at: the one asked for, else the only one.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Run, [Parameter(Mandatory)]$Listed, [Parameter(Mandatory)][string]$Role, [string]$DirectoryScope)

    $names = Get-LdoPimRoleName -Run $Run
    $text = $Role.Trim()
    $id = if (Test-LdoPimGuid -Text $text) { $text.ToLowerInvariant() } else { @($names.Keys | Where-Object { Test-LdoPimSame -First $names[$_] -Second $text }) | Select-Object -First 1 }
    if ([string]::IsNullOrEmpty($id)) { throw [LdoPimError]::new("no Entra role is named '$Role'") }
    $called = if ($names.ContainsKey($id)) { $names[$id] } else { $text }
    $places = Get-LdoPimDistinct -Value @(foreach ($item in $Listed.Items) { if (Test-LdoPimSame -First $item.Key -Second $id) { $item.Place } })
    if (-not [string]::IsNullOrWhiteSpace($DirectoryScope)) {
        $place = @($places | Where-Object { Test-LdoPimSame -First $_ -Second $DirectoryScope })
        if ($place.Count -eq 0) {
            $hint = if ($places.Count -gt 0) { "it is yours at: $(Get-LdoPimSome -Value $places)" } else { $script:PimListHint }
            throw [LdoPimError]::new("you neither hold nor can activate $called at $($DirectoryScope.Trim())", $hint)
        }
        return [pscustomobject]@{ Key = $id; Place = $place[0] }
    }
    if ($places.Count -eq 0) { throw [LdoPimError]::new("you neither hold nor can activate the Entra role $called", $script:PimListHint) }
    if ($places.Count -gt 1) {
        throw [LdoPimError]::new("$called is yours at $($places.Count) directory scopes", "say which with -DirectoryScope: $(Get-LdoPimSome -Value $places)")
    }
    return [pscustomobject]@{ Key = $id; Place = $places[0] }
}

function Find-LdoPimGroup {
    # Internal: the group a name or an object id means, among those the signed-in user is, or
    # could be, a member or an owner of.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Listed, [Parameter(Mandatory)][string]$Group, [Parameter(Mandatory)][string]$Access)

    $text = $Group.Trim()
    $by = if (Test-LdoPimGuid -Text $text) { 'Place' } else { 'Scope' }
    $ids = Get-LdoPimDistinct -Value @(foreach ($item in $Listed.Items) { if ($item.Key -ceq $Access -and (Test-LdoPimSame -First $item.$by -Second $text)) { $item.Place } })
    if ($ids.Count -eq 0) {
        $article = if ($Access -ceq 'owner') { 'an owner' } else { 'a member' }
        throw [LdoPimError]::new("you are not $article of a group '$text' through PIM, nor can be",
            "$script:PimListHint; give a group's object id if its name is not shown there, and ask for ownership with -Owner")
    }
    if ($ids.Count -gt 1) { throw [LdoPimError]::new("$($ids.Count) of your groups are named '$text'", "give the group's object id: $(Get-LdoPimSome -Value $ids)") }
    return [pscustomobject]@{ Key = $Access; Place = $ids[0] }
}

function Find-LdoPimAzureRole {
    # Internal: the Azure role a name means at exactly a scope: one given at a management group
    # is activated there, not at a subscription below it.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Listed, [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Scope)

    $named = @($Listed.Items | Where-Object { Test-LdoPimSame -First $_.Role -Second $Role })
    $here = @($named | Where-Object { Test-LdoPimSame -First $_.Place -Second $Scope })
    if ($here.Count -eq 0) {
        $elsewhere = Get-LdoPimDistinct -Value @(foreach ($item in $named) { $item.Place })
        $hint = if ($elsewhere.Count -gt 0) { "it is yours at: $(Get-LdoPimSome -Value $elsewhere)" } else { $script:PimListHint }
        throw [LdoPimError]::new("you neither hold nor can activate $($Role.Trim()) at $Scope", $hint)
    }
    return [pscustomobject]@{ Key = $here[0].Key; Place = $here[0].Place }
}

# ---------------------------------------------------------------------------------------------
# What a role's settings ask of an activation
# ---------------------------------------------------------------------------------------------

function ConvertFrom-LdoPimRule {
    # Internal: a role's settings, from the rules of its PIM policy. Resource Manager and Graph
    # use the same rule ids, so one reader serves all three areas.
    [OutputType([pscustomobject])]
    param([AllowEmptyCollection()][object[]]$Rule = @())

    $byId = @{}
    foreach ($one in $Rule) { $byId[(Get-LdoPimText -Record $one -Name 'id')] = $one }
    $enabled = @(Get-LdoPimItem -Record $byId -Name 'Enablement_EndUser_Assignment', 'enabledRules')
    $approval = Get-LdoPimField -Record $byId -Name 'Approval_EndUser_Assignment', 'setting'
    $approvers = foreach ($stage in (Get-LdoPimItem -Record $approval -Name 'approvalStages')) {
        foreach ($approver in (Get-LdoPimItem -Record $stage -Name 'primaryApprovers')) {
            foreach ($name in @('description', 'userId', 'groupId', 'id')) {
                $called = Get-LdoPimText -Record $approver -Name $name
                if ($called.Length -gt 0) { $called; break }
            }
        }
    }
    $expiry = {
        param($id)
        if (-not $byId.ContainsKey($id)) { return '' }
        if ((Get-LdoPimField -Record $byId[$id] -Name 'isExpirationRequired') -eq $false) { return 'permanent allowed' }
        $longest = Get-LdoPimText -Record $byId[$id] -Name 'maximumDuration'
        if ($longest.Length -gt 0) { return $longest }
        return 'required'
    }
    $context = 'AuthenticationContext_EndUser_Assignment'
    return [pscustomobject]@{
        MaxActivation = Get-LdoPimText -Record $byId -Name 'Expiration_EndUser_Assignment', 'maximumDuration'
        RequiresMfa = $enabled -contains 'MultiFactorAuthentication'
        RequiresJustification = $enabled -contains 'Justification'
        RequiresTicket = $enabled -contains 'Ticketing'
        RequiresApproval = (Get-LdoPimField -Record $approval -Name 'isApprovalRequired') -eq $true
        Approvers = [string[]]@($approvers)
        AuthenticationContext = if ((Get-LdoPimField -Record $byId -Name $context, 'isEnabled') -eq $true) { Get-LdoPimText -Record $byId -Name $context, 'claimValue' } else { '' }
        EligibleExpiry = & $expiry 'Expiration_Admin_Eligibility'
        ActiveExpiry = & $expiry 'Expiration_Admin_Assignment'
    }
}

function Get-LdoPimSetting {
    # Internal: what activating a role takes, read from its PIM policy.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Run, [Parameter(Mandatory)]$Standing)

    $quoted = { param($text) "'$($text.Replace("'", "''"))'" }
    if ($Run.Area -ceq 'azure') {
        $root = "$script:PimArm$(Get-LdoPimScope -Value $Standing.Place)/$script:PimAuthorization"
        $filter = [uri]::EscapeDataString("roleName eq $(& $quoted $Standing.Role)")
        $definitions = @(Get-LdoPimCollection -Run $Run -Uri "$root/roleDefinitions?api-version=$script:PimRolesApiVersion&`$filter=$filter" | ForEach-Object { Get-LdoPimText -Record $_ -Name 'id' })
        if ($definitions.Count -eq 0) { throw [LdoPimError]::new("no Azure role is named '$($Standing.Role)' at $($Standing.Place)") }
        # Its own definition, should two roles share the name.
        $own = Get-LdoPimLastName -Id $Standing.RoleId
        $definition = @($definitions | Sort-Object -Property { -not (Test-LdoPimSame -First (Get-LdoPimLastName -Id $_) -Second $own) } -Stable)[0]
        $filter = [uri]::EscapeDataString("roleDefinitionId eq $(& $quoted $definition)")
        $found = @(Get-LdoPimCollection -Run $Run -Uri "$root/roleManagementPolicyAssignments?api-version=$script:PimApiVersion&`$filter=$filter")
        $rules = 'properties', 'effectiveRules'
    }
    else {
        $where = if ($Run.Area -ceq 'groups') { "scopeId eq $(& $quoted $Standing.Place) and scopeType eq 'Group'" } else { 'scopeId eq ''/'' and scopeType eq ''DirectoryRole''' }
        $filter = [uri]::EscapeDataString("$where and roleDefinitionId eq $(& $quoted $Standing.RoleId)")
        $expand = [uri]::EscapeDataString('policy($expand=rules)')
        $found = @(Get-LdoPimCollection -Run $Run -Uri "$script:PimGraph/v1.0/policies/roleManagementPolicyAssignments?`$filter=$filter&`$expand=$expand")
        $rules = 'policy', 'rules'
    }
    if ($found.Count -eq 0) { throw [LdoPimError]::new("no PIM settings were found for $($Standing.Name)") }
    return ConvertFrom-LdoPimRule -Rule @(Get-LdoPimItem -Record $found[0] -Name $rules)
}

function Get-LdoPimNamedStanding {
    # Internal: how each role named stands for the signed-in user, in the order given, a role
    # named twice given once. What is theirs is read once for all of them. For is what the
    # reading is for: Activate reads their requests too, and the settings of each role an
    # activation would be planned for; Deactivate reads neither; Show reads both for every role.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Run, [Parameter(Mandatory)]$Named, [Parameter(Mandatory)][ValidateSet('Activate', 'Deactivate', 'Show')][string]$For)

    $listed = Get-LdoPimListed -Run $Run -WithoutRequest:($For -ceq 'Deactivate') -Scope $Named.Scope
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $Named.Names) {
        $which = switch -CaseSensitive ($Named.Area) {
            'entra' { Find-LdoPimEntraRole -Run $Run -Listed $listed -Role $name -DirectoryScope $Named.DirectoryScope }
            'groups' { Find-LdoPimGroup -Listed $listed -Group $name -Access $Named.Access }
            'azure' { Find-LdoPimAzureRole -Listed $listed -Role $name -Scope $Named.Scope }
        }
        if (-not $seen.Add("$($which.Key)|$($which.Place)")) { continue }
        $standing = New-LdoPimStanding -Area $Named.Area -Listed $listed -Key $which.Key -Place $which.Place
        $toActivate = $null -ne $standing.Eligible -and $null -eq $standing.Active -and $null -eq $standing.Waiting -and -not $standing.GivenBack
        if ($For -ceq 'Show' -or ($For -ceq 'Activate' -and $toActivate)) { $standing.Settings = Get-LdoPimSetting -Run $Run -Standing $standing }
        $standing
    }
}

function Resolve-LdoPimNamed {
    # Internal: which roles a command was given and which of the areas they are in, once they
    # are named in a way that says: groups with -Group, Azure roles with -Scope, else Entra
    # roles.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound)

    $given = { param($name) $Bound.ContainsKey($name) -and $null -ne $Bound[$name] }
    $roles = @(if (& $given 'Role') { $Bound['Role'] })
    $groups = @(if (& $given 'Group') { $Bound['Group'] })
    if (@($roles + $groups | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) { throw [LdoPimError]::new('a role or a group is named by something') }
    $owner = (& $given 'Owner') -and [bool]$Bound['Owner']
    if ($groups.Count -gt 0) {
        if ($roles.Count -gt 0 -or (& $given 'Scope') -or (& $given 'DirectoryScope')) {
            throw [LdoPimError]::new('give roles, or groups with -Group, not both: -Scope and -DirectoryScope are for roles')
        }
        return [pscustomobject]@{ Area = 'groups'; Names = $groups; Scope = ''; DirectoryScope = ''; Access = $(if ($owner) { 'owner' } else { 'member' }) }
    }
    if ($owner) { throw [LdoPimError]::new('-Owner goes with -Group') }
    if ($roles.Count -eq 0) { throw [LdoPimError]::new('name a role, or a group with -Group') }
    if ((& $given 'Scope') -and (& $given 'DirectoryScope')) {
        throw [LdoPimError]::new('a role is an Azure role (-Scope) or an Entra role (-DirectoryScope), not both')
    }
    $area = if (& $given 'Scope') { 'azure' } else { 'entra' }
    $scope = if ($area -ceq 'azure') { Get-LdoPimScope -Value $Bound['Scope'] } else { '' }
    return [pscustomobject]@{ Area = $area; Names = $roles; Scope = $scope; DirectoryScope = "$($Bound['DirectoryScope'])"; Access = '' }
}

# ---------------------------------------------------------------------------------------------
# Planning a request
# ---------------------------------------------------------------------------------------------

function ConvertFrom-LdoPimIsoDuration {
    # Internal: an ISO 8601 duration of days, hours, minutes and seconds (PT8H, P1D), or nothing
    # when the text is not one.
    [OutputType([timespan])]
    param([AllowEmptyString()][string]$Text)

    if ($Text.Trim() -notmatch '\AP(?:(?<d>[0-9]{1,6})D)?(?:T(?:(?<h>[0-9]{1,6})H)?(?:(?<m>[0-9]{1,8})M)?(?:(?<s>[0-9]{1,8})S)?)?\z' -or $Matches.Count -eq 1) { return $null }
    $part = @{ d = 0; h = 0; m = 0; s = 0 }
    foreach ($unit in @($part.Keys)) { if ($Matches.ContainsKey($unit)) { $part[$unit] = [int]$Matches[$unit] } }
    return [timespan]::new($part.d, $part.h, $part.m, $part.s)
}

function ConvertTo-LdoPimDuration {
    # Internal: how long to activate a role for, as a person gives it: 8h, 30m, 1h30m, or ISO
    # 8601 as the role's settings show it (PT8H).
    [OutputType([timespan])]
    param([AllowEmptyString()][string]$Text)

    $value = $Text.Trim()
    if ($value -match '\A[0-9]+\z') { throw [LdoPimError]::new("'$Text' has no unit", 'use e.g. 8h, 30m or 1h30m') }
    $span = ConvertFrom-LdoPimIsoDuration -Text $value
    if ($null -ne $span -and $span -gt [timespan]::Zero) { return $span }
    $bare = $value.Replace(' ', '')
    if ($bare -notmatch '\A([0-9]{1,6}[dhms])+\z') { throw [LdoPimError]::new("cannot read the duration '$Text'", 'use e.g. 8h, 30m or 1h30m') }
    $size = @{ d = 86400; h = 3600; m = 60; s = 1 }
    $seconds = [long]0
    foreach ($part in [regex]::Matches($bare, '([0-9]+)([dhms])', 'IgnoreCase')) { $seconds += [long]$part.Groups[1].Value * $size[$part.Groups[2].Value] }
    if ($seconds -eq 0) { throw [LdoPimError]::new("the duration '$Text' must be more than zero") }
    return [timespan]::FromSeconds($seconds)
}

function Format-LdoPimIsoDuration {
    # Internal: whole minutes as ISO 8601, in hours and minutes as the reference writes them.
    [OutputType([string])]
    param([Parameter(Mandatory)][timespan]$Span)

    $hours = [Math]::Floor($Span.TotalHours)
    return 'PT' + $(if ($hours -gt 0) { "${hours}H" }) + $(if ($Span.Minutes -gt 0) { "$($Span.Minutes)M" })
}

function Format-LdoPimSpan {
    # Internal: a length of time as a person would give it: 1d, 8h, 90m.
    [OutputType([string])]
    param([Parameter(Mandatory)][timespan]$Span)

    $seconds = [long]$Span.TotalSeconds
    foreach ($unit in @(@('d', 86400), @('h', 3600), @('m', 60))) {
        if ($seconds -gt 0 -and $seconds % $unit[1] -eq 0) { return "$($seconds / $unit[1])$($unit[0])" }
    }
    return "${seconds}s"
}

function Get-LdoPimLine {
    # Internal: text trimmed, when it is one line.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string]$What)

    $text = $Value.Trim()
    if ($text -cmatch '[\x00-\x1f\x7f]') { throw [LdoPimError]::new("$What is one line of text") }
    return $text
}

function Resolve-LdoPimAsk {
    # Internal: what an activation is asked with, its text trimmed, once it is something a
    # request can carry. Duration is empty for the longest the role allows.
    [OutputType([pscustomobject])]
    param([AllowEmptyString()][string]$Reason, [AllowEmptyString()][string]$Duration, [AllowEmptyString()][string]$Ticket, [AllowEmptyString()][string]$TicketSystem)

    $asked = [pscustomobject]@{
        Reason = Get-LdoPimLine -Value $Reason -What 'a reason'
        Duration = if ($Duration.Length -gt 0) { ConvertTo-LdoPimDuration -Text $Duration } else { $null }
        Ticket = Get-LdoPimLine -Value $Ticket -What 'a ticket''s number'
        TicketSystem = Get-LdoPimLine -Value $TicketSystem -What 'a ticket system''s name'
    }
    if ($asked.Reason.Length -eq 0) { throw [LdoPimError]::new('an activation says why', 'give the reason with -Reason') }
    if ($asked.TicketSystem.Length -gt 0 -and $asked.Ticket.Length -eq 0) { throw [LdoPimError]::new('a ticket system is named only with the ticket''s number') }
    if ($null -ne $asked.Duration -and $asked.Duration.TotalSeconds % 60 -ne 0) {
        throw [LdoPimError]::new('a role is activated for whole minutes', 'use e.g. 8h, 30m or 1h30m')
    }
    return $asked
}

function Get-LdoPimSpan {
    # Internal: how long an activation lasts: what was asked, within the longest the role
    # allows, else that longest.
    [OutputType([timespan])]
    param([Parameter(Mandatory)]$Standing, [Parameter(Mandatory)]$Asked)

    $longest = ConvertFrom-LdoPimIsoDuration -Text $Standing.Settings.MaxActivation
    if ($null -eq $Asked.Duration) {
        if ($null -eq $longest) { throw [LdoPimError]::new("the settings of $($Standing.Name) do not say how long it may be active", 'say how long with -Duration') }
        return $longest
    }
    if ($null -ne $longest -and $Asked.Duration -gt $longest) {
        throw [LdoPimError]::new("$($Standing.Name) can be active for $(Format-LdoPimSpan -Span $longest) at most", 'give that or less with -Duration, or leave -Duration out for the longest')
    }
    return $Asked.Duration
}

function Get-LdoPimNote {
    # Internal: what activating a role takes that cannot be checked from here.
    [OutputType([string[]])]
    param([Parameter(Mandatory)]$Standing)

    $settings = $Standing.Settings
    $notes = @(
        if ($settings.RequiresApproval) {
            $by = if (@($settings.Approvers).Count -gt 0) { " by $($settings.Approvers -join ', ')" } else { '' }
            "$($Standing.Name) needs approval${by}: the request waits for it"
        }
        if ($settings.RequiresMfa) { "$($Standing.Name) needs MFA: if the request is refused, sign in again with MFA" }
        if ($settings.AuthenticationContext.Length -gt 0) { "$($Standing.Name) asks for the authentication context $($settings.AuthenticationContext), $script:PimPortalOnly" }
    )
    return , [string[]]$notes
}

function Get-LdoPimEligibility {
    # Internal: the name of the eligibility an Azure role comes from, which its request links
    # itself to: from the eligible role, else from the active one that came of it.
    [OutputType([string])]
    param([Parameter(Mandatory)]$Standing)

    $found = Get-LdoPimText -Record $Standing.Eligible -Name 'Raw', 'properties', 'roleEligibilityScheduleId'
    if ($found.Length -eq 0) { $found = Get-LdoPimText -Record $Standing.Active -Name 'Raw', 'properties', 'linkedRoleEligibilityScheduleId' }
    $name = Get-LdoPimLastName -Id $found
    if (-not (Test-LdoPimGuid -Text $name)) { throw [LdoPimError]::new("Azure PIM did not say which eligibility $($Standing.Role) comes from") }
    return $name.ToLowerInvariant()
}

function Get-LdoPimBody {
    # Internal: the request that activates a role (with what was Asked, for a Span from Now), or
    # the one that deactivates it when nothing is Asked. Microsoft's reference shows the first in
    # full for each API and names the second without showing it, so that one follows the
    # properties the reference lists.
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)]$Standing, [Parameter(Mandatory)][string]$PrincipalId, $Asked, [timespan]$Span, [datetime]$Now)

    $activating = $null -ne $Asked
    $body = switch -CaseSensitive ($Standing.Area) {
        'entra' {
            [ordered]@{
                action = $(if ($activating) { 'selfActivate' } else { 'selfDeactivate' })
                principalId = $PrincipalId
                roleDefinitionId = $Standing.RoleId
                directoryScopeId = $Standing.Place
            }
        }
        'groups' {
            [ordered]@{
                accessId = $Standing.RoleId
                principalId = $PrincipalId
                groupId = $Standing.Place
                action = $(if ($activating) { 'selfActivate' } else { 'selfDeactivate' })
            }
        }
        'azure' {
            [ordered]@{
                principalId = $PrincipalId
                roleDefinitionId = $Standing.RoleId
                requestType = $(if ($activating) { 'SelfActivate' } else { 'SelfDeactivate' })
                linkedRoleEligibilityScheduleId = Get-LdoPimEligibility -Standing $Standing
            }
        }
    }
    if ($activating) {
        $body['justification'] = $Asked.Reason
        $body['scheduleInfo'] = [ordered]@{
            startDateTime = $Now.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
            # The reference's own examples write AfterDuration for a role, and afterDuration for
            # a group.
            expiration = [ordered]@{ type = $(if ($Standing.Area -ceq 'groups') { 'afterDuration' } else { 'AfterDuration' }); duration = Format-LdoPimIsoDuration -Span $Span }
        }
        if ($Asked.Ticket.Length -gt 0) {
            $body['ticketInfo'] = [ordered]@{ ticketNumber = $Asked.Ticket }
            if ($Asked.TicketSystem.Length -gt 0) { $body['ticketInfo']['ticketSystem'] = $Asked.TicketSystem }
        }
        # An eligibility given with a condition is activated with it, as the reference's example is.
        $condition = Get-LdoPimText -Record $Standing.Eligible -Name 'Raw', 'properties', 'condition'
        if ($Standing.Area -ceq 'azure' -and $condition.Length -gt 0) {
            $body['condition'] = $condition
            $body['conditionVersion'] = Get-LdoPimText -Record $Standing.Eligible -Name 'Raw', 'properties', 'conditionVersion'
        }
    }
    if ($Standing.Area -ceq 'azure') { return [ordered]@{ properties = $body } }
    return $body
}

function Get-LdoPimPlan {
    # Internal: what would change about one role as it stands: the changes a person is shown and
    # the body of the one request that makes them. Problem says why a role that is not as asked
    # is left alone all the same, and Notes what to know before the request goes. With nothing
    # Asked it is a deactivation.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Standing, $Asked, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][datetime]$Now)

    $plan = [pscustomobject]@{ Standing = $Standing; Changes = @(); Body = $null; Problem = ''; Notes = @() }
    if ($null -eq $Standing.Eligible -and $null -eq $Standing.Active) { throw [LdoPimError]::new("you neither hold nor can activate $($Standing.Name)") }
    if ($null -eq $Asked) {
        $active = $Standing.Active
        if ($null -eq $active) { return $plan }
        if (-not $active.Activated) { $plan.Problem = $script:PimStanding; return $plan }
        if ($null -ne $active.Starts -and ($Now.ToUniversalTime() - $active.Starts) -lt $script:PimSettle) { $plan.Problem = $script:PimTooSoon; return $plan }
        $plan.Changes = @([pscustomobject]@{ Field = 'state'; From = 'active'; To = 'eligible' })
        $plan.Body = Get-LdoPimBody -Standing $Standing -PrincipalId $PrincipalId
        return $plan
    }
    if ($null -ne $Standing.Active) { return $plan }
    if ($null -ne $Standing.Waiting) { $plan.Problem = $script:PimWaiting; return $plan }
    if ($Standing.GivenBack) { $plan.Problem = $script:PimJustEnded; return $plan }
    $span = Get-LdoPimSpan -Standing $Standing -Asked $Asked
    if ($Standing.Settings.RequiresTicket -and $Asked.Ticket.Length -eq 0) { throw [LdoPimError]::new("$($Standing.Name) wants a ticket", 'give its number with -Ticket') }
    $plan.Changes = @(
        [pscustomobject]@{ Field = 'state'; From = 'eligible'; To = 'active' }
        [pscustomobject]@{ Field = 'duration'; From = $null; To = Format-LdoPimIsoDuration -Span $span }
    )
    $plan.Body = Get-LdoPimBody -Standing $Standing -PrincipalId $PrincipalId -Asked $Asked -Span $span -Now $Now
    $plan.Notes = Get-LdoPimNote -Standing $Standing
    return $plan
}

# ---------------------------------------------------------------------------------------------
# Sending the requests
# ---------------------------------------------------------------------------------------------

function Send-LdoPimPlan {
    # Internal: send the one request a plan holds, and give what became of it: changed, or
    # waiting for approval. It is sent once: after a timeout it is not sent again, in case it was
    # taken. One that comes back refused throws.
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Run, [Parameter(Mandatory)]$Plan)

    $standing = $Plan.Standing
    if ($Run.Area -ceq 'azure') {
        $uri = "$script:PimArm$(Get-LdoPimScope -Value $standing.Place)/$script:PimAuthorization/roleAssignmentScheduleRequests/$([guid]::NewGuid())?api-version=$script:PimApiVersion"
        $answer = Invoke-LdoPimRequest -Run $Run -Method Put -Uri $uri -Body $Plan.Body
        $status = Get-LdoPimText -Record $answer -Name 'properties', 'status'
    }
    else {
        $uri = if ($Run.Area -ceq 'groups') { "$script:PimGroups/assignmentScheduleRequests" } else { "$script:PimRoles/roleAssignmentScheduleRequests" }
        $answer = Invoke-LdoPimRequest -Run $Run -Method Post -Uri $uri -Body $Plan.Body
        $status = Get-LdoPimText -Record $answer -Name 'status'
    }
    $deactivates = @($Plan.Changes | Where-Object { $_.To -ceq 'eligible' }).Count -gt 0
    if ($status -in $script:PimRefused -and -not ($deactivates -and $status -eq 'Revoked')) { throw [LdoPimError]::new("the request for $($standing.Name) came back $status") }
    if ($status -in $script:PimPending) { return $script:PimWaiting }
    return 'changed'
}

function Write-LdoPimSummary {
    # Internal: say how many roles changed, or would, and what stands in the way.
    [OutputType([void])]
    param([AllowEmptyCollection()][object[]]$Plan = @(), [AllowEmptyCollection()][object[]]$Outcome = @(), [Parameter(Mandatory)][int]$MaxChanges, [switch]$Write)

    foreach ($one in $Plan) {
        if ($one.Problem.Length -gt 0) { Write-LdoLog -Level WARN -Message "Role $($one.Standing.Name) was $($one.Problem): left alone." }
    }
    $count = @{}
    foreach ($result in 'changed', 'to change', 'as asked already', $script:PimWaiting) { $count[$result] = @($Outcome | Where-Object { $_.Result -ceq $result }).Count }
    if ($Write) {
        Write-LdoLog -Level INFO -Message "Changed $($count['changed']) role(s); $($count['as asked already']) as asked already."
        # A role whose request was waiting before this run has been warned about above.
        $sent = $count[$script:PimWaiting] - @($Plan | Where-Object { $_.Problem -ceq $script:PimWaiting }).Count
        if ($sent -gt 0) { Write-LdoLog -Level INFO -Message "$sent role(s) asked for, waiting for approval." }
        return
    }
    Write-LdoLog -Level INFO -Message "$($count['to change']) role(s) to change, $($count['as asked already']) as asked already (-Write makes the changes)."
    if ($count['to change'] -gt $MaxChanges) {
        Write-LdoLog -Level WARN -Message "That is more than one run changes ($MaxChanges): -Write would change none without a higher -MaxChanges."
    }
}

function Invoke-LdoPimChange {
    # Internal: read how each role named stands, plan every request, and with Write send them.
    # Every role is read and planned before any request is sent, so a role that is not the
    # person's, or cannot be activated as asked, stops the run with nothing sent. Gives an
    # outcome for each role, and the error that stopped the run if one did.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Named, $Asked, [Parameter(Mandatory)][int]$MaxChanges, [switch]$Write, [int]$MaxRetries = 5)

    $run = New-LdoPimRun -Area $Named.Area -MaxRetries $MaxRetries
    $now = Get-Date
    $for = if ($null -eq $Asked) { 'Deactivate' } else { 'Activate' }
    $plans = @(foreach ($standing in (Get-LdoPimNamedStanding -Run $run -Named $Named -For $for)) { Get-LdoPimPlan -Standing $standing -Asked $Asked -PrincipalId $run.Me -Now $now })
    foreach ($plan in $plans) { foreach ($note in $plan.Notes) { Write-LdoLog -Level INFO -Message "$note." } }
    $toChange = @($plans | Where-Object { $_.Changes.Count -gt 0 }).Count
    if ($Write -and $toChange -gt $MaxChanges) {
        throw [LdoPimError]::new("$toChange roles would change, and the most in one run is $MaxChanges", 'run it without writing to see them, then raise the limit')
    }
    $stopped = $null
    $outcomes = @(foreach ($plan in $plans) {
            $result = 'to change'
            if ($plan.Changes.Count -eq 0) { $result = if ($plan.Problem.Length -gt 0) { $plan.Problem } else { 'as asked already' } }
            elseif ($Write -and $null -ne $stopped) { $result = 'not attempted' }
            elseif ($Write) {
                try { $result = Send-LdoPimPlan -Run $run -Plan $plan }
                catch {
                    $stopped = $_
                    $result = 'failed'
                }
            }
            [pscustomobject]@{ Role = $plan.Standing.Role; Scope = $plan.Standing.Scope; Result = $result; Changes = $plan.Changes }
        })
    Write-LdoPimSummary -Plan $plans -Outcome $outcomes -MaxChanges $MaxChanges -Write:$Write
    return [pscustomobject]@{ Outcomes = $outcomes; Stopped = $stopped }
}

# ---------------------------------------------------------------------------------------------
# The commands
# ---------------------------------------------------------------------------------------------

function ConvertTo-LdoPimRole {
    # Internal: a standing as Get-LdoPimRole gives it.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Standing)

    $how = if ($null -ne $Standing.Active) { $Standing.Active } else { $Standing.Eligible }
    $state = if ($null -ne $Standing.Active) { 'active' } elseif ($null -ne $Standing.Waiting) { $script:PimWaiting } else { 'eligible' }
    return [pscustomobject]@{
        Area = $Standing.Area
        Role = $Standing.Role
        Scope = $Standing.Scope
        State = $state
        Eligible = $null -ne $Standing.Eligible
        MemberType = $how.MemberType
        AssignmentType = $how.AssignmentType
        Starts = $how.Starts
        Ends = $how.Ends
        ScopeId = $Standing.Place
        Settings = $Standing.Settings
    }
}

function Get-LdoPimRole {
    <#
    .SYNOPSIS
        Says how your own PIM roles stand, and what activating them takes.

    .DESCRIPTION
        Reads the roles of whoever is signed in through Privileged Identity Management: those
        they can activate, those they hold now, and those they have asked for and are waiting on.
        It changes nothing.

        With no role named it lists every one of them, in all three areas or those -Area picks.
        An area that cannot be read is named in a warning and the others are still listed.

        With roles named (Entra roles by name, Azure roles with -Scope, groups with -Group) it
        gives those, each with its Settings: the longest it may be active, whether it needs MFA,
        a justification, a ticket or approval, who approves, and any authentication context.

        Entra roles and groups are read with the Graph module's token, from an Az context. It
        must be a person's, and carry the PIM scopes (see the notes), which Azure PowerShell's
        own sign-in may not. Azure roles are read with the Azure CLI's sign-in. The tenant needs
        Microsoft Entra ID P2 or ID Governance.

    .PARAMETER Role
        The roles, by name. An Entra role may be named by its id too. With -Scope they are Azure
        roles.

    .PARAMETER Scope
        For Azure roles: exactly where the roles are yours, such as /subscriptions/ID or a
        management group's id.

    .PARAMETER DirectoryScope
        For an Entra role that is yours at more than one directory scope: which, such as / or
        /administrativeUnits/ID.

    .PARAMETER Group
        PIM for Groups groups, by name or object id, in place of roles.

    .PARAMETER Owner
        With -Group: ownership, rather than membership.

    .PARAMETER Area
        With no role named: the areas to list, among Azure, Entra and Groups. Defaults to all.

    .PARAMETER MaxRetries
        Maximum attempts per call. Defaults to 5.

    .EXAMPLE
        Get-LdoPimRole -Area Entra | Where-Object State -EQ 'eligible'

    .EXAMPLE
        (Get-LdoPimRole 'Global Reader').Settings

    .EXAMPLE
        Get-LdoPimRole Owner -Scope /subscriptions/00000000-0000-0000-0000-000000000000

    .EXAMPLE
        Get-LdoPimRole -Group 'Platform Admins' -Owner

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each role, with Area, Role, Scope,
        State (eligible, active or waiting for approval), Eligible (whether it can be activated),
        MemberType, AssignmentType (Activated or Assigned, for an active role), Starts, Ends,
        ScopeId (what -Scope or -DirectoryScope takes, or the group's id) and Settings.

    .NOTES
        Delegated Graph permissions, for Entra roles: RoleManagement.Read.Directory and
        RoleAssignmentSchedule.ReadWrite.Directory (Graph asks for it even to list requests). For
        groups: PrivilegedEligibilitySchedule.Read.AzureADGroup,
        PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup, RoleManagementPolicy.Read.AzureADGroup
        and Group.ReadBasic.All (without it a group shows as its id).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'How the roles are named is read from $PSBoundParameters.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][AllowEmptyString()][string[]]$Role,
        [string]$Scope,
        [string]$DirectoryScope,
        [AllowEmptyString()][string[]]$Group,
        [switch]$Owner,
        [ValidateSet('Azure', 'Entra', 'Groups')][string[]]$Area,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    try {
        $naming = @('Role', 'Scope', 'DirectoryScope', 'Group', 'Owner' | Where-Object { $PSBoundParameters.ContainsKey($_) })
        if ($naming.Count -gt 0) {
            if ($PSBoundParameters.ContainsKey('Area')) { throw [LdoPimError]::new('-Area lists every role of yours: name no roles with it') }
            $named = Resolve-LdoPimNamed -Bound $PSBoundParameters
            $run = New-LdoPimRun -Area $named.Area -MaxRetries $MaxRetries
            Get-LdoPimNamedStanding -Run $run -Named $named -For Show | ForEach-Object { ConvertTo-LdoPimRole -Standing $_ }
            return
        }
        $areas = if ($PSBoundParameters.ContainsKey('Area')) { Get-LdoPimDistinct -Value $Area.ToLowerInvariant() } else { @('azure', 'entra', 'groups') }
        $failed = $null
        $unread = 0
        foreach ($one in $areas) {
            try {
                $listed = Get-LdoPimListed -Run (New-LdoPimRun -Area $one -MaxRetries $MaxRetries)
                $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($item in $listed.Items) {
                    if (-not $seen.Add("$($item.Key)|$($item.Place)")) { continue }
                    ConvertTo-LdoPimRole -Standing (New-LdoPimStanding -Area $one -Listed $listed -Key $item.Key -Place $item.Place)
                }
            }
            catch {
                $failed = $_
                $unread++
                if ($areas.Count -gt 1) { Write-LdoLog -Level WARN -Message "${one}: $($_.Exception.Message)" }
            }
        }
        if ($unread -eq $areas.Count) {
            if ($unread -gt 1) { throw [LdoPimError]::new('none of the PIM areas could be read', 'the warnings above say why') }
            throw $failed
        }
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over and the function
        # carries on, past the check that refused. This always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Enable-LdoPimRole {
    <#
    .SYNOPSIS
        Activates your own PIM roles, and only says what it would ask for unless given -Write.

    .DESCRIPTION
        Asks Privileged Identity Management to make active roles that whoever is signed in is
        eligible for: Entra roles by name, Azure roles with -Scope, or groups with -Group. It acts
        for that person and nobody else, assigns nothing and approves nothing.

        Without -Write nothing is sent: each role is returned with what would change. Either way
        it first reads how every role stands and what its settings ask, and plans every request
        before any is sent:

        - A role active already is left alone, and so is one whose request is waiting for
          approval, so running it twice asks once. An Azure role deactivated in the last few
          minutes is left alone too: Azure refuses to activate it until it stops listing it.
        - A role that is not yours to activate stops the run with nothing sent, saying where it is
          yours when it is yours somewhere else. An Azure role is activated at the scope its
          eligibility is at.
        - A longer -Duration than the role allows stops the run, and so does no -Ticket for a role
          that wants one.
        - One run sends 20 requests at most. With more to send, -Write sends none until
          -MaxChanges is raised.

        A role that needs approval is asked for and then waits: its Result is 'waiting for
        approval', and a later run finds it active. Microsoft checks MFA and any Conditional Access
        authentication context itself: a request it refuses for want of one is explained, and the
        context can only be given in the portal.

        Each request is sent once. One that fails, a throttled one too, is not sent again, in case
        it was taken: run it again, and it reads how the role stands first. A failure stops the
        run: the roles are still returned, saying which changed, which failed and which were not
        attempted, and the error is written.

        Entra roles and groups need an Az context whose Graph token is a person's and carries the
        PIM scopes (see the notes), which Azure PowerShell's own sign-in may not: get a token as
        yourself through an app registration that has them, and give it to Connect-AzAccount with
        -MicrosoftGraphAccessToken, beside -AccessToken and -AccountId. Azure roles use the Azure
        CLI's sign-in. The twin of the ldo CLI's 'ldo pim activate', planning the same requests.

    .PARAMETER Role
        The roles, by name, each whole: a role's name may have a comma in it. An Entra role may be
        named by its id too. With -Scope they are Azure roles.

    .PARAMETER Reason
        Why: the justification PIM records. Always needed, whether or not a role's settings ask
        for one.

    .PARAMETER Scope
        For Azure roles: exactly where the roles are yours, such as /subscriptions/ID or a
        management group's id.

    .PARAMETER DirectoryScope
        For an Entra role that is yours at more than one directory scope: which, such as / or
        /administrativeUnits/ID.

    .PARAMETER Group
        PIM for Groups groups, by name or object id, in place of roles.

    .PARAMETER Owner
        With -Group: ownership, rather than membership.

    .PARAMETER Duration
        How long: 8h, 30m, 1h30m, or ISO 8601 (PT8H). Defaults to the longest the role allows.

    .PARAMETER Ticket
        The ticket's number, for a role that wants one.

    .PARAMETER TicketSystem
        With -Ticket: the system it is in.

    .PARAMETER MaxChanges
        The most roles one run changes. Defaults to 20. With more to change, -Write changes none.

    .PARAMETER Write
        Send the requests, rather than only say which.

    .PARAMETER MaxRetries
        Maximum attempts per read. Defaults to 5. A request is sent once whatever this is.

    .EXAMPLE
        Enable-LdoPimRole 'Global Reader' -Reason 'Reviewing sign-in logs'

        Says what it would ask for, and sends nothing.

    .EXAMPLE
        Enable-LdoPimRole 'Global Reader', 'Security Administrator' -Reason 'On call' -Write

    .EXAMPLE
        Enable-LdoPimRole Owner -Scope /subscriptions/00000000-0000-0000-0000-000000000000 -Reason 'Change 123' -Duration 2h -Write

    .EXAMPLE
        Enable-LdoPimRole -Group 'Platform Admins' -Owner -Reason 'On call' -Ticket CHG123 -TicketSystem ServiceNow -Write

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each role, with Role, Scope, Result
        (to change, changed, as asked already, waiting for approval, failed or not attempted) and
        Changes, each a Field with its value From and To.

    .NOTES
        Delegated Graph permissions, for Entra roles: RoleManagement.Read.Directory and
        RoleAssignmentSchedule.ReadWrite.Directory. For groups:
        PrivilegedEligibilitySchedule.Read.AzureADGroup,
        PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup, RoleManagementPolicy.Read.AzureADGroup
        and Group.ReadBasic.All, to name one with -Group. An Azure role needs only its eligibility.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'How the roles are named is read from $PSBoundParameters.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][AllowEmptyString()][string[]]$Role,
        [Parameter(Mandatory)][string]$Reason,
        [string]$Scope,
        [string]$DirectoryScope,
        [AllowEmptyString()][string[]]$Group,
        [switch]$Owner,
        [string]$Duration,
        [string]$Ticket,
        [string]$TicketSystem,
        [ValidateRange(1, 100000)][int]$MaxChanges = $script:PimMaxChanges,
        [switch]$Write,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    $done = $null
    try {
        $named = Resolve-LdoPimNamed -Bound $PSBoundParameters
        if ($PSBoundParameters.ContainsKey('Duration') -and [string]::IsNullOrWhiteSpace($Duration)) { ConvertTo-LdoPimDuration -Text $Duration | Out-Null }
        $asked = Resolve-LdoPimAsk -Reason $Reason -Duration $Duration -Ticket $Ticket -TicketSystem $TicketSystem
        $done = Invoke-LdoPimChange -Named $named -Asked $asked -MaxChanges $MaxChanges -Write:$Write -MaxRetries $MaxRetries
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over: this always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
    $done.Outcomes
    if ($null -ne $done.Stopped) { $PSCmdlet.WriteError($done.Stopped) }
}

function Disable-LdoPimRole {
    <#
    .SYNOPSIS
        Deactivates PIM roles you activated, before their time is up, and only says what it would
        do unless given -Write.

    .DESCRIPTION
        Ends roles that whoever is signed in activated through Privileged Identity Management:
        Entra roles by name, Azure roles with -Scope, or groups with -Group. Without -Write nothing
        is sent: each role is returned with what would change.

        Only what was activated. A role assigned outright is left alone with a warning, and so is
        one activated less than five minutes ago, which Microsoft refuses to deactivate. A role that
        is not active is as asked already. Every role is read before any request is sent, one run
        sends 20 at most unless -MaxChanges raises it, and each request is sent once, as
        Enable-LdoPimRole sends them.

        The sign-ins are those of Enable-LdoPimRole. The twin of the ldo CLI's 'ldo pim
        deactivate', planning the same requests.

    .PARAMETER Role
        The roles, by name. An Entra role may be named by its id too. With -Scope they are Azure
        roles.

    .PARAMETER Scope
        For Azure roles: exactly where the roles are yours, such as /subscriptions/ID or a
        management group's id.

    .PARAMETER DirectoryScope
        For an Entra role that is yours at more than one directory scope: which, such as / or
        /administrativeUnits/ID.

    .PARAMETER Group
        PIM for Groups groups, by name or object id, in place of roles.

    .PARAMETER Owner
        With -Group: ownership, rather than membership.

    .PARAMETER MaxChanges
        The most roles one run changes. Defaults to 20. With more to change, -Write changes none.

    .PARAMETER Write
        Send the requests, rather than only say which.

    .PARAMETER MaxRetries
        Maximum attempts per read. Defaults to 5. A request is sent once whatever this is.

    .EXAMPLE
        Disable-LdoPimRole 'Global Reader' -Write

    .EXAMPLE
        Disable-LdoPimRole Owner -Scope /subscriptions/00000000-0000-0000-0000-000000000000

        Says what it would do, and sends nothing.

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each role, with Role, Scope, Result
        (to change, changed, as asked already, failed, not attempted, or why it was left alone) and
        Changes, each a Field with its value From and To.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'How the roles are named is read from $PSBoundParameters.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][AllowEmptyString()][string[]]$Role,
        [string]$Scope,
        [string]$DirectoryScope,
        [AllowEmptyString()][string[]]$Group,
        [switch]$Owner,
        [ValidateRange(1, 100000)][int]$MaxChanges = $script:PimMaxChanges,
        [switch]$Write,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    $done = $null
    try {
        $named = Resolve-LdoPimNamed -Bound $PSBoundParameters
        $done = Invoke-LdoPimChange -Named $named -MaxChanges $MaxChanges -Write:$Write -MaxRetries $MaxRetries
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over: this always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
    $done.Outcomes
    if ($null -ne $done.Stopped) { $PSCmdlet.WriteError($done.Stopped) }
}

Export-ModuleMember -Function `
    Get-LdoPimRole, `
    Enable-LdoPimRole, `
    Disable-LdoPimRole
