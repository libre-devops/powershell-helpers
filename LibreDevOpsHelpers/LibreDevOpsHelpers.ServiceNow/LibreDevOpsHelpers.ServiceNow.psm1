Set-StrictMode -Version Latest

# ServiceNow security incidents (Security Incident Response) through the Table API: their
# fields and choices as the instance defines them, the incidents themselves, and raising one.
# The twin of the ldo CLI's 'ldo snow sir', reading and sending the same things.
#
# Every call signs in for itself, from its parameters or the environment: with a username and
# password, or OAuth through an application registry entry on the instance. Nothing is kept
# afterwards, and no password, secret or token is written to a file or a log.

class LdoServiceNowError : System.Exception {
    # Something asked for that the instance does not have or would not take, or a request it
    # refused. Reason says what is wrong and Hint what to do; the message holds both, as ldo
    # prints them.
    [string]$Reason
    [string]$Hint

    LdoServiceNowError([string]$reason) : base($reason) {
        $this.Reason = $reason
        $this.Hint = ''
    }

    LdoServiceNowError([string]$reason, [string]$hint) : base($(if ($hint) { "$reason ($hint)" } else { $reason })) {
        $this.Reason = $reason
        $this.Hint = $hint
    }
}

# Security Incident Response's table of security incidents.
$script:SnowTable = 'sn_si_incident'
$script:SnowPageSize = 1000
$script:SnowTimeout = 30
# More tables than any real hierarchy has: a loop in sys_db_object stops here.
$script:SnowDepth = 10
# A body is sent as UTF-8 whatever the version of PowerShell, so text keeps its letters.
$script:SnowContentType = 'application/json; charset=utf-8'
$script:SnowIncidentFields = @('sys_id', 'number', 'short_description', 'state', 'severity', 'priority', 'risk', 'category', 'subcategory', 'assignment_group', 'assigned_to', 'opened_at', 'active')
# sys_dictionary's choice column: 0 is no choices, 1 a dropdown with a -- None -- entry, 2
# suggestions (any text goes), 3 a dropdown without one.
$script:SnowChoiceKinds = @{ '0' = ''; '1' = 'dropdown with none'; '2' = 'suggestions'; '3' = 'dropdown' }
# A field whose choices depend on another's value, and that other field.
$script:SnowDependsOn = @{ subcategory = 'category' }

$script:SnowHibernating = 'the instance answered with a web page, not JSON: a developer instance may be hibernating (wake it at developer.servicenow.com), or the address is not an instance'
$script:SnowNotAgain = 'it was not sent again, in case it was taken: look before repeating it'

# ---------------------------------------------------------------------------------------------
# Signing in
# ---------------------------------------------------------------------------------------------

function Get-LdoServiceNowInstance {
    # Internal: an instance as https://<name>.service-now.com, or another https address,
    # without a trailing slash. A bare name (dev12345) is one at service-now.com. The password or
    # token goes with every request, so plain http is refused.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Value)

    $text = $Value.Trim()
    if ($text.Length -eq 0) { throw [LdoServiceNowError]::new('no ServiceNow instance is named', 'give it with -Instance, or set SNOW_INSTANCE_URL') }
    if ($text -match '\A[a-z0-9][a-z0-9-]*\z') { return "https://$($text.ToLowerInvariant()).service-now.com" }
    $address = $null
    if (-not [uri]::TryCreate($text, [System.UriKind]::Absolute, [ref]$address) -or $address.Scheme -cne 'https' -or $address.Host.Length -eq 0 -or $address.UserInfo.Length -gt 0) {
        throw [LdoServiceNowError]::new('the instance must be an https:// address or an instance name', 'such as dev12345 or https://dev12345.service-now.com')
    }
    if ($address.PathAndQuery.Trim('/').Length -gt 0 -or $address.Fragment.Length -gt 0) { throw [LdoServiceNowError]::new('the instance must be the instance''s address, with no path') }
    return "https://$($address.Authority)"
}

function Get-LdoServiceNowPlainText {
    # Internal: what a secure string holds, for the request that needs it.
    [OutputType([string])]
    param([AllowNull()][securestring]$Secret)

    if ($null -eq $Secret) { return '' }
    return [System.Net.NetworkCredential]::new('', $Secret).Password
}

function Resolve-LdoServiceNowSignIn {
    # Internal: how to sign in, from the parameters a command was given or, when it was given
    # none of them, from the environment. An application's id or secret makes it OAuth: with a
    # username and password as that person, else as the application itself. A username and
    # password alone go with each request. An application's id or secret left out is read from
    # the environment.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound)

    $credential = $Bound['Credential']
    $asClient = $Bound.ContainsKey('ClientId') -or $Bound.ContainsKey('ClientSecret')
    $fromEnvironment = -not $asClient -and $null -eq $credential
    $found = @{ Kind = ''; User = ''; Password = ''; ClientId = ''; ClientSecret = '' }
    if ($null -ne $credential) {
        $found.User = "$($credential.UserName)".Trim()
        $found.Password = Get-LdoServiceNowPlainText -Secret $credential.Password
    }
    elseif ($fromEnvironment) {
        $found.User = "$env:SNOW_INSTANCE_USERNAME".Trim()
        $found.Password = "$env:SNOW_INSTANCE_PASSWORD"
    }
    if ($asClient -or $fromEnvironment) {
        $found.ClientId = $(if ($Bound.ContainsKey('ClientId')) { "$($Bound['ClientId'])" } else { "$env:SNOW_CLIENT_ID" }).Trim()
        $found.ClientSecret = if ($Bound.ContainsKey('ClientSecret')) { Get-LdoServiceNowPlainText -Secret $Bound['ClientSecret'] } else { "$env:SNOW_CLIENT_SECRET" }
    }
    if ($asClient -and $found.ClientId.Length -eq 0) {
        throw [LdoServiceNowError]::new('an OAuth sign-in needs the application''s client id', 'give it with -ClientId, or set SNOW_CLIENT_ID: the client id of an entry in System OAuth > Application Registry')
    }
    if ($found.ClientId.Length -gt 0 -and $found.ClientSecret.Length -eq 0) {
        throw [LdoServiceNowError]::new('an OAuth sign-in needs the application''s client secret', 'give it with -ClientSecret, or set SNOW_CLIENT_SECRET')
    }
    if ($found.User.Length -eq 0 -and $found.Password.Length -eq 0) {
        if ($found.ClientId.Length -gt 0) {
            $found.Kind = 'client_credentials'
            return $found
        }
        throw [LdoServiceNowError]::new('there is nothing to sign in to ServiceNow with',
            'give -Credential, or -ClientId and -ClientSecret; or set SNOW_INSTANCE_USERNAME and SNOW_INSTANCE_PASSWORD, or SNOW_CLIENT_ID and SNOW_CLIENT_SECRET')
    }
    if ($found.User.Length -eq 0 -or $found.Password.Length -eq 0) {
        $missing = if ($found.User.Length -eq 0) { 'username' } else { 'password' }
        throw [LdoServiceNowError]::new("the ServiceNow sign-in has no $missing", 'give both with -Credential, or set both SNOW_INSTANCE_USERNAME and SNOW_INSTANCE_PASSWORD')
    }
    $found.Kind = if ($found.ClientId.Length -gt 0) { 'password' } else { 'basic' }
    return $found
}

function Connect-LdoServiceNow {
    # Internal: one command's sign-in to one instance, from its parameters: where it is, the
    # Authorization header each request carries, and what has been read of its tables. It is
    # held in memory for the command alone, and never written out.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound, [int]$MaxRetries = 5)

    $session = @{
        Instance = Get-LdoServiceNowInstance -Value $(if ($Bound.ContainsKey('Instance')) { "$($Bound['Instance'])" } else { "$env:SNOW_INSTANCE_URL" })
        Kind = ''
        Authorization = ''
        MaxRetries = $MaxRetries
        Hierarchies = @{}
        Displays = @{}
    }
    $signIn = Resolve-LdoServiceNowSignIn -Bound $Bound
    $session.Kind = $signIn.Kind
    if ($signIn.Kind -ceq 'basic') {
        $session.Authorization = "Basic $([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes("$($signIn.User):$($signIn.Password)")))"
        return $session
    }
    $form = @{ grant_type = $signIn.Kind; client_id = $signIn.ClientId; client_secret = $signIn.ClientSecret }
    if ($signIn.Kind -ceq 'password') {
        $form.username = $signIn.User
        $form.password = $signIn.Password
    }
    $answer = Invoke-LdoServiceNowRequest -Session $session -Method Post -Path '/oauth_token.do' -Form $form
    try { $token = Get-LdoServiceNowJsonText -Json "$($answer.Content)" -Name 'access_token' }
    catch { throw [LdoServiceNowError]::new('ServiceNow sign-in: the response was not JSON', $script:SnowHibernating) }
    if ($token.Length -eq 0) { throw [LdoServiceNowError]::new('the ServiceNow token response has no access_token') }
    $session.Authorization = "Bearer $token"
    return $session
}

# ---------------------------------------------------------------------------------------------
# Requests, and what an instance says when it refuses one
# ---------------------------------------------------------------------------------------------

function Get-LdoServiceNowJsonText {
    # Internal: a text property of a JSON object by a path of names, or empty when it is not
    # there. Throws when the text is not JSON.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Json, [Parameter(Mandatory)][string[]]$Name)

    $document = [System.Text.Json.JsonDocument]::Parse($Json)
    try {
        $at = $document.RootElement
        foreach ($one in $Name) {
            $next = [System.Text.Json.JsonElement]::new()
            if ("$($at.ValueKind)" -cne 'Object' -or -not $at.TryGetProperty($one, [ref]$next)) { return '' }
            $at = $next
        }
        if ("$($at.ValueKind)" -cne 'String') { return '' }
        return $at.GetString()
    }
    finally { $document.Dispose() }
}

function Get-LdoServiceNowErrorText {
    # Internal: what an instance said went wrong, in a line. Its message is general ("Operation
    # Failed") and its detail says why, so both are given.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Body)

    try {
        $message = Get-LdoServiceNowJsonText -Json $Body -Name 'error', 'message'
        $detail = Get-LdoServiceNowJsonText -Json $Body -Name 'error', 'detail'
        if ($message.Length -eq 0) {
            # The token endpoint's errors have another shape.
            $message = Get-LdoServiceNowJsonText -Json $Body -Name 'error'
            $detail = Get-LdoServiceNowJsonText -Json $Body -Name 'error_description'
        }
    }
    catch { return '' }
    $said = @(foreach ($one in $message, $detail) { $line = ($one -replace '\s+', ' ').Trim(); if ($line.Length -gt 0) { $line } })
    $text = @($said | Select-Object -Unique) -join ': '
    return $(if ($text.Length -le 400) { $text } else { "$($text.Substring(0, 397))..." })
}

function Get-LdoServiceNowHint {
    # Internal: what to do about each of the ways an instance says no.
    [OutputType([string])]
    param([Parameter(Mandatory)][int]$Status, [AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Kind, [switch]$SigningIn)

    if ($SigningIn) {
        if ($Text -match 'invalid_client') { return 'check the client id and secret against the application registry entry' }
        if ($Kind -ceq 'client_credentials') {
            return 'to sign in as the application itself, its application registry entry needs an OAuth application user, and the instance the property glide.oauth.inbound.client.credential.grant_type.enabled set to true; or give a username and password too'
        }
        if ($Text -match 'invalid_grant|access_denied') { return 'the instance refused the sign-in: check the username and password, and that the application registry entry is active; repeated failures lock the account for a while' }
        return 'check the application registry entry is active, and its client id and secret'
    }
    if ($Status -eq 401) {
        $hint = 'the instance did not accept the sign-in: check the account and its password or token'
        if ($Kind -ceq 'basic') { $hint += '. ServiceNow blocks basic sign-in to its APIs for interactive accounts unless they hold the snc_basic_auth_api_access role' }
        return $hint
    }
    if ($Status -eq 403 -and $Text -match 'business rule') { return 'a business rule on the instance refused it (named above): change what it objects to, or ask whoever looks after the instance what it checks' }
    if ($Status -eq 403) { return 'your account lacks a role (an access control) for this table' }
    if ($Status -eq 400 -and $Text -match 'invalid table') { return 'the table does not exist on this instance: its plugin or app is not installed' }
    if ($Status -ge 300 -and $Status -lt 400) { return 'the instance sends requests elsewhere: check its address' }
    return ''
}

function Invoke-LdoServiceNowRequest {
    # Internal: one request to the instance: a read, a sign-in (Form), or a record to make
    # (Json), which is sent once whatever MaxRetries is, since it may have been made without an
    # answer. No redirect is followed, so the sign-in goes to the instance alone, and the web
    # cmdlet's debug output, which holds each header and body, is always off.
    [OutputType([object])]
    param([Parameter(Mandatory)][hashtable]$Session, [string]$Method = 'Get', [Parameter(Mandatory)][string]$Path, [string]$Query = '', [hashtable]$Form, [string]$Json)

    $making = $PSBoundParameters.ContainsKey('Json')
    $signingIn = $null -ne $Form
    $request = @{
        Method = $Method
        Uri = "$($Session.Instance)$Path$(if ($Query.Length -gt 0) { "?$Query" })"
        Headers = @{ Accept = 'application/json' }
        MaximumRedirection = 0
        TimeoutSec = $script:SnowTimeout
        ErrorAction = 'Stop'
        Debug = $false
        Verbose = $false
    }
    if ($signingIn) { $request.Body = $Form }
    else { $request.Headers.Authorization = $Session.Authorization }
    if ($making) {
        $request.Body = $Json
        $request.ContentType = $script:SnowContentType
    }
    $tries = if ($making) { 1 } else { $Session.MaxRetries }
    try { return Invoke-LdoWithRetry -OperationName "ServiceNow $Method $Path" -MaxRetries $tries -ScriptBlock { Invoke-WebRequest @request } }
    catch {
        $failure = $_
        $status = 0
        $response = $failure.Exception.PSObject.Properties['Response']
        if ($null -ne $response -and $null -ne $response.Value) { try { $status = [int]$response.Value.StatusCode } catch { $status = 0 } }
        $body = if ($null -ne $failure.ErrorDetails) { "$($failure.ErrorDetails.Message)" } else { '' }
        $said = Get-LdoServiceNowErrorText -Body $body
        if ($said.Length -eq 0) { $said = "$($failure.Exception.Message)" }
        $name = if ($signingIn) { 'ServiceNow sign-in' } else { 'ServiceNow' }
        $hint = if ($status -gt 0) { Get-LdoServiceNowHint -Status $status -Text $said -Kind $Session.Kind -SigningIn:$signingIn } else { '' }
        if ($making -and ($status -eq 0 -or $status -ge 500)) { $hint = $script:SnowNotAgain }
        throw [LdoServiceNowError]::new("${name}: $(if ($status -gt 0) { "HTTP ${status}: " })$said", $hint)
    }
}

function ConvertFrom-LdoServiceNowAnswer {
    # Internal: the records a Table API answer holds, each a dictionary of text: those of a list
    # of them, or the one just made. The text is the instance's own, dates included.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)]$Answer, [Parameter(Mandatory)][string]$Table, [switch]$Made)

    try { $document = [System.Text.Json.JsonDocument]::Parse("$($Answer.Content)") }
    catch { throw [LdoServiceNowError]::new("ServiceNow: HTTP $([int]$Answer.StatusCode): the response was not JSON", $(if ($Made) { $script:SnowNotAgain } else { $script:SnowHibernating })) }
    try {
        $result = [System.Text.Json.JsonElement]::new()
        $wanted = if ($Made) { 'Object' } else { 'Array' }
        if ("$($document.RootElement.ValueKind)" -cne 'Object' -or -not $document.RootElement.TryGetProperty('result', [ref]$result) -or "$($result.ValueKind)" -cne $wanted) {
            if ($Made) { throw [LdoServiceNowError]::new("ServiceNow: the new $Table record came back without a result", $script:SnowNotAgain) }
            throw [LdoServiceNowError]::new("ServiceNow: the $Table response has no result list")
        }
        $rows = if ($Made) { , $result } else { $result.EnumerateArray() }
        foreach ($row in $rows) {
            $record = @{}
            if ("$($row.ValueKind)" -ceq 'Object') { foreach ($one in $row.EnumerateObject()) { $record[$one.Name] = $one.Value.ToString() } }
            $record
        }
    }
    finally { $document.Dispose() }
}

function Get-LdoServiceNowRecord {
    # Internal: the records of a table that match an encoded query, up to Limit (0 for all). A
    # page may be short because access controls took rows out of it, so the pages go on for as
    # long as the instance's own count says there are more. After a short one they are whole
    # pages: a small Limit would otherwise ask for a long run of hidden rows a few at a time.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)][string]$Table, [string]$Query = '', [string[]]$Field = @(), [int]$Limit = 0, [switch]$DisplayValue)

    $asked = [ordered]@{ sysparm_exclude_reference_link = 'true'; sysparm_display_value = $(if ($DisplayValue) { 'true' } else { 'false' }) }
    if ($Query.Length -gt 0) { $asked.sysparm_query = $Query }
    if ($Field.Count -gt 0) { $asked.sysparm_fields = $Field -join ',' }
    $found = 0
    $offset = 0
    $short = $false
    while ($true) {
        $size = if ($Limit -gt 0 -and -not $short) { [Math]::Min($script:SnowPageSize, $Limit - $found) } else { $script:SnowPageSize }
        $asked.sysparm_limit = "$size"
        $asked.sysparm_offset = "$offset"
        $text = @(foreach ($name in $asked.Keys) { "$name=$([uri]::EscapeDataString($asked[$name]))" }) -join '&'
        $answer = Invoke-LdoServiceNowRequest -Session $Session -Path "/api/now/table/$Table" -Query $text
        $rows = @(ConvertFrom-LdoServiceNowAnswer -Answer $answer -Table $Table)
        $short = $rows.Count -lt $size
        if ($Limit -gt 0) { $rows | Select-Object -First ($Limit - $found) } else { $rows }
        $found += $rows.Count
        $offset += $size
        $total = 0
        $counted = $null -ne $answer.Headers -and [int]::TryParse("$($answer.Headers['X-Total-Count'])", [ref]$total)
        $more = -not $short -or ($counted -and $offset -lt $total)
        if (-not $more -or ($Limit -gt 0 -and $found -ge $Limit)) { return }
    }
}

function New-LdoServiceNowRecord {
    # Internal: make one record from each field's stored value, and give it as the instance
    # saved it. It is sent once.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][System.Collections.IDictionary]$Value)

    $json = ConvertTo-Json -InputObject $Value -Compress
    $answer = Invoke-LdoServiceNowRequest -Session $Session -Method Post -Path "/api/now/table/$Table" -Query 'sysparm_exclude_reference_link=true' -Json $json
    return ConvertFrom-LdoServiceNowAnswer -Answer $answer -Table $Table -Made
}

function Get-LdoServiceNowCondition {
    # Internal: one encoded query condition, refusing a value that would change the query. ^
    # separates conditions, so a value holding one could add conditions of its own, and the
    # instance runs a value that starts javascript: as a script. Such values are refused, not
    # escaped.
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Field, [AllowEmptyString()][string]$Value)

    if ($Value -match '[\^\r\n]' -or $Value.Trim().StartsWith('javascript:', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw [LdoServiceNowError]::new("${Field}: '$Value' cannot be used in a ServiceNow query")
    }
    return "$Field=$Value"
}

# ---------------------------------------------------------------------------------------------
# What a security incident's fields are
# ---------------------------------------------------------------------------------------------

function Get-LdoServiceNowHierarchy {
    # Internal: a table and the tables it extends, nearest first (sn_si_incident, sm_order,
    # task), read once a command.
    [OutputType([string[]])]
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)][string]$Table)

    if ($Table -cnotmatch '\A[a-z0-9_]+\z') { throw [LdoServiceNowError]::new("'$Table' is not a ServiceNow table name") }
    if (-not $Session.Hierarchies.ContainsKey($Table)) {
        $found = [System.Collections.Generic.List[string]]::new()
        $name = $Table
        while ($name.Length -gt 0 -and -not $found.Contains($name) -and $found.Count -lt $script:SnowDepth) {
            $row = @(Get-LdoServiceNowRecord -Session $Session -Table sys_db_object -Query (Get-LdoServiceNowCondition -Field name -Value $name) -Field 'name', 'super_class.name' -Limit 1)
            if ($row.Count -eq 0) { break }
            $found.Add($name)
            $name = "$($row[0]['super_class.name'])"
        }
        if ($found.Count -eq 0) {
            throw [LdoServiceNowError]::new("this instance has no $Table table", $(if ($Table -ceq $script:SnowTable) { 'Security Incident Response is not installed' } else { '' }))
        }
        $Session.Hierarchies[$Table] = $found.ToArray()
    }
    return , [string[]]$Session.Hierarchies[$Table]
}

function ConvertTo-LdoServiceNowChoice {
    # Internal: one choice, as sys_choice has it.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Record)

    $sequence = 0.0
    if (-not [double]::TryParse("$($Record['sequence'])", [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$sequence)) { $sequence = 0.0 }
    return [pscustomobject]@{ Value = "$($Record['value'])"; Label = "$($Record['label'])"; DependsOn = "$($Record['dependent_value'])"; Sequence = $sequence }
}

function ConvertTo-LdoServiceNowField {
    # Internal: one field as sys_dictionary defines it, before its overrides and choices.
    # ChoiceCode is the dictionary's choice kind, and System says the instance fills it in.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Record)

    $name = "$($Record['element'])"
    $length = "$($Record['max_length'])"
    $code = "$($Record['choice'])"
    return [pscustomobject]@{
        Name = $name
        Label = "$($Record['column_label'])"
        Type = "$($Record['internal_type'])"
        Table = "$($Record['name'])"
        Reference = "$($Record['reference'])"
        Mandatory = "$($Record['mandatory'])" -eq 'true'
        ReadOnly = "$($Record['read_only'])" -eq 'true'
        System = $name.StartsWith('sys_', [System.StringComparison]::Ordinal) -or $name -ceq 'number'
        MaxLength = if ($length -match '\A[0-9]{1,9}\z' -and [int]$length -gt 0) { [int]$length } else { $null }
        Default = "$($Record['default_value'])"
        ChoiceCode = if ($code.Length -gt 0) { $code } else { '0' }
        Choices = @()
    }
}

function Get-LdoServiceNowDefinition {
    # Internal: every field a security incident has, by name: each as the table nearest the
    # security incident defines it, with that table's overrides. The choices are those of the
    # nearest table that has any for the field: they replace the ones of a table it extends.
    [OutputType([System.Collections.Generic.SortedDictionary[string, object]])]
    param([Parameter(Mandatory)][hashtable]$Session)

    $hierarchy = Get-LdoServiceNowHierarchy -Session $Session -Table $script:SnowTable
    $rank = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    for ($place = 0; $place -lt $hierarchy.Count; $place++) { $rank[$hierarchy[$place]] = $place }
    $tables = $hierarchy -join ','
    $found = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $dictionary = @{
        Table = 'sys_dictionary'
        Query = "nameIN$tables^active=true"
        Field = 'name', 'element', 'column_label', 'internal_type', 'reference', 'mandatory', 'read_only', 'max_length', 'default_value', 'choice'
    }
    foreach ($row in (Get-LdoServiceNowRecord -Session $Session @dictionary)) {
        $name = "$($row['element'])"
        # A row with no element is the table's own record, not a field.
        if ($name.Length -eq 0 -or -not $rank.ContainsKey("$($row['name'])")) { continue }
        if (-not $found.ContainsKey($name) -or $rank["$($row['name'])"] -lt $rank[$found[$name].Table]) { $found[$name] = ConvertTo-LdoServiceNowField -Record $row }
    }
    $overrides = @{
        Table = 'sys_dictionary_override'
        Query = "name=$script:SnowTable"
        Field = 'element', 'default_value', 'default_value_override', 'read_only', 'read_only_override', 'mandatory', 'mandatory_override'
    }
    foreach ($row in (Get-LdoServiceNowRecord -Session $Session @overrides)) {
        $name = "$($row['element'])"
        if (-not $found.ContainsKey($name)) { continue }
        if ("$($row['default_value_override'])" -eq 'true') { $found[$name].Default = "$($row['default_value'])" }
        if ("$($row['read_only_override'])" -eq 'true') { $found[$name].ReadOnly = "$($row['read_only'])" -eq 'true' }
        if ("$($row['mandatory_override'])" -eq 'true') { $found[$name].Mandatory = "$($row['mandatory'])" -eq 'true' }
    }
    $offered = @{}
    $choices = @{ Table = 'sys_choice'; Query = "nameIN$tables^inactive=false^language=en"; Field = 'name', 'element', 'value', 'label', 'sequence', 'dependent_value' }
    foreach ($row in (Get-LdoServiceNowRecord -Session $Session @choices)) {
        $name = "$($row['element'])"
        $table = "$($row['name'])"
        if (-not $rank.ContainsKey($table) -or -not $found.ContainsKey($name)) { continue }
        if (-not $offered.ContainsKey($name) -or $rank[$table] -lt $offered[$name].Rank) { $offered[$name] = @{ Rank = $rank[$table]; Choices = [System.Collections.Generic.List[object]]::new() } }
        if ($rank[$table] -eq $offered[$name].Rank) { $offered[$name].Choices.Add((ConvertTo-LdoServiceNowChoice -Record $row)) }
    }
    foreach ($name in $offered.Keys) { $found[$name].Choices = @($offered[$name].Choices | Sort-Object -Property DependsOn, Sequence -Stable) }
    return $found
}

function Get-LdoServiceNowChoiceKind {
    # Internal: how a field offers its choices, in words; nothing when it offers none.
    [OutputType([string])]
    param([Parameter(Mandatory)]$Definition)

    if ($Definition.Choices.Count -eq 0) { return $null }
    if ($script:SnowChoiceKinds.ContainsKey($Definition.ChoiceCode)) { return $script:SnowChoiceKinds[$Definition.ChoiceCode] }
    return 'dropdown'
}

function Get-LdoServiceNowClosest {
    # Internal: the name a word was most likely meant to be, as the ldo CLI finds it: the same
    # but for case, else within a few letters (a third of its length, at least one), the first
    # of the nearest; empty when none is that close.
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Word, [AllowEmptyCollection()][string[]]$Name = @())

    $first = $Word.ToLowerInvariant()
    $best = ''
    $nearest = [Math]::Max(1, [Math]::Floor($first.Length / 3)) + 1
    foreach ($candidate in $Name) {
        $second = $candidate.ToLowerInvariant()
        if ([Math]::Abs($first.Length - $second.Length) -ge $nearest) { continue }
        $previous = [int[]](0..$second.Length)
        for ($row = 1; $row -le $first.Length; $row++) {
            $current = [int[]]::new($second.Length + 1)
            $current[0] = $row
            for ($column = 1; $column -le $second.Length; $column++) {
                $cost = if ($first[$row - 1] -ceq $second[$column - 1]) { 0 } else { 1 }
                $current[$column] = [Math]::Min([Math]::Min($previous[$column] + 1, $current[$column - 1] + 1), $previous[$column - 1] + $cost)
            }
            $previous = $current
        }
        if ($previous[$second.Length] -lt $nearest) {
            $best = $candidate
            $nearest = $previous[$second.Length]
        }
    }
    return $best
}

# ---------------------------------------------------------------------------------------------
# Values, checked against the field they are for
# ---------------------------------------------------------------------------------------------

function Find-LdoServiceNowReference {
    # Internal: the record of a table that some text names, as its sys_id (Stored) and the name
    # it is shown by (Shown). The text is a sys_id or the record's display value; a person may
    # be named by user ID or email too.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)][string]$Table, [AllowEmptyString()][string]$Text)

    $hierarchy = Get-LdoServiceNowHierarchy -Session $Session -Table $Table
    if (-not $Session.Displays.ContainsKey($Table)) {
        # The field its dictionary (or a table it extends) marks as the display, else name.
        $rows = @(Get-LdoServiceNowRecord -Session $Session -Table sys_dictionary -Query "nameIN$($hierarchy -join ',')^display=true" -Field 'name', 'element' |
                Where-Object { "$($_['element'])".Length -gt 0 -and $hierarchy -ccontains "$($_['name'])" } |
                Sort-Object -Property { [Array]::IndexOf($hierarchy, "$($_['name'])") } -Stable)
        $Session.Displays[$Table] = if ($rows.Count -gt 0) { "$($rows[0]['element'])" } else { 'name' }
    }
    $display = $Session.Displays[$Table]
    $rows = @()
    # An empty name is nobody's. Asked for, it would find the one person with no email.
    if (-not [string]::IsNullOrWhiteSpace($Text)) {
        if ($Text -cmatch '\A[0-9a-f]{32}\z') { $query = Get-LdoServiceNowCondition -Field sys_id -Value $Text }
        else {
            $names = @($display) + @(if ($Table -ceq 'sys_user') { 'user_name', 'email' })
            $query = @(foreach ($name in $names) { Get-LdoServiceNowCondition -Field $name -Value $Text }) -join '^OR'
        }
        $rows = @(Get-LdoServiceNowRecord -Session $Session -Table $Table -Query $query -Field 'sys_id', $display -Limit 2)
    }
    if ($rows.Count -eq 0) { throw [LdoServiceNowError]::new("no $Table record is '$Text'", "give its $display exactly, or its sys_id") }
    if ($rows.Count -gt 1) { throw [LdoServiceNowError]::new("more than one $Table record is '$Text'", 'give its sys_id instead') }
    $shown = "$($rows[0][$display])"
    return [pscustomobject]@{ Stored = "$($rows[0]['sys_id'])"; Shown = $(if ($shown.Length -gt 0) { $shown } else { $Text }) }
}

function Find-LdoServiceNowChoice {
    # Internal: the choice of a field that some text is: by its value, else its label, else its
    # label without the rank it starts with (High for '1 - High'), case ignored. DependsOn is
    # the stored value of the field this one's choices depend on, when it is being set too.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Definition, [AllowEmptyString()][string]$Text, [string]$DependsOn = '')

    $offered = @($Definition.Choices | Where-Object { $DependsOn.Length -eq 0 -or $_.DependsOn -cin '', $DependsOn })
    foreach ($way in 'value', 'label', 'bare label') {
        $found = [ordered]@{}
        foreach ($one in $offered) {
            $fits = switch ($way) {
                'value' { $one.Value -ceq $Text }
                'label' { $one.Label -eq $Text }
                'bare label' { ($one.Label -replace '\A[0-9]+\s*-\s*', '') -eq $Text }
            }
            if ($fits) { $found["=$($one.Value)"] = $one }
        }
        $matched = @($found.Values)
        if ($matched.Count -eq 1) { return [pscustomobject]@{ Stored = $matched[0].Value; Shown = $matched[0].Label } }
        if ($matched.Count -gt 1) {
            $labels = @(foreach ($one in $matched) { "$($one.Label) ($($one.Value))" }) -join ', '
            throw [LdoServiceNowError]::new("$($Definition.Name): '$Text' could be any of $labels", 'give the value in brackets')
        }
    }
    $labels = @($Definition.Choices | ForEach-Object { $_.Label } | Select-Object -Unique)
    $near = Get-LdoServiceNowClosest -Word $Text -Name $labels
    $lead = if ($near.Length -gt 0) { "did you mean '$near'? " } else { '' }
    $shown = "$(@($labels | Select-Object -First 12) -join ', ')$(if ($labels.Count -gt 12) { ', ...' })"
    throw [LdoServiceNowError]::new("$($Definition.Name) has no choice '$Text'", "${lead}it takes $shown (Get-LdoServiceNowChoice $($Definition.Name) lists them)")
}

function Resolve-LdoServiceNowValue {
    # Internal: what a person gives for a field, as the value ServiceNow stores (Stored) and as
    # a person reads it (Shown), once it is something the field takes.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)]$Definition, [AllowEmptyString()][string]$Text, [string]$DependsOn = '')

    $name = $Definition.Name
    if ($Definition.System) { throw [LdoServiceNowError]::new("$name cannot be set: the instance fills it in") }
    if ($Definition.ReadOnly) { throw [LdoServiceNowError]::new("$name cannot be set: it is read only") }
    if ($Definition.Type -ceq 'glide_list') {
        $items = @(foreach ($item in $Text.Split(',')) {
                $item = $item.Trim()
                if ($item.Length -eq 0) { continue }
                if ($Definition.Choices.Count -gt 0) { Find-LdoServiceNowChoice -Definition $Definition -Text $item }
                elseif ($Definition.Reference.Length -gt 0) { Find-LdoServiceNowReference -Session $Session -Table $Definition.Reference -Text $item }
                else { [pscustomobject]@{ Stored = $item; Shown = $item } }
            })
        if ($items.Count -eq 0) { throw [LdoServiceNowError]::new("${name}: give at least one, with commas between") }
        return [pscustomobject]@{ Stored = $items.Stored -join ','; Shown = $items.Shown -join ', ' }
    }
    # Any text goes when there are no choices, or they are only suggestions.
    if ($Definition.Choices.Count -gt 0 -and $Definition.ChoiceCode -cnotin '0', '2') { return Find-LdoServiceNowChoice -Definition $Definition -Text $Text -DependsOn $DependsOn }
    if ($Definition.Type -ceq 'reference' -and $Definition.Reference.Length -gt 0) { return Find-LdoServiceNowReference -Session $Session -Table $Definition.Reference -Text $Text }

    $trimmed = $Text.Trim()
    $stored = $Text
    if ($Definition.Type -ceq 'boolean') {
        if ($trimmed -notin 'true', 'yes', '1', 'false', 'no', '0') { throw [LdoServiceNowError]::new("$name takes true or false, not '$Text'") }
        return [pscustomobject]@{ Stored = $(if ($trimmed -in 'true', 'yes', '1') { 'true' } else { 'false' }); Shown = $Text }
    }
    if ($Definition.Type -cin 'integer', 'decimal', 'float', 'longint', 'percent_complete') {
        if ($trimmed -notmatch '\A-?[0-9]+(\.[0-9]+)?\z') { throw [LdoServiceNowError]::new("$name takes a number, not '$Text'") }
        $stored = $trimmed
    }
    if ($Definition.Type -cin 'glide_date_time', 'glide_date', 'due_date') {
        if ($trimmed -notmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}( [0-9]{2}:[0-9]{2}(:[0-9]{2})?)?\z') {
            throw [LdoServiceNowError]::new("$name takes a date, not '$Text'", 'give it as YYYY-MM-DD or YYYY-MM-DD HH:MM:SS, in UTC')
        }
        $stored = $trimmed
    }
    if ($null -ne $Definition.MaxLength -and $Text.Length -gt $Definition.MaxLength) { throw [LdoServiceNowError]::new("$name takes $($Definition.MaxLength) characters at most; this has $($Text.Length)") }
    return [pscustomobject]@{ Stored = $stored; Shown = $Text }
}

function ConvertTo-LdoServiceNowText {
    # Internal: a value as a script gives it, as the text a person would: a list with commas
    # between, true or false, and a date and time in UTC.
    [OutputType([string])]
    param([AllowNull()]$Value)

    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [bool]) { return "$Value".ToLowerInvariant() }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) }
    if ($Value -is [System.DateTimeOffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) }
    if ($Value -is [System.Collections.IEnumerable]) { return @(foreach ($one in $Value) { ConvertTo-LdoServiceNowText -Value $one }) -join ',' }
    return [string]::Format([cultureinfo]::InvariantCulture, '{0}', $Value)
}

# ---------------------------------------------------------------------------------------------
# Security incidents, and raising one
# ---------------------------------------------------------------------------------------------

function Get-LdoServiceNowIncident {
    # Internal: security incidents, newest first, with their fields as people read them.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Session, [switch]$All, [switch]$Mine, [string]$Query = '', [int]$Limit = 100)

    if ($Query -match '[\r\n]') { throw [LdoServiceNowError]::new('an encoded query is one line') }
    $parts = @(
        if (-not $All) { 'active=true' }
        if ($Mine) { 'assigned_to=javascript:gs.getUserID()' }
        if ($Query.Length -gt 0) { $Query }
        'ORDERBYDESCopened_at'
    )
    foreach ($row in (Get-LdoServiceNowRecord -Session $Session -Table $script:SnowTable -Query ($parts -join '^') -Field $script:SnowIncidentFields -Limit $Limit -DisplayValue)) {
        [pscustomobject]@{
            Number = "$($row['number'])"
            ShortDescription = "$($row['short_description'])"
            State = "$($row['state'])"
            Severity = "$($row['severity'])"
            Priority = "$($row['priority'])"
            Risk = "$($row['risk'])"
            Category = "$($row['category'])"
            Subcategory = "$($row['subcategory'])"
            AssignmentGroup = if ("$($row['assignment_group'])".Length -gt 0) { "$($row['assignment_group'])" } else { $null }
            AssignedTo = if ("$($row['assigned_to'])".Length -gt 0) { "$($row['assigned_to'])" } else { $null }
            OpenedAt = "$($row['opened_at'])"
            Active = "$($row['active'])" -eq 'true'
            SysId = "$($row['sys_id'])"
        }
    }
}

function Get-LdoServiceNowGiven {
    # Internal: the fields given, each one a security incident has and each once, as name and
    # text, in an order that sets a field before one whose choices depend on it. A plain
    # hashtable has no order of its own, so its fields go by name.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Defined, [AllowNull()][System.Collections.IDictionary]$Field, [switch]$HasDescription, [AllowEmptyString()][string]$Description = '')

    $names = [System.Collections.Generic.List[string]]::new()
    $texts = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    if ($HasDescription) {
        $names.Add('description')
        $texts['description'] = $Description
    }
    if ($null -ne $Field) {
        $keys = @($Field.Keys)
        if ($Field -is [hashtable]) { $keys = @($keys | Sort-Object) }
        foreach ($key in $keys) {
            $name = "$key".Trim()
            if ($texts.ContainsKey($name)) { throw [LdoServiceNowError]::new("$name is given twice") }
            $names.Add($name)
            $texts[$name] = ConvertTo-LdoServiceNowText -Value $Field[$key]
        }
    }
    foreach ($name in $names) {
        if ($name -ceq 'short_description') { throw [LdoServiceNowError]::new('give the short description with -ShortDescription, not as a field') }
        if (-not $Defined.ContainsKey($name)) {
            $near = Get-LdoServiceNowClosest -Word $name -Name @($Defined.Keys)
            $lead = if ($near.Length -gt 0) { "did you mean '$near'? " } else { '' }
            throw [LdoServiceNowError]::new("a security incident has no field '$name'", "${lead}Get-LdoServiceNowField lists them, with what each takes")
        }
    }
    foreach ($later in $script:SnowDependsOn.Keys) {
        if (-not $texts.ContainsKey($later)) { continue }
        # A subcategory's value means one thing in one category and another in the next, so it
        # needs its own.
        $earlier = $script:SnowDependsOn[$later]
        if (-not $texts.ContainsKey($earlier)) { throw [LdoServiceNowError]::new("$later depends on ${earlier}: set $earlier too") }
        $names.Remove($later) | Out-Null
        $names.Add($later)
    }
    foreach ($name in $names) { [pscustomobject]@{ Name = $name; Text = $texts[$name] } }
}

function Get-LdoServiceNowRaisePlan {
    # Internal: what raising would do: the fields as the changes a person is shown and as the
    # body ServiceNow is sent. Existing is the open security incident that has the short
    # description already, when there is one: then nothing is raised.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)][hashtable]$Asked)

    $defined = Get-LdoServiceNowDefinition -Session $Session
    $short = ($Asked.ShortDescription -replace '\s+', ' ').Trim()
    if ($short.Length -eq 0) { throw [LdoServiceNowError]::new('a security incident needs a short description') }
    $longest = if ($defined.ContainsKey('short_description')) { $defined['short_description'].MaxLength } else { $null }
    if ($null -ne $longest -and $short.Length -gt $longest) {
        throw [LdoServiceNowError]::new("the short description has $($short.Length) characters; it takes $longest at most", 'put the rest in -Description')
    }
    $body = [ordered]@{ short_description = $short }
    $shown = [ordered]@{ short_description = $short }
    foreach ($one in (Get-LdoServiceNowGiven -Defined $defined -Field $Asked.Field -HasDescription:$Asked.HasDescription -Description $Asked.Description)) {
        $on = if ($script:SnowDependsOn.ContainsKey($one.Name)) { "$($body[$script:SnowDependsOn[$one.Name]])" } else { '' }
        $value = Resolve-LdoServiceNowValue -Session $Session -Definition $defined[$one.Name] -Text $one.Text -DependsOn $on
        $body[$one.Name] = $value.Stored
        $shown[$one.Name] = $value.Shown
    }
    # The instance would refuse a person who is not in the group given with them, after the
    # rest was checked.
    if ("$($body['assigned_to'])".Length -gt 0 -and "$($body['assignment_group'])".Length -gt 0) {
        $query = "$(Get-LdoServiceNowCondition -Field user -Value $body['assigned_to'])^$(Get-LdoServiceNowCondition -Field group -Value $body['assignment_group'])"
        if (@(Get-LdoServiceNowRecord -Session $Session -Table sys_user_grmember -Query $query -Field 'sys_id' -Limit 1).Count -eq 0) {
            throw [LdoServiceNowError]::new("$($shown['assigned_to']) is not a member of $($shown['assignment_group'])", 'assign someone in the group, or leave assigned_to out for the group to pick it up')
        }
    }
    $plan = [pscustomobject]@{ ShortDescription = $short; Changes = @(); Body = $null; Existing = $null }
    $open = @(Get-LdoServiceNowIncident -Session $Session -Query (Get-LdoServiceNowCondition -Field short_description -Value $short) -Limit 1)
    if ($open.Count -gt 0) {
        $plan.Existing = $open[0]
        return $plan
    }
    $plan.Body = $body
    $plan.Changes = @(foreach ($name in $shown.Keys) { [pscustomobject]@{ Field = $name; From = $null; To = $shown[$name] } })
    return $plan
}

# ---------------------------------------------------------------------------------------------
# The commands
# ---------------------------------------------------------------------------------------------

function Get-LdoServiceNowSecurityIncident {
    <#
    .SYNOPSIS
        Lists ServiceNow security incidents, newest first: the open ones, unless -All.

    .DESCRIPTION
        Reads sn_si_incident through the Table API, with each field as people read it (a state's
        label, a group's name). It changes nothing.

        Signs in with -Credential (a username and password with each request), or through an OAuth
        application registry entry on the instance with -ClientId and -ClientSecret: as the
        application itself, or as the person -Credential names when that is given too. With none
        of them it uses SNOW_INSTANCE_USERNAME, SNOW_INSTANCE_PASSWORD, SNOW_CLIENT_ID and
        SNOW_CLIENT_SECRET in the same way. Each call signs in afresh and keeps nothing.

    .PARAMETER All
        Closed and cancelled ones too, not only open ones.

    .PARAMETER Mine
        Only those assigned to whoever is signed in.

    .PARAMETER Query
        A ServiceNow encoded query to narrow them, such as 'severity=1'.

    .PARAMETER Limit
        The most to list. Defaults to 100.

    .PARAMETER Instance
        The instance: its name (dev12345) or its https address. Defaults to SNOW_INSTANCE_URL.

    .PARAMETER Credential
        The username and password to sign in with.

    .PARAMETER ClientId
        The client id of an OAuth application registry entry. Defaults to SNOW_CLIENT_ID.

    .PARAMETER ClientSecret
        Its secret, as a SecureString. Defaults to SNOW_CLIENT_SECRET.

    .PARAMETER MaxRetries
        Maximum attempts per read. Defaults to 5.

    .EXAMPLE
        Get-LdoServiceNowSecurityIncident -Instance dev12345 -Credential (Get-Credential)

    .EXAMPLE
        Get-LdoServiceNowSecurityIncident -Mine -Query 'severity=1'

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each security incident, with Number,
        ShortDescription, State, Severity, Priority, Risk, Category, Subcategory, AssignmentGroup,
        AssignedTo, OpenedAt, Active and SysId.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'How to sign in is read from $PSBoundParameters.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [switch]$All,
        [switch]$Mine,
        [string]$Query,
        [ValidateRange(1, 2147483647)][int]$Limit = 100,
        [string]$Instance,
        [pscredential]$Credential,
        [string]$ClientId,
        [securestring]$ClientSecret,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    try {
        $session = Connect-LdoServiceNow -Bound $PSBoundParameters -MaxRetries $MaxRetries
        $found = @(Get-LdoServiceNowIncident -Session $session -All:$All -Mine:$Mine -Query $Query -Limit $Limit)
        foreach ($one in $found) { $one }
        if ($found.Count -eq $Limit) { Write-LdoLog -Level INFO -Message "There may be more: -Limit $Limit stopped the list." }
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over: this always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Get-LdoServiceNowField {
    <#
    .SYNOPSIS
        Lists the fields a security incident has, as the instance defines them.

    .DESCRIPTION
        Gives each field with its type, the table that adds it (sn_si_incident, or sm_order and
        task, which it extends), the table a reference points into, whether
        New-LdoServiceNowSecurityIncident can set it, its default and its choices, with the
        security incident table's own overrides applied. Reading the dictionary takes admin, or a
        role that may read sys_dictionary. It changes nothing.

        Signs in as Get-LdoServiceNowSecurityIncident does.

    .PARAMETER Search
        Part of a field's name or label, such as impact.

    .PARAMETER Settable
        Only the fields New-LdoServiceNowSecurityIncident can set.

    .PARAMETER Instance
        The instance: its name (dev12345) or its https address. Defaults to SNOW_INSTANCE_URL.

    .PARAMETER Credential
        The username and password to sign in with.

    .PARAMETER ClientId
        The client id of an OAuth application registry entry. Defaults to SNOW_CLIENT_ID.

    .PARAMETER ClientSecret
        Its secret, as a SecureString. Defaults to SNOW_CLIENT_SECRET.

    .PARAMETER MaxRetries
        Maximum attempts per read. Defaults to 5.

    .EXAMPLE
        Get-LdoServiceNowField impact

    .EXAMPLE
        Get-LdoServiceNowField -Settable | Where-Object Mandatory

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each field, by name, with Name,
        Label, Type, Table, Reference, Mandatory, ReadOnly, Settable, MaxLength, Default,
        ChoiceKind and Choices (each with Value, Label and DependsOn).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'How to sign in is read from $PSBoundParameters.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][string]$Search = '',
        [switch]$Settable,
        [string]$Instance,
        [pscredential]$Credential,
        [string]$ClientId,
        [securestring]$ClientSecret,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    try {
        $session = Connect-LdoServiceNow -Bound $PSBoundParameters -MaxRetries $MaxRetries
        foreach ($one in (Get-LdoServiceNowDefinition -Session $session).Values) {
            $canSet = -not $one.System -and -not $one.ReadOnly
            if ($Settable -and -not $canSet) { continue }
            if (-not ($one.Name.Contains($Search, [System.StringComparison]::OrdinalIgnoreCase) -or $one.Label.Contains($Search, [System.StringComparison]::OrdinalIgnoreCase))) { continue }
            [pscustomobject]@{
                Name = $one.Name
                Label = $one.Label
                Type = $one.Type
                Table = $one.Table
                Reference = if ($one.Reference.Length -gt 0) { $one.Reference } else { $null }
                Mandatory = $one.Mandatory
                ReadOnly = $one.ReadOnly
                Settable = $canSet
                MaxLength = $one.MaxLength
                Default = if ($one.Default.Length -gt 0) { $one.Default } else { $null }
                ChoiceKind = Get-LdoServiceNowChoiceKind -Definition $one
                Choices = @(foreach ($choice in $one.Choices) {
                        [pscustomobject]@{ Value = $choice.Value; Label = $choice.Label; DependsOn = $(if ($choice.DependsOn.Length -gt 0) { $choice.DependsOn } else { $null }) }
                    })
            }
        }
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over: this always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Get-LdoServiceNowChoice {
    <#
    .SYNOPSIS
        Lists the choices of a security incident's fields.

    .DESCRIPTION
        Gives the value stored and the label shown for each choice and, for a subcategory, the
        category it belongs to. New-LdoServiceNowSecurityIncident takes a choice by its value or
        its label, and a label such as '1 - High' by 'High' alone. It changes nothing.

        Signs in as Get-LdoServiceNowSecurityIncident does.

    .PARAMETER Field
        A field, such as category. Defaults to every field with choices.

    .PARAMETER Instance
        The instance: its name (dev12345) or its https address. Defaults to SNOW_INSTANCE_URL.

    .PARAMETER Credential
        The username and password to sign in with.

    .PARAMETER ClientId
        The client id of an OAuth application registry entry. Defaults to SNOW_CLIENT_ID.

    .PARAMETER ClientSecret
        Its secret, as a SecureString. Defaults to SNOW_CLIENT_SECRET.

    .PARAMETER MaxRetries
        Maximum attempts per read. Defaults to 5.

    .EXAMPLE
        Get-LdoServiceNowChoice subcategory | Group-Object DependsOn

    .OUTPUTS
        System.Management.Automation.PSCustomObject: one for each choice, with Field, Value, Label
        and DependsOn.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'How to sign in is read from $PSBoundParameters.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][string]$Field = '',
        [string]$Instance,
        [pscredential]$Credential,
        [string]$ClientId,
        [securestring]$ClientSecret,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    try {
        $session = Connect-LdoServiceNow -Bound $PSBoundParameters -MaxRetries $MaxRetries
        $found = @((Get-LdoServiceNowDefinition -Session $session).Values | Where-Object { $_.Choices.Count -gt 0 })
        if ($Field.Length -gt 0) {
            $names = @($found | ForEach-Object { $_.Name })
            $found = @($found | Where-Object { $_.Name -eq $Field })
            if ($found.Count -eq 0) {
                $near = Get-LdoServiceNowClosest -Word $Field -Name $names
                $lead = if ($near.Length -gt 0) { "did you mean '$near'? " } else { '' }
                throw [LdoServiceNowError]::new("a security incident has no field '$Field' with choices", "${lead}Get-LdoServiceNowChoice lists every field that has some")
            }
        }
        foreach ($one in $found) {
            foreach ($choice in $one.Choices) {
                [pscustomobject]@{ Field = $one.Name; Value = $choice.Value; Label = $choice.Label; DependsOn = $(if ($choice.DependsOn.Length -gt 0) { $choice.DependsOn } else { $null }) }
            }
        }
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over: this always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function New-LdoServiceNowSecurityIncident {
    <#
    .SYNOPSIS
        Raises a ServiceNow security incident, and only says what it would raise unless given
        -Write.

    .DESCRIPTION
        Checks everything it is given against the fields the instance defines for a security
        incident, turning labels and names into what ServiceNow stores, and without -Write returns
        what it would raise. Nothing is sent before every value has passed:

        - A choice is given by its value or its label ('Phishing', '1 - High' or 'High').
        - A reference is given by its sys_id or the name it is shown by: a group's name, or a
          person's name, user ID or email. One that finds nobody, or two, stops the run.
        - A subcategory needs its category, and a person must be in the group given with them.
        - A list is an array, or text with commas between. A date is a DateTime, or text as
          YYYY-MM-DD HH:MM:SS in UTC.

        An open security incident with the same short description already is the one asked for: it
        is left alone, so running it twice raises one.

        It is sent once. One that gets no answer, or is throttled, is not sent again, in case it was
        made: run it again, and it looks for an open one first. A refusal is returned with a Result
        of failed, and the error says why in the instance's own words.

        Raising needs sn_si.analyst, or admin. Signs in as Get-LdoServiceNowSecurityIncident does.
        The twin of the ldo CLI's 'ldo snow sir raise', sending the same record.

    .PARAMETER ShortDescription
        What happened, in a line. Spaces are tidied.

    .PARAMETER Description
        The full description.

    .PARAMETER Field
        Any other field Get-LdoServiceNowField lists as settable, by name:
        @{ severity = 'High'; assignment_group = 'Security Incident Response' }.

    .PARAMETER Write
        Raise it, rather than only say what would be raised.

    .PARAMETER Instance
        The instance: its name (dev12345) or its https address. Defaults to SNOW_INSTANCE_URL.

    .PARAMETER Credential
        The username and password to sign in with.

    .PARAMETER ClientId
        The client id of an OAuth application registry entry. Defaults to SNOW_CLIENT_ID.

    .PARAMETER ClientSecret
        Its secret, as a SecureString. Defaults to SNOW_CLIENT_SECRET.

    .PARAMETER MaxRetries
        Maximum attempts per read. Defaults to 5. The security incident is sent once whatever this
        is.

    .EXAMPLE
        New-LdoServiceNowSecurityIncident 'Phishing email reported by finance' -Field @{ category = 'Phishing'; severity = 'High' }

        Says what it would raise, and sends nothing.

    .EXAMPLE
        New-LdoServiceNowSecurityIncident 'Phishing email reported by finance' -Description $text -Field @{ assignment_group = 'Security Incident Response' } -Write

    .OUTPUTS
        System.Management.Automation.PSCustomObject with Number (empty until it is raised),
        ShortDescription, Result (to change, changed, as asked already or failed), Changes, each a
        Field with its value From and To, SysId and Link.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'How to sign in is read from $PSBoundParameters.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][AllowEmptyString()][string]$ShortDescription,
        [string]$Description = '',
        [System.Collections.IDictionary]$Field,
        [switch]$Write,
        [string]$Instance,
        [pscredential]$Credential,
        [string]$ClientId,
        [securestring]$ClientSecret,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    $stopped = $null
    $outcome = $null
    try {
        $session = Connect-LdoServiceNow -Bound $PSBoundParameters -MaxRetries $MaxRetries
        $plan = Get-LdoServiceNowRaisePlan -Session $session -Asked @{
            ShortDescription = $ShortDescription
            HasDescription = $PSBoundParameters.ContainsKey('Description')
            Description = $Description
            Field = $Field
        }
        $raised = $plan.Existing
        $result = if ($null -ne $raised) { 'as asked already' } else { 'to change' }
        if ($Write -and $null -eq $raised) {
            try {
                $record = New-LdoServiceNowRecord -Session $session -Table $script:SnowTable -Value $plan.Body
                if ("$($record['sys_id'])".Length -eq 0) { throw [LdoServiceNowError]::new('ServiceNow: the new security incident came back without a sys_id', $script:SnowNotAgain) }
                $raised = [pscustomobject]@{ Number = "$($record['number'])"; SysId = "$($record['sys_id'])" }
                $result = 'changed'
            }
            catch {
                $stopped = $_
                $result = 'failed'
            }
        }
        $link = if ($null -ne $raised) { "$($session.Instance)/$script:SnowTable.do?sys_id=$($raised.SysId)" } else { $null }
        $outcome = [pscustomobject]@{
            Number = if ($null -ne $raised) { $raised.Number } else { $null }
            ShortDescription = $plan.ShortDescription
            Result = $result
            Changes = $plan.Changes
            SysId = if ($null -ne $raised) { $raised.SysId } else { $null }
            Link = $link
        }
        switch -CaseSensitive ($result) {
            'to change' { Write-LdoLog -Level INFO -Message '1 security incident to raise (-Write raises it).' }
            'changed' { Write-LdoLog -Level INFO -Message "Raised $($raised.Number): $link" }
            'as asked already' { Write-LdoLog -Level INFO -Message "$($raised.Number) is open with that short description already: $link" }
        }
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over: this always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
    $outcome
    if ($null -ne $stopped) { $PSCmdlet.WriteError($stopped) }
}

Export-ModuleMember -Function `
    Get-LdoServiceNowSecurityIncident, `
    Get-LdoServiceNowField, `
    Get-LdoServiceNowChoice, `
    New-LdoServiceNowSecurityIncident
