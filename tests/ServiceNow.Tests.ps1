BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    # Importing again leaves the first copy of each nested module listed, and a mock in the Graph
    # module would go to that one, not the one called.
    Get-Module 'LibreDevOpsHelpers*' -All | Remove-Module -Force
    Import-Module $manifest -Force

    $script:Instance = 'https://dev12345.service-now.com'
    $global:LdoFakeRetryLog = ''
    $script:UserId = '6816f79cc0a8016401c5a33be04be441'
    $script:BobId = '62826bf03710200044e0bfc8bcbe5df1'
    $script:GroupId = '8a4dde73c6112278017a6a4baf547aa7'
    $script:SirId = '46d44a4b2f13000044e0bfc8fb99b6fd'
    $script:SignInNames = @('SNOW_INSTANCE_URL', 'SNOW_INSTANCE_USERNAME', 'SNOW_INSTANCE_PASSWORD', 'SNOW_CLIENT_ID', 'SNOW_CLIENT_SECRET')
    $script:KeptEnvironment = @{}
    foreach ($variable in $script:SignInNames) { $script:KeptEnvironment[$variable] = [Environment]::GetEnvironmentVariable($variable) }

    # A password or a secret as a script holds one.
    function ConvertTo-Secret {
        param([string]$Text)
        $secret = [securestring]::new()
        foreach ($letter in $Text.ToCharArray()) { $secret.AppendChar($letter) }
        return $secret
    }

    # A sys_dictionary row, and a field's sys_choice rows: each choice 'value|label'.
    function New-Column {
        param([string]$Table, [string]$Element, [string]$Label, [string]$Kind, [hashtable]$More = @{})
        $row = @{
            name = $Table; element = $Element; column_label = $Label; internal_type = $Kind; reference = ''; mandatory = 'false'; read_only = 'false'
            max_length = '40'; default_value = ''; choice = '0'; display = 'false'; active = 'true'
        }
        foreach ($key in $More.Keys) { $row[$key] = "$($More[$key])" }
        return $row
    }
    function New-ChoiceRow {
        param([string]$Table, [string]$Element, [string[]]$Choice, [string]$DependsOn = '')
        for ($place = 0; $place -lt $Choice.Count; $place++) {
            $value, $label = $Choice[$place].Split('|')
            @{ name = $Table; element = $Element; value = $value; label = $label; sequence = "$place"; dependent_value = $DependsOn; inactive = 'false'; language = 'en' }
        }
    }
    function New-User {
        param([string]$Id, [string]$UserName, [string]$Name, [string]$Email)
        @{ sys_id = $Id; user_name = $UserName; name = $Name; email = $Email }
    }

    # An instance with Security Incident Response: the table and the two it extends, their fields
    # and choices, groups and their members, and two security incidents. Denied tables refuse,
    # Status is an error for every request, AbortedBy names a business rule that refuses every
    # insert, and Hidden rows are counted but never given, as an access control leaves them.
    function New-Instance {
        [pscustomobject]@{
            Tables = @{
                sys_db_object = @(
                    @{ name = 'sys_user'; 'super_class.name' = '' }, @{ name = 'sn_si_incident'; 'super_class.name' = 'sm_order' }, @{ name = 'sm_order'; 'super_class.name' = 'task' }
                    @{ name = 'task'; 'super_class.name' = '' }, @{ name = 'sys_user_group'; 'super_class.name' = '' }
                )
                sys_dictionary = @(
                    (New-Column task '' Task collection)
                    (New-Column task number Number string @{ display = 'true' })
                    (New-Column task sys_created_on Created glide_date_time)
                    (New-Column task short_description 'Short description' string @{ max_length = 160; choice = 2 })
                    (New-Column task description Description string @{ max_length = 4000 })
                    (New-Column task state State integer @{ choice = 3; default_value = '1' })
                    (New-Column task active Active boolean @{ default_value = 'true' })
                    (New-Column task closed_at Closed glide_date_time)
                    (New-Column task contact_type 'Contact type' string @{ choice = 1 })
                    (New-Column task assignment_group 'Assignment group' reference @{ reference = 'sys_user_group' })
                    (New-Column task assigned_to 'Assigned to' reference @{ reference = 'sys_user' })
                    (New-Column task opened_by 'Opened by' reference @{ reference = 'sys_user'; default_value = 'javascript:gs.getUserID()' })
                    (New-Column task cmdb_ci 'Configuration item' reference @{ reference = 'cmdb_ci' })
                    (New-Column task watch_list 'Watch list' glide_list @{ reference = 'sys_user' })
                    (New-Column task work_notes 'Work notes' journal_input @{ max_length = '' })
                    (New-Column sm_order category Category string @{ choice = 1 })
                    (New-Column sm_order subcategory Subcategory string @{ choice = 1 })
                    (New-Column sn_si_incident severity Severity integer @{ choice = 3; default_value = '2' })
                    (New-Column sn_si_incident risk Risk integer @{ choice = 1 })
                    (New-Column sn_si_incident information_impact 'Information Impact' glide_list @{ choice = 1 })
                    (New-Column sn_si_incident attack_vector 'Attack Vector' glide_list)
                    (New-Column sn_si_incident confidence_score 'Confidence score' decimal @{ read_only = 'true' })
                    (New-Column sn_si_incident risk_score 'Risk score' integer)
                    (New-Column sn_si_incident enforce_restriction 'Enforce restriction' boolean)
                    (New-Column sn_si_incident incident_detection_date 'Incident Detection Date' glide_date_time)
                    (New-Column sn_si_incident source_ip 'Source IP' string @{ max_length = 12 })
                    (New-Column sys_user name Name string @{ display = 'true' })
                    (New-Column sys_user_group name Name string @{ display = 'true' })
                    (New-Column old_table severity Severity string)
                    (New-Column sn_si_incident retired Retired string @{ active = 'false' })
                )
                sys_dictionary_override = @(
                    @{ name = 'sn_si_incident'; element = 'state'; default_value = 'javascript:x()'; default_value_override = 'true'; read_only_override = 'false' }
                    @{ name = 'sn_si_incident'; element = 'closed_at'; read_only = 'true'; read_only_override = 'true'; mandatory = 'true'; mandatory_override = 'true' }
                    @{ name = 'sn_si_incident'; element = 'gone'; read_only = 'true'; read_only_override = 'true' }
                )
                sys_choice = @(
                    New-ChoiceRow task state '1|Open', '3|Closed Complete'
                    New-ChoiceRow sn_si_incident state '10|Draft', '16|Analysis', '3|Closed'
                    New-ChoiceRow task contact_type 'email|Email', 'phone|Phone'
                    New-ChoiceRow sn_si_incident contact_type 'siem|SIEM', 'email|Email'
                    New-ChoiceRow sn_si_incident severity '1|1 - High', '2|2 - Medium', '3|3 - Low'
                    New-ChoiceRow sn_si_incident risk '1|Very High', '2|High', '3|Moderate'
                    New-ChoiceRow sn_si_incident category 'Phishing|Phishing', 'Reconnaissance activity|Reconnaissance activity'
                    New-ChoiceRow sn_si_incident subcategory '35|Spear phishing', '25|Scam e-mail activity' -DependsOn Phishing
                    New-ChoiceRow sn_si_incident subcategory '35|Unauthorized monitoring', '21|Port scanning' -DependsOn 'Reconnaissance activity'
                    New-ChoiceRow sn_si_incident information_impact 'privacy_breach|Privacy Breach', 'integrity_loss|Integrity Loss'
                    New-ChoiceRow other_table severity '9|Nine'
                )
                sys_user = @((New-User $script:UserId ana 'Ana Analyst' 'ana@example.com'), (New-User $script:BobId bob 'Bob Builder' 'bob@example.com'), (New-User ('5' * 32) svc 'Service Account' ''))
                sys_user_group = @(@{ sys_id = $script:GroupId; name = 'Security Incident Response' }, @{ sys_id = '287ebd7da9fe198100f92cc8d1d2154e'; name = 'Network' }, @{ sys_id = '1' * 32; name = 'Twins' }, @{ sys_id = '2' * 32; name = 'Twins' })
                sys_user_grmember = @(@{ sys_id = '3' * 32; user = $script:UserId; group = $script:GroupId })
                sn_si_incident = @(
                    @{
                        sys_id = $script:SirId; number = 'SIR0010001'; short_description = 'Port scan from the internet'; state = 'Analysis'; severity = '2 - Medium'; priority = '3 - Moderate'; risk = 'Moderate'
                        category = 'Reconnaissance activity'; subcategory = 'Port scanning'; assignment_group = 'Security Incident Response'; assigned_to = 'Ana Analyst'; opened_at = '2026-12-19 10:00:00'; active = 'true'
                    }
                    @{
                        sys_id = '4' * 32; number = 'SIR0010002'; short_description = 'Lost laptop'; state = 'Closed'; severity = '3 - Low'; priority = '4 - Low'; risk = 'Moderate'
                        category = 'Equipment loss'; subcategory = ''; assignment_group = ''; assigned_to = ''; opened_at = '2026-12-01 10:00:00'; active = 'false'
                    }
                )
            }
            BasicAllowed = $true
            Hibernating = $false
            Denied = @()
            Hidden = @()
            AbortedBy = ''
            Insert = $null
            TokenAnswer = $null
            Requests = [System.Collections.Generic.List[object]]::new()
            Inserted = [System.Collections.Generic.List[string]]::new()
            Grants = [System.Collections.Generic.List[object]]::new()
        }
    }

    # Runs a script block in the module against an instance held here in place of ServiceNow, which
    # checks sign-ins as the real one does and answers the encoded queries the module sends. Gives
    # what it returned, the errors it wrote, the error that refused it and what was logged.
    function Invoke-SnowRun {
        param([Parameter(Mandatory)]$Instance, [Parameter(Mandatory)][scriptblock]$Script, [hashtable]$With = @{})

        InModuleScope LibreDevOpsHelpers.ServiceNow -Parameters @{ instance = $Instance; code = "$Script"; with = $With; user = $script:UserId } {
            param($instance, $code, $with, $user)

            # Another loaded copy of the module would have none of these mocks, and a real sign-in.
            foreach ($name in 'Get-LdoServiceNowSecurityIncident', 'Get-LdoServiceNowField', 'Get-LdoServiceNowChoice', 'New-LdoServiceNowSecurityIncident', 'Invoke-LdoServiceNowRequest') {
                if (-not [object]::ReferenceEquals((Get-Command $name).ScriptBlock.Module, $ExecutionContext.SessionState.Module)) { throw "$name is another copy's" }
            }
            $script:FakeInstance = $instance
            $script:FakeUser = $user
            $script:FakeLog = [System.Collections.Generic.List[string]]::new()

            function script:Test-FakeTerm {
                param([hashtable]$Row, [string]$Term)
                if ($Term -cmatch '\A([a-z_.]+)IN(.*)\z') { return "$($Row[$Matches[1]])" -cin $Matches[2].Split(',') }
                $field, $value = $Term.Split('=', 2)
                if ($value -ceq 'javascript:gs.getUserID()') { $value = $script:FakeUser }
                return "$($Row[$field])" -ceq $value
            }
            function script:Test-FakeRow {
                param([hashtable]$Row, [string]$Query)
                $any = $null
                foreach ($term in ($Query.Split('^') | Where-Object { $_.Length -gt 0 -and -not $_.StartsWith('ORDERBY') })) {
                    if ($term.StartsWith('OR')) { $any = $any -or (Test-FakeTerm $Row $term.Substring(2)); continue }
                    if ($any -eq $false) { return $false }
                    $any = Test-FakeTerm $Row $term
                }
                return $any -ne $false
            }
            function script:Get-FakeSnowReply {
                param([string]$Uri, [string]$Method, [hashtable]$Headers, $Body)

                $instance = $script:FakeInstance
                $at = [uri]$Uri
                $give = { param($status, $content, $more = @{}) [pscustomobject]@{ StatusCode = $status; Headers = $more; Content = $(if ($content -is [string]) { $content } else { ConvertTo-Json -InputObject $content -Depth 8 }) } }
                $fail = {
                    param($status, $content)
                    $exception = [System.Exception]::new($(if ($status -gt 0) { "Response status code does not indicate success: $status." } else { 'The request timed out.' }))
                    if ($status -gt 0) { $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $status }) }
                    $record = [System.Management.Automation.ErrorRecord]::new($exception, 'fake', 'NotSpecified', $null)
                    if ($null -ne $content) { $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new((ConvertTo-Json -InputObject $content -Depth 8)) }
                    throw $record
                }
                $instance.Requests.Add([pscustomobject]@{ Method = $Method.ToUpperInvariant(); Uri = $Uri; Query = [uri]::UnescapeDataString($at.Query); Headers = $Headers })
                if ($at.GetLeftPart('Authority') -cne 'https://dev12345.service-now.com') { throw "unexpected instance $Uri" }
                if ($instance.Hibernating) { return (& $give 200 '<html><body>Your instance is hibernating</body></html>') }
                if ($at.AbsolutePath -ceq '/oauth_token.do') {
                    if ($Headers.ContainsKey('Authorization')) { throw 'a token request takes no Authorization' }
                    $instance.Grants.Add($Body)
                    if ($null -ne $instance.TokenAnswer) { return (& $give 200 $instance.TokenAnswer) }
                    if ($Body.client_id -cne 'client-1' -or $Body.client_secret -cne 'snow-client-secret') { & $fail 401 @{ error = 'invalid_client'; error_description = 'invalid_client' } }
                    if ($Body.grant_type -ceq 'password' -and ($Body.username -cne 'ana' -or $Body.password -cne 'p4ss-word')) { & $fail 401 @{ error = 'access_denied'; error_description = 'access_denied' } }
                    return (& $give 200 @{ access_token = 'access-1'; refresh_token = 'refresh-1'; token_type = 'Bearer'; expires_in = 1799 })
                }
                $basic = "Basic $([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes('ana:p4ss-word')))"
                if (-not (($instance.BasicAllowed -and $Headers.Authorization -ceq $basic) -or $Headers.Authorization -ceq 'Bearer access-1')) {
                    & $fail 401 @{ error = @{ message = 'User is not authenticated'; detail = 'Required to provide Auth information' }; status = 'failure' }
                }
                $table = $at.AbsolutePath.Replace('/api/now/table/', '')
                if ($Method -eq 'Post') {
                    if ($null -ne $instance.Insert) {
                        if ($instance.Insert.ContainsKey('Status')) { & $fail $instance.Insert.Status $instance.Insert['Body'] }
                        return (& $give 201 $instance.Insert.Content)
                    }
                    if ($instance.AbortedBy.Length -gt 0) {
                        $detail = "Operation against file '$table' was aborted by Business Rule '$($instance.AbortedBy)^0123'. Business Rule Stack:$($instance.AbortedBy)"
                        & $fail 403 @{ error = @{ message = 'Operation Failed'; detail = $detail }; status = 'failure' }
                    }
                    $instance.Inserted.Add($Body)
                    $made = @{ sys_id = 'a' * 32; number = "SIR$('{0:d7}' -f (10000 + $instance.Tables[$table].Count + 1))"; state = '10'; active = 'true'; opened_at = '2026-12-20 09:00:00' }
                    foreach ($one in ($Body | ConvertFrom-Json).PSObject.Properties) { $made[$one.Name] = $one.Value }
                    $instance.Tables[$table] = @($instance.Tables[$table]) + @($made)
                    return (& $give 201 @{ result = $made })
                }
                if ($table -cin $instance.Denied) { & $fail 403 @{ error = @{ message = 'User Not Authorized'; detail = 'Failed API level ACL Validation' }; status = 'failure' } }
                if (-not $instance.Tables.ContainsKey($table)) { & $fail 400 @{ error = @{ message = "Invalid table $table" }; status = 'failure' } }
                $asked = @{}
                foreach ($pair in $at.Query.TrimStart('?').Split('&')) { $name, $value = $pair.Split('=', 2); $asked[$name] = [uri]::UnescapeDataString($value) }
                $matching = @($instance.Tables[$table] | Where-Object { Test-FakeRow $_ "$($asked['sysparm_query'])" })
                $page = @($matching | Select-Object -Skip ([int]$asked.sysparm_offset) -First ([int]$asked.sysparm_limit) | Where-Object { "$($_['number'])" -cnotin $instance.Hidden })
                $rows = @(foreach ($row in $page) {
                        $kept = @{}
                        foreach ($name in $(if ($asked.ContainsKey('sysparm_fields')) { $asked.sysparm_fields.Split(',') } else { $row.Keys })) { if ($row.ContainsKey($name)) { $kept[$name] = $row[$name] } }
                        $kept
                    })
                return (& $give 200 @{ result = $rows } @{ 'X-Total-Count' = [string[]]@("$($matching.Count)") })
            }

            Mock Write-LdoLog { $script:FakeLog.Add("$Level $Message") }
            Mock Write-LdoLog -ModuleName LibreDevOpsHelpers.Graph { $global:LdoFakeRetryLog += "$Level $Message" }
            Mock Start-Sleep -ModuleName LibreDevOpsHelpers.Graph { }
            Mock Invoke-WebRequest {
                # PowerShell 7.4 calls TimeoutSec by another name.
                $wait = @('TimeoutSec', 'ConnectionTimeoutSeconds' | Where-Object { $PesterBoundParameters.ContainsKey($_) } | ForEach-Object { $PesterBoundParameters[$_] })
                if ($PesterBoundParameters['MaximumRedirection'] -ne 0 -or "$wait" -cne '30') { throw 'a request follows no redirect, and gives up after 30 seconds' }
                Get-FakeSnowReply -Uri "$Uri" -Method "$Method" -Headers $Headers -Body $Body
            }

            $wrote = @()
            $refused = $null
            try { $wrote = @(& ([scriptblock]::Create($code)) @with 2>&1) }
            catch {
                if ($_.Exception.GetType().Name -cne 'LdoServiceNowError') { throw }
                $refused = $_.Exception
            }
            finally { Remove-Item -Path function:script:Get-FakeSnowReply, function:script:Test-FakeRow, function:script:Test-FakeTerm -ErrorAction SilentlyContinue }
            [pscustomobject]@{
                Results = @($wrote | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
                Problems = @($wrote | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                Refused = $refused
                Logged = $script:FakeLog.ToArray()
            }
        }
    }

    # Runs one of the commands, signed in from the environment.
    function Invoke-Snow {
        param([Parameter(Mandatory)]$Instance, [Parameter(Mandatory)][string]$Command, [hashtable]$Parameter = @{})
        Invoke-SnowRun $Instance { param($command, $parameters) & $command @parameters -ErrorAction Continue } @{ command = $Command; parameters = $Parameter }
    }
    function New-Raise {
        param([Parameter(Mandatory)]$Instance, [string]$Short = 'Phishing email', [System.Collections.IDictionary]$Field, [hashtable]$More = @{})
        $asked = @{ ShortDescription = $Short } + $More
        if ($null -ne $Field) { $asked.Field = $Field }
        Invoke-Snow $Instance New-LdoServiceNowSecurityIncident $asked
    }
    # A value resolved for a field described here, with nothing read from the instance but what a
    # reference needs.
    function Resolve-Value {
        param([hashtable]$Definition, [string]$Text, [string]$DependsOn = '', $Instance = (New-Instance))
        $whole = @{ Name = 'f'; Type = 'string'; Reference = ''; ReadOnly = $false; System = $false; MaxLength = $null; ChoiceCode = '0'; Choices = @() }
        foreach ($key in $Definition.Keys) { $whole[$key] = $Definition[$key] }
        Invoke-SnowRun $Instance {
            param($definition, $text, $on)
            Resolve-LdoServiceNowValue -Session (Connect-LdoServiceNow -Bound @{}) -Definition $definition -Text $text -DependsOn $on
        } @{ definition = [pscustomobject]$whole; text = $Text; on = $DependsOn }
    }
    function New-Choice { param([string]$Value, [string]$Label, [string]$DependsOn = '') [pscustomobject]@{ Value = $Value; Label = $Label; DependsOn = $DependsOn; Sequence = 0.0 } }

    $script:Severity = @{ Name = 'severity'; Type = 'integer'; ChoiceCode = '3'; Choices = @((New-Choice 1 '1 - High'), (New-Choice 2 '2 - Medium'), (New-Choice 3 '3 - Low')) }
    $script:Subcategory = @{
        Name = 'subcategory'; ChoiceCode = '1'
        Choices = @((New-Choice 35 'Spear phishing' Phishing), (New-Choice 37 monitoring 'Policy violation'), (New-Choice 35 'Unauthorized monitoring' 'Reconnaissance activity'), (New-Choice 36 Monitoring 'Reconnaissance activity'))
    }
}

AfterAll {
    Remove-Variable -Name LdoFakeRetryLog -Scope Global -ErrorAction SilentlyContinue
    foreach ($variable in $script:SignInNames) { [Environment]::SetEnvironmentVariable($variable, $script:KeptEnvironment[$variable]) }
}

Describe 'ServiceNow' {
    BeforeEach {
        foreach ($variable in $script:SignInNames) { [Environment]::SetEnvironmentVariable($variable, $null) }
        $env:SNOW_INSTANCE_URL = $script:Instance
        $env:SNOW_INSTANCE_USERNAME = 'ana'
        $env:SNOW_INSTANCE_PASSWORD = 'p4ss-word'
    }

    Context 'module surface' {
        It 'exports <_>' -ForEach @('Get-LdoServiceNowSecurityIncident', 'Get-LdoServiceNowField', 'Get-LdoServiceNowChoice', 'New-LdoServiceNowSecurityIncident') {
            Get-Command $_ -Module LibreDevOpsHelpers -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It 'does not export internal helpers' -ForEach @('Connect-LdoServiceNow', 'Invoke-LdoServiceNowRequest', 'New-LdoServiceNowRecord', 'Resolve-LdoServiceNowSignIn') {
            Get-Command $_ -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        }

        It 'takes secrets as secure strings only' {
            foreach ($command in (Get-Command -Module LibreDevOpsHelpers -Name '*ServiceNow*')) {
                $command.Parameters['ClientSecret'].ParameterType | Should -Be ([securestring])
                $command.Parameters['Credential'].ParameterType | Should -Be ([pscredential])
            }
        }
    }

    Context 'which instance' {
        It 'reads <Given> as <Address>' -ForEach @(
            @{ Given = 'dev12345'; Address = 'https://dev12345.service-now.com' }, @{ Given = ' https://Dev12345.service-now.com/ '; Address = 'https://dev12345.service-now.com' }
            @{ Given = 'https://snow.example.com:8443'; Address = 'https://snow.example.com:8443' }
        ) {
            InModuleScope LibreDevOpsHelpers.ServiceNow -Parameters @{ given = $Given } { param($given) Get-LdoServiceNowInstance -Value $given } | Should -BeExactly $Address
        }

        It 'refuses <Given>' -ForEach @(
            @{ Given = 'http://dev12345.service-now.com'; Says = 'must be an https:// address or an instance name' }, @{ Given = 'dev 1'; Says = 'must be an https:// address or an instance name' }
            @{ Given = 'https://ana:secret@dev12345.service-now.com'; Says = 'must be an https:// address or an instance name' }
            @{ Given = 'https://dev12345.service-now.com/nav_to.do'; Says = 'with no path' }, @{ Given = 'https://dev12345.service-now.com?x=1'; Says = 'with no path' }, @{ Given = ''; Says = 'no ServiceNow instance is named' }
        ) {
            $caught = $null
            try { InModuleScope LibreDevOpsHelpers.ServiceNow -Parameters @{ given = $Given } { param($given) Get-LdoServiceNowInstance -Value $given } } catch { $caught = $_ }
            $caught.Exception.Reason | Should -BeLike "*$Says*"
            $caught.Exception.Message | Should -Not -Match 'secret'
        }

        It 'takes -Instance over the environment' {
            $env:SNOW_INSTANCE_URL = 'elsewhere'
            (Invoke-Snow (New-Instance) Get-LdoServiceNowSecurityIncident @{ Instance = 'dev12345' }).Results.Count | Should -Be 1
        }
    }

    Context 'signing in' {
        It 'sends a username and password from the environment with each request' {
            $instance = New-Instance
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident).Results.Number | Should -Be 'SIR0010001'
            $instance.Requests[0].Headers.Authorization | Should -BeLike 'Basic *'
            $instance.Grants.Count | Should -Be 0
        }

        It 'signs in as <Name>' -ForEach @(
            @{ Name = 'a person given with -Credential'; Given = 'Credential'; Grant = $null }
            @{ Name = 'the application with -ClientId and -ClientSecret'; Given = 'ClientId', 'ClientSecret'; Grant = 'client_credentials' }
            @{ Name = 'a person through the application with all three'; Given = 'Credential', 'ClientId', 'ClientSecret'; Grant = 'password' }
        ) {
            $all = @{ Credential = [pscredential]::new('ana', (ConvertTo-Secret 'p4ss-word')); ClientId = 'client-1'; ClientSecret = (ConvertTo-Secret 'snow-client-secret') }
            $parameters = @{}
            foreach ($one in $Given) { $parameters[$one] = $all[$one] }
            # What the environment holds is another sign-in, which the parameters are used over.
            $env:SNOW_INSTANCE_USERNAME = 'somebody'
            $env:SNOW_INSTANCE_PASSWORD = 'else'
            $env:SNOW_CLIENT_ID = 'another'
            $instance = New-Instance
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident $parameters).Results.Count | Should -Be 1
            if ($null -eq $Grant) { $instance.Grants.Count | Should -Be 0; return }
            $instance.Grants.Count | Should -Be 1
            $instance.Grants[0].grant_type | Should -BeExactly $Grant
            $instance.Grants[0].ContainsKey('password') | Should -Be ($Grant -ceq 'password')
            $instance.Requests[-1].Headers.Authorization | Should -BeExactly 'Bearer access-1'
        }

        It 'signs in from the environment alone as <Grant>' -ForEach @(@{ Grant = 'client_credentials'; Person = $false }, @{ Grant = 'password'; Person = $true }) {
            $env:SNOW_CLIENT_ID = ' client-1 '
            $env:SNOW_CLIENT_SECRET = 'snow-client-secret'
            if (-not $Person) { $env:SNOW_INSTANCE_USERNAME = $null; $env:SNOW_INSTANCE_PASSWORD = $null }
            $instance = New-Instance
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident).Results.Count | Should -Be 1
            $instance.Grants[0].grant_type | Should -BeExactly $Grant
        }

        It 'reads a client secret left out from the environment' {
            $env:SNOW_CLIENT_SECRET = 'snow-client-secret'
            $instance = New-Instance
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident @{ ClientId = 'client-1' }).Results.Count | Should -Be 1
            $instance.Grants[0].grant_type | Should -BeExactly 'client_credentials'
        }

        It 'says what is missing, sending nothing: <Name>' -ForEach @(
            @{ Name = 'everything'; Set = @{}; Parameter = @{}; Says = 'there is nothing to sign in to ServiceNow with' }
            @{ Name = 'a password'; Set = @{ SNOW_INSTANCE_USERNAME = 'ana' }; Parameter = @{}; Says = 'the ServiceNow sign-in has no password' }
            @{ Name = 'a username'; Set = @{ SNOW_INSTANCE_PASSWORD = 'p4ss-word' }; Parameter = @{}; Says = 'the ServiceNow sign-in has no username' }
            @{ Name = 'a client secret'; Set = @{ SNOW_CLIENT_ID = 'client-1' }; Parameter = @{}; Says = 'an OAuth sign-in needs the application''s client secret' }
            @{ Name = 'a client id'; Set = @{ SNOW_CLIENT_SECRET = 'x' }; Parameter = @{ ClientId = '' }; Says = 'an OAuth sign-in needs the application''s client id' }
        ) {
            foreach ($one in 'SNOW_INSTANCE_USERNAME', 'SNOW_INSTANCE_PASSWORD') { [Environment]::SetEnvironmentVariable($one, $null) }
            foreach ($one in $Set.Keys) { [Environment]::SetEnvironmentVariable($one, $Set[$one]) }
            $instance = New-Instance
            $run = Invoke-Snow $instance Get-LdoServiceNowSecurityIncident $Parameter
            $run.Refused.Reason | Should -BeExactly $Says
            $run.Refused.Hint | Should -Not -BeNullOrEmpty
            $instance.Requests.Count | Should -Be 0
        }

        It 'says what to do when the instance refuses the sign-in: <Name>' -ForEach @(
            @{ Name = 'the client'; Id = 'wrong'; Password = 'p4ss-word'; Reason = 'ServiceNow sign-in: HTTP 401: invalid_client'; Hint = 'check the client id and secret' }
            @{ Name = 'the person'; Id = 'client-1'; Password = 'wrong'; Reason = 'ServiceNow sign-in: HTTP 401: access_denied'; Hint = 'check the username and password' }
        ) {
            $env:SNOW_CLIENT_ID = $Id
            $env:SNOW_CLIENT_SECRET = 'snow-client-secret'
            $env:SNOW_INSTANCE_PASSWORD = $Password
            $instance = New-Instance
            $run = Invoke-Snow $instance Get-LdoServiceNowSecurityIncident
            $run.Refused.Reason | Should -BeExactly $Reason
            $run.Refused.Hint | Should -Match $Hint
            $instance.Requests.Count | Should -Be 1
        }

        It 'says what signing in as the application needs' {
            $hint = InModuleScope LibreDevOpsHelpers.ServiceNow { Get-LdoServiceNowHint -Status 401 -Text 'access_denied' -Kind client_credentials -SigningIn }
            $hint | Should -Match 'OAuth application user'
            $hint | Should -Match 'glide\.oauth\.inbound\.client\.credential\.grant_type\.enabled'
        }

        It 'refuses a token answer with no token' {
            $env:SNOW_CLIENT_ID = 'client-1'
            $env:SNOW_CLIENT_SECRET = 'snow-client-secret'
            $instance = New-Instance
            $instance.TokenAnswer = @{ scope = 'x' }
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident).Refused.Reason | Should -BeExactly 'the ServiceNow token response has no access_token'
            $instance.TokenAnswer = '<html>asleep</html>'
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident).Refused.Hint | Should -Match 'hibernating'
        }

        It 'writes no password, secret or token to the log or the results' {
            $env:SNOW_CLIENT_ID = 'client-1'
            $env:SNOW_CLIENT_SECRET = 'snow-client-secret'
            foreach ($abortedBy in '', 'A rule') {
                $instance = New-Instance
                $instance.AbortedBy = $abortedBy
                $global:LdoFakeRetryLog = ''
                $run = New-Raise $instance -More @{ Write = $true }
                $all = "$($run.Logged) $($run.Results | ConvertTo-Json -Depth 5) $($run.Problems) $global:LdoFakeRetryLog"
                if ($abortedBy) { $all | Should -Match 'A rule' }
                $all | Should -Not -Match 'p4ss-word|snow-client-secret|access-1|refresh-1|Basic |Bearer '
            }
        }

        It 'keeps the web cmdlet''s debug output, which holds each header, off' {
            Invoke-SnowRun (New-Instance) {
                Get-LdoServiceNowSecurityIncident -Debug -Verbose | Out-Null
                Should -Invoke Invoke-WebRequest -Exactly 1 -ParameterFilter { $PesterBoundParameters.ContainsKey('Debug') -and -not $PesterBoundParameters['Debug'] -and -not $PesterBoundParameters['Verbose'] }
            } | Out-Null
        }
    }

    Context 'what the instance says no with' {
        It 'gives its detail and a hint: <Name>' -ForEach @(
            @{ Name = 'a refused sign-in'; Setup = { param($i) $i.BasicAllowed = $false }; Reason = 'ServiceNow: HTTP 401: User is not authenticated: Required to provide Auth information'; Hint = 'snc_basic_auth_api_access' }
            @{ Name = 'an access control'; Setup = { param($i) $i.Denied = @('sn_si_incident') }; Reason = 'ServiceNow: HTTP 403: User Not Authorized: Failed API level ACL Validation'; Hint = 'lacks a role' }
            @{ Name = 'no such table'; Setup = { param($i) $i.Tables.Remove('sn_si_incident') }; Reason = 'ServiceNow: HTTP 400: Invalid table sn_si_incident'; Hint = 'plugin or app is not installed' }
            @{ Name = 'a web page'; Setup = { param($i) $i.Hibernating = $true }; Reason = 'ServiceNow: HTTP 200: the response was not JSON'; Hint = 'hibernating' }
        ) {
            $instance = New-Instance
            & $Setup $instance
            $run = Invoke-Snow $instance Get-LdoServiceNowSecurityIncident
            $run.Refused.Reason | Should -BeExactly $Reason
            $run.Refused.Hint | Should -Match $Hint
        }

        It 'refuses a query value that would change the query: <Value>' -ForEach @(
            @{ Value = 'web01^ORactive=true' }, @{ Value = "web01`nactive=true" }, @{ Value = "web01`ractive=true" }, @{ Value = 'javascript:gs.getUserID()' }, @{ Value = ' JavaScript:x()' }, @{ Value = "`tJAVASCRIPT:x()" }
        ) {
            $caught = $null
            try { InModuleScope LibreDevOpsHelpers.ServiceNow -Parameters @{ value = $Value } { param($value) Get-LdoServiceNowCondition -Field name -Value $value } } catch { $caught = $_ }
            $caught.Exception.Reason | Should -BeExactly "name: '$Value' cannot be used in a ServiceNow query"
        }

        It 'takes a query value that only mentions a script' {
            InModuleScope LibreDevOpsHelpers.ServiceNow { Get-LdoServiceNowCondition -Field short_description -Value 'a javascript: link in an email' } | Should -BeExactly 'short_description=a javascript: link in an email'
        }
    }

    Context 'reading records' {
        It 'reads page after page until a short one, or the limit' {
            $instance = New-Instance
            $instance.Tables['incident'] = @(0..6 | ForEach-Object { @{ number = "INC$_" } })
            $read = {
                param($limit)
                $kept = $script:SnowPageSize
                try { $script:SnowPageSize = 3; (Get-LdoServiceNowRecord -Session (Connect-LdoServiceNow -Bound @{}) -Table incident -Limit $limit).number }
                finally { $script:SnowPageSize = $kept }
            }
            (Invoke-SnowRun $instance $read @{ limit = 0 }).Results | Should -Be @(0..6 | ForEach-Object { "INC$_" })
            $instance.Requests.Count | Should -Be 3
            (Invoke-SnowRun $instance $read @{ limit = 4 }).Results.Count | Should -Be 4
        }

        It 'does not take a page an access control made short for the last one' {
            $instance = New-Instance
            $instance.Tables['incident'] = @(0..6 | ForEach-Object { @{ number = "INC$_" } })
            $instance.Hidden = @('INC1', 'INC3', 'INC4', 'INC5')
            (Invoke-SnowRun $instance {
                    $kept = $script:SnowPageSize
                    try { $script:SnowPageSize = 3; (Get-LdoServiceNowRecord -Session (Connect-LdoServiceNow -Bound @{}) -Table incident).number }
                    finally { $script:SnowPageSize = $kept }
                }).Results | Should -Be @('INC0', 'INC2', 'INC6')
        }

        It 'asks for whole pages after a short one, and gives no more than the limit' {
            $instance = New-Instance
            $instance.Tables['incident'] = @(0..60 | ForEach-Object { @{ number = "INC$_" } })
            $instance.Hidden = @(0..49 | ForEach-Object { "INC$_" })
            $run = Invoke-SnowRun $instance {
                $kept = $script:SnowPageSize
                try { $script:SnowPageSize = 20; (Get-LdoServiceNowRecord -Session (Connect-LdoServiceNow -Bound @{}) -Table incident -Limit 2).number }
                finally { $script:SnowPageSize = $kept }
            }
            $run.Results | Should -Be @('INC50', 'INC51')
            $instance.Requests.Count | Should -Be 4
        }

        It 'keeps text that looks like a date as the instance wrote it' {
            $instance = New-Instance
            $instance.Tables['sn_si_incident'][0].short_description = '2026-12-20T09:30:00Z'
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident).Results[0].ShortDescription | Should -BeExactly '2026-12-20T09:30:00Z'
        }

        It 'sends a create once, whatever the retries: <Name>' -ForEach @(@{ Name = 'no answer'; Status = 0 }, @{ Name = '503'; Status = 503 }, @{ Name = 'throttled'; Status = 429 }) {
            $instance = New-Instance
            $instance.Insert = @{ Status = $Status; Body = $null }
            $run = New-Raise $instance -More @{ Write = $true; MaxRetries = 5 }
            $run.Results[0].Result | Should -BeExactly 'failed'
            @($instance.Requests | Where-Object Method -EQ 'POST').Count | Should -Be 1
            if ($Status -ne 429) { $run.Problems[0].Exception.Hint | Should -BeExactly 'it was not sent again, in case it was taken: look before repeating it' }
        }

        It 'reads again after a busy answer' {
            InModuleScope LibreDevOpsHelpers.ServiceNow {
                Mock Write-LdoLog { }
                Mock Write-LdoLog -ModuleName LibreDevOpsHelpers.Graph { }
                Mock Start-Sleep -ModuleName LibreDevOpsHelpers.Graph { }
                $script:FakeBusy = 2
                Mock Invoke-WebRequest {
                    if ($script:FakeBusy-- -gt 0) {
                        $exception = [System.Exception]::new('busy')
                        $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 503 })
                        throw $exception
                    }
                    [pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = '{"result":[{"number":"SIR1"}]}' }
                }
                (Get-LdoServiceNowSecurityIncident).Number | Should -BeExactly 'SIR1'
                Should -Invoke Invoke-WebRequest -Exactly 3
            }
        }
    }

    Context 'Get-LdoServiceNowSecurityIncident' {
        It 'lists the open ones, newest first, as people read them' {
            $instance = New-Instance
            $run = Invoke-Snow $instance Get-LdoServiceNowSecurityIncident
            $run.Results.Count | Should -Be 1
            $one = $run.Results[0]
            $one.PSObject.Properties.Name | Should -Be @('Number', 'ShortDescription', 'State', 'Severity', 'Priority', 'Risk', 'Category', 'Subcategory', 'AssignmentGroup', 'AssignedTo', 'OpenedAt', 'Active', 'SysId')
            $one.Severity | Should -BeExactly '2 - Medium'
            $one.AssignedTo | Should -BeExactly 'Ana Analyst'
            $one.OpenedAt | Should -BeExactly '2026-12-19 10:00:00'
            $one.Active | Should -BeTrue
            $one.SysId | Should -BeExactly $script:SirId
            $instance.Requests[0].Query | Should -Match 'sysparm_query=active=true\^ORDERBYDESCopened_at'
            $instance.Requests[0].Query | Should -Match 'sysparm_display_value=true'
            $instance.Requests[0].Query | Should -Match 'sysparm_exclude_reference_link=true'
        }

        It 'lists closed ones too with -All' {
            $run = Invoke-Snow (New-Instance) Get-LdoServiceNowSecurityIncident @{ All = $true }
            $run.Results.Number | Should -Be @('SIR0010001', 'SIR0010002')
            $run.Results[1].Active | Should -BeFalse
            $run.Results[1].AssignedTo | Should -BeNullOrEmpty
        }

        It 'narrows them with -Mine and -Query' {
            $instance = New-Instance
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident @{ All = $true; Mine = $true; Query = 'number=SIR0010002' }).Results.Count | Should -Be 0
            $instance.Requests[-1].Query | Should -Match ([regex]::Escape('sysparm_query=assigned_to=javascript:gs.getUserID()^number=SIR0010002^ORDERBYDESCopened_at'))
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident @{ Query = 'number=SIR0010001' }).Results.Number | Should -Be 'SIR0010001'
            (Invoke-Snow $instance Get-LdoServiceNowSecurityIncident @{ Query = "a=1`nb=2" }).Refused.Reason | Should -BeExactly 'an encoded query is one line'
        }

        It 'says when the limit stopped it' {
            $run = Invoke-Snow (New-Instance) Get-LdoServiceNowSecurityIncident @{ All = $true; Limit = 1 }
            $run.Results.Count | Should -Be 1
            $run.Logged | Should -Contain 'INFO There may be more: -Limit 1 stopped the list.'
        }

        It 'stops at a refusal even under -ErrorAction SilentlyContinue' {
            $instance = New-Instance
            $instance.Denied = @('sn_si_incident')
            (Invoke-SnowRun $instance { Get-LdoServiceNowSecurityIncident -ErrorAction SilentlyContinue; 'went on' }).Refused.Reason | Should -Match 'HTTP 403'
        }
    }

    Context 'Get-LdoServiceNowField' {
        It 'gives each field once, with its overrides and its nearest choices' {
            $found = @{}
            $run = Invoke-Snow (New-Instance) Get-LdoServiceNowField
            foreach ($one in $run.Results) { $found[$one.Name] = $one }
            $run.Results[0].PSObject.Properties.Name | Should -Be @('Name', 'Label', 'Type', 'Table', 'Reference', 'Mandatory', 'ReadOnly', 'Settable', 'MaxLength', 'Default', 'ChoiceKind', 'Choices')
            $found.ContainsKey('') | Should -BeFalse
            $found.ContainsKey('retired') | Should -BeFalse
            $found['severity'].Table | Should -BeExactly 'sn_si_incident'
            $found['severity'].ChoiceKind | Should -BeExactly 'dropdown'
            $found['state'].Default | Should -BeExactly 'javascript:x()'
            $found['state'].ReadOnly | Should -BeFalse
            $found['closed_at'].ReadOnly | Should -BeTrue
            $found['closed_at'].Mandatory | Should -BeTrue
            $found['state'].Choices.Label | Should -Be @('Draft', 'Analysis', 'Closed')
            $found['contact_type'].Choices.Value | Should -Be @('siem', 'email')
            @($found['subcategory'].Choices | ForEach-Object { "$($_.DependsOn)/$($_.Label)" }) | Should -Contain 'Phishing/Spear phishing'
            $found['severity'].Choices[0].DependsOn | Should -BeNullOrEmpty
            $found['work_notes'].MaxLength | Should -BeNullOrEmpty
            $found['short_description'].MaxLength | Should -Be 160
            $found['active'].ChoiceKind | Should -BeNullOrEmpty
            $found['active'].Reference | Should -BeNullOrEmpty
            $names = [string[]]$run.Results.Name
            $sorted = [string[]]$names.Clone()
            [Array]::Sort($sorted, [System.StringComparer]::Ordinal)
            $names | Should -Be $sorted
        }

        It 'searches names and labels, and keeps to the settable ones' {
            (Invoke-Snow (New-Instance) Get-LdoServiceNowField @{ Search = 'IMPACT' }).Results.Name | Should -Be 'information_impact'
            $names = (Invoke-Snow (New-Instance) Get-LdoServiceNowField @{ Settable = $true }).Results.Name
            $names | Should -Contain 'severity'
            foreach ($name in 'confidence_score', 'number', 'sys_created_on', 'closed_at') { $names | Should -Not -Contain $name }
        }

        It 'says how choices are offered: <Code>' -ForEach @(@{ Code = '1'; Kind = 'dropdown with none' }, @{ Code = '2'; Kind = 'suggestions' }, @{ Code = '3'; Kind = 'dropdown' }, @{ Code = '7'; Kind = 'dropdown' }) {
            InModuleScope LibreDevOpsHelpers.ServiceNow -Parameters @{ code = $Code } { param($code) Get-LdoServiceNowChoiceKind -Definition ([pscustomobject]@{ ChoiceCode = $code; Choices = @('x') }) } | Should -BeExactly $Kind
        }

        It 'sorts a choice with an odd sequence first' {
            InModuleScope LibreDevOpsHelpers.ServiceNow {
                (ConvertTo-LdoServiceNowChoice -Record @{ value = '1'; label = 'One'; sequence = 'n/a' }).Sequence
                (ConvertTo-LdoServiceNowChoice -Record @{ value = '1'; label = 'One'; sequence = '3' }).Sequence
            } | Should -Be @(0.0, 3.0)
        }

        It 'says so when Security Incident Response is not installed' {
            $instance = New-Instance
            $instance.Tables['sys_db_object'] = @(@{ name = 'incident'; 'super_class.name' = '' })
            $run = Invoke-Snow $instance Get-LdoServiceNowField
            $run.Refused.Reason | Should -BeExactly 'this instance has no sn_si_incident table'
            $run.Refused.Hint | Should -BeExactly 'Security Incident Response is not installed'
        }

        It 'stops at a loop in what the tables extend, and reads them once' {
            $instance = New-Instance
            $instance.Tables['sys_db_object'] = @(@{ name = 'sn_si_incident'; 'super_class.name' = 'task' }, @{ name = 'task'; 'super_class.name' = 'sn_si_incident' })
            (Invoke-SnowRun $instance {
                    $session = Connect-LdoServiceNow -Bound @{}
                    $first = Get-LdoServiceNowHierarchy -Session $session -Table sn_si_incident
                    Get-LdoServiceNowHierarchy -Session $session -Table sn_si_incident | Out-Null
                    $first
                }).Results | Should -Be @('sn_si_incident', 'task')
            $instance.Requests.Count | Should -Be 2
        }

        It 'refuses a table name that could change a query' {
            (Invoke-SnowRun (New-Instance) { Get-LdoServiceNowHierarchy -Session @{ Hierarchies = @{} } -Table 'task^ORname=x' }).Refused.Reason | Should -BeExactly '''task^ORname=x'' is not a ServiceNow table name'
        }
    }

    Context 'Get-LdoServiceNowChoice' {
        It 'lists every field with choices, or one' {
            $every = (Invoke-Snow (New-Instance) Get-LdoServiceNowChoice).Results
            $every.Label | Should -Contain 'Spear phishing'
            $every[0].PSObject.Properties.Name | Should -Be @('Field', 'Value', 'Label', 'DependsOn')
            $one = (Invoke-Snow (New-Instance) Get-LdoServiceNowChoice @{ Field = 'severity' }).Results
            $one.Count | Should -Be 3
            "$($one[0].Field)/$($one[0].Value)/$($one[0].Label)/$($one[0].DependsOn)" | Should -BeExactly 'severity/1/1 - High/'
            (Invoke-Snow (New-Instance) Get-LdoServiceNowChoice @{ Field = 'subcategory' }).Results[0].DependsOn | Should -BeExactly 'Phishing'
        }

        It 'answers a field without any with the nearest' {
            $run = Invoke-Snow (New-Instance) Get-LdoServiceNowChoice @{ Field = 'severty' }
            $run.Refused.Reason | Should -BeExactly 'a security incident has no field ''severty'' with choices'
            $run.Refused.Hint | Should -Match 'did you mean ''severity''\?'
        }
    }

    Context 'values, checked against their field' {
        It 'finds a choice by its value, label or bare label: <_>' -ForEach @('1', '1 - High', '1 - high', 'High', 'HIGH') {
            $found = (Resolve-Value $script:Severity $_).Results[0]
            "$($found.Stored)/$($found.Shown)" | Should -BeExactly '1/1 - High'
        }

        It 'refuses a choice the field has not got, with what it has' {
            $run = Resolve-Value $script:Severity 'Hgh'
            $run.Refused.Reason | Should -BeExactly 'severity has no choice ''Hgh'''
            $run.Refused.Hint | Should -BeExactly 'it takes 1 - High, 2 - Medium, 3 - Low (Get-LdoServiceNowChoice severity lists them)'
            (Resolve-Value $script:Severity '1 - Hihg').Refused.Hint | Should -BeLike 'did you mean ''1 - High''? *'
        }

        It 'cuts a long list of choices short' {
            $many = @{ Name = 'severity'; ChoiceCode = '3'; Choices = @(0..19 | ForEach-Object { New-Choice $_ "Choice $_" }) }
            (Resolve-Value $many 'nothing like it').Refused.Hint | Should -BeLike '*Choice 11, ... (Get-LdoServiceNowChoice severity lists them)'
        }

        It 'reads a dependent choice within what it depends on' {
            (Resolve-Value $script:Subcategory '35' 'Reconnaissance activity').Results[0].Shown | Should -BeExactly 'Unauthorized monitoring'
            (Resolve-Value $script:Subcategory 'Spear phishing' 'Phishing').Results[0].Stored | Should -BeExactly '35'
            (Resolve-Value $script:Subcategory 'Unauthorized monitoring' 'Phishing').Refused.Reason | Should -Match 'has no choice'
        }

        It 'takes two choices of different values as either' {
            $run = Resolve-Value $script:Subcategory 'MONITORING'
            $run.Refused.Reason | Should -BeExactly 'subcategory: ''MONITORING'' could be any of monitoring (37), Monitoring (36)'
            $run.Refused.Hint | Should -BeExactly 'give the value in brackets'
        }

        It 'refuses a field that cannot be set' {
            (Resolve-Value @{ Name = 'number'; System = $true } 'SIR1').Refused.Reason | Should -BeExactly 'number cannot be set: the instance fills it in'
            (Resolve-Value @{ Name = 'score'; ReadOnly = $true } '1').Refused.Reason | Should -BeExactly 'score cannot be set: it is read only'
        }

        It 'takes a list of references, choices or plain values' {
            $people = (Resolve-Value @{ Name = 'watch_list'; Type = 'glide_list'; Reference = 'sys_user' } 'ana, bob,').Results[0]
            $people.Stored | Should -BeExactly "$script:UserId,$script:BobId"
            $people.Shown | Should -BeExactly 'Ana Analyst, Bob Builder'
            $impact = @{ Name = 'impact'; Type = 'glide_list'; ChoiceCode = '1'; Choices = @((New-Choice privacy_breach 'Privacy Breach'), (New-Choice integrity_loss 'Integrity Loss')) }
            $two = (Resolve-Value $impact 'privacy breach,Integrity Loss').Results[0]
            "$($two.Stored)/$($two.Shown)" | Should -BeExactly 'privacy_breach,integrity_loss/Privacy Breach, Integrity Loss'
            (Resolve-Value @{ Name = 'tags'; Type = 'glide_list' } 'a,b').Results[0].Stored | Should -BeExactly 'a,b'
            (Resolve-Value @{ Name = 'tags'; Type = 'glide_list' } ' , ').Refused.Reason | Should -BeExactly 'tags: give at least one, with commas between'
        }

        It 'takes any text where choices are only suggestions' {
            (Resolve-Value @{ ChoiceCode = '2'; Choices = @(New-Choice 'Reset my password' 'Reset my password') } 'Anything').Results[0].Stored | Should -BeExactly 'Anything'
        }

        It 'stores <Kind> ''<Text>'' as ''<Stored>''' -ForEach @(
            @{ Kind = 'boolean'; Text = 'Yes'; Stored = 'true' }, @{ Kind = 'boolean'; Text = '0'; Stored = 'false' }, @{ Kind = 'integer'; Text = ' 42 '; Stored = '42' }, @{ Kind = 'decimal'; Text = '-1.5'; Stored = '-1.5' }
            @{ Kind = 'glide_date_time'; Text = '2026-12-20 09:30:00'; Stored = '2026-12-20 09:30:00' }, @{ Kind = 'glide_date_time'; Text = '2026-12-20 09:30'; Stored = '2026-12-20 09:30' }
            @{ Kind = 'glide_date'; Text = '2026-12-20'; Stored = '2026-12-20' }, @{ Kind = 'string'; Text = ' kept as written '; Stored = ' kept as written ' }, @{ Kind = 'journal_input'; Text = "line one`nline two"; Stored = "line one`nline two" }
        ) {
            (Resolve-Value @{ Type = $Kind; MaxLength = 100 } $Text).Results[0].Stored | Should -BeExactly $Stored
        }

        It 'refuses <Kind> ''<Text>''' -ForEach @(
            @{ Kind = 'boolean'; Text = 'maybe'; Says = 'true or false' }, @{ Kind = 'integer'; Text = 'ten'; Says = 'a number' }, @{ Kind = 'glide_date_time'; Text = 'yesterday'; Says = 'a date' }
            @{ Kind = 'glide_date_time'; Text = '2026-12-20T09:30:00'; Says = 'a date' }, @{ Kind = 'string'; Text = 'xxxxxxxxxxx'; Says = '10 characters at most; this has 11' }
        ) {
            (Resolve-Value @{ Type = $Kind; MaxLength = 10 } $Text).Refused.Reason | Should -Match $Says
        }

        It 'reads a script''s own values as the text a person would give' {
            InModuleScope LibreDevOpsHelpers.ServiceNow {
                ConvertTo-LdoServiceNowText -Value $true
                ConvertTo-LdoServiceNowText -Value ([datetime]::new(2026, 12, 20, 9, 30, 0, [System.DateTimeKind]::Utc).ToLocalTime())
                ConvertTo-LdoServiceNowText -Value ([datetimeoffset]::new(2026, 12, 20, 10, 30, 0, [timespan]::FromHours(1)))
                ConvertTo-LdoServiceNowText -Value @('ana', 'bob')
                ConvertTo-LdoServiceNowText -Value 1.5
                ConvertTo-LdoServiceNowText -Value $null
            } | Should -Be @('true', '2026-12-20 09:30:00', '2026-12-20 09:30:00', 'ana,bob', '1.5', '')
        }
    }

    Context 'references' {
        It 'finds a <Table> record by <Text>' -ForEach @(
            @{ Table = 'sys_user_group'; Text = 'Security Incident Response'; Shown = 'Security Incident Response' }, @{ Table = 'sys_user_group'; Text = '8a4dde73c6112278017a6a4baf547aa7'; Shown = 'Security Incident Response' }
            @{ Table = 'sys_user'; Text = 'bob'; Shown = 'Bob Builder' }, @{ Table = 'sys_user'; Text = 'ana@example.com'; Shown = 'Ana Analyst' }, @{ Table = 'sys_user'; Text = 'Bob Builder'; Shown = 'Bob Builder' }
        ) {
            (Resolve-Value @{ Type = 'reference'; Reference = $Table } $Text).Results[0].Shown | Should -BeExactly $Shown
        }

        It 'refuses one that finds none, or two' {
            $none = Resolve-Value @{ Type = 'reference'; Reference = 'sys_user_group' } 'Nobody'
            $none.Refused.Reason | Should -BeExactly 'no sys_user_group record is ''Nobody'''
            $none.Refused.Hint | Should -BeExactly 'give its name exactly, or its sys_id'
            (Resolve-Value @{ Type = 'reference'; Reference = 'sys_user_group' } 'Twins').Refused.Reason | Should -BeExactly 'more than one sys_user_group record is ''Twins'''
        }

        It 'takes a blank name (''<_>'') as nobody''s, without asking who has none' -ForEach @('', '  ') {
            $instance = New-Instance
            $run = Resolve-Value @{ Name = 'assigned_to'; Type = 'reference'; Reference = 'sys_user' } $_ -Instance $instance
            $run.Refused.Reason | Should -BeExactly "no sys_user record is '$_'"
            @($instance.Requests | Where-Object { $_.Uri -like '*/table/sys_user?*' }).Count | Should -Be 0
        }

        It 'refuses a name the instance would run as a script' {
            (Resolve-Value @{ Type = 'reference'; Reference = 'sys_user' } 'javascript:gs.getUserID()').Refused.Reason | Should -BeExactly 'name: ''javascript:gs.getUserID()'' cannot be used in a ServiceNow query'
        }

        It 'says which table is missing, and nothing of Security Incident Response, for a reference''s' {
            $instance = New-Instance
            $run = New-Raise $instance -Field @{ cmdb_ci = 'web01' }
            $run.Refused.Reason | Should -BeExactly 'this instance has no cmdb_ci table'
            $run.Refused.Hint | Should -BeNullOrEmpty
        }

        It 'shows a table with no display field by name' {
            $instance = New-Instance
            $instance.Tables['sys_db_object'] += @{ name = 'cmn_location'; 'super_class.name' = '' }
            $instance.Tables['cmn_location'] = @(@{ sys_id = '6' * 32; name = 'Leeds' })
            (Resolve-Value @{ Type = 'reference'; Reference = 'cmn_location' } 'Leeds' -Instance $instance).Results[0].Stored | Should -BeExactly ('6' * 32)
        }
    }

    Context 'New-LdoServiceNowSecurityIncident' {
        It 'only says what it would raise without -Write' {
            $instance = New-Instance
            $run = New-Raise $instance -Field @{ category = 'Phishing'; severity = 'High'; assignment_group = 'Security Incident Response' } -More @{ Description = 'Reported by finance' }
            $one = $run.Results[0]
            $one.PSObject.Properties.Name | Should -Be @('Number', 'ShortDescription', 'Result', 'Changes', 'SysId', 'Link')
            $one.Result | Should -BeExactly 'to change'
            $one.Number | Should -BeNullOrEmpty
            $one.Link | Should -BeNullOrEmpty
            @($one.Changes | ForEach-Object { "$($_.Field)=$($_.To)" }) | Should -Be @('short_description=Phishing email', 'description=Reported by finance', 'assignment_group=Security Incident Response', 'category=Phishing', 'severity=1 - High')
            $run.Logged | Should -Contain 'INFO 1 security incident to raise (-Write raises it).'
            $instance.Inserted.Count | Should -Be 0
            @($instance.Requests | Where-Object Method -NE 'GET').Count | Should -Be 0
        }

        It 'sends each value as it is stored, a subcategory after its category' {
            $instance = New-Instance
            $field = [ordered]@{ subcategory = 'Spear phishing'; category = 'phishing'; severity = 'High'; assignment_group = 'Security Incident Response'; assigned_to = 'ana' }
            $run = New-Raise $instance -Short '  Phishing   email  ' -Field $field -More @{ Write = $true }
            $instance.Inserted[0] | Should -BeExactly ([ordered]@{
                    short_description = 'Phishing email'; category = 'Phishing'; severity = '1'; assignment_group = $script:GroupId; assigned_to = $script:UserId; subcategory = '35'
                } | ConvertTo-Json -Compress)
            $run.Results[0].Changes[-1].Field | Should -BeExactly 'subcategory'
            @($run.Results[0].Changes | Where-Object Field -EQ 'assigned_to').To | Should -BeExactly 'Ana Analyst'
        }

        It 'raises it once with -Write, says where, and leaves it alone the next time' {
            $instance = New-Instance
            $run = New-Raise $instance -Field @{ severity = 1 } -More @{ Write = $true }
            $run.Results[0].Result | Should -BeExactly 'changed'
            $run.Results[0].Number | Should -BeExactly 'SIR0010003'
            $run.Results[0].Link | Should -BeExactly "$script:Instance/sn_si_incident.do?sys_id=$('a' * 32)"
            $run.Logged | Should -Contain "INFO Raised SIR0010003: $($run.Results[0].Link)"
            $instance.Inserted | Should -Be @('{"short_description":"Phishing email","severity":"1"}')
            $again = New-Raise $instance -More @{ Write = $true }
            $again.Results[0].Result | Should -BeExactly 'as asked already'
            $again.Results[0].Number | Should -BeExactly 'SIR0010003'
            $again.Results[0].Changes.Count | Should -Be 0
            $again.Logged | Should -Contain "INFO SIR0010003 is open with that short description already: $($run.Results[0].Link)"
            $instance.Inserted.Count | Should -Be 1
        }

        It 'raises one again when the last is closed' {
            (New-Raise (New-Instance) -Short 'Lost laptop').Results[0].Result | Should -BeExactly 'to change'
        }

        It 'refuses a value that cannot be used, sending nothing: <Name>' -ForEach @(
            @{ Name = 'the short description as a field'; Field = @{ short_description = 'x' }; Says = 'give the short description with -ShortDescription, not as a field' }
            @{ Name = 'a misspelt field'; Field = @{ severty = 'High' }; Says = 'a security incident has no field ''severty''' }
            @{ Name = 'an odd name'; Field = @{ 'Severity!' = 'High' }; Says = 'a security incident has no field ''Severity!''' }
            @{ Name = 'a subcategory alone'; Field = @{ subcategory = '35' }; Says = 'subcategory depends on category: set category too' }
            @{ Name = 'a read-only field'; Field = @{ confidence_score = 5 }; Says = 'confidence_score cannot be set: it is read only' }
            @{ Name = 'a person not in the group'; Field = @{ assignment_group = 'Security Incident Response'; assigned_to = 'bob' }; Says = 'Bob Builder is not a member of Security Incident Response' }
            @{ Name = 'nobody'; Field = @{ assigned_to = $null }; Says = 'no sys_user record is ''''' }
        ) {
            $instance = New-Instance
            $run = New-Raise $instance -Field $Field -More @{ Write = $true }
            $run.Refused.Reason | Should -BeExactly $Says
            $instance.Inserted.Count | Should -Be 0
        }

        It 'refuses a field given twice' {
            (New-Raise (New-Instance) -Field @{ description = 'x' } -More @{ Description = 'y' }).Refused.Reason | Should -BeExactly 'description is given twice'
        }

        It 'answers a misspelt field with the nearest one' {
            (New-Raise (New-Instance) -Field @{ severty = 'High' }).Refused.Hint | Should -BeExactly 'did you mean ''severity''? Get-LdoServiceNowField lists them, with what each takes'
            (New-Raise (New-Instance) -Field @{ zzzzzzzz = 'High' }).Refused.Hint | Should -BeExactly 'Get-LdoServiceNowField lists them, with what each takes'
        }

        It 'needs no membership of a person alone or a group alone' {
            foreach ($field in @{ assigned_to = 'bob' }, @{ assignment_group = 'Network' }) { (New-Raise (New-Instance) -Field $field).Results[0].Result | Should -BeExactly 'to change' }
        }

        It 'needs a short description no longer than the field takes, and fit for a query' {
            (New-Raise (New-Instance) -Short '   ').Refused.Reason | Should -BeExactly 'a security incident needs a short description'
            $long = New-Raise (New-Instance) -Short ('x' * 161)
            $long.Refused.Reason | Should -BeExactly 'the short description has 161 characters; it takes 160 at most'
            $long.Refused.Hint | Should -BeExactly 'put the rest in -Description'
            foreach ($short in 'a^b', ' javascript:gs.getUserID()') { (New-Raise (New-Instance) -Short $short -More @{ Write = $true }).Refused.Reason | Should -BeLike 'short_description: * cannot be used in a ServiceNow query' }
        }

        It 'has no limit where the dictionary gives none' {
            $instance = New-Instance
            $instance.Tables['sys_dictionary'] = @($instance.Tables['sys_dictionary'] | Where-Object { $_.element -cne 'short_description' })
            (New-Raise $instance -Short ('x' * 300)).Results[0].ShortDescription.Length | Should -Be 300
        }

        It 'fails, naming the business rule that refused it' {
            $instance = New-Instance
            $instance.AbortedBy = 'Group change validation'
            $run = New-Raise $instance -More @{ Write = $true }
            $run.Results[0].Result | Should -BeExactly 'failed'
            $run.Results[0].Number | Should -BeNullOrEmpty
            $run.Problems.Count | Should -Be 1
            $run.Problems[0].Exception.Reason | Should -BeLike 'ServiceNow: HTTP 403: Operation Failed: *aborted by Business Rule ''Group change validation^0123''*'
            $run.Problems[0].Exception.Hint | Should -BeLike 'a business rule on the instance refused it*'
        }

        It 'fails when the new one comes back without <Name>, saying to look first' -ForEach @(
            @{ Name = 'a sys_id'; Content = @{ result = @{ number = 'SIR1' } }; Says = 'ServiceNow: the new security incident came back without a sys_id' }
            @{ Name = 'a result'; Content = @{ result = 'made' }; Says = 'ServiceNow: the new sn_si_incident record came back without a result' }
            @{ Name = 'JSON'; Content = '<html>'; Says = 'ServiceNow: HTTP 201: the response was not JSON' }
        ) {
            $instance = New-Instance
            $instance.Insert = @{ Content = $Content }
            $run = New-Raise $instance -More @{ Write = $true }
            $run.Results[0].Result | Should -BeExactly 'failed'
            $run.Problems[0].Exception.Reason | Should -BeExactly $Says
            $run.Problems[0].Exception.Hint | Should -BeExactly 'it was not sent again, in case it was taken: look before repeating it'
        }

        It 'sends text in UTF-8' {
            Invoke-SnowRun (New-Instance) {
                New-LdoServiceNowSecurityIncident 'Phishing' -Write | Out-Null
                Should -Invoke Invoke-WebRequest -Exactly 1 -ParameterFilter { "$Method" -eq 'Post' -and $ContentType -ceq 'application/json; charset=utf-8' }
            } | Out-Null
        }
    }
}
