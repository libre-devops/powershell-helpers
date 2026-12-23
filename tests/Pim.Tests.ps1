BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    # Importing again leaves the first copy of each nested module listed, and a mock in the Graph
    # module would go to that one, not the one called.
    Get-Module 'LibreDevOpsHelpers*' -All | Remove-Module -Force
    Import-Module $manifest -Force

    $script:Me = '88888888-8888-8888-8888-888888888888'
    $script:Reader = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'
    $script:SecurityAdmin = '194ae4cb-b126-40b2-bd5b-6091b380977d'
    $script:Group = '55555555-5555-5555-5555-555555555555'
    $script:OtherGroup = '66666666-6666-6666-6666-666666666666'
    $script:Unit = '/administrativeUnits/99999999-9999-9999-9999-999999999999'
    $script:Scope = '/subscriptions/11111111-1111-1111-1111-111111111111'
    $script:OtherScope = '/subscriptions/22222222-2222-2222-2222-222222222222'
    $script:OwnerId = "$script:Scope/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
    $script:Eligibility = 'b1477448-2cc6-4ceb-93b4-54a202a89413'
    $script:EntraRequests = '/v1.0/roleManagement/directory/roleAssignmentScheduleRequests'
    $script:GroupRequests = '/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests'

    # Settings that ask for everything: MFA, approval and an authentication context.
    $script:FullRules = @(
        @{ id = 'Expiration_EndUser_Assignment'; isExpirationRequired = $true; maximumDuration = 'PT8H' }
        @{ id = 'Enablement_EndUser_Assignment'; enabledRules = @('MultiFactorAuthentication', 'Justification') }
        @{ id = 'Approval_EndUser_Assignment'; setting = @{ isApprovalRequired = $true; approvalStages = @(@{ primaryApprovers = @(@{ description = 'Security Leads' }) }) } }
        @{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $true; claimValue = 'c1' }
        @{ id = 'Expiration_Admin_Eligibility'; isExpirationRequired = $false; maximumDuration = 'P365D' }
        @{ id = 'Expiration_Admin_Assignment'; isExpirationRequired = $true; maximumDuration = 'P180D' }
    )

    # A role's settings: the longest it is active, what it wants, whether it is approved.
    function New-Rule {
        param([string]$Longest = 'PT8H', [string[]]$Enabled = @('Justification'), [bool]$Approval = $false, [string[]]$Approver = @('Security Leads'))
        @{ id = 'Expiration_EndUser_Assignment'; maximumDuration = $Longest }
        @{ id = 'Enablement_EndUser_Assignment'; enabledRules = $Enabled }
        @{ id = 'Approval_EndUser_Assignment'; setting = @{ isApprovalRequired = $Approval; approvalStages = @(@{ primaryApprovers = @($Approver | ForEach-Object { @{ description = $_ } }) }) } }
    }

    # One record with more written over it, wherever its API keeps such things.
    function Add-To {
        param([hashtable]$Item, [hashtable]$More)
        $found = $Item.Clone()
        if ($found.ContainsKey('properties')) {
            $found.properties = $found.properties.Clone()
            foreach ($key in $More.Keys) { $found.properties[$key] = $More[$key] }
            return $found
        }
        foreach ($key in $More.Keys) { $found[$key] = $More[$key] }
        return $found
    }

    # An Entra role, a group and an Azure role, as each API lists them among someone's.
    function New-EntraRole {
        param([string]$Role = $script:Reader, [string]$At = '/', [hashtable]$More = @{})
        Add-To @{ principalId = $script:Me; roleDefinitionId = $Role; directoryScopeId = $At; memberType = 'Direct' } $More
    }
    function New-GroupAccess {
        param([string]$Group = $script:Group, [string]$Access = 'member', [hashtable]$More = @{})
        Add-To @{ principalId = $script:Me; groupId = $Group; accessId = $Access; memberType = 'Direct' } $More
    }
    function New-AzureRole {
        param([string]$Role = 'Owner', [string]$At = $script:Scope, [string]$Definition = $script:OwnerId, [hashtable]$More = @{})
        Add-To @{
            id = "$At/providers/Microsoft.Authorization/x/$Role"
            properties = @{
                principalId = $script:Me
                roleDefinitionId = $Definition
                scope = $At
                memberType = 'Direct'
                roleEligibilityScheduleId = "$At/providers/Microsoft.Authorization/roleEligibilitySchedules/$script:Eligibility"
                expandedProperties = @{ roleDefinition = @{ displayName = $Role; id = $Definition }; scope = @{ displayName = 'sub-platform-dev'; id = $At } }
            }
        } $More
    }
    # The same item as it is listed once activated, and as the request that asks for it.
    function ConvertTo-Activated {
        param([hashtable]$Item, $Since = '2026-09-24T09:00:00Z')
        Add-To $Item @{ assignmentType = 'Activated'; startDateTime = $Since }
    }
    function ConvertTo-AskedFor {
        param([hashtable]$Item, [string]$Status = 'PendingApproval', [string]$Action = 'selfActivate')
        if ($Item.ContainsKey('properties')) { return (Add-To $Item @{ status = $Status; requestType = $Action }) }
        Add-To $Item @{ id = 'request-1'; status = $Status; action = $Action }
    }

    # An Azure role activated at nine and deactivated at two minutes to ten, as Resource Manager
    # lists it for some minutes after: assigned, with no end. With it, the person's own requests.
    function New-GivenBack {
        param([hashtable]$Item = (New-AzureRole), [string]$Since = '2026-09-24T09:00:00Z', [string]$Asked = '2026-09-24T09:00:00Z', [string]$Ended = '2026-09-24T09:58:00Z', [string]$Status = 'Revoked', [hashtable]$Other = @{})
        [pscustomobject]@{
            Left = Add-To $Item @{ assignmentType = 'Assigned'; startDateTime = $Since }
            Requests = @(
                (Add-To (Add-To $Item @{ requestType = 'SelfActivate'; status = 'Provisioned'; createdOn = $Asked; scheduleInfo = @{ startDateTime = $Asked } }) $Other)
                (Add-To (Add-To $Item @{ requestType = 'SelfDeactivate'; status = $Status; createdOn = $Ended }) $Other)
            )
        }
    }

    # A tenant's PIM as whoever is signed in sees it. Eligible, Active and Requests hold what
    # each area's API lists, and Rules each area's settings (Owners has those of a group's
    # owners, when they have any of their own). Sent is every request that would change something;
    # Answers is what the next of them come back with, in order (a status, or an error's Status
    # and Body): once they run out Provisioned, or Revoked for a deactivation, as the service gives
    # them. Fail is an error for every path holding its key.
    function New-Tenant {
        param([hashtable]$Eligible = @{}, [hashtable]$Active = @{}, [hashtable]$Requests = @{}, [hashtable]$Rules = @{}, [object[]]$Answers = @(), [hashtable]$Fail = @{})
        [pscustomobject]@{
            Eligible = $Eligible
            Active = $Active
            Requests = $Requests
            Rules = $Rules
            Plain = @(New-Rule)
            Answers = [System.Collections.Generic.Queue[object]]::new($Answers)
            Fail = $Fail
            RoleNames = @{ $script:Reader = 'Global Reader'; $script:SecurityAdmin = 'Security Administrator' }
            Pages = @{}
            Owner = $script:OwnerId
            Sent = [System.Collections.Generic.List[object]]::new()
            Read = [System.Collections.Generic.List[string]]::new()
            Asked = [System.Collections.Generic.List[string]]::new()
        }
    }
    # Eligible for two Entra roles, a group and an Azure role, with none of them active.
    function New-UsualTenant {
        New-Tenant -Eligible @{
            entra = @((New-EntraRole), (New-EntraRole $script:SecurityAdmin))
            groups = @(New-GroupAccess)
            azure = @(New-AzureRole)
        }
    }

    # Runs one of the commands against a tenant held here in place of Graph and Resource
    # Manager. Claims are those of the token Graph is sent, and AzureClaims of Resource
    # Manager's, the same unless said. Gives what the command returned, the errors it wrote, the
    # error that refused it and what was logged.
    function Invoke-PimRun {
        param([Parameter(Mandatory)]$Tenant, [Parameter(Mandatory)][string]$Command, [hashtable]$Parameter = @{}, [hashtable]$Claims, [hashtable]$AzureClaims)

        if ($null -eq $Claims) { $Claims = @{ oid = $script:Me } }
        if ($null -eq $AzureClaims) { $AzureClaims = $Claims }
        $tokens = foreach ($one in @($Claims, $AzureClaims)) {
            $text = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($one | ConvertTo-Json -Compress)))
            "h.$($text.TrimEnd('=').Replace('+', '-').Replace('/', '_')).s"
        }
        InModuleScope LibreDevOpsHelpers.Pim -Parameters @{ tenant = $Tenant; command = $Command; parameters = $Parameter; tokens = $tokens } {
            param($tenant, $command, $parameters, $tokens)

            # Another loaded copy of the module would have none of these mocks, and a real sign-in.
            foreach ($name in $command, 'Invoke-LdoPimRequest') {
                if (-not [object]::ReferenceEquals((Get-Command $name).ScriptBlock.Module, $ExecutionContext.SessionState.Module)) { throw "$name is another copy's" }
            }
            $script:FakeTenant = $tenant
            $script:FakeTokens = $tokens
            $script:FakeLog = [System.Collections.Generic.List[string]]::new()

            function script:Get-FakePimReply {
                param([string]$Uri, [string]$Method, $Body, [int]$MaxRetries)

                $tenant = $script:FakeTenant
                $at = [uri]$Uri
                $path = [uri]::UnescapeDataString($at.AbsolutePath)
                $filter = [uri]::UnescapeDataString($at.Query)
                $azure = $at.Host -ceq 'management.azure.com'
                $tenant.Asked.Add($Uri)
                $reply = { param($value) $value | ConvertTo-Json -Depth 20 | ConvertFrom-Json }
                $fail = {
                    param($status, $content)
                    $exception = [System.Exception]::new($(if ($status -gt 0) { "Response status code does not indicate success: $status." } else { 'The request timed out.' }))
                    if ($status -gt 0) { $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $status }) }
                    $record = [System.Management.Automation.ErrorRecord]::new($exception, 'fake', 'NotSpecified', $null)
                    if ($null -ne $content) { $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(($content | ConvertTo-Json -Depth 10)) }
                    throw $record
                }
                foreach ($key in $tenant.Fail.Keys) { if ($path.Contains($key)) { & $fail $tenant.Fail[$key].Status $tenant.Fail[$key].Body } }
                if ($Method -notin @('', 'Get', 'Default')) {
                    $collections = '/v1.0/roleManagement/directory/roleAssignmentScheduleRequests', '/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests'
                    $fits = if ($azure) { $Method -eq 'Put' -and $path -cmatch '/providers/Microsoft\.Authorization/roleAssignmentScheduleRequests/[0-9a-f-]{36}\z' } else { $Method -eq 'Post' -and $path -cin $collections }
                    if (-not $fits) { throw "unexpected $Method $path" }
                    $sent = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 10 }
                    $tenant.Sent.Add([pscustomobject]@{ Method = $Method.ToUpperInvariant(); Path = $path; Body = ($sent | ConvertFrom-Json -AsHashtable -DateKind String); MaxRetries = $MaxRetries })
                    $answer = if ($tenant.Answers.Count -gt 0) { $tenant.Answers.Dequeue() } elseif ($sent -match 'selfdeactivate') { 'Revoked' } else { 'Provisioned' }
                    if ($answer -isnot [string]) { & $fail $answer.Status $answer.Body }
                    return (& $reply $(if ($azure) { @{ properties = @{ status = $answer } } } else { @{ status = $answer } }))
                }
                $tenant.Read.Add($path)
                # The schedules at the root are read as a target or an approver. Azure refuses
                # asRequestor() there to everyone, a Global Administrator included.
                if ($azure -and $path -cmatch '\A/providers/Microsoft\.Authorization/role(Assignment|Eligibility)Schedule(Instance|Request)s\z') {
                    $asked = if ($filter -match '[?&]\$filter=([^&]*)') { $Matches[1] } else { '' }
                    if ($asked -cnotin 'asTarget()', 'asApprover()') { & $fail 400 @{ error = @{ code = 'InsufficientPermissions'; message = 'Please use $filter=asTarget()' } } }
                }
                if ($tenant.Pages.ContainsKey($Uri)) { return (& $reply $tenant.Pages[$Uri]) }
                $mine = '/filterByCurrentUser(on=''principal'')'
                $root = '/providers/Microsoft.Authorization'
                $roles = '/v1.0/roleManagement/directory'
                $groups = '/v1.0/identityGovernance/privilegedAccess/group'
                $rulesOf = { param($area) if ($tenant.Rules.ContainsKey($area)) { @($tenant.Rules[$area]) } else { $tenant.Plain } }
                $list = { param($items) & $reply @{ value = @($items | Where-Object { $null -ne $_ }) } }
                switch -CaseSensitive ($path) {
                    "$roles/roleEligibilityScheduleInstances$mine" { return (& $list $tenant.Eligible['entra']) }
                    "$roles/roleAssignmentScheduleInstances$mine" { return (& $list $tenant.Active['entra']) }
                    "$roles/roleAssignmentScheduleRequests$mine" { return (& $list $tenant.Requests['entra']) }
                    "$groups/eligibilityScheduleInstances$mine" { return (& $list $tenant.Eligible['groups']) }
                    "$groups/assignmentScheduleInstances$mine" { return (& $list $tenant.Active['groups']) }
                    "$groups/assignmentScheduleRequests$mine" { return (& $list $tenant.Requests['groups']) }
                    "$root/roleEligibilityScheduleInstances" { return (& $list $tenant.Eligible['azure']) }
                    "$root/roleAssignmentScheduleInstances" { return (& $list $tenant.Active['azure']) }
                    "$root/roleAssignmentScheduleRequests" { return (& $list $tenant.Requests['azure']) }
                    "$roles/roleDefinitions" { return (& $list @(foreach ($id in $tenant.RoleNames.Keys) { @{ id = $id; displayName = $tenant.RoleNames[$id] } })) }
                    '/v1.0/policies/roleManagementPolicyAssignments' {
                        $area = if ($filter.Contains('scopeType eq ''Group''')) { 'groups' } else { 'entra' }
                        if ($filter.Contains('roleDefinitionId eq ''owner''') -and $tenant.Rules.ContainsKey('owners')) { $area = 'owners' }
                        return (& $list @{ policy = @{ rules = (& $rulesOf $area) } })
                    }
                }
                if ($path.StartsWith('/v1.0/groups/')) { return (& $reply @{ displayName = 'Platform Admins' }) }
                if ($azure -and $path.EndsWith("$root/roleDefinitions")) { return (& $list @{ id = $tenant.Owner }) }
                if ($azure -and $path.EndsWith("$root/roleManagementPolicyAssignments")) { return (& $list @{ properties = @{ effectiveRules = (& $rulesOf 'azure') } }) }
                throw "unexpected path $path"
            }
            function script:az {
                $global:LASTEXITCODE = 0
                if ("$args" -cne 'account get-access-token --resource https://management.azure.com -o json') { throw "unexpected az $args" }
                return (@{ accessToken = $script:FakeTokens[1] } | ConvertTo-Json) -split "`n"
            }

            Mock Assert-LdoCommand {}
            Mock Write-LdoLog { $script:FakeLog.Add("$Level $Message") }
            Mock Write-LdoLog -ModuleName LibreDevOpsHelpers.Graph { }
            Mock Start-Sleep -ModuleName LibreDevOpsHelpers.Graph { }
            Mock Get-Date { [datetime]::new(2026, 9, 24, 10, 0, 0, [System.DateTimeKind]::Utc) }
            Mock Get-LdoGraphToken {
                # The one address Azure PowerShell gives a token handed to it back for.
                if ($Resource -cne 'https://graph.microsoft.com/') { throw "no token for '$Resource'" }
                $script:FakeTokens[0]
            }
            Mock Invoke-LdoGraphRequest { Get-FakePimReply -Uri $Uri -Method "$Method" -Body $Body -MaxRetries $MaxRetries }
            Mock Invoke-RestMethod {
                if ($Headers.Authorization -cne "Bearer $($script:FakeTokens[1])") { throw 'the wrong token' }
                # Its debug output would hold the token.
                if ($PesterBoundParameters['Debug'] -ne $false -or $PesterBoundParameters['Verbose'] -ne $false) { throw 'the web cmdlet''s own output is on' }
                Get-FakePimReply -Uri "$Uri" -Method "$Method" -Body $Body -MaxRetries 1
            }

            $wrote = @()
            $refused = $null
            try { $wrote = @(& $command @parameters -ErrorAction Continue 2>&1) }
            catch {
                if ($_.Exception.GetType().Name -cne 'LdoPimError') { throw }
                $refused = $_.Exception
            }
            finally { Remove-Item -Path function:script:az, function:script:Get-FakePimReply -ErrorAction SilentlyContinue }
            [pscustomobject]@{
                Results = @($wrote | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
                Problems = @($wrote | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                Refused = $refused
                Logged = $script:FakeLog.ToArray()
            }
        }
    }

    function Enable-Role {
        param([Parameter(Mandatory)]$Tenant, [hashtable]$Parameter = @{ Role = 'Global Reader' }, [hashtable]$More = @{}, [hashtable]$Claims, [hashtable]$AzureClaims)
        $asked = @{ Reason = 'On call' } + $Parameter
        foreach ($key in $More.Keys) { $asked[$key] = $More[$key] }
        Invoke-PimRun -Tenant $Tenant -Command Enable-LdoPimRole -Parameter $asked -Claims $Claims -AzureClaims $AzureClaims
    }
    function Disable-Role {
        param([Parameter(Mandatory)]$Tenant, [hashtable]$Parameter = @{ Role = 'Global Reader' }, [hashtable]$More = @{})
        Invoke-PimRun -Tenant $Tenant -Command Disable-LdoPimRole -Parameter ($Parameter + $More)
    }
    # Each change of a result as 'field: from -> to'.
    function Get-ChangeText {
        param($Result)
        foreach ($change in $Result.Changes) { "$($change.Field): $($change.From) -> $($change.To)" }
    }
    function ConvertTo-Text { param($Value) $Value | ConvertTo-Json -Depth 10 -Compress }
}

Describe 'PIM module surface' {
    It 'exports <_>' -ForEach @('Get-LdoPimRole', 'Enable-LdoPimRole', 'Disable-LdoPimRole') {
        Get-Command $_ -Module LibreDevOpsHelpers -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }

    It 'does not export internal helpers' -ForEach @('Invoke-LdoPimChange', 'Send-LdoPimPlan', 'Get-LdoPimPrincipal', 'Get-LdoPimAzureToken') {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }

    It 'acts for nobody else, and takes a reason, a duration and a ticket to activate only' {
        (Get-Command Enable-LdoPimRole).Parameters.Keys | Should -Not -Contain 'User'
        (Get-Command Disable-LdoPimRole).Parameters.Keys | Should -Not -Contain 'User'
        foreach ($name in 'Reason', 'Duration', 'Ticket', 'TicketSystem') {
            (Get-Command Enable-LdoPimRole).Parameters.Keys | Should -Contain $name
            (Get-Command Disable-LdoPimRole).Parameters.Keys | Should -Not -Contain $name
        }
    }

    It 'needs a reason to activate' {
        $attribute = (Get-Command Enable-LdoPimRole).Parameters['Reason'].Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] }
        $attribute.Mandatory | Should -BeTrue
    }

    It 'changes twenty at most unless told' {
        InModuleScope LibreDevOpsHelpers.Pim { $script:PimMaxChanges } | Should -Be 20
    }
}

Describe 'How long a role is activated for' {
    It 'reads <Text>' -ForEach @(
        @{ Text = '8h'; Minutes = 480 }, @{ Text = ' 30m '; Minutes = 30 }, @{ Text = '1h30m'; Minutes = 90 }, @{ Text = '1h 30m'; Minutes = 90 }
        @{ Text = 'PT8H'; Minutes = 480 }, @{ Text = 'pt90m'; Minutes = 90 }, @{ Text = 'PT1H30M'; Minutes = 90 }, @{ Text = 'P1D'; Minutes = 1440 }, @{ Text = '90s'; Minutes = 1.5 }
    ) {
        InModuleScope LibreDevOpsHelpers.Pim -Parameters @{ text = $Text } { param($text) (ConvertTo-LdoPimDuration -Text $text).TotalMinutes } | Should -Be $Minutes
    }

    It 'refuses ''<_>''' -ForEach @('8', ' 30 ', 'soon', 'P', 'PT', '0h', 'PT0H', '8 hours', '') {
        { InModuleScope LibreDevOpsHelpers.Pim -Parameters @{ text = $_ } { param($text) ConvertTo-LdoPimDuration -Text $text } } | Should -Throw
    }

    It 'refuses a bare number for its unit' {
        $run = Enable-Role (New-UsualTenant) -More @{ Duration = '8' }
        $run.Refused.Reason | Should -BeExactly '''8'' has no unit'
        $run.Refused.Hint | Should -BeExactly 'use e.g. 8h, 30m or 1h30m'
    }

    It 'sends <Asked> as <Written>' -ForEach @(
        @{ Asked = '2h'; Written = 'PT2H' }, @{ Asked = '90m'; Written = 'PT1H30M' }, @{ Asked = '30m'; Written = 'PT30M' }, @{ Asked = 'PT8H'; Written = 'PT8H' }, @{ Asked = '1m'; Written = 'PT1M' }
    ) {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -More @{ Duration = $Asked; Write = $true }
        Get-ChangeText $run.Results[0] | Should -Be @('state: eligible -> active', "duration:  -> $Written")
        $tenant.Sent[0].Body.scheduleInfo.expiration.duration | Should -BeExactly $Written
    }

    It 'sends the longest a role allows in days as hours' {
        $tenant = New-UsualTenant
        $tenant.Rules['entra'] = @(New-Rule -Longest 'P1D')
        (Enable-Role $tenant).Results[0].Changes[1].To | Should -BeExactly 'PT24H'
    }

    It 'needs it said when the settings do not (''<_>'')' -ForEach @('', 'PT', 'P', 'soon') {
        $tenant = New-UsualTenant
        $tenant.Rules['entra'] = @(New-Rule -Longest $_)
        $run = Enable-Role $tenant
        $run.Refused.Reason | Should -BeExactly 'the settings of Global Reader do not say how long it may be active'
        $run.Refused.Hint | Should -BeExactly 'say how long with -Duration'
        (Enable-Role $tenant -More @{ Duration = '30h' }).Results[0].Changes[1].To | Should -BeExactly 'PT30H'
    }
}

Describe 'Activating a PIM role' {
    It 'only says what it would ask for without -Write' {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant
        $run.Results.Count | Should -Be 1
        $run.Results[0].PSObject.Properties.Name | Should -Be @('Role', 'Scope', 'Result', 'Changes')
        $run.Results[0].Role | Should -BeExactly 'Global Reader'
        $run.Results[0].Scope | Should -BeExactly '/'
        $run.Results[0].Result | Should -BeExactly 'to change'
        Get-ChangeText $run.Results[0] | Should -Be @('state: eligible -> active', 'duration:  -> PT8H')
        $tenant.Sent.Count | Should -Be 0
        $run.Logged | Should -Contain 'INFO 1 role(s) to change, 0 as asked already (-Write makes the changes).'
    }

    It 'sends an Entra role''s request as the reference shows, once' {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -More @{ Write = $true }
        $run.Results[0].Result | Should -BeExactly 'changed'
        $run.Logged | Should -Contain 'INFO Changed 1 role(s); 0 as asked already.'
        $tenant.Sent.Count | Should -Be 1
        $tenant.Sent[0].Method | Should -BeExactly 'POST'
        $tenant.Sent[0].Path | Should -BeExactly $script:EntraRequests
        $tenant.Sent[0].MaxRetries | Should -Be 1
        ConvertTo-Text $tenant.Sent[0].Body | Should -BeExactly (ConvertTo-Text ([ordered]@{
                    action = 'selfActivate'; principalId = $script:Me; roleDefinitionId = $script:Reader; directoryScopeId = '/'; justification = 'On call'
                    scheduleInfo = [ordered]@{ startDateTime = '2026-09-24T10:00:00Z'; expiration = [ordered]@{ type = 'AfterDuration'; duration = 'PT8H' } }
                }))
    }

    It 'sends a group''s request as the reference shows' {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -Parameter @{ Group = 'Platform Admins'; Write = $true }
        $run.Results[0].Role | Should -BeExactly 'member'
        $run.Results[0].Scope | Should -BeExactly 'Platform Admins'
        $tenant.Sent[0].Path | Should -BeExactly $script:GroupRequests
        ConvertTo-Text $tenant.Sent[0].Body | Should -BeExactly (ConvertTo-Text ([ordered]@{
                    accessId = 'member'; principalId = $script:Me; groupId = $script:Group; action = 'selfActivate'; justification = 'On call'
                    scheduleInfo = [ordered]@{ startDateTime = '2026-09-24T10:00:00Z'; expiration = [ordered]@{ type = 'afterDuration'; duration = 'PT8H' } }
                }))
    }

    It 'puts an Azure role''s request under its scope as the reference shows, once' {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -Parameter @{ Role = 'owner'; Scope = $script:Scope; Write = $true }
        $run.Results[0].Role | Should -BeExactly 'Owner'
        $run.Results[0].Scope | Should -BeExactly 'sub-platform-dev'
        $run.Results[0].Result | Should -BeExactly 'changed'
        $tenant.Sent.Count | Should -Be 1
        $tenant.Sent[0].Method | Should -BeExactly 'PUT'
        $tenant.Sent[0].Path | Should -BeLikeExactly "$script:Scope/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/*"
        ConvertTo-Text $tenant.Sent[0].Body | Should -BeExactly (ConvertTo-Text @{ properties = [ordered]@{
                    principalId = $script:Me; roleDefinitionId = $script:OwnerId; requestType = 'SelfActivate'; linkedRoleEligibilityScheduleId = $script:Eligibility; justification = 'On call'
                    scheduleInfo = [ordered]@{ startDateTime = '2026-09-24T10:00:00Z'; expiration = [ordered]@{ type = 'AfterDuration'; duration = 'PT8H' } }
                }
            })
    }

    It 'reads Azure roles, and the requests for them, as their target' {
        $tenant = New-UsualTenant
        Enable-Role $tenant -Parameter @{ Role = 'owner'; Scope = $script:Scope } | Out-Null
        $root = 'https://management.azure.com/providers/Microsoft.Authorization'
        foreach ($list in 'roleEligibilityScheduleInstances', 'roleAssignmentScheduleInstances', 'roleAssignmentScheduleRequests') {
            $tenant.Asked | Should -Contain "$root/$($list)?api-version=2020-10-01&`$filter=asTarget()"
        }
    }

    It 'asks for ownership of a group as owner, under the owners'' settings' {
        $tenant = New-UsualTenant
        $tenant.Eligible['groups'] = @((New-GroupAccess), (New-GroupAccess -Access owner))
        $tenant.Rules['owners'] = @(New-Rule -Longest 'PT1H')
        $run = Enable-Role $tenant -Parameter @{ Group = $script:Group; Owner = $true; Write = $true }
        $run.Results[0].Role | Should -BeExactly 'owner'
        $tenant.Sent[0].Body.accessId | Should -BeExactly 'owner'
        $tenant.Sent[0].Body.scheduleInfo.expiration.duration | Should -BeExactly 'PT1H'
    }

    It 'activates an eligibility given with a condition with it' {
        $tenant = New-Tenant -Eligible @{ azure = @(New-AzureRole -More @{ condition = '@Resource[x] StringEquals ''y'''; conditionVersion = '2.0' }) }
        Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope; Write = $true } | Out-Null
        $tenant.Sent[0].Body.properties.condition | Should -BeExactly '@Resource[x] StringEquals ''y'''
        $tenant.Sent[0].Body.properties.conditionVersion | Should -BeExactly '2.0'
    }

    It 'links an eligibility named by its id alone' {
        $tenant = New-Tenant -Eligible @{ azure = @(New-AzureRole -More @{ roleEligibilityScheduleId = $script:Eligibility.ToUpperInvariant() }) }
        Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope; Write = $true } | Out-Null
        $tenant.Sent[0].Body.properties.linkedRoleEligibilityScheduleId | Should -BeExactly $script:Eligibility
    }

    It 'cannot ask for an Azure role that does not say its eligibility (''<_>'')' -ForEach @('', 'not-an-id', '/subscriptions/x/resourceGroups/rg') {
        $tenant = New-Tenant -Eligible @{ azure = @(New-AzureRole -More @{ roleEligibilityScheduleId = $_ }) }
        $run = Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope; Write = $true }
        $run.Refused.Reason | Should -BeExactly 'Azure PIM did not say which eligibility Owner comes from'
        $tenant.Sent.Count | Should -Be 0
    }

    It 'sends a ticket with the request for <Area>' -ForEach @(
        @{ Area = 'entra'; Named = @{ Role = 'Global Reader' } }, @{ Area = 'groups'; Named = @{ Group = 'Platform Admins' } }, @{ Area = 'azure'; Named = @{ Role = 'Owner' } }
    ) {
        $parameter = $Named.Clone()
        if ($Area -ceq 'azure') { $parameter.Scope = $script:Scope }
        $tenant = New-UsualTenant
        Enable-Role $tenant -Parameter $parameter -More @{ Ticket = ' CHG7 '; Write = $true } | Out-Null
        Enable-Role $tenant -Parameter $parameter -More @{ Ticket = 'CHG7'; TicketSystem = ' ServiceNow '; Write = $true } | Out-Null
        $info = foreach ($sent in $tenant.Sent) { ConvertTo-Text $(if ($Area -ceq 'azure') { $sent.Body.properties.ticketInfo } else { $sent.Body.ticketInfo }) }
        $info | Should -BeExactly @('{"ticketNumber":"CHG7"}', '{"ticketNumber":"CHG7","ticketSystem":"ServiceNow"}')
    }

    It 'trims the reason, and sends no ticket when none is given' {
        $tenant = New-UsualTenant
        Enable-Role $tenant -More @{ Reason = '  Change 12 '; Write = $true } | Out-Null
        $tenant.Sent[0].Body.justification | Should -BeExactly 'Change 12'
        $tenant.Sent[0].Body.Contains('ticketInfo') | Should -BeFalse
    }

    It 'takes several roles in one run, and one named twice once' {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -Parameter @{ Role = 'Global Reader', ' Security Administrator ', $script:Reader; Write = $true }
        $run.Results.Role | Should -Be @('Global Reader', 'Security Administrator')
        $tenant.Sent.Body.roleDefinitionId | Should -Be @($script:Reader, $script:SecurityAdmin)
    }

    It 'takes several groups in one run' {
        $tenant = New-UsualTenant
        $tenant.Eligible['groups'] = @((New-GroupAccess), (New-GroupAccess $script:OtherGroup))
        Enable-Role $tenant -Parameter @{ Group = $script:Group, $script:OtherGroup; Write = $true } | Out-Null
        $tenant.Sent.Body.groupId | Should -Be @($script:Group, $script:OtherGroup)
    }

    It 'names a role whole, commas and all' {
        $run = Enable-Role (New-UsualTenant) -Parameter @{ Role = 'Global Reader,Security Administrator' }
        $run.Refused.Reason | Should -BeExactly 'no Entra role is named ''Global Reader,Security Administrator'''
    }

    It 'leaves a role active by the next run alone, whatever its settings ask' {
        $tenant = New-UsualTenant
        $tenant.Active['entra'] = @(ConvertTo-Activated (New-EntraRole))
        $tenant.Rules['entra'] = @(New-Rule -Enabled 'Ticketing')
        $run = Enable-Role $tenant -More @{ Write = $true }
        $run.Results[0].Result | Should -BeExactly 'as asked already'
        $run.Results[0].Changes.Count | Should -Be 0
        $run.Logged | Should -Contain 'INFO Changed 0 role(s); 1 as asked already.'
        $tenant.Sent.Count | Should -Be 0
        @($tenant.Read | Where-Object { $_ -match 'olicy' }).Count | Should -Be 0
    }

    It 'takes a role held outright as active already too' {
        $tenant = New-Tenant -Active @{ entra = @(New-EntraRole -More @{ assignmentType = 'Assigned' }) }
        (Enable-Role $tenant -More @{ Write = $true }).Results[0].Result | Should -BeExactly 'as asked already'
        $tenant.Sent.Count | Should -Be 0
    }

    It 'asks once for a role that needs approval, which then waits' {
        $tenant = New-UsualTenant
        $tenant.Rules['entra'] = @(New-Rule -Approval $true)
        $tenant.Answers.Enqueue('PendingApproval')
        $run = Enable-Role $tenant -More @{ Write = $true }
        $run.Results[0].Result | Should -BeExactly 'waiting for approval'
        $run.Logged | Should -Contain 'INFO Global Reader needs approval by Security Leads: the request waits for it.'
        $run.Logged | Should -Contain 'INFO Changed 0 role(s); 0 as asked already.'
        $run.Logged | Should -Contain 'INFO 1 role(s) asked for, waiting for approval.'
        $tenant.Requests['entra'] = @(ConvertTo-AskedFor (New-EntraRole))
        $again = Enable-Role $tenant -More @{ Write = $true }
        $again.Results[0].Result | Should -BeExactly 'waiting for approval'
        $again.Results[0].Changes.Count | Should -Be 0
        $again.Logged | Should -Contain 'WARN Role Global Reader was waiting for approval: left alone.'
        @($again.Logged | Where-Object { $_ -match 'asked for, waiting' }).Count | Should -Be 0
        $tenant.Sent.Count | Should -Be 1
    }

    It 'says a request that comes back <_> waits' -ForEach @('PendingApproval', 'pendingapproval', 'PendingAdminDecision') {
        $tenant = New-UsualTenant
        $tenant.Answers.Enqueue($_)
        (Enable-Role $tenant -More @{ Write = $true }).Results[0].Result | Should -BeExactly 'waiting for approval'
    }

    It 'takes a request that comes back ''<_>'' as changed' -ForEach @('', 'Accepted', 'PendingProvisioning', 'ScheduleCreated', 'AdminApproved') {
        $tenant = New-UsualTenant
        $tenant.Answers.Enqueue($_)
        (Enable-Role $tenant -More @{ Write = $true }).Results[0].Result | Should -BeExactly 'changed'
    }

    It 'says what Microsoft will check before the request goes' {
        $tenant = New-UsualTenant
        $tenant.Rules['entra'] = $script:FullRules
        $run = Enable-Role $tenant
        $run.Logged | Should -Contain 'INFO Global Reader needs approval by Security Leads: the request waits for it.'
        $run.Logged | Should -Contain 'INFO Global Reader needs MFA: if the request is refused, sign in again with MFA.'
        $run.Logged | Should -Contain 'INFO Global Reader asks for the authentication context c1, which cannot be given from here: if the request is refused, activate it in the portal.'
        $tenant.Sent.Count | Should -Be 0
    }

    It 'says only that approval is needed when nobody is named' {
        $tenant = New-UsualTenant
        $tenant.Rules['entra'] = @(New-Rule -Approval $true -Approver @())
        (Enable-Role $tenant).Logged | Should -Contain 'INFO Global Reader needs approval: the request waits for it.'
    }

    It 'sends the start in UTC wherever the clock is' {
        InModuleScope LibreDevOpsHelpers.Pim {
            $there = [datetime]::new(2030, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc).ToLocalTime()
            $standing = [pscustomobject]@{ Area = 'entra'; RoleId = 'r'; Place = '/'; Eligible = $null }
            $body = Get-LdoPimBody -Standing $standing -PrincipalId 'p' -Asked ([pscustomobject]@{ Reason = 'x'; Ticket = '' }) -Span ([timespan]::FromHours(1)) -Now $there
            $body.scheduleInfo.startDateTime
        } | Should -BeExactly '2030-01-02T03:04:05Z'
    }
}

Describe 'An activation that cannot be as asked' {
    It 'stops the run with nothing sent: <Name>' -ForEach @(
        @{ Name = 'longer than the role allows'; More = @{ Duration = '8h1m' }; Says = 'Global Reader can be active for 8h at most' }
        @{ Name = 'seconds'; More = @{ Duration = '90s' }; Says = 'a role is activated for whole minutes' }
        @{ Name = 'under a minute'; More = @{ Duration = '30s' }; Says = 'a role is activated for whole minutes' }
        @{ Name = 'a blank reason'; More = @{ Reason = '   ' }; Says = 'an activation says why' }
        @{ Name = 'a reason of two lines'; More = @{ Reason = "one`ntwo" }; Says = 'a reason is one line of text' }
        @{ Name = 'a tab in a ticket'; More = @{ Ticket = "a`tb" }; Says = 'a ticket''s number is one line of text' }
        @{ Name = 'a control in a ticket system'; More = @{ Ticket = '1'; TicketSystem = "a`0b" }; Says = 'a ticket system''s name is one line of text' }
        @{ Name = 'a ticket system alone'; More = @{ TicketSystem = 'ServiceNow' }; Says = 'a ticket system is named only with the ticket''s number' }
        @{ Name = 'a blank duration'; More = @{ Duration = ' ' }; Says = 'cannot read the duration '' ''' }
    ) {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -More ($More + @{ Write = $true })
        $run.Refused.Reason | Should -BeExactly $Says
        $tenant.Sent.Count | Should -Be 0
    }

    It 'stops every role in the run when one wants a ticket' {
        $tenant = New-UsualTenant
        $tenant.Rules['entra'] = @(New-Rule -Enabled 'Justification', 'Ticketing')
        $run = Enable-Role $tenant -Parameter @{ Role = 'Global Reader', 'Security Administrator'; Write = $true }
        $run.Refused.Reason | Should -BeExactly 'Global Reader wants a ticket'
        $run.Refused.Hint | Should -BeExactly 'give its number with -Ticket'
        $tenant.Sent.Count | Should -Be 0
        (Enable-Role $tenant -More @{ Ticket = 'CHG7' }).Results[0].Result | Should -BeExactly 'to change'
    }

    It 'says which group it is about' {
        $tenant = New-UsualTenant
        $named = @{ Group = 'Platform Admins' }
        $tenant.Rules['groups'] = @(New-Rule -Enabled 'Ticketing')
        (Enable-Role $tenant -Parameter $named).Refused.Reason | Should -BeExactly 'member of Platform Admins wants a ticket'
        (Enable-Role $tenant -Parameter $named -More @{ Duration = '9h' }).Refused.Reason | Should -BeExactly 'member of Platform Admins can be active for 8h at most'
        $tenant.Rules['groups'] = @(New-Rule -Longest '')
        (Enable-Role $tenant -Parameter $named).Refused.Reason | Should -BeExactly 'the settings of member of Platform Admins do not say how long it may be active'
        $tenant.Rules['groups'] = @(New-Rule -Approval $true)
        $tenant.Answers.Enqueue('Denied')
        $run = Enable-Role $tenant -Parameter $named -More @{ Write = $true }
        $run.Logged | Should -Contain 'INFO member of Platform Admins needs approval by Security Leads: the request waits for it.'
        $run.Problems[0].Exception.Reason | Should -BeExactly 'the request for member of Platform Admins came back Denied'
    }

    It 'names a group that is left alone in the warning' {
        $tenant = New-UsualTenant
        $tenant.Requests['groups'] = @(ConvertTo-AskedFor (New-GroupAccess))
        $run = Enable-Role $tenant -Parameter @{ Group = $script:Group; Write = $true }
        $run.Results[0].Result | Should -BeExactly 'waiting for approval'
        $run.Logged | Should -Contain 'WARN Role member of Platform Admins was waiting for approval: left alone.'
        $tenant.Sent.Count | Should -Be 0
    }

    It 'stops at a check that refuses even under -ErrorAction SilentlyContinue' {
        InModuleScope LibreDevOpsHelpers.Pim {
            Mock Get-LdoGraphToken { throw 'reached the sign-in' }
            { Enable-LdoPimRole 'Global Reader' -Reason ' ' -Write -ErrorAction SilentlyContinue } | Should -Throw '*an activation says why*'
            Should -Not -Invoke Get-LdoGraphToken
        }
    }
}

Describe 'Which role is meant' {
    It 'stops the run for a role that is not mine before anything is sent' {
        $tenant = New-UsualTenant
        $tenant.Eligible['entra'] = @(New-EntraRole)
        $run = Enable-Role $tenant -Parameter @{ Role = 'Global Reader', 'Security Administrator'; Write = $true }
        $run.Refused.Reason | Should -BeExactly 'you neither hold nor can activate the Entra role Security Administrator'
        $run.Refused.Hint | Should -BeExactly 'Get-LdoPimRole lists the roles that are yours'
        $tenant.Sent.Count | Should -Be 0
    }

    It 'matches a role id whatever its case' {
        (Enable-Role (New-UsualTenant) -Parameter @{ Role = $script:Reader.ToUpperInvariant() }).Results[0].Role | Should -BeExactly 'Global Reader'
    }

    It 'takes a role with no directory scope as at the whole directory' {
        $tenant = New-Tenant -Eligible @{ entra = @(New-EntraRole -More @{ directoryScopeId = $null }) }
        Enable-Role $tenant -More @{ Write = $true } | Out-Null
        $tenant.Sent[0].Body.directoryScopeId | Should -BeExactly '/'
    }

    It 'needs one named of a role''s directory scopes' {
        $tenant = New-Tenant -Eligible @{ entra = @((New-EntraRole), (New-EntraRole -At $script:Unit)) }
        $run = Enable-Role $tenant -More @{ Write = $true }
        $run.Refused.Reason | Should -BeExactly 'Global Reader is yours at 2 directory scopes'
        $run.Refused.Hint | Should -BeExactly "say which with -DirectoryScope: /, $script:Unit"
        Enable-Role $tenant -More @{ DirectoryScope = $script:Unit.ToUpperInvariant(); Write = $true } | Out-Null
        $tenant.Sent.Body.directoryScopeId | Should -Be @($script:Unit)
    }

    It 'says where a role is mine when it is not at the directory scope asked for' {
        $tenant = New-Tenant -Eligible @{ entra = @(New-EntraRole) }
        $run = Enable-Role $tenant -More @{ DirectoryScope = " $script:Unit " }
        $run.Refused.Reason | Should -BeExactly "you neither hold nor can activate Global Reader at $script:Unit"
        $run.Refused.Hint | Should -BeExactly 'it is yours at: /'
        (Enable-Role (New-Tenant) -More @{ DirectoryScope = $script:Unit }).Refused.Hint | Should -Match 'Get-LdoPimRole'
    }

    It 'does not take active at one scope as active at another' {
        $tenant = New-Tenant -Eligible @{ entra = @(New-EntraRole) } -Active @{ entra = @(ConvertTo-Activated (New-EntraRole -At $script:Unit)) }
        (Enable-Role $tenant -More @{ DirectoryScope = '/' }).Results[0].Result | Should -BeExactly 'to change'
    }

    It 'names ten places in a hint and says there are more' {
        $tenant = New-Tenant -Eligible @{ entra = @(0..11 | ForEach-Object { New-EntraRole -At "/administrativeUnits/$_" }) }
        $hint = (Enable-Role $tenant).Refused.Hint
        ($hint -split ', ').Count | Should -Be 11
        $hint | Should -BeLike '*, ...'
    }

    It 'counts only my own waiting activation of this role here: <Name>' -ForEach @(
        @{ Name = 'waiting'; Status = 'PendingApproval'; Action = 'selfActivate'; Waits = $true }
        @{ Name = 'whatever the case'; Status = 'pendingapproval'; Action = 'SELFACTIVATE'; Waits = $true }
        @{ Name = 'done'; Status = 'Provisioned'; Action = 'selfActivate'; Waits = $false }
        @{ Name = 'an assignment'; Status = 'PendingApproval'; Action = 'adminAssign'; Waits = $false }
        @{ Name = 'a deactivation'; Status = 'PendingApproval'; Action = 'selfDeactivate'; Waits = $false }
        @{ Name = 'another role'; Status = 'PendingApproval'; Action = 'selfActivate'; Other = 'role'; Waits = $false }
        @{ Name = 'another scope'; Status = 'PendingApproval'; Action = 'selfActivate'; Other = 'scope'; Waits = $false }
    ) {
        $which = switch ($_['Other']) { 'role' { New-EntraRole $script:SecurityAdmin } 'scope' { New-EntraRole -At $script:Unit } default { New-EntraRole } }
        $tenant = New-Tenant -Eligible @{ entra = @(New-EntraRole) } -Requests @{ entra = @(ConvertTo-AskedFor $which -Status $Status -Action $Action) }
        (Enable-Role $tenant).Results[0].Result | Should -BeExactly $(if ($Waits) { 'waiting for approval' } else { 'to change' })
    }

    It 'finds a group by its name or its id' {
        foreach ($name in 'platform admins', $script:Group.ToUpperInvariant()) {
            (Enable-Role (New-UsualTenant) -Parameter @{ Group = $name }).Results[0].Scope | Should -BeExactly 'Platform Admins'
        }
    }

    It 'takes membership and ownership as different things' {
        $tenant = New-Tenant -Eligible @{ groups = @(New-GroupAccess -Access owner) }
        $run = Enable-Role $tenant -Parameter @{ Group = 'Platform Admins' }
        $run.Refused.Reason | Should -BeExactly 'you are not a member of a group ''Platform Admins'' through PIM, nor can be'
        $run.Refused.Hint | Should -Match 'ask for ownership with -Owner'
        $run.Refused.Hint | Should -Match 'give a group''s object id'
        (Enable-Role (New-UsualTenant) -Parameter @{ Group = 'Platform Admins'; Owner = $true }).Refused.Reason | Should -BeLike 'you are not an owner of a group*'
    }

    It 'needs an id for two groups of one name' {
        $tenant = New-Tenant -Eligible @{ groups = @((New-GroupAccess), (New-GroupAccess $script:OtherGroup)) }
        $run = Enable-Role $tenant -Parameter @{ Group = 'Platform Admins' }
        $run.Refused.Reason | Should -BeExactly '2 of your groups are named ''Platform Admins'''
        $run.Refused.Hint | Should -BeExactly "give the group's object id: $script:Group, $script:OtherGroup"
    }

    It 'does not take a request for something else of a group as this one' {
        $tenant = New-UsualTenant
        $tenant.Requests['groups'] = @((ConvertTo-AskedFor (New-GroupAccess -Access owner)), (ConvertTo-AskedFor (New-GroupAccess $script:OtherGroup)))
        (Enable-Role $tenant -Parameter @{ Group = $script:Group }).Results[0].Result | Should -BeExactly 'to change'
    }

    It 'finds an Azure role at the scope asked for, whatever the case and space around it' {
        $tenant = New-UsualTenant
        Enable-Role $tenant -Parameter @{ Role = ' Owner '; Scope = " $($script:Scope.ToUpperInvariant()) "; Write = $true } | Out-Null
        $tenant.Sent[0].Path | Should -BeLikeExactly "$script:Scope/*"
    }

    It 'says where an Azure role is mine when it is not at the scope asked for' {
        $run = Enable-Role (New-UsualTenant) -Parameter @{ Role = 'Owner'; Scope = $script:OtherScope; Write = $true }
        $run.Refused.Reason | Should -BeExactly "you neither hold nor can activate Owner at $script:OtherScope"
        $run.Refused.Hint | Should -BeExactly "it is yours at: $script:Scope"
        (Enable-Role (New-UsualTenant) -Parameter @{ Role = 'Contributor'; Scope = $script:Scope }).Refused.Hint | Should -Match 'Get-LdoPimRole'
    }

    It 'takes an Azure role as one role whatever scope its definition is written under' {
        $wide = '/providers/Microsoft.Authorization/roleDefinitions/8E3AF657-A8FF-443C-A75C-2FE8C4BCB635'
        $named = @{ Role = 'Owner'; Scope = $script:Scope }
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @(ConvertTo-Activated (New-AzureRole -Definition $wide))
        (Enable-Role $tenant -Parameter $named).Results[0].Result | Should -BeExactly 'as asked already'
        $tenant.Active['azure'] = @()
        $tenant.Requests['azure'] = @(ConvertTo-AskedFor (New-AzureRole -Definition $wide) -Action SelfActivate)
        (Enable-Role $tenant -Parameter $named).Results[0].Result | Should -BeExactly 'waiting for approval'
    }

    It 'does not take two Azure roles of one name for one' {
        $other = $script:OwnerId.Replace('8e3af657', 'acdd72a7')
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @(ConvertTo-Activated (New-AzureRole -Definition $other))
        $tenant.Requests['azure'] = @((ConvertTo-AskedFor (New-AzureRole -Definition $other)), (ConvertTo-AskedFor (New-AzureRole -At $script:OtherScope)), (ConvertTo-AskedFor (New-AzureRole) -Status Provisioned), (ConvertTo-AskedFor (New-AzureRole) -Action SelfDeactivate))
        (Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope }).Results[0].Result | Should -BeExactly 'to change'
    }

    It 'refuses what is not an Azure scope before anything is read: <_>' -ForEach @(
        'sub-platform-dev', '/subscriptions/not-a-guid', '/subscriptions/11111111-1111-1111-1111-111111111111/../x', '/subscriptions/11111111-1111-1111-1111-111111111111?x=1', '/providers/Microsoft.Other/things/x', '/'
    ) {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $_; Write = $true }
        $run.Refused.Reason | Should -BeExactly "not an Azure scope: '$_'"
        $tenant.Read.Count | Should -Be 0
    }

    It 'takes a management group, a resource group and a resource as scopes: <_>' -ForEach @(
        '/providers/Microsoft.Management/managementGroups/mg-platform'
        '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-one'
        '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-one/providers/Microsoft.Storage/storageAccounts/saone/blobServices/default'
    ) {
        $tenant = New-Tenant -Eligible @{ azure = @(New-AzureRole -At $_) }
        $run = Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = "$_/"; Write = $true }
        $run.Results[0].Result | Should -BeExactly 'changed'
        $tenant.Sent[0].Path | Should -BeLikeExactly "$_/providers/Microsoft.Authorization/*"
    }
}

Describe 'How PIM roles are named' {
    It 'refuses <Name>, reading nothing' -ForEach @(
        @{ Name = 'nothing'; Parameter = @{}; Says = 'name a role, or a group with -Group' }
        @{ Name = 'owner of a role'; Parameter = @{ Owner = $true; Role = 'Global Reader' }; Says = '-Owner goes with -Group' }
        @{ Name = 'a blank role'; Parameter = @{ Role = 'Global Reader', ' ' }; Says = 'a role or a group is named by something' }
        @{ Name = 'a blank group'; Parameter = @{ Group = '' }; Says = 'a role or a group is named by something' }
        @{ Name = 'both'; Parameter = @{ Role = 'Global Reader'; Group = 'Platform Admins' }; Says = 'give roles, or groups with -Group, not both: -Scope and -DirectoryScope are for roles' }
        @{ Name = 'a scope for a group'; Parameter = @{ Group = 'Platform Admins'; Scope = '/subscriptions/x' }; Says = 'give roles, or groups with -Group, not both: -Scope and -DirectoryScope are for roles' }
        @{ Name = 'a directory scope for a group'; Parameter = @{ Group = 'Platform Admins'; DirectoryScope = '/' }; Says = 'give roles, or groups with -Group, not both: -Scope and -DirectoryScope are for roles' }
        @{ Name = 'two scopes'; Parameter = @{ Role = 'Owner'; Scope = '/subscriptions/x'; DirectoryScope = '/' }; Says = 'a role is an Azure role (-Scope) or an Entra role (-DirectoryScope), not both' }
    ) {
        $tenant = New-UsualTenant
        foreach ($run in (Enable-Role $tenant -Parameter $Parameter -More @{ Write = $true }), (Disable-Role $tenant -Parameter $Parameter -More @{ Write = $true })) {
            $run.Refused.Reason | Should -BeExactly $Says
        }
        $tenant.Read.Count | Should -Be 0
        $tenant.Sent.Count | Should -Be 0
    }
}

Describe 'Who is signed in' {
    It 'names whoever the token is for, and nobody else' {
        $tenant = New-UsualTenant
        Enable-Role $tenant -More @{ Write = $true } -Claims @{ oid = ' ABCDEF12-3456-7890-ABCD-EF1234567890 ' } | Out-Null
        $tenant.Sent[0].Body.principalId | Should -BeExactly 'abcdef12-3456-7890-abcd-ef1234567890'
    }

    It 'reads it from the token the area''s API is sent' {
        $other = 'abcdef12-3456-7890-abcd-ef1234567890'
        $tenant = New-UsualTenant
        Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope; Write = $true } -Claims @{ oid = $script:Me } -AzureClaims @{ oid = $other } | Out-Null
        Enable-Role $tenant -More @{ Write = $true } -Claims @{ oid = $script:Me } -AzureClaims @{ oid = $other } | Out-Null
        $tenant.Sent[0].Body.properties.principalId | Should -BeExactly $other
        $tenant.Sent[1].Body.principalId | Should -BeExactly $script:Me
    }

    It 'refuses a token that is nobody''s to activate with, reading nothing: <Name>' -ForEach @(
        @{ Name = 'an app by its type'; Claims = @{ oid = '88888888-8888-8888-8888-888888888888'; idtyp = 'app' }; Says = 'this sign-in is an app, which has no roles of its own to activate' }
        @{ Name = 'an app by its roles'; Claims = @{ oid = '88888888-8888-8888-8888-888888888888'; roles = @('Directory.Read.All') }; Says = 'this sign-in is an app, which has no roles of its own to activate' }
        @{ Name = 'no id'; Claims = @{ scp = 'User.Read' }; Says = 'the sign-in''s token does not say who it is for' }
        @{ Name = 'a name'; Claims = @{ oid = 'ana@example.com' }; Says = 'the sign-in''s token does not say who it is for' }
        @{ Name = 'a number'; Claims = @{ oid = 7 }; Says = 'the sign-in''s token does not say who it is for' }
    ) {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -More @{ Write = $true } -Claims $Claims
        $run.Refused.Reason | Should -BeExactly $Says
        $run.Refused.Hint | Should -BeExactly 'sign in as yourself'
        $tenant.Read.Count | Should -Be 0
        $tenant.Sent.Count | Should -Be 0
    }

    It 'refuses a token it cannot read' {
        { InModuleScope LibreDevOpsHelpers.Pim { Get-LdoPimPrincipal -Token 'opaque' } } | Should -Throw '*does not say who it is for*'
    }

    It 'writes no token anywhere' {
        $tenant = New-UsualTenant
        $run = Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope; Write = $true }
        "$($run.Logged) $($run.Results | ConvertTo-Json -Depth 5)" | Should -Not -Match 'Bearer|\bh\.'
    }
}

Describe 'A request PIM refuses' {
    It 'shows how far the run got, and why' {
        $refusal = @{ error = @{ code = 'RoleAssignmentRequestPolicyValidationFailed'; message = 'The following policy rules failed: ["MfaRule"]' } }
        $tenant = New-UsualTenant
        $tenant.Eligible['entra'] = @((New-EntraRole), (New-EntraRole $script:SecurityAdmin), (New-EntraRole -At $script:Unit))
        $tenant.Eligible['groups'] = @((New-GroupAccess), (New-GroupAccess $script:OtherGroup), (New-GroupAccess '77777777-7777-7777-7777-777777777777'))
        $tenant.Answers.Enqueue('Provisioned')
        $tenant.Answers.Enqueue(@{ Status = 400; Body = $refusal })
        $run = Enable-Role $tenant -Parameter @{ Group = $script:Group, $script:OtherGroup, '77777777-7777-7777-7777-777777777777'; Write = $true }
        $run.Results.Result | Should -Be @('changed', 'failed', 'not attempted')
        $run.Problems.Count | Should -Be 1
        $run.Problems[0].Exception.Reason | Should -BeExactly 'Graph PIM: HTTP 400 RoleAssignmentRequestPolicyValidationFailed: The following policy rules failed: ["MfaRule"]'
        $run.Problems[0].Exception.Hint | Should -Match 'sign in again with MFA'
        $tenant.Sent.Count | Should -Be 2
    }

    It 'takes a request that comes back <_> as a failure, and stops the rest' -ForEach @(
        'Denied', 'AdminDenied', 'Failed', 'FailedAsResourceIsLocked', 'Canceled', 'Revoked', 'TimedOut', 'Invalid', 'denied'
    ) {
        $tenant = New-UsualTenant
        $tenant.Answers.Enqueue($_)
        $run = Enable-Role $tenant -Parameter @{ Role = 'Global Reader', 'Security Administrator'; Write = $true }
        $run.Results.Result | Should -Be @('failed', 'not attempted')
        $run.Problems[0].Exception.Reason | Should -BeExactly "the request for Global Reader came back $_"
        $tenant.Sent.Count | Should -Be 1
    }

    It 'says what to do: <Name>' -ForEach @(
        @{ Name = 'mfa'; Text = 'The following policy rules failed: ["MfaRule"]'; Says = 'wants MFA' }
        @{ Name = 'context'; Text = 'RoleAssignmentRequestAcrsValidationFailed: failed'; Says = 'authentication context' }
        @{ Name = 'too soon'; Text = 'ActiveDurationTooShort: The active duration is too short'; Says = 'first five minutes' }
        @{ Name = 'active'; Text = 'RoleAssignmentExists: The Role assignment already exists.'; Says = 'active already' }
        @{ Name = 'waiting'; Text = 'PendingRoleAssignmentRequest: pending'; Says = 'waiting already' }
        @{ Name = 'reason'; Text = 'rules failed: ["JustificationRule"]'; Says = 'a reason it will accept' }
        @{ Name = 'ticket'; Text = 'rules failed: ["TicketingRule"]'; Says = '-Ticket' }
        @{ Name = 'duration'; Text = 'rules failed: ["ExpirationRule"]'; Says = '-Duration' }
        @{ Name = 'whatever the case'; Text = 'rules failed: ["mfarule"]'; Says = 'wants MFA' }
        @{ Name = 'the first it gives'; Text = 'rules failed: ["MfaRule", "TicketingRule"]'; Says = 'wants MFA' }
    ) {
        InModuleScope LibreDevOpsHelpers.Pim -Parameters @{ text = $Text } { param($text) Get-LdoPimRefusalHint -Text $text } | Should -Match ([regex]::Escape($Says))
    }

    It 'gives the refusal''s own reason over the scopes'' for a 403' {
        $tenant = New-UsualTenant
        $tenant.Answers.Enqueue(@{ Status = 403; Body = @{ error = @{ code = 'x'; message = 'rules failed: ["TicketingRule"]' } } })
        (Enable-Role $tenant -More @{ Write = $true }).Problems[0].Exception.Hint | Should -BeLike 'the role wants a ticket*'
    }

    It 'sends a request that got no answer once, and says to look first (<Name>)' -ForEach @(
        @{ Name = 'Entra'; Named = @{ Role = 'Global Reader' }; Status = 0 }, @{ Name = 'Entra, 503'; Named = @{ Role = 'Global Reader' }; Status = 503 }
        @{ Name = 'Azure'; Named = @{ Role = 'Owner'; Scope = '/subscriptions/11111111-1111-1111-1111-111111111111' }; Status = 0 }
        @{ Name = 'Azure, 503'; Named = @{ Role = 'Owner'; Scope = '/subscriptions/11111111-1111-1111-1111-111111111111' }; Status = 503 }
    ) {
        $tenant = New-UsualTenant
        $tenant.Answers.Enqueue(@{ Status = $Status; Body = $null })
        $run = Enable-Role $tenant -Parameter $Named -More @{ Write = $true }
        $run.Results[0].Result | Should -BeExactly 'failed'
        $run.Problems[0].Exception.Hint | Should -BeLike 'it was not sent again, in case it was taken*'
        $tenant.Sent.Count | Should -Be 1
    }

    It 'changes none when more would change than -MaxChanges' {
        $tenant = New-UsualTenant
        $named = @{ Role = 'Global Reader', 'Security Administrator'; MaxChanges = 1 }
        (Enable-Role $tenant -Parameter $named).Logged | Should -Contain 'WARN That is more than one run changes (1): -Write would change none without a higher -MaxChanges.'
        $run = Enable-Role $tenant -Parameter $named -More @{ Write = $true }
        $run.Refused.Reason | Should -BeExactly '2 roles would change, and the most in one run is 1'
        $run.Refused.Hint | Should -BeExactly 'run it without writing to see them, then raise the limit'
        $tenant.Sent.Count | Should -Be 0
        $named.MaxChanges = 2
        (Enable-Role $tenant -Parameter $named -More @{ Write = $true }).Results.Result | Should -Be @('changed', 'changed')
    }

    It 'says which sign-in has the scopes when a token is without them' {
        $missing = @{ Status = 403; Body = @{ error = @{ code = 'UnknownError'; message = '{"errorCode":"PermissionScopeNotGranted","message":"missing scope"}' } } }
        $tenant = New-UsualTenant
        $tenant.Fail['roleEligibilityScheduleInstances'] = $missing
        $run = Enable-Role $tenant
        $run.Refused.Reason | Should -BeExactly 'Graph PIM: HTTP 403 UnknownError: PermissionScopeNotGranted: missing scope'
        $run.Refused.Hint | Should -Match '-MicrosoftGraphAccessToken'
        $azure = Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope }
        $azure.Refused.Reason | Should -BeLike 'Azure PIM: HTTP 403 *'
        $azure.Refused.Hint | Should -BeNullOrEmpty
    }

    It 'says a tenant without the licence needs it: <_>' -ForEach @('AadPremiumLicenseRequired', 'TenantNotOnboarded') {
        $tenant = New-UsualTenant
        $tenant.Fail['ScheduleInstances'] = @{ Status = 400; Body = @{ error = @{ code = $_; message = 'no' } } }
        (Enable-Role $tenant).Refused.Hint | Should -BeExactly 'PIM needs Microsoft Entra ID P2 or ID Governance in the tenant'
        (Enable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope }).Refused.Hint | Should -BeExactly 'PIM needs Microsoft Entra ID P2 or ID Governance in the tenant'
    }
}

Describe 'Deactivating a PIM role' {
    It 'only says what it would do until given -Write' {
        $tenant = New-UsualTenant
        $tenant.Active['entra'] = @(ConvertTo-Activated (New-EntraRole))
        $dry = Disable-Role $tenant
        $dry.Results[0].Result | Should -BeExactly 'to change'
        Get-ChangeText $dry.Results[0] | Should -Be 'state: active -> eligible'
        $tenant.Sent.Count | Should -Be 0
        (Disable-Role $tenant -More @{ Write = $true }).Results[0].Result | Should -BeExactly 'changed'
        $tenant.Sent.Count | Should -Be 1
        $tenant.Sent[0].Path | Should -BeExactly $script:EntraRequests
        ConvertTo-Text $tenant.Sent[0].Body | Should -BeExactly (ConvertTo-Text ([ordered]@{ action = 'selfDeactivate'; principalId = $script:Me; roleDefinitionId = $script:Reader; directoryScopeId = '/' }))
        $tenant.Active['entra'] = @()
        (Disable-Role $tenant -More @{ Write = $true }).Results[0].Result | Should -BeExactly 'as asked already'
        $tenant.Sent.Count | Should -Be 1
    }

    It 'deactivates an Azure role and a group where they are' {
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @(ConvertTo-Activated (New-AzureRole))
        $tenant.Active['groups'] = @(ConvertTo-Activated (New-GroupAccess))
        Disable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope; Write = $true } | Out-Null
        Disable-Role $tenant -Parameter @{ Group = 'Platform Admins'; Write = $true } | Out-Null
        $tenant.Sent.Method | Should -Be @('PUT', 'POST')
        $tenant.Sent[0].Path | Should -BeLikeExactly "$script:Scope/providers/Microsoft.Authorization/*"
        ConvertTo-Text $tenant.Sent[0].Body | Should -BeExactly (ConvertTo-Text @{ properties = [ordered]@{ principalId = $script:Me; roleDefinitionId = $script:OwnerId; requestType = 'SelfDeactivate'; linkedRoleEligibilityScheduleId = $script:Eligibility } })
        ConvertTo-Text $tenant.Sent[1].Body | Should -BeExactly (ConvertTo-Text ([ordered]@{ accessId = 'member'; principalId = $script:Me; groupId = $script:Group; action = 'selfDeactivate' }))
    }

    It 'links an Azure role no longer listed as eligible by what the active one says' {
        $other = '0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a'
        $tenant = New-Tenant -Active @{ azure = @(ConvertTo-Activated (New-AzureRole -More @{ roleEligibilityScheduleId = ''; linkedRoleEligibilityScheduleId = "$script:Scope/providers/Microsoft.Authorization/roleEligibilitySchedules/$other" })) }
        Disable-Role $tenant -Parameter @{ Role = 'Owner'; Scope = $script:Scope; Write = $true } | Out-Null
        $tenant.Sent[0].Body.properties.linkedRoleEligibilityScheduleId | Should -BeExactly $other
    }

    It 'reads neither requests nor settings: <Area>' -ForEach @(@{ Area = 'entra' }, @{ Area = 'groups' }, @{ Area = 'azure' }) {
        $tenant = New-UsualTenant
        $named = @{ Role = 'Global Reader' }
        $item = New-EntraRole
        if ($Area -ceq 'groups') { $named = @{ Group = 'Platform Admins' }; $item = New-GroupAccess }
        if ($Area -ceq 'azure') { $named = @{ Role = 'Owner'; Scope = $script:Scope }; $item = New-AzureRole }
        $tenant.Active[$Area] = @(ConvertTo-Activated $item)
        (Disable-Role $tenant -Parameter $named).Results[0].Result | Should -BeExactly 'to change'
        $tenant.Read.Count | Should -BeGreaterThan 0
        @($tenant.Read | Where-Object { $_ -match 'Requests|olicy' }).Count | Should -Be 0
    }

    It 'leaves a role assigned outright alone with a warning' {
        $tenant = New-Tenant -Active @{ entra = @(New-EntraRole -More @{ assignmentType = 'Assigned' }) }
        $run = Disable-Role $tenant -More @{ Write = $true }
        $run.Results[0].Result | Should -BeExactly 'assigned outright, not activated'
        $run.Logged | Should -Contain 'WARN Role Global Reader was assigned outright, not activated: left alone.'
        $tenant.Sent.Count | Should -Be 0
    }

    It 'takes a role held both ways as held by activation, which can be undone' {
        $tenant = New-Tenant -Active @{ entra = @((New-EntraRole -More @{ assignmentType = 'Assigned' }), (ConvertTo-Activated (New-EntraRole))) }
        (Disable-Role $tenant).Results[0].Result | Should -BeExactly 'to change'
    }

    It 'does not deactivate a role in its first five minutes: <Name>' -ForEach @(
        @{ Name = 'a second short'; Since = '2026-09-24T09:55:01Z'; Goes = $false }, @{ Name = 'five minutes to the second'; Since = '2026-09-24T09:55:00Z'; Goes = $true }
        @{ Name = 'an hour'; Since = '2026-09-24T09:00:00Z'; Goes = $true }, @{ Name = 'not yet begun'; Since = '2026-09-24T10:30:00Z'; Goes = $false }
        @{ Name = 'not said'; Since = $null; Goes = $true }, @{ Name = 'the date that means not known'; Since = '0001-01-01T00:00:00Z'; Goes = $true }
    ) {
        $tenant = New-UsualTenant
        $tenant.Active['entra'] = @(ConvertTo-Activated (New-EntraRole) -Since $Since)
        $run = Disable-Role $tenant
        $run.Results[0].Result | Should -BeExactly $(if ($Goes) { 'to change' } else { 'activated less than five minutes ago' })
        if (-not $Goes) { $run.Logged | Should -Contain 'WARN Role Global Reader was activated less than five minutes ago: left alone.' }
    }
}

Describe 'An Azure role that was given back a moment ago' {
    BeforeAll { $script:Owner = @{ Role = 'Owner'; Scope = $script:Scope } }

    It 'is not activated again yet, which Azure would refuse' {
        $gone = New-GivenBack
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @($gone.Left)
        $tenant.Requests['azure'] = $gone.Requests
        $run = Enable-Role $tenant -Parameter $script:Owner -More @{ Write = $true }
        $run.Results[0].Result | Should -BeExactly 'deactivated too recently to be activated again'
        $run.Logged | Should -Contain 'WARN Role Owner was deactivated too recently to be activated again: left alone.'
        $tenant.Sent.Count | Should -Be 0
        @($tenant.Read | Where-Object { $_ -match 'olicy' }).Count | Should -Be 0
    }

    It 'is held once it was activated since' {
        $gone = New-GivenBack
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @($gone.Left, (ConvertTo-Activated (New-AzureRole) -Since '2026-09-24T09:50:00Z'))
        $tenant.Requests['azure'] = $gone.Requests
        (Enable-Role $tenant -Parameter $script:Owner).Results[0].Result | Should -BeExactly 'as asked already'
        (Disable-Role $tenant -Parameter $script:Owner).Results[0].Result | Should -BeExactly 'to change'
    }

    It 'is not held, which its requests are read to tell' {
        $gone = New-GivenBack -Asked '2026-09-24T09:00:01.4464317Z'
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @($gone.Left)
        $tenant.Requests['azure'] = $gone.Requests
        (Disable-Role $tenant -Parameter $script:Owner -More @{ Write = $true }).Results[0].Result | Should -BeExactly 'as asked already'
        $tenant.Sent.Count | Should -Be 0
        @($tenant.Read | Where-Object { $_ -match 'Requests' }).Count | Should -Be 1
    }

    It 'is held all the same when <Name>' -ForEach @(
        @{ Name = 'it was assigned before the activation'; Change = @{ Since = '2026-01-01T00:00:00Z' } }
        @{ Name = 'the deactivation was refused'; Change = @{ Status = 'Failed' } }
        @{ Name = 'the deactivation came before it'; Change = @{ Ended = '2026-09-24T08:00:00Z' } }
        @{ Name = 'the requests are at another scope'; Change = @{ Other = @{ scope = '/subscriptions/33333333-3333-3333-3333-333333333333' } } }
        @{ Name = 'the requests are for another role'; Change = @{ Other = @{ roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/11111111-1111-1111-1111-111111111111' } } }
    ) {
        $gone = New-GivenBack @Change
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @($gone.Left)
        $tenant.Requests['azure'] = $gone.Requests
        (Disable-Role $tenant -Parameter $script:Owner).Results[0].Result | Should -BeExactly 'assigned outright, not activated'
    }

    It 'is held when no deactivation was asked for' {
        $gone = New-GivenBack
        $tenant = New-UsualTenant
        $tenant.Active['azure'] = @($gone.Left)
        $tenant.Requests['azure'] = @($gone.Requests[0])
        (Disable-Role $tenant -Parameter $script:Owner).Results[0].Result | Should -BeExactly 'assigned outright, not activated'
    }
}

Describe 'Get-LdoPimRole' {
    It 'gives a role named, with what its settings ask' {
        $tenant = New-UsualTenant
        $tenant.Rules['entra'] = $script:FullRules
        $run = Invoke-PimRun $tenant Get-LdoPimRole @{ Role = 'Global Reader' }
        $run.Results.Count | Should -Be 1
        $found = $run.Results[0]
        $found.PSObject.Properties.Name | Should -Be @('Area', 'Role', 'Scope', 'State', 'Eligible', 'MemberType', 'AssignmentType', 'Starts', 'Ends', 'ScopeId', 'Settings')
        $found.Area | Should -BeExactly 'entra'
        $found.State | Should -BeExactly 'eligible'
        $found.Eligible | Should -BeTrue
        $found.Settings.MaxActivation | Should -BeExactly 'PT8H'
        $found.Settings.RequiresMfa | Should -BeTrue
        $found.Settings.RequiresJustification | Should -BeTrue
        $found.Settings.RequiresTicket | Should -BeFalse
        $found.Settings.RequiresApproval | Should -BeTrue
        $found.Settings.Approvers | Should -Be @('Security Leads')
        $found.Settings.AuthenticationContext | Should -BeExactly 'c1'
        $found.Settings.EligibleExpiry | Should -BeExactly 'permanent allowed'
        $found.Settings.ActiveExpiry | Should -BeExactly 'P180D'
        $tenant.Sent.Count | Should -Be 0
    }

    It 'gives an active role with when it began and ends, and one that waits' {
        $tenant = New-UsualTenant
        $tenant.Active['entra'] = @(Add-To (ConvertTo-Activated (New-EntraRole)) @{ endDateTime = '2026-09-24T17:00:00Z' })
        $tenant.Requests['entra'] = @(ConvertTo-AskedFor (New-EntraRole $script:SecurityAdmin))
        $run = Invoke-PimRun $tenant Get-LdoPimRole @{ Role = 'Global Reader', 'Security Administrator' }
        $run.Results.State | Should -Be @('active', 'waiting for approval')
        $run.Results[0].AssignmentType | Should -BeExactly 'Activated'
        $run.Results[0].Starts.ToString('u') | Should -BeExactly '2026-09-24 09:00:00Z'
        $run.Results[0].Ends.ToString('u') | Should -BeExactly '2026-09-24 17:00:00Z'
        $run.Results[1].Starts | Should -BeNullOrEmpty
    }

    It 'reads an Azure role''s settings by its name at its scope, quotes and all' {
        $tenant = New-Tenant -Eligible @{ azure = @(New-AzureRole -Role 'Bob''s Role') }
        (Invoke-PimRun $tenant Get-LdoPimRole @{ Role = 'Bob''s Role'; Scope = $script:Scope }).Results[0].Settings.MaxActivation | Should -BeExactly 'PT8H'
        @($tenant.Asked | Where-Object { [uri]::UnescapeDataString($_).Contains('$filter=roleName eq ''Bob''''s Role''') }).Count | Should -Be 1
    }

    It 'lists every role in all three areas, without settings' {
        $tenant = New-UsualTenant
        $tenant.Active['entra'] = @(ConvertTo-Activated (New-EntraRole))
        $run = Invoke-PimRun $tenant Get-LdoPimRole
        ($run.Results | ForEach-Object { "$($_.Area) $($_.Role) $($_.Scope) $($_.State)" }) | Should -Be @(
            'azure Owner sub-platform-dev eligible', 'entra Global Reader / active', 'entra Security Administrator / eligible', 'groups member Platform Admins eligible'
        )
        $run.Results[0].ScopeId | Should -BeExactly $script:Scope
        @($run.Results | Where-Object { $null -ne $_.Settings }).Count | Should -Be 0
        @($tenant.Read | Where-Object { $_ -match 'olicy' }).Count | Should -Be 0
    }

    It 'lists the areas asked for' {
        $run = Invoke-PimRun (New-UsualTenant) Get-LdoPimRole @{ Area = 'Groups', 'Azure', 'groups' }
        $run.Results.Area | Should -Be @('groups', 'azure')
    }

    It 'warns of an area that cannot be read, and fails when none can' {
        $tenant = New-UsualTenant
        $tenant.Fail['/v1.0/'] = @{ Status = 403; Body = @{ error = @{ code = 'Forbidden'; message = 'no' } } }
        $run = Invoke-PimRun $tenant Get-LdoPimRole
        $run.Results.Area | Should -Be @('azure')
        @($run.Logged | Where-Object { $_ -like 'WARN entra: Graph PIM: HTTP 403*' }).Count | Should -Be 1
        (Invoke-PimRun $tenant Get-LdoPimRole @{ Area = 'Entra' }).Refused.Reason | Should -BeExactly 'Graph PIM: HTTP 403 Forbidden: no'
        (Invoke-PimRun $tenant Get-LdoPimRole @{ Area = 'Entra', 'Groups' }).Refused.Reason | Should -BeExactly 'none of the PIM areas could be read'
    }

    It 'does not take names with -Area' {
        (Invoke-PimRun (New-UsualTenant) Get-LdoPimRole @{ Role = 'Owner'; Area = 'Entra' }).Refused.Reason | Should -BeExactly '-Area lists every role of yours: name no roles with it'
    }

    It 'follows a next link on the same host, and sends a token to no other' {
        $list = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances/filterByCurrentUser(on=''principal'')'
        $tenant = New-UsualTenant
        $tenant.Pages[$list] = @{ value = @(New-EntraRole); '@odata.nextLink' = 'https://graph.microsoft.com:443/v1.0/next' }
        $tenant.Pages['https://graph.microsoft.com:443/v1.0/next'] = @{ value = @(New-EntraRole $script:SecurityAdmin) }
        (Invoke-PimRun $tenant Get-LdoPimRole @{ Area = 'Entra' }).Results.Role | Should -Be @('Global Reader', 'Security Administrator')
        $tenant.Pages[$list] = @{ value = @(); '@odata.nextLink' = 'https://elsewhere.example/v1.0/next' }
        $run = Invoke-PimRun $tenant Get-LdoPimRole @{ Area = 'Entra' }
        $run.Refused.Reason | Should -BeExactly 'refusing to send a token to https://elsewhere.example'
        @($tenant.Asked | Where-Object { $_ -match 'elsewhere' }).Count | Should -Be 0
    }

    It 'calls a group whose name cannot be read by its id' {
        $tenant = New-UsualTenant
        $tenant.Fail['/v1.0/groups/'] = @{ Status = 403; Body = $null }
        (Invoke-PimRun $tenant Get-LdoPimRole @{ Area = 'Groups' }).Results[0].Scope | Should -BeExactly $script:Group
    }
}
