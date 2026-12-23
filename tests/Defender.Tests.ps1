BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # The shared cases (tests/shared/pivot.json, copied from ldo-cli): ldo xdr pivot reads the
    # same indicators, writes the same query and reads a reply the same way.
    $pivot = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'pivot.json')
    $script:pivotReading = @(foreach ($case in $pivot.cases) { if (-not $case.Contains('tables')) { @{ Name = $case.name; Case = $case } } })
    $script:pivotPlanning = @(foreach ($case in $pivot.cases) { if ($case.Contains('tables') -and -not $case.Contains('rows')) { @{ Name = $case.name; Case = $case } } })
    $script:pivotReplies = @(foreach ($case in $pivot.cases) { if ($case.Contains('rows')) { @{ Name = $case.name; Case = $case } } })

    # The shared cases (tests/shared/incident-changes.json, copied from ldo-cli): ldo xdr incidents
    # plans the same changes to an incident, and a run of several goes the same way.
    $incidents = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'incident-changes.json')
    $script:incidentCases = @(foreach ($case in $incidents.cases) { @{ Name = $case.name; Case = $case } })
    $script:incidentRuns = @(foreach ($run in $incidents.runs) { @{ Name = $run.name; Run = $run } })
}

BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force

    # Runs Set-LdoDefenderIncident against incidents held here in place of Graph: each a
    # dictionary as Graph returns it, read by its id, changed by a PATCH and commented on by a
    # POST. Refuse names the incidents whose changes are refused, and Me who is signed in (empty
    # for an app). Gives what the function returned, the errors it wrote, the error that refused
    # it, every request, the changes sent (with each body as JSON) and what was logged.
    function Invoke-IncidentRun {
        param([object[]]$Record, [hashtable]$Parameter, [string[]]$Refuse = @(), [string]$Me = 'ana@example.com', [object[]]$Piped)

        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ records = $Record; parameters = $Parameter; refuse = $Refuse; me = $Me; piped = $Piped } {
            param($records, $parameters, $refuse, $me, $piped)

            $script:IncidentQueue = [pscustomobject]@{
                Records = @{}
                Refuse = $refuse
                Me = $me
                Requests = [System.Collections.Generic.List[object]]::new()
                Sent = [System.Collections.Generic.List[object]]::new()
                Logged = [System.Collections.Generic.List[string]]::new()
            }
            foreach ($record in $records) { $script:IncidentQueue.Records[[string]$record['id']] = $record }

            Mock Write-LdoLog { $script:IncidentQueue.Logged.Add("$Level $Message") }
            Mock Invoke-LdoGraphRequest {
                $queue = $script:IncidentQueue
                $verb = "$Method".ToUpperInvariant()
                if ($verb.Length -eq 0) { $verb = 'GET' }
                $queue.Requests.Add([pscustomobject]@{ Method = $verb; Uri = $Uri; ContentType = $ContentType; MaxRetries = $MaxRetries })
                $fail = {
                    param($status)
                    $exception = [System.Exception]::new("HTTP $status")
                    $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $status })
                    throw $exception
                }
                if ($Uri -clike '*/me?*') {
                    if ($queue.Me.Length -eq 0) { & $fail 400 }
                    return [pscustomobject]@{ userPrincipalName = $queue.Me }
                }
                if ($Uri -cnotmatch '/security/incidents/([0-9]+)(/comments)?\z') { throw "unexpected request $verb $Uri" }
                $number = $Matches[1]
                $commenting = $Matches.ContainsKey(2)
                if (-not $queue.Records.ContainsKey($number)) { & $fail 404 }
                $record = $queue.Records[$number]
                if ($verb -ceq 'GET') { return (ConvertTo-Json -InputObject $record -Depth 8 | ConvertFrom-Json) }
                $queue.Sent.Add([pscustomobject]@{ Method = $verb; Id = $number; Body = $Body; Json = (ConvertTo-Json -InputObject $Body -Depth 8 -Compress) })
                if ($queue.Refuse -ccontains $number) { & $fail 403 }
                if ($verb -ceq 'PATCH' -and -not $commenting) {
                    foreach ($key in $Body.Keys) { $record[$key] = $Body[$key] }
                    return
                }
                if ($verb -ceq 'POST' -and $commenting) {
                    $said = @(if ($record.Contains('comments')) { $record['comments'] })
                    $record['comments'] = @($said + @([ordered]@{ comment = $Body['comment'] }))
                    return
                }
                throw "unexpected request $verb $Uri"
            }

            # Everything the function wrote: what it returned, and the errors on its error stream.
            $wrote = @()
            $refused = $null
            try {
                if ($null -ne $piped) { $wrote = @($piped | Set-LdoDefenderIncident @parameters -ErrorAction Continue 2>&1) }
                else { $wrote = @(Set-LdoDefenderIncident @parameters -ErrorAction Continue 2>&1) }
            }
            catch {
                if ($_.Exception.GetType().Name -cne 'LdoDefenderIncidentError') { throw }
                $refused = $_.Exception
            }
            [pscustomobject]@{
                Results = @($wrote | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
                Problems = @($wrote | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                Refused = $refused
                Requests = $script:IncidentQueue.Requests.ToArray()
                Sent = $script:IncidentQueue.Sent.ToArray()
                Logged = $script:IncidentQueue.Logged.ToArray()
            }
        }
    }
}

Describe 'Defender module surface' {
    It 'exports the expected commands' -ForEach @(
        'Get-LdoDefenderSecureScore', 'Get-LdoDefenderRecommendation', 'Get-LdoDefenderPlan',
        'Set-LdoDefenderPlan', 'Get-LdoDefenderAlert', 'Invoke-LdoDefenderHuntingQuery',
        'Invoke-LdoDefenderPivot', 'Set-LdoDefenderIncident', 'Invoke-LdoDefenderDeviceIsolation', 'Invoke-LdoDefenderAvScan',
        'Get-LdoDefenderAvStatus', 'Start-LdoDefenderAvScan', 'Update-LdoDefenderAvSignature',
        'Add-LdoDefenderAvExclusion', 'Get-LdoMdatpHealth', 'Start-LdoMdatpScan',
        'Update-LdoMdatpDefinition', 'Add-LdoMdatpExclusion'
    ) {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }

    It 'does not export internal helpers' -ForEach @(
        'Assert-LdoWindowsDefender', 'ConvertFrom-LdoAzureReply', 'Invoke-LdoMdatpCommand', 'Get-LdoDefenderPivotPlan', 'Read-LdoDefenderPivotResult',
        'Get-LdoDefenderIncidentPlan', 'Send-LdoDefenderIncidentPlan', 'Resolve-LdoDefenderIncidentAsk'
    ) {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }
}

Describe 'Defender for Cloud, as the Azure CLI replies' {

    BeforeAll {
        # Runs a command with az answering what is given, and gives what the command returned.
        function Invoke-WithAzReply {
            param([string]$Reply, [scriptblock]$Command)
            InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ reply = $Reply; command = $Command } {
                param($reply, $command)
                $script:azReply = $reply
                function az { $script:azAsked = "$args"; $global:LASTEXITCODE = 0; return $script:azReply -split "`n" }
                Mock Assert-LdoCommand {}
                Mock Write-LdoLog {}
                & ([scriptblock]::Create("$command"))
            }
        }

        $script:assessments = @(
            '['
            '  {"displayName": "MFA should be on", "status": {"code": "Unhealthy"}, "resourceDetails": {"source": null, "Id": "/subscriptions/s", "Source": "Azure"}},'
            '  {"displayName": "Vaults need a firewall", "status": {"code": "Healthy"}, "resourceDetails": {"Source": "Azure", "source": null}, "tags": ["a"], "none": []}'
            ']'
        ) -join "`n"
    }

    It 'reads assessments whose details name source twice, and keeps the value' {
        $found = @(Invoke-WithAzReply -Reply $assessments -Command { Get-LdoDefenderRecommendation })
        $found | Should -HaveCount 2
        $found.displayName | Should -Be @('MFA should be on', 'Vaults need a firewall')
        $found[0].resourceDetails.Source | Should -Be 'Azure'
        $found[1].resourceDetails.Source | Should -Be 'Azure'
        $found[0].resourceDetails.Id | Should -Be '/subscriptions/s'
        , $found[1].tags | Should -BeOfType [array]
        $found[1].tags | Should -Be @('a')
        , $found[1].none | Should -BeOfType [array]
        $found[1].none | Should -HaveCount 0
    }

    It 'gives only the unhealthy ones when asked' {
        $found = @(Invoke-WithAzReply -Reply $assessments -Command { Get-LdoDefenderRecommendation -UnhealthyOnly })
        $found.displayName | Should -Be @('MFA should be on')
    }

    It 'gives nothing when there are no assessments' {
        @(Invoke-WithAzReply -Reply '[]' -Command { Get-LdoDefenderRecommendation }) | Should -HaveCount 0
    }

    It 'gives one object per plan' {
        $reply = '{"value": [{"name": "KeyVaults", "pricingTier": "Free"}, {"name": "StorageAccounts", "pricingTier": "Standard"}]}'
        $plans = @(Invoke-WithAzReply -Reply $reply -Command { Get-LdoDefenderPlan })
        $plans.name | Should -Be @('KeyVaults', 'StorageAccounts')
        @($plans | Where-Object pricingTier -EQ 'Standard').name | Should -Be 'StorageAccounts'
    }

    It 'gives a plan asked for by name as itself' {
        $plan = Invoke-WithAzReply -Reply '{"name": "KeyVaults", "pricingTier": "Free"}' -Command { Get-LdoDefenderPlan -Name KeyVaults }
        $plan.pricingTier | Should -Be 'Free'
    }
}

Describe 'Get-LdoDefenderAlert' {
    It 'builds a filtered Graph request and returns the value collection' {
        InModuleScope LibreDevOpsHelpers.Defender {
            Mock Invoke-LdoGraphRequest {
                $script:capturedUri = $Uri
                [pscustomobject]@{ value = @([pscustomobject]@{ id = 'a1' }) }
            }
            $result = Get-LdoDefenderAlert -Severity high -Status new -Top 10
            $result.id | Should -Be 'a1'
            $script:capturedUri | Should -Match '\$top=10'
            $script:capturedUri | Should -Match 'alerts_v2'
        }
    }
}

Describe 'Invoke-LdoDefenderHuntingQuery' {
    It 'posts the query and returns the results' {
        InModuleScope LibreDevOpsHelpers.Defender {
            Mock Invoke-LdoGraphRequest {
                $script:capturedBody = $Body
                [pscustomobject]@{ results = @([pscustomobject]@{ Count = 5 }) }
            }
            $result = Invoke-LdoDefenderHuntingQuery -Query 'DeviceEvents | count'
            $result.Count | Should -Be 5
            $script:capturedBody.query | Should -Be 'DeviceEvents | count'
        }
    }
}

Describe 'Invoke-LdoDefenderPivot: the shared cases' {

    BeforeAll {
        $script:pivotShared = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'pivot.json')

        # A case's window, as the parameters that give it.
        function Get-PivotWindow {
            param($Case)
            $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
            $window = @{}
            foreach ($end in @(@('from', 'Start'), @('to', 'End'))) {
                if ($null -ne $Case[$end[0]]) { $window[$end[1]] = [datetime]::Parse($Case[$end[0]], [cultureinfo]::InvariantCulture, $styles) }
            }
            $window
        }

        # What a reply was read as, in the shape and the words the shared cases hold.
        function ConvertTo-PivotFound {
            param($Found)
            $stamp = { param($moment) if ($null -ne $moment) { $moment.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture) } }
            $shown = [ordered]@{
                sightings = @($Found.Sightings | ForEach-Object {
                        [ordered]@{
                            indicator = $_.Indicator; kind = $_.Kind; table = $_.Table; column = $_.Column; events = $_.Events
                            first_seen = (& $stamp $_.FirstSeen); last_seen = (& $stamp $_.LastSeen)
                        }
                    })
                searched = @($Found.Searched | ForEach-Object { [ordered]@{ table = $_.Table; time = $_.Time; columns = @($_.Columns); lists = @($_.Lists) } })
                missing_tables = @($Found.MissingTables)
                missing_columns = @($Found.MissingColumns)
                not_seen = @($Found.NotSeen)
            }
            ConvertTo-Json -InputObject $shown -Depth 5 -Compress
        }
    }

    It 'reads the indicators ldo reads in <Name>' -ForEach $pivotReading {
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ case = $Case } {
            param($case)
            if ($case.Contains('error')) {
                $refused = $null
                try { Get-LdoDefenderPivotIndicator -Kind $case['kind'] -Value @($case['values']) | Out-Null } catch { $refused = $_.Exception }
                $refused.GetType().Name | Should -BeExactly 'LdoDefenderPivotError'
                $refused.Reason | Should -BeExactly $case['error']
                $refused.Hint | Should -BeExactly "$($case['hint'])"
                return
            }
            $found = @(Get-LdoDefenderPivotIndicator -Kind $case['kind'] -Value @($case['values']) |
                    ForEach-Object { [ordered]@{ given = $_.Given; family = $_.Family; searched = @($_.Searched) } })
            (ConvertTo-Json -InputObject $found -Depth 4 -Compress) | Should -BeExactly (ConvertTo-Json -InputObject @($case['indicators']) -Depth 4 -Compress)
        }
    }

    It 'writes the query ldo writes in <Name>' -ForEach $pivotPlanning {
        $window = Get-PivotWindow -Case $Case
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ case = $Case; window = $window } {
            param($case, $window)
            if ($case.Contains('error')) {
                $refused = $null
                try { Get-LdoDefenderPivotPlan -Kind $case['kind'] -Value @($case['values']) -Table @($case['tables']) @window | Out-Null } catch { $refused = $_.Exception }
                $refused.GetType().Name | Should -BeExactly 'LdoDefenderPivotError'
                $refused.Reason | Should -BeExactly $case['error']
                $refused.Hint | Should -BeExactly "$($case['hint'])"
                return
            }
            $plan = Get-LdoDefenderPivotPlan -Kind $case['kind'] -Value @($case['values']) -Table @($case['tables']) @window
            $plan.Query | Should -BeExactly $case['query']
        }
    }

    It 'reads the reply as ldo reads it in <Name>' -ForEach $pivotReplies {
        $window = Get-PivotWindow -Case $Case
        $found = InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ case = $Case; window = $window } {
            param($case, $window)
            $plan = Get-LdoDefenderPivotPlan -Kind $case['kind'] -Value @($case['values']) -Table @($case['tables']) @window
            Read-LdoDefenderPivotResult -Plan $plan -Row @($case['rows'])
        }
        ConvertTo-PivotFound -Found $found | Should -BeExactly (ConvertTo-Json -InputObject $Case['found'] -Depth 5 -Compress)
    }

    It 'reads the same from the objects Graph''s reply is read into in <Name>' -ForEach $pivotReplies {
        # ConvertFrom-Json, which reads Graph's replies, makes objects of the rows and dates of
        # the times: the shared cases' own rows are dictionaries holding text.
        $rows = @(ConvertTo-Json -InputObject @($Case['rows']) -Depth 3 | ConvertFrom-Json)
        $window = Get-PivotWindow -Case $Case
        $found = InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ case = $Case; window = $window; rows = $rows } {
            param($case, $window, $rows)
            $plan = Get-LdoDefenderPivotPlan -Kind $case['kind'] -Value @($case['values']) -Table @($case['tables']) @window
            Read-LdoDefenderPivotResult -Plan $plan -Row $rows
        }
        ConvertTo-PivotFound -Found $found | Should -BeExactly (ConvertTo-Json -InputObject $Case['found'] -Depth 5 -Compress)
    }

    It 'holds the tables ldo holds, with the columns each family is looked for in' {
        # pivot-tables.json, beside the module, is the tables of the shared cases. When Defender's
        # tables change, ldo-cli writes the shared cases again: copy them here, and their tables
        # into that file.
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ shared = $script:pivotShared } {
            param($shared)
            $pairs = { param($columns) , @(foreach ($column in $columns) { , @($column.Name, $column.Family) }) }
            $held = @(foreach ($table in Get-LdoDefenderPivotTable) {
                    [ordered]@{ table = $table.Table; time = $table.Time; columns = (& $pairs $table.Columns); lists = (& $pairs $table.Lists) }
                })
            $named = { param($columns) , @(foreach ($column in $columns.GetEnumerator()) { , @($column.Key, $column.Value) }) }
            $listed = @(foreach ($table in $shared['tables']) {
                    [ordered]@{ table = $table['table']; time = $table['time']; columns = (& $named $table['columns']); lists = (& $named $table['lists']) }
                })
            $held.Count | Should -Be 66
            (ConvertTo-Json -InputObject $held -Depth 5 -Compress) | Should -BeExactly (ConvertTo-Json -InputObject $listed -Depth 5 -Compress)
        }
    }

    It 'knows the kinds and the limit ldo knows' {
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ shared = $script:pivotShared } {
            param($shared)
            (ConvertTo-Json -InputObject $script:PivotKinds -Compress) | Should -BeExactly (ConvertTo-Json -InputObject $shared['kinds'] -Compress)
            $script:PivotMaxIndicators | Should -Be $shared['limits']['indicators']
            @($script:PivotCalled.Keys | Sort-Object) | Should -Be @($script:PivotKinds.Keys | Sort-Object)
        }
    }

    It 'refuses more indicators than one query looks for' {
        InModuleScope LibreDevOpsHelpers.Defender {
            $addresses = @(foreach ($number in 0..1000) { "10.0.$([Math]::Floor($number / 256)).$($number % 256)" })
            { Get-LdoDefenderPivotIndicator -Kind ip -Value $addresses } |
                Should -Throw '1,001 indicators is more than one query looks for (1,000) (split the list, and run it in parts)'
            @(Get-LdoDefenderPivotIndicator -Kind ip -Value $addresses[0..999]).Count | Should -Be 1000
        }
    }

    It 'orders names as ldo orders them: <First> before <Second>' -ForEach @(
        @{ First = 'SHA1'; Second = 'SHA256' }
        @{ First = 'SenderIPv4'; Second = 'SenderIPv6' }
        @{ First = 'DeviceEvents'; Second = 'DeviceFileEvents' }
        @{ First = 'IPAddress'; Second = 'IPAddresses' }
        @{ First = 'accountupn'; Second = 'AccountUpnX' }
        @{ First = 'Table9'; Second = 'Table10' }
        @{ First = 'Table10'; Second = 'TableA' }
    ) {
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ first = $First; second = $Second } {
            param($first, $second)
            $order = Compare-LdoDefenderPivotName -First (Get-LdoDefenderPivotNameKey -Name $first) -Second (Get-LdoDefenderPivotNameKey -Name $second)
            $order | Should -BeLessThan 0
            Compare-LdoDefenderPivotName -First (Get-LdoDefenderPivotNameKey -Name $second) -Second (Get-LdoDefenderPivotNameKey -Name $first) | Should -BeGreaterThan 0
            Compare-LdoDefenderPivotName -First (Get-LdoDefenderPivotNameKey -Name $first) -Second (Get-LdoDefenderPivotNameKey -Name $first.ToUpperInvariant()) | Should -Be 0
        }
    }

    It 'reads a count and a time however the reply holds them' {
        InModuleScope LibreDevOpsHelpers.Defender {
            ConvertTo-LdoDefenderPivotCount -Value 7 | Should -Be 7
            ConvertTo-LdoDefenderPivotCount -Value 2.9 | Should -Be 2
            ConvertTo-LdoDefenderPivotCount -Value ' 12 ' | Should -Be 12
            ConvertTo-LdoDefenderPivotCount -Value 'many' | Should -Be 0
            ConvertTo-LdoDefenderPivotCount -Value $true | Should -Be 0
            ConvertTo-LdoDefenderPivotCount -Value $null | Should -Be 0

            $nine = [datetime]::new(2026, 12, 10, 9, 0, 0, [System.DateTimeKind]::Utc)
            ConvertTo-LdoDefenderPivotMoment -Value '2026-12-10T09:00:00Z' | Should -Be $nine
            ConvertTo-LdoDefenderPivotMoment -Value '2026-12-10T10:00:00.1234567+01:00' | Should -Be $nine.AddTicks(1234567)
            ConvertTo-LdoDefenderPivotMoment -Value '2026-12-10T09:00:00' | Should -Be $nine
            (ConvertTo-LdoDefenderPivotMoment -Value '2026-12-10T09:00:00Z').Kind | Should -Be 'Utc'
            ConvertTo-LdoDefenderPivotMoment -Value ([datetime]::new(2026, 12, 10, 9, 0, 0)) | Should -Be $nine
            ConvertTo-LdoDefenderPivotMoment -Value ([datetimeoffset]::new(2026, 12, 10, 10, 0, 0, [timespan]::FromHours(1))) | Should -Be $nine
            ConvertTo-LdoDefenderPivotMoment -Value '0001-01-01T00:00:00Z' | Should -BeNullOrEmpty
            ConvertTo-LdoDefenderPivotMoment -Value 'soon' | Should -BeNullOrEmpty
            ConvertTo-LdoDefenderPivotMoment -Value '' | Should -BeNullOrEmpty
            ConvertTo-LdoDefenderPivotMoment -Value $null | Should -BeNullOrEmpty
        }
    }

    It 'will not put a quote or a backslash into a query' {
        InModuleScope LibreDevOpsHelpers.Defender {
            ConvertTo-LdoDefenderPivotList -Value @("o'brien@contoso.example", '::ffff:10.0.0.5') | Should -BeExactly '["o''brien@contoso.example", "::ffff:10.0.0.5"]'
            { ConvertTo-LdoDefenderPivotList -Value @('a"b') } | Should -Throw 'not a value to put in a query: a"b'
            { ConvertTo-LdoDefenderPivotList -Value @('a\b') } | Should -Throw 'not a value to put in a query: a\b'
            { ConvertTo-LdoDefenderPivotList -Value @("a`nb") } | Should -Throw 'not a value to put in a query:*'
        }
    }
}

Describe 'Invoke-LdoDefenderPivot' {

    BeforeAll {
        # Rows as Graph's reply is read: one saying what a table has, then sightings.
        function New-PivotRow {
            param([string]$Table, [string]$Found = '', [string]$Indicator = '', [string]$Column = '', $Events = $null, $First = $null, $Last = $null)
            [pscustomobject]@{ Indicator = $Indicator; Table = $Table; Column = $Column; Events = $Events; FirstSeen = $First; LastSeen = $Last; Found = $Found }
        }
        $script:ten = [datetime]::new(2026, 12, 10, 9, 0, 0, [System.DateTimeKind]::Utc)
        $script:noon = [datetime]::new(2026, 12, 14, 12, 0, 0, [System.DateTimeKind]::Utc)
    }

    It 'gives a sighting for each place an indicator was seen, and says what was searched' {
        $rows = @(
            New-PivotRow -Table 'DeviceNetworkEvents' -Found 'Timestamp,RemoteIP,LocalIP,InitiatingProcessRemoteSessionIP'
            New-PivotRow -Table 'DeviceNetworkEvents' -Indicator '203.0.113.7' -Column 'RemoteIP' -Events 2 -First $script:ten -Last $script:ten.AddDays(2)
            New-PivotRow -Table 'DeviceNetworkEvents' -Indicator '::ffff:203.0.113.7' -Column 'RemoteIP' -Events 3 -First $script:ten.AddDays(-1) -Last $script:ten
        )
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ rows = $rows; ten = $script:ten; noon = $script:noon } {
            param($rows, $ten, $noon)
            Mock Get-Date { $noon }
            Mock Write-LdoLog {}
            Mock Invoke-LdoDefenderHuntingQuery {
                $script:capturedQuery = $Query
                $script:capturedVersion = $ApiVersion
                $rows
            }
            $found = @(Invoke-LdoDefenderPivot -Kind IP -Indicator '203.0.113.7', '192.0.2.9' -Table DeviceNetworkEvents -ApiVersion beta)
            $found.Count | Should -Be 1
            $found[0].PSObject.Properties.Name | Should -Be @('Indicator', 'Kind', 'Table', 'Column', 'Events', 'FirstSeen', 'LastSeen')
            $found[0].Indicator | Should -BeExactly '203.0.113.7'
            $found[0].Kind | Should -BeExactly 'ip'
            $found[0].Table | Should -BeExactly 'DeviceNetworkEvents'
            $found[0].Column | Should -BeExactly 'RemoteIP'
            $found[0].Events | Should -Be 5
            $found[0].FirstSeen | Should -Be $ten.AddDays(-1)
            $found[0].LastSeen | Should -Be $ten.AddDays(2)
            $script:capturedVersion | Should -Be 'beta'
            $script:capturedQuery | Should -BeLike 'let indicators = dynamic(`["203.0.113.7", "::ffff:203.0.113.7", "192.0.2.9", "::ffff:192.0.2.9"`]);*'
            # The last 7 days, with no end, unless told.
            $script:capturedQuery | Should -BeLike '*| where At >= datetime(2026-12-07T12:00:00Z)*'
            $script:capturedQuery | Should -Not -BeLike '*At < *'
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'INFO' -and $Message -ceq '1 of 2 indicator(s) seen: searched 3 column(s) in 1 table(s).' }
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'INFO' -and $Message -ceq 'Not seen: 192.0.2.9' }
            Should -Invoke Write-LdoLog -Times 0 -Exactly -ParameterFilter { $Level -eq 'WARN' }
        }
    }

    It 'takes indicators from the pipeline, and a window' {
        InModuleScope LibreDevOpsHelpers.Defender {
            Mock Invoke-LdoDefenderHuntingQuery {}
            $query = 'alice@contoso.example', 'Bob@contoso.example', 'ALICE@contoso.example' |
                Invoke-LdoDefenderPivot -Kind user -Table IdentityLogonEvents -Start '2026-12-01T00:00:00Z' -End '2026-12-02T00:00:00Z' -ShowQuery
            $query | Should -BeOfType [string]
            $query | Should -BeLike 'let indicators = dynamic(`["alice@contoso.example", "bob@contoso.example"`]);*'
            $query | Should -BeLike '*| where At >= datetime(2026-12-01T00:00:00Z) and At < datetime(2026-12-02T00:00:00Z)*'
            Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 0 -Exactly
        }
    }

    It 'names the tables and the columns the tenant lacks, and warns of the columns' {
        $rows = @(
            New-PivotRow -Table 'DeviceNetworkEvents' -Found 'Timestamp,RemoteIP,LocalIP'
        )
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ rows = $rows; noon = $script:noon } {
            param($rows, $noon)
            Mock Get-Date { $noon }
            Mock Write-LdoLog {}
            Mock Invoke-LdoDefenderHuntingQuery { $rows }
            $found = Invoke-LdoDefenderPivot -Kind ip -Indicator 203.0.113.7 -Table DeviceNetworkEvents, EmailEvents -Detailed
            @($found).Count | Should -Be 1
            $found.Sightings.Count | Should -Be 0
            $found.Searched.Table | Should -Be 'DeviceNetworkEvents'
            $found.Searched.Columns | Should -Be @('RemoteIP', 'LocalIP')
            $found.MissingTables | Should -Be @('EmailEvents')
            $found.MissingColumns | Should -Be @('DeviceNetworkEvents.InitiatingProcessRemoteSessionIP')
            $found.NotSeen | Should -Be @('203.0.113.7')
            $found.Query | Should -BeLike 'let indicators = *'
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'INFO' -and $Message -ceq '0 of 1 indicator(s) seen: searched 2 column(s) in 1 table(s).' }
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'INFO' -and $Message -ceq 'Not in this tenant, so not searched: EmailEvents' }
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter {
                $Level -eq 'WARN' -and $Message -ceq "Not in this tenant's tables, so not searched: DeviceNetworkEvents.InitiatingProcessRemoteSessionIP"
            }
        }
    }

    It 'warns when the window starts before what advanced hunting keeps, and not at 30 days' {
        $rows = @(New-PivotRow -Table 'IdentityLogonEvents' -Found 'Timestamp,AccountUpn')
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ rows = $rows; noon = $script:noon } {
            param($rows, $noon)
            Mock Get-Date { $noon }
            Mock Write-LdoLog {}
            Mock Invoke-LdoDefenderHuntingQuery { $rows }
            # 30 days worked out a moment before the call is a moment more than 30 days by now.
            Invoke-LdoDefenderPivot -Kind user -Indicator alice@contoso.example -Table IdentityLogonEvents -Start $noon.AddDays(-30).AddSeconds(-2) | Should -BeNullOrEmpty
            Should -Invoke Write-LdoLog -Times 0 -Exactly -ParameterFilter { $Level -eq 'WARN' }
            Invoke-LdoDefenderPivot -Kind user -Indicator alice@contoso.example -Table IdentityLogonEvents -Start $noon.AddDays(-31) | Should -BeNullOrEmpty
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'WARN' -and $Message -ceq 'Advanced hunting keeps 30 days of events, so nothing older is here.' }
        }
    }

    It 'lists the first ten of the indicators not seen' {
        $rows = @(New-PivotRow -Table 'IdentityLogonEvents' -Found 'Timestamp,AccountUpn')
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ rows = $rows; noon = $script:noon } {
            param($rows, $noon)
            Mock Get-Date { $noon }
            Mock Write-LdoLog {}
            Mock Invoke-LdoDefenderHuntingQuery { $rows }
            $users = @(foreach ($number in 1..12) { "user$number@contoso.example" })
            Invoke-LdoDefenderPivot -Kind user -Indicator $users -Table IdentityLogonEvents | Should -BeNullOrEmpty
            $expected = 'Not seen: ' + ($users[0..9] -join ', ') + ' and 2 more'
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Message -ceq $expected }
        }
    }

    It 'fails when none of the tables are in the tenant, and never says "not seen"' {
        InModuleScope LibreDevOpsHelpers.Defender {
            Mock Write-LdoLog {}
            Mock Invoke-LdoDefenderHuntingQuery {}
            { Invoke-LdoDefenderPivot -Kind hash -Indicator ('ab' * 32) -Table EmailAttachmentInfo, DeviceFileEvents } |
                Should -Throw 'none of the tables to search are in this tenant: EmailAttachmentInfo, DeviceFileEvents (name a table it has with -Table, or check the Az context is for the right tenant)'
            Should -Invoke Write-LdoLog -Times 0 -Exactly -ParameterFilter { $Message -like 'Not seen*' }
        }
    }

    It 'refuses what is not an indicator before anything is run' {
        InModuleScope LibreDevOpsHelpers.Defender {
            Mock Invoke-LdoDefenderHuntingQuery {}
            { Invoke-LdoDefenderPivot -Kind ip -Indicator '10.0.0.0/8' } | Should -Throw 'not an IP address: 10.0.0.0/8 (*'
            { Invoke-LdoDefenderPivot -Kind user -Indicator 'alice@contoso.example" | take 1' } | Should -Throw 'not a user principal name: *'
            { Invoke-LdoDefenderPivot -Kind ip -Indicator '' } | Should -Throw 'no indicators given'
            { Invoke-LdoDefenderPivot -Kind url -Indicator 'https://contoso.example' } | Should -Throw
            Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 0 -Exactly
        }
    }
}

Describe 'Set-LdoDefenderIncident: the shared cases' {

    BeforeAll {
        $script:incidentShared = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'incident-changes.json')

        # An incident as Graph returns it: the shared cases' base, with what differs.
        function New-IncidentRecord {
            param($Differs)
            $record = [ordered]@{}
            foreach ($key in $script:incidentShared['base'].Keys) { $record[$key] = $script:incidentShared['base'][$key] }
            foreach ($key in $Differs.Keys) { $record[$key] = $Differs[$key] }
            $record
        }

        # What a case or a run expects, without what it was given, as JSON.
        function ConvertTo-IncidentExpected {
            param($Case, [string[]]$Given)
            $expected = [ordered]@{}
            foreach ($key in $Case.Keys) { if ($Given -cnotcontains $key) { $expected[$key] = $Case[$key] } }
            ConvertTo-Json -InputObject $expected -Depth 8 -Compress
        }

        # A plan, or the error that refused it, in the shape and the words the shared cases hold.
        function Get-IncidentPlanned {
            param($Record, $Asked)
            $made = InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ record = $Record; asked = $Asked } {
                param($record, $asked)
                try { Get-LdoDefenderIncidentPlan -Incident $record -Asked $asked }
                catch {
                    if ($_.Exception.GetType().Name -cne 'LdoDefenderIncidentError') { throw }
                    $_.Exception
                }
            }
            $shown = if ($made -is [System.Exception]) {
                [ordered]@{ error = $made.Reason; hint = $(if ($made.Hint.Length -gt 0) { $made.Hint } else { $null }) }
            }
            else {
                [ordered]@{
                    changes = @($made.Changes | ForEach-Object { [ordered]@{ field = $_.Field; from = $_.From; to = $_.To } })
                    body = $made.Body
                    comment = $made.Comment
                    problem = $made.Problem
                }
            }
            ConvertTo-Json -InputObject $shown -Depth 8 -Compress
        }

        # The parameters that ask Set-LdoDefenderIncident what a shared run asks.
        function Get-IncidentParameter {
            param($Run)
            $asked = $Run['asked']
            $parameters = @{ Id = @(foreach ($incident in $Run['incidents']) { $incident['id'] }); Write = [bool]$Run['write'] }
            if ($Run.Contains('limit')) { $parameters['MaxChanges'] = $Run['limit'] }
            if ($asked.Contains('assigned_to')) {
                if ($asked['assigned_to'] -eq '') { $parameters['Unassign'] = $true } else { $parameters['AssignedTo'] = $asked['assigned_to'] }
            }
            foreach ($pair in @(@('status', 'Status'), @('determination', 'Determination'), @('resolving_comment', 'ResolvingComment'),
                    @('comment', 'Comment'), @('add_tags', 'AddTag'), @('remove_tags', 'RemoveTag'))) {
                if ($asked.Contains($pair[0])) { $parameters[$pair[1]] = $asked[$pair[0]] }
            }
            if ($asked.Contains('classification')) {
                $parameters['Classification'] = if ($asked['classification'] -ceq 'unknown') { 'NotSet' } else { $asked['classification'] }
            }
            $parameters
        }
    }

    It 'plans the changes ldo plans in <Name>' -ForEach $incidentCases {
        $record = New-IncidentRecord -Differs $Case['incident']
        Get-IncidentPlanned -Record $record -Asked $Case['asked'] | Should -BeExactly (ConvertTo-IncidentExpected -Case $Case -Given 'name', 'incident', 'asked')
    }

    It 'plans the same from the object Graph''s reply is read into in <Name>' -ForEach $incidentCases {
        $record = ConvertTo-Json -InputObject (New-IncidentRecord -Differs $Case['incident']) -Depth 8 | ConvertFrom-Json
        $record | Should -BeOfType [pscustomobject]
        Get-IncidentPlanned -Record $record -Asked $Case['asked'] | Should -BeExactly (ConvertTo-IncidentExpected -Case $Case -Given 'name', 'incident', 'asked')
    }

    It 'goes as ldo goes in <Name>' -ForEach $incidentRuns {
        $records = @(foreach ($differs in $Run['incidents']) { New-IncidentRecord -Differs $differs })
        $refuse = @(if ($Run.Contains('refuse')) { $Run['refuse'] })
        $went = Invoke-IncidentRun -Record $records -Parameter (Get-IncidentParameter -Run $Run) -Refuse $refuse
        $sent = @(foreach ($request in $went.Sent) { [ordered]@{ method = $request.Method; id = $request.Id; body = $request.Body } })
        $shown = if ($null -ne $went.Refused) {
            [ordered]@{ error = $went.Refused.Reason; hint = $went.Refused.Hint; sent = $sent }
        }
        else {
            [ordered]@{
                results = @($went.Results | ForEach-Object { [ordered]@{ id = $_.Id; result = $_.Result } })
                sent = $sent
                stopped = (@($went.Problems).Count -gt 0)
            }
        }
        (ConvertTo-Json -InputObject $shown -Depth 8 -Compress) |
            Should -BeExactly (ConvertTo-IncidentExpected -Case $Run -Given 'name', 'incidents', 'asked', 'write', 'limit', 'refuse')
    }

    It 'holds the limit, the statuses and the determinations ldo holds' {
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ shared = $script:incidentShared } {
            param($shared)
            $script:IncidentMaxChanges | Should -Be $shared['limit']
            (ConvertTo-Json -InputObject $script:IncidentStatuses -Compress) | Should -BeExactly (ConvertTo-Json -InputObject @($shared['statuses']) -Compress)
            (ConvertTo-Json -InputObject $script:IncidentDeterminations -Compress) | Should -BeExactly (ConvertTo-Json -InputObject $shared['determinations'] -Compress)
        }
    }

    It 'takes every status, classification and determination of the shared cases as a parameter' {
        InModuleScope LibreDevOpsHelpers.Defender -Parameters @{ shared = $script:incidentShared } {
            param($shared)
            $taken = { param($name) @((Get-Command Set-LdoDefenderIncident).Parameters[$name].Attributes.Where({ $_ -is [System.Management.Automation.ValidateSetAttribute] })[0].ValidValues) }
            @(& $taken 'Status' | Sort-Object) | Should -Be @($shared['statuses'] | Sort-Object)
            @(& $taken 'Classification' | Sort-Object) | Should -Be @(@($shared['determinations'].Keys) + 'NotSet' | Sort-Object)
            $determinations = @($shared['determinations'].Values | ForEach-Object { $_ } | Sort-Object -Unique)
            @(& $taken 'Determination' | Sort-Object) | Should -Be $determinations
            # Each is given to Graph in Graph's own letters.
            foreach ($classification in $shared['determinations'].Keys) {
                foreach ($determination in $shared['determinations'][$classification]) {
                    $asked = Get-LdoDefenderIncidentAsk -Bound @{ Classification = $classification.ToUpperInvariant(); Determination = $determination.ToUpperInvariant() }
                    $asked['classification'] | Should -BeExactly $classification
                    $asked['determination'] | Should -BeExactly $determination
                }
            }
            (Get-LdoDefenderIncidentAsk -Bound @{ Classification = 'notset' })['classification'] | Should -BeExactly 'unknown'
            foreach ($status in $shared['statuses']) {
                $classified = if ($status -ceq 'resolved') { @{ Classification = 'FalsePositive'; Determination = 'Other' } } else { @{} }
                (Get-LdoDefenderIncidentAsk -Bound (@{ Status = $status.ToUpperInvariant() } + $classified))['status'] | Should -BeExactly $status
            }
        }
    }
}

Describe 'Set-LdoDefenderIncident' {

    It 'only says what it would change unless given -Write' {
        $record = [ordered]@{ id = '7'; displayName = 'Incident 7'; status = 'active'; assignedTo = $null; customTags = @('old') }
        $went = Invoke-IncidentRun -Record $record -Parameter @{ Id = '7'; AssignedTo = 'ana@example.com'; AddTag = 'vip'; RemoveTag = 'old'; Comment = 'mine' }
        $went.Sent.Count | Should -Be 0
        @($went.Requests | ForEach-Object { $_.Method }) | Should -Be @('GET')
        $went.Results.Count | Should -Be 1
        $went.Results[0].Id | Should -BeExactly '7'
        $went.Results[0].Title | Should -BeExactly 'Incident 7'
        $went.Results[0].Result | Should -BeExactly 'to change'
        @($went.Results[0].Changes | ForEach-Object { $_.Field }) | Should -Be @('assigned_to', 'tags', 'comment')
        $went.Results[0].Changes[0].From | Should -BeNullOrEmpty
        $went.Results[0].Changes[0].To | Should -BeExactly 'ana@example.com'
        $went.Results[0].Changes[1].From | Should -Be @('old')
        $went.Results[0].Changes[1].To | Should -Be @('vip')
        $went.Logged | Should -Contain 'INFO 1 incident(s) to change, 0 as asked already (-Write makes the changes).'
    }

    It 'changes them with -Write, and a second run changes nothing' {
        $record = [ordered]@{ id = '7'; displayName = 'Incident 7'; status = 'active'; assignedTo = $null; customTags = @('old') }
        $parameters = @{ Id = '7'; AssignedTo = 'ana@example.com'; AddTag = 'vip'; RemoveTag = 'old'; Comment = 'mine'; Write = $true }
        $went = Invoke-IncidentRun -Record $record -Parameter $parameters
        $went.Results[0].Result | Should -BeExactly 'changed'
        @($went.Sent | ForEach-Object { "$($_.Method) $($_.Id)" }) | Should -Be @('PATCH 7', 'POST 7')
        $went.Sent[0].Json | Should -BeExactly '{"assignedTo":"ana@example.com","customTags":["vip"]}'
        $went.Sent[1].Json | Should -BeExactly '{"@odata.type":"microsoft.graph.security.alertComment","comment":"mine"}'
        $went.Logged | Should -Contain 'INFO Changed 1 incident(s); 0 as asked already.'
        # The incident is now as the first run left it.
        $again = Invoke-IncidentRun -Record $record -Parameter $parameters
        $again.Results[0].Result | Should -BeExactly 'as asked already'
        $again.Results[0].Changes.Count | Should -Be 0
        $again.Sent.Count | Should -Be 0
        $again.Logged | Should -Contain 'INFO Changed 0 incident(s); 1 as asked already.'
    }

    It 'sends a comment once and every body as UTF-8' {
        $record = [ordered]@{ id = '7'; status = 'active' }
        $went = Invoke-IncidentRun -Record $record -Parameter @{ Id = '7'; Status = 'InProgress'; Comment = 'mine'; MaxRetries = 4; Write = $true }
        $patch, $post = @($went.Requests | Where-Object { $_.Method -cne 'GET' })
        $patch.Uri | Should -BeExactly 'https://graph.microsoft.com/v1.0/security/incidents/7'
        $patch.MaxRetries | Should -Be 4
        $post.Uri | Should -BeExactly 'https://graph.microsoft.com/v1.0/security/incidents/7/comments'
        # Sent twice, a comment is there twice: it is never tried again.
        $post.MaxRetries | Should -Be 1
        $patch.ContentType | Should -BeExactly 'application/json; charset=utf-8'
        $post.ContentType | Should -BeExactly 'application/json; charset=utf-8'
        $went.Requests[0].MaxRetries | Should -Be 4
    }

    It 'sends nobody as null and no tags as an empty list' {
        $record = [ordered]@{ id = '7'; status = 'active'; assignedTo = 'ana@example.com'; customTags = @('old') }
        $went = Invoke-IncidentRun -Record $record -Parameter @{ Id = '7'; Unassign = $true; RemoveTag = 'old'; Write = $true }
        $went.Sent[0].Json | Should -BeExactly '{"assignedTo":null,"customTags":[]}'
    }

    It 'resolves an incident with what it was and why' {
        $record = [ordered]@{ id = '7'; status = 'active'; classification = 'unknown'; determination = 'unknown' }
        $parameters = @{ Id = '7'; Status = 'Resolved'; Classification = 'FalsePositive'; Determination = 'NotMalicious'; ResolvingComment = 'A known scanner'; Write = $true }
        $went = Invoke-IncidentRun -Record $record -Parameter $parameters
        $went.Sent[0].Json | Should -BeExactly '{"status":"resolved","classification":"falsePositive","determination":"notMalicious","resolvingComment":"A known scanner"}'
    }

    It 'takes a classification away with -Classification NotSet' {
        $record = [ordered]@{ id = '7'; status = 'active'; classification = 'falsePositive'; determination = 'other' }
        $went = Invoke-IncidentRun -Record $record -Parameter @{ Id = '7'; Classification = 'NotSet'; Write = $true }
        $went.Sent[0].Json | Should -BeExactly '{"classification":"unknown","determination":"unknown"}'
    }

    It 'asks Graph who -AssignToMe is' {
        $record = [ordered]@{ id = '7'; status = 'active'; assignedTo = $null }
        $went = Invoke-IncidentRun -Record $record -Parameter @{ Id = '7'; AssignToMe = $true; Write = $true } -Me 'sam@example.com'
        $went.Requests[0].Uri | Should -BeExactly 'https://graph.microsoft.com/v1.0/me?$select=userPrincipalName'
        $went.Sent[0].Json | Should -BeExactly '{"assignedTo":"sam@example.com"}'
    }

    It 'refuses -AssignToMe for a sign-in that is an app' {
        $record = [ordered]@{ id = '7'; status = 'active' }
        $went = Invoke-IncidentRun -Record $record -Parameter @{ Id = '7'; AssignToMe = $true; Write = $true } -Me ''
        $went.Refused.Reason | Should -BeExactly 'this sign-in is an app, which is nobody to assign an incident to'
        $went.Refused.Hint | Should -BeExactly 'name the owner with -AssignedTo'
        @($went.Requests | Where-Object { $_.Uri -cmatch '/security/incidents/' }).Count | Should -Be 0
    }

    It 'refuses <Name> before it reads anything' -ForEach @(
        @{ Name = 'two owners'; Parameter = @{ AssignedTo = 'ana@example.com'; Unassign = $true }; Reason = 'give one of -AssignedTo, -AssignToMe or -Unassign' }
        @{ Name = 'an owner and me'; Parameter = @{ AssignedTo = 'ana@example.com'; AssignToMe = $true }; Reason = 'give one of -AssignedTo, -AssignToMe or -Unassign' }
        @{ Name = 'an owner of spaces'; Parameter = @{ AssignedTo = '  ' }; Reason = 'name the owner, or use -Unassign' }
        @{ Name = 'resolving without what it was'; Parameter = @{ Status = 'Resolved' }; Reason = 'resolving an incident records what it was' }
        @{ Name = 'resolving as not set'; Parameter = @{ Status = 'Resolved'; Classification = 'NotSet' }; Reason = 'resolving an incident records what it was' }
        @{ Name = 'a classification alone'; Parameter = @{ Classification = 'TruePositive' }; Reason = 'truePositive needs its determination' }
        @{ Name = 'a determination of another classification'; Parameter = @{ Classification = 'FalsePositive'; Determination = 'Malware' }; Reason = "'malware' is not a determination of falsePositive" }
        @{ Name = 'a determination alone'; Parameter = @{ Determination = 'Malware' }; Reason = 'a determination needs its classification' }
        @{ Name = 'a reason for an incident not being resolved'; Parameter = @{ Status = 'Active'; ResolvingComment = 'done' }; Reason = 'only an incident being resolved takes the reason it was resolved' }
        @{ Name = 'an empty comment'; Parameter = @{ Comment = ' ' }; Reason = 'a comment cannot be empty' }
        @{ Name = 'a tag both added and removed'; Parameter = @{ AddTag = 'vip'; RemoveTag = 'vip' }; Reason = 'a tag cannot be both added and removed: vip' }
        @{ Name = 'nothing to change'; Parameter = @{}; Reason = 'nothing to change' }
        @{ Name = 'an id that is not a number'; Parameter = @{ Id = '7', 'INC-8'; Comment = 'mine' }; Reason = "'INC-8' is not an incident id (they are numbers)" }
        @{ Name = 'an id with a path in it'; Parameter = @{ Id = '7/alerts'; Comment = 'mine' }; Reason = "'7/alerts' is not an incident id (they are numbers)" }
    ) {
        $record = [ordered]@{ id = '7'; status = 'active' }
        $all = @{ Id = '7'; Write = $true }
        foreach ($key in $Parameter.Keys) { $all[$key] = $Parameter[$key] }
        $went = Invoke-IncidentRun -Record $record -Parameter $all
        $went.Refused | Should -Not -BeNullOrEmpty
        $went.Refused.Reason | Should -BeExactly $Reason
        $went.Requests.Count | Should -Be 0
    }

    It 'takes ids from the pipeline, by value and by property, and changes an incident named twice once' {
        $records = @([ordered]@{ id = '7'; status = 'active' }, [ordered]@{ id = '8'; status = 'active' })
        $went = Invoke-IncidentRun -Record $records -Parameter @{ Comment = 'mine'; Write = $true } -Piped @('7', ' 007 ', [pscustomobject]@{ Id = '8' }, '8')
        @($went.Results | ForEach-Object { $_.Id }) | Should -Be @('7', '8')
        @($went.Requests | Where-Object { $_.Method -ceq 'GET' } | ForEach-Object { $_.Uri -creplace '.*/', '' }) | Should -Be @('7', '8')
        @($went.Sent | ForEach-Object { "$($_.Method) $($_.Id)" }) | Should -Be @('POST 7', 'POST 8')
    }

    It 'stops with nothing changed when an incident cannot be found' {
        $record = [ordered]@{ id = '7'; status = 'active' }
        $went = Invoke-IncidentRun -Record $record -Parameter @{ Id = '7', '404'; Status = 'InProgress'; Write = $true }
        $went.Refused.Reason | Should -BeExactly 'no incident 404'
        $went.Sent.Count | Should -Be 0
        $went.Results.Count | Should -Be 0
    }

    It 'returns how far it got when a change fails, writes the error and says what changing needs' {
        $records = @(foreach ($number in '1', '2', '3') { [ordered]@{ id = $number; status = 'active' } })
        $went = Invoke-IncidentRun -Record $records -Parameter @{ Id = '1', '2', '3'; Status = 'InProgress'; Write = $true } -Refuse '2'
        @($went.Results | ForEach-Object { $_.Result }) | Should -Be @('changed', 'failed', 'not attempted')
        @($went.Problems).Count | Should -Be 1
        $went.Problems[0].Exception.Message | Should -BeExactly 'HTTP 403'
        @($went.Logged | Where-Object { $_ -clike 'ERROR *SecurityIncident.ReadWrite.All*Security Operator*' }).Count | Should -Be 1
        $went.Logged | Should -Contain 'INFO Changed 1 incident(s); 0 as asked already.'
    }

    It 'warns of an incident merged into another, and of more to change than one run changes' {
        $records = @([ordered]@{ id = '1'; status = 'redirected'; redirectIncidentId = '9' }, [ordered]@{ id = '2'; status = 'active' }, [ordered]@{ id = '3'; status = 'active' })
        $went = Invoke-IncidentRun -Record $records -Parameter @{ Id = '1', '2', '3'; Status = 'InProgress'; MaxChanges = 1 }
        @($went.Results | ForEach-Object { $_.Result }) | Should -Be @('merged into 9', 'to change', 'to change')
        $went.Logged | Should -Contain 'WARN Incident 1 was merged into 9: left alone.'
        $went.Logged | Should -Contain 'WARN That is more than one run changes (1): -Write would change none without a higher -MaxChanges.'
        $went.Sent.Count | Should -Be 0
    }

    It 'stops at a check that refuses even under -ErrorAction SilentlyContinue' {
        # Outside a try, PowerShell passes over a bare throw under SilentlyContinue and carries on
        # with the next line. Pester runs every test inside a try, so this runs in a runspace of
        # its own, where nothing is above the call.
        $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
        $shell = [powershell]::Create()
        try {
            $null = $shell.AddScript({
                    param($manifest)
                    Import-Module $manifest -Force
                    $global:IncidentCalls = 0
                    $global:IncidentLogged = 0
                    $module = @(Get-Module -All -Name LibreDevOpsHelpers.Defender)[0]
                    & $module {
                        function script:Invoke-LdoGraphRequest { $global:IncidentCalls++; [pscustomobject]@{ id = '7'; status = 'active' } }
                        function script:Write-LdoLog { $global:IncidentLogged++ }
                    }
                    # Nothing is run unless the stand-in is what the module would call.
                    $standIn = & $module { (Get-Command Invoke-LdoGraphRequest).ScriptBlock.ToString() -clike '*IncidentCalls*' }
                    if (-not $standIn) { return [pscustomobject]@{ StandIn = $false } }
                    $returned = @(Set-LdoDefenderIncident -Id 'INC-7' -Comment 'mine' -Write -ErrorAction SilentlyContinue)
                    $over = @(Set-LdoDefenderIncident -Id '7' -AssignedTo 'ana@example.com' -Unassign -Write -ErrorAction SilentlyContinue)
                    $callsWhenRefused = $global:IncidentCalls
                    $loggedWhenRefused = $global:IncidentLogged
                    $fine = @(Set-LdoDefenderIncident -Id '7' -Comment 'mine' -Write -ErrorAction SilentlyContinue)
                    [pscustomobject]@{
                        StandIn = $true; Returned = $returned.Count + $over.Count; Refused = $callsWhenRefused
                        Summed = $loggedWhenRefused; Fine = @($fine | ForEach-Object { $_.Result }); Calls = $global:IncidentCalls
                    }
                }).AddArgument($manifest)
            $found = @($shell.Invoke())[0]
            $found.StandIn | Should -BeTrue
            $found.Returned | Should -Be 0
            $found.Refused | Should -Be 0
            # It stopped there: it did not go on to sum up a run that never was.
            $found.Summed | Should -Be 0
            # The stand-in is in place: a run that is not refused reads, then adds its comment.
            $found.Fine | Should -Be @('changed')
            $found.Calls | Should -Be 2
        }
        finally {
            $shell.Dispose()
        }
    }
}

Describe 'Invoke-LdoDefenderDeviceIsolation' {
    It 'targets the unisolate endpoint and omits IsolationType when releasing' {
        InModuleScope LibreDevOpsHelpers.Defender {
            Mock Invoke-LdoGraphRequest {
                $script:capturedUri = $Uri
                $script:capturedBody = $Body
                [pscustomobject]@{ id = 'action1' }
            }
            Invoke-LdoDefenderDeviceIsolation -DeviceId 'dev1' -Release | Out-Null
            $script:capturedUri | Should -Match '/machines/dev1/unisolate$'
            $script:capturedBody.ContainsKey('IsolationType') | Should -BeFalse
        }
    }
}
