BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # The shared cases (tests/shared/pivot.json, copied from ldo-cli): ldo xdr pivot reads the
    # same indicators, writes the same query and reads a reply the same way.
    $pivot = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'pivot.json')
    $script:pivotReading = @(foreach ($case in $pivot.cases) { if (-not $case.Contains('tables')) { @{ Name = $case.name; Case = $case } } })
    $script:pivotPlanning = @(foreach ($case in $pivot.cases) { if ($case.Contains('tables') -and -not $case.Contains('rows')) { @{ Name = $case.name; Case = $case } } })
    $script:pivotReplies = @(foreach ($case in $pivot.cases) { if ($case.Contains('rows')) { @{ Name = $case.name; Case = $case } } })
}

BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force
}

Describe 'Defender module surface' {
    It 'exports the expected commands' -ForEach @(
        'Get-LdoDefenderSecureScore', 'Get-LdoDefenderRecommendation', 'Get-LdoDefenderPlan',
        'Set-LdoDefenderPlan', 'Get-LdoDefenderAlert', 'Invoke-LdoDefenderHuntingQuery',
        'Invoke-LdoDefenderPivot', 'Invoke-LdoDefenderDeviceIsolation', 'Invoke-LdoDefenderAvScan',
        'Get-LdoDefenderAvStatus', 'Start-LdoDefenderAvScan', 'Update-LdoDefenderAvSignature',
        'Add-LdoDefenderAvExclusion', 'Get-LdoMdatpHealth', 'Start-LdoMdatpScan',
        'Update-LdoMdatpDefinition', 'Add-LdoMdatpExclusion'
    ) {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }

    It 'does not export internal helpers' -ForEach @(
        'Assert-LdoWindowsDefender', 'Invoke-LdoMdatpCommand', 'Get-LdoDefenderPivotPlan', 'Read-LdoDefenderPivotResult'
    ) {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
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
