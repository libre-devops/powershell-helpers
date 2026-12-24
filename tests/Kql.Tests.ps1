BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # The parser tests need the real Kusto.Language assembly (one small nupkg download, cached
    # under ~/.ldo). The YAML tests need yq or powershell-yaml. Offline machines skip those tests
    # instead of failing them.
    $script:kustoReady = $true
    try { Install-LdoKustoLanguage | Out-Null } catch { $script:kustoReady = $false }

    $script:yamlReady = [bool](Get-Command yq -ErrorAction SilentlyContinue) -or
    [bool](Get-Module -ListAvailable powershell-yaml)

    # The shared cases (tests/shared, copied from ldo-cli): ldo xdr detections check finds the
    # same problems in a continuous rule, at the same places, in the same words.
    $continuous = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'detection-continuous.json')
    $script:continuousQueries = @(foreach ($case in $continuous.cases) { @{ Name = $case.name; Case = $case } })
    $script:continuousRules = @(foreach ($case in $continuous.rules) { @{ Name = $case.name; Case = $case } })

    # The same for the action types a query compares, and for exclusions: the deployed query of
    # each rule is the one ldo, and the Terraform module, write.
    $actionTypes = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'detection-action-types.json')
    $script:actionTypeCases = @(foreach ($case in $actionTypes.cases) { @{ Name = $case.name; Case = $case } })
    $exclusions = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'detection-exclusions.json')
    $script:exclusionCases = @(foreach ($case in $exclusions.cases) { @{ Name = $case.name; Case = $case } })
}

BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force
}

Describe 'Kql module surface' {
    It 'exports the expected commands' -ForEach @(
        'Install-LdoKustoLanguage', 'Test-LdoKqlSyntax', 'Test-LdoDefenderHuntingQuery',
        'ConvertFrom-LdoYaml', 'Test-LdoDetectionRuleFile', 'Invoke-LdoDetectionGate', 'Test-LdoDetectionRule'
    ) {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }
}

Describe 'Test-LdoKqlSyntax' -Skip:(-not $kustoReady) {

    It 'passes a valid query' {
        Test-LdoKqlSyntax -Query 'DeviceProcessEvents | where FileName == "x.exe" | project Timestamp, ReportId' |
            Should -BeTrue
    }

    It 'fails a query with a syntax error' {
        Test-LdoKqlSyntax -Query 'DeviceProcessEvents | where | project Timestamp' |
            Should -BeFalse
    }

    It 'emits labelled error diagnostics with -PassThru' {
        $diags = Test-LdoKqlSyntax -Query 'EmailEvents | summarize by' -SourceLabel 'rules/broken.yaml' -PassThru
        @($diags | Where-Object Severity -eq 'Error').Count | Should -BeGreaterThan 0
        @($diags)[0].Source | Should -Be 'rules/broken.yaml'
    }

    It 'parses queries from files and labels them with the path' {
        $file = Join-Path $TestDrive 'good.kql'
        Set-Content -Path $file -Value 'IdentityLogonEvents | project Timestamp, ReportId, AccountUpn'
        Test-LdoKqlSyntax -Path $file | Should -BeTrue
    }

    It 'places each diagnostic at its line and column in the query' {
        $first = @(Test-LdoKqlSyntax -Query "DeviceProcessEvents`n| wher FileName == 'x'" -PassThru)[0]
        $first.Code | Should -Be 'KS176'
        $first.Position | Should -Be 22
        $first.Line | Should -Be 2
        $first.Column | Should -Be 3
    }

    It 'places a diagnostic in a rule''s literal block at its line and column in the file' {
        $file = Join-Path $TestDrive 'block.yaml'
        Set-Content -Path $file -Value @'
display_name: Fixture rule
frequency: PT1H
query: |
  EmailEvents
  | wher RecipientEmailAddress has "x"
alert:
  severity: low
'@
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $file } {
            param($file)
            Mock Write-LdoLog {}
            $first = @(Test-LdoKqlSyntax -Path $file -PassThru)[0]
            $first.Source | Should -Be $file
            $first.Line | Should -Be 5
            $first.Column | Should -Be 5
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'ERROR' -and $Message -ceq "KQL syntax: ${file}:5:5: Query operator expected. (KS176)" }
        }
    }

    It 'maps a literal block whose query starts with a blank line' {
        $file = Join-Path $TestDrive 'blank-first.yaml'
        Set-Content -Path $file -Value "display_name: x`nquery: |-`n`n  EmailEvents`n  | wher x"
        $first = @(Test-LdoKqlSyntax -Path $file -PassThru)[0]
        $first.Line | Should -Be 5
        $first.Column | Should -Be 5
    }

    It 'places a diagnostic in a rule''s query written another way at its start, with the place in the query' {
        $file = Join-Path $TestDrive 'folded.yaml'
        Set-Content -Path $file -Value "display_name: folded`nquery: >`n  EmailEvents`n  | wher x"
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $file } {
            param($file)
            Mock Write-LdoLog {}
            $first = @(Test-LdoKqlSyntax -Path $file -PassThru)[0]
            $first.Line | Should -Be 2
            $first.Column | Should -Be 8
            Should -Invoke Write-LdoLog -ParameterFilter { $Message -ceq "KQL syntax: ${file}:2:8: Query operator expected. (KS176 at line 1, position 15 of the query)" }
        }
    }

    It 'says only the place in the query when it cannot find the query in the rule' {
        $file = Join-Path $TestDrive 'flow.yaml'
        Set-Content -Path $file -Value '{display_name: flow, query: "EmailEvents | where |"}'
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $file } {
            param($file)
            Mock Write-LdoLog {}
            $first = @(Test-LdoKqlSyntax -Path $file -PassThru)[0]
            $first.Line | Should -BeNullOrEmpty
            Should -Invoke Write-LdoLog -ParameterFilter { $Message -ceq "KQL syntax: ${file}: Missing expression (KS006 at line 1, position 20 of the query)" }
        }
    }

    It 'refuses a rule with no query, or a query that is not text, naming the file' {
        $file = Join-Path $TestDrive 'no-query.yaml'
        Set-Content -Path $file -Value 'display_name: x'
        { Test-LdoKqlSyntax -Path $file } | Should -Throw "*no-query.yaml: nothing at query*"
        Set-Content -Path $file -Value "query:`n  table: EmailEvents"
        { Test-LdoKqlSyntax -Path $file } | Should -Throw '*no-query.yaml: the query is not text.'
    }

    It 'refuses a rule that is not YAML, naming the file once' {
        $file = Join-Path $TestDrive 'not-yaml.yaml'
        Set-Content -Path $file -Value 'query: [unclosed'
        $thrown = { Test-LdoKqlSyntax -Path $file } | Should -Throw -PassThru
        $thrown.Exception.Message | Should -BeLike "Test-LdoKqlSyntax: ${file}: not YAML*"
    }
}

Describe 'Get-LdoKqlQuerySource' {

    It 'finds the block of the last query key, as a reader keeps the last' {
        InModuleScope LibreDevOpsHelpers.Kql {
            $source = Get-LdoKqlQuerySource -Text "query: a`nquery: |`n  b`n" -Query "b`n"
            $source.Line | Should -Be 2
            $source.Column | Should -Be 8
            $source.Block -join ',' | Should -Be '2,2'
        }
    }

    It 'finds no block where the text does not hold the query as read' -ForEach @(
        @{ Text = "query: |`n  DeviceFileEvents`n"; Query = "DeviceEvents`n" }
        @{ Text = 'query: |'; Query = "DeviceEvents`n" }
        @{ Text = "query: |`n"; Query = "`n" }
    ) {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ text = $Text; query = $Query } {
            param($text, $query)
            (Get-LdoKqlQuerySource -Text $text -Query $query).Block | Should -BeNullOrEmpty
        }
    }

    It 'places a value on another line at its key' {
        InModuleScope LibreDevOpsHelpers.Kql {
            $source = Get-LdoKqlQuerySource -Text "display_name: x`nquery:`n  'EmailEvents'" -Query 'EmailEvents'
            $source.Line | Should -Be 2
            $source.Column | Should -Be 1
            $source.Block | Should -BeNullOrEmpty
        }
    }
}

Describe 'Test-LdoDefenderHuntingQuery' {

    It 'returns true and sends the query verbatim when the hunting call succeeds' {
        InModuleScope LibreDevOpsHelpers.Kql {
            Mock Invoke-LdoDefenderHuntingQuery { @() }
            Test-LdoDefenderHuntingQuery -Query 'EmailEvents | take 5' | Should -BeTrue
            Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 1 -Exactly -ParameterFilter {
                $Query -eq 'EmailEvents | take 5' -and $Timespan -eq 'PT1H'
            }
        }
    }

    It 'appends take 1 only when -AppendTake is set' {
        InModuleScope LibreDevOpsHelpers.Kql {
            Mock Invoke-LdoDefenderHuntingQuery { @() }
            Test-LdoDefenderHuntingQuery -Query 'EmailEvents' -AppendTake | Should -BeTrue
            Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 1 -Exactly -ParameterFilter {
                $Query.EndsWith('| take 1')
            }
        }
    }

    It 'returns false when the hunting call throws' {
        InModuleScope LibreDevOpsHelpers.Kql {
            Mock Invoke-LdoDefenderHuntingQuery { throw 'BadRequest: query is invalid' }
            Test-LdoDefenderHuntingQuery -Query 'NoSuchTable | take 1' | Should -BeFalse
        }
    }
}

Describe 'ConvertFrom-LdoYaml' -Skip:(-not $yamlReady) {

    It 'parses YAML content' {
        $obj = ConvertFrom-LdoYaml -Content "display_name: test`nfrequency: PT1H"
        "$($obj.display_name)" | Should -Be 'test'
        "$($obj.frequency)" | Should -Be 'PT1H'
    }

    It 'parses a YAML file' {
        $file = Join-Path $TestDrive 'rule.yaml'
        Set-Content -Path $file -Value "query: EmailEvents`nalert:`n  severity: low"
        $obj = ConvertFrom-LdoYaml -Path $file
        "$($obj.query)" | Should -Be 'EmailEvents'
    }

    It 'throws on a missing file' {
        { ConvertFrom-LdoYaml -Path (Join-Path $TestDrive 'nope.yaml') } | Should -Throw '*not found*'
    }
}

Describe 'ConvertTo-LdoCanonicalDetectionRule' {

    It 'normalises sloppy analyst values to the canonical spellings' {
        $rule = '{"status":"Enabled","frequency":"pt1h","alert":{"severity":"Medium","mitre":[{"tactic":"credential access","techniques":["t1110"]},{"tactic":"DefenceEvasion","techniques":[{"technique":"t1562","sub_techniques":["t1562.008"]}]}]}}' |
            ConvertFrom-Json
        $out = ConvertTo-LdoCanonicalDetectionRule -Rule $rule
        $out.status | Should -Be 'enabled'
        $out.frequency | Should -Be 'PT1H'
        $out.alert.severity | Should -Be 'medium'
        $out.alert.mitre[0].tactic | Should -Be 'CredentialAccess'
        $out.alert.mitre[0].techniques[0] | Should -Be 'T1110'
        $out.alert.mitre[1].tactic | Should -Be 'DefenseEvasion'
        $out.alert.mitre[1].techniques[0].technique | Should -Be 'T1562'
        $out.alert.mitre[1].techniques[0].sub_techniques[0] | Should -Be 'T1562.008'
    }

    It 'normalises the look-back and how events and alerts are grouped' {
        $rule = '{"lookback":"p7d","alert":{"event_grouping_kind":"single alert"},"incident":{"alert_grouping":{"lookback_duration":"pt5h","matching_method":"Selected","group_by_entities":["Hosts"],"group_by_alert_fields":["display name","SEVERITY"],"group_by_custom_fields":["CommandLine"]}}}' |
            ConvertFrom-Json
        $out = ConvertTo-LdoCanonicalDetectionRule -Rule $rule
        $out.lookback | Should -BeExactly 'P7D'
        $out.alert.event_grouping_kind | Should -BeExactly 'singleAlert'
        $grouping = $out.incident.alert_grouping
        $grouping.lookback_duration | Should -BeExactly 'PT5H'
        $grouping.matching_method | Should -BeExactly 'selected'
        @($grouping.group_by_entities) | Should -BeExactly @('hosts')
        @($grouping.group_by_alert_fields) | Should -BeExactly @('displayName', 'severity')
        @($grouping.group_by_custom_fields) | Should -BeExactly @('CommandLine')
        $unknown = '{"alert":{"event_grouping_kind":"perEvent"},"incident":{"alert_grouping":{"matching_method":"some"}}}' | ConvertFrom-Json
        $out = ConvertTo-LdoCanonicalDetectionRule -Rule $unknown
        $out.alert.event_grouping_kind | Should -BeExactly 'perEvent'
        $out.incident.alert_grouping.matching_method | Should -BeExactly 'some'
    }

    It 'leaves unknown values untouched for the schema to reject' {
        $rule = '{"status":"Enabled","alert":{"mitre":[{"tactic":"NotATactic"}]}}' | ConvertFrom-Json
        (ConvertTo-LdoCanonicalDetectionRule -Rule $rule).alert.mitre[0].tactic | Should -Be 'NotATactic'
    }
}

Describe 'Test-LdoDetectionRuleFile' -Skip:(-not ($yamlReady -and $kustoReady)) {

    BeforeEach {
        $script:good = Join-Path $TestDrive 'good-rule.yaml'
        Set-Content -Path $script:good -Value @'
display_name: Fixture rule
frequency: PT1H
query: |
  EmailEvents
  | project Timestamp, ReportId, RecipientEmailAddress
alert:
  severity: low
'@
    }

    It 'passes a well formed rule offline' {
        Test-LdoDetectionRuleFile -Path $script:good | Should -BeTrue
    }

    It 'fails a rule with no query attribute' {
        $file = Join-Path $TestDrive 'no-query.yaml'
        Set-Content -Path $file -Value "display_name: nope`nfrequency: PT1H"
        Test-LdoDetectionRuleFile -Path $file | Should -BeFalse
    }

    It 'fails a rule whose query has a syntax error' {
        $file = Join-Path $TestDrive 'bad-kql.yaml'
        Set-Content -Path $file -Value "display_name: bad`nquery: 'EmailEvents | where |'"
        Test-LdoDetectionRuleFile -Path $file | Should -BeFalse
    }

    It 'logs a query error at its line and column in the rule' {
        $file = Join-Path $TestDrive 'bad-block.yaml'
        Set-Content -Path $file -Value "display_name: bad`nquery: |`n  EmailEvents`n  | wher x"
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $file } {
            param($file)
            Mock Write-LdoLog {}
            Test-LdoDetectionRuleFile -Path $file | Should -BeFalse
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'ERROR' -and $Message -ceq "KQL syntax: ${file}:4:5: Query operator expected. (KS176)" }
        }
    }

    It 'fails a rule whose query cannot be read for parsing, without throwing' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ good = $script:good } {
            param($good)
            Mock Test-LdoKqlSyntax { throw 'Test-LdoKqlSyntax: a tab in the indentation' }
            Mock Write-LdoLog {}
            Test-LdoDetectionRuleFile -Path $good | Should -BeFalse
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'ERROR' -and $Message -like '*the query could not be read: Test-LdoKqlSyntax: a tab*' }
        }
    }

    It 'runs the remote validation only with -Remote' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ good = $script:good } {
            param($good)
            Mock Test-LdoDefenderHuntingQuery { $true }
            Test-LdoDetectionRuleFile -Path $good | Should -BeTrue
            Should -Invoke Test-LdoDefenderHuntingQuery -Times 0 -Exactly
            Test-LdoDetectionRuleFile -Path $good -Remote | Should -BeTrue
            Should -Invoke Test-LdoDefenderHuntingQuery -Times 1 -Exactly
        }
    }

    It 'throws when the schema file is missing' {
        { Test-LdoDetectionRuleFile -Path $script:good -SchemaPath (Join-Path $TestDrive 'nope.json') } |
            Should -Throw '*schema file not found*'
    }

    It 'fails a continuous rule outside the limits, logging each problem at its place' {
        $file = Join-Path $TestDrive 'continuous.yaml'
        Set-Content -Path $file -Value "display_name: c`nfrequency: PT0S`nquery: |`n  EmailEvents`n  | take 1"
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $file } {
            param($file)
            Mock Write-LdoLog {}
            Test-LdoDetectionRuleFile -Path $file | Should -BeFalse
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'ERROR' -and $Message -like "Detection rule: ${file}:5:5: take is not one of the operators*" }
        }
    }

    It 'passes a continuous rule within the limits' {
        (Get-Content -Raw $script:good) -replace 'PT1H', 'PT0S' | Set-Content -Path $script:good
        Test-LdoDetectionRuleFile -Path $script:good | Should -BeTrue
    }
}

Describe 'Continuous rules: the shared cases' -Skip:(-not $kustoReady) {

    It 'finds what ldo finds in <Name>' -ForEach $continuousQueries {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ case = $Case } {
            param($case)
            $found = @(Get-LdoKqlContinuousProblem -Query $case.query | ForEach-Object { , @($_.Line, $_.Column, $_.Severity, $_.Rule, $_.Message) })
            ($found | ConvertTo-Json -Depth 3 -Compress) | Should -BeExactly (@($case.notes) | ConvertTo-Json -Depth 3 -Compress)
        }
    }

    It 'checks the rule file <Name> as ldo does' -ForEach $continuousRules {
        $file = Join-Path $TestDrive 'rule.yaml'
        [System.IO.File]::WriteAllText($file, $Case.rule)
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ case = $Case; file = $file } {
            param($case, $file)
            $check = Get-LdoDetectionRuleCheck -Path $file
            $check.Continuous | Should -Be $case.continuous
            $found = @($check.Notes | ForEach-Object { , @($_.Line, $_.Column, $_.Severity, $_.Rule, $_.Message) })
            ($found | ConvertTo-Json -Depth 3 -Compress) | Should -BeExactly (@($case.notes) | ConvertTo-Json -Depth 3 -Compress)
        }
    }

    It 'holds the lists ldo holds' {
        $limits = (ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'detection-continuous.json')).limits
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ limits = $limits } {
            param($limits)
            @($script:ContinuousTables | Sort-Object -CaseSensitive) | Should -BeExactly @($limits.tables)
            @($script:ContinuousOperators) | Should -BeExactly @($limits.operators)
            @($script:ContinuousFunctions | Sort-Object -CaseSensitive) | Should -BeExactly @($limits.functions)
            @($script:ContinuousInstead.Keys) | Should -BeExactly @($limits.instead.Keys)
            @($script:ContinuousInstead.Values) | Should -BeExactly @($limits.instead.Values)
            @($script:ContinuousEmailColumns) | Should -BeExactly @($limits.email_columns)
        }
    }
}

Describe 'Test-LdoDetectionRule' -Skip:(-not $kustoReady) {

    BeforeEach {
        $script:rules = Join-Path $TestDrive ("rules-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path (Join-Path $script:rules 'identity') | Out-Null
        Set-Content -Path (Join-Path $script:rules 'identity' 'hourly.yaml') -Value "frequency: PT1H`nquery: |`n  IdentityInfo`n  | summarize count()"
        Set-Content -Path (Join-Path $script:rules 'identity' 'within.yaml') -Value "frequency: PT0S`nquery: |`n  IdentityLogonEvents`n  | where ActionType == 'LogonFailed'"
    }

    It 'returns nothing for rules within the limits, and leaves a rule on a schedule alone' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ rules = $script:rules } {
            param($rules)
            Mock Write-LdoLog {}
            Test-LdoDetectionRule -Path $rules | Should -BeNullOrEmpty
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'SUCCESS' -and $Message -eq 'Detection rules: 2 rule file(s), 1 continuous: 0 error(s).' }
        }
    }

    It 'returns and logs each problem with its file, line and column' {
        $file = Join-Path $script:rules 'identity' 'within.yaml'
        Set-Content -Path $file -Value "frequency: PT0S`nquery: |`n  IdentityLogonEvents // logons`n  | where AccountUpn has_any ('a', 'b')"
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ rules = $script:rules; file = $file } {
            param($rules, $file)
            Mock Write-LdoLog {}
            $found = @(Test-LdoDetectionRule -Path $rules)
            $found | Should -HaveCount 2
            $found[0].File | Should -Be $file
            "$($found[0].Line):$($found[0].Column) $($found[0].Rule)" | Should -Be '3:23 continuous-comment'
            "$($found[1].Line):$($found[1].Column) $($found[1].Rule)" | Should -Be '4:22 continuous-operator'
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'ERROR' -and $Message -like "Detection rule: ${file}:4:22: has_any is not one of the operators*" }
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'ERROR' -and $Message -eq 'Detection rules: 2 rule file(s), 1 continuous: 2 error(s).' }
        }
    }

    It 'takes rule files as well as folders' {
        $file = Join-Path $script:rules 'identity' 'hourly.yaml'
        Set-Content -Path $file -Value "frequency: PT0S`nquery: |`n  IdentityInfo"
        (Test-LdoDetectionRule -Path $file 6> $null).Rule | Should -Be 'continuous-table'
    }

    It 'refuses a path that does not exist, and a folder with no rules' {
        { Test-LdoDetectionRule -Path (Join-Path $TestDrive 'nowhere') } | Should -Throw '*does not exist*'
        $empty = New-Item -ItemType Directory -Path (Join-Path $TestDrive ("empty-" + [guid]::NewGuid()))
        { Test-LdoDetectionRule -Path $empty.FullName } | Should -Throw '*there are no rule files to check*'
    }
}

Describe 'Invoke-LdoDetectionGate' -Skip:(-not ($yamlReady -and $kustoReady)) {

    BeforeEach {
        Clear-LdoFinding
        $script:dir = Join-Path $TestDrive ("gate-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path (Join-Path $script:dir 'identity') | Out-Null
        Set-Content -Path (Join-Path $script:dir 'identity' 'good.yaml') -Value @'
display_name: Good rule
query: |
  IdentityLogonEvents
  | project Timestamp, ReportId, AccountUpn
alert:
  severity: low
'@
    }

    It 'passes a directory of clean rules' {
        { Invoke-LdoDetectionGate -Path $script:dir } | Should -Not -Throw
    }

    It 'throws naming the failure count when a rule is broken' {
        Set-Content -Path (Join-Path $script:dir 'identity' 'bad.yaml') -Value "display_name: bad`nquery: 'x | where |'"
        { Invoke-LdoDetectionGate -Path $script:dir } | Should -Throw '*1 of 2*'
    }

    It 'continues on failure with -SoftFail' {
        Set-Content -Path (Join-Path $script:dir 'identity' 'bad.yaml') -Value "display_name: bad`nquery: 'x | where |'"
        { Invoke-LdoDetectionGate -Path $script:dir -SoftFail } | Should -Not -Throw
    }

    It 'warns and returns when the directory has no YAML files' {
        $empty = Join-Path $TestDrive ("empty-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $empty | Out-Null
        { Invoke-LdoDetectionGate -Path $empty } | Should -Not -Throw
    }
}

Describe 'Get-LdoCustomDetectionRule' {

    It 'follows nextLink paging and filters by display name' {
        InModuleScope LibreDevOpsHelpers.Kql {
            $script:page = 0
            Mock Invoke-LdoGraphRequest {
                $script:page++
                if ($script:page -eq 1) {
                    ('{"value":[{"id":"1","displayName":"A"}],"@odata.nextLink":"https://graph.microsoft.com/beta/next"}' | ConvertFrom-Json)
                }
                else {
                    ('{"value":[{"id":"2","displayName":"B"}]}' | ConvertFrom-Json)
                }
            }
            $all = Get-LdoCustomDetectionRule
            @($all).Count | Should -Be 2
            Should -Invoke Invoke-LdoGraphRequest -Times 2 -Exactly

            $script:page = 0
            @(Get-LdoCustomDetectionRule -DisplayName 'B').id | Should -Be '2'
        }
    }
}

Describe 'Export-LdoCustomDetectionRule' -Skip:(-not $yamlReady) {

    BeforeEach {
        $script:fixture = @'
{"value":[
  {"id":"111","displayName":"New Shape Rule","description":"d","status":"enabled",
   "schedule":{"frequency":"PT1H"},
   "queryCondition":{"queryText":"EmailEvents\n| project Timestamp, ReportId, RecipientEmailAddress"},
   "detectionAction":{
     "alertTemplate":{"title":"t","severity":"medium",
       "tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1110","subTechniques":["T1110.003"]}]}],
       "customDetails":{"Count":"FailedCount"},
       "entityMappings":{"accounts":[{"upnColumn":"AccountUpn","aadUserIdColumn":"AccountObjectId"}]}},
     "automatedActions":{"isolateDevices":[{"deviceIdColumn":"DeviceId","isolationType":"full"}]}}},
  {"id":"222","displayName":"Legacy Rule!","isEnabled":false,
   "schedule":{"period":"12H"},
   "queryCondition":{"queryText":"DeviceEvents | project Timestamp, ReportId, DeviceId"},
   "detectionAction":{
     "alertTemplate":{"severity":"low","category":"Malware","mitreTechniques":["T1059"],
       "impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"}]},
     "organizationalScope":{"scopeType":"deviceGroup","scopeNames":["Workstations"]}}}
]}
'@
    }

    It 'exports rules into the analyst layout with ids, snake case and TODO notes' {
        $out = Join-Path $TestDrive ("exp-" + [guid]::NewGuid())
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ out = $out; fixture = $script:fixture } {
            param($out, $fixture)
            Mock Invoke-LdoGraphRequest { $fixture | ConvertFrom-Json }
            $files = Export-LdoCustomDetectionRule -OutDir $out
            @($files).Count | Should -Be 2
        }

        $newShape = Join-Path $out 'credential-access' 'new-shape-rule.yaml'
        $legacy = Join-Path $out 'uncategorised' 'legacy-rule.yaml'
        Test-Path $newShape | Should -BeTrue
        Test-Path $legacy | Should -BeTrue

        $parsed = ConvertFrom-LdoYaml -Path $newShape
        "$($parsed.id)" | Should -Be '111'
        "$($parsed.frequency)" | Should -Be 'PT1H'
        "$($parsed.alert.mitre[0].techniques[0].sub_techniques[0])" | Should -Be 'T1110.003'
        "$($parsed.alert.entity_mappings.accounts[0].aad_user_id_column)" | Should -Be 'AccountObjectId'
        "$($parsed.automated_actions.isolate_devices[0].isolation_type)" | Should -Be 'full'
        (Get-Content -Raw $newShape) | Should -Match 'allow_automated_actions = true'

        $legacyParsed = ConvertFrom-LdoYaml -Path $legacy
        "$($legacyParsed.status)" | Should -Be 'disabled'
        "$($legacyParsed.frequency)" | Should -Be 'PT12H'
        @($legacyParsed.device_groups)[0] | Should -Be 'Workstations'
        $legacyRaw = Get-Content -Raw $legacy
        $legacyRaw | Should -Match "TODO\(export\): legacy category 'Malware'"
        $legacyRaw | Should -Match 'TODO\(export\): legacy impactedAssets'
    }

    It 'exports the same spec as JSON when asked' {
        $out = Join-Path $TestDrive ("expj-" + [guid]::NewGuid())
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ out = $out; fixture = $script:fixture } {
            param($out, $fixture)
            Mock Invoke-LdoGraphRequest { $fixture | ConvertFrom-Json }
            Export-LdoCustomDetectionRule -OutDir $out -Format Json | Out-Null
        }
        $json = Get-Content -Raw (Join-Path $out 'credential-access' 'new-shape-rule.json') | ConvertFrom-Json
        "$($json.id)" | Should -Be '111'
        "$($json.alert.entity_mappings.accounts[0].upn_column)" | Should -Be 'AccountUpn'
    }
}

Describe 'Export-LdoCustomDetectionRule, look-back and grouping' -Skip:(-not $yamlReady) {

    BeforeEach {
        # As Graph beta returns a rule: every setting is there, the ones nobody chose as well.
        $script:grouped = @'
{"id":"impossible-parent-process","displayName":"Impossible parent process","description":"","status":"enabled",
 "queryCondition":{"queryText":"DeviceProcessEvents\n| project Timestamp, ReportId, DeviceId, AccountSid, ProcessCommandLine"},
 "schedule":{"period":"1H","frequency":"PT1H","lookback":"P7D"},
 "detectionAction":{
   "responseActions":[],"automatedActions":{"isolateDevices":[],"runAntivirusScans":[]},
   "organizationalScope":{"scopeType":null,"scopeNames":[],"deviceGroups":[],"logAnalyticsWorkspaceIds":["11111111-2222-3333-4444-555555555555"]},
   "incidentConfiguration":{"isExcludedFromIncidentCorrelation":true,"alertGroupingConfiguration":{"isEnabled":true,"lookbackDuration":"PT12H","matchingMethod":"selected","groupByEntities":"user,machine","groupByAlertFields":"displayName,severity","groupByCustomFields":["CommandLine"]}},
   "alertTemplate":{"title":"Impossible parent process","description":"d","severity":"high","recommendedActions":"","eventGroupingKind":"singleAlert",
     "tactics":[{"tactic":"Execution","techniques":[]}],"customDetails":{"CommandLine":"ProcessCommandLine"},
     "entityMappings":{"accounts":[{"sidColumn":"AccountSid","upnColumn":""}],"hosts":[{"deviceIdColumn":"DeviceId"}],"registryKeys":[]}}}}
'@
        # Exports one rule and reads the file back.
        $script:roundTrip = {
            param([string]$Json)
            $out = Join-Path $TestDrive ("expg-" + [guid]::NewGuid())
            InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ out = $out; json = $Json } {
                param($out, $json)
                Mock Invoke-LdoGraphRequest { ('{"value":[' + $json + ']}') | ConvertFrom-Json }
                Export-LdoCustomDetectionRule -OutDir $out | Out-Null
            }
            Get-ChildItem -Path $out -Recurse -Filter '*.yaml' | Select-Object -First 1
        }
    }

    It 'writes them in the words of the module, and the file makes the same rule again' {
        $file = & $script:roundTrip $script:grouped
        $spec = ConvertFrom-LdoYaml -Path $file.FullName
        "$($spec.lookback)" | Should -BeExactly 'P7D'
        "$($spec.alert.event_grouping_kind)" | Should -BeExactly 'singleAlert'
        @($spec.log_analytics_workspace_ids) | Should -Be @('11111111-2222-3333-4444-555555555555')
        $spec.incident.is_excluded_from_incident_correlation | Should -BeTrue
        $grouping = $spec.incident.alert_grouping
        "$($grouping.lookback_duration) $($grouping.matching_method)" | Should -BeExactly 'PT12H selected'
        @($grouping.group_by_entities) | Should -BeExactly @('accounts', 'hosts')
        @($grouping.group_by_alert_fields) | Should -BeExactly @('displayName', 'severity')
        @($grouping.group_by_custom_fields) | Should -BeExactly @('CommandLine')

        $body = ConvertTo-LdoDetectionRuleBody -Path $file.FullName | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $rule = $script:grouped | ConvertFrom-Json
        $body.schedule.lookback | Should -BeExactly 'P7D'
        $body.detectionAction.alertTemplate.eventGroupingKind | Should -BeExactly 'singleAlert'
        @($body.detectionAction.organizationalScope.logAnalyticsWorkspaceIds) | Should -Be @('11111111-2222-3333-4444-555555555555')
        ($body.detectionAction.incidentConfiguration | ConvertTo-Json -Depth 5) |
            Should -BeExactly ($rule.detectionAction.incidentConfiguration | ConvertTo-Json -Depth 5)
    }

    It 'leaves out what Defender does by itself, for a rule every <Frequency>' -ForEach @(
        @{ Frequency = 'PT1H'; Lookback = 'PT4H' }
        @{ Frequency = 'PT3H'; Lookback = 'PT12H' }
        @{ Frequency = 'PT12H'; Lookback = 'P2D' }
        @{ Frequency = 'PT24H'; Lookback = 'P30D' }
        @{ Frequency = 'P1D'; Lookback = 'P30D' }
        @{ Frequency = 'PT0S'; Lookback = 'PT1H' }
    ) {
        $rule = $script:grouped | ConvertFrom-Json
        $rule.schedule.frequency = $Frequency
        $rule.schedule.lookback = $Lookback
        $rule.detectionAction.alertTemplate.eventGroupingKind = 'alertPerEvent'
        $rule.detectionAction.organizationalScope.logAnalyticsWorkspaceIds = @()
        $rule.detectionAction.incidentConfiguration.isExcludedFromIncidentCorrelation = $false
        $rule.detectionAction.incidentConfiguration.alertGroupingConfiguration.isEnabled = $false
        $file = & $script:roundTrip ($rule | ConvertTo-Json -Depth 20)
        Get-Content -Raw $file.FullName | Should -Not -Match 'lookback|event_grouping_kind|log_analytics|incident'
    }

    It 'notes what it has no name for' {
        $file = & $script:roundTrip ($script:grouped -replace 'user,machine', 'machine,somethingNew')
        Get-Content -Raw $file.FullName | Should -Match 'TODO\(export\): alerts are also grouped by somethingNew'
        @((ConvertFrom-LdoYaml -Path $file.FullName).incident.alert_grouping.group_by_entities) | Should -Be @('hosts')
    }
}

Describe 'Remove-LdoDetectionRuleId' {

    It 'strips the top level id from YAML, keeps comments, and backs up' {
        $file = Join-Path $TestDrive 'exported.yaml'
        Set-Content -Path $file -NoNewline -Value @'
# provenance comment
id: "16829"
display_name: Exported rule
alert:
  severity: low
  custom_details:
    RuleId: SomeColumn
'@
        $changed = Remove-LdoDetectionRuleId -Path $file -Backup
        @($changed).Count | Should -Be 1
        $raw = Get-Content -Raw $file
        $raw | Should -Not -Match '(?m)^id:'
        $raw | Should -Match '# provenance comment'
        $raw | Should -Match 'RuleId: SomeColumn'
        Test-Path "$file.bak" | Should -BeTrue
    }

    It 'strips id from JSON files and skips files without one' {
        $dir = Join-Path $TestDrive ("strip-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $dir | Out-Null
        Set-Content -Path (Join-Path $dir 'a.json') -Value '{"id":"1","display_name":"a"}'
        Set-Content -Path (Join-Path $dir 'b.yaml') -Value "display_name: no id here"
        $changed = Remove-LdoDetectionRuleId -Path $dir
        @($changed).Count | Should -Be 1
        (Get-Content -Raw (Join-Path $dir 'a.json') | ConvertFrom-Json).PSObject.Properties['id'] |
            Should -BeNullOrEmpty
    }
}

Describe 'Export-LdoCustomDetectionRule -ExcludeId' -Skip:(-not $yamlReady) {

    It 'omits the id and its provenance note for backup exports' {
        $out = Join-Path $TestDrive ("expx-" + [guid]::NewGuid())
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ out = $out } {
            param($out)
            Mock Invoke-LdoGraphRequest {
                ('{"value":[{"id":"999","displayName":"Backup Me","status":"enabled","schedule":{"frequency":"PT1H"},"queryCondition":{"queryText":"EmailEvents | project Timestamp, ReportId"},"detectionAction":{"alertTemplate":{"severity":"low","tactics":[{"tactic":"Execution","techniques":[{"technique":"T1204"}]}]}}}]}' | ConvertFrom-Json)
            }
            Export-LdoCustomDetectionRule -OutDir $out -ExcludeId | Out-Null
        }
        $file = Join-Path $out 'execution' 'backup-me.yaml'
        $raw = Get-Content -Raw $file
        $raw | Should -Not -Match '(?m)^id:'
        $raw | Should -Not -Match 'kept on purpose'
        "$((ConvertFrom-LdoYaml -Path $file).display_name)" | Should -Be 'Backup Me'
    }
}

Describe 'ConvertTo-LdoDetectionRuleBody' -Skip:(-not $yamlReady) {

    BeforeEach {
        $script:ruleYaml = @'
display_name: Body conversion rule
description: rule description
status: Enabled
frequency: pt3h
query: |
  EmailEvents
  | project Timestamp, ReportId, RecipientEmailAddress, NetworkMessageId, SenderFromAddress, Subject
alert:
  severity: Medium
  mitre:
    - tactic: initial access
      techniques: [t1566]
    - tactic: Execution
      techniques: [T1204]
  custom_details:
    Subject: Subject
  entity_mappings:
    mailboxes:
      - primary_address_column: RecipientEmailAddress
    mail_messages:
      - network_message_id_column: NetworkMessageId
        recipient_column: RecipientEmailAddress
        sender_column: SenderFromAddress
automated_actions:
  isolate_devices:
    - device_id_column: DeviceId
      isolation_type: Full
'@
    }

    It 'builds the Graph body: canonical values, camelCase keys, first tactic only' {
        $file = Join-Path $TestDrive 'convert-me.yaml'
        Set-Content -Path $file -Value $script:ruleYaml
        $body = ConvertTo-LdoDetectionRuleBody -Path $file

        $body.id | Should -Be 'convert-me'
        $body.displayName | Should -Be 'Body conversion rule'
        $body.status | Should -Be 'enabled'
        $body.schedule.frequency | Should -Be 'PT3H'
        $body.queryCondition.queryText | Should -Match 'EmailEvents'

        $t = $body.detectionAction.alertTemplate
        $t.severity | Should -Be 'medium'
        $t.title | Should -Be 'Body conversion rule'
        $t.description | Should -Be 'rule description'
        @($t.tactics).Count | Should -Be 1
        $t.tactics[0].tactic | Should -Be 'InitialAccess'
        $t.tactics[0].techniques[0].technique | Should -Be 'T1566'
        $t.customDetails.Subject | Should -Be 'Subject'
        $t.entityMappings.mailboxes[0].primaryAddressColumn | Should -Be 'RecipientEmailAddress'
        $t.entityMappings.mailMessages[0].networkMessageIdColumn | Should -Be 'NetworkMessageId'

        $body.detectionAction.automatedActions.isolateDevices[0].deviceIdColumn | Should -Be 'DeviceId'
        $body.detectionAction.automatedActions.isolateDevices[0].isolationType | Should -Be 'full'
    }

    It 'round trips an exported oauth mapping to the Graph casing' {
        $rule = '{"display_name":"o","query":"CloudAppEvents | project Timestamp, ReportId","frequency":"PT1H","alert":{"severity":"low","entity_mappings":{"oauth_applications":[{"oauth_app_id_column":"OAuthAppId"}]}}}' | ConvertFrom-Json
        $body = ConvertTo-LdoDetectionRuleBody -Rule $rule -Id 'o'
        $body.detectionAction.alertTemplate.entityMappings.oAuthApplications[0].oAuthAppIdColumn |
            Should -Be 'OAuthAppId'
    }

    It 'groups alerts by the defaults when the block says no more' {
        $rule = '{"display_name":"g","query":"EmailEvents","frequency":"PT1H","incident":{"alert_grouping":{}},"alert":{"severity":"low"}}' | ConvertFrom-Json
        $config = (ConvertTo-LdoDetectionRuleBody -Rule $rule -Id 'g').detectionAction.incidentConfiguration
        $config.isExcludedFromIncidentCorrelation | Should -BeFalse
        $config.alertGroupingConfiguration.isEnabled | Should -BeTrue
        $config.alertGroupingConfiguration.lookbackDuration | Should -Be 'PT5H'
        $config.alertGroupingConfiguration.matchingMethod | Should -Be 'allEntities'
        $config.alertGroupingConfiguration.groupByEntities | Should -Be 'none'
        $config.alertGroupingConfiguration.groupByAlertFields | Should -Be 'none'
        @($config.alertGroupingConfiguration.groupByCustomFields).Count | Should -Be 0
        $plain = '{"display_name":"p","query":"EmailEvents","frequency":"PT1H","alert":{"severity":"low"}}' | ConvertFrom-Json
        $body = ConvertTo-LdoDetectionRuleBody -Rule $plain -Id 'p'
        $body.detectionAction.Contains('incidentConfiguration') | Should -BeFalse
        $body.schedule.Contains('lookback') | Should -BeFalse
    }

    It 'requires an id from somewhere' {
        $rule = '{"display_name":"x","query":"EmailEvents","frequency":"PT1H","alert":{"severity":"low"}}' | ConvertFrom-Json
        { ConvertTo-LdoDetectionRuleBody -Rule $rule } | Should -Throw '*no rule id*'
    }

    It 'keeps an id carried in the rule file rather than the file name' {
        # The exporter writes the server-assigned id into the file so terraform import lines up; it
        # must win over the file name regardless of the shape ConvertFrom-LdoYaml returns.
        $file = Join-Path $TestDrive 'file-name-differs.yaml'
        Set-Content -Path $file -Value "id: 11112222-3333-4444-5555-666677778888`n$script:ruleYaml"
        (ConvertTo-LdoDetectionRuleBody -Path $file).id | Should -Be '11112222-3333-4444-5555-666677778888'
    }

    It 'reads an id from a hashtable-shaped rule (dictionary parse)' {
        # A hashtable does not surface keys via PSObject.Properties, so id resolution must run after
        # the JSON round trip; a raw-parse read would miss this id.
        $rule = @{ display_name = 'h'; query = 'EmailEvents'; frequency = 'PT1H'; id = 'hash-id-9999'; alert = @{ severity = 'low' } }
        (ConvertTo-LdoDetectionRuleBody -Rule $rule).id | Should -Be 'hash-id-9999'
    }
}

Describe 'Test-LdoDetectionRuleDeployment' -Skip:(-not $yamlReady) {

    BeforeEach {
        $script:deployRule = '{"display_name":"Preflight me","query":"EmailEvents | project Timestamp, ReportId, RecipientEmailAddress","frequency":"PT1H","alert":{"severity":"low","entity_mappings":{"mailboxes":[{"primary_address_column":"RecipientEmailAddress"}]}}}' | ConvertFrom-Json
    }

    It 'creates a disabled marker copy then deletes it' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ rule = $script:deployRule } {
            param($rule)
            $script:calls = @()
            Mock Invoke-LdoGraphRequest {
                $script:calls += , @($Method, $Uri, $Body)
                $null
            }
            Test-LdoDetectionRuleDeployment -Rule $rule | Should -BeTrue
            $script:calls.Count | Should -Be 2

            $post = $script:calls[0]
            $post[0] | Should -Be 'Post'
            $post[2].status | Should -Be 'disabled'
            $post[2].id | Should -Match '^ldo-preflight-[0-9a-f]{8}$'
            $post[2].displayName | Should -Match '^\[LDO preflight\] Preflight me$'

            $del = $script:calls[1]
            $del[0] | Should -Be 'Delete'
            $del[1] | Should -Match ([regex]::Escape($post[2].id))
        }
    }

    It 'returns false and skips the delete when the create is rejected' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ rule = $script:deployRule } {
            param($rule)
            Mock Invoke-LdoGraphRequest { throw 'InvalidInput: Only one tactic is currently supported.' }
            Test-LdoDetectionRuleDeployment -Rule $rule | Should -BeFalse
            Should -Invoke Invoke-LdoGraphRequest -Times 1 -Exactly
        }
    }

    It 'treats a delete 404 as clean (deletion lag)' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ rule = $script:deployRule } {
            param($rule)
            Mock Invoke-LdoGraphRequest {
                if ($Method -eq 'Delete') { throw 'NotFound: Custom detection rule was not found.' }
                $null
            }
            Test-LdoDetectionRuleDeployment -Rule $rule | Should -BeTrue
        }
    }

    It 'keeps the rule with -KeepRule' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ rule = $script:deployRule } {
            param($rule)
            Mock Invoke-LdoGraphRequest { $null }
            Test-LdoDetectionRuleDeployment -Rule $rule -KeepRule | Should -BeTrue
            Should -Invoke Invoke-LdoGraphRequest -Times 1 -Exactly
        }
    }
}

Describe 'Action types: the shared cases' -Skip:(-not $kustoReady) {

    BeforeAll {
        $script:shared = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'detection-action-types.json')
    }

    It 'reads a string as Kusto reads it: <Written>' -ForEach @(
        @{ Written = '"a\"b\\c\n"'; Value = "a`"b\c`n" }
        @{ Written = "'it\'s'"; Value = "it's" }
        @{ Written = '@"C:\x ""q"""'; Value = 'C:\x "q"' }
        @{ Written = "h@'x''y'"; Value = "x'y" }
        @{ Written = '"\q"'; Value = 'q' }
        @{ Written = '"\u00e9\x41\a\0\u12"'; Value = "$([char]0xE9)A`a`0u12" }
    ) {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ written = $Written; value = $Value } {
            param($written, $value)
            Get-LdoKqlStringValue -Text $written | Should -BeExactly $value
        }
    }

    It 'finds what ldo finds in <Name>' -ForEach $actionTypeCases {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ case = $Case; shared = $script:shared } {
            param($case, $shared)
            $listed = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.HashSet[string]]]::new([System.StringComparer]::Ordinal)
            ConvertTo-LdoDetectionActionType -Document $shared.action_types -Source 'shared' -Into $listed
            $found = @(Get-LdoKqlActionTypeProblem -Query $case.query -Listed $listed | ForEach-Object { , @($_.Line, $_.Column, $_.Severity, $_.Rule, $_.Message) })
            ($found | ConvertTo-Json -Depth 3 -Compress) | Should -BeExactly (@($case.notes) | ConvertTo-Json -Depth 3 -Compress)
        }
    }

    It 'holds the tables with an ActionType column that ldo holds' {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ shared = $script:shared } {
            param($shared)
            @($script:ActionTypeTables | Sort-Object -CaseSensitive) | Should -BeExactly @($shared.tables_with_action_type)
        }
    }
}

Describe 'Exclusions: the shared cases' -Skip:(-not $kustoReady) {

    BeforeEach {
        $script:folder = Join-Path $TestDrive ('case-' + [guid]::NewGuid())
        $script:rules = Join-Path $script:folder 'rules'
        $script:excluded = Join-Path $script:folder 'exclusions.yaml'
    }

    It 'writes the query ldo and the Terraform module deploy in <Name>' -ForEach $exclusionCases {
        # JSON is YAML, so each rule and the exclusions are written as the case holds them.
        foreach ($rule in $Case.rules) {
            $file = Join-Path $script:rules $rule.file
            New-Item -ItemType Directory -Path (Split-Path $file) -Force | Out-Null
            [System.IO.File]::WriteAllText($file, ($rule.rule | ConvertTo-Json -Depth 20))
        }
        [System.IO.File]::WriteAllText($script:excluded, (@{ exclusions = $Case.exclusions } | ConvertTo-Json -Depth 20))
        $deployed = @(Get-LdoDetectionRuleQuery -Path $script:rules -ExclusionPath $script:excluded -Today $Case.today)
        $deployed | Should -HaveCount @($Case.rules).Count
        foreach ($rule in $deployed) {
            $rule.Query | Should -BeExactly $Case.queries[$rule.Name]
        }
        $found = @(Test-LdoDetectionRule -Path $script:rules -ExclusionPath $script:excluded -Today $Case.today 6> $null |
                Where-Object { $_.Message -notmatch '^expire[sd] ' })
        $found | Should -BeNullOrEmpty
    }
}

Describe 'Action types and exclusions in Test-LdoDetectionRule' -Skip:(-not $kustoReady) {

    BeforeEach {
        $script:folder = Join-Path $TestDrive ('rules-' + [guid]::NewGuid())
        $script:rules = Join-Path $script:folder 'rules'
        New-Item -ItemType Directory -Path (Join-Path $script:rules 'identity') | Out-Null
        $script:rule = Join-Path $script:rules 'identity' 'group-added.yaml'
        Set-Content -Path $script:rule -Value @'
frequency: PT1H
query: |
  IdentityDirectoryEvents
  | where ActionType == "SID History changed"
  | project Timestamp, ReportId, TargetAccountUpn
alert:
  entity_mappings:
    accounts:
      - upn_column: TargetAccountUpn
'@
        $script:listed = Join-Path $script:folder 'action-types.json'
        Set-Content -Path $script:listed -Value '[{"TableName": "IdentityDirectoryEvents", "ActionTypes": ["SID-History changed"]}]'
        $script:more = Join-Path $script:folder 'more.yaml'
        Set-Content -Path $script:more -Value "- tableName: IdentityDirectoryEvents`n  actionTypes: [Group Membership changed]"
        $script:excluded = Join-Path $script:folder 'exclusions.yaml'
    }

    It 'finds an action type Defender never writes, at its place in the file, with the one meant' {
        $found = @(Test-LdoDetectionRule -Path $script:rules -ActionTypePath $script:listed 6> $null)
        $found | Should -HaveCount 1
        "$($found[0].Line):$($found[0].Column) $($found[0].Rule)" | Should -Be '4:25 action-type'
        $found[0].Message | Should -BeExactly '"SID History changed" is not an action type of IdentityDirectoryEvents, as Defender''s schema lists them: did you mean "SID-History changed"?'
    }

    It 'reads several lists together, JSON and YAML, keys in any case' {
        (Get-Content -Raw $script:rule).Replace('SID History changed', 'Group Membership changed') | Set-Content -Path $script:rule
        Test-LdoDetectionRule -Path $script:rules -ActionTypePath $script:listed, $script:more 6> $null | Should -BeNullOrEmpty
        { Test-LdoDetectionRule -Path $script:rules -ActionTypePath (Join-Path $script:folder 'none.json') } | Should -Throw '*does not exist*'
        Set-Content -Path $script:more -Value '{"tables": {"no": "list"}}'
        { Test-LdoDetectionRule -Path $script:rules -ActionTypePath $script:more } | Should -Throw "*is not a list of tables' action types*"
    }

    It 'checks each exclusion against the rules and the calendar, a warning near its date' {
        Set-Content -Path $script:excluded -Value @'
exclusions:
  - kind: accounts
    values: [svc-backup@contoso.com]
    rules: [group-aded]
    reason: The backup service.
    expires: "2027-01-01"
  - kind: accounts
    values: [svc-sync@contoso.com]
    rules: [group-added]
    reason: The directory sync.
    expires: "2027-01-20"
'@
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ rules = $script:rules; excluded = $script:excluded } {
            param($rules, $excluded)
            Mock Write-LdoLog {}
            $found = @(Test-LdoDetectionRule -Path $rules -ExclusionPath $excluded -Today 2027-01-15)
            $rows = @($found | ForEach-Object { "$($_.Line):$($_.Column) $($_.Severity) $($_.Message)" })
            $rows | Should -BeExactly @(
                '6:14 error expired on 2027-01-01, so it is not applied: renew it with a new date and reason, or delete it',
                '4:13 error no rule is named group-aded, by its id or its file name: did you mean group-added?',
                '11:14 warning expires in 5 day(s), on 2027-01-20: renew it, or let it lapse'
            )
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'ERROR' -and $Message -eq 'Detection rules: 1 rule file(s), 0 continuous, 2 exclusion(s) in 1 file(s): 2 error(s), 1 warning(s).' }
        }
    }

    It 'refuses a day that is not one' {
        { Test-LdoDetectionRule -Path $script:rules -Today '15/01/2027' } | Should -Throw '*YYYY-MM-DD*'
    }
}

Describe 'Exclusions as they are written' {

    BeforeEach {
        $script:file = Join-Path $TestDrive ('exclusions-' + [guid]::NewGuid() + '.yaml')
    }

    It 'places each problem in an entry as ldo does, and leaves the entry out' {
        # The same file, and the same rows, as the ldo CLI's tests/microsoft/detections/test_exclusions.py.
        $text = @'
exclusions:
  - kind: acounts
    values: [x, 12, "two\nlines", ""]
    rules: ["*", group-added]
    reason: ""
    expires: 2026-02-30
    owner: me
    columns: [Bad Name]
  - kind: hosts
  - just a value
  - kind: urls
    values: []
    rules: [a]
    reason: [not, text]
    expires: 20270101
version: 2
'@
        [System.IO.File]::WriteAllText($script:file, $text.Replace("`r`n", "`n") + "`n")
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $script:file } {
            param($file)
            $loaded = Read-LdoDetectionExclusion -Path $file
            $loaded.Exclusions | Should -BeNullOrEmpty
            @($loaded.Notes | ForEach-Object { "$($_.Line):$($_.Column) $($_.Message)" }) | Should -BeExactly @(
                '16:1 unknown key version: write exclusions: followed by a list of entries, each with kind, values, rules, reason, expires',
                '2:11 acounts is not an entity mapping group: did you mean accounts?',
                '3:17 each of values is text, and not empty: quote a number',
                '3:21 each of values is one line',
                '3:35 each of values is text, and not empty: quote a number',
                '4:12 "*" means every rule: write it alone',
                '5:13 reason is text, and not empty',
                "6:14 expires is a date, such as 2027-03-31, not '2026-02-30'",
                '7:5 unknown key owner: an exclusion has kind, values, rules, reason, expires, ticket, columns',
                '8:15 Bad Name is not a column name',
                '9:5 the exclusion has no values',
                '9:5 the exclusion has no rules',
                '9:5 the exclusion has no reason',
                '9:5 the exclusion has no expires',
                '10:5 an exclusion is a mapping: write exclusions: followed by a list of entries, each with kind, values, rules, reason, expires',
                '12:13 values is a list, and not empty',
                '14:13 reason is text, and not empty',
                '15:14 expires is a date, such as 2027-03-31, not 20270101'
            )
        }
    }

    It 'has a word Terraform reads as true or false quoted' -ForEach @(
        @{ Written = "values: [yes, 'yes', `"on`", Off]"; Notes = @("3:14 error yes is true to Terraform's yamldecode, not text: quote it", "3:32 error Off is false to Terraform's yamldecode, not text: quote it") }
        @{ Written = "values:`n      - n`n      - nobody@contoso.com"; Notes = @("4:9 error n is false to Terraform's yamldecode, not text: quote it") }
        @{ Written = "values: [svc-backup@contoso.com]`n    columns: [ON]"; Notes = @("4:15 error ON is true to Terraform's yamldecode, not text: quote it") }
        @{ Written = "values: [yEs, 'no', True-ish]"; Notes = @() }
    ) {
        # The module is given true or false by yamldecode, and refuses it.
        [System.IO.File]::WriteAllText($script:file, "exclusions:`n  - kind: accounts`n    $Written`n    rules: [group-added]`n    reason: The backup service.`n    expires: 2027-06-30`n")
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $script:file; notes = $Notes } {
            param($file, $notes)
            $loaded = Read-LdoDetectionExclusion -Path $file
            @($loaded.Notes | ForEach-Object { "$($_.Line):$($_.Column) $($_.Severity) $($_.Message)" }) | Should -BeExactly $notes
            $loaded.Exclusions.Count | Should -Be $(if ($notes.Count) { 0 } else { 1 })
        }
    }

    It 'refuses a second document, as Terraform refuses the file' {
        $entry = "exclusions:`n  - kind: accounts`n    values: [svc-backup@contoso.com]`n    rules: [group-added]`n    reason: The backup service.`n    expires: 2027-06-30`n"
        [System.IO.File]::WriteAllText($script:file, $entry + "---`n" + $entry)
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $script:file } {
            param($file)
            $loaded = Read-LdoDetectionExclusion -Path $file
            $loaded.Exclusions | Should -BeNullOrEmpty
            @($loaded.Notes | ForEach-Object { "$($_.Line):$($_.Column) $($_.Severity) $($_.Message)" }) | Should -BeExactly @(
                '8:1 error an exclusions file holds one document, and Terraform refuses a second: move its entries into the list above, or a file of their own'
            )
        }
    }

    It 'judges a name two rules share by each of them' {
        # remote-desktop is one rule's id and another's file name: the exclusion is applied to
        # both, so it is only a problem when neither maps an account.
        [System.IO.File]::WriteAllText($script:file, "exclusions:`n  - kind: accounts`n    values: [svc-backup@contoso.com]`n    rules: [remote-desktop]`n    reason: The backup service.`n    expires: 2027-06-30`n")
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ file = $script:file } {
            param($file)
            $loaded = Read-LdoDetectionExclusion -Path $file
            $day = [datetime]::new(2027, 1, 15)
            $rdp = [pscustomobject]@{ File = 'rules/network/rdp.yaml'; Spec = @{ id = 'remote-desktop'; alert = @{ entity_mappings = @{ hosts = @(@{ name_column = 'DeviceName' }) } } } }
            $other = [pscustomobject]@{ File = 'rules/identity/remote-desktop.yaml'; Spec = @{ alert = @{ entity_mappings = @{ accounts = @(@{ upn_column = 'AccountUpn' }) } } } }
            @(Get-LdoDetectionExclusionProblem -Exclusion $loaded.Exclusions.ToArray() -Rules @($rdp) -Today $day).Message | Should -BeLike '*does not map*'
            Get-LdoDetectionExclusionProblem -Exclusion $loaded.Exclusions.ToArray() -Rules @($rdp, $other) -Today $day | Should -BeNullOrEmpty
            Get-LdoDetectionExclusionProblem -Exclusion $loaded.Exclusions.ToArray() -Rules @($other, $rdp) -Today $day | Should -BeNullOrEmpty
        }
    }

    It 'orders text by code point, as the ldo CLI and Terraform sort it' {
        InModuleScope LibreDevOpsHelpers.Kql {
            $astral = [char]::ConvertFromUtf32(0x1F600)
            Compare-LdoKqlCodePoint -First "$([char]0xFF41)" -Second $astral | Should -Be -1
            Compare-LdoKqlCodePoint -First $astral -Second 'z' | Should -Be 1
            Compare-LdoKqlCodePoint -First 'ab' -Second 'a' | Should -Be 1
            Compare-LdoKqlCodePoint -First 'a' -Second 'a' | Should -Be 0
            Compare-LdoKqlCodePoint -First $astral -Second ([char]::ConvertFromUtf32(0x1F601)) | Should -Be -1
        }
    }

    It 'names a rule by its id and its file name' -ForEach @(
        @{ Spec = @{}; Names = 'group-added' }
        @{ Spec = @{ id = 'rule-7' }; Names = 'rule-7 group-added' }
        @{ Spec = @{ id = [long]4021 }; Names = '4021 group-added' }
        @{ Spec = @{ id = 'group-added' }; Names = 'group-added' }
        @{ Spec = @{ id = $true }; Names = 'group-added' }
        @{ Spec = @{ id = '  ' }; Names = 'group-added' }
    ) {
        InModuleScope LibreDevOpsHelpers.Kql -Parameters @{ spec = $Spec } {
            param($spec)
            (Get-LdoDetectionRuleName -Path (Join-Path 'identity' 'group-added.yaml') -Spec $spec) -join ' '
        } | Should -BeExactly $Names
    }

    It 'leaves a query alone with no exclusion in force, and refuses a file with a problem' {
        $rules = Join-Path $TestDrive ('rules-' + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $rules | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $rules 'rule.yaml'), "query: |`n  IdentityInfo`n  | project Timestamp`n")
        (Get-LdoDetectionRuleQuery -Path $rules).Query | Should -BeExactly "IdentityInfo`n| project Timestamp`n"
        [System.IO.File]::WriteAllText($script:file, "exclusions:`n  - kind: hostz`n    values: [a]`n    rules: [rule]`n    reason: A reason.`n    expires: `"2027-06-30`"`n")
        { Get-LdoDetectionRuleQuery -Path $rules -ExclusionPath $script:file } | Should -Throw '*:2:11: hostz is not an entity mapping group*'
    }
}
