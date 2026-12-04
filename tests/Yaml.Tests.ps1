BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force
    # The shared cases (tests/shared, copied from ldo-cli): the ldo CLI writes the same YAML.
    $script:yamlCases = foreach ($case in (ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'yaml.json')).cases) {
        @{ Name = $case.name; Case = $case }
    }
    $script:yamlReady = [bool](Get-Command yq -ErrorAction SilentlyContinue) -or
    [bool](Get-Module -ListAvailable powershell-yaml)
}

BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force
}

Describe 'Yaml module surface' {
    It 'exports the expected commands' -ForEach @('ConvertTo-LdoYaml', 'ConvertFrom-LdoYaml') {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }
}

Describe 'ConvertTo-LdoYaml' {

    It 'emits deterministic, ordered, analyst readable YAML' {
        $text = ConvertTo-LdoYaml -InputObject ([ordered]@{
                display_name = 'Simple rule'
                status       = 'enabled'
                frequency    = 'PT1H'
                query        = "EmailEvents`n| where Subject == `"x`"`n| project Timestamp, ReportId"
                alert        = [ordered]@{
                    severity = 'low'
                    mitre    = @([ordered]@{ tactic = 'Execution'; techniques = @('T1204') })
                }
            })

        $text | Should -Match '(?m)^display_name: Simple rule$'
        # |-, not |: the query has no final line break, and | would read back with one.
        $text | Should -Match '(?m)^query: \|-$'
        $text | Should -Match '(?m)^  \| project Timestamp, ReportId$'
        $text | Should -Match '(?m)^    - tactic: Execution$'
        # Key order is preserved: display_name before status before query.
        $text.IndexOf('display_name:') | Should -BeLessThan $text.IndexOf('status:')
        $text.IndexOf('status:') | Should -BeLessThan $text.IndexOf('query:')
    }

    It 'quotes only what YAML would otherwise retype or misparse' {
        $text = ConvertTo-LdoYaml -InputObject ([ordered]@{
                plain     = 'Client IP Address'
                boolish   = 'true'
                numberish = '0123'
                colon     = 'key: value'
                hash      = 'value # comment'
                empty     = ''
                real_bool = $true
                real_null = $null
                number    = 42
            })

        $text | Should -Match '(?m)^plain: Client IP Address$'
        $text | Should -Match '(?m)^boolish: "true"$'
        $text | Should -Match '(?m)^numberish: "0123"$'
        $text | Should -Match '(?m)^colon: "key: value"$'
        $text | Should -Match '(?m)^hash: "value # comment"$'
        $text | Should -Match '(?m)^empty: ""$'
        $text | Should -Match '(?m)^real_bool: true$'
        $text | Should -Match '(?m)^real_null: null$'
        $text | Should -Match '(?m)^number: 42$'
    }

    It 'folds maps in sequences onto the dash' {
        $text = ConvertTo-LdoYaml -InputObject ([ordered]@{
                accounts = @(
                    [ordered]@{ upn_column = 'AccountUpn'; sid_column = 'AccountSid' }
                )
            })
        $text | Should -Match '(?m)^  - upn_column: AccountUpn$'
        $text | Should -Match '(?m)^    sid_column: AccountSid$'
    }

    It 'renders empty collections inline' {
        $text = ConvertTo-LdoYaml -InputObject ([ordered]@{ a = @(); b = [ordered]@{} })
        $text | Should -Match '(?m)^a: \[\]$'
        $text | Should -Match '(?m)^b: \{\}$'
    }

    It 'round trips through ConvertFrom-LdoYaml' -Skip:(-not $yamlReady) {
        $original = [ordered]@{
            display_name = 'Round trip'
            enabled_ish  = 'false'
            count        = 3
            query        = "A`n| where X == 1`n| project Y"
            nested       = [ordered]@{ list = @('one', 'two'); flag = $true }
            mappings     = @([ordered]@{ name_column = 'N'; note = 'a: b' })
        }
        $parsed = ConvertFrom-LdoYaml -Content (ConvertTo-LdoYaml -InputObject $original)

        "$($parsed.display_name)" | Should -Be 'Round trip'
        "$($parsed.enabled_ish)" | Should -Be 'false'
        [int]$parsed.count | Should -Be 3
        "$($parsed.query)" | Should -BeExactly "A`n| where X == 1`n| project Y"
        @($parsed.nested.list).Count | Should -Be 2
        "$($parsed.mappings[0].note)" | Should -Be 'a: b'
    }
}

Describe 'Shared cases: writing YAML' {
    It '<Name>' -ForEach $yamlCases {
        $written = ConvertFrom-LdoJson -Content $Case.json | ConvertTo-LdoYaml
        # Ordinal: Should -BeExactly, like -ceq, takes control characters for nothing.
        [string]::Equals($written, $Case.yaml) | Should -BeTrue -Because "it wrote:`n$written`nand the case wants:`n$($Case.yaml)"
    }
}

Describe 'ConvertTo-LdoYaml quoting' {
    It 'quotes what YAML 1.1 readers would retype: <_>' -ForEach @('12:30', '2026-09-24', '0x1F', '.inf', 'yes', 'N', '@odata.context') {
        ConvertTo-LdoYaml -InputObject ([ordered]@{ v = $_ }) | Should -BeExactly "v: `"$_`"`n"
    }

    It 'keeps a block''s ending exactly: <Name>' -ForEach @(
        @{ Name = 'none'; Text = "a`nb"; Header = '|-' }
        @{ Name = 'one'; Text = "a`nb`n"; Header = '|' }
        @{ Name = 'two'; Text = "a`nb`n`n"; Header = '|+' }
    ) {
        ConvertTo-LdoYaml -InputObject ([ordered]@{ q = $Text }) | Should -Match ('(?m)^q: ' + [regex]::Escape($Header) + '$')
    }

    It 'writes floats as Python does, and dates as ISO 8601' {
        ConvertTo-LdoYaml -InputObject ([ordered]@{ a = 1.0; b = 1e-7; c = 1e16; d = [double]::NaN }) | Should -BeExactly "a: 1.0`nb: 1.0e-07`nc: 1.0e+16`nd: .nan`n"
        ConvertTo-LdoYaml -InputObject ([ordered]@{ at = [datetime]::new(2026, 12, 4, 10, 0, 0, [DateTimeKind]::Utc) }) | Should -BeExactly "at: `"2026-12-04T10:00:00.0000000Z`"`n"
    }

    It 'indents as asked' {
        ConvertTo-LdoYaml -InputObject ([ordered]@{ a = [ordered]@{ b = 1 } }) -Indent 4 | Should -BeExactly "a:`n    b: 1`n"
    }
}

