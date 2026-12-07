BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force
    # The shared cases (tests/shared, copied from ldo-cli): the ldo CLI writes the same YAML,
    # and reads YAML the same way.
    function Get-SharedCase([string]$Name) {
        $file = Join-Path $PSScriptRoot 'shared' "$Name.json"
        foreach ($case in (ConvertFrom-LdoJson -Path $file).cases) { @{ Name = $case.name; Case = $case } }
    }
    $script:writeCases = @(Get-SharedCase yaml-write)
    $script:readCases = @(Get-SharedCase yaml-read)
    $script:checkCases = @(Get-SharedCase yaml-check)
    $script:yamlReady = [bool](Get-Command yq -ErrorAction SilentlyContinue) -or
    [bool](Get-Module -ListAvailable powershell-yaml)
}

BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force

    # A value as the reading cases compare it: key order kept, numbers by value, true never 1,
    # and a whole number never a float, since YAML types 10 and 10.0 apart.
    function ConvertTo-TypedShape($Value) {
        if ($null -eq $Value) { return 'null' }
        if ($Value -is [bool]) { return "b:$Value" }
        if ($Value -is [string]) { return 's:' + ($Value | ConvertTo-Json -Compress) }
        if ($Value -is [System.Collections.IDictionary]) {
            $parts = foreach ($key in $Value.Keys) { ($key | ConvertTo-Json -Compress) + '=' + (ConvertTo-TypedShape $Value[$key]) }
            return '{' + ($parts -join ',') + '}'
        }
        if ($Value -is [System.Collections.IList]) {
            $parts = foreach ($item in $Value) { ConvertTo-TypedShape $item }
            return '[' + ($parts -join ',') + ']'
        }
        if ($Value -is [double]) {
            if ($Value -eq 0) { return 'f:0' }  # -0.0 is 0.0, as Python compares them
            return 'f:' + $Value.ToString('R', [cultureinfo]::InvariantCulture)
        }
        return 'i:' + $Value.ToString()
    }

    # What reading the text gives, in the cases' terms: the documents and the notes (each
    # line:column:severity:rule), or the error as "rule line:column", or empty.
    function Get-ReadOutcome([string]$Text) {
        $yaml = (Get-Module LibreDevOpsHelpers).NestedModules | Where-Object Name -EQ 'LibreDevOpsHelpers.Yaml'
        & $yaml {
            param($Text)
            try {
                $parsed = [LdoYamlReader]::Parse($Text)
                $notes = @(foreach ($note in $parsed.Notes) { "$($note.Line):$($note.Column):$($note.Severity):$($note.Rule)" })
                [pscustomobject]@{ Documents = $parsed.Documents; Notes = $notes; Failure = $null }
            }
            catch {
                $cause = [LdoYamlReader]::Cause($_.Exception)
                if ($cause -isnot [LdoYamlError]) { throw }
                $failure = if ([string]::Equals($cause.Rule, 'empty')) { 'empty' } else { "$($cause.Rule) $($cause.Line):$($cause.Column)" }
                [pscustomobject]@{ Documents = $null; Notes = @(); Failure = $failure }
            }
        } $Text
    }

    # What checking the text finds, each note as line:column:severity:rule: message.
    function Get-CheckNote([string]$Text) {
        $yaml = (Get-Module LibreDevOpsHelpers).NestedModules | Where-Object Name -EQ 'LibreDevOpsHelpers.Yaml'
        & $yaml { param($Text) foreach ($note in [LdoYamlCheck]::Check($Text)) { "$($note.Line):$($note.Column):$($note.Severity):$($note.Rule): $($note.Message)" } } $Text
    }

    # A static method of the module's LdoYamlCheck, on some text.
    function Invoke-YamlCheck([string]$Method, [string]$Text) {
        $yaml = (Get-Module LibreDevOpsHelpers).NestedModules | Where-Object Name -EQ 'LibreDevOpsHelpers.Yaml'
        & $yaml { param($Method, $Text) , [LdoYamlCheck]::$Method($Text) } $Method $Text
    }
}

Describe 'Yaml module surface' {
    It 'exports the expected commands' -ForEach @('ConvertTo-LdoYaml', 'ConvertFrom-LdoYaml', 'Get-LdoYamlValue', 'Test-LdoYaml') {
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
    It '<Name>' -ForEach $writeCases {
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

Describe 'Shared cases: reading YAML' {
    It '<Name>' -ForEach $readCases {
        $found = Get-ReadOutcome $Case.text
        if ($Case.Contains('error')) {
            $wanted = if ([string]::Equals($Case.error.rule, 'empty')) { 'empty' } else { "$($Case.error.rule) $($Case.error.line):$($Case.error.column)" }
            $found.Failure | Should -BeExactly $wanted
            return
        }
        $found.Failure | Should -BeNullOrEmpty
        $notes = @(foreach ($note in $Case.notes) { "$($note[0]):$($note[1]):$($note[2]):$($note[3])" })
        ($found.Notes -join ' ') | Should -BeExactly ($notes -join ' ')
        # Ordinal throughout: Should -BeExactly, like -ceq, takes control characters for nothing.
        if ($Case.Contains('written')) {
            # What JSON cannot hold (.inf, .nan) is compared as the YAML written for it.
            $written = ($found.Documents | ForEach-Object { ConvertTo-LdoYaml -InputObject $_ }) -join "---`n"
            [string]::Equals($written, $Case.written) | Should -BeTrue -Because "it wrote:`n$written`nand the case wants:`n$($Case.written)"
        }
        else {
            $read = ConvertTo-TypedShape $found.Documents
            $wanted = ConvertTo-TypedShape $Case.documents
            [string]::Equals($read, $wanted) | Should -BeTrue -Because "it read:`n$read`nand the case wants:`n$wanted"
        }
    }
}

Describe 'Reading YAML' {
    # An error thrown deep inside used to unwind through every map and list it was in, and
    # PowerShell runs out of stack doing that some 70 deep: the process ended.
    It 'gives an error from 99 deep as itself: <Name>' -ForEach @(
        @{ Name = 'flow'; Text = ('[' * 99) + '!Ref x' + (']' * 99); Wanted = 'tag 1:100' }
        @{ Name = 'block'; Text = (-join (0..98 | ForEach-Object { (' ' * $_) + "k:`n" })) + (' ' * 99) + "v: !Ref x`n"; Wanted = 'tag 100:103' }
    ) {
        (Get-ReadOutcome $Text).Failure | Should -BeExactly $Wanted
    }

    It 'gives the first error, not one met while leaving' {
        (Get-ReadOutcome "a:`n  - [!Ref x`n").Failure | Should -BeExactly 'tag 2:6'
    }
}

Describe 'Get-LdoYamlValue' {
    BeforeAll {
        $pipeline = Join-Path $TestDrive 'pipeline.yml'
        $text = "# Shared by every job.`ndefaults: &defaults`n  image: alpine:3`n  retry: 2`njobs:`n" +
        "  - name: build`n    <<: *defaults`n    on: yes`n  - name: test`n    <<: *defaults`n    retry: 0`n    at: 12:30`n"
        Set-Content -LiteralPath $pipeline -Value $text -NoNewline
    }

    It 'gives text as it is, and values typed as YAML 1.2 types them' {
        Get-LdoYamlValue -Path $pipeline -Field 'jobs[].name' | Should -Be @('build', 'test')
        Get-LdoYamlValue -Path $pipeline -Field 'jobs[0].on' | Should -BeExactly 'yes'
        Get-LdoYamlValue -Path $pipeline -Field 'jobs[1].at' | Should -BeExactly '12:30'
        Get-LdoYamlValue -Path $pipeline -Field 'jobs[1].retry' | Should -BeOfType [long]
    }

    It 'fills in merges, the map''s own keys winning' {
        $job = Get-LdoYamlValue -Path $pipeline -Field 'jobs[-1]'
        @($job.Keys) | Should -Be @('name', 'image', 'retry', 'at')
        $job['retry'] | Should -Be 0
    }

    It 'gives a list whole, and looks in each document' {
        $list = @(Get-LdoYamlValue -Content "a: [1, 2]`n" -Field a)
        $list.Count | Should -Be 1
        $list[0].Count | Should -Be 2
        Get-LdoYamlValue -Content "kind: Service`n---`n- a`n---`nkind: Pod`n" -Field kind | Should -Be @('Service', 'Pod')
    }

    It 'gives with -Detailed the path that names each value, and its file' {
        $last = Get-LdoYamlValue -Path $pipeline -Field 'jobs[-1].name' -Detailed
        $last.Path | Should -BeExactly 'jobs[1].name'
        $last.File | Should -BeExactly $pipeline
        $last.Value | Should -BeExactly 'test'
        (Get-LdoYamlValue -Content "a: 1`n" -Field a -Detailed).File | Should -BeExactly 'content'
    }

    It 'says what is there when nothing is' {
        { Get-LdoYamlValue -Path $pipeline -Field 'defaults.stage' } | Should -Throw -ExpectedMessage 'nothing at defaults.stage: *'
    }

    It 'refuses a custom tag, naming the file, the line and column, and why' {
        $ci = Join-Path $TestDrive 'gitlab-ci.yml'
        Set-Content -LiteralPath $ci -Value "build:`n  script:`n    - !reference [.a, b]`n" -NoNewline
        { Get-LdoYamlValue -Path $ci -Field build } |
            Should -Throw -ExpectedMessage "${ci}: the tag !reference at line 3, column 7: YAML 1.2's core schema has no such type (a custom tag, such as CloudFormation's !Ref or GitLab's !reference, *"
    }

    It 'warns of a key given twice, with both places, and keeps the last' {
        InModuleScope LibreDevOpsHelpers.Yaml {
            Mock Write-LdoLog {}
            Get-LdoYamlValue -Content "a: 1`nb: 2`na: 3`n" -Field a | Should -Be 3
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'WARN' -and $Message -ceq 'content:3:1: the key "a" again (first at line 1, column 1): YAML forbids it, and readers keep the last, as this does, or refuse the file' }
        }
    }

    It 'refuses a path it cannot read, before reading anything' {
        { Get-LdoYamlValue -Content "a: !Ref x`n" -Field 'a..b' } | Should -Throw -ExpectedMessage "cannot read the field path 'a..b' at character 2*"
    }

    It 'refuses a file missing, not UTF-8, or holding no document' {
        { Get-LdoYamlValue -Path (Join-Path $TestDrive 'none.yaml') -Field a } | Should -Throw -ExpectedMessage 'no such file:*'
        $latin = Join-Path $TestDrive 'latin.yaml'
        [System.IO.File]::WriteAllBytes($latin, [byte[]]@(0x61, 0x3A, 0x20, 0xE9, 0x0A))
        { Get-LdoYamlValue -Path $latin -Field a } | Should -Throw -ExpectedMessage "cannot read ${latin}:*"
        { Get-LdoYamlValue -Content "# only this`n" -Field a } | Should -Throw -ExpectedMessage 'content: the input holds no document, only comments'
    }
}

Describe 'Shared cases: checking YAML' {
    It '<Name>' -ForEach $checkCases {
        $found = @(Get-CheckNote $Case.text) -join "`n"
        $wanted = @(foreach ($note in $Case.notes) { "$($note[0]):$($note[1]):$($note[2]):$($note[3]): $($note[4])" }) -join "`n"
        [string]::Equals($found, $wanted) | Should -BeTrue -Because "it found:`n$found`nand the case wants:`n$wanted"
    }
}

Describe 'Checking YAML' {
    # What Terraform 1.16.1's yamldecode gave for each, written plain; empty where it kept the
    # text as it was. The ldo CLI's tests hold the same.
    It 'rewrites a date as Terraform rewrites it: <Text>' -ForEach @(
        @{ Text = '2026-09-24'; Wanted = '2026-09-24T00:00:00Z' }
        @{ Text = '2026-9-4'; Wanted = '2026-09-04T00:00:00Z' }
        @{ Text = '2026-09-24T10:00:00.5+01:00'; Wanted = '2026-09-24T10:00:00+01:00' }
        @{ Text = '2026-09-24 10:00:00'; Wanted = '2026-09-24T10:00:00Z' }
        @{ Text = '2026-09-24  1:2:3'; Wanted = '2026-09-24T01:02:03Z' }
        @{ Text = '2026-09-24t10:00:00+00:60'; Wanted = '2026-09-24T10:00:00+01:00' }
        @{ Text = '2026-09-24T10:00:00,5Z'; Wanted = '2026-09-24T10:00:00Z' }
        @{ Text = '2026-09-24T10:00:00-00:00'; Wanted = '2026-09-24T10:00:00Z' }
        @{ Text = '2024-02-29'; Wanted = '2024-02-29T00:00:00Z' }
        @{ Text = '0000-02-29'; Wanted = '0000-02-29T00:00:00Z' }
        @{ Text = '2026-02-30'; Wanted = '' }
        @{ Text = '1900-02-29'; Wanted = '' }
        @{ Text = '2026-04-31'; Wanted = '' }
        @{ Text = '2026-13-01'; Wanted = '' }
        @{ Text = '2026-09-24T24:00:00Z'; Wanted = '' }
        @{ Text = '2026-09-24T10:60:00Z'; Wanted = '' }
        @{ Text = '2026-09-24T10:00:00+25:00'; Wanted = '' }
        @{ Text = '2026-09-24T10:00:00+00:61'; Wanted = '' }
        @{ Text = '2026-09-24T10:00:00+01'; Wanted = '' }
        @{ Text = '2026-09-24T10:00:00'; Wanted = '' }
        @{ Text = '2026-09-24 10:00:00 +01:00'; Wanted = '' }
        @{ Text = '2026-09-24T10:00:00.Z'; Wanted = '' }
        @{ Text = '26-09-24'; Wanted = '' }
    ) {
        Invoke-YamlCheck TerraformDate $Text | Should -BeExactly $Wanted
    }

    # As PyYAML reads each; the ldo CLI's tests compare thousands with PyYAML itself.
    It 'reads a number as YAML 1.1 reads it: <Text>' -ForEach @(
        @{ Text = '010'; Wanted = 'int 8' }
        @{ Text = '0777'; Wanted = 'int 511' }
        @{ Text = '08'; Wanted = '' }
        @{ Text = '0o17'; Wanted = '' }
        @{ Text = '1_000'; Wanted = 'int 1000' }
        @{ Text = '12:30'; Wanted = 'int 750' }
        @{ Text = '-1:30'; Wanted = 'int -90' }
        @{ Text = '1:20:30.5'; Wanted = 'float 4830.5' }
        @{ Text = '0b101'; Wanted = 'int 5' }
        @{ Text = '-0x1F'; Wanted = 'int -31' }
        @{ Text = '0b_'; Wanted = '' }
        @{ Text = '1e3'; Wanted = '' }
        @{ Text = '1.5e+3'; Wanted = 'float 1500' }
        @{ Text = '.5'; Wanted = 'float 0.5' }
        @{ Text = 'yes'; Wanted = '' }
    ) {
        $typed = Invoke-YamlCheck Yaml11Number $Text
        $found = if ($null -eq $typed) { '' } else { "$($typed[0]) $($typed[1])" }
        $found | Should -BeExactly $Wanted
    }
}

Describe 'Test-LdoYaml' {
    BeforeAll {
        $rules = Join-Path $TestDrive 'rules'
        New-Item -ItemType Directory -Path (Join-Path $rules 'nested') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $rules 'legacy.yaml') -Value "status: on`nreview_by: 2027-01-31`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $rules 'nested' 'broken.yml') -Value "display_name: [unclosed`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $rules 'clean.yaml') -Value "status: enabled`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $rules 'notes.txt') -Value 'on: not yaml to check' -NoNewline
    }

    It 'lists each problem under a folder with its file and place' {
        $found = @(Test-LdoYaml -Path $rules | ForEach-Object { "$(Split-Path -Leaf $_.File) $($_.Line):$($_.Column) $($_.Severity) $($_.Rule)" })
        $found | Should -BeExactly @('legacy.yaml 1:9 warning boolean-word', 'legacy.yaml 2:12 warning date', 'broken.yml 1:15 error not-yaml')
    }

    It 'says what each reader makes of a value' {
        $found = @(Test-LdoYaml -Content "review_by: 2027-01-31`n")
        $found[0].File | Should -BeExactly 'content'
        $found[0].Message | Should -BeExactly '2027-01-31 is text, as YAML 1.2 and yq read it, but Terraform''s yamldecode makes it "2027-01-31T00:00:00Z", and YAML 1.1 a date: quote it to keep it as written'
    }

    It 'takes files from the pipeline' {
        $found = @(Get-ChildItem -LiteralPath $rules -Recurse -Filter '*.yml' | Test-LdoYaml)
        $found.Rule | Should -BeExactly @('not-yaml')
    }

    It 'answers -Quiet with whether it passed, -Strict counting warnings' {
        Test-LdoYaml -Content "status: 'on'`n" -Quiet | Should -BeTrue
        Test-LdoYaml -Content "status: [on`n" -Quiet | Should -BeFalse
        Test-LdoYaml -Content "status: on`n" -Quiet | Should -BeTrue
        Test-LdoYaml -Content "status: on`n" -Quiet -Strict | Should -BeFalse
        Test-LdoYaml -Content '' -Quiet | Should -BeFalse
    }

    It 'refuses a folder with no YAML in it' {
        $empty = Join-Path $TestDrive 'empty'
        New-Item -ItemType Directory -Path $empty -Force | Out-Null
        { Test-LdoYaml -Path $empty } | Should -Throw -ExpectedMessage "no .yaml or .yml files under $empty"
    }
}
