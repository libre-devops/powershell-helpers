BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # The shared cases (tests/shared, copied from ldo-cli's tests/fakes/shared): the contract
    # this module and the ldo CLI both meet. Read with ConvertFrom-LdoJson, which keeps keys
    # in order and case-sensitive, as the cases need.
    function Get-SharedCase([string]$Name) {
        $file = Join-Path $PSScriptRoot 'shared' "$Name.json"
        foreach ($case in (ConvertFrom-LdoJson -Path $file).cases) { @{ Name = $case.name; Case = $case } }
    }
    $script:readCases = @(Get-SharedCase json | Where-Object { [string]::Equals($_.Case.kind, 'read') })
    $script:expandCases = @(Get-SharedCase json | Where-Object { [string]::Equals($_.Case.kind, 'expand') })
    $script:pathCases = @(Get-SharedCase paths)
    $script:mergeCases = @(Get-SharedCase merge)
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # A value as the cases compare it: key order kept, numbers by value, and true never 1.
    function ConvertTo-Shape($Value) {
        if ($null -eq $Value) { return 'null' }
        if ($Value -is [bool]) { return "b:$Value" }
        if ($Value -is [string]) { return 's:' + ($Value | ConvertTo-Json -Compress) }
        if ($Value -is [System.Collections.IDictionary]) {
            $parts = foreach ($key in $Value.Keys) { ($key | ConvertTo-Json -Compress) + '=' + (ConvertTo-Shape $Value[$key]) }
            return '{' + ($parts -join ',') + '}'
        }
        if ($Value -is [System.Collections.IList]) {
            $parts = foreach ($item in $Value) { ConvertTo-Shape $item }
            return '[' + ($parts -join ',') + ']'
        }
        return 'n:' + ([double]$Value).ToString('R', [cultureinfo]::InvariantCulture)
    }

    # Notes as the cases compare them: not-json ones by line alone, the rest in order. Each
    # note is line:column:severity:rule.
    function ConvertTo-NoteShape([string[]]$Notes) {
        $Notes = @($Notes | Where-Object { $_ })  # no notes may arrive as one null
        $lines = @($Notes | Where-Object { $_.EndsWith(':not-json') } | ForEach-Object { [int]$_.Split(':')[0] } | Sort-Object)
        $others = @($Notes | Where-Object { -not $_.EndsWith(':not-json') })
        return "not-json lines: $($lines -join ',') | $($others -join ' ')"
    }

    function ConvertTo-NoteText($Expected) {
        return [string[]]@(foreach ($note in $Expected) { "$($note[0]):$($note[1]):$($note[2]):$($note[3])" })
    }

    # What reading the text gives, strictly or repaired, in the cases' terms.
    function Get-ReadOutcome([string]$Text, [bool]$Repair) {
        $json = (Get-Module LibreDevOpsHelpers).NestedModules | Where-Object Name -EQ 'LibreDevOpsHelpers.Json'
        $result = & $json {
            param($Text, $Repair)
            try {
                $parsed = [LdoJsonText]::Parse($Text, $Repair)
                $notes = foreach ($note in $parsed.Notes) { "$($note.Line):$($note.Column):$($note.Severity):$($note.Rule)" }
                [pscustomobject]@{ Documents = $parsed.Documents; Notes = [string[]]@($notes); Error = $null }
            }
            catch {
                [pscustomobject]@{ Documents = $null; Notes = @(); Error = [LdoJsonText]::Cause($_.Exception) }
            }
        } $Text $Repair
        if ($null -ne $result.Error) {
            if ($result.Error.Empty) { return 'error: empty' }
            return "error: repairable $($result.Error.Repairable -join ',') complete $($result.Error.Complete)"
        }
        return "documents: $(ConvertTo-Shape $result.Documents) notes: $(ConvertTo-NoteShape $result.Notes)"
    }

    # The same, from what a case expects.
    function Get-ExpectedOutcome($Expected) {
        if ($Expected.Contains('error')) {
            if ($Expected.error.Contains('empty')) { return 'error: empty' }
            return "error: repairable $($Expected.error.repairable -join ',') complete $($Expected.error.complete)"
        }
        return "documents: $(ConvertTo-Shape $Expected.documents) notes: $(ConvertTo-NoteShape (ConvertTo-NoteText $Expected.notes))"
    }

    function Invoke-InJsonModule([scriptblock]$Script, [object[]]$Arguments) {
        $json = (Get-Module LibreDevOpsHelpers).NestedModules | Where-Object Name -EQ 'LibreDevOpsHelpers.Json'
        return & $json $Script @Arguments
    }
}

Describe 'Json module surface' {
    It 'exports <_>' -ForEach @('ConvertFrom-LdoJson', 'Repair-LdoJson', 'Test-LdoJson', 'Get-LdoJsonValue', 'Merge-LdoJson') {
        Get-Command $_ -Module LibreDevOpsHelpers -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }
}

Describe 'Shared cases: reading, repairing and checking' {
    It '<Name>' -ForEach $readCases {
        Get-ReadOutcome -Text $Case.text -Repair $false | Should -BeExactly (Get-ExpectedOutcome $Case.strict) -Because 'reading strictly'
        Get-ReadOutcome -Text $Case.text -Repair $true | Should -BeExactly (Get-ExpectedOutcome $Case.repaired) -Because 'reading repaired'
        $checked = Invoke-InJsonModule { param($Text) foreach ($note in [LdoJsonText]::Check($Text)) { "$($note.Line):$($note.Column):$($note.Severity):$($note.Rule)" } } @($Case.text)
        ConvertTo-NoteShape ([string[]]@($checked)) | Should -BeExactly (ConvertTo-NoteShape (ConvertTo-NoteText $Case.check)) -Because 'checking'
    }
}

Describe 'Shared cases: expanding' {
    It '<Name>' -ForEach $expandCases {
        $result = Invoke-InJsonModule { param($Value) $counter = [int[]]@(0); , @([LdoJsonText]::Expand($Value, $counter), $counter[0]) } @(, $Case.value)
        ConvertTo-Shape $result[0] | Should -BeExactly (ConvertTo-Shape $Case.expanded)
        $result[1] | Should -Be $Case.count
    }
}

Describe 'Shared cases: field paths' {
    It '<Name>' -ForEach $pathCases {
        if (-not $Case.Contains('error')) {
            $found = Get-LdoJsonValue -InputObject $Case.document -Field $Case.path -Detailed
            $matches = foreach ($match in $found) { [ordered]@{ path = $match.Path; value = $match.Value } }
            ConvertTo-Shape @($matches) | Should -BeExactly (ConvertTo-Shape $Case.matches)
            $display = Invoke-InJsonModule { param($Path) [LdoFieldPath]::Display([LdoFieldPath]::Parse($Path)) } @($Case.path)
            $display | Should -BeExactly $Case.display
        }
        elseif ([string]::Equals($Case.error.kind, 'syntax')) {
            $message = { Get-LdoJsonValue -InputObject $Case.document -Field $Case.path } | Should -Throw -PassThru
            $at = [regex]::Match($message.Exception.Message, 'at character (\d+)')
            $character = if ($at.Success) { [int]$at.Groups[1].Value } else { $null }
            $character | Should -Be $Case.error.character
        }
        else {
            $thrown = { Get-LdoJsonValue -InputObject $Case.document -Field $Case.path } | Should -Throw -PassThru
            $thrown.Exception.Message | Should -BeExactly "$($Case.error.message): $($Case.error.hint)"
        }
    }
}

Describe 'Shared cases: merging' {
    It '<Name>' -ForEach $mergeCases {
        $options = @{ Patch = [string]::Equals($Case.mode, 'patch'); Strict = [bool]($Case.Contains('strict') -and $Case.strict) }
        if ($Case.Contains('lists')) { $options.Lists = $Case.lists }
        if ($Case.Contains('error')) {
            $thrown = { $Case.documents | Merge-LdoJson @options } | Should -Throw -PassThru
            $thrown.Exception.Reason | Should -BeExactly $Case.error
            if ([string]::Equals($Case.error, 'strict')) {
                ($thrown.Exception.Unknown | ForEach-Object Path) -join ',' | Should -BeExactly ($Case.unknown -join ',')
            }
            return
        }
        $merged = $Case.documents | Merge-LdoJson @options
        ConvertTo-Shape $merged | Should -BeExactly (ConvertTo-Shape $Case.result)
        if ($Case.Contains('changes')) {
            $changes = foreach ($change in ($Case.documents | Merge-LdoJson @options -Changes)) {
                [ordered]@{ path = $change.Path; change = $change.Change; from = $change.From; to = $change.To; document = $change.Document }
            }
            ConvertTo-Shape @($changes) | Should -BeExactly (ConvertTo-Shape $Case.changes)
        }
    }
}

Describe 'ConvertFrom-LdoJson' {
    BeforeAll {
        $folder = Join-Path $TestDrive 'read'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
    }

    It 'keeps keys that differ only in case, in order, and strings as strings' {
        $document = ConvertFrom-LdoJson -Content '{"b": 1, "a": 2, "A": 3, "when": "2026-12-04T10:00:00Z"}'
        @($document.Keys) | Should -Be @('b', 'a', 'A', 'when')
        $document['A'] | Should -Be 3
        $document['when'] | Should -BeOfType [string]
    }

    It 'keeps every digit of a big number' {
        (ConvertFrom-LdoJson -Content '[12345678901234567890]')[0] | Should -BeOfType [System.Numerics.BigInteger]
    }

    It 'writes each document as one object, a list included' {
        $documents = @(ConvertFrom-LdoJson -Content "[1, 2]`n{`"a`": 1}")
        $documents.Count | Should -Be 2
        $documents[0].Count | Should -Be 2
    }

    It 'joins lines piped in' {
        $document = '{', '  "a": 1', '}' | ConvertFrom-LdoJson
        $document['a'] | Should -Be 1
    }

    It 'refuses nearly JSON, saying where and that -Repair fixes it' {
        { ConvertFrom-LdoJson -Content "{`n  // note`n  `"a`": 1`n}" } |
            Should -Throw -ExpectedMessage 'content: not JSON: Expecting property name enclosed in double quotes at line 2, column 3 (-Repair fixes comments, and notes each fix)'
    }

    It 'says when more is wrong than -Repair fixes' {
        { ConvertFrom-LdoJson -Content '{"a": 1,,}' } | Should -Throw -ExpectedMessage '*but more than that is wrong: Test-LdoJson lists it all)'
    }

    It 'repairs, logging each fix with its place' {
        InModuleScope LibreDevOpsHelpers.Json {
            Mock Write-LdoLog {}
            $document = ConvertFrom-LdoJson -Content "{name: 'web01', on: True,}" -Repair
            $document['name'] | Should -BeExactly 'web01'
            $document['on'] | Should -BeTrue
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'INFO' -and $Message -ceq 'content:1:2: quoted the key name' }
            Should -Invoke Write-LdoLog -ParameterFilter { $Message -ceq 'content:1:25: removed a trailing comma' }
        }
    }

    It 'warns of a key given twice' {
        InModuleScope LibreDevOpsHelpers.Json {
            Mock Write-LdoLog {}
            ConvertFrom-LdoJson -Content '{"a": 1, "a": 2}' | Out-Null
            Should -Invoke Write-LdoLog -ParameterFilter { $Level -eq 'WARN' -and $Message -like 'content:1:10: the key "a" again*' }
        }
    }

    It 'expands JSON held in a string' {
        $document = ConvertFrom-LdoJson -Content '{"definition": "{\"actions\": {\"a\": 1}}"}' -Expand
        $document['definition']['actions']['a'] | Should -Be 1
    }

    It 'reads a file, naming it in errors' {
        $file = Join-Path $folder 'bad.json'
        Set-Content -LiteralPath $file -Value '{"a": NaN}' -NoNewline
        { ConvertFrom-LdoJson -Path $file } | Should -Throw -ExpectedMessage "${file}: not JSON: NaN at line 1, column 7, which JSON cannot hold (-Repair fixes NaN and Infinity, and notes each fix)"
        { ConvertFrom-LdoJson -Path (Join-Path $folder 'none.json') } | Should -Throw -ExpectedMessage 'no such file:*'
    }

    It 'refuses nothing at all' {
        { ConvertFrom-LdoJson -Content '  ' } | Should -Throw -ExpectedMessage 'content: the input is empty'
    }
}

Describe 'Repair-LdoJson' {
    It 'returns the text repaired, and otherwise as written' {
        $text = "// exported`n{name: 'web01', ratio: NaN, tags: ['a',],}{`"next`": 1}"
        Repair-LdoJson -Content $text | Should -BeExactly " `n{`"name`": `"web01`", `"ratio`": null, `"tags`": [`"a`"]}`n{`"next`": 1}"
    }

    It 'refuses what repairing cannot fix, saying where' {
        { Repair-LdoJson -Content '{"a": maybe}' } | Should -Throw -ExpectedMessage 'content: not JSON, even repaired: Expecting value at line 1, column 7'
    }
}

Describe 'Test-LdoJson' {
    BeforeAll {
        $folder = Join-Path $TestDrive 'check'
        New-Item -ItemType Directory -Path (Join-Path $folder 'nested') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'ok.json') -Value '{"a": 1}' -NoNewline
        Set-Content -LiteralPath (Join-Path $folder 'nested' 'messy.json') -Value "{`n  // note`n  `"a`": 1, `"a`": 2`n}" -NoNewline
        Set-Content -LiteralPath (Join-Path $folder 'notes.txt') -Value 'not json' -NoNewline
    }

    It 'lists each problem under a folder with its file and place' {
        $found = @(Test-LdoJson -Path $folder)
        $found.Count | Should -Be 2
        $found[0].File | Should -BeLike '*messy.json'
        "$($found[0].Line):$($found[0].Column) $($found[0].Severity) $($found[0].Rule)" | Should -BeExactly '2:3 error comment'
        "$($found[1].Line):$($found[1].Column) $($found[1].Severity) $($found[1].Rule)" | Should -BeExactly '3:11 warning duplicate-key'
    }

    It 'answers -Quiet with whether it passed, -Strict counting warnings' {
        Test-LdoJson -Content '{"a": 1}' -Quiet | Should -BeTrue
        Test-LdoJson -Content '{"a": 1,}' -Quiet | Should -BeFalse
        Test-LdoJson -Content '{"a": 1, "A": 2}' -Quiet | Should -BeTrue
        Test-LdoJson -Content '{"a": 1, "A": 2}' -Quiet -Strict | Should -BeFalse
    }

    It 'sees a byte order mark' {
        (Test-LdoJson -Content "$([char]0xFEFF){}").Rule | Should -BeExactly 'byte-order-mark'
    }

    It 'refuses a folder with no JSON in it' {
        $empty = Join-Path $TestDrive 'empty'
        New-Item -ItemType Directory -Path $empty -Force | Out-Null
        { Test-LdoJson -Path $empty } | Should -Throw -ExpectedMessage "no .json files under $empty"
    }
}

Describe 'Get-LdoJsonValue' {
    BeforeAll {
        $rule = Join-Path $TestDrive 'rule.json'
        Set-Content -LiteralPath $rule -Value '{"query": "DeviceProcessEvents\n| take 1", "alert": {"mitre": [{"tactic": "Execution"}, {"tactic": "Persistence"}]}}' -NoNewline
    }

    It 'gives text as it is' {
        Get-LdoJsonValue -Path $rule -Field query | Should -BeExactly "DeviceProcessEvents`n| take 1"
    }

    It 'gives each item''s value, with -Detailed its own path and file' {
        Get-LdoJsonValue -Path $rule -Field 'alert.mitre[].tactic' | Should -Be @('Execution', 'Persistence')
        $last = Get-LdoJsonValue -Path $rule -Field 'alert.mitre[-1]' -Detailed
        $last.Path | Should -BeExactly 'alert.mitre[1]'
        $last.File | Should -BeExactly $rule
    }

    It 'says what is there when nothing is' {
        { Get-LdoJsonValue -Path $rule -Field qurey } | Should -Throw -ExpectedMessage 'nothing at qurey: the document is an object with: query, alert'
    }

    It 'refuses a path it cannot read, before reading anything' {
        { Get-LdoJsonValue -Content 'not json' -Field 'a..b' } | Should -Throw -ExpectedMessage "cannot read the field path 'a..b' at character 2*"
    }

    It 'reads objects already read, ConvertFrom-Json''s included' {
        '{"a": {"b": [1, 2]}}' | ConvertFrom-Json | Get-LdoJsonValue -Field 'a.b[1]' | Should -Be 2
    }

    It 'reaches inside JSON held in a string with -Expand' {
        Get-LdoJsonValue -Content '{"d": "{\"x\": 1}"}' -Field 'd.x' -Expand | Should -Be 1
    }
}

Describe 'Merge-LdoJson' {
    BeforeAll {
        $base = Join-Path $TestDrive 'base.json'
        $prod = Join-Path $TestDrive 'prod.json'
        $typo = Join-Path $TestDrive 'typo.json'
        Set-Content -LiteralPath $base -Value '{"rule": {"frequency": "PT1H", "severity": "medium"}, "actions": [{"name": "a", "v": 1}]}' -NoNewline
        Set-Content -LiteralPath $prod -Value '{"rule": {"frequency": "PT0S"}, "actions": [{"name": "a", "v": 2}, {"name": "b", "v": 3}]}' -NoNewline
        Set-Content -LiteralPath $typo -Value '{"rule": {"frequncy": "PT0S"}}' -NoNewline
    }

    It 'lays each file over the last' {
        $merged = Merge-LdoJson -Path $base, $prod
        $merged['rule']['frequency'] | Should -BeExactly 'PT0S'
        $merged['rule']['severity'] | Should -BeExactly 'medium'
        $merged['actions'].Count | Should -Be 2
    }

    It 'merges lists by a key' {
        $merged = Merge-LdoJson -Path $base, $prod -Lists by-key=name
        ($merged['actions'] | ForEach-Object { "$($_['name'])=$($_['v'])" }) -join ',' | Should -BeExactly 'a=2,b=3'
    }

    It 'refuses with -Strict a key nothing before had, naming its file' {
        { Merge-LdoJson -Path $base, $prod, $typo -Strict } |
            Should -Throw -ExpectedMessage "1 key(s) the documents before had not got: ${typo}: adds rule.frequncy, which nothing before had. Check each for spelling*"
    }

    It 'lists what each file changed' {
        $changes = @(Merge-LdoJson -Path $base, $prod -Changes)
        $changes[0].Path | Should -BeExactly 'rule.frequency'
        $changes[0].Change | Should -BeExactly 'changed'
        $changes[0].File | Should -BeExactly $prod
    }

    It 'takes a list of documents as a parameter, or documents piped' {
        $merged = Merge-LdoJson -InputObject @{ a = 1 }, @{ b = 2 }
        @($merged.Keys) | Should -Be @('a', 'b')
        ([ordered]@{ a = 1 }, [ordered]@{ a = $null }) | Merge-LdoJson -Patch | ForEach-Object { $_.Count } | Should -Be 0
    }

    It 'refuses a folder' {
        { Merge-LdoJson -Path $TestDrive } | Should -Throw -ExpectedMessage '*is a folder: Merge-LdoJson takes files, in the order they apply'
    }

    It 'refuses a list mode it has not got' {
        { Merge-LdoJson -Path $base, $prod -Lists sideways } | Should -Throw -ExpectedMessage "cannot merge lists by 'sideways'*"
    }
}
