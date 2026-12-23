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
    $script:patchCases = @(Get-SharedCase json-patch)
    $script:schemaCases = @(Get-SharedCase json-schema | Where-Object { $_.Case.Contains('json') })
    $script:refusalCases = @(Get-SharedCase json-schema | Where-Object { $_.Case.Contains('refused') })
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # A value as the cases compare it: key order kept, numbers by value, and true never 1.
    function ConvertTo-Shape($Value) {
        if ($null -eq $Value) { return 'null' }
        if ($Value -is [bool]) { return "b:$Value" }
        if ($Value -is [string]) { return 's:' + ($Value | ConvertTo-Json -Compress) }
        if ($Value -is [System.Collections.IDictionary]) {
            $parts = foreach ($key in $Value.get_Keys()) { ($key | ConvertTo-Json -Compress) + '=' + (ConvertTo-Shape $Value[$key]) }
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

    # The messages a schema gives a value, both as JSON text.
    function Get-SchemaMessage([string]$Schema, [string]$Value) {
        Invoke-InJsonModule {
            param($Schema, $Value)
            $checker = [LdoJsonSchema]::new([LdoJsonText]::Parse($Schema, $false).Documents[0], 'test.schema.json')
            foreach ($problem in $checker.Check([LdoJsonText]::Parse($Value, $false).Documents[0])) { $problem.Message }
        } @($Schema, $Value)
    }

    # The message of the error a script throws.
    function Get-ThrownMessage([scriptblock]$Script) {
        try { & $Script } catch { return $_.Exception.Message }
        return 'nothing thrown'
    }
}

Describe 'Json module surface' {
    It 'exports <_>' -ForEach @('ConvertFrom-LdoJson', 'Repair-LdoJson', 'Test-LdoJson', 'Get-LdoJsonValue', 'Merge-LdoJson', 'Read-LdoJsonSchema', 'Invoke-LdoJsonPatch', 'Get-LdoJsonPlace') {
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

    It 'reads what is nested deep, and refuses what is nested deeper than anything written by hand or tool' {
        $document = ConvertFrom-LdoJson -Content ('{"a": [' * 250 + '1' + ']}' * 250)
        $document['a'][0]['a'][0]['a'].Count | Should -Be 1
        { ConvertFrom-LdoJson -Content ('[' * 100000) } | Should -Throw -ExpectedMessage 'content: not JSON: maps and lists nested more than 500 deep at line 1, column 501'
        { ConvertFrom-LdoJson -Content ('[' * 499 + '}') } | Should -Throw -ExpectedMessage 'content: not JSON: Expecting value at line 1, column 500'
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

Describe 'Shared cases: JSON Schema' {
    BeforeAll {
        $schemas = (ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'json-schema.json')).schemas
    }

    It '<Name>' -ForEach $schemaCases {
        $found = @(Invoke-InJsonModule {
                param($Document, $Name, $Text)
                $schema = [LdoJsonSchema]::new($Document, $Name)
                foreach ($note in [LdoJsonText]::Check($Text, $schema)) { "$($note.Line):$($note.Column):$($note.Severity):$($note.Rule): $($note.Message)" }
            } @($schemas[$Case.schema], $Case.schema, $Case.json)) -join "`n"
        $wanted = @(foreach ($note in $Case.notes) { "$($note[0]):$($note[1]):$($note[2]):$($note[3]): $($note[4])" }) -join "`n"
        [string]::Equals($found, $wanted) | Should -BeTrue -Because "it found:`n$found`nand the case wants:`n$wanted"
    }

    It 'refuses: <Name>' -ForEach $refusalCases {
        $refused = Invoke-InJsonModule {
            param($Document, $Name)
            try { $null = [LdoJsonSchema]::new($Document, $Name) } catch { return [LdoJsonText]::Cause($_.Exception) }
        } @($schemas[$Case.schema], $Case.schema)
        $refused.GetType().Name | Should -BeExactly 'LdoJsonSchemaError'  # the class is the module's: not a type name here
        "$($refused.Message) | $($refused.Hint)" | Should -BeExactly "$($Case.refused) | $($Case.hint)"
    }
}

Describe 'Read-LdoJsonSchema' {
    It 'reads a schema from a file, whose Check says what a document breaks of it' {
        $file = Join-Path $TestDrive 'rule.schema.json'
        Set-Content -LiteralPath $file -Value '{"properties": {"tags": {"items": {"type": "string"}}}}' -NoNewline
        $schema = Read-LdoJsonSchema -Path $file
        $problems = @($schema.Check((ConvertFrom-LdoJson -Content '{"tags": ["a", 5]}')))
        $problems.Count | Should -Be 1
        "$($problems[0].Path -join '/') $($problems[0].Key) $($problems[0].Severity) $($problems[0].Rule)" | Should -BeExactly 'tags/1 False error schema-type'
        $problems[0].Message | Should -BeExactly 'tags[1]: should be text, but is the number 5'
    }

    It 'refuses a schema that is not one JSON document: <Name>' -ForEach @(
        @{ Name = 'empty'; Text = ''; Message = 'cannot read the schema s.json: the input is empty' }
        @{ Name = 'not-json'; Text = '{'; Message = 'cannot read the schema s.json: not JSON: Expecting property name enclosed in double quotes at line 1, column 2' }
        @{ Name = 'two-documents'; Text = "{`"a`": 1}`n{`"b`": 2}`n"; Message = 'cannot read the schema s.json: it holds more than one document' }
    ) {
        Get-ThrownMessage { Read-LdoJsonSchema -Content $Text -Name s.json } | Should -BeExactly $Message
    }

    It 'says in its message what to do about a schema it cannot use' {
        $message = Get-ThrownMessage { Read-LdoJsonSchema -Content '{"properties": {"a": {"$ref": "other.json"}}}' -Name s.json }
        $message | Should -BeExactly 'cannot use the schema s.json: the reference other.json, to another file or a URL, which is not read here (#/properties/a/$ref) (copy what it names into this schema''s $defs, and refer to it there)'
    }
}

Describe 'Checking against a JSON Schema' {
    It 'reads a reference as a JSON pointer with its escapes' {
        $schema = '{"$defs": {"a/b": {"type": "string"}, "c~d": {"type": "integer"}, "e f": {"const": 1}},
            "allOf": [{"minimum": 3}],
            "properties": {"slash": {"$ref": "#/$defs/a~1b"}, "tilde": {"$ref": "#/$defs/c~0d"},
                "space": {"$ref": "#/$defs/e%20f"}, "item": {"$ref": "#/allOf/0"}, "root": {"$ref": "#"}}}'
        Get-SchemaMessage $schema '{"slash": 1, "tilde": "x", "space": 2, "item": 1, "root": 2}' | Should -BeExactly @(
            'slash: should be text, but is the number 1'
            'tilde: should be a whole number, but is the text x'
            'space: should be 1, but is the number 2'
            'item: 1 is less than 3'
            'root: 2 is less than 3'
        )
    }

    It 'refuses a reference that names nothing in the schema: <_>' -ForEach @(
        '{"allOf": [true], "properties": {"a": {"$ref": "#/allOf/1"}}}'
        '{"properties": {"a": {"$ref": "#/properties/a/type/x"}}}'
    ) {
        Get-ThrownMessage { Read-LdoJsonSchema -Content $_ } | Should -BeLike '*names nothing in the schema*'
    }

    It 'lets a schema''s own $id end in a hash' {
        $schema = '{"$id": "https://example.org/s.json#", "$defs": {"n": {"type": "integer"}},
            "properties": {"a": {"$ref": "https://example.org/s.json#/$defs/n"}}}'
        Get-SchemaMessage $schema '{"a": "x"}' | Should -BeExactly 'a: should be a whole number, but is the text x'
    }

    It 'passes over unknown keywords and annotations' {
        Get-SchemaMessage '{"title": "T", "format": "email", "x-custom": {"type": 5}, "default": 1}' '"not an email"' | Should -BeNullOrEmpty
    }

    It 'tells a value of one choice the choice' {
        Get-SchemaMessage '{"enum": ["on"]}' '"off"' | Should -BeExactly 'the document: should be "on", but is the text "off"'
    }

    It 'names the key meant, the first of the nearest within a third of its letters: <Word>' -ForEach @(
        @{ Word = 'Severity'; Names = @('severity', 'status'); Meant = 'severity' }
        @{ Word = 'sevrity'; Names = @('severity'); Meant = 'severity' }
        @{ Word = 'sev'; Names = @('severity'); Meant = $null }
        @{ Word = 'Ab'; Names = @('ac', 'ab'); Meant = 'ab' }
        @{ Word = 'a'; Names = @('b', 'c'); Meant = 'b' }
        @{ Word = 'zz'; Names = @('severity'); Meant = $null }
    ) {
        $properties = @(foreach ($name in $Names) { "`"$name`": true" }) -join ', '
        $message = Get-SchemaMessage "{`"properties`": {$properties}, `"additionalProperties`": false}" "{`"$Word`": 1}"
        if ($Meant) { $message | Should -BeLike "*did you mean $Meant`?" } else { $message | Should -Not -BeLike '*did you mean*' }
    }

    It 'counts a whole number as whole, and multiples by whole numbers' {
        Get-SchemaMessage '{"type": "integer", "multipleOf": 5}' '10.0' | Should -BeNullOrEmpty
        Get-SchemaMessage '{"multipleOf": 2}' '3.5' | Should -BeExactly 'the document: 3.5 is not a multiple of 2'
        $infinite = Invoke-InJsonModule {
            [LdoJsonSchema]::new([ordered]@{ type = 'integer' }, 's').Check([double]::PositiveInfinity).Message
        } @()
        $infinite | Should -BeExactly 'the document: should be a whole number, but is the number .inf'
    }

    It 'tells true from 1, and finds maps alike in any order' {
        Get-SchemaMessage '{"const": 1}' 'true' | Should -BeExactly 'the document: should be 1, but is true'
        Get-SchemaMessage '{"const": 1}' '1.0' | Should -BeNullOrEmpty
        Get-SchemaMessage '{"const": {"a": 1, "b": [1, 2]}}' '{"b": [1, 2.0], "a": 1}' | Should -BeNullOrEmpty
        Get-SchemaMessage '{"const": [1, 2]}' '[1]' | Should -Not -BeNullOrEmpty
        Get-SchemaMessage '{"uniqueItems": true}' '[1, true, "1", {"a": 1}, {"a": true}]' | Should -BeNullOrEmpty
    }

    It 'gives the problems of the form that fits best, with fewest problems' {
        Get-SchemaMessage '{"anyOf": [{"minimum": 3}, {"type": "string"}, false]}' '1' | Should -BeExactly 'the document: 1 is less than 3'
        Get-SchemaMessage '{"oneOf": [{"type": "integer", "minimum": 3}, {"type": "integer", "maximum": 0}]}' '1' | Should -BeExactly 'the document: 1 is less than 3'
    }

    It 'tells a value no form takes by its type every type' {
        Get-SchemaMessage '{"anyOf": [false, {"type": ["string", "null"]}, {"type": "string"}]}' '5' | Should -BeExactly 'the document: should be text or null, but is the number 5'
    }

    It 'says needs one of only when the forms only name required keys' {
        Get-SchemaMessage '{"anyOf": [{"required": ["a", "b"]}, {"required": ["c"], "title": "C"}]}' '{}' | Should -BeExactly 'the document: needs one of a and b or c'
        Get-SchemaMessage '{"anyOf": [{"required": ["a"]}, {"required": ["c"], "minProperties": 2}]}' '{}' | Should -BeExactly 'the document: has no a, which it needs'
        Get-SchemaMessage '{"anyOf": [{"required": ["a"]}, true, {"required": []}]}' '{}' | Should -BeNullOrEmpty
    }

    It 'says nothing for an if with no branch for its answer' {
        Get-SchemaMessage '{"if": {"type": "string"}, "then": {"minLength": 2}}' '5' | Should -BeNullOrEmpty
        Get-SchemaMessage '{"if": {"type": "string"}, "then": {"minLength": 2}}' '"a"' | Should -BeExactly 'the document: a has 1 character, fewer than the 2 it needs'
        Get-SchemaMessage '{"if": {"type": "string"}, "else": {"minimum": 2}}' '"a"' | Should -BeNullOrEmpty
    }

    It 'warns of a deprecated key with no description alone' {
        $problems = @(Invoke-InJsonModule {
                [LdoJsonSchema]::new([ordered]@{ properties = [ordered]@{ old = [ordered]@{ deprecated = $true } } }, 's').Check([ordered]@{ old = 1 })
            } @())
        "$($problems.Severity) $($problems.Key) $($problems.Message)" | Should -BeExactly 'warning True old: is deprecated'
    }

    It 'reads a description as one line with no final full stop' {
        Get-SchemaMessage '{"type": "string", "description": "  Two\n   lines.  "}' '1' | Should -BeExactly 'the document: should be text, but is the number 1 (Two lines)'
        Get-SchemaMessage '{"type": "string", "description": " . "}' '1' | Should -BeExactly 'the document: should be text, but is the number 1'
    }

    It 'reads a pattern as ECMA 262 reads it: <Pattern>' -ForEach @(
        @{ Pattern = '^a\\$$'; Text = '"a$"'; Matches = $true }
        @{ Pattern = '^[$]$'; Text = '"$"'; Matches = $true }
        @{ Pattern = '^a$'; Text = '"a\n"'; Matches = $false }
        @{ Pattern = '(?<=a)b'; Text = '"ab"'; Matches = $true }
        @{ Pattern = '(?<!a)b'; Text = '"ab"'; Matches = $false }
        @{ Pattern = '\\b\u00e9'; Text = '"\u00e9"'; Matches = $false }  # \b and \w are ASCII, as ECMA's are
        @{ Pattern = '[^a]$'; Text = '"b"'; Matches = $true }
    ) {
        $passes = -not (Get-SchemaMessage "{`"pattern`": `"$Pattern`"}" $Text)
        $passes | Should -Be $Matches
    }

    It 'reads a Unicode category as the characters in it: <Pattern> and <Text>' -ForEach @(
        @{ Pattern = '^[\\p{L}][\\p{L}0-9._]*$'; Text = '"\u00e91.x"'; Matches = $true }
        @{ Pattern = '^[\\p{L}][\\p{L}0-9._]*$'; Text = '"1x"'; Matches = $false }
        @{ Pattern = '^[\\p{L}][\\p{L}0-9._]*$'; Text = '"ab-"'; Matches = $false }
        @{ Pattern = '^\\p{Lu}+$'; Text = '"\u00c9A"'; Matches = $true }
        @{ Pattern = '^\\p{Lu}+$'; Text = '"\u00c9a"'; Matches = $false }
        @{ Pattern = '^\\P{L}+$'; Text = '"12"'; Matches = $true }
        @{ Pattern = '^\\P{L}+$'; Text = '"1a"'; Matches = $false }
    ) {
        $passes = -not (Get-SchemaMessage "{`"pattern`": `"$Pattern`"}" $Text)
        $passes | Should -Be $Matches
    }

    # A letter past U+FFFF (U+1D49C) and an emoji (U+1F600), each one character and not two.
    It 'counts a character past U+FFFF as one: <Pattern> and <Text>' -ForEach @(
        @{ Pattern = '^\\p{L}$'; Text = '"\ud835\udc9c"'; Matches = $true }
        @{ Pattern = '^[\\p{Lu}x]{2}$'; Text = '"x\ud835\udc9c"'; Matches = $true }
        @{ Pattern = '^\\p{L}$'; Text = '"\ud83d\ude00"'; Matches = $false }
        @{ Pattern = '^\\P{L}$'; Text = '"\ud83d\ude00"'; Matches = $true }
        @{ Pattern = '^\\P{L}$'; Text = '"\ud835\udc9c"'; Matches = $false }
        @{ Pattern = '\\p{C}'; Text = '"\ud83d\ude00"'; Matches = $false }
        @{ Pattern = '^\\p{Co}$'; Text = '"\udbc0\udc00"'; Matches = $true }
        @{ Pattern = '\\p{Co}'; Text = '"\ud83d\ude00"'; Matches = $false }
        @{ Pattern = '^.$'; Text = '"\ud83d\ude00"'; Matches = $true }
        @{ Pattern = '^\ue000[^\ue000]$'; Text = '"\ue000\ud83d\ude00"'; Matches = $true }
    ) {
        $passes = -not (Get-SchemaMessage "{`"pattern`": `"$Pattern`"}" $Text)
        $passes | Should -Be $Matches
    }

    It 'refuses what is not a Unicode category, or \P in a class: <_>' -ForEach @('[\\P{L}]', '\\p{Q}', '\\p{Lq}', '\\p{IsGreek}', '\\p{l}', '\\pL', '\\p') {
        Get-ThrownMessage { Read-LdoJsonSchema -Content "{`"pattern`": `"$_`"}" } | Should -BeLike '*, which cannot be read as a regular expression here (#/pattern)'
    }

    It 'names a misspelt key by the names propertyNames lists' {
        $schema = '{"type": "object", "properties": {"name": {"type": "string"}, "version": {"const": "v1.9"}},
            "propertyNames": {"enum": ["name", "version", "$schema"]}}'
        Get-SchemaMessage $schema '{"name": "x", "versoin": "v1.9"}' | Should -BeExactly 'versoin: not a key here: did you mean version?'
        Get-SchemaMessage $schema '{"name": "x", "version": "v1.9", "$schema": "s"}' | Should -BeNullOrEmpty
    }

    It 'reads the names propertyNames lists through a reference' {
        $schema = '{"definitions": {"keys": {"enum": ["aa", "bb"]}}, "propertyNames": {"$ref": "#/definitions/keys"}}'
        Get-SchemaMessage $schema '{"aa": 1, "cc": 2}' | Should -BeExactly 'cc: not a key here (the keys here are aa and bb)'
    }

    It 'checks each name by any other propertyNames, placed at its key' {
        $schema = Read-LdoJsonSchema -Content '{"propertyNames": {"pattern": "^[a-z]+$", "maxLength": 3}}'
        $problems = @($schema.Check((ConvertFrom-LdoJson -Content '{"ok": 1, "Bad": 2, "long": 3}')))
        @($problems | ForEach-Object { "$($_.Path -join '/') $($_.Key) $($_.Rule)" }) | Should -BeExactly @('Bad True schema-pattern', 'long True schema-length')
    }

    It 'tells a key additionalProperties refuses once' {
        @(Get-SchemaMessage '{"properties": {"a": {}}, "additionalProperties": false, "propertyNames": {"enum": ["a"]}}' '{"b": 1}').Count | Should -Be 1
    }

    It 'reads dependencies as key names or a schema: <Value>' -ForEach @(
        @{ Value = '{"a": 1, "b": 2}'; Message = $null }
        @{ Value = '{"b": 2}'; Message = $null }
        @{ Value = '{"a": 1}'; Message = 'a: needs b beside it' }
        @{ Value = '{"c": "x"}'; Message = 'c: should be a number, but is the text x' }
        @{ Value = '{"c": 1}'; Message = $null }
    ) {
        Get-SchemaMessage '{"dependencies": {"a": ["b"], "c": {"properties": {"c": {"type": "number"}}}}}' $Value | Should -BeExactly $Message
    }

    It 'refuses dependencies it cannot read: <Text>' -ForEach @(
        @{ Text = '["a"]'; Message = 'cannot use the schema content: dependencies that is not a map (#/dependencies)' }
        @{ Text = '{"a": ["b", 1]}'; Message = 'cannot use the schema content: a dependency that is not a list of key names (#/dependencies/a)' }
        @{ Text = '{"a": 1}'; Message = 'cannot use the schema content: not a schema (a map, or true or false) (#/dependencies/a)' }
    ) {
        Get-ThrownMessage { Read-LdoJsonSchema -Content "{`"dependencies`": $Text}" } | Should -BeExactly $Message
    }
}

Describe 'Test-LdoJson -SchemaPath' {
    BeforeAll {
        $schemaFile = Join-Path $TestDrive 'rule.schema.json'
        Set-Content -LiteralPath $schemaFile -NoNewline -Value @'
{
  "type": "object",
  "additionalProperties": false,
  "required": ["name"],
  "properties": {
    "name": {"type": "string"},
    "status": {"enum": ["enabled", "disabled"]},
    "old": {"deprecated": true, "description": "Use status instead."}
  }
}
'@
        $rules = Join-Path $TestDrive 'rules'
        New-Item -ItemType Directory -Path $rules -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $rules 'rule.json') -Value "{`n  `"name`": 5,`n  `"statuss`": `"enabled`"`n}`n" -NoNewline
    }

    It 'places each problem at the key or value at fault' {
        $found = @(Test-LdoJson -Path $rules -SchemaPath $schemaFile | ForEach-Object { "$(Split-Path -Leaf $_.File) $($_.Line):$($_.Column) $($_.Severity) $($_.Rule): $($_.Message)" })
        $found | Should -BeExactly @(
            'rule.json 2:11 error schema-type: name: should be text, but is the number 5'
            'rule.json 3:3 error schema-unknown-key: statuss: not a key here: did you mean status?'
        )
    }

    It 'warns of what the schema marks deprecated, which only -Strict fails' {
        Test-LdoJson -Content '{"name": "a", "old": 1}' -SchemaPath $schemaFile -Quiet | Should -BeTrue
        Test-LdoJson -Content '{"name": "a", "old": 1}' -SchemaPath $schemaFile -Quiet -Strict | Should -BeFalse
        (Test-LdoJson -Content '{"name": "a", "old": 1}' -SchemaPath $schemaFile).Message | Should -BeExactly 'old: is deprecated (Use status instead)'
    }

    It 'checks against the schema only JSON it can read' {
        @(Test-LdoJson -Content '{"name": 5,}' -SchemaPath $schemaFile).Rule | Should -BeExactly @('trailing-comma')
    }

    It 'refuses a schema it cannot use, before checking anything' {
        $bad = Join-Path $TestDrive 'bad.schema.json'
        Set-Content -LiteralPath $bad -Value '{"unevaluatedProperties": false}' -NoNewline
        Get-ThrownMessage { Test-LdoJson -Path $rules -SchemaPath $bad } | Should -BeLike "cannot use the schema $bad*unevaluatedProperties*"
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

Describe 'Get-LdoJsonPlace' {
    It 'places each value, and each key, at its line and column' {
        $places = Get-LdoJsonPlace -Content "{`n  `"a`": [1, {`"b`": `"x`"}]`n}"
        $places.At(@('a', 1, 'b'), $false) | Should -Be @(2, 18)
        $places.At(@('a', 1, 'b'), $true) | Should -Be @(2, 13)
        $places.At(@('a', 0), $true) | Should -Be @(2, 9) # a list item's key is the item
        $places.At(@(), $false) | Should -Be @(1, 1)
    }

    It 'gives nothing for a path the text does not have' {
        $places = Get-LdoJsonPlace -Content '{"a": [1]}'
        $places.At(@('b'), $false) | Should -BeNullOrEmpty
        $places.At(@('a', 1), $false) | Should -BeNullOrEmpty
    }

    It 'places in each document of several' {
        $places = Get-LdoJsonPlace -Content "{`"a`": 1}`n{`"a`": 2}"
        $places.At(@('a'), $false, 1) | Should -Be @(2, 7)
    }

    It 'counts a pair of surrogates as one column, and no byte order mark' {
        $places = Get-LdoJsonPlace -Content "`u{FEFF}{`"e`": `"`u{1F600}`", `"f`": 1}"
        $places.At(@('f'), $false) | Should -Be @(1, 17)
    }

    It 'refuses text that is not JSON, saying where' {
        { Get-LdoJsonPlace -Content '{"a": }' } | Should -Throw '*line 1, column 7*'
    }
}

Describe 'Invoke-LdoJsonPatch' {
    # The shared cases, each patch given already read; a refused patch, and a patch that
    # applies, both leave the document given as it was.
    It '<Name>' -ForEach $patchCases {
        $before = ConvertTo-Shape $Case.document
        if ($Case.Contains('refused')) {
            $thrown = { Invoke-LdoJsonPatch -InputObject $Case.document -Patch $Case.patch } | Should -Throw -PassThru
            $thrown.Exception.Message | Should -BeExactly $Case.refused
            $thrown.Exception.Hint | Should -BeExactly $Case.hint
        }
        else {
            $patched = Invoke-LdoJsonPatch -InputObject $Case.document -Patch $Case.patch
            ConvertTo-Shape $patched | Should -BeExactly (ConvertTo-Shape $Case.result)
        }
        ConvertTo-Shape $Case.document | Should -BeExactly $before
    }

    Context 'files and the pipeline' {
        BeforeAll {
            $folder = Join-Path $TestDrive 'patch'
            New-Item -ItemType Directory -Path $folder -Force | Out-Null
            $rule = Join-Path $folder 'rule.json'
            Set-Content -LiteralPath $rule -Value '{"name": "rule", "tags": ["a"], "severity": "Low"}'
            $changes = Join-Path $folder 'prod.patch.json'
            Set-Content -LiteralPath $changes -Value '[{"op": "test", "path": "/severity", "value": "Low"}, {"op": "add", "path": "/tags/-", "value": "prod"}]'
        }

        It 'reads the document and the changes from files' {
            $patched = Invoke-LdoJsonPatch -Path $rule -PatchPath $changes
            $patched.tags -join ',' | Should -BeExactly 'a,prod'
            $patched.severity | Should -BeExactly 'Low'
        }

        It 'patches each document piped to it, hashtables and ConvertFrom-Json objects too' {
            $patch = @(@{ op = 'replace'; path = '/severity'; value = 'High' })
            $patched = @(@{ severity = 'Low' }, ('{"severity": "Medium"}' | ConvertFrom-Json)) | Invoke-LdoJsonPatch -Patch $patch
            $patched.Count | Should -Be 2
            $patched | ForEach-Object { $_['severity'] | Should -BeExactly 'High' }
        }

        It 'gives a document that is a list back whole' {
            $patched = Invoke-LdoJsonPatch -InputObject @(1, 2) -Patch @(@{ op = 'add'; path = '/0'; value = 0 })
            ConvertTo-Shape $patched | Should -BeExactly '[n:0,n:1,n:2]'
        }

        It 'refuses -Patch with -PatchPath, and neither' {
            { Invoke-LdoJsonPatch -Path $rule -Patch @() -PatchPath $changes } | Should -Throw '*one of them*'
            { Invoke-LdoJsonPatch -Path $rule } | Should -Throw '*one of them*'
        }

        It 'refuses a file holding more than one document' {
            $lines = Join-Path $folder 'two.json'
            Set-Content -LiteralPath $lines -Value "{`"a`": 1}`n{`"a`": 2}"
            { Invoke-LdoJsonPatch -Path $lines -PatchPath $changes } | Should -Throw '*holds 2 documents*'
            { Invoke-LdoJsonPatch -Path $rule -PatchPath $lines } | Should -Throw '*holds 2 documents*'
        }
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
