Set-StrictMode -Version Latest

# JSON as people and tools really write it: read strictly, repaired, checked, values got out of
# it by path, and merged. The twin of the ldo CLI's core.json_text, core.field_paths and
# core.json_merge (libre-devops/ldo-cli). The cases in tests/shared are the contract both meet:
# change a case in ldo-cli first, copy it here, and make both meet it.
#
# JSON objects are read as ordered dictionaries that are case-sensitive, as JSON's keys are
# (ConvertFrom-Json refuses keys that differ only in case), strings stay strings (no dates), and
# numbers are [long], [System.Numerics.BigInteger] or [double]. The work is done in classes,
# whose methods return lists whole where a function would unroll them.

class LdoJsonNote {
    # Something found in, or done to, JSON text: where (line and column in the text as given,
    # from 1, the column in characters), how much it matters (error, warning or fixed), which
    # rule, and what it means.
    [int]$Line
    [int]$Column
    [string]$Severity
    [string]$Rule
    [string]$Message

    LdoJsonNote([int]$line, [int]$column, [string]$severity, [string]$rule, [string]$message) {
        $this.Line = $line
        $this.Column = $column
        $this.Severity = $severity
        $this.Rule = $rule
        $this.Message = $message
    }
}

class LdoJsonError : System.FormatException {
    # Text that is not JSON. Repairable names the rules it breaks that repairing fixes, and
    # Complete says whether that is all that is wrong. Empty is set when there is no text.
    [string[]]$Repairable = @()
    [bool]$Complete
    [bool]$Empty

    LdoJsonError([string]$message) : base($message) {}
}

class LdoJsonReadError : System.Exception {
    # Where a strict read stopped, as an offset in the text it read.
    [int]$Offset
    [string]$Reason

    LdoJsonReadError([string]$reason, [int]$offset) : base($reason) {
        $this.Reason = $reason
        $this.Offset = $offset
    }
}

class LdoJsonNonFinite : System.Exception {
    # NaN or Infinity, which JSON cannot hold, met while reading strictly.
    [string]$Word

    LdoJsonNonFinite([string]$word) : base($word) {
        $this.Word = $word
    }
}

class LdoJsonRunTogether : System.Exception {
    # A second document on the line the one before it ended, met while reading strictly.
    [int]$Offset

    LdoJsonRunTogether([int]$offset) : base('run together') {
        $this.Offset = $offset
    }
}

class LdoJsonTokens {
    # The text as tokens, in three arrays side by side: kind, text and offset.
    static [regex]$Pattern = [regex]::new(@'
(?<space>\s+)
|(?<comment>//[^\n]*|/\*.*?\*/)
|(?<string>"(?:[^"\\\n]|\\.)*")
|(?<quoted>'(?:[^'\\\n]|\\.)*')
|(?<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)
|(?<word>-?[A-Za-z_$][A-Za-z0-9_$]*)
|(?<punct>[{}\[\]:,])
|(?<other>.)
'@, 'IgnorePatternWhitespace, Singleline')
    static [string[]]$Kinds = @('space', 'comment', 'string', 'quoted', 'number', 'word', 'punct', 'other')

    [string[]]$Kind
    [string[]]$Text
    [int[]]$Offset
    [int]$Count

    LdoJsonTokens([string]$text) {
        $found = [LdoJsonTokens]::Pattern.Matches($text)
        $this.Count = $found.Count
        $this.Kind = [string[]]::new($this.Count)
        $this.Text = [string[]]::new($this.Count)
        $this.Offset = [int[]]::new($this.Count)
        $groups = [int[]]::new(8)
        for ($k = 0; $k -lt 8; $k++) {
            $groups[$k] = [LdoJsonTokens]::Pattern.GroupNumberFromName([LdoJsonTokens]::Kinds[$k])
        }
        for ($i = 0; $i -lt $this.Count; $i++) {
            $match = $found[$i]
            $this.Text[$i] = $match.Value
            $this.Offset[$i] = $match.Index
            for ($k = 0; $k -lt 8; $k++) {
                if ($match.Groups[$groups[$k]].Success) {
                    $this.Kind[$i] = [LdoJsonTokens]::Kinds[$k]
                    break
                }
            }
        }
    }
}

class LdoJsonLines {
    # Offsets in a text as lines and columns, counted from 1, a column in characters (a pair
    # of surrogates is one), as Python counts them.
    [int[]]$Starts
    [string]$Text
    [bool]$Astral

    LdoJsonLines([string]$text) {
        $found = [System.Collections.Generic.List[int]]::new()
        $found.Add(0)
        $at = $text.IndexOf([char]10)
        while ($at -ge 0) {
            $found.Add($at + 1)
            $at = $text.IndexOf([char]10, $at + 1)
        }
        $this.Starts = $found.ToArray()
        $this.Text = $text
        $this.Astral = $text -cmatch '[\ud800-\udfff]'
    }

    [int[]] At([int]$offset) {
        $index = [Array]::BinarySearch($this.Starts, $offset)
        $line = if ($index -ge 0) { $index + 1 } else { -bnot $index }
        $start = $this.Starts[$line - 1]
        $column = $offset - $start + 1
        if ($this.Astral) {
            for ($i = $start + 1; $i -lt $offset; $i++) {
                if ([char]::IsLowSurrogate($this.Text[$i]) -and [char]::IsHighSurrogate($this.Text[$i - 1])) {
                    $column--
                }
            }
        }
        return @($line, $column)
    }
}

class LdoJsonReader {
    # Reads documents one after another, strictly, from tokens, and notices a key given twice.
    [LdoJsonTokens]$Tokens
    [string]$Text
    [int]$At
    [int]$End
    [bool]$Duplicates
    # The most maps and lists a value may be in: what goes through them by calling itself runs out
    # of stack at some depth, which ends the process.
    static [int]$DepthLimit = 500

    LdoJsonReader([string]$text) {
        $this.Text = $text
        $this.Tokens = [LdoJsonTokens]::new($text)
    }

    # Each document as @(value, start, end). With runTogether set, a document starting on the
    # line the one before it ended is refused, as reading strictly does.
    [System.Collections.Generic.List[object]] Documents([bool]$runTogether) {
        $found = [System.Collections.Generic.List[object]]::new()
        $this.SkipSpace()
        $previous = -1
        while ($this.At -lt $this.Tokens.Count) {
            $start = $this.Tokens.Offset[$this.At]
            if ($runTogether -and $previous -ge 0 -and $this.Text.IndexOf([char]10, $previous, $start - $previous) -lt 0) {
                throw [LdoJsonRunTogether]::new($start)
            }
            $entry = [object[]]::new(3)
            $entry[0] = $this.Value()
            $entry[1] = $start
            $entry[2] = $this.End
            $found.Add($entry)
            $previous = $this.End
            $this.SkipSpace()
        }
        return $found
    }

    [void] SkipSpace() {
        while ($this.At -lt $this.Tokens.Count -and $this.Tokens.Kind[$this.At] -ceq 'space') {
            $space = $this.Tokens.Text[$this.At]
            $other = [regex]::Match($space, '[^ \t\r\n]')
            if ($other.Success) {
                throw [LdoJsonReadError]::new('Expecting value', $this.Tokens.Offset[$this.At] + $other.Index)
            }
            $this.At++
        }
    }

    [int] Here() {
        if ($this.At -lt $this.Tokens.Count) { return $this.Tokens.Offset[$this.At] }
        return $this.Text.Length
    }

    [bool] Is([string]$punct) {
        return $this.At -lt $this.Tokens.Count -and $this.Tokens.Kind[$this.At] -ceq 'punct' -and
        $this.Tokens.Text[$this.At] -ceq $punct
    }

    [void] Take() {
        $this.End = $this.Tokens.Offset[$this.At] + $this.Tokens.Text[$this.At].Length
        $this.At++
    }

    # A value, and all that is in it. The maps and lists it is inside are kept in a list, not by a
    # method calling itself, so that text of any depth is read, or refused, in the same stack.
    [object] Value() {
        $open = [System.Collections.Generic.Stack[object]]::new()
        $keys = [System.Collections.Generic.Stack[string]]::new()
        while ($true) {
            $value = $null
            if ($this.Is('{') -or $this.Is('[')) {
                if ($open.Count -ge [LdoJsonReader]::DepthLimit) {
                    throw [LdoJsonReadError]::new("maps and lists nested more than $([LdoJsonReader]::DepthLimit) deep", $this.Here())
                }
                $isMap = $this.Is('{')
                $this.Take()
                $this.SkipSpace()
                if ($isMap) { $value = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal) }
                else { $value = [System.Collections.Generic.List[object]]::new() }
                if (-not $this.Is($(if ($isMap) { '}' } else { ']' }))) {
                    $open.Push($value)
                    if ($isMap) { $keys.Push($this.Key()) }
                    continue
                }
                $this.Take()
                if (-not $isMap) { $value = $value.ToArray() }
            }
            else { $value = $this.Scalar() }

            # Put the value where it goes, and then each map or list that it ends.
            while ($true) {
                if ($open.Count -eq 0) { return $value }
                $into = $open.Peek()
                $isMap = $into -is [System.Collections.IDictionary]
                if ($isMap) {
                    $key = $keys.Pop()
                    if ($into.Contains($key)) { $this.Duplicates = $true }
                    $into[$key] = $value
                }
                else { $into.Add($value) }
                $this.SkipSpace()
                if ($this.Is(',')) {
                    $this.Take()
                    $this.SkipSpace()
                    if ($isMap) { $keys.Push($this.Key()) }
                    break
                }
                if (-not $this.Is($(if ($isMap) { '}' } else { ']' }))) { throw [LdoJsonReadError]::new("Expecting ',' delimiter", $this.Here()) }
                $this.Take()
                [void]$open.Pop()
                if ($isMap) { $value = $into } else { $value = $into.ToArray() }
            }
        }
        throw [LdoJsonReadError]::new('Expecting value', $this.Here())
    }

    # A map's next key, and the colon after it.
    [string] Key() {
        if ($this.At -ge $this.Tokens.Count -or $this.Tokens.Kind[$this.At] -cne 'string') {
            throw [LdoJsonReadError]::new('Expecting property name enclosed in double quotes', $this.Here())
        }
        $key = [LdoJsonReader]::DecodeString($this.Tokens.Text[$this.At], $this.Tokens.Offset[$this.At])
        $this.Take()
        $this.SkipSpace()
        if (-not $this.Is(':')) { throw [LdoJsonReadError]::new("Expecting ':' delimiter", $this.Here()) }
        $this.Take()
        $this.SkipSpace()
        return $key
    }

    # A value that is not a map or a list.
    [object] Scalar() {
        if ($this.At -ge $this.Tokens.Count) { throw [LdoJsonReadError]::new('Expecting value', $this.Text.Length) }
        $kind = $this.Tokens.Kind[$this.At]
        $token = $this.Tokens.Text[$this.At]
        $offset = $this.Tokens.Offset[$this.At]
        if ($kind -ceq 'string') {
            $this.Take()
            return [LdoJsonReader]::DecodeString($token, $offset)
        }
        if ($kind -ceq 'number') {
            $this.Take()
            return [LdoJsonReader]::Number($token)
        }
        if ($kind -ceq 'word') {
            if ($token -ceq 'true') { $this.Take(); return $true }
            if ($token -ceq 'false') { $this.Take(); return $false }
            if ($token -ceq 'null') { $this.Take(); return $null }
            if ([LdoJsonWalk]::NonFinite -ccontains $token) { throw [LdoJsonNonFinite]::new($token) }
        }
        if ($kind -ceq 'other' -and $token -ceq '"') {
            throw [LdoJsonReadError]::new('Unterminated string starting at', $offset)
        }
        throw [LdoJsonReadError]::new('Expecting value', $offset)
    }

    static [object] Number([string]$token) {
        $invariant = [System.Globalization.CultureInfo]::InvariantCulture
        if ($token.IndexOfAny([char[]]'.eE') -lt 0) {
            [long]$small = 0
            if ([long]::TryParse($token, [System.Globalization.NumberStyles]::AllowLeadingSign, $invariant, [ref]$small)) {
                return $small
            }
            return [System.Numerics.BigInteger]::Parse($token, $invariant)
        }
        return [double]::Parse($token, [System.Globalization.NumberStyles]::Float, $invariant)
    }

    # A string token (quotes and all) as the text it holds. The offset places an error.
    static [string] DecodeString([string]$token, [int]$offset) {
        $inner = $token.Substring(1, $token.Length - 2)
        $control = [regex]::Match($inner, '[\x00-\x1f]')
        if ($control.Success) {
            throw [LdoJsonReadError]::new('Invalid control character at', $offset + 1 + $control.Index)
        }
        if ($inner.IndexOf([char]92) -lt 0) { return $inner }
        foreach ($escape in [regex]::Matches($inner, '\\(u[0-9a-fA-F]{4}|.)', 'Singleline')) {
            $code = $escape.Groups[1].Value
            if ($code.Length -ne 5 -and '"\/bfnrt'.IndexOf($code[0]) -lt 0) {
                throw [LdoJsonReadError]::new('Invalid \escape', $offset + 1 + $escape.Index)
            }
        }
        return [regex]::Replace($inner, '\\(u[0-9a-fA-F]{4}|.)', [System.Text.RegularExpressions.MatchEvaluator] {
                param($found)
                $code = $found.Groups[1].Value
                if ($code.Length -eq 5) { return [string][char][System.Convert]::ToInt32($code.Substring(1), 16) }
                switch -CaseSensitive ($code) {
                    'b' { return [string][char]8 }
                    'f' { return [string][char]12 }
                    'n' { return [string][char]10 }
                    'r' { return [string][char]13 }
                    't' { return [string][char]9 }
                }
                return $code
            }, 'Singleline')
    }
}

class LdoJsonRepair {
    # One thing repairing changes: where, by which rule, said as done and as a problem.
    [int]$Line
    [int]$Column
    [string]$Rule
    [string]$Done
    [string]$Wrong

    LdoJsonRepair([int[]]$at, [string]$rule, [string]$done, [string]$wrong) {
        $this.Line = $at[0]
        $this.Column = $at[1]
        $this.Rule = $rule
        $this.Done = $done
        $this.Wrong = $wrong
    }

    [LdoJsonNote] Fixed() { return [LdoJsonNote]::new($this.Line, $this.Column, 'fixed', $this.Rule, $this.Done) }

    [LdoJsonNote] Problem() { return [LdoJsonNote]::new($this.Line, $this.Column, 'error', $this.Rule, $this.Wrong) }
}

class LdoJsonWalk {
    # One pass over the text's tokens: the repaired text, piece by piece with the token each
    # came from, and each repair made.
    static [string[]]$NonFinite = @('NaN', 'Infinity', '-Infinity')
    static [string[]]$ValueWords = @('true', 'false', 'null', 'True', 'False', 'None', 'undefined', 'NaN', 'Infinity', '-Infinity')
    static [string[]]$ValueKinds = @('string', 'quoted', 'number', 'word')

    [LdoJsonTokens]$Tokens
    [LdoJsonLines]$Lines
    [System.Collections.Generic.List[LdoJsonRepair]]$Repairs
    [System.Collections.Generic.List[string]]$Written
    [System.Collections.Generic.List[int]]$From
    [System.Collections.Generic.List[string]]$Depth
    [int]$EndedLine

    LdoJsonWalk([string]$text) {
        $this.Tokens = [LdoJsonTokens]::new($text)
        $this.Lines = [LdoJsonLines]::new($text)
        $this.Repairs = [System.Collections.Generic.List[LdoJsonRepair]]::new()
        $this.Written = [System.Collections.Generic.List[string]]::new()
        $this.From = [System.Collections.Generic.List[int]]::new()
        $this.Depth = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $this.Tokens.Count; $i++) {
            $this.Token($i)
        }
    }

    # The text with every repair made.
    [string] Text() { return [string]::Concat($this.Written) }

    # The rules the repairs follow, each once, in the order first met.
    [string[]] Rules() {
        $seen = [System.Collections.Generic.List[string]]::new()
        foreach ($repair in $this.Repairs) {
            if (-not $seen.Contains($repair.Rule)) { $seen.Add($repair.Rule) }
        }
        return $seen.ToArray()
    }

    # Where an offset in the repaired text was in the text as given.
    [int[]] Original([int]$position) {
        if ($this.Written.Count -eq 0) { return @(1, 1) }
        $starts = [int[]]::new($this.Written.Count)
        $total = 0
        for ($i = 0; $i -lt $this.Written.Count; $i++) {
            $starts[$i] = $total
            $total += $this.Written[$i].Length
        }
        $index = [Array]::BinarySearch($starts, $position)
        if ($index -lt 0) { $index = (-bnot $index) - 1 }
        $index = [Math]::Max($index, 0)
        $token = $this.From[$index]
        $inside = [Math]::Min($position - $starts[$index], [Math]::Max($this.Tokens.Text[$token].Length - 1, 0))
        return $this.Lines.At($this.Tokens.Offset[$token] + $inside)
    }

    # Keys given twice in one object, and unless duplicatesOnly, keys that differ only in case.
    [System.Collections.Generic.List[LdoJsonNote]] KeyNotes([bool]$duplicatesOnly) {
        $notes = [System.Collections.Generic.List[LdoJsonNote]]::new()
        $objects = [System.Collections.Generic.List[object]]::new()
        for ($i = 0; $i -lt $this.Tokens.Count; $i++) {
            $kind = $this.Tokens.Kind[$i]
            $text = $this.Tokens.Text[$i]
            if ($kind -ceq 'punct' -and ($text -ceq '{' -or $text -ceq '[')) {
                $keys = $null
                if ($text -ceq '{') { $keys = [System.Collections.Generic.Dictionary[string, string[]]]::new([System.StringComparer]::Ordinal) }
                $objects.Add($keys)
            }
            elseif ($kind -ceq 'punct' -and ($text -ceq '}' -or $text -ceq ']')) {
                if ($objects.Count -gt 0) { $objects.RemoveAt($objects.Count - 1) }
            }
            elseif ($objects.Count -gt 0 -and $null -ne $objects[$objects.Count - 1] -and $this.IsKey($i)) {
                $note = $this.Seen($objects[$objects.Count - 1], $i)
                if ($null -ne $note) { $notes.Add($note) }
            }
        }
        if (-not $duplicatesOnly) { return $notes }
        $only = [System.Collections.Generic.List[LdoJsonNote]]::new()
        foreach ($note in $notes) {
            if ($note.Rule -ceq 'duplicate-key') { $only.Add($note) }
        }
        return $only
    }

    [LdoJsonNote] Seen([System.Collections.Generic.Dictionary[string, string[]]]$keys, [int]$index) {
        $key = [LdoJsonWalk]::KeyText($this.Tokens.Kind[$index], $this.Tokens.Text[$index])
        $folded = $key.ToLowerInvariant()
        $at = $this.Lines.At($this.Tokens.Offset[$index])
        if (-not $keys.ContainsKey($folded)) {
            $keys[$folded] = @($key, "line $($at[0]), column $($at[1])")
            return $null
        }
        $first = $keys[$folded][0]
        $firstAt = $keys[$folded][1]
        if ([string]::Equals($first, $key)) {
            $message = "the key `"$key`" again (first at $firstAt): a reader keeps one, most often the last, and says nothing"
            return [LdoJsonNote]::new($at[0], $at[1], 'warning', 'duplicate-key', $message)
        }
        $message = "the key `"$key`" differs from `"$first`" (at $firstAt) only in case: PowerShell's ConvertFrom-Json refuses that"
        return [LdoJsonNote]::new($at[0], $at[1], 'warning', 'case-only-key', $message)
    }

    [void] Token([int]$index) {
        $kind = $this.Tokens.Kind[$index]
        $text = $this.Tokens.Text[$index]
        $scalar = $this.IsScalar($index)
        if ($this.Depth.Count -eq 0 -and ($scalar -or ($kind -ceq 'punct' -and ($text -ceq '{' -or $text -ceq '[')))) {
            $this.StartsDocument($index)
        }
        if ($kind -ceq 'comment') {
            $this.Fix($index, 'comment', 'removed a comment', 'a comment: JSON has none')
            $this.Write(' ', $index)  # keeps the tokens either side of it apart
        }
        elseif ($kind -ceq 'quoted') {
            $this.Fix($index, 'single-quote', 'double-quoted a single-quoted string', 'a single-quoted string: JSON strings take double quotes')
            $this.Write([LdoJsonWalk]::DoubleQuoted($text), $index)
        }
        elseif ($kind -ceq 'word') {
            $this.Word($index)
        }
        elseif ($kind -ceq 'punct') {
            $this.Punct($index)
        }
        else {
            $this.Write($text, $index)
        }
        if ($scalar -and $this.Depth.Count -eq 0) {
            $this.EndedLine = $this.Lines.At($this.Tokens.Offset[$index])[0]
        }
    }

    [void] StartsDocument([int]$index) {
        if ($this.EndedLine -gt 0 -and $this.Lines.At($this.Tokens.Offset[$index])[0] -eq $this.EndedLine) {
            $this.Fix($index, 'run-together', 'split documents run together on one line', 'a second document on the line the one before it ended')
            $this.Write("`n", $index)  # so the repaired text is one document to a line
        }
    }

    [void] Word([int]$index) {
        $word = $this.Tokens.Text[$index]
        $literal = [LdoJsonWalk]::Literal($word)
        if ($this.Depth.Count -gt 0 -and $this.Depth[$this.Depth.Count - 1] -ceq '{' -and $this.IsKey($index)) {
            $this.Fix($index, 'bare-key', "quoted the key $word", "the key $word is unquoted")
            $this.Write('"' + $word + '"', $index)
        }
        elseif ($literal -cne '') {
            $this.Fix($index, 'literal', "$word became $literal", "$word is not JSON, which writes $literal")
            $this.Write($literal, $index)
        }
        elseif ([LdoJsonWalk]::NonFinite -ccontains $word) {
            $this.Fix($index, 'non-finite', "$word became null", "$word, which JSON cannot hold")
            $this.Write('null', $index)
        }
        else {
            $this.Write($word, $index)
        }
    }

    [void] Punct([int]$index) {
        $text = $this.Tokens.Text[$index]
        if ($text -ceq ',') {
            $next = $this.Next($index)
            if ($next -ceq '}' -or $next -ceq ']') {
                $this.Fix($index, 'trailing-comma', 'removed a trailing comma', 'a trailing comma')
                return
            }
        }
        $this.Write($text, $index)
        if ($text -ceq '{' -or $text -ceq '[') {
            $this.Depth.Add($text)
        }
        elseif (($text -ceq '}' -or $text -ceq ']') -and $this.Depth.Count -gt 0) {
            $this.Depth.RemoveAt($this.Depth.Count - 1)
            if ($this.Depth.Count -eq 0) { $this.EndedLine = $this.Lines.At($this.Tokens.Offset[$index])[0] }
        }
    }

    [bool] IsKey([int]$index) {
        return [LdoJsonWalk]::ValueKinds -ccontains $this.Tokens.Kind[$index] -and $this.Next($index) -ceq ':'
    }

    # Whether a token is a whole value: a string, a number, or a word that is one.
    [bool] IsScalar([int]$index) {
        $kind = $this.Tokens.Kind[$index]
        if ($kind -ceq 'word') { return [LdoJsonWalk]::ValueWords -ccontains $this.Tokens.Text[$index] }
        return $kind -ceq 'string' -or $kind -ceq 'quoted' -or $kind -ceq 'number'
    }

    # The next token that is not space or a comment, as text; empty at the end.
    [string] Next([int]$index) {
        for ($i = $index + 1; $i -lt $this.Tokens.Count; $i++) {
            $kind = $this.Tokens.Kind[$i]
            if ($kind -cne 'space' -and $kind -cne 'comment') { return $this.Tokens.Text[$i] }
        }
        return ''
    }

    [void] Write([string]$text, [int]$index) {
        $this.Written.Add($text)
        $this.From.Add($index)
    }

    [void] Fix([int]$index, [string]$rule, [string]$done, [string]$wrong) {
        $this.Repairs.Add([LdoJsonRepair]::new($this.Lines.At($this.Tokens.Offset[$index]), $rule, $done, $wrong))
    }

    # Bare words other languages write for JSON's own: repairing writes JSON's. Empty if not one
    # (a method that returns a string cannot return null).
    static [string] Literal([string]$word) {
        if ($word -ceq 'True') { return 'true' }
        if ($word -ceq 'False') { return 'false' }
        if ($word -ceq 'None' -or $word -ceq 'undefined') { return 'null' }
        return ''
    }

    # A single-quoted string as JSON writes it: \' is a quote, a bare " is escaped, and an
    # escape JSON has not got loses its backslash, as JavaScript reads it.
    static [string] DoubleQuoted([string]$text) {
        $inner = $text.Substring(1, $text.Length - 2)
        $swapped = [regex]::Replace($inner, '\\.|"', [System.Text.RegularExpressions.MatchEvaluator] {
                param($found)
                $part = $found.Value
                if ($part -ceq '"') { return '\"' }
                if ($part[1] -ceq [char]39) { return [string][char]39 }
                if ('"\/bfnrtu'.IndexOf($part[1]) -ge 0) { return $part }
                return [string]$part[1]
            }, 'Singleline')
        return '"' + $swapped + '"'
    }

    # A key as a reader sees it once its quotes and escapes are gone.
    static [string] KeyText([string]$kind, [string]$text) {
        $asJson = if ($kind -ceq 'quoted') { [LdoJsonWalk]::DoubleQuoted($text) } else { $text }
        if ($kind -cne 'string' -and $kind -cne 'quoted') { return $asJson }
        try {
            return [LdoJsonReader]::DecodeString($asJson, 0)
        }
        catch {
            return $asJson.Substring(1, $asJson.Length - 2)
        }
    }
}

class LdoJsonOpen {
    # An object or array being read, for placing what is in it: where it is, and what of it has
    # been read.
    [object[]]$Path
    [bool]$IsObject
    [int]$Items
    [bool]$HasKey
    [string]$Key
    [int]$KeyAt

    LdoJsonOpen([object[]]$path, [bool]$isObject) {
        $this.Path = $path
        $this.IsObject = $isObject
    }
}

class LdoJsonPlaces {
    # Where each key and value in valid JSON starts, as offsets, by Where(document, path): the
    # key's and the value's (for a list item or a document, both its own). A key given twice is
    # placed where it was given last, as the value read is the last.
    [System.Collections.Generic.Dictionary[string, int[]]]$Found = [System.Collections.Generic.Dictionary[string, int[]]]::new([System.StringComparer]::Ordinal)
    [System.Collections.Generic.List[LdoJsonOpen]]$Open = [System.Collections.Generic.List[LdoJsonOpen]]::new()
    [int]$Document = -1

    LdoJsonPlaces([LdoJsonTokens]$tokens) {
        for ($i = 0; $i -lt $tokens.Count; $i++) {
            $text = $tokens.Text[$i]
            if ($tokens.Kind[$i] -cne 'space' -and $text -cne ':' -and $text -cne ',') { $this.Token($text, $tokens.Offset[$i]) }
        }
    }

    static [string] Where([int]$document, [object[]]$path) {
        return "$document|" + [LdoJsonSchema]::PathKey($path)
    }

    [void] Token([string]$text, [int]$offset) {
        if ($text -ceq '}' -or $text -ceq ']') {
            $this.Open.RemoveAt($this.Open.Count - 1)
            return
        }
        $inside = $null
        if ($this.Open.Count -gt 0) { $inside = $this.Open[$this.Open.Count - 1] }
        if ($null -ne $inside -and $inside.IsObject -and -not $inside.HasKey) {
            $inside.Key = [LdoJsonReader]::DecodeString($text, $offset)
            $inside.KeyAt = $offset
            $inside.HasKey = $true
            return
        }
        $path = [object[]]@()
        $keyAt = $offset
        if ($null -eq $inside) {
            $this.Document++
        }
        elseif ($inside.HasKey) {
            $path = [LdoJsonSchema]::Extended($inside.Path, $inside.Key)
            $keyAt = $inside.KeyAt
            $inside.HasKey = $false
        }
        else {
            $path = [LdoJsonSchema]::Extended($inside.Path, $inside.Items)
            $inside.Items++
        }
        $this.Found[[LdoJsonPlaces]::Where($this.Document, $path)] = [int[]]@($keyAt, $offset)
        if ($text -ceq '{' -or $text -ceq '[') { $this.Open.Add([LdoJsonOpen]::new($path, $text -ceq '{')) }
    }
}

class LdoJsonPlaceMap {
    # Where each key and value of valid JSON text starts, to place what is said of one: the twin
    # of the ldo CLI's core.json_text.Places. A byte order mark is not counted, as Check counts
    # none.
    hidden [LdoJsonPlaces]$Places
    hidden [LdoJsonLines]$Lines

    LdoJsonPlaceMap([string]$text) {
        if ([LdoJsonText]::HasBom($text)) { $text = $text.Substring(1) }
        # Only valid JSON has places to name: anything else throws, saying where it is not JSON.
        [void][LdoJsonText]::ParseStrict($text)
        $walk = [LdoJsonWalk]::new($text)
        $this.Places = [LdoJsonPlaces]::new($walk.Tokens)
        $this.Lines = $walk.Lines
    }

    # The line and column (from 1) of the value at the path (keys and item numbers) in the
    # text's first document, or of its key (a list item's key is the item); null for a path the
    # text does not have.
    [int[]] At([object[]]$path, [bool]$key) {
        return $this.At($path, $key, 0)
    }

    # The same in the document numbered from 0.
    [int[]] At([object[]]$path, [bool]$key, [int]$document) {
        $written = $null
        if (-not $this.Places.Found.TryGetValue([LdoJsonPlaces]::Where($document, $path), [ref]$written)) { return $null }
        $offset = $written[1]
        if ($key) { $offset = $written[0] }
        return $this.Lines.At($offset)
    }
}

class LdoJsonText {
    # Reading (strictly or repaired), checking and expanding: core.json_text's parse, check and
    # expand.

    # The exception thrown, under the MethodInvocationException PowerShell wraps around one
    # thrown from a method a method called.
    static [System.Exception] Cause([System.Exception]$exception) {
        while ($exception -is [System.Management.Automation.MethodInvocationException] -and $null -ne $exception.InnerException) {
            $exception = $exception.InnerException
        }
        return $exception
    }
    # Whether the text starts with a byte order mark. Not String.StartsWith, which compares by
    # culture, where the mark is ignorable and so starts every string.
    static [bool] HasBom([string]$text) {
        return $text.Length -gt 0 -and $text[0] -eq [char]0xFEFF
    }

    static [System.Collections.Specialized.OrderedDictionary]$Repairable = [ordered]@{
        'comment' = 'comments'
        'trailing-comma' = 'trailing commas'
        'single-quote' = 'single-quoted strings'
        'bare-key' = 'unquoted keys'
        'literal' = "Python's True, False and None, and JavaScript's undefined"
        'non-finite' = 'NaN and Infinity'
        'run-together' = 'documents run together on one line'
    }

    # Every document in the text, and the notes on them (repairs made, and warnings), as an
    # object with Documents, Notes and (repaired) Text. Throws LdoJsonError.
    static [object] Parse([string]$text, [bool]$repair) {
        if ([LdoJsonText]::HasBom($text)) { $text = $text.Substring(1) }
        if ($text.Trim().Length -eq 0) {
            $empty = [LdoJsonError]::new('the input is empty')
            $empty.Empty = $true
            throw $empty
        }
        if ($repair) { return [LdoJsonText]::ParseRepaired($text) }
        return [LdoJsonText]::ParseStrict($text)
    }

    static [object] ParseStrict([string]$text) {
        $reader = [LdoJsonReader]::new($text)
        $found = $null
        try {
            $found = $reader.Documents($true)
        }
        catch [LdoJsonReadError] {
            $at = [LdoJsonLines]::new($text).At([LdoJsonText]::Cause($_.Exception).Offset)
            throw [LdoJsonText]::NotJson("not JSON: $([LdoJsonText]::Cause($_.Exception).Reason) at line $($at[0]), column $($at[1])", [LdoJsonWalk]::new($text))
        }
        catch [LdoJsonNonFinite] {
            throw [LdoJsonText]::NonFiniteError($text, [LdoJsonText]::Cause($_.Exception).Word)
        }
        catch [LdoJsonRunTogether] {
            $at = [LdoJsonLines]::new($text).At([LdoJsonText]::Cause($_.Exception).Offset)
            $message = "not JSON: a second document starts at line $($at[0]), column $($at[1]), on the line the one before it ended"
            throw [LdoJsonText]::NotJson($message, [LdoJsonWalk]::new($text))
        }
        $notes = [System.Collections.Generic.List[LdoJsonNote]]::new()
        if ($reader.Duplicates) { $notes = [LdoJsonWalk]::new($text).KeyNotes($true) }
        return [pscustomobject]@{ Documents = [LdoJsonText]::Values($found); Notes = $notes.ToArray(); Text = $text }
    }

    static [object] ParseRepaired([string]$text) {
        $walk = [LdoJsonWalk]::new($text)
        $repaired = $walk.Text()
        $reader = [LdoJsonReader]::new($repaired)
        $found = $null
        try {
            $found = $reader.Documents($false)
        }
        catch [LdoJsonReadError] {
            $at = $walk.Original([LdoJsonText]::Cause($_.Exception).Offset)
            throw [LdoJsonError]::new("not JSON, even repaired: $([LdoJsonText]::Cause($_.Exception).Reason) at line $($at[0]), column $($at[1])")
        }
        $notes = [System.Collections.Generic.List[LdoJsonNote]]::new()
        foreach ($repair in $walk.Repairs) { $notes.Add($repair.Fixed()) }
        if ($reader.Duplicates) { $notes.AddRange($walk.KeyNotes($true)) }
        return [pscustomobject]@{ Documents = [LdoJsonText]::Values($found); Notes = $notes.ToArray(); Text = $repaired }
    }

    # What is wrong with the text as JSON, in order: errors where it is not JSON (most of which
    # repairing fixes), and warnings where it is, but a reader may lose or refuse part of it.
    static [LdoJsonNote[]] Check([string]$text) {
        return [LdoJsonText]::Check($text, $null)
    }

    # The same, and with a schema (an LdoJsonSchema), what each document of valid JSON breaks of
    # it, each problem placed at the key or value at fault.
    static [LdoJsonNote[]] Check([string]$text, [object]$schema) {
        $notes = [System.Collections.Generic.List[LdoJsonNote]]::new()
        if ([LdoJsonText]::HasBom($text)) {
            $notes.Add([LdoJsonNote]::new(1, 1, 'warning', 'byte-order-mark', "a byte order mark: Python's json and Go's encoding/json refuse it"))
            $text = $text.Substring(1)
        }
        if ($text.Trim().Length -eq 0) {
            $notes.Add([LdoJsonNote]::new(1, 1, 'error', 'not-json', 'no JSON at all: the text is empty'))
            return $notes.ToArray()
        }
        $walk = [LdoJsonWalk]::new($text)
        foreach ($repair in $walk.Repairs) { $notes.Add($repair.Problem()) }
        $notes.AddRange([LdoJsonText]::DecodeProblems($walk))
        $notes.AddRange($walk.KeyNotes($false))
        if ($null -ne $schema -and -not [LdoJsonText]::HasError($notes)) {
            $notes.AddRange([LdoJsonText]::SchemaNotes($schema, $text, $walk))
        }
        # A stable sort, by line and then column, as Python's sorted is.
        $key = [System.Func[LdoJsonNote, long]] { param($note) [long]$note.Line * 4294967296 + $note.Column }
        return [System.Linq.Enumerable]::ToArray([System.Linq.Enumerable]::OrderBy($notes, $key))
    }

    static [bool] HasError([System.Collections.Generic.List[LdoJsonNote]]$notes) {
        foreach ($note in $notes) { if ($note.Severity -ceq 'error') { return $true } }
        return $false
    }

    static [LdoJsonNote[]] SchemaNotes([object]$schema, [string]$text, [LdoJsonWalk]$walk) {
        $places = [LdoJsonPlaces]::new($walk.Tokens)
        $documents = [LdoJsonText]::ParseStrict($text).Documents
        $notes = [System.Collections.Generic.List[LdoJsonNote]]::new()
        for ($i = 0; $i -lt $documents.Count; $i++) {
            foreach ($problem in $schema.Check($documents[$i])) {
                $written = $places.Found[[LdoJsonPlaces]::Where($i, $problem.Path)]
                $offset = $written[1]
                if ($problem.Key) { $offset = $written[0] }
                $at = $walk.Lines.At($offset)
                $notes.Add([LdoJsonNote]::new($at[0], $at[1], $problem.Severity, $problem.Rule, $problem.Message))
            }
        }
        return $notes.ToArray()
    }

    # Where the text is still not JSON once repaired: what repairing cannot fix.
    static [LdoJsonNote[]] DecodeProblems([LdoJsonWalk]$walk) {
        try {
            [void][LdoJsonReader]::new($walk.Text()).Documents($false)
        }
        catch [LdoJsonReadError] {
            $at = $walk.Original([LdoJsonText]::Cause($_.Exception).Offset)
            return @([LdoJsonNote]::new($at[0], $at[1], 'error', 'not-json', "not JSON: $([LdoJsonText]::Cause($_.Exception).Reason)"))
        }
        return @()
    }

    static [LdoJsonError] NotJson([string]$message, [LdoJsonWalk]$walk) {
        $refused = [LdoJsonError]::new($message)
        $refused.Repairable = $walk.Rules()
        $refused.Complete = $refused.Repairable.Count -gt 0 -and [LdoJsonText]::DecodeProblems($walk).Count -eq 0
        return $refused
    }

    static [LdoJsonError] NonFiniteError([string]$text, [string]$word) {
        $walk = [LdoJsonWalk]::new($text)
        $where = ''
        foreach ($repair in $walk.Repairs) {
            if ($repair.Rule -ceq 'non-finite') {
                $where = " at line $($repair.Line), column $($repair.Column)"
                break
            }
        }
        return [LdoJsonText]::NotJson("not JSON: $word$where, which JSON cannot hold", $walk)
    }

    static [object[]] Values([System.Collections.Generic.List[object]]$found) {
        $documents = [object[]]::new($found.Count)
        for ($i = 0; $i -lt $found.Count; $i++) { $documents[$i] = $found[$i][0] }
        return $documents
    }

    # The value with every string that holds a JSON object or array replaced by what it holds,
    # however deep; counter[0] counts them.
    static [object] Expand([object]$value, [int[]]$counter) {
        if ($value -is [System.Collections.IDictionary]) {
            $result = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            foreach ($key in $value.get_Keys()) { $result[[string]$key] = [LdoJsonText]::Expand($value[$key], $counter) }
            return $result
        }
        if ($value -is [System.Collections.IList]) {
            $items = [object[]]::new($value.Count)
            for ($i = 0; $i -lt $value.Count; $i++) { $items[$i] = [LdoJsonText]::Expand($value[$i], $counter) }
            return $items
        }
        if ($value -is [string]) { return [LdoJsonText]::ExpandString($value, $counter) }
        return $value
    }

    static [object] ExpandString([string]$text, [int[]]$counter) {
        $stripped = $text.Trim()
        if ($stripped.Length -lt 2) { return $text }
        $ends = [string]$stripped[0] + [string]$stripped[$stripped.Length - 1]
        if ($ends -cne '{}' -and $ends -cne '[]') { return $text }
        $found = $null
        try {
            $found = [LdoJsonReader]::new($stripped).Documents($false)
        }
        catch {
            return $text  # an ARM expression such as [concat(...)], or any other text
        }
        if ($found.Count -ne 1) { return $text }
        $counter[0]++
        return [LdoJsonText]::Expand($found[0][0], $counter)
    }
}

class LdoFieldPathError : System.ArgumentException {
    # A field path that cannot be read: Character is where (from 1), or 0 when it is empty.
    [int]$Character

    LdoFieldPathError([string]$message, [int]$character) : base($message) {
        $this.Character = $character
    }
}

class LdoFieldPathMissing : System.Exception {
    # Nothing at a path, and (Hint) what is there instead.
    [string]$Hint

    LdoFieldPathMissing([string]$message, [string]$hint) : base($message) {
        $this.Hint = $hint
    }
}

class LdoFieldStep {
    # One step of a path: a Key, an item by Index, or (neither) every item.
    [string]$Key
    [object]$Index
    [bool]$IsKey

    LdoFieldStep() {}
}

class LdoFieldMatch {
    # A value a path found, and the path that names it alone: alert.mitre[1].tactic for one
    # item of alert.mitre[].tactic.
    [string]$Path
    [object]$Value

    LdoFieldMatch([string]$path, [object]$value) {
        $this.Path = $path
        $this.Value = $value
    }
}

class LdoFieldPath {
    # Field paths: core.field_paths' parse, resolve and display.
    static [string]$Syntax = 'write a path as alert.severity, items[0], items[-1] (the last), items[].name (every ' +
    'item), or ["key.with.dots"] for a key a plain name cannot spell; . is the whole document'
    static [regex]$Part = [regex]::new(@'
\G(?:
(?<dot>\.)?(?<name>[^.\[\]\s"']+)
|\[(?<index>-?[0-9]+)\]
|\[(?<every>)\]
|\["(?<double>(?:[^"\\]|\\.)*)"\]
|\['(?<single>(?:[^'\\]|\\.)*)'\]
)
'@, 'IgnorePatternWhitespace, Singleline')
    static [regex]$PlainKey = [regex]::new('\A[^.\[\]\s"'']+\z')
    static [int]$KeysShown = 20

    static [LdoFieldStep[]] Parse([string]$path) {
        if ([string]::Equals($path.Trim(), '.')) { return @() }
        $steps = [System.Collections.Generic.List[LdoFieldStep]]::new()
        $position = 0
        while ($position -lt $path.Length) {
            $found = [LdoFieldPath]::Part.Match($path, $position)
            if (-not $found.Success -or ($steps.Count -gt 0 -and $found.Groups['name'].Success -and -not $found.Groups['dot'].Success)) {
                throw [LdoFieldPathError]::new("cannot read the field path '$path' at character $($position + 1): $([LdoFieldPath]::Syntax)", $position + 1)
            }
            $steps.Add([LdoFieldPath]::Step($found))
            $position += $found.Length
        }
        if ($steps.Count -eq 0) { throw [LdoFieldPathError]::new("the field path is empty: $([LdoFieldPath]::Syntax)", 0) }
        return $steps.ToArray()
    }

    static [LdoFieldStep] Step([System.Text.RegularExpressions.Match]$found) {
        $step = [LdoFieldStep]::new()
        if ($found.Groups['name'].Success) {
            $step.Key = $found.Groups['name'].Value
            $step.IsKey = $true
        }
        elseif ($found.Groups['index'].Success) {
            $step.Index = [System.Numerics.BigInteger]::Parse($found.Groups['index'].Value, [System.Globalization.CultureInfo]::InvariantCulture)
        }
        elseif (-not $found.Groups['every'].Success) {
            $quoted = if ($found.Groups['double'].Success) { $found.Groups['double'].Value } else { $found.Groups['single'].Value }
            $step.Key = [regex]::Replace($quoted, '\\(.)', '$1', 'Singleline')
            $step.IsKey = $true
        }
        return $step
    }

    # Every value the steps reach, in order. Where [] fans out, an item without the rest of
    # the path is passed over; LdoFieldPathMissing says when nothing at all is there, and what is.
    static [LdoFieldMatch[]] Resolve([object]$data, [LdoFieldStep[]]$steps) {
        $found = [System.Collections.Generic.List[LdoFieldMatch]]::new()
        $found.Add([LdoFieldMatch]::new('', $data))
        for ($number = 0; $number -lt $steps.Count; $number++) {
            $following = [System.Collections.Generic.List[LdoFieldMatch]]::new()
            foreach ($current in $found) { $following.AddRange([LdoFieldPath]::Take($current, $steps[$number])) }
            if ($following.Count -eq 0) {
                $taken = $steps[0..$number]
                throw [LdoFieldPathMissing]::new("nothing at $([LdoFieldPath]::Display($taken))", [LdoFieldPath]::WhatIsThere($found[0]))
            }
            $found = $following
        }
        $result = [LdoFieldMatch[]]::new($found.Count)
        for ($i = 0; $i -lt $found.Count; $i++) {
            $path = if ($found[$i].Path) { $found[$i].Path } else { '.' }
            $result[$i] = [LdoFieldMatch]::new($path, $found[$i].Value)
        }
        return $result
    }

    # The steps written as a path, the way Parse reads it.
    static [string] Display([LdoFieldStep[]]$steps) {
        $path = ''
        foreach ($step in $steps) {
            if ($step.IsKey) { $path = [LdoFieldPath]::KeyPath($path, $step.Key) }
            elseif ($null -ne $step.Index) { $path = "$path[$($step.Index)]" }
            else { $path = "$path[]" }
        }
        if ($path) { return $path }
        return '.'
    }

    static [LdoFieldMatch[]] Take([LdoFieldMatch]$current, [LdoFieldStep]$step) {
        $value = $current.Value
        if ($step.IsKey) {
            if ($value -is [System.Collections.IDictionary] -and $value.Contains($step.Key)) {
                return @([LdoFieldMatch]::new([LdoFieldPath]::KeyPath($current.Path, $step.Key), $value[$step.Key]))
            }
            return @()
        }
        if ($null -ne $step.Index) {
            if ($value -is [System.Collections.IList]) {
                $count = $value.Count
                if (-$count -le $step.Index -and $step.Index -lt $count) {
                    $position = [int]$step.Index
                    if ($position -lt 0) { $position += $count }
                    return @([LdoFieldMatch]::new("$($current.Path)[$position]", $value[$position]))
                }
            }
            return @()
        }
        $each = [System.Collections.Generic.List[LdoFieldMatch]]::new()
        if ($value -is [System.Collections.IList]) {
            for ($i = 0; $i -lt $value.Count; $i++) { $each.Add([LdoFieldMatch]::new("$($current.Path)[$i]", $value[$i])) }
        }
        elseif ($value -is [System.Collections.IDictionary]) {
            foreach ($key in $value.get_Keys()) { $each.Add([LdoFieldMatch]::new([LdoFieldPath]::KeyPath($current.Path, [string]$key), $value[$key])) }
        }
        return $each.ToArray()
    }

    # The path followed by a key: alert.severity, or alert["odd.key"] for a key a plain name
    # cannot spell. An empty path is the top of the document.
    static [string] KeyPath([string]$path, [string]$key) {
        if ([LdoFieldPath]::PlainKey.IsMatch($key)) {
            if ($path) { return "$path.$key" }
            return $key
        }
        $escaped = $key.Replace('\', '\\').Replace('"', '\"')
        return $path + '["' + $escaped + '"]'
    }

    static [string] WhatIsThere([LdoFieldMatch]$match) {
        $where = if ($match.Path) { "$($match.Path) is" } else { 'the document is' }
        $value = $match.Value
        if ($value -is [System.Collections.IDictionary]) {
            if ($value.get_Count() -eq 0) { return "$where an empty object" }
            $keys = [string[]]@($value.get_Keys())
            $shown = [System.Collections.Generic.List[string]]::new()
            for ($i = 0; $i -lt [Math]::Min($keys.Count, [LdoFieldPath]::KeysShown); $i++) { $shown.Add([LdoFieldPath]::KeyPath('', $keys[$i])) }
            $more = ''
            if ($keys.Count -gt [LdoFieldPath]::KeysShown) { $more = " and $($keys.Count - [LdoFieldPath]::KeysShown) more" }
            return "$where an object with: $($shown -join ', ')$more"
        }
        if ($value -is [System.Collections.IList]) {
            if ($value.Count -eq 0) { return "$where an empty list" }
            return "$where a list of $($value.Count): [0] to [$($value.Count - 1)], or [] for each"
        }
        $kind = 'a string'
        if ($null -eq $value) { $kind = 'null' }
        elseif ($value -is [bool]) { $kind = 'true or false' }
        elseif ([LdoJsonData]::IsNumber($value)) { $kind = 'a number' }
        return "$where $kind, with no keys or items"
    }
}

class LdoJsonData {
    # JSON values as PowerShell holds them: what kind each is, whether two are the same as JSON
    # sees it, and other objects made into JSON's.
    static [type[]]$Integers = @([int], [long], [System.Numerics.BigInteger], [short], [byte], [sbyte], [uint16], [uint32], [uint64])

    static [bool] IsNumber([object]$value) {
        if ($null -eq $value -or $value -is [bool]) { return $false }
        return $value -is [double] -or $value -is [single] -or $value -is [decimal] -or [LdoJsonData]::IsInteger($value)
    }

    static [bool] IsInteger([object]$value) {
        foreach ($type in [LdoJsonData]::Integers) { if ($value -is $type) { return $true } }
        return $false
    }

    static [string] Kind([object]$value) {
        if ($null -eq $value) { return 'null' }
        if ($value -is [bool]) { return 'boolean' }
        if ([LdoJsonData]::IsNumber($value)) { return 'number' }
        if ($value -is [string]) { return 'string' }
        if ($value -is [System.Collections.IDictionary]) { return 'object' }
        if ($value -is [System.Collections.IList]) { return 'array' }
        return 'other'
    }

    # Whether two values are equal as JSON sees it: numbers by value, true never 1, objects
    # whatever their key order, strings exactly.
    static [bool] Same([object]$left, [object]$right) {
        $kind = [LdoJsonData]::Kind($left)
        if ($kind -cne [LdoJsonData]::Kind($right)) { return $false }
        switch -CaseSensitive ($kind) {
            'null' { return $true }
            'boolean' { return $left -eq $right }
            'number' { return [LdoJsonData]::SameNumber($left, $right) }
            'string' { return [string]::Equals([string]$left, [string]$right) }  # ordinal: -ceq ignores control characters
            'object' {
                if ($left.get_Count() -ne $right.get_Count()) { return $false }
                foreach ($key in $left.get_Keys()) {
                    if (-not $right.Contains($key) -or -not [LdoJsonData]::Same($left[$key], $right[$key])) { return $false }
                }
                return $true
            }
            'array' {
                if ($left.Count -ne $right.Count) { return $false }
                for ($i = 0; $i -lt $left.Count; $i++) {
                    if (-not [LdoJsonData]::Same($left[$i], $right[$i])) { return $false }
                }
                return $true
            }
        }
        return [object]::Equals($left, $right)
    }

    # Numbers compared exactly, as Python compares an int and a float: 1 and 1.0 are the same,
    # and a big integer is not the same as the float nearest it.
    static [bool] SameNumber([object]$left, [object]$right) {
        $leftWhole = [LdoJsonData]::Whole($left)
        $rightWhole = [LdoJsonData]::Whole($right)
        if ($null -ne $leftWhole -and $null -ne $rightWhole) { return $leftWhole -eq $rightWhole }
        if ($null -ne $leftWhole -or $null -ne $rightWhole) { return $false }
        return [double]$left -eq [double]$right
    }

    # A number as a BigInteger when it is a whole one (1.0 is), or null.
    static [object] Whole([object]$value) {
        if ([LdoJsonData]::IsInteger($value)) { return [System.Numerics.BigInteger]$value }
        $real = [double]$value
        if ([double]::IsNaN($real) -or [double]::IsInfinity($real) -or [Math]::Floor($real) -ne $real) { return $null }
        return [System.Numerics.BigInteger]::new($real)
    }

    # Any object as JSON's: dictionaries and PSCustomObjects as ordered, case-sensitive
    # dictionaries, lists as arrays, all the way down.
    static [object] Convert([object]$value) {
        if ($null -eq $value) { return $null }
        if ($value -is [string] -or $value -is [bool] -or [LdoJsonData]::IsNumber($value)) { return $value }
        if ($value -is [System.Collections.IDictionary]) {
            $result = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            foreach ($key in $value.get_Keys()) { $result[[string]$key] = [LdoJsonData]::Convert($value[$key]) }
            return $result
        }
        if ($value -is [System.Management.Automation.PSCustomObject]) {
            $result = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            foreach ($property in $value.PSObject.Properties) { $result[$property.Name] = [LdoJsonData]::Convert($property.Value) }
            return $result
        }
        if ($value -is [System.Collections.IEnumerable]) {
            $items = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $value) { $items.Add([LdoJsonData]::Convert($item)) }
            return $items.ToArray()
        }
        return $value
    }
}

class LdoJsonChange {
    # One thing a document changed: Kind is added (Before is null), changed, or removed (After
    # is null). Document counts from 1, the base.
    [string]$Path
    [string]$Kind
    [object]$Before
    [object]$After
    [int]$Document

    LdoJsonChange([string]$path, [string]$kind, [object]$before, [object]$after, [int]$document) {
        $this.Path = $path
        $this.Kind = $kind
        $this.Before = $before
        $this.After = $after
        $this.Document = $document
    }
}

class LdoJsonMergeError : System.ArgumentException {
    # Merging that cannot be done. Reason names which: nothing-to-merge, lists-with-patch,
    # bad-lists or strict, when Unknown lists the keys a later document added (or deleted)
    # that the document so far had not got.
    [string]$Reason
    [LdoJsonChange[]]$Unknown = @()

    LdoJsonMergeError([string]$reason, [string]$message) : base($message) {
        $this.Reason = $reason
    }
}

class LdoJsonMerger {
    # Merging documents left to right, deeply or as a merge patch (RFC 7396): core.json_merge.
    static [string[]]$ListModes = @('replace', 'append', 'unique', 'by-key')

    [string]$ListMode = 'replace'
    [string]$ListKey
    [int]$Document = 1
    [System.Collections.Generic.List[LdoJsonChange]]$Changes = [System.Collections.Generic.List[LdoJsonChange]]::new()
    [System.Collections.Generic.List[LdoJsonChange]]$Unknown = [System.Collections.Generic.List[LdoJsonChange]]::new()

    # replace, append, unique or by-key=FIELD, as typed, into the mode and its key.
    static [string[]] ParseLists([string]$text) {
        $equals = $text.IndexOf([char]'=')
        $mode = if ($equals -ge 0) { $text.Substring(0, $equals) } else { $text }
        $key = if ($equals -ge 0) { $text.Substring($equals + 1) } else { '' }
        # Compared ordinally: PowerShell's -ceq and -ccontains ignore control characters.
        if ([string]::Equals($mode, 'by-key') -and $key -cmatch '\A[^\s.\[\]"''=]+\z') { return @('by-key', $key) }
        if ([Array]::IndexOf([LdoJsonMerger]::ListModes, $mode) -ge 0 -and -not [string]::Equals($mode, 'by-key') -and $equals -lt 0) { return @($mode, '') }
        throw [LdoJsonMergeError]::new('bad-lists', "cannot merge lists by '$text': use replace, append, unique, or by-key=FIELD (such as by-key=name)")
    }

    # The documents merged; Changes holds what each document after the base changed.
    [object] Merge([object[]]$documents, [bool]$patch, [bool]$strict) {
        if ($documents.Count -eq 0) { throw [LdoJsonMergeError]::new('nothing-to-merge', 'there is nothing to merge') }
        if ($patch -and $this.ListMode -cne 'replace') {
            throw [LdoJsonMergeError]::new('lists-with-patch', "a merge patch always replaces lists, so lists cannot be merged by $($this.ListMode)")
        }
        $result = $documents[0]
        for ($number = 1; $number -lt $documents.Count; $number++) {
            $this.Document = $number + 1
            if ($patch) { $result = $this.Patch($result, $documents[$number], '') }
            else { $result = $this.Deep($result, $documents[$number], '') }
        }
        if ($strict -and $this.Unknown.Count -gt 0) {
            $paths = foreach ($change in $this.Unknown) { "$($change.Path) (document $($change.Document))" }
            $refused = [LdoJsonMergeError]::new('strict', "$($this.Unknown.Count) key(s) the documents before had not got: $($paths -join ', ')")
            $refused.Unknown = $this.Unknown.ToArray()
            throw $refused
        }
        return $result
    }

    [object] Deep([object]$target, [object]$value, [string]$path) {
        if ($target -is [System.Collections.IDictionary] -and $value -is [System.Collections.IDictionary]) {
            $result = [LdoJsonMerger]::Copy($target)
            foreach ($key in $value.get_Keys()) {
                $where = [LdoFieldPath]::KeyPath($path, [string]$key)
                if ($result.Contains($key)) {
                    $result[$key] = $this.Deep($result[$key], $value[$key], $where)
                }
                else {
                    $this.Added($where, $value[$key])
                    $result[$key] = $value[$key]
                }
            }
            return $result
        }
        if ($target -is [System.Collections.IList] -and $value -is [System.Collections.IList] -and $this.ListMode -cne 'replace') {
            return $this.Lists($target, $value, $path)
        }
        return $this.Replaced($target, $value, $path)
    }

    [object] Patch([object]$target, [object]$value, [string]$path) {
        if ($value -isnot [System.Collections.IDictionary]) { return $this.Replaced($target, $value, $path) }
        if ($target -isnot [System.Collections.IDictionary]) { return $this.Replaced($target, [LdoJsonMerger]::WithoutNulls($value), $path) }
        $result = [LdoJsonMerger]::Copy($target)
        foreach ($key in $value.get_Keys()) {
            $where = [LdoFieldPath]::KeyPath($path, [string]$key)
            $item = $value[$key]
            if ($null -eq $item) {
                if ($result.Contains($key)) {
                    $this.Record($where, 'removed', $result[$key], $null)
                    $result.Remove($key)
                }
                else {
                    $this.Unknown.Add([LdoJsonChange]::new($where, 'removed', $null, $null, $this.Document))
                }
            }
            elseif ($result.Contains($key)) {
                $result[$key] = $this.Patch($result[$key], $item, $where)
            }
            else {
                $result[$key] = [LdoJsonMerger]::WithoutNulls($item)
                $this.Added($where, $result[$key])
            }
        }
        return $result
    }

    [object] Lists([System.Collections.IList]$target, [System.Collections.IList]$value, [string]$path) {
        if ($this.ListMode -ceq 'by-key') { return $this.ByKey($target, $value, $path) }
        $result = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $target) { $result.Add($item) }
        foreach ($item in $value) {
            if ($this.ListMode -ceq 'append' -or -not [LdoJsonMerger]::Holds($result, $item)) { $result.Add($item) }
        }
        $merged = $result.ToArray()
        if ($merged.Count -ne $target.Count) { $this.Record($path, 'changed', $target, $merged) }
        return $merged
    }

    [object] ByKey([System.Collections.IList]$target, [System.Collections.IList]$value, [string]$path) {
        $result = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $target) { $result.Add($item) }
        foreach ($item in $value) {
            $position = $this.Match($result, $item)
            if ($position -lt 0) {
                $this.Record("$path[$($result.Count)]", 'added', $null, $item)
                $result.Add($item)
            }
            else {
                $result[$position] = $this.Deep($result[$position], $item, "$path[$position]")
            }
        }
        return $result.ToArray()
    }

    # Where an object with the same key field as the item is, or -1.
    [int] Match([System.Collections.Generic.List[object]]$items, [object]$item) {
        $key = $this.ListKey
        if ($item -isnot [System.Collections.IDictionary] -or -not $item.Contains($key)) { return -1 }
        for ($i = 0; $i -lt $items.Count; $i++) {
            $existing = $items[$i]
            if ($existing -is [System.Collections.IDictionary] -and $existing.Contains($key) -and [LdoJsonData]::Same($existing[$key], $item[$key])) {
                return $i
            }
        }
        return -1
    }

    [object] Replaced([object]$target, [object]$value, [string]$path) {
        # An equal value (1.0 for 1) changes nothing, so the document keeps its own spelling.
        if ([LdoJsonData]::Same($target, $value)) { return $target }
        $this.Record($path, 'changed', $target, $value)
        return $value
    }

    [void] Added([string]$path, [object]$value) {
        $this.Unknown.Add($this.Record($path, 'added', $null, $value))
    }

    [LdoJsonChange] Record([string]$path, [string]$kind, [object]$before, [object]$after) {
        if (-not $path) { $path = '.' }
        $change = [LdoJsonChange]::new($path, $kind, $before, $after, $this.Document)
        $this.Changes.Add($change)
        return $change
    }

    static [bool] Holds([System.Collections.Generic.List[object]]$items, [object]$item) {
        foreach ($kept in $items) { if ([LdoJsonData]::Same($item, $kept)) { return $true } }
        return $false
    }

    static [System.Collections.Specialized.OrderedDictionary] Copy([System.Collections.IDictionary]$value) {
        $result = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($key in $value.get_Keys()) { $result[[string]$key] = $value[$key] }
        return $result
    }

    # What a merge patch makes of a value where there was nothing: an object loses its null
    # members, however deep (RFC 7396 applies it to an empty object).
    static [object] WithoutNulls([object]$value) {
        if ($value -isnot [System.Collections.IDictionary]) { return $value }
        $result = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($key in $value.get_Keys()) {
            if ($null -ne $value[$key]) { $result[[string]$key] = [LdoJsonMerger]::WithoutNulls($value[$key]) }
        }
        return $result
    }
}

# JSON Patch ----------------------------------------------------------------------------------
#
# JSON Patch (RFC 6902): a list of changes to a JSON document, each an op (add, remove, replace,
# move, copy or test) at a path written as a JSON Pointer (RFC 6901), applied in order, all or
# nothing. The twin of the ldo CLI's core.json_patch: the cases in tests/shared/json-patch.json
# are the contract both meet.

class LdoJsonPatchError : System.ArgumentException {
    # A patch that cannot be applied, and what a patch looks like.
    [string]$Hint

    LdoJsonPatchError([string]$message, [string]$hint) : base($message) {
        $this.Hint = $hint
    }
}

class LdoJsonPatch {
    static [string[]]$Ops = @('add', 'remove', 'replace', 'move', 'copy', 'test')
    static [string]$Hint = 'a JSON Patch is a list of changes such as {"op": "add", "path": "/a", "value": 1}'

    # The document with every change in the patch made, in order, as a new document: the
    # document itself is left as it was. Throws naming the first change that cannot be made
    # (counting from 1), and why. Both are JSON's values as LdoJsonData holds them.
    static [object] Apply([object]$document, [object]$patch) {
        if ($patch -isnot [System.Collections.IList]) {
            throw [LdoJsonPatchError]::new('cannot apply the patch: it is not a list of changes', [LdoJsonPatch]::Hint)
        }
        $changed = [LdoJsonPatch]::Copy($document)
        $number = 0
        foreach ($change in $patch) {
            $number++
            $changed = [LdoJsonPatchChange]::new($change, $number).Made($changed)
        }
        return [LdoJsonData]::Convert($changed)
    }

    # A value copied all the way down, its lists ones that can grow and shrink.
    static [object] Copy([object]$value) {
        if ($value -is [System.Collections.IDictionary]) {
            $copy = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            foreach ($key in @($value.get_Keys())) { $copy[[string]$key] = [LdoJsonPatch]::Copy($value[$key]) }
            return $copy
        }
        if ($value -is [System.Collections.IList]) {
            $items = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $value) { $items.Add([LdoJsonPatch]::Copy($item)) }
            return $items
        }
        return $value
    }

    # A path as a JSON Pointer writes it; no steps at all is the document itself.
    static [string] Written([string[]]$parts) {
        if ($parts.Count -eq 0) { return 'the document' }
        $text = [System.Text.StringBuilder]::new()
        foreach ($part in $parts) { [void]$text.Append('/').Append($part.Replace('~', '~0').Replace('/', '~1')) }
        return $text.ToString()
    }

    # The first steps of a path.
    static [string[]] Upto([string[]]$parts, [int]$count) {
        $first = [string[]]::new($count)
        [array]::Copy($parts, $first, $count)
        return $first
    }

    # Whether one path is inside another, and not the same.
    static [bool] Within([string[]]$inner, [string[]]$outer) {
        if ($inner.Count -le $outer.Count) { return $false }
        for ($i = 0; $i -lt $outer.Count; $i++) {
            if (-not [string]::Equals($inner[$i], $outer[$i])) { return $false }
        }
        return $true
    }
}

class LdoJsonPatchChange {
    # One change of a patch, checked, to be made to a document.
    [int]$Number
    [string]$Op
    [string[]]$Target
    [string[]]$Source = [string[]]@()
    [object]$Value

    LdoJsonPatchChange([object]$change, [int]$number) {
        $this.Number = $number
        if ($change -isnot [System.Collections.IDictionary]) { throw $this.Refuse('it is not a map') }
        $given = $null
        if ($change.Contains('op')) { $given = $change['op'] }
        if ($given -isnot [string] -or [LdoJsonPatch]::Ops -cnotcontains $given) {
            throw $this.Refuse("its op is not one of $([LdoJsonPatch]::Ops -join ', ')")
        }
        $this.Op = $given
        $this.Target = $this.Pointer($change, 'path')
        if ($given -ceq 'move' -or $given -ceq 'copy') { $this.Source = $this.Pointer($change, 'from') }
        if (@('add', 'replace', 'test') -ccontains $given -and -not $change.Contains('value')) {
            throw $this.Refuse("$given needs a value")
        }
        if ($change.Contains('value')) { $this.Value = $change['value'] }
    }

    # The document with this change made: changed in place where it can be.
    [object] Made([object]$document) {
        if ($this.Op -ceq 'test') {
            if (-not [LdoJsonData]::Same($this.Get($document, $this.Target), $this.Value)) {
                throw $this.Refuse("$([LdoJsonPatch]::Written($this.Target)) does not hold the value tested")
            }
            return $document
        }
        if ($this.Op -ceq 'remove') { return $this.Remove($document, $this.Target) }
        if ($this.Op -ceq 'replace') { return $this.Replace($document, $this.Target, [LdoJsonPatch]::Copy($this.Value)) }
        if ($this.Op -ceq 'add') { return $this.Add($document, $this.Target, [LdoJsonPatch]::Copy($this.Value)) }
        $moved = [LdoJsonPatch]::Copy($this.Get($document, $this.Source))
        if ($this.Op -ceq 'move') {
            if ([LdoJsonPatch]::Within($this.Target, $this.Source)) {
                throw $this.Refuse("it moves $([LdoJsonPatch]::Written($this.Source)) into itself")
            }
            $document = $this.Remove($document, $this.Source)
        }
        return $this.Add($document, $this.Target, $moved)
    }

    # Reading the change ----------------------------------------------------------------------

    [string[]] Pointer([System.Collections.IDictionary]$change, [string]$key) {
        $written = $null
        if ($change.Contains($key)) { $written = $change[$key] }
        if ($written -isnot [string]) { throw $this.Refuse("it has no $key, a JSON Pointer such as /a/0") }
        if ($written.Length -gt 0 -and -not $written.StartsWith('/', [System.StringComparison]::Ordinal)) {
            throw $this.Refuse("its $key $written is not a JSON Pointer: it must start with /")
        }
        if ([regex]::IsMatch($written, '~(?![01])')) { throw $this.Refuse("its $key $written has a ~ that is not ~0 or ~1") }
        $parts = [System.Collections.Generic.List[string]]::new()
        if ($written.Length -gt 0) {
            foreach ($part in $written.Substring(1).Split('/')) { $parts.Add($part.Replace('~1', '/').Replace('~0', '~')) }
        }
        return $parts.ToArray()
    }

    [LdoJsonPatchError] Refuse([string]$why) {
        return [LdoJsonPatchError]::new("cannot apply change $($this.Number) of the patch: $why", [LdoJsonPatch]::Hint)
    }

    # Making it -------------------------------------------------------------------------------

    [object] Get([object]$document, [string[]]$parts) {
        $node = $document
        for ($depth = 0; $depth -lt $parts.Count; $depth++) {
            $node = $this.Step($node, $parts[$depth], [LdoJsonPatch]::Upto($parts, $depth + 1))
        }
        return $node
    }

    [object] Step([object]$node, [string]$part, [string[]]$parts) {
        if ($node -is [System.Collections.IDictionary] -and $node.Contains($part)) { return $node[$part] }
        if ($node -is [System.Collections.IList]) { return $node[$this.Index($node, $part, $parts, $false)] }
        throw $this.Refuse("$([LdoJsonPatch]::Written($parts)) names nothing in the document")
    }

    # The item a step names in a list: - (when adding) is after the last.
    [int] Index([System.Collections.IList]$items, [string]$part, [string[]]$parts, [bool]$adding) {
        if ($adding -and $part -ceq '-') { return $items.Count }
        $last = $items.Count - 1
        if ($adding) { $last = $items.Count }
        if (-not [regex]::IsMatch($part, '\A(?:0|[1-9][0-9]*)\z') -or [System.Numerics.BigInteger]::Parse($part, [cultureinfo]::InvariantCulture) -gt $last) {
            throw $this.Refuse("$([LdoJsonPatch]::Written($parts)) names no item of the list there")
        }
        return [int]::Parse($part, [cultureinfo]::InvariantCulture)
    }

    [object] Add([object]$document, [string[]]$parts, [object]$item) {
        if ($parts.Count -eq 0) { return $item }
        $above = [LdoJsonPatch]::Upto($parts, $parts.Count - 1)
        $parent = $this.Get($document, $above)
        $last = $parts[$parts.Count - 1]
        if ($parent -is [System.Collections.IDictionary]) { $parent[$last] = $item }
        elseif ($parent -is [System.Collections.IList]) { $parent.Insert($this.Index($parent, $last, $parts, $true), $item) }
        else { throw $this.Refuse("$([LdoJsonPatch]::Written($above)) is not a map or a list") }
        return $document
    }

    [object] Replace([object]$document, [string[]]$parts, [object]$item) {
        if ($parts.Count -eq 0) { return $item }
        $parent = $this.Get($document, [LdoJsonPatch]::Upto($parts, $parts.Count - 1))
        $last = $parts[$parts.Count - 1]
        if ($parent -is [System.Collections.IDictionary] -and $parent.Contains($last)) { $parent[$last] = $item }
        elseif ($parent -is [System.Collections.IList]) { $parent[$this.Index($parent, $last, $parts, $false)] = $item }
        else { throw $this.Refuse("$([LdoJsonPatch]::Written($parts)) names nothing in the document") }
        return $document
    }

    [object] Remove([object]$document, [string[]]$parts) {
        if ($parts.Count -eq 0) { throw $this.Refuse('it removes the document itself') }
        $parent = $this.Get($document, [LdoJsonPatch]::Upto($parts, $parts.Count - 1))
        $last = $parts[$parts.Count - 1]
        if ($parent -is [System.Collections.IDictionary] -and $parent.Contains($last)) { $parent.Remove($last) }
        elseif ($parent -is [System.Collections.IList]) { $parent.RemoveAt($this.Index($parent, $last, $parts, $false)) }
        else { throw $this.Refuse("$([LdoJsonPatch]::Written($parts)) names nothing in the document") }
        return $document
    }
}

# JSON Schema ---------------------------------------------------------------------------------
#
# A JSON Schema, checked with nothing installed: what a document breaks of it, each problem
# with the path to the value at fault and a message a person can act on. The twin of the ldo
# CLI's core.json_schema: the cases in tests/shared/json-schema.json are the contract both meet.
#
# It checks the keywords of draft 7, and those later drafts share with it: type, enum, const,
# required, properties, patternProperties, additionalProperties, items (one schema for every
# item), minItems, maxItems, uniqueItems, minLength, maxLength, pattern, minimum, maximum,
# exclusiveMinimum, exclusiveMaximum, multipleOf (a whole number), minProperties,
# maxProperties, propertyNames, dependencies (key names or a schema), allOf, anyOf, oneOf, not,
# if, then, else, $ref within the schema ($defs or definitions), and deprecated, a warning. A
# $ref sits beside its siblings, as in later drafts.
# A schema using what it cannot check is refused, naming the keyword and where it is written,
# even when a $ref led there: a $ref to another file or a URL (nothing is fetched),
# unevaluatedProperties, prefixItems and the like. additionalItems beside an items that is not a
# list has no effect, so it is passed over.
# A schema that says it is draft 4 is read as draft 7 all the same: Microsoft's Copilot schemas
# say draft 4 and use const and propertyNames, which it does not have.
# A pattern is read as ECMA 262 reads it: \d is 0 to 9 only, $ is the end of the text, and \p{L}
# the characters of a Unicode general category.
#
# A value that is none of those an enum lists names them, text listed in several cases (None and
# none) once, and the one meant when one is close. Where a value may take several forms (anyOf,
# oneOf), a problem names what is wrong with the form that fits it best: the form for its type,
# then the form whose fixed keys (one with a const or an enum, such as a type key naming the
# kind of thing) its own keys match, then the form with fewest problems.
#
# A map's keys are read with get_Keys() and get_Count(): .Keys on a dictionary holding a key
# named Keys gives that key's value.

class LdoJsonSchemaProblem {
    # What a document breaks of a schema: the path to the value at fault (keys and item
    # numbers), whether it is placed at the value's key (or at the map or list it is about)
    # rather than the value, and how much it matters, by which rule, and why.
    [object[]]$Path
    [bool]$Key
    [string]$Severity
    [string]$Rule
    [string]$Message

    LdoJsonSchemaProblem([object[]]$path, [bool]$key, [string]$severity, [string]$rule, [string]$message) {
        $this.Path = $path
        $this.Key = $key
        $this.Severity = $severity
        $this.Rule = $rule
        $this.Message = $message
    }
}

class LdoJsonSchemaError : System.FormatException {
    # A schema that cannot be read or used, and what to do about it, if anything.
    [string]$Hint

    LdoJsonSchemaError([string]$message, [string]$hint) : base($message) {
        $this.Hint = $hint
    }
}

class LdoJsonSchema {
    # A JSON Schema, checked once for what it uses, to check documents against.

    # What each keyword holds, for checking a schema before it is used.
    static [string[]]$Schemas = @('additionalProperties', 'items', 'not', 'if', 'then', 'else', 'propertyNames')
    static [string[]]$SchemaMaps = @('properties', 'patternProperties', '$defs', 'definitions')
    static [string[]]$SchemaLists = @('allOf', 'anyOf', 'oneOf')
    static [string[]]$Counts = @('minItems', 'maxItems', 'minLength', 'maxLength', 'minProperties', 'maxProperties')
    static [string[]]$Limits = @('minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum')
    static [string[]]$Flags = @('uniqueItems', 'deprecated')
    static [string[]]$Others = @('$ref', 'type', 'enum', 'const', 'required', 'pattern', 'multipleOf', 'dependencies')
    # Keywords that change what is valid, which this does not check.
    static [string[]]$Refused = @('unevaluatedProperties', 'unevaluatedItems', 'prefixItems', 'additionalItems',
        'contains', 'minContains', 'maxContains', 'dependentRequired', 'dependentSchemas',
        '$dynamicRef', '$dynamicAnchor', '$recursiveRef', '$recursiveAnchor')
    static [string]$RefusedHint = "this checks draft 7's keywords, and those later drafts share with it; check the files with a tool that reads the whole of the schema's draft"
    # The types, as a message names them, in the order a refusal lists them.
    static [string[]]$TypeNames = @('string', 'integer', 'number', 'boolean', 'null', 'object', 'array')
    static [string[]]$TypeWords = @('text', 'a whole number', 'a number', 'true or false', 'null', 'a map', 'a list')
    # What a $ref names when it names nothing.
    static [object]$Nothing = [object]::new()
    # The Unicode general categories, in the order .NET numbers them.
    static [string[]]$Categories = @('Lu', 'Ll', 'Lt', 'Lm', 'Lo', 'Mn', 'Mc', 'Me', 'Nd', 'Nl', 'No', 'Zs', 'Zl', 'Zp', 'Cc',
        'Cf', 'Cs', 'Co', 'Pc', 'Pd', 'Ps', 'Pe', 'Pi', 'Pf', 'Po', 'Sm', 'Sc', 'Sk', 'So', 'Cn')

    [string]$Name
    [object]$Root
    [string]$Id = ''
    [System.Collections.Generic.Dictionary[string, regex]]$Patterns = [System.Collections.Generic.Dictionary[string, regex]]::new([System.StringComparer]::Ordinal)
    [System.Collections.Generic.HashSet[object]]$Walked = [System.Collections.Generic.HashSet[object]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)

    LdoJsonSchema([object]$document, [string]$name) {
        $this.Name = $name
        $this.Root = $document
        if ($document -is [System.Collections.IDictionary] -and $document.Contains('$id') -and $document['$id'] -is [string]) {
            $this.Id = ([string]$document['$id']).TrimEnd([char]'#')
        }
        $this.Walk($document, '#')
    }

    # Everything the value breaks of the schema.
    [LdoJsonSchemaProblem[]] Check([object]$value) {
        return [LdoJsonSchemaChecker]::new($this).Problems($this.Root, $value, [object[]]@())
    }

    # The schema a $ref names, already known to be in this one.
    [object] Resolve([string]$ref) {
        return $this.Target($ref, '')
    }

    # Whether a pattern, already read, matches somewhere in the text. .NET counts a character past
    # U+FFFF as two, so when the text has one, each character from U+E000 up, in the text and in the
    # pattern, is stood in for by a private one, in the same order: one character for one, as ECMA
    # 262 and Python count them.
    [bool] Search([string]$pattern, [string]$text) {
        if ($text -cnotmatch '[\uD800-\uDBFF][\uDC00-\uDFFF]') { return $this.Patterns[$pattern].IsMatch($text) }
        $points = [System.Collections.Generic.SortedSet[int]]::new()
        foreach ($point in [LdoJsonSchema]::CodePoints($text + $pattern)) { if ($point -ge 0xE000) { [void]$points.Add($point) } }
        $standIns = [System.Collections.Generic.Dictionary[int, char]]::new()
        foreach ($point in $points) { $standIns[$point] = [char](0xE000 + $standIns.Count) }
        $written = [LdoJsonSchema]::DotNetPattern([LdoJsonSchema]::StoodIn($pattern, $standIns), $standIns)
        return [regex]::IsMatch([LdoJsonSchema]::StoodIn($text, $standIns), $written, [System.Text.RegularExpressions.RegexOptions]::ECMAScript)
    }

    # Checking the schema -----------------------------------------------------------------------

    [LdoJsonSchemaError] Refuse([string]$what, [string]$pointer, [string]$hint) {
        return [LdoJsonSchemaError]::new("cannot use the schema $($this.Name): $what ($pointer)", $hint)
    }

    [void] Walk([object]$node, [string]$pointer) {
        if ($node -is [bool] -or $this.Walked.Contains($node)) { return }
        if ($node -isnot [System.Collections.IDictionary]) {
            throw $this.Refuse('not a schema (a map, or true or false)', $pointer, '')
        }
        [void]$this.Walked.Add($node)
        foreach ($keyword in @($node.get_Keys())) {
            $where = "$pointer/$([LdoJsonSchema]::Escaped([string]$keyword))"
            if ($keyword -ceq 'additionalItems' -and -not ($node.Contains('items') -and $node['items'] -is [System.Collections.IList])) {
                continue # it only applies after a list of items, so here it does nothing
            }
            if ([LdoJsonSchema]::Refused -ccontains $keyword) {
                throw $this.Refuse("$keyword, which this does not check", $where, [LdoJsonSchema]::RefusedHint)
            }
            $this.Keyword([string]$keyword, $node[$keyword], $where)
        }
    }

    [void] Keyword([string]$keyword, [object]$value, [string]$where) {
        if ([LdoJsonSchema]::Schemas -ccontains $keyword) {
            if ($keyword -ceq 'items' -and $value -is [System.Collections.IList]) {
                throw $this.Refuse('items as a list (a tuple), which this does not check', $where, [LdoJsonSchema]::RefusedHint)
            }
            $this.Walk($value, $where)
        }
        elseif ([LdoJsonSchema]::SchemaMaps -ccontains $keyword) {
            $this.SchemaMap($keyword, $value, $where)
        }
        elseif ([LdoJsonSchema]::SchemaLists -ccontains $keyword) {
            if ($value -isnot [System.Collections.IList] -or $value.Count -eq 0) {
                throw $this.Refuse("$keyword that is not a list of schemas", $where, '')
            }
            for ($i = 0; $i -lt $value.Count; $i++) { $this.Walk($value[$i], "$where/$i") }
        }
        elseif ([LdoJsonSchema]::Counts -ccontains $keyword) {
            if (-not [LdoJsonSchema]::IsWhole($value) -or $value -lt 0) {
                throw $this.Refuse("$keyword that is not a whole number of 0 or more", $where, '')
            }
        }
        elseif ([LdoJsonSchema]::Limits -ccontains $keyword) {
            $this.Limit($keyword, $value, $where)
        }
        elseif ([LdoJsonSchema]::Flags -ccontains $keyword) {
            if ($value -isnot [bool]) { throw $this.Refuse("$keyword that is not true or false", $where, '') }
        }
        elseif ([LdoJsonSchema]::Others -ccontains $keyword) {
            $this.Other($keyword, $value, $where)
        }
    }

    [void] SchemaMap([string]$keyword, [object]$value, [string]$where) {
        if ($value -isnot [System.Collections.IDictionary]) {
            throw $this.Refuse("$keyword that is not a map of schemas", $where, '')
        }
        foreach ($entry in @($value.get_Keys())) {
            if ($keyword -ceq 'patternProperties') { $this.Pattern([string]$entry, $where) }
            $this.Walk($value[$entry], "$where/$([LdoJsonSchema]::Escaped([string]$entry))")
        }
    }

    [void] Limit([string]$keyword, [object]$value, [string]$where) {
        if ($value -is [bool] -and $keyword.StartsWith('exclusive', [System.StringComparison]::Ordinal)) {
            throw $this.Refuse("$keyword as true or false, draft 4's form, where this reads the number later drafts write", $where, '')
        }
        if (-not [LdoJsonSchema]::IsNumber($value)) { throw $this.Refuse("$keyword that is not a number", $where, '') }
    }

    [void] Other([string]$keyword, [object]$value, [string]$where) {
        switch -CaseSensitive ($keyword) {
            '$ref' {
                if ($value -isnot [string]) { throw $this.Refuse('a $ref that is not text', $where, '') }
                $this.Walk($this.Target($value, $where), $this.Pointer($value))
            }
            'type' { $this.TypeKeyword($value, $where) }
            'enum' {
                if ($value -isnot [System.Collections.IList]) { throw $this.Refuse('an enum that is not a list', $where, '') }
            }
            'required' {
                $names = $value -is [System.Collections.IList]
                if ($names) { foreach ($entry in $value) { if ($entry -isnot [string]) { $names = $false } } }
                if (-not $names) { throw $this.Refuse('required that is not a list of key names', $where, '') }
            }
            'dependencies' { $this.Dependencies($value, $where) }
            'pattern' {
                if ($value -isnot [string]) { throw $this.Refuse('a pattern that is not text', $where, '') }
                $this.Pattern($value, $where)
            }
            'multipleOf' {
                if (-not [LdoJsonSchema]::IsWhole($value) -or $value -lt 1) {
                    throw $this.Refuse('a multipleOf that is not a whole number above 0, which this does not check', $where, [LdoJsonSchema]::RefusedHint)
                }
            }
        }
    }

    # Each key's dependency: the names of the keys it needs, or a schema the map meets when it has
    # the key.
    [void] Dependencies([object]$value, [string]$where) {
        if ($value -isnot [System.Collections.IDictionary]) { throw $this.Refuse('dependencies that is not a map', $where, '') }
        foreach ($key in @($value.get_Keys())) {
            $at = "$where/$([LdoJsonSchema]::Escaped([string]$key))"
            if ($value[$key] -isnot [System.Collections.IList]) {
                $this.Walk($value[$key], $at)
                continue
            }
            foreach ($entry in $value[$key]) {
                if ($entry -isnot [string]) { throw $this.Refuse('a dependency that is not a list of key names', $at, '') }
            }
        }
    }

    [void] TypeKeyword([object]$value, [string]$where) {
        $names = [object[]]@(, $value)
        if ($value -is [System.Collections.IList]) { $names = [object[]]$value }
        $known = $names.Count -gt 0
        foreach ($entry in $names) {
            if ($entry -isnot [string] -or [LdoJsonSchema]::TypeNames -cnotcontains $entry) { $known = $false }
        }
        if (-not $known) {
            throw $this.Refuse("a type that is not one of $([LdoJsonSchema]::Choices([LdoJsonSchema]::TypeNames, 'or'))", $where, '')
        }
    }

    [void] Pattern([string]$pattern, [string]$where) {
        if ($this.Patterns.ContainsKey($pattern)) { return }
        try {
            $this.Patterns[$pattern] = [regex]::new([LdoJsonSchema]::DotNetPattern($pattern, $null), [System.Text.RegularExpressions.RegexOptions]::ECMAScript)
        }
        catch {
            throw $this.Refuse("the pattern $pattern, which cannot be read as a regular expression here", $where, '')
        }
    }

    # Where a $ref in this schema points, as a pointer from its top: #/...
    [string] Pointer([string]$ref) {
        if ($this.Id -and ([string]::Equals($ref, $this.Id) -or $ref.StartsWith($this.Id + '#', [System.StringComparison]::Ordinal))) {
            $ref = $ref.Substring($this.Id.Length)
            if (-not $ref) { $ref = '#' }
        }
        return [System.Uri]::UnescapeDataString($ref)
    }

    [object] Target([string]$ref, [string]$where) {
        $target = $ref
        if ($this.Id -and ([string]::Equals($ref, $this.Id) -or $ref.StartsWith($this.Id + '#', [System.StringComparison]::Ordinal))) {
            $target = $ref.Substring($this.Id.Length)
            if (-not $target) { $target = '#' }
        }
        if (-not $target.StartsWith('#', [System.StringComparison]::Ordinal)) {
            throw $this.Refuse("the reference $ref, to another file or a URL, which is not read here", $where,
                "copy what it names into this schema's `$defs, and refer to it there")
        }
        if ($target -cne '#' -and -not $target.StartsWith('#/', [System.StringComparison]::Ordinal)) {
            throw $this.Refuse("the reference $ref, by an anchor's name, which is not read", $where, '')
        }
        $node = $this.Root
        if ($target -ceq '#') { return $node }
        foreach ($part in $target.Substring(2).Split('/')) {
            $node = [LdoJsonSchema]::Step($node, [System.Uri]::UnescapeDataString($part).Replace('~1', '/').Replace('~0', '~'))
            if ([object]::ReferenceEquals($node, [LdoJsonSchema]::Nothing)) {
                throw $this.Refuse("the reference $ref, which names nothing in the schema", $where, '')
            }
        }
        return $node
    }

    static [object] Step([object]$node, [string]$part) {
        if ($node -is [System.Collections.IDictionary]) {
            if ($node.Contains($part)) { return $node[$part] }
            return [LdoJsonSchema]::Nothing
        }
        if ($node -is [System.Collections.IList] -and $part -cmatch '\A[0-9]+\z' -and $part.Length -lt 10 -and [int]$part -lt $node.Count) {
            return $node[[int]$part]
        }
        return [LdoJsonSchema]::Nothing
    }

    # An ECMA 262 pattern as .NET's ECMAScript mode reads it alike: $ the end of the text (.NET's
    # also matches before a final line break), and \p{L} the characters of a Unicode general
    # category, those that private characters stand in for with them.
    static [string] DotNetPattern([string]$pattern, [System.Collections.Generic.Dictionary[int, char]]$standIns) {
        $written = [System.Text.StringBuilder]::new()
        $inClass = $false
        $at = 0
        while ($at -lt $pattern.Length) {
            $char = $pattern[$at]
            if ($char -ceq [char]'\' -and $at + 1 -lt $pattern.Length) {
                $length = 2
                if ([char]::ToLowerInvariant($pattern[$at + 1]) -ceq [char]'p') {
                    $length = [LdoJsonSchema]::Category($pattern, $at, $inClass, $standIns, $written)
                }
                else { [void]$written.Append($pattern, $at, 2) }
                $at += $length
                continue
            }
            if ($inClass) { $inClass = $char -cne [char]']' }
            elseif ($char -ceq [char]'[') { $inClass = $true }
            elseif ($char -ceq [char]'$') {
                [void]$written.Append('\z')
                $at++
                continue
            }
            [void]$written.Append($char)
            $at++
        }
        return $written.ToString()
    }

    # Write the \p{L} or \P{L} at an offset of a pattern, and give its length. Throws for what is not
    # a general category's name, and for \P inside a class, which the ldo CLI does not read either.
    static [int] Category([string]$pattern, [int]$at, [bool]$inClass, [System.Collections.Generic.Dictionary[int, char]]$standIns, [System.Text.StringBuilder]$written) {
        $found = [regex]::Match($pattern.Substring($at), '\A\\([pP])\{([A-Z][a-z]?)\}')
        $asked = $found.Groups[2].Value
        $known = $false
        foreach ($category in [LdoJsonSchema]::Categories) { if ($found.Success -and $category.StartsWith($asked, [System.StringComparison]::Ordinal)) { $known = $true } }
        $negated = $found.Groups[1].Value -ceq 'P'
        if (-not $known -or ($negated -and $inClass)) { throw [System.FormatException]::new('not a Unicode general category') }
        $members = "\p{$asked}"
        if ($null -ne $standIns) {
            # The stand-ins are private characters, and no other is left in the text: \uF8FF is none.
            if ($asked -ceq 'Co') { $members = '\uF8FF' }
            elseif ($asked -ceq 'C') { $members = '\p{Cc}\p{Cf}\p{Cs}\p{Cn}' }
            foreach ($point in $standIns.Keys) {
                $category = [LdoJsonSchema]::Categories[[int][System.Globalization.CharUnicodeInfo]::GetUnicodeCategory([int]$point)]
                if ($category.StartsWith($asked, [System.StringComparison]::Ordinal)) { $members += $standIns[$point] }
            }
        }
        if (-not $inClass) { $members = "[$(if ($negated) { '^' })$members]" }
        [void]$written.Append($members)
        return $found.Length
    }

    # Text with each character that has a stand-in replaced by it.
    static [string] StoodIn([string]$text, [System.Collections.Generic.Dictionary[int, char]]$standIns) {
        $written = [System.Text.StringBuilder]::new()
        foreach ($point in [LdoJsonSchema]::CodePoints($text)) {
            if ($standIns.ContainsKey($point)) { [void]$written.Append($standIns[$point]) } else { [void]$written.Append([char]$point) }
        }
        return $written.ToString()
    }

    # A key as a JSON Pointer writes it.
    static [string] Escaped([string]$name) {
        return $name.Replace('~', '~0').Replace('/', '~1')
    }

    # Values ------------------------------------------------------------------------------------

    static [bool] IsWhole([object]$value) {
        return $value -is [int] -or $value -is [long] -or $value -is [System.Numerics.BigInteger]
    }

    static [bool] IsNumber([object]$value) {
        return [LdoJsonSchema]::IsWhole($value) -or $value -is [double]
    }

    # Whether the type name takes the value: a whole number is a number, and a float with
    # nothing after the point is a whole number, as JSON Schema counts them.
    static [bool] Admits([string]$name, [object]$value) {
        switch -CaseSensitive ($name) {
            'integer' { return [LdoJsonSchema]::IsWhole($value) -or ($value -is [double] -and [double]::IsFinite($value) -and [Math]::Floor($value) -eq $value) }
            'number' { return [LdoJsonSchema]::IsNumber($value) }
            'null' { return $null -eq $value }
            'boolean' { return $value -is [bool] }
            'string' { return $value -is [string] }
            'object' { return $value -is [System.Collections.IDictionary] }
        }
        return $value -is [System.Collections.IList]
    }

    # A number exactly: a whole one (or a float with nothing after the point) as a BigInteger,
    # else the float.
    static [object] Exact([object]$value) {
        if ([LdoJsonSchema]::IsWhole($value)) { return [System.Numerics.BigInteger]$value }
        $float = [double]$value
        if ([double]::IsFinite($float) -and [Math]::Floor($float) -eq $float) { return [System.Numerics.BigInteger]::new($float) }
        return $float
    }

    # -1, 0 or 1 as the first number is less than, the same as or more than the second, exactly,
    # as Python compares a whole number with a float; 2 when they cannot be compared (NaN).
    static [int] Order([object]$first, [object]$second) {
        $a = [LdoJsonSchema]::Exact($first)
        $b = [LdoJsonSchema]::Exact($second)
        if ($a -is [System.Numerics.BigInteger] -and $b -is [System.Numerics.BigInteger]) {
            return [Math]::Sign([System.Numerics.BigInteger]::Compare($a, $b))
        }
        if (($a -is [double] -and [double]::IsNaN($a)) -or ($b -is [double] -and [double]::IsNaN($b))) { return 2 }
        # A whole number too big for a float is still less than infinity.
        if ($a -is [double] -and [double]::IsInfinity($a) -and $b -isnot [double]) { return [Math]::Sign($a) }
        if ($b -is [double] -and [double]::IsInfinity($b) -and $a -isnot [double]) { return [Math]::Sign(-$b) }
        # Otherwise one has a fraction, so is small enough for a float to order it exactly.
        return [Math]::Sign(([double]$a).CompareTo([double]$b))
    }

    # JSON's equality: true is not 1, 1 is 1.0, and a map's keys in any order.
    static [bool] Same([object]$first, [object]$second) {
        if ($first -is [bool] -or $second -is [bool]) {
            return $first -is [bool] -and $second -is [bool] -and $first -eq $second
        }
        if ([LdoJsonSchema]::IsNumber($first) -and [LdoJsonSchema]::IsNumber($second)) {
            return [LdoJsonSchema]::Order($first, $second) -eq 0
        }
        if ($first -is [System.Collections.IList] -and $second -is [System.Collections.IList]) {
            if ($first.Count -ne $second.Count) { return $false }
            for ($i = 0; $i -lt $first.Count; $i++) {
                if (-not [LdoJsonSchema]::Same($first[$i], $second[$i])) { return $false }
            }
            return $true
        }
        if ($first -is [System.Collections.IDictionary] -and $second -is [System.Collections.IDictionary]) {
            if ($first.get_Count() -ne $second.get_Count()) { return $false }
            foreach ($key in @($first.get_Keys())) {
                if (-not $second.Contains($key) -or -not [LdoJsonSchema]::Same($first[$key], $second[$key])) { return $false }
            }
            return $true
        }
        if ($null -eq $first -or $null -eq $second) { return $null -eq $first -and $null -eq $second }
        return $first -is [string] -and $second -is [string] -and [string]::Equals($first, $second)
    }

    # How many characters text holds, a pair of surrogates one, as Python counts them.
    static [int] Length([string]$text) {
        $length = $text.Length
        for ($i = 1; $i -lt $text.Length; $i++) {
            if ([char]::IsLowSurrogate($text[$i]) -and [char]::IsHighSurrogate($text[$i - 1])) { $length-- }
        }
        return $length
    }

    # Messages ----------------------------------------------------------------------------------

    # The path to a value, written as the get commands read one.
    static [string] Subject([object[]]$path) {
        if ($path.Count -eq 0) { return 'the document' }
        $written = ''
        foreach ($step in $path) {
            if ($step -is [string]) { $written = [LdoFieldPath]::KeyPath($written, $step) } else { $written = $written + '[' + $step + ']' }
        }
        return $written
    }

    # A value as YAML writes it, when it is a scalar on one line.
    static [string] Shown([object]$value) {
        if ($value -is [System.Collections.IDictionary]) { return 'a map' }
        if ($value -is [System.Collections.IList]) { return 'a list' }
        if ($value -is [string] -and $value.Contains("`n")) {
            $lines = ([regex]::Matches($value, "`n")).Count
            if (-not $value.EndsWith("`n", [System.StringComparison]::Ordinal)) { $lines++ }
            return "text of $([LdoJsonSchema]::Counted($lines, 'line'))"
        }
        # The Yaml module's writer, as the ldo CLI shows a value with its YAML writer.
        return (ConvertTo-LdoYaml -InputObject $value).TrimEnd([char]10)
    }

    # What a value is, for a message saying what it should have been.
    static [string] What([object]$value) {
        if ($value -is [string]) {
            if ($value.Contains("`n")) { return [LdoJsonSchema]::Shown($value) }
            return "the text $([LdoJsonSchema]::Shown($value))"
        }
        if ([LdoJsonSchema]::IsNumber($value)) { return "the number $([LdoJsonSchema]::Shown($value))" }
        return [LdoJsonSchema]::Shown($value)
    }

    # The schema's own description of a value, to follow a message about it.
    static [string] About([object]$node) {
        if ($node -isnot [System.Collections.IDictionary] -or -not $node.Contains('description') -or $node['description'] -isnot [string]) { return '' }
        $text = [regex]::Replace(([string]$node['description']).Trim([char[]]@(' ', "`t", "`r", "`n")), '[ \t\r\n]+', ' ')
        if ($text.EndsWith('.', [System.StringComparison]::Ordinal)) { $text = $text.Substring(0, $text.Length - 1) }
        if ($text) { return " ($text)" }
        return ''
    }

    # a, b or c, or with and.
    static [string] Choices([string[]]$items, [string]$word) {
        if ($items.Count -eq 1) { return $items[0] }
        return ($items[0..($items.Count - 2)] -join ', ') + " $word " + $items[-1]
    }

    static [string] Counted([int]$number, [string]$noun) {
        if ($number -eq 1) { return "$number $noun" }
        return "$number ${noun}s"
    }

    # The name the word was most likely meant to be: the same but for case, else within a few
    # letters (a third of its length, at least one), the first of the nearest. Null if none: an
    # object, as a [string] method would give '' for null.
    static [object] Close([string]$word, [string[]]$names) {
        $lowered = [LdoJsonSchema]::CodePoints([LdoJsonSchema]::AsciiLower($word))
        $best = $null
        $nearest = [Math]::Max(1, [Math]::Floor($lowered.Count / 3)) + 1
        foreach ($candidate in $names) {
            $distance = [LdoJsonSchema]::Distance($lowered, [LdoJsonSchema]::CodePoints([LdoJsonSchema]::AsciiLower($candidate)))
            if ($distance -lt $nearest) {
                $best = $candidate
                $nearest = $distance
            }
        }
        return $best
    }

    static [string] AsciiLower([string]$text) {
        $chars = $text.ToCharArray()
        for ($i = 0; $i -lt $chars.Count; $i++) {
            $code = [int]$chars[$i]
            if ($code -ge 65 -and $code -le 90) { $chars[$i] = [char]($code + 32) }
        }
        return [string]::new($chars)
    }

    static [int[]] CodePoints([string]$text) {
        $points = [System.Collections.Generic.List[int]]::new()
        for ($i = 0; $i -lt $text.Length; $i++) {
            if ([char]::IsSurrogatePair($text, $i)) {
                $points.Add([char]::ConvertToUtf32($text, $i))
                $i++
            }
            else {
                $points.Add([int]$text[$i])
            }
        }
        return $points.ToArray()
    }

    # How many letters to add, drop or change to make one text the other (Levenshtein).
    static [int] Distance([int[]]$first, [int[]]$second) {
        $previous = [int[]]::new($second.Count + 1)
        for ($j = 0; $j -le $second.Count; $j++) { $previous[$j] = $j }
        for ($i = 1; $i -le $first.Count; $i++) {
            $current = [int[]]::new($second.Count + 1)
            $current[0] = $i
            for ($j = 1; $j -le $second.Count; $j++) {
                $cost = if ($first[$i - 1] -eq $second[$j - 1]) { 0 } else { 1 }
                $current[$j] = [Math]::Min([Math]::Min($previous[$j] + 1, $current[$j - 1] + 1), $previous[$j - 1] + $cost)
            }
            $previous = $current
        }
        return $previous[$second.Count]
    }

    # A path with one more step: a new array, as + would flatten a step that is a list.
    static [object[]] Extended([object[]]$path, [object]$step) {
        $longer = [object[]]::new($path.Count + 1)
        $path.CopyTo($longer, 0)
        $longer[$path.Count] = $step
        return $longer
    }

    # A path as one text, each step marked as a key or an item, to find it by.
    static [string] PathKey([object[]]$path) {
        $written = [System.Text.StringBuilder]::new()
        foreach ($step in $path) {
            if ($step -is [string]) { [void]$written.Append("k$($step.Length):$step") } else { [void]$written.Append("i$step;") }
        }
        return $written.ToString()
    }
}

class LdoJsonSchemaChecker {
    # One document checked against a schema.
    [LdoJsonSchema]$Schema
    # A schema met again at the same place without reading further (a $ref, or an allOf, that
    # comes back to itself) would never end: it is passed the second time.
    [System.Collections.Generic.Dictionary[object, System.Collections.Generic.HashSet[string]]]$Active = [System.Collections.Generic.Dictionary[object, System.Collections.Generic.HashSet[string]]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)

    LdoJsonSchemaChecker([LdoJsonSchema]$schema) {
        $this.Schema = $schema
    }

    # What the value, at the path, breaks of the schema node.
    [LdoJsonSchemaProblem[]] Problems([object]$node, [object]$value, [object[]]$path) {
        if ($node -is [bool]) {
            if ($node) { return [LdoJsonSchemaProblem[]]@() }
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::NotAllowed($path))
        }
        $places = $null
        if (-not $this.Active.TryGetValue($node, [ref]$places)) {
            $places = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $this.Active[$node] = $places
        }
        $marker = [LdoJsonSchema]::PathKey($path)
        if (-not $places.Add($marker)) { return [LdoJsonSchemaProblem[]]@() }
        try {
            return $this.Keywords($node, $value, $path)
        }
        finally {
            [void]$places.Remove($marker)
        }
    }

    [LdoJsonSchemaProblem[]] Keywords([System.Collections.IDictionary]$node, [object]$value, [object[]]$path) {
        $found = [System.Collections.Generic.List[LdoJsonSchemaProblem]]::new()
        if ($node.Contains('deprecated') -and $node['deprecated'] -is [bool] -and $node['deprecated']) {
            $found.Add([LdoJsonSchemaChecker]::Problem($path, 'schema-deprecated', 'is deprecated' + [LdoJsonSchema]::About($node), $true, 'warning'))
        }
        if ($node.Contains('$ref')) {
            $found.AddRange($this.Problems($this.Schema.Resolve($node['$ref']), $value, $path))
        }
        if (-not $this.Typed($node, $value, $path, $found)) { return $found.ToArray() }
        $this.Values($node, $value, $path, $found)
        if ($value -is [System.Collections.IDictionary]) { $this.Map($node, $value, $path, $found) }
        if ($value -is [System.Collections.IList]) { $this.List($node, $value, $path, $found) }
        $this.Forms($node, $value, $path, $found)
        return $found.ToArray()
    }

    [bool] Typed([System.Collections.IDictionary]$node, [object]$value, [object[]]$path, [System.Collections.Generic.List[LdoJsonSchemaProblem]]$found) {
        if (-not $node.Contains('type')) { return $true }
        $names = [LdoJsonSchemaChecker]::Names($node['type'])
        foreach ($name in $names) {
            if ([LdoJsonSchema]::Admits($name, $value)) { return $true }
        }
        $found.Add([LdoJsonSchemaChecker]::WrongType($node, $names, $value, $path))
        return $false
    }

    # A type keyword's names: one, or a list of them.
    static [string[]] Names([object]$type) {
        return [string[]]@($type)
    }

    # Values --------------------------------------------------------------------------------------

    [void] Values([System.Collections.IDictionary]$node, [object]$value, [object[]]$path, [System.Collections.Generic.List[LdoJsonSchemaProblem]]$found) {
        if ($node.Contains('enum')) {
            $allowed = $false
            foreach ($choice in $node['enum']) {
                if ([LdoJsonSchema]::Same($value, $choice)) { $allowed = $true }
            }
            if (-not $allowed) { $found.Add([LdoJsonSchemaChecker]::NotOneOf($node, $value, $path)) }
        }
        if ($node.Contains('const') -and -not [LdoJsonSchema]::Same($value, $node['const'])) {
            $message = "should be $([LdoJsonSchema]::Shown($node['const'])), but is $([LdoJsonSchema]::What($value))"
            $found.Add([LdoJsonSchemaChecker]::Problem($path, 'schema-const', $message + [LdoJsonSchema]::About($node), $false, 'error'))
        }
        if ($value -is [string]) { $this.Text($node, $value, $path, $found) }
        if ([LdoJsonSchema]::IsNumber($value)) { $found.AddRange([LdoJsonSchemaChecker]::Range($node, $value, $path)) }
    }

    [void] Text([System.Collections.IDictionary]$node, [string]$value, [object[]]$path, [System.Collections.Generic.List[LdoJsonSchemaProblem]]$found) {
        $length = [LdoJsonSchema]::Length($value)
        if ($node.Contains('minLength') -and $length -lt $node['minLength']) {
            $message = 'is empty'
            if ($length -gt 0) {
                $message = "$([LdoJsonSchema]::Shown($value)) has $([LdoJsonSchema]::Counted($length, 'character')), fewer than the $($node['minLength']) it needs"
            }
            $found.Add([LdoJsonSchemaChecker]::Problem($path, 'schema-length', $message + [LdoJsonSchema]::About($node), $false, 'error'))
        }
        if ($node.Contains('maxLength') -and $length -gt $node['maxLength']) {
            $message = "has $([LdoJsonSchema]::Counted($length, 'character')), more than the $($node['maxLength']) it may have"
            $found.Add([LdoJsonSchemaChecker]::Problem($path, 'schema-length', $message + [LdoJsonSchema]::About($node), $false, 'error'))
        }
        if ($node.Contains('pattern') -and -not $this.Schema.Search($node['pattern'], $value)) {
            $message = "$([LdoJsonSchema]::Shown($value)) does not match $($node['pattern'])"
            $found.Add([LdoJsonSchemaChecker]::Problem($path, 'schema-pattern', $message + [LdoJsonSchema]::About($node), $false, 'error'))
        }
    }

    static [LdoJsonSchemaProblem[]] Range([System.Collections.IDictionary]$node, [object]$value, [object[]]$path) {
        $shown = [LdoJsonSchema]::Shown($value)
        $broken = [System.Collections.Generic.List[string]]::new()
        if ($node.Contains('minimum') -and [LdoJsonSchema]::Order($value, $node['minimum']) -eq -1) {
            $broken.Add("$shown is less than $([LdoJsonSchema]::Shown($node['minimum']))")
        }
        if ($node.Contains('exclusiveMinimum') -and [LdoJsonSchema]::Order($value, $node['exclusiveMinimum']) -in @(-1, 0)) {
            $broken.Add("$shown is not more than $([LdoJsonSchema]::Shown($node['exclusiveMinimum']))")
        }
        if ($node.Contains('maximum') -and [LdoJsonSchema]::Order($value, $node['maximum']) -eq 1) {
            $broken.Add("$shown is more than $([LdoJsonSchema]::Shown($node['maximum']))")
        }
        if ($node.Contains('exclusiveMaximum') -and [LdoJsonSchema]::Order($value, $node['exclusiveMaximum']) -in @(0, 1)) {
            $broken.Add("$shown is not less than $([LdoJsonSchema]::Shown($node['exclusiveMaximum']))")
        }
        if ($node.Contains('multipleOf') -and -not [LdoJsonSchemaChecker]::Multiple($value, $node['multipleOf'])) {
            $broken.Add("$shown is not a multiple of $($node['multipleOf'])")
        }
        $found = [System.Collections.Generic.List[LdoJsonSchemaProblem]]::new()
        foreach ($message in $broken) {
            $found.Add([LdoJsonSchemaChecker]::Problem($path, 'schema-range', $message + [LdoJsonSchema]::About($node), $false, 'error'))
        }
        return $found.ToArray()
    }

    static [bool] Multiple([object]$value, [object]$divisor) {
        $exact = [LdoJsonSchema]::Exact($value)
        if ($exact -isnot [System.Numerics.BigInteger]) { return $false }
        return [System.Numerics.BigInteger]::Remainder($exact, [System.Numerics.BigInteger]$divisor).IsZero
    }

    # Maps and lists ------------------------------------------------------------------------------

    [void] Map([System.Collections.IDictionary]$node, [System.Collections.IDictionary]$value, [object[]]$path, [System.Collections.Generic.List[LdoJsonSchemaProblem]]$found) {
        $properties = [LdoJsonSchemaChecker]::Keyed($node, 'properties')
        if ($node.Contains('required')) {
            foreach ($name in $node['required']) {
                if (-not $value.Contains($name)) {
                    $property = $null
                    if ($properties.Contains($name)) { $property = $properties[$name] }
                    $found.Add([LdoJsonSchemaChecker]::Missing($name, $property, $path))
                }
            }
        }
        foreach ($name in @($properties.get_Keys())) {
            if ($value.Contains($name)) { $found.AddRange($this.Problems($properties[$name], $value[$name], [LdoJsonSchema]::Extended($path, [string]$name))) }
        }
        $unknown = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($key in @($value.get_Keys())) {
            $others = $this.OtherKey($node, [string]$key, $value[$key], $path)
            foreach ($problem in $others) { if ($problem.Rule -ceq 'schema-unknown-key') { [void]$unknown.Add([string]$key) } }
            $found.AddRange($others)
        }
        if ($node.Contains('propertyNames')) {
            foreach ($key in @($value.get_Keys())) {
                if (-not $unknown.Contains([string]$key)) { $found.AddRange($this.KeyName($node['propertyNames'], [string]$key, $path)) }
            }
        }
        if ($node.Contains('dependencies')) { $found.AddRange($this.Dependencies($node['dependencies'], $value, $path)) }
        $found.AddRange([LdoJsonSchemaChecker]::Size($node, $value.get_Count(), 'key', 'Properties', $path))
    }

    # What a key's name breaks of propertyNames: a key not among those it lists, when it lists them
    # (as Microsoft's schemas do in place of additionalProperties), or else what the name breaks of
    # it, placed at the key.
    [LdoJsonSchemaProblem[]] KeyName([object]$names, [string]$key, [object[]]$path) {
        $listed = $this.FixedTo($names)
        if ($null -ne $listed) {
            $texts = [System.Collections.Generic.List[string]]::new()
            foreach ($name in $listed) {
                if ([LdoJsonSchema]::Same($key, $name)) { return [LdoJsonSchemaProblem[]]@() }
                if ($name -is [string]) { $texts.Add($name) }
            }
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::UnknownKey($key, $texts.ToArray(), [string[]]@(), $path))
        }
        $found = $this.Problems($names, $key, [LdoJsonSchema]::Extended($path, $key))
        foreach ($problem in $found) { $problem.Key = $true }
        return $found
    }

    # What a map breaks of dependencies: for each key it has, the keys that key needs, or the schema
    # the map must then meet.
    [LdoJsonSchemaProblem[]] Dependencies([System.Collections.IDictionary]$dependencies, [System.Collections.IDictionary]$value, [object[]]$path) {
        $found = [System.Collections.Generic.List[LdoJsonSchemaProblem]]::new()
        foreach ($name in @($dependencies.get_Keys())) {
            if (-not $value.Contains($name)) { continue }
            $needs = $dependencies[$name]
            if ($needs -isnot [System.Collections.IList]) {
                $found.AddRange($this.Problems($needs, $value, $path))
                continue
            }
            foreach ($other in $needs) {
                if (-not $value.Contains($other)) {
                    $found.Add([LdoJsonSchemaChecker]::Problem([LdoJsonSchema]::Extended($path, [string]$name), 'schema-dependencies', "needs $other beside it", $true, 'error'))
                }
            }
        }
        return $found.ToArray()
    }

    # A keyword's map of schemas, or an empty one.
    static [System.Collections.IDictionary] Keyed([System.Collections.IDictionary]$node, [string]$keyword) {
        if ($node.Contains($keyword)) { return $node[$keyword] }
        return [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    }

    # What a key beyond those properties names breaks: of the patternProperties it matches, or
    # else of additionalProperties.
    [LdoJsonSchemaProblem[]] OtherKey([System.Collections.IDictionary]$node, [string]$key, [object]$item, [object[]]$path) {
        $properties = [LdoJsonSchemaChecker]::Keyed($node, 'properties')
        $patterns = [LdoJsonSchemaChecker]::Keyed($node, 'patternProperties')
        $found = [System.Collections.Generic.List[LdoJsonSchemaProblem]]::new()
        $matched = $false
        foreach ($pattern in @($patterns.get_Keys())) {
            if ($this.Schema.Search($pattern, $key)) {
                $matched = $true
                $found.AddRange($this.Problems($patterns[$pattern], $item, [LdoJsonSchema]::Extended($path, $key)))
            }
        }
        if ($properties.Contains($key) -or $matched -or -not $node.Contains('additionalProperties')) { return $found.ToArray() }
        $additional = $node['additionalProperties']
        if ($additional -is [bool] -and -not $additional) {
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::UnknownKey($key, [string[]]@($properties.get_Keys()), [string[]]@($patterns.get_Keys()), $path))
        }
        return $this.Problems($additional, $item, [LdoJsonSchema]::Extended($path, $key))
    }

    [void] List([System.Collections.IDictionary]$node, [System.Collections.IList]$value, [object[]]$path, [System.Collections.Generic.List[LdoJsonSchemaProblem]]$found) {
        $found.AddRange([LdoJsonSchemaChecker]::Size($node, $value.Count, 'item', 'Items', $path))
        if ($node.Contains('uniqueItems') -and $node['uniqueItems'] -is [bool] -and $node['uniqueItems']) {
            $found.AddRange([LdoJsonSchemaChecker]::Repeats($value, $path))
        }
        if ($node.Contains('items')) {
            for ($i = 0; $i -lt $value.Count; $i++) {
                $found.AddRange($this.Problems($node['items'], $value[$i], [LdoJsonSchema]::Extended($path, $i)))
            }
        }
    }

    # Forms ---------------------------------------------------------------------------------------

    [void] Forms([System.Collections.IDictionary]$node, [object]$value, [object[]]$path, [System.Collections.Generic.List[LdoJsonSchemaProblem]]$found) {
        if ($node.Contains('allOf')) {
            foreach ($form in $node['allOf']) { $found.AddRange($this.Problems($form, $value, $path)) }
        }
        if ($node.Contains('anyOf')) { $found.AddRange($this.AnyOf($node, $value, $path)) }
        if ($node.Contains('oneOf')) { $found.AddRange($this.OneOf($node, $value, $path)) }
        if ($node.Contains('not') -and [LdoJsonSchemaChecker]::Passes($this.Problems($node['not'], $value, $path))) {
            $found.Add([LdoJsonSchemaChecker]::Problem($path, 'schema-not', 'matches a form it must not' + [LdoJsonSchema]::About($node), $false, 'error'))
        }
        if ($node.Contains('if')) {
            $branch = 'else'
            if ([LdoJsonSchemaChecker]::Passes($this.Problems($node['if'], $value, $path))) { $branch = 'then' }
            if ($node.Contains($branch)) { $found.AddRange($this.Problems($node[$branch], $value, $path)) }
        }
    }

    [LdoJsonSchemaProblem[]] AnyOf([System.Collections.IDictionary]$node, [object]$value, [object[]]$path) {
        $forms = [LdoJsonSchemaForms]::new($this, [object[]]$node['anyOf'], $value, $path)
        for ($i = 0; $i -lt $forms.Forms.Count; $i++) {
            if ($forms.Takes($i)) { return [LdoJsonSchemaProblem[]]@() }
        }
        return $this.Failed($node, $forms, $value, $path, 'schema-any-of')
    }

    [LdoJsonSchemaProblem[]] OneOf([System.Collections.IDictionary]$node, [object]$value, [object[]]$path) {
        $forms = [LdoJsonSchemaForms]::new($this, [object[]]$node['oneOf'], $value, $path)
        $passing = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $forms.Forms.Count; $i++) {
            if ($forms.Takes($i)) { $passing.Add([string]($i + 1)) }
        }
        if ($passing.Count -eq 1) { return [LdoJsonSchemaProblem[]]@() }
        if ($passing.Count -eq 0) { return $this.Failed($node, $forms, $value, $path, 'schema-one-of') }
        $message = "matches forms $([LdoJsonSchema]::Choices($passing.ToArray(), 'and')) of those it may take, where it must match only one"
        return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::Problem($path, 'schema-one-of', $message + [LdoJsonSchema]::About($node), $false, 'error'))
    }

    # What to say of a value that takes none of the forms it may: which keys it needs, when that
    # is all the forms say, else what is wrong with the form fitting it best.
    [LdoJsonSchemaProblem[]] Failed([System.Collections.IDictionary]$node, [LdoJsonSchemaForms]$forms, [object]$value, [object[]]$path, [string]$rule) {
        $needs = [LdoJsonSchemaChecker]::Needs($forms.Forms)
        if ($needs.Count -gt 0) {
            $message = "needs one of $([LdoJsonSchema]::Choices($needs, 'or'))"
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::Problem($path, $rule, $message + [LdoJsonSchema]::About($node), $true, 'error'))
        }
        $fitting = [System.Collections.Generic.List[int]]::new()
        $names = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $forms.Forms.Count; $i++) {
            $types = $this.TypeOf($forms.Forms[$i])
            $fits = $null -eq $types
            if (-not $fits) {
                foreach ($name in $types) {
                    if ([LdoJsonSchema]::Admits($name, $value)) { $fits = $true }
                    if (-not $names.Contains($name)) { $names.Add($name) }
                }
            }
            if ($fits) { $fitting.Add($i) }
        }
        if ($fitting.Count -eq 0 -and $names.Count -eq 0) {
            # Every form is false: nothing is allowed.
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::NotAllowed($path))
        }
        if ($fitting.Count -eq 0) { return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::WrongType($node, $names.ToArray(), $value, $path)) }
        return $this.Best($forms, $fitting.ToArray(), $value, $path, $rule)
    }

    # What is wrong with the form that fits a value best: the one whose fixed keys its keys match
    # most, then with fewest problems. When every form fixes one key of it to other values, that
    # key is what is wrong, and the values the forms allow it are named.
    [LdoJsonSchemaProblem[]] Best([LdoJsonSchemaForms]$forms, [int[]]$fitting, [object]$value, [object[]]$path, [string]$rule) {
        # The closest fit has fewest keys fixed to other values, then most fixed to its own.
        $fewestWrong = [int]::MaxValue
        $mostRight = -1
        foreach ($number in $fitting) {
            $wrong = $forms.Fixed[$number].Wrong.get_Count()
            $right = $forms.Fixed[$number].Right
            if ($wrong -lt $fewestWrong -or ($wrong -eq $fewestWrong -and $right -gt $mostRight)) {
                $fewestWrong = $wrong
                $mostRight = $right
            }
        }
        $tied = [System.Collections.Generic.List[int]]::new()
        foreach ($number in $fitting) {
            if ($forms.Fixed[$number].Wrong.get_Count() -eq $fewestWrong -and $forms.Fixed[$number].Right -eq $mostRight) { $tied.Add($number) }
        }
        $key = $forms.OneWrongKey($tied.ToArray())
        if ($null -ne $key) {
            $choices = [System.Collections.Generic.List[object]]::new()
            foreach ($number in $tied) {
                foreach ($choice in $forms.Fixed[$number].Wrong[$key]) {
                    $before = $false
                    foreach ($kept in $choices) { if ([LdoJsonSchema]::Same($choice, $kept)) { $before = $true } }
                    if (-not $before) { $choices.Add($choice) }
                }
            }
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::NotAChoice($choices.ToArray(), $value[$key], [LdoJsonSchema]::Extended($path, $key), $rule, ''))
        }
        $best = -1
        $fewest = 0
        foreach ($number in $tied) {
            $errors = [LdoJsonSchemaChecker]::Errors($forms.Problems($number))
            if ($best -lt 0 -or $errors -lt $fewest) {
                $best = $number
                $fewest = $errors
            }
        }
        return $forms.Problems($best)
    }

    # The types a form allows, following a $ref to them; null for any.
    [string[]] TypeOf([object]$form) {
        if ($form -is [bool] -and -not $form) { return [string[]]@() }
        $form = $this.ThroughRefs($form, [string[]]@('type'))
        if ($form -isnot [System.Collections.IDictionary] -or -not $form.Contains('type')) { return $null }
        return [LdoJsonSchemaChecker]::Names($form['type'])
    }

    # The keys of a map that a form fixes (with a const or an enum, such as a type key) to other
    # values, with the values it allows each; and how many it fixes to the map's own values.
    [LdoJsonSchemaFixed] FixedKeys([object]$form, [object]$value) {
        $fixed = [LdoJsonSchemaFixed]::new()
        $form = $this.ThroughRefs($form, [string[]]@('properties'))
        if ($value -isnot [System.Collections.IDictionary] -or $form -isnot [System.Collections.IDictionary] -or -not $form.Contains('properties')) { return $fixed }
        $properties = $form['properties']
        if ($properties -isnot [System.Collections.IDictionary]) { return $fixed }
        foreach ($name in @($properties.get_Keys())) {
            $choices = $this.FixedTo($properties[$name])
            if ($null -eq $choices -or -not $value.Contains($name)) { continue }
            $matched = $false
            foreach ($choice in $choices) { if ([LdoJsonSchema]::Same($value[$name], $choice)) { $matched = $true } }
            if ($matched) { $fixed.Right++ } else { $fixed.Wrong[[string]$name] = $choices }
        }
        return $fixed
    }

    # The values a key's schema fixes it to, with a const or an enum; null if it does not.
    [object[]] FixedTo([object]$property) {
        $property = $this.ThroughRefs($property, [string[]]@('const', 'enum'))
        if ($property -isnot [System.Collections.IDictionary]) { return $null }
        if ($property.Contains('const')) { return [object[]]@(, $property['const']) }
        if ($property.Contains('enum') -and $property['enum'] -is [System.Collections.IList]) {
            $choices = [System.Collections.Generic.List[object]]::new()
            foreach ($choice in $property['enum']) { $choices.Add($choice) }
            return $choices.ToArray()
        }
        return $null
    }

    # The form, or the schema its $ref leads to (and theirs), until one has one of the keywords
    # or there is no $ref to follow.
    [object] ThroughRefs([object]$form, [string[]]$keywords) {
        $seen = [System.Collections.Generic.HashSet[object]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
        while ($form -is [System.Collections.IDictionary] -and $form.Contains('$ref') -and -not [LdoJsonSchemaChecker]::HasAny($form, $keywords) -and $seen.Add($form)) {
            $form = $this.Schema.Resolve($form['$ref'])
        }
        return $form
    }

    static [bool] HasAny([System.Collections.IDictionary]$form, [string[]]$keywords) {
        foreach ($keyword in $keywords) { if ($form.Contains($keyword)) { return $true } }
        return $false
    }

    # When every form only names keys that are required, each form's keys; else none.
    static [string[]] Needs([object[]]$forms) {
        $needs = [System.Collections.Generic.List[string]]::new()
        foreach ($form in $forms) {
            if ($form -isnot [System.Collections.IDictionary] -or -not $form.Contains('required') -or $form['required'].Count -eq 0) { return [string[]]@() }
            foreach ($keyword in @($form.get_Keys())) {
                if (@('required', 'description', 'title', '$comment') -cnotcontains $keyword) { return [string[]]@() }
            }
            $needs.Add([LdoJsonSchema]::Choices([string[]]@($form['required']), 'and'))
        }
        return $needs.ToArray()
    }

    static [bool] Passes([LdoJsonSchemaProblem[]]$problems) {
        return [LdoJsonSchemaChecker]::Errors($problems) -eq 0
    }

    static [int] Errors([LdoJsonSchemaProblem[]]$problems) {
        $count = 0
        foreach ($problem in $problems) { if ($problem.Severity -ceq 'error') { $count++ } }
        return $count
    }

    # Problems ------------------------------------------------------------------------------------

    static [LdoJsonSchemaProblem] Problem([object[]]$path, [string]$rule, [string]$message, [bool]$key, [string]$severity) {
        return [LdoJsonSchemaProblem]::new($path, $key, $severity, $rule, "$([LdoJsonSchema]::Subject($path)): $message")
    }

    static [LdoJsonSchemaProblem] NotAllowed([object[]]$path) {
        return [LdoJsonSchemaChecker]::Problem($path, 'schema-not-allowed', 'not allowed here', $true, 'error')
    }

    static [LdoJsonSchemaProblem] WrongType([System.Collections.IDictionary]$node, [string[]]$names, [object]$value, [object[]]$path) {
        $words = [System.Collections.Generic.List[string]]::new()
        foreach ($name in $names) { $words.Add([LdoJsonSchema]::TypeWords[[array]::IndexOf([LdoJsonSchema]::TypeNames, $name)]) }
        $message = "should be $([LdoJsonSchema]::Choices($words.ToArray(), 'or')), but is $([LdoJsonSchema]::What($value))"
        return [LdoJsonSchemaChecker]::Problem($path, 'schema-type', $message + [LdoJsonSchema]::About($node), $false, 'error')
    }

    static [LdoJsonSchemaProblem] NotOneOf([System.Collections.IDictionary]$node, [object]$value, [object[]]$path) {
        return [LdoJsonSchemaChecker]::NotAChoice([object[]]$node['enum'], $value, $path, 'schema-enum', [LdoJsonSchema]::About($node))
    }

    # A value that is none of the choices, naming them (text listed in several cases once, as
    # first listed), and the one meant when one is close.
    static [LdoJsonSchemaProblem] NotAChoice([object[]]$choices, [object]$value, [object[]]$path, [string]$rule, [string]$about) {
        if ($choices.Count -eq 0) { return [LdoJsonSchemaChecker]::NotAllowed($path) }
        $close = $null
        if ($value -is [string]) {
            $texts = [System.Collections.Generic.List[string]]::new()
            foreach ($choice in $choices) { if ($choice -is [string]) { $texts.Add($choice) } }
            $close = [LdoJsonSchema]::Close($value, $texts.ToArray())
        }
        $choices = [LdoJsonSchemaChecker]::Once($choices)
        $message = ''
        if ($choices.Count -eq 1) {
            $message = "should be $([LdoJsonSchema]::Shown($choices[0])), but is $([LdoJsonSchema]::What($value))"
        }
        else {
            $shown = [System.Collections.Generic.List[string]]::new()
            foreach ($choice in $choices) { $shown.Add([LdoJsonSchema]::Shown($choice)) }
            $message = "$([LdoJsonSchema]::Shown($value)) is not one of $([LdoJsonSchema]::Choices($shown.ToArray(), 'or'))"
        }
        if ($null -ne $close) { $message += ": did you mean $([LdoJsonSchema]::Shown($close))?" }
        return [LdoJsonSchemaChecker]::Problem($path, $rule, $message + $about, $false, 'error')
    }

    # The choices without text that differs from text before it only by case.
    static [object[]] Once([object[]]$choices) {
        $kept = [System.Collections.Generic.List[object]]::new()
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($choice in $choices) {
            if ($choice -is [string] -and -not $seen.Add([LdoJsonSchema]::AsciiLower($choice))) { continue }
            $kept.Add($choice)
        }
        return $kept.ToArray()
    }

    static [LdoJsonSchemaProblem] Missing([string]$name, [object]$property, [object[]]$path) {
        return [LdoJsonSchemaChecker]::Problem($path, 'schema-required', "has no $name, which it needs$([LdoJsonSchema]::About($property))", $true, 'error')
    }

    static [LdoJsonSchemaProblem] UnknownKey([string]$key, [string[]]$names, [string[]]$patterns, [object[]]$path) {
        $close = [LdoJsonSchema]::Close($key, $names)
        $told = ' (no keys are allowed here)'
        if ($null -ne $close) { $told = ": did you mean ${close}?" }
        elseif ($names.Count -eq 1) { $told = " (the only key here is $($names[0]))" }
        elseif ($names.Count -gt 0) { $told = " (the keys here are $([LdoJsonSchema]::Choices($names, 'and')))" }
        elseif ($patterns.Count -gt 0) { $told = " (a key here must match $([LdoJsonSchema]::Choices($patterns, 'or')))" }
        return [LdoJsonSchemaChecker]::Problem([LdoJsonSchema]::Extended($path, $key), 'schema-unknown-key', 'not a key here' + $told, $true, 'error')
    }

    # What a map's keys or a list's items break of minProperties and maxProperties, or minItems
    # and maxItems.
    static [LdoJsonSchemaProblem[]] Size([System.Collections.IDictionary]$node, [int]$size, [string]$noun, [string]$keyword, [object[]]$path) {
        if ($node.Contains("min$keyword") -and $size -lt $node["min$keyword"]) {
            $message = 'is empty'
            if ($size -gt 0) { $message = "has $([LdoJsonSchema]::Counted($size, $noun)), fewer than the $($node["min$keyword"]) it needs" }
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::Problem($path, 'schema-count', $message + [LdoJsonSchema]::About($node), $true, 'error'))
        }
        if ($node.Contains("max$keyword") -and $size -gt $node["max$keyword"]) {
            $message = "has $([LdoJsonSchema]::Counted($size, $noun)), more than the $($node["max$keyword"]) it may have"
            return [LdoJsonSchemaProblem[]]@([LdoJsonSchemaChecker]::Problem($path, 'schema-count', $message + [LdoJsonSchema]::About($node), $true, 'error'))
        }
        return [LdoJsonSchemaProblem[]]@()
    }

    static [LdoJsonSchemaProblem[]] Repeats([System.Collections.IList]$items, [object[]]$path) {
        $found = [System.Collections.Generic.List[LdoJsonSchemaProblem]]::new()
        for ($i = 0; $i -lt $items.Count; $i++) {
            for ($before = 0; $before -lt $i; $before++) {
                if ([LdoJsonSchema]::Same($items[$i], $items[$before])) {
                    $message = "the same as item $before before it, where each item must differ"
                    $found.Add([LdoJsonSchemaChecker]::Problem([LdoJsonSchema]::Extended($path, $i), 'schema-unique', $message, $false, 'error'))
                    break
                }
            }
        }
        return $found.ToArray()
    }
}

class LdoJsonSchemaFixed {
    # The keys of a map that one form fixes (with a const or an enum) to other values, with the
    # values it allows each, and how many it fixes to the map's own values.
    [System.Collections.Specialized.OrderedDictionary]$Wrong = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    [int]$Right = 0
}

class LdoJsonSchemaForms {
    # The forms a value may take (anyOf, oneOf), each checked only when what it says is needed. A
    # form that fixes one of the value's keys to other values (with a const or an enum) cannot be
    # taken, so it is checked only to say what is wrong with it, should it fit best: an action's
    # inner actions are then checked once, by the form for its type, not once by every form that
    # holds actions.
    [object[]]$Forms
    [LdoJsonSchemaFixed[]]$Fixed
    hidden [LdoJsonSchemaChecker]$Checker
    hidden [object]$Value
    hidden [object[]]$Path
    hidden [System.Collections.Generic.Dictionary[int, LdoJsonSchemaProblem[]]]$Found = [System.Collections.Generic.Dictionary[int, LdoJsonSchemaProblem[]]]::new()

    LdoJsonSchemaForms([LdoJsonSchemaChecker]$checker, [object[]]$forms, [object]$value, [object[]]$path) {
        $this.Forms = $forms
        $this.Checker = $checker
        $this.Value = $value
        $this.Path = $path
        $this.Fixed = [LdoJsonSchemaFixed[]]::new($forms.Count)
        for ($i = 0; $i -lt $forms.Count; $i++) { $this.Fixed[$i] = $checker.FixedKeys($forms[$i], $value) }
    }

    # Whether the value takes the form.
    [bool] Takes([int]$number) {
        return $this.Fixed[$number].Wrong.get_Count() -eq 0 -and [LdoJsonSchemaChecker]::Passes($this.Problems($number))
    }

    # What the value breaks of the form, checked the first time it is asked.
    [LdoJsonSchemaProblem[]] Problems([int]$number) {
        if (-not $this.Found.ContainsKey($number)) {
            $this.Found[$number] = $this.Checker.Problems($this.Forms[$number], $this.Value, $this.Path)
        }
        return $this.Found[$number]
    }

    # The one key each of the forms fixes to other values, when each fixes just that one key and
    # it is the same key; else null.
    [object] OneWrongKey([int[]]$numbers) {
        $key = $null
        foreach ($number in $numbers) {
            $wrong = $this.Fixed[$number].Wrong
            if ($wrong.get_Count() -ne 1) { return $null }
            $name = @($wrong.get_Keys())[0]
            if ($null -eq $key) { $key = $name }
            elseif (-not [string]::Equals($key, $name)) { return $null }
        }
        return $key
    }
}

# Reading files and text ---------------------------------------------------------------------

function Read-LdoJsonFile {
    # Internal: a file's text, decoded as UTF-8 strictly, with any byte order mark kept.
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "no such file: $Path" }
    try {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath)
        return [System.Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    }
    catch {
        throw "cannot read ${Path}: $($_.Exception.Message)"
    }
}

function Read-LdoJsonDocument {
    # Internal: the documents in some text, repaired and expanded as asked, each repair and
    # warning logged as "label:line:column: message". Errors say where, and what -Repair fixes.
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory)][string]$Label,
        [switch]$Repair,
        [switch]$Expand
    )

    try {
        $parsed = [LdoJsonText]::Parse($Text, [bool]$Repair)
    }
    catch {
        $cause = [LdoJsonText]::Cause($_.Exception)
        if ($cause -isnot [LdoJsonError]) { throw }
        throw (New-LdoJsonError -Exception $cause -Label $Label)
    }
    foreach ($note in $parsed.Notes) {
        $level = if ($note.Severity -ceq 'fixed') { 'INFO' } else { 'WARN' }
        Write-LdoLog -Level $level -Message "${Label}:$($note.Line):$($note.Column): $($note.Message)"
    }
    $documents = $parsed.Documents
    if ($Expand) {
        $counter = [int[]]@(0)
        $documents = [LdoJsonText]::Expand($documents, $counter)
        if ($counter[0] -gt 0) { Write-LdoLog -Level INFO -Message "${Label}: expanded $($counter[0]) string(s) holding JSON" }
    }
    return , [object[]]$documents
}

function New-LdoJsonError {
    # Internal: a not-JSON error as the caller sees it: where, and what -Repair would fix.
    [OutputType([System.FormatException])]
    param([Parameter(Mandatory)]$Exception, [Parameter(Mandatory)][string]$Label)

    $message = "${Label}: $($Exception.Message)"
    if ($Exception.Repairable.Count -gt 0) {
        $kinds = ($Exception.Repairable | ForEach-Object { [LdoJsonText]::Repairable[$_] }) -join ', '
        if ($Exception.Complete) {
            $message += " (-Repair fixes $kinds, and notes each fix)"
        }
        else {
            $message += " (-Repair fixes $kinds, but more than that is wrong: Test-LdoJson lists it all)"
        }
    }
    $result = [LdoJsonError]::new($message)
    $result.Repairable = $Exception.Repairable
    $result.Complete = $Exception.Complete
    $result.Empty = $Exception.Empty
    return $result
}

function Get-LdoJsonSource {
    # Internal: what to read, as label and text: a file, or the content given.
    [OutputType([pscustomobject])]
    param([string]$Path, [string[]]$Content)

    if ($Path) { return [pscustomobject]@{ Label = $Path; Text = (Read-LdoJsonFile -Path $Path) } }
    return [pscustomobject]@{ Label = 'content'; Text = ($Content -join "`n") }
}

# Public ------------------------------------------------------------------------------------

function ConvertFrom-LdoJson {
    <#
    .SYNOPSIS
        Reads JSON strictly, or repaired, into ordered, case-sensitive objects.

    .DESCRIPTION
        Reads one JSON document, or several one after another (JSON Lines, or pretty-printed
        documents back to back), and writes each to the pipeline as one object. Unlike
        ConvertFrom-Json it keeps JSON as it is: objects are ordered dictionaries whose keys
        are case-sensitive (so "a" and "A" are two keys, not an error), strings stay strings
        (no dates), and numbers are [long], [System.Numerics.BigInteger] or [double], so a
        big number keeps every digit. NaN and Infinity, which JSON cannot hold, are refused.

        Text that is nearly JSON is refused, saying where it broke and whether -Repair would
        fix it. -Repair fixes what people paste and tools half-write: comments, trailing
        commas, single-quoted strings, unquoted keys, Python's True, False and None,
        JavaScript's undefined, NaN and Infinity (as null), and documents run together on
        one line. Each fix is logged with its line and column, and so is a key given twice.

        The twin of the ldo CLI's ldo json show: both meet the same shared cases.

    .PARAMETER Path
        A JSON or JSON Lines file.

    .PARAMETER Content
        JSON text, or lines of it from the pipeline (Get-Content), which are joined.

    .PARAMETER Repair
        Fix comments, trailing commas, single quotes, unquoted keys, True, False, None,
        undefined, NaN, Infinity and documents run together first, logging each fix.

    .PARAMETER Expand
        Unpack strings that hold a JSON object or array (a Logic App's definition, often)
        into what they hold, however deep.

    .EXAMPLE
        ConvertFrom-LdoJson -Path ./export.json -Expand

    .EXAMPLE
        Get-Clipboard | ConvertFrom-LdoJson -Repair | ConvertTo-LdoYaml

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([object])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Content', ValueFromPipeline)][AllowEmptyString()][string[]]$Content,
        [switch]$Repair,
        [switch]$Expand
    )

    begin { $lines = [System.Collections.Generic.List[string]]::new() }
    process { if ($PSCmdlet.ParameterSetName -eq 'Content') { $lines.AddRange($Content) } }
    end {
        $source = Get-LdoJsonSource -Path $Path -Content $lines
        $documents = Read-LdoJsonDocument -Text $source.Text -Label $source.Label -Repair:$Repair -Expand:$Expand
        foreach ($document in $documents) { $PSCmdlet.WriteObject($document, $false) }
    }
}

function Repair-LdoJson {
    <#
    .SYNOPSIS
        Repairs text that is nearly JSON, and returns the JSON text.

    .DESCRIPTION
        Fixes what people paste and tools half-write, keeping everything else as written
        (spacing, order, numbers): comments are removed, trailing commas dropped,
        single-quoted strings double-quoted, unquoted keys quoted, Python's True, False and
        None and JavaScript's undefined written as JSON's, NaN and Infinity written as null,
        and documents run together on one line put one to a line. Nothing inside a string is
        touched. Each fix is logged with its line and column.

        Throws if the text is still not JSON once repaired, saying where. Test-LdoJson lists
        every problem at once.

    .PARAMETER Path
        A file of nearly JSON.

    .PARAMETER Content
        Nearly JSON text, or lines of it from the pipeline, which are joined.

    .EXAMPLE
        Repair-LdoJson -Path ./settings.jsonc | Set-Content ./settings.json

    .EXAMPLE
        Get-Clipboard | Repair-LdoJson

    .OUTPUTS
        System.String
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Content', ValueFromPipeline)][AllowEmptyString()][string[]]$Content
    )

    begin { $lines = [System.Collections.Generic.List[string]]::new() }
    process { if ($PSCmdlet.ParameterSetName -eq 'Content') { $lines.AddRange($Content) } }
    end {
        $source = Get-LdoJsonSource -Path $Path -Content $lines
        try {
            $parsed = [LdoJsonText]::Parse($source.Text, $true)
        }
        catch {
            $cause = [LdoJsonText]::Cause($_.Exception)
            if ($cause -isnot [LdoJsonError]) { throw }
            throw (New-LdoJsonError -Exception $cause -Label $source.Label)
        }
        foreach ($note in $parsed.Notes) {
            $level = if ($note.Severity -ceq 'fixed') { 'INFO' } else { 'WARN' }
            Write-LdoLog -Level $level -Message "$($source.Label):$($note.Line):$($note.Column): $($note.Message)"
        }
        return $parsed.Text
    }
}

function Test-LdoJson {
    <#
    .SYNOPSIS
        Checks JSON for what stops it being JSON, and what its readers lose or refuse.

    .DESCRIPTION
        Lists each problem with its file, line and column. Errors: comments, trailing commas,
        single quotes, unquoted keys, True, False, None and undefined, NaN and Infinity,
        documents run together on one line (all of which -Repair fixes), and anything else
        that is not JSON. Warnings: a key given twice (readers keep one, most often the last,
        and say nothing), keys that differ only in case (ConvertFrom-Json refuses them), and
        a byte order mark (Python's json and Go's encoding/json refuse it).

        With -SchemaPath, each document of valid JSON is checked against a JSON Schema too, and
        each problem placed at the key or value at fault: a key the schema does not have
        (naming the key meant, when one is close), a value it does not allow, a key it needs.
        What the schema marks deprecated is a warning. See Read-LdoJsonSchema for what a schema
        may use.

        The twin of the ldo CLI's ldo json check: both meet the same shared cases.

    .PARAMETER Path
        JSON files, or folders (every .json file under each).

    .PARAMETER Content
        JSON text to check.

    .PARAMETER SchemaPath
        A JSON Schema file to check each document against as well.

    .PARAMETER Quiet
        Return $true when there is no error (and, with -Strict, no warning), instead of the
        problems.

    .PARAMETER Strict
        With -Quiet, count warnings as failures too.

    .EXAMPLE
        Test-LdoJson -Path ./exports | Format-Table

    .EXAMPLE
        if (-not (Test-LdoJson -Path ./rule.json -Quiet -Strict)) { throw 'rule.json needs attention' }

    .EXAMPLE
        Test-LdoJson -Path ./rules -SchemaPath ./rule.schema.json | Format-Table

    .OUTPUTS
        System.Management.Automation.PSCustomObject, or System.Boolean with -Quiet
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject], [bool])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('FullName')][ValidateNotNullOrEmpty()][string[]]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Content')][AllowEmptyString()][string]$Content,
        [ValidateNotNullOrEmpty()][string]$SchemaPath,
        [switch]$Quiet,
        [switch]$Strict
    )

    begin {
        $found = [System.Collections.Generic.List[object]]::new()
        $schema = $null
        if ($SchemaPath) { $schema = Read-LdoJsonSchema -Path $SchemaPath }
    }
    process {
        $sources = if ($PSCmdlet.ParameterSetName -eq 'Content') {
            [pscustomobject]@{ Label = 'content'; Text = $Content }
        }
        else {
            foreach ($file in (Get-LdoJsonFileList -Path $Path)) { [pscustomobject]@{ Label = $file; Text = (Read-LdoJsonFile -Path $file) } }
        }
        foreach ($source in $sources) {
            foreach ($note in [LdoJsonText]::Check($source.Text, $schema)) {
                $found.Add([pscustomobject]@{
                        File = $source.Label
                        Line = $note.Line
                        Column = $note.Column
                        Severity = $note.Severity
                        Rule = $note.Rule
                        Message = $note.Message
                    })
            }
        }
    }
    end {
        if (-not $Quiet) { return $found.ToArray() }
        $failing = @($found | Where-Object { $_.Severity -ceq 'error' -or ($Strict -and $_.Severity -ceq 'warning') })
        return $failing.Count -eq 0
    }
}

function Read-LdoJsonSchema {
    <#
    .SYNOPSIS
        Reads a JSON Schema, to check documents against, refusing one it cannot check.

    .DESCRIPTION
        Reads the schema with nothing installed, and checks once what it uses. It reads draft
        7's keywords, and those later drafts share with it: type, enum, const, required,
        properties, patternProperties, additionalProperties, items, minItems, maxItems,
        uniqueItems, minLength, maxLength, pattern, minimum, maximum, exclusiveMinimum,
        exclusiveMaximum, multipleOf (a whole number), minProperties, maxProperties,
        propertyNames, dependencies, allOf, anyOf, oneOf, not, if, then, else, $ref to $defs or
        definitions in the same file, and deprecated (a warning). A pattern is read as JSON
        Schema writes them (ECMA 262's): \d is 0 to 9 only, $ is the end of the text, and \p{L}
        is a Unicode general category. A schema that says it is draft 4 is read as draft 7.

        A schema using what it cannot check is refused, naming the keyword and where it is,
        rather than half checked: a $ref to another file or a URL (nothing is fetched: copy what
        it names into $defs), unevaluatedProperties, prefixItems, contains and
        dependentRequired. Annotations (title, default, format) are passed over.

        The schema's Check method gives a problem for everything a value breaks of it: its
        Path (keys and item numbers), whether it belongs at the value's Key, and its Severity,
        Rule and Message. Test-LdoYaml and Test-LdoJson take -SchemaPath, and place each
        problem at its line and column.

        The twin of the ldo CLI's core.json_schema: both meet the same shared cases.

    .PARAMETER Path
        The schema's file.

    .PARAMETER Content
        The schema as JSON text.

    .PARAMETER Name
        What to call the schema given as -Content in messages.

    .EXAMPLE
        $schema = Read-LdoJsonSchema -Path ./rule.schema.json
        $schema.Check((ConvertFrom-LdoJson -Path ./rule.json)) | Format-Table Rule, Message

    .OUTPUTS
        LdoJsonSchema
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([object])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Content')][AllowEmptyString()][string]$Content,
        [Parameter(ParameterSetName = 'Content')][ValidateNotNullOrEmpty()][string]$Name = 'content'
    )

    $label = $Name
    $text = $Content
    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $label = $Path
        $text = Read-LdoJsonFile -Path $Path
    }
    $parsed = $null
    try {
        $parsed = [LdoJsonText]::Parse($text, $false)
    }
    catch {
        $cause = [LdoJsonText]::Cause($_.Exception)
        if ($cause -isnot [LdoJsonError]) { throw }
        throw [LdoJsonSchemaError]::new("cannot read the schema ${label}: $($cause.Message)", '')
    }
    if ($parsed.Documents.Count -ne 1) {
        throw [LdoJsonSchemaError]::new("cannot read the schema ${label}: it holds more than one document", '')
    }
    try {
        return [LdoJsonSchema]::new($parsed.Documents[0], $label)
    }
    catch {
        $cause = [LdoJsonText]::Cause($_.Exception)
        if ($cause -isnot [LdoJsonSchemaError]) { throw }
        $message = $cause.Message
        if ($cause.Hint) { $message += " ($($cause.Hint))" }
        throw [LdoJsonSchemaError]::new($message, $cause.Hint)
    }
}

function Get-LdoJsonFileList {
    # Internal: each path, with a folder standing for every .json file under it, sorted.
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string[]]$Path)

    $files = foreach ($item in $Path) {
        if (Test-Path -LiteralPath $item -PathType Container) {
            $inside = @(Get-ChildItem -LiteralPath $item -Recurse -File -Filter '*.json' | Sort-Object FullName | ForEach-Object FullName)
            if ($inside.Count -eq 0) { throw "no .json files under $item" }
            $inside
        }
        else {
            $item
        }
    }
    return , [string[]]@($files)
}

function Get-LdoJsonValue {
    <#
    .SYNOPSIS
        Gets values out of JSON by path, ready to use or pipe on.

    .DESCRIPTION
        Reads JSON (as ConvertFrom-LdoJson does) and returns what a path names in each
        document: alert.severity, items[0], items[-1] (the last), items[].name (each item's),
        ["key.with.dots"] for a key a plain name cannot spell, or . for all of it. A string
        comes back as it is, so Get-LdoJsonValue rule.json query gives the query itself.
        When nothing is there, the error says what is: the keys of the object, or the length
        of the list.

        The twin of the ldo CLI's ldo json get: both read paths the same way, by the same
        shared cases.

    .PARAMETER Path
        A JSON file.

    .PARAMETER Content
        JSON text.

    .PARAMETER InputObject
        Objects already read (ConvertFrom-LdoJson's, ConvertFrom-Json's, or hashtables).

    .PARAMETER Field
        The path to get, such as alert.mitre[].tactic.

    .PARAMETER Repair
        Repair the JSON first, as ConvertFrom-LdoJson -Repair does.

    .PARAMETER Expand
        Unpack strings holding JSON first, so the path can reach inside them.

    .PARAMETER Detailed
        Return each value with the path that names it alone (alert.mitre[1].tactic), and its
        file, instead of the values alone.

    .EXAMPLE
        Get-LdoJsonValue -Path ./rule.json -Field query

    .EXAMPLE
        Get-LdoJsonValue -Path ./export.json -Field 'properties.definition.actions' -Expand -Detailed

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([object])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Content')][AllowEmptyString()][string]$Content,
        [Parameter(Mandatory, ParameterSetName = 'InputObject', ValueFromPipeline)][AllowNull()]$InputObject,
        [Parameter(Mandatory, Position = 1)][ValidateNotNull()][string]$Field,
        [switch]$Repair,
        [switch]$Expand,
        [switch]$Detailed
    )

    begin {
        $steps = ConvertTo-LdoFieldStep -Field $Field
        $documents = [System.Collections.Generic.List[object]]::new()
        $label = $null
    }
    process {
        if ($PSCmdlet.ParameterSetName -eq 'InputObject') { $documents.Add([LdoJsonData]::Convert($InputObject)) }
    }
    end {
        if ($PSCmdlet.ParameterSetName -ne 'InputObject') {
            $source = Get-LdoJsonSource -Path $Path -Content $Content
            $label = $source.Label
            $documents.AddRange([object[]](Read-LdoJsonDocument -Text $source.Text -Label $label -Repair:$Repair -Expand:$Expand))
        }
        elseif ($Expand) {
            $documents = [System.Collections.Generic.List[object]]::new([object[]][LdoJsonText]::Expand($documents.ToArray(), [int[]]@(0)))
        }
        foreach ($match in (Find-LdoJsonMatch -Document $documents.ToArray() -Step $steps)) {
            if ($Detailed) { [pscustomobject]@{ File = $label; Path = $match.Path; Value = $match.Value } }
            else { $PSCmdlet.WriteObject($match.Value, $false) }
        }
    }
}

function ConvertTo-LdoFieldStep {
    # Internal: a field path's steps, or an error saying where it cannot be read.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Field)

    try {
        return , [LdoFieldPath]::Parse($Field)
    }
    catch {
        $cause = [LdoJsonText]::Cause($_.Exception)
        if ($cause -isnot [LdoFieldPathError]) { throw }
        throw [System.ArgumentException]::new($cause.Message, 'Field')
    }
}

function Find-LdoJsonMatch {
    # Internal: what the steps reach in each document. Nothing in one of several documents is
    # passed over; nothing in any is an error, saying what is there.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Document, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Step)

    $found = [System.Collections.Generic.List[object]]::new()
    $missing = $null
    foreach ($item in $Document) {
        try {
            $found.AddRange([LdoFieldPath]::Resolve($item, [LdoFieldStep[]]$Step))
        }
        catch {
            $cause = [LdoJsonText]::Cause($_.Exception)
            if ($cause -isnot [LdoFieldPathMissing]) { throw }
            if ($null -eq $missing) { $missing = $cause }
        }
    }
    if ($found.Count -eq 0 -and $null -ne $missing) {
        throw [System.Collections.Generic.KeyNotFoundException]::new("$($missing.Message): $($missing.Hint)")
    }
    return , $found.ToArray()
}

function Merge-LdoJson {
    <#
    .SYNOPSIS
        Merges JSON documents into one: a base, and each document after it laid over it.

    .DESCRIPTION
        A deep merge by default: an object laid over an object merges key by key, all the
        way down, and anything else the later document has wins, a list whole unless -Lists
        says otherwise; null sets null. With -Patch it is a merge patch (RFC 7396), the
        PATCH body of Azure's REST guidelines and kubectl patch --type merge: null deletes a
        key, and a list is always replaced. Either way keys are case-sensitive, the base's
        keys keep their order and new ones follow, and a value laid over an equal one (1.0
        over 1) is no change.

        -Strict refuses a key a later document adds that nothing before it had, or deletes
        when it is not there: a misspelt key otherwise adds itself, and the change it meant
        never happens. -Changes returns what each document added, changed and removed
        instead of the result.

        The twin of the ldo CLI's ldo json merge: both meet the same shared cases.

    .PARAMETER Path
        JSON files in the order they apply: the first is the base. A file holding several
        documents gives each in turn.

    .PARAMETER InputObject
        Documents already read, in order: ConvertFrom-LdoJson's, ConvertFrom-Json's, or
        hashtables. Piped, each object is a document; given as a parameter
        (-InputObject $base, $prod), each item of the list is.

    .PARAMETER Patch
        Merge as a merge patch (RFC 7396): null deletes a key, and lists are replaced.

    .PARAMETER Lists
        What a list laid over a list does in a deep merge: replace (the default), append,
        unique (append only what is not already there), or by-key=FIELD (merge items whose
        FIELD matches, such as by-key=name, and add the rest).

    .PARAMETER Strict
        Refuse a key a later document adds, or deletes, that nothing before it had.

    .PARAMETER Changes
        Return each change (Path, Change, From, To, Document, File) instead of the result.

    .PARAMETER Repair
        Repair each file first, as ConvertFrom-LdoJson -Repair does.

    .PARAMETER Expand
        Unpack strings holding JSON in each document first.

    .EXAMPLE
        Merge-LdoJson -Path ./rule.json, ./prod.json -Strict | ConvertTo-Json -Depth 100

    .EXAMPLE
        Merge-LdoJson -Path ./base.json, ./prod.json -Lists by-key=name -Changes | Format-Table

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([object], [object[]], [pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][ValidateNotNullOrEmpty()][string[]]$Path,
        [Parameter(Mandatory, ParameterSetName = 'InputObject', ValueFromPipeline)][AllowNull()][AllowEmptyCollection()]$InputObject,
        [switch]$Patch,
        [ValidateNotNullOrEmpty()][string]$Lists = 'replace',
        [switch]$Strict,
        [switch]$Changes,
        [switch]$Repair,
        [switch]$Expand
    )

    begin {
        $documents = [System.Collections.Generic.List[object]]::new()
        $labels = [System.Collections.Generic.List[string]]::new()
    }
    process {
        if ($PSCmdlet.ParameterSetName -ne 'InputObject') { return }
        # Piped, each object is a document; given as a parameter, a list is the documents. Set
        # in each branch: an if used as a value would unroll a document that is a list.
        if (-not $MyInvocation.ExpectingInput -and $InputObject -is [array]) { $given = $InputObject }
        else { $given = @(, $InputObject) }
        foreach ($document in $given) {
            $documents.Add([LdoJsonData]::Convert($document))
            $labels.Add("document $($documents.Count)")
        }
    }
    end {
        if ($PSCmdlet.ParameterSetName -eq 'Path') { Add-LdoJsonMergeFile -Path $Path -Document $documents -Label $labels -Repair:$Repair -Expand:$Expand }
        elseif ($Expand) { $documents = [System.Collections.Generic.List[object]]::new([object[]][LdoJsonText]::Expand($documents.ToArray(), [int[]]@(0))) }
        $merger = [LdoJsonMerger]::new()
        try {
            $mode = [LdoJsonMerger]::ParseLists($Lists)
            $merger.ListMode = $mode[0]
            $merger.ListKey = $mode[1]
            $merged = $merger.Merge($documents.ToArray(), [bool]$Patch, [bool]$Strict)
        }
        catch {
            $cause = [LdoJsonText]::Cause($_.Exception)
            if ($cause -isnot [LdoJsonMergeError]) { throw }
            throw (New-LdoJsonMergeError -Exception $cause -Label $labels.ToArray())
        }
        if (-not $Changes) { return , $merged }
        foreach ($change in $merger.Changes) {
            [pscustomobject]@{
                Path = $change.Path
                Change = $change.Kind
                From = $change.Before
                To = $change.After
                Document = $change.Document
                File = $labels[$change.Document - 1]
            }
        }
    }
}

function Add-LdoJsonMergeFile {
    # Internal: every document in each file, in order, and what to call each: its file, and
    # which document of that file when it holds several.
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][string[]]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Document,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Label,
        [switch]$Repair,
        [switch]$Expand
    )

    foreach ($file in $Path) {
        if (Test-Path -LiteralPath $file -PathType Container) {
            throw "$file is a folder: Merge-LdoJson takes files, in the order they apply"
        }
        $found = Read-LdoJsonDocument -Text (Read-LdoJsonFile -Path $file) -Label $file -Repair:$Repair -Expand:$Expand
        for ($i = 0; $i -lt $found.Count; $i++) {
            $Document.Add($found[$i])
            $Label.Add($(if ($found.Count -eq 1) { $file } else { "$file (document $($i + 1))" }))
        }
    }
}

function New-LdoJsonMergeError {
    # Internal: a merge refused, as the caller sees it: a strict refusal names each key with
    # its file.
    [OutputType([System.ArgumentException])]
    param([Parameter(Mandatory)]$Exception, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Label)

    if ($Exception.Reason -cne 'strict') { return $Exception }
    $lines = foreach ($change in $Exception.Unknown) {
        $where = $Label[$change.Document - 1]
        if ($change.Kind -ceq 'removed') { "${where}: deletes $($change.Path), which is not there" }
        else { "${where}: adds $($change.Path), which nothing before had" }
    }
    $message = "$($Exception.Unknown.Count) key(s) the documents before had not got: $($lines -join '; '). Check each for spelling, or leave out -Strict to let them in"
    $result = [LdoJsonMergeError]::new('strict', $message)
    $result.Unknown = $Exception.Unknown
    return $result
}

function Invoke-LdoJsonPatch {
    <#
    .SYNOPSIS
        Applies a JSON Patch (RFC 6902) to a JSON document.

    .DESCRIPTION
        A JSON Patch is a list of changes, each an op (add, remove, replace, move, copy or test)
        at a path written as a JSON Pointer (RFC 6901): /tags/0 is the first item of tags, and
        /tags/- (when adding) after the last; ~1 in a pointer is a / in a key, and ~0 a ~. The
        changes apply in order, all or nothing: one that cannot be made (a path naming nothing,
        a test that fails) throws, naming the change by its number from 1, and the document
        given is never changed. test compares as JSON does: 1 and 1.0 are the same, true is
        never 1, and a map's keys may be in any order.

        Where a merge (Merge-LdoJson) can only set and delete keys, a patch can insert into a
        list, move and copy values, and refuse to apply unless a value is what it expects.

        The twin of the ldo CLI's core.json_patch: both meet the same shared cases.

    .PARAMETER Path
        A JSON file holding the document.

    .PARAMETER InputObject
        The document, already read: ConvertFrom-LdoJson's, ConvertFrom-Json's, or hashtables.
        Piped, each object is a document; give a document that is a list as a parameter.

    .PARAMETER Patch
        The changes, already read: a list of maps, each with op and path, and value or from as
        the op needs.

    .PARAMETER PatchPath
        A JSON file holding the changes.

    .EXAMPLE
        Invoke-LdoJsonPatch -Path ./rule.json -Patch @(@{ op = 'test'; path = '/severity'; value = 'Low' }, @{ op = 'replace'; path = '/severity'; value = 'High' })

    .EXAMPLE
        ConvertFrom-LdoJson -Path ./rule.json | Invoke-LdoJsonPatch -PatchPath ./prod.patch.json | ConvertTo-Json -Depth 100

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([object])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'InputObject', ValueFromPipeline)][AllowNull()][AllowEmptyCollection()]$InputObject,
        [AllowNull()][AllowEmptyCollection()]$Patch,
        [ValidateNotNullOrEmpty()][string]$PatchPath
    )

    begin {
        if ($PSBoundParameters.ContainsKey('Patch') -eq $PSBoundParameters.ContainsKey('PatchPath')) {
            throw [System.ArgumentException]::new('give the changes with -Patch or -PatchPath: one of them')
        }
        if ($PatchPath) {
            $read = @(ConvertFrom-LdoJson -Path $PatchPath)
            if ($read.Count -ne 1) { throw [System.ArgumentException]::new("$PatchPath holds $($read.Count) documents, where a patch is one list of changes") }
            $changes = $read[0]
        }
        else {
            $changes = [LdoJsonData]::Convert($Patch)
        }
    }
    process {
        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            $documents = @(ConvertFrom-LdoJson -Path $Path)
            if ($documents.Count -ne 1) { throw [System.ArgumentException]::new("$Path holds $($documents.Count) documents, where a patch applies to one") }
            $document = $documents[0]
        }
        else {
            $document = [LdoJsonData]::Convert($InputObject)
        }
        try {
            $patched = [LdoJsonPatch]::Apply($document, $changes)
        }
        catch {
            $cause = [LdoJsonText]::Cause($_.Exception)
            if ($cause -isnot [LdoJsonPatchError]) { throw }
            throw $cause
        }
        $PSCmdlet.WriteObject($patched, $false)
    }
}

function Get-LdoJsonPlace {
    <#
    .SYNOPSIS
        Finds where each key and value of JSON text is, to say where in a file a problem is.

    .DESCRIPTION
        Reads valid JSON text once and returns an object whose At method gives the line and
        column (each from 1) of the value at a path, or of its key, as two numbers; null for a
        path the text does not have. A path is a list of keys and item numbers, such as
        @('definition', 'actions', 'Send', 0). At(path, key) looks in the first document;
        At(path, key, document) in the one numbered from 0, for text holding several. A list
        item's key is the item itself. A byte order mark is not counted.

        It is how a check on part of a file (a Logic App's definition inside an export) places
        what it finds in the file as written. Text that is not JSON throws, saying where.

        The twin of the ldo CLI's core.json_text.Places.

    .PARAMETER Content
        The JSON text.

    .EXAMPLE
        $places = Get-LdoJsonPlace -Content (Get-Content -Raw ./export.json)
        $line, $column = $places.At(@('definition', 'actions', 'Send', 'type'), $false)

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )

    try {
        return [LdoJsonPlaceMap]::new($Content)
    }
    catch {
        throw [LdoJsonText]::Cause($_.Exception)
    }
}
