Set-StrictMode -Version Latest

# Azure Policy, offline. The twin of the ldo CLI's ldo azure policy commands (microsoft.policy in
# its library), held to the same cases (tests/shared/policy-eval.json):
#
#   * Get-LdoAzurePolicyAlias fetches the aliases of resource types from Resource Manager's
#     providers API, through az rest, and lists them or saves them to a file of the shape ldo
#     writes, so evaluating needs no network. An alias is how a rule names a property, and which
#     property it reads is Resource Manager's to say, so it is never guessed.
#   * Test-LdoAzurePolicyDefinition evaluates a definition against resources in Azure's order:
#     the effect, the mode, the rule's applicability (its type, name and kind conditions), then
#     the rule itself. The outcome is the effect Azure applies, compliant, not_applicable,
#     Disabled, or failed when a function fails (which Azure answers by denying the request).
#   * Invoke-LdoAzurePolicyTest runs each definition's YAML test cases.
#
# Everything Microsoft Learn says is followed as it says it. Where Learn is silent, the reading
# taken is ldo's, listed in its docs/policy-evaluation-notes.md: a missing value is not less or
# greater than anything, allOf and anyOf stop at the first condition that decides them, field()
# of a missing value is empty text, an alias of another resource type reads nothing. Change one
# there and here together, with a shared case.
#
# Values are as ConvertFrom-LdoJson and Get-LdoYamlPlace give them, as Python's json gives them
# to ldo: an object an ordered, case-sensitive dictionary, an array an object[], a whole number a
# long (or a BigInteger) and a decimal a double, so 10 and 10.0 stay apart.

# -------------------------------------------------------------------------------------------------
# Errors
# -------------------------------------------------------------------------------------------------

class LdoPolicyError : System.Exception {
    # Something given that cannot be evaluated: a definition, a resource, a parameter, a file.
    # Reason says what is wrong and Hint what to do; the message holds both, as ldo prints them.
    [string]$Reason
    [string]$Hint

    LdoPolicyError([string]$reason) : base($reason) {
        $this.Reason = $reason
        $this.Hint = ''
    }

    LdoPolicyError([string]$reason, [string]$hint) : base("$reason ($hint)") {
        $this.Reason = $reason
        $this.Hint = $hint
    }
}

class LdoPolicyTemplateFailure : LdoPolicyError {
    # A function Azure cannot evaluate with what it was given (int('ten'), substring past the
    # end): Azure fails the evaluation, and a failed evaluation denies a request.
    LdoPolicyTemplateFailure([string]$reason) : base($reason) {
    }
}

class LdoPolicyExpressionError : LdoPolicyError {
    # An expression that cannot be read: Position counts from 1 in its text.
    [int]$Position

    LdoPolicyExpressionError([string]$reason, [string]$text, [int]$position) : base("$reason, at character $position of [$text]", "an expression is calls, 'text', numbers and true, false or null, with .property or [index] after any of them") {
        $this.Position = $position
    }
}

# -------------------------------------------------------------------------------------------------
# Values
# -------------------------------------------------------------------------------------------------

class LdoPolicyValue {
    # Missing stands for a key an object does not have, which is not the same as null.
    static [object]$Missing = [object]::new()
    static [type[]]$Wholes = @([long], [int], [System.Numerics.BigInteger], [short], [byte], [sbyte], [uint16], [uint32], [uint64])
    static [System.Globalization.CultureInfo]$Invariant = [System.Globalization.CultureInfo]::InvariantCulture

    static [bool] IsMissing([object]$value) {
        return [object]::ReferenceEquals($value, [LdoPolicyValue]::Missing)
    }

    static [bool] IsMap([object]$value) {
        return $value -is [System.Collections.IDictionary]
    }

    static [bool] IsList([object]$value) {
        return $value -is [System.Collections.IList] -and $value -isnot [System.Collections.IDictionary]
    }

    static [bool] IsWhole([object]$value) {
        if ($null -eq $value) { return $false }
        foreach ($type in [LdoPolicyValue]::Wholes) {
            if ($value -is $type) { return $true }
        }
        return $false
    }

    static [bool] IsNumber([object]$value) {
        return [LdoPolicyValue]::IsWhole($value) -or $value -is [double] -or $value -is [single] -or $value -is [decimal]
    }

    static [System.Collections.Specialized.OrderedDictionary] NewMap() {
        return [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    }

    static [object] Whole([System.Numerics.BigInteger]$number) {
        # A whole number as the readers give one: a long when it fits, else the BigInteger.
        if ($number -ge [long]::MinValue -and $number -le [long]::MaxValue) { return [long]$number }
        return $number
    }

    static [object] Get([object]$map, [string]$key) {
        # map[key] as written, or null: Python's dict.get.
        if ([LdoPolicyValue]::IsMap($map) -and $map.Contains($key)) { return $map[$key] }
        return $null
    }

    static [object] Lookup([object]$map, [string]$key) {
        # map[key], with key in any case, as Azure reads names; Missing when there is none.
        if ($map.Contains($key)) { return $map[$key] }
        $folded = $key.ToLowerInvariant()
        foreach ($name in $map.Keys) {
            if (([string]$name).ToLowerInvariant() -ceq $folded) { return $map[$name] }
        }
        return [LdoPolicyValue]::Missing
    }

    static [bool] Has([object]$map, [string]$key) {
        return -not [LdoPolicyValue]::IsMissing([LdoPolicyValue]::Lookup($map, $key))
    }

    static [object] Key([object]$node, [string]$name) {
        # The key of node that is name in any case, as Azure reads a rule's keys, or null.
        if ($node.Contains($name)) { return $name }
        $folded = $name.ToLowerInvariant()
        foreach ($key in $node.Keys) {
            if (([string]$key).ToLowerInvariant() -ceq $folded) { return [string]$key }
        }
        return $null
    }

    static [string] Kind([object]$value) {
        # What sort of value it is, in Azure's words.
        if ($null -eq $value) { return 'null' }
        if ($value -is [bool]) { return 'a boolean' }
        if ([LdoPolicyValue]::IsNumber($value)) { return 'a number' }
        if ($value -is [string]) { return 'a string' }
        if ([LdoPolicyValue]::IsList($value)) { return 'an array' }
        return 'an object'
    }

    static [bool] Truthy([object]$value) {
        # Whether Python reads the value as true: not null, false, zero or empty.
        if ($null -eq $value) { return $false }
        if ($value -is [bool]) { return $value }
        if ([LdoPolicyValue]::IsNumber($value)) { return $value -ne 0 }
        if ($value -is [string]) { return $value.Length -gt 0 }
        if ([LdoPolicyValue]::IsMap($value) -or [LdoPolicyValue]::IsList($value)) { return $value.Count -gt 0 }
        return $true
    }

    static [string] Text([object]$value) {
        # The value as template functions turn it into text: ldo's as_text.
        if ($null -eq $value) { return '' }
        if ($value -is [bool]) { if ($value) { return 'True' } else { return 'False' } }
        if ($value -is [double] -or $value -is [single]) {
            $number = [double]$value
            if (-not [double]::IsInfinity($number) -and -not [double]::IsNaN($number) -and [Math]::Floor($number) -eq $number) {
                return ([System.Numerics.BigInteger]::new($number)).ToString()
            }
            return [LdoPolicyValue]::FloatRepr($number)
        }
        if ([LdoPolicyValue]::IsWhole($value)) { return ([System.Numerics.BigInteger]$value).ToString() }
        if ($value -is [string]) { return $value }
        return [LdoPolicyValue]::Json($value)
    }

    static [string] Str([object]$value) {
        # The value as Python's str gives it: text itself, anything else as repr.
        if ($value -is [string]) { return $value }
        return [LdoPolicyValue]::Repr($value)
    }

    static [string] FloatRepr([double]$value) {
        # A float as Python's repr writes it: the shortest digits that read back, .0 on a whole
        # number, and an exponent from 1e16 up and under 1e-4.
        if ([double]::IsNaN($value)) { return 'nan' }
        if ([double]::IsPositiveInfinity($value)) { return 'inf' }
        if ([double]::IsNegativeInfinity($value)) { return '-inf' }
        if ($value -eq 0) {
            if ([double]::IsNegative($value)) { return '-0.0' }
            return '0.0'
        }
        $written = $value.ToString('R', [LdoPolicyValue]::Invariant)
        $sign = ''
        if ($written.StartsWith('-')) {
            $sign = '-'
            $written = $written.Substring(1)
        }
        $exponent = 0
        $at = $written.IndexOfAny([char[]]@('E', 'e'))
        if ($at -ge 0) {
            $exponent = [int]::Parse($written.Substring($at + 1), [LdoPolicyValue]::Invariant)
            $written = $written.Substring(0, $at)
        }
        $point = $written.IndexOf('.')
        $decimals = 0
        $digits = $written
        if ($point -ge 0) {
            $decimals = $written.Length - $point - 1
            $digits = $written.Remove($point, 1)
        }
        $digits = $digits.TrimStart('0')
        $trimmed = $digits.TrimEnd('0')
        $power = $exponent - $decimals + ($digits.Length - $trimmed.Length)
        $digits = $trimmed
        $place = $digits.Length + $power
        if ($place - 1 -lt -4 -or $place - 1 -ge 16) {
            $mantissa = $digits.Substring(0, 1)
            if ($digits.Length -gt 1) { $mantissa += '.' + $digits.Substring(1) }
            $shown = $place - 1
            $suffix = if ($shown -lt 0) { '-' + (-$shown).ToString('00') } else { '+' + $shown.ToString('00') }
            return "$sign${mantissa}e$suffix"
        }
        if ($place -le 0) { return "${sign}0." + ('0' * (-$place)) + $digits }
        if ($place -ge $digits.Length) { return $sign + $digits + ('0' * ($place - $digits.Length)) + '.0' }
        return $sign + $digits.Substring(0, $place) + '.' + $digits.Substring($place)
    }

    static [string] JsonString([string]$text) {
        # A string as Python's json.dumps writes it: everything past ASCII as \uXXXX.
        $builder = [System.Text.StringBuilder]::new('"')
        foreach ($character in $text.ToCharArray()) {
            $code = [int]$character
            switch ($code) {
                0x22 { [void]$builder.Append('\"'); continue }
                0x5C { [void]$builder.Append('\\'); continue }
                0x0A { [void]$builder.Append('\n'); continue }
                0x0D { [void]$builder.Append('\r'); continue }
                0x09 { [void]$builder.Append('\t'); continue }
                0x08 { [void]$builder.Append('\b'); continue }
                0x0C { [void]$builder.Append('\f'); continue }
                default {
                    if ($code -lt 0x20 -or $code -gt 0x7E) { [void]$builder.Append('\u').Append($code.ToString('x4')) }
                    else { [void]$builder.Append($character) }
                }
            }
        }
        return $builder.Append('"').ToString()
    }

    static [string] Json([object]$value) {
        # Compact JSON, as json.dumps(value, separators=(",", ":")) writes it.
        return [LdoPolicyValue]::Json($value, -1, 0)
    }

    static [string] Json([object]$value, [int]$indent, [int]$depth) {
        # JSON as Python's json.dumps writes it: indent -1 is compact (separators "," and ":"),
        # -2 its default separators (", " and ": "), and 0 or more indented by that many spaces.
        if ($null -eq $value) { return 'null' }
        if ($value -is [bool]) { if ($value) { return 'true' } else { return 'false' } }
        if ($value -is [string]) { return [LdoPolicyValue]::JsonString($value) }
        if ($value -is [double] -or $value -is [single]) {
            $number = [double]$value
            if ([double]::IsNaN($number)) { return 'NaN' }
            if ([double]::IsPositiveInfinity($number)) { return 'Infinity' }
            if ([double]::IsNegativeInfinity($number)) { return '-Infinity' }
            return [LdoPolicyValue]::FloatRepr($number)
        }
        if ([LdoPolicyValue]::IsWhole($value)) { return ([System.Numerics.BigInteger]$value).ToString() }
        $open = ''
        $close = ''
        $parts = [System.Collections.Generic.List[string]]::new()
        if ([LdoPolicyValue]::IsMap($value)) {
            $open = '{'
            $close = '}'
            $colon = if ($indent -eq -1) { ':' } else { ': ' }
            foreach ($key in $value.Keys) {
                $parts.Add([LdoPolicyValue]::JsonString([string]$key) + $colon + [LdoPolicyValue]::Json($value[$key], $indent, $depth + 1))
            }
        }
        elseif ([LdoPolicyValue]::IsList($value)) {
            $open = '['
            $close = ']'
            foreach ($item in $value) { $parts.Add([LdoPolicyValue]::Json($item, $indent, $depth + 1)) }
        }
        else {
            return [LdoPolicyValue]::JsonString([string]$value)
        }
        if ($parts.Count -eq 0) { return $open + $close }
        if ($indent -eq -1) { return $open + ($parts -join ',') + $close }
        if ($indent -lt 0) { return $open + ($parts -join ', ') + $close }
        $inner = "`n" + (' ' * ($indent * ($depth + 1)))
        $outer = "`n" + (' ' * ($indent * $depth))
        return $open + $inner + ($parts -join (',' + $inner)) + $outer + $close
    }

    static [string] Repr([object]$value) {
        # The value as Python's repr writes it, for messages ldo writes the same way.
        if ($null -eq $value) { return 'None' }
        if ($value -is [bool]) { if ($value) { return 'True' } else { return 'False' } }
        if ($value -is [double] -or $value -is [single]) { return [LdoPolicyValue]::FloatRepr([double]$value) }
        if ([LdoPolicyValue]::IsWhole($value)) { return ([System.Numerics.BigInteger]$value).ToString() }
        if ($value -is [string]) {
            $quote = if ($value.Contains("'") -and -not $value.Contains('"')) { '"' } else { "'" }
            $builder = [System.Text.StringBuilder]::new($quote)
            foreach ($character in $value.ToCharArray()) {
                $code = [int]$character
                if ($character -eq '\') { [void]$builder.Append('\\') }
                elseif ([string]$character -ceq $quote) { [void]$builder.Append('\').Append($character) }
                elseif ($code -eq 0x0A) { [void]$builder.Append('\n') }
                elseif ($code -eq 0x0D) { [void]$builder.Append('\r') }
                elseif ($code -eq 0x09) { [void]$builder.Append('\t') }
                elseif ($code -lt 0x20 -or $code -eq 0x7F) { [void]$builder.Append('\x').Append($code.ToString('x2')) }
                else { [void]$builder.Append($character) }
            }
            return $builder.Append($quote).ToString()
        }
        $parts = [System.Collections.Generic.List[string]]::new()
        if ([LdoPolicyValue]::IsMap($value)) {
            foreach ($key in $value.Keys) { $parts.Add([LdoPolicyValue]::Repr([string]$key) + ': ' + [LdoPolicyValue]::Repr($value[$key])) }
            return '{' + ($parts -join ', ') + '}'
        }
        if ([LdoPolicyValue]::IsList($value)) {
            foreach ($item in $value) { $parts.Add([LdoPolicyValue]::Repr($item)) }
            return '[' + ($parts -join ', ') + ']'
        }
        return [LdoPolicyValue]::Repr([string]$value)
    }

    static [bool] NumbersEqual([object]$left, [object]$right) {
        if ([LdoPolicyValue]::IsWhole($left) -and [LdoPolicyValue]::IsWhole($right)) {
            return [System.Numerics.BigInteger]$left -eq [System.Numerics.BigInteger]$right
        }
        return [double]$left -eq [double]$right
    }

    static [bool] Same([object]$left, [object]$right) {
        # Whether two values are equal as the equals operator compares them: text in any case,
        # a boolean or number compared with text as its text, arrays member by member and
        # objects key by key with keys in any case.
        if ($null -eq $left -or $null -eq $right) { return ($null -eq $left) -and ($null -eq $right) }
        if ($left -is [string] -or $right -is [string]) {
            foreach ($side in @($left, $right)) {
                if ([LdoPolicyValue]::IsList($side) -or [LdoPolicyValue]::IsMap($side)) { return $false }
            }
            return [LdoPolicyValue]::Text($left).ToLowerInvariant() -ceq [LdoPolicyValue]::Text($right).ToLowerInvariant()
        }
        if ($left -is [bool] -or $right -is [bool]) {
            return ($left -is [bool]) -and ($right -is [bool]) -and ($left -eq $right)
        }
        if ([LdoPolicyValue]::IsNumber($left) -and [LdoPolicyValue]::IsNumber($right)) {
            return [LdoPolicyValue]::NumbersEqual($left, $right)
        }
        if ([LdoPolicyValue]::IsList($left) -and [LdoPolicyValue]::IsList($right)) {
            if ($left.Count -ne $right.Count) { return $false }
            for ($index = 0; $index -lt $left.Count; $index++) {
                if (-not [LdoPolicyValue]::Same($left[$index], $right[$index])) { return $false }
            }
            return $true
        }
        if ([LdoPolicyValue]::IsMap($left) -and [LdoPolicyValue]::IsMap($right)) {
            if ($left.Count -ne $right.Count) { return $false }
            foreach ($key in $left.Keys) {
                $other = [LdoPolicyValue]::Lookup($right, [string]$key)
                if ([LdoPolicyValue]::IsMissing($other) -or -not [LdoPolicyValue]::Same($left[$key], $other)) { return $false }
            }
            return $true
        }
        return $false
    }

    static [bool] PyEquals([object]$left, [object]$right) {
        # Whether Python's == holds: exact text, numbers by value (true is 1), arrays and objects
        # member by member, keys exactly.
        if ($null -eq $left -or $null -eq $right) { return ($null -eq $left) -and ($null -eq $right) }
        $leftNumber = [LdoPolicyValue]::IsNumber($left) -or $left -is [bool]
        $rightNumber = [LdoPolicyValue]::IsNumber($right) -or $right -is [bool]
        if ($leftNumber -and $rightNumber) {
            $a = if ($left -is [bool]) { [long][bool]$left } else { $left }
            $b = if ($right -is [bool]) { [long][bool]$right } else { $right }
            return [LdoPolicyValue]::NumbersEqual($a, $b)
        }
        if ($left -is [string] -and $right -is [string]) { return $left -ceq $right }
        if ([LdoPolicyValue]::IsList($left) -and [LdoPolicyValue]::IsList($right)) {
            if ($left.Count -ne $right.Count) { return $false }
            for ($index = 0; $index -lt $left.Count; $index++) {
                if (-not [LdoPolicyValue]::PyEquals($left[$index], $right[$index])) { return $false }
            }
            return $true
        }
        if ([LdoPolicyValue]::IsMap($left) -and [LdoPolicyValue]::IsMap($right)) {
            if ($left.Count -ne $right.Count) { return $false }
            foreach ($key in $left.Keys) {
                if (-not $right.Contains($key) -or -not [LdoPolicyValue]::PyEquals($left[$key], $right[$key])) { return $false }
            }
            return $true
        }
        return $false
    }

    static [bool] InList([object]$item, [object]$list) {
        # Python's item in list.
        foreach ($member in $list) {
            if ([LdoPolicyValue]::PyEquals($member, $item)) { return $true }
        }
        return $false
    }

    static [object] Copy([object]$value) {
        # A deep copy, so that a change to it leaves the original as it was.
        if ([LdoPolicyValue]::IsMap($value)) {
            $copy = [LdoPolicyValue]::NewMap()
            foreach ($key in $value.Keys) { $copy[[string]$key] = [LdoPolicyValue]::Copy($value[$key]) }
            return $copy
        }
        if ([LdoPolicyValue]::IsList($value)) {
            $items = [object[]]::new($value.Count)
            for ($index = 0; $index -lt $value.Count; $index++) { $items[$index] = [LdoPolicyValue]::Copy($value[$index]) }
            return $items
        }
        return $value
    }

    static [object] Plain([object]$value) {
        # A value given from PowerShell (a hashtable, a PSCustomObject from ConvertFrom-Json, an
        # int) in the shape the readers give: ordered, case-sensitive objects, object[] arrays,
        # longs and doubles. A date ConvertFrom-Json made of a string is written back as one.
        if ($null -eq $value) { return $null }
        if ($value.PSObject.BaseObject -is [System.Management.Automation.PSCustomObject]) {
            $map = [LdoPolicyValue]::NewMap()
            foreach ($property in $value.PSObject.Properties) { $map[$property.Name] = [LdoPolicyValue]::Plain($property.Value) }
            return $map
        }
        $value = $value.PSObject.BaseObject
        if ($value -is [string] -or $value -is [bool] -or $value -is [double] -or $value -is [long] -or $value -is [System.Numerics.BigInteger]) { return $value }
        if ([LdoPolicyValue]::IsMap($value)) {
            $map = [LdoPolicyValue]::NewMap()
            foreach ($key in $value.Keys) { $map[[string]$key] = [LdoPolicyValue]::Plain($value[$key]) }
            return $map
        }
        if ([LdoPolicyValue]::IsList($value)) {
            $items = [object[]]::new($value.Count)
            for ($index = 0; $index -lt $value.Count; $index++) { $items[$index] = [LdoPolicyValue]::Plain($value[$index]) }
            return $items
        }
        if ([LdoPolicyValue]::IsWhole($value)) { return [LdoPolicyValue]::Whole([System.Numerics.BigInteger]$value) }
        if ($value -is [single] -or $value -is [decimal]) { return [double]$value }
        if ($value -is [char]) { return [string]$value }
        if ($value -is [datetime]) { return $value.ToString('o', [LdoPolicyValue]::Invariant) }
        if ($value -is [DateTimeOffset]) { return $value.ToString('o', [LdoPolicyValue]::Invariant) }
        return [string]$value
    }
}

# -------------------------------------------------------------------------------------------------
# Time
# -------------------------------------------------------------------------------------------------

class LdoPolicyTime {
    # ISO 8601 as Python's datetime.fromisoformat reads it (a date, then a time to any decimals,
    # then a zone), and the layout utcNow() writes.
    static [regex]$Iso = [regex]::new('^(?<y>[0-9]{4})-(?<mo>[0-9]{2})-(?<d>[0-9]{2})(?:[Tt ](?<h>[0-9]{2})(?::(?<mi>[0-9]{2})(?::(?<s>[0-9]{2})(?:[.,](?<f>[0-9]+))?)?)?(?<z>[Zz]|[+-][0-9]{2}(?::?[0-9]{2})?)?)?\z')

    static [object] Read([string]$text) {
        # The date and time text gives, UTC when it names no zone; null when it is not one.
        $found = [LdoPolicyTime]::Iso.Match($text.Trim())
        if (-not $found.Success) { return $null }
        $groups = $found.Groups
        $offset = [TimeSpan]::Zero
        $zone = $groups['z'].Value
        if ($zone -and $zone -cne 'Z' -and $zone -cne 'z') {
            $digits = $zone.Substring(1).Replace(':', '')
            $minutes = [int]$digits.Substring(0, 2) * 60
            if ($digits.Length -gt 2) { $minutes += [int]$digits.Substring(2, 2) }
            if ($zone[0] -eq '-') { $minutes = 0 - $minutes }
            $offset = [TimeSpan]::FromMinutes($minutes)
        }
        $parts = [int[]]::new(6)
        $names = @('y', 'mo', 'd', 'h', 'mi', 's')
        for ($index = 0; $index -lt 6; $index++) {
            if ($groups[$names[$index]].Success) { $parts[$index] = [int]$groups[$names[$index]].Value }
        }
        try {
            $moment = [DateTimeOffset]::new($parts[0], $parts[1], $parts[2], $parts[3], $parts[4], $parts[5], $offset)
        }
        catch {
            return $null
        }
        if ($groups['f'].Success) {
            $micro = $groups['f'].Value.PadRight(6, '0').Substring(0, 6)
            $moment = $moment.AddTicks([long]$micro * 10)
        }
        return $moment
    }

    static [string] Policy([DateTimeOffset]$moment) {
        # The moment as utcNow() writes it: yyyy-MM-ddTHH:mm:ss.fffffffZ, to the microsecond.
        $utc = $moment.ToUniversalTime()
        return $utc.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'ffffff", [LdoPolicyValue]::Invariant) + '0Z'
    }

    static [string] Layout([DateTimeOffset]$moment, [string]$layout) {
        # utcNow(layout): the standard layouts u, d and o, or one made of yyyy, MM, dd, HH, mm
        # and ss. Any other is refused rather than guessed.
        $utc = $moment.ToUniversalTime()
        $invariant = [LdoPolicyValue]::Invariant
        if ($layout -ceq 'u') { return $utc.ToString("yyyy'-'MM'-'dd' 'HH':'mm':'ss'Z'", $invariant) }
        if ($layout -ceq 'd') { return $utc.ToString("MM'/'dd'/'yyyy", $invariant) }
        if ($layout -ceq 'o') { return [LdoPolicyTime]::Policy($utc) }
        $parts = @('yyyy', 'MM', 'dd', 'HH', 'mm', 'ss')
        $builder = [System.Text.StringBuilder]::new()
        # A run of one letter is one part of the layout (dddd, a day's name, is not dd twice).
        foreach ($found in [regex]::Matches($layout, '([A-Za-z])\1*|[^A-Za-z]+')) {
            $text = $found.Value
            if (-not [char]::IsLetter($text[0])) {
                [void]$builder.Append($text)
                continue
            }
            $known = $null
            foreach ($name in $parts) {
                if ($name -ceq $text) { $known = $name }
            }
            if ($null -eq $known) {
                throw [LdoPolicyError]::new("utcNow($([LdoPolicyValue]::Repr($layout))) cannot be evaluated offline", "utcNow() is read offline with no layout, 'u', 'd', 'o', or one made of yyyy, MM, dd, HH, mm and ss")
            }
            [void]$builder.Append($utc.ToString($known, $invariant))
        }
        return $builder.ToString()
    }
}

# -------------------------------------------------------------------------------------------------
# Expressions
# -------------------------------------------------------------------------------------------------
#
# Azure Resource Manager template expressions, as a policy rule uses them. A string is an
# expression when it starts with [ and ends with ]; one that starts [[ is text, less its first [.
# An expression is a function call, text in single quotes ('' is a quote), a whole or decimal
# number, or true, false and null, then any property (.name) or index ([0], ['name']) of what it
# gives. Function names are read in any case, as Azure reads them.

class LdoPolicyLiteral {
    # Text, a number, true, false or null.
    [object]$Value

    LdoPolicyLiteral([object]$value) {
        $this.Value = $value
    }
}

class LdoPolicyCall {
    # A function, by the name it was written with, and its arguments.
    [string]$Name
    [object[]]$Arguments

    LdoPolicyCall([string]$name, [object[]]$arguments) {
        $this.Name = $name
        $this.Arguments = $arguments
    }
}

class LdoPolicyMember {
    # .name or [index] on what Base gives.
    [object]$Base
    [object]$Key

    LdoPolicyMember([object]$base, [object]$key) {
        $this.Base = $base
        $this.Key = $key
    }
}

class LdoPolicyToken {
    [string]$Kind
    [string]$Text
    [int]$Position

    LdoPolicyToken([string]$kind, [string]$text, [int]$position) {
        $this.Kind = $kind
        $this.Text = $text
        $this.Position = $position
    }
}

class LdoPolicyScope {
    # What an expression reads from outside itself. The rule's own scope overrides each.
    [object] Parameter([string]$name) {
        throw [LdoPolicyError]::new("parameters('$name') cannot be read here")
    }

    [object] Field([string]$name) {
        throw [LdoPolicyError]::new("field('$name') cannot be read here")
    }

    [object] Current([object]$name) {
        throw [LdoPolicyError]::new('current() is for the where of a count, and is outside one')
    }

    [DateTimeOffset] Now() {
        return [DateTimeOffset]::UtcNow
    }

    [object] RequestContext() {
        return [LdoPolicyValue]::NewMap()
    }

    [object] Policy() {
        return [LdoPolicyValue]::NewMap()
    }

    [object] ResourceGroup() {
        throw [LdoPolicyError]::new('resourceGroup() cannot be read here')
    }

    [object] Subscription() {
        throw [LdoPolicyError]::new('subscription() cannot be read here')
    }
}

class LdoPolicyParser {
    static [regex]$TokenPattern = [regex]::new("\G\s*(?:(?<string>'(?:[^']|'')*')|(?<number>-?\d+(?:\.\d+)?)|(?<name>[A-Za-z_][A-Za-z0-9_]*)|(?<op>[(),\[\].]))")
    [string]$Text
    [System.Collections.Generic.List[object]]$Tokens
    [int]$At = 0

    LdoPolicyParser([string]$text) {
        $this.Text = $text
        $this.Tokens = [LdoPolicyParser]::Read($text)
    }

    static [System.Collections.Generic.List[object]] Read([string]$text) {
        $found = [System.Collections.Generic.List[object]]::new()
        $position = 0
        while ($position -lt $text.Length) {
            if ($text.Substring($position).Trim().Length -eq 0) { break }
            $match = [LdoPolicyParser]::TokenPattern.Match($text, $position)
            if (-not $match.Success) {
                $start = $text.Length - $text.Substring($position).TrimStart().Length
                $shown = $text.Substring($start, [Math]::Min(10, $text.Length - $start))
                throw [LdoPolicyExpressionError]::new("$([LdoPolicyValue]::Repr($shown)) cannot be read", $text, $start + 1)
            }
            foreach ($kind in @('string', 'number', 'name', 'op')) {
                $group = $match.Groups[$kind]
                if ($group.Success) {
                    $found.Add([LdoPolicyToken]::new($kind, $group.Value, $group.Index + 1))
                }
            }
            $position = $match.Index + $match.Length
        }
        return $found
    }

    [object] Whole() {
        if ($this.Tokens.Count -eq 0) { throw [LdoPolicyExpressionError]::new('the expression is empty', $this.Text, 1) }
        $node = $this.Expression()
        if ($this.At -lt $this.Tokens.Count) {
            $token = $this.Tokens[$this.At]
            throw [LdoPolicyExpressionError]::new("$([LdoPolicyValue]::Repr($token.Text)) follows a complete expression", $this.Text, $token.Position)
        }
        return $node
    }

    [object] Expression() {
        $node = $this.Primary()
        while ($this.Peek(@('.', '['))) {
            $token = $this.Take()
            if ($token.Text -ceq '.') {
                $name = $this.Expect('name', "a property name after '.'")
                $node = [LdoPolicyMember]::new($node, [LdoPolicyLiteral]::new($name.Text))
            }
            else {
                $key = $this.Expression()
                $this.ExpectOp(']')
                $node = [LdoPolicyMember]::new($node, $key)
            }
        }
        return $node
    }

    [object] Primary() {
        $token = $this.Take()
        if ($token.Kind -ceq 'string') {
            return [LdoPolicyLiteral]::new($token.Text.Substring(1, $token.Text.Length - 2).Replace("''", "'"))
        }
        if ($token.Kind -ceq 'number') {
            if ($token.Text.Contains('.')) {
                return [LdoPolicyLiteral]::new([double]::Parse($token.Text, [LdoPolicyValue]::Invariant))
            }
            return [LdoPolicyLiteral]::new([LdoPolicyValue]::Whole([System.Numerics.BigInteger]::Parse($token.Text, [LdoPolicyValue]::Invariant)))
        }
        if ($token.Kind -ceq 'name' -and $this.Peek(@('('))) { return $this.Call($token) }
        if ($token.Kind -ceq 'name') {
            switch -CaseSensitive ($token.Text.ToLowerInvariant()) {
                'true' { return [LdoPolicyLiteral]::new($true) }
                'false' { return [LdoPolicyLiteral]::new($false) }
                'null' { return [LdoPolicyLiteral]::new($null) }
            }
        }
        throw [LdoPolicyExpressionError]::new("$([LdoPolicyValue]::Repr($token.Text)) cannot start a value", $this.Text, $token.Position)
    }

    [object] Call([LdoPolicyToken]$name) {
        $this.Take()
        $arguments = [System.Collections.Generic.List[object]]::new()
        if (-not $this.Peek(@(')'))) {
            $arguments.Add($this.Expression())
            while ($this.Peek(@(','))) {
                $this.Take()
                $arguments.Add($this.Expression())
            }
        }
        $this.ExpectOp(')')
        return [LdoPolicyCall]::new($name.Text, $arguments.ToArray())
    }

    [bool] Peek([string[]]$ops) {
        if ($this.At -ge $this.Tokens.Count) { return $false }
        $token = $this.Tokens[$this.At]
        if ($token.Kind -cne 'op') { return $false }
        foreach ($op in $ops) {
            if ($token.Text -ceq $op) { return $true }
        }
        return $false
    }

    [LdoPolicyToken] Take() {
        if ($this.At -ge $this.Tokens.Count) {
            throw [LdoPolicyExpressionError]::new('the expression ends early', $this.Text, $this.Text.Length + 1)
        }
        $token = $this.Tokens[$this.At]
        $this.At++
        return $token
    }

    [LdoPolicyToken] Expect([string]$kind, [string]$what) {
        $token = $this.Take()
        if ($token.Kind -cne $kind) {
            throw [LdoPolicyExpressionError]::new("$what was expected, not $([LdoPolicyValue]::Repr($token.Text))", $this.Text, $token.Position)
        }
        return $token
    }

    [void] ExpectOp([string]$op) {
        $token = $this.Take()
        if ($token.Kind -cne 'op' -or $token.Text -cne $op) {
            throw [LdoPolicyExpressionError]::new("$([LdoPolicyValue]::Repr($op)) was expected, not $([LdoPolicyValue]::Repr($token.Text))", $this.Text, $token.Position)
        }
    }
}

class LdoPolicyExpression {
    # Functions of templates that a policy rule may not call, from Microsoft's list, and those
    # that take a lambda, which a rule cannot write.
    static [string[]]$NotInPolicy = @(
        'copyindex', 'datetimeadd', 'datetimefromepoch', 'datetimetoepoch', 'deployment', 'environment',
        'extensionresourceid', 'lambda', 'listaccountsas', 'listkeys', 'listsecrets', 'managementgroup',
        'newguid', 'pickzones', 'providers', 'reference', 'resourceid', 'subscriptionresourceid',
        'tenantresourceid', 'tenant', 'variables', 'filter', 'groupby', 'map', 'mapvalues', 'reduce',
        'sort', 'toobject'
    )
    # Functions whose workings Azure does not publish, so what Azure would give is not known.
    static [string[]]$NotKnown = @('guid', 'uniquestring')
    # Each function a rule may call, with the least and most arguments it takes (-1: any).
    static [hashtable]$Arities = @{
        'add' = @(2, 2); 'and' = @(0, -1); 'array' = @(1, 1); 'base64' = @(1, 1); 'base64tojson' = @(1, 1)
        'base64tostring' = @(1, 1); 'bool' = @(1, 1); 'coalesce' = @(0, -1); 'concat' = @(0, -1)
        'contains' = @(2, 2); 'createarray' = @(0, -1); 'createobject' = @(0, -1); 'div' = @(2, 2)
        'empty' = @(1, 1); 'endswith' = @(2, 2); 'equals' = @(2, 2); 'false' = @(0, 0); 'first' = @(1, 1)
        'flatten' = @(1, 1); 'float' = @(1, 1); 'format' = @(1, -1); 'greater' = @(2, 2)
        'greaterorequals' = @(2, 2); 'indexof' = @(2, 2); 'int' = @(1, 1); 'intersection' = @(1, -1)
        'iprangecontains' = @(2, 2); 'join' = @(2, 2); 'json' = @(1, 1); 'last' = @(1, 1)
        'lastindexof' = @(2, 2); 'length' = @(1, 1); 'less' = @(2, 2); 'lessorequals' = @(2, 2)
        'max' = @(0, -1); 'min' = @(0, -1); 'mod' = @(2, 2); 'mul' = @(2, 2); 'not' = @(1, 1)
        'null' = @(0, 0); 'objectkeys' = @(1, 1); 'or' = @(0, -1); 'padleft' = @(2, 3); 'range' = @(2, 2)
        'replace' = @(3, 3); 'skip' = @(2, 2); 'split' = @(2, 2); 'startswith' = @(2, 2); 'string' = @(1, 1)
        'sub' = @(2, 2); 'substring' = @(2, 3); 'take' = @(2, 2); 'tolower' = @(1, 1); 'toupper' = @(1, 1)
        'trim' = @(1, 1); 'true' = @(0, 0); 'tryget' = @(1, -1); 'union' = @(0, -1); 'uri' = @(2, 2)
        'uricomponent' = @(1, 1); 'uricomponenttostring' = @(1, 1)
        'adddays' = @(2, 2); 'current' = @(0, -1); 'field' = @(1, 1); 'parameters' = @(1, 1)
        'policy' = @(0, 0); 'requestcontext' = @(0, 0); 'resourcegroup' = @(0, 0); 'subscription' = @(0, 0)
        'utcnow' = @(0, -1)
    }

    static [bool] IsExpression([object]$value) {
        # Whether value is a string holding an expression, not text.
        return $value -is [string] -and $value.StartsWith('[') -and $value.EndsWith(']') -and -not $value.StartsWith('[[')
    }

    static [string] LiteralText([string]$value) {
        # Text as Azure reads it: [[ at the start stands for [.
        if ($value.StartsWith('[[')) { return $value.Substring(1) }
        return $value
    }

    static [object] Parse([string]$text) {
        # The expression text (without its brackets) as a tree.
        return [LdoPolicyParser]::new($text).Whole()
    }

    static [object] EvaluateText([object]$value, [LdoPolicyScope]$scope) {
        # The value as Azure reads it: an expression's result, text with [[ read, or the value
        # itself when it is not text.
        if ([LdoPolicyExpression]::IsExpression($value)) {
            return [LdoPolicyExpression]::Evaluate([LdoPolicyExpression]::Parse($value.Substring(1, $value.Length - 2)), $scope)
        }
        if ($value -is [string]) { return [LdoPolicyExpression]::LiteralText($value) }
        return $value
    }

    static [object] Evaluate([object]$node, [LdoPolicyScope]$scope) {
        if ($node -is [LdoPolicyLiteral]) { return $node.Value }
        if ($node -is [LdoPolicyMember]) {
            return [LdoPolicyExpression]::Member([LdoPolicyExpression]::Evaluate($node.Base, $scope), [LdoPolicyExpression]::Evaluate($node.Key, $scope))
        }
        return [LdoPolicyExpression]::Invoke($node, $scope)
    }

    static [System.Collections.Generic.List[object]] CallsIn([object]$node) {
        # Every call in the tree, outermost first.
        $found = [System.Collections.Generic.List[object]]::new()
        if ($node -is [LdoPolicyCall]) {
            $found.Add($node)
            foreach ($argument in $node.Arguments) { $found.AddRange([LdoPolicyExpression]::CallsIn($argument)) }
        }
        elseif ($node -is [LdoPolicyMember]) {
            $found.AddRange([LdoPolicyExpression]::CallsIn($node.Base))
            $found.AddRange([LdoPolicyExpression]::CallsIn($node.Key))
        }
        return $found
    }

    static [object] Member([object]$base, [object]$key) {
        # base.key or base[key], with property names in any case, as Azure reads them.
        if ([LdoPolicyValue]::IsMap($base) -and $key -is [string]) {
            $found = [LdoPolicyValue]::Lookup($base, $key)
            if ([LdoPolicyValue]::IsMissing($found)) {
                throw [LdoPolicyTemplateFailure]::new("the object has no property $([LdoPolicyValue]::Repr($key))")
            }
            return $found
        }
        if ([LdoPolicyValue]::IsList($base) -and [LdoPolicyValue]::IsWhole($key)) {
            if ($key -lt 0 -or $key -ge $base.Count) {
                throw [LdoPolicyTemplateFailure]::new("index $key is outside an array of $($base.Count)")
            }
            return $base[[int]$key]
        }
        throw [LdoPolicyTemplateFailure]::new("$([LdoPolicyValue]::Kind($base)) has no $([LdoPolicyValue]::Kind($key)) index $([LdoPolicyValue]::Repr($key))")
    }

    static [object] Invoke([LdoPolicyCall]$node, [LdoPolicyScope]$scope) {
        $name = $node.Name.ToLowerInvariant()
        if ($name -ceq 'if') { return [LdoPolicyExpression]::LazyIf($node, $scope) }
        if ($name -cin [LdoPolicyExpression]::NotInPolicy -or $name.StartsWith('list')) {
            throw [LdoPolicyError]::new("$($node.Name)() is a template function a policy rule cannot call", "Microsoft's list of the functions a rule may use is in learn.microsoft.com/azure/governance/policy/concepts/definition-structure-policy-rule")
        }
        if ($name -cin [LdoPolicyExpression]::NotKnown) {
            throw [LdoPolicyError]::new("$($node.Name)() cannot be evaluated offline: Azure does not publish how it works", 'compare with what it gives in a deployment, or test without it')
        }
        $arity = [LdoPolicyExpression]::Arities[$name]
        if ($null -eq $arity) {
            throw [LdoPolicyError]::new("$($node.Name)() is not a function a policy rule can call", 'check the spelling against the template functions reference')
        }
        $values = [object[]]::new($node.Arguments.Count)
        for ($index = 0; $index -lt $values.Count; $index++) {
            $values[$index] = [LdoPolicyExpression]::Evaluate($node.Arguments[$index], $scope)
        }
        if ($values.Count -lt $arity[0] -or ($arity[1] -ge 0 -and $values.Count -gt $arity[1])) {
            $shapes = ($values | ForEach-Object { [LdoPolicyValue]::Kind($_) }) -join ', '
            if (-not $shapes) { $shapes = 'nothing' }
            $takes = if ($arity[0] -eq $arity[1]) { "$($arity[0])" } elseif ($arity[1] -lt 0) { "$($arity[0]) or more" } else { "$($arity[0]) to $($arity[1])" }
            throw [LdoPolicyTemplateFailure]::new("$($node.Name)() was given $shapes`: it takes $takes argument(s)")
        }
        return [LdoPolicyFunctions]::Apply($name, $values, $scope)
    }

    static [object] LazyIf([LdoPolicyCall]$node, [LdoPolicyScope]$scope) {
        # Only the branch chosen is evaluated, which is how a rule guards a function that would
        # fail (Microsoft's advice for substring on a short name).
        if ($node.Arguments.Count -ne 3) {
            throw [LdoPolicyTemplateFailure]::new("if() takes 3 arguments, not $($node.Arguments.Count)")
        }
        $condition = [LdoPolicyExpression]::Evaluate($node.Arguments[0], $scope)
        if ($condition -isnot [bool]) {
            throw [LdoPolicyTemplateFailure]::new("if() needs a boolean condition, not $([LdoPolicyValue]::Kind($condition))")
        }
        if ($condition) { return [LdoPolicyExpression]::Evaluate($node.Arguments[1], $scope) }
        return [LdoPolicyExpression]::Evaluate($node.Arguments[2], $scope)
    }
}

class LdoPolicyFunctions {
    # The template functions a rule may call, and the policy's own. A function Azure cannot
    # evaluate with what it was given throws LdoPolicyTemplateFailure.

    static [object] Apply([string]$name, [object[]]$v, [LdoPolicyScope]$scope) {
        switch -CaseSensitive ($name) {
            'adddays' { return [LdoPolicyFunctions]::AddDays($v[0], $v[1]) }
            'current' {
                if ($v.Count -gt 0) { return $scope.Current([LdoPolicyFunctions]::Text('current', $v[0])) }
                return $scope.Current($null)
            }
            'field' { return $scope.Field([LdoPolicyFunctions]::Text('field', $v[0])) }
            'parameters' { return $scope.Parameter([LdoPolicyFunctions]::Text('parameters', $v[0])) }
            'policy' { return $scope.Policy() }
            'requestcontext' { return $scope.RequestContext() }
            'resourcegroup' { return $scope.ResourceGroup() }
            'subscription' { return $scope.Subscription() }
            'utcnow' {
                if ($v.Count -gt 0) { return [LdoPolicyTime]::Layout($scope.Now(), [LdoPolicyFunctions]::Text('utcNow', $v[0])) }
                return [LdoPolicyTime]::Policy($scope.Now())
            }
            'add' { return [LdoPolicyFunctions]::Number('add', $v[0]) + [LdoPolicyFunctions]::Number('add', $v[1]) }
            'sub' { return [LdoPolicyFunctions]::Number('sub', $v[0]) - [LdoPolicyFunctions]::Number('sub', $v[1]) }
            'mul' { return [LdoPolicyFunctions]::Number('mul', $v[0]) * [LdoPolicyFunctions]::Number('mul', $v[1]) }
            'div' { return [LdoPolicyFunctions]::Div($v[0], $v[1]) }
            'mod' { return [LdoPolicyFunctions]::Mod($v[0], $v[1]) }
            'max' { return [LdoPolicyFunctions]::Extreme('max', $v, $true) }
            'min' { return [LdoPolicyFunctions]::Extreme('min', $v, $false) }
            'int' { return [LdoPolicyFunctions]::Int($v[0]) }
            'float' { return [LdoPolicyFunctions]::Float($v[0]) }
            'bool' { return [LdoPolicyFunctions]::Bool($v[0]) }
            'and' {
                $all = $true
                foreach ($item in $v) { if (-not [LdoPolicyFunctions]::Boolean('and', $item)) { $all = $false } }
                return $all
            }
            'or' {
                $any = $false
                foreach ($item in $v) { if ([LdoPolicyFunctions]::Boolean('or', $item)) { $any = $true } }
                return $any
            }
            'not' { return -not [LdoPolicyFunctions]::Boolean('not', $v[0]) }
            'true' { return $true }
            'false' { return $false }
            'null' { return $null }
            'coalesce' {
                foreach ($item in $v) { if ($null -ne $item) { return $item } }
                return $null
            }
            'equals' { return [LdoPolicyValue]::PyEquals($v[0], $v[1]) }
            'less' { return [LdoPolicyFunctions]::Order('less', $v[0], $v[1]) -lt 0 }
            'lessorequals' { return [LdoPolicyFunctions]::Order('lessOrEquals', $v[0], $v[1]) -le 0 }
            'greater' { return [LdoPolicyFunctions]::Order('greater', $v[0], $v[1]) -gt 0 }
            'greaterorequals' { return [LdoPolicyFunctions]::Order('greaterOrEquals', $v[0], $v[1]) -ge 0 }
            'concat' { return [LdoPolicyFunctions]::Concat($v) }
            'contains' { return [LdoPolicyFunctions]::Contains($v[0], $v[1]) }
            'empty' { return [LdoPolicyFunctions]::Empty($v[0]) }
            'length' { return [LdoPolicyFunctions]::Length($v[0]) }
            'first' { return [LdoPolicyFunctions]::Edge($v[0], 'first') }
            'last' { return [LdoPolicyFunctions]::Edge($v[0], 'last') }
            'skip' { return [LdoPolicyFunctions]::Slice('skip', $v[0], $v[1]) }
            'take' { return [LdoPolicyFunctions]::Slice('take', $v[0], $v[1]) }
            'split' { return [LdoPolicyFunctions]::Split($v[0], $v[1]) }
            'indexof' { return [LdoPolicyFunctions]::IndexOf($v[0], $v[1], $false) }
            'lastindexof' { return [LdoPolicyFunctions]::IndexOf($v[0], $v[1], $true) }
            'startswith' {
                return [LdoPolicyFunctions]::Text('startsWith', $v[0]).ToLowerInvariant().StartsWith([LdoPolicyValue]::Text($v[1]).ToLowerInvariant(), [System.StringComparison]::Ordinal)
            }
            'endswith' {
                return [LdoPolicyFunctions]::Text('endsWith', $v[0]).ToLowerInvariant().EndsWith([LdoPolicyValue]::Text($v[1]).ToLowerInvariant(), [System.StringComparison]::Ordinal)
            }
            'substring' { return [LdoPolicyFunctions]::Substring($v) }
            'replace' { return [LdoPolicyFunctions]::Replace([LdoPolicyFunctions]::Text('replace', $v[0]), [LdoPolicyValue]::Text($v[1]), [LdoPolicyValue]::Text($v[2])) }
            'padleft' { return [LdoPolicyFunctions]::PadLeft($v) }
            'format' { return [LdoPolicyFunctions]::Format($v) }
            'join' { return [LdoPolicyFunctions]::Join($v[0], $v[1]) }
            'string' { return [LdoPolicyValue]::Text($v[0]) }
            'tolower' { return [LdoPolicyFunctions]::Text('toLower', $v[0]).ToLowerInvariant() }
            'toupper' { return [LdoPolicyFunctions]::Text('toUpper', $v[0]).ToUpperInvariant() }
            'trim' { return [LdoPolicyFunctions]::Text('trim', $v[0]).Trim() }
            'union' { return [LdoPolicyFunctions]::Union($v) }
            'intersection' { return [LdoPolicyFunctions]::Intersection($v) }
            'flatten' { return [LdoPolicyFunctions]::Flatten($v[0]) }
            'range' { return [LdoPolicyFunctions]::Range($v[0], $v[1]) }
            'createarray' { return [object[]]$v }
            'createobject' { return [LdoPolicyFunctions]::CreateObject($v) }
            'array' {
                if ([LdoPolicyValue]::IsList($v[0])) { return $v[0] }
                return [object[]]@(, $v[0])
            }
            'tryget' { return [LdoPolicyFunctions]::TryGet($v) }
            'objectkeys' {
                if (-not [LdoPolicyValue]::IsMap($v[0])) { throw [LdoPolicyTemplateFailure]::new("objectKeys() needs an object, not $([LdoPolicyValue]::Kind($v[0]))") }
                return [object[]]@($v[0].Keys | ForEach-Object { [string]$_ })
            }
            'json' { return [LdoPolicyFunctions]::Json($v[0]) }
            'base64' { return [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes([LdoPolicyFunctions]::Text('base64', $v[0]))) }
            'base64tostring' { return [LdoPolicyFunctions]::FromBase64($v[0]) }
            'base64tojson' { return [LdoPolicyFunctions]::Json([LdoPolicyFunctions]::FromBase64($v[0])) }
            'uricomponent' { return [uri]::EscapeDataString([LdoPolicyFunctions]::Text('uriComponent', $v[0])) }
            'uricomponenttostring' { return [uri]::UnescapeDataString([LdoPolicyFunctions]::Text('uriComponentToString', $v[0])) }
            'uri' { return [LdoPolicyFunctions]::Uri($v[0], $v[1]) }
            'iprangecontains' { return [LdoPolicyFunctions]::IpRangeContains($v[0], $v[1]) }
        }
        throw [LdoPolicyError]::new("$name() is not a function a policy rule can call")
    }

    static [string] Text([string]$name, [object]$value) {
        if ($value -isnot [string]) { throw [LdoPolicyTemplateFailure]::new("$name() needs a string, not $([LdoPolicyValue]::Kind($value))") }
        return $value
    }

    static [long] Whole([string]$name, [object]$value) {
        if (-not [LdoPolicyValue]::IsWhole($value)) { throw [LdoPolicyTemplateFailure]::new("$name() needs a whole number, not $([LdoPolicyValue]::Kind($value))") }
        return [long]$value
    }

    static [object] Number([string]$name, [object]$value) {
        if (-not [LdoPolicyValue]::IsNumber($value)) { throw [LdoPolicyTemplateFailure]::new("$name() needs numbers, not $([LdoPolicyValue]::Kind($value))") }
        return $value
    }

    static [bool] Boolean([string]$name, [object]$value) {
        if ($value -isnot [bool]) { throw [LdoPolicyTemplateFailure]::new("$name() needs booleans, not $([LdoPolicyValue]::Kind($value))") }
        return $value
    }

    static [object] Div([object]$first, [object]$second) {
        $divisor = [LdoPolicyFunctions]::Number('div', $second)
        if ($divisor -eq 0) { throw [LdoPolicyTemplateFailure]::new('div() cannot divide by zero') }
        $dividend = [LdoPolicyFunctions]::Number('div', $first)
        if ([LdoPolicyValue]::IsWhole($dividend) -and [LdoPolicyValue]::IsWhole($divisor)) {
            return [LdoPolicyValue]::Whole([System.Numerics.BigInteger]::Divide([System.Numerics.BigInteger]$dividend, [System.Numerics.BigInteger]$divisor))
        }
        return [double]$dividend / [double]$divisor
    }

    static [object] Mod([object]$first, [object]$second) {
        if (-not [LdoPolicyValue]::IsWhole($second)) { throw [LdoPolicyTemplateFailure]::new("mod() needs a whole number, not $([LdoPolicyValue]::Kind($second))") }
        if ($second -eq 0) { throw [LdoPolicyTemplateFailure]::new('mod() cannot divide by zero') }
        if (-not [LdoPolicyValue]::IsWhole($first)) { throw [LdoPolicyTemplateFailure]::new("mod() needs a whole number, not $([LdoPolicyValue]::Kind($first))") }
        return [LdoPolicyValue]::Whole([System.Numerics.BigInteger]::Remainder([System.Numerics.BigInteger]$first, [System.Numerics.BigInteger]$second))
    }

    static [object] Extreme([string]$name, [object[]]$values, [bool]$highest) {
        $items = $values
        if ($values.Count -eq 1 -and [LdoPolicyValue]::IsList($values[0])) { $items = $values[0] }
        if ($items.Count -eq 0) { throw [LdoPolicyTemplateFailure]::new("$name() needs at least one number") }
        $best = $null
        $first = $true
        foreach ($item in $items) {
            $number = [LdoPolicyFunctions]::Number($name, $item)
            if ($first -or ($highest -and $number -gt $best) -or (-not $highest -and $number -lt $best)) { $best = $number }
            $first = $false
        }
        return $best
    }

    static [long] Int([object]$value) {
        if ($value -is [bool]) { throw [LdoPolicyTemplateFailure]::new('int() cannot read a boolean') }
        if ([LdoPolicyValue]::IsWhole($value)) { return [long]$value }
        if ([LdoPolicyValue]::IsNumber($value)) { return [long][Math]::Truncate([double]$value) }
        $text = [LdoPolicyFunctions]::Text('int', $value).Trim()
        $parsed = [long]0
        if ($text -match '^[+-]?[0-9]+\z' -and [long]::TryParse($text, [System.Globalization.NumberStyles]::AllowLeadingSign, [LdoPolicyValue]::Invariant, [ref]$parsed)) {
            return $parsed
        }
        throw [LdoPolicyTemplateFailure]::new("int() cannot read $([LdoPolicyValue]::Repr($value)) as a whole number")
    }

    static [double] Float([object]$value) {
        if ($value -is [bool]) { throw [LdoPolicyTemplateFailure]::new('float() cannot read a boolean') }
        if ([LdoPolicyValue]::IsNumber($value)) { return [double]$value }
        $text = [LdoPolicyFunctions]::Text('float', $value).Trim()
        $parsed = [double]0
        if ($text -match '^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z' -and [double]::TryParse($text, [System.Globalization.NumberStyles]::Float, [LdoPolicyValue]::Invariant, [ref]$parsed)) {
            return $parsed
        }
        switch -Regex ($text) {
            '^\+?(?:inf|infinity)\z' { return [double]::PositiveInfinity }
            '^-(?:inf|infinity)\z' { return [double]::NegativeInfinity }
            '^[+-]?nan\z' { return [double]::NaN }
        }
        throw [LdoPolicyTemplateFailure]::new("float() cannot read $([LdoPolicyValue]::Repr($value)) as a number")
    }

    static [bool] Bool([object]$value) {
        if ($value -is [bool]) { return $value }
        if ([LdoPolicyValue]::IsWhole($value)) { return $value -ne 0 }
        $text = [LdoPolicyValue]::Text($value).Trim().ToLowerInvariant()
        if ($text -ceq 'true') { return $true }
        if ($text -ceq 'false') { return $false }
        throw [LdoPolicyTemplateFailure]::new("bool() cannot read $([LdoPolicyValue]::Repr($value)) as true or false")
    }

    static [int] Order([string]$name, [object]$first, [object]$second) {
        # How two numbers or two strings (by code point, as written) compare.
        if ([LdoPolicyValue]::IsNumber($first) -and [LdoPolicyValue]::IsNumber($second)) {
            if ($first -lt $second) { return -1 }
            if ($first -gt $second) { return 1 }
            return 0
        }
        if ($first -is [string] -and $second -is [string]) { return [Math]::Sign([string]::CompareOrdinal($first, $second)) }
        throw [LdoPolicyTemplateFailure]::new("$name() compares two numbers or two strings, not $([LdoPolicyValue]::Kind($first)), $([LdoPolicyValue]::Kind($second))")
    }

    static [object] Concat([object[]]$values) {
        $lists = $values.Count -gt 0
        foreach ($value in $values) { if (-not [LdoPolicyValue]::IsList($value)) { $lists = $false } }
        if ($lists) {
            $joined = [System.Collections.Generic.List[object]]::new()
            foreach ($value in $values) { foreach ($item in $value) { $joined.Add($item) } }
            return $joined.ToArray()
        }
        $builder = [System.Text.StringBuilder]::new()
        foreach ($value in $values) { [void]$builder.Append([LdoPolicyValue]::Text($value)) }
        return $builder.ToString()
    }

    static [bool] Contains([object]$container, [object]$item) {
        # Microsoft's reference: a string's contains is case-sensitive.
        if ($container -is [string]) { return $container.Contains([LdoPolicyValue]::Text($item)) }
        if ([LdoPolicyValue]::IsList($container)) { return [LdoPolicyValue]::InList($item, $container) }
        if ([LdoPolicyValue]::IsMap($container)) { return $item -is [string] -and [LdoPolicyValue]::Has($container, $item) }
        throw [LdoPolicyTemplateFailure]::new("contains() needs a string, array or object, not $([LdoPolicyValue]::Kind($container))")
    }

    static [bool] Empty([object]$value) {
        if ($null -eq $value) { return $true }
        if ($value -is [string]) { return $value.Length -eq 0 }
        if ([LdoPolicyValue]::IsList($value) -or [LdoPolicyValue]::IsMap($value)) { return $value.Count -eq 0 }
        throw [LdoPolicyTemplateFailure]::new("empty() needs a string, array or object, not $([LdoPolicyValue]::Kind($value))")
    }

    static [long] Length([object]$value) {
        if ($value -is [string]) { return $value.Length }
        if ([LdoPolicyValue]::IsList($value) -or [LdoPolicyValue]::IsMap($value)) { return $value.Count }
        throw [LdoPolicyTemplateFailure]::new("length() needs a string, array or object, not $([LdoPolicyValue]::Kind($value))")
    }

    static [object] Edge([object]$value, [string]$name) {
        if ($value -is [string]) {
            if ($value.Length -eq 0) { return '' }
            if ($name -ceq 'first') { return $value.Substring(0, 1) }
            return $value.Substring($value.Length - 1)
        }
        if ([LdoPolicyValue]::IsList($value)) {
            if ($value.Count -eq 0) { return $null }
            if ($name -ceq 'first') { return $value[0] }
            return $value[$value.Count - 1]
        }
        throw [LdoPolicyTemplateFailure]::new("$name() needs a string or array, not $([LdoPolicyValue]::Kind($value))")
    }

    static [object] Slice([string]$name, [object]$value, [object]$count) {
        $number = [Math]::Max([LdoPolicyFunctions]::Whole($name, $count), 0)
        if ($value -is [string]) {
            $cut = [int][Math]::Min($number, $value.Length)
            if ($name -ceq 'skip') { return $value.Substring($cut) }
            return $value.Substring(0, $cut)
        }
        if ([LdoPolicyValue]::IsList($value)) {
            $cut = [int][Math]::Min($number, $value.Count)
            $kept = [System.Collections.Generic.List[object]]::new()
            $from = if ($name -ceq 'skip') { $cut } else { 0 }
            $to = if ($name -ceq 'skip') { $value.Count } else { $cut }
            for ($index = $from; $index -lt $to; $index++) { $kept.Add($value[$index]) }
            return $kept.ToArray()
        }
        throw [LdoPolicyTemplateFailure]::new("$name() needs a string or array, not $([LdoPolicyValue]::Kind($value))")
    }

    static [object] Split([object]$text, [object]$delimiter) {
        $source = [LdoPolicyFunctions]::Text('split', $text)
        $delimiters = [System.Collections.Generic.List[object]]::new()
        if ([LdoPolicyValue]::IsList($delimiter)) { foreach ($item in $delimiter) { $delimiters.Add($item) } }
        else { $delimiters.Add($delimiter) }
        $good = $delimiters.Count -gt 0
        foreach ($item in $delimiters) { if ($item -isnot [string] -or $item.Length -eq 0) { $good = $false } }
        if (-not $good) { throw [LdoPolicyTemplateFailure]::new('split() needs a delimiter, or an array of them') }
        $pattern = ($delimiters | ForEach-Object { [regex]::Escape($_) }) -join '|'
        return [object[]][regex]::Split($source, $pattern)
    }

    static [long] IndexOf([object]$text, [object]$value, [bool]$last) {
        # Microsoft's reference: indexOf on strings is case-insensitive.
        if ([LdoPolicyValue]::IsList($text)) {
            $found = -1
            for ($index = 0; $index -lt $text.Count; $index++) {
                if ([LdoPolicyValue]::PyEquals($text[$index], $value)) {
                    $found = $index
                    if (-not $last) { break }
                }
            }
            return $found
        }
        $name = if ($last) { 'lastIndexOf' } else { 'indexOf' }
        $source = [LdoPolicyFunctions]::Text($name, $text).ToLowerInvariant()
        $wanted = [LdoPolicyValue]::Text($value).ToLowerInvariant()
        if ($last) {
            if ($wanted.Length -eq 0) { return $source.Length }
            return $source.LastIndexOf($wanted, [System.StringComparison]::Ordinal)
        }
        return $source.IndexOf($wanted, [System.StringComparison]::Ordinal)
    }

    static [string] Substring([object[]]$v) {
        $source = [LdoPolicyFunctions]::Text('substring', $v[0])
        $begin = [LdoPolicyFunctions]::Whole('substring', $v[1])
        $end = $source.Length
        if ($v.Count -gt 2 -and $null -ne $v[2]) { $end = $begin + [LdoPolicyFunctions]::Whole('substring', $v[2]) }
        if ($begin -lt 0 -or $end -gt $source.Length -or $end -lt $begin) {
            throw [LdoPolicyTemplateFailure]::new("substring() reaches past the end of $([LdoPolicyValue]::Repr($source)) ($($source.Length) characters)")
        }
        return $source.Substring([int]$begin, [int]($end - $begin))
    }

    static [string] Replace([string]$text, [string]$old, [string]$new) {
        if ($old.Length -gt 0) { return $text.Replace($old, $new) }
        # Python puts the new text between every character, and at both ends.
        $builder = [System.Text.StringBuilder]::new($new)
        foreach ($character in $text.ToCharArray()) { [void]$builder.Append($character).Append($new) }
        return $builder.ToString()
    }

    static [string] PadLeft([object[]]$v) {
        $character = ' '
        if ($v.Count -gt 2) { $character = [LdoPolicyFunctions]::Text('padLeft', $v[2]) }
        if ($character.Length -ne 1) { throw [LdoPolicyTemplateFailure]::new('padLeft() pads with one character') }
        $total = [LdoPolicyFunctions]::Whole('padLeft', $v[1])
        $text = [LdoPolicyValue]::Text($v[0])
        if ($total -le $text.Length) { return $text }
        return $text.PadLeft([int]$total, $character[0])
    }

    static [string] Format([object[]]$v) {
        $template = [LdoPolicyFunctions]::Text('format', $v[0])
        $builder = [System.Text.StringBuilder]::new()
        $at = 0
        foreach ($found in [regex]::Matches($template, '\{(\d+)(:[^}]*)?\}')) {
            [void]$builder.Append($template.Substring($at, $found.Index - $at))
            if ($found.Groups[2].Success) {
                throw [LdoPolicyError]::new("format() with $($found.Value) cannot be evaluated offline", 'plain {0}, {1} ... placeholders are read offline')
            }
            $number = [int]$found.Groups[1].Value
            if ($number + 1 -ge $v.Count) { throw [LdoPolicyTemplateFailure]::new("format() has no value for {$number}") }
            [void]$builder.Append([LdoPolicyValue]::Text($v[$number + 1]))
            $at = $found.Index + $found.Length
        }
        return $builder.Append($template.Substring($at)).ToString()
    }

    static [string] Join([object]$values, [object]$separator) {
        if (-not [LdoPolicyValue]::IsList($values)) { throw [LdoPolicyTemplateFailure]::new("join() needs an array, not $([LdoPolicyValue]::Kind($values))") }
        $glue = [LdoPolicyFunctions]::Text('join', $separator)
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($value in $values) { $parts.Add([LdoPolicyValue]::Text($value)) }
        return [string]::Join($glue, $parts)
    }

    static [object] Union([object[]]$values) {
        $maps = $values.Count -gt 0
        $lists = $values.Count -gt 0
        foreach ($value in $values) {
            if (-not [LdoPolicyValue]::IsMap($value)) { $maps = $false }
            if (-not [LdoPolicyValue]::IsList($value)) { $lists = $false }
        }
        if ($maps) {
            $merged = [LdoPolicyValue]::NewMap()
            foreach ($value in $values) { foreach ($key in $value.Keys) { $merged[[string]$key] = $value[$key] } }
            return $merged
        }
        if ($lists) {
            $joined = [System.Collections.Generic.List[object]]::new()
            foreach ($value in $values) {
                foreach ($item in $value) { if (-not [LdoPolicyValue]::InList($item, $joined)) { $joined.Add($item) } }
            }
            return $joined.ToArray()
        }
        throw [LdoPolicyTemplateFailure]::new('union() needs arrays, or objects, all of one kind')
    }

    static [object] Intersection([object[]]$values) {
        $first = $values[0]
        $others = [System.Collections.Generic.List[object]]::new()
        $maps = [LdoPolicyValue]::IsMap($first)
        $lists = [LdoPolicyValue]::IsList($first)
        for ($index = 1; $index -lt $values.Count; $index++) {
            $others.Add($values[$index])
            if (-not [LdoPolicyValue]::IsMap($values[$index])) { $maps = $false }
            if (-not [LdoPolicyValue]::IsList($values[$index])) { $lists = $false }
        }
        if ($maps) {
            $kept = [LdoPolicyValue]::NewMap()
            foreach ($key in $first.Keys) {
                $everywhere = $true
                foreach ($other in $others) {
                    $found = [LdoPolicyValue]::Lookup($other, [string]$key)
                    if ([LdoPolicyValue]::IsMissing($found) -or -not [LdoPolicyValue]::PyEquals($found, $first[$key])) { $everywhere = $false }
                }
                if ($everywhere) { $kept[[string]$key] = $first[$key] }
            }
            return $kept
        }
        if ($lists) {
            $kept = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $first) {
                $everywhere = $true
                foreach ($other in $others) { if (-not [LdoPolicyValue]::InList($item, $other)) { $everywhere = $false } }
                if ($everywhere -and -not [LdoPolicyValue]::InList($item, $kept)) { $kept.Add($item) }
            }
            return $kept.ToArray()
        }
        throw [LdoPolicyTemplateFailure]::new('intersection() needs arrays, or objects, all of one kind')
    }

    static [object] Flatten([object]$values) {
        if (-not [LdoPolicyValue]::IsList($values)) { throw [LdoPolicyTemplateFailure]::new("flatten() needs an array, not $([LdoPolicyValue]::Kind($values))") }
        $flat = [System.Collections.Generic.List[object]]::new()
        foreach ($value in $values) {
            if ([LdoPolicyValue]::IsList($value)) { foreach ($item in $value) { $flat.Add($item) } }
            else { $flat.Add($value) }
        }
        return $flat.ToArray()
    }

    static [object] Range([object]$start, [object]$count) {
        $begin = [LdoPolicyFunctions]::Whole('range', $start)
        $total = [Math]::Max([LdoPolicyFunctions]::Whole('range', $count), 0)
        $numbers = [object[]]::new($total)
        for ($index = 0; $index -lt $total; $index++) { $numbers[$index] = [long]($begin + $index) }
        return $numbers
    }

    static [object] CreateObject([object[]]$values) {
        if ($values.Count % 2) { throw [LdoPolicyTemplateFailure]::new('createObject() takes names and values in pairs') }
        $made = [LdoPolicyValue]::NewMap()
        for ($index = 0; $index -lt $values.Count; $index += 2) {
            $made[[LdoPolicyFunctions]::Text('createObject', $values[$index])] = $values[$index + 1]
        }
        return $made
    }

    static [object] TryGet([object[]]$v) {
        $found = $v[0]
        for ($index = 1; $index -lt $v.Count; $index++) {
            $key = $v[$index]
            if ([LdoPolicyValue]::IsMap($found) -and $key -is [string]) {
                $found = [LdoPolicyValue]::Lookup($found, $key)
                if ([LdoPolicyValue]::IsMissing($found)) { return $null }
            }
            elseif ([LdoPolicyValue]::IsList($found) -and [LdoPolicyValue]::IsWhole($key) -and $key -ge 0 -and $key -lt $found.Count) {
                $found = $found[[int]$key]
            }
            else {
                return $null
            }
        }
        return $found
    }

    static [object] Json([object]$text) {
        $written = [LdoPolicyFunctions]::Text('json', $text)
        try {
            $documents = @(ConvertFrom-LdoJson -Content $written)
        }
        catch {
            $documents = @()
        }
        if ($documents.Count -ne 1) { throw [LdoPolicyTemplateFailure]::new("json() was given text that is not JSON: $([LdoPolicyValue]::Repr($text))") }
        return $documents[0]
    }

    static [string] FromBase64([object]$value) {
        $text = [LdoPolicyFunctions]::Text('base64ToString', $value)
        if ($text -cmatch '^[A-Za-z0-9+/]*={0,2}\z') {
            try {
                return [System.Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($text))
            }
            catch {
                Write-Debug "base64ToString: $($_.Exception.Message)"
            }
        }
        throw [LdoPolicyTemplateFailure]::new("base64ToString() cannot decode $([LdoPolicyValue]::Repr($value))")
    }

    static [string] Uri([object]$base, [object]$relative) {
        $from = [LdoPolicyFunctions]::Text('uri', $base)
        $to = [LdoPolicyFunctions]::Text('uri', $relative)
        $absolute = $null
        if ([System.Uri]::TryCreate($from, [System.UriKind]::Absolute, [ref]$absolute)) {
            $joined = $null
            if ([System.Uri]::TryCreate($absolute, $to, [ref]$joined)) { return $joined.OriginalString }
        }
        return $to
    }

    static [object] AddDays([object]$moment, [object]$days) {
        $start = [LdoPolicyFunctions]::Moment($moment)
        return [LdoPolicyTime]::Policy($start.AddDays([LdoPolicyFunctions]::Whole('addDays', $days)))
    }

    static [DateTimeOffset] Moment([object]$text) {
        # An ISO 8601 date and time, up to seven decimals of a second; UTC when it has no zone.
        if ($text -isnot [string]) { throw [LdoPolicyTemplateFailure]::new("$([LdoPolicyValue]::Kind($text)) is not a date and time") }
        $read = [LdoPolicyTime]::Read($text)
        if ($null -eq $read) { throw [LdoPolicyTemplateFailure]::new("$([LdoPolicyValue]::Repr($text)) is not an ISO 8601 date and time") }
        return $read
    }

    static [object[]] Address([string]$text) {
        # An IP address, as its version and its value as a number; null when it is not one.
        if ($text -cmatch '^(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}\z') {
            $bytes = [System.Net.IPAddress]::Parse($text).GetAddressBytes()
            return @(4, [System.Numerics.BigInteger]::new([byte[]]$bytes, $true, $true))
        }
        $parsed = $null
        if ($text.Contains(':') -and $text -notmatch '[\[\]/\s]' -and [System.Net.IPAddress]::TryParse($text, [ref]$parsed) -and $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            return @(6, [System.Numerics.BigInteger]::new([byte[]]$parsed.GetAddressBytes(), $true, $true))
        }
        return $null
    }

    static [object[]] Span([object]$value) {
        # The IP version and the first and last address, as numbers, of a single address, a CIDR
        # range or a start-end range.
        $written = [LdoPolicyFunctions]::Text('ipRangeContains', $value).Trim()
        if (-not $written) { throw [LdoPolicyTemplateFailure]::new('ipRangeContains() was given an empty range') }
        $unreadable = "ipRangeContains() cannot read $([LdoPolicyValue]::Repr($written)) as an address range"
        $first = $null
        $last = $null
        if ($written.Contains('-')) {
            $parts = $written.Split('-', 2)
            $first = [LdoPolicyFunctions]::Address($parts[0].Trim())
            $last = [LdoPolicyFunctions]::Address($parts[1].Trim())
        }
        else {
            $address = $written
            $prefix = $null
            if ($written.Contains('/')) {
                $address, $bits = $written.Split('/', 2)
                if ($bits -cnotmatch '^[0-9]{1,3}\z') { throw [LdoPolicyTemplateFailure]::new($unreadable) }
                $prefix = [int]$bits
            }
            $first = [LdoPolicyFunctions]::Address($address)
            if ($null -ne $first) {
                $width = if ($first[0] -eq 4) { 32 } else { 128 }
                if ($null -eq $prefix) { $prefix = $width }
                if ($prefix -gt $width) { throw [LdoPolicyTemplateFailure]::new($unreadable) }
                $span = [System.Numerics.BigInteger]::Pow(2, $width - $prefix) - 1
                $start = $first[1] - ($first[1] % ($span + 1))
                $first = @($first[0], $start)
                $last = @($first[0], ($start + $span))
            }
        }
        if ($null -eq $first -or $null -eq $last -or $first[0] -ne $last[0] -or $first[1] -gt $last[1]) {
            throw [LdoPolicyTemplateFailure]::new($unreadable)
        }
        return @($first[0], $first[1], $last[1])
    }

    static [bool] IpRangeContains([object]$range, [object]$target) {
        $outer = [LdoPolicyFunctions]::Span($range)
        $inner = [LdoPolicyFunctions]::Span($target)
        if ($outer[0] -ne $inner[0]) { throw [LdoPolicyTemplateFailure]::new('ipRangeContains() cannot compare IPv4 with IPv6') }
        return $outer[1] -le $inner[1] -and $inner[2] -le $outer[2]
    }
}

# -------------------------------------------------------------------------------------------------
# Resource ids
# -------------------------------------------------------------------------------------------------

class LdoPolicyResourceId {
    # A resource id, read as the ldo CLI's resource_ids reads one: a subscription, a resource
    # group, then each providers section, the last of which is the resource itself (the others,
    # what it extends). Names and Types are the resource's own; Parent is what an extension
    # resource is on.
    static [regex]$Part = [regex]::new('^[^/?#%\\\s]+\z')
    static [regex]$Guid = [regex]::new('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')
    [string]$Id = ''
    [string]$Subscription = ''
    [string]$ResourceGroup = ''
    [string]$Namespace = ''
    [string[]]$Types = @()
    [string[]]$Names = @()
    [object]$Parent = $null

    [string] LastName() {
        if ($this.Names.Count -gt 0) { return $this.Names[-1] }
        if ($this.ResourceGroup) { return $this.ResourceGroup }
        return $this.Subscription
    }

    static [object] TryParse([string]$text) {
        # The id text holds, or null when it is not one.
        $value = $text.Trim()
        $lowered = $value.Trim('/').ToLowerInvariant()
        if (-not ($lowered.StartsWith('subscriptions/') -or $lowered.StartsWith('providers/'))) { return $null }
        $parts = $value.Trim('/').Split('/')
        foreach ($part in $parts) {
            if (-not [LdoPolicyResourceId]::Part.IsMatch($part) -or $part -ceq '.' -or $part -ceq '..') { return $null }
        }
        $subscriptionName = ''
        $group = ''
        $index = 0
        if ($parts[0].ToLowerInvariant() -ceq 'subscriptions') {
            if ($parts.Count -lt 2 -or -not [LdoPolicyResourceId]::Guid.IsMatch($parts[1].Trim())) { return $null }
            $subscriptionName = $parts[1].ToLowerInvariant()
            $index = 2
            if ($parts.Count -gt $index -and $parts[$index].ToLowerInvariant() -ceq 'resourcegroups') {
                if ($parts.Count -le $index + 1) { return $null }
                $group = $parts[$index + 1]
                $index += 2
            }
        }
        $resource = [LdoPolicyResourceId]::new()
        $resource.Id = '/' + ($parts -join '/')
        $resource.Subscription = $subscriptionName
        $resource.ResourceGroup = $group
        $parentId = $null
        while ($index -lt $parts.Count) {
            if ($parts[$index].ToLowerInvariant() -cne 'providers' -or $index + 1 -ge $parts.Count) { return $null }
            $providerName = $parts[$index + 1]
            $index += 2
            $typeList = [System.Collections.Generic.List[string]]::new()
            $nameList = [System.Collections.Generic.List[string]]::new()
            while ($index -lt $parts.Count -and $parts[$index].ToLowerInvariant() -cne 'providers') {
                if ($index + 1 -ge $parts.Count) { return $null }
                $typeList.Add($parts[$index])
                $nameList.Add($parts[$index + 1])
                $index += 2
            }
            if ($typeList.Count -eq 0) { return $null }
            $resource = [LdoPolicyResourceId]::new()
            $resource.Id = '/' + ($parts[0..($index - 1)] -join '/')
            $resource.Subscription = $subscriptionName
            $resource.ResourceGroup = $group
            $resource.Namespace = $providerName
            $resource.Types = $typeList.ToArray()
            $resource.Names = $nameList.ToArray()
            $resource.Parent = $parentId
            $parentId = $resource
        }
        return $resource
    }
}

# -------------------------------------------------------------------------------------------------
# Aliases
# -------------------------------------------------------------------------------------------------
#
# An alias is how a rule names a property: Microsoft.Compute/virtualMachines/sku.name reads
# properties.hardwareProfile.vmSize. A catalogue holds the aliases fetched from the providers
# API, saved to a file and read back, so evaluating needs no network; each resource type also
# records whether it takes tags and a location, which decides what a rule in Indexed mode
# evaluates. The file is ldo's: {"version": 1, "resourceTypes": {TYPE: {"capabilities": [...],
# "aliases": {NAME: {"path": ..., "modifiable": true}}}}}, sorted so that a diff reads well.

class LdoPolicyAlias {
    # One alias: its name as Azure writes it, the path it reads (its defaultPath, for the latest
    # API version), whether Modify may change it, and the resource type it is an alias of.
    [string]$Name
    [string]$Path
    [bool]$Modifiable
    [string]$ResourceType

    LdoPolicyAlias([string]$name, [string]$path, [bool]$modifiable, [string]$resourceType) {
        $this.Name = $name
        $this.Path = $path
        $this.Modifiable = $modifiable
        $this.ResourceType = $resourceType
    }

    [bool] IsArrayMember() {
        # Whether the alias selects the members of an array (its path has [*]).
        return $this.Path.Contains('[*]')
    }
}

class LdoPolicyResourceType {
    # A resource type: what it supports, and its aliases by name in lower case.
    [string]$Name
    [string[]]$Capabilities
    [System.Collections.Generic.Dictionary[string, object]]$Aliases

    LdoPolicyResourceType([string]$name, [string[]]$capabilities) {
        $this.Name = $name
        $this.Capabilities = $capabilities
        $this.Aliases = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    }

    [bool] Supports([string]$capability) {
        foreach ($item in $this.Capabilities) {
            if ($item.ToLowerInvariant() -ceq $capability) { return $true }
        }
        return $false
    }

    [bool] Indexed() {
        # Whether a rule in Indexed mode evaluates this type: it takes tags and a location.
        return $this.Supports('supportstags') -and $this.Supports('supportslocation')
    }
}

class LdoPolicyCatalogue {
    # Resource types and their aliases, looked up in any case. Source is the file they came from,
    # for the hint that says how to fetch what is missing.
    static [regex]$NamespacePattern = [regex]::new('^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)+\z')
    [string]$Source = ''
    [System.Collections.Generic.Dictionary[string, object]]$Types
    hidden [System.Collections.Generic.Dictionary[string, object]]$AliasMap

    LdoPolicyCatalogue() {
        $this.Types = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $this.AliasMap = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    }

    [void] Add([LdoPolicyResourceType]$item) {
        # Add a resource type, replacing one of the same name.
        $this.Types[$item.Name.ToLowerInvariant()] = $item
        foreach ($key in $item.Aliases.Keys) { $this.AliasMap[$key] = $item.Aliases[$key] }
    }

    [object] TypeOf([string]$name) {
        $found = $null
        if ($this.Types.TryGetValue($name.ToLowerInvariant(), [ref]$found)) { return $found }
        return $null
    }

    [object] Alias([string]$name) {
        $found = $null
        if ($this.AliasMap.TryGetValue($name.ToLowerInvariant(), [ref]$found)) { return $found }
        return $null
    }

    [int] AliasCount() {
        $total = 0
        foreach ($item in $this.Types.Values) { $total += $item.Aliases.Count }
        return $total
    }

    [LdoPolicyCatalogue] Merged([LdoPolicyCatalogue]$other) {
        # This catalogue with other's types added, replacing those of the same name.
        $result = [LdoPolicyCatalogue]::new()
        $result.Source = $this.Source
        foreach ($item in $this.Types.Values) { $result.Add($item) }
        foreach ($item in $other.Types.Values) { $result.Add($item) }
        return $result
    }

    [System.Collections.Specialized.OrderedDictionary] ToDocument() {
        # The catalogue as the file holds it, sorted so that a diff shows what changed.
        $typeList = [LdoPolicyValue]::NewMap()
        foreach ($typeKey in [LdoPolicyCatalogue]::Sorted($this.Types.Keys)) {
            $item = $this.Types[$typeKey]
            $aliases = [LdoPolicyValue]::NewMap()
            foreach ($aliasKey in [LdoPolicyCatalogue]::Sorted($item.Aliases.Keys)) {
                $alias = $item.Aliases[$aliasKey]
                $written = [LdoPolicyValue]::NewMap()
                $written['path'] = $alias.Path
                if ($alias.Modifiable) { $written['modifiable'] = $true }
                $aliases[$alias.Name] = $written
            }
            $entry = [LdoPolicyValue]::NewMap()
            $entry['capabilities'] = [object[]][LdoPolicyCatalogue]::Sorted($item.Capabilities)
            $entry['aliases'] = $aliases
            $typeList[$item.Name] = $entry
        }
        $document = [LdoPolicyValue]::NewMap()
        $document['version'] = [long]1
        $document['resourceTypes'] = $typeList
        return $document
    }

    static [string[]] Sorted([System.Collections.Generic.IEnumerable[string]]$names) {
        # In order of code point, as Python sorts text.
        $list = [System.Collections.Generic.List[string]]::new($names)
        $list.Sort([System.StringComparer]::Ordinal)
        return $list.ToArray()
    }

    static [object] NamespaceOf([string]$alias) {
        # The namespace an alias starts with (Microsoft.Network), or null for a name that is not
        # an alias.
        $at = $alias.IndexOf('/')
        if ($at -lt 0) { return $null }
        $namespace = $alias.Substring(0, $at)
        if (-not [LdoPolicyCatalogue]::NamespacePattern.IsMatch($namespace)) { return $null }
        return $namespace
    }

    static [string] MissingHint([string]$name, [string]$source) {
        # What to run to fetch the aliases of the type or alias name into source.
        $namespace = [LdoPolicyCatalogue]::NamespaceOf($name)
        if ($null -eq $namespace) { $namespace = $name }
        $target = if ($source) { $source } else { 'aliases.json' }
        return "fetch them with Get-LdoAzurePolicyAlias -Type $namespace -SavePath $target"
    }

    static [LdoPolicyCatalogue] FromDocument([object]$data, [string]$source) {
        # The catalogue a file of aliases holds.
        $shown = if ($source) { $source } else { 'the aliases' }
        $typeList = [LdoPolicyValue]::Get($data, 'resourceTypes')
        if (-not [LdoPolicyValue]::IsMap($data) -or -not [LdoPolicyValue]::IsMap($typeList)) {
            $target = if ($source) { $source } else { 'aliases.json' }
            throw [LdoPolicyError]::new("$shown is not a file of aliases", "write one with Get-LdoAzurePolicyAlias -Type TYPE -SavePath $target")
        }
        $version = [LdoPolicyValue]::Get($data, 'version')
        if (-not ([LdoPolicyValue]::IsWhole($version) -and $version -eq 1)) {
            throw [LdoPolicyError]::new("$shown is version $([LdoPolicyValue]::Str($version)) of the aliases file, not 1")
        }
        $catalogue = [LdoPolicyCatalogue]::new()
        $catalogue.Source = $source
        foreach ($name in $typeList.Keys) {
            $entry = $typeList[$name]
            $capabilities = [System.Collections.Generic.List[string]]::new()
            foreach ($item in @([LdoPolicyCatalogue]::Items([LdoPolicyValue]::Get($entry, 'capabilities')))) { $capabilities.Add([LdoPolicyValue]::Str($item)) }
            $item = [LdoPolicyResourceType]::new([string]$name, $capabilities.ToArray())
            $written = [LdoPolicyValue]::Get($entry, 'aliases')
            if ([LdoPolicyValue]::IsMap($written)) {
                foreach ($aliasName in $written.Keys) {
                    $alias = $written[$aliasName]
                    $path = [LdoPolicyCatalogue]::Field($alias, 'path')
                    $modifiable = [LdoPolicyValue]::Get($alias, 'modifiable') -is [bool] -and [LdoPolicyValue]::Get($alias, 'modifiable')
                    $item.Aliases[([string]$aliasName).ToLowerInvariant()] = [LdoPolicyAlias]::new([string]$aliasName, $path, $modifiable, [string]$name)
                }
            }
            $catalogue.Add($item)
        }
        return $catalogue
    }

    static [object[]] Items([object]$value) {
        if ([LdoPolicyValue]::IsList($value)) { return [object[]]$value }
        return [object[]]@()
    }

    static [string] Field([object]$data, [string]$key) {
        # data[key] as text: empty when it is missing or null, else Python's str of it.
        $value = [LdoPolicyValue]::Get($data, $key)
        if ($null -eq $value) { return '' }
        return [LdoPolicyValue]::Str($value)
    }

    static [LdoPolicyResourceType[]] FromProvider([object]$provider, [string[]]$wanted) {
        # The resource types of one provider, as the providers API returns it with
        # $expand=resourceTypes/aliases: all of them, or those wanted (in any case).
        $namespace = [LdoPolicyCatalogue]::Field($provider, 'namespace')
        $chosen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($name in $wanted) { [void]$chosen.Add($name.ToLowerInvariant()) }
        $found = [System.Collections.Generic.List[LdoPolicyResourceType]]::new()
        foreach ($entry in [LdoPolicyCatalogue]::Items([LdoPolicyValue]::Get($provider, 'resourceTypes'))) {
            if (-not [LdoPolicyValue]::IsMap($entry)) { continue }
            $name = "$namespace/$([LdoPolicyCatalogue]::Field($entry, 'resourceType'))"
            if ($chosen.Count -gt 0 -and -not $chosen.Contains($name.ToLowerInvariant())) { continue }
            $found.Add([LdoPolicyCatalogue]::ProviderType($name, $entry))
        }
        return $found.ToArray()
    }

    static [LdoPolicyResourceType] ProviderType([string]$name, [object]$entry) {
        $capabilities = [System.Collections.Generic.List[string]]::new()
        foreach ($part in [LdoPolicyCatalogue]::Field($entry, 'capabilities').Split(',')) {
            if ($part.Trim()) { $capabilities.Add($part.Trim()) }
        }
        $item = [LdoPolicyResourceType]::new($name, $capabilities.ToArray())
        foreach ($raw in [LdoPolicyCatalogue]::Items([LdoPolicyValue]::Get($entry, 'aliases'))) {
            if (-not [LdoPolicyValue]::IsMap($raw)) { continue }
            $aliasName = [LdoPolicyCatalogue]::Field($raw, 'name')
            $path = [LdoPolicyCatalogue]::Field($raw, 'defaultPath')
            if (-not $path) { $path = [LdoPolicyCatalogue]::LatestPath($raw) }
            if (-not $aliasName -or -not $path) { continue }
            $metadata = [LdoPolicyValue]::Get($raw, 'defaultMetadata')
            $attributes = if ([LdoPolicyValue]::IsMap($metadata)) { [LdoPolicyCatalogue]::Field($metadata, 'attributes') } else { '' }
            $modifiable = $attributes.ToLowerInvariant().Contains('modifiable')
            $item.Aliases[$aliasName.ToLowerInvariant()] = [LdoPolicyAlias]::new($aliasName, $path, $modifiable, $name)
        }
        return $item
    }

    static [string] LatestPath([object]$raw) {
        # An alias without a defaultPath reads the path of its newest API version.
        $best = $null
        $bestVersion = $null
        foreach ($entry in [LdoPolicyCatalogue]::Items([LdoPolicyValue]::Get($raw, 'paths'))) {
            $newest = ''
            foreach ($version in [LdoPolicyCatalogue]::Items([LdoPolicyValue]::Get($entry, 'apiVersions'))) {
                if ([string]::CompareOrdinal([string]$version, $newest) -gt 0) { $newest = [string]$version }
            }
            if ($null -eq $bestVersion -or [string]::CompareOrdinal($newest, $bestVersion) -gt 0) {
                $best = $entry
                $bestVersion = $newest
            }
        }
        if ($null -eq $best) { return '' }
        return [LdoPolicyCatalogue]::Field($best, 'path')
    }
}

# -------------------------------------------------------------------------------------------------
# Resources and their fields
# -------------------------------------------------------------------------------------------------
#
# A resource is its JSON as Resource Manager gives it: type and name, and id, location, kind,
# tags, properties and the rest when it has them. A rule names a field one of three ways: one
# Azure Policy reads itself (name, fullName, kind, type, location, id, identity.type,
# identity.userAssignedIdentities, extendedLocation.name and .type, and the tags), an alias, or
# an expression that gives one of those. An alias with [*] selects every member of an array;
# inside a count, the array being counted is bound to the member being evaluated. Where each
# star was bound is kept by the path up to it, in lower case and joined by dots.

class LdoPolicyResource {
    # A resource, by its JSON, with its type as a policy rule names it.
    static [string]$SubscriptionType = 'Microsoft.Resources/subscriptions'
    static [string]$GroupType = 'Microsoft.Resources/subscriptions/resourceGroups'
    [System.Collections.IDictionary]$Data
    [string]$Type
    [object]$ParsedId
    [string]$Id = ''
    [string]$Name = ''
    [string]$FullName = ''
    [string]$Subscription = ''
    [string]$ResourceGroup = ''

    static [LdoPolicyResource] FromJson([object]$data, [string]$source) {
        # The resource data describes; an error when it is not an object with a type.
        if (-not [LdoPolicyValue]::IsMap($data)) { throw [LdoPolicyError]::new("$source is not a JSON object") }
        $written = [LdoPolicyValue]::Get($data, 'type')
        if ($written -isnot [string] -or -not $written) {
            throw [LdoPolicyError]::new("$source has no type", 'give the resource as Resource Manager returns it: type, name, and id, location, tags and properties as it has them')
        }
        $resource = [LdoPolicyResource]::new()
        $resource.Data = $data
        $resource.Type = $written
        if ($written.ToLowerInvariant() -cin @('microsoft.resources/resourcegroups', 'microsoft.resources/subscriptions/resourcegroups')) {
            $resource.Type = [LdoPolicyResource]::GroupType
        }
        $identifier = [LdoPolicyValue]::Get($data, 'id')
        $resource.ParsedId = if ($identifier -is [string]) { [LdoPolicyResourceId]::TryParse($identifier) } else { $null }
        if ([LdoPolicyValue]::Truthy($identifier)) { $resource.Id = [LdoPolicyValue]::Str($identifier) }
        $named = [LdoPolicyValue]::Get($data, 'name')
        if ([LdoPolicyValue]::Truthy($named)) { $resource.Name = [LdoPolicyValue]::Str($named) }
        $resource.FullName = $resource.Name
        if ($null -ne $resource.ParsedId) {
            if ($resource.ParsedId.Names.Count -gt 0) { $resource.FullName = $resource.ParsedId.Names -join '/' }
            $resource.Subscription = $resource.ParsedId.Subscription
            $resource.ResourceGroup = if ($resource.Type -ceq [LdoPolicyResource]::GroupType) { $resource.ParsedId.LastName() } else { $resource.ParsedId.ResourceGroup }
        }
        return $resource
    }

    [bool] IsType([string]$name) {
        return $this.Type.ToLowerInvariant() -ceq $name.ToLowerInvariant()
    }
}

class LdoPolicyFound {
    # A field's value: one value (Values[0], null when missing), or with Collection the values of
    # every member a [*] selects.
    [object[]]$Values
    [bool]$Collection
    [object]$Alias
    [object[]]$Chains

    LdoPolicyFound([object[]]$values, [bool]$collection, [object]$alias, [object[]]$chains) {
        $this.Values = $values
        $this.Collection = $collection
        $this.Alias = $alias
        $this.Chains = $chains
    }

    [object] Value() {
        if ($this.Values.Count -gt 0) { return $this.Values[0] }
        return $null
    }

    [object] Shown() {
        # What a field condition compares: the members, or the one value.
        if ($this.Collection) { return [object[]]$this.Values }
        return $this.Value()
    }

    [object] AsFunctionValue() {
        # The value field() gives: an array for a [*] alias, empty text for a value the resource
        # does not have (Microsoft's table for missing properties), else the value.
        if ($null -ne $this.Alias -and $this.Alias.IsArrayMember()) { return [object[]]$this.Values }
        $value = $this.Value()
        if ($null -eq $value) { return '' }
        return $value
    }
}

class LdoPolicyWalk {
    # Every value a path reaches, with the member chosen at each star on the way.
    [string[]]$Segments
    [System.Collections.Generic.Dictionary[string, object]]$Stars
    [System.Collections.Generic.List[object]]$Values
    [System.Collections.Generic.List[object]]$Chains

    LdoPolicyWalk([string[]]$segments, [System.Collections.Generic.Dictionary[string, object]]$stars) {
        $this.Segments = $segments
        $this.Stars = $stars
        $this.Values = [System.Collections.Generic.List[object]]::new()
        $this.Chains = [System.Collections.Generic.List[object]]::new()
    }

    static [System.Collections.Generic.Dictionary[string, object]] Bound([System.Collections.Generic.Dictionary[string, object]]$chain, [string]$here, [object]$member) {
        $copy = [System.Collections.Generic.Dictionary[string, object]]::new($chain, [System.StringComparer]::Ordinal)
        $copy[$here] = $member
        return $copy
    }

    [void] Visit([object]$node, [int]$index, [string]$prefix, [System.Collections.Generic.Dictionary[string, object]]$chain) {
        if ($index -eq $this.Segments.Count) {
            $this.Values.Add($node)
            $this.Chains.Add($chain)
            return
        }
        $segment = $this.Segments[$index]
        $star = $segment.EndsWith('[*]')
        $here = if ($prefix) { "$prefix.$($segment.ToLowerInvariant())" } else { $segment.ToLowerInvariant() }
        $child = [LdoPolicyValue]::Missing
        if ([LdoPolicyValue]::IsMap($node)) {
            $key = if ($star) { $segment.Substring(0, $segment.Length - 3) } else { $segment }
            $child = [LdoPolicyValue]::Lookup($node, $key)
        }
        if (-not $star) {
            $this.Step($child, $index, $here, $chain)
            return
        }
        if ($this.Stars.ContainsKey($here)) {
            $this.Visit($this.Stars[$here], $index + 1, $here, [LdoPolicyWalk]::Bound($chain, $here, $this.Stars[$here]))
            return
        }
        if ([LdoPolicyValue]::IsList($child)) {
            foreach ($member in $child) { $this.Visit($member, $index + 1, $here, [LdoPolicyWalk]::Bound($chain, $here, $member)) }
        }
    }

    [void] Step([object]$child, [int]$index, [string]$here, [System.Collections.Generic.Dictionary[string, object]]$chain) {
        if (-not [LdoPolicyValue]::IsMissing($child) -and $null -ne $child) {
            $this.Visit($child, $index + 1, $here, $chain)
            return
        }
        # A missing property: null, or no members at all when a star comes after it.
        for ($later = $index + 1; $later -lt $this.Segments.Count; $later++) {
            if ($this.Segments[$later].EndsWith('[*]')) { return }
        }
        $this.Values.Add($null)
        $this.Chains.Add($chain)
    }
}

class LdoPolicyFields {
    # The value of each field a rule names.
    static [regex]$Segment = [regex]::new('^[^.\[\]]+(\[\*\])?\z')
    static [regex]$QuotedTag = [regex]::new("^tags\[\s*'((?:[^']|'')*)'\s*\]\z", 'IgnoreCase')
    static [regex]$BracketTag = [regex]::new('^tags\[(.+)\]\z', 'IgnoreCase')
    static [regex]$DottedTag = [regex]::new('^tags\.(.+)\z', 'IgnoreCase')

    static [System.Collections.Generic.Dictionary[string, object]] NoStars() {
        return [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    }

    static [object] Location([object]$value) {
        # A location as Azure compares it: East US 2 is eastus2.
        if ($value -is [string]) { return $value.Replace(' ', '').ToLowerInvariant() }
        return $value
    }

    static [object] Nested([object]$data, [string[]]$keys) {
        $value = $data
        foreach ($key in $keys) {
            if (-not [LdoPolicyValue]::IsMap($value)) { return $null }
            $value = [LdoPolicyValue]::Lookup($value, $key)
            if ([LdoPolicyValue]::IsMissing($value)) { return $null }
        }
        return $value
    }

    static [object] BuiltIn([LdoPolicyResource]$resource, [string]$name) {
        # The value of a field Azure Policy reads itself, Missing for a name that is not one, and
        # null for one the resource does not have.
        $data = $resource.Data
        switch -CaseSensitive ($name.ToLowerInvariant()) {
            'name' { return [LdoPolicyValue]::Get($data, 'name') }
            'fullname' { if ($resource.FullName) { return $resource.FullName } else { return $null } }
            'kind' { return [LdoPolicyValue]::Get($data, 'kind') }
            'type' { return $resource.Type }
            'id' { return [LdoPolicyValue]::Get($data, 'id') }
            'location' { return [LdoPolicyFields]::Location([LdoPolicyValue]::Get($data, 'location')) }
            'tags' { return [LdoPolicyValue]::Get($data, 'tags') }
            'identity.type' { return [LdoPolicyFields]::Nested($data, @('identity', 'type')) }
            'identity.userassignedidentities' { return [LdoPolicyFields]::Nested($data, @('identity', 'userAssignedIdentities')) }
            'extendedlocation.name' { return [LdoPolicyFields]::Nested($data, @('extendedLocation', 'name')) }
            'extendedlocation.type' { return [LdoPolicyFields]::Nested($data, @('extendedLocation', 'type')) }
        }
        $tag = [LdoPolicyFields]::TagName($name)
        if ($null -eq $tag) { return [LdoPolicyValue]::Missing }
        $tags = [LdoPolicyValue]::Get($data, 'tags')
        if (-not [LdoPolicyValue]::IsMap($tags)) { return $null }
        $found = [LdoPolicyValue]::Lookup($tags, $tag)
        if ([LdoPolicyValue]::IsMissing($found)) { return $null }
        return $found
    }

    static [object] TagName([string]$name) {
        # The tag tags['x'], tags[x] or tags.x names, or null for another field.
        $trimmed = $name.Trim()
        $found = [LdoPolicyFields]::QuotedTag.Match($trimmed)
        if ($found.Success) { return $found.Groups[1].Value.Replace("''", "'") }
        foreach ($pattern in @([LdoPolicyFields]::BracketTag, [LdoPolicyFields]::DottedTag)) {
            $found = $pattern.Match($trimmed)
            if ($found.Success) { return $found.Groups[1].Value }
        }
        return $null
    }

    static [LdoPolicyFound] Resolve([LdoPolicyResource]$resource, [string]$name, [LdoPolicyCatalogue]$catalogue, [System.Collections.Generic.Dictionary[string, object]]$stars) {
        # The value of the field name in resource, with each [*] in stars bound to the member a
        # count chose. An error for a name that is neither a field nor an alias in the catalogue.
        $value = [LdoPolicyFields]::BuiltIn($resource, $name)
        if (-not [LdoPolicyValue]::IsMissing($value)) { return [LdoPolicyFound]::new([object[]]@(, $value), $false, $null, [object[]]@()) }
        $alias = [LdoPolicyFields]::FindAlias($name, $catalogue)
        return [LdoPolicyFields]::ReadAlias($resource, $alias, $stars)
    }

    static [LdoPolicyAlias] FindAlias([string]$name, [LdoPolicyCatalogue]$catalogue) {
        # The alias name, or an error naming the command that fetches it.
        $alias = $catalogue.Alias($name)
        if ($null -ne $alias) { return $alias }
        if ($null -eq [LdoPolicyCatalogue]::NamespaceOf($name)) {
            throw [LdoPolicyError]::new("$([LdoPolicyValue]::Repr($name)) is not a field a policy rule can name", "name a field (name, type, location, tags['x'] ...) or an alias (Microsoft.Storage/storageAccounts/minimumTlsVersion)")
        }
        $type = $name.Substring(0, $name.LastIndexOf('/'))
        if ($null -ne $catalogue.TypeOf($type)) {
            throw [LdoPolicyError]::new("$name is not an alias of $type", 'Azure refuses a definition with an alias it does not have: check the spelling against the aliases file')
        }
        throw [LdoPolicyError]::new("the alias $name is not in the aliases given", [LdoPolicyCatalogue]::MissingHint($name, $catalogue.Source))
    }

    static [string[]] Segments([LdoPolicyAlias]$alias) {
        # The parts of an alias's path, each a name and [*] when it selects members.
        $segments = $alias.Path.Split('.')
        foreach ($segment in $segments) {
            if (-not [LdoPolicyFields]::Segment.IsMatch($segment)) {
                throw [LdoPolicyError]::new("the alias $($alias.Name) reads $($alias.Path), which cannot be followed offline", 'paths of names, each with [*] or not, are followed')
            }
        }
        return $segments
    }

    static [bool] Unbound([string[]]$segments, [System.Collections.Generic.Dictionary[string, object]]$stars) {
        $prefix = ''
        foreach ($segment in $segments) {
            $prefix = if ($prefix) { "$prefix.$($segment.ToLowerInvariant())" } else { $segment.ToLowerInvariant() }
            if ($segment.EndsWith('[*]') -and -not $stars.ContainsKey($prefix)) { return $true }
        }
        return $false
    }

    static [LdoPolicyFound] ReadAlias([LdoPolicyResource]$resource, [LdoPolicyAlias]$alias, [System.Collections.Generic.Dictionary[string, object]]$stars) {
        # The value, or values, alias reads in resource. An alias of another type reads nothing:
        # Azure reads an alias of the resource's own type only.
        $segments = [LdoPolicyFields]::Segments($alias)
        $unbound = [LdoPolicyFields]::Unbound($segments, $stars)
        if ($alias.ResourceType -and -not $resource.IsType($alias.ResourceType)) {
            [object[]]$values = @(, $null)
            if ($unbound) { $values = @() }
            return [LdoPolicyFound]::new($values, $unbound, $alias, [object[]]@())
        }
        $walk = [LdoPolicyWalk]::new($segments, $stars)
        $walk.Visit($resource.Data, 0, '', [LdoPolicyFields]::NoStars())
        return [LdoPolicyFound]::new($walk.Values.ToArray(), $unbound, $alias, $walk.Chains.ToArray())
    }

    static [string[]] StarPrefix([LdoPolicyAlias]$alias) {
        # The path, in lower case, of the array a count on alias counts.
        $segments = [LdoPolicyFields]::Segments($alias)
        if (-not $alias.Name.EndsWith('[*]') -or -not $segments[-1].EndsWith('[*]')) {
            throw [LdoPolicyError]::new("count.field must be an alias of an array's members, ending [*], not $($alias.Name)")
        }
        return [string[]]($segments | ForEach-Object { $_.ToLowerInvariant() })
    }

    static [bool] Under([string[]]$prefix, [string[]]$segments) {
        # Whether the path segments starts with prefix.
        if ($segments.Count -lt $prefix.Count) { return $false }
        for ($index = 0; $index -lt $prefix.Count; $index++) {
            if ($segments[$index].ToLowerInvariant() -cne $prefix[$index]) { return $false }
        }
        return $true
    }
}

# -------------------------------------------------------------------------------------------------
# Conditions
# -------------------------------------------------------------------------------------------------
#
# A condition is allOf, anyOf or not of others, or a comparison of a field, a value or a count.
# equals, like, contains, in, containsKey and their opposites compare text in any case, a boolean
# or number compared with text as its text; match compares case and all (# a digit, ? a letter,
# . any character); less and the rest compare two numbers or two strings in any case, and fail
# the evaluation for anything else, but a missing value is not less or greater than anything;
# exists takes true or false. A field condition on a [*] alias is true when it is true of every
# member, so of an empty or missing array too. allOf and anyOf stop at the first condition that
# decides them.

class LdoPolicyStep {
    # One condition evaluated, for -Explain: where in the rule, what it says, the value it
    # compared, and the result. Members numbers the count members it was evaluated for.
    [object[]]$Path
    [string]$Condition
    [object]$Value
    [bool]$Result
    [string]$Where
    [int[]]$Members

    LdoPolicyStep([object[]]$path, [string]$condition, [object]$value, [bool]$result, [string]$where, [int[]]$members) {
        $this.Path = $path
        $this.Condition = $condition
        $this.Value = $value
        $this.Result = $result
        $this.Where = $where
        $this.Members = $members
    }

    static [string] Shown([object[]]$path, [int[]]$members) {
        # The path as text, if.allOf[0].not, with the count members it was evaluated for.
        $builder = [System.Text.StringBuilder]::new()
        foreach ($part in $path) {
            if ($part -is [int]) { [void]$builder.Append("[$part]") }
            elseif ($builder.Length -gt 0) { [void]$builder.Append(".$part") }
            else { [void]$builder.Append([string]$part) }
        }
        if ($members.Count -gt 0) {
            [void]$builder.Append(' (member ' + (($members | ForEach-Object { $_ + 1 }) -join ', ') + ')')
        }
        return $builder.ToString()
    }

    [string] ShownPath() {
        return [LdoPolicyStep]::Shown($this.Path, $this.Members)
    }

    [pscustomobject] ToObject() {
        return [pscustomobject][ordered]@{
            Path = $this.ShownPath()
            Condition = $this.Condition
            Value = $this.Value
            Result = $this.Result
            Where = $this.Where
        }
    }
}

class LdoPolicyFrame {
    # One member of a count being evaluated: the member, the count's name (a value count) or
    # alias (a field count), the path of the array it counts, and every star bound meanwhile.
    [object]$Member
    [string]$Name
    [string]$Alias
    [string[]]$Prefix
    [System.Collections.Generic.Dictionary[string, object]]$Stars

    LdoPolicyFrame([object]$member, [string]$name, [string]$alias, [string[]]$prefix, [System.Collections.Generic.Dictionary[string, object]]$stars) {
        $this.Member = $member
        $this.Name = $name
        $this.Alias = $alias
        $this.Prefix = $prefix
        $this.Stars = $stars
    }
}

class LdoPolicyContext {
    # What a rule is evaluated with: the resource its field conditions read, the aliases, the
    # parameters' values, the time, and what is known of the request and the assignment.
    # FunctionResource is what field() reads when that is another resource: in an
    # existenceCondition, field conditions read the related resource and field() the resource
    # the rule's if matched.
    [LdoPolicyResource]$Resource
    [LdoPolicyCatalogue]$Catalogue
    [System.Collections.IDictionary]$Parameters
    [DateTimeOffset]$Now
    [System.Collections.IDictionary]$Request
    [System.Collections.IDictionary]$Policy
    [object]$FunctionResource = $null

    LdoPolicyContext([LdoPolicyResource]$resource, [LdoPolicyCatalogue]$catalogue, [System.Collections.IDictionary]$parameters, [DateTimeOffset]$now, [System.Collections.IDictionary]$request, [System.Collections.IDictionary]$policy) {
        $this.Resource = $resource
        $this.Catalogue = $catalogue
        $this.Parameters = $parameters
        $this.Now = $now
        $this.Request = $request
        $this.Policy = $policy
    }
}

class LdoPolicyOperators {
    # The operators, by their names as Microsoft writes them.
    static [string[]]$Positives = @('equals', 'like', 'match', 'matchInsensitively', 'contains', 'in', 'containsKey')
    static [string[]]$Names = @(
        'equals', 'like', 'match', 'matchInsensitively', 'contains', 'in', 'containsKey',
        'notEquals', 'notLike', 'notMatch', 'notMatchInsensitively', 'notContains', 'notIn', 'notContainsKey',
        'less', 'lessOrEquals', 'greater', 'greaterOrEquals', 'exists'
    )

    static [object] Canonical([string]$written) {
        # The operator written, in any case, by Microsoft's name; null when it is none.
        $folded = $written.ToLowerInvariant()
        foreach ($name in [LdoPolicyOperators]::Names) {
            if ($name.ToLowerInvariant() -ceq $folded) { return $name }
        }
        return $null
    }

    static [string] MatchPattern([string]$pattern) {
        # A match pattern as a regular expression: # a digit, ? a letter, . any character,
        # anything else itself.
        $builder = [System.Text.StringBuilder]::new()
        foreach ($character in $pattern.ToCharArray()) {
            switch -CaseSensitive ([string]$character) {
                '#' { [void]$builder.Append('[0-9]') }
                '?' { [void]$builder.Append('[A-Za-z]') }
                '.' { [void]$builder.Append('.') }
                default { [void]$builder.Append([regex]::Escape([string]$character)) }
            }
        }
        return $builder.ToString()
    }

    static [bool] Check([string]$name, [object]$value, [object]$target) {
        if ($name.StartsWith('not') -and $name.Length -gt 3 -and [char]::IsUpper($name[3])) {
            $positive = ([string][char]::ToLowerInvariant($name[3])) + $name.Substring(4)
            return -not [LdoPolicyOperators]::Check($positive, $value, $target)
        }
        switch -CaseSensitive ($name) {
            'equals' { return [LdoPolicyValue]::Same($value, $target) }
            'like' { return [LdoPolicyOperators]::Like($value, $target) }
            'match' { return [LdoPolicyOperators]::Match($value, $target, $false) }
            'matchInsensitively' { return [LdoPolicyOperators]::Match($value, $target, $true) }
            'contains' { return [LdoPolicyOperators]::Contains($value, $target) }
            'in' { return [LdoPolicyOperators]::In($value, $target) }
            'containsKey' { return [LdoPolicyValue]::IsMap($value) -and [LdoPolicyValue]::Has($value, [LdoPolicyValue]::Text($target)) }
            'less' { return [LdoPolicyOperators]::Order($name, $value, $target) -lt 0 }
            'lessOrEquals' { return [LdoPolicyOperators]::Order($name, $value, $target) -le 0 }
            'greater' { return [LdoPolicyOperators]::Order($name, $value, $target) -gt 0 }
            'greaterOrEquals' { return [LdoPolicyOperators]::Order($name, $value, $target) -ge 0 }
            'exists' { return [LdoPolicyOperators]::Exists($value, $target) }
        }
        throw [LdoPolicyError]::new("$name is not an operator")
    }

    static [bool] Like([object]$value, [object]$pattern) {
        $text = [LdoPolicyValue]::Text($pattern)
        $stars = $text.Length - $text.Replace('*', '').Length
        if ($stars -gt 1) {
            throw [LdoPolicyError]::new("like and notLike take one * wildcard, and $([LdoPolicyValue]::Repr($text)) has $stars", 'Azure refuses the definition; use match, or anyOf with two conditions')
        }
        if ($null -eq $value -or [LdoPolicyValue]::IsList($value) -or [LdoPolicyValue]::IsMap($value)) { return $false }
        $regex = ($text.Split('*') | ForEach-Object { [regex]::Escape($_) }) -join '.*'
        return [regex]::IsMatch([LdoPolicyValue]::Text($value), "^(?:$regex)\z", 'IgnoreCase, Singleline, CultureInvariant')
    }

    static [bool] Match([object]$value, [object]$pattern, [bool]$anyCase) {
        if (-not ($value -is [string] -or [LdoPolicyValue]::IsNumber($value))) { return $false }
        $options = [System.Text.RegularExpressions.RegexOptions]'Singleline, CultureInvariant'
        if ($anyCase) { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
        $regex = [LdoPolicyOperators]::MatchPattern([LdoPolicyValue]::Text($pattern))
        return [regex]::IsMatch([LdoPolicyValue]::Text($value), "^(?:$regex)\z", $options)
    }

    static [bool] Contains([object]$value, [object]$target) {
        if ($value -is [string]) { return $value.ToLowerInvariant().Contains([LdoPolicyValue]::Text($target).ToLowerInvariant()) }
        if ([LdoPolicyValue]::IsList($value)) {
            foreach ($member in $value) { if ([LdoPolicyValue]::Same($member, $target)) { return $true } }
        }
        return $false
    }

    static [bool] In([object]$value, [object]$target) {
        if (-not [LdoPolicyValue]::IsList($target)) { throw [LdoPolicyError]::new("in and notIn take an array, not $([LdoPolicyValue]::Kind($target))") }
        foreach ($member in $target) { if ([LdoPolicyValue]::Same($value, $member)) { return $true } }
        return $false
    }

    static [int] Order([string]$name, [object]$value, [object]$target) {
        # How a value compares with the target: two numbers, or two strings in any case. A missing
        # value is not less or greater than anything, so it gives what makes the operator false.
        if ($null -eq $value) { return [LdoPolicyOperators]::Neither($name) }
        if ([LdoPolicyValue]::IsNumber($value) -and [LdoPolicyValue]::IsNumber($target)) {
            if ($value -lt $target) { return -1 }
            if ($value -gt $target) { return 1 }
            return 0
        }
        if ($value -is [string] -and $target -is [string]) {
            return [Math]::Sign([string]::CompareOrdinal($value.ToLowerInvariant(), $target.ToLowerInvariant()))
        }
        throw [LdoPolicyTemplateFailure]::new("$name compares two numbers or two strings, not $([LdoPolicyValue]::Kind($value)) with $([LdoPolicyValue]::Kind($target))")
    }

    static [int] Neither([string]$name) {
        # A comparison result that makes the operator name false.
        switch -CaseSensitive ($name) {
            'less' { return 1 }
            'lessOrEquals' { return 1 }
        }
        return -1
    }

    static [bool] Exists([object]$value, [object]$target) {
        $wanted = $target
        if ($target -is [string] -and $target.ToLowerInvariant() -cin @('true', 'false')) { $wanted = $target.ToLowerInvariant() -ceq 'true' }
        if ($wanted -isnot [bool]) { throw [LdoPolicyError]::new("exists takes true or false, not $([LdoPolicyValue]::Repr($target))") }
        return ($null -ne $value) -eq $wanted
    }
}

class LdoPolicyConditions {
    # Evaluates conditions in one context, recording each in Trace when given. With Counted
    # (field names in lower case), only field conditions on those fields count, as Azure decides
    # whether a rule applies to a resource: every other condition is taken as true, or as false
    # under a not, so it never decides.
    static [int]$ValueCountLimit = 100
    static [regex]$CountName = [regex]::new('^[A-Za-z0-9]+\z')
    [LdoPolicyContext]$Context
    [object[]]$Frames
    [int[]]$Members
    [object]$Trace
    [object]$Counted
    [object]$Definition
    [System.Collections.Generic.Dictionary[string, object]]$Stars
    [LdoPolicyScope]$Scope

    LdoPolicyConditions([LdoPolicyContext]$context, [object[]]$frames, [int[]]$members, [object]$trace, [object]$counted, [object]$definition) {
        $this.Context = $context
        $this.Frames = $frames
        $this.Members = $members
        $this.Trace = $trace
        $this.Counted = $counted
        $this.Definition = $definition
        $this.Stars = [LdoPolicyFields]::NoStars()
        if ($frames.Count -gt 0) { $this.Stars = $frames[-1].Stars }
        $this.Scope = [LdoPolicyRuleScope]::new($this)
    }

    [string] Locate([object[]]$path) {
        # Where path is in the definition's file, or the path itself.
        $shown = [LdoPolicyStep]::Shown($path, [int[]]@())
        $place = if ($null -ne $this.Definition) { $this.Definition.Locate($path) } else { '' }
        if ($place) { return "$place ($shown)" }
        return $shown
    }

    [LdoPolicyConditions] Child([LdoPolicyFrame]$frame, [int]$number) {
        # These conditions with one more count member being evaluated.
        return [LdoPolicyConditions]::new($this.Context, [object[]]($this.Frames + @($frame)), [int[]]($this.Members + @($number)), $this.Trace, $this.Counted, $this.Definition)
    }

    [bool] Test([object]$node, [object[]]$path, [bool]$negated) {
        # Whether the condition node (at path in the rule) is true.
        if (-not [LdoPolicyValue]::IsMap($node)) {
            throw [LdoPolicyError]::new("$($this.Locate($path)): a condition is an object, not $([LdoPolicyValue]::Kind($node))")
        }
        foreach ($name in @('allOf', 'anyOf')) {
            $key = [LdoPolicyValue]::Key($node, $name)
            if ($null -eq $key) { continue }
            $items = $node[$key]
            if (-not [LdoPolicyValue]::IsList($items)) {
                throw [LdoPolicyError]::new("$($this.Locate([object[]]($path + @($key)))): $name takes an array of conditions")
            }
            for ($number = 0; $number -lt $items.Count; $number++) {
                $result = $this.Test($items[$number], [object[]]($path + @($key, $number)), $negated)
                if ($name -ceq 'allOf' -and -not $result) { return $false }
                if ($name -ceq 'anyOf' -and $result) { return $true }
            }
            return $name -ceq 'allOf'
        }
        $notKey = [LdoPolicyValue]::Key($node, 'not')
        if ($null -ne $notKey) {
            return -not $this.Test($node[$notKey], [object[]]($path + @($notKey)), -not $negated)
        }
        $operator = $this.Operator($node, $path)
        if ($null -ne [LdoPolicyValue]::Key($node, 'field')) { return $this.FieldCondition($node, $operator, $path, $negated) }
        if ($null -ne [LdoPolicyValue]::Key($node, 'value')) { return $this.ValueCondition($node, $operator, $path, $negated) }
        if ($null -ne [LdoPolicyValue]::Key($node, 'count')) { return $this.CountCondition($node, $operator, $path, $negated) }
        throw [LdoPolicyError]::new("$($this.Locate($path)): a condition needs field, value or count")
    }

    [string] Operator([object]$node, [object[]]$path) {
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($key in $node.Keys) {
            $name = [string]$key
            if ($null -ne [LdoPolicyOperators]::Canonical($name)) { $found.Add($name); continue }
            if ($name.ToLowerInvariant() -cin @('field', 'value', 'count')) { continue }
            throw [LdoPolicyError]::new("$($this.Locate($path)): $([LdoPolicyValue]::Repr($name)) is not an operator", 'the operators: ' + ([LdoPolicyOperators]::Names -join ', '))
        }
        if ($found.Count -ne 1) {
            throw [LdoPolicyError]::new("$($this.Locate($path)): a condition takes one operator, not $($found.Count)")
        }
        return $found[0]
    }

    [object] Target([object]$node, [string]$operator) {
        return [LdoPolicyExpression]::EvaluateText($node[$operator], $this.Scope)
    }

    [bool] Compare([string]$operator, [object]$value, [object]$target, [bool]$collection) {
        $name = [LdoPolicyOperators]::Canonical($operator)
        if ($collection) {
            foreach ($member in $value) {
                if (-not [LdoPolicyOperators]::Check($name, $member, $target)) { return $false }
            }
            return $true
        }
        return [LdoPolicyOperators]::Check($name, $value, $target)
    }

    [bool] FieldCondition([object]$node, [string]$operator, [object[]]$path, [bool]$negated) {
        $written = $node[[LdoPolicyValue]::Key($node, 'field')]
        $name = [LdoPolicyExpression]::EvaluateText($written, $this.Scope)
        if ($name -isnot [string]) {
            throw [LdoPolicyError]::new("$($this.Locate($path)): field names a field, not $([LdoPolicyValue]::Kind($name))")
        }
        if ($null -ne $this.Counted -and -not $this.Counted.Contains($name.ToLowerInvariant())) { return -not $negated }
        $found = [LdoPolicyFields]::Resolve($this.Context.Resource, $name, $this.Context.Catalogue, $this.Stars)
        $target = $this.Target($node, $operator)
        $shown = $found.Shown()
        $result = $this.Compare($operator, $shown, $target, $found.Collection)
        $this.Record($path, "field $name $operator $([LdoPolicyConditions]::ShownValue($target))", $shown, $result)
        return $result
    }

    [bool] ValueCondition([object]$node, [string]$operator, [object[]]$path, [bool]$negated) {
        if ($null -ne $this.Counted) { return -not $negated }
        $written = $node[[LdoPolicyValue]::Key($node, 'value')]
        $value = [LdoPolicyExpression]::EvaluateText($written, $this.Scope)
        $target = $this.Target($node, $operator)
        $result = $this.Compare($operator, $value, $target, $false)
        $this.Record($path, "value $([LdoPolicyConditions]::ShownValue($written)) $operator $([LdoPolicyConditions]::ShownValue($target))", $value, $result)
        return $result
    }

    [bool] CountCondition([object]$node, [string]$operator, [object[]]$path, [bool]$negated) {
        if ($null -ne $this.Counted) { return -not $negated }
        $countKey = [LdoPolicyValue]::Key($node, 'count')
        $spec = $node[$countKey]
        $countPath = [object[]]($path + @($countKey))
        if (-not [LdoPolicyValue]::IsMap($spec)) { throw [LdoPolicyError]::new("$($this.Locate($countPath)): count is an object") }
        $fieldKey = [LdoPolicyValue]::Key($spec, 'field')
        $valueKey = [LdoPolicyValue]::Key($spec, 'value')
        if (($null -eq $fieldKey) -eq ($null -eq $valueKey)) { throw [LdoPolicyError]::new("$($this.Locate($countPath)): count takes a field or a value") }
        $what = ''
        [object[]]$frameList = @()
        if ($null -ne $fieldKey) { $frameList = $this.FieldMembers($spec[$fieldKey], $countPath, [ref]$what) }
        else { $frameList = $this.ValueMembers($spec, $spec[$valueKey], $countPath, [ref]$what) }
        $whereKey = [LdoPolicyValue]::Key($spec, 'where')
        $total = [long]0
        for ($number = 0; $number -lt $frameList.Count; $number++) {
            $matched = $null -eq $whereKey -or $this.Child($frameList[$number], $number).Test($spec[$whereKey], [object[]]($countPath + @($whereKey)), $false)
            if ($matched) { $total++ }
        }
        $target = $this.Target($node, $operator)
        $result = $this.Compare($operator, $total, $target, $false)
        $this.Record($path, "count of $what $operator $([LdoPolicyConditions]::ShownValue($target))", $total, $result)
        return $result
    }

    [object[]] FieldMembers([object]$written, [object[]]$path, [ref]$what) {
        $name = [LdoPolicyExpression]::EvaluateText($written, $this.Scope)
        if ($name -isnot [string]) {
            throw [LdoPolicyError]::new("$($this.Locate($path)): count.field names an alias, not $([LdoPolicyValue]::Kind($name))")
        }
        $alias = [LdoPolicyFields]::FindAlias($name, $this.Context.Catalogue)
        $prefix = [LdoPolicyFields]::StarPrefix($alias)
        $found = [LdoPolicyFields]::ReadAlias($this.Context.Resource, $alias, $this.Stars)
        $frameList = [System.Collections.Generic.List[object]]::new()
        for ($index = 0; $index -lt $found.Values.Count; $index++) {
            $starMap = [System.Collections.Generic.Dictionary[string, object]]::new($this.Stars, [System.StringComparer]::Ordinal)
            foreach ($entry in $found.Chains[$index].GetEnumerator()) { $starMap[$entry.Key] = $entry.Value }
            $frameList.Add([LdoPolicyFrame]::new($found.Values[$index], '', $alias.Name.ToLowerInvariant(), $prefix, $starMap))
        }
        $what.Value = $alias.Name
        return $frameList.ToArray()
    }

    [object[]] ValueMembers([object]$spec, [object]$written, [object[]]$path, [ref]$what) {
        $nameKey = [LdoPolicyValue]::Key($spec, 'name')
        $name = 'default'
        if ($null -ne $nameKey) { $name = $spec[$nameKey] }
        if ($name -isnot [string] -or -not [LdoPolicyConditions]::CountName.IsMatch($name)) {
            throw [LdoPolicyError]::new("$($this.Locate($path)): a count's name is letters and digits, not $([LdoPolicyValue]::Repr($name))")
        }
        $memberList = [LdoPolicyExpression]::EvaluateText($written, $this.Scope)
        if (-not [LdoPolicyValue]::IsList($memberList)) {
            throw [LdoPolicyTemplateFailure]::new("count.value gives $([LdoPolicyValue]::Kind($memberList)), not an array")
        }
        if ($memberList.Count -gt [LdoPolicyConditions]::ValueCountLimit) {
            throw [LdoPolicyTemplateFailure]::new("count.value gives $($memberList.Count) members, past Azure's limit of $([LdoPolicyConditions]::ValueCountLimit), so the evaluation fails")
        }
        $frameList = [System.Collections.Generic.List[object]]::new()
        foreach ($member in $memberList) { $frameList.Add([LdoPolicyFrame]::new($member, $name.ToLowerInvariant(), '', [string[]]@(), $this.Stars)) }
        $what.Value = "value $([LdoPolicyConditions]::ShownValue($written))"
        return $frameList.ToArray()
    }

    [void] Record([object[]]$path, [string]$condition, [object]$value, [bool]$result) {
        if ($null -eq $this.Trace) { return }
        $place = if ($null -ne $this.Definition) { $this.Definition.Locate($path) } else { '' }
        $this.Trace.Add([LdoPolicyStep]::new($path, $condition, $value, $result, $place, $this.Members))
    }

    static [string] ShownValue([object]$value) {
        if ($value -is [string]) { return $value }
        return [LdoPolicyValue]::Json($value)
    }
}

class LdoPolicyRuleScope : LdoPolicyScope {
    # What an expression in a rule reads: the parameters, the fields, the count members, the
    # time, the request and the assignment.
    hidden [LdoPolicyConditions]$Conditions
    hidden [LdoPolicyContext]$Context

    LdoPolicyRuleScope([LdoPolicyConditions]$conditions) {
        $this.Conditions = $conditions
        $this.Context = $conditions.Context
    }

    [object] Parameter([string]$name) {
        $found = [LdoPolicyValue]::Lookup($this.Context.Parameters, $name)
        if ([LdoPolicyValue]::IsMissing($found)) {
            throw [LdoPolicyError]::new("the rule reads parameters($([LdoPolicyValue]::Repr($name))), which the definition does not declare")
        }
        return $found
    }

    [object] Field([string]$name) {
        $own = $null -eq $this.Context.FunctionResource
        $resource = if ($own) { $this.Context.Resource } else { $this.Context.FunctionResource }
        $stars = [LdoPolicyFields]::NoStars()
        if ($own) { $stars = $this.Conditions.Stars }
        return [LdoPolicyFields]::Resolve($resource, $name, $this.Context.Catalogue, $stars).AsFunctionValue()
    }

    [object] Current([object]$name) {
        $frames = $this.Conditions.Frames
        if ($frames.Count -eq 0) { throw [LdoPolicyError]::new('current() is for the where of a count, and is outside one') }
        if ($null -eq $name) {
            if ($frames.Count -gt 1) { throw [LdoPolicyError]::new('current() without a name is for a count that is not nested: name the count') }
            return $frames[-1].Member
        }
        $lowered = ([string]$name).ToLowerInvariant()
        for ($index = $frames.Count - 1; $index -ge 0; $index--) {
            if ($lowered -ceq $frames[$index].Name -or $lowered -ceq $frames[$index].Alias) { return $frames[$index].Member }
        }
        $alias = [LdoPolicyFields]::FindAlias([string]$name, $this.Context.Catalogue)
        $segments = [LdoPolicyFields]::Segments($alias)
        for ($index = $frames.Count - 1; $index -ge 0; $index--) {
            $frame = $frames[$index]
            if ($frame.Prefix.Count -gt 0 -and [LdoPolicyFields]::Under($frame.Prefix, $segments)) {
                return [LdoPolicyFields]::ReadAlias($this.Context.Resource, $alias, $frame.Stars).Shown()
            }
        }
        throw [LdoPolicyError]::new("current($([LdoPolicyValue]::Repr($name))) names no count it is inside")
    }

    [DateTimeOffset] Now() {
        return $this.Context.Now
    }

    [object] RequestContext() {
        return [LdoPolicyValue]::Copy($this.Context.Request)
    }

    [object] Policy() {
        return [LdoPolicyValue]::Copy($this.Context.Policy)
    }

    [LdoPolicyResource] Owner() {
        if ($null -ne $this.Context.FunctionResource) { return $this.Context.FunctionResource }
        return $this.Context.Resource
    }

    [object] ResourceGroup() {
        $resource = $this.Owner()
        if (-not $resource.ResourceGroup) {
            throw [LdoPolicyError]::new('the rule calls resourceGroup(), and the resource has no id in a resource group', 'give the resource its id')
        }
        $group = [LdoPolicyValue]::NewMap()
        $group['id'] = "/subscriptions/$($resource.Subscription)/resourceGroups/$($resource.ResourceGroup)"
        $group['name'] = $resource.ResourceGroup
        $group['type'] = 'Microsoft.Resources/resourceGroups'
        return $group
    }

    [object] Subscription() {
        $resource = $this.Owner()
        if (-not $resource.Subscription) {
            throw [LdoPolicyError]::new('the rule calls subscription(), and the resource has no id in a subscription', 'give the resource its id')
        }
        $subscription = [LdoPolicyValue]::NewMap()
        $subscription['id'] = "/subscriptions/$($resource.Subscription)"
        $subscription['subscriptionId'] = $resource.Subscription
        return $subscription
    }
}

# -------------------------------------------------------------------------------------------------
# Definitions and parameters
# -------------------------------------------------------------------------------------------------
#
# A definition is read in any of the shapes it is found in: the whole definition, as the portal
# exports it, az policy definition show gives it or a library keeps it ({"name": ...,
# "properties": {"policyRule": ...}}); its properties alone ({"mode": ..., "policyRule": ...});
# or the rule alone ({"if": ..., "then": ...}). A definition without a mode is Indexed, as Azure
# reads it. Only the Resource Manager modes, All and Indexed, are evaluated: a resource provider
# mode (Microsoft.Kubernetes.Data) is evaluated by its provider, and is refused by name.

class LdoPolicyDefinition {
    # A policy definition: its name, mode, parameters and rule, and where it came from. Locate
    # names the place of a part of the rule (keys and item numbers under policyRule) as
    # file:line:column, for what is said of it.
    [string]$Name
    [System.Collections.IDictionary]$Rule
    [string]$Mode = 'Indexed'
    [bool]$ModeGiven = $true
    [string]$DisplayName = ''
    [string]$Id = ''
    [System.Collections.Specialized.OrderedDictionary]$Parameters
    [string]$Source = ''
    [object]$Places = $null
    [object[]]$Prefix = @()

    [string] Locate([object[]]$path) {
        # file:line:column of the part of the rule at path, or the file alone.
        if ($null -eq $this.Places) { return $this.Source }
        try {
            $at = $this.Places.At([object[]]($this.Prefix + $path), $false)
        }
        catch {
            return $this.Source
        }
        if ($null -eq $at -or $at.Count -lt 2) { return $this.Source }
        return "$($this.Source):$($at[0]):$($at[1])"
    }

    static [LdoPolicyDefinition] FromDocument([object]$document, [string]$source, [string]$name, [object]$places) {
        # The definition document holds, in any of its shapes. places gives the line and column
        # of a path in the document, for messages.
        $shown = if ($source) { $source } else { 'the definition' }
        if (-not [LdoPolicyValue]::IsMap($document)) { throw [LdoPolicyError]::new("$shown is not a JSON object") }
        $nested = [LdoPolicyValue]::Get($document, 'properties')
        $ruleOnly = $false
        if ([LdoPolicyValue]::IsMap($nested) -and $nested.Contains('policyRule')) {
            $properties = $nested
            $rulePrefix = [object[]]@('properties', 'policyRule')
        }
        elseif ($document.Contains('policyRule')) {
            $properties = $document
            $rulePrefix = [object[]]@('policyRule')
        }
        elseif ($document.Contains('if') -and $document.Contains('then')) {
            $properties = $document
            $rulePrefix = [object[]]@()
            $ruleOnly = $true
        }
        else {
            $file = if ($source) { $source } else { 'the file' }
            throw [LdoPolicyError]::new("$file holds no policy rule", 'give a definition (its properties.policyRule), its properties (policyRule), or a rule (if and then)')
        }
        $policyRule = if ($ruleOnly) { $properties } else { [LdoPolicyValue]::Get($properties, 'policyRule') }
        if (-not [LdoPolicyValue]::IsMap($policyRule) -or -not $policyRule.Contains('if') -or -not $policyRule.Contains('then')) {
            throw [LdoPolicyError]::new("${shown}: the policy rule needs an if and a then", 'a rule is {"if": {...condition...}, "then": {"effect": ...}}')
        }
        $rawMode = $null
        if (-not $ruleOnly) { $rawMode = [LdoPolicyValue]::Get($properties, 'mode') }
        $definition = [LdoPolicyDefinition]::new()
        $named = [LdoPolicyValue]::Get($document, 'name')
        $definition.Name = if ([LdoPolicyValue]::Truthy($named)) { [LdoPolicyValue]::Str($named) } else { $name }
        $definition.Rule = $policyRule
        $definition.Mode = [LdoPolicyDefinition]::ReadMode($rawMode, $shown)
        $definition.ModeGiven = $null -ne $rawMode
        $titled = [LdoPolicyValue]::Get($properties, 'displayName')
        if ([LdoPolicyValue]::Truthy($titled)) { $definition.DisplayName = [LdoPolicyValue]::Str($titled) }
        $identifier = [LdoPolicyValue]::Get($document, 'id')
        if ([LdoPolicyValue]::Truthy($identifier)) { $definition.Id = [LdoPolicyValue]::Str($identifier) }
        $definition.Parameters = [LdoPolicyDefinition]::ParameterSpecs([LdoPolicyValue]::Get($properties, 'parameters'), $shown)
        $definition.Source = $source
        $definition.Places = $places
        $definition.Prefix = $rulePrefix
        return $definition
    }

    static [string] ReadMode([object]$raw, [string]$shown) {
        if ($null -eq $raw) { return 'Indexed' }
        switch -CaseSensitive ([LdoPolicyValue]::Str($raw).ToLowerInvariant()) {
            'all' { return 'All' }
            'indexed' { return 'Indexed' }
        }
        throw [LdoPolicyError]::new("${shown}: mode $([LdoPolicyValue]::Repr($raw)) is evaluated by its resource provider, not by Resource Manager", 'rules in the All and Indexed modes are the ones evaluated offline')
    }

    static [System.Collections.Specialized.OrderedDictionary] ParameterSpecs([object]$raw, [string]$shown) {
        $specs = [LdoPolicyValue]::NewMap()
        if ($null -eq $raw) { return $specs }
        if (-not [LdoPolicyValue]::IsMap($raw)) { throw [LdoPolicyError]::new("${shown}: parameters is not an object") }
        foreach ($name in $raw.Keys) {
            if (-not [LdoPolicyValue]::IsMap($raw[$name])) { throw [LdoPolicyError]::new("${shown}: parameter $name is not an object") }
            $specs[[string]$name] = $raw[$name]
        }
        return $specs
    }

    static [System.Collections.Specialized.OrderedDictionary] Given([object]$document, [string]$source) {
        # Parameter values from a file: {name: value}, Azure's {name: {"value": value}}, or either
        # under a parameters key, as a parameter file or an assignment has them.
        $values = $document
        if ([LdoPolicyValue]::IsMap($document) -and [LdoPolicyValue]::IsMap([LdoPolicyValue]::Get($document, 'parameters'))) {
            $values = $document['parameters']
        }
        if (-not [LdoPolicyValue]::IsMap($values)) { throw [LdoPolicyError]::new("${source}: parameter values are an object of names and values") }
        $given = [LdoPolicyValue]::NewMap()
        foreach ($name in $values.Keys) {
            $value = $values[$name]
            $wrapped = [LdoPolicyValue]::IsMap($value) -and $value.Count -eq 1 -and $value.Contains('value')
            if ($wrapped) { $given[[string]$name] = $value['value'] }
            else { $given[[string]$name] = $value }
        }
        return $given
    }

    [System.Collections.Specialized.OrderedDictionary] Resolve([System.Collections.IDictionary]$given) {
        # Every parameter's value: given, else its default. An error for a value given for no
        # parameter, a parameter with neither, or a value its type or allowed values refuse
        # (compared exactly, as Azure does when it assigns the definition).
        $specs = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        foreach ($name in $this.Parameters.Keys) { $specs[([string]$name).ToLowerInvariant()] = [string]$name }
        $unknown = [System.Collections.Generic.List[string]]::new()
        $chosen = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        foreach ($name in $given.Keys) {
            $folded = ([string]$name).ToLowerInvariant()
            if (-not $specs.ContainsKey($folded)) { $unknown.Add([string]$name) }
            $chosen[$folded] = $given[$name]
        }
        if ($unknown.Count -gt 0) {
            $known = if ($this.Parameters.Count -gt 0) { @($this.Parameters.Keys) -join ', ' } else { 'none' }
            throw [LdoPolicyError]::new("$($this.Name) has no parameter $([LdoPolicyCatalogue]::Sorted($unknown) -join ', ')", "its parameters: $known")
        }
        $values = [LdoPolicyValue]::NewMap()
        $missing = [System.Collections.Generic.List[string]]::new()
        foreach ($name in $this.Parameters.Keys) {
            $spec = $this.Parameters[$name]
            $folded = ([string]$name).ToLowerInvariant()
            if ($chosen.ContainsKey($folded)) { $values[[string]$name] = $chosen[$folded] }
            elseif ($spec.Contains('defaultValue')) { $values[[string]$name] = $spec['defaultValue'] }
            else {
                $missing.Add([string]$name)
                continue
            }
            $this.CheckValue([string]$name, $spec, $values[[string]$name])
        }
        if ($missing.Count -gt 0) {
            throw [LdoPolicyError]::new("$($this.Name) needs a value for $($missing -join ', '), which has no default", 'give each with -Parameter, or in a file with -ParameterPath')
        }
        return $values
    }

    [void] CheckValue([string]$name, [object]$spec, [object]$value) {
        $type = [LdoPolicyValue]::Get($spec, 'type')
        $wanted = if ($null -eq $type) { '' } else { [LdoPolicyValue]::Str($type).ToLowerInvariant() }
        $fits = switch -CaseSensitive ($wanted) {
            'string' { $value -is [string] }
            'datetime' { $value -is [string] }
            'array' { [LdoPolicyValue]::IsList($value) }
            'object' { [LdoPolicyValue]::IsMap($value) }
            'boolean' { $value -is [bool] }
            'integer' { [LdoPolicyValue]::IsWhole($value) }
            'float' { [LdoPolicyValue]::IsNumber($value) }
            default { $true }
        }
        if (-not $fits) {
            throw [LdoPolicyError]::new("$($this.Name): parameter $name is a $([LdoPolicyValue]::Str($type)), not $([LdoPolicyValue]::Repr($value))")
        }
        $allowed = [LdoPolicyValue]::Get($spec, 'allowedValues')
        if (-not [LdoPolicyValue]::IsList($allowed)) { return }
        $refused = [LdoPolicyDefinition]::NotAllowed($value, $allowed)
        if ($refused.Count -eq 0) { return }
        $found = ($refused | ForEach-Object { [LdoPolicyValue]::Json($_, -2, 0) }) -join ', '
        $shown = ($allowed | ForEach-Object { [LdoPolicyValue]::Json($_, -2, 0) }) -join ', '
        $verdict = if ($refused.Count -eq 1) { 'is not an allowed value' } else { 'are not allowed values' }
        throw [LdoPolicyError]::new("$($this.Name): $found $verdict of $name", "its allowed values, compared exactly: $shown")
    }

    static [System.Collections.Generic.List[object]] NotAllowed([object]$value, [object]$allowed) {
        # What of a value is not allowed. An Array parameter's allowed values are those of its
        # items, so a list may hold any of them, and what is refused is each item that is not one.
        # An empty list of allowed values limits nothing: definitions of Microsoft's own have one.
        $refused = [System.Collections.Generic.List[object]]::new()
        if ($allowed.Count -eq 0 -or [LdoPolicyValue]::InList($value, $allowed)) { return $refused }
        if (-not [LdoPolicyValue]::IsList($value)) {
            $refused.Add($value)
            return $refused
        }
        foreach ($item in $value) {
            if (-not [LdoPolicyValue]::InList($item, $allowed)) { $refused.Add($item) }
        }
        return $refused
    }
}

# -------------------------------------------------------------------------------------------------
# Evaluation
# -------------------------------------------------------------------------------------------------
#
# In Azure's order: the effect, read from its parameter (Disabled stops there); the mode (the
# Microsoft.Resources types other than subscriptions and resource groups are never evaluated,
# and Indexed evaluates only the types that take tags and a location, and neither subscriptions
# nor resource groups); applicability (for the IfNotExists effects the whole if decides; for any
# other the type conditions always, and name and kind only beside other conditions; a location
# condition means the rule does not apply to subscriptions); then compliance, the if in full.

class LdoPolicyResult {
    # What a definition decides about one resource. Outcome is compliant, not_applicable, failed,
    # Disabled or the effect Azure applies; Reason says why. ResourceAfter is the resource as
    # Append or Modify leaves it, and Related the related resource that made an IfNotExists
    # effect compliant.
    static [string[]]$Quiet = @('compliant', 'not_applicable', 'Disabled')
    [string]$Definition
    [string]$Resource
    [string]$ResourceType
    [string]$Effect
    [string]$Outcome
    [string]$Reason
    [object]$ResourceAfter = $null
    [string]$Related = ''
    [object[]]$Trace = @()

    [bool] Acts() {
        # Whether Azure would act on the resource: deny, audit, change or flag it, or fail to
        # evaluate (which denies a request).
        return $this.Outcome -cnotin [LdoPolicyResult]::Quiet
    }

    [pscustomobject] ToObject() {
        $steps = [System.Collections.Generic.List[object]]::new()
        foreach ($step in $this.Trace) { $steps.Add($step.ToObject()) }
        return [pscustomobject][ordered]@{
            Definition = $this.Definition
            Resource = $this.Resource
            ResourceType = $this.ResourceType
            Effect = $this.Effect
            Outcome = $this.Outcome
            Acts = $this.Acts()
            Reason = $this.Reason
            ResourceAfter = $this.ResourceAfter
            Related = if ($this.Related) { $this.Related } else { $null }
            Trace = $steps.ToArray()
        }
    }
}

class LdoPolicySettings {
    # What an evaluation reads besides the definition and the resource.
    [System.Collections.IDictionary]$Parameters
    [LdoPolicyCatalogue]$Catalogue
    [DateTimeOffset]$Now
    [object[]]$Related = @()
    [System.Collections.IDictionary]$Request
    [bool]$Explain = $false

    LdoPolicySettings([System.Collections.IDictionary]$parameters, [LdoPolicyCatalogue]$catalogue, [DateTimeOffset]$now) {
        $this.Parameters = $parameters
        $this.Catalogue = $catalogue
        $this.Now = $now
        $this.Request = [LdoPolicyValue]::NewMap()
    }
}

class LdoPolicyTarget {
    # Where Append or Modify writes: the field as named, and its path's parts.
    [string]$Name
    [string[]]$Segments
    [bool]$Tag

    LdoPolicyTarget([string]$name, [string[]]$segments, [bool]$tag) {
        $this.Name = $name
        $this.Segments = $segments
        $this.Tag = $tag
    }
}

class LdoPolicyWanted {
    # The related resource an IfNotExists effect looks for, and where.
    [string]$Type
    [string]$Name
    [string]$Group
    [string]$Scope
    [LdoPolicyResource]$Resource

    LdoPolicyWanted([object]$details, [LdoPolicyScope]$scope, [LdoPolicyResource]$resource) {
        $this.Type = [LdoPolicyWanted]::Part($details, 'type', $scope)
        if (-not $this.Type) { throw [LdoPolicyError]::new("an IfNotExists effect needs details.type, the related resource's type") }
        $this.Name = [LdoPolicyWanted]::Part($details, 'name', $scope)
        $this.Group = [LdoPolicyWanted]::Part($details, 'resourceGroupName', $scope)
        $this.Scope = [LdoPolicyWanted]::Part($details, 'existenceScope', $scope)
        if (-not $this.Scope) { $this.Scope = 'ResourceGroup' }
        $this.Resource = $resource
    }

    static [string] Part([object]$details, [string]$name, [LdoPolicyScope]$scope) {
        $key = [LdoPolicyValue]::Key($details, $name)
        if ($null -eq $key) { return '' }
        $value = [LdoPolicyExpression]::EvaluateText($details[$key], $scope)
        if (-not [LdoPolicyValue]::Truthy($value)) { return '' }
        return [LdoPolicyValue]::Str($value)
    }

    [bool] Holds([LdoPolicyResource]$candidate) {
        # Whether candidate is a resource the effect looks for, where it looks.
        if (-not $candidate.IsType($this.Type)) { return $false }
        if ($this.Name -and $this.Name.ToLowerInvariant() -cnotin @($candidate.Name.ToLowerInvariant(), $candidate.FullName.ToLowerInvariant())) { return $false }
        return $this.Placed($candidate)
    }

    [bool] Placed([LdoPolicyResource]$candidate) {
        # A related resource or a resource without an id is taken to be where the rule looks, so
        # a test case can leave ids out.
        if ($null -eq $candidate.ParsedId -or $null -eq $this.Resource.ParsedId) { return $true }
        $under = $this.Type.ToLowerInvariant().StartsWith($this.Resource.Type.ToLowerInvariant() + '/')
        $parent = $candidate.ParsedId.Parent
        if ($under -or $null -ne $parent) {
            $own = $this.Resource.Id.ToLowerInvariant()
            return $candidate.Id.ToLowerInvariant().StartsWith($own + '/') -or ($null -ne $parent -and $parent.Id.ToLowerInvariant() -ceq $own)
        }
        if ($candidate.Subscription.ToLowerInvariant() -cne $this.Resource.Subscription.ToLowerInvariant()) { return $false }
        if ($this.Scope.ToLowerInvariant() -ceq 'subscription') { return $true }
        $groupName = if ($this.Group) { $this.Group } else { $this.Resource.ResourceGroup }
        return $candidate.ResourceGroup.ToLowerInvariant() -ceq $groupName.ToLowerInvariant()
    }
}

class LdoPolicyRun {
    # One evaluation: the definition, the resource and the settings, and what is found.
    static [string[]]$Effects = @('Append', 'Audit', 'AuditAction', 'AuditIfNotExists', 'Deny', 'DenyAction', 'DeployIfNotExists', 'Disabled', 'Manual', 'Modify')
    static [string[]]$DecidingFields = @('type', 'name', 'kind')
    [LdoPolicyDefinition]$Definition
    [LdoPolicyResource]$Resource
    [LdoPolicySettings]$Settings
    [System.Collections.Generic.List[object]]$Trace
    [string]$Effect = ''
    [LdoPolicyContext]$Context

    LdoPolicyRun([LdoPolicyDefinition]$definition, [LdoPolicyResource]$resource, [LdoPolicySettings]$settings) {
        $this.Definition = $definition
        $this.Resource = $resource
        $this.Settings = $settings
        $this.Trace = [System.Collections.Generic.List[object]]::new()
        $policy = [LdoPolicyValue]::NewMap()
        $policy['assignmentId'] = ''
        $policy['definitionId'] = $definition.Id
        $policy['setDefinitionId'] = ''
        $policy['definitionReferenceId'] = ''
        $this.Context = [LdoPolicyContext]::new($resource, $settings.Catalogue, $settings.Parameters, $settings.Now, $settings.Request, $policy)
    }

    static [LdoPolicyResult] Evaluate([LdoPolicyDefinition]$definition, [LdoPolicyResource]$resource, [LdoPolicySettings]$settings) {
        # What definition decides about resource. An error for a definition or resource that
        # cannot be evaluated; a function that fails is the failed outcome.
        $run = [LdoPolicyRun]::new($definition, $resource, $settings)
        try {
            return $run.Result()
        }
        catch [LdoPolicyTemplateFailure] {
            return $run.Finish('failed', "$($_.Exception.Message) Azure fails the evaluation, and a failed evaluation denies a request.")
        }
    }

    [LdoPolicyResult] Result() {
        $this.Effect = $this.ReadEffect()
        if ($this.Effect -ceq 'Disabled') { return $this.Finish('Disabled', 'the effect is Disabled, so Azure does not evaluate the rule') }
        $skipped = $this.ModeSkips()
        if ($skipped) { return $this.Finish('not_applicable', $skipped) }
        if ($this.Effect -cin @('AuditIfNotExists', 'DeployIfNotExists')) { return $this.IfNotExists() }
        $refused = $this.Applicability()
        if ($refused) { return $this.Finish('not_applicable', $refused) }
        if (-not $this.Matches()) { return $this.Finish('compliant', 'the if is false, so the resource is compliant') }
        if ($this.Effect -ceq 'Append') { return $this.Append() }
        if ($this.Effect -ceq 'Modify') { return $this.Modify() }
        return $this.Finish($this.Effect, "the if is true, so Azure applies $($this.Effect)")
    }

    [LdoPolicyResult] Finish([string]$outcome, [string]$reason) {
        $result = [LdoPolicyResult]::new()
        $result.Definition = $this.Definition.Name
        $result.Resource = if ($this.Resource.Id) { $this.Resource.Id } else { $this.Resource.Name }
        $result.ResourceType = $this.Resource.Type
        $result.Effect = $this.Effect
        $result.Outcome = $outcome
        $result.Reason = $reason
        if ($this.Settings.Explain) { $result.Trace = $this.Trace.ToArray() }
        return $result
    }

    [LdoPolicyConditions] Conditions([object]$counted) {
        $recorded = $null
        if ($null -eq $counted) { $recorded = $this.Trace }
        return [LdoPolicyConditions]::new($this.Context, [object[]]@(), [int[]]@(), $recorded, $counted, $this.Definition)
    }

    [object[]] RulePart([string]$name) {
        $key = [LdoPolicyValue]::Key($this.Definition.Rule, $name)
        if ($null -eq $key) { throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@())): the policy rule has no $name") }
        return @($this.Definition.Rule[$key], $key)
    }

    [System.Collections.IDictionary] Then() {
        $then, $key = $this.RulePart('then')
        if (-not [LdoPolicyValue]::IsMap($then)) { throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@($key))): then is an object") }
        return $then
    }

    [string] ReadEffect() {
        $then = $this.Then()
        $key = [LdoPolicyValue]::Key($then, 'effect')
        if ($null -eq $key) { throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then'))): then has no effect") }
        $written = [LdoPolicyExpression]::EvaluateText($then[$key], $this.Conditions($null).Scope)
        $folded = [LdoPolicyValue]::Str($written).ToLowerInvariant()
        foreach ($effect in [LdoPolicyRun]::Effects) {
            if ($effect.ToLowerInvariant() -ceq $folded) { return $effect }
        }
        throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then', $key))): $([LdoPolicyValue]::Repr($written)) is not an effect that can be evaluated", 'the effects: ' + ([LdoPolicyRun]::Effects -join ', '))
    }

    [string] ModeSkips() {
        $evaluated = $this.Resource
        $special = $evaluated.IsType([LdoPolicyResource]::SubscriptionType) -or $evaluated.IsType([LdoPolicyResource]::GroupType)
        if ($evaluated.Type.ToLowerInvariant().StartsWith('microsoft.resources/') -and -not $special) {
            return "Azure Policy evaluates no $($evaluated.Type): of the Microsoft.Resources types it evaluates only subscriptions and resource groups"
        }
        if ($this.Definition.Mode -cne 'Indexed') { return '' }
        if ($special) { return 'a rule in Indexed mode evaluates no subscriptions or resource groups' }
        $found = $this.Settings.Catalogue.TypeOf($evaluated.Type)
        if ($null -eq $found) {
            throw [LdoPolicyError]::new("Indexed mode evaluates only types with tags and a location, and the aliases given do not say whether $($evaluated.Type) has them", [LdoPolicyCatalogue]::MissingHint($evaluated.Type.Split('/')[0], $this.Settings.Catalogue.Source))
        }
        if (-not $found.Indexed()) {
            return "a rule in Indexed mode evaluates only types with tags and a location, and $($evaluated.Type) has not both"
        }
        return ''
    }

    [bool] Matches() {
        $condition, $key = $this.RulePart('if')
        return $this.Conditions($null).Test($condition, [object[]]@($key), $false)
    }

    [string] Applicability() {
        $condition, $key = $this.RulePart('if')
        $other = [ref]$false
        $names = [LdoPolicyRun]::FieldNames($condition, $other)
        if ($names.Contains('location') -and $this.Resource.IsType([LdoPolicyResource]::SubscriptionType)) {
            return 'the rule has a location condition, so does not apply to subscriptions'
        }
        $counted = [LdoPolicyRun]::Counted($names, $other.Value)
        if (-not $this.Conditions($counted).Test($condition, [object[]]@($key), $false)) {
            $deciding = if ($counted.Count -gt 0) { [LdoPolicyCatalogue]::Sorted($counted) -join ', ' } else { 'type' }
            return "the rule's $deciding conditions do not match the resource"
        }
        return ''
    }

    static [System.Collections.Generic.HashSet[string]] FieldNames([object]$condition, [ref]$other) {
        # The field names (lower case) the rule's field conditions name as written, and whether it
        # has any other condition: a value or count condition, or a field given by an expression.
        $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $stack = [System.Collections.Generic.Stack[object]]::new()
        $stack.Push($condition)
        while ($stack.Count -gt 0) {
            $node = $stack.Pop()
            if ([LdoPolicyValue]::IsList($node)) {
                foreach ($item in $node) { $stack.Push($item) }
                continue
            }
            if (-not [LdoPolicyValue]::IsMap($node)) { continue }
            $logical = @($node.Keys | Where-Object { ([string]$_).ToLowerInvariant() -cin @('allof', 'anyof', 'not') })
            if ($logical.Count -gt 0) {
                foreach ($key in $logical) { $stack.Push($node[$key]) }
                continue
            }
            $fieldKey = [LdoPolicyValue]::Key($node, 'field')
            $written = $null
            if ($null -ne $fieldKey) { $written = $node[$fieldKey] }
            if ($written -is [string] -and -not [LdoPolicyExpression]::IsExpression($written)) { [void]$names.Add($written.ToLowerInvariant()) }
            else { $other.Value = $true }
        }
        return $names
    }

    static [System.Collections.Generic.HashSet[string]] Counted([System.Collections.Generic.HashSet[string]]$names, [bool]$other) {
        # The fields whose conditions decide applicability (Microsoft's applicability rules): the
        # type always; name and kind only beside other conditions; nothing at all when there is
        # no type condition and nothing else.
        $deciding = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $beside = $other
        foreach ($name in $names) {
            if ($name -cin [LdoPolicyRun]::DecidingFields) { [void]$deciding.Add($name) } else { $beside = $true }
        }
        if (-not $beside) {
            $onlyType = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            if ($deciding.Contains('type')) { [void]$onlyType.Add('type') }
            return $onlyType
        }
        return $deciding
    }

    [object] Details() {
        $then = $this.Then()
        $key = [LdoPolicyValue]::Key($then, 'details')
        if ($null -eq $key) { throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then'))): $($this.Effect) needs details") }
        return $then[$key]
    }

    [LdoPolicyResult] Append() {
        $details = $this.Details()
        [object[]]$entries = @(, $details)
        if ([LdoPolicyValue]::IsList($details)) { $entries = $details }
        $after = [LdoPolicyValue]::Copy($this.Resource.Data)
        $scope = $this.Conditions($null).Scope
        foreach ($entry in $entries) {
            if (-not [LdoPolicyValue]::IsMap($entry)) { throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then', 'details'))): each entry is an object") }
            $name = [LdoPolicyExpression]::EvaluateText([LdoPolicyValue]::Get($entry, 'field'), $scope)
            $value = [LdoPolicyRun]::EvaluateDeep([LdoPolicyValue]::Get($entry, 'value'), $scope)
            $conflict = [LdoPolicyRun]::AppendOne($after, $this.WriteTarget($name, $false), $value)
            if ($conflict) { return $this.Finish('Deny', "$conflict, and an Append that would change a value Azure denies") }
        }
        $result = $this.Finish('Append', 'the if is true, so Azure appends to the request')
        $result.ResourceAfter = $after
        return $result
    }

    [LdoPolicyResult] Modify() {
        $details = $this.Details()
        $operations = $null
        if ([LdoPolicyValue]::IsMap($details)) { $operations = [LdoPolicyValue]::Get($details, 'operations') }
        if (-not [LdoPolicyValue]::IsList($operations) -or $operations.Count -eq 0) {
            throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then', 'details'))): Modify needs operations")
        }
        $after = [LdoPolicyValue]::Copy($this.Resource.Data)
        $scope = $this.Conditions($null).Scope
        for ($number = 0; $number -lt $operations.Count; $number++) {
            $operation = $operations[$number]
            if (-not [LdoPolicyValue]::IsMap($operation)) {
                throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then', 'details', 'operations', $number))): an operation is an object")
            }
            if (-not $this.OperationApplies($operation, $scope, $number)) { continue }
            $name = [LdoPolicyExpression]::EvaluateText([LdoPolicyValue]::Get($operation, 'field'), $scope)
            $target = $this.WriteTarget($name, $true)
            $verb = [LdoPolicyValue]::Get($operation, 'operation')
            $verbText = if ($null -eq $verb) { '' } else { [LdoPolicyValue]::Str($verb).ToLowerInvariant() }
            [LdoPolicyRun]::ModifyOne($after, $target, $verbText, [LdoPolicyRun]::EvaluateDeep([LdoPolicyValue]::Get($operation, 'value'), $scope))
        }
        $result = $this.Finish('Modify', 'the if is true, so Azure modifies the resource')
        $result.ResourceAfter = $after
        return $result
    }

    [bool] OperationApplies([object]$operation, [LdoPolicyScope]$scope, [int]$number) {
        $condition = [LdoPolicyValue]::Get($operation, 'condition')
        if ($null -eq $condition) { return $true }
        if ([LdoPolicyExpression]::IsExpression($condition)) {
            $called = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($call in [LdoPolicyExpression]::CallsIn([LdoPolicyExpression]::Parse($condition.Substring(1, $condition.Length - 2)))) {
                $lowered = $call.Name.ToLowerInvariant()
                if ($lowered -cin @('field', 'resourcegroup', 'subscription')) { [void]$called.Add($lowered) }
            }
            if ($called.Count -gt 0) {
                $refused = (@($called) | ForEach-Object { "$_()" }) -join ', '
                throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then', 'details', 'operations', $number))): an operation's condition cannot call $refused", 'Azure refuses the definition')
            }
        }
        $decided = [LdoPolicyExpression]::EvaluateText($condition, $scope)
        if ($decided -isnot [bool]) {
            throw [LdoPolicyTemplateFailure]::new("an operation's condition gives $([LdoPolicyValue]::Kind($decided)), not true or false")
        }
        return $decided
    }

    [LdoPolicyTarget] WriteTarget([object]$name, [bool]$modifying) {
        if ($name -isnot [string]) {
            throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then', 'details'))): field names a field, not $([LdoPolicyValue]::Kind($name))")
        }
        if ($name.ToLowerInvariant() -ceq 'tags') { return [LdoPolicyTarget]::new($name, [string[]]@('tags'), $false) }
        $tag = [LdoPolicyFields]::TagName($name)
        if ($null -ne $tag) { return [LdoPolicyTarget]::new($name, [string[]]@('tags', $tag), $true) }
        $alias = [LdoPolicyFields]::FindAlias($name, $this.Settings.Catalogue)
        if ($modifying -and -not $alias.Modifiable) {
            throw [LdoPolicyError]::new("$($alias.Name) is not modifiable, so Modify cannot change it", 'Azure refuses the definition; the aliases file marks the aliases Modify may change')
        }
        return [LdoPolicyTarget]::new($alias.Name, [LdoPolicyFields]::Segments($alias), $false)
    }

    [LdoPolicyResult] IfNotExists() {
        if (-not $this.Matches()) { return $this.Finish('not_applicable', "the if is false, so $($this.Effect) does not apply") }
        $details = $this.Details()
        if (-not [LdoPolicyValue]::IsMap($details)) { throw [LdoPolicyError]::new("$($this.Definition.Locate([object[]]@('then', 'details'))): details is an object") }
        $wanted = [LdoPolicyWanted]::new($details, $this.Conditions($null).Scope, $this.Resource)
        $candidates = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $this.Settings.Related) { if ($wanted.Holds($item)) { $candidates.Add($item) } }
        if ($candidates.Count -eq 0) { return $this.Finish($this.Effect, "no related $($wanted.Type) was given where the rule looks") }
        $conditionKey = [LdoPolicyValue]::Key($details, 'existenceCondition')
        foreach ($candidate in $candidates) {
            if ($null -eq $conditionKey -or $this.Exists($candidate, $details[$conditionKey], $conditionKey)) {
                $result = $this.Finish('compliant', "the related $($wanted.Type) $($candidate.Name) meets the existence condition")
                $result.Related = if ($candidate.Id) { $candidate.Id } else { $candidate.Name }
                return $result
            }
        }
        return $this.Finish($this.Effect, "no related $($wanted.Type) meets the existence condition")
    }

    [bool] Exists([LdoPolicyResource]$candidate, [object]$condition, [string]$key) {
        $candidateContext = [LdoPolicyContext]::new($candidate, $this.Settings.Catalogue, $this.Settings.Parameters, $this.Settings.Now, $this.Settings.Request, $this.Context.Policy)
        $candidateContext.FunctionResource = $this.Resource
        $checker = [LdoPolicyConditions]::new($candidateContext, [object[]]@(), [int[]]@(), $this.Trace, $null, $this.Definition)
        return $checker.Test($condition, [object[]]@('then', 'details', $key), $false)
    }

    static [object] EvaluateDeep([object]$value, [LdoPolicyScope]$scope) {
        # The value with every expression in it evaluated, however deep.
        if ([LdoPolicyValue]::IsMap($value)) {
            $made = [LdoPolicyValue]::NewMap()
            foreach ($key in $value.Keys) { $made[[string]$key] = [LdoPolicyRun]::EvaluateDeep($value[$key], $scope) }
            return $made
        }
        if ([LdoPolicyValue]::IsList($value)) {
            $items = [object[]]::new($value.Count)
            for ($index = 0; $index -lt $value.Count; $index++) { $items[$index] = [LdoPolicyRun]::EvaluateDeep($value[$index], $scope) }
            return $items
        }
        return [LdoPolicyExpression]::EvaluateText($value, $scope)
    }

    static [object] Container([System.Collections.IDictionary]$data, [string[]]$segments, [bool]$create) {
        # The object holding the last part of a path, made on the way when create.
        $node = $data
        for ($index = 0; $index -lt $segments.Count - 1; $index++) {
            $segment = $segments[$index]
            $child = [LdoPolicyValue]::Lookup($node, $segment)
            if ([LdoPolicyValue]::IsMissing($child) -or $null -eq $child) {
                if (-not $create) { return $null }
                $child = [LdoPolicyValue]::NewMap()
                $node[$segment] = $child
            }
            if (-not [LdoPolicyValue]::IsMap($child)) { return $null }
            $node = $child
        }
        return $node
    }

    static [void] Set([System.Collections.IDictionary]$node, [string]$key, [object]$value) {
        # Keep the key as the resource writes it, in whatever case.
        $existing = [LdoPolicyValue]::Key($node, $key)
        if ($null -eq $existing) { $existing = $key }
        $node[$existing] = $value
    }

    static [string] AppendOne([System.Collections.IDictionary]$after, [LdoPolicyTarget]$target, [object]$value) {
        # Append value at target; what it would change instead, when it would.
        $last = $target.Segments.Count - 1
        $stars = @(for ($index = 0; $index -le $last; $index++) { if ($target.Segments[$index].EndsWith('[*]')) { $index } })
        if ($stars.Count -gt 0 -and ($stars.Count -ne 1 -or $stars[0] -ne $last)) {
            throw [LdoPolicyError]::new("Append is evaluated for an array ([*] last), not for $($target.Name)")
        }
        if ($stars.Count -gt 0) {
            $segments = [string[]]($target.Segments[0..$last])
            $segments[$last] = $segments[$last].Substring(0, $segments[$last].Length - 3)
            $node = [LdoPolicyRun]::Container($after, $segments, $true)
            if ($null -eq $node) { throw [LdoPolicyError]::new("$($target.Name) does not lead to an array in the resource") }
            $found = [LdoPolicyValue]::Lookup($node, $segments[$last])
            $members = [System.Collections.Generic.List[object]]::new()
            if ([LdoPolicyValue]::IsList($found)) { foreach ($item in $found) { $members.Add($item) } }
            if ([LdoPolicyValue]::IsList($value)) { foreach ($item in $value) { $members.Add($item) } } else { $members.Add($value) }
            [LdoPolicyRun]::Set($node, $segments[$last], $members.ToArray())
            return ''
        }
        $node = [LdoPolicyRun]::Container($after, $target.Segments, $true)
        if ($null -eq $node) { throw [LdoPolicyError]::new("$($target.Name) does not lead to a property in the resource") }
        $existing = [LdoPolicyValue]::Lookup($node, $target.Segments[$last])
        if ([LdoPolicyValue]::IsMissing($existing) -or $null -eq $existing) {
            [LdoPolicyRun]::Set($node, $target.Segments[$last], $value)
            return ''
        }
        if ([LdoPolicyValue]::Same($existing, $value)) { return '' }
        return "$($target.Name) is $([LdoPolicyValue]::Repr($existing)) and the rule appends $([LdoPolicyValue]::Repr($value))"
    }

    static [void] ModifyOne([System.Collections.IDictionary]$after, [LdoPolicyTarget]$target, [string]$verb, [object]$value) {
        # Apply one Modify operation to after.
        if ($verb -cnotin @('addorreplace', 'add', 'remove')) {
            throw [LdoPolicyError]::new("$([LdoPolicyValue]::Repr($verb)) is not a Modify operation", 'the operations: addOrReplace, add, remove')
        }
        if ($verb -ceq 'remove' -and -not $target.Tag) { throw [LdoPolicyError]::new("Modify removes tags only, not $($target.Name)") }
        $last = $target.Segments[-1]
        if ($last.EndsWith('[*]')) { throw [LdoPolicyError]::new("Modify sets a property, not an array's members: $($target.Name)") }
        $nodes = [System.Collections.Generic.List[object]]::new()
        $nodes.Add($after)
        for ($index = 0; $index -lt $target.Segments.Count - 1; $index++) {
            $nodes = [LdoPolicyRun]::StepInto($nodes, $target.Segments[$index])
        }
        foreach ($node in $nodes) {
            if (-not [LdoPolicyValue]::IsMap($node)) { continue }
            $current = [LdoPolicyValue]::Lookup($node, $last)
            $exists = -not [LdoPolicyValue]::IsMissing($current) -and $null -ne $current
            if ($verb -ceq 'remove') {
                $existing = [LdoPolicyValue]::Key($node, $last)
                if ($null -ne $existing) { $node.Remove($existing) }
            }
            elseif ($verb -ceq 'addorreplace' -or -not $exists) {
                [LdoPolicyRun]::Set($node, $last, $value)
            }
        }
    }

    static [System.Collections.Generic.List[object]] StepInto([System.Collections.Generic.List[object]]$nodes, [string]$segment) {
        $star = $segment.EndsWith('[*]')
        $name = if ($star) { $segment.Substring(0, $segment.Length - 3) } else { $segment }
        $next = [System.Collections.Generic.List[object]]::new()
        foreach ($node in $nodes) {
            $child = [LdoPolicyValue]::Lookup($node, $name)
            if ($star) {
                if ([LdoPolicyValue]::IsList($child)) { foreach ($member in $child) { $next.Add($member) } }
            }
            elseif ([LdoPolicyValue]::IsMap($child)) {
                $next.Add($child)
            }
            elseif ([LdoPolicyValue]::IsMissing($child) -or $null -eq $child) {
                $created = [LdoPolicyValue]::NewMap()
                [LdoPolicyRun]::Set($node, $name, $created)
                $next.Add($created)
            }
        }
        return $next
    }
}

# -------------------------------------------------------------------------------------------------
# Tests of definitions
# -------------------------------------------------------------------------------------------------
#
# A definition is a JSON or YAML file. Its tests are a YAML file with the same name anywhere
# under the tests folder, so the names must be unique: optional parameters for every case, and
# cases, each a name, an optional description, a resource as Resource Manager returns it, and
# optionally parameters, related resources and a request, then the outcome expected (an effect,
# compliant, not_applicable or failed). The format is ldo's, so one file serves both.

class LdoPolicyCase {
    # One test case: what to evaluate, and the outcome expected.
    [string]$Name
    [object]$Resource
    [string]$Expect
    [System.Collections.IDictionary]$Parameters
    [object[]]$Related
    [System.Collections.IDictionary]$Request
    [string]$Where
}

class LdoPolicyTested {
    # A definition and its test cases, or what stops it being tested.
    [object]$Definition
    [string]$Path
    [string]$Tests = ''
    [System.Collections.Generic.List[object]]$Cases
    [System.Collections.Generic.List[string]]$Problems

    LdoPolicyTested([object]$definition, [string]$path) {
        $this.Definition = $definition
        $this.Path = $path
        $this.Cases = [System.Collections.Generic.List[object]]::new()
        $this.Problems = [System.Collections.Generic.List[string]]::new()
    }

    [string] Named() {
        # The definition's name, or its file's when it could not be read.
        if ($null -ne $this.Definition) { return $this.Definition.Name }
        return [System.IO.Path]::GetFileNameWithoutExtension($this.Path)
    }
}

class LdoPolicySuite {
    static [string[]]$FileKeys = @('parameters', 'cases')
    static [string[]]$CaseKeys = @('name', 'description', 'resource', 'parameters', 'related', 'request', 'expect')
    static [string[]]$Outcomes = @('compliant', 'not_applicable', 'failed', 'Append', 'Audit', 'AuditAction', 'AuditIfNotExists', 'Deny', 'DenyAction', 'DeployIfNotExists', 'Disabled', 'Manual', 'Modify')

    static [object] Outcome([object]$written) {
        # The outcome a case expects, by its name in any case; null when it is none.
        if ($null -eq $written) { return $null }
        $folded = [LdoPolicyValue]::Str($written).ToLowerInvariant()
        foreach ($outcome in [LdoPolicySuite]::Outcomes) {
            if ($outcome.ToLowerInvariant() -ceq $folded) { return $outcome }
        }
        return $null
    }

    static [string] Place([object]$places, [string]$path, [object[]]$at) {
        $found = $places.At($at, $false)
        return "${path}:$($found[0]):$($found[1])"
    }

    static [object] Given([object]$raw, [string]$key, [object]$empty) {
        # A key left empty (related:) is the empty value; one given is kept, to be checked.
        $value = [LdoPolicyValue]::Get($raw, $key)
        if ($null -eq $value) { return $empty }
        return $value
    }

    static [void] ReadCases([LdoPolicyTested]$tested, [object]$document, [object]$places, [string]$path) {
        # The cases in a test file, and what is wrong with it, each with its place.
        if (-not [LdoPolicyValue]::IsMap($document) -or -not [LdoPolicyValue]::IsList([LdoPolicyValue]::Get($document, 'cases'))) {
            $tested.Problems.Add("${path}: a test file is a map with a list of cases")
            return
        }
        foreach ($key in $document.Keys) {
            if ([string]$key -cnotin [LdoPolicySuite]::FileKeys) {
                $tested.Problems.Add("$([LdoPolicySuite]::Place($places, $path, [object[]]@($key))): $([LdoPolicyValue]::Repr([string]$key)) is not a key of a test file")
            }
        }
        $shared = [LdoPolicyValue]::Get($document, 'parameters')
        if (-not [LdoPolicyValue]::Truthy($shared)) { $shared = [LdoPolicyValue]::NewMap() }
        if (-not [LdoPolicyValue]::IsMap($shared)) {
            $tested.Problems.Add("$([LdoPolicySuite]::Place($places, $path, [object[]]@('parameters'))): parameters is a map of names and values")
            $shared = [LdoPolicyValue]::NewMap()
        }
        $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $items = $document['cases']
        for ($number = 0; $number -lt $items.Count; $number++) {
            $case = [LdoPolicySuite]::ReadCase($tested, $items[$number], $shared, $places, $path, [object[]]@('cases', $number))
            if ($null -eq $case) { continue }
            if (-not $names.Add($case.Name.ToLowerInvariant())) {
                $tested.Problems.Add("$($case.Where): another case is named $([LdoPolicyValue]::Repr($case.Name))")
            }
            $tested.Cases.Add($case)
        }
        if ($tested.Cases.Count -eq 0 -and $tested.Problems.Count -eq 0) { $tested.Problems.Add("${path}: the file has no cases") }
    }

    static [object] ReadCase([LdoPolicyTested]$tested, [object]$raw, [System.Collections.IDictionary]$shared, [object]$places, [string]$path, [object[]]$at) {
        $where = [LdoPolicySuite]::Place($places, $path, $at)
        if (-not [LdoPolicyValue]::IsMap($raw)) {
            $tested.Problems.Add("${where}: a case is a map")
            return $null
        }
        $problems = [System.Collections.Generic.List[string]]::new()
        foreach ($key in $raw.Keys) {
            if ([string]$key -cnotin [LdoPolicySuite]::CaseKeys) {
                $problems.Add("$([LdoPolicySuite]::Place($places, $path, [object[]]($at + @($key)))): $([LdoPolicyValue]::Repr([string]$key)) is not a key of a case")
            }
        }
        foreach ($key in @('name', 'resource', 'expect')) {
            if (-not $raw.Contains($key)) { $problems.Add("${where}: the case has no $key") }
        }
        $expect = $null
        if ($raw.Contains('expect')) {
            $expect = [LdoPolicySuite]::Outcome($raw['expect'])
            if ($null -eq $expect) {
                $problems.Add("$([LdoPolicySuite]::Place($places, $path, [object[]]($at + @('expect')))): expect is an effect, compliant, not_applicable or failed, not $([LdoPolicyValue]::Repr($raw['expect']))")
            }
        }
        $parameters = [LdoPolicySuite]::Given($raw, 'parameters', [LdoPolicyValue]::NewMap())
        $related = [LdoPolicySuite]::Given($raw, 'related', [object[]]@())
        $request = [LdoPolicySuite]::Given($raw, 'request', [LdoPolicyValue]::NewMap())
        if (-not [LdoPolicyValue]::IsMap($parameters) -or -not [LdoPolicyValue]::IsList($related) -or -not [LdoPolicyValue]::IsMap($request)) {
            $problems.Add("${where}: parameters and request are maps, related is a list")
        }
        if ($problems.Count -gt 0 -or $null -eq $expect) {
            foreach ($problem in $problems) { $tested.Problems.Add($problem) }
            return $null
        }
        $merged = [LdoPolicyValue]::NewMap()
        foreach ($key in $shared.Keys) { $merged[[string]$key] = $shared[$key] }
        foreach ($key in $parameters.Keys) { $merged[[string]$key] = $parameters[$key] }
        $case = [LdoPolicyCase]::new()
        $case.Name = [LdoPolicyValue]::Str($raw['name'])
        $case.Resource = $raw['resource']
        $case.Expect = $expect
        $case.Parameters = $merged
        $case.Related = [object[]]$related
        $case.Request = $request
        $case.Where = $where
        return $case
    }

    static [pscustomobject] Record([string]$definition, [string]$case, [string]$expect, [string]$outcome, [bool]$passed, [string]$detail, [string]$where, [object]$result) {
        # One case's result, as Invoke-LdoAzurePolicyTest gives it: the trace for a failed case.
        $trace = [System.Collections.Generic.List[object]]::new()
        if ($null -ne $result -and -not $passed) {
            foreach ($step in $result.Trace) { $trace.Add($step.ToObject()) }
        }
        return [pscustomobject][ordered]@{
            Definition = $definition
            Case = if ($case) { $case } else { $null }
            Expect = if ($expect) { $expect } else { $null }
            Outcome = if ($outcome) { $outcome } else { $null }
            Passed = $passed
            Detail = if ($detail) { $detail } else { $null }
            Where = if ($where) { $where } else { $null }
            Trace = $trace.ToArray()
        }
    }

    static [pscustomobject] RunCase([LdoPolicyDefinition]$definition, [LdoPolicyCase]$case, [LdoPolicyCatalogue]$catalogue, [DateTimeOffset]$now) {
        # What one case finds: its outcome, against the one it expects.
        try {
            $values = $definition.Resolve($case.Parameters)
            $resource = [LdoPolicyResource]::FromJson($case.Resource, "$($case.Where) the resource")
            $related = [System.Collections.Generic.List[object]]::new()
            for ($number = 0; $number -lt $case.Related.Count; $number++) {
                $related.Add([LdoPolicyResource]::FromJson($case.Related[$number], "$($case.Where) related resource $($number + 1)"))
            }
            $settings = [LdoPolicySettings]::new($values, $catalogue, $now)
            $settings.Related = $related.ToArray()
            $settings.Request = $case.Request
            $settings.Explain = $true
            $result = [LdoPolicyRun]::Evaluate($definition, $resource, $settings)
        }
        catch [LdoPolicyError] {
            return [LdoPolicySuite]::Record($definition.Name, $case.Name, $case.Expect, 'error', $false, $_.Exception.Message, $case.Where, $null)
        }
        $passed = $result.Outcome -ceq $case.Expect
        $detail = if ($passed) { '' } else { $result.Reason }
        return [LdoPolicySuite]::Record($definition.Name, $case.Name, $case.Expect, $result.Outcome, $passed, $detail, $case.Where, $result)
    }
}

# -------------------------------------------------------------------------------------------------
# Reading files
# -------------------------------------------------------------------------------------------------

function Read-LdoAzurePolicyText {
    # Internal: a file's text, decoded as UTF-8 strictly, from a path as PowerShell reads paths.
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)

    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (-not [System.IO.File]::Exists($full)) { throw [LdoPolicyError]::new("no such file: $Path") }
    try {
        return [System.Text.UTF8Encoding]::new($false, $true).GetString([System.IO.File]::ReadAllBytes($full))
    }
    catch {
        throw [LdoPolicyError]::new("cannot read ${Path}: $($_.Exception.Message)")
    }
}

function Read-LdoAzurePolicyDocument {
    # Internal: the first document in a JSON or YAML file (by its name, else JSON when it reads
    # as JSON), and where each of its parts is written.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Path)

    $text = Read-LdoAzurePolicyText -Path $Path
    if ($Path -notmatch '\.ya?ml$') {
        $documents = $null
        try {
            $documents = @(ConvertFrom-LdoJson -Path $Path)
        }
        catch {
            $trimmed = $text.TrimStart([char]0xFEFF).TrimStart()
            if ($trimmed.StartsWith('{') -or $trimmed.StartsWith('[') -or $Path -match '\.json$') {
                throw [LdoPolicyError]::new($_.Exception.Message)
            }
        }
        if ($null -ne $documents) {
            if ($documents.Count -eq 0) { throw [LdoPolicyError]::new("${Path}: the file holds nothing") }
            return [pscustomobject]@{ Document = $documents[0]; Places = (Get-LdoJsonPlace -Content $text) }
        }
    }
    try {
        $places = Get-LdoYamlPlace -Content $text.TrimStart([char]0xFEFF)
    }
    catch {
        throw [LdoPolicyError]::new("${Path}: $($_.Exception.Message)")
    }
    return [pscustomobject]@{ Document = $places.Documents[0]; Places = $places }
}

function Read-LdoAzurePolicyDefinition {
    # Internal: the definition in a file, named by the file.
    [OutputType([object])]
    param([Parameter(Mandatory)][string]$Path)

    $read = Read-LdoAzurePolicyDocument -Path $Path
    return [LdoPolicyDefinition]::FromDocument($read.Document, $Path, [System.IO.Path]::GetFileNameWithoutExtension($Path), $read.Places)
}

function Read-LdoAzurePolicyCatalogue {
    # Internal: the aliases in files, as Get-LdoAzurePolicyAlias -SavePath writes them, and in
    # documents already read, merged; a type in a later one replaces the same type before it.
    [OutputType([object])]
    param([string[]]$Path = @(), [object[]]$Document = @())

    $catalogue = [LdoPolicyCatalogue]::new()
    if ($Path.Count -gt 0) { $catalogue.Source = $Path[0] }
    foreach ($file in $Path) {
        [void](Read-LdoAzurePolicyText -Path $file)
        try {
            $data = @(ConvertFrom-LdoJson -Path $file)[0]
        }
        catch {
            throw [LdoPolicyError]::new("$file is not JSON: $($_.Exception.Message)")
        }
        $catalogue = $catalogue.Merged([LdoPolicyCatalogue]::FromDocument($data, $file))
    }
    foreach ($data in $Document) {
        $catalogue = $catalogue.Merged([LdoPolicyCatalogue]::FromDocument([LdoPolicyValue]::Plain($data), ''))
    }
    return $catalogue
}

function Read-LdoAzurePolicyResource {
    # Internal: the resources in a file: one, a list of them, or az's {"value": [...]}.
    [OutputType([object])]
    param([Parameter(Mandatory)][string]$Path)

    $document = (Read-LdoAzurePolicyDocument -Path $Path).Document
    if ([LdoPolicyValue]::IsMap($document) -and [LdoPolicyValue]::IsList([LdoPolicyValue]::Get($document, 'value')) -and -not $document.Contains('type')) {
        $document = $document['value']
    }
    [object[]]$items = @(, $document)
    if ([LdoPolicyValue]::IsList($document)) { $items = $document }
    if ($items.Count -eq 0) { throw [LdoPolicyError]::new("$Path holds no resources") }
    for ($number = 0; $number -lt $items.Count; $number++) {
        [LdoPolicyResource]::FromJson($items[$number], "$Path resource $($number + 1)")
    }
}

function ConvertTo-LdoAzurePolicyNow {
    # Internal: the time utcNow() gives: now, or a date and time given as text or as a date.
    [OutputType([DateTimeOffset])]
    param([object]$Now)

    if ($null -eq $Now -or ($Now -is [string] -and -not $Now.Trim())) { return [DateTimeOffset]::UtcNow }
    if ($Now -is [DateTimeOffset]) { return $Now.ToUniversalTime() }
    if ($Now -is [datetime]) {
        if ($Now.Kind -eq [System.DateTimeKind]::Unspecified) { return [DateTimeOffset]::new([datetime]::SpecifyKind($Now, [System.DateTimeKind]::Utc)) }
        return ([DateTimeOffset]$Now).ToUniversalTime()
    }
    $read = if ($Now -is [string]) { [LdoPolicyTime]::Read($Now) } else { $null }
    if ($null -eq $read -or $read.Year -lt 1900) {
        throw [LdoPolicyError]::new("-Now takes a date and time, not $([LdoPolicyValue]::Repr([string]$Now))", 'such as 2026-12-01T10:00:00Z')
    }
    return $read.ToUniversalTime()
}

function Split-LdoAzurePolicyType {
    # Internal: a resource type (Microsoft.Network/virtualNetworks/subnets) or a namespace alone
    # (Microsoft.Network) as its namespace and the type within it (empty for all of them).
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Name)

    $at = $Name.IndexOf('/')
    $namespace = if ($at -lt 0) { $Name } else { $Name.Substring(0, $at) }
    $rest = if ($at -lt 0) { '' } else { $Name.Substring($at + 1) }
    $good = $namespace -cmatch '^[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\z'
    if ($good -and $at -ge 0) { $good = $rest -cmatch '^[A-Za-z][A-Za-z0-9]*(?:/[A-Za-z][A-Za-z0-9]*)*\z' }
    if (-not $good) {
        throw [LdoPolicyError]::new("$([LdoPolicyValue]::Repr($Name)) is not a resource type or a provider namespace", 'give one such as Microsoft.Storage/storageAccounts, or Microsoft.Storage for all its types')
    }
    return [pscustomobject]@{ Namespace = $namespace; Type = $rest }
}

function Get-LdoAzurePolicyProvider {
    # Internal: a resource provider with its resource types and their aliases, from Resource
    # Manager's providers API at the tenant, through az rest.
    [OutputType([object])]
    param([Parameter(Mandatory)][string]$Namespace)

    Write-LdoLog -Level INFO -Message "Azure Policy aliases: reading the provider $Namespace."
    $output = & az rest --method get --url "/providers/$Namespace" --uri-parameters 'api-version=2021-04-01' '$expand=resourceTypes/aliases' -o json 2>&1
    $failed = $LASTEXITCODE -ne 0
    $said = @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() }) -join ' '
    if ($failed -and $said -match 'NotFound|Not Found|InvalidResourceNamespace') {
        throw [LdoPolicyError]::new("no resource provider $Namespace", "check the namespace's spelling, such as Microsoft.Network")
    }
    Assert-LdoLastExitCode -Operation "az rest (the providers API, for $Namespace)"
    $text = @($output | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n"
    try {
        return @(ConvertFrom-LdoJson -Content $text)[0]
    }
    catch {
        throw [LdoPolicyError]::new("the providers API gave $Namespace as text that is not JSON: $($_.Exception.Message)")
    }
}

function Get-LdoAzurePolicyAliasCatalogue {
    # Internal: the resource types named (each a type, or a namespace for all its types), with
    # their aliases, each provider read once.
    [OutputType([object])]
    param([Parameter(Mandatory)][string[]]$Type)

    $wanted = [ordered]@{}
    $spelt = @{}
    foreach ($name in $Type) {
        $split = Split-LdoAzurePolicyType -Name $name
        $key = $split.Namespace.ToLowerInvariant()
        if (-not $wanted.Contains($key)) {
            $wanted[$key] = [System.Collections.Generic.List[string]]::new()
            $spelt[$key] = $split.Namespace
        }
        $wanted[$key].Add($(if ($split.Type) { "$($split.Namespace)/$($split.Type)" } else { '' }))
    }
    $catalogue = [LdoPolicyCatalogue]::new()
    foreach ($key in $wanted.Keys) {
        $provider = Get-LdoAzurePolicyProvider -Namespace $spelt[$key]
        $chosen = [string[]]@($wanted[$key] | Where-Object { $_ })
        $whole = $chosen.Count -lt $wanted[$key].Count
        $found = [LdoPolicyCatalogue]::FromProvider($provider, $(if ($whole) { [string[]]@() } else { $chosen }))
        $names = @($found | ForEach-Object { $_.Name.ToLowerInvariant() })
        $missing = @($chosen | Where-Object { $_.ToLowerInvariant() -cnotin $names })
        if ($missing.Count -gt 0) {
            throw [LdoPolicyError]::new("no resource type $($missing -join ', ')", 'the types of a provider are listed by giving its namespace alone')
        }
        foreach ($item in $found) { $catalogue.Add($item) }
    }
    return $catalogue
}

# -------------------------------------------------------------------------------------------------
# Commands
# -------------------------------------------------------------------------------------------------

function Get-LdoAzurePolicyAlias {
    <#
    .SYNOPSIS
        Lists the aliases of Azure resource types, the names a policy rule reads properties by,
        or saves them to a file for Test-LdoAzurePolicyDefinition and Invoke-LdoAzurePolicyTest.

    .DESCRIPTION
        Reads each provider from Resource Manager's providers API ($expand=resourceTypes/aliases)
        at the tenant, through az rest, so it needs a signed-in Azure CLI and no subscription. A
        type (Microsoft.Storage/storageAccounts) gives that type; a namespace alone
        (Microsoft.Network) gives all its types.

        Each alias reads the property at its path for the latest API version (its defaultPath),
        as Azure does when it scans existing resources. With -SavePath they are added to the file
        (made if missing), replacing any type of the same name and keeping the rest, in the shape
        the ldo CLI's ldo azure policy aliases --save writes: the file also records whether each
        type takes tags and a location, which decides what a rule in Indexed mode evaluates.
        Keep it beside your tests and commit it: a change to it is a change Microsoft made.

        The only command here that reads from Azure. The twin of ldo azure policy aliases.

    .PARAMETER Type
        Resource types, such as Microsoft.Storage/storageAccounts, or a provider's namespace, such
        as Microsoft.Storage, for all its types.

    .PARAMETER SavePath
        Add them to this file (made if missing) instead of listing them.

    .EXAMPLE
        Get-LdoAzurePolicyAlias -Type Microsoft.Storage/storageAccounts, Microsoft.Network -SavePath ./tests/aliases.json

    .EXAMPLE
        Get-LdoAzurePolicyAlias -Type Microsoft.KeyVault/vaults | Where-Object Alias -Match purge

    .OUTPUTS
        System.Management.Automation.PSCustomObject: ResourceType, Alias, Path and Modifiable for
        each alias; nothing with -SavePath.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][ValidateNotNullOrEmpty()][string[]]$Type,
        [string]$SavePath
    )

    foreach ($name in $Type) { [void](Split-LdoAzurePolicyType -Name $name) }
    Assert-LdoCommand -Name 'az'
    $catalogue = Get-LdoAzurePolicyAliasCatalogue -Type $Type
    if ($SavePath) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SavePath)
        $existing = if ([System.IO.File]::Exists($full)) { Read-LdoAzurePolicyCatalogue -Path $SavePath } else { [LdoPolicyCatalogue]::new() }
        $merged = $existing.Merged($catalogue)
        $folder = [System.IO.Path]::GetDirectoryName($full)
        if ($folder -and -not [System.IO.Directory]::Exists($folder)) { [void][System.IO.Directory]::CreateDirectory($folder) }
        # As Python writes it in text mode: json.dumps(indent=2) and a line break, each the
        # platform's own.
        $text = ([LdoPolicyValue]::Json($merged.ToDocument(), 2, 0) + "`n").Replace("`n", [Environment]::NewLine)
        [System.IO.File]::WriteAllText($full, $text, [System.Text.UTF8Encoding]::new($false))
        Write-LdoLog -Level SUCCESS -Message "Azure Policy aliases: saved $($catalogue.Types.Count) resource type(s) and $($catalogue.AliasCount()) alias(es) to $SavePath."
        return
    }
    foreach ($item in $catalogue.Types.Values) {
        foreach ($alias in $item.Aliases.Values) {
            [pscustomobject][ordered]@{
                ResourceType = $item.Name
                Alias = $alias.Name
                Path = $alias.Path
                Modifiable = $alias.Modifiable
            }
        }
    }
}

function Test-LdoAzurePolicyDefinition {
    <#
    .SYNOPSIS
        Evaluates an Azure Policy definition against resources offline: what Azure would do to
        each, and why.

    .DESCRIPTION
        Evaluates in Azure's order: the effect, read from its parameter (Disabled stops there);
        the mode (Indexed evaluates only types that take tags and a location); whether the rule
        applies to the resource (its type, name and kind conditions, as Microsoft's applicability
        rules give); then the rule itself. The outcome for each resource is the effect Azure
        applies (Deny, Audit, Modify, Append, AuditIfNotExists, DeployIfNotExists, DenyAction,
        Manual), compliant, not_applicable, Disabled, or failed when a function fails (substring
        past the end, int('ten')), which Azure answers by denying the request.

        The definition can be the whole definition (as the portal exports it, as az policy
        definition show gives it, or as a policy library keeps it), its properties, or its rule
        alone, in JSON or YAML. Each resource is as Resource Manager returns it, and needs its
        type; give its id too when the rule reads resourceGroup(), subscription() or fullName, or
        looks for related resources.

        A rule's aliases are read from files Get-LdoAzurePolicyAlias -SavePath writes (or the ldo
        CLI's ldo azure policy aliases --save), so nothing is read from Azure. AuditIfNotExists and
        DeployIfNotExists look for a related resource of details.type among those given with
        -RelatedPath or -Related: under the resource for a child or an extension type, else in
        its resource group or subscription. Parameter values come from their defaults, a file,
        and -Parameter, last wins, checked against each parameter's type and allowed values.

        Acts on each result is true when Azure would act on the resource: any outcome but
        compliant, not_applicable and Disabled. The twin of ldo azure policy eval: both meet the
        shared cases in tests/shared/policy-eval.json.

    .PARAMETER Path
        The definition file, JSON or YAML.

    .PARAMETER Definition
        The definition already read (ConvertFrom-LdoJson, a hashtable, ConvertFrom-Json), in any
        of its shapes, in place of -Path.

    .PARAMETER ResourcePath
        A file of resources: one, a list of them, or az's {"value": [...]}, in JSON or YAML.

    .PARAMETER Resource
        Resources already read, or piped in (az resource list -o json | ConvertFrom-Json).

    .PARAMETER Parameter
        Parameter values by name, typed as the definition wants them: @{ effect = 'Deny'; ports = @('22', '3389') }.

    .PARAMETER ParameterPath
        Parameter values in a file: names and values, or Azure's parameter file shape.

    .PARAMETER AliasPath
        Files of aliases, as Get-LdoAzurePolicyAlias -SavePath writes them.

    .PARAMETER Alias
        Aliases already read, in the shape of the file.

    .PARAMETER RelatedPath
        A file of the resources an IfNotExists effect looks for.

    .PARAMETER Related
        Those resources already read.

    .PARAMETER Explain
        Give each condition evaluated in Trace: where in the rule, the value it compared, its
        result and its line and column in the definition's file.

    .PARAMETER Now
        The time utcNow() gives: a date or text such as 2026-12-01T10:00:00Z. Default: now.

    .EXAMPLE
        Test-LdoAzurePolicyDefinition -Path ./deny-public-storage.json -ResourcePath ./storage.json -AliasPath ./aliases.json -Parameter @{ effect = 'Deny' }

    .EXAMPLE
        az resource list -g rg-app -o json | ConvertFrom-Json | Test-LdoAzurePolicyDefinition -Path ./require-tag.json -AliasPath ./aliases.json | Where-Object Acts

    .EXAMPLE
        (Test-LdoAzurePolicyDefinition -Path ./require-tag.yaml -ResourcePath ./rg.json -AliasPath ./aliases.json -Explain).Trace | Format-Table Path, Result, Value, Where

    .OUTPUTS
        System.Management.Automation.PSCustomObject: Definition, Resource, ResourceType, Effect,
        Outcome, Acts, Reason, ResourceAfter (as Append or Modify leaves the resource), Related
        (what made an IfNotExists effect compliant) and Trace for each resource.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][string]$Path,
        [object]$Definition,
        [Parameter(Position = 1)][string]$ResourcePath,
        [Parameter(ValueFromPipeline)][object[]]$Resource,
        [System.Collections.IDictionary]$Parameter,
        [string]$ParameterPath,
        [string[]]$AliasPath = @(),
        [object[]]$Alias = @(),
        [string]$RelatedPath,
        [object[]]$Related = @(),
        [switch]$Explain,
        [object]$Now
    )

    begin {
        if ([bool]$Path -eq ($null -ne $Definition)) {
            throw 'Test-LdoAzurePolicyDefinition: give the definition with -Path or with -Definition, one of them.'
        }
        $read = if ($Path) { Read-LdoAzurePolicyDefinition -Path $Path } else { [LdoPolicyDefinition]::FromDocument([LdoPolicyValue]::Plain($Definition), '', 'definition', $null) }
        $given = [LdoPolicyValue]::NewMap()
        if ($ParameterPath) {
            $values = [LdoPolicyDefinition]::Given((Read-LdoAzurePolicyDocument -Path $ParameterPath).Document, $ParameterPath)
            foreach ($key in $values.Keys) { $given[$key] = $values[$key] }
        }
        if ($Parameter) {
            foreach ($key in $Parameter.Keys) { $given[[string]$key] = [LdoPolicyValue]::Plain($Parameter[$key]) }
        }
        $settings = [LdoPolicySettings]::new($read.Resolve($given), (Read-LdoAzurePolicyCatalogue -Path $AliasPath -Document $Alias), (ConvertTo-LdoAzurePolicyNow -Now $Now))
        $relatedResources = [System.Collections.Generic.List[object]]::new()
        if ($RelatedPath) { foreach ($item in @(Read-LdoAzurePolicyResource -Path $RelatedPath)) { $relatedResources.Add($item) } }
        for ($number = 0; $number -lt $Related.Count; $number++) {
            $relatedResources.Add([LdoPolicyResource]::FromJson([LdoPolicyValue]::Plain($Related[$number]), "related resource $($number + 1)"))
        }
        $settings.Related = $relatedResources.ToArray()
        $settings.Explain = [bool]$Explain
        $evaluated = 0
        $acted = 0
        $piped = 0
    }

    process {
        foreach ($item in $Resource) {
            $piped++
            $result = [LdoPolicyRun]::Evaluate($read, [LdoPolicyResource]::FromJson([LdoPolicyValue]::Plain($item), "resource $piped"), $settings)
            $evaluated++
            if ($result.Acts()) { $acted++ }
            $result.ToObject()
        }
    }

    end {
        if ($ResourcePath) {
            # Not $resource: the -Resource parameter's type would take the name.
            foreach ($loaded in @(Read-LdoAzurePolicyResource -Path $ResourcePath)) {
                $result = [LdoPolicyRun]::Evaluate($read, $loaded, $settings)
                $evaluated++
                if ($result.Acts()) { $acted++ }
                $result.ToObject()
            }
        }
        if ($evaluated -eq 0) {
            throw 'Test-LdoAzurePolicyDefinition: there are no resources to evaluate; give them with -ResourcePath, -Resource or the pipeline.'
        }
        $level = if ($acted) { 'WARN' } else { 'INFO' }
        Write-LdoLog -Level $level -Message "Azure Policy: $($read.Name): $evaluated resource(s), $acted that Azure would act on."
    }
}

function Get-LdoAzurePolicyFileOrder {
    # Internal: the files under a folder with these extensions, to any depth, each shown under
    # the folder as given, in the order Python sorts their paths (by their parts, ordinally).
    [OutputType([System.Collections.Generic.SortedDictionary[string, string]])]
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Shown, [Parameter(Mandatory)][string[]]$Extension)

    $files = [System.Collections.Generic.SortedDictionary[string, string]]::new([System.StringComparer]::Ordinal)
    foreach ($file in [System.IO.Directory]::EnumerateFiles($Folder, '*', [System.IO.SearchOption]::AllDirectories)) {
        if ([System.IO.Path]::GetExtension($file).ToLowerInvariant() -cnotin $Extension) { continue }
        $relative = [System.IO.Path]::GetRelativePath($Folder, $file)
        $parts = $relative.Split([char[]]@([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar))
        $files[($parts -join [char]0)] = [System.IO.Path]::Join($Shown.TrimEnd('/', '\'), $relative)
    }
    return , $files
}

function Find-LdoAzurePolicyDefinitionFile {
    # Internal: every definition file given, or under a folder given (.json, .yaml and .yml, to
    # any depth), in Python's order of path parts, each named from the path given.
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string[]]$Path)

    $found = [System.Collections.Generic.List[string]]::new()
    foreach ($given in $Path) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($given)
        if ([System.IO.Directory]::Exists($full)) {
            $files = Get-LdoAzurePolicyFileOrder -Folder $full -Shown $given -Extension '.json', '.yaml', '.yml'
            foreach ($file in $files.Values) { $found.Add($file) }
        }
        elseif ([System.IO.File]::Exists($full)) {
            $found.Add($given)
        }
        else {
            throw [LdoPolicyError]::new("$given is neither a file nor a folder")
        }
    }
    if ($found.Count -eq 0) { throw [LdoPolicyError]::new('no definition files (.json, .yaml or .yml) were found') }
    return $found.ToArray()
}

function Find-LdoAzurePolicyTestFile {
    # Internal: every test file under a folder, by its name in lower case; an error for two
    # files of one name, since neither could be matched to a definition.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string]$Folder)

    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
    if (-not [System.IO.Directory]::Exists($full)) { throw [LdoPolicyError]::new("$Folder is not a folder of test files") }
    $files = Get-LdoAzurePolicyFileOrder -Folder $full -Shown $Folder -Extension '.yaml', '.yml'
    $found = @{}
    foreach ($file in $files.Values) {
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($file).ToLowerInvariant()
        if ($found.ContainsKey($stem)) {
            throw [LdoPolicyError]::new("$($found[$stem]) and $file have one name, so neither can be matched to a definition", "a definition is named by its file: give each test file its definition's name")
        }
        $found[$stem] = $file
    }
    return $found
}

function Read-LdoAzurePolicySuite {
    # Internal: each definition with its cases, read from the test file of its name. A definition
    # that cannot be read, has no tests, or whose tests have problems carries them.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][string[]]$Path, [Parameter(Mandatory)][string]$TestPath)

    $tests = Find-LdoAzurePolicyTestFile -Folder $TestPath
    foreach ($file in $Path) {
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($file)
        try {
            $tested = [LdoPolicyTested]::new((Read-LdoAzurePolicyDefinition -Path $file), $file)
        }
        catch [LdoPolicyError] {
            $tested = [LdoPolicyTested]::new($null, $file)
            $tested.Problems.Add($_.Exception.Reason)
        }
        $testFile = $tests[$stem.ToLowerInvariant()]
        if ($null -eq $testFile) {
            $tested.Problems.Add("no test file named $stem.yaml under $TestPath")
        }
        elseif ($null -ne $tested.Definition) {
            $tested.Tests = $testFile
            try {
                $places = Get-LdoYamlPlace -Content (Read-LdoAzurePolicyText -Path $testFile).TrimStart([char]0xFEFF)
                $document = $null
                if ($places.Documents.Count -gt 0) { $document = $places.Documents[0] }
                [LdoPolicySuite]::ReadCases($tested, $document, $places, $testFile)
            }
            catch {
                $tested.Problems.Add("${testFile}: $($_.Exception.Message)")
            }
        }
        $tested
    }
}

function Invoke-LdoAzurePolicyTest {
    <#
    .SYNOPSIS
        Tests Azure Policy definitions offline: each case's resource in, the outcome it expects
        out.

    .DESCRIPTION
        Each definition's test file (a YAML file of its name, anywhere under the tests folder)
        lists cases, each a resource as Resource Manager returns it, any parameter values,
        related resources and the outcome expected: an effect, compliant, not_applicable or
        failed. Every case is evaluated as Test-LdoAzurePolicyDefinition evaluates, and passes
        when its outcome is the one expected. A definition with no test file fails, and so does
        anything wrong in a test file, with its line and column.

        The aliases are read from aliases.json in the tests folder when it is there, or from
        -AliasPath. Each failure is logged as a warning, then a line counting them all, as an
        error when any failed; a failed case carries its trace. Every result is given first, so
        a pipeline can decide on them: Where-Object { -not $_.Passed }. The test files are the ldo CLI's (ldo azure policy test), so one policy
        library is tested by either.

    .PARAMETER Path
        Definition files, or folders of them, searched to any depth. Default: definitions.

    .PARAMETER TestPath
        The folder of test files. Default: tests.

    .PARAMETER Case
        Only the cases of this name (in any case).

    .PARAMETER AliasPath
        Files of aliases, as Get-LdoAzurePolicyAlias -SavePath writes them. Default: aliases.json
        in the tests folder, when it is there.

    .PARAMETER Now
        The time utcNow() gives: a date or text such as 2026-12-01T10:00:00Z. Default: now.

    .EXAMPLE
        Invoke-LdoAzurePolicyTest -Path ./library/definitions -TestPath ./tests/definitions -AliasPath ./tests/aliases.json

    .EXAMPLE
        if (Invoke-LdoAzurePolicyTest -Path ./definitions | Where-Object { -not $_.Passed }) { throw 'a policy test failed' }

    .OUTPUTS
        System.Management.Automation.PSCustomObject: Definition, Case, Expect, Outcome, Passed,
        Detail, Where and Trace for each case, and for each problem found.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][ValidateNotNullOrEmpty()][string[]]$Path = @('definitions'),
        [ValidateNotNullOrEmpty()][string]$TestPath = 'tests',
        [string]$Case,
        [string[]]$AliasPath = @(),
        [object]$Now
    )

    $files = Find-LdoAzurePolicyDefinitionFile -Path $Path
    $suite = @(Read-LdoAzurePolicySuite -Path $files -TestPath $TestPath)
    if ($AliasPath.Count -eq 0) {
        $default = Join-Path $TestPath 'aliases.json'
        if (Test-Path -LiteralPath $default -PathType Leaf) { $AliasPath = @($default) }
    }
    $catalogue = Read-LdoAzurePolicyCatalogue -Path $AliasPath
    $moment = ConvertTo-LdoAzurePolicyNow -Now $Now
    $passed = 0
    $failed = 0
    foreach ($tested in $suite) {
        $results = [System.Collections.Generic.List[object]]::new()
        foreach ($problem in $tested.Problems) {
            $results.Add([LdoPolicySuite]::Record($tested.Named(), '', '', '', $false, $problem, '', $null))
        }
        if ($null -ne $tested.Definition) {
            foreach ($item in $tested.Cases) {
                if ($Case -and $item.Name.ToLowerInvariant() -cne $Case.ToLowerInvariant()) { continue }
                $results.Add([LdoPolicySuite]::RunCase($tested.Definition, $item, $catalogue, $moment))
            }
        }
        foreach ($result in $results) {
            if ($result.Passed) { $passed++ }
            else {
                $failed++
                $named = if ($result.Case) { "$($result.Definition): $($result.Case)" } else { $result.Definition }
                $found = if ($result.Outcome) { "expected $($result.Expect), got $($result.Outcome): " } else { '' }
                $at = if ($result.Where) { "$($result.Where): " } else { '' }
                Write-LdoLog -Level WARN -Message "Azure Policy test: ${at}${named}: ${found}$($result.Detail)"
            }
            $result
        }
    }
    $level = if ($failed) { 'ERROR' } else { 'SUCCESS' }
    Write-LdoLog -Level $level -Message "Azure Policy tests: $($suite.Count) definition(s): $passed passed, $failed failed."
}
