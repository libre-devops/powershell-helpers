Set-StrictMode -Version Latest

# Consumption Logic App workflow tooling: the offline half checks a definition against the
# contract the platform enforces, and the online half asks Azure to validate it without deploying.
#
# The contract these commands encode is not taste, it is what the resource provider rejects:
#
#   * A definition arrives in one of three shapes. The designer's code view gives
#     {"definition": {...}, "parameters": {...}}; an ARM resource GET gives
#     {"properties": {"definition": {...}}, ...}; a template carries the bare definition. A
#     workflow definition has no top-level "definition" or "properties" key of its own, so the
#     unwrap is unambiguous.
#   * A wrapper's "parameters" block holds VALUES. A bare definition's top-level "parameters" is
#     its DECLARATIONS. Reading one as the other is the classic round-trip trap, and it is why
#     Get-LdoLogicAppParameterStatus reports the shape it matched alongside its verdict.
#   * Every parameter the definition DECLARES needs a value by deploy time, or the engine returns
#     InvalidTemplate, "The value for the workflow parameter 'x' ... is not provided". $connections
#     is the exception a deployment tool generates; SecureString and SecureObject should arrive as
#     inputs so the secret never lands in the definition.
#   * A native Workflow dispatch action's TARGET is validated at PUT time (NestedWorkflowNotFound),
#     so a workflow invoking a sibling has to deploy after it. Get-LdoLogicAppDeployOrder derives
#     that ordering from the definitions themselves.

# -------------------------------------------------------------------------------------------------
# Workflow Definition Language expressions
# -------------------------------------------------------------------------------------------------
#
# The twin of the ldo CLI's microsoft.logicapps.expressions, held to the same cases
# (tests/shared/wdl-expressions.json). A string value in a definition is an expression when it
# starts with @ (@@ writes a literal @), and holds one anywhere as @{...} (@@{ writes a literal
# @{). Azure refuses to save a workflow holding an expression it cannot read, or one calling a
# function the language does not have; Problems finds both offline, and a function Microsoft has
# deprecated.
#
# An expression is calls, text in single quotes ('' is a quote), numbers, true, false and null,
# then any indexing: body('Read')?['id'], item().name. The functions are those of Microsoft's
# reference, read in any case, as the engine reads them. A Terraform template's unrendered
# ${...}, blanked to LDO_TOKEN (ConvertTo-LdoLogicAppTokenSafeJson), is taken as a value: what it
# renders to cannot be known. Positions count characters as Python does, a pair of surrogates as
# one, so a message names the same character as the ldo CLI's.

class LdoLogicAppExpressionError : System.FormatException {
    # An expression that cannot be read: why, and where, counting from 1 in its text; 0 when the
    # fault is the whole of it.
    [string]$Reason
    [int]$Position

    LdoLogicAppExpressionError([string]$reason, [int]$position) : base($reason) {
        $this.Reason = $reason
        $this.Position = $position
    }
}

class LdoLogicAppLiteral {
    # Text, a number, true, false or null, as written in the expression.
    [object]$Value

    LdoLogicAppLiteral([object]$value) {
        $this.Value = $value
    }
}

class LdoLogicAppCall {
    # A function call, such as body('Read').
    [string]$Name
    [object[]]$Arguments

    LdoLogicAppCall([string]$name, [object[]]$arguments) {
        $this.Name = $name
        $this.Arguments = $arguments
    }
}

class LdoLogicAppIndex {
    # base['key'] or base.key; with ? (Safe), null rather than an error when there is no such key.
    [object]$Base
    [object]$Key
    [bool]$Safe

    LdoLogicAppIndex([object]$base, [object]$key, [bool]$safe) {
        $this.Base = $base
        $this.Key = $key
        $this.Safe = $safe
    }
}

class LdoLogicAppProblem {
    # What Azure would make of an expression: an error it refuses, or a warning.
    [string]$Severity
    [string]$Rule
    [string]$Message

    LdoLogicAppProblem([string]$severity, [string]$rule, [string]$message) {
        $this.Severity = $severity
        $this.Rule = $rule
        $this.Message = $message
    }
}

class LdoLogicAppSegment {
    # A part of a string value: an expression, or literal text.
    [bool]$IsExpression
    [string]$Text

    LdoLogicAppSegment([bool]$isExpression, [string]$text) {
        $this.IsExpression = $isExpression
        $this.Text = $text
    }
}

class LdoLogicAppToken {
    # A word of an expression: its kind (string, number, name or op), as written, and where it
    # starts, from 1.
    [string]$Kind
    [string]$Text
    [int]$Position

    LdoLogicAppToken([string]$kind, [string]$text, [int]$position) {
        $this.Kind = $kind
        $this.Text = $text
        $this.Position = $position
    }
}

class LdoLogicAppParser {
    # A recursive descent over the tokens: a call or a literal, then any indexing.
    [System.Collections.Generic.List[LdoLogicAppToken]]$Tokens
    [int]$Next
    [int]$End

    LdoLogicAppParser([System.Collections.Generic.List[LdoLogicAppToken]]$tokens, [int]$length) {
        $this.Tokens = $tokens
        $this.Next = 0
        $this.End = $length + 1
    }

    [bool] Done() {
        return $this.Next -ge $this.Tokens.Count
    }

    # The next token's text, or '' when there is none.
    [string] Peek() {
        if ($this.Done()) { return '' }
        return $this.Tokens[$this.Next].Text
    }

    # The next token, which must be one of $wanted (said as the message says it).
    [LdoLogicAppToken] Take([string]$wanted) {
        if ($this.Done()) { throw [LdoLogicAppExpressionError]::new("it ends where $wanted is needed", $this.End) }
        $token = $this.Tokens[$this.Next]
        $this.Next++
        return $token
    }

    [void] Expect([string]$text, [string]$wanted) {
        $token = $this.Take($wanted)
        if ($token.Text -cne $text) { throw [LdoLogicAppExpressionError]::new("$wanted is needed, not `"$($token.Text)`"", $token.Position) }
    }

    [object] Expression() {
        $node = $this.Primary()
        while (@('[', '?[', '.', '?.') -ccontains $this.Peek()) {
            $operator = $this.Take('an index').Text
            $indexKey = $null
            if ($operator -ceq '[' -or $operator -ceq '?[') {
                $indexKey = $this.Expression()
                $this.Expect(']', '"]"')
            }
            else {
                $property = $this.Take('a property name')
                if ($property.Kind -cne 'name') {
                    throw [LdoLogicAppExpressionError]::new("a property name is needed after `"$operator`", not `"$($property.Text)`"", $property.Position)
                }
                $indexKey = [LdoLogicAppLiteral]::new($property.Text)
            }
            $node = [LdoLogicAppIndex]::new($node, $indexKey, $operator[0] -eq '?')
        }
        return $node
    }

    [object] Primary() {
        $token = $this.Take('a value')
        if ($token.Kind -ceq 'string') {
            return [LdoLogicAppLiteral]::new($token.Text.Substring(1, $token.Text.Length - 2).Replace("''", "'"))
        }
        if ($token.Kind -ceq 'number') { return [LdoLogicAppLiteral]::new([LdoLogicAppExpression]::Number($token.Text)) }
        if ($token.Kind -cne 'name') { throw [LdoLogicAppExpressionError]::new("a value is needed, not `"$($token.Text)`"", $token.Position) }
        if ($this.Peek() -cne '(') { return $this.BareName($token) }
        [void]$this.Take('"("')
        $given = [System.Collections.Generic.List[object]]::new()
        if ($this.Peek() -cne ')') {
            $given.Add($this.Expression())
            while ($this.Peek() -ceq ',') {
                [void]$this.Take('","')
                $given.Add($this.Expression())
            }
        }
        $this.Expect(')', '")" or ","')
        return [LdoLogicAppCall]::new($token.Text, $given.ToArray())
    }

    # true, false, null or a template's token: the only names that are values without brackets.
    [object] BareName([LdoLogicAppToken]$token) {
        if ($token.Text -ceq 'true') { return [LdoLogicAppLiteral]::new($true) }
        if ($token.Text -ceq 'false') { return [LdoLogicAppLiteral]::new($false) }
        if ($token.Text -ceq 'null') { return [LdoLogicAppLiteral]::new($null) }
        if ($token.Text.Contains([LdoLogicAppExpression]::Mark)) { return [LdoLogicAppLiteral]::new($token.Text) }
        $word = $token.Text
        throw [LdoLogicAppExpressionError]::new("$word is not a value: a function is called with brackets, $word(...)", $token.Position)
    }
}

class LdoLogicAppExpression {
    # Reading expressions, and what Azure would refuse of them.

    # What an unrendered ${...} becomes (ConvertTo-LdoLogicAppTokenSafeJson).
    static [string]$Mark = 'LDO_TOKEN'

    # Every function in Microsoft's reference of the language's functions
    # (learn.microsoft.com/azure/logic-apps/expression-functions-reference).
    static [string[]]$Functions = @(
        'action', 'actions', 'add', 'addDays', 'addHours', 'addMinutes', 'addProperty',
        'addSeconds', 'addToTime', 'and', 'array', 'base64', 'base64ToBinary', 'base64ToJson',
        'base64ToString', 'binary', 'body', 'bool', 'chunk', 'coalesce', 'concat', 'contains',
        'convertFromUtc', 'convertTimeZone', 'convertToUtc', 'createArray', 'dataUri',
        'dataUriToBinary', 'dataUriToString', 'dateDifference', 'dayOfMonth', 'dayOfWeek',
        'dayOfYear', 'decimal', 'decodeBase64', 'decodeDataUri', 'decodeUriComponent',
        'decodeXmlName', 'decodeXmlValue', 'div', 'empty', 'encodeBase64', 'encodeUriComponent',
        'encodeXmlName', 'encodeXmlValue', 'endsWith', 'equals', 'first', 'float',
        'formatDateTime', 'formatNumber', 'formatTimeSpan', 'formDataMultiValues',
        'formDataValue', 'getFutureTime', 'getPastTime', 'greater', 'greaterOrEquals', 'guid',
        'if', 'indexOf', 'int', 'intersection', 'isFloat', 'isInt', 'item', 'items',
        'iterationIndexes', 'join', 'json', 'last', 'lastIndexOf', 'length', 'less',
        'lessOrEquals', 'listCallbackUrl', 'max', 'mergeObjects', 'min', 'mod', 'mul',
        'multipartBody', 'not', 'nthIndexOf', 'or', 'outputs', 'parameters', 'parse',
        'parseDateTime', 'pow', 'rand', 'range', 'removeProperty', 'replace', 'result',
        'reverse', 'setProperty', 'skip', 'slice', 'sort', 'split', 'startOfDay', 'startOfHour',
        'startOfMonth', 'startsWith', 'string', 'strongEquals', 'sub', 'substring',
        'subtractFromTime', 'take', 'ticks', 'toLower', 'toUpper', 'trigger', 'triggerBody',
        'triggerFormDataMultiValues', 'triggerFormDataValue', 'triggerMultipartBody',
        'triggerOutputs', 'trim', 'trimByteOrderMark', 'union', 'uriComponent',
        'uriComponentToBinary', 'uriComponentToString', 'uriHost', 'uriPath', 'uriPathAndQuery',
        'uriPort', 'uriQuery', 'uriScheme', 'utcNow', 'variables', 'workflow', 'xml', 'xpath',
        # Shorthand for body() and outputs(), in the reference until it was rewritten, and still
        # in workflows the designer wrote then.
        'actionBody', 'actionOutputs'
    )

    # Deprecated, with the function the reference says to use instead.
    static [System.Collections.Specialized.OrderedDictionary]$Deprecated = [ordered]@{
        'decodeBase64' = 'base64ToString'
        'parse' = 'json'
    }

    static [System.Collections.Generic.HashSet[string]]$Known = [LdoLogicAppExpression]::Lowered([LdoLogicAppExpression]::Functions)

    static [regex]$TokenPattern = [regex]::new(
        "\G(?:(?<string>'(?:[^']|'')*')" +
        '|(?<number>-?(?:\d+(?:\.\d+)?|\.\d+))' +
        '|(?<name>[A-Za-z_][A-Za-z0-9_]*)' +
        '|(?<op>\?\[|\?\.|[(),\[\].]))')

    static [System.Collections.Generic.HashSet[string]] Lowered([string[]]$names) {
        $lowered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($name in $names) { [void]$lowered.Add([LdoLogicAppExpression]::AsciiLower($name)) }
        return $lowered
    }

    # Whether the text, a string value in a definition, holds an expression.
    static [bool] IsExpression([string]$text) {
        return ($text.StartsWith('@', [System.StringComparison]::Ordinal) -and -not $text.StartsWith('@@', [System.StringComparison]::Ordinal)) -or
        $text.Contains('@{')
    }

    # The expression (without its @ or @{}) as a tree of LdoLogicAppLiteral, LdoLogicAppCall and
    # LdoLogicAppIndex; an LdoLogicAppExpressionError saying where, when it cannot be read.
    static [object] Parse([string]$text) {
        $parser = [LdoLogicAppParser]::new([LdoLogicAppExpression]::Tokens($text), [LdoLogicAppExpression]::Points($text, $text.Length))
        $node = $parser.Expression()
        if (-not $parser.Done()) {
            $token = $parser.Tokens[$parser.Next]
            throw [LdoLogicAppExpressionError]::new("`"$($token.Text)`" follows the end of it", $token.Position)
        }
        return $node
    }

    static [System.Collections.Generic.List[LdoLogicAppToken]] Tokens([string]$text) {
        $found = [System.Collections.Generic.List[LdoLogicAppToken]]::new()
        $at = 0
        while ($true) {
            while ($at -lt $text.Length -and [LdoLogicAppExpression]::IsSpace($text[$at])) { $at++ }
            if ($at -eq $text.Length) { break }
            $match = [LdoLogicAppExpression]::TokenPattern.Match($text, $at)
            if (-not $match.Success) {
                $shown = [string]$text[$at]
                if ([char]::IsSurrogatePair($text, $at)) { $shown = $text.Substring($at, 2) }
                throw [LdoLogicAppExpressionError]::new("`"$shown`" is not part of the language", [LdoLogicAppExpression]::Points($text, $at) + 1)
            }
            $kind = 'op'
            foreach ($group in 'string', 'number', 'name') {
                if ($match.Groups[$group].Success) {
                    $kind = $group
                    break
                }
            }
            $found.Add([LdoLogicAppToken]::new($kind, $match.Value, [LdoLogicAppExpression]::Points($text, $at) + 1))
            $at += $match.Length
        }
        if ($found.Count -eq 0) { throw [LdoLogicAppExpressionError]::new('it is empty', 0) }
        return $found
    }

    # Whitespace as Python's str.isspace has it, which takes the separators U+001C to U+001F too.
    static [bool] IsSpace([char]$character) {
        return [char]::IsWhiteSpace($character) -or ([int]$character -ge 0x1C -and [int]$character -le 0x1F)
    }

    # A number as written: a whole one exactly, one with a point as a double.
    static [object] Number([string]$text) {
        $culture = [System.Globalization.CultureInfo]::InvariantCulture
        try {
            if ($text.Contains('.')) { return [double]::Parse($text, $culture) }
            $whole = [System.Numerics.BigInteger]::Parse($text, $culture)
            if ($whole -ge [long]::MinValue -and $whole -le [long]::MaxValue) { return [long]$whole }
            return $whole
        }
        catch [System.FormatException] {
            return $text # digits .NET does not read as a number: the value is not needed to check
        }
    }

    # How many characters come before the index, a pair of surrogates one, as Python counts them.
    static [int] Points([string]$text, [int]$index) {
        if ($text -cnotmatch '[\ud800-\udfff]') { return $index }
        $count = $index
        for ($i = 1; $i -lt $index; $i++) {
            if ([char]::IsLowSurrogate($text[$i]) -and [char]::IsHighSurrogate($text[$i - 1])) { $count-- }
        }
        return $count
    }

    # The text in parts: an expression, or literal text. @expression is one expression, @@ at the
    # start writes a literal @, and @{...} holds one anywhere (@@{ writes a literal @{). Text in
    # quotes inside may hold braces. An @{ never closed is an LdoLogicAppExpressionError.
    static [LdoLogicAppSegment[]] Segments([string]$text) {
        $ordinal = [System.StringComparison]::Ordinal
        if ($text.StartsWith('@@', $ordinal)) { return @([LdoLogicAppSegment]::new($false, $text.Substring(1))) }
        if ($text.StartsWith('@', $ordinal) -and -not $text.StartsWith('@{', $ordinal)) {
            return @([LdoLogicAppSegment]::new($true, $text.Substring(1)))
        }
        $parts = [System.Collections.Generic.List[LdoLogicAppSegment]]::new()
        $literal = [System.Text.StringBuilder]::new()
        $at = 0
        $start = $text.IndexOf('@{', $at, $ordinal)
        while ($start -ge 0) {
            if ($start -gt 0 -and $text[$start - 1] -eq '@') {
                # @@{ is a literal @{
                [void]$literal.Append($text, $at, [Math]::Max(0, $start - 1 - $at)).Append('@{')
                $at = $start + 2
            }
            else {
                [void]$literal.Append($text, $at, $start - $at)
                if ($literal.Length -gt 0) {
                    $parts.Add([LdoLogicAppSegment]::new($false, $literal.ToString()))
                    [void]$literal.Clear()
                }
                $end = [LdoLogicAppExpression]::ClosingBrace($text, $start + 2)
                $parts.Add([LdoLogicAppSegment]::new($true, $text.Substring($start + 2, $end - $start - 2)))
                $at = $end + 1
            }
            $start = $text.IndexOf('@{', $at, $ordinal)
        }
        [void]$literal.Append($text, $at, $text.Length - $at)
        if ($literal.Length -gt 0) { $parts.Add([LdoLogicAppSegment]::new($false, $literal.ToString())) }
        return $parts.ToArray()
    }

    # Where the } closing an @{ is: the first outside text in quotes. The language has no braces
    # of its own, so one before it is a fault Parse names.
    static [int] ClosingBrace([string]$text, [int]$from) {
        $quoted = $false
        for ($i = $from; $i -lt $text.Length; $i++) {
            if ($text[$i] -eq "'") { $quoted = -not $quoted } # '' inside text closes and reopens it
            elseif (-not $quoted -and $text[$i] -eq '}') { return $i }
        }
        throw [LdoLogicAppExpressionError]::new('its @{ is never closed with }', [LdoLogicAppExpression]::Points($text, $from - 1))
    }

    # Every function call in the tree, outermost first.
    static [LdoLogicAppCall[]] CallsIn([object]$node) {
        $found = [System.Collections.Generic.List[LdoLogicAppCall]]::new()
        [LdoLogicAppExpression]::AddCalls($node, $found)
        return $found.ToArray()
    }

    static [void] AddCalls([object]$node, [System.Collections.Generic.List[LdoLogicAppCall]]$found) {
        if ($node -is [LdoLogicAppCall]) {
            $found.Add($node)
            foreach ($argument in $node.Arguments) { [LdoLogicAppExpression]::AddCalls($argument, $found) }
        }
        elseif ($node -is [LdoLogicAppIndex]) {
            [LdoLogicAppExpression]::AddCalls($node.Base, $found)
            [LdoLogicAppExpression]::AddCalls($node.Key, $found)
        }
    }

    # What Azure would refuse in the expressions a string value holds: one it cannot read, a
    # function the language does not have (naming the one meant); and warn of a deprecated
    # function. A value holding a template's token that cannot be read is passed over: what the
    # token renders to may make it whole.
    static [LdoLogicAppProblem[]] Problems([string]$text) {
        $parts = $null
        try {
            $parts = [LdoLogicAppExpression]::Segments($text)
        }
        catch [LdoLogicAppExpressionError] {
            if ($text.Contains([LdoLogicAppExpression]::Mark)) { return @() }
            return @([LdoLogicAppExpression]::Unreadable($text, 0, [LdoLogicAppExpression]::Cause($_.Exception)))
        }
        $ordinal = [System.StringComparison]::Ordinal
        $whole = $text.StartsWith('@', $ordinal) -and -not ($text.StartsWith('@{', $ordinal) -or $text.StartsWith('@@', $ordinal))
        $found = [System.Collections.Generic.List[LdoLogicAppProblem]]::new()
        foreach ($part in $parts) {
            if (-not $part.IsExpression) { continue }
            if ($whole) { $found.AddRange([LdoLogicAppExpression]::ExpressionProblems($part.Text, '@' + $part.Text, 1)) }
            else { $found.AddRange([LdoLogicAppExpression]::ExpressionProblems($part.Text, '@{' + $part.Text + '}', 2)) }
        }
        return $found.ToArray()
    }

    static [LdoLogicAppProblem[]] ExpressionProblems([string]$expression, [string]$shown, [int]$offset) {
        $node = $null
        try {
            $node = [LdoLogicAppExpression]::Parse($expression)
        }
        catch [LdoLogicAppExpressionError] {
            if ($expression.Contains([LdoLogicAppExpression]::Mark)) { return @() }
            return @([LdoLogicAppExpression]::Unreadable($shown, $offset, [LdoLogicAppExpression]::Cause($_.Exception)))
        }
        $found = [System.Collections.Generic.List[LdoLogicAppProblem]]::new()
        foreach ($call in [LdoLogicAppExpression]::CallsIn($node)) {
            $problem = [LdoLogicAppExpression]::FunctionProblem($call.Name)
            if ($null -ne $problem) { $found.Add($problem) }
        }
        return $found.ToArray()
    }

    # What Azure would make of a call to the function: an error when the language has no such
    # function (naming the one meant), a warning when it is deprecated, and null otherwise, or
    # when a template's token names it.
    static [LdoLogicAppProblem] FunctionProblem([string]$name) {
        $lowered = [LdoLogicAppExpression]::AsciiLower($name)
        if (-not [LdoLogicAppExpression]::Known.Contains($lowered)) {
            if ($name.Contains([LdoLogicAppExpression]::Mark)) { return $null }
            $message = "$($name)() is not a function the workflow definition language has"
            $meant = [LdoLogicAppExpression]::Closest($name, [LdoLogicAppExpression]::Functions)
            if ($null -ne $meant) { $message += ": did you mean $($meant)()?" }
            return [LdoLogicAppProblem]::new('error', 'expression-unknown-function', $message)
        }
        foreach ($old in [LdoLogicAppExpression]::Deprecated.get_Keys()) {
            if ([LdoLogicAppExpression]::AsciiLower($old) -ceq $lowered) {
                $instead = [LdoLogicAppExpression]::Deprecated[$old]
                return [LdoLogicAppProblem]::new('warning', 'expression-deprecated', "$($name)() is deprecated: use $($instead)() instead")
            }
        }
        return $null
    }

    # An expression that cannot be read, as written ($shown, the expression starting $offset
    # characters into it), and where: a long one is shown around the fault.
    static [LdoLogicAppProblem] Unreadable([string]$shown, [int]$offset, [LdoLogicAppExpressionError]$fault) {
        if ($fault.Position -eq 0) {
            return [LdoLogicAppProblem]::new('error', 'expression-syntax', "cannot read $($shown): $($fault.Reason)")
        }
        $at = $fault.Position + $offset
        $message = "cannot read $([LdoLogicAppExpression]::Around($shown, $at)): $($fault.Reason) (character $at)"
        return [LdoLogicAppProblem]::new('error', 'expression-syntax', $message)
    }

    # The text if it is short; else the 60 characters around the position, marked as part of more
    # with ..., characters counted as Python counts them.
    static [string] Around([string]$shown, [int]$position) {
        $characters = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $shown.Length; $i++) {
            if ([char]::IsSurrogatePair($shown, $i)) {
                $characters.Add($shown.Substring($i, 2))
                $i++
            }
            else {
                $characters.Add([string]$shown[$i])
            }
        }
        if ($characters.Count -le 60) { return $shown }
        $start = [Math]::Max(0, $position - 40)
        $end = [Math]::Min($characters.Count, $start + 60)
        $before = if ($start -gt 0) { '...' } else { '' }
        $after = if ($end -lt $characters.Count) { '...' } else { '' }
        return $before + [string]::Join('', $characters.ToArray(), $start, $end - $start) + $after
    }

    # The name the word was most likely meant to be: the same but for case, else within a few
    # letters (a third of its length, at least one), the first of the nearest; null when none is
    # that close. The Json module's LdoJsonSchema.Close, and the ldo CLI's core.util.closest.
    static [object] Closest([string]$word, [string[]]$names) {
        $lowered = [LdoLogicAppExpression]::CodePoints([LdoLogicAppExpression]::AsciiLower($word))
        $best = $null
        $nearest = [Math]::Max(1, [Math]::Floor($lowered.Count / 3)) + 1
        foreach ($candidate in $names) {
            $distance = [LdoLogicAppExpression]::Distance($lowered, [LdoLogicAppExpression]::CodePoints([LdoLogicAppExpression]::AsciiLower($candidate)))
            if ($distance -lt $nearest) {
                $best = $candidate
                $nearest = $distance
            }
        }
        return $best
    }

    # The text with A to Z in lower case and nothing else changed, as the engine reads names.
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

    # The exception thrown, under the MethodInvocationException PowerShell wraps around one thrown
    # from a method a method called.
    static [System.Exception] Cause([System.Exception]$exception) {
        while ($exception -is [System.Management.Automation.MethodInvocationException] -and $null -ne $exception.InnerException) {
            $exception = $exception.InnerException
        }
        return $exception
    }

    # Each string in the definition's triggers, actions and outputs that holds an expression, as
    # pairs of its path in the definition and the string. An action's description and metadata
    # are notes, not evaluated, so are passed over.
    static [System.Collections.Generic.List[object[]]] Values([object]$definition) {
        $found = [System.Collections.Generic.List[object[]]]::new()
        if ($definition -isnot [System.Collections.IDictionary]) { return $found }
        foreach ($section in 'triggers', 'actions') {
            if ($definition.Contains($section) -and $definition[$section] -is [System.Collections.IDictionary]) {
                [LdoLogicAppExpression]::AddSteps($definition[$section], [object[]]@($section), $found)
            }
        }
        if ($definition.Contains('outputs')) { [LdoLogicAppExpression]::AddStrings($definition['outputs'], [object[]]@('outputs'), $found) }
        return $found
    }

    # The expressions of each trigger or action, and of the actions inside a loop, a condition
    # and its else, a switch's cases and default, and a scope.
    static [void] AddSteps([System.Collections.IDictionary]$steps, [object[]]$path, [System.Collections.Generic.List[object[]]]$found) {
        foreach ($name in @($steps.get_Keys())) {
            $step = $steps[$name]
            if ($step -isnot [System.Collections.IDictionary]) { continue }
            foreach ($stepKey in @($step.get_Keys())) {
                $value = $step[$stepKey]
                $place = [LdoLogicAppExpression]::Extended([LdoLogicAppExpression]::Extended($path, $name), $stepKey)
                if ($stepKey -ceq 'description' -or $stepKey -ceq 'metadata') { continue }
                if ($stepKey -ceq 'else' -or $stepKey -ceq 'default') {
                    [LdoLogicAppExpression]::AddBranch($value, $place, $found)
                }
                elseif ($stepKey -ceq 'cases' -and $value -is [System.Collections.IDictionary]) {
                    foreach ($case in @($value.get_Keys())) {
                        [LdoLogicAppExpression]::AddBranch($value[$case], [LdoLogicAppExpression]::Extended($place, $case), $found)
                    }
                }
                elseif ($stepKey -ceq 'actions' -and $value -is [System.Collections.IDictionary]) {
                    [LdoLogicAppExpression]::AddSteps($value, $place, $found)
                }
                else {
                    [LdoLogicAppExpression]::AddStrings($value, $place, $found)
                }
            }
        }
    }

    static [void] AddBranch([object]$branch, [object[]]$path, [System.Collections.Generic.List[object[]]]$found) {
        if ($branch -isnot [System.Collections.IDictionary]) { return }
        foreach ($branchKey in @($branch.get_Keys())) {
            $value = $branch[$branchKey]
            $place = [LdoLogicAppExpression]::Extended($path, $branchKey)
            if ($branchKey -ceq 'actions' -and $value -is [System.Collections.IDictionary]) {
                [LdoLogicAppExpression]::AddSteps($value, $place, $found)
            }
            else {
                [LdoLogicAppExpression]::AddStrings($value, $place, $found)
            }
        }
    }

    static [void] AddStrings([object]$value, [object[]]$path, [System.Collections.Generic.List[object[]]]$found) {
        if ($value -is [string]) {
            if ([LdoLogicAppExpression]::IsExpression($value)) {
                $pair = [object[]]::new(2)
                $pair[0] = $path
                $pair[1] = $value
                $found.Add($pair)
            }
        }
        elseif ($value -is [System.Collections.IDictionary]) {
            foreach ($valueKey in @($value.get_Keys())) {
                [LdoLogicAppExpression]::AddStrings($value[$valueKey], [LdoLogicAppExpression]::Extended($path, [string]$valueKey), $found)
            }
        }
        elseif ($value -is [System.Collections.IList]) {
            for ($i = 0; $i -lt $value.Count; $i++) {
                [LdoLogicAppExpression]::AddStrings($value[$i], [LdoLogicAppExpression]::Extended($path, $i), $found)
            }
        }
    }

    # A path with one more step: a new array, as + would flatten a step that is a list.
    static [object[]] Extended([object[]]$path, [object]$step) {
        $longer = [object[]]::new($path.Count + 1)
        $path.CopyTo($longer, 0)
        $longer[$path.Count] = $step
        return $longer
    }

    # The path to a value in the definition, written as Get-LdoJsonValue reads one: alert.severity,
    # or alert["odd.key"] for a key a plain name cannot spell, and [0] for an item.
    static [string] Subject([object[]]$path) {
        $written = ''
        foreach ($step in $path) {
            if ($step -isnot [string]) {
                $written = $written + '[' + $step + ']'
            }
            elseif ($step -cmatch '\A[^.\[\]\s"'']+\z') {
                if ($written) { $written = $written + '.' + $step } else { $written = $step }
            }
            else {
                $written = $written + '["' + $step.Replace('\', '\\').Replace('"', '\"') + '"]'
            }
        }
        return $written
    }
}

# -------------------------------------------------------------------------------------------------
# Private helpers
# -------------------------------------------------------------------------------------------------

function Test-LdoLogicAppMember {
    <#
    .SYNOPSIS
        Returns true when an object carries the named property.

    .DESCRIPTION
        Set-StrictMode -Version Latest turns a missing-property read into a terminating error, so
        every optional property access in this module goes through this check first.

    .PARAMETER InputObject
        The object to inspect. A null input always returns false.

    .PARAMETER Name
        The property name to look for.

    .EXAMPLE
        if (Test-LdoLogicAppMember -InputObject $doc -Name 'definition') { $doc.definition }

    .OUTPUTS
        System.Boolean
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    if ($null -eq $InputObject) { return $false }
    if ($InputObject -is [hashtable]) { return $InputObject.ContainsKey($Name) }

    # Enumerate the property objects rather than reading .Name off the collection: on a primitive
    # the collection is empty, and StrictMode turns that member access into a terminating error.
    return (@($InputObject.PSObject.Properties | ForEach-Object { $_.Name }) -contains $Name)
}

function ConvertTo-LdoLogicAppTokenSafeJson {
    <#
    .SYNOPSIS
        Blanks Terraform template tokens so a .json.tftpl can be parsed as JSON.

    .DESCRIPTION
        A templatefile source is not valid JSON while it still carries ${token} placeholders.
        Replacing each with a safe literal lets the SHAPE be checked (parameter names,
        declarations, trigger names) without rendering. Logic App workflow expressions use the
        @{...} form, so ${...} is unambiguously a Terraform token here.

        WHERE the token sits decides the substitution, which is why this scans rather than running
        a regex. A token inside a JSON string ("inputs": "${x}") becomes bare text, but one
        standing alone in value position ("interval": ${x}, the shape a number or a jsonencode
        result takes) has to gain quotes or the result is not parseable. The scanner also tracks
        escapes and brace nesting, so a token containing braces is still matched as one unit.

        A token in value position is read back as a string regardless of what it would really
        render to. That is fine for the shape checks this module performs, but it means this is not
        a substitute for rendering when a VALUE matters.

        With -SameLength each token is blanked with as many characters as it has (line breaks
        kept), and $${ is left as written, so every line and column is the file's: for placing
        what is said of a value, not for reading it.

    .PARAMETER Json
        The raw file or string content.

    .PARAMETER SameLength
        Blank each token character for character, keeping every line and column where it was.

    .EXAMPLE
        ConvertTo-LdoLogicAppTokenSafeJson -Json (Get-Content -Raw ./workflow.json.tftpl)

    .OUTPUTS
        System.String
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Json,

        [switch]$SameLength
    )

    $builder = [System.Text.StringBuilder]::new($Json.Length)
    $inString = $false
    $index = 0

    while ($index -lt $Json.Length) {
        $character = $Json[$index]

        if ($inString) {
            # A backslash escape carries its next character verbatim, so a \" never ends the string.
            if ($character -eq '\' -and $index + 1 -lt $Json.Length) {
                [void]$builder.Append($character).Append($Json[$index + 1])
                $index += 2
                continue
            }
            if ($character -eq '"') {
                $inString = $false
                [void]$builder.Append($character)
                $index++
                continue
            }
        }
        elseif ($character -eq '"') {
            $inString = $true
            [void]$builder.Append($character)
            $index++
            continue
        }

        # $${ is an escaped literal in templatefile: it renders as ${ and is not a token.
        if ($character -eq '$' -and $index + 2 -lt $Json.Length -and $Json[$index + 1] -eq '$' -and $Json[$index + 2] -eq '{') {
            [void]$builder.Append($(if ($SameLength) { '$${' } else { '${' }))
            $index += 3
            continue
        }

        if ($character -eq '$' -and $index + 1 -lt $Json.Length -and $Json[$index + 1] -eq '{') {
            $depth = 0
            $scan = $index + 1
            while ($scan -lt $Json.Length) {
                if ($Json[$scan] -eq '{') { $depth++ }
                elseif ($Json[$scan] -eq '}') {
                    $depth--
                    if ($depth -eq 0) { break }
                }
                $scan++
            }

            if ($scan -lt $Json.Length -and $SameLength) {
                # As many characters as the token, a pair of surrogates one, as columns count them.
                $blank = [System.Text.StringBuilder]::new()
                for ($at = $index; $at -le $scan; $at++) {
                    if ($Json[$at] -eq "`n") { [void]$blank.Append("`n") }
                    elseif (-not ([char]::IsLowSurrogate($Json[$at]) -and $at -gt $index -and [char]::IsHighSurrogate($Json[$at - 1]))) { [void]$blank.Append('_') }
                }
                $written = $blank.ToString()
                if (-not $inString) { $written = '"' + $written.Substring(1, $written.Length - 2) + '"' }
                [void]$builder.Append($written)
                $index = $scan + 1
                continue
            }
            if ($scan -lt $Json.Length) {
                # Inside a string the marker is bare; in value position it needs its own quotes.
                [void]$builder.Append($(if ($inString) { 'LDO_TOKEN' } else { '"LDO_TOKEN"' }))
                $index = $scan + 1
                continue
            }
        }

        [void]$builder.Append($character)
        $index++
    }

    return $builder.ToString()
}

function Resolve-LdoLogicAppDocument {
    <#
    .SYNOPSIS
        Loads a Logic App document from a path or a JSON string.

    .DESCRIPTION
        Accepts either a file path or raw JSON, tolerates unrendered Terraform tokens, and returns
        the parsed object together with the original text (the text matters: sibling dispatch
        detection reads it directly).

    .PARAMETER Path
        Path to a .json or .json.tftpl file.

    .PARAMETER Json
        Raw JSON content.

    .EXAMPLE
        Resolve-LdoLogicAppDocument -Path ./raw/workflow.json

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json
    )

    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "Logic App definition file not found: '$Path'."
        }
        $source = (Resolve-Path -LiteralPath $Path).Path
        $text = Get-Content -Raw -LiteralPath $source
    }
    else {
        $source = '<string>'
        $text = $Json
    }

    if ([string]::IsNullOrWhiteSpace($text)) {
        throw "Logic App definition source '$source' is empty."
    }

    $probe = ConvertTo-LdoLogicAppTokenSafeJson -Json $text
    try {
        $parsed = $probe | ConvertFrom-Json -Depth 100
    }
    catch {
        throw "Logic App definition source '$source' is not parseable as JSON: $($_.Exception.Message)"
    }

    return [pscustomobject]@{
        Source = $source
        Text = $text
        Parsed = $parsed
    }
}

function Get-LdoLogicAppMemberValue {
    <#
    .SYNOPSIS
        Reads a member off either a hashtable or a PSCustomObject.

    .DESCRIPTION
        Private. Definitions arrive as PSCustomObject from ConvertFrom-Json, but callers may hand in
        hashtables, so member access is normalised in one place rather than at every reader.

    .PARAMETER InputObject
        The object to read from.

    .PARAMETER Name
        The member name.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)][AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )

    if (-not (Test-LdoLogicAppMember -InputObject $InputObject -Name $Name)) { return $null }
    if ($InputObject -is [hashtable]) { return $InputObject[$Name] }
    return $InputObject.PSObject.Properties[$Name].Value
}

function Get-LdoLogicAppActionNode {
    <#
    .SYNOPSIS
        Yields every action in a definition, however deeply nested.

    .DESCRIPTION
        Private. Workflow Definition Language nests actions inside containers: a Scope, a Foreach and
        an Until each carry their own 'actions'; an If carries 'actions' plus 'else.actions'; a Switch
        carries 'cases.<name>.actions' plus 'default.actions'. Anything that reads only the top level
        sees a fraction of the workflow, which is precisely how a whole-text search ends up standing
        in for a structural walk and reporting things that are not there.

    .PARAMETER Actions
        The actions collection to walk.

    .PARAMETER Prefix
        Internal. The path accumulated so far, so a nested action is reported by its full path.

    .EXAMPLE
        Get-LdoLogicAppActionNode -Actions $definition.actions | Where-Object { $_.Action.type -eq 'Workflow' }

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter()][AllowNull()]$Actions,
        [Parameter()][string]$Prefix = ''
    )

    if ($null -eq $Actions) { return }

    $names = if ($Actions -is [hashtable]) { @($Actions.Keys) }
    else { @($Actions.PSObject.Properties | ForEach-Object { $_.Name }) }

    foreach ($name in $names) {
        $action = Get-LdoLogicAppMemberValue -InputObject $Actions -Name $name
        if ($null -eq $action) { continue }

        $path = if ($Prefix) { "$Prefix/$name" } else { $name }

        [pscustomobject]@{
            Name = $name
            Path = $path
            Action = $action
        }

        # Every shape that can hold nested actions. 'else' and 'default' are quoted because they are
        # PowerShell keywords, and unquoted member access on them is a parse hazard.
        $containers = [System.Collections.Generic.List[object]]::new()
        $nested = Get-LdoLogicAppMemberValue -InputObject $action -Name 'actions'
        if ($null -ne $nested) { $containers.Add($nested) }

        foreach ($branch in @('else', 'default')) {
            $node = Get-LdoLogicAppMemberValue -InputObject $action -Name $branch
            if ($null -ne $node) {
                $branchActions = Get-LdoLogicAppMemberValue -InputObject $node -Name 'actions'
                if ($null -ne $branchActions) { $containers.Add($branchActions) }
            }
        }

        $cases = Get-LdoLogicAppMemberValue -InputObject $action -Name 'cases'
        if ($null -ne $cases) {
            $caseNames = if ($cases -is [hashtable]) { @($cases.Keys) }
            else { @($cases.PSObject.Properties | ForEach-Object { $_.Name }) }
            foreach ($caseName in $caseNames) {
                $case = Get-LdoLogicAppMemberValue -InputObject $cases -Name $caseName
                $caseActions = Get-LdoLogicAppMemberValue -InputObject $case -Name 'actions'
                if ($null -ne $caseActions) { $containers.Add($caseActions) }
            }
        }

        foreach ($container in $containers) {
            Get-LdoLogicAppActionNode -Actions $container -Prefix $path
        }
    }
}

function Test-LdoLogicAppTokenAt {
    <#
    .SYNOPSIS
        Returns true when a value, or a key on the way to it, is an unrendered Terraform token.

    .DESCRIPTION
        Internal. Nothing can be said of what a ${token} renders to until it is rendered, so a
        schema problem at one is passed over. The definition is the token-safe one, where each
        token reads as LDO_TOKEN (ConvertTo-LdoLogicAppTokenSafeJson).

    .PARAMETER Definition
        The definition, as ConvertFrom-LdoJson reads it.

    .PARAMETER Path
        The keys and item numbers leading to the value.

    .EXAMPLE
        Test-LdoLogicAppTokenAt -Definition $definition -Path @('actions', 'Wait', 'inputs')

    .OUTPUTS
        System.Boolean
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()][object]$Definition,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Path
    )

    $node = $Definition
    foreach ($step in $Path) {
        if ($step -is [string] -and $step.Contains('LDO_TOKEN')) { return $true }
        if ($node -is [System.Collections.IDictionary] -and $step -is [string] -and $node.Contains($step)) { $node = $node[$step] }
        elseif ($node -is [System.Collections.IList] -and $step -isnot [string] -and [int]$step -lt $node.Count) { $node = $node[$step] }
        else { return $false }
    }
    return $node -is [string] -and $node.Contains('LDO_TOKEN')
}

function Read-LdoLogicAppDefinition {
    <#
    .SYNOPSIS
        Reads an export's definition as the Json module reads JSON, to check and place what is in it.

    .DESCRIPTION
        Internal. ConvertFrom-Json turns text that looks like a date into a DateTime and keeps no
        order a check can rely on, so the checks that name a value (expressions, the schema) read
        the export again with ConvertFrom-LdoJson: keys in order, strings as written, each
        Terraform token as LDO_TOKEN. It is read with -Repair, so text ConvertFrom-Json took (a
        comment, a trailing comma) is still checked, but then nothing is placed.

        Returns the definition, the keys leading to it in a file of the export's shape, and what
        Get-LdoLogicAppPlace needs to place a value, worked out once, when first asked.

    .PARAMETER Export
        The export, as ConvertFrom-LdoLogicAppExport returns it.

    .EXAMPLE
        $read = Read-LdoLogicAppDefinition -Export (ConvertFrom-LdoLogicAppExport -Path ./export.json)

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$Export
    )

    $document = @(ConvertFrom-LdoJson -Content (ConvertTo-LdoLogicAppTokenSafeJson -Json $Export.Text) -Repair)[0]
    # Where the definition sits in a file of each shape.
    $at = [object[]]@()
    if ($Export.Shape -eq 'ArmResource') { $at = [object[]]@('properties', 'definition') }
    elseif ($Export.Shape -eq 'CodeView') { $at = [object[]]@('definition') }
    $definition = $document
    foreach ($step in $at) { $definition = $definition[$step] }

    return [pscustomobject]@{
        Source = $Export.Source
        Text = $Export.Text
        Definition = $definition
        At = $at
        Places = $null
        Placed = $false
    }
}

function Get-LdoLogicAppPlace {
    <#
    .SYNOPSIS
        Returns the line and column of a value in a definition, in the file as written.

    .DESCRIPTION
        Internal. The file is read for places once, with each Terraform token blanked character
        for character, so every line and column is the file's own. Returns nothing when the value
        cannot be placed: a token across lines inside a string, or text that is not strict JSON.

    .PARAMETER Read
        The definition, as Read-LdoLogicAppDefinition returns it.

    .PARAMETER Path
        The keys and item numbers leading to the value in the definition.

    .PARAMETER Key
        Place the value's key rather than the value.

    .EXAMPLE
        $line, $column = Get-LdoLogicAppPlace -Read $read -Path @('actions', 'Send', 'type')

    .OUTPUTS
        System.Int32
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][object]$Read,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Path,
        [switch]$Key
    )

    if (-not $Read.Placed) {
        $Read.Placed = $true
        try { $Read.Places = Get-LdoJsonPlace -Content (ConvertTo-LdoLogicAppTokenSafeJson -Json $Read.Text -SameLength) }
        catch { Write-LdoLog -Level DEBUG -Message "'$($Read.Source)': cannot place what is found: $($_.Exception.Message)" }
    }
    if ($null -eq $Read.Places) { return }
    $full = [System.Collections.Generic.List[object]]::new([object[]]$Read.At)
    $full.AddRange($Path)
    return $Read.Places.At($full.ToArray(), [bool]$Key)
}

function Get-LdoLogicAppExpressionProblem {
    <#
    .SYNOPSIS
        Returns what Azure would refuse of the expressions in a definition, placed in the file.

    .DESCRIPTION
        Internal: the expression half of Test-LdoLogicAppDefinition, the twin of the ldo CLI's
        logicapps.checks.expression_findings. Every string in the triggers, actions (however
        nested) and outputs that holds an expression is read (Test-LdoLogicAppExpression), and
        each problem is named by the value's path in the definition and placed at it. An
        action's description and metadata are notes, not evaluated, so are passed over.

    .PARAMETER Read
        The definition, as Read-LdoLogicAppDefinition returns it.

    .EXAMPLE
        Get-LdoLogicAppExpressionProblem -Read (Read-LdoLogicAppDefinition -Export $export)

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$Read
    )

    foreach ($pair in [LdoLogicAppExpression]::Values($Read.Definition)) {
        foreach ($problem in [LdoLogicAppExpression]::Problems($pair[1])) {
            $place = @(Get-LdoLogicAppPlace -Read $Read -Path $pair[0])
            [pscustomobject]@{
                Severity = if ($problem.Severity -ceq 'error') { 'Error' } else { 'Warning' }
                Rule = $problem.Rule
                Message = "$([LdoLogicAppExpression]::Subject($pair[0])): $($problem.Message)"
                Line = if ($place.Count -eq 2) { $place[0] } else { $null }
                Column = if ($place.Count -eq 2) { $place[1] } else { $null }
            }
        }
    }
}

function Get-LdoLogicAppSchemaProblem {
    <#
    .SYNOPSIS
        Returns what a definition breaks of a JSON Schema, placed in the file.

    .DESCRIPTION
        Internal: the -Schema half of Test-LdoLogicAppDefinition, the twin of the ldo CLI's
        logicapps.checks.schema_findings. Each problem is placed at the line and column of the
        value or key at fault in the file as written, Terraform tokens and all. A value a token
        has yet to fill in is passed over.

    .PARAMETER Read
        The definition, as Read-LdoLogicAppDefinition returns it.

    .PARAMETER Schema
        The schema, as Read-LdoJsonSchema returns it.

    .EXAMPLE
        Get-LdoLogicAppSchemaProblem -Read $read -Schema (Read-LdoJsonSchema -Path (Get-LdoLogicAppSchema))

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$Read,
        [Parameter(Mandatory)][object]$Schema
    )

    foreach ($problem in $Schema.Check($Read.Definition)) {
        if (Test-LdoLogicAppTokenAt -Definition $Read.Definition -Path $problem.Path) { continue }
        $place = @(Get-LdoLogicAppPlace -Read $Read -Path $problem.Path -Key:$problem.Key)
        [pscustomobject]@{
            Severity = if ($problem.Severity -ceq 'error') { 'Error' } else { 'Warning' }
            Rule = $problem.Rule
            Message = $problem.Message
            Line = if ($place.Count -eq 2) { $place[0] } else { $null }
            Column = if ($place.Count -eq 2) { $place[1] } else { $null }
        }
    }
}

# -------------------------------------------------------------------------------------------------
# Shape detection and unwrapping
# -------------------------------------------------------------------------------------------------

function ConvertFrom-LdoLogicAppExport {
    <#
    .SYNOPSIS
        Unwraps a Logic App export into its definition, wrapper parameter values and connections.

    .DESCRIPTION
        Detects which of the three shapes Azure hands you the document is in and returns the parts
        separated, so callers never have to guess whether a "parameters" block holds values or
        declarations:

          CodeView       {"definition": {...}, "parameters": {...}}          designer code view
          ArmResource    {"properties": {"definition": {...}}, ...}          az rest / Export template
          BareDefinition {"$schema": ..., "triggers": ..., "actions": ...}   a template file

        ParameterValues is populated only for the two wrapped shapes. A bare definition carries no
        values at all, and treating its declarations as values is the trap this command exists to
        remove.

    .PARAMETER Path
        Path to a .json or .json.tftpl file. Unrendered ${tokens} are tolerated.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .EXAMPLE
        ConvertFrom-LdoLogicAppExport -Path ./raw/logic-soc-router.json | Select-Object Shape

    .EXAMPLE
        (ConvertFrom-LdoLogicAppExport -Path ./export.json).ParameterValues.PSObject.Properties.Name

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json
    )

    process {
        $doc = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            Resolve-LdoLogicAppDocument -Path $Path
        }
        else {
            Resolve-LdoLogicAppDocument -Json $Json
        }

        $parsed = $doc.Parsed

        if ((Test-LdoLogicAppMember -InputObject $parsed -Name 'properties') -and
            (Test-LdoLogicAppMember -InputObject $parsed.properties -Name 'definition')) {
            $shape = 'ArmResource'
            $definition = $parsed.properties.definition
            $values = if (Test-LdoLogicAppMember -InputObject $parsed.properties -Name 'parameters') { $parsed.properties.parameters } else { $null }
        }
        elseif (Test-LdoLogicAppMember -InputObject $parsed -Name 'definition') {
            $shape = 'CodeView'
            $definition = $parsed.definition
            $values = if (Test-LdoLogicAppMember -InputObject $parsed -Name 'parameters') { $parsed.parameters } else { $null }
        }
        else {
            $shape = 'BareDefinition'
            $definition = $parsed
            $values = $null
        }

        $name = $null
        if (Test-LdoLogicAppMember -InputObject $parsed -Name 'name') { $name = $parsed.name }
        elseif ($doc.Source -ne '<string>') { $name = [System.IO.Path]::GetFileNameWithoutExtension($doc.Source) -replace '\.json$', '' }

        Write-LdoLog -Level DEBUG -Message "Resolved '$($doc.Source)' as shape '$shape'."

        return [pscustomobject]@{
            Source = $doc.Source
            Name = $name
            Shape = $shape
            Definition = $definition
            ParameterValues = $values
            Declarations = if (Test-LdoLogicAppMember -InputObject $definition -Name 'parameters') { $definition.parameters } else { $null }
            Text = $doc.Text
        }
    }
}

# -------------------------------------------------------------------------------------------------
# Offline validation
# -------------------------------------------------------------------------------------------------

function Get-LdoLogicAppParameterStatus {
    <#
    .SYNOPSIS
        Reports whether each parameter a definition declares will have a value at deploy time.

    .DESCRIPTION
        For every declared parameter, works out which of the four sources satisfies it and returns
        one record per parameter. A parameter is satisfied by any of:

          * being $connections, which a deployment tool generates from its connections input,
          * a defaultValue on the declaration itself,
          * a value carried by the pasted wrapper (the two wrapped shapes only, never a bare
            definition, whose top-level parameters block is declarations),
          * a name passed to -SuppliedParameter, standing in for a deployment tool's own
            parameters input.

        SecureString and SecureObject are deliberately never satisfied by the wrapper: a secret
        should arrive as an input so it stays out of the definition, the plan and the state.

        Anything left unsatisfied is rejected by the engine at deploy time with InvalidTemplate,
        "The value for the workflow parameter ... is not provided".

    .PARAMETER Path
        Path to a .json or .json.tftpl file. Unrendered ${tokens} are tolerated.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .PARAMETER SuppliedParameter
        Names supplied out of band, for example through a Terraform module's parameters input.

    .PARAMETER UnsatisfiedOnly
        Return only the parameters that will fail, which is what a gate wants.

    .EXAMPLE
        Get-LdoLogicAppParameterStatus -Path ./templates/handler.json.tftpl -UnsatisfiedOnly

    .EXAMPLE
        Get-LdoLogicAppParameterStatus -Path ./export.json -SuppliedParameter review, tenant_id

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json,

        [string[]]$SuppliedParameter = @(),

        [switch]$UnsatisfiedOnly
    )

    process {
        $export = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            ConvertFrom-LdoLogicAppExport -Path $Path
        }
        else {
            ConvertFrom-LdoLogicAppExport -Json $Json
        }

        if ($null -eq $export.Declarations) {
            Write-LdoLog -Level DEBUG -Message "'$($export.Source)' declares no parameters."
            return
        }

        $wrapperNames = @()
        if ($null -ne $export.ParameterValues) {
            $wrapperNames = @($export.ParameterValues.PSObject.Properties | ForEach-Object { $_.Name })
        }

        foreach ($declaration in $export.Declarations.PSObject.Properties) {
            $name = $declaration.Name
            $type = if (Test-LdoLogicAppMember -InputObject $declaration.Value -Name 'type') { $declaration.Value.type } else { $null }
            $isSecure = $type -in @('SecureString', 'SecureObject')
            $hasDefault = Test-LdoLogicAppMember -InputObject $declaration.Value -Name 'defaultValue'
            $inWrapper = $wrapperNames -contains $name
            $inSupplied = $SuppliedParameter -contains $name

            if ($name -eq '$connections') {
                $satisfied = $true
                $satisfiedBy = 'Generated'
                $reason = 'generated by the deployment tool from its connections input'
            }
            elseif ($inSupplied) {
                $satisfied = $true
                $satisfiedBy = 'SuppliedParameter'
                $reason = 'supplied out of band as a deployment tool input'
            }
            elseif ($hasDefault) {
                $satisfied = $true
                $satisfiedBy = 'DefaultValue'
                $reason = 'the declaration carries a defaultValue'
            }
            elseif ($inWrapper -and -not $isSecure) {
                $satisfied = $true
                $satisfiedBy = 'Wrapper'
                $reason = "the pasted $($export.Shape) wrapper carries a value"
            }
            elseif ($inWrapper -and $isSecure) {
                $satisfied = $false
                $satisfiedBy = 'None'
                $reason = 'secure type: the wrapper value is ignored on purpose, supply it as an input so the secret stays out of the definition'
            }
            elseif ($export.Shape -eq 'BareDefinition') {
                $satisfied = $false
                $satisfiedBy = 'None'
                $reason = 'no defaultValue, and a bare definition has no wrapper to take a value from'
            }
            else {
                $satisfied = $false
                $satisfiedBy = 'None'
                $reason = "no defaultValue, and the $($export.Shape) wrapper carries no value for it"
            }

            $record = [pscustomobject]@{
                Source = $export.Source
                Workflow = $export.Name
                Shape = $export.Shape
                Name = $name
                Type = $type
                IsSecure = $isSecure
                HasDefault = $hasDefault
                InWrapper = $inWrapper
                InSupplied = $inSupplied
                Satisfied = $satisfied
                SatisfiedBy = $satisfiedBy
                Reason = $reason
            }

            if ($UnsatisfiedOnly -and $satisfied) { continue }
            $record
        }
    }
}

function Get-LdoLogicAppSchema {
    <#
    .SYNOPSIS
        Gives the path of Logic Apps' workflow definition schema, corrected, as this module ships it.

    .DESCRIPTION
        Microsoft's JSON Schema of the Workflow Definition Language (2016-06-01), the schema every
        definition's $schema names, has not changed since 2018: it refuses much the runtime takes
        (values in lower case, an expression where it wants a number) and misses mistakes it
        should find (the actions inside loops, conditions, switches and scopes). This module ships
        it corrected, the same file as the ldo CLI's (ldo logicapp schema), with Microsoft's MIT
        notice in its $comment.

        Give the path to -SchemaPath on Test-LdoJson or Test-LdoYaml to check a bare definition,
        use Test-LdoLogicAppDefinition -Schema for an exported one, or copy the file for an
        editor. Nothing touches the network.

    .EXAMPLE
        Test-LdoJson -Path ./dist/router.json -SchemaPath (Get-LdoLogicAppSchema)

    .EXAMPLE
        Copy-Item -LiteralPath (Get-LdoLogicAppSchema) -Destination ./wdl.schema.json

    .OUTPUTS
        System.String
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return (Join-Path $PSScriptRoot 'workflow-definition.schema.json')
}

function Test-LdoLogicAppExpression {
    <#
    .SYNOPSIS
        Checks the Workflow Definition Language expressions a string value holds, offline.

    .DESCRIPTION
        A string value in a Logic App definition is an expression when it starts with @ (@@
        writes a literal @), and holds one anywhere as @{...} (@@{ writes a literal @{). Azure
        refuses to save a workflow holding an expression it cannot read, or one calling a function
        the language does not have. This finds both without deploying anything, naming the
        function meant, and warns of a function Microsoft has deprecated.

        Returns a finding for each problem, with the Value, its Severity (error or warning), Rule
        (expression-syntax, expression-unknown-function or expression-deprecated) and Message;
        nothing for a value with nothing wrong. With -Quiet it returns true when there is no error
        (with -Strict, no warning either).

        Function names are read in any case, as the engine reads them. An unrendered Terraform
        token reads as LDO_TOKEN, as ConvertFrom-LdoLogicAppExport gives it, and is taken as a
        value: an expression it leaves unreadable is passed over, as what it renders to may make
        it whole. Test-LdoLogicAppDefinition runs this over every trigger, action and output.

        The twin of the ldo CLI's microsoft.logicapps.expressions.problems, held to the same cases.

    .PARAMETER Value
        One or more string values from a definition, from the pipeline too.

    .PARAMETER Quiet
        Return true or false instead of the findings: false when any is an error.

    .PARAMETER Strict
        With -Quiet, return false for a warning too.

    .EXAMPLE
        Test-LdoLogicAppExpression "@{concatt('a')} and @{sbustring('b', 1)}"

    .EXAMPLE
        if (-not (Test-LdoLogicAppExpression -Value $value -Quiet)) { throw 'Azure would refuse it' }

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .OUTPUTS
        System.Boolean
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject], [bool])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)]
        [AllowEmptyString()]
        [string[]]$Value,

        [switch]$Quiet,

        [switch]$Strict
    )

    begin {
        $found = [System.Collections.Generic.List[object]]::new()
    }

    process {
        foreach ($text in $Value) {
            foreach ($problem in [LdoLogicAppExpression]::Problems($text)) {
                $found.Add([pscustomobject]@{
                        Value = $text
                        Severity = $problem.Severity
                        Rule = $problem.Rule
                        Message = $problem.Message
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

function Test-LdoLogicAppDefinition {
    <#
    .SYNOPSIS
        Checks a Logic App definition offline against the contract the platform enforces.

    .DESCRIPTION
        Runs every offline check that corresponds to something Azure actually rejects or that
        deploys cleanly and then bites at run time, with no network access and nothing deployed.

        Errors (the deploy is rejected):
          * a declared parameter with no value from any source,
          * a supplied parameter the definition does not declare,
          * connections wired with no $connections declaration in the definition,
          * a named callback trigger that does not exist in the definition,
          * an expression Azure cannot read, or a call to a function the language does not have
            (expression-syntax, expression-unknown-function).

        Warnings (it deploys, then surprises you):
          * no triggers block, so nothing can start the workflow,
          * no actions block,
          * a $connections declaration with nothing wired to it,
          * a function Microsoft has deprecated (expression-deprecated).

        Every string in the triggers, actions (however nested) and outputs that holds an
        expression is read as Test-LdoLogicAppExpression reads one, and each problem is named by
        the value's path in the definition and placed at its line and column.

        With -Schema the definition is checked against Logic Apps' own schema too, corrected for
        what the runtime takes (Get-LdoLogicAppSchema): a misspelt action type, a retry policy the
        language has no such value for, an action missing what its type needs. Those findings
        carry the rule names Test-LdoJson gives (schema-enum, schema-one-of, schema-required),
        placed in the file as written. A value an unrendered ${token} fills in is passed over.

        Returns a boolean by default so it drops straight into an if. Use -Detailed to get the
        finding objects for a report: each has Source, Workflow, Shape, Severity, Rule, Message,
        Line and Column (Line and Column are empty for a finding about the file as a whole).

    .PARAMETER Path
        Path to a .json or .json.tftpl file. Unrendered ${tokens} are tolerated.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .PARAMETER SuppliedParameter
        Parameter names supplied out of band, for example through a Terraform module input.

    .PARAMETER ConnectionName
        Connection keys the deployment wires up, used to check the $connections declaration.

    .PARAMETER CallbackTriggerName
        A trigger expected to be callable, checked against the definition's triggers.

    .PARAMETER Schema
        Check the definition against Logic Apps' workflow definition schema too, offline.

    .PARAMETER Detailed
        Return finding objects instead of a boolean.

    .EXAMPLE
        if (-not (Test-LdoLogicAppDefinition -Path ./export.json)) { throw 'invalid' }

    .EXAMPLE
        Test-LdoLogicAppDefinition -Path ./dist/router.json -Schema -Detailed | Format-Table Line, Column, Rule, Message

    .EXAMPLE
        Get-ChildItem ./templates/*.json.tftpl | Test-LdoLogicAppDefinition -Detailed

    .OUTPUTS
        System.Boolean

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([bool], [pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json,

        [string[]]$SuppliedParameter = @(),

        [string[]]$ConnectionName = @(),

        [string]$CallbackTriggerName,

        [switch]$Schema,

        [switch]$Detailed
    )

    begin {
        # Read once for every definition piped in: the schema is large.
        $rules = $null
        if ($Schema) { $rules = Read-LdoJsonSchema -Path (Get-LdoLogicAppSchema) }
    }

    process {
        $export = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            ConvertFrom-LdoLogicAppExport -Path $Path
        }
        else {
            ConvertFrom-LdoLogicAppExport -Json $Json
        }

        $findings = [System.Collections.Generic.List[pscustomobject]]::new()
        $addFinding = {
            param([string]$Severity, [string]$Rule, [string]$Message, [object]$Line = $null, [object]$Column = $null)
            $findings.Add([pscustomobject]@{
                    Source = $export.Source
                    Workflow = $export.Name
                    Shape = $export.Shape
                    Severity = $Severity
                    Rule = $Rule
                    Message = $Message
                    Line = $Line
                    Column = $Column
                })
        }

        $statusArgs = @{ SuppliedParameter = $SuppliedParameter }
        $status = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            Get-LdoLogicAppParameterStatus -Path $Path @statusArgs
        }
        else {
            Get-LdoLogicAppParameterStatus -Json $Json @statusArgs
        }

        foreach ($parameter in @($status | Where-Object { -not $_.Satisfied })) {
            & $addFinding 'Error' 'ParameterHasNoValue' `
                "parameter '$($parameter.Name)' ($($parameter.Type)) has no value: $($parameter.Reason)."
        }

        $declaredNames = @()
        if ($null -ne $export.Declarations) { $declaredNames = @($export.Declarations.PSObject.Properties | ForEach-Object { $_.Name }) }

        foreach ($supplied in $SuppliedParameter) {
            if ($declaredNames -notcontains $supplied) {
                & $addFinding 'Error' 'SuppliedParameterNotDeclared' `
                    "parameter '$supplied' is supplied but the definition does not declare it: the definition is the contract, values only fill it."
            }
        }

        if ($ConnectionName.Count -gt 0 -and $declaredNames -notcontains '$connections') {
            & $addFinding 'Error' 'ConnectionsNotDeclared' `
                "$($ConnectionName.Count) connection(s) are wired but the definition declares no `$connections parameter."
        }

        if ($ConnectionName.Count -eq 0 -and $declaredNames -contains '$connections') {
            & $addFinding 'Warning' 'ConnectionsDeclaredButUnwired' `
                'the definition declares $connections but no connections were wired to it.'
        }

        $triggerNames = @()
        if ((Test-LdoLogicAppMember -InputObject $export.Definition -Name 'triggers') -and $null -ne $export.Definition.triggers) {
            $triggerNames = @($export.Definition.triggers.PSObject.Properties | ForEach-Object { $_.Name })
        }

        if ($triggerNames.Count -eq 0) {
            & $addFinding 'Warning' 'NoTrigger' 'the definition has no triggers, so nothing can start this workflow.'
        }

        if ($PSBoundParameters.ContainsKey('CallbackTriggerName') -and $triggerNames -notcontains $CallbackTriggerName) {
            $known = if ($triggerNames.Count -gt 0) { $triggerNames -join ', ' } else { 'none' }
            & $addFinding 'Error' 'CallbackTriggerNotFound' `
                "callback trigger '$CallbackTriggerName' does not exist in the definition (triggers: $known)."
        }

        $hasActions = $false
        if ((Test-LdoLogicAppMember -InputObject $export.Definition -Name 'actions') -and $null -ne $export.Definition.actions) {
            $hasActions = @($export.Definition.actions.PSObject.Properties).Count -gt 0
        }
        if (-not $hasActions) {
            & $addFinding 'Warning' 'NoActions' 'the definition has no actions, so this workflow does nothing when it runs.'
        }

        $read = Read-LdoLogicAppDefinition -Export $export
        $problems = @(Get-LdoLogicAppExpressionProblem -Read $read)
        if ($null -ne $rules) { $problems += @(Get-LdoLogicAppSchemaProblem -Read $read -Schema $rules) }
        foreach ($problem in $problems) {
            & $addFinding $problem.Severity $problem.Rule $problem.Message $problem.Line $problem.Column
        }

        $errorCount = @($findings | Where-Object { $_.Severity -eq 'Error' }).Count
        if ($errorCount -gt 0) {
            Write-LdoLog -Level WARN -Message "'$($export.Source)': $errorCount error finding(s)."
        }
        else {
            Write-LdoLog -Level DEBUG -Message "'$($export.Source)': no error findings."
        }

        if ($Detailed) { return $findings.ToArray() }
        return ($errorCount -eq 0)
    }
}

function Assert-LdoLogicAppDefinition {
    <#
    .SYNOPSIS
        Throws when a Logic App definition fails the offline contract checks.

    .DESCRIPTION
        The gate form of Test-LdoLogicAppDefinition. Runs the same checks and throws a single error
        listing every error-severity finding, so a build step fails loudly with the reasons rather
        than a bare false. Warnings are logged, not thrown, unless -TreatWarningsAsErrors is set.

    .PARAMETER Path
        Path to a .json or .json.tftpl file. Unrendered ${tokens} are tolerated.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .PARAMETER SuppliedParameter
        Parameter names supplied out of band, for example through a Terraform module input.

    .PARAMETER ConnectionName
        Connection keys the deployment wires up.

    .PARAMETER CallbackTriggerName
        A trigger expected to be callable.

    .PARAMETER Schema
        Check the definition against Logic Apps' workflow definition schema too (see
        Test-LdoLogicAppDefinition -Schema).

    .PARAMETER TreatWarningsAsErrors
        Throw on warning-severity findings too.

    .EXAMPLE
        Get-ChildItem ./templates/*.json.tftpl | Assert-LdoLogicAppDefinition

    .OUTPUTS
        None
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([void])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json,

        [string[]]$SuppliedParameter = @(),

        [string[]]$ConnectionName = @(),

        [string]$CallbackTriggerName,

        [switch]$Schema,

        [switch]$TreatWarningsAsErrors
    )

    process {
        $forward = @{
            SuppliedParameter = $SuppliedParameter
            ConnectionName = $ConnectionName
            Schema = $Schema
            Detailed = $true
        }
        if ($PSBoundParameters.ContainsKey('CallbackTriggerName')) { $forward['CallbackTriggerName'] = $CallbackTriggerName }

        $findings = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            Test-LdoLogicAppDefinition -Path $Path @forward
        }
        else {
            Test-LdoLogicAppDefinition -Json $Json @forward
        }

        $source = if ($PSCmdlet.ParameterSetName -eq 'Path') { $Path } else { '<string>' }

        foreach ($warning in @($findings | Where-Object { $_.Severity -eq 'Warning' })) {
            Write-LdoLog -Level WARN -Message "$($warning.Rule): $($warning.Message)"
        }

        $fatal = @($findings | Where-Object {
                $_.Severity -eq 'Error' -or ($TreatWarningsAsErrors -and $_.Severity -eq 'Warning')
            })

        if ($fatal.Count -gt 0) {
            $detail = ($fatal | ForEach-Object {
                    $where = if ($null -ne $_.Line) { "line $($_.Line), column $($_.Column): " } else { '' }
                    "  [$($_.Severity)] $($_.Rule): $where$($_.Message)"
                }) -join [Environment]::NewLine
            throw "Logic App definition '$source' failed validation with $($fatal.Count) finding(s):$([Environment]::NewLine)$detail"
        }

        Write-LdoLog -Level SUCCESS -Message "Logic App definition '$source' passed offline validation."
    }
}

# -------------------------------------------------------------------------------------------------
# Azure-side validation, without deploying
# -------------------------------------------------------------------------------------------------

function Test-LdoLogicAppDeployment {
    <#
    .SYNOPSIS
        Asks Azure to validate a workflow definition without deploying it.

    .DESCRIPTION
        Posts the definition to the Logic Apps validate endpoint
        (Microsoft.Logic/locations/{location}/workflows/{name}/validate), which type-checks the
        whole definition and returns the resource provider's own verdict while creating nothing
        and costing nothing.

        This is the authoritative oracle. The offline checks in this module encode what the
        provider rejects, but only the provider decides, so use this to confirm anything the
        offline pass cannot know: whether a property is accepted on a given api-version, whether
        an expression type-checks, whether a connector action shape is valid.

        Note the endpoint validates the DEFINITION, not the estate around it. A native Workflow
        dispatch action's target is checked at PUT time, so use Get-LdoLogicAppDeployOrder for
        ordering rather than expecting this to catch NestedWorkflowNotFound.

        Requires a signed-in Azure CLI.

    .PARAMETER Path
        Path to a .json file holding the definition, in any of the three shapes.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .PARAMETER ResourceGroupName
        Resource group used to scope the validate call.

    .PARAMETER Location
        Azure region, for example uksouth. Defaults to the resource group's location.

    .PARAMETER Name
        Workflow name used in the validate URL. Defaults to the export's name or the file stem.

    .PARAMETER SubscriptionId
        Subscription to validate against. Defaults to the CLI's current subscription.

    .PARAMETER Detailed
        Return the provider's response object instead of a boolean.

    .EXAMPLE
        Test-LdoLogicAppDeployment -Path ./export.json -ResourceGroupName rg-soc-uks-dev-01

    .EXAMPLE
        Test-LdoLogicAppDeployment -Path ./export.json -ResourceGroupName rg -Detailed

    .OUTPUTS
        System.Boolean

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([bool], [pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ResourceGroupName,

        [string]$Location,

        [string]$Name,

        [string]$SubscriptionId,

        [switch]$Detailed
    )

    process {
        Assert-LdoCommand -Name 'az'

        $export = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            ConvertFrom-LdoLogicAppExport -Path $Path
        }
        else {
            ConvertFrom-LdoLogicAppExport -Json $Json
        }

        if (-not $SubscriptionId) {
            $SubscriptionId = (& az account show --query id -o tsv)
            Assert-LdoLastExitCode -Operation 'az account show'
        }

        if (-not $Location) {
            $Location = (& az group show --name $ResourceGroupName --subscription $SubscriptionId --query location -o tsv)
            Assert-LdoLastExitCode -Operation 'az group show'
        }

        $workflowName = if ($Name) { $Name } elseif ($export.Name) { $export.Name } else { 'ldo-validate-probe' }

        # The endpoint takes a workflow resource body: definition, and the parameter VALUES beside
        # it. A valueless declaration is exactly what it rejects, which is the point of asking.
        $properties = @{ definition = $export.Definition }
        if ($null -ne $export.ParameterValues) { $properties['parameters'] = $export.ParameterValues }

        $body = @{ location = $Location; properties = $properties } | ConvertTo-Json -Depth 100 -Compress

        $bodyFile = New-TemporaryFile
        try {
            Set-Content -LiteralPath $bodyFile.FullName -Value $body -Encoding utf8NoBOM

            $url = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName" +
            "/providers/Microsoft.Logic/locations/$Location/workflows/$workflowName/validate?api-version=2019-05-01"

            Write-LdoLog -Level INFO -Message "Validating '$workflowName' against the Logic Apps validate endpoint in '$Location'."

            $response = & az rest --method post --url $url --body "@$($bodyFile.FullName)" --headers 'Content-Type=application/json' -o json 2>&1
            $succeeded = ($LASTEXITCODE -eq 0)
        }
        finally {
            Remove-Item -LiteralPath $bodyFile.FullName -Force -ErrorAction SilentlyContinue
        }

        $responseText = ($response | Out-String).Trim()

        if ($succeeded) {
            Write-LdoLog -Level SUCCESS -Message "'$workflowName' passed provider validation."
        }
        else {
            Write-LdoLog -Level ERROR -Message "'$workflowName' failed provider validation: $responseText"
        }

        if ($Detailed) {
            $parsedResponse = $null
            if ($responseText) {
                try { $parsedResponse = $responseText | ConvertFrom-Json -Depth 100 } catch { $parsedResponse = $null }
            }
            return [pscustomobject]@{
                Source = $export.Source
                Workflow = $workflowName
                Location = $Location
                Valid = $succeeded
                Response = $parsedResponse
                RawMessage = $responseText
            }
        }

        return $succeeded
    }
}

# -------------------------------------------------------------------------------------------------
# Export from Azure
# -------------------------------------------------------------------------------------------------

function Export-LdoLogicAppDefinition {
    <#
    .SYNOPSIS
        Exports deployed Consumption Logic App definitions from Azure to disk.

    .DESCRIPTION
        Reads the deployed workflows in a resource group and writes each one out as JSON, in either
        the designer code view shape (definition plus its resolved parameter values, which is what
        pastes back into a deployment tool) or the raw ARM resource shape.

        This is a read-only operation against the management plane.

    .PARAMETER ResourceGroupName
        Resource group holding the workflows.

    .PARAMETER Name
        Optional workflow names to limit the export. All workflows in the group when omitted.

    .PARAMETER OutputPath
        Directory to write into. Created when missing. Files are named after the workflow.

    .PARAMETER Shape
        CodeView (default) writes {"definition": ..., "parameters": ...}; Arm writes the whole
        resource as returned by the management API.

    .PARAMETER SubscriptionId
        Subscription to read from. Defaults to the CLI's current subscription.

    .PARAMETER PassThru
        Emit the exported objects as well as writing the files.

    .EXAMPLE
        Export-LdoLogicAppDefinition -ResourceGroupName rg-soc-uks-dev-01 -OutputPath ./raw

    .EXAMPLE
        Export-LdoLogicAppDefinition -ResourceGroupName rg -Name logic-router -Shape Arm -OutputPath ./raw

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ResourceGroupName,

        [string[]]$Name = @(),

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$OutputPath,

        [ValidateSet('CodeView', 'Arm')]
        [string]$Shape = 'CodeView',

        [string]$SubscriptionId,

        [switch]$PassThru
    )

    Assert-LdoCommand -Name 'az'

    if (-not $SubscriptionId) {
        $SubscriptionId = (& az account show --query id -o tsv)
        Assert-LdoLastExitCode -Operation 'az account show'
    }

    Write-LdoLog -Level INFO -Message "Listing Logic App workflows in '$ResourceGroupName'."
    $listJson = & az resource list --resource-group $ResourceGroupName --resource-type 'Microsoft.Logic/workflows' --subscription $SubscriptionId -o json
    Assert-LdoLastExitCode -Operation 'az resource list'

    $workflows = @($listJson | ConvertFrom-Json -Depth 100)
    if ($Name.Count -gt 0) {
        $workflows = @($workflows | Where-Object { $Name -contains $_.name })
    }

    if ($workflows.Count -eq 0) {
        Write-LdoLog -Level WARN -Message "No Logic App workflows matched in '$ResourceGroupName'."
        return
    }

    if (-not (Test-Path -LiteralPath $OutputPath)) {
        if ($PSCmdlet.ShouldProcess($OutputPath, 'Create output directory')) {
            New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
        }
    }

    foreach ($workflow in $workflows) {
        Write-LdoLog -Level INFO -Message "Exporting '$($workflow.name)'."
        $showJson = & az rest --method get --url "https://management.azure.com$($workflow.id)?api-version=2019-05-01" -o json
        Assert-LdoLastExitCode -Operation "az rest get $($workflow.name)"

        $resource = $showJson | ConvertFrom-Json -Depth 100

        $document = if ($Shape -eq 'Arm') {
            $resource
        }
        else {
            $codeView = [ordered]@{ definition = $resource.properties.definition }
            if (Test-LdoLogicAppMember -InputObject $resource.properties -Name 'parameters') {
                $codeView['parameters'] = $resource.properties.parameters
            }
            [pscustomobject]$codeView
        }

        $file = Join-Path $OutputPath "$($workflow.name).json"
        if ($PSCmdlet.ShouldProcess($file, 'Write Logic App definition')) {
            $document | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $file -Encoding utf8NoBOM
        }

        if ($PassThru) {
            [pscustomobject]@{
                Name = $workflow.name
                Id = $workflow.id
                Shape = $Shape
                Path = $file
            }
        }
    }
}

# -------------------------------------------------------------------------------------------------
# Transforms for lifting a definition between estates
# -------------------------------------------------------------------------------------------------

function Add-LdoLogicAppParameterDefault {
    <#
    .SYNOPSIS
        Back-fills a defaultValue onto every declaration from the wrapper's values.

    .DESCRIPTION
        Makes an export self-sufficient. A deployed definition whose declarations carry no defaults
        cannot be pasted back in on its own, because the values live in the wrapper and a
        deployment tool may own those separately. Copying each wrapper value down onto its
        declaration as a defaultValue means the definition alone is deployable.

        $connections is skipped, because a deployment tool regenerates it from its own connections
        input. SecureString and SecureObject are skipped too: writing a secret into the definition
        as a default is exactly what secure parameters exist to avoid.

        Note the corollary: the output now carries the SOURCE estate's values, so a copy taken
        elsewhere deploys against them unless re-pointed. Use Update-LdoLogicAppReference for that.

    .PARAMETER Path
        Path to a .json file to read.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .PARAMETER OutputPath
        Write the result here instead of returning it.

    .PARAMETER Force
        Overwrite a defaultValue that is already present.

    .EXAMPLE
        Add-LdoLogicAppParameterDefault -Path ./export.json -OutputPath ./template.json

    .EXAMPLE
        Get-ChildItem ./raw/*.json | Add-LdoLogicAppParameterDefault -OutputPath ./portable

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path', SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json,

        [string]$OutputPath,

        [switch]$Force
    )

    process {
        $export = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            ConvertFrom-LdoLogicAppExport -Path $Path
        }
        else {
            ConvertFrom-LdoLogicAppExport -Json $Json
        }

        if ($export.Shape -eq 'BareDefinition') {
            throw "Cannot back-fill defaults from '$($export.Source)': it is a bare definition, so it carries declarations but no values."
        }
        if ($null -eq $export.Declarations -or $null -eq $export.ParameterValues) {
            Write-LdoLog -Level WARN -Message "'$($export.Source)' has no declarations or no wrapper values; nothing to back-fill."
            return $export.Definition
        }

        $added = 0
        foreach ($declaration in $export.Declarations.PSObject.Properties) {
            $name = $declaration.Name
            if ($name -eq '$connections') { continue }

            $type = if (Test-LdoLogicAppMember -InputObject $declaration.Value -Name 'type') { $declaration.Value.type } else { $null }
            if ($type -in @('SecureString', 'SecureObject')) { continue }

            if ((Test-LdoLogicAppMember -InputObject $declaration.Value -Name 'defaultValue') -and -not $Force) { continue }
            if (-not (Test-LdoLogicAppMember -InputObject $export.ParameterValues -Name $name)) { continue }

            $wrapperEntry = $export.ParameterValues.$name
            if (-not (Test-LdoLogicAppMember -InputObject $wrapperEntry -Name 'value')) { continue }

            $declaration.Value | Add-Member -NotePropertyName 'defaultValue' -NotePropertyValue $wrapperEntry.value -Force
            $added++
        }

        Write-LdoLog -Level INFO -Message "Back-filled $added defaultValue(s) onto '$($export.Source)'."

        if ($OutputPath) {
            if ($PSCmdlet.ShouldProcess($OutputPath, 'Write back-filled definition')) {
                $export.Definition | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $OutputPath -Encoding utf8NoBOM
            }
            return
        }

        return $export.Definition
    }
}

function Update-LdoLogicAppReference {
    <#
    .SYNOPSIS
        Rewrites estate-specific references in a definition so it can be lifted elsewhere.

    .DESCRIPTION
        A deployed definition carries absolute ARM ids in its action bodies and connection blocks:
        subscription ids, resource group names, connection resource names, instance URLs. Lifting
        it into another estate means rewriting those, and doing it as literal text over the
        serialised JSON keeps the definition byte-identical everywhere else.

        Replacements are applied in the order given, so put the most specific first: a later, more
        general rule would otherwise rewrite text an earlier one just produced.

    .PARAMETER Path
        Path to a .json file to read.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .PARAMETER Replacement
        Ordered dictionary of literal find/replace pairs. Use [ordered]@{} so the order is kept.

    .PARAMETER OutputPath
        Write the result here instead of returning it.

    .EXAMPLE
        $map = [ordered]@{ '/subscriptions/aaa' = '/subscriptions/bbb'; 'rg-old' = 'rg-new' }
        Update-LdoLogicAppReference -Path ./export.json -Replacement $map -OutputPath ./lifted.json

    .OUTPUTS
        System.String
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path', SupportsShouldProcess)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [System.Collections.IDictionary]$Replacement,

        [string]$OutputPath
    )

    process {
        $doc = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            Resolve-LdoLogicAppDocument -Path $Path
        }
        else {
            Resolve-LdoLogicAppDocument -Json $Json
        }

        $text = $doc.Text
        foreach ($key in $Replacement.Keys) {
            $before = $text
            $text = $text.Replace([string]$key, [string]$Replacement[$key])
            if ($before -ne $text) {
                Write-LdoLog -Level DEBUG -Message "Rewrote '$key' in '$($doc.Source)'."
            }
        }

        if ($OutputPath) {
            if ($PSCmdlet.ShouldProcess($OutputPath, 'Write rewritten definition')) {
                Set-Content -LiteralPath $OutputPath -Value $text -Encoding utf8NoBOM
            }
            return
        }

        return $text
    }
}

# -------------------------------------------------------------------------------------------------
# Estate-level reads
# -------------------------------------------------------------------------------------------------

function Get-LdoLogicAppConnection {
    <#
    .SYNOPSIS
        Extracts the managed API connections a definition references.

    .DESCRIPTION
        Reads the resolved $connections value out of an export's wrapper and returns one record per
        connection, including whether it authenticates with a managed identity. That is the
        connectionProperties.authentication.type field, which must read ManagedServiceIdentity for
        managed identity auth to be in play, alongside the connection resource's own
        parameterValueType of Alternative.

        Only the wrapped shapes carry connection values; a bare definition declares $connections
        but holds no value for it.

    .PARAMETER Path
        Path to a .json file to read.

    .PARAMETER Json
        Raw JSON content instead of a file.

    .EXAMPLE
        Get-LdoLogicAppConnection -Path ./export.json | Format-Table Api, ManagedIdentityAuth

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json
    )

    process {
        $export = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            ConvertFrom-LdoLogicAppExport -Path $Path
        }
        else {
            ConvertFrom-LdoLogicAppExport -Json $Json
        }

        if ($null -eq $export.ParameterValues -or -not (Test-LdoLogicAppMember -InputObject $export.ParameterValues -Name '$connections')) {
            Write-LdoLog -Level DEBUG -Message "'$($export.Source)' carries no resolved `$connections value."
            return
        }

        $connectionsEntry = $export.ParameterValues.'$connections'
        if (-not (Test-LdoLogicAppMember -InputObject $connectionsEntry -Name 'value')) { return }

        foreach ($connection in $connectionsEntry.value.PSObject.Properties) {
            $detail = $connection.Value
            $authType = $null
            if ((Test-LdoLogicAppMember -InputObject $detail -Name 'connectionProperties') -and
                (Test-LdoLogicAppMember -InputObject $detail.connectionProperties -Name 'authentication') -and
                (Test-LdoLogicAppMember -InputObject $detail.connectionProperties.authentication -Name 'type')) {
                $authType = $detail.connectionProperties.authentication.type
            }

            [pscustomobject]@{
                Source = $export.Source
                Workflow = $export.Name
                Api = $connection.Name
                ConnectionName = if (Test-LdoLogicAppMember -InputObject $detail -Name 'connectionName') { $detail.connectionName } else { $connection.Name }
                ConnectionId = if (Test-LdoLogicAppMember -InputObject $detail -Name 'connectionId') { $detail.connectionId } else { $null }
                ManagedApiId = if (Test-LdoLogicAppMember -InputObject $detail -Name 'id') { $detail.id } else { $null }
                AuthenticationType = $authType
                ManagedIdentityAuth = ($authType -eq 'ManagedServiceIdentity')
            }
        }
    }
}

function Get-LdoLogicAppConnectionReference {
    <#
    .SYNOPSIS
        Lists the $connections reference keys a definition actually uses, and whether each is wired.

    .DESCRIPTION
        A definition refers to a managed connection by an arbitrary KEY, as
        @parameters('$connections')['<key>']['connectionId']. That key has to match the key of the
        connection supplied at deploy time, and nothing checks it: the workflow is accepted, saved
        and then fails at run time because it reaches for a key nothing was wired to.

        This reports the keys from the REFERENCE side, which is the side a definition can be audited
        from on its own. Get-LdoLogicAppConnection reports the other side, the resolved connections
        carried in a wrapper's parameter values, and returns nothing for a bare definition because a
        bare definition has none. Together they answer 'do the two sides agree', which is the
        question worth asking before a paste or a lift into another estate.

        Wired is $true when the key appears in the export's own $connections VALUE, $false when it
        does not, and $null for a bare definition, where the question is not answerable from the file
        and a $false would read as a fault that has not been established.

    .PARAMETER Path
        Path to a definition file, in any of the three export shapes.

    .PARAMETER Json
        Raw definition JSON, as an alternative to Path.

    .EXAMPLE
        Get-ChildItem ./dist/*.json | Get-LdoLogicAppConnectionReference | Where-Object { $_.Wired -eq $false }

        Every definition in an estate that reaches for a connection key nobody wired.

    .EXAMPLE
        Get-ChildItem ./dist/*.json | Get-LdoLogicAppConnectionReference |
            Group-Object Name | Select-Object Name, Count

        The estate's distinct connection keys, and how many workflows use each. A key used once is
        usually a typo or a leftover from a designer session.

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Json')]
        [ValidateNotNullOrEmpty()]
        [string]$Json
    )

    process {
        $export = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            ConvertFrom-LdoLogicAppExport -Path $Path
        }
        else {
            ConvertFrom-LdoLogicAppExport -Json $Json
        }

        # The keys that WERE wired, so each reference can be told whether it resolves. A bare
        # definition carries no values block at all, which is not the same as an empty one.
        $wiredKeys = $null
        if ($export.Shape -ne 'BareDefinition' -and $null -ne $export.ParameterValues) {
            $connections = Get-LdoLogicAppMemberValue -InputObject $export.ParameterValues -Name '$connections'
            $value = Get-LdoLogicAppMemberValue -InputObject $connections -Name 'value'
            if ($null -ne $value) {
                $wiredKeys = if ($value -is [hashtable]) { @($value.Keys) }
                else { @($value.PSObject.Properties | ForEach-Object { $_.Name }) }
            }
        }

        $pattern = [regex]"\`$connections'\)\[\'([^\']+)\'\]"
        $usage = [ordered]@{}

        # Triggers as well as actions: a Sentinel incident trigger or any other ApiConnection trigger
        # reaches for a connection key exactly as an action does, so auditing only the actions misses
        # the one connection some workflows use most visibly.
        $nodes = [System.Collections.Generic.List[object]]::new()
        $triggers = Get-LdoLogicAppMemberValue -InputObject $export.Definition -Name 'triggers'
        if ($null -ne $triggers) {
            $triggerNames = if ($triggers -is [hashtable]) { @($triggers.Keys) }
            else { @($triggers.PSObject.Properties | ForEach-Object { $_.Name }) }
            foreach ($triggerName in $triggerNames) {
                $nodes.Add([pscustomobject]@{
                        Path = "triggers/$triggerName"
                        Action = (Get-LdoLogicAppMemberValue -InputObject $triggers -Name $triggerName)
                    })
            }
        }

        $actions = Get-LdoLogicAppMemberValue -InputObject $export.Definition -Name 'actions'
        foreach ($node in (Get-LdoLogicAppActionNode -Actions $actions)) { $nodes.Add($node) }

        foreach ($node in $nodes) {
            $inputs = Get-LdoLogicAppMemberValue -InputObject $node.Action -Name 'inputs'
            if ($null -eq $inputs) { continue }
            foreach ($match in $pattern.Matches(($inputs | ConvertTo-Json -Depth 100 -Compress))) {
                $key = $match.Groups[1].Value
                if (-not $usage.Contains($key)) { $usage[$key] = [System.Collections.Generic.List[string]]::new() }
                if (-not $usage[$key].Contains($node.Path)) { $usage[$key].Add($node.Path) }
            }
        }

        foreach ($key in $usage.Keys) {
            [pscustomobject]@{
                Workflow = $export.Name
                Name = $key
                ActionCount = $usage[$key].Count
                Actions = @($usage[$key])
                Wired = if ($null -eq $wiredKeys) { $null } else { $wiredKeys -contains $key }
                Source = $export.Source
            }
        }
    }
}

function Get-LdoLogicAppDeployOrder {
    <#
    .SYNOPSIS
        Works out the order a set of workflows has to deploy in.

    .DESCRIPTION
        ARM validates a native Workflow dispatch action's TARGET when the workflow is written, so a
        workflow that invokes a sibling fails with NestedWorkflowNotFound unless that sibling
        already exists. This derives the ordering from the definitions themselves rather than a
        hand-maintained list: a workflow referencing another by its /workflows/{name} path must
        deploy after it.

        Each workflow is assigned a tier: 0 for leaves that dispatch to nothing in the set, and
        then one higher than the highest tier it depends on. Deploy tier 0 first, then 1, and so
        on. A dependency cycle throws, because no ordering can satisfy it.

    .PARAMETER Path
        Paths to the definition files forming the set.

    .EXAMPLE
        Get-ChildItem ./raw/*.json | Get-LdoLogicAppDeployOrder | Sort-Object Tier

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [Alias('FullName')]
        [string[]]$Path
    )

    begin {
        $collected = [System.Collections.Generic.List[string]]::new()
    }

    process {
        foreach ($item in $Path) { $collected.Add($item) }
    }

    end {
        $exports = @{}
        foreach ($file in $collected) {
            $export = ConvertFrom-LdoLogicAppExport -Path $file
            $key = if ($export.Name) { $export.Name } else { [System.IO.Path]::GetFileNameWithoutExtension($file) }
            $exports[$key] = $export
        }

        $names = @($exports.Keys)
        $dependencies = @{}
        foreach ($name in $names) {
            # Only a native Workflow dispatch action creates a deploy-order dependency, because only
            # its target is resolved at PUT time. Deriving this from the definition TEXT instead
            # counts any mention of a sibling's id, so a watchdog that merely lists the workflows it
            # monitors reads as a dispatcher and is pushed into a tier that does not exist.
            $targets = [System.Collections.Generic.List[string]]::new()
            foreach ($node in (Get-LdoLogicAppActionNode -Actions $exports[$name].Definition.actions)) {
                $type = Get-LdoLogicAppMemberValue -InputObject $node.Action -Name 'type'
                if ($type -ne 'Workflow') { continue }

                $inputs = Get-LdoLogicAppMemberValue -InputObject $node.Action -Name 'inputs'
                $host_ = Get-LdoLogicAppMemberValue -InputObject $inputs -Name 'host'
                $workflow = Get-LdoLogicAppMemberValue -InputObject $host_ -Name 'workflow'
                $id = Get-LdoLogicAppMemberValue -InputObject $workflow -Name 'id'
                if ($id) { $targets.Add([string]$id) }
            }

            $dependencies[$name] = @($names | Where-Object {
                    $sibling = $_
                    $sibling -ne $name -and @($targets | Where-Object { $_ -match ('/workflows/' + [regex]::Escape($sibling) + '$') }).Count -gt 0
                })
        }

        $tiers = @{}
        $remaining = [System.Collections.Generic.List[string]]::new()
        foreach ($name in $names) { $remaining.Add($name) }

        $tier = 0
        while ($remaining.Count -gt 0) {
            $ready = @($remaining | Where-Object {
                    $unresolved = @($dependencies[$_] | Where-Object { -not $tiers.ContainsKey($_) })
                    $unresolved.Count -eq 0
                })

            if ($ready.Count -eq 0) {
                throw "Cannot order Logic App deployment: a dispatch cycle exists between $($remaining -join ', ')."
            }

            foreach ($name in $ready) {
                $tiers[$name] = $tier
                [void]$remaining.Remove($name)
            }
            $tier++
        }

        foreach ($name in ($names | Sort-Object { $tiers[$_] }, { $_ })) {
            [pscustomobject]@{
                Workflow = $name
                Tier = $tiers[$name]
                DependsOn = $dependencies[$name]
                Source = $exports[$name].Source
            }
        }
    }
}

function Compare-LdoLogicAppDefinition {
    <#
    .SYNOPSIS
        Compares two Logic App definitions structurally.

    .DESCRIPTION
        Unwraps both sides, walks them recursively and reports the JSON paths that differ. Because
        both are unwrapped first, a designer code view export compares cleanly against an ARM
        resource GET of the same workflow, and a rendered template compares against what is
        actually deployed, which is how drift review becomes a diff rather than archaeology.

    .PARAMETER ReferencePath
        The baseline definition, for example the rendered template.

    .PARAMETER DifferencePath
        The definition to compare against it, for example the deployed export.

    .PARAMETER IncludeParameterValues
        Compare the wrapper parameter values too, not just the definitions.

    .EXAMPLE
        Compare-LdoLogicAppDefinition -ReferencePath ./dist/router.json -DifferencePath ./raw/router.json

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ReferencePath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DifferencePath,

        [switch]$IncludeParameterValues
    )

    $reference = ConvertFrom-LdoLogicAppExport -Path $ReferencePath
    $difference = ConvertFrom-LdoLogicAppExport -Path $DifferencePath

    $differences = [System.Collections.Generic.List[pscustomobject]]::new()

    $compare = {
        param($Left, $Right, [string]$Path)

        $leftNull = ($null -eq $Left)
        $rightNull = ($null -eq $Right)
        if ($leftNull -and $rightNull) { return }

        if ($leftNull -or $rightNull) {
            $differences.Add([pscustomobject]@{
                    Path = $Path
                    Change = if ($leftNull) { 'AddedInDifference' } else { 'MissingInDifference' }
                    Reference = $Left
                    Difference = $Right
                })
            return
        }

        # Test against the concrete type, never [pscustomobject]: that accelerator resolves to
        # PSObject, and a string or an int satisfies -is [pscustomobject] too, which would send the
        # walk recursing into a primitive's (empty) property bag.
        $leftIsObject = $Left -is [System.Management.Automation.PSCustomObject]
        $rightIsObject = $Right -is [System.Management.Automation.PSCustomObject]

        if ($leftIsObject -and $rightIsObject) {
            $keys = @(
                @($Left.PSObject.Properties | ForEach-Object { $_.Name }) +
                @($Right.PSObject.Properties | ForEach-Object { $_.Name })
            ) | Select-Object -Unique | Sort-Object
            foreach ($key in $keys) {
                $leftValue = if (Test-LdoLogicAppMember -InputObject $Left -Name $key) { $Left.$key } else { $null }
                $rightValue = if (Test-LdoLogicAppMember -InputObject $Right -Name $key) { $Right.$key } else { $null }
                & $compare $leftValue $rightValue "$Path.$key"
            }
            return
        }

        $leftIsList = ($Left -is [System.Collections.IEnumerable]) -and ($Left -isnot [string])
        $rightIsList = ($Right -is [System.Collections.IEnumerable]) -and ($Right -isnot [string])

        if ($leftIsList -and $rightIsList) {
            $leftItems = @($Left)
            $rightItems = @($Right)
            $max = [Math]::Max($leftItems.Count, $rightItems.Count)
            for ($i = 0; $i -lt $max; $i++) {
                $leftValue = if ($i -lt $leftItems.Count) { $leftItems[$i] } else { $null }
                $rightValue = if ($i -lt $rightItems.Count) { $rightItems[$i] } else { $null }
                & $compare $leftValue $rightValue "$Path[$i]"
            }
            return
        }

        if ("$Left" -cne "$Right") {
            $differences.Add([pscustomobject]@{
                    Path = $Path
                    Change = 'ValueChanged'
                    Reference = $Left
                    Difference = $Right
                })
        }
    }

    & $compare $reference.Definition $difference.Definition 'definition'

    if ($IncludeParameterValues) {
        & $compare $reference.ParameterValues $difference.ParameterValues 'parameters'
    }

    if ($differences.Count -eq 0) {
        Write-LdoLog -Level SUCCESS -Message "'$ReferencePath' and '$DifferencePath' are structurally identical."
    }
    else {
        Write-LdoLog -Level WARN -Message "$($differences.Count) difference(s) between '$ReferencePath' and '$DifferencePath'."
    }

    return $differences.ToArray()
}

Export-ModuleMember -Function `
    'ConvertFrom-LdoLogicAppExport', `
    'Get-LdoLogicAppParameterStatus', `
    'Get-LdoLogicAppSchema', `
    'Test-LdoLogicAppExpression', `
    'Test-LdoLogicAppDefinition', `
    'Assert-LdoLogicAppDefinition', `
    'Test-LdoLogicAppDeployment', `
    'Export-LdoLogicAppDefinition', `
    'Add-LdoLogicAppParameterDefault', `
    'Update-LdoLogicAppReference', `
    'Get-LdoLogicAppConnection', `
    'Get-LdoLogicAppConnectionReference', `
    'Get-LdoLogicAppDeployOrder', `
    'Compare-LdoLogicAppDefinition'
