Set-StrictMode -Version Latest

function ConvertFrom-LdoYaml {
    <#
    .SYNOPSIS
        Parses YAML into objects, preferring the yq binary with a powershell-yaml fallback.

    .DESCRIPTION
        Uses yq (present on GitHub hosted runners and most dev machines) to convert YAML
        to JSON and returns the parsed object; when yq is unavailable, installs and uses
        the powershell-yaml module instead. One code path for CI and local use. Two
        unrelated tools ship as "yq" (mikefarah's Go build and the kislyuk Python jq
        wrapper) with different dialects; the flavour is detected per call.

    .PARAMETER Path
        A YAML file to parse.

    .PARAMETER Content
        YAML content to parse.

    .EXAMPLE
        ConvertFrom-LdoYaml -Path ./custom-detections/identity/rule.yaml

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([object])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Content')][ValidateNotNullOrEmpty()][string]$Content
    )

    if ($PSCmdlet.ParameterSetName -eq 'Path' -and -not (Test-Path $Path)) {
        throw "ConvertFrom-LdoYaml: file not found: $Path"
    }

    if (Get-Command yq -ErrorAction SilentlyContinue) {
        $goFlavour = ((& yq --version 2>&1) -join ' ') -match 'mikefarah'

        $json = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            if ($goFlavour) { & yq eval -o=json '.' $Path } else { & yq '.' $Path }
        }
        else {
            if ($goFlavour) { $Content | & yq eval -o=json '.' - } else { $Content | & yq '.' }
        }
        Assert-LdoLastExitCode -Operation 'yq (yaml to json)'
        return ($json -join "`n") | ConvertFrom-Json -Depth 100
    }

    if (-not (Get-Module -ListAvailable powershell-yaml)) {
        Write-LdoLog -Level INFO -Message 'yq not found; installing the powershell-yaml module.'
        Install-Module powershell-yaml -Scope CurrentUser -Force -AllowClobber
    }
    Import-Module powershell-yaml -ErrorAction Stop

    $raw = if ($PSCmdlet.ParameterSetName -eq 'Path') { Get-Content -Raw $Path } else { $Content }
    return ConvertFrom-Yaml -Yaml $raw
}

class LdoYamlWriter {
    # JSON-shaped data as YAML: the twin of the ldo CLI's core.yaml_text (libre-devops/ldo-cli),
    # by the shared cases in tests/shared/yaml.json. A string is left plain only when no YAML
    # reader could take it for anything else: yes, no, null, 1.0, 12:30, 2026-09-24 and a: b are
    # all quoted, as JSON strings, which YAML 1.1 readers (PyYAML, Ansible), YAML 1.2 readers (yq)
    # and Terraform's yamldecode all read back as written. A multi-line string is a literal block whose
    # chomping keeps its ending exactly: |- for none, | for one line break, |+ for more.

    # Plain only when it starts with a letter or underscore and holds nothing YAML reads
    # specially; single spaces between words are fine. [\p{L}\p{N}_] is Python's \w.
    static [regex]$Plain = [regex]::new('\A[A-Za-z_][\p{L}\p{N}_.\-/+@]*(?: [\p{L}\p{N}_.\-/+@]+)*\z')
    # Words YAML 1.1 or 1.2 readers take for booleans or null, in any case.
    static [string[]]$Words = @('true', 'false', 'yes', 'no', 'on', 'off', 'y', 'n', 'null', 'none', 'nan', 'inf')
    # What a JSON string escapes: controls, the quote and the backslash.
    static [regex]$JsonEscape = [regex]::new('[\x00-\x1f"\\]')
    # What YAML will not take as it is inside a quoted string: C1 controls (U+0085 is a line
    # break to YAML), the line and paragraph separators, non-characters, and a surrogate that is
    # not half of a pair.
    static [regex]$Unprintable = [regex]::new('[\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]')
    # What makes a string unsafe for a literal block: controls other than tab.
    static [regex]$Control = [regex]::new('[\x00-\x08\x0b-\x1f\x7f\u0085\u2028\u2029\ufeff]')

    [int]$Indent
    [int]$Depth

    LdoYamlWriter([int]$indent, [int]$depth) {
        $this.Indent = [Math]::Max($indent, 1)
        $this.Depth = $depth
    }

    # The value as a YAML document, ending in a line break (a | block last in the document keeps
    # its own final line break only when the document ends with one).
    [string] Render([object]$value) {
        return ($this.Lines($value, 0, $this.Depth) -join "`n") + "`n"
    }

    # The lines for a value standing alone, at level spaces.
    [string[]] Lines([object]$value, [int]$level, [int]$depth) {
        if ($depth -le 0) { throw 'ConvertTo-LdoYaml: maximum depth exceeded (is the object cyclic?).' }
        $pad = ' ' * $level
        $lines = [System.Collections.Generic.List[string]]::new()
        $entries = [LdoYamlWriter]::Entries($value)
        if ($null -ne $entries -and $entries.Count -gt 0) {
            foreach ($entry in $entries) {
                $head = $pad + [LdoYamlWriter]::String([string]$entry[0]) + ':'
                $lines.AddRange($this.Entry($head, $entry[1], $level, $depth))
            }
            return $lines.ToArray()
        }
        $items = [LdoYamlWriter]::Items($value)
        if ($null -ne $items -and $items.Count -gt 0) {
            foreach ($item in $items) { $lines.AddRange($this.Item($item, $level, $depth)) }
            return $lines.ToArray()
        }
        $scalar = $this.Scalar($value)
        $lines.Add($pad + $scalar[0])
        $lines.AddRange([LdoYamlWriter]::Indented($scalar, $level + $this.Indent))
        return $lines.ToArray()
    }

    # key: followed by its value, on the same line or nested below it.
    [string[]] Entry([string]$head, [object]$value, [int]$level, [int]$depth) {
        $lines = [System.Collections.Generic.List[string]]::new()
        if ([LdoYamlWriter]::Nests($value)) {
            $lines.Add($head)
            $lines.AddRange($this.Lines($value, $level + $this.Indent, $depth - 1))
            return $lines.ToArray()
        }
        $scalar = $this.Scalar($value)
        $lines.Add("$head $($scalar[0])")
        $lines.AddRange([LdoYamlWriter]::Indented($scalar, $level + $this.Indent))
        return $lines.ToArray()
    }

    # - followed by a list item; a nested object or list starts on the same line.
    [string[]] Item([object]$value, [int]$level, [int]$depth) {
        $dash = (' ' * $level) + '-'
        $lines = [System.Collections.Generic.List[string]]::new()
        if ([LdoYamlWriter]::Nests($value)) {
            $inner = $this.Lines($value, $level + 2, $depth - 1)
            $lines.Add($dash + ' ' + $inner[0].TrimStart(' '))
            for ($i = 1; $i -lt $inner.Count; $i++) { $lines.Add($inner[$i]) }
            return $lines.ToArray()
        }
        $scalar = $this.Scalar($value)
        $lines.Add("$dash $($scalar[0])")
        $lines.AddRange([LdoYamlWriter]::Indented($scalar, $level + 2))
        return $lines.ToArray()
    }

    # A block's lines (all but the first of a scalar's) at level spaces; blank ones stay empty.
    static [string[]] Indented([string[]]$scalar, [int]$level) {
        $lines = [System.Collections.Generic.List[string]]::new()
        for ($i = 1; $i -lt $scalar.Count; $i++) {
            if ($scalar[$i].Length -gt 0) { $lines.Add((' ' * $level) + $scalar[$i]) } else { $lines.Add('') }
        }
        return $lines.ToArray()
    }

    static [bool] Nests([object]$value) {
        $entries = [LdoYamlWriter]::Entries($value)
        if ($null -ne $entries) { return $entries.Count -gt 0 }
        $items = [LdoYamlWriter]::Items($value)
        return $null -ne $items -and $items.Count -gt 0
    }

    # A mapping's entries, each @(key, value), or null when the value is not one. Dictionaries
    # keep their enumeration order, and PSCustomObjects their property order.
    static [System.Collections.Generic.List[object]] Entries([object]$value) {
        if ($value -is [System.Collections.IDictionary]) {
            $entries = [System.Collections.Generic.List[object]]::new()
            foreach ($key in $value.get_Keys()) { $entries.Add([object[]]@($key, $value[$key])) }
            return $entries
        }
        if ($value -is [System.Management.Automation.PSCustomObject]) {
            $entries = [System.Collections.Generic.List[object]]::new()
            foreach ($property in $value.PSObject.Properties) { $entries.Add([object[]]@($property.Name, $property.Value)) }
            return $entries
        }
        return $null
    }

    # A list's items, or null when the value is not one.
    static [System.Collections.Generic.List[object]] Items([object]$value) {
        if ($null -eq $value -or $value -is [string] -or $value -is [System.Collections.IDictionary] -or $value -isnot [System.Collections.IEnumerable]) {
            return $null
        }
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $value) { $items.Add($item) }
        return $items
    }

    # A scalar's lines: one, or a block's header and lines, each without the indent.
    [string[]] Scalar([object]$value) {
        if ($null -eq $value) { return @('null') }
        if ($value -is [bool]) { return @($value.ToString().ToLowerInvariant()) }
        if ($value -is [double] -or $value -is [single]) { return @([LdoYamlWriter]::Float([double]$value)) }
        if ($value -is [int] -or $value -is [long] -or $value -is [System.Numerics.BigInteger] -or $value -is [decimal] -or
            $value -is [short] -or $value -is [byte] -or $value -is [sbyte] -or $value -is [uint16] -or $value -is [uint32] -or $value -is [uint64]) {
            return @(([System.IFormattable]$value).ToString($null, [System.Globalization.CultureInfo]::InvariantCulture))
        }
        if ($null -ne [LdoYamlWriter]::Entries($value)) { return @('{}') }
        if ($null -ne [LdoYamlWriter]::Items($value)) { return @('[]') }
        $text = if ($value -is [datetime]) { $value.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture) }
        elseif ($value -is [datetimeoffset]) { $value.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture) }
        else { [string]$value }
        $block = [LdoYamlWriter]::Block($text)
        if ($null -ne $block) { return $block }
        return @([LdoYamlWriter]::String($text))
    }

    # A float every YAML reader takes as one, written as Python writes it (the shortest that
    # reads back the same, fixed from 1e-4 up to 1e16), with a point YAML 1.1 wants (1.0e-07),
    # and .nan, .inf and -.inf for what JSON cannot hold.
    static [string] Float([double]$value) {
        if ([double]::IsNaN($value)) { return '.nan' }
        if ([double]::IsPositiveInfinity($value)) { return '.inf' }
        if ([double]::IsNegativeInfinity($value)) { return '-.inf' }
        $shortest = $value.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)
        $sign = ''
        if ($shortest.StartsWith([char]'-')) {
            $sign = '-'
            $shortest = $shortest.Substring(1)
        }
        $parts = $shortest.Split([char]'E')
        $mantissa = $parts[0]
        $exponent = if ($parts.Count -gt 1) { [int]::Parse($parts[1], [System.Globalization.CultureInfo]::InvariantCulture) } else { 0 }
        $point = $mantissa.IndexOf([char]'.')
        $before = if ($point -ge 0) { $point } else { $mantissa.Length }
        $digits = $mantissa.Replace('.', '')
        $decimal = $before + $exponent  # where the point falls among the digits
        while ($digits.Length -gt 1 -and $digits[0] -eq [char]'0') {
            $digits = $digits.Substring(1)
            $decimal--
        }
        $digits = $digits.TrimEnd([char]'0')
        if ($digits.Length -eq 0) { return $sign + '0.0' }
        if ($decimal -gt -4 -and $decimal -le 16) {
            if ($decimal -le 0) { return $sign + '0.' + ('0' * (-$decimal)) + $digits }
            if ($decimal -ge $digits.Length) { return $sign + $digits + ('0' * ($decimal - $digits.Length)) + '.0' }
            return $sign + $digits.Substring(0, $decimal) + '.' + $digits.Substring($decimal)
        }
        $scientific = $decimal - 1
        $fraction = if ($digits.Length -gt 1) { $digits.Substring(1) } else { '0' }
        $signed = if ($scientific -lt 0) { '-' } else { '+' }
        return $sign + $digits[0] + '.' + $fraction + 'e' + $signed + ([Math]::Abs($scientific)).ToString('00', [System.Globalization.CultureInfo]::InvariantCulture)
    }

    # The text plain when that reads back as the same string, else as a JSON string.
    static [string] String([string]$text) {
        if ([LdoYamlWriter]::Plain.IsMatch($text) -and [Array]::IndexOf([LdoYamlWriter]::Words, $text.ToLowerInvariant()) -lt 0) {
            return $text
        }
        $quoted = [LdoYamlWriter]::JsonEscape.Replace($text, [System.Text.RegularExpressions.MatchEvaluator] {
                param($found)
                # By code: a switch on strings compares by culture, where controls are ignorable.
                $code = [int][char]$found.Value
                switch ($code) {
                    34 { return '\"' }
                    92 { return '\\' }
                    10 { return '\n' }
                    13 { return '\r' }
                    9 { return '\t' }
                    8 { return '\b' }
                    12 { return '\f' }
                }
                return '\u' + $code.ToString('x4')
            })
        $quoted = [LdoYamlWriter]::Unprintable.Replace($quoted, [System.Text.RegularExpressions.MatchEvaluator] {
                param($found)
                return '\u' + ([int][char]$found.Value).ToString('x4')
            })
        return '"' + $quoted + '"'
    }

    # A multi-line string as a literal block (the header, then the lines unindented), or null
    # when it cannot be one: it starts with a space or a line break (the reader would take that
    # for the indent), holds a control character, or has a line ending in a space or tab, which
    # would be invisible.
    static [string[]] Block([string]$text) {
        if ($text.IndexOf([char]10) -lt 0 -or [LdoYamlWriter]::Control.IsMatch($text) -or
            ($text.Length -gt 0 -and ($text[0] -eq [char]' ' -or $text[0] -eq [char]10))) {
            return $null
        }
        $body = $text.TrimEnd([char]10)
        $trailing = $text.Length - $body.Length
        $chomp = if ($trailing -eq 0) { '|-' } elseif ($trailing -eq 1) { '|' } else { '|+' }
        $lines = [System.Collections.Generic.List[string]]::new()
        $lines.Add($chomp)
        $lines.AddRange($body.Split([char]10))
        for ($i = 1; $i -lt $trailing; $i++) { $lines.Add('') }
        for ($i = 1; $i -lt $lines.Count; $i++) {
            if ($lines[$i].EndsWith([char]' ') -or $lines[$i].EndsWith([char]9)) { return $null }
        }
        return $lines.ToArray()
    }
}

function ConvertTo-LdoYaml {
    <#
    .SYNOPSIS
        Renders an object as clean, human first YAML.

    .DESCRIPTION
        A PowerShell native YAML emitter for the estate's analyst facing files: block style,
        minimal quoting, deterministic key order (use [ordered] hashtables, PSCustomObjects or
        ConvertFrom-LdoJson's objects), and {} / [] for empty collections. A string is left
        plain only when no YAML reader could take it for anything else: yes, no, null, 010,
        1.0, 12:30, 2026-09-24 and @odata.context are quoted, so YAML 1.1 readers (PyYAML,
        yamllint, Ansible), YAML 1.2 readers (yq) and Terraform's yamldecode read back exactly
        what was written. A multi-line string (KQL) is a literal block that keeps its ending exactly:
        |- with no final line break, | with one, |+ with more.

        The twin of the ldo CLI's ldo json show --yaml: both write the same YAML, by the
        same shared cases. Pair with ConvertFrom-LdoYaml for round trips.

    .PARAMETER InputObject
        The object to render (typically an [ordered] hashtable, PSCustomObject or
        ConvertFrom-LdoJson's output).

    .PARAMETER Depth
        Maximum nesting depth. Defaults to 32.

    .PARAMETER Indent
        Spaces per level. Defaults to 2.

    .EXAMPLE
        [ordered]@{ display_name = 'Rule'; query = "A`n| take 1" } | ConvertTo-LdoYaml

    .EXAMPLE
        ConvertFrom-LdoJson -Path ./rule.json | ConvertTo-LdoYaml | Set-Content ./rule.yaml

    .OUTPUTS
        System.String
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][AllowNull()]$InputObject,
        [int]$Depth = 32,
        [ValidateRange(1, 8)][int]$Indent = 2
    )

    process {
        return [LdoYamlWriter]::new($Indent, $Depth).Render($InputObject)
    }
}

# Reading YAML -------------------------------------------------------------------------------
#
# The twin of the ldo CLI's core.yaml_reader (libre-devops/ldo-cli), by the shared cases in
# tests/shared/yaml-read.json: YAML read with nothing installed, as YAML 1.2 reads it. Values are
# typed by YAML 1.2's core schema, as yq types them: true, false, null and ~ in lower, title or
# upper case, whole numbers (12, 0o14, 0xC) as [long] or BigInteger, and floats (1.5, 1e3, .inf,
# .nan) as [double]. Everything else is a string, so yes, on, 12:30 and 2026-09-24 stay strings,
# where YAML 1.1 (PyYAML, Ansible) makes a boolean, a number and a date of them, and 010 is ten.
# Terraform's yamldecode agrees with neither: it reads yes and on as YAML 1.1 does, and rewrites
# dates (Checking YAML, below). Maps are ordered, case-sensitive dictionaries whose keys are their
# text as written; lists are arrays. Anchors, aliases and << merges are filled in.
#
# Refused, with the line and column: a tag other than the core schema's (!Ref, !reference,
# !!timestamp), a key that is not text, a tab in indentation, control characters, aliases that
# stand for more than a million values (a YAML bomb), nesting past 100, and a whole number of
# more than 4300 digits in decimal, however it is written.
#
# Text is compared ordinally throughout (String.Equals, char -ceq, ordinal collections): -ceq on
# strings compares by culture, where a zero-width character is nothing, and switch and -in do too.

class LdoYamlNote {
    # Something found in YAML that is read all the same: where (line and column, from 1, the
    # column in characters), how much it matters, which rule, and what it means.
    [int]$Line
    [int]$Column
    [string]$Severity
    [string]$Rule
    [string]$Message

    LdoYamlNote([int]$line, [int]$column, [string]$severity, [string]$rule, [string]$message) {
        $this.Line = $line
        $this.Column = $column
        $this.Severity = $severity
        $this.Rule = $rule
        $this.Message = $message
    }
}

class LdoYamlError : System.FormatException {
    # YAML that cannot be read: where (line and column, from 1), by which rule, and what to do
    # about it, if anything. Rule is not-yaml for text that is not YAML, or names what was
    # refused: tab-indent, unclosed-quote, control-character, directive, tag, tag-value,
    # complex-key, unknown-alias, recursive-alias, alias-limit, too-deep, merge or number; and
    # empty for text holding no document. Detail is the message without its line and column:
    # what was found, and why.
    [int]$Line
    [int]$Column
    [string]$Rule
    [string]$Hint
    [string]$Detail

    LdoYamlError([string]$message, [int]$line, [int]$column, [string]$rule, [string]$hint) : base($message) {
        $this.Line = $line
        $this.Column = $column
        $this.Rule = $rule
        $this.Hint = $hint
        $this.Detail = $message
    }
}

class LdoYamlParsed {
    # A stream's documents, and the notes on them.
    [object[]]$Documents
    [LdoYamlNote[]]$Notes
}

class LdoYamlPlain {
    # A plain (unquoted) key or value with no tag, as written, and where it starts: what readers
    # other than this one may type differently.
    [string]$Text
    [int]$Line
    [int]$Column
    [bool]$Key

    LdoYamlPlain([string]$text, [int]$line, [int]$column, [bool]$key) {
        $this.Text = $text
        $this.Line = $line
        $this.Column = $column
        $this.Key = $key
    }
}

class LdoYamlPlaces {
    # Where each key and value in a scanned stream was written, as a line and column: for a
    # value inside an alias, where the anchor's node wrote it, and for a key a << merged in,
    # where the map it came from wrote it. Maps and Lists are by the map or list itself.
    [object[]]$Documents
    [int[]]$Roots
    [System.Collections.Generic.Dictionary[object, object]]$Maps
    [System.Collections.Generic.Dictionary[object, int[]]]$Lists
    [object]$Reader

    LdoYamlPlaces([object[]]$documents, [int[]]$roots, [System.Collections.Generic.Dictionary[object, object]]$maps, [System.Collections.Generic.Dictionary[object, int[]]]$lists, [object]$reader) {
        $this.Documents = $documents
        $this.Roots = $roots
        $this.Maps = $maps
        $this.Lists = $lists
        $this.Reader = $reader
    }

    # Where the value a path names in a document starts, or with key where its key is (an
    # item's place for a list), as line and column. A value left empty is placed at its key.
    [int[]] At([int]$document, [object[]]$path, [bool]$key) {
        $found = $this.Roots[$document]
        $container = $this.Documents[$document]
        for ($i = 0; $i -lt $path.Count; $i++) {
            $last = $i -eq $path.Count - 1
            $found = $this.Offset($container, $path[$i], $key -and $last, $found)
            if (-not $last) {
                if ($container -is [System.Collections.IDictionary]) { $container = $container[[string]$path[$i]] } else { $container = $container[[int]$path[$i]] }
            }
        }
        return $this.Reader.Place($found)
    }

    [int] Offset([object]$container, [object]$step, [bool]$key, [int]$near) {
        if ($container -is [System.Collections.IDictionary]) {
            $written = $null
            $pair = $null
            if (-not $this.Maps.TryGetValue($container, [ref]$written) -or -not $written.TryGetValue([string]$step, [ref]$pair)) { return $near }
            if ($key -or $pair[1] -lt 0) { return $pair[0] }
            return $pair[1]
        }
        $starts = $null
        if ($step -is [int] -and $this.Lists.TryGetValue($container, [ref]$starts) -and $step -lt $starts.Count) { return $starts[$step] }
        return $near
    }
}

class LdoYamlScan {
    # What reading a stream found, up to its first error: the warnings, every plain key and
    # value with no tag, in order, and the error, if there was one; and with no error, the
    # documents and where each of their keys and values was written.
    [LdoYamlNote[]]$Notes = @()
    [LdoYamlPlain[]]$Plains = @()
    [LdoYamlError]$Error
    [object[]]$Documents = @()
    [LdoYamlPlaces]$Places
}

class LdoYamlScalar {
    # A scalar as written, before it is typed: plain text is typed by the core schema, and
    # quoted text and blocks are strings.
    [string]$Text
    [bool]$Plain
    [int]$At

    LdoYamlScalar([string]$text, [bool]$plain, [int]$at) {
        $this.Text = $text
        $this.Plain = $plain
        $this.At = $at
    }
}

class LdoYamlProps {
    # A node's anchor and tag (either may be empty), and where they were written.
    [string]$Anchor
    [string]$Tag
    [int]$At

    LdoYamlProps([string]$anchor, [string]$tag, [int]$at) {
        $this.Anchor = $anchor
        $this.Tag = $tag
        $this.At = $at
    }
}

class LdoYamlFlow {
    # A node read inside [ ] or { }, and what it gives as a key: its text (HasKey) when it is
    # plain or quoted text with no anchor or tag, and Why it cannot be one otherwise. JsonLike
    # (quoted, or a collection) lets a ':' follow it with no space; Explicit is a ? key.
    [object]$Value
    [string]$Key
    [bool]$HasKey
    [bool]$Plain
    [bool]$JsonLike
    [string]$Why
    [bool]$Explicit
    [int]$At  # where a scalar starts

    LdoYamlFlow([object]$value, [string]$why) {
        $this.Value = $value
        $this.Why = $why
    }
}

class LdoYamlEntries {
    # A map as it is read: its entries in order, the << merges among them, and where each key
    # and value was written (ValueAts is -1 for a key with no value).
    [object]$Reader
    [System.Collections.Generic.List[string]]$Keys = [System.Collections.Generic.List[string]]::new()
    [System.Collections.Generic.List[bool]]$Merges = [System.Collections.Generic.List[bool]]::new()
    [System.Collections.Generic.List[object]]$Values = [System.Collections.Generic.List[object]]::new()
    [System.Collections.Generic.List[int]]$KeyAts = [System.Collections.Generic.List[int]]::new()
    [System.Collections.Generic.List[int]]$ValueAts = [System.Collections.Generic.List[int]]::new()
    [System.Collections.Generic.Dictionary[string, int]]$First = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)

    LdoYamlEntries([object]$reader) {
        $this.Reader = $reader
    }

    # Add a key (written at $at, its value at $valueAt, or -1 when it has none), warning when it
    # was given before. Only a plain << merges.
    [void] Add([string]$key, [bool]$plain, [object]$value, [int]$at, [int]$valueAt) {
        if ($this.First.ContainsKey($key)) {
            $this.Reader.Duplicate($key, $this.First[$key], $at)
        }
        else {
            $this.First[$key] = $at
        }
        $merge = $plain -and [string]::Equals($key, '<<')
        $this.Keys.Add($key)
        $this.Merges.Add($merge)
        $this.KeyAts.Add($at)
        $this.ValueAts.Add($valueAt)
        if ($merge) { $this.Values.Add($this.Reader.Merged($value, $at)) } else { $this.Values.Add($value) }
    }

    # The map. A << merge puts the keys of the maps it names where it stands, but not a key the
    # map sets itself, wherever that is, nor one an earlier merge gave: the first map named wins.
    [System.Collections.Specialized.OrderedDictionary] Build() {
        $own = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        for ($i = 0; $i -lt $this.Keys.Count; $i++) {
            if (-not $this.Merges[$i]) { [void]$own.Add($this.Keys[$i]) }
        }
        $mapping = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $places = [System.Collections.Generic.Dictionary[string, int[]]]::new([System.StringComparer]::Ordinal)
        for ($i = 0; $i -lt $this.Keys.Count; $i++) {
            if (-not $this.Merges[$i]) {
                $mapping[[string]$this.Keys[$i]] = $this.Values[$i]
                $places[[string]$this.Keys[$i]] = [int[]]@($this.KeyAts[$i], $this.ValueAts[$i])
                continue
            }
            foreach ($source in [object[]]$this.Values[$i]) {
                $written = $this.Reader.MapPlaces($source)
                # get_Keys: .Keys on a map holding a key named Keys gives that key's value.
                foreach ($key in [string[]]@($source.get_Keys())) {
                    if (-not $own.Contains($key) -and -not $mapping.Contains($key)) {
                        $mapping[$key] = $source[$key]
                        $place = [int[]]@($this.KeyAts[$i], -1)
                        if ($written.ContainsKey($key)) { $place = $written[$key] }
                        $places[$key] = $place
                    }
                }
            }
        }
        $this.Reader.PlacedMap($mapping, $places)
        return $mapping
    }
}

class LdoYamlReader {
    # One pass over a YAML stream, by recursive descent: Pos is how far it has read, as an
    # offset in the text. Parent throughout is the indent of the map or list a node is in (-1 at
    # the top): its lines below its first must be indented more than that.
    #
    # An error is not left to unwind the whole descent: PowerShell catches and throws again at
    # every method on the way out, each time on top of the stack, so an error 70 maps deep runs
    # out of stack and ends the process. Instead each map and list catches what is thrown inside
    # it, keeps the first as Failure, and returns; each loop stops when Failure is set; and the
    # document throws it from the top. So the error is the first one met, as the ldo CLI's is.

    # How many values aliases may stand for in one stream, each counted whole. Past this a file
    # is a YAML bomb (a billion laughs), or far bigger than it looks.
    static [int]$AliasLimit = 1000000
    # How deep maps and lists may nest, an alias's own nesting included.
    static [int]$DepthLimit = 100
    # The most digits a decimal number may have: Python's limit, which the ldo CLI meets.
    static [int]$MaxDigits = 4300
    # A whole number of more digits than that in decimal, however it is written: the ldo CLI
    # could not write it out, so neither reads one.
    static [System.Numerics.BigInteger]$TooBig = [System.Numerics.BigInteger]::Pow(10, [LdoYamlReader]::MaxDigits)

    static [System.Collections.Generic.HashSet[string]]$Tags = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('!', '!!str', '!!int', '!!float', '!!bool', '!!null', '!!map', '!!seq'), [System.StringComparer]::Ordinal)
    static [string]$CorePrefix = 'tag:yaml.org,2002:'
    static [string]$TagHint = "a custom tag, such as CloudFormation's !Ref or GitLab's !reference, means something only to the tool it was written for, so it is not read"
    static [string]$KeyWhy = "a key here is plain or quoted text on one line, as JSON's keys are text"
    static [string]$NoKey = 'an explicit key (?) with no key'
    static [System.Collections.Generic.HashSet[string]]$Nulls = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('null', 'Null', 'NULL', '~', ''), [System.StringComparer]::Ordinal)
    static [System.Collections.Generic.HashSet[string]]$Trues = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('true', 'True', 'TRUE'), [System.StringComparer]::Ordinal)
    static [System.Collections.Generic.HashSet[string]]$Falses = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('false', 'False', 'FALSE'), [System.StringComparer]::Ordinal)

    static [regex]$DecimalPattern = [regex]::new('\A[-+]?[0-9]+\z')
    static [regex]$OctalPattern = [regex]::new('\A0o[0-7]+\z')
    static [regex]$HexPattern = [regex]::new('\A0x[0-9a-fA-F]+\z')
    static [regex]$FloatPattern = [regex]::new('\A[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?\z')
    static [regex]$InfinityPattern = [regex]::new('\A[-+]?\.(?:inf|Inf|INF)\z')
    static [regex]$NanPattern = [regex]::new('\A\.(?:nan|NaN|NAN)\z')

    # What YAML allows nowhere in a file: control characters but tab and line breaks (NEL,
    # U+0085, is allowed), DEL, lone surrogates (a pair is one character), and U+FFFE and U+FFFF.
    static [regex]$Unprintable = [regex]::new('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ufffe\uffff]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]')
    static [regex]$Spaces = [regex]::new('\G[ \t]*')
    static [regex]$NamePattern = [regex]::new('\G[^ \t\n,\[\]{}]+')
    static [regex]$TagPattern = [regex]::new('\G![^ \t\n,\[\]{}]*')
    static [regex]$DirectivePattern = [regex]::new('\A%YAML[ \t]+(1\.[0-9]+)[ \t]*(?:#.*)?\z')
    static [regex]$DirectiveName = [regex]::new('\G%[^ \t\n]*')
    # Plain text on one line: up to a ': ' (or a ':' ending the line), a ' #', or the line's end;
    # inside [ ] or { }, also up to , [ ] { } and a ':' before one of them.
    static [regex]$PlainBlock = [regex]::new('\G(?:[^\n:#]|:(?=[^ \t\n])|(?<=[^ \t])#)*')
    static [regex]$PlainFlow = [regex]::new('\G(?:[^\n:#,\[\]{}]|:(?=[^ \t\n,\[\]{}])|(?<=[^ \t])#)*')
    # What plain text may start with: anything but an indicator, or - ? : before more text.
    static [regex]$PlainStartBlock = [regex]::new('\G(?:[^ \t\n\-?:,\[\]{}#&*!|>''"%@`]|[-?:](?=[^ \t\n]))')
    static [regex]$PlainStartFlow = [regex]::new('\G(?:[^ \t\n\-?:,\[\]{}#&*!|>''"%@`]|[-?:](?=[^ \t\n,\[\]{}]))')
    static [regex]$DoubleRun = [regex]::new('\G[^"\\\n]*')
    static [regex]$SingleRun = [regex]::new("\G[^'\n]*")
    static [regex]$HexDigits = [regex]::new('\A[0-9a-fA-F]+\z')

    static [System.Collections.Generic.Dictionary[string, string]]$Escapes = [LdoYamlReader]::Table(@(
            '0', [string][char]0, 'a', [string][char]7, 'b', [string][char]8, 't', "`t", "`t", "`t",
            'n', "`n", 'v', [string][char]11, 'f', [string][char]12, 'r', "`r", 'e', [string][char]27,
            ' ', ' ', '"', '"', '/', '/', '\', '\', 'N', [string][char]0x85, '_', [string][char]0xA0,
            'L', [string][char]0x2028, 'P', [string][char]0x2029))
    static [System.Collections.Generic.Dictionary[string, string]]$HexEscapes = [LdoYamlReader]::Table(@('x', '2', 'u', '4', 'U', '8'))
    # What cannot start a value, and why: each is what|why.
    static [System.Collections.Generic.Dictionary[string, string]]$CannotStartWhy = [LdoYamlReader]::Table(@(
            ']', 'a ] with no [ before it|', '}', 'a } with no { before it|', ',', 'a , with no value before it|',
            '|', 'a | block inside [ ] or { }|', '>', 'a > block inside [ ] or { }|', '-', 'a - with nothing after it|',
            ':', 'a : with no key before it|', '@', 'a value starting with @|YAML keeps @ for later, so quote it',
            '`', 'a value starting with `|YAML keeps ` for later, so quote it', '%', 'a value starting with %|quote it'))
    # Where a key should be, what was there instead.
    static [System.Collections.Generic.Dictionary[string, string]]$NotKeys = [LdoYamlReader]::Table(@(
            '?', 'an explicit key (?) that is not text', '[', 'a list or map as a key', '{', 'a list or map as a key',
            '*', 'an alias as a key', '&', 'an anchor or tag on a key', '!', 'an anchor or tag on a key'))
    # What a tag on a scalar asks for: the kinds of text that can be one|what it is.
    static [System.Collections.Generic.Dictionary[string, string]]$TagKinds = [LdoYamlReader]::Table(@(
            '!!int', 'int|a whole number', '!!float', 'int float|a number', '!!bool', 'bool|true or false', '!!null', 'null|null'))

    [string]$Text
    [int]$Pos
    [System.Collections.Generic.List[LdoYamlNote]]$Notes = [System.Collections.Generic.List[LdoYamlNote]]::new()
    [int[]]$Starts
    # The text with four NULs after it, so a character a few ahead can be looked at without a
    # method call (a call costs some twenty times a comparison here) and without checking the
    # length first: past the end it is NUL, which the text cannot hold (it is refused).
    [string]$Padded
    [bool]$Astral
    [System.Collections.Generic.Dictionary[string, object]]$Anchors
    [System.Collections.Generic.HashSet[string]]$Open = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    [System.Collections.Generic.Dictionary[object, int[]]]$Measured = [System.Collections.Generic.Dictionary[object, int[]]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    [int]$Expanded
    [int]$Depth
    [LdoYamlError]$Failure
    # Each plain key and value with no tag, by where it starts, when checking (Scan): text|key.
    [System.Collections.Generic.Dictionary[int, object[]]]$Plains
    # Where each map's keys and values, each list's items and each document start, by the map
    # or list itself, when checking: the offsets each holds are its entries' own.
    [System.Collections.Generic.Dictionary[object, object]]$Maps = [System.Collections.Generic.Dictionary[object, object]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    [System.Collections.Generic.Dictionary[object, int[]]]$Lists = [System.Collections.Generic.Dictionary[object, int[]]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    [System.Collections.Generic.List[int]]$Roots = [System.Collections.Generic.List[int]]::new()
    # Where the node the last Value or Below read starts, or -1 when it was empty.
    [int]$NodeStart = -1

    # Text written first|second, split at its last |, as the tables above hold two things each.
    static [string[]] Pair([string]$text) {
        $bar = $text.LastIndexOf([char]'|')
        return [string[]]@($text.Substring(0, $bar), $text.Substring($bar + 1))
    }

    static [System.Collections.Generic.Dictionary[string, string]] Table([string[]]$pairs) {
        $table = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        for ($i = 0; $i -lt $pairs.Count; $i += 2) { $table[$pairs[$i]] = $pairs[$i + 1] }
        return $table
    }

    # Every document in the text, read as YAML 1.2, and warnings on them: a key given twice, and
    # a %YAML directive for a version other than 1.2. A byte order mark is dropped, and a line
    # may end CR LF or CR. Throws LdoYamlError saying where the text cannot be read.
    static [LdoYamlParsed] Parse([string]$source) {
        $given = [LdoYamlReader]::Normalised($source)
        if ($given.Trim([char[]]@(' ', "`t", "`n")).Length -eq 0) { throw [LdoYamlReader]::Empty() }
        $reader = [LdoYamlReader]::new($given)
        $documents = $reader.Read()
        if ($documents.Count -eq 0) { throw [LdoYamlReader]::NoDocument() }
        $parsed = [LdoYamlParsed]::new()
        $parsed.Documents = $documents
        $parsed.Notes = $reader.Notes.ToArray()
        return $parsed
    }

    # The text read as Parse reads it, for checking it: what stops it being read is not thrown
    # but given as Error, with all found before it, and every plain key and value is kept.
    static [LdoYamlScan] Scan([string]$source) {
        $scan = [LdoYamlScan]::new()
        $given = [LdoYamlReader]::Normalised($source)
        if ($given.Trim([char[]]@(' ', "`t", "`n")).Length -eq 0) {
            $scan.Error = [LdoYamlReader]::Empty()
            return $scan
        }
        $reader = $null
        try {
            $reader = [LdoYamlReader]::new($given)
        }
        catch {
            # A control character, found before reading.
            $cause = [LdoYamlReader]::Cause($_.Exception)
            if ($cause -isnot [LdoYamlError]) { throw }
            $scan.Error = $cause
            return $scan
        }
        $reader.Plains = [System.Collections.Generic.Dictionary[int, object[]]]::new()
        $documents = $null
        try {
            $documents = $reader.Read()
            if ($documents.Count -eq 0) { $scan.Error = [LdoYamlReader]::NoDocument() }
        }
        catch {
            $cause = [LdoYamlReader]::Cause($_.Exception)
            if ($cause -isnot [LdoYamlError]) { throw }
            $scan.Error = $cause
        }
        $scan.Notes = $reader.Notes.ToArray()
        $places = [int[]]::new($reader.Plains.Count)
        $reader.Plains.Keys.CopyTo($places, 0)
        [Array]::Sort($places)
        $found = [System.Collections.Generic.List[LdoYamlPlain]]::new()
        foreach ($at in $places) {
            $plain = $reader.Plains[$at]
            $place = $reader.Place($at)
            $found.Add([LdoYamlPlain]::new([string]$plain[0], $place[0], $place[1], [bool]$plain[1]))
        }
        $scan.Plains = $found.ToArray()
        if ($null -eq $scan.Error) {
            $scan.Documents = $documents
            $scan.Places = $reader.Places($documents)
        }
        return $scan
    }

    # The text with no byte order mark, and every line ending a line feed.
    static [string] Normalised([string]$source) {
        $given = $source
        if ($given.Length -gt 0 -and $given[0] -ceq [char]0xFEFF) { $given = $given.Substring(1) }
        return $given.Replace("`r`n", "`n").Replace("`r", "`n")
    }

    static [LdoYamlError] Empty() {
        return [LdoYamlError]::new('the input is empty', 0, 0, 'empty', '')
    }

    static [LdoYamlError] NoDocument() {
        return [LdoYamlError]::new('the input holds no document, only comments', 0, 0, 'empty', '')
    }

    # The LdoYamlError behind an exception, which PowerShell may have wrapped on the way out.
    static [System.Exception] Cause([System.Exception]$exception) {
        while ($exception -is [System.Management.Automation.MethodInvocationException] -and $null -ne $exception.InnerException) {
            $exception = $exception.InnerException
        }
        return $exception
    }

    LdoYamlReader([string]$text) {
        $this.Text = $text
        $found = [System.Collections.Generic.List[int]]::new()
        $found.Add(0)
        $at = $text.IndexOf([char]10)
        while ($at -ge 0) {
            $found.Add($at + 1)
            $at = $text.IndexOf([char]10, $at + 1)
        }
        $this.Starts = $found.ToArray()
        $this.Padded = $text + [string]::new([char]0, 4)
        $this.Astral = $text -cmatch '[\ud800-\udfff]'
        $control = [LdoYamlReader]::Unprintable.Match($text)
        if ($control.Success) {
            $code = ([int][char]$control.Value[0]).ToString('X4')
            throw $this.Fail('control-character', "not YAML: a control character (U+$code)", $control.Index,
                'YAML allows none in a file', 'write it inside double quotes as an escape, such as \u0007')
        }
    }

    # Typing ----------------------------------------------------------------------------------

    # The kind (null, bool, int, float, str, or too-long for a whole number of more than
    # MaxDigits digits in decimal) and value the core schema gives text written plain.
    static [object[]] Core([string]$text) {
        if ([LdoYamlReader]::Nulls.Contains($text)) { return @('null', $null) }
        if ([LdoYamlReader]::Trues.Contains($text)) { return @('bool', $true) }
        if ([LdoYamlReader]::Falses.Contains($text)) { return @('bool', $false) }
        $invariant = [System.Globalization.CultureInfo]::InvariantCulture
        if ([LdoYamlReader]::DecimalPattern.IsMatch($text)) {
            if ($text.TrimStart([char[]]@('+', '-')).Length -gt [LdoYamlReader]::MaxDigits) { return @('too-long', $null) }
            return @('int', [LdoYamlReader]::Whole([System.Numerics.BigInteger]::Parse($text, $invariant)))
        }
        if ([LdoYamlReader]::OctalPattern.IsMatch($text)) {
            $value = [System.Numerics.BigInteger]::Zero
            foreach ($digit in $text.Substring(2).ToCharArray()) { $value = $value * 8 + ([int]$digit - 48) }
            if ($value -ge [LdoYamlReader]::TooBig) { return @('too-long', $null) }
            return @('int', [LdoYamlReader]::Whole($value))
        }
        if ([LdoYamlReader]::HexPattern.IsMatch($text)) {
            $value = [System.Numerics.BigInteger]::Parse('0' + $text.Substring(2), [System.Globalization.NumberStyles]::AllowHexSpecifier, $invariant)
            if ($value -ge [LdoYamlReader]::TooBig) { return @('too-long', $null) }
            return @('int', [LdoYamlReader]::Whole($value))
        }
        if ([LdoYamlReader]::FloatPattern.IsMatch($text)) {
            return @('float', [double]::Parse($text, [System.Globalization.NumberStyles]::Float, $invariant))
        }
        if ([LdoYamlReader]::InfinityPattern.IsMatch($text)) {
            $infinity = if ($text[0] -ceq [char]'-') { [double]::NegativeInfinity } else { [double]::PositiveInfinity }
            return @('float', $infinity)
        }
        if ([LdoYamlReader]::NanPattern.IsMatch($text)) { return @('float', [double]::NaN) }
        return @('str', $text)
    }

    # A whole number as a [long] when it fits in one, else a BigInteger.
    static [object] Whole([System.Numerics.BigInteger]$value) {
        if ($value -ge [long]::MinValue -and $value -le [long]::MaxValue) { return [long]$value }
        return $value
    }

    # Blocks ----------------------------------------------------------------------------------

    # A > block's lines as one text: a line break between two lines of text becomes a space,
    # unless empty lines come between them (each is a line break), or either line is more
    # indented (starts with a space or tab), whose breaks are all kept.
    static [string] Folded([System.Collections.Generic.List[string]]$lines) {
        $leading = 0
        while ($lines[$leading].Length -eq 0) { $leading++ }
        $previous = $lines[$leading]
        $pieces = [System.Text.StringBuilder]::new()
        [void]$pieces.Append([char]10, $leading).Append($previous)
        $empty = 0
        for ($i = $leading + 1; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line.Length -eq 0) {
                $empty++
                continue
            }
            if (-not [LdoYamlReader]::Indented($previous) -and -not [LdoYamlReader]::Indented($line)) {
                if ($empty -eq 0) { [void]$pieces.Append(' ') } else { [void]$pieces.Append([char]10, $empty) }
            }
            else {
                [void]$pieces.Append([char]10, $empty + 1)
            }
            [void]$pieces.Append($line)
            $previous = $line
            $empty = 0
        }
        return $pieces.ToString()
    }

    static [bool] Indented([string]$line) {
        return $line[0] -ceq [char]' ' -or $line[0] -ceq [char]"`t"
    }

    # A block's text with its ending as chomp says: strip keeps no final line break, clip one,
    # and keep every one, the empty lines after it included.
    static [string] Chomped([string]$body, [bool]$text, [bool]$ended, [int]$trailing, [string]$chomp) {
        if ([string]::Equals($chomp, 'strip')) { return $body }
        if (-not $text) {
            if ([string]::Equals($chomp, 'keep')) { return [string]::new([char]10, $trailing) }
            return ''
        }
        $end = if ($ended) { "`n" } else { '' }
        if ([string]::Equals($chomp, 'clip')) { return $body + $end }
        return $body + $end + [string]::new([char]10, $trailing)
    }

    static [int] LeadingSpaces([string]$line) {
        return $line.Length - $line.TrimStart([char]' ').Length
    }

    # Text as Python's repr writes it, for a message: quoted, with what cannot be seen escaped.
    static [string] Repr([string]$text) {
        $quote = if ($text.Contains("'") -and -not $text.Contains('"')) { '"' } else { "'" }
        $out = [System.Text.StringBuilder]::new($quote)
        foreach ($char in $text.ToCharArray()) {
            $code = [int]$char
            if ($char -ceq [char]'\') { [void]$out.Append('\\') }
            elseif ([string]::Equals([string]$char, $quote)) { [void]$out.Append('\').Append($char) }
            elseif ($code -eq 10) { [void]$out.Append('\n') }
            elseif ($code -eq 9) { [void]$out.Append('\t') }
            elseif ($code -eq 13) { [void]$out.Append('\r') }
            elseif ($code -lt 32 -or ($code -ge 0x7F -and $code -le 0xA0) -or $code -eq 0xAD) { [void]$out.Append('\x' + $code.ToString('x2')) }
            elseif ($code -eq 0x2028 -or $code -eq 0x2029) { [void]$out.Append('\u' + $code.ToString('x4')) }
            else { [void]$out.Append($char) }
        }
        return $out.Append($quote).ToString()
    }

    # The stream ------------------------------------------------------------------------------

    # Every document in the stream, in order.
    [object[]] Read() {
        $documents = [System.Collections.Generic.List[object]]::new()
        while ($this.NextContent($false)) {
            if ([string]::Equals($this.Marker(), '...')) {
                $this.DocumentEnd()
                continue
            }
            try {
                $documents.Add($this.Document())
            }
            catch {
                # What went wrong after a map or list kept an error is not the error.
                if ($null -ne $this.Failure) { throw $this.Failure }
                throw
            }
        }
        return $documents.ToArray()
    }

    [object] Document() {
        $this.Anchors = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $value = $null
        $first = $this.Pos
        if ($this.Directives() -or [string]::Equals($this.Marker(), '---')) {
            if (-not [string]::Equals($this.Marker(), '---')) {
                throw $this.Fail('not-yaml', 'not YAML: directives with no --- after them')
            }
            $first = $this.Pos  # the ---, unless a value follows it
            $this.Pos += 3
            $value = $this.Value(-1, $true, $false)
            if ($this.NodeStart -ge 0) { $first = $this.NodeStart }
        }
        else {
            $value = $this.ReadNode(-1, $true, $false, $null)
        }
        if ($null -ne $this.Failure) { throw $this.Failure }
        $this.Roots.Add($first)
        if ($this.NextContent($false) -and -not [string]::Equals($this.Marker(), '---')) {
            if (-not [string]::Equals($this.Marker(), '...')) {
                throw $this.Fail('not-yaml', 'not YAML: more after the document has ended', $this.Pos,
                    'a stream starts each document after the first with ---', '')
            }
            $this.DocumentEnd()
        }
        return $value
    }

    [void] DocumentEnd() {
        $this.Pos += 3
        if (-not $this.LineEnds()) { throw $this.Fail('not-yaml', 'not YAML: more on the line after ...') }
    }

    # Read the % lines that may start a document; whether there were any.
    [bool] Directives() {
        $found = $false
        while (($this.Padded[$this.Pos] -ceq [char]'%') -and $this.LineStart($this.Pos)) {
            $this.Directive()
            $found = $true
            if (-not $this.NextContent($false)) {
                throw $this.Fail('not-yaml', 'not YAML: directives with no document after them')
            }
        }
        return $found
    }

    [void] Directive() {
        $start = $this.Pos
        $end = $this.LineEnd($start)
        $version = [LdoYamlReader]::DirectivePattern.Match($this.Text.Substring($start, $end - $start))
        if (-not $version.Success) {
            $name = $this.Text.Substring($start, $this.EndOf([LdoYamlReader]::DirectiveName, $start) - $start)
            throw $this.Fail('directive', "the directive $name", $start, 'only %YAML is read', '')
        }
        $number = $version.Groups[1].Value
        if (-not [string]::Equals($number, '1.2')) {
            $this.Note($start, 'warning', 'yaml-version',
                "a %YAML $number directive, but this reads YAML 1.2, where yes and on are strings and 010 is ten")
        }
        $this.Pos = $end
    }

    # Block nodes -----------------------------------------------------------------------------

    # The node after a key's colon, an item's dash or ---: on the same line, or on the lines
    # below if they are indented more than parent; null if neither.
    [object] Value([int]$parent, [bool]$compact, [bool]$inMap) {
        if ($this.LineEnds()) { return $this.Below($parent, $inMap, $null) }
        $first = $this.Pos
        $value = $this.ReadNode($parent, $compact, $inMap, $null)
        $this.NodeStart = $first  # after reading, as the nodes inside set it too
        return $value
    }

    # The node on the lines below, if indented more than parent. A key's value may also be a
    # list at the key's own indent (inMap), as YAML allows. Held is an anchor or tag written
    # alone on the line before, for this node.
    [object] Below([int]$parent, [bool]$inMap, [object]$held) {
        $first = -1
        $value = $null
        if (-not $this.NextContent($false) -or $this.Marker()) {
            $value = $this.Finish($held, [LdoYamlScalar]::new('', $true, $this.Pos))
        }
        elseif ($this.Column($this.Pos) -gt $parent) {
            $first = $this.Pos
            $value = $this.ReadNode($parent, $true, $false, $held)
        }
        elseif ($this.Column($this.Pos) -eq $parent -and $inMap -and $this.AtDash()) {
            $first = $this.Pos
            $value = $this.Finish($held, $this.BlockSequence($this.Column($this.Pos), $true))
        }
        else {
            $value = $this.Finish($held, [LdoYamlScalar]::new('', $true, $this.Pos))
        }
        $this.NodeStart = $first
        return $value
    }

    # The node whose first character is here. Compact lets a map or list start on this line, as
    # at the start of a line or after a dash.
    [object] ReadNode([int]$parent, [bool]$compact, [bool]$inMap, [object]$held) {
        $column = $this.Column($this.Pos)
        if ($compact -and $this.AtDash()) {
            return $this.Finish($held, $this.BlockSequence($column, $false))
        }
        if ($compact -and ($this.KeyAhead() -or $this.ExplicitKeyHere())) {
            return $this.Finish($held, $this.BlockMapping($column))
        }
        $props = $this.Properties($held)
        if (-not [object]::ReferenceEquals($props, $held) -and $this.LineEnds()) {
            return $this.Below($parent, $inMap, $props)
        }
        return $this.Inline($parent, $compact, $props)
    }

    # A node that starts on this line and is not a map or list in block style: a scalar, a
    # block, a flow collection or an alias.
    [object] Inline([int]$parent, [bool]$compact, [object]$props) {
        $start = $this.Pos
        $this.RefuseCollection($compact)
        if (($this.Padded[$this.Pos] -ceq [char]'*')) {
            $value = $this.AliasWith($props)
            $this.LineDone('an alias', $start)
            return $value
        }
        if (($this.Padded[$this.Pos] -ceq [char]'|') -or ($this.Padded[$this.Pos] -ceq [char]'>')) {
            return $this.Finish($props, $this.BlockScalar($parent))
        }
        return $this.Finish($props, $this.BlockFlowOrScalar($parent, $start))
    }

    # Refuse a map or list in block style where one cannot start.
    [void] RefuseCollection([bool]$compact) {
        if ($this.KeyAhead()) {
            if ($compact) { throw $this.Fail('complex-key', 'an anchor or tag on a key', $this.Pos, [LdoYamlReader]::KeyWhy, '') }
            throw $this.Fail('not-yaml', 'not YAML: a map starting on the line of its key', $this.Pos, 'start it on the next line, indented', '')
        }
        if ($this.AtDash()) {
            throw $this.Fail('not-yaml', 'not YAML: a list starting on the line of its key', $this.Pos, 'start it on the next line', '')
        }
    }

    [object] BlockFlowOrScalar([int]$parent, [int]$start) {
        if (($this.Padded[$this.Pos] -ceq [char]'[') -or ($this.Padded[$this.Pos] -ceq [char]'{')) {
            $collection = $this.FlowCollection()
            $this.LineDone('a list or map', $start)
            return $collection
        }
        if (($this.Padded[$this.Pos] -ceq [char]'"') -or ($this.Padded[$this.Pos] -ceq [char]"'")) {
            $scalar = [LdoYamlScalar]::new($this.Quoted(), $false, $start)
            $this.LineDone('a quoted string', $start)
            return $scalar
        }
        $this.RefuseExplicitKey()
        return [LdoYamlScalar]::new($this.Plain($parent, $false), $true, $start)
    }

    # After a node in block style: nothing but a comment may follow on its line.
    [void] LineDone([string]$what, [int]$start) {
        if ($this.LineEnds()) { return }
        if (($this.Padded[$this.Pos] -ceq [char]':')) { throw $this.Fail('complex-key', "$what as a key", $start, [LdoYamlReader]::KeyWhy, '') }
        throw $this.Fail('not-yaml', 'not YAML: more on the line after a complete value')
    }

    [System.Collections.Specialized.OrderedDictionary] BlockMapping([int]$indent) {
        try {
            $entries = [LdoYamlEntries]::new($this)
            $this.Enter()
            while ($true) {
                $at = $this.Pos
                if ($this.ExplicitKeyHere()) {
                    $entry = $this.ExplicitEntry($indent)
                    if ($null -ne $this.Failure) { return $null }
                    $entries.Add($entry[0], $entry[1], $entry[2], $at, $this.NodeStart)
                }
                else {
                    $this.RefuseNonKey()
                    $key = $this.BlockKey()
                    $value = $this.Value($indent, $false, $true)
                    if ($null -ne $this.Failure) { return $null }
                    $entries.Add($key[0], $key[1], $value, $at, $this.NodeStart)
                }
                if (-not $this.NextAt($indent)) { break }
            }
            $this.Depth--
            return $entries.Build()
        }
        catch {
            $this.Keep($_.Exception)
            return $null
        }
    }

    # Keep an error thrown inside a map or list as Failure, the first one only; anything that is
    # not an LdoYamlError is a fault in this reader, and goes on up.
    [void] Keep([System.Exception]$exception) {
        $cause = [LdoYamlReader]::Cause($exception)
        if ($cause -isnot [LdoYamlError]) { throw $exception }
        if ($null -eq $this.Failure) { $this.Failure = $cause }
    }

    # A key and its colon, already known to be here: the key's text, and whether it was plain
    # (only a plain << merges).
    [object[]] BlockKey() {
        $key = $null
        $plain = $false
        if (($this.Padded[$this.Pos] -ceq [char]'"') -or ($this.Padded[$this.Pos] -ceq [char]"'")) {
            $key = $this.Quoted()
        }
        else {
            $end = $this.EndOf([LdoYamlReader]::PlainBlock, $this.Pos)
            $key = $this.Text.Substring($this.Pos, $end - $this.Pos).TrimEnd([char[]]@(' ', "`t"))
            $plain = $true
            if ($null -ne $this.Plains) { $this.Seen($key, $this.Pos, $true) }
            $this.Pos = $end
        }
        $this.SkipSpaces()
        $this.Pos += 1  # the colon
        return @($key, $plain)
    }

    [bool] ExplicitKeyHere() {
        return ($this.Padded[$this.Pos] -ceq [char]'?') -and $this.Blank(1)
    }

    # ? key and, on a line of its own at the same indent, : value: how YAML writes a key over
    # several lines. The key must still be text. Gives the key, whether it was plain, and value.
    [object[]] ExplicitEntry([int]$indent) {
        $question = $this.Pos
        $this.Pos += 1
        $key = $this.ExplicitKey($indent, $question)
        $this.NodeStart = -1  # until a value is read
        if (-not $this.NextContent($false) -or $this.Marker() -or $this.Column($this.Pos) -ne $indent) {
            return @($key[0], $key[1], $null)
        }
        if (-not $this.ColonAt($this.Pos)) { return @($key[0], $key[1], $null) }
        $this.Pos += 1
        return @($key[0], $key[1], $this.Value($indent, $true, $true))
    }

    # The text of an explicit key: plain, quoted or a block, on its line or below. Question is
    # where its ? is.
    [object[]] ExplicitKey([int]$indent, [int]$question) {
        if ($this.LineEnds() -and (-not $this.NextContent($false) -or $this.Marker() -or $this.Column($this.Pos) -le $indent)) {
            throw $this.Fail('complex-key', [LdoYamlReader]::NoKey, $question, [LdoYamlReader]::KeyWhy, '')
        }
        $start = $this.Pos
        if ([LdoYamlReader]::NotKeys.ContainsKey($this.Peek(0)) -or $this.AtDash() -or $this.KeyAhead()) {
            throw $this.Fail('complex-key', 'an explicit key (?) that is not text', $this.Pos, [LdoYamlReader]::KeyWhy, '')
        }
        $key = $null
        $plain = $false
        if (($this.Padded[$this.Pos] -ceq [char]'"') -or ($this.Padded[$this.Pos] -ceq [char]"'")) {
            $key = $this.Quoted()
        }
        elseif (($this.Padded[$this.Pos] -ceq [char]'|') -or ($this.Padded[$this.Pos] -ceq [char]'>')) {
            $key = $this.BlockScalar($indent).Text
        }
        else {
            $key = $this.Plain($indent, $false)
            $plain = $true
            if ($null -ne $this.Plains) { $this.Seen($key, $start, $true) }
        }
        $this.LineDone('an explicit key', $start)
        return @($key, $plain)
    }

    [void] RefuseNonKey() {
        if ($this.KeyAhead()) { return }
        if ($this.AtDash()) { throw $this.Fail('not-yaml', 'not YAML: a list item among the keys of a map') }
        $refused = $null
        if ([LdoYamlReader]::NotKeys.TryGetValue($this.Peek(0), [ref]$refused)) {
            throw $this.Fail('complex-key', $refused, $this.Pos, [LdoYamlReader]::KeyWhy, '')
        }
        throw $this.Fail('not-yaml', 'not YAML: a line in a map with no key: on it')
    }

    # A list in block style at indent. InMap: it is a key's value at the key's own indent, so a
    # line there with no dash is the map's next key.
    [object[]] BlockSequence([int]$indent, [bool]$inMap) {
        try {
            $items = [System.Collections.Generic.List[object]]::new()
            $itemAts = [System.Collections.Generic.List[int]]::new()
            $this.Enter()
            while ($true) {
                $dash = $this.Pos
                $this.Pos += 1
                $items.Add($this.Value($indent, $true, $false))
                if ($null -ne $this.Failure) { return $null }
                if ($this.NodeStart -lt 0) { $itemAts.Add($dash) } else { $itemAts.Add($this.NodeStart) }
                if (-not $this.NextAt($indent)) { break }
                if (-not $this.AtDash()) {
                    if ($inMap) { break }
                    throw $this.Fail('not-yaml', 'not YAML: a line among a list''s items with no -')
                }
            }
            $this.Depth--
            $array = $items.ToArray()
            $this.PlacedList($array, $itemAts.ToArray())
            return $array
        }
        catch {
            $this.Keep($_.Exception)
            return $null
        }
    }

    # After an entry or item: whether the next is at indent. Less indented means the map or list
    # has ended; more lines up with nothing.
    [bool] NextAt([int]$indent) {
        if (-not $this.NextContent($false) -or $this.Marker()) { return $false }
        $column = $this.Column($this.Pos)
        if ($column -gt $indent) {
            throw $this.Fail('not-yaml', "not YAML: indented $column spaces", $this.Pos, 'that lines up with nothing above it', '')
        }
        return $column -eq $indent
    }

    [void] Enter() {
        $this.Depth++
        if ($this.Depth -gt [LdoYamlReader]::DepthLimit) {
            throw $this.Fail('too-deep', "maps and lists nested more than $([LdoYamlReader]::DepthLimit) deep")
        }
    }

    # Properties, aliases and types -----------------------------------------------------------

    # The anchor and tag written here, in either order; else held, those written alone on the
    # line before for this node.
    [object] Properties([object]$held) {
        $start = $this.Pos
        $anchor = ''
        $tag = ''
        while (($this.Padded[$this.Pos] -ceq [char]'&') -or ($this.Padded[$this.Pos] -ceq [char]'!')) {
            if (($this.Padded[$this.Pos] -ceq [char]'&') -and $anchor.Length -eq 0) {
                $anchor = $this.Anchor()
            }
            elseif (($this.Padded[$this.Pos] -ceq [char]'!') -and $tag.Length -eq 0) {
                $tag = $this.Tag()
            }
            else {
                throw $this.Fail('not-yaml', 'not YAML: a second anchor or tag for one value')
            }
            $this.SkipSpaces()
        }
        if ($anchor.Length -eq 0 -and $tag.Length -eq 0) { return $held }
        if ($null -ne $held) {
            throw $this.Fail('not-yaml', 'not YAML: a second anchor or tag for one value', $start, '', '')
        }
        if ($anchor.Length -gt 0) { [void]$this.Open.Add($anchor) }
        return [LdoYamlProps]::new($anchor, $tag, $start)
    }

    [string] Anchor() {
        $at = $this.Pos
        $this.Pos += 1
        $name = $this.AnchorName()
        if ($name.Length -eq 0) { throw $this.Fail('not-yaml', 'not YAML: an & with no name after it', $at, '', '') }
        return $name
    }

    [string] Tag() {
        $at = $this.Pos
        $tag = $null
        if (($this.Padded[$this.Pos + 1] -ceq [char]'<')) {
            $tag = $this.VerbatimTag()
        }
        else {
            $this.Pos = $this.EndOf([LdoYamlReader]::TagPattern, $at)
            $tag = $this.Text.Substring($at, $this.Pos - $at)
        }
        if (-not [LdoYamlReader]::Tags.Contains($tag)) {
            if ($tag.StartsWith('!!', [System.StringComparison]::Ordinal)) {
                throw $this.Fail('tag', "the tag $tag", $at, "YAML 1.1 had that type, but 1.2's core schema has not", '')
            }
            throw $this.Fail('tag', "the tag $tag", $at, "YAML 1.2's core schema has no such type", [LdoYamlReader]::TagHint)
        }
        return $tag
    }

    # A tag written !<...>, as its short form when it is the core schema's.
    [string] VerbatimTag() {
        $at = $this.Pos
        $close = $this.Text.IndexOf([char]'>', $at)
        $lineEnd = $this.Text.IndexOf([char]10, $at)
        if ($close -lt 0 -or (0 -le $lineEnd -and $lineEnd -lt $close)) {
            throw $this.Fail('not-yaml', 'not YAML: a !< tag with no > to close it')
        }
        $name = $this.Text.Substring($at + 2, $close - $at - 2)
        $this.Pos = $close + 1
        if ($name.StartsWith([LdoYamlReader]::CorePrefix, [System.StringComparison]::Ordinal)) {
            return '!!' + $name.Substring([LdoYamlReader]::CorePrefix.Length)
        }
        return "!<$name>"
    }

    [object] AliasWith([object]$props) {
        if ($null -ne $props) { throw $this.Fail('not-yaml', 'not YAML: an alias with an anchor or tag of its own') }
        return $this.Alias()
    }

    [object] Alias() {
        $at = $this.Pos
        $this.Pos += 1
        $name = $this.AnchorName()
        if ($name.Length -eq 0) { throw $this.Fail('not-yaml', 'not YAML: a * with no name after it', $at, '', '') }
        if ($this.Open.Contains($name)) {
            throw $this.Fail('recursive-alias', "the alias *$name", $at, 'it is inside what it names', '')
        }
        if (-not $this.Anchors.ContainsKey($name)) {
            throw $this.Fail('unknown-alias', "the alias *$name", $at, "no &$name comes before it", '')
        }
        $value = $this.Anchors[$name]
        $this.Tally($value, $at)
        return $value
    }

    # Count what an alias stands for against the limits.
    [void] Tally([object]$value, [int]$at) {
        $size = $this.Measure($value)
        $this.Expanded += $size[0]
        if ($this.Expanded -gt [LdoYamlReader]::AliasLimit) {
            $limit = [LdoYamlReader]::AliasLimit.ToString('N0', [System.Globalization.CultureInfo]::InvariantCulture)
            throw $this.Fail('alias-limit', 'an alias', $at, "aliases here stand for more than $limit values",
                'this is a YAML bomb (a billion laughs), or a file far bigger than it looks')
        }
        if ($this.Depth + $size[1] -gt [LdoYamlReader]::DepthLimit) {
            throw $this.Fail('too-deep', "maps and lists nested more than $([LdoYamlReader]::DepthLimit) deep", $at, '', '')
        }
    }

    # How many values a value holds, itself included, and how deep it nests.
    [int[]] Measure([object]$value) {
        $isMap = $value -is [System.Collections.IDictionary]
        if (-not $isMap -and $value -isnot [object[]]) { return [int[]]@(1, 0) }
        $known = $null
        if ($this.Measured.TryGetValue($value, [ref]$known)) { return $known }
        $size = 1
        $deepest = 0
        # Not an if used as a value, which would unroll a list of one list.
        [object[]]$children = $value
        if ($isMap) { $children = [object[]]@($value.get_Values()) }
        foreach ($child in $children) {
            $inner = $this.Measure($child)
            $size += $inner[0]
            $deepest = [Math]::Max($deepest, $inner[1])
        }
        $result = [int[]]@($size, ($deepest + 1))  # parenthesised: a comma binds before +
        $this.Measured[$value] = $result
        return $result
    }

    # A node as a value: a scalar typed (by its tag, or by the core schema when plain), a
    # collection checked against its tag, and its anchor set.
    [object] Finish([object]$props, [object]$node) {
        $value = $null
        if ($node -is [LdoYamlScalar]) {
            $value = $this.ScalarValue($node, $props)
        }
        else {
            $value = $this.CollectionValue($node, $props)
        }
        if ($null -ne $props -and $props.Anchor.Length -gt 0) {
            $this.Anchors[$props.Anchor] = $value
            [void]$this.Open.Remove($props.Anchor)
        }
        return $value
    }

    [object] CollectionValue([object]$node, [object]$props) {
        $tag = if ($null -ne $props) { $props.Tag } else { '' }
        $isMap = $node -is [System.Collections.IDictionary]
        if ($tag.Length -eq 0 -or [string]::Equals($tag, '!') -or ($isMap -and [string]::Equals($tag, '!!map')) -or
            (-not $isMap -and [string]::Equals($tag, '!!seq'))) {
            return $node
        }
        $kind = if ($isMap) { 'map' } else { 'list' }
        $at = if ($null -ne $props) { $props.At } else { $this.Pos }
        throw $this.Fail('tag-value', "the tag $tag on a $kind", $at, '', '')
    }

    [object] ScalarValue([LdoYamlScalar]$scalar, [object]$props) {
        $tag = if ($null -ne $props) { $props.Tag } else { '' }
        if ([string]::Equals($tag, '!') -or [string]::Equals($tag, '!!str') -or ($tag.Length -eq 0 -and -not $scalar.Plain)) {
            return $scalar.Text
        }
        $typed = [LdoYamlReader]::Core($scalar.Text)
        $kind = [string]$typed[0]
        if ([string]::Equals($kind, 'too-long')) {
            throw $this.Fail('number', "a number of more than $([LdoYamlReader]::MaxDigits) digits", $scalar.At, '', '')
        }
        if ($tag.Length -eq 0) {
            if ($null -ne $this.Plains) { $this.Seen($scalar.Text, $scalar.At, $false) }
            return $typed[1]
        }
        # An empty value has no place of its own, so an error about one points at its tag.
        $given = 'nothing'
        $at = $props.At
        if ($scalar.Text.Length -gt 0) {
            $given = [LdoYamlReader]::Repr($scalar.Text)
            $at = $scalar.At
        }
        $wanted = $null
        if (-not [LdoYamlReader]::TagKinds.TryGetValue($tag, [ref]$wanted)) {
            throw $this.Fail('tag-value', "the tag $tag on $given", $at, '', '')
        }
        $parts = [LdoYamlReader]::Pair($wanted)
        if ([Array]::IndexOf($parts[0].Split(' '), $kind) -lt 0) {
            throw $this.Fail('tag-value', "the tag $tag on $given", $at, "that is not $($parts[1])", '')
        }
        # A whole number too big for a float is infinity, as 1e400 is.
        if ([string]::Equals($tag, '!!float')) { return [double]$typed[1] }
        return $typed[1]
    }

    # The maps a << merges in: one, or a list of them.
    [object[]] Merged([object]$value, [int]$at) {
        [object[]]$sources = @(, $value)
        if ($value -is [object[]]) { $sources = $value }
        foreach ($source in $sources) {
            if ($source -isnot [System.Collections.IDictionary]) {
                throw $this.Fail('merge', 'a <<', $at, 'it merges in a map or a list of maps, nothing else', '')
            }
        }
        return $sources
    }

    # Warn of a key given again at $at, first given at $first.
    [void] Duplicate([string]$key, [int]$first, [int]$at) {
        $place = $this.Place($first)
        $this.Note($at, 'warning', 'duplicate-key',
            "the key `"$key`" again (first at line $($place[0]), column $($place[1])): YAML forbids it, and readers keep the last, as this does, or refuse the file")
    }

    # Scalars ---------------------------------------------------------------------------------

    [LdoYamlScalar] BlockScalar([int]$parent) {
        $at = $this.Pos
        $folded = ($this.Padded[$this.Pos] -ceq [char]'>')
        $this.Pos += 1
        $header = $this.BlockHeader()
        $lines = [System.Collections.Generic.List[string]]::new()
        $tail = $this.BlockLines($parent, [int]$header[1], $lines)
        $body = ''
        if ($lines.Count -gt 0) {
            $body = if ($folded) { [LdoYamlReader]::Folded($lines) } else { [string]::Join("`n", $lines) }
        }
        $content = [LdoYamlReader]::Chomped($body, $lines.Count -gt 0, [bool]$tail[1], [int]$tail[0], [string]$header[0])
        return [LdoYamlScalar]::new($content, $false, $at)
    }

    # A block's chomping indicator and indentation indicator, in either order.
    [object[]] BlockHeader() {
        $chomp = 'clip'
        $explicit = 0
        for ($i = 0; $i -lt 2; $i++) {
            $char = $this.Peek(0)
            if ((($this.Padded[$this.Pos] -ceq [char]'+') -or ($this.Padded[$this.Pos] -ceq [char]'-')) -and [string]::Equals($chomp, 'clip')) {
                $chomp = if (($this.Padded[$this.Pos] -ceq [char]'+')) { 'keep' } else { 'strip' }
            }
            elseif ($char.Length -eq 1 -and [int]$char[0] -ge 49 -and [int]$char[0] -le 57 -and $explicit -eq 0) {
                $explicit = [int]$char[0] - 48  # 1 to 9
            }
            elseif (($this.Padded[$this.Pos] -ceq [char]'0')) {
                throw $this.Fail('not-yaml', 'not YAML: an indentation indicator of 0')
            }
            else {
                break
            }
            $this.Pos += 1
        }
        if (-not $this.LineEnds()) {
            throw $this.Fail('not-yaml', 'not YAML: more on the line after a block''s | or >', $this.Pos, 'the block starts on the next line', '')
        }
        return @($chomp, $explicit)
    }

    # A block's lines after its header, without the block's indent (empty ones empty), up to its
    # last line of text, into $lines; gives how many empty lines follow that, and whether that
    # last line ended with a line break.
    [int[]] BlockLines([int]$parent, [int]$explicit, [System.Collections.Generic.List[string]]$lines) {
        if ($this.Pos -ge $this.Text.Length) { return [int[]]@(0, 0) }
        $start = $this.Pos + 1
        $indent = if ($explicit -gt 0) { [Math]::Max($parent, 0) + $explicit } else { $this.BlockIndent($start, $parent) }
        $empty = 0
        $ended = 0
        $at = $start
        while ($at -lt $this.Text.Length) {
            $end = $this.LineEnd($at)
            $line = $this.Text.Substring($at, $end - $at)
            if ($line.Trim([char]' ').Length -eq 0 -and $line.Length -le $indent) {
                if ($end -lt $this.Text.Length) { $empty++ }
            }
            elseif ([LdoYamlReader]::LeadingSpaces($line) -ge $indent) {
                for ($i = 0; $i -lt $empty; $i++) { $lines.Add('') }
                $lines.Add($line.Substring($indent))
                $empty = 0
                $ended = if ($end -lt $this.Text.Length) { 1 } else { 0 }
            }
            else {
                break
            }
            $this.Pos = $end
            $at = $end + 1
        }
        return [int[]]@($empty, $ended)
    }

    # A block's indent, from its first line of text. Empty lines before that may not be
    # indented more.
    [int] BlockIndent([int]$start, [int]$parent) {
        $least = [Math]::Max($parent + 1, 1)
        $widest = 0
        $at = $start
        while ($at -lt $this.Text.Length) {
            $end = $this.LineEnd($at)
            $line = $this.Text.Substring($at, $end - $at)
            if ($line.Trim([char]' ').Length -gt 0) {
                $leading = [LdoYamlReader]::LeadingSpaces($line)
                if ($leading -lt $least) { break }
                if ($widest -gt $leading) {
                    throw $this.Fail('not-yaml', 'not YAML: a block''s first line of text', $at + $leading, 'an empty line before it is indented more', '')
                }
                return $leading
            }
            $widest = [Math]::Max($widest, $line.Length)
            $at = $end + 1
        }
        return [Math]::Max($least, $widest)
    }

    [string] Quoted() {
        if (($this.Padded[$this.Pos] -ceq [char]'"')) { return $this.DoubleQuoted() }
        return $this.SingleQuoted()
    }

    [string] DoubleQuoted() {
        $start = $this.Pos
        $this.Pos += 1
        $parts = [System.Text.StringBuilder]::new()
        while ($true) {
            $end = $this.EndOf([LdoYamlReader]::DoubleRun, $this.Pos)
            $chunk = $this.Text.Substring($this.Pos, $end - $this.Pos)
            $this.Pos = $end
            if (($this.Padded[$this.Pos] -ceq [char]10)) { $chunk = $chunk.TrimEnd([char[]]@(' ', "`t")) }
            [void]$parts.Append($chunk)
            if (($this.Padded[$this.Pos] -ceq [char]'"')) {
                $this.Pos += 1
                return $parts.ToString()
            }
            if (($this.Padded[$this.Pos] -ceq [char]'\')) {
                [void]$parts.Append($this.Escape($start))
            }
            elseif (($this.Padded[$this.Pos] -ceq [char]10)) {
                [void]$parts.Append($this.QuotedBreak($start, $false))
            }
            else {
                throw $this.Unclosed($start)
            }
        }
        return ''  # never reached: the loop returns or throws
    }

    [string] Escape([int]$start) {
        $at = $this.Pos
        $code = $this.Peek(1)
        if (($this.Padded[$this.Pos + 1] -ceq [char]10)) {
            $this.Pos += 1
            return $this.QuotedBreak($start, $true)
        }
        if ($code.Length -eq 0) { throw $this.Unclosed($start) }
        $this.Pos += 2
        $escaped = $null
        if ([LdoYamlReader]::Escapes.TryGetValue($code, [ref]$escaped)) { return $escaped }
        if ([LdoYamlReader]::HexEscapes.ContainsKey($code)) { return $this.HexEscape($at, $code) }
        throw $this.Fail('not-yaml', "not YAML: \$code is not an escape YAML has", $at, '', '')
    }

    [string] HexEscape([int]$at, [string]$code) {
        $digits = [int][LdoYamlReader]::HexEscapes[$code]
        $written = $this.Slice($this.Pos, $this.Pos + $digits)
        if ($written.Length -ne $digits -or -not [LdoYamlReader]::HexDigits.IsMatch($written)) {
            throw $this.Fail('not-yaml', "not YAML: \$code needs $digits hex digits after it", $at, '', '')
        }
        $this.Pos += $digits
        $value = [System.Convert]::ToInt64($written, 16)
        if ($value -gt 0x10FFFF) { throw $this.Fail('not-yaml', "not YAML: \$code$written is past Unicode", $at, '', '') }
        # A surrogate written alone (\ud83d) is kept alone, and two side by side make a pair.
        if ($value -le 0xFFFF) { return [string][char][int]$value }
        return [char]::ConvertFromUtf32([int]$value)
    }

    # The line breaks inside a quoted string, from here: one becomes a space, and each empty line
    # after it a line break. After a backslash, the first is dropped.
    [string] QuotedBreak([int]$start, [bool]$escaped) {
        $breaks = 0
        while (($this.Padded[$this.Pos] -ceq [char]10)) {
            $this.Pos += 1
            $breaks++
            if ($this.Marker()) { throw $this.Unclosed($start) }
            $this.SkipSpaces()
        }
        if ($this.Pos -ge $this.Text.Length) { throw $this.Unclosed($start) }
        if ($escaped -or $breaks -gt 1) { return [string]::new([char]10, $breaks - 1) }
        return ' '
    }

    [string] SingleQuoted() {
        $start = $this.Pos
        $this.Pos += 1
        $parts = [System.Text.StringBuilder]::new()
        while ($true) {
            $end = $this.EndOf([LdoYamlReader]::SingleRun, $this.Pos)
            $chunk = $this.Text.Substring($this.Pos, $end - $this.Pos)
            $this.Pos = $end
            if (($this.Padded[$this.Pos] -ceq [char]10)) {
                [void]$parts.Append($chunk.TrimEnd([char[]]@(' ', "`t")))
                [void]$parts.Append($this.QuotedBreak($start, $false))
            }
            elseif (($this.Padded[$this.Pos] -ceq [char]"'") -and ($this.Padded[$this.Pos + 1] -ceq [char]"'")) {
                [void]$parts.Append($chunk).Append("'")
                $this.Pos += 2
            }
            elseif (($this.Padded[$this.Pos] -ceq [char]"'")) {
                $this.Pos += 1
                return $parts.Append($chunk).ToString()
            }
            else {
                throw $this.Unclosed($start)
            }
        }
        return ''  # never reached: the loop returns or throws
    }

    [LdoYamlError] Unclosed([int]$start) {
        return $this.Fail('unclosed-quote', 'not YAML: the quoted string', $start, 'it never closes', '')
    }

    # Plain text, over as many lines as continue it: a line break between lines becomes a
    # space, and each empty line between them a line break.
    [string] Plain([int]$parent, [bool]$flow) {
        $startPattern = if ($flow) { [LdoYamlReader]::PlainStartFlow } else { [LdoYamlReader]::PlainStartBlock }
        if (-not $startPattern.Match($this.Text, $this.Pos).Success) { throw $this.CannotStart() }
        $found = $this.PlainLine($flow)
        while ($true) {
            $back = $this.Pos
            $breaks = $this.PlainContinues($parent, $flow)
            if ($breaks -eq 0) {
                $this.Pos = $back
                return $found
            }
            if ($breaks -eq 1) { $found += ' ' } else { $found += [string]::new([char]10, $breaks - 1) }
            $found += $this.PlainLine($flow)
        }
        return ''  # never reached: the loop returns
    }

    [string] PlainLine([bool]$flow) {
        $pattern = if ($flow) { [LdoYamlReader]::PlainFlow } else { [LdoYamlReader]::PlainBlock }
        $end = $this.EndOf($pattern, $this.Pos)
        $line = $this.Text.Substring($this.Pos, $end - $this.Pos).TrimEnd([char[]]@(' ', "`t"))
        $this.Pos += $line.Length
        return $line
    }

    # How many line breaks there are before the line that continues plain text, moving to that
    # line's text; 0 when the text does not continue.
    [int] PlainContinues([int]$parent, [bool]$flow) {
        $this.SkipSpaces()
        $breaks = 0
        $indent = 0
        while (($this.Padded[$this.Pos] -ceq [char]10)) {
            $this.Pos += 1
            $breaks++
            if ($this.Marker()) { return 0 }
            $lineStart = $this.Pos
            $this.SkipSpaces()
            $indent = [LdoYamlReader]::LeadingSpaces($this.Text.Substring($lineStart, $this.Pos - $lineStart))
        }
        if ($this.Pos -ge $this.Text.Length -or ($this.Padded[$this.Pos] -ceq [char]'#')) { return 0 }
        $ends = $false
        if ($flow) {
            $ends = $this.OneOf(0, ',[]{}') -or $this.ColonAt($this.Pos)
        }
        else {
            $ends = $indent -le $parent -or $this.KeyAhead()
        }
        if ($ends) { return 0 }
        return $breaks
    }

    [LdoYamlError] CannotStart() {
        $found = $null
        if (-not [LdoYamlReader]::CannotStartWhy.TryGetValue($this.Peek(0), [ref]$found)) { $found = 'no value here|' }
        $parts = [LdoYamlReader]::Pair($found)
        return $this.Fail('not-yaml', "not YAML: $($parts[0])", $this.Pos, $parts[1], '')
    }

    [void] RefuseExplicitKey() {
        if (($this.Padded[$this.Pos] -ceq [char]'?') -and $this.Blank(1)) {
            throw $this.Fail('complex-key', 'an explicit key (?)', $this.Pos, [LdoYamlReader]::KeyWhy, '')
        }
    }

    # Flow collections ------------------------------------------------------------------------

    [object] FlowCollection() {
        try {
            $start = $this.Pos
            $this.Enter()
            $this.Pos += 1
            $collection = $null
            if ($this.Text[$start] -ceq [char]'[') { $collection = $this.FlowSequence($start) } else { $collection = $this.FlowMapping($start) }
            $this.Depth--
            return $collection
        }
        catch {
            $this.Keep($_.Exception)
            return $null
        }
    }

    [object[]] FlowSequence([int]$start) {
        $items = [System.Collections.Generic.List[object]]::new()
        $itemAts = [System.Collections.Generic.List[int]]::new()
        while ($this.FlowMore($start, ']')) {
            $at = $this.Pos
            $node = $this.FlowNode($start, ']')
            if ($null -ne $this.Failure) { return $null }
            if ($this.FlowColon($node, $start, ']')) {
                $key = $this.FlowKey($node, $at)
                $this.Pos += 1
                $value = $this.FlowValue($start, ']')
                if ($null -ne $this.Failure) { return $null }
                $items.Add($this.Pair($key, $value, $at))
            }
            elseif ($node.Explicit) {
                $this.NodeStart = -1
                $items.Add($this.Pair($this.FlowKey($node, $at), $null, $at))
            }
            else {
                $items.Add($node.Value)
            }
            $itemAts.Add($at)
            $this.FlowSeparator($start, ']')
        }
        $array = $items.ToArray()
        $this.PlacedList($array, $itemAts.ToArray())
        return $array
    }

    # A single key and value in a flow list, [a: 1]: a map of its own.
    [System.Collections.Specialized.OrderedDictionary] Pair([string]$key, [object]$value, [int]$at) {
        $pair = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $pair[$key] = $value
        $places = [System.Collections.Generic.Dictionary[string, int[]]]::new([System.StringComparer]::Ordinal)
        $places[$key] = [int[]]@($at, $this.NodeStart)
        $this.PlacedMap($pair, $places)
        return $pair
    }

    [System.Collections.Specialized.OrderedDictionary] FlowMapping([int]$start) {
        $entries = [LdoYamlEntries]::new($this)
        while ($this.FlowMore($start, '}')) {
            $at = $this.Pos
            $node = $this.FlowNode($start, '}')
            if ($null -ne $this.Failure) { return $null }
            $key = $this.FlowKey($node, $at)
            $value = $null
            $this.NodeStart = -1
            if ($this.FlowColon($node, $start, '}')) {
                $this.Pos += 1
                $value = $this.FlowValue($start, '}')
                if ($null -ne $this.Failure) { return $null }
            }
            $entries.Add($key, $node.Plain, $value, $at, $this.NodeStart)
            $this.FlowSeparator($start, '}')
        }
        return $entries.Build()
    }

    # Whether another entry follows, past spaces and comments; false once close is read.
    [bool] FlowMore([int]$start, [string]$close) {
        $this.FlowSpace($start, $close)
        if (($this.Padded[$this.Pos] -ceq $close[0])) {
            $this.Pos += 1
            return $false
        }
        return $true
    }

    [void] FlowSeparator([int]$start, [string]$close) {
        $this.FlowSpace($start, $close)
        if (($this.Padded[$this.Pos] -ceq [char]',')) {
            $this.Pos += 1
        }
        elseif (-not ($this.Padded[$this.Pos] -ceq $close[0])) {
            throw $this.Fail('not-yaml', "not YAML: no , or $close after a value")
        }
    }

    [void] FlowSpace([int]$start, [string]$close) {
        if (-not $this.NextContent($true) -or $this.Marker()) {
            throw $this.Fail('not-yaml', "not YAML: the $($this.Text[$start]) never closed by $close", $start, '', '')
        }
    }

    # Whether a ':' follows the node, making it a key: with a space after it, or right after a
    # quoted string or collection, as JSON writes one.
    [bool] FlowColon([LdoYamlFlow]$node, [int]$start, [string]$close) {
        $this.FlowSpace($start, $close)
        if (-not ($this.Padded[$this.Pos] -ceq [char]':')) { return $false }
        return $node.JsonLike -or $this.Blank(1) -or $this.OneOf(1, ',[]{}')
    }

    [string] FlowKey([LdoYamlFlow]$node, [int]$at) {
        if (-not $node.HasKey) { throw $this.Fail('complex-key', $node.Why, $at, [LdoYamlReader]::KeyWhy, '') }
        # In place of the value it was read as.
        if ($node.Plain -and $null -ne $this.Plains) { $this.Seen($node.Key, $node.At, $true) }
        return $node.Key
    }

    [object] FlowValue([int]$start, [string]$close) {
        $this.FlowSpace($start, $close)
        if (($this.Padded[$this.Pos] -ceq [char]',') -or ($this.Padded[$this.Pos] -ceq $close[0])) {
            $this.NodeStart = -1
            return $null
        }
        $at = $this.Pos
        $value = $this.FlowNode($start, $close).Value
        $this.NodeStart = $at
        return $value
    }

    [LdoYamlFlow] FlowNode([int]$start, [string]$close) {
        $at = $this.Pos
        $props = $this.Properties($null)
        if ($null -ne $props) {
            $this.FlowSpace($start, $close)
            if (($this.Padded[$this.Pos] -ceq [char]',') -or ($this.Padded[$this.Pos] -ceq $close[0]) -or $this.ColonAt($this.Pos)) {
                return [LdoYamlFlow]::new($this.Finish($props, [LdoYamlScalar]::new('', $true, $at)), 'an anchor or tag on a key')
            }
        }
        if (($this.Padded[$this.Pos] -ceq [char]'?') -and $null -eq $props -and ($this.Blank(1) -or ($this.Padded[$this.Pos + 1] -ceq [char]',') -or ($this.Padded[$this.Pos + 1] -ceq $close[0]))) {
            $question = $this.Pos
            $this.Pos += 1
            $this.FlowSpace($start, $close)
            if (($this.Padded[$this.Pos] -ceq [char]',') -or ($this.Padded[$this.Pos] -ceq $close[0])) {
                throw $this.Fail('complex-key', [LdoYamlReader]::NoKey, $question, [LdoYamlReader]::KeyWhy, '')
            }
            $node = $this.FlowNode($start, $close)
            $node.Explicit = $true
            return $node
        }
        if (($this.Padded[$this.Pos] -ceq [char]'*')) {
            return [LdoYamlFlow]::new($this.AliasWith($props), 'an alias as a key')
        }
        if (($this.Padded[$this.Pos] -ceq [char]'[') -or ($this.Padded[$this.Pos] -ceq [char]'{')) {
            $node = [LdoYamlFlow]::new($this.Finish($props, $this.FlowCollection()), 'a list or map as a key')
            $node.JsonLike = $true
            return $node
        }
        return $this.FlowScalar($props, $at)
    }

    [LdoYamlFlow] FlowScalar([object]$props, [int]$at) {
        $quoted = ($this.Padded[$this.Pos] -ceq [char]'"') -or ($this.Padded[$this.Pos] -ceq [char]"'")
        $scalar = $null
        if ($quoted) {
            $scalar = [LdoYamlScalar]::new($this.Quoted(), $false, $at)
        }
        else {
            $this.RefuseExplicitKey()
            $scalar = [LdoYamlScalar]::new($this.Plain(-1, $true), $true, $at)
        }
        $node = [LdoYamlFlow]::new($this.Finish($props, $scalar), 'an anchor or tag on a key')
        $node.HasKey = $null -eq $props
        $node.Key = $scalar.Text
        $node.Plain = $scalar.Plain
        $node.JsonLike = $quoted
        $node.At = $scalar.At
        return $node
    }

    # Where reading is ------------------------------------------------------------------------

    # The character ahead of where reading has reached, as text; empty past the end.
    [string] Peek([int]$ahead) {
        $at = $this.Pos + $ahead
        if ($at -ge $this.Text.Length) { return '' }
        return [string]$this.Text[$at]
    }

    # Whether the character ahead is one of $chars.
    [bool] OneOf([int]$ahead, [string]$chars) {
        return $chars.IndexOf($this.Padded[$this.Pos + $ahead]) -ge 0
    }

    # Whether what is ahead may follow an indicator (- : --- ...): a space, a tab, a line break
    # or the end.
    [bool] Blank([int]$ahead) {
        return "`0 `t`n".IndexOf($this.Padded[$this.Pos + $ahead]) -ge 0
    }

    # The text from start to end, as much of it as there is.
    [string] Slice([int]$start, [int]$end) {
        $end = [Math]::Min($end, $this.Text.Length)
        if ($start -ge $end) { return '' }
        return $this.Text.Substring($start, $end - $start)
    }

    [int] EndOf([regex]$pattern, [int]$at) {
        $found = $pattern.Match($this.Text, $at)
        if ($found.Success) { return $found.Index + $found.Length }
        return $at
    }

    [int] LineEnd([int]$at) {
        $end = $this.Text.IndexOf([char]10, $at)
        if ($end -lt 0) { return $this.Text.Length }
        return $end
    }

    # How far into its line an offset is, from 0, in UTF-16 code units: only spaces and
    # indicators come before where it counts (an indent), so a pair of surrogates never does.
    [int] Column([int]$at) {
        $index = [Array]::BinarySearch($this.Starts, $at)
        if ($index -lt 0) { $index = (-bnot $index) - 1 }
        return $at - $this.Starts[$index]
    }

    # Whether an offset starts a line: Column's 0, without the search.
    [bool] LineStart([int]$at) {
        return $at -eq 0 -or $this.Text[$at - 1] -ceq [char]10
    }

    [int] LineIndex([int]$at) {
        $index = [Array]::BinarySearch($this.Starts, $at)
        if ($index -ge 0) { return $index }
        return (-bnot $index) - 1
    }

    # Keep where each of a map's keys and values was written, when checking.
    [void] PlacedMap([System.Collections.Specialized.OrderedDictionary]$mapping, [System.Collections.Generic.Dictionary[string, int[]]]$places) {
        if ($null -ne $this.Plains) { $this.Maps[$mapping] = $places }
    }

    # Keep where each of a list's items starts, when checking.
    [void] PlacedList([object[]]$items, [int[]]$itemAts) {
        if ($null -ne $this.Plains) { $this.Lists[$items] = $itemAts }
    }

    # Where a map's keys and values were written, as kept.
    [System.Collections.Generic.Dictionary[string, int[]]] MapPlaces([object]$mapping) {
        $found = $null
        if ($this.Maps.TryGetValue($mapping, [ref]$found)) { return $found }
        return [System.Collections.Generic.Dictionary[string, int[]]]::new([System.StringComparer]::Ordinal)
    }

    # Where each key and value in the documents, as read, was written.
    [LdoYamlPlaces] Places([object[]]$documents) {
        return [LdoYamlPlaces]::new($documents, $this.Roots.ToArray(), $this.Maps, $this.Lists, $this)
    }

    # An offset as a line and column, from 1, the column in characters (a pair of surrogates is
    # one), as Python counts them.
    [int[]] Place([int]$at) {
        $line = $this.LineIndex($at)
        $start = $this.Starts[$line]
        $column = $at - $start + 1
        if ($this.Astral) {
            for ($i = $start + 1; $i -lt $at; $i++) {
                if ([char]::IsLowSurrogate($this.Text[$i]) -and [char]::IsHighSurrogate($this.Text[$i - 1])) { $column-- }
            }
        }
        return [int[]]@(($line + 1), $column)  # parenthesised: a comma binds before +
    }

    # Spaces is anchored with \G and matches nothing at worst, so its length is how far to move.
    [void] SkipSpaces() {
        $this.Pos += [LdoYamlReader]::Spaces.Match($this.Text, $this.Pos).Length
    }

    # Whether nothing but spaces and a comment is left on this line, moving past them.
    [bool] LineEnds() {
        $this.Pos += [LdoYamlReader]::Spaces.Match($this.Text, $this.Pos).Length  # SkipSpaces, inline
        if (($this.Padded[$this.Pos] -ceq [char]'#') -and ($this.Pos -eq 0 -or " `t`n".IndexOf($this.Text[$this.Pos - 1]) -ge 0)) {
            $this.Pos = $this.LineEnd($this.Pos)
        }
        return $this.Pos -ge $this.Text.Length -or ($this.Padded[$this.Pos] -ceq [char]10)
    }

    # Move past spaces, comments and line breaks to the next content; false at the end. In block
    # style a tab before content at the start of a line is refused.
    [bool] NextContent([bool]$flow) {
        while ($true) {
            $start = $this.Pos
            if (-not $this.LineEnds()) {
                if (-not $flow -and ($start -eq 0 -or $this.Text[$start - 1] -ceq [char]10)) {
                    $tab = $this.Text.IndexOf([char]9, $start, $this.Pos - $start)
                    if ($tab -ge 0) {
                        throw $this.Fail('tab-indent', 'not YAML: a tab in the indentation', $tab, '', 'YAML indents with spaces only')
                    }
                }
                return $true
            }
            if ($this.Pos -ge $this.Text.Length) { return $false }
            $this.Pos += 1
        }
        return $false  # never reached: the loop returns
    }

    # --- or ... when one starts here, at the start of a line; else empty.
    [string] Marker() {
        $first = $this.Padded[$this.Pos]
        if (($first -cne [char]'-' -and $first -cne [char]'.') -or -not $this.LineStart($this.Pos)) { return '' }
        $mark = $this.Slice($this.Pos, $this.Pos + 3)
        if (-not [string]::Equals($mark, '---') -and -not [string]::Equals($mark, '...')) { return '' }
        if ($this.Blank(3)) { return $mark }
        return ''
    }

    [bool] AtDash() {
        return ($this.Padded[$this.Pos] -ceq [char]'-') -and $this.Blank(1)
    }

    [bool] ColonAt([int]$at) {
        return $at -lt $this.Text.Length -and $this.Text[$at] -ceq [char]':' -and
        ($at + 1 -ge $this.Text.Length -or " `t`n".IndexOf($this.Text[$at + 1]) -ge 0)
    }

    # Whether a key and its colon start here, on this line: plain or quoted text.
    [bool] KeyAhead() {
        if (($this.Padded[$this.Pos] -ceq [char]'"') -or ($this.Padded[$this.Pos] -ceq [char]"'")) {
            $end = $this.QuoteEnd($this.Pos)
            return $end -ge 0 -and $this.ColonAt($this.EndOf([LdoYamlReader]::Spaces, $end))
        }
        if (-not [LdoYamlReader]::PlainStartBlock.Match($this.Text, $this.Pos).Success) { return $false }
        $end = $this.EndOf([LdoYamlReader]::PlainBlock, $this.Pos)
        return $end -lt $this.Text.Length -and $this.Text[$end] -ceq [char]':'
    }

    # Just past the closing quote of the string opening at $at, if it closes on its own line;
    # else -1.
    [int] QuoteEnd([int]$at) {
        $quote = $this.Text[$at]
        $at++
        while ($at -lt $this.Text.Length) {
            $char = $this.Text[$at]
            if ($char -ceq [char]10) { return -1 }
            if ($char -ceq [char]'\' -and $quote -ceq [char]'"') {
                if ($at + 1 -lt $this.Text.Length -and $this.Text[$at + 1] -ceq [char]10) { $at += 1 } else { $at += 2 }
                continue
            }
            if ($char -ceq $quote -and $quote -ceq [char]"'" -and $at + 1 -lt $this.Text.Length -and $this.Text[$at + 1] -ceq [char]"'") {
                $at += 2
                continue
            }
            if ($char -ceq $quote) { return $at + 1 }
            $at++
        }
        return -1
    }

    [string] AnchorName() {
        $end = $this.EndOf([LdoYamlReader]::NamePattern, $this.Pos)
        $name = $this.Text.Substring($this.Pos, $end - $this.Pos)
        $this.Pos = $end
        return $name
    }

    # Keep a plain key or value, when checking. A flow key is read as a value first, and keeping
    # it again as a key at the same place replaces that.
    [void] Seen([string]$text, [int]$at, [bool]$key) {
        if ($text.Length -gt 0) { $this.Plains[$at] = [object[]]@($text, $key) }
    }

    [void] Note([int]$at, [string]$severity, [string]$rule, [string]$message) {
        $place = $this.Place($at)
        $this.Notes.Add([LdoYamlNote]::new($place[0], $place[1], $severity, $rule, $message))
    }

    # The error for what was found where reading has reached.
    [LdoYamlError] Fail([string]$rule, [string]$what) {
        return $this.Fail($rule, $what, $this.Pos, '', '')
    }

    # The error for what was found at $at, why it cannot be, and what to do about it.
    [LdoYamlError] Fail([string]$rule, [string]$what, [int]$at, [string]$why, [string]$hint) {
        $place = $this.Place($at)
        $message = "$what at line $($place[0]), column $($place[1])"
        $detail = $what
        if ($why.Length -gt 0) {
            $message += ": $why"
            $detail += ": $why"
        }
        $refusal = [LdoYamlError]::new($message, $place[0], $place[1], $rule, $hint)
        $refusal.Detail = $detail
        return $refusal
    }
}

# Checking YAML ------------------------------------------------------------------------------
#
# The twin of the ldo CLI's core.yaml_check (libre-devops/ldo-cli), by the shared cases in
# tests/shared/yaml-check.json: YAML checked for what stops it being read, and for what its
# readers read differently. This module reads YAML as YAML 1.2 does, as yq does. Terraform's
# yamldecode (go-cty-yaml), which matters most for infrastructure as code, agrees with neither
# 1.2 nor 1.1: it reads y, yes, on, n, no and off as booleans, keys included (so the keys on
# and yes are both "true", and one replaces the other); it rewrites a date as RFC 3339 text
# (2026-09-24 is "2026-09-24T00:00:00Z"), and a time loses its fraction of a second; it refuses
# .nan, and reads .inf but cannot write it to a plan or state; and it reads numbers as 1.2
# does. YAML 1.1 (PyYAML, so Ansible and yamllint) types more: 010 is 8, 12:30 is 750, 1_000 is
# 1000 (as yq has it too), and 0o17 and 1e3 are text.
#
# Rules, each a warning: boolean-word, date (values and keys), number-form and non-finite
# (values), and the reader's own duplicate-key and yaml-version. What the reader refuses is an
# error, by the reader's rule (not-yaml, tag ...), and text with no document is empty. The
# reader stops at its first error, so a text has one at most.

class LdoYamlCheck {
    # The words Terraform and YAML 1.1 read as booleans (PyYAML leaves y and n as text).
    static [System.Collections.Generic.Dictionary[string, bool]]$BooleanWords = [LdoYamlCheck]::Words(
        'y Y yes Yes YES on On ON', 'n N no No NO off Off OFF')
    # A date or time, as YAML 1.1 (PyYAML) types one.
    static [regex]$Yaml11Timestamp = [regex]::new('\A(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)\z')
    # Terraform's dates: go-cty-yaml tries Go's time.Parse with these layouts, in order: a date
    # and time with a zone (T or t between), a date and time with a space and no zone, and a
    # date. A month, day, hour, minute or second is one digit or two; a run of spaces is one
    # space; a fraction of a second follows a point or a comma; a zone is Z or +hh:mm.
    static [string]$TerraformDay = '(?<year>[0-9]{4})-(?<month>[0-9]{1,2})-(?<day>[0-9]{1,2})'
    static [string]$TerraformTime = '(?<hour>[0-9]{1,2}):(?<minute>[0-9]{1,2}):(?<second>[0-9]{1,2})(?:[.,][0-9]+)?'
    static [regex[]]$TerraformLayouts = @(
        [regex]::new('\A' + [LdoYamlCheck]::TerraformDay + '[Tt]' + [LdoYamlCheck]::TerraformTime + '(?<zone>Z|[-+][0-9]{2}:[0-9]{2})\z'),
        [regex]::new('\A' + [LdoYamlCheck]::TerraformDay + ' +' + [LdoYamlCheck]::TerraformTime + '\z'),
        [regex]::new('\A' + [LdoYamlCheck]::TerraformDay + '\z'))
    # Numbers as YAML 1.1 (PyYAML) types them; infinity and NaN are non-finite's.
    static [regex]$Yaml11Int = [regex]::new('\A(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)\z')
    static [regex]$Yaml11Float = [regex]::new('\A(?:[-+]?[0-9][0-9_]*\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*)\z')
    # Numbers yq reads as YAML 1.1 does, where 1.2 has text: in binary, and in hexadecimal with
    # a sign (and any with underscores, but in base 60).
    static [regex]$YqAsYaml11 = [regex]::new('\A(?:[-+]?0b[01_]+|[-+]0x[0-9a-fA-F_]+)\z')
    static [regex]$NonFinite = [regex]::new('\A(?:[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))\z')

    static [System.Collections.Generic.Dictionary[string, bool]] Words([string]$trues, [string]$falses) {
        $words = [System.Collections.Generic.Dictionary[string, bool]]::new([System.StringComparer]::Ordinal)
        foreach ($word in $trues.Split(' ')) { $words[$word] = $true }
        foreach ($word in $falses.Split(' ')) { $words[$word] = $false }
        return $words
    }

    # What is wrong with the text as YAML, in order: what stops it being read (an error, the
    # first only), and warnings where readers read it differently.
    static [LdoYamlNote[]] Check([string]$text) {
        return [LdoYamlCheck]::Check($text, $null)
    }

    # The same, and with a schema (the Json module's LdoJsonSchema, from Read-LdoJsonSchema),
    # what each document breaks of it, each problem placed at the key or value at fault. A text
    # that cannot be read is not checked against it.
    static [LdoYamlNote[]] Check([string]$text, [object]$schema) {
        $scan = [LdoYamlReader]::Scan($text)
        $notes = [System.Collections.Generic.List[LdoYamlNote]]::new()
        foreach ($note in $scan.Notes) { $notes.Add($note) }
        foreach ($plain in $scan.Plains) {
            $note = [LdoYamlCheck]::PlainNote($plain)
            if ($null -ne $note) { $notes.Add($note) }
        }
        if ($null -ne $scan.Error) { $notes.Add([LdoYamlCheck]::ErrorNote($scan.Error)) }
        if ($null -ne $schema -and $null -ne $scan.Places) {
            for ($i = 0; $i -lt $scan.Documents.Count; $i++) {
                foreach ($problem in $schema.Check($scan.Documents[$i])) {
                    $at = $scan.Places.At($i, $problem.Path, $problem.Key)
                    $notes.Add([LdoYamlNote]::new($at[0], $at[1], $problem.Severity, $problem.Rule, $problem.Message))
                }
            }
        }
        # By place, and where two share one, in the order found (the reader's notes first), as
        # Python's sort keeps them: Array.Sort is not stable, so the order found is in each key.
        $keys = [System.ValueTuple[int, int, int][]]::new($notes.Count)
        for ($i = 0; $i -lt $notes.Count; $i++) {
            $keys[$i] = [System.ValueTuple[int, int, int]]::new($notes[$i].Line, $notes[$i].Column, $i)
        }
        $sorted = $notes.ToArray()
        [Array]::Sort($keys, $sorted)
        return $sorted
    }

    # What Terraform's yamldecode makes of text written plain when it takes it for a date: RFC
    # 3339 text, with no fraction of a second. Empty when it does not.
    static [string] TerraformDate([string]$text) {
        foreach ($layout in [LdoYamlCheck]::TerraformLayouts) {
            $found = $layout.Match($text)
            if ($found.Success) { return [LdoYamlCheck]::Rfc3339($found) }
        }
        return ''
    }

    # What YAML 1.1 (PyYAML) makes of text written plain when it takes it for a number, but for
    # infinity and NaN: its kind (int or float) and value, as the reader's Core gives them, or
    # $null when it does not.
    static [object[]] Yaml11Number([string]$text) {
        $digits = $text.Replace('_', '')
        if ([LdoYamlCheck]::Yaml11Int.IsMatch($text)) { return [LdoYamlCheck]::Yaml11Whole($digits) }
        if ([LdoYamlCheck]::Yaml11Float.IsMatch($text)) { return [LdoYamlCheck]::Yaml11Real($digits) }
        return $null
    }

    # Notes -----------------------------------------------------------------------------------

    static [LdoYamlNote] ErrorNote([LdoYamlError]$failure) {
        if ([string]::Equals($failure.Rule, 'empty')) { return [LdoYamlNote]::new(1, 1, 'error', 'empty', $failure.Message) }
        $message = $failure.Detail
        if ($failure.Hint) { $message += " ($($failure.Hint))" }
        return [LdoYamlNote]::new($failure.Line, $failure.Column, 'error', $failure.Rule, $message)
    }

    static [LdoYamlNote] PlainNote([LdoYamlPlain]$plain) {
        $rule = 'boolean-word'
        $message = [LdoYamlCheck]::BooleanWord($plain)
        if ($message.Length -eq 0) {
            $rule = 'date'
            $message = [LdoYamlCheck]::Date($plain)
        }
        if ($message.Length -eq 0 -and -not $plain.Key) {
            $rule = 'non-finite'
            $message = [LdoYamlCheck]::NonFiniteNote($plain.Text)
            if ($message.Length -eq 0) {
                $rule = 'number-form'
                $message = [LdoYamlCheck]::NumberForm($plain.Text)
            }
        }
        if ($message.Length -eq 0) { return $null }
        return [LdoYamlNote]::new($plain.Line, $plain.Column, 'warning', $rule, $message)
    }

    static [string] BooleanWord([LdoYamlPlain]$plain) {
        $truth = $false
        if (-not [LdoYamlCheck]::BooleanWords.TryGetValue($plain.Text, [ref]$truth)) { return '' }
        $word = if ($truth) { 'true' } else { 'false' }
        if ($plain.Key) {
            return "the key $($plain.Text) is text, as YAML 1.2 and yq read it, but `"$word`" to Terraform's yamldecode and YAML 1.1, so the same key as any other meaning $word in its map: quote it"
        }
        return "$($plain.Text) is text, as YAML 1.2 and yq read it, but $word to Terraform's yamldecode and YAML 1.1: quote it to keep it text, or write $word"
    }

    static [string] Date([LdoYamlPlain]$plain) {
        $rewritten = [LdoYamlCheck]::TerraformDate($plain.Text)
        # Written as Terraform writes it, so it reads the same.
        if ([string]::Equals($rewritten, $plain.Text)) { $rewritten = '' }
        $yaml11 = [LdoYamlCheck]::Yaml11Timestamp.IsMatch($plain.Text)
        if ($rewritten.Length -eq 0 -and -not $yaml11) { return '' }
        $others = [System.Collections.Generic.List[string]]::new()
        if ($rewritten.Length -gt 0) { $others.Add("Terraform's yamldecode makes it `"$rewritten`"") }
        if ($yaml11) {
            $kind = if ($plain.Text.Contains([char]':')) { 'a date and time' } else { 'a date' }
            if ($others.Count -gt 0) { $others.Add("YAML 1.1 $kind") } else { $others.Add("$kind to YAML 1.1") }
        }
        $readers = if ($rewritten.Length -gt 0) { 'YAML 1.2 and yq' } else { 'YAML 1.2, yq and Terraform' }
        $written = if ($plain.Key) { "the key $($plain.Text)" } else { $plain.Text }
        return "$written is text, as $readers read it, but $([string]::Join(', and ', $others)): quote it to keep it as written"
    }

    static [string] NonFiniteNote([string]$text) {
        if (-not [LdoYamlCheck]::NonFinite.IsMatch($text)) { return '' }
        $what = "infinity, which Terraform's yamldecode reads but cannot write to a plan or state"
        if ($text.ToLowerInvariant().Contains('nan')) { $what = "NaN (not a number), which Terraform's yamldecode refuses" }
        return "$text is $what, and JSON cannot hold: quote it to keep it text"
    }

    static [string] NumberForm([string]$text) {
        $theirs = [LdoYamlCheck]::Yaml11Number($text)
        $ours = [LdoYamlReader]::Core($text)
        $kind = [string]$ours[0]
        $number = [string]::Equals($kind, 'int') -or [string]::Equals($kind, 'float')
        if ($null -eq $theirs -and -not $number) { return '' }
        if ($null -ne $theirs -and [string]::Equals([string]$theirs[0], $kind) -and [LdoYamlCheck]::Same($theirs, $ours)) { return '' }
        $yq = ''
        if ($null -ne $theirs -and [LdoYamlCheck]::ReadByYqAsYaml11($text)) { $yq = ' and yq' }
        $readers = "to YAML 1.1 (PyYAML, Ansible)$yq"
        $shown = [LdoYamlCheck]::Shown($theirs)
        if ([string]::Equals($kind, 'str')) {
            return "$text is text, as YAML 1.2 and Terraform read it, but $shown ${readers}: quote it to keep it text, or write $shown for the number"
        }
        $value = [LdoYamlCheck]::Shown($ours)
        return "$text is $value, as YAML 1.2 and Terraform read it, but $shown ${readers}: write $value, or quote it to keep it text"
    }

    # Two numbers of one kind, each as Core gives it: equal.
    static [bool] Same([object[]]$theirs, [object[]]$ours) {
        if ([string]::Equals([string]$ours[0], 'float')) { return [double]$theirs[1] -eq [double]$ours[1] }
        return ([System.Numerics.BigInteger]$theirs[1]).Equals([System.Numerics.BigInteger]$ours[1])
    }

    static [bool] ReadByYqAsYaml11([string]$text) {
        if ($text.Contains([char]'_') -and -not $text.Contains([char]':')) { return $true }
        return [LdoYamlCheck]::YqAsYaml11.IsMatch($text)
    }

    # A number as YAML every reader takes for that number, or text for $null.
    static [string] Shown([object[]]$typed) {
        if ($null -eq $typed) { return 'text' }
        if ($typed[1] -is [double]) { return [LdoYamlWriter]::Float([double]$typed[1]) }
        return ([System.IFormattable]$typed[1]).ToString($null, [System.Globalization.CultureInfo]::InvariantCulture)
    }

    # Readers ---------------------------------------------------------------------------------

    # A date and time as Go's time.RFC3339 writes it, or empty when Go's time.Parse refuses
    # it: a month, day, hour, minute or second out of range.
    static [string] Rfc3339([System.Text.RegularExpressions.Match]$found) {
        $year = [LdoYamlCheck]::Part($found, 'year')
        $month = [LdoYamlCheck]::Part($found, 'month')
        $day = [LdoYamlCheck]::Part($found, 'day')
        $hour = [LdoYamlCheck]::Part($found, 'hour')
        $minute = [LdoYamlCheck]::Part($found, 'minute')
        $second = [LdoYamlCheck]::Part($found, 'second')
        if ($month -lt 1 -or $month -gt 12 -or $day -lt 1 -or $day -gt [LdoYamlCheck]::DaysIn($month, $year)) { return '' }
        if ($hour -gt 23 -or $minute -gt 59 -or $second -gt 59) { return '' }
        $zone = [LdoYamlCheck]::Zone($found.Groups['zone'].Value)
        if ($zone.Length -eq 0) { return '' }
        return [string]::Format([System.Globalization.CultureInfo]::InvariantCulture,
            '{0:0000}-{1:00}-{2:00}T{3:00}:{4:00}:{5:00}{6}', $year, $month, $day, $hour, $minute, $second, $zone)
    }

    # A part of a date or time, 0 when the layout has none.
    static [int] Part([System.Text.RegularExpressions.Match]$found, [string]$name) {
        $group = $found.Groups[$name]
        if (-not $group.Success) { return 0 }
        return [int]::Parse($group.Value, [System.Globalization.CultureInfo]::InvariantCulture)
    }

    # Days in a month, in the proleptic Gregorian calendar Go uses: the year 0 is a leap year,
    # where [DateTime]::IsLeapYear refuses it.
    static [int] DaysIn([int]$month, [int]$year) {
        if ($month -eq 2) {
            if (($year % 4 -eq 0) -and (($year % 100 -ne 0) -or ($year % 400 -eq 0))) { return 29 }
            return 28
        }
        if ($month -eq 4 -or $month -eq 6 -or $month -eq 9 -or $month -eq 11) { return 30 }
        return 31
    }

    # A zone as Go writes it in RFC 3339: Z for none and for an offset of nothing, else the
    # offset in hours and minutes (+00:60 is +01:00). Empty for an offset Go refuses (more
    # than 24 hours, or 60 minutes).
    static [string] Zone([string]$written) {
        if ($written.Length -eq 0 -or [string]::Equals($written, 'Z')) { return 'Z' }
        $invariant = [System.Globalization.CultureInfo]::InvariantCulture
        $hours = [int]::Parse($written.Substring(1, 2), $invariant)
        $minutes = [int]::Parse($written.Substring(4, 2), $invariant)
        if ($hours -gt 24 -or $minutes -gt 60) { return '' }
        $total = $hours * 60 + $minutes
        if ($total -eq 0) { return 'Z' }
        return [string]::Format($invariant, '{0}{1:00}:{2:00}', $written[0], [Math]::Floor($total / 60), $total % 60)
    }

    static [object[]] Yaml11Whole([string]$text) {
        $negative = $text.StartsWith([char]'-')
        $digits = $text.TrimStart([char[]]@('+', '-'))
        $value = $null
        if ($digits.StartsWith('0b', [System.StringComparison]::Ordinal)) {
            $value = [LdoYamlCheck]::InBase($digits.Substring(2), 2)
        }
        elseif ($digits.StartsWith('0x', [System.StringComparison]::Ordinal)) {
            $value = [LdoYamlCheck]::InBase($digits.Substring(2), 16)
        }
        elseif ($digits.Contains([char]':')) {
            $value = [System.Numerics.BigInteger]::Zero
            foreach ($part in $digits.Split([char]':')) {
                # Python's int() refuses a decimal of more digits than this, as the reader does.
                if ($part.Length -gt [LdoYamlReader]::MaxDigits) { return $null }
                $value = $value * 60 + [System.Numerics.BigInteger]::Parse($part, [System.Globalization.CultureInfo]::InvariantCulture)
            }
        }
        elseif ($digits.Length -gt 1 -and $digits[0] -ceq [char]'0') {
            $value = [LdoYamlCheck]::InBase($digits, 8)
        }
        elseif ($digits.Length -le [LdoYamlReader]::MaxDigits) {
            $value = [System.Numerics.BigInteger]::Parse($digits, [System.Globalization.CultureInfo]::InvariantCulture)
        }
        # 0b_ and 0x_ hold no digits, and PyYAML cannot make a number of them either; and a
        # number past what the reader reads could not be written in a message.
        if ($null -eq $value -or [System.Numerics.BigInteger]::Abs($value) -ge [LdoYamlReader]::TooBig) { return $null }
        if ($negative) { $value = [System.Numerics.BigInteger]::Negate($value) }
        return @('int', [LdoYamlReader]::Whole($value))
    }

    static [object[]] Yaml11Real([string]$text) {
        $negative = $text.StartsWith([char]'-')
        $digits = $text.TrimStart([char[]]@('+', '-'))
        $invariant = [System.Globalization.CultureInfo]::InvariantCulture
        $value = 0.0
        if ($digits.Contains([char]':')) {
            # 12:30.5 as YAML 1.1 reads it: each part sixty times the next.
            foreach ($part in $digits.Split([char]':')) {
                $value = $value * 60 + [double]::Parse($part, [System.Globalization.NumberStyles]::Float, $invariant)
            }
        }
        else {
            $value = [double]::Parse($digits, [System.Globalization.NumberStyles]::Float, $invariant)
        }
        if ($negative) { $value = -1.0 * $value }  # so -0.0 keeps its sign, as Python's does
        return @('float', $value)
    }

    # Digits in base 2, 8 or 16 as a whole number; $null for no digits.
    static [object] InBase([string]$digits, [int]$base) {
        if ($digits.Length -eq 0) { return $null }
        $value = [System.Numerics.BigInteger]::Zero
        foreach ($digit in $digits.ToCharArray()) {
            $value = $value * $base + [Convert]::ToInt32([string]$digit, 16)
        }
        return $value
    }
}

class LdoYamlPlaceMap {
    # What Get-LdoYamlPlace gives: the documents some YAML text holds, read as YAML 1.2 reads
    # them, and where each of their keys and values was written.
    [object[]]$Documents
    hidden [LdoYamlPlaces]$Places

    LdoYamlPlaceMap([string]$text) {
        $scan = [LdoYamlReader]::Scan($text)
        if ($null -ne $scan.Error) { throw $scan.Error }
        $this.Documents = $scan.Documents
        $this.Places = $scan.Places
    }

    # The line and column (each from 1) of the value a path names in the first document, or
    # with key, of its key (a list item's key is the item itself). A path the text does not
    # have is placed at the nearest place it does.
    [int[]] At([object[]]$path, [bool]$key) {
        return $this.Places.At(0, $path, $key)
    }

    # The same in the document numbered from 0.
    [int[]] At([object[]]$path, [bool]$key, [int]$document) {
        return $this.Places.At($document, $path, $key)
    }
}

function Get-LdoYamlPlace {
    <#
    .SYNOPSIS
        Reads YAML text, and finds where each of its keys and values is, to say where in a file
        a problem is.

    .DESCRIPTION
        Reads YAML text once, as YAML 1.2 reads it (as Get-LdoYamlValue does), and returns an
        object whose Documents are what the text holds and whose At method gives the line and
        column (each from 1) of the value at a path in them, or of its key, as two numbers. A
        path is a list of keys and item numbers, such as @('exclusions', 0, 'expires').
        At(path, key) looks in the first document; At(path, key, document) in the one numbered
        from 0. A list item's key is the item itself, a value left empty is placed at its key,
        and a value an alias repeats at its anchor.

        It is how a check on what a file holds places what it finds in the file as written.
        Text that is not YAML throws, saying where.

        The twin of the ldo CLI's core.yaml_reader Places.

    .PARAMETER Content
        The YAML text.

    .EXAMPLE
        $places = Get-LdoYamlPlace -Content (Get-Content -Raw ./exclusions/build-agents.yaml)
        $line, $column = $places.At(@('exclusions', 0, 'expires'), $false)

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )

    try {
        return [LdoYamlPlaceMap]::new($Content)
    }
    catch {
        $cause = [LdoYamlReader]::Cause($_.Exception)
        if ($cause -isnot [LdoYamlError]) { throw }
        $message = $cause.Message
        if ($cause.Hint) { $message += " ($($cause.Hint))" }
        throw [LdoYamlError]::new($message, $cause.Line, $cause.Column, $cause.Rule, $cause.Hint)
    }
}

function Read-LdoYamlFile {
    # Internal: a file's text, decoded as UTF-8 strictly.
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

function Read-LdoYamlDocument {
    # Internal: the documents in some YAML text, each warning logged as "label:line:column:
    # message". An error names the label, the line and column, and what to do, if anything.
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory)][string]$Label
    )

    try {
        $parsed = [LdoYamlReader]::Parse($Text)
    }
    catch {
        $cause = [LdoYamlReader]::Cause($_.Exception)
        if ($cause -isnot [LdoYamlError]) { throw }
        $message = "${Label}: $($cause.Message)"
        if ($cause.Hint) { $message += " ($($cause.Hint))" }
        throw [LdoYamlError]::new($message, $cause.Line, $cause.Column, $cause.Rule, $cause.Hint)
    }
    foreach ($note in $parsed.Notes) {
        Write-LdoLog -Level WARN -Message "${Label}:$($note.Line):$($note.Column): $($note.Message)"
    }
    return , [object[]]$parsed.Documents
}

function Read-LdoYamlSource {
    # Internal: each document in a YAML file, or in text, written whole: a document that is a
    # list is not unrolled into its items.
    [OutputType([object])]
    param(
        [AllowEmptyString()][string]$Path,
        [AllowEmptyString()][string]$Content,
        [Parameter(Mandatory)][string]$Label
    )

    $text = if ($Path) { Read-LdoYamlFile -Path $Path } else { $Content }
    foreach ($document in (Read-LdoYamlDocument -Text $text -Label $Label)) { , $document }
}

function Get-LdoYamlValue {
    <#
    .SYNOPSIS
        Gets values out of YAML by path, with nothing installed, read as YAML 1.2 reads it.

    .DESCRIPTION
        Reads YAML and returns what a path names in each document: jobs.build.steps, steps[0],
        steps[-1] (the last), steps[].name (each step's), ["key.with.dots"] for a key a plain
        name cannot spell, or . for all of it. A string comes back as it is, a map as an
        ordered, case-sensitive dictionary and a list as an array, so a value pipes on as
        ConvertFrom-LdoJson's would.

        The YAML is read by this module, with no yq or powershell-yaml, as YAML 1.2 reads it:
        yes, on, 12:30 and 2026-09-24 stay strings and 010 is ten, as yq reads them, where
        YAML 1.1 (PyYAML, Ansible) makes booleans, numbers and dates of them. Terraform's
        yamldecode reads yes and on as booleans and rewrites dates: Test-LdoYaml finds them.
        Anchors, aliases and << merges are filled in. A custom tag (!Ref, !reference), a tab
        in the indentation, a key that is not text, a YAML bomb and nesting past 100 are
        refused, naming the line and column. A key given twice is a warning, and the last is
        kept.

        The twin of the ldo CLI's ldo yaml get: both read YAML, and paths, the same way, by
        the same shared cases.

    .PARAMETER Path
        A YAML file, of one document or several.

    .PARAMETER Content
        YAML text.

    .PARAMETER Field
        The path to get, such as spec.template.spec.containers[].image.

    .PARAMETER Detailed
        Return each value with the path that names it alone (jobs[1].name), and its file,
        instead of the values alone.

    .EXAMPLE
        Get-LdoYamlValue -Path ./deploy.yaml -Field 'spec.template.spec.containers[].image'

    .EXAMPLE
        Get-LdoYamlValue -Path ./.gitlab-ci.yml -Field 'build.script' -Detailed

    .OUTPUTS
        System.Object
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([object])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path', Position = 0)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Content')][AllowEmptyString()][string]$Content,
        [Parameter(Mandatory, Position = 1)][ValidateNotNull()][string]$Field,
        [switch]$Detailed
    )

    $label = if ($PSCmdlet.ParameterSetName -eq 'Path') { $Path } else { 'content' }
    # Paths are Get-LdoJsonValue's. Every command's begin runs before the first in a pipeline
    # writes anything, so it refuses a path it cannot read before the YAML is read, as ldo yaml
    # get does; and each value comes back whole.
    Read-LdoYamlSource -Path $Path -Content $Content -Label $label | Get-LdoJsonValue -Field $Field -Detailed:$Detailed | ForEach-Object {
        if ($Detailed) {
            $_.File = $label
            $_
        }
        else {
            $PSCmdlet.WriteObject($_, $false)
        }
    }
}

function Get-LdoYamlFileList {
    # Internal: each path, with a folder standing for every .yaml and .yml file under it, sorted.
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string[]]$Path)

    $files = foreach ($item in $Path) {
        if (Test-Path -LiteralPath $item -PathType Container) {
            $inside = @(Get-ChildItem -LiteralPath $item -Recurse -File |
                    Where-Object { [string]::Equals($_.Extension, '.yaml') -or [string]::Equals($_.Extension, '.yml') } |
                    Sort-Object FullName | ForEach-Object FullName)
            if ($inside.Count -eq 0) { throw "no .yaml or .yml files under $item" }
            $inside
        }
        else {
            $item
        }
    }
    return , [string[]]@($files)
}

function Test-LdoYaml {
    <#
    .SYNOPSIS
        Checks YAML for what stops it being read, and for what its readers read differently.

    .DESCRIPTION
        Lists each problem with its file, line and column, with nothing installed. Errors: what
        is not YAML, or is refused (a custom tag such as !Ref, a tab in the indentation, a key
        that is not text), and a file with no document. A file has one at most: reading stops
        there.

        Warnings, each naming what the readers make of it. Terraform's yamldecode reads yes,
        no, on, off, y and n as booleans (keys too, so on and yes are one key), rewrites the
        date 2026-09-24 as 2026-09-24T00:00:00Z, and refuses .nan; .inf it reads, but a plan
        cannot hold it. YAML 1.1 (PyYAML, Ansible) reads 010 as 8 and 12:30 as 750, and yq
        reads 1_000 as 1000. A key given twice is kept once. Quoting a value keeps it text
        everywhere.

        With -SchemaPath, each document is checked against a JSON Schema too, and each problem
        placed at the key or value at fault: a key the schema does not have (naming the key
        meant, when one is close), a value it does not allow, a key it needs. What the schema
        marks deprecated is a warning. Values are checked as YAML 1.2 reads them, as an editor's
        YAML extension does. See Read-LdoJsonSchema for what a schema may use.

        The twin of the ldo CLI's ldo yaml check: both meet the same shared cases.

    .PARAMETER Path
        YAML files, or folders (every .yaml and .yml file under each).

    .PARAMETER Content
        YAML text to check.

    .PARAMETER SchemaPath
        A JSON Schema file to check each document against as well.

    .PARAMETER Quiet
        Return $true when there is no error (and, with -Strict, no warning), instead of the
        problems.

    .PARAMETER Strict
        With -Quiet, count warnings as failures too.

    .EXAMPLE
        Test-LdoYaml -Path ./custom-detections | Format-Table

    .EXAMPLE
        if (-not (Test-LdoYaml -Path ./rules -Quiet -Strict)) { throw 'a rule would not deploy as written' }

    .EXAMPLE
        Test-LdoYaml -Path ./custom-detections -SchemaPath ./custom-detection.schema.json | Format-Table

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
            foreach ($file in (Get-LdoYamlFileList -Path $Path)) { [pscustomobject]@{ Label = $file; Text = (Read-LdoYamlFile -Path $file) } }
        }
        foreach ($source in $sources) {
            foreach ($note in [LdoYamlCheck]::Check($source.Text, $schema)) {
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
