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
    # all quoted, as JSON strings, which YAML 1.1 readers (PyYAML, Ansible) and YAML 1.2 readers
    # (yq, Terraform) both read back as written. A multi-line string is a literal block whose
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
            foreach ($key in $value.Keys) { $entries.Add([object[]]@($key, $value[$key])) }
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
        yamllint, Ansible) and YAML 1.2 readers (yq, Terraform) read back exactly what was
        written. A multi-line string (KQL) is a literal block that keeps its ending exactly:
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
