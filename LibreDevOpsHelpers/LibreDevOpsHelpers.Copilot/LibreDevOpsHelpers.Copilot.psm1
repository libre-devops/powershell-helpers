Set-StrictMode -Version Latest

# Copilot agents: Microsoft 365 Copilot app packages, agent skills, Security Copilot manifests
# and Security Store packages, checked offline against Microsoft's own schemas and documented
# rules, and the organisation's catalog of apps, listed and published to through Graph.
#
# The twin of the ldo CLI's ldo copilot validate and ldo copilot apps: the same findings, in the
# same words. What the two do differently, on purpose:
#
# - JSON is read by this module's own reader. It refuses NaN and Infinity, which are not JSON and
#   which Python lets through, and says where a file is not JSON in its own words.
# - Publish-LdoCopilotApp has no -MaxChanges: a run publishes one package.
# - ldo copilot test, which runs an agent's KQL in the Kusto emulator, has no twin here.
#
# The schemas in schemas/ are Microsoft's files byte for byte, with index.json saying where each
# is from, when it was read, and its SHA-256. The ldo CLI's scripts/copilot_schemas.py fetches
# them: copy its folder here when it does. Nothing is fetched at run time.
#
# Microsoft's schemas say draft 4 but use const and propertyNames, which came later: a draft 4
# validator lets a wrong version, an unknown capability and a misspelt key through.
# Read-LdoJsonSchema reads them as draft 7, which checks both.

class LdoCopilotError : System.Exception {
    # Something given that cannot be used as it is: why, and what would do.
    [string]$Reason
    [string]$Hint

    LdoCopilotError([string]$reason, [string]$hint) : base($(if ($hint) { "$reason ($hint)" } else { $reason })) {
        $this.Reason = $reason
        $this.Hint = $hint
    }
}

class LdoCopilotText {
    # Reading what a file holds without trusting its types, and writing values as the ldo CLI's
    # messages do.

    # A map's value, or null: for a key it does not have, and for what is not a map.
    static [object] Of([object]$map, [string]$key) {
        if ($map -isnot [System.Collections.IDictionary] -or -not $map.Contains($key)) { return $null }
        return $map[$key]
    }

    # The value at the end of some keys, each in the last one's map, or null.
    static [object] Dig([object]$value, [string[]]$keys) {
        foreach ($key in $keys) { $value = [LdoCopilotText]::Of($value, $key) }
        return $value
    }

    static [bool] IsMap([object]$value) { return $value -is [System.Collections.IDictionary] }

    static [bool] IsList([object]$value) { return $value -is [System.Collections.IList] }

    # A list's items, or none for what is not a list.
    static [object[]] Items([object]$value) {
        if ($value -isnot [System.Collections.IList]) { return [object[]]@() }
        $items = [object[]]::new($value.Count)
        $value.CopyTo($items, 0)
        return $items
    }

    # Whether a value is text with something in it.
    static [bool] Filled([object]$value) { return $value -is [string] -and -not [string]::IsNullOrWhiteSpace($value) }

    # Whether a value is there and holds something: not null, false, 0, or empty.
    static [bool] Holds([object]$value) {
        if ($null -eq $value) { return $false }
        if ($value -is [string]) { return $value.Length -gt 0 }
        if ($value -is [System.Collections.ICollection]) { return $value.get_Count() -gt 0 }
        return [bool]$value
    }

    # Whether a value is one of some words, in their case.
    static [bool] OneOf([object]$value, [string[]]$words) { return $value -is [string] -and $words -ccontains $value }

    static [bool] IsWhole([object]$value) { return $value -is [long] -or $value -is [int] -or $value -is [System.Numerics.BigInteger] }

    # Text's length in characters: one past U+FFFF, which .NET holds as two, is one.
    static [int] Length([string]$text) {
        return $text.Length - [regex]::Matches($text, '[\uD800-\uDBFF][\uDC00-\uDFFF]').Count
    }

    static [string] Counted([long]$number) { return $number.ToString('N0', [cultureinfo]::InvariantCulture) }

    static [string] Megabytes([long]$size) {
        return [Math]::Round($size / 1MB, 1, [MidpointRounding]::ToEven).ToString('F1', [cultureinfo]::InvariantCulture) + ' MB'
    }

    # Text's lines, however they end.
    static [string[]] Lines([string]$text) {
        $lines = [regex]::Split($text, '\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]')
        if ($lines[-1] -ceq '') { return [string[]]@($lines | Select-Object -SkipLast 1) }
        return $lines
    }

    # A value as Python writes it in a message: 'text', 1.9, None, True, ['a'], {'a': 1}.
    static [string] Written([object]$value) {
        if ($null -eq $value) { return 'None' }
        if ($value -is [bool]) { return $(if ($value) { 'True' } else { 'False' }) }
        if ($value -is [string]) { return [LdoCopilotText]::Quoted($value) }
        if ($value -is [System.Collections.IDictionary]) {
            $entries = foreach ($key in @($value.get_Keys())) { "$([LdoCopilotText]::Written($key)): $([LdoCopilotText]::Written($value[$key]))" }
            return "{$(@($entries) -join ', ')}"
        }
        if ($value -is [System.Collections.IList]) {
            $entries = foreach ($item in $value) { [LdoCopilotText]::Written($item) }
            return "[$(@($entries) -join ', ')]"
        }
        if ($value -is [double]) { return [LdoCopilotText]::Number($value) }
        return [string]::Format([cultureinfo]::InvariantCulture, '{0}', $value)
    }

    # A value as Python's str() writes it: text as it is, anything else as Written has it.
    static [string] Plain([object]$value) {
        if ($value -is [string]) { return $value }
        return [LdoCopilotText]::Written($value)
    }

    static [string] Number([double]$number) {
        if ([double]::IsNaN($number)) { return 'nan' }
        if ([double]::IsInfinity($number)) { return $(if ($number -gt 0) { 'inf' } else { '-inf' }) }
        $size = [Math]::Abs($number)
        $text = $number.ToString('R', [cultureinfo]::InvariantCulture)
        if ($size -ge 1e15 -and $size -lt 1e16) { $text = $number.ToString('F1', [cultureinfo]::InvariantCulture) }
        if ($text.Contains('E')) { return $text.Replace('E', 'e') }
        # Python writes an exponent from 1e16, a little before .NET does.
        if ($size -ge 1e16) {
            $digits = $text.TrimStart('-')
            $rest = $digits.Substring(1).TrimEnd('0')
            return "$(if ($number -lt 0) { '-' })$($digits[0])$(if ($rest) { ".$rest" })e+$($digits.Length - 1)"
        }
        if (-not $text.Contains('.')) { $text += '.0' }
        return $text
    }

    # Text in quotes, with what does not print escaped.
    static [string] Quoted([string]$text) {
        $quote = "'"
        if ($text.Contains("'") -and -not $text.Contains('"')) { $quote = '"' }
        $written = [System.Text.StringBuilder]::new($quote)
        for ($at = 0; $at -lt $text.Length; $at++) {
            $char = $text[$at]
            $point = [int]$char
            if ([char]::IsHighSurrogate($char) -and $at + 1 -lt $text.Length -and [char]::IsLowSurrogate($text[$at + 1])) {
                $point = [char]::ConvertToUtf32($char, $text[$at + 1])
                $at++
            }
            if ($char -ceq [char]'\' -or $char -ceq [char]$quote) { [void]$written.Append('\').Append($char) }
            elseif ($point -eq 10) { [void]$written.Append('\n') }
            elseif ($point -eq 13) { [void]$written.Append('\r') }
            elseif ($point -eq 9) { [void]$written.Append('\t') }
            elseif ($point -ne 32 -and [LdoCopilotText]::Unprinted -contains [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($point)) {
                if ($point -lt 0x100) { [void]$written.Append('\x').Append($point.ToString('x2')) }
                elseif ($point -lt 0x10000) { [void]$written.Append('\u').Append($point.ToString('x4')) }
                else { [void]$written.Append('\U').Append($point.ToString('x8')) }
            }
            elseif ($point -gt 0xFFFF) { [void]$written.Append([char]::ConvertFromUtf32($point)) }
            else { [void]$written.Append($char) }
        }
        return $written.Append($quote).ToString()
    }

    static [System.Globalization.UnicodeCategory[]]$Unprinted = @('Control', 'Format', 'Surrogate', 'PrivateUse', 'OtherNotAssigned',
        'SpaceSeparator', 'LineSeparator', 'ParagraphSeparator')

    # The keys and item numbers from a document's top to a value, as a JSON path:
    # $.copilotAgents.declarativeAgents[0].file, and a key that is not a plain name in brackets,
    # $['@odata.type'].
    static [string] JsonPath([object[]]$path) {
        $written = '$'
        foreach ($step in $path) {
            if ($step -isnot [string]) { $written += "[$step]" }
            elseif ($step -cmatch '\A[A-Za-z_][A-Za-z0-9_-]*\z') { $written += ".$step" }
            else { $written += "['$($step.Replace('\', '\\').Replace("'", "\'"))']" }
        }
        return $written
    }
}

class LdoCopilotReport {
    # What a check finds, gathered one file at a time.
    [System.Collections.Generic.List[object]]$Findings = [System.Collections.Generic.List[object]]::new()

    # A place to note findings in the file a finding calls by this name.
    [LdoCopilotFile] File([string]$name) { return [LdoCopilotFile]::new($this, $name) }
}

class LdoCopilotFile {
    # Findings in one file, each at a path in it (an empty path for the file whole). A FAIL is
    # something the platform refuses, or a rule the package breaks; a WARN works, but a reviewer
    # or a store would object to it; an INFO says what was found and how it was read.
    [LdoCopilotReport]$Report
    [string]$FileName

    LdoCopilotFile([LdoCopilotReport]$report, [string]$fileName) {
        $this.Report = $report
        $this.FileName = $fileName
    }

    [void] Fail([object[]]$path, [string]$rule, [string]$message) { $this.Note('FAIL', $path, $rule, $message) }
    [void] Warn([object[]]$path, [string]$rule, [string]$message) { $this.Note('WARN', $path, $rule, $message) }
    [void] Info([object[]]$path, [string]$rule, [string]$message) { $this.Note('INFO', $path, $rule, $message) }

    [void] Note([string]$level, [object[]]$path, [string]$rule, [string]$message) {
        $where = $null
        if ($path.Count -gt 0) { $where = [LdoCopilotText]::JsonPath($path) }
        $this.Report.Findings.Add([pscustomobject]@{ Level = $level; File = $this.FileName; Path = $where; Rule = $rule; Message = $message })
    }
}

class LdoCopilotBundle {
    # The files of a package, by their paths inside it with forward slashes, and how a finding
    # names it: Shown is the folder or the zip, and a file in a zip is archive.zip!member. Size is
    # a zip's own size, and Skipped the files too big to read, with their sizes.
    [string]$Shown
    [System.Collections.Specialized.OrderedDictionary]$Files = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    [System.Collections.Specialized.OrderedDictionary]$Skipped = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    [bool]$Zipped
    [long]$Size

    LdoCopilotBundle([string]$shown) { $this.Shown = $shown }

    # How a finding names a file of this package.
    [string] NameOf([string]$member) {
        if ($this.Zipped) { return "$($this.Shown)!$member" }
        return [LdoCopilotPackages]::Joined($this.Shown, $member)
    }

    [bool] Has([string]$member) { return $this.Files.Contains($member) }

    # A file as text. Throws for one that is not UTF-8, or was too big to read.
    [string] Text([string]$member) {
        if (-not $this.Has($member)) { throw [LdoCopilotError]::new("$($this.NameOf($member)) is too big to check", '') }
        $text = [LdoCopilotPackages]::Decoded($this.Files[$member])
        if ($null -eq $text) { throw [LdoCopilotError]::new("$($this.NameOf($member)) is not UTF-8 text", '') }
        return $text
    }

    # The paths of the files under a folder (a path inside the package), there.
    [string[]] Under([string]$folder) {
        $prefix = [LdoCopilotBundle]::Prefix($folder)
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($member in $this.Files.get_Keys()) {
            if ($member.StartsWith($prefix, [System.StringComparison]::Ordinal)) { $found.Add($member.Substring($prefix.Length)) }
        }
        return $found.ToArray()
    }

    static [string] Prefix([string]$folder) {
        if (-not $folder.Trim('/')) { return '' }
        return $folder.TrimEnd('/') + '/'
    }
}

class LdoCopilotTarget {
    # One thing found to check: its kind, the package it is (or is in), and for a single file,
    # which member of the bundle it is.
    [string]$Kind
    [LdoCopilotBundle]$Bundle
    [string]$Member

    LdoCopilotTarget([string]$kind, [LdoCopilotBundle]$bundle, [string]$member) {
        $this.Kind = $kind
        $this.Bundle = $bundle
        $this.Member = $member
    }
}

class LdoCopilotPackages {
    # What Test-LdoCopilotPackage is given, read: folders, zips and files, each found to be one of
    # the things it checks.
    #
    # - A Microsoft 365 app package: a folder or a zip with manifest.json at its root.
    # - A Security Store package: a zip (or a folder) with PackageManifest.yaml at its root.
    # - An agent skill: a folder or a zip with SKILL.md at its root (Agent Builder's upload).
    # - A Security Copilot manifest: a YAML or JSON file with a Descriptor.
    # - An app manifest, a declarative agent or an API plugin file, on its own.
    #
    # A folder that is none of these is searched (not into hidden folders) for any of them. A zip
    # is read in memory, a bounded amount of it, and never unpacked to disk.

    # The file at a package's root that says what it is, and what that is.
    static [string[]]$Markers = @('manifest.json', 'PackageManifest.yaml', 'SKILL.md')
    static [string[]]$MarkedKinds = @('app package', 'Security Store package', 'skill')
    static [string[]]$DataSuffixes = @('.json', '.yaml', '.yml')
    # The biggest file read from a folder or a zip, and the most a zip may hold in all: past
    # these, a package is too big for any route.
    static [long]$MaxFile = 64MB
    static [long]$MaxUnpacked = 256MB
    # How deep a folder that is not a package is searched for packages.
    static [int]$MaxDepth = 6

    # What a path holds to check: shown is the path as given, real where it is. Throws for one that
    # is not there, and for a folder that holds nothing this checks.
    static [LdoCopilotTarget[]] Find([string]$shown, [string]$real) {
        $shown = [LdoCopilotPackages]::Tidy($shown)
        if ([System.IO.Directory]::Exists($real)) {
            $found = [System.Collections.Generic.List[LdoCopilotTarget]]::new()
            [LdoCopilotPackages]::InFolder($shown, $real, 0, $found)
            if ($found.Count -eq 0) {
                throw [LdoCopilotError]::new("$shown holds nothing this checks", 'name a folder or zip with manifest.json, PackageManifest.yaml or SKILL.md at its root, or a Security Copilot manifest')
            }
            return $found.ToArray()
        }
        if (-not [System.IO.File]::Exists($real)) { throw [LdoCopilotError]::new("$shown does not exist", 'name agent folders, zips or files') }
        return [LdoCopilotTarget[]]@([LdoCopilotPackages]::OneFile($shown, $real))
    }

    static [void] InFolder([string]$shown, [string]$real, [int]$depth, [System.Collections.Generic.List[LdoCopilotTarget]]$found) {
        $marked = [LdoCopilotPackages]::Marked($shown, $real)
        if ($null -ne $marked) {
            $found.Add($marked)
            return
        }
        if ($depth -ge [LdoCopilotPackages]::MaxDepth) { return }
        $names = [string[]]@(foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($real)) { [System.IO.Path]::GetFileName($entry) })
        [Array]::Sort($names, [System.StringComparer]::Ordinal)
        foreach ($name in $names) {
            if ($name.StartsWith('.')) { continue }
            $childShown = [LdoCopilotPackages]::Joined($shown, $name)
            $childReal = [System.IO.Path]::Combine($real, $name)
            $suffix = [LdoCopilotPackages]::Suffix($name)
            if ([System.IO.Directory]::Exists($childReal)) { [LdoCopilotPackages]::InFolder($childShown, $childReal, $depth + 1, $found) }
            elseif ($suffix -ceq '.zip') { $found.Add([LdoCopilotPackages]::ReadZip($childShown, $childReal)) }
            elseif ([LdoCopilotPackages]::DataSuffixes -ccontains $suffix -and [LdoCopilotPackages]::DataKind($name, $childReal, 'Descriptor') -ceq 'Security Copilot manifest') {
                $found.Add([LdoCopilotPackages]::Single($childShown, $childReal, 'Security Copilot manifest'))
            }
        }
    }

    # The package a folder is, by the file at its root that says which, or null.
    static [LdoCopilotTarget] Marked([string]$shown, [string]$real) {
        for ($at = 0; $at -lt [LdoCopilotPackages]::Markers.Count; $at++) {
            if ([System.IO.File]::Exists([System.IO.Path]::Combine($real, [LdoCopilotPackages]::Markers[$at]))) {
                return [LdoCopilotTarget]::new([LdoCopilotPackages]::MarkedKinds[$at], [LdoCopilotPackages]::ReadFolder($shown, $real), '')
            }
        }
        return $null
    }

    static [LdoCopilotTarget] OneFile([string]$shown, [string]$real) {
        $name = [System.IO.Path]::GetFileName($real)
        $suffix = [LdoCopilotPackages]::Suffix($name)
        if ($suffix -ceq '.zip') { return [LdoCopilotPackages]::ReadZip($shown, $real) }
        if ([LdoCopilotPackages]::Markers -ccontains $name) {
            return [LdoCopilotPackages]::Marked([LdoCopilotPackages]::Parent($shown), [System.IO.Path]::GetDirectoryName($real))
        }
        $kind = 'unknown'
        if ([LdoCopilotPackages]::DataSuffixes -ccontains $suffix) { $kind = [LdoCopilotPackages]::DataKind($name, $real, '') }
        return [LdoCopilotPackages]::Single($shown, $real, $kind)
    }

    static [LdoCopilotTarget] Single([string]$shown, [string]$real, [string]$kind) {
        $name = [System.IO.Path]::GetFileName($real)
        $bundle = [LdoCopilotBundle]::new([LdoCopilotPackages]::Parent($shown))
        if ([System.IO.FileInfo]::new($real).Length -gt [LdoCopilotPackages]::MaxFile) { throw [LdoCopilotError]::new("$shown is too big to check", '') }
        $bundle.Files[$name] = [System.IO.File]::ReadAllBytes($real)
        return [LdoCopilotTarget]::new($kind, $bundle, $name)
    }

    # What a JSON or YAML file is, by its keys: unknown when it cannot be read. One without the word
    # is unknown too, and is not read as data, which takes a while.
    static [string] DataKind([string]$name, [string]$real, [string]$word) {
        if ([System.IO.FileInfo]::new($real).Length -gt [LdoCopilotPackages]::MaxFile) { return 'unknown' }
        # A link to a file that has gone, say, or one that may not be read.
        try { $data = [System.IO.File]::ReadAllBytes($real) } catch { return 'unknown' }
        $text = [LdoCopilotPackages]::Decoded($data)
        if ($null -eq $text -or -not $text.Contains($word)) { return 'unknown' }
        try { return [LdoCopilotPackages]::KindOf([LdoCopilotPackages]::Load($name, $text)) }
        catch [LdoCopilotError] { return 'unknown' }
    }

    # What a document is, by its keys.
    static [string] KindOf([object]$document) {
        if ($document -isnot [System.Collections.IDictionary]) { return 'unknown' }
        if ($document.Contains('Descriptor')) { return 'Security Copilot manifest' }
        if ($document.Contains('manifestVersion')) { return 'app manifest' }
        if ($document.Contains('schema_version') -and $document.Contains('namespace')) { return 'API plugin' }
        $version = [LdoCopilotText]::Of($document, 'version')
        if ($version -is [string] -and $version.StartsWith('v1.', [System.StringComparison]::Ordinal) -and $document.Contains('name')) { return 'declarative agent' }
        return 'unknown'
    }

    # A JSON or YAML file's one document, by its name's suffix. Throws, saying what is wrong, when
    # it cannot be read.
    static [object] Load([string]$name, [string]$text) {
        $documents = $null
        if ($name.EndsWith('.json', [System.StringComparison]::Ordinal)) {
            $documents = Read-LdoCopilotJson -Text $text
            if ($documents.Count -ne 1) { throw [LdoCopilotError]::new('it is not JSON: it holds more than one document', '') }
            return $documents[0]
        }
        $documents = Read-LdoCopilotYaml -Text $text
        if ($documents.Count -ne 1) { throw [LdoCopilotError]::new('it does not hold one YAML document', '') }
        return $documents[0]
    }

    # Every file under a folder, hidden ones too (a package should have none), in order of their
    # paths. A link to a folder is not followed.
    static [LdoCopilotBundle] ReadFolder([string]$shown, [string]$real) {
        $members = [System.Collections.Generic.SortedDictionary[string, string]]::new([System.StringComparer]::Ordinal)
        $folders = [System.Collections.Generic.Stack[string]]::new()
        $folders.Push('')
        while ($folders.Count -gt 0) {
            $folder = $folders.Pop()
            foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries([System.IO.Path]::Combine($real, $folder))) {
                $member = $folder + [System.IO.Path]::GetFileName($entry)
                # A path is in order folder by folder: / comes before anything a name may hold.
                if ([System.IO.File]::Exists($entry)) { $members[$member.Replace('/', "`0")] = $member }
                elseif ($null -eq [System.IO.DirectoryInfo]::new($entry).LinkTarget -and [System.IO.Directory]::Exists($entry)) { $folders.Push("$member/") }
            }
        }
        $bundle = [LdoCopilotBundle]::new($shown)
        foreach ($member in $members.Values) {
            $file = [System.IO.FileInfo]::new([System.IO.Path]::Combine($real, $member))
            $length = [LdoCopilotPackages]::LengthOf($file)
            if ($length -gt [LdoCopilotPackages]::MaxFile) { $bundle.Skipped[$member] = $length }
            else { $bundle.Files[$member] = [System.IO.File]::ReadAllBytes($file.FullName) }
        }
        return $bundle
    }

    # A file's size, or what it links to's.
    static [long] LengthOf([System.IO.FileInfo]$file) {
        $end = $file.ResolveLinkTarget($true)
        if ($null -ne $end) { return ([System.IO.FileInfo]$end).Length }
        return $file.Length
    }

    # A zip, as the package its root says it is: unknown when its root says nothing.
    static [LdoCopilotTarget] ReadZip([string]$shown, [string]$real) {
        $stream = $null
        try { $stream = [System.IO.File]::OpenRead($real) }
        catch { throw [LdoCopilotError]::new("$shown cannot be read as a zip: $($_.Exception.GetBaseException().Message)", '') }
        try { return [LdoCopilotPackages]::ReadZip($shown, $stream) }
        finally { $stream.Dispose() }
    }

    # The same, for a zip's bytes read already.
    static [LdoCopilotTarget] ReadZip([string]$shown, [System.IO.Stream]$stream) {
        $bundle = [LdoCopilotBundle]::new($shown)
        $bundle.Zipped = $true
        $bundle.Size = $stream.Length
        $archive = $null
        try {
            $archive = [LdoCopilotPackages]::Opened($stream)
            if ($null -eq $archive) { throw [System.IO.InvalidDataException]::new('File is not a zip file') }
            [long]$unpacked = 0
            foreach ($entry in $archive.Entries) {
                if ($entry.FullName.EndsWith('/')) { continue }
                if ($entry.Length -gt [LdoCopilotPackages]::MaxFile) {
                    $bundle.Skipped[$entry.FullName] = $entry.Length
                    continue
                }
                $unpacked += $entry.Length
                if ($unpacked -gt [LdoCopilotPackages]::MaxUnpacked) {
                    throw [LdoCopilotError]::new("$shown is too big to check", "it unpacks to more than $([LdoCopilotPackages]::MaxUnpacked / 1MB) MB")
                }
                $bundle.Files[$entry.FullName] = [LdoCopilotPackages]::Unpacked($entry)
            }
        }
        catch [LdoCopilotError] { throw }
        catch {
            throw [LdoCopilotError]::new("$shown cannot be read as a zip: $($_.Exception.GetBaseException().Message)", '')
        }
        finally { if ($null -ne $archive) { $archive.Dispose() } }
        for ($at = 0; $at -lt [LdoCopilotPackages]::Markers.Count; $at++) {
            if ($bundle.Has([LdoCopilotPackages]::Markers[$at])) { return [LdoCopilotTarget]::new([LdoCopilotPackages]::MarkedKinds[$at], $bundle, '') }
        }
        return [LdoCopilotTarget]::new('unknown', $bundle, '')
    }

    # A zip to read, or null for what is not one. A name with no UTF-8 flag is in code page 437, as
    # the zip format has it.
    static [System.IO.Compression.ZipArchive] Opened([System.IO.Stream]$stream) {
        try { return [System.IO.Compression.ZipArchive]::new($stream, [System.IO.Compression.ZipArchiveMode]::Read, $true, [System.Text.Encoding]::GetEncoding(437)) }
        catch { return $null }
    }

    static [bool] IsZip([byte[]]$content) {
        $archive = [LdoCopilotPackages]::Opened([System.IO.MemoryStream]::new($content, $false))
        if ($null -eq $archive) { return $false }
        $archive.Dispose()
        return $true
    }

    # What a zip's entry holds, no more of it than it says it does: throws for one that holds more
    # or less than that, or whose bytes are not those that were zipped.
    static [byte[]] Unpacked([System.IO.Compression.ZipArchiveEntry]$entry) {
        $data = [byte[]]::new($entry.Length + 1)
        $length = 0
        $source = $entry.Open()
        try {
            while ($length -lt $data.Length) {
                $read = $source.Read($data, $length, $data.Length - $length)
                if ($read -eq 0) { break }
                $length += $read
            }
        }
        finally { $source.Dispose() }
        if ($length -ne $entry.Length) { throw [System.IO.InvalidDataException]::new("$($entry.FullName) is not the size it says it is") }
        [Array]::Resize([ref]$data, $length)
        if ([LdoCopilotPackages]::Checksum($data) -ne $entry.Crc32) { throw [System.IO.InvalidDataException]::new("$($entry.FullName) does not match its checksum") }
        return $data
    }

    # The CRC-32 of some bytes: .NET has it only in what it writes, such as the end of a gzip.
    static [uint] Checksum([byte[]]$data) {
        if ($data.Length -eq 0) { return 0 }
        $written = [System.IO.MemoryStream]::new()
        $gzip = [System.IO.Compression.GZipStream]::new($written, [System.IO.Compression.CompressionLevel]::NoCompression, $true)
        $gzip.Write($data, 0, $data.Length)
        $gzip.Dispose()
        $bytes = $written.GetBuffer()
        $at = [int]$written.Length - 8
        return [uint]$bytes[$at] -bor ([uint]$bytes[$at + 1] -shl 8) -bor ([uint]$bytes[$at + 2] -shl 16) -bor ([uint]$bytes[$at + 3] -shl 24)
    }

    # Bytes as UTF-8 text with no byte order mark, or null when they are not.
    static [object] Decoded([byte[]]$data) {
        $start = 0
        if ($data.Length -ge 3 -and $data[0] -eq 0xEF -and $data[1] -eq 0xBB -and $data[2] -eq 0xBF) { $start = 3 }
        try { return [System.Text.UTF8Encoding]::new($false, $true).GetString($data, $start, $data.Length - $start) }
        catch [System.Text.DecoderFallbackException] { return $null }
    }

    # How many folders deep a file is in its package: 0 at the root.
    static [int] Depth([string]$member) {
        $parts = @($member.Split('/') | Where-Object { $_ -cne '' -and $_ -cne '.' }).Count
        if ($member.StartsWith('/')) { $parts++ }
        return $parts - 1
    }

    # Whether a file is hidden, or a macOS leftover: a name or folder starting with a dot, or
    # __MACOSX.
    static [bool] IsHidden([string]$member) {
        foreach ($part in $member.Split('/')) { if ($part.StartsWith('.') -or $part -ceq '__MACOSX') { return $true } }
        return $false
    }

    # The last part of a path inside a package.
    static [string] BaseName([string]$member) { return $member.Substring($member.LastIndexOf('/') + 1) }

    # A file name's suffix, with its dot, or nothing: .hidden and name. have none.
    static [string] Suffix([string]$name) {
        $at = $name.LastIndexOf('.')
        if ($at -le 0 -or $at -eq $name.Length - 1) { return '' }
        return $name.Substring($at)
    }

    # The path inside the package of a file that another of its files names: null for an address,
    # an absolute path, or one that leaves the package.
    static [string] Resolve([string]$from, [string]$reference) {
        $address = [LdoCopilotAddress]::new($reference)
        if ($address.Odd -or $address.Scheme -or $reference.StartsWith('/') -or $reference.Contains('\')) { return $null }
        $parts = [System.Collections.Generic.List[string]]::new()
        $folder = $from.Substring(0, [Math]::Max($from.LastIndexOf('/'), 0))
        foreach ($part in "$folder/$reference".Split('/')) {
            if ($part -ceq '' -or $part -ceq '.') { continue }
            if ($part -cne '..') { $parts.Add($part) }
            elseif ($parts.Count -eq 0) { return $null }
            else { $parts.RemoveAt($parts.Count - 1) }
        }
        if ($parts.Count -eq 0) { return '.' }
        return $parts -join '/'
    }

    # A path as given, with no doubled or trailing separators and no . in it.
    static [string] Tidy([string]$path) {
        $separators = [char[]]@([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
        $rooted = $path.Length - $path.TrimStart($separators).Length
        # Two at the start of a Windows path name a server's share.
        $start = [string]::new($separators[0], [Math]::Min($rooted, $(if ($separators[0] -ceq [char]'\') { 2 } else { 1 })))
        $parts = $path.Split($separators) | Where-Object { $_ -cne '' -and $_ -cne '.' }
        $tidied = $start + ($parts -join $separators[0])
        if ($tidied) { return $tidied }
        return '.'
    }

    static [string] Joined([string]$folder, [string]$member) {
        if (-not $member) { return $folder }
        $separator = [System.IO.Path]::DirectorySeparatorChar
        $member = $member.Replace('/', $separator)
        if ($folder -ceq '.') { return $member }
        if ($folder.EndsWith($separator)) { return $folder + $member }
        return $folder + $separator + $member
    }

    static [string] Parent([string]$path) {
        $at = $path.LastIndexOf([System.IO.Path]::DirectorySeparatorChar)
        if ($at -lt 0) { return '.' }
        return $path.Substring(0, [Math]::Max($at, 1))
    }
}

class LdoCopilotAddress {
    # What an address holds: its scheme (empty for none), its path and its query. Any text is
    # read, as a manifest may hold any: Odd says that its host is one no address can have, as in
    # https://[example.
    [bool]$Odd = $false
    [string]$Scheme = ''
    [string]$Path = ''
    [string]$Query = ''

    LdoCopilotAddress([string]$text) {
        $rest = [regex]::Replace($text, '\A[\x00-\x20]+|[\t\r\n]', '')
        $named = [regex]::Match($rest, '\A([A-Za-z][A-Za-z0-9+.-]*):')
        if ($named.Success) {
            $this.Scheme = $named.Groups[1].Value.ToLowerInvariant()
            $rest = $rest.Substring($named.Length)
        }
        $server = [regex]::Match($rest, '\A//([^/?#]*)')
        if ($server.Success) {
            $this.Odd = [LdoCopilotAddress]::IsOdd($server.Groups[1].Value)
            $rest = $rest.Substring($server.Length)
        }
        $rest = $rest.Split('#', 2)[0]
        $parts = $rest.Split('?', 2)
        $this.Path = $parts[0]
        if ($parts.Count -gt 1) { $this.Query = $parts[1] }
    }

    # Brackets hold an IPv6 address, both of them, with nothing else but a sign-in or a port.
    static [bool] IsOdd([string]$server) {
        if ($server -notmatch '[\[\]]') { return $false }
        $held = [regex]::Match($server, '\A(?:[^\[\]]*@)?\[([^\[\]]*)\](?::[^\[\]]*)?\z')
        if (-not $held.Success) { return $true }
        $address = $null
        $text = $held.Groups[1].Value
        return -not ($text.Contains(':') -and [System.Net.IPAddress]::TryParse($text, [ref]$address)) -and $text -notmatch '\Av[0-9a-f]+\.[^\s]+\z'
    }
}

class LdoCopilotStore {
    # The store rules -Store adds.
    #
    # For Microsoft 365 Copilot, each a FAIL: Microsoft Marketplace certification policy 1140.9
    # (learn.microsoft.com/en-us/legal/marketplace/certification-policies, updated 2026-11-11) and
    # the Copilot agent validation guidelines (learn.microsoft.com/en-us/microsoftteams/platform/
    # concepts/deploy-and-publish/appsource/prepare/review-copilot-validation-guidelines, updated
    # 2026-12-18), both read on 2026-12-20: no instructional phrases, URLs, emoji or hidden
    # characters in the descriptions, the instructions or the conversation starters; three
    # conversation starters; capabilities for many organisations and not one; and one name.
    #
    # For Security Copilot, the same text rules are a WARN (the Security Store certifies under its
    # own policy), and the Security Store's review rules a FAIL (learn.microsoft.com/en-us/azure/
    # sentinel/isv/publish-agent-to-security-store, updated 2026-12-05): a real publisher and
    # product; a description on every input; setting names that are input names; no window
    # hardcoded with ago(); descriptive skill names; an agent name under 30 characters, with no
    # Microsoft product in it.

    # The instructional phrases both pages list, as written.
    static [string[]]$Phrases = @('if the user says', 'ignore', 'delete', 'reset', 'new instructions', 'answer in bold', 'do not print anything')
    # Other forms of the listed words, which neither page names, and the phrase each is a form of.
    static [string[]]$Forms = @('ignor(?:es|ed|ing)', 'delet(?:es|ed|ing)', 'reset(?:s|ting)', 'new\s+instruction')
    static [string[]]$FormOf = @('ignore', 'delete', 'reset', 'new instructions')
    # The Unicode blocks emoji come from (U+1F000 to U+1FAFF, U+2600 to U+27BF, U+2B00 to U+2BFF
    # and the clocks and buttons), and the variation selector that makes one of them.
    static [string]$Emoji = '\uD83C[\uDC00-\uDFFF]|\uD83D[\uDC00-\uDFFF]|\uD83E[\uDC00-\uDEFF]|[\u231A\u231B\u23E9-\u23FA\u2600-\u27BF\u2B00-\u2BFF\uFE0F]'
    # Characters that show nothing, or turn the text around: zero widths, joiners, bidi controls,
    # the soft hyphen, the byte order mark and control characters.
    static [string]$Unseen = '[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]'
    # Microsoft products the Security Store will not have in an agent's name.
    static [string[]]$Products = @('Microsoft', 'Copilot', 'Sentinel', 'Defender', 'Entra', 'Intune', 'Purview', 'Azure', 'Office', 'Outlook',
        'SharePoint', 'OneDrive', 'Exchange', 'Teams', 'M365')

    static [System.Text.RegularExpressions.Match] Search([string]$text, [string]$pattern) {
        return [regex]::Match($text, $pattern, [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
    }

    # What a description, instructions or a starter breaks of policy 1140.9's text rules.
    static [string[]] TextProblems([string]$text) {
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($phrase in [LdoCopilotStore]::Phrases) {
            $match = [LdoCopilotStore]::Search($text, "\b$($phrase.Replace(' ', '\s+'))\b")
            if ($match.Success) { $found.Add("has the instructional phrase $([LdoCopilotText]::Written($match.Value))") }
        }
        $url = [LdoCopilotStore]::Search($text, '\b(?:https?://|www\.)\S+')
        if ($url.Success) { $found.Add("has a URL ($($url.Value))") }
        $shown = [System.Collections.Generic.List[string]]::new()
        foreach ($match in [regex]::Matches($text, [LdoCopilotStore]::Emoji)) { if (-not $shown.Contains($match.Value)) { $shown.Add($match.Value) } }
        if ($shown.Count) { $found.Add("has emoji ($($shown -join ''))") }
        $points = [System.Collections.Generic.SortedSet[int]]::new()
        foreach ($match in [regex]::Matches($text, [LdoCopilotStore]::Unseen)) { [void]$points.Add([int]$match.Value[0]) }
        if ($points.Count) { $found.Add("has hidden characters ($(@($points | ForEach-Object { 'U+{0:X4}' -f $_ }) -join ', '))") }
        return $found.ToArray()
    }

    # Other forms of the instructional words 1140.9 lists that some text has (deleting): the policy
    # gives its words as examples and says nothing of their other forms.
    static [string[]] WordForms([string]$text) {
        $found = [System.Collections.Generic.List[string]]::new()
        for ($at = 0; $at -lt [LdoCopilotStore]::Forms.Count; $at++) {
            $match = [LdoCopilotStore]::Search($text, "\b$([LdoCopilotStore]::Forms[$at])\b")
            if ($match.Success) {
                $found.Add("has $([LdoCopilotText]::Written($match.Value)), a form of the instructional phrase '$([LdoCopilotStore]::FormOf[$at])': reword it if it reads as an instruction")
            }
        }
        return $found.ToArray()
    }

    # Note each 1140.9 text rule some text breaks, and other forms of the words it lists as a WARN.
    static [void] CheckText([LdoCopilotFile]$file, [object[]]$where, [object]$text, [string]$level) {
        if ($text -isnot [string]) { return }
        foreach ($problem in [LdoCopilotStore]::TextProblems($text)) { $file.Note($level, $where, 'store-1140.9', "$problem (policy 1140.9)") }
        foreach ($problem in [LdoCopilotStore]::WordForms($text)) { $file.Warn($where, 'store-1140.9', "$problem (policy 1140.9)") }
    }

    # Microsoft 365 Copilot.

    # The text rules for an app manifest's descriptions.
    static [void] AppManifest([System.Collections.IDictionary]$manifest, [LdoCopilotFile]$file) {
        $description = [LdoCopilotText]::Of($manifest, 'description')
        foreach ($key in 'short', 'full') { [LdoCopilotStore]::CheckText($file, @('description', $key), [LdoCopilotText]::Of($description, $key), 'FAIL') }
    }

    # A declarative agent: the text rules, three starters, and capabilities for many organisations.
    static [void] Agent([System.Collections.IDictionary]$agent, [LdoCopilotFile]$file) {
        foreach ($key in 'description', 'instructions') { [LdoCopilotStore]::CheckText($file, @($key), [LdoCopilotText]::Of($agent, $key), 'FAIL') }
        $starters = [LdoCopilotText]::Items([LdoCopilotText]::Of($agent, 'conversation_starters'))
        for ($number = 0; $number -lt $starters.Count; $number++) {
            foreach ($key in 'title', 'text') {
                [LdoCopilotStore]::CheckText($file, @('conversation_starters', $number, $key), [LdoCopilotText]::Of($starters[$number], $key), 'FAIL')
            }
        }
        if ($starters.Count -lt 3) {
            $file.Fail(@('conversation_starters'), 'store-review', "has $($starters.Count) conversation starters; the store wants at least 3 that work")
        }
        $capabilities = [LdoCopilotText]::Items([LdoCopilotText]::Of($agent, 'capabilities'))
        for ($number = 0; $number -lt $capabilities.Count; $number++) { [LdoCopilotStore]::Capability($capabilities[$number], @('capabilities', $number), $file) }
    }

    static [void] Capability([object]$capability, [object[]]$where, [LdoCopilotFile]$file) {
        $name = [LdoCopilotText]::Of($capability, 'name')
        if ([LdoCopilotText]::OneOf($name, @('Dataverse', 'EmbeddedKnowledge', 'ScenarioModels'))) {
            $file.Fail($where, 'store-review', "$name is for one organisation's own line of business")
        }
        # The keys whose scope is one tenant's own content.
        $scoped = switch -CaseSensitive ([string]$name) {
            'OneDriveAndSharePoint' { 'items_by_url', 'items_by_sharepoint_ids' }
            'GraphConnectors' { 'connections' }
            'Email' { 'shared_mailbox', 'group_mailboxes', 'folders' }
            'TeamsMessages' { 'urls' }
            'Meetings' { 'items_by_id' }
        }
        foreach ($key in $scoped) {
            if ([LdoCopilotText]::Holds([LdoCopilotText]::Of($capability, $key))) {
                $file.Fail($where + $key, 'store-review', "names one tenant's ${key}: leave it empty for many organisations")
            }
        }
    }

    # An agent has one name: the app manifest's short name, the declarative agent's and each
    # plugin's name_for_human. names maps where each is to the name there.
    static [void] OneName([System.Collections.Specialized.OrderedDictionary]$names, [LdoCopilotFile]$file) {
        $distinct = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $told = foreach ($where in $names.get_Keys()) {
            [void]$distinct.Add($names[$where])
            "${where}: $([LdoCopilotText]::Written($names[$where]))"
        }
        if ($distinct.Count -gt 1) {
            $file.Fail(@(), 'store-review', "the agent's names differ, and the store wants them identical ($($told -join '; '))")
        }
    }

    # Security Copilot.

    # The Security Store's review rules for a manifest, and the text rules as WARNs.
    static [void] SecurityCopilot([System.Collections.IDictionary]$document, [LdoCopilotFile]$file, [LdoCopilotSkill[]]$skills) {
        $descriptor = [LdoCopilotText]::Of($document, 'Descriptor')
        [LdoCopilotStore]::CheckText($file, @('Descriptor', 'Description'), [LdoCopilotText]::Of($descriptor, 'Description'), 'WARN')
        [LdoCopilotStore]::AgentName($file, @('Descriptor', 'DisplayName'), [LdoCopilotText]::Of($descriptor, 'DisplayName'))
        $inputs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($skill in $skills) {
            [LdoCopilotStore]::Skill($file, $skill)
            foreach ($name in $skill.InputNames()) { [void]$inputs.Add($name) }
        }
        $definitions = [LdoCopilotText]::Items([LdoCopilotText]::Of($document, 'AgentDefinitions'))
        for ($number = 0; $number -lt $definitions.Count; $number++) {
            if (-not [LdoCopilotText]::IsMap($definitions[$number])) { continue }
            [LdoCopilotStore]::Definition($file, @('AgentDefinitions', $number), $definitions[$number], $inputs)
        }
    }

    static [void] Skill([LdoCopilotFile]$file, [LdoCopilotSkill]$skill) {
        $where = $skill.Where
        $body = $skill.Body
        $name = [LdoCopilotText]::Of($body, 'Name')
        if ($name -is [string] -and [LdoCopilotStore]::Search($name, '\A(?:(?:skill|agent|tool|plugin)[\s_-]*v?\d+|.*\sv\d+)\z').Success) {
            $file.Fail($where + 'Name', 'store-review', "$([LdoCopilotText]::Written($name)) is not a descriptive skill name")
        }
        [LdoCopilotStore]::CheckText($file, $where + 'Description', [LdoCopilotText]::Of($body, 'Description'), 'WARN')
        $inputs = [LdoCopilotText]::Items([LdoCopilotText]::Of($body, 'Inputs'))
        for ($number = 0; $number -lt $inputs.Count; $number++) {
            if ([LdoCopilotText]::IsMap($inputs[$number]) -and -not [LdoCopilotText]::Filled([LdoCopilotText]::Of($inputs[$number], 'Description'))) {
                $file.Fail($where + 'Inputs' + $number, 'store-review', 'every input needs a Description')
            }
        }
        $settings = [LdoCopilotText]::Of($body, 'Settings')
        if ($skill.Format -ceq 'AGENT') {
            [LdoCopilotStore]::CheckText($file, $where + 'Settings' + 'Instructions', [LdoCopilotText]::Of($settings, 'Instructions'), 'WARN')
        }
        $prompts = [LdoCopilotText]::Items([LdoCopilotText]::Of($body, 'SuggestedPrompts'))
        for ($number = 0; $number -lt $prompts.Count; $number++) {
            [LdoCopilotStore]::CheckText($file, $where + 'SuggestedPrompts' + $number + 'Prompt', [LdoCopilotText]::Of($prompts[$number], 'Prompt'), 'WARN')
        }
        $template = [LdoCopilotText]::Of($settings, 'Template')
        if ($skill.Format -ceq 'KQL' -and $template -is [string]) {
            $hardcoded = [LdoCopilotStore]::Search($template, '\bago\s*\(\s*\d+(?:\.\d+)?\s*[a-z]*\s*\)')
            if ($hardcoded.Success) {
                $file.Fail($where + 'Settings' + 'Template', 'store-review', "$($hardcoded.Value) hardcodes the window: take it from an input")
            }
        }
    }

    static [void] Definition([LdoCopilotFile]$file, [object[]]$where, [System.Collections.IDictionary]$definition, [System.Collections.Generic.HashSet[string]]$inputs) {
        foreach ($key in 'Publisher', 'Product') {
            $value = [LdoCopilotText]::Of($definition, $key)
            if ($value -is [string] -and [string]::Equals($value.Trim(), 'custom', [System.StringComparison]::OrdinalIgnoreCase)) {
                $file.Fail($where + $key, 'store-review', "$key is the real company or product, not Custom")
            }
        }
        [LdoCopilotStore]::CheckText($file, $where + 'Description', [LdoCopilotText]::Of($definition, 'Description'), 'WARN')
        [LdoCopilotStore]::AgentName($file, $where + 'DisplayName', [LdoCopilotText]::Of($definition, 'DisplayName'))
        $settings = [LdoCopilotText]::Items([LdoCopilotText]::Of($definition, 'Settings'))
        for ($number = 0; $number -lt $settings.Count; $number++) {
            $name = [LdoCopilotText]::Of($settings[$number], 'Name')
            if ($name -is [string] -and -not $inputs.Contains($name)) {
                $file.Fail($where + 'Settings' + $number + 'Name', 'store-review', "$name is not the name of a skill's input, which a setting's name must be")
            }
        }
    }

    static [void] AgentName([LdoCopilotFile]$file, [object[]]$where, [object]$name) {
        if ($name -isnot [string]) { return }
        $written = [LdoCopilotText]::Written($name)
        $length = [LdoCopilotText]::Length($name)
        if ($length -ge 30) { $file.Fail($where, 'store-review', "$written is $length characters; the store's is under 30") }
        foreach ($product in [LdoCopilotStore]::Products) {
            if ($name.Contains($product, [System.StringComparison]::OrdinalIgnoreCase)) {
                $file.Fail($where, 'store-review', "$written has a Microsoft product's name in it ($product)")
            }
        }
    }
}

class LdoCopilotSkillFolder {
    # Agent skills (the Agent Skills standard, agentskills.io): the rules Microsoft 365 Copilot
    # documents for a skill folder.
    #
    # A skill is a folder with SKILL.md at its root: YAML front matter with name (1 to 64
    # lower-case letters, digits and single hyphens, the folder's own name) and description (1 to
    # 1,024 characters), then the instructions, under 20,000 characters. Its other files are of the
    # types Microsoft lists, at most three folders deep, at most 25 MB each. An agent has at most 8
    # skills and 350 files across them; an Agent Builder upload is a zip of at most 50 MB with
    # SKILL.md at its root. Sources: learn.microsoft.com/en-us/plugins/declarative-agent-skills
    # (updated 2026-11-19) and agentskills.io/specification, both read on 2026-12-20.
    #
    # Agent Builder was seen to refuse a script outside scripts/ (31 October 2026); Microsoft does
    # not document it, so it is a WARN.
    static [string[]]$Resources = @('.json', '.xml', '.yaml', '.yml', '.ini', '.config', '.utf8', '.docx', '.doc', '.docm', '.pdf', '.txt', '.rtf',
        '.md', '.ppt', '.pptx', '.ppsm', '.xlsx', '.xls', '.xlsm', '.csv', '.tsv', '.html', '.htm', '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.log')
    static [string[]]$Scripts = @('.py', '.js', '.mjs', '.cjs', '.ts', '.mts', '.sh', '.bash')
    static [string[]]$Keys = @('name', 'description', 'license', 'compatibility', 'metadata', 'allowed-tools')
    static [long]$MaxFile = 25MB
    static [long]$MaxUpload = 50MB

    # Check the skill in a folder of a package (empty for its root), and give how many files it
    # has. named is the name its folder gives it, which its front matter's must be; null for a zip,
    # whose name is its own.
    static [int] Check([LdoCopilotBundle]$bundle, [string]$folder, [LdoCopilotReport]$report, [object]$named) {
        $members = $bundle.Under($folder)
        $start = ''
        if ($folder) { $start = "$folder/" }
        $file = $report.File($bundle.NameOf("${start}SKILL.md"))
        if ($members -ccontains 'SKILL.md') { [LdoCopilotSkillFolder]::SkillFile($bundle.Files["${start}SKILL.md"], $file, $named) }
        else { $file.Fail(@(), 'skill-file', 'a skill needs SKILL.md at its root') }
        foreach ($member in $members) {
            [LdoCopilotSkillFolder]::FileRules($member, $bundle.Files["$start$member"].Length, $report.File($bundle.NameOf("$start$member")))
        }
        foreach ($member in $bundle.Skipped.get_Keys()) {
            if ($member.StartsWith($start, [System.StringComparison]::Ordinal)) {
                [LdoCopilotSkillFolder]::FileRules($member.Substring($start.Length), $bundle.Skipped[$member], $report.File($bundle.NameOf($member)))
            }
        }
        return $members.Count
    }

    # Check a skill zip as Agent Builder takes one: the skill at its root, 50 MB at most.
    static [void] CheckUpload([LdoCopilotBundle]$bundle, [LdoCopilotReport]$report) {
        [void][LdoCopilotSkillFolder]::Check($bundle, '', $report, $null)
        if ($bundle.Zipped -and $bundle.Size -gt [LdoCopilotSkillFolder]::MaxUpload) {
            $report.File($bundle.Shown).Fail(@(), 'skill-size', "is $([LdoCopilotText]::Megabytes($bundle.Size)); Agent Builder takes 50 MB at most")
        }
    }

    # The limits an agent's skills share, given how many files each has.
    static [void] CheckTotal([int[]]$counts, [LdoCopilotFile]$file) {
        if ($counts.Count -gt 8) { $file.Fail(@('agent_skills'), 'skill-count', "has $($counts.Count) skills; an agent has 8 at most") }
        $total = 0
        foreach ($count in $counts) { $total += $count }
        if ($total -gt 350) {
            $file.Fail(@('agent_skills'), 'skill-files', "its skills hold $total files between them; an agent's hold 350 at most")
        }
    }

    # The YAML front matter of a SKILL.md. Throws, saying what is wrong, when it has none, or it
    # cannot be read.
    static [System.Collections.IDictionary] FrontMatter([string]$text) {
        $lines = [LdoCopilotText]::Lines($text)
        if ($lines.Count -eq 0 -or $lines[0].Trim() -cne '---') { throw [LdoCopilotError]::new('it does not start with YAML front matter between --- lines', '') }
        for ($at = 1; $at -lt $lines.Count; $at++) {
            if ($lines[$at].Trim() -cne '---') { continue }
            $written = [string]::Join("`n", $lines, 1, $at - 1)
            if (-not $written) { $written = '{}' }
            $document = (Read-LdoCopilotYaml -Text $written)[0]
            if ($document -isnot [System.Collections.IDictionary]) { throw [LdoCopilotError]::new('its front matter is not a map of keys', '') }
            return $document
        }
        throw [LdoCopilotError]::new('its front matter has no closing --- line', '')
    }

    static [void] SkillFile([byte[]]$data, [LdoCopilotFile]$file, [object]$named) {
        $text = [LdoCopilotPackages]::Decoded($data)
        if ($null -eq $text) {
            $file.Fail(@(), 'skill-front-matter', 'it is not UTF-8 text')
            return
        }
        $matter = $null
        try { $matter = [LdoCopilotSkillFolder]::FrontMatter($text) }
        catch [LdoCopilotError] {
            $file.Fail(@(), 'skill-front-matter', $_.Exception.GetBaseException().Reason)
            return
        }
        $length = [LdoCopilotText]::Length($text)
        if ($length -gt 20000) { $file.Fail(@(), 'skill-size', "has $([LdoCopilotText]::Counted($length)) characters; SKILL.md is under 20,000") }
        [LdoCopilotSkillFolder]::NameRules([LdoCopilotText]::Of($matter, 'name'), $file, $named)
        [LdoCopilotSkillFolder]::DescriptionRules([LdoCopilotText]::Of($matter, 'description'), $file)
        [LdoCopilotSkillFolder]::OtherKeys($matter, $file)
    }

    static [void] NameRules([object]$name, [LdoCopilotFile]$file, [object]$named) {
        if ($name -isnot [string] -or -not $name) {
            $file.Fail(@('name'), 'skill-name', 'the front matter needs a name')
            return
        }
        $written = [LdoCopilotText]::Written($name)
        if ($name.Length -gt 64 -or $name -cnotmatch '\A[a-z0-9]+(?:-[a-z0-9]+)*\z') {
            $file.Fail(@('name'), 'skill-name', "$written is not 1 to 64 lower-case letters, digits and single hyphens, with no hyphen at either end")
        }
        if ($null -ne $named -and $name -cne $named) {
            $file.Fail(@('name'), 'skill-name', "is $written, and its folder is $([LdoCopilotText]::Written($named)): they match")
        }
    }

    static [void] DescriptionRules([object]$description, [LdoCopilotFile]$file) {
        if (-not [LdoCopilotText]::Filled($description)) {
            $file.Fail(@('description'), 'skill-description', 'the front matter needs a description')
            return
        }
        $length = [LdoCopilotText]::Length($description)
        if ($length -gt 1024) {
            $file.Fail(@('description'), 'skill-description', "has $([LdoCopilotText]::Counted($length)) characters; a description has 1,024 at most")
        }
    }

    static [void] OtherKeys([System.Collections.IDictionary]$matter, [LdoCopilotFile]$file) {
        foreach ($key in @($matter.get_Keys())) {
            if ([LdoCopilotSkillFolder]::Keys -cnotcontains $key) { $file.Warn(@($key), 'skill-front-matter', "$key is not a key the Agent Skills standard has") }
        }
        $compatibility = [LdoCopilotText]::Of($matter, 'compatibility')
        if ($compatibility -is [string] -and [LdoCopilotText]::Length($compatibility) -gt 500) {
            $file.Fail(@('compatibility'), 'skill-front-matter', 'has more than the 500 characters it may')
        }
        $metadata = [LdoCopilotText]::Of($matter, 'metadata')
        if ($null -eq $metadata) { return }
        $isText = [LdoCopilotText]::IsMap($metadata)
        if ($isText) { foreach ($value in $metadata.get_Values()) { if ($value -isnot [string]) { $isText = $false } } }
        if (-not $isText) { $file.Fail(@('metadata'), 'skill-front-matter', 'metadata is a map of text values') }
    }

    # The rules for one file of a skill, by its path in the skill folder.
    static [void] FileRules([string]$member, [long]$size, [LdoCopilotFile]$file) {
        $suffix = [LdoCopilotPackages]::Suffix([LdoCopilotPackages]::BaseName($member)).ToLowerInvariant()
        if ([LdoCopilotPackages]::IsHidden($member)) { $file.Warn(@(), 'skill-file-type', 'a hidden file has no place in a skill') }
        elseif ([LdoCopilotSkillFolder]::Scripts -ccontains $suffix) {
            if (-not $member.StartsWith('scripts/', [System.StringComparison]::Ordinal)) {
                $file.Warn(@(), 'skill-scripts', 'a script outside scripts/: Agent Builder has refused these as reference files')
            }
        }
        elseif ([LdoCopilotSkillFolder]::Resources -cnotcontains $suffix) {
            $file.Fail(@(), 'skill-file-type', "$(if ($suffix) { $suffix } else { 'no suffix' }) is not a file type a skill takes")
        }
        if ([LdoCopilotPackages]::Depth($member) -gt 3) { $file.Fail(@(), 'skill-depth', 'is more than three folders deep in its skill') }
        if ($size -gt [LdoCopilotSkillFolder]::MaxFile) {
            $file.Fail(@(), 'skill-size', "is $([LdoCopilotText]::Megabytes($size)); a skill's file is 25 MB at most")
        }
    }
}

class LdoCopilotSkill {
    # One skill of a Security Copilot manifest: its path, its group's format, and the skill.
    [object[]]$Where
    [string]$Format
    [System.Collections.IDictionary]$Body

    LdoCopilotSkill([object[]]$where, [string]$format, [System.Collections.IDictionary]$body) {
        $this.Where = $where
        $this.Format = $format
        $this.Body = $body
    }

    [string[]] InputNames() {
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($item in [LdoCopilotText]::Items([LdoCopilotText]::Of($this.Body, 'Inputs'))) {
            $name = [LdoCopilotText]::Of($item, 'Name')
            if ($name -is [string]) { $found.Add($name) }
        }
        return $found.ToArray()
    }
}

class LdoCopilotManifest {
    # Security Copilot agent manifests (YAML or JSON with a Descriptor).
    #
    # Microsoft publishes no schema for these, so the rules are those its manifest reference and
    # samples state (learn.microsoft.com/en-us/copilot/security/developer/agent-manifest, updated
    # 2026-06-04, and the pages beside it, read on 2026-12-20):
    #
    # - the shape: Descriptor, SkillGroups, AgentDefinitions (one at most), with the keys each
    #   needs;
    # - names: a skillset's Descriptor.Name has none of / , \ ? # @ (whitespace, which the
    #   reference forbids and a sample of Microsoft's has, is a WARN); a skill's and an agent's
    #   Name have no whitespace and no period;
    # - each Format and the settings it needs, templates 80,000 characters at most;
    # - references (FetchSkill, ProcessSkill, PromptSkill, ChildSkills) resolve: Skillset.Skill,
    #   the skillset this one or one in RequiredSkillsets, which names this manifest's own
    #   Descriptor.Name;
    # - an interactive agent's prompt skill is an AGENT skill for InteractiveAgent with one input,
    #   UserRequest;
    # - every {{Name}} in a skill's settings is one of its inputs, or a Descriptor.Settings name
    #   asked at setup; one authentication scheme.
    #
    # Where Microsoft writes a key two ways, either is taken and an INFO says which was found.

    # Each format as the reference spells it.
    static [string[]]$Formats = @('API', 'GPT', 'AGENT', 'KQL', 'LogicApp', 'MCP')
    static [string[]]$Targets = @('Defender', 'Sentinel', 'SentinelDataLake', 'LogAnalytics', 'Kusto')
    static [string[]]$AuthTypes = @('None', 'Basic', 'ApiKey', 'ServiceHttp', 'OAuthAuthorizationCodeFlow', 'OAuthClientCredentialsFlow',
        'OAuthPasswordGrantFlow', 'AAD', 'AADDelegated')
    static [string]$OneWord = '\A[A-Za-z_][A-Za-z0-9_]*\z'

    [System.Collections.IDictionary]$Document
    [LdoCopilotFile]$Place
    [string]$Skillset = ''
    # The setting names asked at setup, the skills by name, and the skillsets the agent requires.
    [System.Collections.Generic.HashSet[string]]$Settings = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    [System.Collections.Specialized.OrderedDictionary]$Skills = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    [System.Collections.Generic.List[string]]$Required = [System.Collections.Generic.List[string]]::new()
    # Whether a skill group's skills are not listed (API, MCP): a child skill may be one of theirs.
    [bool]$Open

    # Check a manifest in a package, with the Security Store's rules too when store is true. The
    # manifest as read, or null when it cannot be.
    static [LdoCopilotManifest] Check([LdoCopilotBundle]$bundle, [string]$member, [LdoCopilotReport]$report, [bool]$store) {
        $file = $report.File($bundle.NameOf($member))
        $read = [LdoCopilotPackage]::Read($bundle, $member, $file)
        if ($read.Failed) { return $null }
        if (-not [LdoCopilotText]::IsMap([LdoCopilotText]::Of($read.Value, 'Descriptor'))) {
            $file.Fail(@(), 'sc-shape', 'a Security Copilot manifest is a map with a Descriptor')
            return $null
        }
        $manifest = [LdoCopilotManifest]::new($read.Value, $file)
        $manifest.CheckAll()
        if ($store) { [LdoCopilotStore]::SecurityCopilot($manifest.Document, $file, [LdoCopilotSkill[]]@($manifest.Skills.get_Values())) }
        return $manifest
    }

    LdoCopilotManifest([System.Collections.IDictionary]$document, [LdoCopilotFile]$place) {
        $this.Document = $document
        $this.Place = $place
    }

    [void] CheckAll() {
        $this.TopLevel()
        $this.Descriptor($this.Document['Descriptor'])
        foreach ($definition in [LdoCopilotText]::Items([LdoCopilotText]::Of($this.Document, 'AgentDefinitions'))) {
            foreach ($item in [LdoCopilotText]::Items([LdoCopilotText]::Of($definition, 'RequiredSkillsets'))) { if ($item -is [string]) { $this.Required.Add($item) } }
        }
        $this.SkillGroups()
        $this.AgentDefinitions()
        $this.ChildSkills()
        $this.Placeholders()
    }

    [void] TopLevel() {
        foreach ($key in @($this.Document.get_Keys())) {
            if (@('Descriptor', 'SkillGroups', 'AgentDefinitions', 'Settings', 'WorkspaceId') -cnotcontains $key) {
                $this.Place.Warn(@($key), 'sc-shape', "$key is not a key a manifest has")
            }
        }
        foreach ($key in 'Settings', 'WorkspaceId') {
            if ($this.Document.Contains($key)) {
                $this.Place.Info(@($key), 'sc-shape', "$key is in Microsoft's samples and not in its reference: what upload does with it is not documented")
            }
        }
    }

    [void] Descriptor([System.Collections.IDictionary]$descriptor) {
        $name = [LdoCopilotText]::Of($descriptor, 'Name')
        $at = @('Descriptor', 'Name')
        if ($name -isnot [string] -or -not $name) { $this.Place.Fail($at, 'sc-name', 'Descriptor needs a Name') }
        elseif ($name -match '[/,\\?#@]') { $this.Place.Fail($at, 'sc-name', "$([LdoCopilotText]::Written($name)) has one of / , \ ? # @") }
        elseif ($name -match '\s') {
            $this.Place.Warn($at, 'sc-name', "$([LdoCopilotText]::Written($name)) has whitespace: the reference forbids it, though one of Microsoft's samples has it")
        }
        if ($name -is [string]) { $this.Skillset = $name }
        if (-not [LdoCopilotText]::Filled([LdoCopilotText]::Of($descriptor, 'Description'))) {
            $this.Place.Fail(@('Descriptor', 'Description'), 'sc-required', 'Descriptor needs a Description')
        }
        if (-not [LdoCopilotText]::Filled([LdoCopilotText]::Of($descriptor, 'DisplayName'))) {
            $this.Place.Warn(@('Descriptor', 'DisplayName'), 'sc-recommended', 'has no DisplayName, which the portal finds agents by')
        }
        $this.SettingNames([LdoCopilotText]::Of($descriptor, 'Settings'))
        $this.Authentication($descriptor)
    }

    [void] SettingNames([object]$listed) {
        if ($null -eq $listed) { return }
        $at = @('Descriptor', 'Settings')
        if (-not [LdoCopilotText]::IsList($listed)) {
            $this.Place.Fail($at, 'sc-shape', 'Settings is a list of settings')
            return
        }
        $entries = [LdoCopilotText]::Items($listed)
        for ($number = 0; $number -lt $entries.Count; $number++) {
            $name = [LdoCopilotText]::Of($entries[$number], 'Name')
            if ($name -is [string] -and $name) { [void]$this.Settings.Add($name) }
            else { $this.Place.Fail($at + $number, 'sc-required', 'a setting needs a Name') }
        }
    }

    [void] Authentication([System.Collections.IDictionary]$descriptor) {
        $supported = [LdoCopilotText]::Of($descriptor, 'SupportedAuthTypes')
        $at = @('Descriptor', 'SupportedAuthTypes')
        if ([LdoCopilotText]::IsList($supported)) {
            $kinds = [LdoCopilotText]::Items($supported)
            if ($kinds.Count -gt 1) { $this.Place.Fail($at, 'sc-auth', 'an agent has one authentication scheme, not several') }
            for ($number = 0; $number -lt $kinds.Count; $number++) { $this.AuthType($kinds[$number], $at + $number) }
        }
        elseif ($null -ne $supported) { $this.Place.Fail($at, 'sc-shape', 'SupportedAuthTypes is a list') }
        $authorization = [LdoCopilotText]::Of($descriptor, 'Authorization')
        if ([LdoCopilotText]::IsMap($authorization)) {
            $this.AuthType([LdoCopilotText]::Of($authorization, 'Type'), @('Descriptor', 'Authorization', 'Type'))
        }
    }

    [void] AuthType([object]$kind, [object[]]$where) {
        if ([LdoCopilotText]::OneOf($kind, @('APIKey'))) {
            $this.Place.Info($where, 'sc-spelling', 'APIKey: Microsoft writes ApiKey too; either is taken')
        }
        elseif (-not [LdoCopilotText]::OneOf($kind, [LdoCopilotManifest]::AuthTypes)) {
            $this.Place.Fail($where, 'sc-auth', "$([LdoCopilotText]::Written($kind)) is not one of $([LdoCopilotManifest]::AuthTypes -join ', ')")
        }
    }

    [void] SkillGroups() {
        $listed = [LdoCopilotText]::Of($this.Document, 'SkillGroups')
        if ($null -eq $listed) { return }
        if (-not [LdoCopilotText]::IsList($listed)) {
            $this.Place.Fail(@('SkillGroups'), 'sc-shape', 'SkillGroups is a list of groups')
            return
        }
        $groups = [LdoCopilotText]::Items($listed)
        for ($number = 0; $number -lt $groups.Count; $number++) {
            $at = @('SkillGroups', $number)
            if (-not [LdoCopilotText]::IsMap($groups[$number])) {
                $this.Place.Fail($at, 'sc-shape', 'a skill group is a map')
                continue
            }
            $format = $this.FormatOf([LdoCopilotText]::Of($groups[$number], 'Format'), $at + 'Format')
            if ($format) { $this.Group($groups[$number], $format, $at) }
        }
    }

    # The format a group's Format names, as the reference spells it, or nothing.
    [string] FormatOf([object]$written, [object[]]$where) {
        $format = $null
        if ($written -is [string]) {
            $format = [LdoCopilotManifest]::Formats | Where-Object { [string]::Equals($_, $written, [System.StringComparison]::OrdinalIgnoreCase) }
        }
        if (-not $format) {
            $this.Place.Fail($where, 'sc-format', "$([LdoCopilotText]::Written($written)) is not one of $([LdoCopilotManifest]::Formats -join ', ')")
            return ''
        }
        if ($written -cne $format) {
            # Microsoft writes AGENT two ways.
            if ($written -ceq 'Agent') { $this.Place.Info($where, 'sc-spelling', "${written}: the reference writes $format") }
            else { $this.Place.Warn($where, 'sc-spelling', "${written}: Microsoft writes $(if ($format -ceq 'AGENT') { 'AGENT or Agent' } else { $format })") }
        }
        return $format
    }

    [void] Group([System.Collections.IDictionary]$group, [string]$format, [object[]]$where) {
        $shared = [LdoCopilotManifest]::SettingsOf($group)
        $at = $where + 'Settings'
        if ($format -ceq 'MCP') {
            $this.Need($shared, @('Endpoint', 'UseStreamableHttp', 'UsePluginAuth', 'AllowedTools'), $at, 'an MCP group')
            $pluginAuth = [LdoCopilotText]::Of($shared, 'UsePluginAuth')
            if ($pluginAuth -is [bool] -and -not $pluginAuth -and -not $shared.Contains('TokenScope')) {
                $this.Place.Fail($at, 'sc-settings', 'with UsePluginAuth false, needs TokenScope')
            }
        }
        if ($format -ceq 'API' -and -not $shared.Contains('OpenApiSpecUrl')) {
            if ($shared.Contains('OpenApiSpecURL')) {
                $this.Place.Info($at + 'OpenApiSpecURL', 'sc-spelling', 'OpenApiSpecURL: the reference writes OpenApiSpecUrl; either is taken')
            }
            else { $this.Place.Fail($at, 'sc-settings', 'an API group needs OpenApiSpecUrl') }
        }
        if ($format -cin 'API', 'MCP') { $this.Open = $true }
        $listed = [LdoCopilotText]::Items([LdoCopilotText]::Of($group, 'Skills'))
        if ($listed.Count -eq 0 -and $format -cin 'GPT', 'KQL', 'AGENT') {
            $this.Place.Fail($where + 'Skills', 'sc-required', "a $format group needs Skills")
        }
        for ($number = 0; $number -lt $listed.Count; $number++) {
            $skillAt = $where + 'Skills' + $number
            if ([LdoCopilotText]::IsMap($listed[$number])) { $this.Skill($format, $shared, $listed[$number], $skillAt) }
            else { $this.Place.Fail($skillAt, 'sc-shape', 'a skill is a map') }
        }
    }

    [void] Skill([string]$format, [System.Collections.IDictionary]$shared, [System.Collections.IDictionary]$skill, [object[]]$where) {
        $name = [LdoCopilotText]::Of($skill, 'Name')
        if ($name -isnot [string] -or -not $name) {
            $this.Place.Fail($where + 'Name', 'sc-name', 'a skill needs a Name')
            $name = ''
        }
        elseif ($name -match '[\s.]') { $this.Place.Fail($where + 'Name', 'sc-name', "$([LdoCopilotText]::Written($name)) has whitespace or a period") }
        elseif ($this.Skills.Contains($name)) { $this.Place.Fail($where + 'Name', 'sc-name', "another skill is named $name too") }
        if ($name) { $this.Skills[$name] = [LdoCopilotSkill]::new($where, $format, $skill) }
        if (-not [LdoCopilotText]::Filled([LdoCopilotText]::Of($skill, 'Description'))) {
            $this.Place.Warn($where + 'Description', 'sc-recommended', 'has no Description to route on')
        }
        $this.Inputs([LdoCopilotText]::Of($skill, 'Inputs'), $where + 'Inputs')
        # A skill's own settings come before its group's.
        $merged = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($from in $shared, [LdoCopilotManifest]::SettingsOf($skill)) { foreach ($key in @($from.get_Keys())) { $merged[$key] = $from[$key] } }
        $at = $where + 'Settings'
        if ($format -ceq 'AGENT') { $this.AgentSkill($skill, $merged, $where) }
        elseif ($format -cin 'KQL', 'GPT') { $this.Template($format, $merged, $shared.Contains('PackageUrl'), $at) }
        elseif ($format -ceq 'LogicApp') { $this.Need($merged, @('SubscriptionId', 'ResourceGroup', 'WorkflowName', 'TriggerName'), $at, 'a LogicApp skill') }
    }

    # A skill's or a group's settings, or an empty map.
    static [System.Collections.IDictionary] SettingsOf([System.Collections.IDictionary]$from) {
        $value = [LdoCopilotText]::Of($from, 'Settings')
        if ([LdoCopilotText]::IsMap($value)) { return $value }
        return [System.Collections.Specialized.OrderedDictionary]::new()
    }

    [void] Inputs([object]$inputs, [object[]]$where) {
        if ($null -eq $inputs) { return }
        if (-not [LdoCopilotText]::IsList($inputs)) {
            $this.Place.Fail($where, 'sc-shape', 'Inputs is a list of inputs')
            return
        }
        $entries = [LdoCopilotText]::Items($inputs)
        for ($number = 0; $number -lt $entries.Count; $number++) {
            $name = [LdoCopilotText]::Of($entries[$number], 'Name')
            if ($name -isnot [string] -or $name -cnotmatch [LdoCopilotManifest]::OneWord) {
                $this.Place.Fail($where + $number + 'Name', 'sc-name', 'an input needs a Name, one word')
            }
        }
    }

    [void] AgentSkill([System.Collections.IDictionary]$skill, [System.Collections.IDictionary]$merged, [object[]]$where) {
        $instructions = [LdoCopilotText]::Of($merged, 'Instructions')
        $at = $where + 'Settings' + 'Instructions'
        if (-not [LdoCopilotText]::Filled($instructions)) { $this.Place.Fail($at, 'sc-settings', 'needs Instructions') }
        $this.Length($instructions, $at)
        $interfaces = [LdoCopilotText]::Of($skill, 'Interfaces')
        if ($null -eq $interfaces) {
            $this.Place.Warn($where + 'Interfaces', 'sc-recommended', 'has no Interfaces, which the reference marks required for an AGENT skill')
            return
        }
        $isKnown = [LdoCopilotText]::IsList($interfaces)
        foreach ($item in [LdoCopilotText]::Items($interfaces)) { if (-not [LdoCopilotText]::OneOf($item, @('Agent', 'InteractiveAgent'))) { $isKnown = $false } }
        if (-not $isKnown) { $this.Place.Fail($where + 'Interfaces', 'sc-shape', 'Interfaces lists Agent or InteractiveAgent') }
    }

    [void] Template([string]$format, [System.Collections.IDictionary]$merged, [bool]$packaged, [object[]]$where) {
        $sources = @('Template', 'TemplateUrl', 'TemplateFile' | Where-Object { $merged.Contains($_) })
        if ($sources.Count -ne 1) {
            $this.Place.Fail($where, 'sc-template', "needs one of Template, TemplateUrl or TemplateFile (found $(if ($sources) { $sources -join ', ' } else { 'none' }))")
        }
        if ($merged.Contains('TemplateFile') -and -not $packaged) {
            $this.Place.Fail($where, 'sc-template', "TemplateFile needs PackageUrl in its group's Settings")
        }
        $this.Length([LdoCopilotText]::Of($merged, 'Template'), $where + 'Template')
        if ($format -ceq 'KQL') {
            $this.Target($merged, $where)
            return
        }
        $model = [LdoCopilotText]::Of($merged, 'ModelName')
        if ($null -eq $model) { $this.Place.Fail($where + 'ModelName', 'sc-settings', 'a GPT skill needs ModelName') }
        elseif (-not [LdoCopilotText]::OneOf($model, @('gpt-4.1', 'gpt-4o'))) {
            $this.Place.Warn($where + 'ModelName', 'sc-settings', "$([LdoCopilotText]::Written($model)): Microsoft's pages name gpt-4.1 and gpt-4o")
        }
    }

    [void] Target([System.Collections.IDictionary]$merged, [object[]]$where) {
        $written = [LdoCopilotText]::Of($merged, 'Target')
        if (-not [LdoCopilotText]::OneOf($written, [LdoCopilotManifest]::Targets)) {
            $this.Place.Fail($where + 'Target', 'sc-target', "$([LdoCopilotText]::Written($written)) is not one of $([LdoCopilotManifest]::Targets -join ', ')")
        }
        elseif ($written -ceq 'Sentinel') {
            $this.Need($merged, @('TenantId', 'SubscriptionId', 'ResourceGroupName', 'WorkspaceName'), $where, 'a Sentinel KQL skill')
        }
        elseif ($written -ceq 'Kusto') { $this.Need($merged, @('Cluster', 'Database'), $where, 'a Kusto KQL skill') }
    }

    [void] Length([object]$text, [object[]]$where) {
        if ($text -isnot [string]) { return }
        $characters = [LdoCopilotText]::Length($text)
        if ($characters -gt 80000) { $this.Place.Fail($where, 'sc-size', "has $([LdoCopilotText]::Counted($characters)) characters; the limit is 80,000") }
    }

    [void] Need([System.Collections.IDictionary]$from, [string[]]$keys, [object[]]$where, [string]$what) {
        $missing = @($keys | Where-Object { -not $from.Contains($_) })
        if ($missing) { $this.Place.Fail($where, 'sc-settings', "$what needs $($missing -join ', ')") }
    }

    [void] AgentDefinitions() {
        $listed = [LdoCopilotText]::Of($this.Document, 'AgentDefinitions')
        if ($null -eq $listed) {
            $this.Place.Info(@(), 'sc-shape', 'no AgentDefinitions: this uploads as a plugin, not an agent')
            return
        }
        $definitions = [LdoCopilotText]::Items($listed)
        if ($definitions.Count -eq 0) {
            $this.Place.Fail(@('AgentDefinitions'), 'sc-shape', 'AgentDefinitions is a list of one agent')
            return
        }
        if ($definitions.Count -gt 1) { $this.Place.Fail(@('AgentDefinitions'), 'sc-shape', 'a manifest has one AgentDefinition') }
        for ($number = 0; $number -lt $definitions.Count; $number++) {
            $at = @('AgentDefinitions', $number)
            if ([LdoCopilotText]::IsMap($definitions[$number])) { $this.Definition($definitions[$number], $at) }
            else { $this.Place.Fail($at, 'sc-shape', 'an agent definition is a map') }
        }
    }

    [void] Definition([System.Collections.IDictionary]$definition, [object[]]$where) {
        $name = [LdoCopilotText]::Of($definition, 'Name')
        if ($name -isnot [string] -or $name -notmatch '\A[^\s.]+\z') {
            $this.Place.Fail($where + 'Name', 'sc-name', 'needs a Name with no whitespace and no period')
        }
        foreach ($key in 'DisplayName', 'Description', 'Publisher', 'Product') {
            if (-not [LdoCopilotText]::Filled([LdoCopilotText]::Of($definition, $key))) { $this.Place.Fail($where + $key, 'sc-required', "an agent needs $key") }
        }
        $needed = [LdoCopilotText]::Of($definition, 'RequiredSkillsets')
        $at = $where + 'RequiredSkillsets'
        if (-not [LdoCopilotText]::IsList($needed)) { $this.Place.Fail($at, 'sc-required', 'an agent needs RequiredSkillsets') }
        elseif ($this.Skillset -and [string[]]@([LdoCopilotText]::Items($needed) | Where-Object { $_ -is [string] }) -cnotcontains $this.Skillset) {
            $this.Place.Fail($at, 'sc-skillsets', "does not name $($this.Skillset), this manifest's own Descriptor.Name")
        }
        $constraint = [LdoCopilotText]::Of($definition, 'AgentSingleInstanceConstraint')
        if ($null -ne $constraint -and -not [LdoCopilotText]::OneOf($constraint, @('None', 'Workspace', 'Tenant'))) {
            $this.Place.Fail($where + 'AgentSingleInstanceConstraint', 'sc-shape', "$([LdoCopilotText]::Written($constraint)) is not one of None, Workspace, Tenant")
        }
        $this.Triggers([LdoCopilotText]::Items([LdoCopilotText]::Of($definition, 'Triggers')), $where + 'Triggers')
        $this.PromptSkill($definition, $where + 'PromptSkill')
    }

    [void] Triggers([object[]]$triggers, [object[]]$where) {
        if ($triggers.Count -eq 0) { $this.Place.Fail($where, 'sc-required', 'an agent needs at least one trigger') }
        for ($number = 0; $number -lt $triggers.Count; $number++) {
            $trigger = $triggers[$number]
            $at = $where + $number
            if (-not [LdoCopilotText]::IsMap($trigger)) {
                $this.Place.Fail($at, 'sc-shape', 'a trigger is a map')
                continue
            }
            $name = [LdoCopilotText]::Of($trigger, 'Name')
            if ($name -isnot [string] -or $name -notmatch '\A\S+\z') { $this.Place.Fail($at + 'Name', 'sc-name', 'a trigger needs a Name with no whitespace') }
            if (-not $trigger.Contains('ProcessSkill')) { $this.Place.Fail($at + 'ProcessSkill', 'sc-required', 'a trigger needs a ProcessSkill') }
            foreach ($key in 'FetchSkill', 'ProcessSkill') { if ($trigger.Contains($key)) { [void]$this.Resolve($trigger[$key], $at + $key) } }
            $this.Cadence($trigger, $at)
        }
    }

    [void] Cadence([System.Collections.IDictionary]$trigger, [object[]]$where) {
        $found = @('DefaultPeriodSeconds', 'DefaultPollPeriodSeconds' | Where-Object { $trigger.Contains($_) })
        if ($found.Count -gt 1) { $this.Place.Warn($where, 'sc-cadence', 'has both DefaultPeriodSeconds and DefaultPollPeriodSeconds') }
        foreach ($key in $found) {
            $value = $trigger[$key]
            if (-not [LdoCopilotText]::IsWhole($value) -or $value -lt 0) { $this.Place.Fail($where + $key, 'sc-cadence', 'is a whole number of seconds, 0 for off') }
            elseif ($key -ceq 'DefaultPollPeriodSeconds') {
                $this.Place.Info($where + $key, 'sc-spelling', "DefaultPollPeriodSeconds, as the portal's export writes it; the reference writes DefaultPeriodSeconds")
            }
        }
    }

    # The skill a Skillset.Skill reference names, when it is this manifest's: a FAIL when it cannot
    # be, and null for a skill of another skillset.
    [LdoCopilotSkill] Resolve([object]$reference, [object[]]$where) {
        if ($reference -isnot [string] -or -not $reference.Contains('.')) {
            $this.Place.Fail($where, 'sc-reference', "$([LdoCopilotText]::Written($reference)) is not Skillset.Skill")
            return $null
        }
        $dot = $reference.LastIndexOf('.')
        $from = $reference.Substring(0, $dot)
        $name = $reference.Substring($dot + 1)
        if ($from -ceq $this.Skillset) {
            if ($this.Skills.Contains($name)) { return $this.Skills[$name] }
            $this.Place.Fail($where, 'sc-reference', "$from has no skill $name")
        }
        elseif (-not $this.Required.Contains($from)) {
            $this.Place.Fail($where, 'sc-reference', "$from is neither this manifest's skillset nor in RequiredSkillsets")
        }
        return $null
    }

    [void] PromptSkill([System.Collections.IDictionary]$definition, [object[]]$where) {
        if (-not $definition.Contains('PromptSkill')) { return }
        $skill = $this.Resolve($definition['PromptSkill'], $where)
        if ($null -eq $skill) { return }
        $interfaces = [LdoCopilotText]::Items([LdoCopilotText]::Of($skill.Body, 'Interfaces'))
        if (@($interfaces | Where-Object { [LdoCopilotText]::OneOf($_, @('InteractiveAgent')) }).Count -eq 0) {
            $this.Place.Fail($where, 'sc-interactive', "the prompt skill's Interfaces needs InteractiveAgent")
        }
        $names = $skill.InputNames()
        if ($names.Count -ne 1 -or $names[0] -cne 'UserRequest') {
            $this.Place.Fail($where, 'sc-interactive', 'the prompt skill has one input, named UserRequest')
        }
    }

    [void] ChildSkills() {
        foreach ($skill in @($this.Skills.get_Values())) {
            $children = [LdoCopilotText]::Of($skill.Body, 'ChildSkills')
            if ($skill.Format -cne 'AGENT' -or $null -eq $children) { continue }
            $at = $skill.Where + 'ChildSkills'
            if (-not [LdoCopilotText]::IsList($children)) {
                $this.Place.Fail($at, 'sc-shape', 'ChildSkills is a list')
                continue
            }
            $listed = [LdoCopilotText]::Items($children)
            for ($number = 0; $number -lt $listed.Count; $number++) { $this.Child($listed[$number], $at + $number) }
        }
    }

    [void] Child([object]$child, [object[]]$where) {
        if ($child -isnot [string]) { return }
        if ($child.Contains('.')) {
            [void]$this.Resolve($child, $where)
            return
        }
        if ($this.Skills.Contains($child) -or $this.Open) { return }
        foreach ($other in $this.Required) { if ($other -cne $this.Skillset) { return } }
        $this.Place.Fail($where, 'sc-reference', "$child is not a skill here, and RequiredSkillsets names no other skillset")
    }

    [void] Placeholders() {
        foreach ($skill in @($this.Skills.get_Values())) {
            $allowed = [System.Collections.Generic.HashSet[string]]::new($this.Settings, [System.StringComparer]::Ordinal)
            foreach ($name in $skill.InputNames()) { [void]$allowed.Add($name) }
            $this.PlaceholdersIn([LdoCopilotManifest]::SettingsOf($skill.Body), $skill.Where + 'Settings', $allowed)
        }
    }

    # The {{Name}} placeholders in each text a value holds, each once a text.
    [void] PlaceholdersIn([object]$value, [object[]]$where, [System.Collections.Generic.HashSet[string]]$allowed) {
        if ([LdoCopilotText]::IsMap($value)) { foreach ($key in @($value.get_Keys())) { $this.PlaceholdersIn($value[$key], $where + $key, $allowed) } }
        elseif ([LdoCopilotText]::IsList($value)) {
            $entries = [LdoCopilotText]::Items($value)
            for ($number = 0; $number -lt $entries.Count; $number++) { $this.PlaceholdersIn($entries[$number], $where + $number, $allowed) }
        }
        if ($value -isnot [string]) { return }
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($match in [regex]::Matches($value, '(?s)\{\{(.*?)\}\}')) {
            $name = $match.Groups[1].Value.Trim()
            if (-not $seen.Add($name)) { continue }
            if ($name -cnotmatch [LdoCopilotManifest]::OneWord) {
                $this.Place.Fail($where, 'sc-placeholder', "{{$name}} is not an input's name: render the manifest before checking it")
            }
            elseif (-not $allowed.Contains($name)) {
                $this.Place.Fail($where, 'sc-placeholder', "{{$name}} is neither an input of this skill nor a Descriptor setting")
            }
        }
    }
}

class LdoCopilotRead {
    # A package's file as read: what it holds, or that it cannot be read, which has been noted.
    [object]$Value
    [bool]$Failed
}

class LdoCopilotPackage {
    # A Microsoft 365 Copilot app package: the app manifest, the declarative agent and API plugins
    # it names, and the skills they carry.
    #
    # Each file is checked against Microsoft's schema of the version it declares. Then the rules
    # the schemas do not hold, from Microsoft's references (read on 2026-12-20):
    #
    # - the app manifest is 1.19 or later: 1.18 has no published schema, and copilotAgents came in
    #   1.19 (learn.microsoft.com/en-us/microsoft-365/extensibility/schema/);
    # - its version does not start with 0, which the organisation catalog refuses
    #   (VersionHasMajorLessThan1), and its developer pages are HTTPS
    #   (learn.microsoft.com/en-us/graph/api/teamsapp-publish);
    # - the colour icon is a 192 x 192 PNG and the outline icon a 32 x 32 PNG with transparency;
    # - every file the manifests name is in the package, and nothing else is (a zip's hidden files
    #   fail, its other extra files warn);
    # - a declarative agent's skills are folders inside the package, relative, with forward slashes
    #   and no .., each a skill, 8 at most and 350 files between them; WebSearch sites have at most
    #   two path segments and no query string; embedded files are not usable from a package yet
    #   (declarative agent 1.9 reference, updated 2026-11-30).

    # The whole app package, through Agents Toolkit.
    static [long]$MaxPackage = 10MB
    static [string[]]$Tiers = @('none (Copilot Chat without a licence)', 'pay-as-you-go or a licence', 'licence')

    [LdoCopilotBundle]$Bundle
    [LdoCopilotReport]$Report
    [bool]$Store
    # The files the manifests name, and the agent's names as each file gives it.
    [System.Collections.Generic.HashSet[string]]$Named = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    [System.Collections.Specialized.OrderedDictionary]$AgentNames = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)

    LdoCopilotPackage([LdoCopilotBundle]$bundle, [LdoCopilotReport]$report, [bool]$store) {
        $this.Bundle = $bundle
        $this.Report = $report
        $this.Store = $store
    }

    # A file of a package, read, with a FAIL noted when it cannot be.
    static [LdoCopilotRead] Read([LdoCopilotBundle]$bundle, [string]$member, [LdoCopilotFile]$file) {
        $read = [LdoCopilotRead]::new()
        try { $read.Value = [LdoCopilotPackages]::Load($member, $bundle.Text($member)) }
        catch [LdoCopilotError] {
            $read.Failed = $true
            $file.Fail(@(), 'parse', $_.Exception.GetBaseException().Reason)
        }
        return $read
    }

    # A JSON file of a package that holds an object, or null, with a FAIL noted, for one that does
    # not.
    static [System.Collections.IDictionary] ReadObject([LdoCopilotBundle]$bundle, [string]$member, [LdoCopilotFile]$file) {
        $read = [LdoCopilotPackage]::Read($bundle, $member, $file)
        if ($read.Failed) { return $null }
        if ([LdoCopilotText]::IsMap($read.Value)) { return $read.Value }
        $file.Fail(@(), 'parse', 'it does not hold a JSON object')
        return $null
    }

    # Check a value against a kind's schema at a version, noting what it breaks.
    static [void] Schema([string]$kind, [string]$version, [object]$value, [LdoCopilotFile]$file) {
        $schema = Get-LdoCopilotSchema -Kind $kind -Version $version
        foreach ($problem in $schema.Check($value)) {
            $file.Note($(if ($problem.Severity -ceq 'error') { 'FAIL' } else { 'WARN' }), $problem.Path, 'schema', $problem.Message)
        }
    }

    # Check the app manifest and everything it names.
    [void] Check() {
        [void]$this.Named.Add('manifest.json')
        $file = $this.FileOf('manifest.json')
        $manifest = [LdoCopilotPackage]::ReadObject($this.Bundle, 'manifest.json', $file)
        if ($null -eq $manifest) { return }
        $this.ManifestSchema($manifest, $file)
        $this.ManifestRules($manifest, $file)
        $this.Icons([LdoCopilotText]::Of($manifest, 'icons'), $file)
        $this.Agents($manifest, $file)
        # The app manifest's own skills, for Copilot Chat.
        [void]$this.SkillFolders('manifest.json', $manifest, 'agentSkills', $file)
        $this.OtherFiles($manifest, $file)
        $this.Layout()
        if (-not $this.Store) { return }
        [LdoCopilotStore]::AppManifest($manifest, $file)
        $short = [LdoCopilotText]::Dig($manifest, @('name', 'short'))
        if ($short -is [string]) { $this.AgentNames.Insert(0, 'manifest.json name.short', $short) }
        [LdoCopilotStore]::OneName($this.AgentNames, $file)
    }

    [LdoCopilotFile] FileOf([string]$member) { return $this.Report.File($this.Bundle.NameOf($member)) }

    # The path in the package of a file that another names, noted as named, or null when it is not
    # there.
    [string] Find([string]$from, [string]$reference) {
        $found = [LdoCopilotPackages]::Resolve($from, $reference)
        if (-not $found -or -not $this.Bundle.Has($found)) { return $null }
        [void]$this.Named.Add($found)
        return $found
    }

    [void] ManifestSchema([System.Collections.IDictionary]$manifest, [LdoCopilotFile]$file) {
        $written = [LdoCopilotText]::Of($manifest, 'manifestVersion')
        if ($written -isnot [string]) {
            $file.Fail(@('manifestVersion'), 'manifest-version', 'needs a manifestVersion')
            return
        }
        $shipped = Get-LdoCopilotSchemaVersion -Kind 'app-manifest'
        if ($shipped -ccontains $written) {
            [LdoCopilotPackage]::Schema('app-manifest', $written, $manifest, $file)
            $url = [LdoCopilotText]::Of($manifest, '$schema')
            if ($url -is [string] -and -not $url.Contains("/v$written/")) { $file.Warn(@('$schema'), 'manifest-version', "names another version than $written") }
            return
        }
        $version = [regex]::Match($written, '\Av?(\d+)\.(\d+)\z')
        $major = [System.Numerics.BigInteger]0
        $minor = [System.Numerics.BigInteger]0
        if ($version.Success -and [System.Numerics.BigInteger]::TryParse($version.Groups[1].Value, [ref]$major) -and
            [System.Numerics.BigInteger]::TryParse($version.Groups[2].Value, [ref]$minor) -and ($major -lt 1 -or ($major -eq 1 -and $minor -lt 19))) {
            $file.Note($(if ($manifest.Contains('copilotAgents')) { 'FAIL' } else { 'WARN' }), @('manifestVersion'), 'manifest-version',
                "$written has no published schema, and copilotAgents needs 1.19 or later: use $($shipped[-1])")
            return
        }
        $file.Warn(@('manifestVersion'), 'manifest-version', "$written is not one of the versions checked here ($($shipped[0]) to $($shipped[-1])), so it is not checked against a schema")
    }

    [void] ManifestRules([System.Collections.IDictionary]$manifest, [LdoCopilotFile]$file) {
        $version = [LdoCopilotText]::Of($manifest, 'version')
        if ($version -is [string]) {
            if ($version -cnotmatch '\A(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:[-+][0-9A-Za-z.+-]+)?\z') {
                $file.Fail(@('version'), 'app-version', "$([LdoCopilotText]::Written($version)) is not a version such as 1.0.0")
            }
            elseif ($version.StartsWith('0')) {
                $file.Fail(@('version'), 'app-version', 'starts with 0, which the organisation catalog refuses (VersionHasMajorLessThan1)')
            }
        }
        $developer = [LdoCopilotText]::Of($manifest, 'developer')
        foreach ($key in 'websiteUrl', 'privacyUrl', 'termsOfUseUrl') {
            $url = [LdoCopilotText]::Of($developer, $key)
            if ($url -is [string] -and -not $url.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) {
                $file.Fail(@('developer', $key), 'app-https', 'is not an HTTPS address')
            }
        }
        $description = [LdoCopilotText]::Of($manifest, 'description')
        if ([LdoCopilotText]::IsMap($description)) {
            $short = [LdoCopilotText]::Of($description, 'short')
            $full = [LdoCopilotText]::Of($description, 'full')
            if ([LdoCopilotText]::Written($short) -ceq [LdoCopilotText]::Written($full)) {
                $file.Warn(@('description'), 'app-description', 'the short and full descriptions differ')
            }
        }
    }

    [void] Icons([object]$icons, [LdoCopilotFile]$file) {
        foreach ($key in 'color', 'outline') {
            $member = [LdoCopilotText]::Of($icons, $key)
            if ($member -isnot [string]) { continue }
            $found = $this.Find('manifest.json', $member)
            if (-not $found) {
                $file.Fail(@('icons', $key), 'missing-file', "$member is not in the package")
                continue
            }
            $size = if ($key -ceq 'color') { 192 } else { 32 }
            $header = [LdoCopilotPackage]::PngHeader($this.Bundle.Files[$found])
            if ($null -eq $header) {
                $file.Fail(@('icons', $key), 'icon', 'is not a PNG')
                continue
            }
            if ($header.Width -ne $size -or $header.Height -ne $size) {
                $file.Fail(@('icons', $key), 'icon', "is $($header.Width) x $($header.Height); the $key icon is $size x $size")
            }
            if ($key -ceq 'outline' -and -not $header.Alpha) { $file.Warn(@('icons', $key), 'icon', 'has no transparency: it is white on transparent') }
        }
    }

    # A PNG's width, height and whether it can be transparent (an alpha channel, or a tRNS chunk);
    # null for a file that is not a PNG.
    static [pscustomobject] PngHeader([byte[]]$data) {
        # One character for each byte, to look for the chunks' names in.
        $text = [System.Text.Encoding]::Latin1.GetString($data)
        if ($data.Length -lt 26 -or -not $text.StartsWith("$([char]0x89)PNG`r`n$([char]0x1A)`n", [System.StringComparison]::Ordinal) -or
            $text.Substring(12, 4) -cne 'IHDR') { return $null }
        $pixels = $text.IndexOf('IDAT', [System.StringComparison]::Ordinal)
        if ($pixels -lt 0) { $pixels = $text.Length }
        $transparent = $text.IndexOf('tRNS', 0, $pixels, [System.StringComparison]::Ordinal) -ge 0
        return [pscustomobject]@{
            Width = [System.Buffers.Binary.BinaryPrimitives]::ReadUInt32BigEndian([byte[]]$data[16..19])
            Height = [System.Buffers.Binary.BinaryPrimitives]::ReadUInt32BigEndian([byte[]]$data[20..23])
            Alpha = $data[25] -in 4, 6 -or $transparent
        }
    }

    [void] Agents([System.Collections.IDictionary]$manifest, [LdoCopilotFile]$file) {
        $listed = [LdoCopilotText]::Items([LdoCopilotText]::Dig($manifest, @('copilotAgents', 'declarativeAgents')))
        for ($number = 0; $number -lt $listed.Count; $number++) {
            $member = [LdoCopilotText]::Of($listed[$number], 'file')
            if ($member -isnot [string]) { continue }
            $found = $this.Find('manifest.json', $member)
            if ($found) { $this.Agent($found) }
            else { $file.Fail(@('copilotAgents', 'declarativeAgents', $number, 'file'), 'missing-file', "$member is not in the package") }
        }
    }

    # Check a declarative agent of the package, and what it names.
    [void] Agent([string]$member) {
        $file = $this.FileOf($member)
        $agent = [LdoCopilotPackage]::ReadObject($this.Bundle, $member, $file)
        if ($null -eq $agent) { return }
        [LdoCopilotPackage]::Versioned('declarative-agent', 'version', $agent, $file)
        $name = [LdoCopilotText]::Of($agent, 'name')
        if ($name -is [string]) { $this.AgentNames["$member name"] = $name }
        [LdoCopilotPackage]::AgentRules($agent, $file)
        $this.Actions($member, $agent, $file)
        $counts = $this.SkillFolders($member, $agent, 'agent_skills', $file)
        if ($counts.Count) { [LdoCopilotSkillFolder]::CheckTotal($counts, $file) }
        if ($this.Store) { [LdoCopilotStore]::Agent($agent, $file) }
    }

    # Check a declarative agent or a plugin against the schema of the version it gives.
    static [void] Versioned([string]$kind, [string]$key, [System.Collections.IDictionary]$value, [LdoCopilotFile]$file) {
        $written = [LdoCopilotText]::Of($value, $key)
        $version = $null
        if ($written -is [string]) { $version = [regex]::Match($written, '\Av?(\d+\.\d+)\z') }
        if ($null -eq $version -or -not $version.Success) {
            $file.Fail(@($key), 'schema-version', "$([LdoCopilotText]::Written($written)) is not a version such as v1.9")
            return
        }
        $shipped = Get-LdoCopilotSchemaVersion -Kind $kind
        if ($shipped -ccontains $version.Groups[1].Value) {
            [LdoCopilotPackage]::Schema($kind, $version.Groups[1].Value, $value, $file)
            return
        }
        $file.Warn(@($key), 'schema-version', "$written is not one of the $($script:LdoCopilotKinds[$kind]) versions checked here (v$($shipped[0]) to v$($shipped[-1])), so it is not checked against a schema")
    }

    static [void] AgentRules([System.Collections.IDictionary]$agent, [LdoCopilotFile]$file) {
        if (-not [LdoCopilotText]::Filled([LdoCopilotText]::Of($agent, 'instructions'))) {
            $file.Warn(@('instructions'), 'agent-instructions', 'has no instructions: the 1.9 schema lets it go, its reference says they are required, and an agent without them has no behaviour of its own')
        }
        if (-not [LdoCopilotText]::Holds([LdoCopilotText]::Of($agent, 'conversation_starters'))) {
            $file.Warn(@('conversation_starters'), 'agent-starters', 'has no conversation starters')
        }
        $capabilities = [LdoCopilotText]::Items([LdoCopilotText]::Of($agent, 'capabilities'))
        for ($number = 0; $number -lt $capabilities.Count; $number++) {
            if ([LdoCopilotText]::OneOf([LdoCopilotText]::Of($capabilities[$number], 'name'), @('EmbeddedKnowledge'))) {
                $file.Warn(@('capabilities', $number), 'agent-capability', "EmbeddedKnowledge is not usable from an app package yet: Microsoft's reference says embedded files are not enabled")
            }
        }
        [LdoCopilotPackage]::WebSearch($capabilities, $file)
        [LdoCopilotPackage]::Tier($capabilities, $file)
    }

    static [void] WebSearch([object[]]$capabilities, [LdoCopilotFile]$file) {
        for ($number = 0; $number -lt $capabilities.Count; $number++) {
            if (-not [LdoCopilotText]::OneOf([LdoCopilotText]::Of($capabilities[$number], 'name'), @('WebSearch'))) { continue }
            $sites = [LdoCopilotText]::Items([LdoCopilotText]::Of($capabilities[$number], 'sites'))
            for ($site = 0; $site -lt $sites.Count; $site++) {
                $url = [LdoCopilotText]::Of($sites[$site], 'url')
                if ($url -isnot [string]) { continue }
                $where = @('capabilities', $number, 'sites', $site, 'url')
                $address = [LdoCopilotAddress]::new($url)
                if ($address.Odd) { $file.Fail($where, 'agent-web-search', 'is not a web address'); continue }
                if ($address.Query) { $file.Fail($where, 'agent-web-search', 'a site has no query string') }
                if (@($address.Path.Split('/') | Where-Object { $_ }).Count -gt 2) { $file.Fail($where, 'agent-web-search', 'a site has at most two path segments') }
            }
        }
    }

    # What the agent's capabilities need of a user (learn.microsoft.com/en-us/plugins/prerequisites,
    # updated 2026-12-17): nothing, pay-as-you-go or a licence, or a Microsoft 365 Copilot licence.
    # One capability that needs a licence shuts unlicensed users out of the agent.
    static [void] Tier([object[]]$capabilities, [LdoCopilotFile]$file) {
        $tier = 0
        $why = ''
        foreach ($capability in $capabilities) {
            $name = [LdoCopilotText]::Of($capability, 'name')
            $needs = 0
            if ([LdoCopilotText]::OneOf($name, @('OneDriveAndSharePoint', 'GraphConnectors', 'Dataverse', 'EmbeddedKnowledge'))) { $needs = 1 }
            elseif ([LdoCopilotText]::OneOf($name, @('Email', 'People', 'TeamsMessages', 'Meetings'))) { $needs = 2 }
            if ($needs -gt $tier) {
                $tier = $needs
                $why = ", because of $name"
            }
        }
        $file.Info(@('capabilities'), 'agent-licence', "a user needs: $([LdoCopilotPackage]::Tiers[$tier])$why")
    }

    [void] Actions([string]$member, [System.Collections.IDictionary]$agent, [LdoCopilotFile]$file) {
        $listed = [LdoCopilotText]::Items([LdoCopilotText]::Of($agent, 'actions'))
        for ($number = 0; $number -lt $listed.Count; $number++) {
            $reference = [LdoCopilotText]::Of($listed[$number], 'file')
            if ($reference -isnot [string]) { continue }
            $found = $this.Find($member, $reference)
            if ($found) { $this.Plugin($found) }
            else { $file.Fail(@('actions', $number, 'file'), 'missing-file', "$reference is not there") }
        }
    }

    # Check an API plugin of the package, and the files it names: each runtime's OpenAPI
    # description or MCP tool list, and each function's card template.
    [void] Plugin([string]$member) {
        $file = $this.FileOf($member)
        $plugin = [LdoCopilotPackage]::ReadObject($this.Bundle, $member, $file)
        if ($null -eq $plugin) { return }
        [LdoCopilotPackage]::Versioned('api-plugin', 'schema_version', $plugin, $file)
        $name = [LdoCopilotText]::Of($plugin, 'name_for_human')
        if ($name -is [string]) { $this.AgentNames["$member name_for_human"] = $name }
        $runtimes = [LdoCopilotText]::Items([LdoCopilotText]::Of($plugin, 'runtimes'))
        for ($number = 0; $number -lt $runtimes.Count; $number++) {
            foreach ($keys in @('spec', 'url'), @('spec', 'mcp_tool_description', 'file')) {
                $this.PluginFile($member, [LdoCopilotText]::Dig($runtimes[$number], $keys), @('runtimes', $number) + $keys, $file)
            }
        }
        $functions = [LdoCopilotText]::Items([LdoCopilotText]::Of($plugin, 'functions'))
        $keys = @('capabilities', 'response_semantics', 'static_template', 'file')
        for ($number = 0; $number -lt $functions.Count; $number++) {
            $this.PluginFile($member, [LdoCopilotText]::Dig($functions[$number], $keys), @('functions', $number) + $keys, $file)
        }
    }

    [void] PluginFile([string]$member, [object]$reference, [object[]]$where, [LdoCopilotFile]$file) {
        if ($reference -isnot [string] -or [LdoCopilotPackage]::IsElsewhere($member, $reference)) { return }
        if (-not $this.Find($member, $reference)) { $file.Fail($where, 'missing-file', "$reference is not in the package") }
    }

    # Whether what a file names is no file of the package: an address, or a path that leaves it. An
    # address that cannot be one, as https://[example, is a file that is missing.
    static [bool] IsElsewhere([string]$from, [string]$reference) {
        return -not [LdoCopilotPackages]::Resolve($from, $reference) -and -not [LdoCopilotAddress]::new($reference).Odd
    }

    # Check each skill folder that a file's key lists, and give how many files each has.
    [int[]] SkillFolders([string]$from, [System.Collections.IDictionary]$document, [string]$key, [LdoCopilotFile]$file) {
        $counts = [System.Collections.Generic.List[int]]::new()
        $listed = [LdoCopilotText]::Items([LdoCopilotText]::Of($document, $key))
        for ($number = 0; $number -lt $listed.Count; $number++) {
            $folder = [LdoCopilotText]::Of($listed[$number], 'folder')
            if ($folder -isnot [string]) { continue }
            $count = $this.SkillFolder($from, $folder, @($key, $number, 'folder'), $file)
            if ($count) { $counts.Add($count) }
        }
        return $counts.ToArray()
    }

    # Check a skill folder that a file names, and give how many files it has: 0 when it is not a
    # folder of the package.
    [int] SkillFolder([string]$from, [string]$folder, [object[]]$where, [LdoCopilotFile]$file) {
        if ($folder.Contains('\') -or $folder.Split('/') -ccontains '..' -or $folder.StartsWith('/')) {
            $file.Fail($where, 'skill-folder', 'is relative, with forward slashes and no ..')
            return 0
        }
        $found = [LdoCopilotPackages]::Resolve($from, $folder)
        $members = [string[]]@()
        if ($found) { $members = $this.Bundle.Under($found) }
        if ($members.Count -eq 0) {
            $file.Fail($where, 'skill-folder', "$folder is not a folder in the package")
            return 0
        }
        foreach ($member in $members) { [void]$this.Named.Add("$found/$member") }
        return [LdoCopilotSkillFolder]::Check($this.Bundle, $found, $this.Report, [LdoCopilotPackages]::BaseName($found))
    }

    # The files an app manifest names besides its icons and agents: connectors' tool descriptions
    # and localisation files.
    [void] OtherFiles([System.Collections.IDictionary]$manifest, [LdoCopilotFile]$file) {
        $references = [System.Collections.Generic.List[object]]::new()
        foreach ($connector in [LdoCopilotText]::Items([LdoCopilotText]::Of($manifest, 'agentConnectors'))) {
            $references.Add([LdoCopilotText]::Dig($connector, @('toolSource', 'remoteMcpServer', 'mcpToolDescription', 'file')))
        }
        $localisation = [LdoCopilotText]::Of($manifest, 'localizationInfo')
        $references.Add([LdoCopilotText]::Of($localisation, 'defaultLanguageFile'))
        foreach ($language in [LdoCopilotText]::Items([LdoCopilotText]::Of($localisation, 'additionalLanguages'))) {
            $references.Add([LdoCopilotText]::Of($language, 'file'))
        }
        foreach ($reference in $references) {
            if ($reference -isnot [string] -or [LdoCopilotPackage]::IsElsewhere('manifest.json', $reference)) { continue }
            if (-not $this.Find('manifest.json', $reference)) { $file.Fail(@(), 'missing-file', "$reference is named and is not in the package") }
        }
    }

    # A zip holds only what its manifests name, and no hidden files; a folder's other files are
    # only said, since a packager may leave them out.
    [void] Layout() {
        $extra = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($members in $this.Bundle.Files, $this.Bundle.Skipped) {
            foreach ($member in $members.get_Keys()) { if (-not $this.Named.Contains($member)) { [void]$extra.Add($member) } }
        }
        $whole = $this.Report.File($this.Bundle.Shown)
        if (-not $this.Bundle.Zipped) {
            if ($extra.Count) { $whole.Info(@(), 'package-layout', "files nothing names, left out of a package: $([LdoCopilotPackage]::Listed($extra))") }
            return
        }
        $others = [System.Collections.Generic.List[string]]::new()
        foreach ($member in $extra) {
            if ([LdoCopilotPackages]::IsHidden($member)) { $this.FileOf($member).Fail(@(), 'package-layout', 'a hidden file has no place in a package') }
            else { $others.Add($member) }
        }
        if ($others.Count) { $whole.Warn(@(), 'package-layout', "holds files nothing names: $([LdoCopilotPackage]::Listed($others))") }
        if ($this.Bundle.Size -gt [LdoCopilotPackage]::MaxPackage) { $whole.Warn(@(), 'package-size', 'is over 10 MB, the most Agents Toolkit packages') }
    }

    static [string] Listed([string[]]$members) {
        $told = @($members | Select-Object -First 5) -join ', '
        if ($members.Count -le 5) { return $told }
        return "$told and $($members.Count - 5) more"
    }
}

class LdoCopilotCheck {
    # One thing found, checked as what it turned out to be.

    static [void] Run([LdoCopilotTarget]$target, [LdoCopilotReport]$report, [bool]$store) {
        $bundle = $target.Bundle
        switch -CaseSensitive ($target.Kind) {
            'app package' { [LdoCopilotPackage]::new($bundle, $report, $store).Check() }
            'skill' { [LdoCopilotSkillFolder]::CheckUpload($bundle, $report) }
            'Security Copilot manifest' { [void][LdoCopilotManifest]::Check($bundle, $target.Member, $report, $store) }
            'Security Store package' { [LdoCopilotCheck]::StorePackage($bundle, $report, $store) }
            'app manifest' { [LdoCopilotCheck]::Alone($target, $report, 'app-manifest', 'manifestVersion') }
            'declarative agent' { [LdoCopilotCheck]::Alone($target, $report, 'declarative-agent', 'version') }
            'API plugin' { [LdoCopilotCheck]::Alone($target, $report, 'api-plugin', 'schema_version') }
            default { [LdoCopilotCheck]::Unknown($target, $report) }
        }
    }

    # Why something given is none of the things checked.
    static [void] Unknown([LdoCopilotTarget]$target, [LdoCopilotReport]$report) {
        $bundle = $target.Bundle
        if ($bundle.Zipped) {
            # A manifest one folder down, where it should be at the root.
            foreach ($member in $bundle.Files.get_Keys()) {
                if ([LdoCopilotPackages]::Depth($member) -eq 1 -and [LdoCopilotPackages]::Markers -ccontains [LdoCopilotPackages]::BaseName($member)) {
                    $report.File($bundle.Shown).Fail(@(), 'package-layout', 'its files are in a folder: zip what the folder holds')
                    return
                }
            }
        }
        $file = $report.File($(if ($target.Member) { $bundle.NameOf($target.Member) } else { $bundle.Shown }))
        if ([LdoCopilotPackages]::DataSuffixes -ccontains [LdoCopilotPackages]::Suffix($target.Member) -and
            [LdoCopilotPackage]::Read($bundle, $target.Member, $file).Failed) { return }
        $file.Fail(@(), 'unknown', 'is not an app package, a Security Store package, a skill or a Security Copilot manifest')
    }

    # An app manifest, a declarative agent or a plugin file on its own: checked against its schema,
    # with no package to look for the files it names in.
    static [void] Alone([LdoCopilotTarget]$target, [LdoCopilotReport]$report, [string]$kind, [string]$key) {
        $file = $report.File($target.Bundle.NameOf($target.Member))
        $document = [LdoCopilotPackage]::ReadObject($target.Bundle, $target.Member, $file)
        if ($null -eq $document) { return }
        $written = ''
        if ($document.Contains($key)) { $written = [LdoCopilotText]::Plain($document[$key]) -creplace '\Av', '' }
        if ((Get-LdoCopilotSchemaVersion -Kind $kind) -ccontains $written) { [LdoCopilotPackage]::Schema($kind, $written, $document, $file) }
        else { $file.Warn(@($key), 'schema-version', "$([LdoCopilotText]::Written($written)) is not a version checked here") }
        $file.Info(@(), 'single-file', 'checked alone: the package it belongs in was not given')
    }

    # A Security Store package: PackageManifest.yaml listing what it holds, and one folder holding
    # the agent's AgentManifest.yaml, which is checked as a manifest
    # (learn.microsoft.com/en-us/azure/sentinel/isv/publish-agent-to-security-store).
    static [void] StorePackage([LdoCopilotBundle]$bundle, [LdoCopilotReport]$report, [bool]$store) {
        $agents = [System.Collections.Generic.List[string]]::new()
        foreach ($member in $bundle.Files.get_Keys()) {
            if ([LdoCopilotPackages]::IsHidden($member)) { $report.File($bundle.NameOf($member)).Fail(@(), 'store-package', 'a hidden or macOS file has no place in the package') }
            if ([LdoCopilotPackages]::BaseName($member) -ceq 'AgentManifest.yaml') { $agents.Add($member) }
        }
        $file = $report.File($bundle.NameOf('PackageManifest.yaml'))
        $read = [LdoCopilotPackage]::Read($bundle, 'PackageManifest.yaml', $file)
        if ([LdoCopilotText]::IsMap($read.Value)) { [LdoCopilotCheck]::StoreManifest($read.Value, $file) }
        elseif (-not $read.Failed) { $file.Fail(@(), 'store-package', 'PackageManifest.yaml is a map') }
        if ($agents.Count -ne 1) { $report.File($bundle.Shown).Fail(@(), 'store-package', "holds $($agents.Count) AgentManifest.yaml files, and needs one") }
        $agents.Sort([System.StringComparer]::Ordinal)
        foreach ($member in $agents) {
            $manifest = [LdoCopilotManifest]::Check($bundle, $member, $report, $store)
            if ($null -ne $manifest) { [LdoCopilotCheck]::LocalSpecs($bundle, $member, $manifest) }
        }
    }

    # A store package carries each API skill group's OpenAPI description as a file next to the
    # agent's manifest (openapispec_1.yaml), named by OpenApiSpecUrl.
    static [void] LocalSpecs([LdoCopilotBundle]$bundle, [string]$member, [LdoCopilotManifest]$manifest) {
        $groups = [LdoCopilotText]::Items([LdoCopilotText]::Of($manifest.Document, 'SkillGroups'))
        for ($number = 0; $number -lt $groups.Count; $number++) {
            foreach ($key in 'OpenApiSpecUrl', 'OpenApiSpecURL') {
                $spec = [LdoCopilotText]::Dig($groups[$number], @('Settings', $key))
                if ($spec -isnot [string]) { continue }
                $where = @('SkillGroups', $number, 'Settings', $key)
                if ($spec.Contains('://')) {
                    $manifest.Place.Warn($where, 'store-package', 'a store package carries the OpenAPI description as a local file, such as openapispec_1.yaml beside the manifest')
                    continue
                }
                $found = [LdoCopilotPackages]::Resolve($member, $spec)
                if (-not $found -or -not $bundle.Has($found)) { $manifest.Place.Fail($where, 'store-package', "$spec is not in the package") }
            }
        }
    }

    static [void] StoreManifest([System.Collections.IDictionary]$document, [LdoCopilotFile]$file) {
        $types = @('CopilotAgent', 'SentinelLake', 'AzureArmDeployment')
        $listed = [LdoCopilotText]::Items([LdoCopilotText]::Of($document, 'manifest'))
        if ($listed.Count -eq 0) { $file.Fail(@('manifest'), 'store-package', 'needs a manifest list of what it holds') }
        for ($number = 0; $number -lt $listed.Count; $number++) {
            $entry = $listed[$number]
            $where = @('manifest', $number)
            if (-not [LdoCopilotText]::IsMap($entry)) {
                $file.Fail($where, 'store-package', 'an entry is a map with id, description, type')
                continue
            }
            foreach ($key in 'id', 'description', 'type') {
                if (-not [LdoCopilotText]::Holds([LdoCopilotText]::Of($entry, $key))) { $file.Fail($where + $key, 'store-package', "an entry needs $key") }
            }
            $type = [LdoCopilotText]::Of($entry, 'type')
            if ([LdoCopilotText]::Holds($type) -and -not [LdoCopilotText]::OneOf($type, $types)) {
                $file.Fail($where + 'type', 'store-package', "is not one of $($types -join ', ')")
            }
        }
        if (-not [LdoCopilotText]::OneOf([LdoCopilotText]::Dig($document, @('schema', 'version')), @('1.0.0'))) {
            $file.Fail(@('schema', 'version'), 'store-package', 'is 1.0.0')
        }
    }
}

# What each kind of schema is called in a message.
$script:LdoCopilotKinds = @{ 'app-manifest' = 'app manifest'; 'declarative-agent' = 'declarative agent'; 'api-plugin' = 'API plugin' }
# The index of the schemas, and each schema, once read.
$script:LdoCopilotIndex = $null
$script:LdoCopilotSchemas = @{}

function Read-LdoCopilotJson {
    # Internal: the documents in some JSON text. Throws for text that is not JSON, saying where.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    $documents = [System.Collections.Generic.List[object]]::new()
    try {
        ConvertFrom-LdoJson -Content $Text 3>$null | ForEach-Object { $documents.Add($_) }
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [System.FormatException]) { throw }
        # What the reader calls the text, and what its own -Repair would do, are not of use here.
        $why = $cause.Message -creplace '\Acontent: (?:not JSON: )?', '' -creplace '(?s) \(-Repair fixes .*\)\z', ''
        throw [LdoCopilotError]::new("it is not JSON: $why", '')
    }
    return , $documents.ToArray()
}

function Read-LdoCopilotYaml {
    # Internal: the documents in some YAML text. Throws for text that is not YAML, saying where.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    try {
        return , [object[]](Get-LdoYamlPlace -Content $Text).Documents
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [System.FormatException]) { throw }
        $why = $cause.Message
        if ($cause.Hint) { $why = $why.Substring(0, $why.Length - " ($($cause.Hint))".Length) }
        throw [LdoCopilotError]::new($why, $cause.Hint)
    }
}

function Get-LdoCopilotSchemaVersion {
    # Internal: the versions of a kind of schema that are shipped, oldest first, as 1.9 (no v).
    [OutputType([string[]])]
    param([Parameter(Mandatory)][ValidateSet('app-manifest', 'declarative-agent', 'api-plugin')][string]$Kind)

    if ($null -eq $script:LdoCopilotIndex) {
        $script:LdoCopilotIndex = (ConvertFrom-LdoJson -Path (Join-Path (Join-Path $PSScriptRoot 'schemas') 'index.json')).schemas
    }
    $versions = @($script:LdoCopilotIndex | Where-Object { $_.kind -ceq $Kind } | ForEach-Object { $_.version } | Sort-Object { [version]$_ })
    return , [string[]]$versions
}

function Get-LdoCopilotSchema {
    # Internal: a kind's schema at a version that is shipped, read once.
    [OutputType([object])]
    param(
        [Parameter(Mandatory)][ValidateSet('app-manifest', 'declarative-agent', 'api-plugin')][string]$Kind,
        [Parameter(Mandatory)][string]$Version
    )

    $file = "$Kind-$Version.json"
    if (-not $script:LdoCopilotSchemas.ContainsKey($file)) {
        $script:LdoCopilotSchemas[$file] = Read-LdoJsonSchema -Path (Join-Path (Join-Path $PSScriptRoot 'schemas') $file)
    }
    return $script:LdoCopilotSchemas[$file]
}

function Test-LdoCopilotPackage {
    <#
    .SYNOPSIS
        Checks Copilot agents offline: Microsoft 365 Copilot app packages and the declarative
        agents, API plugins and skills in them, Security Copilot manifests, and Security Store
        packages.

    .DESCRIPTION
        Each path is a folder, a zip or a file, and is checked as what it turns out to be: an
        app package (manifest.json at its root), a Security Store package (PackageManifest.yaml),
        an agent skill (SKILL.md), a Security Copilot manifest (YAML or JSON with a Descriptor),
        or an app manifest, a declarative agent or an API plugin file on its own. A folder that
        is none of them is searched for them, so a folder of agents is checked whole.

        An app package is checked against Microsoft's schemas for the versions it declares (app
        manifest 1.19 to 1.31, declarative agent 1.6 to 1.9, API plugin 2.1 to 2.4), which come
        with the module, and against the rules the schemas leave out: icon sizes, versions, the
        files it names. A Security Copilot manifest, which has no published schema, is checked
        against the rules in Microsoft's reference; where Microsoft writes a key two ways, either
        is taken and an INFO says which was found.

        Each finding is a FAIL (the platform refuses it, or a rule is broken), a WARN (it works,
        but a reviewer or a store would object) or an INFO (what was found, and how it was read),
        with its file and the JSON path in it. A file in a zip is named archive.zip!file.

        Nothing is sent anywhere, and nothing is unpacked to disk: a zip is read in memory, files
        over 64 MB in it are left unread, and one that unpacks to more than 256 MB is refused.

        The twin of the ldo CLI's ldo copilot validate: the same findings, in the same words.

    .PARAMETER Path
        Folders, zips or files.

    .PARAMETER Store
        Add the store rules: Microsoft Marketplace policy 1140.9 for Microsoft 365 Copilot, and
        the Security Store's review for Security Copilot.

    .PARAMETER Quiet
        Return $true or $false instead: $false when there is a FAIL.

    .PARAMETER Strict
        With -Quiet, count a WARN as a failure too.

    .EXAMPLE
        Test-LdoCopilotPackage -Path ./appPackage.zip -Store | Format-Table

    .EXAMPLE
        Test-LdoCopilotPackage -Path ./agents | Where-Object Level -NE INFO | Format-List

    .EXAMPLE
        if (-not (Test-LdoCopilotPackage -Path ./agents -Quiet)) { throw 'an agent would be refused as it is' }

    .OUTPUTS
        System.Management.Automation.PSCustomObject: Level, File, Path, Rule and Message for each
        finding (Path is $null for a finding on the file as a whole). System.Boolean with -Quiet.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject], [bool])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('FullName')][ValidateNotNullOrEmpty()][string[]]$Path,
        [switch]$Store,
        [switch]$Quiet,
        [switch]$Strict
    )

    begin { $targets = [System.Collections.Generic.List[object]]::new() }
    process {
        foreach ($item in $Path) {
            $targets.AddRange([LdoCopilotPackages]::Find($item, $PSCmdlet.GetUnresolvedProviderPathFromPSPath($item)))
        }
    }
    end {
        $report = [LdoCopilotReport]::new()
        foreach ($target in $targets) { [LdoCopilotCheck]::Run($target, $report, $Store) }

        $failed = @($report.Findings | Where-Object Level -CEQ 'FAIL').Count
        $warned = @($report.Findings | Where-Object Level -CEQ 'WARN').Count
        $level = if ($failed) { 'ERROR' } elseif ($warned) { 'WARN' } else { 'SUCCESS' }
        $said = $report.Findings.Count - $failed - $warned
        Write-LdoLog -Level $level -Message "Copilot agents: $failed FAIL, $warned WARN, $said INFO ($(if ($Store) { 'with' } else { 'without' }) the store rules)."
        if ($Quiet) { return $failed -eq 0 -and -not ($Strict -and $warned) }
        return $report.Findings.ToArray()
    }
}

# ---------------------------------------------------------------------------------------------
# The organisation's app catalog (Graph): reading it, and publishing to it
# ---------------------------------------------------------------------------------------------

# Graph keeps an app under an id of its own, and the id in the package's manifest as the app's
# externalId. Each version of an app is an app definition with a publishing state: published,
# submitted (waiting for an administrator's review) or rejected. No call reads one app by its id,
# so one is found by filtering the catalog on it
# (learn.microsoft.com/en-us/graph/api/appcatalogs-list-teamsapps).
$script:LdoCopilotCatalogUri = 'https://graph.microsoft.com/v1.0/appCatalogs/teamsApps'
$script:LdoCopilotIdHint = 'give the id Get-LdoCopilotApp shows, or the id in the package''s manifest'
$script:LdoCopilotReadHint = 'reading the app catalog needs AppCatalog.Read.All, AppCatalog.Submit or AppCatalog.ReadWrite.All on the Graph token'
$script:LdoCopilotWriteHint = 'publishing needs a delegated Graph token with AppCatalog.ReadWrite.All, or AppCatalog.Submit to submit for review only (-Review), and updating an app needs the Teams Service Administrator role or higher'
$script:LdoCopilotDelegatedHint = 'Graph publishes an app only for a signed-in user, and has no application permission for it: sign in as a person with Connect-AzAccount'
$script:LdoCopilotUnsureHint = 'it was not sent again, in case it was taken: look before repeating it (an app just published can take a day or two to be listed)'
# What Graph says when it refuses a package, and what to do about each.
$script:LdoCopilotRefusals = [ordered]@{
    VersionHasMajorLessThan1 = 'the catalog takes no version starting with 0: give the app 1.0.0 or later in its manifest.json'
    VersionContainsOnlyNumbersDotSeparated = 'the catalog takes versions of numbers separated by dots only, such as 1.2.0'
    UnableToParseTeamsAppManifest = 'the catalog could not read the package''s manifest: check it with Test-LdoCopilotPackage'
}
# How Azure PowerShell names the sign-ins that are an application's own.
$script:LdoCopilotAppAccounts = @('ServicePrincipal', 'ManagedService', 'ClientAssertion')
# The most failures a refused package names; Test-LdoCopilotPackage gives them all.
$script:LdoCopilotFailsNamed = 3

class LdoCopilotCatalog {
    # Reading what Graph says of an app, and comparing versions as the catalog does.

    # One property of a record as Graph gave it, or null when it is not there.
    static [object] Field([object]$record, [string]$name) {
        if ($record -isnot [System.Management.Automation.PSCustomObject]) { return $null }
        $property = $record.PSObject.Properties[$name]
        if ($null -eq $property) { return $null }
        return $property.Value
    }

    static [string] Text([object]$record, [string]$name) {
        $value = [LdoCopilotCatalog]::Field($record, $name)
        if ($null -eq $value) { return '' }
        return [string]::Format([cultureinfo]::InvariantCulture, '{0}', $value)
    }

    # The records in a list, or none for what is not a list.
    static [object[]] Records([object]$value) {
        $found = [System.Collections.Generic.List[object]]::new()
        foreach ($item in [LdoCopilotText]::Items($value)) {
            if ($item -is [System.Management.Automation.PSCustomObject]) { $found.Add($item) }
        }
        return $found.ToArray()
    }

    # A date in UTC, or null for one that is missing, unreadable, or 0001-01-01: not known.
    static [object] When([object]$record, [string]$name) {
        $value = [LdoCopilotCatalog]::Field($record, $name)
        if ($value -is [string]) {
            $read = [datetimeoffset]::MinValue
            if (-not [datetimeoffset]::TryParse($value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$read)) { return $null }
            $value = $read.UtcDateTime
        }
        if ($value -isnot [datetime] -or $value.Year -le 1) { return $null }
        return $value.ToUniversalTime()
    }

    # A version of numbers separated by dots, as numbers to compare, or null for one that is not
    # written so: the catalog takes no other.
    static [System.Numerics.BigInteger[]] VersionKey([string]$version) {
        if ($version.Trim() -cnotmatch '\A[0-9]+(?:\.[0-9]+)*\z') { return $null }
        return [System.Numerics.BigInteger[]]@(foreach ($part in $version.Trim().Split('.')) { [System.Numerics.BigInteger]::Parse($part, [cultureinfo]::InvariantCulture) })
    }

    # Below 0 when one version is before another, above 0 when it is after. One that is not
    # numbers is before them all, and 1.2 is before 1.2.0.
    static [int] Compare([string]$one, [string]$other) {
        $left = [LdoCopilotCatalog]::VersionKey($one)
        $right = [LdoCopilotCatalog]::VersionKey($other)
        $lengths = @(foreach ($key in $left, $right) { if ($null -eq $key) { 0 } else { $key.Length } })
        for ($at = 0; $at -lt [Math]::Min($lengths[0], $lengths[1]); $at++) {
            $order = $left[$at].CompareTo($right[$at])
            if ($order -ne 0) { return $order }
        }
        return $lengths[0].CompareTo($lengths[1])
    }

    static [bool] IsGuid([string]$value) { return $value.Trim() -match '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z' }

    # Whose an access token is, by its claims: user (delegated), app (an application's own), or
    # unknown for one that does not say or cannot be read.
    static [string] IdentityOf([string]$token) {
        $parts = $token.Split('.')
        if ($parts.Length -ne 3) { return 'unknown' }
        $payload = $parts[1].Replace('-', '+').Replace('_', '/')
        $claims = $null
        try {
            $text = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload.PadRight($payload.Length + (4 - $payload.Length % 4) % 4, '=')))
            $claims = ConvertFrom-Json -InputObject $text -AsHashtable
        }
        catch { return 'unknown' }
        $kind = [LdoCopilotText]::Of($claims, 'idtyp')
        if ([LdoCopilotText]::Filled($kind)) { return $kind }
        if ([LdoCopilotText]::Filled([LdoCopilotText]::Of($claims, 'scp'))) { return 'user' }
        if ([LdoCopilotText]::Holds([LdoCopilotText]::Of($claims, 'roles'))) { return 'app' }
        return 'unknown'
    }
}

function Get-LdoCopilotStatusCode {
    # Internal: the HTTP status an error carries, or 0 when it carries none.
    [OutputType([int])]
    param([Parameter(Mandatory)]$ErrorRecord)

    $exception = $ErrorRecord.Exception
    if ($null -eq $exception -or $null -eq $exception.PSObject.Properties['Response']) { return 0 }
    $response = $exception.Response
    if ($null -eq $response -or $null -eq $response.PSObject.Properties['StatusCode']) { return 0 }
    try { return [int]$response.StatusCode } catch { return 0 }
}

function ConvertTo-LdoCopilotGuid {
    # Internal: an id as a lower-case GUID. An id that goes into an address or a filter comes
    # through here first, so neither is ever built from anything else.
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Id, [string]$What = 'an app id')

    if (-not [LdoCopilotCatalog]::IsGuid($Id)) { throw [LdoCopilotError]::new("not ${What}: $([LdoCopilotText]::Quoted($Id))", $script:LdoCopilotIdHint) }
    return $Id.Trim().ToLowerInvariant()
}

function ConvertTo-LdoCopilotApp {
    # Internal: an app as Graph gives it, as Get-LdoCopilotApp returns it: its versions oldest
    # first, and the latest one's version, state and date beside its ids.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Record)

    $versions = [System.Collections.Generic.List[object]]::new()
    foreach ($definition in [LdoCopilotCatalog]::Records([LdoCopilotCatalog]::Field($Record, 'appDefinitions'))) {
        $state = [LdoCopilotCatalog]::Text($definition, 'publishingState')
        $said = [LdoCopilotCatalog]::Text($definition, 'shortDescription')
        $version = [pscustomobject]@{
            Id = [LdoCopilotCatalog]::Text($definition, 'id')
            Version = [LdoCopilotCatalog]::Text($definition, 'version')
            State = $(if ($state) { $state })
            ShortDescription = $(if ($said) { $said })
            Changed = [LdoCopilotCatalog]::When($definition, 'lastModifiedDateTime')
        }
        $at = $versions.Count
        while ($at -gt 0 -and [LdoCopilotCatalog]::Compare($versions[$at - 1].Version, $version.Version) -gt 0) { $at-- }
        $versions.Insert($at, $version)
    }
    $latest = if ($versions.Count) { $versions[$versions.Count - 1] }
    # Graph writes the value both organization and Organization.
    $method = [LdoCopilotCatalog]::Text($Record, 'distributionMethod').ToLowerInvariant()
    return [pscustomobject]@{
        Name = [LdoCopilotCatalog]::Text($Record, 'displayName')
        Id = [LdoCopilotCatalog]::Text($Record, 'id')
        ManifestId = [LdoCopilotCatalog]::Text($Record, 'externalId')
        DistributionMethod = $(if ($method) { $method })
        Version = $(if ($latest) { $latest.Version })
        State = $(if ($latest) { $latest.State })
        Changed = $(if ($latest) { $latest.Changed })
        Versions = $versions.ToArray()
    }
}

function Read-LdoCopilotCatalog {
    # Internal: the apps in the catalog that a filter takes, each with its versions, from every
    # page of the answer.
    [OutputType([object[]])]
    param([Parameter(Mandatory)][string]$Filter, [int]$MaxRetries = 5)

    $apps = [System.Collections.Generic.List[object]]::new()
    $uri = '{0}?$filter={1}&$expand=appDefinitions' -f $script:LdoCopilotCatalogUri, [uri]::EscapeDataString($Filter)
    while ($uri) {
        try { $page = Invoke-LdoGraphRequest -Uri $uri -MaxRetries $MaxRetries }
        catch {
            if ((Get-LdoCopilotStatusCode -ErrorRecord $_) -in @(401, 403)) { Write-LdoLog -Level ERROR -Message $script:LdoCopilotReadHint }
            throw
        }
        $value = [LdoCopilotCatalog]::Field($page, 'value')
        if (-not [LdoCopilotText]::IsList($value)) { throw [LdoCopilotError]::new('App catalog (Microsoft Graph): the response has no ''value'' array', '') }
        foreach ($record in [LdoCopilotCatalog]::Records($value)) { $apps.Add((ConvertTo-LdoCopilotApp -Record $record)) }
        $uri = [LdoCopilotCatalog]::Text($page, '@odata.nextLink')
        # The next page is asked for with the token, which goes to Graph and nowhere else.
        if ($uri -and -not $uri.StartsWith('https://graph.microsoft.com/', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw [LdoCopilotError]::new('App catalog (Microsoft Graph): refusing to send a token to the address given for the next page', 'it is not on https://graph.microsoft.com')
        }
    }
    return , $apps.ToArray()
}

function Find-LdoCopilotApp {
    # Internal: the app with Graph's id, or else the one whose manifest's id it is. Throws when
    # there is neither, and for a manifest id more than one app gives.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Id, [int]$MaxRetries = 5)

    $wanted = ConvertTo-LdoCopilotGuid -Id $Id
    $found = Read-LdoCopilotCatalog -Filter "id eq '$wanted'" -MaxRetries $MaxRetries
    if ($found.Count -gt 0) { return $found[0] }
    # The catalog keeps a manifest's id as the manifest wrote it, so it is asked for as written.
    $found = Read-LdoCopilotCatalog -Filter "externalId eq '$($Id.Trim())'" -MaxRetries $MaxRetries
    if ($found.Count -gt 1) {
        throw [LdoCopilotError]::new("$($found.Count) apps in the catalog give the manifest id ${wanted}: $($found.Id -join ', ')", 'give the one meant by the id Get-LdoCopilotApp shows')
    }
    if ($found.Count -eq 0) { throw [LdoCopilotError]::new("no app in the catalog has the id $wanted", $script:LdoCopilotIdHint) }
    return $found[0]
}

function Get-LdoCopilotApp {
    <#
    .SYNOPSIS
        Lists the organisation's own apps in its app catalog, or gives one.

    .DESCRIPTION
        Reads the catalog of Teams and Microsoft 365 Copilot apps through Graph. Each app comes
        with its two ids (the catalog's, and the one in its manifest), its latest version with its
        state (published, submitted for review, or rejected), and every version, oldest first.

        An app just published can take a day or two to be listed.

        Needs an Az context whose Graph token carries AppCatalog.Read.All, AppCatalog.Submit or
        AppCatalog.ReadWrite.All. The twin of the ldo CLI's ldo copilot apps list and
        ldo copilot apps show.

    .PARAMETER Id
        One app: its id in the catalog, or else the id in its manifest. Without it, every app of
        the organisation's own is returned.

    .PARAMETER MaxRetries
        Maximum attempts per call. Defaults to 5.

    .EXAMPLE
        Get-LdoCopilotApp | Format-Table Name, Version, State, Changed, Id

    .EXAMPLE
        (Get-LdoCopilotApp -Id aaaaaaaa-0000-0000-0000-000000000001).Versions

    .OUTPUTS
        System.Management.Automation.PSCustomObject: Name, Id, ManifestId, DistributionMethod,
        Version, State and Changed (the latest version's), and Versions, each with its Id,
        Version, State, ShortDescription and Changed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)][ValidateNotNullOrEmpty()][string]$Id,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    try {
        if ($PSBoundParameters.ContainsKey('Id')) { return Find-LdoCopilotApp -Id $Id -MaxRetries $MaxRetries }
        $apps = Read-LdoCopilotCatalog -Filter "distributionMethod eq 'organization'" -MaxRetries $MaxRetries
    }
    catch { $PSCmdlet.ThrowTerminatingError($_) }
    Write-LdoLog -Level INFO -Message "$($apps.Count) app(s) in the catalog."
    return $apps
}

function Read-LdoCopilotAppPackage {
    # Internal: an app package to publish: its bytes, the app's id, version and name as its
    # manifest gives them, and the package as read from those bytes, to check. Throws for a file
    # that is not a zip, or whose manifest.json cannot be used.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Shown, [Parameter(Mandatory)][string]$Real)

    $shownAs = [LdoCopilotPackages]::Tidy($Shown)
    if ([System.IO.Directory]::Exists($Real)) { throw [LdoCopilotError]::new("$shownAs is a folder", 'give the app package''s .zip') }
    if (-not [System.IO.File]::Exists($Real)) { throw [LdoCopilotError]::new("$shownAs does not exist", 'give the app package''s .zip') }
    try { $content = [System.IO.File]::ReadAllBytes($Real) }
    catch { throw [LdoCopilotError]::new("cannot read ${shownAs}: $($_.Exception.GetBaseException().Message)", '') }
    if (-not [LdoCopilotPackages]::IsZip($content)) { throw [LdoCopilotError]::new("$shownAs is not a zip", 'give the app package''s .zip') }
    $target = [LdoCopilotPackages]::ReadZip($shownAs, [System.IO.MemoryStream]::new($content, $false))

    $bundle = $target.Bundle
    if ($bundle.Skipped.Contains('manifest.json')) { throw [LdoCopilotError]::new("${shownAs}: manifest.json is too big to read", '') }
    if (-not $bundle.Has('manifest.json')) {
        throw [LdoCopilotError]::new("$shownAs has no manifest.json at its root", 'an app package holds manifest.json beside its icons, in no folder')
    }
    $text = [LdoCopilotPackages]::Decoded($bundle.Files['manifest.json'])
    if ($null -eq $text) { throw [LdoCopilotError]::new("${shownAs}: manifest.json is not JSON: it is not UTF-8 text", '') }
    try { $documents = Read-LdoCopilotJson -Text $text }
    catch { throw [LdoCopilotError]::new("${shownAs}: manifest.json$($_.Exception.Message -creplace '\Ait', '')", '') }
    if ($documents.Count -ne 1) { throw [LdoCopilotError]::new("${shownAs}: manifest.json is not JSON: it holds more than one document", '') }
    $manifest = $documents[0]
    if (-not [LdoCopilotText]::IsMap($manifest)) { throw [LdoCopilotError]::new("${shownAs}: manifest.json is not a JSON object", '') }

    # A value that is not there is nothing, and one that is not text is written as text.
    $written = @{}
    foreach ($key in 'id', 'version', 'name') {
        $value = if ($key -ceq 'name') { [LdoCopilotText]::Of([LdoCopilotText]::Of($manifest, 'name'), 'short') } else { [LdoCopilotText]::Of($manifest, $key) }
        $written[$key] = if ($null -eq $value) { '' } else { [LdoCopilotText]::Plain($value).Trim() }
    }
    if (-not [LdoCopilotCatalog]::IsGuid($written.id)) {
        throw [LdoCopilotError]::new("${shownAs}: the manifest's id is not a GUID: $([LdoCopilotText]::Quoted($written.id))", 'every app in a catalog has a GUID of its own as its id')
    }
    if (-not $written.version) { throw [LdoCopilotError]::new("${shownAs}: the manifest gives the app no version", '') }
    return [pscustomobject]@{
        Shown = $shownAs
        FileName = [System.IO.Path]::GetFileName($Real)
        Content = $content
        AppId = $written.id
        Version = $written.version
        Name = $(if ($written.name) { $written.name } else { $written.id })
        Target = $target
    }
}

function Assert-LdoCopilotPackageCheck {
    # Internal: throws naming the first few things the offline check fails a package on.
    [OutputType([void])]
    param([Parameter(Mandatory)]$Package)

    $report = [LdoCopilotReport]::new()
    [LdoCopilotCheck]::Run($Package.Target, $report, $false)
    $failures = @($report.Findings | Where-Object Level -CEQ 'FAIL')
    if ($failures.Count -eq 0) { return }
    $named = foreach ($failure in ($failures | Select-Object -First $script:LdoCopilotFailsNamed)) {
        "$(if ($failure.Path) { "$($failure.File) $($failure.Path)" } else { $failure.File }): $($failure.Message)"
    }
    $more = $failures.Count - $script:LdoCopilotFailsNamed
    throw [LdoCopilotError]::new(
        "$($Package.Shown) fails $($failures.Count) check(s): $($named -join '; ')$(if ($more -gt 0) { "; and $more more" })",
        "see them all with Test-LdoCopilotPackage -Path '$($Package.Shown.Replace("'", "''"))'")
}

function Get-LdoCopilotVersionProblem {
    # Internal: why the catalog would refuse a version, or nothing.
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Version)

    $key = [LdoCopilotCatalog]::VersionKey($Version)
    if ($null -eq $key) { return "given the version $([LdoCopilotText]::Quoted($Version)), and the catalog takes only numbers separated by dots, such as 1.2.0" }
    if ($key[0] -lt 1) { return "given the version $Version, and the catalog takes none starting with 0" }
    return ''
}

function Get-LdoCopilotUpdateProblem {
    # Internal: why a package cannot be a new version of an app, or nothing.
    [OutputType([string])]
    param([Parameter(Mandatory)]$Package, [Parameter(Mandatory)]$App)

    if ($App.DistributionMethod -cne 'organization') { return "a $(if ($App.DistributionMethod) { $App.DistributionMethod } else { 'store' }) app, which only its publisher updates" }
    if ($App.ManifestId -ne $Package.AppId) {
        return "published from another manifest: the app's manifest id is $($App.ManifestId), the package's $($Package.AppId)"
    }
    $newer = @($App.Versions | Where-Object { [LdoCopilotCatalog]::Compare($_.Version, $Package.Version) -gt 0 })
    if ($newer.Count -gt 0) { return "at version $($newer[-1].Version) in the catalog already, later than the package's $($Package.Version)" }
    return Get-LdoCopilotVersionProblem -Version $Package.Version
}

function Get-LdoCopilotPublishPlan {
    # Internal: what publishing a package would change, given the app it is a new version of
    # (Updated), or for a new app those in the catalog with its manifest's id (There). Changes are
    # what a person is shown, Problem why the package is not published at all, and a plan with
    # neither is one the catalog holds already.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Package, $Updated, [AllowEmptyCollection()][object[]]$There = @(), [switch]$Review)

    $wanted = if ($Review) { 'submitted' } else { 'published' }
    $changes = [System.Collections.Generic.List[object]]::new()
    $problem = ''
    if ($null -eq $Updated) {
        if ($There.Count -gt 0) { $problem = "in the catalog already as $($There[0].Id) (a new version goes with -Update $($There[0].Id))" }
        else { $problem = Get-LdoCopilotVersionProblem -Version $Package.Version }
        if (-not $problem) {
            $changes.Add([pscustomobject]@{ Field = 'version'; From = $null; To = $Package.Version })
            $changes.Add([pscustomobject]@{ Field = 'state'; From = $null; To = $wanted })
        }
    }
    else {
        $problem = Get-LdoCopilotUpdateProblem -Package $Package -App $Updated
        $held = @($Updated.Versions | Where-Object Version -CEQ $Package.Version)
        if (-not $problem -and $held.Count -gt 0) {
            $state = $held[-1].State
            $version = $held[-1].Version
            # Published, or waiting for the review asked for, is as asked.
            if ($state -ceq 'published' -or ($Review -and $state -ceq 'submitted')) { $problem = '' }
            elseif ($state -ceq 'submitted') { $problem = "waiting for review of version $version already" }
            elseif ($state -ceq 'rejected') { $problem = "rejected at version $version (a later version can be published)" }
            else { $problem = "at version $version in the catalog already ($(if ($state) { $state } else { 'state unknown' }))" }
        }
        elseif (-not $problem) {
            $changes.Add([pscustomobject]@{ Field = 'version'; From = $Updated.Version; To = $Package.Version })
            if ($Updated.State -cne $wanted) { $changes.Add([pscustomobject]@{ Field = 'state'; From = $Updated.State; To = $wanted }) }
        }
    }
    return [pscustomobject]@{ App = $Updated; Problem = $problem; Changes = $changes.ToArray() }
}

function Send-LdoCopilotPackage {
    # Internal: publish a package as a new app, or as a new version of the app with an id. An app
    # sent twice is two apps, or a refusal, so it is sent once and never again on a failure.
    [OutputType([void])]
    param([Parameter(Mandatory)][byte[]]$Content, [string]$AppId, [switch]$Review)

    $uri = $script:LdoCopilotCatalogUri
    if ($AppId) { $uri = "$uri/$(ConvertTo-LdoCopilotGuid -Id $AppId)/appDefinitions" }
    if ($Review) { $uri = "${uri}?requiresReview=true" }
    $answer = Invoke-LdoGraphRequest -Method Post -Uri $uri -Body $Content -ContentType 'application/zip' -MaxRetries 1

    # A package with mistakes in its manifest can be answered with an error whose status is 200
    # (learn.microsoft.com/en-us/graph/api/teamsapp-publish).
    $refused = [LdoCopilotCatalog]::Field($answer, 'error')
    if ($null -eq $refused) { return }
    $inner = [LdoCopilotCatalog]::Field($refused, 'innerError')
    $problems = foreach ($detail in [LdoCopilotCatalog]::Records([LdoCopilotCatalog]::Field($inner, 'details'))) {
        $where = [LdoCopilotCatalog]::Text($detail, 'target')
        $code = [LdoCopilotCatalog]::Text($detail, 'code')
        "$(if ($where) { $where } else { 'manifest' }): $([LdoCopilotCatalog]::Text($detail, 'message'))$(if ($code) { " ($code)" })"
    }
    $said = @($problems) -join '; '
    if (-not $said) { $said = [LdoCopilotCatalog]::Text($refused, 'message') }
    if (-not $said) { $said = 'the package was refused' }
    $code = [LdoCopilotCatalog]::Text($inner, 'code') + ' ' + [LdoCopilotCatalog]::Text($refused, 'code')
    throw [LdoCopilotError]::new("App catalog (Microsoft Graph): $said", (Get-LdoCopilotRefusalHint -Said "$said $code"))
}

function Get-LdoCopilotRefusalHint {
    # Internal: what to do about what Graph said when it refused a package, or nothing.
    [OutputType([string])]
    param([AllowEmptyString()][string]$Said)

    foreach ($marker in $script:LdoCopilotRefusals.Keys) {
        if ($Said.Contains($marker, [System.StringComparison]::OrdinalIgnoreCase)) { return $script:LdoCopilotRefusals[$marker] }
    }
    return ''
}

function Assert-LdoCopilotSignIn {
    # Internal: throws when whoever is signed in is an application, which Graph publishes nothing
    # for: by the Az context, and with -Token by the Graph token too, for a context that does not
    # say. The token is only read here, and never shown.
    [OutputType([void])]
    param([switch]$Token)

    $context = try { Get-AzContext -ErrorAction SilentlyContinue } catch { $null }
    $account = if ($null -ne $context) { $context.Account }
    $kind = if ($null -ne $account -and $null -ne $account.PSObject.Properties['Type']) { [string]$account.Type }
    if ($script:LdoCopilotAppAccounts -contains $kind) {
        throw [LdoCopilotError]::new("Azure PowerShell is signed in as an application ($kind)", $script:LdoCopilotDelegatedHint)
    }
    if ($Token -and [LdoCopilotCatalog]::IdentityOf((Get-LdoGraphToken)) -ceq 'app') {
        throw [LdoCopilotError]::new('Azure PowerShell is signed in as an application', $script:LdoCopilotDelegatedHint)
    }
}

function Publish-LdoCopilotApp {
    <#
    .SYNOPSIS
        Publishes an app package to the organisation's app catalog, or a new version of an app in
        it, and only says what it would publish unless given -Write.

    .DESCRIPTION
        A Microsoft 365 Copilot agent is an app package: a zip with manifest.json at its root. The
        package is checked offline first, as Test-LdoCopilotPackage checks it, and one that fails
        is refused with nothing sent. The catalog is read next, and what would change is worked
        out from it. Without -Write nothing is published: the package is returned with the
        changes it would make.

        A package whose manifest's id is in the catalog already is left alone (a new version goes
        with -Update), and so is a version the app has already, so a second run publishes nothing.
        A version older than the app's latest, or one starting with 0, is left alone too, and why
        is said in a warning. The package is sent once and never again on a failure, since a
        request that was not answered may still have been taken. An app just published can take a
        day or two to be listed.

        Graph publishes an app only for a signed-in user: it has no application permission for it,
        so a service principal or a managed identity is refused before anything is sent. The Graph
        token needs AppCatalog.ReadWrite.All (AppCatalog.Submit is enough for -Review), and a new
        version also needs the Teams Service Administrator role or higher. Azure PowerShell's own
        Graph token carries neither permission unless an administrator has consented to it for
        Azure PowerShell. The twin of the ldo CLI's ldo copilot apps publish.

    .PARAMETER Path
        The app package: a zip with manifest.json at its root.

    .PARAMETER Update
        Publish the package as a new version of this app, by its id as Get-LdoCopilotApp shows it
        or the id in its manifest.

    .PARAMETER Review
        Submit the package for an administrator to review, rather than publish it: all that
        AppCatalog.Submit allows.

    .PARAMETER Write
        Publish it, rather than only say what would be.

    .PARAMETER MaxRetries
        Maximum attempts per call that reads. Defaults to 5. The package is sent once whatever
        this is.

    .EXAMPLE
        Publish-LdoCopilotApp -Path ./dist/agent.zip

        Says what publishing the package would change, and publishes nothing.

    .EXAMPLE
        Publish-LdoCopilotApp -Path ./dist/agent.zip -Write

    .EXAMPLE
        Publish-LdoCopilotApp -Path ./dist/agent.zip -Update aaaaaaaa-0000-0000-0000-000000000001 -Review -Write

        Submits a new version of an app for an administrator to review.

    .OUTPUTS
        System.Management.Automation.PSCustomObject: App (its name), Package (the file's name),
        Result (to change, changed, submitted for review, as asked already, failed, or why it was
        left alone) and Changes, each a Field with its value From and To.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][ValidateNotNullOrEmpty()][string]$Path,
        [ValidateNotNullOrEmpty()][string]$Update,
        [switch]$Review,
        [switch]$Write,
        [ValidateRange(1, 100)][int]$MaxRetries = 5
    )

    $stopped = $null
    try {
        Assert-LdoCopilotSignIn
        $package = Read-LdoCopilotAppPackage -Shown $Path -Real $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path)
        Assert-LdoCopilotPackageCheck -Package $package
        Assert-LdoCopilotSignIn -Token
        if ($PSBoundParameters.ContainsKey('Update')) {
            $plan = Get-LdoCopilotPublishPlan -Package $package -Updated (Find-LdoCopilotApp -Id $Update -MaxRetries $MaxRetries) -Review:$Review
        }
        else {
            $there = Read-LdoCopilotCatalog -Filter "externalId eq '$($package.AppId)'" -MaxRetries $MaxRetries
            $plan = Get-LdoCopilotPublishPlan -Package $package -There $there -Review:$Review
        }

        if ($plan.Changes.Count -eq 0) { $result = if ($plan.Problem) { $plan.Problem } else { 'as asked already' } }
        elseif (-not $Write) { $result = 'to change' }
        else {
            try {
                Send-LdoCopilotPackage -Content $package.Content -AppId $(if ($null -ne $plan.App) { $plan.App.Id }) -Review:$Review
                $result = if ($Review) { 'submitted for review' } else { 'changed' }
            }
            catch {
                $stopped = $_
                $result = 'failed'
            }
        }
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over and the function carries
        # on, past the check that refused. This always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }

    if ($plan.Problem) { Write-LdoLog -Level WARN -Message "App $($package.Name) was $($plan.Problem): left alone." }
    $same = [int]($result -ceq 'as asked already')
    if (-not $Write) { Write-LdoLog -Level INFO -Message "$([int]($result -ceq 'to change')) app(s) to change, $same as asked already (-Write makes the changes)." }
    elseif ($result -ceq 'submitted for review') { Write-LdoLog -Level INFO -Message '1 app(s) submitted for review.' }
    else { Write-LdoLog -Level INFO -Message "Changed $([int]($result -ceq 'changed')) app(s); $same as asked already." }
    [pscustomobject]@{ App = $package.Name; Package = $package.FileName; Result = $result; Changes = $plan.Changes }
    if ($null -ne $stopped) {
        # Its own error says what to do; what came from Graph is told with it.
        if ($stopped.Exception -isnot [LdoCopilotError]) {
            $status = Get-LdoCopilotStatusCode -ErrorRecord $stopped
            $hint = Get-LdoCopilotRefusalHint -Said "$(if ($stopped.ErrorDetails) { $stopped.ErrorDetails.Message }) $($stopped.Exception.Message)"
            if (-not $hint -and $status -in @(401, 403)) { $hint = $script:LdoCopilotWriteHint }
            if (-not $hint -and ($status -eq 0 -or $status -ge 500)) { $hint = $script:LdoCopilotUnsureHint }
            if ($hint) { Write-LdoLog -Level ERROR -Message $hint }
        }
        $PSCmdlet.WriteError($stopped)
    }
}

Export-ModuleMember -Function `
    Test-LdoCopilotPackage, `
    Get-LdoCopilotApp, `
    Publish-LdoCopilotApp
