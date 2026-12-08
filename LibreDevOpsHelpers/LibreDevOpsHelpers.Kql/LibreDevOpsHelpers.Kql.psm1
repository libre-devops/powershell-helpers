Set-StrictMode -Version Latest

function Install-LdoKustoLanguage {
    <#
    .SYNOPSIS
        Ensures the Microsoft Kusto.Language assembly is loaded for offline KQL parsing.

    .DESCRIPTION
        Downloads the Microsoft.Azure.Kusto.Language NuGet package (the same library the
        Azure Sentinel repository uses for KQL validation in CI), caches the
        netstandard2.0 assembly under the user cache directory, and loads it into the
        session. When the type is already loaded, or a cached copy exists, no download
        happens, so repeated calls are cheap and offline friendly.

    .PARAMETER Version
        NuGet package version to install. Defaults to latest. For a security-critical deployment,
        pin an explicit version and pair it with -ExpectedSha256 so the loaded assembly cannot change
        without notice.

    .PARAMETER CacheDir
        Directory the assembly is cached in. Defaults to ~/.ldo/kusto-language.

    .PARAMETER ExpectedSha256
        SHA-256 hash the assembly must match before it is loaded. The cross-platform integrity gate:
        verified against both a fresh download and a possibly-tampered cached copy, and a mismatch
        refuses to load. Recommended for any security-critical use since this function Add-Types
        arbitrary code into the process.

    .PARAMETER RequireSignature
        Fail unless the assembly carries a valid Microsoft Authenticode signature. Enforceable only
        where the platform supports Authenticode (Windows); on other platforms the check cannot run
        and this switch throws, so pin with -ExpectedSha256 there instead. Without this switch the
        signature is checked best-effort and only warned about.

    .EXAMPLE
        Install-LdoKustoLanguage

    .EXAMPLE
        Install-LdoKustoLanguage -Version '11.13.0' -ExpectedSha256 'ABC123...'

    .OUTPUTS
        System.String. The path of the loaded assembly.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$Version = 'latest',
        [string]$CacheDir = (Join-Path -Path $HOME -ChildPath '.ldo' -AdditionalChildPath 'kusto-language'),
        [string]$ExpectedSha256,
        [switch]$RequireSignature
    )

    if ('Kusto.Language.KustoCode' -as [type]) {
        Write-LdoLog -Level DEBUG -Message 'Kusto.Language is already loaded.'
        return $null
    }

    # A cached assembly avoids the network entirely: an exact version match when pinned,
    # or the newest cached copy when the caller asked for latest.
    $cached = $null
    if (Test-Path $CacheDir) {
        $candidates = Get-ChildItem -Path $CacheDir -Recurse -Filter 'Kusto.Language.dll' -File -ErrorAction SilentlyContinue
        if ($Version -ne 'latest') {
            $cached = $candidates | Where-Object { $_.Directory.Name -eq $Version } | Select-Object -First 1
        }
        elseif ($candidates) {
            $cached = $candidates | Sort-Object { [version]($_.Directory.Name) } -Descending | Select-Object -First 1
        }
    }

    if (-not $cached) {
        $url = 'https://www.nuget.org/api/v2/package/Microsoft.Azure.Kusto.Language'
        if ($Version -ne 'latest') { $url = "$url/$Version" }

        $work = Join-Path ([System.IO.Path]::GetTempPath()) ("ldo-kusto-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $work | Out-Null
        try {
            # Expand-Archive insists on a .zip extension, so the nupkg is saved as one.
            $zip = Join-Path $work 'kusto-language.zip'
            Write-LdoLog -Level INFO -Message "Downloading Microsoft.Azure.Kusto.Language ($Version) from nuget.org."
            Invoke-WebRequest -Uri $url -OutFile $zip -MaximumRedirection 5 | Out-Null
            Expand-Archive -Path $zip -DestinationPath (Join-Path $work 'pkg') -Force

            $nuspec = Get-ChildItem -Path (Join-Path $work 'pkg') -Filter '*.nuspec' -File | Select-Object -First 1
            $resolved = ([xml](Get-Content -Raw $nuspec.FullName)).package.metadata.version

            $dll = Join-Path -Path $work -ChildPath 'pkg' -AdditionalChildPath 'lib', 'netstandard2.0', 'Kusto.Language.dll'
            if (-not (Test-Path $dll)) { throw 'Kusto.Language.dll (netstandard2.0) not found in the package.' }

            $dest = Join-Path $CacheDir $resolved
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            Copy-Item -Path $dll -Destination $dest -Force
            $cached = Get-Item (Join-Path $dest 'Kusto.Language.dll')
            Write-LdoLog -Level SUCCESS -Message "Cached Kusto.Language $resolved at $dest."
        }
        finally {
            Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Integrity gate before loading code into the process. The SHA-256 pin is the cross-platform
    # guarantee: verified against both a fresh download and a possibly-tampered cache, refusing to
    # load on a mismatch. Authenticode is verified where the platform supports it and is otherwise
    # advisory, so an unpinned load on a platform that cannot check signatures is warned about
    # rather than trusted silently.
    if ($ExpectedSha256) {
        $wanted = ($ExpectedSha256 -replace '\s', '').ToUpperInvariant()
        $actual = (Get-FileHash -Path $cached.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($actual -ne $wanted) {
            throw "Install-LdoKustoLanguage: SHA-256 mismatch for $($cached.FullName). Expected $wanted, got $actual. Refusing to load."
        }
        Write-LdoLog -Level SUCCESS -Message 'Kusto.Language SHA-256 verified.'
    }

    # Get-AuthenticodeSignature is a Windows-only cmdlet (it is absent on Linux/macOS PowerShell), so
    # verify a real signature only where it exists; treat NotSupported the same as absent.
    $sig = if (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue) {
        Get-AuthenticodeSignature -FilePath $cached.FullName
    }
    else { $null }

    if ($sig -and $sig.Status -eq 'Valid') {
        $signer = "$($sig.SignerCertificate.Subject)"
        if ($signer -notmatch '(?i)Microsoft') {
            throw "Install-LdoKustoLanguage: Authenticode signer is not Microsoft ($signer). Refusing to load."
        }
        Write-LdoLog -Level SUCCESS -Message 'Kusto.Language Authenticode signature valid (Microsoft).'
    }
    elseif ($sig -and $sig.Status -ne 'NotSupported') {
        # The platform can check and the signature is bad (NotSigned, HashMismatch, ...).
        if ($RequireSignature -or -not $ExpectedSha256) {
            throw "Install-LdoKustoLanguage: Authenticode status is '$($sig.Status)' for $($cached.FullName). Refusing to load (pin with -ExpectedSha256 or supply a signed assembly)."
        }
        Write-LdoLog -Level WARN -Message "Kusto.Language Authenticode status is '$($sig.Status)'; loading on the strength of the verified SHA-256 pin."
    }
    else {
        # Authenticode cannot be verified on this platform.
        if ($RequireSignature) {
            throw 'Install-LdoKustoLanguage: -RequireSignature was set but Authenticode cannot be verified on this platform; pin with -ExpectedSha256 instead.'
        }
        if (-not $ExpectedSha256) {
            Write-LdoLog -Level WARN -Message 'Cannot verify Kusto.Language Authenticode on this platform; pass -ExpectedSha256 to pin the assembly for a security-critical load.'
        }
    }

    Add-Type -Path $cached.FullName
    Write-LdoLog -Level INFO -Message "Loaded Kusto.Language from $($cached.FullName)."
    return $cached.FullName
}

function Get-LdoKqlQueryBlock {
    # Internal: Header and the block's indent when line Header + Number of the text is the
    # query's line Written, indented; nothing when the text does not hold it so.
    [OutputType([int[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string[]]$Lines,
        [Parameter(Mandatory)][int]$Header,
        [Parameter(Mandatory)][int]$Number,
        [Parameter(Mandatory)][string]$Written
    )

    if ($Header + $Number -gt $Lines.Count) { return $null }
    $held = $Lines[$Header + $Number - 1]
    $indent = $held.Length - $Written.Length
    if ($indent -gt 0 -and $held.EndsWith($Written, [System.StringComparison]::Ordinal) -and -not $held.Substring(0, $indent).Trim()) {
        return , [int[]]@($Header, $indent)
    }
    return $null
}

function Get-LdoKqlQuerySource {
    # Internal: where a detection rule's query is in the rule's text, as the ldo CLI's
    # detections.query_errors finds it. Line and Column are where the value of its top-level
    # query key starts (the key itself when the value is on another line; 0 when there is no
    # such key to find). Block, for a literal block (query: |) whose lines the text holds as
    # the query has them, is the line of its | and the block's indent, so that line N of the
    # query is that line plus N.
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Query
    )

    $lines = $Text -split '\r\n|\r|\n'
    $line = 0
    $column = 0
    # The last query key, as a reader keeps the last of a key given twice.
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $key = [regex]::Match($lines[$i], '^query:(?=[ \t]|$)[ \t]*')
        if ($key.Success) {
            $line = $i + 1
            $column = if ($key.Length -lt $lines[$i].Length) { $key.Length + 1 } else { 1 }
        }
    }

    $block = $null
    if ($line -gt 0 -and $lines[$line - 1].Substring($column - 1).StartsWith('|')) {
        $written = $Query -split '\n'
        for ($n = 0; $n -lt $written.Count; $n++) {
            if ($written[$n].Trim()) {
                $block = Get-LdoKqlQueryBlock -Lines $lines -Header $line -Number ($n + 1) -Written $written[$n]
                break
            }
        }
    }
    return [pscustomobject]@{ Line = $line; Column = $column; Block = $block }
}

function Read-LdoKqlSource {
    # Internal: a file's query and where it is in the file. A .yaml or .yml file is a detection
    # rule, read by Get-LdoYamlValue and placed by Get-LdoKqlQuerySource; any other file is the
    # query itself.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Path)

    $text = [string](Get-Content -Raw $Path)
    if ($Path -notmatch '\.ya?ml$') {
        return [pscustomobject]@{ Label = $Path; Text = $text; Line = 1; Column = 1; Block = @(0, 0) }
    }
    try {
        $query = @(Get-LdoYamlValue -Path $Path -Field query)
    }
    catch {
        $reason = $_.Exception.Message
        if (-not $reason.StartsWith("${Path}:")) { $reason = "${Path}: $reason" }
        throw "Test-LdoKqlSyntax: $reason"
    }
    if ($query.Count -ne 1 -or $query[0] -isnot [string]) {
        throw "Test-LdoKqlSyntax: ${Path}: the query is not text."
    }
    $place = Get-LdoKqlQuerySource -Text $text -Query $query[0]
    return [pscustomobject]@{ Label = $Path; Text = $query[0]; Line = $place.Line; Column = $place.Column; Block = $place.Block }
}

function Get-LdoKqlDiagnosticPlace {
    # Internal: where a diagnostic Offset characters into a source's query is. At the source's
    # line and column when the query is the whole source or a literal block in it; otherwise at
    # the query's start (or nowhere, when that is not known), with the line and position in the
    # query to say beside the code.
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Source,
        [Parameter(Mandatory)][int]$Offset
    )

    $text = [string]$Source.Text
    $before = $text.Substring(0, [Math]::Min($Offset, $text.Length))
    $queryLine = $before.Split("`n").Count
    $position = $before.Length - $before.LastIndexOf("`n")
    if ($null -ne $Source.Block) {
        return [pscustomobject]@{ Line = $Source.Block[0] + $queryLine; Column = $Source.Block[1] + $position; Beside = '' }
    }
    $beside = " at line $queryLine, position $position of the query"
    if ($Source.Line -gt 0) {
        return [pscustomobject]@{ Line = $Source.Line; Column = $Source.Column; Beside = $beside }
    }
    return [pscustomobject]@{ Line = $null; Column = $null; Beside = $beside }
}

function Test-LdoKqlSyntax {
    <#
    .SYNOPSIS
        Parses KQL offline with Kusto.Language and reports syntax errors.

    .DESCRIPTION
        Runs each query (or each file's query) through the Kusto.Language parser, the
        library behind the product's own editors, entirely offline: no tenant, no
        credentials. Error diagnostics are logged with their source label, line and column
        and make the result false; warnings are logged and do not. This is the fast local
        rung of the detection validation ladder; semantic validation against real tables
        happens remotely (Test-LdoDefenderHuntingQuery) or in the Terraform graph.

        Each diagnostic is placed at its line and column in its source: a query given as a
        string, a .kql file, or a detection rule whose query is a literal block (query: |),
        which keeps the query's lines as the file's. A rule's query written any other way
        (folded with >, or quoted) is placed at its start, with the line and position in the
        query beside the code.

    .PARAMETER Query
        One or more KQL queries to parse.

    .PARAMETER Path
        One or more files: each a single KQL query, or a detection rule (.yaml or .yml)
        whose query is parsed.

    .PARAMETER SourceLabel
        Label used in log messages for queries passed as strings. File paths label
        themselves.

    .PARAMETER PassThru
        Emit the diagnostic objects (Source, Severity, Code, Position, Line, Column,
        Message) instead of a boolean. Position counts characters from the start of the
        query, from 0; Line and Column are where the diagnostic is in Source, from 1.

    .EXAMPLE
        Test-LdoKqlSyntax -Query 'DeviceProcessEvents | project Timestamp, ReportId'

    .EXAMPLE
        Test-LdoKqlSyntax -Path ./queries/rule.kql -PassThru

    .EXAMPLE
        Test-LdoKqlSyntax -Path ./rules/endpoint/event-log-cleared.yaml
        # KQL syntax: ./rules/endpoint/event-log-cleared.yaml:14:5: Query operator expected. (KS176)

    .OUTPUTS
        System.Boolean by default; diagnostic objects with -PassThru.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Query')]
    [OutputType([bool], [System.Collections.Generic.List[object]])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Query', ValueFromPipeline)]
        [ValidateNotNullOrEmpty()][string[]]$Query,

        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [ValidateNotNullOrEmpty()][string[]]$Path,

        [string]$SourceLabel = 'query',
        [switch]$PassThru
    )

    begin {
        Install-LdoKustoLanguage | Out-Null
        $all = [System.Collections.Generic.List[object]]::new()
        $errorCount = 0
        $sources = [System.Collections.Generic.List[object]]::new()
    }

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            foreach ($p in $Path) {
                if (-not (Test-Path $p)) { throw "Test-LdoKqlSyntax: file not found: $p" }
                $sources.Add((Read-LdoKqlSource -Path $p))
            }
        }
        else {
            $i = 0
            foreach ($q in $Query) {
                $label = if ($Query.Count -gt 1) { "$SourceLabel[$i]" } else { $SourceLabel }
                $sources.Add([pscustomobject]@{ Label = $label; Text = $q; Line = 1; Column = 1; Block = @(0, 0) })
                $i++
            }
        }
    }

    end {
        foreach ($s in $sources) {
            $code = [Kusto.Language.KustoCode]::Parse($s.Text)
            foreach ($d in @($code.GetDiagnostics())) {
                $place = Get-LdoKqlDiagnosticPlace -Source $s -Offset $d.Start
                $item = [pscustomobject]@{
                    Source = $s.Label
                    Severity = "$($d.Severity)"
                    Code = $d.Code
                    Position = $d.Start
                    Line = $place.Line
                    Column = $place.Column
                    Message = $d.Message
                }
                $all.Add($item)
                $where = if ($null -ne $place.Line) { "$($s.Label):$($place.Line):$($place.Column)" } else { $s.Label }
                $said = "${where}: $($d.Message) ($($d.Code)$($place.Beside))"
                if ($item.Severity -eq 'Error') {
                    $errorCount++
                    Write-LdoLog -Level ERROR -Message "KQL syntax: $said"
                }
                else {
                    Write-LdoLog -Level WARN -Message "KQL $($item.Severity.ToLower()): $said"
                }
            }
        }

        if ($errorCount -eq 0) {
            Write-LdoLog -Level INFO -Message "KQL syntax: $($sources.Count) quer$(if ($sources.Count -eq 1) { 'y' } else { 'ies' }) parsed clean."
        }

        if ($PassThru) { return $all }
        return ($errorCount -eq 0)
    }
}

function Test-LdoDefenderHuntingQuery {
    <#
    .SYNOPSIS
        Validates a KQL query against the tenant's real advanced hunting schema.

    .DESCRIPTION
        Executes the query through Invoke-LdoDefenderHuntingQuery and reports pass or
        fail: a 400 from the service means the query references tables or columns the
        tenant's schema does not have (or is otherwise invalid), which offline parsing
        cannot know. The query runs verbatim by default; -AppendTake adds a trailing
        "| take 1" for queries that tolerate it (deliberately opt in, because appending
        an operator can interact badly with a query that already ends in one).

    .PARAMETER Query
        The KQL query to validate.

    .PARAMETER Timespan
        ISO 8601 lookback for the validation run. Defaults to PT1H: validation needs
        schema soundness, not data, so the scanned window stays minimal.

    .PARAMETER ApiVersion
        Graph API version. Defaults to v1.0.

    .PARAMETER AppendTake
        Append a trailing "| take 1" to the query before running it.

    .PARAMETER SourceLabel
        Label used in log messages.

    .EXAMPLE
        Test-LdoDefenderHuntingQuery -Query $kql -SourceLabel 'rules/identity/burst.yaml'

    .OUTPUTS
        System.Boolean
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Query,
        [string]$Timespan = 'PT1H',
        [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'v1.0',
        [switch]$AppendTake,
        [string]$SourceLabel = 'query'
    )

    $effective = if ($AppendTake) { "$Query`n| take 1" } else { $Query }

    try {
        Invoke-LdoDefenderHuntingQuery -Query $effective -Timespan $Timespan -ApiVersion $ApiVersion | Out-Null
        Write-LdoLog -Level SUCCESS -Message "Hunting validation: $SourceLabel ran clean against the tenant schema."
        return $true
    }
    catch {
        $detail = try { Get-LdoGraphErrorDetail -ErrorRecord $_ } catch { $_.Exception.Message }
        Write-LdoLog -Level ERROR -Message "Hunting validation: $SourceLabel failed: $detail"
        return $false
    }
}

function ConvertTo-LdoCanonicalDetectionRule {
    <#
    .SYNOPSIS
        Normalises analyst supplied detection rule values to their canonical Graph spellings.

    .DESCRIPTION
        Mirrors the value normalisation the terraform-msgraph-xdr-custom-detection-rules module
        applies at plan time, so the CI schema gate and Terraform never disagree: keys stay strict,
        values are forgiving. status, severity and isolation_type lowercase; frequency and
        technique ids uppercase; tactics resolve case and separator insensitively to the canonical
        ATT&CK spelling (including the British DefenceEvasion to the API's DefenseEvasion). Values
        that match nothing are left untouched for the schema to reject with the canonical list.

    .PARAMETER Rule
        The parsed rule (a PSCustomObject tree, for example from ConvertFrom-Json). Mutated in
        place and returned.

    .OUTPUTS
        System.Object. The normalised rule.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]$Rule
    )

    $tactics = @{
        collection = 'Collection'; commandandcontrol = 'CommandAndControl'
        credentialaccess = 'CredentialAccess'; defenceevasion = 'DefenseEvasion'
        defenseevasion = 'DefenseEvasion'; discovery = 'Discovery'; execution = 'Execution'
        exfiltration = 'Exfiltration'; impact = 'Impact'; initialaccess = 'InitialAccess'
        lateralmovement = 'LateralMovement'; persistence = 'Persistence'
        privilegeescalation = 'PrivilegeEscalation'; reconnaissance = 'Reconnaissance'
        resourcedevelopment = 'ResourceDevelopment'
    }

    if ($Rule.PSObject.Properties['status'] -and $Rule.status -is [string]) {
        $Rule.status = $Rule.status.ToLowerInvariant()
    }
    if ($Rule.PSObject.Properties['frequency'] -and $Rule.frequency -is [string]) {
        $Rule.frequency = $Rule.frequency.ToUpperInvariant()
    }

    $alert = if ($Rule.PSObject.Properties['alert']) { $Rule.alert } else { $null }
    if ($alert -and $alert -is [pscustomobject]) {
        if ($alert.PSObject.Properties['severity'] -and $alert.severity -is [string]) {
            $alert.severity = $alert.severity.ToLowerInvariant()
        }
        if ($alert.PSObject.Properties['mitre'] -and $alert.mitre) {
            foreach ($m in @($alert.mitre)) {
                if ($m -isnot [pscustomobject]) { continue }
                if ($m.PSObject.Properties['tactic'] -and $m.tactic -is [string]) {
                    $keyed = ($m.tactic -replace '[ _-]', '').ToLowerInvariant()
                    if ($tactics.ContainsKey($keyed)) { $m.tactic = $tactics[$keyed] }
                }
                if ($m.PSObject.Properties['techniques'] -and $m.techniques) {
                    $m.techniques = @(foreach ($t in @($m.techniques)) {
                            if ($t -is [string]) { $t.ToUpperInvariant() }
                            else {
                                if ($t.PSObject.Properties['technique'] -and $t.technique -is [string]) {
                                    $t.technique = $t.technique.ToUpperInvariant()
                                }
                                if ($t.PSObject.Properties['sub_techniques'] -and $t.sub_techniques) {
                                    $t.sub_techniques = @(foreach ($st in @($t.sub_techniques)) {
                                            if ($st -is [string]) { $st.ToUpperInvariant() } else { $st }
                                        })
                                }
                                $t
                            }
                        })
                }
            }
        }
    }

    $actions = if ($Rule.PSObject.Properties['automated_actions']) { $Rule.automated_actions } else { $null }
    if ($actions -and $actions.PSObject.Properties['isolate_devices'] -and $actions.isolate_devices) {
        foreach ($a in @($actions.isolate_devices)) {
            if ($a -and $a.PSObject.Properties['isolation_type'] -and $a.isolation_type -is [string]) {
                $a.isolation_type = $a.isolation_type.ToLowerInvariant()
            }
        }
    }

    return $Rule
}

function Test-LdoDetectionRuleFile {
    <#
    .SYNOPSIS
        Validates one detection rule YAML file: parse, optional JSON Schema, KQL syntax,
        optional remote hunting run.

    .DESCRIPTION
        The per-file gate behind Invoke-LdoDetectionGate. The file must parse as YAML;
        when a schema is supplied it must satisfy it (Test-Json); its query must parse
        as KQL offline, and a continuous rule's keep within the limits for running
        continuously (Test-LdoDetectionRule); and with -Remote it must also run clean
        against the tenant's advanced hunting schema. Every failure is logged with the file named; the result
        is a single boolean.

    .PARAMETER Path
        The rule YAML file.

    .PARAMETER SchemaPath
        Optional JSON Schema file (for example the terraform module's
        schema/custom-detection.schema.json).

    .PARAMETER Remote
        Also run the query against the tenant via runHuntingQuery
        (needs ThreatHunting.Read.All).

    .PARAMETER Timespan
        Lookback for the remote run. Defaults to PT1H.

    .PARAMETER HuntingApiVersion
        Graph API version for the remote run. Defaults to v1.0.

    .PARAMETER AppendTake
        Append "| take 1" to the remote validation query (opt in).

    .EXAMPLE
        Test-LdoDetectionRuleFile -Path ./custom-detections/identity/burst.yaml -SchemaPath ./schema/custom-detection.schema.json

    .OUTPUTS
        System.Boolean
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [string]$SchemaPath,
        [switch]$Remote,
        [string]$Timespan = 'PT1H',
        [ValidateSet('v1.0', 'beta')][string]$HuntingApiVersion = 'v1.0',
        [switch]$AppendTake
    )

    if (-not (Test-Path $Path)) { throw "Test-LdoDetectionRuleFile: file not found: $Path" }
    if ($SchemaPath -and -not (Test-Path $SchemaPath)) { throw "Test-LdoDetectionRuleFile: schema file not found: $SchemaPath" }

    $ok = $true

    try {
        $rule = ConvertFrom-LdoYaml -Path $Path
    }
    catch {
        Write-LdoLog -Level ERROR -Message "Detection rule: ${Path}: not parseable as YAML: $($_.Exception.Message)"
        return $false
    }

    if ($SchemaPath) {
        # Round trip through JSON for a uniform PSCustomObject tree, then normalise values the same
        # way the Terraform module does, so this gate and the plan never disagree about case.
        $canonical = ($rule | ConvertTo-Json -Depth 100) | ConvertFrom-Json
        $canonical = ConvertTo-LdoCanonicalDetectionRule -Rule $canonical
        $json = $canonical | ConvertTo-Json -Depth 100
        $schemaErrors = @()
        $valid = Test-Json -Json $json -SchemaFile $SchemaPath -ErrorAction SilentlyContinue -ErrorVariable schemaErrors
        if (-not $valid) {
            $ok = $false
            foreach ($e in $schemaErrors) {
                Write-LdoLog -Level ERROR -Message "Detection rule: ${Path}: schema violation: $($e.Exception.Message)"
            }
        }
    }

    # Property access under StrictMode must tolerate both hashtables (powershell-yaml)
    # and PSCustomObjects (yq path), and a missing query key.
    $query = $null
    if ($rule -is [System.Collections.IDictionary]) {
        if ($rule.Contains('query')) { $query = $rule['query'] }
    }
    elseif ($rule -and $rule.PSObject.Properties['query']) {
        $query = $rule.PSObject.Properties['query'].Value
    }

    if (-not $query) {
        Write-LdoLog -Level ERROR -Message "Detection rule: ${Path}: no query attribute found."
        return $false
    }

    # The rule's own path, so each diagnostic is placed at its line and column in the file.
    try {
        $parsed = Test-LdoKqlSyntax -Path $Path
    }
    catch {
        Write-LdoLog -Level ERROR -Message "Detection rule: ${Path}: the query could not be read: $($_.Exception.Message)"
        return $false
    }

    if (-not $parsed) {
        $ok = $false
    }
    else {
        # A continuous rule must also keep within the limits for running continuously.
        foreach ($note in @((Get-LdoDetectionRuleCheck -Path $Path).Notes)) {
            Write-LdoLog -Level ERROR -Message "Detection rule: ${Path}:$($note.Line):$($note.Column): $($note.Message)"
            $ok = $false
        }
    }
    if ($parsed -and $Remote) {
        if (-not (Test-LdoDefenderHuntingQuery -Query $query -Timespan $Timespan -ApiVersion $HuntingApiVersion -AppendTake:$AppendTake -SourceLabel $Path)) {
            $ok = $false
        }
    }

    return $ok
}

function Invoke-LdoDetectionGate {
    <#
    .SYNOPSIS
        Gates a directory of detection rule YAML files: schema, KQL syntax, and
        optionally the tenant's real hunting schema.

    .DESCRIPTION
        Walks every *.yaml / *.yml under the path (the analyst authored
        custom-detections/<category>/ layout), runs Test-LdoDetectionRuleFile on each,
        records a finding per file, and throws when any file fails, so CI blocks the
        change. This is the pull request rung of the detection validation ladder; the
        Terraform module repeats the field validation at plan and the remote validation
        in graph at apply.

    .PARAMETER Path
        Directory containing the rule files.

    .PARAMETER SchemaPath
        Optional JSON Schema applied to every file.

    .PARAMETER Remote
        Also run each query against the tenant via runHuntingQuery
        (needs ThreatHunting.Read.All).

    .PARAMETER Timespan
        Lookback for remote runs. Defaults to PT1H.

    .PARAMETER HuntingApiVersion
        Graph API version for remote runs. Defaults to v1.0.

    .PARAMETER AppendTake
        Append "| take 1" to remote validation queries (opt in).

    .PARAMETER SoftFail
        Log failures as warnings instead of throwing.

    .EXAMPLE
        Invoke-LdoDetectionGate -Path ./custom-detections -SchemaPath ./schema/custom-detection.schema.json

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [string]$SchemaPath,
        [switch]$Remote,
        [string]$Timespan = 'PT1H',
        [ValidateSet('v1.0', 'beta')][string]$HuntingApiVersion = 'v1.0',
        [switch]$AppendTake,
        [switch]$SoftFail
    )

    if (-not (Test-Path $Path)) { throw "Invoke-LdoDetectionGate: path not found: $Path" }

    $files = @(Get-ChildItem -Path $Path -Recurse -File | Where-Object { $_.Extension -in '.yaml', '.yml' } | Sort-Object FullName)
    if ($files.Count -eq 0) {
        Write-LdoLog -Level WARN -Message "Detection gate: no YAML rule files under $Path; nothing to validate."
        return
    }

    $failed = 0
    foreach ($f in $files) {
        $pass = Test-LdoDetectionRuleFile -Path $f.FullName -SchemaPath $SchemaPath -Remote:$Remote `
            -Timespan $Timespan -HuntingApiVersion $HuntingApiVersion -AppendTake:$AppendTake
        $status = if ($pass) { 'PASS' } else { $failed++; 'FAIL' }
        Add-LdoFinding -Tool 'detection-gate' -Target $f.FullName -Status $status `
            -Summary $(if ($pass) { 'schema + KQL clean' } else { 'validation failed (see log)' })
    }

    if ($failed -gt 0) {
        $message = "Detection gate: $failed of $($files.Count) rule file(s) failed validation."
        if ($SoftFail) {
            Write-LdoLog -Level WARN -Message "$message Continuing because SoftFail is set."
            return
        }
        throw $message
    }

    Write-LdoLog -Level SUCCESS -Message "Detection gate: all $($files.Count) rule file(s) passed."
}

# Continuous (NRT) rules -------------------------------------------------------------------------
# Microsoft's lists, as https://learn.microsoft.com/defender-xdr/custom-detection-rules and
# https://learn.microsoft.com/azure/azure-monitor/essentials/data-collection-transformations-structure
# give them in December 2026: Defender's tables, not Sentinel's. The ldo CLI's
# detections.continuous holds the same lists, and the shared detection-continuous.json pins both.
$script:ContinuousTables = @(
    'AlertEvidence', 'CloudAppEvents', 'DeviceEvents', 'DeviceFileCertificateInfo', 'DeviceFileEvents',
    'DeviceImageLoadEvents', 'DeviceInfo', 'DeviceLogonEvents', 'DeviceNetworkEvents', 'DeviceNetworkInfo',
    'DeviceProcessEvents', 'DeviceRegistryEvents', 'EmailAttachmentInfo', 'EmailEvents',
    'EmailPostDeliveryEvents', 'EmailUrlInfo', 'IdentityDirectoryEvents', 'IdentityLogonEvents',
    'IdentityQueryEvents', 'UrlClickEvents'
)
# The tabular operators that act on one row: print and datatable are on Microsoft's list too, but
# each starts a query, and a continuous rule starts with its table.
$script:ContinuousOperators = @('where', 'extend', 'project', 'parse', 'parse-kv', 'project-away', 'project-rename')
$script:ContinuousFunctions = @(
    # Bitwise and conversion.
    'binary_and', 'binary_or', 'binary_not', 'binary_shift_left', 'binary_shift_right', 'binary_xor',
    'tobool', 'todatetime', 'todouble', 'toreal', 'toguid', 'tohex', 'toint', 'tolong', 'tostring', 'totimespan',
    # Dates and times.
    'ago', 'datetime_add', 'datetime_diff', 'datetime_part', 'dayofmonth', 'dayofweek', 'dayofyear',
    'endofday', 'endofmonth', 'endofweek', 'endofyear', 'getmonth', 'monthofyear', 'getyear', 'hourofday',
    'make_datetime', 'make_timespan', 'now', 'startofday', 'startofmonth', 'startofweek', 'startofyear',
    'weekofyear',
    # Dynamic values and arrays, and addresses.
    'array_concat', 'array_length', 'bag_merge', 'bag_remove_keys', 'pack', 'pack_all', 'pack_array',
    'parse_json', 'parse_xml', 'zip', 'ipv4_is_in_range', 'ipv4_is_match', 'ipv4_is_private', 'parse_ipv4',
    'parse_ipv6',
    # Arithmetic and conditions. Microsoft lists iif, and its own example writes iff: the two are one
    # function.
    'abs', 'bin', 'floor', 'ceiling', 'exp', 'exp10', 'exp2', 'isfinite', 'isinf', 'isnan', 'log', 'log10',
    'log2', 'pow', 'round', 'sign', 'case', 'iif', 'iff', 'max_of', 'min_of',
    # Strings and types; columnifexists is listed among the operators.
    'base64_encodestring', 'base64_decodestring', 'countof', 'extract', 'extract_all', 'indexof', 'isempty',
    'isnotempty', 'replace', 'split', 'strcat', 'strcat_delim', 'strlen', 'substring', 'tolower', 'toupper',
    'hash_sha256', 'gettype', 'isnotnull', 'isnull', 'columnifexists'
)
# Kusto's operators that are not on the list, and what to write instead.
$script:ContinuousInstead = [ordered]@{
    'has_any' = 'has ... or has ...'
    'has_all' = 'has ... and has ...'
    'in~' = '=~ ... or =~ ..., or tolower(...) in (...)'
    '!in~' = '!~ ... and !~ ..., or tolower(...) !in (...)'
    'hasprefix' = 'startswith'
    '!hasprefix' = '!startswith'
    'hasprefix_cs' = 'startswith_cs'
    '!hasprefix_cs' = '!startswith_cs'
    'hassuffix' = 'endswith'
    '!hassuffix' = '!endswith'
    'hassuffix_cs' = 'endswith_cs'
    '!hassuffix_cs' = '!endswith_cs'
    'between' = '>= ... and <= ...'
    '!between' = '< ... or > ...'
}
# EmailEvents runs continuously without these two columns.
$script:ContinuousEmailColumns = @('LatestDeliveryAction', 'LatestDeliveryLocation')

function New-LdoKqlContinuousProblem {
    # Internal: a problem Offset characters into a query.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'It builds an object and changes nothing.')]
    [OutputType([pscustomobject])]
    param([int]$Offset, [string]$Rule, [string]$Message)

    [pscustomobject]@{ Offset = $Offset; Rule = $Rule; Message = $Message }
}

function Get-LdoKqlQueryStatement {
    # Internal: the query's statements, by their first tokens, and the one that is the query: the
    # first that is not a let, set or other, as the ldo CLI decides.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][Kusto.Language.KustoCode]$Code)

    $firsts = [System.Collections.Generic.List[object]]::new()
    foreach ($separated in $Code.Syntax.Statements) {
        $first = $separated.Element.GetFirstToken()
        if ($first -and "$($first.Kind)" -ne 'EndOfTextToken') { $firsts.Add($first) }
    }
    $query = $firsts | Where-Object { $_.Text -notin 'let', 'set', 'declare', 'alias', 'restrict' } | Select-Object -First 1
    [pscustomobject]@{ Firsts = $firsts.ToArray(); Query = $query }
}

function Find-LdoKqlSourceProblem {
    # Internal: a let before the query, and a query that does not start with a table on the list:
    # the Terraform module, too, reads the table from the text before the first |.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][pscustomobject]$Statements)

    foreach ($first in @($Statements.Firsts | Where-Object { $_.Text -ceq 'let' })) {
        New-LdoKqlContinuousProblem -Offset $first.TextStart -Rule 'continuous-let' -Message 'let: a continuous rule starts with its one table, so write the value into the query instead'
    }
    $table = $Statements.Query
    if ($table -and $table.Text -cnotin $script:ContinuousTables) {
        New-LdoKqlContinuousProblem -Offset $table.TextStart -Rule 'continuous-table' -Message "$($table.Text) is not one of the tables a continuous rule can read: put the rule on a schedule (frequency: PT1H) instead"
    }
}

function Find-LdoKqlOperatorProblem {
    # Internal: each operator off the list, after a | or opening a bracketed sub-query (mv-apply's
    # on (summarize ...)), but not one starting the query, which is no table; and each function off
    # the list, toscalar and materialize included.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Nodes)

    $allowed = $script:ContinuousOperators -join ', '
    foreach ($node in $Nodes) {
        if ($node -is [Kusto.Language.Syntax.QueryOperator]) {
            $first = $node.GetFirstToken()
            $before = $first.GetPreviousToken()
            if ($before -and "$($before.Kind)" -in 'BarToken', 'OpenParenToken' -and $first.Text -cnotin $script:ContinuousOperators) {
                New-LdoKqlContinuousProblem -Offset $first.TextStart -Rule 'continuous-operator' -Message "$($first.Text) is not one of the operators a continuous rule may use: $allowed"
            }
            continue
        }
        $name = $null
        if ($node -is [Kusto.Language.Syntax.FunctionCallExpression]) { $name = $node.Name.SimpleName; $at = $node.Name.TextStart }
        elseif ($node -is [Kusto.Language.Syntax.ToScalarExpression] -or $node -is [Kusto.Language.Syntax.MaterializeExpression]) {
            $name = $node.GetFirstToken().Text; $at = $node.TextStart
        }
        if ($name -and $name -cnotin $script:ContinuousFunctions) {
            New-LdoKqlContinuousProblem -Offset $at -Rule 'continuous-function' -Message "$name() is not one of the functions a continuous rule may use"
        }
    }
}

function Find-LdoKqlTokenProblem {
    # Internal: the operators to write another way, comments, a regular expression that is not a
    # quoted string written after matches regex, and EmailEvents' two latest delivery columns.
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Tokens,
        [AllowEmptyString()][string]$Table
    )

    $found = [System.Collections.Generic.List[object]]::new()
    $comments = [System.Collections.Generic.List[object]]::new()
    $regexes = [System.Collections.Generic.List[object]]::new()
    $columns = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Tokens.Count; $i++) {
        $token = $Tokens[$i]
        $kind = "$($token.Kind)"
        if ($kind.EndsWith('Keyword') -and $script:ContinuousInstead.Contains($token.Text)) {
            $found.Add((New-LdoKqlContinuousProblem -Offset $token.TextStart -Rule 'continuous-operator' -Message "$($token.Text) is not one of the operators a continuous rule may use: write $($script:ContinuousInstead[$token.Text]) instead"))
        }
        foreach ($comment in [regex]::Matches($token.Trivia, '//[^\r\n]*')) {
            $comments.Add((New-LdoKqlContinuousProblem -Offset ($token.TriviaStart + $comment.Index) -Rule 'continuous-comment' -Message 'a continuous rule may hold no comments: say it in the rule''s description instead'))
        }
        $next = if ($i + 1 -lt $Tokens.Count) { $Tokens[$i + 1] }
        if ($kind -eq 'MatchesRegexKeyword' -and $next) {
            if ("$($next.Kind)" -ne 'StringLiteralToken') {
                $regexes.Add((New-LdoKqlContinuousProblem -Offset $next.TextStart -Rule 'continuous-regex' -Message 'a continuous rule''s regular expression is written in the query, as a quoted string'))
            }
            elseif ($next.Text -match '^[hH]?@') {
                $regexes.Add((New-LdoKqlContinuousProblem -Offset $next.TextStart -Rule 'continuous-regex' -Message 'write the regular expression quoted, each backslash doubled ("\\d" for \d), not verbatim (@"..."), as Microsoft asks of a continuous rule'))
            }
        }
        if ($Table -ceq 'EmailEvents' -and $kind -eq 'IdentifierToken' -and $token.Text -cin $script:ContinuousEmailColumns) {
            $columns.Add((New-LdoKqlContinuousProblem -Offset $token.TextStart -Rule 'continuous-column' -Message "a continuous rule cannot read EmailEvents' $($token.Text)"))
        }
    }
    # In the ldo CLI's order, so that two problems at one place come out alike.
    $found; $comments; $regexes; $columns
}

function Get-LdoKqlContinuousProblem {
    # Internal: everything in Query a continuous rule may not do, in order, each placed by its line
    # and position in the query (both from 1), as the ldo CLI's detections.continuous places it.
    # Kusto.Language must be loaded (Install-LdoKustoLanguage).
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Query)

    $code = [Kusto.Language.KustoCode]::Parse($Query)
    $nodes = [System.Collections.Generic.List[object]]::new()
    $tokens = [System.Collections.Generic.List[object]]::new()
    $code.Syntax.WalkElements([System.Action[Kusto.Language.Syntax.SyntaxElement]] { param($element) $nodes.Add($element) })
    $code.Syntax.WalkTokens([System.Action[Kusto.Language.Syntax.SyntaxToken]] { param($token) $tokens.Add($token) })
    $statements = Get-LdoKqlQueryStatement -Code $code
    $table = if ($statements.Query) { $statements.Query.Text } else { '' }

    $found = @(
        Find-LdoKqlSourceProblem -Statements $statements
        Find-LdoKqlOperatorProblem -Nodes $nodes.ToArray()
        Find-LdoKqlTokenProblem -Tokens $tokens.ToArray() -Table $table
    )
    foreach ($problem in @($found | Sort-Object -Property Offset -Stable)) {
        $before = $Query.Substring(0, [Math]::Min($problem.Offset, $Query.Length))
        $line = $before.Split("`n").Count
        $column = $before.Length - $before.LastIndexOf("`n")
        New-LdoDetectionRuleNote -Line $line -Column $column -Rule $problem.Rule -Message $problem.Message
    }
}

function Get-LdoDetectionRuleCheck {
    # Internal: what checking one rule file finds, as the ldo CLI's detections.continuous
    # check_rule: whether it runs continuously, and each problem placed at its line and column in
    # the file. A file that cannot be read as a rule is one problem, said as Test-LdoYaml says it.
    # Kusto.Language must be loaded (Install-LdoKustoLanguage).
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Path)

    $result = [pscustomobject]@{ Continuous = $false; Notes = @() }
    try {
        $text = [System.IO.File]::ReadAllText($Path, [System.Text.UTF8Encoding]::new($false, $true))
    }
    catch {
        $result.Notes = @(New-LdoDetectionRuleNote -Line 1 -Column 1 -Rule 'rule-file' -Message $_.Exception.Message)
        return $result
    }
    $unreadable = @(Test-LdoYaml -Content $text | Where-Object Severity -EQ 'error') | Select-Object -First 1
    if ($unreadable) {
        $result.Notes = @(New-LdoDetectionRuleNote -Line $unreadable.Line -Column $unreadable.Column -Rule 'rule-file' -Message $unreadable.Message)
        return $result
    }
    $frequency = @(Get-LdoDetectionRuleValue -Text $text -Field frequency)
    if (-not ($frequency.Count -eq 1 -and $frequency[0] -is [string] -and $frequency[0].Trim().ToUpperInvariant() -ceq 'PT0S')) {
        return $result
    }
    $result.Continuous = $true
    $query = @(Get-LdoDetectionRuleValue -Text $text -Field query)
    if (-not ($query.Count -eq 1 -and $query[0] -is [string] -and $query[0].Trim())) {
        $key = Get-LdoYamlKeyLine -Text $text -Key 'frequency'
        $result.Notes = @(New-LdoDetectionRuleNote -Line $key -Column 1 -Rule 'rule-query' -Message 'the rule runs continuously, and has no query to check')
        return $result
    }
    $source = Get-LdoKqlQuerySource -Text $text -Query $query[0]
    $lines = $query[0].Split("`n").Count
    $result.Notes = @(foreach ($found in @(Get-LdoKqlContinuousProblem -Query $query[0])) {
            if ($null -ne $source.Block -and $found.Line -ge 1 -and $found.Line -le $lines) {
                New-LdoDetectionRuleNote -Line ($source.Block[0] + $found.Line) -Column ($source.Block[1] + $found.Column) -Rule $found.Rule -Message $found.Message
            }
            else {
                New-LdoDetectionRuleNote -Line $source.Line -Column $source.Column -Rule $found.Rule -Message "$($found.Message) (line $($found.Line), position $($found.Column) of the query)"
            }
        })
    return $result
}

function Get-LdoDetectionRuleValue {
    # Internal: a rule's top-level Field, read as YAML 1.2 reads it; nothing when the rule has no
    # such key, or is not a mapping.
    [OutputType([object])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Field)

    try {
        Get-LdoYamlValue -Content $Text -Field $Field
    }
    catch {
        if ($_.Exception.Message -notmatch '^nothing at ') { throw }
    }
}

function New-LdoDetectionRuleNote {
    # Internal: one problem, placed by its line and column in a query or a rule file.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'It builds an object and changes nothing.')]
    [OutputType([pscustomobject])]
    param([int]$Line, [int]$Column, [string]$Rule, [string]$Message)

    [pscustomobject]@{ Line = $Line; Column = $Column; Severity = 'error'; Rule = $Rule; Message = $Message }
}

function Get-LdoYamlKeyLine {
    # Internal: the line of a top-level Key in a rule's text, the last when it is given twice, as a
    # reader keeps the last; 1 when it is not there.
    [OutputType([int])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Key)

    $lines = $Text -split '\r\n|\r|\n'
    $found = 1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^$([regex]::Escape($Key))[ \t]*:(?=[ \t]|$)") { $found = $i + 1 }
    }
    return $found
}

function Test-LdoDetectionRule {
    <#
    .SYNOPSIS
        Checks custom detection rules offline: each continuous (NRT) rule against the limits
        Defender runs a rule continuously within.

    .DESCRIPTION
        A continuous rule (frequency: PT0S, near real time) runs on each event as it arrives, so
        Defender runs one only when its query works on one event at a time. Microsoft lists the
        limits, and each is checked here, reading the query with Kusto.Language: one table from
        its list, read first, as the Terraform module also requires (so no let before it); only
        the operators where, extend, project, parse, parse-kv, project-away and project-rename,
        and the functions Azure Monitor's transformations allow (so no summarize, join or union,
        and no has_any, has_all or in~, with what to write instead); no comments; a regular
        expression written in the query as a quoted string, not verbatim (@"..."); and not
        EmailEvents' LatestDeliveryLocation or LatestDeliveryAction.

        Each problem is returned, and logged as an error, with its file, line and column. A rule
        on a schedule may use all of KQL and is not checked. Nothing signs in.

        The twin of the ldo CLI's ldo xdr detections check: both meet the same shared cases.
        Test-LdoDetectionRuleFile, and so Invoke-LdoDetectionGate, fail a rule with a problem
        here as well.

    .PARAMETER Path
        Rule files, or folders of them (every .yaml and .yml file under each).

    .EXAMPLE
        Test-LdoDetectionRule -Path ./rules | Format-Table -AutoSize

    .EXAMPLE
        if (Test-LdoDetectionRule -Path ./rules/endpoint) { throw 'a continuous rule would not run continuously' }

    .OUTPUTS
        System.Management.Automation.PSCustomObject: File, Line, Column, Severity, Rule and
        Message for each problem.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][ValidateNotNullOrEmpty()][string[]]$Path
    )

    Install-LdoKustoLanguage | Out-Null
    $files = foreach ($item in $Path) {
        if (-not (Test-Path -LiteralPath $item)) { throw "Test-LdoDetectionRule: $item does not exist; name rule files or a folder of them." }
        if (Test-Path -LiteralPath $item -PathType Container) {
            Get-ChildItem -LiteralPath $item -Recurse -File | Where-Object { $_.Extension -in '.yaml', '.yml' } |
                Sort-Object FullName | ForEach-Object { Join-Path $item ([System.IO.Path]::GetRelativePath((Resolve-Path -LiteralPath $item).ProviderPath, $_.FullName)) }
        }
        else { $item }
    }
    $files = @($files | Select-Object -Unique)
    if ($files.Count -eq 0) { throw 'Test-LdoDetectionRule: there are no rule files to check; name rule files or a folder of them.' }

    $continuous = 0
    $errors = 0
    foreach ($file in $files) {
        $check = Get-LdoDetectionRuleCheck -Path $file
        if ($check.Continuous) { $continuous++ }
        foreach ($note in $check.Notes) {
            $errors++
            Write-LdoLog -Level ERROR -Message "Detection rule: ${file}:$($note.Line):$($note.Column): $($note.Message)"
            [pscustomobject]@{ File = $file; Line = $note.Line; Column = $note.Column; Severity = $note.Severity; Rule = $note.Rule; Message = $note.Message }
        }
    }
    $level = if ($errors) { 'ERROR' } else { 'SUCCESS' }
    Write-LdoLog -Level $level -Message "Detection rules: $($files.Count) rule file(s), $continuous continuous: $errors error(s)."
}

function Get-LdoCustomDetectionRule {
    <#
    .SYNOPSIS
        Lists or gets Microsoft Defender XDR custom detection rules through Microsoft Graph.

    .DESCRIPTION
        Wraps security/rules/detectionRules with the module's Graph auth and retry stack,
        following @odata.nextLink paging. On a 403 the log explains the two unlocks: app only
        callers need CustomDetection.Read.All or ReadWrite.All, and local Azure CLI callers need
        the tenant to admin consent the delegated CustomDetection permissions to the Azure CLI
        application (appId 04b07795-8ddb-461a-bbee-02f9e1bf7b46), since the CLI cannot request
        arbitrary Graph scopes itself.

    .PARAMETER Id
        Get a single rule by its id.

    .PARAMETER DisplayName
        Filter the listing to rules with this exact display name (client side).

    .PARAMETER ApiVersion
        Graph API version. Custom detection rules are beta only today, so beta is the default.

    .PARAMETER MaxRetries
        Maximum attempts per call. Defaults to 5.

    .EXAMPLE
        Get-LdoCustomDetectionRule

    .EXAMPLE
        Get-LdoCustomDetectionRule -DisplayName 'Mass file download by a single user'

    .OUTPUTS
        System.Object[]
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [string]$Id,
        [string]$DisplayName,
        [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'beta',
        [int]$MaxRetries = 5
    )

    $base = "https://graph.microsoft.com/$ApiVersion/security/rules/detectionRules"

    try {
        if ($Id) {
            return @(Invoke-LdoGraphRequest -Uri "$base/$([uri]::EscapeDataString($Id))" -MaxRetries $MaxRetries)
        }

        $all = @()
        $uri = $base
        while ($uri) {
            $resp = Invoke-LdoGraphRequest -Uri $uri -MaxRetries $MaxRetries
            # Guard the list shape: an unexpected or error-shaped 200 body without a value property
            # would throw under StrictMode and mask the real response, so treat it as no rows.
            if ($resp -and $resp.PSObject.Properties['value']) { $all += @($resp.value) }
            $uri = if ($resp -and $resp.PSObject.Properties['@odata.nextLink']) { $resp.'@odata.nextLink' } else { $null }
        }
    }
    catch {
        if ("$_" -match '(?i)forbidden|missing application scopes|authorization') {
            Write-LdoLog -Level ERROR -Message ('Graph refused the detection rules call. App only callers need CustomDetection.Read.All or CustomDetection.ReadWrite.All. For local Azure CLI use, the tenant must admin consent the delegated CustomDetection permissions to the Azure CLI application (appId 04b07795-8ddb-461a-bbee-02f9e1bf7b46); the CLI cannot request those scopes itself.')
        }
        throw
    }

    if ($DisplayName) {
        $all = @($all | Where-Object { $_.displayName -eq $DisplayName })
    }

    Write-LdoLog -Level INFO -Message "Fetched $($all.Count) custom detection rule(s)."
    return $all
}

function Export-LdoCustomDetectionRule {
    <#
    .SYNOPSIS
        Exports Defender XDR custom detection rules into the analyst YAML layout of
        terraform-msgraph-xdr-custom-detection-rules.

    .DESCRIPTION
        The brownfield half of detections as code: every rule in the tenant becomes one YAML file
        under <OutDir>/<category>/, where the category folder is the kebab case of the rule's
        first ATT&CK tactic (uncategorised when it has none). Graph camelCase converts to the
        module's snake_case authoring schema; the SERVER ASSIGNED rule id is kept in the file on
        purpose, because the Terraform module uses the id as the rule key, so terraform import
        addresses and every later plan line up (new rules authored by hand should omit id).
        Legacy shape rules (category, mitreTechniques, impactedAssets, responseActions, schedule
        period strings) are converted best endeavours, with anything unconvertible emitted as a
        TODO comment inside the file rather than silently dropped.

    .PARAMETER OutDir
        Root of the custom-detections layout to write into (created if missing).

    .PARAMETER Id
        Export a single rule by id.

    .PARAMETER DisplayName
        Export only rules with this exact display name.

    .PARAMETER ApiVersion
        Graph API version. Defaults to beta.

    .PARAMETER Force
        Overwrite files that already exist.

    .PARAMETER ExcludeId
        Leave the server assigned rule id out of the exported files. Use for BACKUPS and cross
        tenant portability, where the files should re-create rules as new instead of aligning with
        existing ones; without it the id is kept so terraform import addresses and plans line up.
        Remove-LdoDetectionRuleId strips ids from already exported files.

    .PARAMETER Format
        Yaml (default) writes the analyst YAML files with provenance and TODO comments; Json
        writes the same snake_case spec as .json (comments cannot travel in JSON, so export notes
        go to the log). JSON files are a conversion convenience and are not picked up by the
        Terraform module, which reads .yaml/.yml only.

    .EXAMPLE
        Export-LdoCustomDetectionRule -OutDir ./custom-detections

    .EXAMPLE
        Export-LdoCustomDetectionRule -OutDir ./exported -Format Json

    .OUTPUTS
        System.IO.FileInfo[]
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo[]], [object[]])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutDir,
        [string]$Id,
        [string]$DisplayName,
        [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'beta',
        [switch]$Force,
        [ValidateSet('Yaml', 'Json')][string]$Format = 'Yaml',
        [switch]$ExcludeId
    )

    $rules = Get-LdoCustomDetectionRule -Id $Id -DisplayName $DisplayName -ApiVersion $ApiVersion
    if (-not $rules) {
        Write-LdoLog -Level WARN -Message 'No custom detection rules to export.'
        return @()
    }

    $legacyPeriodMap = @{ '0' = 'PT0S'; '1H' = 'PT1H'; '3H' = 'PT3H'; '12H' = 'PT12H'; '24H' = 'PT24H' }
    $tactics = @(
        'Reconnaissance', 'ResourceDevelopment', 'InitialAccess', 'Execution', 'Persistence',
        'PrivilegeEscalation', 'DefenseEvasion', 'CredentialAccess', 'Discovery', 'LateralMovement',
        'Collection', 'CommandAndControl', 'Exfiltration', 'Impact'
    )
    $groupNames = @{
        accounts = 'accounts'; amazonResources = 'amazon_resources'; azureResources = 'azure_resources'
        cloudApplications = 'cloud_applications'; dns = 'dns'; files = 'files'
        googleCloudResources = 'google_cloud_resources'; hosts = 'hosts'; ips = 'ips'
        mailClusters = 'mail_clusters'; mailMessages = 'mail_messages'; mailboxes = 'mailboxes'
        oAuthApplications = 'oauth_applications'; processes = 'processes'
        registryValues = 'registry_values'; securityGroups = 'security_groups'; urls = 'urls'
    }
    $actionNames = @{
        allowFiles = 'allow_files'; blockFiles = 'block_files'
        collectInvestigationPackages = 'collect_investigation_packages'; disableUsers = 'disable_users'
        forceUserPasswordResets = 'force_user_password_resets'; hardDeleteEmails = 'hard_delete_emails'
        initiateInvestigations = 'initiate_investigations'; isolateDevices = 'isolate_devices'
        markUsersAsCompromised = 'mark_users_as_compromised'
        moveEmailsToDeletedItems = 'move_emails_to_deleted_items'; moveEmailsToInbox = 'move_emails_to_inbox'
        moveEmailsToJunk = 'move_emails_to_junk'; restrictAppExecutions = 'restrict_app_executions'
        runAntivirusScans = 'run_antivirus_scans'; softDeleteEmails = 'soft_delete_emails'
        stopAndQuarantineFiles = 'stop_and_quarantine_files'
    }

    function ConvertTo-SnakeKey {
        param([string]$Name)
        if ($Name -eq 'oAuthAppIdColumn') { return 'oauth_app_id_column' }
        return ([regex]::Replace($Name, '(?<=[a-z0-9])([A-Z])', '_$1')).ToLowerInvariant()
    }

    function ConvertTo-SnakeItem {
        param($Items)
        $converted = @(foreach ($it in @($Items)) {
                $out = [ordered]@{}
                foreach ($p in $it.PSObject.Properties) {
                    if ($p.Name.StartsWith('@') -or $null -eq $p.Value -or "$($p.Value)" -eq '') { continue }
                    $out[(ConvertTo-SnakeKey -Name $p.Name)] = $p.Value
                }
                if ($out.Count -gt 0) { $out }
            })
        # The unary comma keeps single item results as arrays through the function return, so
        # mapping groups always emit as YAML sequences, never collapsed to a lone map.
        return , $converted
    }

    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    $written = @()

    foreach ($rule in $rules) {
        $todos = @()
        $template = $rule.detectionAction.alertTemplate

        $spec = [ordered]@{}
        if (-not $ExcludeId) { $spec.id = "$($rule.id)" }
        $spec.display_name = $rule.displayName
        if ($rule.PSObject.Properties['description'] -and $rule.description) { $spec.description = $rule.description }

        $spec.status = if ($rule.PSObject.Properties['status'] -and $rule.status) { "$($rule.status)" }
        elseif ($rule.PSObject.Properties['isEnabled'] -and -not $rule.isEnabled) { 'disabled' } else { 'enabled' }

        $freq = if ($rule.schedule.PSObject.Properties['frequency'] -and $rule.schedule.frequency) { "$($rule.schedule.frequency)" } else { $null }
        if (-not $freq) {
            $period = if ($rule.schedule.PSObject.Properties['period']) { "$($rule.schedule.period)" } else { '' }
            $freq = $legacyPeriodMap[$period]
            if (-not $freq) {
                $freq = 'PT24H'
                $todos += "legacy schedule period '$period' has no mapping; defaulted to PT24H, review."
            }
        }
        $spec.frequency = $freq
        $spec.query = $rule.queryCondition.queryText

        $alert = [ordered]@{}
        if ($template.PSObject.Properties['title'] -and $template.title) { $alert.title = $template.title }
        if ($template.PSObject.Properties['description'] -and $template.description) { $alert.description = $template.description }
        $alert.severity = "$($template.severity)"
        if ($template.PSObject.Properties['recommendedActions'] -and $template.recommendedActions) {
            $alert.recommended_actions = $template.recommendedActions
        }

        $mitre = @()
        if ($template.PSObject.Properties['tactics'] -and $template.tactics) {
            foreach ($t in @($template.tactics)) {
                $entry = [ordered]@{ tactic = "$($t.tactic)" }
                if ($t.PSObject.Properties['techniques'] -and $t.techniques) {
                    $entry.techniques = @(foreach ($q in @($t.techniques)) {
                            if ($q.PSObject.Properties['subTechniques'] -and $q.subTechniques) {
                                [ordered]@{ technique = "$($q.technique)"; sub_techniques = @($q.subTechniques) }
                            }
                            else { "$($q.technique)" }
                        })
                }
                $mitre += , $entry
            }
        }
        elseif ($template.PSObject.Properties['category'] -and $template.category) {
            $legacyTechniques = if ($template.PSObject.Properties['mitreTechniques']) { @($template.mitreTechniques) } else { @() }
            if ($tactics -contains "$($template.category)") {
                $entry = [ordered]@{ tactic = "$($template.category)" }
                if ($legacyTechniques.Count -gt 0) { $entry.techniques = $legacyTechniques }
                $mitre += , $entry
            }
            else {
                $todos += "legacy category '$($template.category)' is not an ATT&CK tactic; techniques not carried: $($legacyTechniques -join ', ')."
            }
        }
        if ($mitre.Count -gt 0) { $alert.mitre = $mitre }

        if ($template.PSObject.Properties['customDetails'] -and $template.customDetails) {
            $details = [ordered]@{}
            foreach ($p in $template.customDetails.PSObject.Properties) {
                if (-not $p.Name.StartsWith('@')) { $details[$p.Name] = $p.Value }
            }
            if ($details.Count -gt 0) { $alert.custom_details = $details }
        }

        if ($template.PSObject.Properties['entityMappings'] -and $template.entityMappings) {
            $mappings = [ordered]@{}
            foreach ($p in $template.entityMappings.PSObject.Properties) {
                if ($p.Name.StartsWith('@') -or $null -eq $p.Value) { continue }
                $snakeGroup = if ($groupNames.ContainsKey($p.Name)) { $groupNames[$p.Name] } else { ConvertTo-SnakeKey -Name $p.Name }
                $items = ConvertTo-SnakeItem -Items $p.Value
                if ($items.Count -gt 0) { $mappings[$snakeGroup] = $items }
            }
            if ($mappings.Count -gt 0) { $alert.entity_mappings = $mappings }
        }
        elseif ($template.PSObject.Properties['impactedAssets'] -and $template.impactedAssets) {
            $todos += "legacy impactedAssets not converted (the module uses entity_mappings); review: $((@($template.impactedAssets) | ForEach-Object { $_.'@odata.type' }) -join ', ')."
        }

        $spec.alert = $alert

        $scope = if ($rule.detectionAction.PSObject.Properties['organizationalScope']) { $rule.detectionAction.organizationalScope } else { $null }
        if ($scope) {
            # Wrapped in @() because an if expression unrolls a single element output to a scalar.
            $groups = @(if ($scope.PSObject.Properties['deviceGroups'] -and $scope.deviceGroups) { $scope.deviceGroups }
                elseif ($scope.PSObject.Properties['scopeNames'] -and $scope.scopeNames) { $scope.scopeNames })
            if ($groups.Count -gt 0) { $spec.device_groups = $groups }
        }

        if ($rule.detectionAction.PSObject.Properties['automatedActions'] -and $rule.detectionAction.automatedActions) {
            $actions = [ordered]@{}
            foreach ($p in $rule.detectionAction.automatedActions.PSObject.Properties) {
                if ($p.Name.StartsWith('@') -or $null -eq $p.Value -or @($p.Value).Count -eq 0) { continue }
                $snakeAction = if ($actionNames.ContainsKey($p.Name)) { $actionNames[$p.Name] } else { ConvertTo-SnakeKey -Name $p.Name }
                $items = ConvertTo-SnakeItem -Items $p.Value
                if ($items.Count -gt 0) { $actions[$snakeAction] = $items }
            }
            if ($actions.Count -gt 0) {
                $spec.automated_actions = $actions
                $todos += 'rule carries automated_actions: the module call needs allow_automated_actions = true.'
            }
        }
        elseif ($rule.detectionAction.PSObject.Properties['responseActions'] -and $rule.detectionAction.responseActions) {
            $todos += 'legacy responseActions not converted (the module uses automated_actions); review the original rule.'
        }

        $category = 'uncategorised'
        if ($mitre.Count -gt 0) {
            $category = ([regex]::Replace("$($mitre[0].tactic)", '(?<=[a-z0-9])([A-Z])', '-$1')).ToLowerInvariant()
        }

        $slug = ($rule.displayName -replace '[^A-Za-z0-9]+', '-').Trim('-').ToLowerInvariant()
        if (-not $slug) { $slug = "rule-$($rule.id)" }

        $dir = Join-Path $OutDir $category
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $ext = if ($Format -eq 'Json') { 'json' } else { 'yaml' }
        $file = Join-Path $dir "$slug.$ext"

        if ((Test-Path $file) -and -not $Force) {
            Write-LdoLog -Level WARN -Message "Skipping existing file $file (use -Force to overwrite)."
            continue
        }

        if ($Format -eq 'Json') {
            # JSON carries no comments, so export notes go to the log instead of the file.
            foreach ($t in $todos) { Write-LdoLog -Level WARN -Message "Export note for ${file}: $t" }
            Set-Content -Path $file -Value ($spec | ConvertTo-Json -Depth 100)
            Write-LdoLog -Level SUCCESS -Message "Exported '$($rule.displayName)' to $file"
            $written += Get-Item $file
            continue
        }

        $header = @(
            '# yaml-language-server: $schema=https://raw.githubusercontent.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules/main/schema/custom-detection.schema.json'
            '#'
            "# Exported from Microsoft Defender XDR by Export-LdoCustomDetectionRule on $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z."
        )
        if (-not $ExcludeId) {
            $header += @(
                '# The id is the server assigned rule id, kept on purpose: the Terraform module keys rules by'
                '# id, so terraform import addresses and later plans line up. New rules authored by hand'
                '# should omit id. Review this file before committing.'
            )
        }
        foreach ($t in $todos) { $header += "# TODO(export): $t" }

        $yaml = ($header -join "`n") + "`n" + (ConvertTo-LdoYaml -InputObject $spec)
        Set-Content -Path $file -Value $yaml -NoNewline
        Write-LdoLog -Level SUCCESS -Message "Exported '$($rule.displayName)' to $file"
        $written += Get-Item $file
    }

    Write-LdoLog -Level INFO -Message "Exported $($written.Count) of $(@($rules).Count) rule(s) to $OutDir."
    return $written
}

function Remove-LdoDetectionRuleId {
    <#
    .SYNOPSIS
        Strips the server assigned id from exported detection rule files.

    .DESCRIPTION
        Exported rules keep the server assigned id so terraform import lines up; a BACKUP meant to
        re-create rules as new (in this tenant or another) must not carry it. This removes the top
        level id from every rule file under a path: YAML files by precise text surgery (only a
        column zero id: line goes, comments and formatting stay), JSON files by rewriting the
        object without id. Files without an id are left untouched.

    .PARAMETER Path
        A rule file, or a directory walked recursively for *.yaml, *.yml and *.json.

    .PARAMETER Backup
        Write a .bak copy beside each file before changing it.

    .EXAMPLE
        Remove-LdoDetectionRuleId -Path ./exported-rules -Backup

    .OUTPUTS
        System.IO.FileInfo[]. The files that were changed.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo[]])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [switch]$Backup
    )

    if (-not (Test-Path $Path)) { throw "Remove-LdoDetectionRuleId: path not found: $Path" }

    # Wrapped in @() because an if expression unrolls a single element output to a scalar.
    $files = @(if (Test-Path $Path -PathType Container) {
            Get-ChildItem -Path $Path -Recurse -File | Where-Object { $_.Extension -in '.yaml', '.yml', '.json' }
        }
        else { Get-Item $Path })

    $changed = @()
    foreach ($f in $files) {
        if ($f.Extension -eq '.json') {
            $obj = Get-Content -Raw $f.FullName | ConvertFrom-Json
            if (-not $obj.PSObject.Properties['id']) { continue }
            if ($Backup) { Copy-Item $f.FullName "$($f.FullName).bak" -Force }
            $obj.PSObject.Properties.Remove('id')
            Set-Content -Path $f.FullName -Value ($obj | ConvertTo-Json -Depth 100)
        }
        else {
            $raw = Get-Content -Raw $f.FullName
            $stripped = [regex]::Replace($raw, '(?m)^id:[^\r\n]*\r?\n', '')
            if ($stripped -eq $raw) { continue }
            if ($Backup) { Copy-Item $f.FullName "$($f.FullName).bak" -Force }
            Set-Content -Path $f.FullName -Value $stripped -NoNewline
        }
        Write-LdoLog -Level SUCCESS -Message "Removed the rule id from $($f.FullName)"
        $changed += Get-Item $f.FullName
    }

    Write-LdoLog -Level INFO -Message "Removed ids from $($changed.Count) of $($files.Count) file(s)."
    return $changed
}

function ConvertTo-LdoDetectionRuleBody {
    <#
    .SYNOPSIS
        Converts an analyst detection rule (YAML or object) into the Graph detectionRules
        request body.

    .DESCRIPTION
        A standalone PowerShell port of the terraform-msgraph-xdr-custom-detection-rules
        normaliser, so tooling can build the exact JSON the module would send: values
        canonicalised (ConvertTo-LdoCanonicalDetectionRule), snake_case keys converted to the
        Graph camelCase shape (entity mapping groups and columns, automated action groups,
        oAuth specials), alert title and description defaulted from the rule, and only the FIRST
        authored MITRE tactic sent (the live service rejects more than one). extra_body merges
        over the generated body last.

    .PARAMETER Path
        A rule YAML file (parsed with ConvertFrom-LdoYaml). The file name becomes the rule id
        when the file sets none.

    .PARAMETER Rule
        A parsed rule object (hashtable or PSCustomObject tree) instead of a file.

    .PARAMETER Id
        Rule id override. Wins over the rule's own id and the file name.

    .EXAMPLE
        ConvertTo-LdoDetectionRuleBody -Path ./custom-detections/identity/burst.yaml | ConvertTo-Json -Depth 20

    .OUTPUTS
        System.Collections.Specialized.OrderedDictionary. The Graph request body.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Rule')]$Rule,
        [string]$Id
    )

    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        if (-not (Test-Path $Path)) { throw "ConvertTo-LdoDetectionRuleBody: file not found: $Path" }
        $Rule = ConvertFrom-LdoYaml -Path $Path
    }

    # Round trip through JSON for a uniform PSCustomObject tree, then canonicalise values the same
    # way the Terraform module does.
    $r = ($Rule | ConvertTo-Json -Depth 100) | ConvertFrom-Json
    $r = ConvertTo-LdoCanonicalDetectionRule -Rule $r

    # Resolve the id only after the round trip: $r is reliably a PSCustomObject, so .id surfaces
    # whether ConvertFrom-LdoYaml returned a hashtable (mikefarah yq) or a PSCustomObject. Reading id
    # off the raw parse would miss a dictionary key. An explicit -Id wins; then the rule's own id
    # (the exporter keeps it so terraform import lines up); then, only for -Path, the file name.
    if (-not $Id -and $r.PSObject.Properties['id'] -and $r.id) { $Id = "$($r.id)" }
    if (-not $Id -and $PSCmdlet.ParameterSetName -eq 'Path') { $Id = [System.IO.Path]::GetFileNameWithoutExtension($Path) }
    if (-not $Id) { throw 'ConvertTo-LdoDetectionRuleBody: no rule id (set id in the rule, pass -Id, or use -Path so the file name applies).' }

    $groupNames = @{
        accounts = 'accounts'; amazon_resources = 'amazonResources'; azure_resources = 'azureResources'
        cloud_applications = 'cloudApplications'; dns = 'dns'; files = 'files'
        google_cloud_resources = 'googleCloudResources'; hosts = 'hosts'; ips = 'ips'
        mail_clusters = 'mailClusters'; mail_messages = 'mailMessages'; mailboxes = 'mailboxes'
        oauth_applications = 'oAuthApplications'; processes = 'processes'
        registry_values = 'registryValues'; security_groups = 'securityGroups'; urls = 'urls'
    }
    $actionNames = @{
        allow_files = 'allowFiles'; block_files = 'blockFiles'
        collect_investigation_packages = 'collectInvestigationPackages'; disable_users = 'disableUsers'
        force_user_password_resets = 'forceUserPasswordResets'; hard_delete_emails = 'hardDeleteEmails'
        initiate_investigations = 'initiateInvestigations'; isolate_devices = 'isolateDevices'
        mark_users_as_compromised = 'markUsersAsCompromised'
        move_emails_to_deleted_items = 'moveEmailsToDeletedItems'; move_emails_to_inbox = 'moveEmailsToInbox'
        move_emails_to_junk = 'moveEmailsToJunk'; restrict_app_executions = 'restrictAppExecutions'
        run_antivirus_scans = 'runAntivirusScans'; soft_delete_emails = 'softDeleteEmails'
        stop_and_quarantine_files = 'stopAndQuarantineFiles'
    }

    function ConvertTo-CamelKey {
        param([string]$Name)
        if ($Name -eq 'oauth_app_id_column') { return 'oAuthAppIdColumn' }
        $parts = $Name -split '_'
        $head = $parts[0]
        $tail = @($parts | Select-Object -Skip 1 | ForEach-Object {
                if ($_.Length -gt 0) { $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) }
            })
        return ($head + ($tail -join ''))
    }

    function ConvertTo-CamelItem {
        param($Items)
        $converted = @(foreach ($it in @($Items)) {
                $out = [ordered]@{}
                foreach ($p in $it.PSObject.Properties) {
                    if ($null -eq $p.Value) { continue }
                    $out[(ConvertTo-CamelKey -Name $p.Name)] = $p.Value
                }
                if ($out.Count -gt 0) { $out }
            })
        return , $converted
    }

    $alert = if ($r.PSObject.Properties['alert']) { $r.alert } else { $null }

    $template = [ordered]@{}
    $template.title = if ($alert -and $alert.PSObject.Properties['title'] -and $alert.title) { $alert.title }
    elseif ($r.PSObject.Properties['display_name'] -and $r.display_name) { $r.display_name } else { $Id }
    $template.description = if ($alert -and $alert.PSObject.Properties['description'] -and $alert.description) { $alert.description }
    elseif ($r.PSObject.Properties['description'] -and $r.description) { $r.description } else { $template.title }
    $template.severity = if ($alert -and $alert.PSObject.Properties['severity'] -and $alert.severity) { $alert.severity } else { 'medium' }
    if ($alert -and $alert.PSObject.Properties['recommended_actions'] -and $alert.recommended_actions) {
        $template.recommendedActions = $alert.recommended_actions
    }
    if ($alert -and $alert.PSObject.Properties['custom_details'] -and $alert.custom_details) {
        $details = [ordered]@{}
        foreach ($p in $alert.custom_details.PSObject.Properties) { $details[$p.Name] = $p.Value }
        if ($details.Count -gt 0) { $template.customDetails = $details }
    }

    if ($alert -and $alert.PSObject.Properties['mitre'] -and $alert.mitre) {
        # Only the first authored tactic goes to the API (live 400 on more than one).
        $m = @($alert.mitre)[0]
        $entry = [ordered]@{ tactic = "$($m.tactic)" }
        if ($m.PSObject.Properties['techniques'] -and $m.techniques) {
            $entry.techniques = @(foreach ($t in @($m.techniques)) {
                    if ($t -is [string]) { [ordered]@{ technique = $t } }
                    else {
                        $q = [ordered]@{ technique = "$($t.technique)" }
                        if ($t.PSObject.Properties['sub_techniques'] -and $t.sub_techniques) {
                            $q.subTechniques = @($t.sub_techniques)
                        }
                        $q
                    }
                })
        }
        $template.tactics = @($entry)
    }

    if ($alert -and $alert.PSObject.Properties['entity_mappings'] -and $alert.entity_mappings) {
        $mappings = [ordered]@{}
        foreach ($p in $alert.entity_mappings.PSObject.Properties) {
            if ($null -eq $p.Value) { continue }
            $graphGroup = if ($groupNames.ContainsKey($p.Name)) { $groupNames[$p.Name] } else { ConvertTo-CamelKey -Name $p.Name }
            $items = ConvertTo-CamelItem -Items $p.Value
            if ($items.Count -gt 0) { $mappings[$graphGroup] = $items }
        }
        if ($mappings.Count -gt 0) { $template.entityMappings = $mappings }
    }

    $detectionAction = [ordered]@{ alertTemplate = $template }

    if ($r.PSObject.Properties['device_groups'] -and $r.device_groups) {
        $detectionAction.organizationalScope = [ordered]@{ deviceGroups = @($r.device_groups) }
    }

    if ($r.PSObject.Properties['automated_actions'] -and $r.automated_actions) {
        $actions = [ordered]@{}
        foreach ($p in $r.automated_actions.PSObject.Properties) {
            if ($null -eq $p.Value) { continue }
            $graphAction = if ($actionNames.ContainsKey($p.Name)) { $actionNames[$p.Name] } else { ConvertTo-CamelKey -Name $p.Name }
            $items = ConvertTo-CamelItem -Items $p.Value
            if ($items.Count -gt 0) { $actions[$graphAction] = $items }
        }
        if ($actions.Count -gt 0) { $detectionAction.automatedActions = $actions }
    }

    $body = [ordered]@{
        id = "$Id"
        displayName = if ($r.PSObject.Properties['display_name'] -and $r.display_name) { $r.display_name } else { "$Id" }
        status = if ($r.PSObject.Properties['status'] -and $r.status) { "$($r.status)" } else { 'enabled' }
        queryCondition = [ordered]@{ queryText = "$($r.query)" }
        schedule = [ordered]@{ frequency = if ($r.PSObject.Properties['frequency'] -and $r.frequency) { "$($r.frequency)" } else { 'PT24H' } }
    }
    if ($r.PSObject.Properties['description'] -and $r.description) { $body.description = $r.description }
    $body.detectionAction = $detectionAction

    if ($r.PSObject.Properties['extra_body'] -and $r.extra_body) {
        foreach ($p in $r.extra_body.PSObject.Properties) { $body[$p.Name] = $p.Value }
    }

    return $body
}

function Test-LdoDetectionRuleDeployment {
    <#
    .SYNOPSIS
        Preflights a detection rule against the live API: create a disabled marker copy, then
        delete it.

    .DESCRIPTION
        Graph has no dry run for detection rules, so this is the only way to catch the
        create-time-only rejections (single tactic, mandatory entity combinations, asset entity
        requirement, device group existence) before Terraform runs: the rule converts through
        ConvertTo-LdoDetectionRuleBody, deploys under a random preflight id with status FORCED to
        disabled and a marked display name, and is deleted immediately on success. Deletion is
        eventually consistent server side, so a delete timeout or 404 is treated as clean; any
        other delete failure warns with the preflight id named for later cleanup (the rule is
        disabled, so a leftover is inert).

        QUOTA WARNING: the detection rules API enforces an hourly quota per tenant and app
        (roughly 300 calls per hour observed live). Use this for spot checks on new or gnarly
        rules, not as a bulk gate; the offline gate (Invoke-LdoDetectionGate) and the Terraform
        module's in graph validation remain the bulk path.

    .PARAMETER Path
        A rule YAML file to preflight.

    .PARAMETER Rule
        A parsed rule object instead of a file.

    .PARAMETER Body
        A pre built Graph body (from ConvertTo-LdoDetectionRuleBody); id, displayName and status
        are still overridden with the preflight markers.

    .PARAMETER ApiVersion
        Graph API version. Defaults to beta (the rules API is beta only today).

    .PARAMETER KeepRule
        Leave the disabled preflight rule in place for inspection instead of deleting it.

    .PARAMETER SourceLabel
        Label used in log messages. Defaults to the file path or the rule id.

    .EXAMPLE
        Test-LdoDetectionRuleDeployment -Path ./custom-detections/identity/burst.yaml

    .OUTPUTS
        System.Boolean
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Rule')]$Rule,
        [Parameter(Mandatory, ParameterSetName = 'Body')]$Body,
        [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'beta',
        [switch]$KeepRule,
        [string]$SourceLabel
    )

    $built = switch ($PSCmdlet.ParameterSetName) {
        'Path' {
            if (-not $SourceLabel) { $SourceLabel = $Path }
            ConvertTo-LdoDetectionRuleBody -Path $Path
        }
        # The preflight replaces the id with its own marker, so a placeholder satisfies the
        # converter's id requirement for object input.
        'Rule' { ConvertTo-LdoDetectionRuleBody -Rule $Rule -Id 'preflight' }
        'Body' { $Body }
    }
    if (-not $SourceLabel) { $SourceLabel = "$($built.id)" }

    $preflightId = 'ldo-preflight-' + ( -join ((1..8) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }))
    $built.id = $preflightId
    $built.displayName = "[LDO preflight] $($built.displayName)"
    $built.status = 'disabled'

    Write-LdoLog -Level INFO -Message "Preflighting ${SourceLabel} as $preflightId (disabled)."

    try {
        Invoke-LdoGraphRequest -Method Post -Uri "https://graph.microsoft.com/$ApiVersion/security/rules/detectionRules" `
            -Body $built | Out-Null
    }
    catch {
        $detail = try { Get-LdoGraphErrorDetail -ErrorRecord $_ } catch { $_.Exception.Message }
        Write-LdoLog -Level ERROR -Message "Preflight: ${SourceLabel} was rejected by the API: $detail"
        return $false
    }

    Write-LdoLog -Level SUCCESS -Message "Preflight: ${SourceLabel} deploys clean."

    if ($KeepRule) {
        Write-LdoLog -Level WARN -Message "Preflight rule $preflightId kept (disabled); delete it when done."
        return $true
    }

    try {
        Invoke-LdoGraphRequest -Method Delete -Uri "https://graph.microsoft.com/$ApiVersion/security/rules/detectionRules/$preflightId" | Out-Null
        Write-LdoLog -Level INFO -Message "Preflight rule $preflightId deleted."
    }
    catch {
        # Deletion is eventually consistent (proven live: accepted deletes stay readable for many
        # minutes); a 404 means it is already gone. Anything else leaves an inert disabled rule.
        if ("$_" -match '(?i)not\s*found|404') {
            Write-LdoLog -Level INFO -Message "Preflight rule $preflightId already gone."
        }
        else {
            Write-LdoLog -Level WARN -Message "Preflight rule $preflightId could not be deleted now (deletion lags server side); it is disabled and inert, clean it up later: $_"
        }
    }

    return $true
}
