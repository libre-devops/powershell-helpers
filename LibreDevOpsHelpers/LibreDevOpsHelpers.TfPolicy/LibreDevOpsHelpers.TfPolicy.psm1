Set-StrictMode -Version Latest
# An error stops these functions whatever the caller has chosen: passed over, it could look like a pass.
$ErrorActionPreference = 'Stop'

# Where HashiCorp publishes tfpolicy, and what it says the newest release is.
$script:TfPolicyReleases = 'https://releases.hashicorp.com/tfpolicy'
$script:TfPolicyLatest = 'https://api.releases.hashicorp.com/v1/releases/tfpolicy/latest'

# The blocks that are policies, whose conditions the tests have to prove.
$script:TfPolicyBlocks = @('resource_policy', 'module_policy', 'provider_policy')

# The blocks of a test file that are mocks.
$script:TfPolicyMocks = @('resource', 'data', 'module', 'provider')

# What Invoke-LdoTfPolicyLint checks. tfpolicy accepts most of these faults.
$script:TfPolicyRules = [ordered]@{
    enforce_missing = 'a policy has an enforce block, or it does nothing'
    error_message_missing = 'an enforce block has an error_message, or whoever it stops is not told why'
    enforcement_level_missing = 'a policy says its enforcement_level, which is mandatory when left out'
    provider_missing = 'a file with resource or provider policies says which providers they are for'
    provider_version_open = 'a provider has a source, and a version with a lowest and a highest'
    input_incomplete = 'an input has a type, a description and a default'
    name_not_snake_case = 'policies, inputs, locals and mocks are named in snake_case'
    targets_missing = 'a test file says which policies it tests, or every policy in the folder judges it'
    target_unknown = 'a target is the whole name of a policy file, because a folder or part of a name matches too'
    mock_repeated = 'two mocks of the same type in a file do not share a name'
    mock_never_runs = 'a mock that expects a failure is not skipped, or it is never judged'
    file_not_read = 'a policy or test file is HCL and has the exact ending, or it is passed over'
    file_unreadable = 'a policy or test file is HCL that can be read'
}

# The parts of HCL the reader below steps over or stops at. HclBlank is what may stand between the
# parts of a line, HclStringText what may stand in a string, which ends on the line it starts on.
$script:HclSpace = [regex]'\G(?:\s+|(?:#|//)[^\n]*|/\*[\s\S]*?\*/)+'
$script:HclBlank = [regex]'\G(?:[ \t]|/\*[\s\S]*?\*/)*'
$script:HclName = [regex]'\G[\p{L}_][\p{L}\p{Nd}_-]*'
$script:HclStringText = [regex]'\G(?:[^"\\$%\r\n]|\\[^\r\n]|\$\$\{|%%\{|\$(?!\{)|%(?!\{))+'
$script:HclPlain = [regex]'\G(?:[^"#/<()\[\]{}\r\n]|/(?![/*])|<(?!<))+'
$script:HclComment = [regex]'\G(?:(?:#|//)[^\r\n]*|/\*[\s\S]*?\*/)'
$script:HclHeredoc = [regex]'\G<<-?(?<end>[\p{L}_][\p{L}\p{Nd}_-]*)[ \t]*\r?\n(?:[^\n]*\n)*?[ \t]*\k<end>(?=[ \t]*(?:\r?\n|\z))'

function Get-LdoHclLine {
    # Internal. The number of the line a place in some text is on.
    param([string]$Text, [int]$At)

    return 1 + [regex]::Matches($Text.Substring(0, [Math]::Min($At, $Text.Length)), "`n").Count
}

function New-LdoHclError {
    # Internal. An error that says which line of the text it is about, and keeps the two apart too.
    param([string]$Text, [int]$At, [string]$Message)

    $line = Get-LdoHclLine -Text $Text -At $At
    $problem = [System.FormatException]::new("line ${line}: $Message")
    $problem.Data['Line'] = $line
    $problem.Data['Message'] = $Message
    return $problem
}

function Step-LdoHclString {
    # Internal. Past the string that opens at $At. A template in it may hold strings of its own.
    param([string]$Text, [int]$At)

    $i = $At + 1
    while ($i -lt $Text.Length) {
        $plain = $script:HclStringText.Match($Text, $i)
        if ($plain.Success) { $i += $plain.Length; continue }
        if ($Text[$i] -eq '"') { return $i + 1 }
        if ($Text[$i] -notin '$', '%') { break }
        # The start of a ${ or a %{.
        $i = Step-LdoHclExpression -Text $Text -At ($i + 2) -UntilBrace
    }
    throw (New-LdoHclError -Text $Text -At $At -Message 'a string is not closed')
}

function Step-LdoHclExpression {
    # Internal. To the end of the expression that starts at $At: the end of its line, unless a
    # bracket is still open, or a brace that closes the block it is in. A comment after it is not
    # part of it. With -UntilBrace, past the brace that closes a template.
    param([string]$Text, [int]$At, [switch]$UntilBrace)

    $depth = 0
    $i = $At
    $end = $At
    while ($i -lt $Text.Length) {
        $plain = $script:HclPlain.Match($Text, $i)
        if ($plain.Success) {
            $i += $plain.Length
            if ($plain.Value.Trim()) { $end = $i }
            continue
        }
        $c = $Text[$i]
        if ($c -in ')', ']', '}' -and $depth -eq 0) {
            if ($UntilBrace) { return $i + 1 }
            return $end
        }
        if ($c -in "`r", "`n") {
            if ($depth -eq 0 -and -not $UntilBrace) { return $end }
            $i++; continue
        }
        $comment = $script:HclComment.Match($Text, $i)
        if ($comment.Success) { $i += $comment.Length; continue }

        if ($c -eq '"') { $i = Step-LdoHclString -Text $Text -At $i }
        elseif ($c -in '(', '[', '{') { $depth++; $i++ }
        elseif ($c -in ')', ']', '}') { $depth--; $i++ }
        else {
            $heredoc = $script:HclHeredoc.Match($Text, $i)
            if (-not $heredoc.Success) {
                throw (New-LdoHclError -Text $Text -At $i -Message 'a heredoc or a comment is not closed')
            }
            $i += $heredoc.Length
        }
        $end = $i
    }
    if ($depth -gt 0 -or $UntilBrace) {
        throw (New-LdoHclError -Text $Text -At $At -Message 'a bracket is not closed')
    }
    return $end
}

function Read-LdoHclBody {
    # Internal. The attributes and blocks of HCL text from $At: to the brace that closes them, or
    # with -File to the end. Each attribute keeps where its value starts and ends, so that one can
    # be changed without touching the rest of the file.
    param([string]$Text, [int]$At = 0, [switch]$File)

    # Names that differ only in case are different names in HCL.
    $attributes = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $blocks = [System.Collections.Generic.List[object]]::new()
    $i = $At
    while ($true) {
        $i += $script:HclSpace.Match($Text, $i).Length
        if ($i -ge $Text.Length) {
            if ($File) { break }
            throw (New-LdoHclError -Text $Text -At $At -Message 'a block is not closed')
        }
        if ($Text[$i] -eq '}' -and -not $File) { $i++; break }

        $start = $i
        $name = $script:HclName.Match($Text, $i)
        if (-not $name.Success) {
            throw (New-LdoHclError -Text $Text -At $i -Message "'$($Text[$i])' starts neither an attribute nor a block")
        }
        $i += $name.Length

        $labels = @()
        while ($true) {
            $i += $script:HclBlank.Match($Text, $i).Length
            if ($i -ge $Text.Length) {
                throw (New-LdoHclError -Text $Text -At $start -Message "'$($name.Value)' has no value")
            }
            if ($Text[$i] -eq '"') {
                $end = Step-LdoHclString -Text $Text -At $i
                $labels += $Text.Substring($i + 1, $end - $i - 2)
                $i = $end
                continue
            }
            $label = $script:HclName.Match($Text, $i)
            if (-not $label.Success) { break }
            $labels += $label.Value
            $i += $label.Length
        }

        if ($Text[$i] -eq '=' -and $labels.Count -eq 0) {
            $i++
            $i += $script:HclBlank.Match($Text, $i).Length
            $end = Step-LdoHclExpression -Text $Text -At $i
            $attributes[$name.Value] = [pscustomobject]@{ Start = $i; End = $end }
            $i = $end
        }
        elseif ($Text[$i] -eq '{') {
            $body = Read-LdoHclBody -Text $Text -At ($i + 1)
            $blocks.Add([pscustomobject]@{
                    Type = $name.Value
                    Labels = $labels
                    Start = $start
                    Attributes = $body.Attributes
                    Blocks = $body.Blocks
                })
            $i = $body.End
        }
        else {
            throw (New-LdoHclError -Text $Text -At $i -Message "'$($name.Value)' is followed by neither '=' nor '{'")
        }
    }
    return [pscustomobject]@{ Attributes = $attributes; Blocks = $blocks.ToArray(); End = $i }
}

function Get-LdoTfPolicyFile {
    # Internal. The files under some folders with a given ending, each once: those whose name starts
    # with a dot too, as tfpolicy reads them, but nothing in a hidden folder such as .terraform or
    # .git. Linked folders are not followed, because what is in them belongs somewhere else; -Link
    # gives those instead.
    param([string[]]$Path, [string]$Ending, [switch]$Link)

    $found = foreach ($root in (Resolve-Path -LiteralPath $Path).ProviderPath) {
        $(if ($Link) { Get-ChildItem -LiteralPath $root -Recurse -Directory -Attributes ReparsePoint }
            else { Get-ChildItem -LiteralPath $root -Recurse -File -Force }) |
            Where-Object Name -CLike "*$Ending" |
            Where-Object {
                $inside = [System.IO.Path]::GetRelativePath($root, (Split-Path -Path $_.FullName -Parent))
                -not ($inside -split '[\\/]' | Where-Object { $_.Length -gt 1 -and $_.StartsWith('.') -and $_ -ne '..' })
            }
    }
    # On Linux two files can have names that differ only in capitals.
    $found | Sort-Object FullName -Unique -CaseSensitive:$IsLinux
}

function Get-LdoTfPolicyFolder {
    # Internal. The folders at or below a path that hold policies. tfpolicy reads one folder at a
    # time, never looks in subfolders, and exits 0 when it finds no policies, so finding none
    # anywhere is an error: nothing would have been checked.
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "Policy folder not found: $Path"
    }
    $folders = @(Get-LdoTfPolicyFile -Path $Path -Ending '.policy.hcl' | ForEach-Object { $_.DirectoryName } | Select-Object -Unique)
    if ($folders.Count -eq 0) {
        throw "No policies (files ending .policy.hcl) in $Path or its subfolders, so there is nothing to check."
    }
    return $folders
}

function Get-LdoTfPolicyRoot {
    # Internal. The folder of policies and the folder of tests as full paths. They are the same one
    # when the tests are kept beside the policies.
    param([string]$PolicyPath, [string]$TestPath)

    if ($TestPath -and -not (Test-Path -LiteralPath $TestPath -PathType Container)) {
        throw "Policy test folder not found: $TestPath"
    }
    $policies = (Resolve-Path -LiteralPath $PolicyPath).ProviderPath
    return [pscustomobject]@{
        Policies = $policies
        Tests = if ($TestPath) { (Resolve-Path -LiteralPath $TestPath).ProviderPath } else { $policies }
    }
}

function Invoke-LdoTfPolicyCommand {
    # Internal. Runs tfpolicy and returns its exit code, the results it printed, and all it printed,
    # without the colour codes it writes even to a pipe. It gives its results and the details of
    # what went wrong on two streams, whose lines would mix, so the details come after the results.
    param([string[]]$Arguments)

    # A run that fails is an answer here, so it does not throw even for a caller who asks for that.
    $PSNativeCommandUseErrorActionPreference = $false
    try { $output = & tfpolicy @Arguments 2>&1 }
    catch { throw "tfpolicy could not be run: $($_.Exception.Message)" }
    $code = $LASTEXITCODE
    $results, $details = @($output).Where({ $_ -isnot [System.Management.Automation.ErrorRecord] }, 'Split')
    $text = { param([object[]]$Line) (($Line | ForEach-Object { "$_" }) -join "`n") -replace '\x1b\[[0-9;]*m', '' }
    return [pscustomobject]@{
        ExitCode = $code
        Results = & $text $results
        Text = (& $text (@($results) + @($details))).TrimEnd()
    }
}

function Complete-LdoTfPolicyCheck {
    # Internal. Records what was found in each folder for the end-of-run summary, and throws when
    # any of it is a failure. Every folder is checked first, so that one run shows every problem.
    param([string]$Operation, [object[]]$Result, [switch]$SoftFail)

    $failed = @()
    foreach ($item in $Result) {
        if (-not $item.Problem) {
            Write-LdoLog -Level SUCCESS -Message "$Operation passed: $($item.Folder)"
            Add-LdoFinding -Tool 'tfpolicy' -Target $item.Folder -Status 'PASS' -Summary $item.Summary -Detail $item.Text
            continue
        }
        if ($SoftFail -or $item.Warning) {
            Write-LdoLog -Level WARN -Message "${Operation}: $($item.Folder): $($item.Problem); continuing."
            Add-LdoFinding -Tool 'tfpolicy' -Target $item.Folder -Status 'WARN' -Summary $item.Problem -Detail $item.Text
            continue
        }
        Add-LdoFinding -Tool 'tfpolicy' -Target $item.Folder -Status 'FAIL' -Summary $item.Problem -Detail $item.Text
        $failed += "$($item.Folder): $($item.Problem)"
    }
    if ($failed.Count -gt 0) {
        throw "$Operation failed. $($failed -join '; ')."
    }
    # A check that passes may have run tfpolicy last on something it had to fail, and a CI step ends
    # with the exit code of the last program it ran.
    $global:LASTEXITCODE = 0
}

function Get-LdoHclText {
    # Internal. What an expression says, without its comments. The strings are matched so that a # or
    # a // in one stays.
    param([string]$Text, [object]$Expression)

    $written = $Text.Substring($Expression.Start, $Expression.End - $Expression.Start)
    $written = [regex]::Replace($written, '"(?:[^"\\]|\\.)*"|(?:#|//)[^\n]*|/\*[\s\S]*?\*/', { param($Match) if ($Match.Value[0] -eq '"') { $Match.Value } })
    return $written.Trim()
}

function Read-LdoTfPolicyFile {
    # Internal. A policy or test file: its text, and the blocks in it.
    param([string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    try { $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($bytes) }
    catch [System.Text.DecoderFallbackException] {
        # In Latin-1 each byte is one character, so the place of the byte is a place in the text.
        throw New-LdoHclError -Text ([System.Text.Encoding]::Latin1.GetString($bytes)) -At $_.Exception.Index -Message 'this is not UTF-8 text'
    }
    # The mark some editors put at the start of a file is no part of its text.
    if ($text.StartsWith([char]0xFEFF)) { $text = $text.Substring(1) }
    return [pscustomobject]@{ Path = $Path; Text = $text; Blocks = (Read-LdoHclBody -Text $text -File).Blocks }
}

function Get-LdoTfPolicyCopyPath {
    # Internal. Where the copy of a file or folder goes: its full path again, below another folder.
    param([string]$Path, [string]$Below)

    return Join-Path $Below ($Path -replace '^([A-Za-z]):', '$1' -replace '^[\\/]+', '')
}

function Copy-LdoTfPolicyFile {
    # Internal. Copies a file below another folder, where it can be written to whatever it was.
    param([string]$Path, [string]$Below)

    $copy = Get-LdoTfPolicyCopyPath -Path $Path -Below $Below
    New-Item -ItemType Directory -Path (Split-Path -Path $copy -Parent) -Force | Out-Null
    Copy-Item -LiteralPath $Path -Destination $copy -Force
    (Get-Item -LiteralPath $copy -Force).IsReadOnly = $false
    return $copy
}

function Copy-LdoTfPolicySet {
    # Internal. Copies the policies of one folder, their tests and the plugins they name to a
    # scratch folder, each as far from the others as before, so that relative paths still work.
    # In the copy the policies say nothing: a message can read what a mock leaves out, and that
    # error would look like a test that noticed.
    param([string]$PolicyFolder, [string]$TestFolder, [string]$Destination)

    $files = @(Get-ChildItem -LiteralPath $PolicyFolder -File -Force -Filter '*.policy.hcl') +
    @(Get-ChildItem -LiteralPath $TestFolder -File -Force -Filter '*.policytest.hcl')
    foreach ($file in $files) {
        $copy = Copy-LdoTfPolicyFile -Path $file.FullName -Below $Destination
        try { $read = Read-LdoTfPolicyFile -Path $file.FullName }
        catch [System.FormatException] { throw "$($file.Name) $($_.Exception.Message)" }
        $text = $read.Text

        $plugins = $read.Blocks | Where-Object Type -In 'policy', 'policytest' | ForEach-Object { $_.Blocks } |
            Where-Object Type -EQ 'plugins' | ForEach-Object { $_.Attributes.Values }
        foreach ($plugin in $plugins) {
            $source = [regex]::Match($text.Substring($plugin.Start, $plugin.End - $plugin.Start), 'source\s*=\s*"([^"]+)"').Groups[1].Value
            $binary = [System.IO.Path]::GetFullPath($source, $file.DirectoryName)
            if ($source -and (Test-Path -LiteralPath $binary -PathType Leaf)) { $null = Copy-LdoTfPolicyFile -Path $binary -Below $Destination }
        }

        # From the last to the first, so that the places of the others stay right. The lines do too.
        $messages = $read.Blocks | Where-Object Type -In $script:TfPolicyBlocks | ForEach-Object { $_.Blocks } | Where-Object Type -EQ 'enforce' |
            ForEach-Object { $_.Attributes['error_message'], $_.Attributes['info_message'] } | Where-Object { $_ }
        foreach ($message in $messages | Sort-Object Start -Descending) {
            $lines = [regex]::Matches($text.Substring($message.Start, $message.End - $message.Start), "`n").Count
            $text = $text.Substring(0, $message.Start) + '"-"' + ("`n" * $lines) + $text.Substring($message.End)
        }
        if ($messages) { [System.IO.File]::WriteAllText($copy, $text) }
    }
    return [pscustomobject]@{
        Policies = Get-LdoTfPolicyCopyPath -Path $PolicyFolder -Below $Destination
        Tests = Get-LdoTfPolicyCopyPath -Path $TestFolder -Below $Destination
    }
}

function Get-LdoTfPolicyGap {
    # Internal. What the tests of a folder would not notice going wrong. In a copy of the folder
    # each condition is fixed to true, then to false, and the tests run each time: a test that
    # expects the policy to fail has to break first, then one that expects it to pass. A test that
    # gets the failure it expects from another policy proves nothing about this one, and this is
    # what finds it. A filter is fixed to true, and a test of what it leaves out has to break.
    # A ban, a condition written as false, has nothing to let through, and a filter written as true
    # leaves nothing out.
    param([string]$PolicyFolder, [string]$TestFolder, [string[]]$Arguments)

    $scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("ldo-tfpolicy-" + [guid]::NewGuid())
    try {
        $copy = Copy-LdoTfPolicySet -PolicyFolder $PolicyFolder -TestFolder $TestFolder -Destination $scratch
        $test = @('test', "--policies=$($copy.Policies)", "--tests=$($copy.Tests)") + $Arguments

        # The control: unless the copy passes as it is, a failure below would prove nothing.
        $control = Invoke-LdoTfPolicyCommand -Arguments $test
        if ($control.ExitCode -ne 0) {
            throw "the tests in $TestFolder pass where they are but not in a copy, so what they prove cannot be checked: $($control.Text)"
        }

        foreach ($file in Get-ChildItem -LiteralPath $copy.Policies -File -Force -Filter '*.policy.hcl') {
            $read = Read-LdoTfPolicyFile -Path $file.FullName
            $text = $read.Text
            # What an expression says, without brackets around the whole of it.
            $written = { param([object]$Expression) (Get-LdoHclText -Text $text -Expression $Expression) -replace '^[\s(]+|[\s)]+$' }
            $unnoticed = {
                # Whether the tests still pass with an expression of this file fixed to a value.
                param([object]$Expression, [string]$Value)
                $changed = $text.Substring(0, $Expression.Start) + $Value + $text.Substring($Expression.End)
                [System.IO.File]::WriteAllText($file.FullName, $changed)
                $run = Invoke-LdoTfPolicyCommand -Arguments $test
                # A run that failed before any test, as when the provider registry did not answer, is
                # not a test that noticed. tfpolicy lists what each test came to, and is only held
                # to that while the control shows it.
                $judged = '\.\.\.\s+(pass|fail)\b'
                if ($run.ExitCode -ne 0 -and $run.Results -notmatch $judged -and $control.Results -match $judged) {
                    throw "tfpolicy could not run the tests in a copy, so what they prove cannot be checked: $($run.Text)"
                }
                $run.ExitCode -eq 0
            }

            foreach ($policy in $read.Blocks | Where-Object Type -In $script:TfPolicyBlocks) {
                $name = (@($policy.Type) + ($policy.Labels | ForEach-Object { '"{0}"' -f $_ })) -join ' '
                $where = { param([int]$At) "$($file.Name) line $(Get-LdoHclLine -Text $text -At $At), $name" }

                $conditions = @($policy.Blocks |
                        Where-Object { $_.Type -eq 'enforce' -and $_.Attributes.ContainsKey('condition') } |
                        ForEach-Object { $_.Attributes['condition'] })
                if ($conditions.Count -eq 0) {
                    "$(& $where $policy.Start): it enforces nothing, so there is nothing to prove. Give it an enforce block."
                }
                foreach ($condition in $conditions) {
                    if (& $unnoticed $condition 'true') {
                        "$(& $where $condition.Start): no test depends on this condition failing. Add one with expect_failure = true that breaks it and nothing else, or give the policy a file and tests of its own if another always fails with it."
                    }
                    if ((& $written $condition) -cne 'false' -and (& $unnoticed $condition 'false')) {
                        "$(& $where $condition.Start): no test depends on this condition passing. Add one that meets it."
                    }
                }
                if ($policy.Attributes.ContainsKey('filter')) {
                    $filter = $policy.Attributes['filter']
                    if ((& $written $filter) -cne 'true' -and (& $unnoticed $filter 'true')) {
                        "$(& $where $filter.Start): no test depends on this filter. Add one it leaves out that would fail without it."
                    }
                }
            }
            [System.IO.File]::WriteAllText($file.FullName, $text)
        }
    }
    finally {
        # tfpolicy leaves the plugins it starts running, and Windows keeps the files of what runs.
        Get-Process | Where-Object { $_.Path -like "*$(Split-Path -Path $scratch -Leaf)*" } |
            Stop-Process -Force -PassThru -ErrorAction SilentlyContinue | Wait-Process -Timeout 5 -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Test-LdoTfPolicyTarget {
    # Internal. Whether a target of a test is the name of a policy file that is there, capitals
    # included, even on a disk that does not tell them apart.
    param([string]$Target, [string]$PolicyFolder)

    try {
        $path = [System.IO.Path]::GetFullPath($Target, $PolicyFolder)
        $names = [System.IO.Directory]::GetFiles([System.IO.Path]::GetDirectoryName($path)) | ForEach-Object { [System.IO.Path]::GetFileName($_) }
    }
    catch { return $false } # It is no path, or its folder is not there.
    return $Target -clike '*.policy.hcl' -and $names -ccontains [System.IO.Path]::GetFileName($path)
}

function Get-LdoTfPolicyFault {
    # Internal. The rules of $script:TfPolicyRules that one policy or test file breaks: the rule,
    # the place in the text, and what is wrong. $PolicyFolder is where a test's targets start from.
    param([object]$File, [string]$PolicyFolder)

    $fault = { param([string]$Rule, [int]$At, [string]$Message) [pscustomobject]@{ Rule = $Rule; At = $At; Message = $Message } }
    $text = { param([object]$Expression) Get-LdoHclText -Text $File.Text -Expression $Expression }
    $named = {
        # A block with no label is an error of its own, which tfpolicy gives.
        param([string]$Kind, [object]$Name, [int]$At)
        if ($null -ne $Name -and $Name -cnotmatch '^[a-z][a-z0-9]*(_[a-z0-9]+)*$') { & $fault 'name_not_snake_case' $At "$Kind '$Name' is not in snake_case" }
    }

    # The locals of the whole file and those of one policy are named alike.
    foreach ($block in @($File.Blocks) + @($File.Blocks | ForEach-Object { $_.Blocks }) | Where-Object { $_ -and $_.Type -eq 'locals' }) {
        foreach ($local in $block.Attributes.GetEnumerator()) { & $named 'local' $local.Key $local.Value.Start }
    }

    if ($File.Path.EndsWith('.policytest.hcl')) {
        $targets = $File.Blocks | Where-Object Type -EQ 'policytest' | ForEach-Object { $_.Attributes['targets'] } |
            Where-Object { $_ } | Select-Object -First 1
        if (-not $targets -or (& $text $targets) -match '^(\[\s*\]|null)$') {
            & $fault 'targets_missing' 0 'say which policies this tests: policytest { targets = ["name.policy.hcl"] }'
        }
        else {
            foreach ($target in [regex]::Matches((& $text $targets), '"([^"]*)"') | ForEach-Object { $_.Groups[1].Value }) {
                if (-not (Test-LdoTfPolicyTarget -Target $target -PolicyFolder $PolicyFolder)) {
                    & $fault 'target_unknown' $targets.Start "there is no policy file '$target'; a target starts from the folder of the policies"
                }
            }
        }
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($mock in $File.Blocks | Where-Object Type -In $script:TfPolicyMocks) {
            & $named $mock.Type ($mock.Labels | Select-Object -Last 1) $mock.Start
            $key = "$($mock.Type) $($mock.Labels -join ' ')"
            if (-not $seen.Add($key)) { & $fault 'mock_repeated' $mock.Start "there is another $key above" }
            $set = @('skip', 'expect_failure' | Where-Object { $mock.Attributes.ContainsKey($_) -and (& $text $mock.Attributes[$_]) -cne 'false' })
            if ($set.Count -eq 2) { & $fault 'mock_never_runs' $mock.Start "$key is skipped, so the failure it expects is never looked for" }
        }
        return
    }

    foreach ($policy in $File.Blocks | Where-Object Type -In $script:TfPolicyBlocks) {
        $name = $policy.Labels | Select-Object -Last 1
        & $named $policy.Type $name $policy.Start
        if (-not $policy.Attributes.ContainsKey('enforcement_level')) {
            & $fault 'enforcement_level_missing' $policy.Start "'$name' does not say its enforcement_level, so it is mandatory"
        }
        $enforces = @($policy.Blocks | Where-Object Type -EQ 'enforce')
        if ($enforces.Count -eq 0) { & $fault 'enforce_missing' $policy.Start "'$name' has no enforce block, so it does nothing" }
        foreach ($enforce in $enforces) {
            if (-not $enforce.Attributes.ContainsKey('error_message')) {
                & $fault 'error_message_missing' $enforce.Start "'$name' does not say what is wrong when it fails"
            }
        }
    }

    foreach ($block in $File.Blocks | Where-Object Type -EQ 'input') {
        $name = $block.Labels | Select-Object -Last 1
        & $named 'input' $name $block.Start
        $missing = @('type', 'description', 'default' | Where-Object { -not $block.Attributes.ContainsKey($_) })
        if ($missing.Count -gt 0) { & $fault 'input_incomplete' $block.Start "input '$name' has no $($missing -join ' or ')" }
    }
    $providers = @($File.Blocks | Where-Object Type -EQ 'policy' | ForEach-Object { $_.Blocks } | Where-Object Type -EQ 'required_providers')
    $needed = $File.Blocks | Where-Object Type -In 'resource_policy', 'provider_policy' | Select-Object -First 1
    if ($needed -and -not ($providers | Where-Object { $_.Attributes.Count -gt 0 })) {
        & $fault 'provider_missing' $needed.Start 'say which providers these policies are for, in policy { required_providers { } }'
    }
    foreach ($provider in $providers | ForEach-Object { $_.Attributes.GetEnumerator() }) {
        # A key may be quoted, and a colon does for the equals sign.
        $value = & $text $provider.Value
        $range = [regex]::Match($value, '(?<![\w-])version"?\s*[=:]\s*"([^"]*)"').Groups[1].Value
        # An exact version and ~> are both ends at once, apart from ~> 5: the last number is the one
        # that may go up, so it has no highest.
        $ends = @($range -split ',' | ForEach-Object { $_ -replace '[\s=v]' })
        $lowest = $ends -match '^(>|~>|\d)'
        $highest = $ends -match '^(<|~>\d+\.|\d)'
        if ($value -notmatch '(?<![\w-])source"?\s*[=:]\s*"[^"]+"' -or -not $lowest -or -not $highest) {
            & $fault 'provider_version_open' $provider.Value.Start "give $($provider.Key) a source and a version closed at both ends, such as "">= 5.0.0, < 6.0.0"""
        }
    }
}

function Save-LdoTfPolicyBinary {
    # Internal. Downloads one build of tfpolicy into a folder, checks it against the SHA-256
    # published for it, unpacks it, and returns the path of the binary.
    param([string]$Version, [string]$Platform, [string]$Architecture, [string]$Destination)

    $name = "tfpolicy_${Version}_${Platform}_${Architecture}.zip"
    $archive = Join-Path $Destination $name
    $sums = Join-Path $Destination 'SHA256SUMS'
    Write-LdoLog -Level INFO -Message "Downloading $script:TfPolicyReleases/$Version/$name"
    Invoke-WebRequest -Uri "$script:TfPolicyReleases/$Version/$name" -OutFile $archive
    Invoke-WebRequest -Uri "$script:TfPolicyReleases/$Version/tfpolicy_${Version}_SHA256SUMS" -OutFile $sums

    $expected = Get-Content -LiteralPath $sums |
        Where-Object { ($_ -split '\s+')[1] -eq $name } |
        ForEach-Object { ($_ -split '\s+')[0] } |
        Select-Object -First 1
    if (-not $expected) {
        throw "HashiCorp publishes no SHA-256 for $name, so it was not installed."
    }
    $actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    if ($actual -ne $expected) {
        throw "$name does not match its published SHA-256, so it was not installed. Expected $expected, got $($actual.ToLowerInvariant())."
    }

    $unpacked = Join-Path $Destination 'unpacked'
    Expand-Archive -LiteralPath $archive -DestinationPath $unpacked -Force
    return Join-Path $unpacked $(if ($Platform -eq 'windows') { 'tfpolicy.exe' } else { 'tfpolicy' })
}

function Install-LdoTfPolicy {
    <#
    .SYNOPSIS
        Installs the Terraform policy CLI, tfpolicy.

    .DESCRIPTION
        Downloads the official build from releases.hashicorp.com and checks it against the SHA-256
        published for it before installing. The version defaults to 'latest' and is resolved at
        runtime; a specific version can be requested. On Linux and macOS the binary is installed to
        /usr/local/bin; on Windows it goes to a per-user directory which is added to the current
        session's PATH.

        tfpolicy is free to use but is not open source. The licence agreement is in the download
        and does not allow the binary to be passed on, so install it where it runs rather than
        building it into an image you publish.

    .PARAMETER Version
        tfpolicy version to install: 'latest' (default) or a specific one such as '0.5.0'.

    .EXAMPLE
        Install-LdoTfPolicy

    .EXAMPLE
        Install-LdoTfPolicy -Version 0.5.0

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [ValidateNotNullOrEmpty()][string]$Version = 'latest'
    )

    $number = if ($Version -eq 'latest') { (Invoke-RestMethod -Uri $script:TfPolicyLatest).version } else { $Version.TrimStart('v') }
    if ($number -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$') {
        throw "Not a tfpolicy version: '$number'. Give one such as 0.5.0, or latest."
    }

    $os = (Get-LdoOperatingSystem).ToLower()
    $platform = if ($os -eq 'macos') { 'darwin' } else { $os }
    $architecture = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
        'X64' { 'amd64' }
        # There is no Windows build for Arm; Windows runs the x64 one.
        'Arm64' { if ($os -eq 'windows') { 'amd64' } else { 'arm64' } }
        'X86' { '386' }
        'Arm' { 'arm' }
        'S390x' { 's390x' }
        default { throw "HashiCorp publishes no tfpolicy for this processor ($_)." }
    }

    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("ldo-tfpolicy-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $binary = Save-LdoTfPolicyBinary -Version $number -Platform $platform -Architecture $architecture -Destination $work
        if ($os -eq 'windows') {
            $dir = Join-Path $env:LOCALAPPDATA 'Programs\tfpolicy'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Move-Item -LiteralPath $binary -Destination (Join-Path $dir 'tfpolicy.exe') -Force
            if (($env:PATH -split ';') -notcontains $dir) {
                $env:PATH = "$dir;$env:PATH"
            }
            Write-LdoLog -Level INFO -Message "tfpolicy installed to $dir (added to PATH for this session; add it permanently to use it in new shells)."
        }
        else {
            & chmod '+x' $binary
            $dest = '/usr/local/bin/tfpolicy'
            try {
                Move-Item -LiteralPath $binary -Destination $dest -Force -ErrorAction Stop
            }
            catch {
                bash -c "sudo mv '$binary' '$dest'"
                Assert-LdoLastExitCode -Operation 'install tfpolicy to /usr/local/bin'
            }
        }
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Another one may come first on the PATH.
    Assert-LdoCommand -Name @('tfpolicy')
    $found = Invoke-LdoTfPolicyCommand -Arguments 'version'
    if ($found.Text -notlike "*$number*") {
        throw "tfpolicy $number was installed, but $((Get-Command tfpolicy).Source) says it is: $($found.Text)"
    }
    Write-LdoLog -Level SUCCESS -Message "tfpolicy $number installed."
}

function Assert-LdoTfPolicy {
    <#
    .SYNOPSIS
        Asserts that the Terraform policy CLI is available on PATH.

    .DESCRIPTION
        Throws a clear error when tfpolicy is not installed, pointing at Install-LdoTfPolicy.

    .EXAMPLE
        Assert-LdoTfPolicy

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param()

    if (-not (Get-Command tfpolicy -ErrorAction SilentlyContinue)) {
        throw 'tfpolicy is not installed or not on PATH. Run Install-LdoTfPolicy first.'
    }
}

function Invoke-LdoTfPolicyValidate {
    <#
    .SYNOPSIS
        Runs 'tfpolicy validate' over Terraform policies.

    .DESCRIPTION
        Checks every folder at or below -PolicyPath that holds policies (files ending .policy.hcl).
        tfpolicy reads one folder at a time and exits 0 when it finds nothing, so a path with no
        policies anywhere in it is an error here.

        An attribute read straight from attrs is checked against the schemas of the lowest and the
        highest provider version its required_providers allow, which come from the provider registry
        each time. One read inside a for over nested blocks or inside core::try is not checked until
        a test reads it, and the body of an azapi or Microsoft Graph resource has no schema at all.

        No HCP Terraform account is needed and no plan is judged: HCP Terraform does that, with the
        folder in a policy set.

        Throws when any folder is not valid, once all have been checked, unless -SoftFail is set.

    .PARAMETER PolicyPath
        Folder of policies. Subfolders are included, apart from hidden and linked ones.

    .PARAMETER EvaluationStage
        Stage to check the policies for: plan (default), or setup for module and provider policies
        that have to be judged while Terraform initialises. A resource policy is not valid at setup.

    .PARAMETER SoftFail
        When set, policies that are not valid are logged as a warning instead of throwing.

    .EXAMPLE
        Invoke-LdoTfPolicyValidate -PolicyPath ./policies

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PolicyPath,
        [ValidateSet('plan', 'setup')][string]$EvaluationStage = 'plan',
        [switch]$SoftFail
    )

    $folders = @(Get-LdoTfPolicyFolder -Path $PolicyPath)
    Assert-LdoTfPolicy

    $results = foreach ($folder in $folders) {
        $arguments = @('validate', "--policies=$folder", "--evaluation-stage=$EvaluationStage")
        Write-LdoLog -Level INFO -Message "Executing tfpolicy: tfpolicy $($arguments -join ' ')"
        $run = Invoke-LdoTfPolicyCommand -Arguments $arguments
        Write-Host $run.Text
        [pscustomobject]@{
            Folder = $folder
            Problem = if ($run.ExitCode -ne 0) { "policies are not valid, or could not be checked (exit $($run.ExitCode))" } else { '' }
            Warning = $false
            Summary = 'policies are valid'
            Text = $run.Text
        }
    }
    Complete-LdoTfPolicyCheck -Operation 'tfpolicy validate' -Result $results -SoftFail:$SoftFail
}

function Invoke-LdoTfPolicyLint {
    <#
    .SYNOPSIS
        Checks Terraform policies and their tests against the Libre DevOps standard.

    .DESCRIPTION
        Reads the policies (files ending .policy.hcl) at or below -PolicyPath and their tests
        (.policytest.hcl), and checks what a reviewer would send back, most of which tfpolicy accepts:

        enforce_missing            a policy has an enforce block, or it does nothing
        error_message_missing      an enforce block has an error_message
        enforcement_level_missing  a policy says its enforcement_level, which is mandatory when left out
        provider_missing           a file with resource or provider policies names its providers
        provider_version_open      a provider has a source, and a version with a lowest and a highest
        input_incomplete           an input has a type, a description and a default
        name_not_snake_case        policies, inputs, locals and mocks are named in snake_case
        targets_missing            a test file says which policies it tests
        target_unknown             a target is the whole name of a policy file that is there
        mock_repeated              two mocks of the same type in a file do not share a name
        mock_never_runs            a mock that expects a failure is not skipped
        file_not_read              a file named much like a policy or a test is HCL with the exact ending
        file_unreadable            a policy or test file is HCL that can be read

        The standard is at https://libredevops.org/docs/documents/terraform-policy-standards. The files
        are only read, so tfpolicy is not needed.

        Throws when any rule is broken, once every file has been read, unless -SoftFail is set.

    .PARAMETER PolicyPath
        Folder of policies. Subfolders are included, apart from hidden and linked ones.

    .PARAMETER TestPath
        Folder of tests, laid out like -PolicyPath, when they are kept apart from the policies.

    .PARAMETER ExcludeRule
        Rules to leave out.

    .PARAMETER SoftFail
        When set, broken rules are logged as a warning instead of throwing.

    .EXAMPLE
        Invoke-LdoTfPolicyLint -PolicyPath ./policies -TestPath ./tests

    .EXAMPLE
        Invoke-LdoTfPolicyLint -PolicyPath ./policies -ExcludeRule enforcement_level_missing

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PolicyPath,
        [string]$TestPath = '',
        [string[]]$ExcludeRule = @(),
        [switch]$SoftFail
    )

    $unknown = @($ExcludeRule | Where-Object { $_ -and -not $script:TfPolicyRules.Contains($_) })
    if ($unknown.Count -gt 0) {
        throw "Unknown rule: $($unknown -join ', '). The rules are $($script:TfPolicyRules.Keys -join ', ')."
    }
    $null = Get-LdoTfPolicyFolder -Path $PolicyPath
    $root = Get-LdoTfPolicyRoot -PolicyPath $PolicyPath -TestPath $TestPath
    foreach ($link in Get-LdoTfPolicyFile -Path $root.Policies, $root.Tests -Link) {
        Write-LdoLog -Level WARN -Message "$($link.FullName) is a link, which is not followed, so nothing in it is checked."
    }
    $files = Get-LdoTfPolicyFile -Path $root.Policies, $root.Tests |
        Where-Object Name -Match '\.(tf)?polic[\w-]*(\.tests?)?\.(hcl|json|tf\b)'

    $results = foreach ($group in $files | Group-Object DirectoryName -CaseSensitive:$IsLinux) {
        $broken = @(foreach ($file in $group.Group) {
                if ($file.Name -cnotmatch '\.(policy|policytest)\.hcl$') {
                    $why = if ($file.Name -cmatch '\.(policy|policytest)\.json$') { 'write it in HCL, because tfpolicy reads it but these checks do not' }
                    else { 'name it .policy.hcl or .policytest.hcl, or it is passed over' }
                    if ('file_not_read' -notin $ExcludeRule) { "$($file.Name): file_not_read: $why" }
                    continue
                }
                # A test kept apart belongs to the policies in the same place below their own folder.
                $inside = [System.IO.Path]::GetRelativePath($root.Tests, $file.DirectoryName)
                $policies = if ($inside.StartsWith('..')) { $file.DirectoryName } else { [System.IO.Path]::GetFullPath($inside, $root.Policies) }
                try { $read = Read-LdoTfPolicyFile -Path $file.FullName }
                catch [System.FormatException] {
                    if ('file_unreadable' -notin $ExcludeRule) { "$($file.Name):$($_.Exception.Data['Line']): file_unreadable: $($_.Exception.Data['Message'])" }
                    continue
                }
                Get-LdoTfPolicyFault -File $read -PolicyFolder $policies |
                    Where-Object Rule -NotIn $ExcludeRule | Sort-Object At -Stable |
                    ForEach-Object { "$($file.Name):$(Get-LdoHclLine -Text $read.Text -At $_.At): $($_.Rule): $($_.Message)" }
            })
        if ($broken.Count -gt 0) { Write-Host ($broken -join "`n") }
        [pscustomobject]@{
            Folder = $group.Name
            Problem = if ($broken.Count -gt 0) { "$($broken.Count) fault(s): $($broken -join '; ')" } else { '' }
            Warning = $false
            Summary = 'policies and tests meet the standard'
            Text = $broken -join "`n"
        }
    }
    Complete-LdoTfPolicyCheck -Operation 'tfpolicy lint' -Result $results -SoftFail:$SoftFail
}

function Invoke-LdoTfPolicyTest {
    <#
    .SYNOPSIS
        Runs 'tfpolicy test' over Terraform policies, and checks that the tests prove something.

    .DESCRIPTION
        Runs the tests (files ending .policytest.hcl) of every folder at or below -PolicyPath that
        holds policies. The tests are mocks, so no HCP Terraform account is needed and no plan is
        judged.

        tfpolicy passes a good deal that proves nothing: a folder with no tests, a skipped test, a
        mock of a resource no policy looks at, and a test that expects a failure and gets it from
        another policy. So once the tests of a folder pass, each condition is fixed to true and then
        to false in a scratch copy, each filter is fixed to true, and a test has to break each time.
        A condition or a filter no test depends on is a failure, unless -AllowUntested is set.

        Tests that belong to no policies are a failure too, because tfpolicy never runs them.

        Throws when any folder fails, once all have been checked, unless -SoftFail is set.

    .PARAMETER PolicyPath
        Folder of policies. Subfolders are included, apart from hidden and linked ones.

    .PARAMETER TestPath
        Folder of tests, laid out like -PolicyPath, when they are kept apart from the policies.
        Defaults to the folder each policy is in.

    .PARAMETER EvaluationStage
        Stage to test the policies for: plan (default) or setup.

    .PARAMETER AllowUntested
        When set, a policy without tests, or with something no test depends on, is a warning.

    .PARAMETER SoftFail
        When set, failures are logged as a warning instead of throwing.

    .PARAMETER ExtraArgs
        Additional arguments passed through to tfpolicy test, such as --input or --input-file.

    .EXAMPLE
        Invoke-LdoTfPolicyTest -PolicyPath ./policies

    .EXAMPLE
        Invoke-LdoTfPolicyTest -PolicyPath ./policies -TestPath ./tests -ExtraArgs '--input=environment=dev'

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PolicyPath,
        [string]$TestPath = '',
        [ValidateSet('plan', 'setup')][string]$EvaluationStage = 'plan',
        [switch]$AllowUntested,
        [switch]$SoftFail,
        [string[]]$ExtraArgs = @()
    )

    $folders = @(Get-LdoTfPolicyFolder -Path $PolicyPath)
    $root = Get-LdoTfPolicyRoot -PolicyPath $PolicyPath -TestPath $TestPath
    Assert-LdoTfPolicy

    # A pipeline that gives nothing gives $null, so it is wrapped before anything is added to it.
    $common = @("--evaluation-stage=$EvaluationStage") + @($ExtraArgs | Where-Object { $_ })

    # The folders that hold tests, and those of them that policies use. On Linux two folders can have
    # names that differ only in capitals.
    $same = if ($IsLinux) { [System.StringComparer]::Ordinal } else { [System.StringComparer]::OrdinalIgnoreCase }
    $tested = [System.Collections.Generic.HashSet[string]]::new($same)
    $used = [System.Collections.Generic.HashSet[string]]::new($same)
    foreach ($file in Get-LdoTfPolicyFile -Path $root.Tests -Ending '.policytest.hcl') { $null = $tested.Add($file.DirectoryName) }
    $results = foreach ($folder in $folders) {
        $tests = [System.IO.Path]::GetFullPath([System.IO.Path]::GetRelativePath($root.Policies, $folder), $root.Tests)
        $null = $used.Add($tests)
        $result = [pscustomobject]@{ Folder = $folder; Problem = ''; Warning = $false; Summary = 'tests pass, and prove every policy'; Text = '' }

        if (-not $tested.Contains($tests)) {
            $result.Problem = 'the policies have no tests (files ending .policytest.hcl)'
            $result.Warning = [bool]$AllowUntested
            $result
            continue
        }

        $arguments = @('test', "--policies=$folder", "--tests=$tests") + $common
        Write-LdoLog -Level INFO -Message "Executing tfpolicy: tfpolicy $($arguments -join ' ')"
        $run = Invoke-LdoTfPolicyCommand -Arguments $arguments
        Write-Host $run.Text
        $result.Text = $run.Text
        if ($run.ExitCode -ne 0) {
            $result.Problem = "tests fail, or could not be run (exit $($run.ExitCode))"
            $result
            continue
        }

        Write-LdoLog -Level INFO -Message "Checking that a test depends on every condition and filter in $folder"
        try { $gaps = @(Get-LdoTfPolicyGap -PolicyFolder $folder -TestFolder $tests -Arguments $common) }
        catch {
            $result.Problem = $_.Exception.Message
            $result
            continue
        }
        if ($gaps.Count -gt 0) {
            $result.Problem = "the tests pass but leave $($gaps.Count) gap(s)"
            $result.Warning = [bool]$AllowUntested
            $result.Text = $gaps -join "`n"
            Write-Host $result.Text
        }
        $result
    }

    $stray = @(Get-LdoTfPolicyFile -Path $root.Policies, $root.Tests -Ending '.policytest.hcl' |
            Where-Object { -not $used.Contains($_.DirectoryName) })
    if ($stray.Count -gt 0) {
        $results = @($results) + [pscustomobject]@{
            Folder = $root.Tests
            Problem = "$($stray.Count) test file(s) belong to no policies, so they never run"
            Warning = $false
            Summary = ''
            Text = $stray.FullName -join "`n"
        }
    }
    Complete-LdoTfPolicyCheck -Operation 'tfpolicy test' -Result $results -SoftFail:$SoftFail
}

function Format-LdoTfPolicy {
    <#
    .SYNOPSIS
        Formats Terraform policy files, which 'terraform fmt' passes over.

    .DESCRIPTION
        Puts the policies and tests (files ending .policy.hcl and .policytest.hcl) at or below a
        folder into the layout 'terraform fmt' gives Terraform files. 'terraform fmt -recursive'
        leaves them out and tfpolicy has no command for it, so nothing else keeps them tidy.

        With -Check nothing is changed, and it throws when a file is not formatted, unless
        -SoftFail is set.

    .PARAMETER PolicyPath
        Folder of policies. Subfolders are included, apart from hidden and linked ones.

    .PARAMETER TestPath
        Folder of tests, when they are kept apart from the policies.

    .PARAMETER Check
        Report the files that are not formatted, and throw if there are any, instead of changing
        them.

    .PARAMETER SoftFail
        With -Check, log files that are not formatted as a warning instead of throwing.

    .EXAMPLE
        Format-LdoTfPolicy -PolicyPath ./policies -TestPath ./tests

    .EXAMPLE
        Format-LdoTfPolicy -PolicyPath ./policies -Check

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PolicyPath,
        [string]$TestPath = '',
        [switch]$Check,
        [switch]$SoftFail
    )

    $null = Get-LdoTfPolicyFolder -Path $PolicyPath
    $root = Get-LdoTfPolicyRoot -PolicyPath $PolicyPath -TestPath $TestPath
    $files = @(Get-LdoTfPolicyFile -Path $root.Policies, $root.Tests -Ending '.hcl' |
            Where-Object Name -CMatch '\.(policy|policytest)\.hcl$')
    Assert-LdoCommand -Name 'terraform'

    # terraform fmt takes only files with the endings it knows, so each is formatted in a copy
    # that has one. The copy keeps the file's name, which is what a syntax error is reported by. Only
    # a dot at its start goes, as terraform fmt passes over a hidden file too.
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("ldo-tfpolicy-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $copies = foreach ($file in $files) {
            $folder = Join-Path $work "$($files.IndexOf($file))"
            New-Item -ItemType Directory -Path $folder | Out-Null
            $copy = Join-Path $folder "$($file.Name.TrimStart('.')).tf"
            Copy-Item -LiteralPath $file.FullName -Destination $copy
            (Get-Item -LiteralPath $copy -Force).IsReadOnly = $false
            [pscustomobject]@{ File = $file.FullName; Copy = $copy }
        }
        # terraform works out the way to the copies from PWD, which leads astray when the shell came
        # here through a link. Without PWD it asks the system where it is.
        $shellFolder = $env:PWD
        $env:PWD = $null
        try { & terraform fmt -list=false -recursive $work }
        finally { $env:PWD = $shellFolder }
        $unreadable = $LASTEXITCODE -ne 0
        if ($unreadable -and -not $Check) { Assert-LdoLastExitCode -Operation 'terraform fmt' }

        $changed = @(foreach ($one in $copies) {
                if ([System.IO.File]::ReadAllText($one.Copy) -cne [System.IO.File]::ReadAllText($one.File)) {
                    # The bytes, as text would lose what is not UTF-8.
                    if (-not $Check) { [System.IO.File]::WriteAllBytes($one.File, [System.IO.File]::ReadAllBytes($one.Copy)) }
                    $one.File
                }
            })
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }

    if (-not $Check) {
        Write-LdoLog -Level INFO -Message "$($files.Count) policy file(s) checked, $($changed.Count) changed."
        return
    }
    $problems = @(
        if ($unreadable) { 'terraform fmt cannot read every file' }
        if ($changed.Count -gt 0) { "not formatted, run Format-LdoTfPolicy: $($changed -join ', ')" }
    )
    Complete-LdoTfPolicyCheck -Operation 'tfpolicy format' -SoftFail:$SoftFail -Result ([pscustomobject]@{
            Folder = $root.Policies
            Problem = $problems -join '; '
            Warning = $false
            Summary = "$($files.Count) policy file(s) are formatted"
            Text = $changed -join "`n"
        })
}

function Invoke-LdoTfPolicyCheck {
    <#
    .SYNOPSIS
        Runs every check on Terraform policies and their tests.

    .DESCRIPTION
        Runs Format-LdoTfPolicy -Check, Invoke-LdoTfPolicyLint, Invoke-LdoTfPolicyValidate and
        Invoke-LdoTfPolicyTest over the same folders. Each runs even when an earlier one fails, so
        that one run shows every problem; the tests are left out when the policies are not valid,
        because tfpolicy would not run them.

        No HCP Terraform account is needed and no plan is judged. Needs terraform, for its
        formatter, tfpolicy, and the provider registry, which tfpolicy asks for the providers'
        schemas.

        Throws when any check fails, unless -SoftFail is set.

    .PARAMETER PolicyPath
        Folder of policies. Subfolders are included, apart from hidden and linked ones.

    .PARAMETER TestPath
        Folder of tests, laid out like -PolicyPath, when they are kept apart from the policies.

    .PARAMETER EvaluationStage
        Stage to check the policies for: plan (default) or setup.

    .PARAMETER ExcludeRule
        Rules Invoke-LdoTfPolicyLint leaves out.

    .PARAMETER AllowUntested
        When set, a policy without tests, or with something no test depends on, is a warning.

    .PARAMETER SoftFail
        When set, failures are logged as warnings instead of throwing.

    .EXAMPLE
        Invoke-LdoTfPolicyCheck -PolicyPath ./policies -TestPath ./tests

    .OUTPUTS
        None
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PolicyPath,
        [string]$TestPath = '',
        [ValidateSet('plan', 'setup')][string]$EvaluationStage = 'plan',
        [string[]]$ExcludeRule = @(),
        [switch]$AllowUntested,
        [switch]$SoftFail
    )

    # A folder that is not there, or a tool, is one error rather than one from each check.
    $null = Get-LdoTfPolicyFolder -Path $PolicyPath
    $null = Get-LdoTfPolicyRoot -PolicyPath $PolicyPath -TestPath $TestPath
    $folders = @{ PolicyPath = $PolicyPath; TestPath = $TestPath; SoftFail = $SoftFail }
    Assert-LdoCommand -Name 'terraform'
    Assert-LdoTfPolicy

    $failed = @()
    try { Format-LdoTfPolicy @folders -Check } catch { $failed += $_.Exception.Message }
    try { Invoke-LdoTfPolicyLint @folders -ExcludeRule $ExcludeRule } catch { $failed += $_.Exception.Message }
    try {
        Invoke-LdoTfPolicyValidate -PolicyPath $PolicyPath -EvaluationStage $EvaluationStage -SoftFail:$SoftFail
        Invoke-LdoTfPolicyTest @folders -EvaluationStage $EvaluationStage -AllowUntested:$AllowUntested
    }
    catch { $failed += $_.Exception.Message }
    if ($failed.Count -gt 0) {
        throw $($failed -join "`n")
    }
}

Export-ModuleMember -Function `
    Install-LdoTfPolicy, `
    Assert-LdoTfPolicy, `
    Invoke-LdoTfPolicyValidate, `
    Invoke-LdoTfPolicyLint, `
    Invoke-LdoTfPolicyTest, `
    Format-LdoTfPolicy, `
    Invoke-LdoTfPolicyCheck
