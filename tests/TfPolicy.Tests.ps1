BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force

    function New-PolicyFolder {
        # A folder below TestDrive holding the files given, by their path in it.
        param([hashtable]$File)

        $root = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory -Path $root | Out-Null
        foreach ($name in $File.Keys) {
            $path = Join-Path $root $name
            New-Item -ItemType Directory -Path (Split-Path -Path $path -Parent) -Force | Out-Null
            [System.IO.File]::WriteAllText($path, $File[$name])
        }
        return $root
    }

    function Invoke-InModule {
        # Runs a command in the module's own scope, where what it calls is mocked. The whole suite
        # runs in one session, in which a mock may otherwise land in another copy of the module.
        param([string]$Command, [hashtable]$With = @{})

        InModuleScope LibreDevOpsHelpers.TfPolicy -Parameters @{ Command = $Command; With = $With } { & $Command @With }
    }

    # A module policy needs no provider, so the real CLI can judge it without the network.
    $source = 'registry.terraform.io/libre-devops/storage-account/azurerm'
    $policy = @"
module_policy "$source" "version_pinned" {
  enforcement_level = "advisory"

  enforce {
    condition     = meta.version != null
    error_message = "Give the storage account module a version."
  }
}

"@
    $test = @"
policytest {
  targets = ["modules.policy.hcl"]
}

module "$source" "pinned" {
  meta = {
    source  = "$source"
    version = "5.2.0"
  }
}

module "$source" "unpinned" {
  expect_failure = true
  meta = {
    source  = "$source"
    version = null
  }
}

"@
    $good = @{ 'modules.policy.hcl' = $policy; 'modules.policytest.hcl' = $test }
}

Describe 'TfPolicy module surface' {
    It 'exports <_>' -ForEach @(
        'Install-LdoTfPolicy', 'Assert-LdoTfPolicy', 'Invoke-LdoTfPolicyValidate',
        'Invoke-LdoTfPolicyLint', 'Invoke-LdoTfPolicyTest', 'Format-LdoTfPolicy', 'Invoke-LdoTfPolicyCheck'
    ) {
        Get-Command $_ -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }
}

# The shared cases (tests/shared, copied from ldo-cli): ldo and ldo-go answer every one the same way.
BeforeDiscovery {
    $shared = Join-Path $PSScriptRoot 'shared'
    $read = (Get-Content -LiteralPath (Join-Path $shared 'tfpolicy-read.json') -Raw | ConvertFrom-Json -AsHashtable).cases
    $lint = (Get-Content -LiteralPath (Join-Path $shared 'tfpolicy-lint.json') -Raw | ConvertFrom-Json -AsHashtable).cases
}

Describe 'Reading HCL' {
    BeforeAll {
        function Get-Shape {
            # A body as one line of text: attributes by name, then blocks in order.
            param([object]$Body, [string]$Text)

            $attributes = foreach ($name in $Body.attributes.Keys | Sort-Object -CaseSensitive) {
                $value = $Body.attributes[$name]
                "$name = $(if ($Text) { $Text.Substring($value.Start, $value.End - $value.Start).Trim() } else { $value })"
            }
            $blocks = foreach ($block in $Body.blocks) {
                $line = if ($Text) { InModuleScope LibreDevOpsHelpers.TfPolicy -Parameters @{ Text = $Text; At = $block.Start } { Get-LdoHclLine -Text $Text -At $At } } else { $block.line }
                "$($block.type) $($block.labels -join ' ') line ${line}: $(Get-Shape -Body $block -Text $Text)"
            }
            "{ $(@($attributes) -join '; ') | $(@($blocks) -join '; ') }"
        }
    }

    It 'reads <name>' -ForEach $read {
        $result = InModuleScope LibreDevOpsHelpers.TfPolicy -Parameters @{ Text = $text } {
            try { Read-LdoHclBody -Text $Text -File } catch { $_.Exception.Message }
        }
        if ($_.ContainsKey('error')) { $result | Should -BeExactly $_.error }
        else { Get-Shape -Body $result -Text $(if ($text) { $text } else { ' ' }) | Should -BeExactly (Get-Shape -Body $_) }
    }
}

Describe 'Invoke-LdoTfPolicyLint' {
    It 'answers for <name>' -ForEach $lint {
        $root = New-PolicyFolder $files
        $with = @{ PolicyPath = Join-Path $root $policies; ExcludeRule = @($exclude | Where-Object { $_ }) }
        if ($tests) { $with.TestPath = Join-Path $root $tests }
        $lint = { Invoke-LdoTfPolicyLint @with }
        if ($_.ContainsKey('error')) {
            $lint | Should -Throw "*$([System.Management.Automation.WildcardPattern]::Escape($_.error))*"
            return
        }
        Clear-LdoFinding
        if ($findings.Count -gt 0) { $lint | Should -Throw "*$($findings.Count) fault(s)*" } else { $lint | Should -Not -Throw }
        $wanted = foreach ($finding in $findings) {
            $line = if ($null -ne $finding.line) { ":$($finding.line)" }
            "$(Split-Path -Path $finding.file -Leaf)${line}: $($finding.rule): $($finding.message)"
        }
        $found = (Get-LdoFinding | Where-Object Status -EQ 'FAIL').Detail
        "$found" | Should -BeExactly ($wanted -join "`n")
    }

    It 'says that a file is not UTF-8, and where' {
        $root = New-PolicyFolder $good
        [System.IO.File]::AppendAllText("$root/modules.policytest.hcl", "`n# caf$([char]0xE9)`n", [System.Text.Encoding]::Latin1)
        Clear-LdoFinding
        { Invoke-LdoTfPolicyLint -PolicyPath $root } | Should -Throw '*1 fault(s)*'
        (Get-LdoFinding).Detail | Should -BeExactly 'modules.policytest.hcl:20: file_unreadable: this is not UTF-8 text'
    }

    It 'reads a file that starts with the mark of UTF-8' {
        $root = New-PolicyFolder $good
        [System.IO.File]::WriteAllText("$root/modules.policy.hcl", $good.'modules.policy.hcl', [System.Text.UTF8Encoding]::new($true))
        { Invoke-LdoTfPolicyLint -PolicyPath $root } | Should -Not -Throw
    }

    It 'checks a file whose name starts with a dot, as tfpolicy reads it, but no hidden folder' {
        $root = New-PolicyFolder @{
            '.a.policy.hcl' = $policy.Replace('version_pinned', 'Pinned')
            '.a.policytest.hcl' = $test.Replace('modules.policy', '.a.policy')
            '.terraform/b.policy.hcl' = $policy.Replace('version_pinned', 'Vendored')
        }
        Clear-LdoFinding
        { Invoke-LdoTfPolicyLint -PolicyPath $root } | Should -Throw '*1 fault(s)*'
        (Get-LdoFinding).Detail | Should -BeExactly ".a.policy.hcl:1: name_not_snake_case: module_policy 'Pinned' is not in snake_case"
    }

    It 'says that a target is no policy file when it is <Name>' -ForEach @(
        @{ Name = 'empty'; Target = '' }
        @{ Name = 'the root of the disk'; Target = '/' }
        @{ Name = 'no path at all'; Target = "a`0.policy.hcl" }
        @{ Name = 'like a provider of PowerShell'; Target = 'a::b.policy.hcl' }
        @{ Name = 'in a folder that is not there'; Target = 'gone/modules.policy.hcl' }
        @{ Name = 'right but for its capitals'; Target = 'Modules.policy.hcl' }
    ) {
        $root = New-PolicyFolder @{ 'modules.policy.hcl' = $policy; 'modules.policytest.hcl' = $test.Replace('modules.policy.hcl', $Target) }
        Clear-LdoFinding
        { Invoke-LdoTfPolicyLint -PolicyPath $root } | Should -Throw '*1 fault(s)*'
        (Get-LdoFinding).Detail | Should -BeExactly "modules.policytest.hcl:2: target_unknown: there is no policy file '$Target'; a target starts from the folder of the policies"
    }

    It 'refuses a rule there is not, and names those there are' {
        { Invoke-LdoTfPolicyLint -PolicyPath (New-PolicyFolder $good) -ExcludeRule 'enforce' } | Should -Throw 'Unknown rule: enforce. The rules are enforce_missing,*'
    }

    It 'warns instead of throwing with -SoftFail' {
        $root = New-PolicyFolder @{ 'x.policy.hcl' = "locals {`n  aB = 1`n}`n" }
        Clear-LdoFinding
        { Invoke-LdoTfPolicyLint -PolicyPath $root -SoftFail } | Should -Not -Throw
        (Get-LdoFinding).Status | Should -Be 'WARN'
    }

    It 'lists in its help every rule there is' {
        $rules = InModuleScope LibreDevOpsHelpers.TfPolicy { $script:TfPolicyRules.Keys }
        $help = (Get-Help Invoke-LdoTfPolicyLint).description.Text -join "`n"
        foreach ($rule in $rules) { $help | Should -Match "(?m)^\s*$rule\s" }
    }
}

Describe 'Running tfpolicy over folders' {
    BeforeAll {
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Assert-LdoTfPolicy { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Get-LdoTfPolicyGap { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand {
            [pscustomobject]@{ ExitCode = [int]($Arguments -match 'broken').Count; Text = $Arguments -join ' ' }
        }
    }

    It 'fails when there is nothing to check: <Command>' -ForEach @(
        @{ Command = 'Invoke-LdoTfPolicyValidate' }, @{ Command = 'Invoke-LdoTfPolicyLint' }
        @{ Command = 'Invoke-LdoTfPolicyTest' }, @{ Command = 'Format-LdoTfPolicy' }
    ) {
        $root = New-PolicyFolder @{ 'main.tf' = ''; '.terraform/x.policy.hcl' = $policy }
        { Invoke-InModule $Command @{ PolicyPath = $root } } | Should -Throw '*so there is nothing to check*'
        { Invoke-InModule $Command @{ PolicyPath = "$root/nowhere" } } | Should -Throw '*Policy folder not found*'
    }

    It 'validates every folder that holds policies, and says every one that is wrong' {
        $root = New-PolicyFolder @{ 'a.policy.hcl' = ''; 'broken/b.policy.hcl' = ''; 'c/broken/c.policy.hcl' = ''; 'c/fine/c.policy.hcl' = '' }
        $failed = { Invoke-InModule Invoke-LdoTfPolicyValidate @{ PolicyPath = $root; EvaluationStage = 'setup' } } | Should -Throw -PassThru
        $failed.Exception.Message | Should -Match 'broken: policies are not valid, or.*c.broken: policies are not valid, or'
        $failed.Exception.Message | Should -Not -Match 'fine'
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand -Times 4 -Exactly -ParameterFilter {
            $Arguments[0] -eq 'validate' -and $Arguments -contains '--evaluation-stage=setup'
        }
    }

    It 'tests each folder with the tests in the same place, and passes extra arguments on' {
        $root = New-PolicyFolder @{ 'policies/net/a.policy.hcl' = ''; 'tests/net/a.policytest.hcl' = '' }
        Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = "$root/policies"; TestPath = "$root/tests"; ExtraArgs = '--input=a=b' }
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand -Times 1 -Exactly -ParameterFilter {
            $Arguments[1] -match 'policies.net$' -and $Arguments[2] -match 'tests.net$' -and $Arguments -contains '--input=a=b'
        }
    }

    It 'fails for policies with no tests, unless they may be untested' {
        $root = New-PolicyFolder @{ 'a.policy.hcl' = '' }
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = $root } } | Should -Throw '*have no tests*'
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = $root; AllowUntested = $true } } | Should -Not -Throw
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = $root; SoftFail = $true } } | Should -Not -Throw
    }

    It 'fails for tests that belong to no policies, <Name>' -ForEach @(
        @{ Name = 'in a folder without any'; File = 'policies/more/b.policytest.hcl' }
        @{ Name = 'left beside the policies'; File = 'policies/b.policytest.hcl' }
        @{ Name = 'in the wrong folder of tests'; File = 'tests/more/b.policytest.hcl' }
    ) {
        $root = New-PolicyFolder @{ 'policies/a.policy.hcl' = ''; 'tests/a.policytest.hcl' = ''; $File = '' }
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = "$root/policies"; TestPath = "$root/tests"; AllowUntested = $true } } | Should -Throw '*1 test file(s) belong to no policies*'
    }

    It 'does not follow linked folders, and the lint names them' -Skip:$IsWindows {
        $root = New-PolicyFolder @{ 'policies/net/a.policy.hcl' = ''; 'policies/.terraform/x' = ''; 'shared/broken.policy.hcl' = 'unread {' }
        foreach ($link in 'net/shared', 'current', '.terraform/cache') {
            New-Item -ItemType SymbolicLink -Path "$root/policies/$link" -Target "$root/$($link -eq 'current' ? 'policies/net' : 'shared')" | Out-Null
        }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Write-LdoLog { }
        { Invoke-InModule Invoke-LdoTfPolicyLint @{ PolicyPath = "$root/policies" } } | Should -Not -Throw
        { Invoke-InModule Invoke-LdoTfPolicyValidate @{ PolicyPath = "$root/policies" } } | Should -Not -Throw
        foreach ($link in 'current', 'net/shared') {
            Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Write-LdoLog -Times 1 -Exactly -ParameterFilter {
                $Level -eq 'WARN' -and $Message -eq "$root/policies/$link is a link, which is not followed, so nothing in it is checked."
            }
        }
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Write-LdoLog -Times 2 -Exactly -ParameterFilter { $Level -eq 'WARN' }
    }

    It 'does not run the tests in a linked folder' -Skip:$IsWindows {
        $root = New-PolicyFolder @{ 'policies/net/a.policy.hcl' = ''; 'tests/a.txt' = ''; 'shared/a.policytest.hcl' = '' }
        New-Item -ItemType SymbolicLink -Path "$root/tests/net" -Target "$root/shared" | Out-Null
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = "$root/policies"; TestPath = "$root/tests" } } | Should -Throw '*have no tests*'
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand -Times 0 -Exactly
    }

    It 'takes net and Net for two folders where they are two' -Skip:(-not $IsLinux) {
        $root = New-PolicyFolder @{ 'policies/net/a.policy.hcl' = ''; 'tests/Net/a.policytest.hcl' = '' }
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = "$root/policies"; TestPath = "$root/tests" } } | Should -Throw '*have no tests*1 test file(s) belong to no policies*'
    }

    It 'works from a drive of PowerShell''s own' {
        $root = New-PolicyFolder @{ 'policies/a.policy.hcl' = ''; 'tests/a.policytest.hcl' = '' }
        $null = New-PSDrive -Name ldopolicy -PSProvider FileSystem -Root $root -Scope Global
        try {
            Push-Location -LiteralPath 'ldopolicy:/'
            { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = 'policies'; TestPath = 'tests' } } | Should -Not -Throw
        }
        finally {
            Pop-Location
            Remove-PSDrive -Name ldopolicy -Scope Global
        }
    }

    It 'fails when the folder of tests is not there' {
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = (New-PolicyFolder $good); TestPath = './nowhere' } } | Should -Throw '*Policy test folder not found*'
    }
}

Describe 'Proving a condition in a copy' {
    It 'copies the plugins a policy names, as far from it as before' {
        $root = New-PolicyFolder @{
            'policies/a.policy.hcl' = "policy {`n  plugins {`n    example = {`n      source = `"../plugins/bin/example`"`n    }`n    absent = {`n      source = `"../plugins/bin/absent`"`n    }`n  }`n}`n"
            'policies/notes.md' = 'not copied'
            'tests/a.policytest.hcl' = "policytest {`n  plugins {`n    other = { source = `"../plugins/bin/other`" }`n  }`n}`n"
            'plugins/bin/example' = 'the plugin'
            'plugins/bin/other' = 'the plugin of a test'
        }
        $to = Join-Path $TestDrive ([guid]::NewGuid())
        $copy = InModuleScope LibreDevOpsHelpers.TfPolicy -Parameters @{ Root = $root; To = $to } {
            Copy-LdoTfPolicySet -PolicyFolder "$Root/policies" -TestFolder "$Root/tests" -Destination $To
        }
        Get-Content -LiteralPath "$($copy.Policies)/../plugins/bin/example" | Should -Be 'the plugin'
        Get-Content -LiteralPath "$($copy.Tests)/../plugins/bin/other" | Should -Be 'the plugin of a test'
        Get-Content -LiteralPath "$($copy.Tests)/a.policytest.hcl" -Raw | Should -BeExactly (Get-Content -LiteralPath "$root/tests/a.policytest.hcl" -Raw)
        (Get-ChildItem -LiteralPath $copy.Policies).Name | Should -Be 'a.policy.hcl'
    }

    It 'takes the messages out of the copy, on the lines they were on' {
        $enforce = "module_policy `"a`" `"b`" {`n  enforce {`n    error_message = <<-EOT`n      two`n      lines`n    EOT`n    info_message  = `"`${attrs.name}`" # why`n    condition     = true`n  }`n}`n"
        $root = New-PolicyFolder @{ 'a.policy.hcl' = $enforce; 'a.policytest.hcl' = '' }
        $copy = InModuleScope LibreDevOpsHelpers.TfPolicy -Parameters @{ Root = $root; To = (Join-Path $TestDrive ([guid]::NewGuid())) } {
            Copy-LdoTfPolicySet -PolicyFolder $Root -TestFolder $Root -Destination $To
        }
        Get-Content -LiteralPath "$($copy.Policies)/a.policy.hcl" -Raw |
            Should -BeExactly "module_policy `"a`" `"b`" {`n  enforce {`n    error_message = `"-`"`n`n`n`n    info_message  = `"-`" # why`n    condition     = true`n  }`n}`n"
    }

    It 'names a file it cannot read' {
        $root = New-PolicyFolder $good
        [System.IO.File]::AppendAllText("$root/modules.policy.hcl", "# caf$([char]0xE9)`n", [System.Text.Encoding]::Latin1)
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Assert-LdoTfPolicy { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand { [pscustomobject]@{ ExitCode = 0; Text = '' } }
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = $root } } | Should -Throw '*: modules.policy.hcl line 9: this is not UTF-8 text.'
    }

    It 'says so when the tests do not pass in the copy, instead of calling that a proof' {
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Assert-LdoTfPolicy { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand {
            [pscustomobject]@{ ExitCode = [int]($Arguments[1] -match 'ldo-tfpolicy-'); Text = 'no plugin' }
        }
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = (New-PolicyFolder $good) } } | Should -Throw '*but not in a copy*no plugin*'
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = (New-PolicyFolder $good); SoftFail = $true } } | Should -Not -Throw
    }

    It 'does not take a run that ran no test for a test that noticed' {
        # The registry answers for the first run and for the control, then stops.
        $script:runs = 0
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Assert-LdoTfPolicy { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand {
            $script:runs++
            $said = if ($script:runs -lt 3) { " # a.policytest.hcl...`npass" } else { 'Failure! Could not load provider schemas, so not executing tests.' }
            [pscustomobject]@{ ExitCode = [int]($script:runs -ge 3); Results = $said; Text = $said }
        }
        { Invoke-InModule Invoke-LdoTfPolicyTest @{ PolicyPath = (New-PolicyFolder $good) } } | Should -Throw '*could not run the tests in a copy*Could not load provider schemas*'
    }
}

Describe 'Without the CLI' {
    It 'says how to install it' {
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Get-Command { }
        { Invoke-InModule Assert-LdoTfPolicy } | Should -Throw '*Run Install-LdoTfPolicy first*'
    }

    It 'gives the results first and then the details, which come on a stream of their own' {
        function global:tfpolicy { "`e[1mone... fail`e[0m"; Write-Error 'why one failed' -ErrorAction Continue; 'two... pass'; $global:LASTEXITCODE = 1 }
        try { $run = InModuleScope LibreDevOpsHelpers.TfPolicy { Invoke-LdoTfPolicyCommand -Arguments 'test' } }
        finally { Remove-Item -Path function:tfpolicy }
        $run.ExitCode | Should -Be 1
        $run.Results | Should -BeExactly "one... fail`ntwo... pass"
        $run.Text | Should -BeExactly "one... fail`ntwo... pass`nwhy one failed"
    }

    It 'does not pass when it is there but cannot start' {
        function global:tfpolicy { throw 'Exec format error' }
        try {
            $global:LASTEXITCODE = 0
            { Invoke-LdoTfPolicyValidate -PolicyPath (New-PolicyFolder $good) } | Should -Throw 'tfpolicy could not be run: Exec format error'
        }
        finally { Remove-Item -Path function:tfpolicy }
    }
}

Describe 'With the CLI' -Skip:($null -eq (Get-Command tfpolicy -ErrorAction SilentlyContinue)) {
    BeforeAll {
        # Policies and their tests, with the source and the usual parts written once.
        function New-Case {
            param([string]$Body, [string]$Mock)
            New-PolicyFolder @{
                'modules.policy.hcl' = "module_policy `"$source`" `"it`" {`n  enforcement_level = `"advisory`"`n$Body}`n"
                'modules.policytest.hcl' = "policytest {`n  targets = [`"modules.policy.hcl`"]`n}`n$Mock"
            }
        }
        function New-Mock {
            param([string]$Name, [string]$Version, [string]$Given = $source, [switch]$Fails)
            "module `"$source`" `"$Name`" {`n  expect_failure = $("$Fails".ToLower())`n  meta = {`n    version   = $Version`n    source    = `"$Given`"`n  }`n}`n"
        }
        $enforce = "  enforce {`n    condition     = meta.version != null`n    error_message = `"Give it a version.`"`n  }`n"
    }

    It 'passes valid policies whose tests prove them, and leaves the files as they were' {
        $root = New-PolicyFolder $good
        Clear-LdoFinding
        Invoke-LdoTfPolicyValidate -PolicyPath $root
        Invoke-LdoTfPolicyTest -PolicyPath $root
        (Get-LdoFinding).Status | Should -Be 'PASS', 'PASS'
        (Get-LdoFinding)[1].Detail | Should -Not -Match '\x1b'
        foreach ($name in $good.Keys) { [System.IO.File]::ReadAllText("$root/$name") | Should -BeExactly $good[$name] }
    }

    It 'leaves the exit code at 0 when it passes, and when told to warn' {
        $global:LASTEXITCODE = 7
        Invoke-LdoTfPolicyTest -PolicyPath (New-PolicyFolder $good)
        $global:LASTEXITCODE | Should -Be 0
        Invoke-LdoTfPolicyValidate -PolicyPath (New-PolicyFolder @{ 'modules.policy.hcl' = $policy.Replace('advisory', 'sometimes') }) -SoftFail
        $global:LASTEXITCODE | Should -Be 0
    }

    It 'passes tests kept in a folder of their own' {
        $root = New-PolicyFolder @{ 'policies/modules.policy.hcl' = $policy; 'tests/modules.policytest.hcl' = $test }
        { Invoke-LdoTfPolicyTest -PolicyPath "$root/policies" -TestPath "$root/tests" } | Should -Not -Throw
    }

    It 'fails policies that are not valid, unless told to warn' {
        $root = New-PolicyFolder @{ 'modules.policy.hcl' = $policy.Replace('advisory', 'sometimes') }
        { Invoke-LdoTfPolicyValidate -PolicyPath $root } | Should -Throw '*policies are not valid, or could not be checked (exit 1)*'
        { Invoke-LdoTfPolicyValidate -PolicyPath $root -SoftFail } | Should -Not -Throw
    }

    It 'fails tests that fail' {
        $root = New-PolicyFolder @{ 'modules.policy.hcl' = $policy; 'modules.policytest.hcl' = $test.Replace('"5.2.0"', 'null') }
        { Invoke-LdoTfPolicyTest -PolicyPath $root -AllowUntested } | Should -Throw '*tests fail, or could not be run (exit 1)*'
    }

    It 'finds what the tests do not prove: <Name>' -ForEach @(
        @{ Name = 'nothing breaks it'; Gap = '*condition failing*'; Mocks = @(@{ Name = 'pinned'; Version = '"5.2.0"' }) }
        @{ Name = 'nothing meets it'; Gap = '*condition passing*'; Mocks = @(@{ Name = 'unpinned'; Version = 'null'; Fails = $true }) }
        @{ Name = 'a condition written as true'; Gap = '*condition failing*'; Condition = 'true # for now'; Mocks = @(@{ Name = 'pinned'; Version = '"5.2.0"' }) }
        @{ Name = 'a ban that nothing shows'; Gap = '*condition failing*'; Condition = 'false'; Filter = 'meta.version == null'; Mocks = @(@{ Name = 'pinned'; Version = '"5.2.0"' }) }
        @{ Name = 'a policy that does nothing'; Gap = '*enforces nothing*'; Empty = $true; Mocks = @(@{ Name = 'pinned'; Version = '"5.2.0"' }) }
        @{ Name = 'nothing the filter leaves out'; Gap = '*depends on this filter*'; Filter = 'meta.source != "other"'; Mocks = @(
                @{ Name = 'pinned'; Version = '"5.2.0"' }, @{ Name = 'unpinned'; Version = 'null'; Fails = $true })
        }
    ) {
        $body = "$(if ($Filter) { "  filter = $Filter`n" })$(if (-not $Empty) { $enforce })"
        if ($Condition) { $body = $body.Replace('meta.version != null', $Condition) }
        $root = New-Case -Body $body -Mock (($Mocks | ForEach-Object { New-Mock @_ }) -join "`n")
        Clear-LdoFinding
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Throw '*the tests pass but leave 1 gap(s)*'
        (Get-LdoFinding).Detail | Should -BeLike "modules.policy.hcl line *, module_policy `"$source`" `"it`": $Gap"
        { Invoke-LdoTfPolicyTest -PolicyPath $root -AllowUntested } | Should -Not -Throw
    }

    It 'asks no more of <Name>' -ForEach @(
        @{ Name = 'a ban than a test of what it bans'; Condition = 'false # not this one'; Mocks = @(@{ Name = 'pinned'; Version = '"5.2.0"'; Fails = $true }) }
        @{ Name = 'a ban in brackets than a test of what it bans'; Condition = '(false)'; Mocks = @(@{ Name = 'pinned'; Version = '"5.2.0"'; Fails = $true }) }
        @{ Name = 'a ban with a comment in it than a test of what it bans'; Condition = '/* a */ ( /* b */ false ) # c'; Mocks = @(@{ Name = 'pinned'; Version = '"5.2.0"'; Fails = $true }) }
        @{ Name = 'a filter that leaves nothing out'; Filter = 'true'; Condition = 'meta.version != null'; Mocks = @(
                @{ Name = 'pinned'; Version = '"5.2.0"' }, @{ Name = 'unpinned'; Version = 'null'; Fails = $true })
        }
    ) {
        $body = "$(if ($Filter) { "  filter = $Filter`n" })$($enforce.Replace('meta.version != null', $Condition))"
        { Invoke-LdoTfPolicyTest -PolicyPath (New-Case -Body $body -Mock (($Mocks | ForEach-Object { New-Mock @_ }) -join "`n")) } | Should -Not -Throw
    }

    It 'finds what the tests do not prove of a policy in a file whose name starts with a dot' {
        $mocks = "policytest {`n  targets = [`".a.policy.hcl`"]`n}`n$(New-Mock -Name 'pinned' -Version '"5.2.0"')"
        $root = New-PolicyFolder @{ '.a.policy.hcl' = $policy; '.a.policytest.hcl' = $mocks }
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Throw '*the tests pass but leave 1 gap(s)*'
        [System.IO.File]::WriteAllText("$root/.a.policytest.hcl", "$mocks`n$(New-Mock -Name 'unpinned' -Version 'null' -Fails)")
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Not -Throw
    }

    It 'is not misled by a message that reads what a mock leaves out' {
        # Neither policy has a test of what it lets through. Fixing one to false makes it speak about the
        # mock of the other, which does not hold what its message reads.
        $first = $enforce.Replace('Give it a version.', 'Give `${attrs.one} a version.')
        $second = $enforce.Replace('meta.version != null', 'meta.source != "other"').Replace('Give it a version.', 'Not `${attrs.two}.')
        $root = New-PolicyFolder @{
            'modules.policy.hcl' = "module_policy `"$source`" `"first`" {`n  enforcement_level = `"advisory`"`n$first}`n`nmodule_policy `"$source`" `"second`" {`n  enforcement_level = `"advisory`"`n$second}`n"
            'modules.policytest.hcl' = "policytest {`n  targets = [`"modules.policy.hcl`"]`n}`n" +
            (New-Mock -Name 'unpinned' -Version 'null' -Fails).Replace('  meta =', "  attrs = { one = `"a`" }`n  meta =") +
            (New-Mock -Name 'other' -Version '"5.2.0"' -Given 'other' -Fails).Replace('  meta =', "  attrs = { two = `"b`" }`n  meta =")
        }
        Clear-LdoFinding
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Throw '*leave 2 gap(s)*'
        (Get-LdoFinding).Detail | Should -BeLike '*"first": *condition passing*"second": *condition passing*'
    }

    It 'checks policies that may not be changed, and leaves them so' {
        $root = New-PolicyFolder $good
        Get-ChildItem -LiteralPath $root | ForEach-Object { $_.IsReadOnly = $true }
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Not -Throw
        Get-ChildItem -LiteralPath $root | ForEach-Object IsReadOnly | Should -Be $true, $true
    }

    It 'passes for a caller who wants an error whenever a program fails' {
        $before = $global:PSNativeCommandUseErrorActionPreference
        $global:PSNativeCommandUseErrorActionPreference = $true
        try { { Invoke-LdoTfPolicyTest -PolicyPath (New-PolicyFolder $good) } | Should -Not -Throw }
        finally { $global:PSNativeCommandUseErrorActionPreference = $before }
    }

    It 'finds the one condition of several that a shared failure hides' {
        # Both conditions fail on the one mock, so either could be dead and the test would pass.
        $second = $enforce.Replace('meta.version != null', 'meta.source != "other"')
        $root = New-Case -Body "$enforce$second" -Mock ("$(New-Mock -Name 'good' -Version '"5.2.0"')`n$(New-Mock -Name 'bad' -Version 'null' -Given 'other' -Fails)")
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Throw '*leave 2 gap(s)*'
        $root = New-Case -Body "$enforce$second" -Mock (@(
                New-Mock -Name 'good' -Version '"5.2.0"'
                New-Mock -Name 'unpinned' -Version 'null' -Fails
                New-Mock -Name 'other' -Version '"5.2.0"' -Given 'other' -Fails
            ) -join "`n")
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Not -Throw
    }

    It 'finds a gap in the second file of a folder, with the first as it was' {
        $root = New-PolicyFolder @{
            'a.policy.hcl' = $policy
            'b.policy.hcl' = $policy.Replace('version_pinned', 'never_tested').Replace('meta.version != null', 'meta.source != "other"')
            'a.policytest.hcl' = $test.Replace('modules.policy.hcl', 'a.policy.hcl') -replace '\["a', '["a.policy.hcl", "b'
        }
        Clear-LdoFinding
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Throw '*leave 1 gap(s)*'
        (Get-LdoFinding).Detail | Should -BeLike 'b.policy.hcl line 5, *"never_tested": *condition failing*'
    }

    It 'passes a filter with a test of what it leaves out' {
        $root = New-Case -Body "  filter = meta.source != `"other`"`n$enforce" -Mock (@(
                New-Mock -Name 'pinned' -Version '"5.2.0"'
                New-Mock -Name 'unpinned' -Version 'null' -Fails
                New-Mock -Name 'other' -Version 'null' -Given 'other'
            ) -join "`n")
        { Invoke-LdoTfPolicyTest -PolicyPath $root } | Should -Not -Throw
    }

    It 'leaves no scratch folder behind, whether the tests pass or not' {
        # A temporary folder of its own, so that nothing else running here is mistaken for a leftover.
        $temp = (New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid()))).FullName
        $before = @{}
        foreach ($name in 'TMPDIR', 'TMP', 'TEMP') {
            $before[$name] = [System.Environment]::GetEnvironmentVariable($name)
            [System.Environment]::SetEnvironmentVariable($name, $temp)
        }
        try {
            Invoke-LdoTfPolicyTest -PolicyPath (New-PolicyFolder $good)
            Invoke-LdoTfPolicyTest -PolicyPath (New-Case -Body $enforce -Mock (New-Mock -Name 'pinned' -Version '"5.2.0"')) -SoftFail
            [System.IO.Path]::GetTempPath().TrimEnd('/', '\') | Should -Be $temp
            Get-ChildItem -LiteralPath $temp -Directory -Filter 'ldo-tfpolicy-*' | Should -BeNullOrEmpty
        }
        finally {
            foreach ($name in $before.Keys) { [System.Environment]::SetEnvironmentVariable($name, $before[$name]) }
        }
    }
}

Describe 'Format-LdoTfPolicy' {
    BeforeAll {
        # Stands in for terraform: every line loses its indent, and each run is counted.
        function global:terraform {
            $script:formatted = Get-ChildItem -LiteralPath $args[-1] -Recurse -Filter '*.tf'
            foreach ($file in $script:formatted) { [System.IO.File]::WriteAllText($file.FullName, ([System.IO.File]::ReadAllText($file.FullName) -replace '(?m)^ +', '')) }
            $global:LASTEXITCODE = 0
        }
    }
    AfterAll { Remove-Item -Path function:terraform }

    It 'formats policies and tests, and nothing else' {
        $root = New-PolicyFolder @{ 'a.policy.hcl' = "a {`n  b = 1`n}`n"; 'tests/a.policytest.hcl' = "  c = 1`n"; 'main.tf' = "  d = 1`n"; 'x.tftest.hcl' = "  e = 1`n" }
        { Format-LdoTfPolicy -PolicyPath $root -Check } | Should -Throw '*not formatted*a.policy.hcl*a.policytest.hcl*'
        [System.IO.File]::ReadAllText("$root/a.policy.hcl") | Should -BeExactly "a {`n  b = 1`n}`n"
        Format-LdoTfPolicy -PolicyPath $root
        [System.IO.File]::ReadAllText("$root/a.policy.hcl") | Should -BeExactly "a {`nb = 1`n}`n"
        [System.IO.File]::ReadAllText("$root/tests/a.policytest.hcl") | Should -BeExactly "c = 1`n"
        [System.IO.File]::ReadAllText("$root/main.tf") | Should -BeExactly "  d = 1`n"
        [System.IO.File]::ReadAllText("$root/x.tftest.hcl") | Should -BeExactly "  e = 1`n"
        { Format-LdoTfPolicy -PolicyPath $root -Check } | Should -Not -Throw
    }

    It 'says so when terraform cannot read a file, and only warns about it when told to' {
        $root = New-PolicyFolder @{ 'a.policy.hcl' = "a = `"open`n" }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy terraform { $global:LASTEXITCODE = 2 }
        { Invoke-InModule Format-LdoTfPolicy @{ PolicyPath = $root; Check = $true } } | Should -Throw '*terraform fmt cannot read every file*'
        { Invoke-InModule Format-LdoTfPolicy @{ PolicyPath = $root; Check = $true; SoftFail = $true } } | Should -Not -Throw
        { Invoke-InModule Format-LdoTfPolicy @{ PolicyPath = $root } } | Should -Throw '*terraform fmt*'
        [System.IO.File]::ReadAllText("$root/a.policy.hcl") | Should -BeExactly "a = `"open`n"
    }

    It 'leaves what is not UTF-8 in a file as it is' {
        $latin = [System.Text.Encoding]::Latin1
        $root = New-PolicyFolder @{ 'a.policy.hcl' = '' }
        [System.IO.File]::WriteAllText("$root/a.policy.hcl", "# caf$([char]0xE9)`n  a = 1`n", $latin)
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy terraform {
            $copy = (Get-ChildItem -LiteralPath $args[-1] -Recurse -Filter '*.tf').FullName
            $latin = [System.Text.Encoding]::Latin1
            [System.IO.File]::WriteAllText($copy, [System.IO.File]::ReadAllText($copy, $latin).Replace('  a', 'a'), $latin)
            $global:LASTEXITCODE = 0
        }
        Invoke-InModule Format-LdoTfPolicy @{ PolicyPath = $root }
        [System.IO.File]::ReadAllText("$root/a.policy.hcl", $latin) | Should -BeExactly "# caf$([char]0xE9)`na = 1`n"
    }

    It 'formats a file whose name starts with a dot, which terraform fmt passes over' {
        $root = New-PolicyFolder @{ '.a.policy.hcl' = "  a = 1`n"; '.git/b.policy.hcl' = "  b = 1`n" }
        Format-LdoTfPolicy -PolicyPath $root
        '.a.policy.hcl', '.git/b.policy.hcl' | ForEach-Object { [System.IO.File]::ReadAllText("$root/$_") } | Should -Be "a = 1`n", "  b = 1`n"
    }

    It 'does not hand terraform the PWD of the shell, which may be a link' {
        $root = New-PolicyFolder @{ 'a.policy.hcl' = "a = 1`n" }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy terraform { $global:LASTEXITCODE = [int](Test-Path env:PWD) }
        $before = $env:PWD
        try {
            $env:PWD = '/a/link'
            { Invoke-InModule Format-LdoTfPolicy @{ PolicyPath = $root; Check = $true } } | Should -Not -Throw
            $env:PWD | Should -BeExactly '/a/link'
        }
        finally { $env:PWD = $before }
    }

    It 'formats both of two files whose names differ only in capitals' -Skip:(-not $IsLinux) {
        $root = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory -Path $root | Out-Null
        'a.policy.hcl', 'A.policy.hcl' | ForEach-Object { [System.IO.File]::WriteAllText("$root/$_", "  a = 1`n") }
        Format-LdoTfPolicy -PolicyPath $root
        'a.policy.hcl', 'A.policy.hcl' | ForEach-Object { [System.IO.File]::ReadAllText("$root/$_") } | Should -Be "a = 1`n", "a = 1`n"
    }

    It 'formats tests kept in a folder of their own, and no other folder' {
        $root = New-PolicyFolder @{ 'policies/a.policy.hcl' = "  a = 1`n"; 'tests/a.policytest.hcl' = "  b = 1`n"; 'other/a.policytest.hcl' = "  c = 1`n" }
        { Format-LdoTfPolicy -PolicyPath "$root/policies" -TestPath "$root/tests" -Check -SoftFail } | Should -Not -Throw
        Format-LdoTfPolicy -PolicyPath "$root/policies" -TestPath "$root/tests"
        'policies/a.policy.hcl', 'tests/a.policytest.hcl', 'other/a.policytest.hcl' |
            ForEach-Object { [System.IO.File]::ReadAllText("$root/$_") } | Should -Be "a = 1`n", "b = 1`n", "  c = 1`n"
    }
}

Describe 'Invoke-LdoTfPolicyCheck' {
    BeforeAll {
        # Each check says it ran, and fails when the folder is named for it.
        $ran = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Assert-LdoCommand { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Assert-LdoTfPolicy { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Format-LdoTfPolicy { $ran.Add('format'); if ($PolicyPath -match 'format') { throw 'format failed' } }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyLint { $ran.Add('lint'); if ($PolicyPath -match 'lint') { throw 'lint failed' } }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyValidate { $ran.Add('validate'); if ($PolicyPath -match 'validate') { throw 'validate failed' } }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyTest { $ran.Add('test'); if ($PolicyPath -match 'test$') { throw 'test failed' } }
    }
    BeforeEach { $ran.Clear() }

    It 'runs <Runs> and says what failed: <Folder>' -ForEach @(
        @{ Folder = 'fine'; Runs = 'format lint validate test'; Fails = $null }
        @{ Folder = 'format-lint-test'; Runs = 'format lint validate test'; Fails = "format failed`nlint failed`ntest failed" }
        @{ Folder = 'validate'; Runs = 'format lint validate'; Fails = 'validate failed' }
    ) {
        $root = New-PolicyFolder @{ "$Folder/a.policy.hcl" = '' }
        $check = { Invoke-InModule Invoke-LdoTfPolicyCheck @{ PolicyPath = "$root/$Folder" } }
        if ($Fails) { $check | Should -Throw $Fails } else { $check | Should -Not -Throw }
        $ran -join ' ' | Should -Be $Runs
    }

    It 'passes on what it is given' {
        $root = New-PolicyFolder @{ 'p/a.policy.hcl' = '' }
        Invoke-InModule Invoke-LdoTfPolicyCheck @{
            PolicyPath = "$root/p"; TestPath = $root; EvaluationStage = 'setup'
            ExcludeRule = 'targets_missing'; AllowUntested = $true; SoftFail = $true
        }
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Format-LdoTfPolicy -Times 1 -Exactly -ParameterFilter { $Check -and $SoftFail -and $TestPath -eq "$root" }
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyLint -Times 1 -Exactly -ParameterFilter { $ExcludeRule -eq 'targets_missing' -and $SoftFail -and $TestPath -eq "$root" }
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyValidate -Times 1 -Exactly -ParameterFilter { $EvaluationStage -eq 'setup' -and $SoftFail }
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyTest -Times 1 -Exactly -ParameterFilter { $EvaluationStage -eq 'setup' -and $AllowUntested -and $SoftFail -and $TestPath -eq "$root" }
    }

    It 'fails once when there are no policies, before any check' {
        { Invoke-InModule Invoke-LdoTfPolicyCheck @{ PolicyPath = (New-PolicyFolder @{ 'main.tf' = '' }) } } | Should -Throw '*so there is nothing to check*'
        $ran | Should -BeNullOrEmpty
    }
}

Describe 'Installing tfpolicy' {
    It 'refuses what is not a version, <_>' -ForEach @('newest', '0.5', '../0.5.0', '0.5.0; rm') {
        { Install-LdoTfPolicy -Version $_ } | Should -Throw 'Not a tfpolicy version*'
    }

    It 'says so when another one answers' -Skip:$IsWindows {
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Save-LdoTfPolicyBinary { 'nowhere' }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Get-LdoOperatingSystem { 'Linux' }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy chmod { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Move-Item { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Assert-LdoCommand { }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Get-Command { [pscustomobject]@{ Source = '/opt/tfpolicy' } }
        Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-LdoTfPolicyCommand { [pscustomobject]@{ ExitCode = 0; Text = '0.3.0' } }
        { Invoke-InModule Install-LdoTfPolicy @{ Version = 'v0.3.0' } } | Should -Not -Throw
        { Invoke-InModule Install-LdoTfPolicy @{ Version = '0.5.0' } } | Should -Throw 'tfpolicy 0.5.0 was installed, but /opt/tfpolicy says it is: 0.3.0'
        Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Move-Item -Times 2 -Exactly -ParameterFilter { $Destination -eq '/usr/local/bin/tfpolicy' }
    }

    Context 'the download' {
        BeforeAll {
            Mock -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-WebRequest {
                if ($Uri -like '*SHA256SUMS') { [System.IO.File]::WriteAllText($OutFile, $sums) }
                else { Copy-Item -LiteralPath $archive -Destination $OutFile }
            }
            function Save-Binary {
                $to = Join-Path $TestDrive ([guid]::NewGuid())
                New-Item -ItemType Directory -Path $to | Out-Null
                InModuleScope LibreDevOpsHelpers.TfPolicy -Parameters @{ To = $to } {
                    Save-LdoTfPolicyBinary -Version '0.5.0' -Platform 'linux' -Architecture 'arm64' -Destination $To
                }
            }
            $binary = Join-Path $TestDrive 'tfpolicy'
            'the binary' | Set-Content -LiteralPath $binary
            $archive = Join-Path $TestDrive 'made.zip'
            Compress-Archive -LiteralPath $binary -DestinationPath $archive
            $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
        }

        It 'unpacks the build asked for when it matches its published SHA-256' {
            $sums = "$('0' * 64)  tfpolicy_0.5.0_linux_amd64.zip`n$hash  tfpolicy_0.5.0_linux_arm64.zip`n"
            Get-Content -LiteralPath (Save-Binary) | Should -Be 'the binary'
            Should -Invoke -ModuleName LibreDevOpsHelpers.TfPolicy Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://releases.hashicorp.com/tfpolicy/0.5.0/tfpolicy_0.5.0_linux_arm64.zip'
            }
        }

        It 'refuses a build that does not match' {
            $sums = "$('0' * 64)  tfpolicy_0.5.0_linux_arm64.zip`n"
            { Save-Binary } | Should -Throw '*does not match its published SHA-256*'
        }

        It 'refuses a build with no SHA-256 published for it' {
            $sums = "$hash  tfpolicy_0.5.0_linux_amd64.zip`n"
            { Save-Binary } | Should -Throw '*publishes no SHA-256 for tfpolicy_0.5.0_linux_arm64.zip*'
        }
    }
}
