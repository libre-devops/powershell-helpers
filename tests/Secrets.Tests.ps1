BeforeDiscovery {
    # The shared cases (tests/shared/keychain.json, copied from ldo-cli): the ldo CLI writes and
    # reads each system's store the same way, since both use the same entries.
    $shared = (Get-Content -Raw -Encoding utf8 (Join-Path $PSScriptRoot 'shared' 'keychain.json') | ConvertFrom-Json -AsHashtable).cases
    function Get-SharedCase([string]$Kind) {
        foreach ($case in $shared) { if ($case.kind -ceq $Kind) { @{ Name = $case.name; Case = $case } } }
    }
    $script:saves = @(Get-SharedCase save)
    $script:macReads = @(Get-SharedCase macos-read)
    $script:lengths = @(Get-SharedCase length)
    $script:names = @(Get-SharedCase name)
    $script:turns = @(Get-SharedCase windows-turn)
    # Windows and macOS always have the real one. Linux has where a keyring is running, which
    # LDO_TEST_KEYRING=1 says: a build machine or WSL has none unless it starts one.
    $script:noStore = -not ($IsWindows -or $IsMacOS -or $env:LDO_TEST_KEYRING -ceq '1')
}

BeforeAll {
    # Every test file imports the module into the one session they all run in. Without the
    # earlier copies gone, these tests call one copy and mock another.
    Get-Module LibreDevOpsHelpers* -All | Remove-Module -Force
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # Fakes of what each store is reached through. The two commands act as their own source says
    # they do, the parts that lose a secret included:
    # https://github.com/apple-oss-distributions/Security (SecurityTool) and
    # https://gitlab.gnome.org/GNOME/libsecret (tool/secret-tool.c).

    class FakeTurn : System.IDisposable {
        [object]$Over
        FakeTurn([object]$over, [string]$name) {
            if ($over.Held) { throw 'a turn is taken while another is held' }
            $this.Over = $over
            $over.Held = $name
        }
        [void] Dispose() { $this.Over.Held = '' }
    }

    class FakeCredentialManager {
        [System.Collections.Generic.Dictionary[string, byte[]]]$Kept = [System.Collections.Generic.Dictionary[string, byte[]]]::new()
        [string]$User
        [string]$Broken      # what every call fails with, as it does for a service
        [bool]$Forgets       # what is written is not kept
        [bool]$Undeletes     # what is deleted stays
        [int]$MixesUp        # how many of the next changes are right when read at once, and undone when it settles
        [object]$Undone
        [string]$Held        # the lock that is held now
        [System.Collections.Generic.List[string]]$Calls = [System.Collections.Generic.List[string]]::new()  # each with its lock
        [System.IDisposable] Turn([string]$name) { return [FakeTurn]::new($this, $name) }
        [void] Settle() {
            $this.Calls.Add("settle $($this.Held)")
            if ($null -ne $this.Undone) { $this.Kept = $this.Undone }
            $this.Undone = $null
        }
        [void] Change() {
            if ($this.MixesUp -le 0) { return }
            $this.MixesUp--
            $this.Undone = [System.Collections.Generic.Dictionary[string, byte[]]]::new($this.Kept)
        }
        [byte[]] Read([string]$target) {
            $this.Check('read')
            if ($this.Kept.ContainsKey($target)) { return $this.Kept[$target] }
            return $null
        }
        [void] Write([string]$target, [string]$user, [byte[]]$blob) {
            $this.Check('write')
            if ($blob.Length -gt 2560) { throw [System.ComponentModel.Win32Exception]::new(1783) }
            $this.User = $user
            $this.Change()
            if (-not $this.Forgets) { $this.Kept[$target] = $blob }
        }
        [bool] Delete([string]$target) {
            $this.Check('delete')
            $found = $this.Kept.ContainsKey($target)
            $this.Change()
            if (-not $this.Undeletes) { $null = $this.Kept.Remove($target) }
            return $found
        }
        [void] Check([string]$call) {
            $this.Calls.Add("$call $($this.Held)")
            if ($this.Broken) { throw [System.InvalidOperationException]::new($this.Broken) }
        }
    }

    class FakeCommand {
        [System.Collections.Generic.Dictionary[string, byte[]]]$Kept = [System.Collections.Generic.Dictionary[string, byte[]]]::new()
        [System.Collections.Generic.List[object]]$Calls = [System.Collections.Generic.List[object]]::new()
        static [hashtable] Ended([int]$code, [string]$said) { return @{ Code = $code; Out = [byte[]]::new(0); Said = $said } }
    }

    class FakeSecurity : FakeCommand {
        [int]$Refuses        # an error of the keychain's own to end with: its last byte

        [hashtable] Run([string[]]$arguments, [byte[]]$given) {
            $this.Calls.Add(@{ Arguments = $arguments; Given = $given })
            if ($arguments[0] -cne '-i') { return $this.Command($arguments) }
            $done = [FakeCommand]::Ended(0, '')
            foreach ($line in [System.Text.Encoding]::ASCII.GetString($given).Split("`n")) {
                # It takes 4,095 characters of a line as one command, and the rest as another.
                while ($line.Length -gt 0) {
                    $part = $line.Substring(0, [Math]::Min($line.Length, 4095))
                    $line = $line.Substring($part.Length)
                    $ended = $this.Command($part.Split(' '))
                    $done.Code = $ended.Code
                    $done.Said += $ended.Said
                }
            }
            return $done
        }

        [hashtable] Command([string[]]$arguments) {
            $value = @{}
            for ($at = 1; $at -lt $arguments.Length; $at++) {
                if ($arguments[$at] -cin '-s', '-a', '-X') { $value[$arguments[$at]] = $arguments[$at + 1]; $at++ }
            }
            $entry = "$($value['-s']) $($value['-a'])"
            $found = $this.Kept.ContainsKey($entry)
            $action = $arguments[0]
            if ($action -cnotin 'add-generic-password', 'find-generic-password', 'delete-generic-password') {
                return [FakeCommand]::Ended(1, "security: unknown command `"$action`"`n")
            }
            if ($this.Refuses) { return [FakeCommand]::Ended($this.Refuses, $(if ($action -clike 'add-*') { "security: SecKeychainItemCreateFromContent: refused`n" })) }
            if ($action -clike 'add-*') {
                if ($found -and $arguments -cnotcontains '-U') { return [FakeCommand]::Ended(45, "security: The specified item already exists in the keychain.`n") }
                $this.Kept[$entry] = [Convert]::FromHexString($value['-X'])
                return [FakeCommand]::Ended(0, '')
            }
            if (-not $found) { return [FakeCommand]::Ended(44, "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.`n") }
            if ($action -clike 'delete-*') {
                $null = $this.Kept.Remove($entry)
                return [FakeCommand]::Ended(0, "password has been deleted.`n")
            }
            [byte[]]$secret = $this.Kept[$entry]
            $plain = @($secret | Where-Object { $_ -lt 0x20 -or $_ -gt 0x7e }).Count -eq 0
            if ($arguments -ccontains '-w') {
                $shown = if ($plain) { [System.Text.Encoding]::Latin1.GetString($secret) } else { [Convert]::ToHexString($secret).ToLowerInvariant() }
                return @{ Code = 0; Out = [System.Text.Encoding]::Latin1.GetBytes("$shown`n"); Said = '' }
            }
            $shown = if ($plain -and $secret -notcontains 0x5c) { "`"$([System.Text.Encoding]::Latin1.GetString($secret))`"" } else { "0x$([Convert]::ToHexString($secret))  `"...`"" }
            return @{ Code = 0; Out = [byte[]]::new(0); Said = "password: $shown`n" }
        }
    }

    class FakeSecretTool : FakeCommand {
        [string]$Broken      # what it says of a keyring out of reach

        [hashtable] Run([string[]]$arguments, [byte[]]$given) {
            $this.Calls.Add(@{ Arguments = $arguments; Given = $given })
            if ($this.Broken) { return [FakeCommand]::Ended(1, $this.Broken) }
            $named = ($arguments | Select-Object -Last 4) -join ' '
            if ($arguments[0] -ceq 'store') {
                if ($arguments[1] -cnotlike '--label=*') { return [FakeCommand]::Ended(2, "secret-tool: must specify a label`n") }
                # It says when a secret is longer than it reads, keeps what it read, and ends well.
                $long = $given.Length -ge 8192
                $this.Kept[$named] = if ($long) { $given[0..8191] } else { $given }
                return [FakeCommand]::Ended(0, $(if ($long) { "secret-tool: password is too long`n" }))
            }
            if (-not $this.Kept.ContainsKey($named)) { return [FakeCommand]::Ended(1, '') }
            if ($arguments[0] -ceq 'lookup') { return @{ Code = 0; Out = $this.Kept[$named]; Said = '' } }
            $null = $this.Kept.Remove($named)
            return [FakeCommand]::Ended(0, '')
        }
    }

    class FakeAnswers {
        # A command that ends the same way each time it is asked with the same last word.
        [hashtable]$Answers
        [System.Collections.Generic.List[string]]$Asked = [System.Collections.Generic.List[string]]::new()
        FakeAnswers([hashtable]$answers) { $this.Answers = $answers }
        [hashtable] Run([string[]]$arguments, [byte[]]$given) {
            $this.Asked.Add($arguments[-1])
            return $this.Answers[$arguments[-1]]
        }
    }

    function Get-Fake([string]$Kind) {
        switch ($Kind) {
            'windows' { [FakeCredentialManager]::new() }
            'macos' { [FakeSecurity]::new() }
            'linux' { [FakeSecretTool]::new() }
        }
    }

    function Get-Store([string]$Kind, [object]$Over) {
        InModuleScope LibreDevOpsHelpers.Secrets -Parameters @{ kind = $Kind; over = $Over } {
            param($kind, $over)
            switch ($kind) {
                'windows' { [LdoWindowsSecretStore]::new('ldo', $over) }
                'macos' { [LdoMacSecretStore]::new('ldo', $over) }
                'linux' { [LdoLinuxSecretStore]::new('ldo', $over) }
            }
        }
    }

    function Get-RealCommand([string]$Path, [double]$Seconds = 20) {
        InModuleScope LibreDevOpsHelpers.Secrets -Parameters @{ path = $Path; seconds = $Seconds } {
            param($path, $seconds)
            [LdoSecretCommand]::new($path, [timespan]::FromSeconds($seconds))
        }
    }

    # What a call fails with: the error's message, and whether it is one of this module's.
    function Get-Failure([scriptblock]$Call) {
        try { $null = & $Call }
        catch {
            $cause = $_.Exception
            while ($null -ne $cause.InnerException) { $cause = $cause.InnerException }
            if ($cause.GetType().Name -cne 'LdoSecretError') { throw }
            return $cause.Message
        }
        throw 'it did not fail'
    }

    function Test-Same([string]$One, [string]$Other) { [string]::Equals($One, $Other, [System.StringComparison]::Ordinal) }
    function ConvertTo-Hex([byte[]]$Bytes) { [Convert]::ToHexString($Bytes).ToLowerInvariant() }
    function ConvertTo-Secure([string]$Text) { [System.Net.NetworkCredential]::new('', $Text).SecurePassword }
    function ConvertFrom-Secure([securestring]$Secure) { [System.Net.NetworkCredential]::new('', $Secure).Password }
}

Describe 'What this and the ldo CLI share' {
    It 'writes a secret as the ldo CLI does: <Name>' -ForEach $saves {
        $secret = $Case.value
        $over = Get-Fake windows
        $store = Get-Store windows $over
        $store.Save('snow-dev', $secret)
        @($over.Kept.Keys) | Should -Be @('ldo:snow-dev')
        $over.User | Should -Be 'snow-dev'
        ConvertTo-Hex $over.Kept['ldo:snow-dev'] | Should -BeExactly $Case.windows
        Test-Same $store.Load('snow-dev') $secret | Should -BeTrue

        $over = Get-Fake macos
        $store = Get-Store macos $over
        $store.Save('snow-dev', $secret)
        $over.Calls[0].Arguments | Should -Be @('-i')
        [System.Text.Encoding]::ASCII.GetString($over.Calls[0].Given) | Should -BeExactly ($Case.macos.Replace('SERVICE', 'ldo') + "`n")
        Test-Same $store.Load('snow-dev') $secret | Should -BeTrue

        $over = Get-Fake linux
        $store = Get-Store linux $over
        $store.Save('snow-dev', $secret)
        $over.Calls[0].Arguments | Should -Be @('store', '--label=ldo: snow-dev', 'service', 'ldo', 'username', 'snow-dev')
        ConvertTo-Hex $over.Calls[0].Given | Should -BeExactly $Case.linux
        Test-Same $store.Load('snow-dev') $secret | Should -BeTrue
    }

    It 'reads what security shows as the ldo CLI does: <Name>' -ForEach $macReads {
        $over = [FakeAnswers]::new(@{
                '-w' = @{ Code = 0; Out = [System.Text.Encoding]::ASCII.GetBytes("$($Case.shown)`n"); Said = '' }
                '-g' = @{ Code = 0; Out = [byte[]]::new(0); Said = "$($Case.details)`n" }
            })
        $store = Get-Store macos $over
        if ($null -eq $Case.value) {
            $said = Get-Failure { $store.Load('snow-dev') }
            $said | Should -BeLike '*is not text*'
            $said | Should -Not -BeLike "*$($Case.shown)*"
        }
        else { Test-Same $store.Load('snow-dev') $Case.value | Should -BeTrue }
        $over.Asked | Should -Be $(if ($null -eq $Case.details) { @('-w') } else { @('-w', '-g') })
    }

    It 'keeps no more than the ldo CLI does, and sends nothing longer: <Name>' -ForEach $lengths {
        foreach ($kind in 'windows', 'macos', 'linux') {
            $over = Get-Fake $kind
            $store = Get-Store $kind $over
            $longest = $Case.repeat * [int]$Case[$kind]
            $store.Save('a' * 64, $longest)  # under the longest name as well
            Test-Same $store.Load('a' * 64) $longest | Should -BeTrue
            Get-Failure { $store.Save('snow-dev', $longest + $Case.repeat) } | Should -BeLike "the secret is too long for $($store.Title) (*"
            $over.Kept.Count | Should -Be 1
        }
    }

    It 'takes the names the ldo CLI does: <Name>' -ForEach $names {
        InModuleScope LibreDevOpsHelpers.Secrets -Parameters @{ value = $Case.value } { param($value) [LdoSecretStore]::IsName($value) } | Should -Be $Case.ok
        if ($Case.ok) { return }
        foreach ($kind in 'windows', 'macos', 'linux') {
            $over = Get-Fake $kind
            $store = Get-Store $kind $over
            foreach ($call in { $store.Load($Case.value) }, { $store.Save($Case.value, 's') }, { $store.Delete($Case.value) }) {
                Get-Failure $call | Should -BeLike "a secret's name is lowercase letters*"
            }
            $over.Calls.Count | Should -Be 0
        }
    }

    It 'changes a credential under the lock the ldo CLI does: <Name>' -ForEach $turns {
        $over = Get-Fake windows
        $store = Get-Store windows $over
        $lock = $Case.value.Replace('SERVICE', 'ldo')
        $store.Save('snow-dev', 'p4ss')
        $store.Delete('snow-dev') | Should -BeTrue
        $store.Delete('snow-dev') | Should -BeFalse
        $over.Calls | Should -BeExactly @("write $lock", "settle $lock", "read $lock", "delete $lock", "settle $lock", "read $lock", "delete $lock")
        # Reading needs no turn, and one that fails is given up.
        $over.Calls.Clear()
        $store.Load('snow-dev') | Should -Be ''
        $over.Broken = 'A specified logon session does not exist.'
        foreach ($call in { $store.Save('snow-dev', 'p4ss') }, { $store.Delete('snow-dev') }, { $store.Load('snow-dev') }) { $null = Get-Failure $call }
        $over.Calls | Should -BeExactly @('read ', "write $lock", "delete $lock", 'read ')
    }

    It 'changes a credential again until Windows has it, as the ldo CLI does: <Name>' -ForEach $turns {
        $over = Get-Fake windows
        $store = Get-Store windows $over
        $over.MixesUp = $Case.tries - 1
        $store.Save('snow-dev', 'p4ss')
        $store.Load('snow-dev') | Should -BeExactly 'p4ss'
        $over.MixesUp = $Case.tries - 1
        $store.Delete('snow-dev') | Should -BeTrue
        $store.Load('snow-dev') | Should -Be ''
        @($over.Calls -clike 'write *').Count | Should -Be $Case.tries
        @($over.Calls -clike 'delete *').Count | Should -Be $Case.tries
        # It does not try for ever, and says so.
        $over.MixesUp = $Case.tries
        Get-Failure { $store.Save('snow-dev', 'p4ss') } | Should -BeLike '*did not keep the secret*'
        $store.Save('snow-dev', 'p4ss')
        $over.MixesUp = $Case.tries
        Get-Failure { $store.Delete('snow-dev') } | Should -BeLike "*still has a secret called 'snow-dev'*"
    }
}

Describe 'Every store' {
    BeforeDiscovery { $script:kinds = 'windows', 'macos', 'linux' }

    It 'replaces a secret, and removes it alone: <_>' -ForEach $kinds {
        $store = Get-Store $_ (Get-Fake $_)
        $store.Load('snow-dev') | Should -Be ''
        $store.Save('snow-dev', 'the last one, which was longer')
        $store.Save('snow-dev', 'p4ss')
        $store.Save('other', 'kept')
        $store.Load('snow-dev') | Should -BeExactly 'p4ss'
        $store.Delete('snow-dev') | Should -BeTrue
        $store.Delete('snow-dev') | Should -BeFalse
        $store.Load('snow-dev') | Should -Be ''
        $store.Load('other') | Should -BeExactly 'kept'
    }

    It 'gives any text back exactly: <_>' -ForEach $kinds {
        $store = Get-Store $_ (Get-Fake $_)
        $chosen = [System.Random]::new(20261225)
        $alphabet = @(1..0x17f | ForEach-Object { [string][char]$_ }) + @(0x430, 0x5bc6, 0x200b, 0x2028, 0xfeff, 0xffff | ForEach-Object { [string][char]$_ }) + [char]::ConvertFromUtf32(0x1f600)
        foreach ($count in 1..150) {
            $secret = -join (1..$chosen.Next(1, 40) | ForEach-Object { $alphabet[$chosen.Next($alphabet.Count)] })
            $store.Save('snow-dev', $secret)
            if (-not (Test-Same $store.Load('snow-dev') $secret)) { throw "not the same: $(ConvertTo-Hex ([System.Text.Encoding]::Unicode.GetBytes($secret)))" }
        }
    }

    It 'refuses what it would not give back: <_>' -ForEach $kinds {
        $over = Get-Fake $_
        $store = Get-Store $_ $over
        Get-Failure { $store.Save('snow-dev', '') } | Should -Be 'the secret is empty'
        Get-Failure { $store.Save('snow-dev', "p4ss`0word") } | Should -Be 'the secret has a null character in it, which would end it there'
        Get-Failure { $store.Save('snow-dev', "p4ss$([char]0xd800)") } | Should -Be 'the secret is not text'
        $over.Kept.Count | Should -Be 0
    }

    It 'is an error when the store keeps something else, even by a character that does not show' {
        $over = Get-Fake windows
        $over.Kept['ldo:snow-dev'] = [System.Text.Encoding]::Unicode.GetBytes("p4ss$([char]0xfeff)word")
        $over.Forgets = $true
        $said = Get-Failure { (Get-Store windows $over).Save('snow-dev', 'p4ssword') }
        $said | Should -BeLike 'Windows Credential Manager did not keep the secret as it was given (*Remove-LdoSecret snow-dev*'
        $said | Should -Not -BeLike '*p4ss*'
    }

    It 'is an error when what is removed is still there' {
        $over = Get-Fake windows
        $over.Kept['ldo:snow-dev'] = [byte[]](65, 0)
        $over.Undeletes = $true
        Get-Failure { (Get-Store windows $over).Delete('snow-dev') } | Should -BeLike "*still has a secret called 'snow-dev' (*run the same again*"
    }

    It 'says when what is kept is not text' {
        foreach ($bytes in [byte[]](0, 0xd8), [byte[]](65, 0, 66)) {
            $over = Get-Fake windows
            $over.Kept['ldo:snow-dev'] = $bytes
            Get-Failure { (Get-Store windows $over).Load('snow-dev') } | Should -Be "what Windows Credential Manager keeps as 'snow-dev' is not text"
        }
        $over = Get-Fake linux
        $over.Kept['service ldo username snow-dev'] = [byte[]](0xff, 0xfe)
        Get-Failure { (Get-Store linux $over).Load('snow-dev') } | Should -Be "what the system keyring keeps as 'snow-dev' is not text"
    }
}

Describe 'A store out of reach' {
    It 'gives the words of Windows' {
        $over = Get-Fake windows
        $over.Broken = 'A specified logon session does not exist.'
        $store = Get-Store windows $over
        Get-Failure { $store.Load('snow-dev') } | Should -BeLike 'cannot read Windows Credential Manager: A specified logon session does not exist. (it needs a normal sign-in to Windows*'
        Get-Failure { $store.Save('snow-dev', 'p4ss') } | Should -BeLike 'cannot write to Windows Credential Manager: A specified logon session does not exist.*'
        Get-Failure { $store.Delete('snow-dev') } | Should -BeLike 'cannot write to Windows Credential Manager: A specified logon session does not exist.*'
    }

    It 'says what an exit code of security means: <Code>' -ForEach @(
        @{ Code = 36; Says = 'it is locked, and nobody can be asked to unlock it here' }
        @{ Code = 51; Says = 'it was not unlocked' }
        @{ Code = 128; Says = 'you did not allow it' }
        @{ Code = 7; Says = 'exit code 7' }
    ) {
        $over = Get-Fake macos
        $over.Refuses = $Code
        $store = Get-Store macos $over
        Get-Failure { $store.Load('snow-dev') } | Should -BeLike "cannot read the macOS keychain: $Says (over SSH*"
        Get-Failure { $store.Delete('snow-dev') } | Should -BeLike "cannot write to the macOS keychain: $Says (over SSH*"
        Get-Failure { $store.Save('snow-dev', 'p4ss') } | Should -BeLike "cannot write to the macOS keychain: $(if ($Code -eq 7) { 'security: SecKeychainItemCreateFromContent: refused' } else { $Says }) (*"
    }

    It 'never repeats the secret when security cannot say how it is written' {
        $store = Get-Store macos ([FakeAnswers]::new(@{
                    '-w' = @{ Code = 0; Out = [System.Text.Encoding]::ASCII.GetBytes("70c3a4`n"); Said = '' }
                    '-g' = @{ Code = 9; Out = [byte[]]::new(0); Said = 'password: 0x70C3A4' }
                }))
        $said = Get-Failure { $store.Load('snow-dev') }
        $said | Should -BeLike 'cannot read the macOS keychain: exit code 9 (*'
        $said | Should -Not -BeLike '*70C3A4*'
    }

    It 'gives the message of secret-tool without what its libraries write around it' {
        $over = Get-Fake linux
        $over.Broken = "`n(secret-tool:12): GLib-CRITICAL **: 04:00:00.000: noise`nsecret-tool: Cannot autolaunch D-Bus`n without X11`n"
        $store = Get-Store linux $over
        foreach ($call in { $store.Load('snow-dev') }, { $store.Delete('snow-dev') }) {
            Get-Failure $call | Should -BeLike 'cannot read the system keyring: Cannot autolaunch D-Bus (it needs secret-tool*'
        }
        Get-Failure { $store.Save('snow-dev', 'p4ss') } | Should -BeLike 'cannot write to the system keyring: Cannot autolaunch D-Bus (*'
        $over.Broken = 'something else'
        Get-Failure { $store.Load('snow-dev') } | Should -BeLike 'cannot read the system keyring: something else (*'
    }

    It 'says when secret-tool is not on PATH, and never takes one from the current folder' {
        Mock -ModuleName LibreDevOpsHelpers.Secrets Get-LdoOperatingSystem { 'Linux' }
        $here = New-Item -ItemType Directory (Join-Path $TestDrive 'here')
        $there = New-Item -ItemType Directory (Join-Path $TestDrive 'there')
        $tool = if ($IsWindows) { 'secret-tool.cmd' } else { 'secret-tool' }
        Set-Content -Path (Join-Path $here $tool) -Value '#!/bin/sh'
        if (-not $IsWindows) { chmod +x (Join-Path $here $tool) }
        $before = $env:PATH
        Push-Location $here
        try {
            $env:PATH = "$there"
            Get-Failure { Get-LdoSecret snow-dev } | Should -BeLike "cannot use the system keyring: 'secret-tool' is not on PATH (it needs secret-tool*"
            Copy-Item (Join-Path $here $tool) $there
            (InModuleScope LibreDevOpsHelpers.Secrets { Get-LdoSecretStore }).Command.Path | Should -Be (Join-Path $there $tool)
        }
        finally {
            $env:PATH = $before
            Pop-Location
        }
    }
}

Describe 'Running a command' -Skip:$IsWindows {
    It 'passes every byte both ways, however many' {
        $bytes = [byte[]]::new(300000)
        [System.Random]::new(7).NextBytes($bytes)
        $done = (Get-RealCommand /bin/cat).Run(@(), $bytes)
        $done.Code | Should -Be 0
        [System.Linq.Enumerable]::SequenceEqual([byte[]]$done.Out, $bytes) | Should -BeTrue
        $done = (Get-RealCommand /bin/cat).Run(@(), $null)
        "$($done.Code) $($done.Out.Length)" | Should -Be '0 0'
    }

    It 'gives the arguments as they are, and what the command says' {
        $done = (Get-RealCommand /bin/sh).Run(@('-c', 'printf "%s|" "$@"; echo "to stderr" >&2; exit 44', 'sh', 'a b', '"c"', '$HOME', ''), $null)
        [System.Text.Encoding]::UTF8.GetString($done.Out) | Should -BeExactly 'a b|"c"|$HOME||'
        $done.Said | Should -BeExactly "to stderr`n"
        $done.Code | Should -Be 44
    }

    It 'takes the exit code of one that does not read what it is given' {
        (Get-RealCommand /bin/sh).Run(@('-c', 'exec 0<&-; exit 3'), [byte[]]::new(1000000)).Code | Should -Be 3
    }

    It 'stops one that does not end' {
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $store = Get-Store linux (Get-RealCommand /bin/sh 0.5)
        $store.Command = $store.Command | Add-Member -PassThru -Force -MemberType ScriptMethod -Name Run -Value { ([type]$this.GetType()).GetMethod('Run').Invoke($this, @([string[]]@('-c', 'sleep 30'), [byte[]]$null)) }
        Get-Failure { $store.Load('snow-dev') } | Should -BeLike 'cannot read the system keyring: it did not end within 0.5 seconds (*'
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 10
    }

    It 'says when a command cannot be started' {
        Get-Failure { (Get-Store macos (Get-RealCommand (Join-Path $TestDrive 'security'))).Load('snow-dev') } | Should -BeLike 'cannot read the macOS keychain: *No such file*'
    }
}

Describe 'A credential that another program saved' {
    It 'is read as it was written: <Name>' -ForEach @(
        @{ Name = 'cmdkey or Git'; Text = 'p4ss word'; Bytes = [System.Text.Encoding]::Unicode.GetBytes('p4ss word') }
        @{ Name = 'accents'; Text = "p$([char]0xe4)ss$([char]0xa3)"; Bytes = [System.Text.Encoding]::Unicode.GetBytes("p$([char]0xe4)ss$([char]0xa3)") }
        @{ Name = 'a euro sign at the end'; Text = "10$([char]0x20ac)"; Bytes = [System.Text.Encoding]::Unicode.GetBytes("10$([char]0x20ac)") }
        @{ Name = 'Russian, whose bytes are UTF-8 too'; Text = -join [char[]](0x43f, 0x430, 0x440, 0x43e, 0x43b, 0x44c); Bytes = [System.Text.Encoding]::Unicode.GetBytes([char[]](0x43f, 0x430, 0x440, 0x43e, 0x43b, 0x44c)) }
        @{ Name = 'Hindi, whose bytes are UTF-8 too'; Text = -join [char[]](0x928, 0x92e, 0x938, 0x94d, 0x924, 0x947); Bytes = [System.Text.Encoding]::Unicode.GetBytes([char[]](0x928, 0x92e, 0x938, 0x94d, 0x924, 0x947)) }
        @{ Name = 'Chinese'; Text = -join [char[]](0x5bc6, 0x7801); Bytes = [System.Text.Encoding]::Unicode.GetBytes([char[]](0x5bc6, 0x7801)) }
        @{ Name = 'an emoji'; Text = [char]::ConvertFromUtf32(0x1f600); Bytes = [System.Text.Encoding]::Unicode.GetBytes([char]::ConvertFromUtf32(0x1f600)) }
        @{ Name = 'a UTF-8 token of an even length'; Text = 'gho_0123456789ab'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('gho_0123456789ab') }
        @{ Name = 'a UTF-8 token of an odd length'; Text = 'gho_0123456789a'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('gho_0123456789a') }
        @{ Name = 'UTF-8 with accents and lines'; Text = "-----`n`tp$([char]0xe4)ss`r`n"; Bytes = [System.Text.Encoding]::UTF8.GetBytes("-----`n`tp$([char]0xe4)ss`r`n") }
        @{ Name = 'one letter'; Text = 'a'; Bytes = [byte[]]@(97) }
        @{ Name = 'UTF-8 with a zero after it, an odd length'; Text = 'brillant'; Bytes = [System.Text.Encoding]::UTF8.GetBytes("brillant`0") }
        @{ Name = 'UTF-8 with a zero after it, an even length'; Text = 'brillants'; Bytes = [System.Text.Encoding]::UTF8.GetBytes("brillants`0") }
        @{ Name = 'UTF-16 with a zero after it'; Text = 'p4ss'; Bytes = [System.Text.Encoding]::Unicode.GetBytes("p4ss`0") }
    ) {
        $over = Get-Fake windows
        $over.Kept['git:https://example.com'] = $Bytes
        Test-Same (Get-Store windows $over).LoadTarget('git:https://example.com') $Text | Should -BeTrue
    }

    It 'is an error when it is not text, and empty when it holds nothing' {
        $over = Get-Fake windows
        $store = Get-Store windows $over
        $store.LoadTarget('other') | Should -Be ''
        $over.Kept['other'] = [byte[]]::new(0)
        $store.LoadTarget('other') | Should -Be ''
        foreach ($bytes in [byte[]](1, 0, 0, 0, 0xff, 0xff, 0, 0), [byte[]](0xff, 0xfe, 0xfd), [byte[]](0xff, 0xdc, 0, 1)) {
            $over.Kept['other'] = $bytes
            Get-Failure { $store.LoadTarget('other') } | Should -Be "what Windows Credential Manager keeps as 'other' is not text"
        }
    }

    It 'is read by -Target on Windows alone' {
        Mock -ModuleName LibreDevOpsHelpers.Secrets Get-LdoOperatingSystem { 'macOS' }
        Get-Failure { Get-LdoSecret -Target 'git:https://example.com' } | Should -BeLike '-Target names a credential in Windows Credential Manager, and this is not Windows*'
        $script:over = Get-Fake windows
        $script:over.Kept['git:https://example.com'] = [System.Text.Encoding]::Unicode.GetBytes('p4ss')
        $script:store = Get-Store windows $script:over
        Mock -ModuleName LibreDevOpsHelpers.Secrets Get-LdoOperatingSystem { 'Windows' }
        Mock -ModuleName LibreDevOpsHelpers.Secrets Get-LdoSecretStore { $script:store }
        Get-LdoSecret -Target 'git:https://example.com' -AsPlainText | Should -BeExactly 'p4ss'
        ConvertFrom-Secure (Get-LdoSecret -Target 'git:https://example.com') | Should -BeExactly 'p4ss'
        Get-Failure { Get-LdoSecret -Target 'other' } | Should -Be "no generic credential called 'other' has a password in Windows Credential Manager ('cmdkey /list' shows what there is)"
    }
}

Describe 'The commands' {
    BeforeEach {
        $script:over = Get-Fake linux
        $script:store = Get-Store linux $script:over
        $script:logged = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName LibreDevOpsHelpers.Secrets Get-LdoSecretStore { $script:store }
        Mock -ModuleName LibreDevOpsHelpers.Secrets Write-LdoLog { $script:logged.Add("$Level $Message") }
        Mock -ModuleName LibreDevOpsHelpers.Secrets Read-LdoSecret { throw 'it asked' }
    }

    It 'save, test, get and remove a secret' {
        Test-LdoSecret snow-dev | Should -BeFalse
        Set-LdoSecret snow-dev -Secret (ConvertTo-Secure 'p4ss word') | Should -BeNullOrEmpty
        Test-LdoSecret snow-dev | Should -BeTrue
        $secret = Get-LdoSecret snow-dev
        $secret | Should -BeOfType [securestring]
        ConvertFrom-Secure $secret | Should -BeExactly 'p4ss word'
        Get-LdoSecret snow-dev -AsPlainText | Should -BeExactly 'p4ss word'
        Remove-LdoSecret snow-dev | Should -BeNullOrEmpty
        Remove-LdoSecret snow-dev
        Test-LdoSecret snow-dev | Should -BeFalse
        $script:logged | Should -Be @(
            'SUCCESS Saved snow-dev in the system keyring. Remove-LdoSecret snow-dev removes it.'
            'SUCCESS Removed snow-dev from the system keyring.'
            'INFO No secret was saved as snow-dev.')
        Get-Failure { Get-LdoSecret snow-dev } | Should -Be "no secret is saved as 'snow-dev' in the system keyring (save it with Set-LdoSecret snow-dev)"
    }

    It 'ask for a secret without showing it' {
        Mock -ModuleName LibreDevOpsHelpers.Secrets Read-LdoSecret { ConvertTo-Secure 'typed' }
        Set-LdoSecret snow-dev
        Get-LdoSecret snow-dev -AsPlainText | Should -BeExactly 'typed'
        Should -Invoke -ModuleName LibreDevOpsHelpers.Secrets Read-LdoSecret -Times 1 -Exactly -ParameterFilter { $Prompt -ceq 'Secret to save as snow-dev' }
    }

    It 'refuse a control character that was typed, and keep one that was given' {
        Mock -ModuleName LibreDevOpsHelpers.Secrets Read-LdoSecret { ConvertTo-Secure "ab$([char]0x16)" }
        Get-Failure { Set-LdoSecret snow-dev } | Should -BeLike 'that has a control character in it, which is what Ctrl+V types*'
        Test-LdoSecret snow-dev | Should -BeFalse
        Set-LdoSecret snow-dev -Secret (ConvertTo-Secure "-----BEGIN KEY-----`nabc`n")
        Test-Same (Get-LdoSecret snow-dev -AsPlainText) "-----BEGIN KEY-----`nabc`n" | Should -BeTrue
    }

    It 'refuse an empty one, typed or given' {
        Mock -ModuleName LibreDevOpsHelpers.Secrets Read-LdoSecret { [securestring]::new() }
        Get-Failure { Set-LdoSecret snow-dev } | Should -Be 'the secret is empty'
        Get-Failure { Set-LdoSecret snow-dev -Secret ([securestring]::new()) } | Should -Be 'the secret is empty'
    }

    It 'refuse one with a null character, rather than keep what comes before it' {
        Get-Failure { Set-LdoSecret snow-dev -Secret (ConvertTo-Secure "p4ss`0word") } | Should -BeLike 'the secret has a null character in it*'
        $script:over.Kept.Count | Should -Be 0
    }

    It 'warn of a space at either end, and keep it: <_>' -ForEach ' p4ss', 'p4ss ', "p4ss`n" {
        Set-LdoSecret snow-dev -Secret (ConvertTo-Secure $_)
        $script:logged[0] | Should -Be 'WARN The secret starts or ends with a space, which is kept.'
        Test-Same (Get-LdoSecret snow-dev -AsPlainText) $_ | Should -BeTrue
    }

    It 'change nothing with -WhatIf, and ask for nothing' {
        Set-LdoSecret snow-dev -WhatIf
        $script:over.Calls.Count | Should -Be 0
        Set-LdoSecret snow-dev -Secret (ConvertTo-Secure 'p4ss')
        Remove-LdoSecret snow-dev -WhatIf
        Test-LdoSecret snow-dev | Should -BeTrue
    }

    It 'refuse a bad name before anything else' {
        foreach ($call in { Get-LdoSecret 'Snow Dev' }, { Set-LdoSecret 'Snow Dev' }, { Test-LdoSecret 'Snow Dev' }, { Remove-LdoSecret 'Snow Dev' }) {
            Get-Failure $call | Should -BeLike "a secret's name is lowercase letters*"
        }
        Should -Invoke -ModuleName LibreDevOpsHelpers.Secrets Get-LdoSecretStore -Times 0 -Exactly
    }

    It 'never log a secret or repeat it in an error' {
        foreach ($broken in '', 'secret-tool: locked') {
            $script:over.Broken = $broken
            try { Set-LdoSecret snow-dev -Secret (ConvertTo-Secure ' v3ry-s3cret') -Verbose -Debug 4>&1 5>&1 | ForEach-Object { $script:logged.Add("$_") } }
            catch { $script:logged.Add("$_ $($_ | Format-List * -Force | Out-String)") }
        }
        $script:logged.Count | Should -BeGreaterThan 2
        "$script:logged" | Should -Not -BeLike '*v3ry-s3cret*'
    }

    It 'refuse to ask where there is no terminal, and leave the script running' {
        $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
        $script = Join-Path $TestDrive 'ask.ps1'
        Set-Content -Path $script -Value @"
Import-Module '$manifest'
& (Get-Module LibreDevOpsHelpers).NestedModules.Where({ `$_.Name -ceq 'LibreDevOpsHelpers.Secrets' })[0] {
    function script:Get-LdoSecretStore { return [LdoWindowsSecretStore]::new('ldo', `$null) }
}
try { Set-LdoSecret snow-dev } catch { "caught `$_" }
'still running'
"@
        $said = '' | & ([System.Environment]::ProcessPath) -NoProfile -File $script 2>&1 | Out-String
        $said | Should -BeLike '*caught there is no terminal to ask for the secret on (give it with -Secret)*still running*'
    }

    It 'stop at an error under every -ErrorAction' {
        # A new process each, since a throw behaves another way inside Pester's own try.
        $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
        $script = @"
Import-Module '$manifest'
& (Get-Module LibreDevOpsHelpers).NestedModules.Where({ `$_.Name -ceq 'LibreDevOpsHelpers.Secrets' })[0] {
    function script:Get-LdoSecretStore {
        `$store = [LdoWindowsSecretStore]::new('ldo', [pscustomobject]@{})
        `$store.Api | Add-Member -MemberType ScriptMethod -Name Read -Value { param(`$target) return `$null }
        `$store.Api | Add-Member -MemberType ScriptMethod -Name Write -Value { param(`$target, `$user, `$blob) Write-Host 'IT WROTE' }
        return `$store
    }
}
`$given = [System.Net.NetworkCredential]::new('', "p4ss``0word").SecurePassword
foreach (`$action in 'SilentlyContinue', 'Ignore') {
    Set-LdoSecret 'Snow Dev' -Secret `$given -ErrorAction `$action
    Set-LdoSecret snow-dev -Secret `$given -ErrorAction `$action
    `$found = Get-LdoSecret snow-dev -ErrorAction `$action
    if (`$found) { 'IT RETURNED SOMETHING' }
}
"@
        $said = (& ([System.Environment]::ProcessPath) -NoProfile -NonInteractive -Command $script 2>&1 | Out-String)
        $said | Should -BeLike '*lowercase letters*null character*no secret is saved as*lowercase letters*null character*no secret is saved as*'
        $said | Should -Not -Match 'IT WROTE|IT RETURNED'
    }
}

Describe 'The real store' -Skip:$noStore {
    BeforeAll {
        $script:name = 'test-' + [guid]::NewGuid().ToString('N').Substring(0, 12)

        # Another program that has the lock, and ends without giving it back.
        function Start-Holder([int]$Seconds) {
            $start = [System.Diagnostics.ProcessStartInfo]::new([System.Environment]::ProcessPath)
            $hold = "`$lock = [System.Threading.Mutex]::new(`$false, 'Local\ldo-keychain'); `$lock.WaitOne(); Start-Sleep $Seconds; [System.Environment]::Exit(0)"
            foreach ($argument in '-NoProfile', '-NonInteractive', '-Command', $hold) { $start.ArgumentList.Add($argument) }
            $start.RedirectStandardOutput = $true
            $holder = [System.Diagnostics.Process]::Start($start)
            if ($holder.StandardOutput.ReadLine() -cne 'True') { throw 'it does not have the lock' }
            return $holder
        }
    }
    AfterEach { Remove-LdoSecret $script:name }

    It 'gives back exactly: <Name>' -ForEach $saves {
        Set-LdoSecret $script:name -Secret (ConvertTo-Secure $Case.value)
        Test-Same (Get-LdoSecret $script:name -AsPlainText) $Case.value | Should -BeTrue
    }

    It 'keeps the longest there is' {
        $limit = if ($IsWindows) { 1280 } elseif ($IsMacOS) { 1900 } else { 8191 }
        Set-LdoSecret $script:name -Secret (ConvertTo-Secure ('x' * $limit))
        (Get-LdoSecret $script:name -AsPlainText).Length | Should -Be $limit
        Get-Failure { Set-LdoSecret $script:name -Secret (ConvertTo-Secure ('x' * ($limit + 1))) } | Should -BeLike 'the secret is too long*'
    }

    It 'replaces and removes' {
        Test-LdoSecret $script:name | Should -BeFalse
        Set-LdoSecret $script:name -Secret (ConvertTo-Secure 'the first, which was longer')
        Set-LdoSecret $script:name -Secret (ConvertTo-Secure 'p4ss')
        Get-LdoSecret $script:name -AsPlainText | Should -BeExactly 'p4ss'
        Remove-LdoSecret $script:name
        Test-LdoSecret $script:name | Should -BeFalse
        Get-Failure { Get-LdoSecret $script:name } | Should -BeLike 'no secret is saved as*'
    }

    It 'waits for another program that is changing one, and no longer when that ends' -Skip:(-not $IsWindows) {
        $holder = Start-Holder -Seconds 2
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        Test-LdoSecret $script:name | Should -BeFalse  # reading does not wait
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 1
        Set-LdoSecret $script:name -Secret (ConvertTo-Secure 'p4ss')
        $clock.Elapsed.TotalSeconds | Should -BeGreaterThan 1.5 -Because 'the other had the lock for two seconds'
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 9
        $holder.HasExited | Should -BeTrue
        Get-LdoSecret $script:name -AsPlainText | Should -BeExactly 'p4ss'
    }

    It 'does without a lock that nobody gives back' -Skip:(-not $IsWindows) {
        $holder = Start-Holder -Seconds 60
        try {
            $api = [LibreDevOpsHelpers.CredentialManager]::new()
            $api.TurnWait = 50
            (Get-Store windows $api).Save($script:name, 'p4ss')
            $holder.HasExited | Should -BeFalse
        }
        finally { $holder.Kill() }
        Get-LdoSecret $script:name -AsPlainText | Should -BeExactly 'p4ss'
    }

    It 'reads one that cmdkey saved, by its name and by its target' -Skip:(-not $IsWindows) {
        cmdkey "/generic:ldo:$($script:name)" /user:ana /pass:by-hand | Out-Null
        Get-LdoSecret $script:name -AsPlainText | Should -BeExactly 'by-hand'
        Get-LdoSecret -Target "ldo:$($script:name)" -AsPlainText | Should -BeExactly 'by-hand'
        # As 'cmdkey /list' writes it.
        Get-LdoSecret -Target "LegacyGeneric:target=ldo:$($script:name)" -AsPlainText | Should -BeExactly 'by-hand'
        Get-Failure { Get-LdoSecret -Target "ldo:$($script:name)-other" } | Should -BeLike '*has a password in Windows Credential Manager*'
    }
}

Describe 'The calls of Windows' {
    It 'compile' {
        InModuleScope LibreDevOpsHelpers.Secrets {
            if (-not ('LibreDevOpsHelpers.CredentialManager' -as [type])) { Add-Type -TypeDefinition $script:CredentialManagerSource }
            ('LibreDevOpsHelpers.CredentialManager' -as [type]).GetMethods().Name | Should -Contain 'Read'
        }
    }
}
