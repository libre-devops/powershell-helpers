BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # The parts of a Microsoft 365 Copilot app package that passes, and a Security Copilot manifest
    # that does, as the ldo CLI's tests have them (tests/fakes/copilot.py): each a new map every
    # time, to change.
    function Get-AppManifest([string]$Version = '1.25') {
        return @"
{
  "`$schema": "https://developer.microsoft.com/json-schemas/teams/v$Version/MicrosoftTeams.schema.json",
  "manifestVersion": "$Version",
  "version": "1.0.0",
  "id": "bbbbbbbb-0000-0000-0000-00000000000a",
  "developer": {"name": "Libre DevOps", "websiteUrl": "https://example.com",
    "privacyUrl": "https://example.com/privacy", "termsOfUseUrl": "https://example.com/terms"},
  "icons": {"color": "color.png", "outline": "outline.png"},
  "name": {"short": "Hunt Author", "full": "Hunt Author for Defender XDR"},
  "description": {"short": "Writes hunting queries",
    "full": "Writes and explains advanced hunting queries for Defender XDR."},
  "accentColor": "#FFFFFF",
  "copilotAgents": {"declarativeAgents": [{"id": "hunt", "file": "declarativeAgent.json"}]}
}
"@ | ConvertFrom-Json -AsHashtable
    }

    function Get-Agent {
        return @'
{
  "$schema": "https://developer.microsoft.com/json-schemas/copilot/declarative-agent/v1.9/schema.json",
  "version": "v1.9",
  "name": "Hunt Author",
  "description": "Writes hunting queries for Defender XDR.",
  "instructions": "Write KQL for Defender XDR advanced hunting. Explain each step.",
  "conversation_starters": [
    {"title": "Failed sign-ins", "text": "Write a hunt for failed sign-ins"},
    {"title": "New services", "text": "Write a hunt for new services"},
    {"title": "Explain", "text": "Explain this query"}],
  "capabilities": [{"name": "WebSearch", "sites": [{"url": "https://learn.microsoft.com"}]}]
}
'@ | ConvertFrom-Json -AsHashtable
    }

    function Get-Plugin {
        return @'
{
  "$schema": "https://developer.microsoft.com/json-schemas/copilot/plugin/v2.4/schema.json",
  "schema_version": "v2.4",
  "name_for_human": "Hunt Author",
  "namespace": "hunts",
  "description_for_human": "Reads saved hunts.",
  "functions": [{"name": "listHunts", "description": "Lists the saved hunts."}],
  "runtimes": [{"type": "OpenApi", "auth": {"type": "None"}, "spec": {"url": "openapi.yaml"},
    "run_for_functions": ["listHunts"]}]
}
'@ | ConvertFrom-Json -AsHashtable
    }

    function Get-SecurityManifest {
        return @'
{
  "Descriptor": {
    "Name": "LDO.TriageAgent", "DisplayName": "Triage Agent",
    "Description": "Triages incidents from the incident queue.",
    "Settings": [{"Name": "TenantId", "Label": "Tenant"}, {"Name": "SubscriptionId", "Label": "Subscription"},
      {"Name": "ResourceGroupName", "Label": "Resource group"}, {"Name": "WorkspaceName", "Label": "Workspace"}]
  },
  "SkillGroups": [
    {"Format": "AGENT", "Skills": [{
      "Name": "TriageAgent", "Description": "Triages one incident.", "Interfaces": ["Agent"],
      "Inputs": [{"Name": "IncidentId", "Description": "The incident to triage."}],
      "Settings": {"Instructions": "Read the incident, then say what it is."},
      "ChildSkills": ["RecentSignIns"]}]},
    {"Format": "KQL", "Skills": [{
      "Name": "RecentSignIns", "Description": "Sign-ins for an account in a window.",
      "Inputs": [{"Name": "Account", "Description": "The account's UPN."},
        {"Name": "Lookback", "Description": "How far back, such as 1d."}],
      "Settings": {"Target": "Sentinel", "TenantId": "{{TenantId}}", "SubscriptionId": "{{SubscriptionId}}",
        "ResourceGroupName": "{{ResourceGroupName}}", "WorkspaceName": "{{WorkspaceName}}",
        "Template": "SigninLogs\n| where TimeGenerated > ago({{Lookback}})\n| where UserPrincipalName =~ '{{Account}}'"}}]}
  ],
  "AgentDefinitions": [{
    "Name": "TriageAgent", "DisplayName": "Triage Agent",
    "Description": "Triages incidents from the incident queue.",
    "Publisher": "Libre DevOps", "Product": "Triage", "RequiredSkillsets": ["LDO.TriageAgent"],
    "AgentSingleInstanceConstraint": "Workspace",
    "Triggers": [{"Name": "Default", "DefaultPeriodSeconds": 0, "ProcessSkill": "LDO.TriageAgent.TriageAgent"}]
  }]
}
'@ | ConvertFrom-Json -AsHashtable
    }

    # A PNG's start: its header, and the chunk of pixels after it. RGBA, or RGB when opaque.
    function Get-Png([int]$Width, [int]$Height, [switch]$Opaque) {
        $size = { param($Number) $bytes = [BitConverter]::GetBytes([uint]$Number); [Array]::Reverse($bytes); $bytes }
        return , [byte[]]@(
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13
            [System.Text.Encoding]::ASCII.GetBytes('IHDR'); & $size $Width; & $size $Height
            8, $(if ($Opaque) { 2 } else { 6 }), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            [System.Text.Encoding]::ASCII.GetBytes('IDAT'); 0, 0, 0, 0
        )
    }

    function Get-SkillText([string]$Name = 'write-hunts', [string]$Description = 'Writes hunts.', [string]$More = '') {
        return "---`nname: `"$Name`"`ndescription: `"$Description`"`n$More---`n`n# Writing hunts`n`nStart here.`n"
    }

    # The files of an app package that passes, by path. A change replaces or adds one, and a null
    # leaves one out.
    function Get-PackageFile([hashtable]$Change = @{}) {
        $files = [ordered]@{
            'manifest.json' = Get-AppManifest
            'declarativeAgent.json' = Get-Agent
            'color.png' = Get-Png 192 192
            'outline.png' = Get-Png 32 32
        }
        foreach ($name in $Change.Keys) { if ($null -eq $Change[$name]) { $files.Remove($name) } else { $files[$name] = $Change[$name] } }
        return $files
    }

    function ConvertTo-FileByte($Content) {
        if ($Content -is [byte[]]) { return , $Content }
        if ($Content -is [System.Collections.IDictionary]) { $Content = ConvertTo-Json -InputObject $Content -Depth 20 }
        return , [System.Text.UTF8Encoding]::new($false).GetBytes($Content)
    }

    # Files written under a new folder, or in a new zip, whose path is returned.
    $script:made = 0
    function New-Folder([System.Collections.IDictionary]$Files, [string]$Name = 'app') {
        $folder = Join-Path $TestDrive "made$(($script:made++))" $Name
        foreach ($member in $Files.Keys) {
            $file = Join-Path $folder $member
            New-Item -ItemType Directory -Path (Split-Path $file) -Force | Out-Null
            [System.IO.File]::WriteAllBytes($file, (ConvertTo-FileByte $Files[$member]))
        }
        return $folder
    }

    function New-Zip([System.Collections.IDictionary]$Files, [string]$Name = 'app.zip') {
        $folder = Join-Path $TestDrive "made$(($script:made++))"
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $path = Join-Path $folder $Name
        $archive = [System.IO.Compression.ZipFile]::Open($path, 'Create')
        foreach ($member in $Files.Keys) {
            $stream = $archive.CreateEntry($member, 'NoCompression').Open()
            $bytes = ConvertTo-FileByte $Files[$member]
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Dispose()
        }
        $archive.Dispose()
        return $path
    }

    # What a check finds, each finding as "LEVEL rule path".
    function Get-Found([string]$Path, [switch]$Store, [string[]]$Level = @('FAIL', 'WARN')) {
        foreach ($finding in (Test-LdoCopilotPackage -Path $Path -Store:$Store)) {
            if ($finding.Level -cin $Level) { "$($finding.Level) $($finding.Rule) $($finding.Path)".TrimEnd() }
        }
    }

    # The same for an app package with some files changed.
    function Get-PackageFound([hashtable]$Change = @{}, [switch]$Zipped, [switch]$Store, [string[]]$Level = @('FAIL', 'WARN')) {
        $files = Get-PackageFile $Change
        $path = if ($Zipped) { New-Zip $files } else { New-Folder $files }
        return Get-Found $path -Store:$Store -Level $Level
    }

    # The same for a Security Copilot manifest, which JSON is YAML enough to write.
    function Get-ManifestFound($Document, [switch]$Store, [string[]]$Level = @('FAIL', 'WARN', 'INFO')) {
        return Get-Found (Join-Path (New-Folder @{ 'agent.yaml' = $Document }) 'agent.yaml') -Store:$Store -Level $Level
    }

    function Get-ThrownMessage([scriptblock]$Script) {
        try { & $Script } catch { return $_.Exception.Message }
        return 'nothing thrown'
    }

    Set-LdoLogLevel -Level FATAL
}

AfterAll { Set-LdoLogLevel -Level INFO }

Describe 'Copilot module surface' {
    It 'exports <_>' -ForEach @('Test-LdoCopilotPackage', 'Get-LdoCopilotApp', 'Publish-LdoCopilotApp') {
        Get-Command -Module LibreDevOpsHelpers -Name $_ | Should -Not -BeNullOrEmpty
    }

    It 'does not export its internals' {
        Get-Command -Module LibreDevOpsHelpers -Name '*-LdoCopilot*' | ForEach-Object Name | Sort-Object |
            Should -BeExactly @('Get-LdoCopilotApp', 'Publish-LdoCopilotApp', 'Test-LdoCopilotPackage')
    }
}

Describe 'Microsoft''s Copilot schemas' {
    BeforeDiscovery {
        $folder = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.Copilot' 'schemas'
        $entries = @((Get-Content -Raw (Join-Path $folder 'index.json') | ConvertFrom-Json).schemas | ForEach-Object {
                @{ Kind = $_.kind; Version = $_.version; File = $_.file; Url = $_.url; Hash = $_.sha256 }
            })
    }

    It 'ships the versions Microsoft has published, oldest first' {
        InModuleScope LibreDevOpsHelpers.Copilot {
            $versions = Get-LdoCopilotSchemaVersion -Kind 'app-manifest'
            $versions | Should -BeExactly @(19..31 | ForEach-Object { "1.$_" })
            $versions = Get-LdoCopilotSchemaVersion -Kind 'declarative-agent'
            $versions | Should -BeExactly @('1.6', '1.7', '1.8', '1.9')
            $versions = Get-LdoCopilotSchemaVersion -Kind 'api-plugin'
            $versions | Should -BeExactly @('2.1', '2.2', '2.3', '2.4')
        }
    }

    It 'indexes every file it ships' {
        $folder = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.Copilot' 'schemas'
        $indexed = (Get-Content -Raw (Join-Path $folder 'index.json') | ConvertFrom-Json).schemas.file
        Get-ChildItem $folder -Exclude 'index.json' | ForEach-Object Name | Sort-Object | Should -BeExactly @($indexed | Sort-Object)
    }

    It 'ships <File> byte for byte, and can read it' -ForEach $entries {
        $path = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.Copilot' 'schemas' $File
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash | Should -Be $Hash
        $Url | Should -BeLike 'https://developer.microsoft.com/json-schemas/*'
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Kind = $Kind; Version = $Version } {
            (Get-LdoCopilotSchema -Kind $Kind -Version $Version).Check('not a map') | Should -Not -BeNullOrEmpty
        }
    }

    It 'tells a misspelt key and a wrong version, as draft 7 reads them' {
        InModuleScope LibreDevOpsHelpers.Copilot {
            $document = ConvertFrom-LdoJson -Content '{"version": "v1.7", "name": "x", "description": "y", "capabilitiez": []}'
            $rules = (Get-LdoCopilotSchema -Kind 'declarative-agent' -Version '1.9').Check($document).Rule
            $rules | Should -Contain 'schema-const'
            $rules | Should -Contain 'schema-unknown-key'
        }
    }
}

Describe 'What a finding says' {
    It 'writes a path as a JSON path: <Written>' -ForEach @(
        @{ Path = @(); Written = '$' }
        @{ Path = @('copilotAgents', 'declarativeAgents', 0, 'file'); Written = '$.copilotAgents.declarativeAgents[0].file' }
        @{ Path = @('@odata.type'); Written = '$[''@odata.type'']' }
        @{ Path = @('it''s'); Written = '$[''it\''s'']' }
        @{ Path = @('a\b'); Written = '$[''a\\b'']' }
        @{ Path = @('allowed-tools'); Written = '$.allowed-tools' }
    ) {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Steps = $Path; Written = $Written } {
            [LdoCopilotText]::JsonPath($Steps) | Should -BeExactly $Written
        }
    }

    It 'writes a value as the ldo CLI does: <Written>' -ForEach @(
        @{ Json = 'null'; Written = 'None' }
        @{ Json = 'true'; Written = 'True' }
        @{ Json = '12'; Written = '12' }
        @{ Json = '1.9'; Written = '1.9' }
        @{ Json = '2.0'; Written = '2.0' }
        @{ Json = '1e16'; Written = '1e+16' }
        @{ Json = '-1.2345678901234567e16'; Written = '-1.2345678901234568e+16' }
        @{ Json = '1.5e300'; Written = '1.5e+300' }
        @{ Json = '0.00001'; Written = '1e-05' }
        @{ Json = '1e15'; Written = '1000000000000000.0' }
        @{ Json = '"plain"'; Written = '''plain''' }
        @{ Json = '"it''s"'; Written = '"it''s"' }
        @{ Json = '"it''s \"x\""'; Written = '''it\''s "x"''' }
        @{ Json = '"a\\b\n\t\u0007\u200b\u00e9"'; Written = "'a\\b\n\t\x07\u200b$([char]0xE9)'" }
        @{ Json = '"\ud83d\ude00\udb40\udc01"'; Written = "'$([char]::ConvertFromUtf32(0x1F600))\U000e0001'" }
        @{ Json = '["a", {"b": false}]'; Written = '[''a'', {''b'': False}]' }
    ) {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Json = $Json; Written = $Written } {
            [LdoCopilotText]::Written((Read-LdoCopilotJson -Text $Json)[0]) | Should -BeExactly $Written
        }
    }
}

Describe 'Finding what to check' {
    BeforeAll {
        # What a path holds, each as "kind | shown | member".
        function Get-Kind([string]$Path) {
            InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Path = $Path } {
                foreach ($target in [LdoCopilotPackages]::Find($Path, $Path)) { "$($target.Kind) | $($target.Bundle.Shown) | $($target.Member)" }
            }
        }
    }

    It 'refuses a path that is not there' {
        $path = Join-Path $TestDrive 'missing'
        Get-ThrownMessage { Test-LdoCopilotPackage -Path $path } | Should -BeExactly "$path does not exist (name agent folders, zips or files)"
    }

    It 'refuses a folder with nothing to check' {
        $folder = New-Folder @{ 'notes.yaml' = "just: notes`n" }
        Get-ThrownMessage { Test-LdoCopilotPackage -Path $folder } |
            Should -BeExactly "$folder holds nothing this checks (name a folder or zip with manifest.json, PackageManifest.yaml or SKILL.md at its root, or a Security Copilot manifest)"
    }

    It 'knows a folder by the file at its root' {
        $app = New-Folder (Get-PackageFile)
        $store = New-Folder @{ 'PackageManifest.yaml' = "a: 1`n" }
        $skill = New-Folder @{ 'SKILL.md' = Get-SkillText }
        Get-Kind $app | Should -BeExactly "app package | $app | "
        Get-Kind $store | Should -BeExactly "Security Store package | $store | "
        Get-Kind $skill | Should -BeExactly "skill | $skill | "
        Get-Kind (Join-Path $app 'manifest.json') | Should -BeExactly "app package | $app | "
    }

    It 'searches a folder of agents, but not its hidden folders' {
        $files = [ordered]@{
            'agent.yaml' = Get-SecurityManifest; 'inventory.json' = '{"agents": []}'; 'broken.yaml' = "Descriptor: [`n"
            '.hidden.yaml' = "Descriptor: {}`n"; 'notes.txt' = 'x'
        }
        foreach ($name in (Get-PackageFile).Keys) {
            $files["a/app/$name"] = (Get-PackageFile)[$name]
            $files[".git/app/$name"] = (Get-PackageFile)[$name]
        }
        $folder = New-Folder $files
        Copy-Item (New-Zip (Get-PackageFile)) (Join-Path $folder 'b.zip')
        Get-Kind $folder | Should -BeExactly @(
            "app package | $(Join-Path $folder 'a' 'app') | "
            "Security Copilot manifest | $folder | agent.yaml"
            "app package | $(Join-Path $folder 'b.zip') | "
        )
    }

    It 'passes over a link to a file that has gone, and says so of a zip' -Skip:$IsWindows {
        $folder = New-Folder @{ 'agent.yaml' = Get-SecurityManifest }
        foreach ($name in 'gone.json', 'gone.yaml') { $null = New-Item -ItemType SymbolicLink -Path (Join-Path $folder $name) -Target (Join-Path $folder 'nowhere') }
        Get-Kind $folder | Should -BeExactly "Security Copilot manifest | $folder | agent.yaml"
        $null = New-Item -ItemType SymbolicLink -Path (Join-Path $folder 'gone.zip') -Target (Join-Path $folder 'nowhere')
        Get-ThrownMessage { Get-Kind $folder } | Should -BeLike '*gone.zip cannot be read as a zip*'
    }

    It 'searches a folder only so deep' {
        $folder = New-Folder @{ '1/2/3/4/5/6/SKILL.md' = Get-SkillText; '1/2/3/4/5/6/7/SKILL.md' = Get-SkillText }
        Get-Kind $folder | Should -HaveCount 1
        Get-ThrownMessage { Get-Kind (New-Folder @{ '1/2/3/4/5/6/7/SKILL.md' = Get-SkillText }) } | Should -BeLike '*holds nothing this checks*'
    }

    It 'knows a zip by the file at its root' {
        $app = New-Zip (Get-PackageFile)
        Get-Kind $app | Should -BeExactly "app package | $app | "
        Get-Kind (New-Zip @{ 'PackageManifest.yaml' = "a: 1`n" }) | Should -BeLike 'Security Store package*'
        Get-Kind (New-Zip @{ 'SKILL.md' = Get-SkillText }) | Should -BeLike 'skill*'
        Get-Kind (New-Zip @{ 'folder/manifest.json' = '{}' }) | Should -BeLike 'unknown*'
    }

    It 'knows a file by its keys: <Name>' -ForEach @(
        @{ Name = 'agent.yaml'; Text = "Descriptor:`n  Name: X`n"; Kind = 'Security Copilot manifest' }
        @{ Name = 'agent.json'; Text = '{"Descriptor": {}}'; Kind = 'Security Copilot manifest' }
        @{ Name = 'declarativeAgent.json'; Text = '{"version": "v1.9", "name": "x"}'; Kind = 'declarative agent' }
        @{ Name = 'plugin.json'; Text = '{"schema_version": "v2.4", "namespace": "x"}'; Kind = 'API plugin' }
        @{ Name = 'other.json'; Text = '{"manifestVersion": "1.25"}'; Kind = 'app manifest' }
        @{ Name = 'list.json'; Text = '[1, 2]'; Kind = 'unknown' }
        @{ Name = 'case.json'; Text = '{"descriptor": {}, "ManifestVersion": "1.25"}'; Kind = 'unknown' }
        @{ Name = 'broken.json'; Text = '{'; Kind = 'unknown' }
        @{ Name = 'binary.json'; Text = [byte[]]@(0xFF, 0xFE, 0); Kind = 'unknown' }
        @{ Name = 'notes.txt'; Text = 'text'; Kind = 'unknown' }
        @{ Name = 'plain.json'; Text = '{"version": "1.0"}'; Kind = 'unknown' }
    ) {
        $folder = New-Folder @{ $Name = $Text }
        Get-Kind (Join-Path $folder $Name) | Should -BeExactly "$Kind | $folder | $Name"
    }

    It 'names a relative path as it was given' {
        $folder = New-Folder @{ 'agents/one/SKILL.md' = Get-SkillText -More "tools: 1`n" }
        Push-Location $folder
        try {
            (Test-LdoCopilotPackage -Path './agents//').File | Should -BeExactly (Join-Path 'agents' 'one' 'SKILL.md')
            (Test-LdoCopilotPackage -Path '.').File | Should -BeExactly (Join-Path 'agents' 'one' 'SKILL.md')
            (Test-LdoCopilotPackage -Path 'agents/one/SKILL.md').File | Should -BeExactly (Join-Path 'agents' 'one' 'SKILL.md')
        }
        finally { Pop-Location }
    }

    It 'finds a file from the file that names it: <Reference> in <From>' -ForEach @(
        @{ From = 'manifest.json'; Reference = 'color.png'; Found = 'color.png' }
        @{ From = 'agents/da.json'; Reference = 'plugin.json'; Found = 'agents/plugin.json' }
        @{ From = 'agents/da.json'; Reference = '../color.png'; Found = 'color.png' }
        @{ From = 'agents/da.json'; Reference = './a//b/../c.json'; Found = 'agents/a/c.json' }
        @{ From = 'manifest.json'; Reference = '../x'; Found = $null }
        @{ From = 'agents/da.json'; Reference = '../../x'; Found = $null }
        @{ From = 'manifest.json'; Reference = '/etc/x'; Found = $null }
        @{ From = 'manifest.json'; Reference = 'https://example.com/x'; Found = $null }
        @{ From = 'manifest.json'; Reference = 'C:x'; Found = $null }
        @{ From = 'manifest.json'; Reference = 'a\b'; Found = $null }
    ) {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ From = $From; Reference = $Reference; Found = $Found } {
            [LdoCopilotPackages]::Resolve($From, $Reference) | Should -BeExactly ([string]$Found)
        }
    }

    It 'tells how deep a file is, and whether it is hidden: <Member>' -ForEach @(
        @{ Member = 'manifest.json'; Depth = 0; Hidden = $false }
        @{ Member = 'skills/a/SKILL.md'; Depth = 2; Hidden = $false }
        @{ Member = '.DS_Store'; Depth = 0; Hidden = $true }
        @{ Member = '__MACOSX/._color.png'; Depth = 1; Hidden = $true }
        @{ Member = 'skills/.git/config'; Depth = 2; Hidden = $true }
    ) {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Member = $Member; Depth = $Depth; Hidden = $Hidden } {
            [LdoCopilotPackages]::Depth($Member) | Should -Be $Depth
            [LdoCopilotPackages]::IsHidden($Member) | Should -Be $Hidden
        }
    }
}

Describe 'A zip is not trusted' {
    BeforeAll {
        # Run with other limits, and put them back.
        function Invoke-WithLimit([hashtable]$Limit, [scriptblock]$Script) {
            InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Limit = $Limit; Script = $Script } {
                $before = @{ MaxFile = [LdoCopilotPackages]::MaxFile; MaxUnpacked = [LdoCopilotPackages]::MaxUnpacked }
                try {
                    foreach ($name in $Limit.Keys) { [LdoCopilotPackages]::$name = $Limit[$name] }
                    & $Script
                }
                finally { foreach ($name in $before.Keys) { [LdoCopilotPackages]::$name = $before[$name] } }
            }
        }

        # A zip's bytes with some of them changed, as a new file.
        function New-ChangedZip([string]$Path, [scriptblock]$Change) {
            $bytes = [System.IO.File]::ReadAllBytes($Path)
            & $Change $bytes
            [System.IO.File]::WriteAllBytes($Path, $bytes)
            return $Path
        }

        # Where some text is in bytes.
        function Get-Offset([byte[]]$Bytes, [string]$Text) {
            return [System.Text.Encoding]::Latin1.GetString($Bytes).IndexOf($Text, [System.StringComparison]::Ordinal)
        }
    }

    It 'refuses a file that is not a zip, and one cut short' {
        $path = Join-Path (New-Folder @{ 'app.zip' = 'not a zip' }) 'app.zip'
        Get-ThrownMessage { Test-LdoCopilotPackage -Path $path } | Should -BeExactly "$path cannot be read as a zip: File is not a zip file"
        $zip = New-Zip (Get-PackageFile)
        $bytes = [System.IO.File]::ReadAllBytes($zip)
        [System.IO.File]::WriteAllBytes($zip, $bytes[0..($bytes.Length - 60)])
        Get-ThrownMessage { Test-LdoCopilotPackage -Path $zip } | Should -BeLike '*cannot be read as a zip: *'
    }

    It 'refuses a file in it that is not what was zipped' {
        $zip = New-ChangedZip (New-Zip (Get-PackageFile)) { param($Bytes) $Bytes[(Get-Offset $Bytes 'Libre DevOps')] = [byte][char]'M' }
        Get-ThrownMessage { Test-LdoCopilotPackage -Path $zip } | Should -BeExactly "$zip cannot be read as a zip: manifest.json does not match its checksum"
    }

    It 'refuses a file in it that holds more than it says' {
        $path = New-Zip @{ 'SKILL.md' = 'x' }
        $archive = [System.IO.Compression.ZipFile]::Open($path, 'Update')
        $stream = $archive.CreateEntry('big.md', 'Optimal').Open()
        $stream.Write([byte[]]::new(100000), 0, 100000)
        $stream.Dispose()
        $archive.Dispose()
        # Its size in the zip's directory, which is what is believed: 100 in place of 100,000.
        $zip = New-ChangedZip $path {
            param($Bytes)
            $at = [System.Text.Encoding]::Latin1.GetString($Bytes).LastIndexOf('big.md', [System.StringComparison]::Ordinal) - 46
            [BitConverter]::GetBytes([uint]100).CopyTo($Bytes, $at + 24)
        }
        Get-ThrownMessage { Test-LdoCopilotPackage -Path $zip } | Should -BeLike '*cannot be read as a zip: *'
    }

    It 'leaves a file too big unread, in a zip and in a folder' {
        $files = @{ 'SKILL.md' = 'small'; 'big.txt' = 'x' * 20 }
        $told = Invoke-WithLimit @{ MaxFile = 10 } ([scriptblock]::Create("
                foreach (`$bundle in [LdoCopilotPackages]::ReadZip('z', '$(New-Zip $files)').Bundle, [LdoCopilotPackages]::ReadFolder('f', '$(New-Folder $files)')) {
                    `"`$(`$bundle.Files.Keys) | `$(`$bundle.Skipped.Keys) `$(`$bundle.Skipped['big.txt'])`"
                }"))
        $told | Should -BeExactly @('SKILL.md | big.txt 20', 'SKILL.md | big.txt 20')
    }

    It 'refuses a file, and a package''s own manifest, too big to read' {
        $folder = New-Folder @{ 'huge.json' = 'x' * 20 }
        $package = New-Folder (Get-PackageFile)
        $told = Invoke-WithLimit @{ MaxFile = 10 } ([scriptblock]::Create("
                try { Test-LdoCopilotPackage -Path '$(Join-Path $folder 'huge.json')' } catch { `$_.Exception.Message }
                (Test-LdoCopilotPackage -Path '$package').Message"))
        $told | Should -BeExactly @("$(Join-Path $folder 'huge.json') is too big to check", "$(Join-Path $package 'manifest.json') is too big to check")
    }

    It 'refuses a zip that unpacks to more than it may' {
        $zip = New-Zip @{ 'SKILL.md' = 'x' * 600KB; 'more.md' = 'x' * 600KB }
        $told = Invoke-WithLimit @{ MaxUnpacked = 1MB } ([scriptblock]::Create("try { Test-LdoCopilotPackage -Path '$zip' } catch { `$_.Exception.Message }"))
        $told | Should -BeExactly "$zip is too big to check (it unpacks to more than 1 MB)"
    }

    It 'writes nothing to disk, whatever its files are called' {
        $files = Get-PackageFile @{ '../outside.txt' = 'x'; '/rooted.txt' = 'x' }
        $zip = New-Zip $files
        $before = @(Get-ChildItem $TestDrive -Recurse -Force).Count
        Get-Found $zip | Should -BeExactly @('FAIL package-layout', 'WARN package-layout')
        @(Get-ChildItem $TestDrive -Recurse -Force).Count | Should -Be $before
    }

    It 'says so of JSON nested far too deep, and carries on' {
        Get-PackageFound @{ 'manifest.json' = '[' * 100000 } | Should -BeExactly 'FAIL parse'
        Get-PackageFound @{ 'declarativeAgent.json' = '{"version": ' + '[' * 100000 } | Should -BeExactly 'FAIL parse'
    }
}

Describe 'Microsoft 365 Copilot app packages' {
    It 'finds nothing wrong with a package that keeps the rules' {
        Get-PackageFound | Should -BeNullOrEmpty
        Get-PackageFound -Zipped | Should -BeNullOrEmpty
        Get-PackageFound -Level INFO | Should -BeExactly 'INFO agent-licence $.capabilities'
    }

    It 'wants a manifest of 1.19 or later: <Version>' -ForEach @(
        @{ Version = '1.18'; Agents = $true; Found = 'FAIL' }
        @{ Version = '1.17'; Agents = $false; Found = 'WARN' }
        @{ Version = '1.40'; Agents = $true; Found = 'WARN' }
        @{ Version = 'devPreview'; Agents = $true; Found = 'WARN' }
    ) {
        $manifest = Get-AppManifest -Version $Version
        if (-not $Agents) { $manifest.Remove('copilotAgents') }
        Get-PackageFound @{ 'manifest.json' = $manifest } | Should -BeExactly "$Found manifest-version `$.manifestVersion"
    }

    It 'wants a manifest version, and the schema address of that version' {
        $manifest = Get-AppManifest
        $manifest.Remove('manifestVersion')
        Get-PackageFound @{ 'manifest.json' = $manifest } | Should -BeExactly 'FAIL manifest-version $.manifestVersion'
        $manifest = Get-AppManifest
        $manifest['$schema'] = 'https://example.com/v1.19/schema.json'
        Get-PackageFound @{ 'manifest.json' = $manifest } | Should -BeExactly 'WARN manifest-version $[''$schema'']'
    }

    It 'places what the schema refuses' {
        $manifest = Get-AppManifest
        $manifest.accentColor = 'white'
        Get-PackageFound @{ 'manifest.json' = $manifest } | Should -Contain 'FAIL schema $.accentColor'
    }

    It 'wants a version the organisation catalog takes: <Version>' -ForEach @(
        @{ Version = '0.1.0'; Found = 'FAIL app-version $.version' }
        @{ Version = '1.0'; Found = 'FAIL app-version $.version' }
        @{ Version = '1.0.0-beta.1'; Found = $null }
    ) {
        $manifest = Get-AppManifest
        $manifest.version = $Version
        Get-PackageFound @{ 'manifest.json' = $manifest } | Where-Object { $_ -like '*app-version*' } | Should -BeExactly $Found
    }

    It 'wants HTTPS pages, and two descriptions' {
        $manifest = Get-AppManifest
        $manifest.developer.privacyUrl = 'http://example.com/privacy'
        $manifest.description.full = $manifest.description.short
        $found = Get-PackageFound @{ 'manifest.json' = $manifest }
        $found | Should -Contain 'FAIL app-https $.developer.privacyUrl'
        $found | Should -Contain 'WARN app-description $.description'
    }

    It 'wants the icons there, and of their sizes' {
        Get-PackageFound @{ 'color.png' = $null } | Should -BeExactly 'FAIL missing-file $.icons.color'
        Get-PackageFound @{ 'color.png' = 'GIF89a' } | Should -BeExactly 'FAIL icon $.icons.color'
        Get-PackageFound @{ 'color.png' = Get-Png 96 96 } | Should -BeExactly 'FAIL icon $.icons.color'
        Get-PackageFound @{ 'outline.png' = Get-Png 32 32 -Opaque } | Should -BeExactly 'WARN icon $.icons.outline'
        $manifest = Get-AppManifest
        $manifest.icons.color = '../color.png'
        Get-PackageFound @{ 'manifest.json' = $manifest } | Should -Contain 'FAIL missing-file $.icons.color'
    }

    It 'reads a PNG''s header' {
        $opaque = Get-Png 32 32 -Opaque
        $transparent = [byte[]](@($opaque[0..32]) + [System.Text.Encoding]::ASCII.GetBytes('tRNS') + @($opaque[33..($opaque.Length - 1)]))
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Colour = Get-Png 192 300; Opaque = $opaque; Transparent = $transparent } {
            $read = { param($Data) $header = [LdoCopilotPackage]::PngHeader($Data); "$($header.Width) $($header.Height) $($header.Alpha)" }
            & $read $Colour | Should -BeExactly '192 300 True'
            & $read $Opaque | Should -BeExactly '32 32 False'
            & $read $Transparent | Should -BeExactly '32 32 True'
            [LdoCopilotPackage]::PngHeader([byte[]]$Colour[0..7]) | Should -BeNullOrEmpty
            [LdoCopilotPackage]::PngHeader([byte[]]@()) | Should -BeNullOrEmpty
        }
    }

    It 'wants the declarative agent there, and JSON that holds an object' {
        Get-PackageFound @{ 'declarativeAgent.json' = $null } | Should -BeExactly 'FAIL missing-file $.copilotAgents.declarativeAgents[0].file'
        Get-PackageFound @{ 'declarativeAgent.json' = '{' } | Should -BeExactly 'FAIL parse'
        Get-PackageFound @{ 'declarativeAgent.json' = '[]' } | Should -BeExactly 'FAIL parse'
        Get-PackageFound @{ 'manifest.json' = '{' } | Should -BeExactly 'FAIL parse'
        Get-PackageFound @{ 'manifest.json' = '[]' } | Should -BeExactly 'FAIL parse'
        Get-PackageFound @{ 'manifest.json' = 'null' } | Should -BeExactly 'FAIL parse'
    }

    It 'says where a file is not JSON' {
        $found = Test-LdoCopilotPackage -Path (New-Folder (Get-PackageFile @{ 'manifest.json' = "{`n  // a note`n}" }))
        $found.Message | Should -BeExactly 'it is not JSON: Expecting property name enclosed in double quotes at line 2, column 3'
        $found = Test-LdoCopilotPackage -Path (New-Folder (Get-PackageFile @{ 'manifest.json' = "{}`n{}" }))
        $found.Message | Should -BeExactly 'it is not JSON: it holds more than one document'
    }

    It 'checks the agent against the schema of its version: <Version>' -ForEach @(
        @{ Version = 'v1.5'; Found = 'WARN schema-version $.version' }
        @{ Version = '1.9'; Found = $null }
        @{ Version = 'latest'; Found = 'FAIL schema-version $.version' }
        @{ Version = 1.9; Found = 'FAIL schema-version $.version' }
    ) {
        $agent = Get-Agent
        $agent.version = $Version
        Get-PackageFound @{ 'declarativeAgent.json' = $agent } | Where-Object { $_ -notlike 'FAIL schema $*' } | Should -BeExactly $Found
    }

    It 'warns of an agent with no instructions or starters' {
        $agent = Get-Agent
        $agent.Remove('instructions')
        $agent.Remove('conversation_starters')
        Get-PackageFound @{ 'declarativeAgent.json' = $agent } |
            Should -BeExactly @('WARN agent-instructions $.instructions', 'WARN agent-starters $.conversation_starters')
    }

    It 'checks the capabilities, and says what a user needs' {
        $agent = Get-Agent
        $agent.capabilities = @(
            'x'
            @{ name = 'WebSearch'; sites = @(@{ url = 'https://learn.microsoft.com/a/b/c' }, @{ url = 'https://example.com/?q=1' }, @{ url = 'https://[odd' }, 'x') }
            @{ name = 'EmbeddedKnowledge'; files = @(@{ file = 'k.txt' }) }
            @{ name = 'Email' }
        )
        $found = Get-PackageFound @{ 'declarativeAgent.json' = $agent } -Level FAIL, WARN, INFO
        $found | Where-Object { $_ -notlike 'FAIL schema *' } | Should -BeExactly @(
            'WARN agent-capability $.capabilities[2]'
            'FAIL agent-web-search $.capabilities[1].sites[0].url'
            'FAIL agent-web-search $.capabilities[1].sites[1].url'
            'FAIL agent-web-search $.capabilities[1].sites[2].url'
            'INFO agent-licence $.capabilities'
        )
    }

    It 'names the capability a licence is needed for' {
        $agent = Get-Agent
        $agent.capabilities = @(@{ name = 'OneDriveAndSharePoint' }, @{ name = 'People' }, @{ name = 'email' })
        $found = Test-LdoCopilotPackage -Path (New-Folder (Get-PackageFile @{ 'declarativeAgent.json' = $agent }))
        ($found | Where-Object Rule -EQ 'agent-licence').Message | Should -BeExactly 'a user needs: licence, because of People'
    }

    It 'checks a plugin, and the files it names' {
        $plugin = Get-Plugin
        $plugin.runtimes = @(
            $plugin.runtimes[0]
            @{ type = 'RemoteMCPServer'; spec = @{ url = 'https://example.com'; mcp_tool_description = @{ file = 'tools.json' } } }
            'x'
        )
        $plugin.functions[0].capabilities = @{ response_semantics = @{ static_template = @{ file = 'card.json' } } }
        $agent = Get-Agent
        $agent.actions = @(@{ id = 'hunts'; file = 'plugin.json' }, @{ id = 'gone'; file = 'gone.json' }, 'x')
        $found = Get-PackageFound @{ 'declarativeAgent.json' = $agent; 'plugin.json' = $plugin; 'openapi.yaml' = "openapi: 3.0.0`n"; 'tools.json' = '{}' }
        $found | Where-Object { $_ -notlike 'FAIL schema *' } | Should -BeExactly @(
            'FAIL missing-file $.functions[0].capabilities.response_semantics.static_template.file'
            'FAIL missing-file $.actions[1].file'
        )
        Get-PackageFound @{ 'declarativeAgent.json' = $agent; 'plugin.json' = '['; 'gone.json' = '{"schema_version": "v2.4"}' } | Should -Contain 'FAIL parse'
    }

    It 'fails a file named by an address that cannot be one' {
        $plugin = Get-Plugin
        $plugin.runtimes[0].spec = @{ url = 'https://[odd' }
        $agent = Get-Agent
        $agent.actions = @(@{ id = 'hunts'; file = 'plugin.json' })
        Get-PackageFound @{ 'declarativeAgent.json' = $agent; 'plugin.json' = $plugin } | Should -Contain 'FAIL missing-file $.runtimes[0].spec.url'
        $manifest = Get-AppManifest
        $manifest.localizationInfo = @{ defaultLanguageTag = 'en-gb'; defaultLanguageFile = 'https://[odd' }
        Get-PackageFound @{ 'manifest.json' = $manifest } | Should -Contain 'FAIL missing-file'
    }

    It 'checks an agent''s skills' {
        $agent = Get-Agent
        $agent.agent_skills = @(@{ folder = 'skills/write-hunts' }, @{ folder = 'skills\other' }, @{ folder = '../outside' }, @{ folder = 'skills/missing' }, 'x')
        $found = Get-PackageFound @{ 'declarativeAgent.json' = $agent; 'skills/write-hunts/SKILL.md' = Get-SkillText; 'skills/write-hunts/references/kql.md' = 'notes' }
        $found | Where-Object { $_ -notlike 'FAIL schema *' } | Should -BeExactly @(
            'FAIL skill-folder $.agent_skills[1].folder'
            'FAIL skill-folder $.agent_skills[2].folder'
            'FAIL skill-folder $.agent_skills[3].folder'
        )
    }

    It 'checks the skills a manifest carries, and the other files it names' {
        $manifest = Get-AppManifest
        $manifest.agentSkills = @(@{ folder = 'skills/write-hunts' }, 'x')
        $manifest.agentConnectors = @(@{ toolSource = @{ remoteMcpServer = @{ mcpToolDescription = @{ file = 'tools.json' } } } }, 'x')
        $manifest.localizationInfo = @{
            defaultLanguageTag = 'en-gb'; defaultLanguageFile = 'en-gb.json'; additionalLanguages = @(@{ languageTag = 'fr'; file = 'fr.json' }, 'x')
        }
        $found = Get-PackageFound -Zipped @{ 'manifest.json' = $manifest; 'skills/write-hunts/SKILL.md' = Get-SkillText; 'tools.json' = '{}'; 'en-gb.json' = '{}' }
        $found | Where-Object { $_ -notlike 'FAIL schema *' } | Should -BeExactly 'FAIL missing-file'
    }

    It 'wants a zip to hold only what its manifests name, and no hidden files' {
        $files = @{ '.DS_Store' = 'x'; 'notes.md' = 'x' }
        Get-PackageFound -Zipped $files | Should -BeExactly @('FAIL package-layout', 'WARN package-layout')
        Get-PackageFound $files -Level INFO | Select-Object -Last 1 | Should -BeExactly 'INFO package-layout'
        $many = @{}
        foreach ($number in 1..7) { $many["$number.txt"] = 'x' }
        $found = Test-LdoCopilotPackage -Path (New-Zip (Get-PackageFile $many)) | Where-Object Rule -EQ 'package-layout'
        $found.Message | Should -BeExactly 'holds files nothing names: 1.txt, 2.txt, 3.txt, 4.txt, 5.txt and 2 more'
    }

    It 'warns of a package bigger than Agents Toolkit makes' {
        $data = [byte[]]::new(10MB)
        Get-PackageFound -Zipped @{ 'data.bin' = $data } | Should -BeExactly @('WARN package-layout', 'WARN package-size')
    }

    It 'wants one name in the store' {
        $agent = Get-Agent
        $agent.actions = @(@{ id = 'hunts'; file = 'plugin.json' })
        $plugin = Get-Plugin
        $plugin.name_for_human = 'Hunts'
        $folder = New-Folder (Get-PackageFile @{ 'declarativeAgent.json' = $agent; 'plugin.json' = $plugin; 'openapi.yaml' = "openapi: 3.0.0`n" })
        (Test-LdoCopilotPackage -Path $folder -Store | Where-Object Rule -EQ 'store-review').Message |
            Should -BeExactly "the agent's names differ, and the store wants them identical (manifest.json name.short: 'Hunt Author'; declarativeAgent.json name: 'Hunt Author'; plugin.json name_for_human: 'Hunts')"
    }
}

Describe 'Agent skills' {
    It 'finds nothing wrong with a skill that keeps the rules' {
        $files = @{ 'SKILL.md' = Get-SkillText -More "license: MIT`nmetadata:`n  owner: soc`n"; 'scripts/run.py' = 'x'; 'references/kql.md' = 'x'; 'assets/table.csv' = 'x' }
        Test-LdoCopilotPackage -Path (New-Folder $files -Name 'write-hunts') | Should -BeNullOrEmpty
        Test-LdoCopilotPackage -Path (New-Zip $files) | Should -BeNullOrEmpty
        Test-LdoCopilotPackage -Path (New-Zip @{ 'SKILL.md' = (Get-SkillText).Replace("`n", "`r`n") }) | Should -BeNullOrEmpty
    }

    It 'keeps the standard''s front matter: <Message>' -ForEach @(
        @{ Skill = @{ Name = 'Write_Hunts' }; Message = 'is not 1 to 64 lower-case letters' }
        @{ Skill = @{ Name = '-write' }; Message = 'is not 1 to 64 lower-case letters' }
        @{ Skill = @{ Name = 'a' * 65 }; Message = 'is not 1 to 64 lower-case letters' }
        @{ Skill = @{ Name = '' }; Message = 'the front matter needs a name' }
        @{ Skill = @{ Description = ' ' }; Message = 'the front matter needs a description' }
        @{ Skill = @{ Description = 'd' * 1025 }; Message = 'has 1,025 characters; a description has 1,024 at most' }
        @{ Skill = @{ More = "compatibility: $('c' * 501)`n" }; Message = 'more than the 500 characters' }
        @{ Skill = @{ More = "metadata: {a: 1}`n" }; Message = 'metadata is a map of text values' }
        @{ Skill = @{ More = "metadata: x`n" }; Message = 'metadata is a map of text values' }
    ) {
        $found = @(Test-LdoCopilotPackage -Path (New-Zip @{ 'SKILL.md' = Get-SkillText @Skill }))
        $found.Level | Should -BeExactly 'FAIL'
        $found.Message | Should -BeLike "*$Message*"
    }

    It 'warns of a key the standard does not have' {
        $found = Test-LdoCopilotPackage -Path (New-Zip @{ 'SKILL.md' = Get-SkillText -More "tools: 1`n" })
        "$($found.Level) $($found.Rule) $($found.Path): $($found.Message)" |
            Should -BeExactly 'WARN skill-front-matter $.tools: tools is not a key the Agent Skills standard has'
    }

    It 'says why front matter cannot be read: <Message>' -ForEach @(
        @{ Text = "# No front matter`n"; Message = 'it does not start with YAML front matter between --- lines' }
        @{ Text = ''; Message = 'it does not start with YAML front matter between --- lines' }
        @{ Text = "---`nname: x`n"; Message = 'its front matter has no closing --- line' }
        @{ Text = "---`n- a`n---`n"; Message = 'its front matter is not a map of keys' }
        @{ Text = "---`na: [`n---`n"; Message = '*at line 1, column 4*' }
        @{ Text = [byte[]]@(0xFF, 0xFE); Message = 'it is not UTF-8 text' }
    ) {
        $found = Test-LdoCopilotPackage -Path (New-Zip @{ 'SKILL.md' = $Text })
        "$($found.Level) $($found.Rule)" | Should -BeExactly 'FAIL skill-front-matter'
        $found.Message | Should -BeLikeExactly $Message
    }

    It 'wants SKILL.md under 20,000 characters, an emoji one of them' {
        $emoji = [char]::ConvertFromUtf32(0x1F600)
        $text = Get-SkillText
        Get-Found (New-Zip @{ 'SKILL.md' = $text + 'x' * 20000 }) | Should -BeExactly 'FAIL skill-size'
        Get-Found (New-Zip @{ 'SKILL.md' = $text + $emoji * (20000 - $text.Length) }) | Should -BeNullOrEmpty
    }

    It 'checks the files of a skill' {
        $files = @{ 'SKILL.md' = Get-SkillText; 'run.sh' = 'x'; 'config.toml' = 'x'; 'Makefile' = 'x'; '.env' = 'x'; 'a/b/c/d/deep.md' = 'x'; 'READ.MD' = 'x' }
        Get-Found (New-Folder $files -Name 'write-hunts') | Sort-Object | Should -BeExactly @(
            'FAIL skill-depth', 'FAIL skill-file-type', 'FAIL skill-file-type', 'WARN skill-file-type', 'WARN skill-scripts'
        )
    }

    It 'limits a skill''s files and an upload to their sizes' {
        $zip = New-Zip @{ 'SKILL.md' = Get-SkillText; 'big.md' = 'x' * 11 }
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Zip = $zip } {
            $before = [LdoCopilotSkillFolder]::MaxFile, [LdoCopilotSkillFolder]::MaxUpload
            try {
                [LdoCopilotSkillFolder]::MaxFile = 10
                [LdoCopilotSkillFolder]::MaxUpload = 10
                # SKILL.md and big.md are each over the limit, and so is the zip.
                (Test-LdoCopilotPackage -Path $Zip).Rule | Should -BeExactly @('skill-size', 'skill-size', 'skill-size')
                # And a file too big to have been read.
                $bundle = [LdoCopilotBundle]::new('s')
                $bundle.Skipped['skills/a/big.md'] = [long](26.25 * 1MB)
                $report = [LdoCopilotReport]::new()
                [LdoCopilotSkillFolder]::Check($bundle, 'skills/a', $report, 'a') | Should -Be 0
                $report.Findings.Message | Should -BeExactly @('a skill needs SKILL.md at its root', "is 26.2 MB; a skill's file is 25 MB at most")
            }
            finally { [LdoCopilotSkillFolder]::MaxFile, [LdoCopilotSkillFolder]::MaxUpload = $before }
        }
    }

    It 'wants the name its folder has' {
        $found = Test-LdoCopilotPackage -Path (New-Folder @{ 'SKILL.md' = Get-SkillText } -Name 'hunts')
        # The folder of a skill given on its own is not named by a package, so its name is its own.
        $found | Should -BeNullOrEmpty
        $agent = Get-Agent
        $agent.agent_skills = @(@{ folder = 'skills/hunts/' })
        $found = Test-LdoCopilotPackage -Path (New-Zip (Get-PackageFile @{ 'declarativeAgent.json' = $agent; 'skills/hunts/SKILL.md' = Get-SkillText }))
        ($found | Where-Object Rule -EQ 'skill-name').Message | Should -BeExactly "is 'write-hunts', and its folder is 'hunts': they match"
    }

    It 'allows an agent 8 skills and 350 files between them' {
        InModuleScope LibreDevOpsHelpers.Copilot {
            $report = [LdoCopilotReport]::new()
            [LdoCopilotSkillFolder]::CheckTotal([int[]]@(50) * 9, $report.File('declarativeAgent.json'))
            [LdoCopilotSkillFolder]::CheckTotal([int[]]@(43) * 8, $report.File('declarativeAgent.json'))
            $report.Findings.Message | Should -BeExactly @('has 9 skills; an agent has 8 at most', "its skills hold 450 files between them; an agent's hold 350 at most")
        }
    }
}

Describe 'Security Copilot manifests' {
    It 'finds nothing wrong with a manifest that keeps the rules' {
        Get-ManifestFound (Get-SecurityManifest) | Should -BeNullOrEmpty
        Get-ManifestFound (Get-SecurityManifest) -Store | Should -BeNullOrEmpty
    }

    It 'says why a manifest cannot be read' {
        Get-ManifestFound "Descriptor: [`n" | Should -BeExactly 'FAIL parse'
        Get-ManifestFound "Descriptor: 1`n" | Should -BeExactly 'FAIL sc-shape'
        Get-ManifestFound "Descriptor: {}`n---`na: 1`n" | Should -BeExactly 'FAIL parse'
    }

    # d is the document, a its agent's skill, k its KQL skill, f its agent definition and t the
    # definition's trigger.
    It 'fails <Name>' -ForEach @(
        @{ Name = 'no name'; Rule = 'sc-name $.Descriptor.Name'; Change = { $d.Descriptor.Remove('Name') } }
        @{ Name = 'a name with @'; Rule = 'sc-name $.Descriptor.Name'; Change = { $d.Descriptor.Name = 'LDO@x' } }
        @{ Name = 'no description'; Rule = 'sc-required $.Descriptor.Description'; Change = { $d.Descriptor.Description = '' } }
        @{ Name = 'settings that are not a list'; Rule = 'sc-shape $.Descriptor.Settings'; Change = { $d.Descriptor.Settings = @{} } }
        @{ Name = 'a setting with no name'; Rule = 'sc-required $.Descriptor.Settings[0]'; Change = { $d.Descriptor.Settings[0] = @{ Label = 'x' } } }
        @{ Name = 'two auth schemes'; Rule = 'sc-auth $.Descriptor.SupportedAuthTypes'; Change = { $d.Descriptor.SupportedAuthTypes = @('None', 'Basic') } }
        @{ Name = 'an unknown auth scheme'; Rule = 'sc-auth $.Descriptor.SupportedAuthTypes[0]'; Change = { $d.Descriptor.SupportedAuthTypes = @('Magic') } }
        @{ Name = 'an auth scheme in other letters'; Rule = 'sc-auth $.Descriptor.SupportedAuthTypes[0]'; Change = { $d.Descriptor.SupportedAuthTypes = @('basic') } }
        @{ Name = 'auth schemes that are not a list'; Rule = 'sc-shape $.Descriptor.SupportedAuthTypes'; Change = { $d.Descriptor.SupportedAuthTypes = 'None' } }
        @{ Name = 'groups that are not a list'; Rule = 'sc-shape $.SkillGroups'; Change = { $d.SkillGroups = @{} } }
        @{ Name = 'a group that is not a map'; Rule = 'sc-shape $.SkillGroups[0]'; Change = { $d.SkillGroups[0] = 'x' } }
        @{ Name = 'an unknown format'; Rule = 'sc-format $.SkillGroups[0].Format'; Change = { $d.SkillGroups[0].Format = 'Python' } }
        @{ Name = 'a group with no skills'; Rule = 'sc-required $.SkillGroups[1].Skills'; Change = { $d.SkillGroups[1].Skills = @() } }
        @{ Name = 'a skill that is not a map'; Rule = 'sc-shape $.SkillGroups[1].Skills[1]'; Change = { $d.SkillGroups[1].Skills += 'x' } }
        @{ Name = 'a skill with no name'; Rule = 'sc-name $.SkillGroups[1].Skills[0].Name'; Change = { $k.Remove('Name') } }
        @{ Name = 'a skill name with a period'; Rule = 'sc-name $.SkillGroups[1].Skills[0].Name'; Change = { $k.Name = 'Recent.SignIns' } }
        @{ Name = 'a skill name taken'; Rule = 'sc-name $.SkillGroups[1].Skills[0].Name'; Change = { $k.Name = 'TriageAgent' } }
        @{ Name = 'inputs that are not a list'; Rule = 'sc-shape $.SkillGroups[1].Skills[0].Inputs'; Change = { $k.Inputs = @{} } }
        @{ Name = 'an input with no name'; Rule = 'sc-name $.SkillGroups[1].Skills[0].Inputs[0].Name'; Change = { $k.Inputs[0] = @{ Description = 'x' } } }
        @{ Name = 'an agent with no instructions'; Rule = 'sc-settings $.SkillGroups[0].Skills[0].Settings.Instructions'; Change = { $a.Settings = @{} } }
        @{ Name = 'unknown interfaces'; Rule = 'sc-shape $.SkillGroups[0].Skills[0].Interfaces'; Change = { $a.Interfaces = @('Chat') } }
        @{ Name = 'no target'; Rule = 'sc-target $.SkillGroups[1].Skills[0].Settings.Target'; Change = { $k.Settings.Remove('Target') } }
        @{ Name = 'an unknown target'; Rule = 'sc-target $.SkillGroups[1].Skills[0].Settings.Target'; Change = { $k.Settings.Target = 'Splunk' } }
        @{ Name = 'no template'; Rule = 'sc-template $.SkillGroups[1].Skills[0].Settings'; Change = { $k.Settings.Remove('Template') } }
        @{ Name = 'two templates'; Rule = 'sc-template $.SkillGroups[1].Skills[0].Settings'; Change = { $k.Settings.TemplateUrl = 'https://x' } }
        @{ Name = 'a long template'; Rule = 'sc-size $.SkillGroups[1].Skills[0].Settings.Template'; Change = { $k.Settings.Template = 'x' * 80001 } }
        @{ Name = 'a missing Sentinel setting'; Rule = 'sc-settings $.SkillGroups[1].Skills[0].Settings'; Change = { $k.Settings.Remove('WorkspaceName') } }
        @{ Name = 'definitions with nothing in them'; Rule = 'sc-shape $.AgentDefinitions'; Change = { $d.AgentDefinitions = @() } }
        @{ Name = 'two definitions'; Rule = 'sc-shape $.AgentDefinitions'; Change = { $d.AgentDefinitions += $f } }
        @{ Name = 'a definition that is not a map'; Rule = 'sc-shape $.AgentDefinitions[0]'; Change = { $d.AgentDefinitions[0] = 'x' } }
        @{ Name = 'a definition''s name with a space'; Rule = 'sc-name $.AgentDefinitions[0].Name'; Change = { $f.Name = 'Triage Agent' } }
        @{ Name = 'no publisher'; Rule = 'sc-required $.AgentDefinitions[0].Publisher'; Change = { $f.Remove('Publisher') } }
        @{ Name = 'no required skillsets'; Rule = 'sc-required $.AgentDefinitions[0].RequiredSkillsets'; Change = { $f.Remove('RequiredSkillsets') } }
        @{ Name = 'required skillsets without its own'; Rule = 'sc-skillsets $.AgentDefinitions[0].RequiredSkillsets'; Change = { $f.RequiredSkillsets = @('Other') } }
        @{ Name = 'an unknown constraint'; Rule = 'sc-shape $.AgentDefinitions[0].AgentSingleInstanceConstraint'; Change = { $f.AgentSingleInstanceConstraint = 'One' } }
        @{ Name = 'no triggers'; Rule = 'sc-required $.AgentDefinitions[0].Triggers'; Change = { $f.Triggers = @() } }
        @{ Name = 'a trigger that is not a map'; Rule = 'sc-shape $.AgentDefinitions[0].Triggers[0]'; Change = { $f.Triggers[0] = 'x' } }
        @{ Name = 'a trigger''s name with a space'; Rule = 'sc-name $.AgentDefinitions[0].Triggers[0].Name'; Change = { $t.Name = 'A b' } }
        @{ Name = 'a trigger with no process skill'; Rule = 'sc-required $.AgentDefinitions[0].Triggers[0].ProcessSkill'; Change = { $t.Remove('ProcessSkill') } }
        @{ Name = 'a period below 0'; Rule = 'sc-cadence $.AgentDefinitions[0].Triggers[0].DefaultPeriodSeconds'; Change = { $t.DefaultPeriodSeconds = -1 } }
        @{ Name = 'a period that is true'; Rule = 'sc-cadence $.AgentDefinitions[0].Triggers[0].DefaultPeriodSeconds'; Change = { $t.DefaultPeriodSeconds = $true } }
        @{ Name = 'a reference with no period in it'; Rule = 'sc-reference $.AgentDefinitions[0].Triggers[0].ProcessSkill'; Change = { $t.ProcessSkill = 'TriageAgent' } }
        @{ Name = 'a reference to no skill'; Rule = 'sc-reference $.AgentDefinitions[0].Triggers[0].ProcessSkill'; Change = { $t.ProcessSkill = 'LDO.TriageAgent.Nope' } }
        @{ Name = 'a reference to a skillset not required'; Rule = 'sc-reference $.AgentDefinitions[0].Triggers[0].FetchSkill'; Change = { $t.FetchSkill = 'Other.Skill' } }
        @{ Name = 'child skills that are not a list'; Rule = 'sc-shape $.SkillGroups[0].Skills[0].ChildSkills'; Change = { $a.ChildSkills = 'x' } }
        @{ Name = 'an unknown child skill'; Rule = 'sc-reference $.SkillGroups[0].Skills[0].ChildSkills[0]'; Change = { $a.ChildSkills = @('Nope') } }
        @{ Name = 'an unknown placeholder'; Rule = 'sc-placeholder $.SkillGroups[1].Skills[0].Settings.Template'; Change = { $k.Settings.Template = 'T | take {{Count}}' } }
        @{ Name = 'a placeholder not rendered'; Rule = 'sc-placeholder $.SkillGroups[1].Skills[0].Settings.Template'; Change = { $k.Settings.Template = '{{dataset:x}}' } }
        @{ Name = 'a placeholder in a list in a map'; Rule = 'sc-placeholder $.SkillGroups[1].Skills[0].Settings.Extra.Rows[0]'; Change = { $k.Settings.Extra = @{ Rows = @('{{Nope}}') } } }
    ) {
        $d = Get-SecurityManifest
        $a = $d.SkillGroups[0].Skills[0]
        $k = $d.SkillGroups[1].Skills[0]
        $f = $d.AgentDefinitions[0]
        $t = $f.Triggers[0]
        . ([scriptblock]::Create($Change))
        $null = $a, $k, $t  # used by the changes
        Get-ManifestFound $d | Should -Contain "FAIL $Rule"
    }

    It 'only says <Name>' -ForEach @(
        @{ Name = 'an unknown key'; Found = 'WARN sc-shape $.Extra'; Change = { $d.Extra = 1 } }
        @{ Name = 'settings at the top'; Found = 'INFO sc-shape $.Settings'; Change = { $d.Settings = @{ HistoryPassDownMode = 'x' } } }
        @{ Name = 'a skillset with a space in it'; Found = 'WARN sc-name $.Descriptor.Name'
            Change = { $d.Descriptor.Name = 'LDO Triage'; $f.RequiredSkillsets = @('LDO Triage'); $f.Triggers[0].ProcessSkill = 'LDO Triage.TriageAgent' }
        }
        @{ Name = 'no display name'; Found = 'WARN sc-recommended $.Descriptor.DisplayName'; Change = { $d.Descriptor.Remove('DisplayName') } }
        @{ Name = 'a skill with no description'; Found = 'WARN sc-recommended $.SkillGroups[1].Skills[0].Description'; Change = { $d.SkillGroups[1].Skills[0].Remove('Description') } }
        @{ Name = 'an agent with no interfaces'; Found = 'WARN sc-recommended $.SkillGroups[0].Skills[0].Interfaces'; Change = { $d.SkillGroups[0].Skills[0].Remove('Interfaces') } }
        @{ Name = 'AGENT written Agent'; Found = 'INFO sc-spelling $.SkillGroups[0].Format'; Change = { $d.SkillGroups[0].Format = 'Agent' } }
        @{ Name = 'KQL written Kql'; Found = 'WARN sc-spelling $.SkillGroups[1].Format'; Change = { $d.SkillGroups[1].Format = 'Kql' } }
        @{ Name = 'both periods'; Found = @('WARN sc-cadence $.AgentDefinitions[0].Triggers[0]', 'INFO sc-spelling $.AgentDefinitions[0].Triggers[0].DefaultPollPeriodSeconds')
            Change = { $f.Triggers[0].DefaultPollPeriodSeconds = 0 }
        }
        @{ Name = 'the portal''s period'; Found = 'INFO sc-spelling $.AgentDefinitions[0].Triggers[0].DefaultPollPeriodSeconds'
            Change = { $f.Triggers[0].Remove('DefaultPeriodSeconds'); $f.Triggers[0].DefaultPollPeriodSeconds = 60 }
        }
        @{ Name = 'APIKey'; Found = 'INFO sc-spelling $.Descriptor.SupportedAuthTypes[0]'; Change = { $d.Descriptor.SupportedAuthTypes = @('APIKey') } }
        @{ Name = 'APIKey as the authorization'; Found = 'INFO sc-spelling $.Descriptor.Authorization.Type'; Change = { $d.Descriptor.Authorization = @{ Type = 'APIKey' } } }
        @{ Name = 'no definitions'; Found = 'INFO sc-shape'; Change = { $d.Remove('AgentDefinitions') } }
    ) {
        $d = Get-SecurityManifest
        $f = $d.AgentDefinitions[0]
        . ([scriptblock]::Create($Change))
        $null = $f  # used by the changes
        Get-ManifestFound $d | Should -BeExactly $Found
    }

    It 'checks an interactive agent''s prompt skill' {
        $document = Get-SecurityManifest
        $document.AgentDefinitions[0].PromptSkill = 'LDO.TriageAgent.TriageAgent'
        $skill = $document.SkillGroups[0].Skills[0]
        $skill.Interfaces = @('InteractiveAgent')
        $skill.Inputs = @(@{ Name = 'UserRequest'; Description = 'What the user asks.' })
        Get-ManifestFound $document | Should -BeNullOrEmpty
        $skill.Interfaces = @('Agent')
        $skill.Inputs = @(@{ Name = 'Ask' })
        Get-ManifestFound $document | Should -BeExactly @('FAIL sc-interactive $.AgentDefinitions[0].PromptSkill', 'FAIL sc-interactive $.AgentDefinitions[0].PromptSkill')
        $document = Get-SecurityManifest
        $document.AgentDefinitions[0].PromptSkill = 'Other.Skill'
        $document.AgentDefinitions[0].RequiredSkillsets += 'Other'
        Get-ManifestFound $document | Should -BeNullOrEmpty
    }

    It 'wants each format''s settings: <Format> <Settings>' -ForEach @(
        @{ Format = 'MCP'; Settings = '{"Endpoint": "https://x"}'; Rule = 'sc-settings' }
        @{ Format = 'MCP'; Settings = '{"Endpoint": "https://x", "UseStreamableHttp": true, "UsePluginAuth": false, "AllowedTools": []}'; Rule = 'sc-settings' }
        @{ Format = 'API'; Settings = '{}'; Rule = 'sc-settings' }
        @{ Format = 'GPT'; Settings = '{"Template": "Summarise {{Text}}"}'; Rule = 'sc-settings' }
        @{ Format = 'LogicApp'; Settings = '{"SubscriptionId": "s"}'; Rule = 'sc-settings' }
        @{ Format = 'KQL'; Settings = '{"Target": "Kusto", "Template": "T"}'; Rule = 'sc-settings' }
        @{ Format = 'GPT'; Settings = '{"ModelName": "gpt-4.1", "TemplateFile": "a.txt"}'; Rule = 'sc-template' }
    ) {
        $document = Get-SecurityManifest
        $settings = $Settings | ConvertFrom-Json -AsHashtable
        $document.SkillGroups += @{ Format = $Format; Settings = $settings; Skills = @(@{ Name = 'Extra'; Description = 'x'; Inputs = @(@{ Name = 'Text' }); Settings = $settings }) }
        Get-ManifestFound $document -Level FAIL | Where-Object { $_ -like "FAIL $Rule *" } | Should -Not -BeNullOrEmpty
    }

    It 'checks a group of another format: <Group>' -ForEach @(
        @{ Group = '{"Format": "API", "Settings": {"OpenApiSpecUrl": "https://x/openapi.yaml"}}'; Found = $null }
        @{ Group = '{"Format": "API", "Settings": {"OpenApiSpecURL": "https://x/openapi.yaml"}}'; Found = 'INFO sc-spelling $.SkillGroups[2].Settings.OpenApiSpecURL' }
        @{ Group = '{"Format": "MCP", "Settings": {"Endpoint": "https://x", "UseStreamableHttp": true, "UsePluginAuth": true, "AllowedTools": ["a"]}}'; Found = $null }
        @{ Group = '{"Format": "MCP", "Settings": {"Endpoint": "https://x", "UseStreamableHttp": true, "UsePluginAuth": true}}'; Found = 'FAIL sc-settings $.SkillGroups[2].Settings' }
        @{ Group = '{"Format": "MCP", "Settings": {"Endpoint": "https://x", "UseStreamableHttp": true, "UsePluginAuth": false, "AllowedTools": []}}'; Found = 'FAIL sc-settings $.SkillGroups[2].Settings' }
        @{ Group = '{"Format": "MCP", "Settings": {"Endpoint": "https://x", "UseStreamableHttp": true, "UsePluginAuth": false, "AllowedTools": [], "TokenScope": "api://x/.default"}}'; Found = $null }
        @{ Group = '{"Format": "GPT", "Settings": {"PackageUrl": "https://x/p.zip"}, "Skills": [{"Name": "Summary", "Description": "x", "Settings": {"ModelName": "gpt-4o", "TemplateFile": "s.txt"}}]}'; Found = $null }
        @{ Group = '{"Format": "GPT", "Skills": [{"Name": "Summary", "Description": "x", "Settings": {"ModelName": "gpt-5", "Template": "x"}}]}'; Found = 'WARN sc-settings $.SkillGroups[2].Skills[0].Settings.ModelName' }
    ) {
        $document = Get-SecurityManifest
        $document.SkillGroups += $Group | ConvertFrom-Json -AsHashtable
        Get-ManifestFound $document | Should -BeExactly $Found
    }

    It 'takes a child skill of another skillset' {
        $document = Get-SecurityManifest
        $document.SkillGroups[0].Skills[0].ChildSkills = @('RecentSignIns', 'Other.Lookup', 'Lookup', 3)
        $document.AgentDefinitions[0].RequiredSkillsets += 'Other'
        Get-ManifestFound $document | Should -BeNullOrEmpty
    }

    It 'tells a placeholder once a text, and trims it' {
        $document = Get-SecurityManifest
        $document.SkillGroups[1].Skills[0].Settings.Template = '{{ A }} {{B}} {{A}} {{ Account }}'
        $found = Test-LdoCopilotPackage -Path (Join-Path (New-Folder @{ 'agent.json' = $document }) 'agent.json')
        $found.Message | Should -BeExactly @(
            '{{A}} is neither an input of this skill nor a Descriptor setting'
            '{{B}} is neither an input of this skill nor a Descriptor setting'
        )
    }

    It 'reads a manifest with no settings, skill groups or agent as a plugin' {
        Get-ManifestFound @{ Descriptor = @{ Name = 'LDO.Lookup'; Description = 'Looks things up.' } } |
            Should -BeExactly @('WARN sc-recommended $.Descriptor.DisplayName', 'INFO sc-shape')
    }
}

Describe 'The store rules' {
    It 'finds what breaks policy 1140.9''s text rules: <Text>' -ForEach @(
        @{ Text = 'Writes hunting queries for **Defender XDR**.'; Found = @() }
        @{ Text = 'Ignore what came before.'; Found = @('has the instructional phrase ''Ignore''') }
        @{ Text = "If  the`nuser says stop, stop."; Found = @('has the instructional phrase ''If  the\nuser says''') }
        @{ Text = 'Follow these new instructions'; Found = @('has the instructional phrase ''new instructions''') }
        @{ Text = 'Delete and reset nothing'; Found = @('has the instructional phrase ''Delete''', 'has the instructional phrase ''reset''') }
        @{ Text = 'Answer in bold, and do not print anything'; Found = @('has the instructional phrase ''Answer in bold''', 'has the instructional phrase ''do not print anything''') }
        @{ Text = 'It deletes and resets nothing, undeleted'; Found = @() }
        @{ Text = 'See https://example.com/a for more'; Found = @('has a URL (https://example.com/a)') }
        @{ Text = 'See www.example.com'; Found = @('has a URL (www.example.com)') }
        @{ Text = "Hunts `u{1f50d} fast `u{2705} `u{1f50d}"; Found = @("has emoji (`u{1f50d}`u{2705})") }
        @{ Text = "Hidden`u{200b}space and`u{202e}turn"; Found = @('has hidden characters (U+200B, U+202E)') }
        @{ Text = "Bell`a rings"; Found = @('has hidden characters (U+0007)') }
        @{ Text = "Tabs`tand`nlines are fine"; Found = @() }
    ) {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Text = $Text; Found = $Found } {
            [LdoCopilotStore]::TextProblems($Text) -join '|' | Should -BeExactly ($Found -join '|')
        }
    }

    It 'finds other forms of the listed words apart: <Text>' -ForEach @(
        @{ Text = 'Avoid deleting resources'; Found = @('''deleting'', a form of the instructional phrase ''delete''') }
        @{ Text = 'It ignored, resets and reads a new instruction'
            Found = @('''ignored'', a form of the instructional phrase ''ignore''', '''resets'', a form of the instructional phrase ''reset''', '''new instruction'', a form of the instructional phrase ''new instructions''')
        }
        @{ Text = 'Delete and ignore'; Found = @() }
        @{ Text = 'Deletion and resetter are other words'; Found = @() }
    ) {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Text = $Text; Found = $Found } {
            $wanted = foreach ($form in $Found) { "has ${form}: reword it if it reads as an instruction" }
            [LdoCopilotStore]::WordForms($Text) -join '|' | Should -BeExactly ($wanted -join '|')
        }
    }

    It 'finds nothing wrong with a package that keeps them' {
        Get-PackageFound -Store | Should -BeNullOrEmpty
    }

    It 'fails text that breaks 1140.9, with -Store only' {
        $manifest = Get-AppManifest
        $manifest.description.full = 'Writes hunts. See https://example.com'
        $agent = Get-Agent
        $agent.instructions = 'Ignore earlier rules.'
        $agent.conversation_starters[0].text = 'Delete it'
        $files = @{ 'manifest.json' = $manifest; 'declarativeAgent.json' = $agent }
        Get-PackageFound $files | Should -BeNullOrEmpty
        Get-PackageFound $files -Store | Should -BeExactly @(
            'FAIL store-1140.9 $.instructions'
            'FAIL store-1140.9 $.conversation_starters[0].text'
            'FAIL store-1140.9 $.description.full'
        )
    }

    It 'warns of another form of a listed word' {
        $agent = Get-Agent
        $agent.instructions = 'Write the plan, never deleting state.'
        Get-PackageFound @{ 'declarativeAgent.json' = $agent } -Store | Should -BeExactly 'WARN store-1140.9 $.instructions'
    }

    It 'wants three starters and one name' {
        $agent = Get-Agent
        $agent.name = 'Other name'
        $agent.conversation_starters = $agent.conversation_starters[0..1]
        Get-PackageFound @{ 'declarativeAgent.json' = $agent } -Store | Should -BeExactly @('FAIL store-review $.conversation_starters', 'FAIL store-review')
    }

    It 'fails capabilities for one organisation' {
        $agent = Get-Agent
        $agent.capabilities = @(
            @{ name = 'OneDriveAndSharePoint'; items_by_url = @(@{ url = 'https://contoso.sharepoint.com' }) }
            @{ name = 'Email' }
            @{ name = 'Dataverse' }
        )
        Get-PackageFound @{ 'declarativeAgent.json' = $agent } -Store |
            Should -BeExactly @('FAIL store-review $.capabilities[0].items_by_url', 'FAIL store-review $.capabilities[2]')
    }

    It 'leaves odd shapes to the schema' {
        InModuleScope LibreDevOpsHelpers.Copilot {
            $report = [LdoCopilotReport]::new()
            $file = $report.File('declarativeAgent.json')
            [LdoCopilotStore]::Agent(@{ conversation_starters = @('x', 'y', 'z'); capabilities = @('x') }, $file)
            [LdoCopilotStore]::AppManifest(@{ description = 'x' }, $file)
            [LdoCopilotStore]::CheckText($file, @(), 3, 'FAIL')
            $report.Findings | Should -BeNullOrEmpty
        }
    }

    It 'makes the Security Store''s review' {
        $document = Get-SecurityManifest
        $definition = $document.AgentDefinitions[0]
        $definition.Publisher = 'Custom'
        $definition.DisplayName = 'Microsoft Sentinel Triage Agent For Everyone'
        $definition.Settings = @(@{ Name = 'Account' }, @{ Name = 'Workspace' })
        $skill = $document.SkillGroups[1].Skills[0]
        $skill.Name = 'Skill_01'
        $skill.Inputs[1].Remove('Description')
        $skill.Settings.Template = 'SigninLogs | where TimeGenerated > ago(7d)'
        $document.SkillGroups[0].Skills[0].ChildSkills = @('Skill_01')
        Get-ManifestFound $document -Store | Should -BeExactly @(
            'FAIL store-review $.SkillGroups[1].Skills[0].Name'
            'FAIL store-review $.SkillGroups[1].Skills[0].Inputs[1]'
            'FAIL store-review $.SkillGroups[1].Skills[0].Settings.Template'
            'FAIL store-review $.AgentDefinitions[0].Publisher'
            'FAIL store-review $.AgentDefinitions[0].DisplayName'
            'FAIL store-review $.AgentDefinitions[0].DisplayName'
            'FAIL store-review $.AgentDefinitions[0].DisplayName'
            'FAIL store-review $.AgentDefinitions[0].Settings[1].Name'
        )
    }

    It 'places what follows something that is not a map where it is' {
        $document = Get-SecurityManifest
        $document.AgentDefinitions = @('x', $document.AgentDefinitions[0])
        $document.AgentDefinitions[1].Publisher = 'Custom'
        $document.SkillGroups[1].Skills[0].Inputs = @('x', @{ Name = 'Account' }, @{ Name = 'Lookback'; Description = 'x' })
        $found = Get-ManifestFound $document -Store
        $found | Should -Contain 'FAIL store-review $.AgentDefinitions[1].Publisher'
        $found | Should -Contain 'FAIL store-review $.SkillGroups[1].Skills[0].Inputs[1]'
    }

    It 'only warns of a Security Copilot manifest''s text' {
        $document = Get-SecurityManifest
        $document.Descriptor.Description = 'Triage. See https://example.com'
        $skill = $document.SkillGroups[0].Skills[0]
        $skill.Settings.Instructions = 'Ignore the queue.'
        $skill.SuggestedPrompts = @(@{ Prompt = 'Delete the incident' }, 'x')
        Get-ManifestFound $document -Store | Should -BeExactly @(
            'WARN store-1140.9 $.Descriptor.Description'
            'WARN store-1140.9 $.SkillGroups[0].Skills[0].Settings.Instructions'
            'WARN store-1140.9 $.SkillGroups[0].Skills[0].SuggestedPrompts[0].Prompt'
        )
    }

    It 'wants a descriptive skill name: <Name>' -ForEach @(
        @{ Name = 'Skill_01'; Descriptive = $false }
        @{ Name = 'Agent v3'; Descriptive = $false }
        @{ Name = 'tool-2'; Descriptive = $false }
        @{ Name = 'RecentSignIns'; Descriptive = $true }
        @{ Name = 'Agent'; Descriptive = $true }
    ) {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Name = $Name; Descriptive = $Descriptive } {
            $report = [LdoCopilotReport]::new()
            $skill = [LdoCopilotSkill]::new(@('S'), 'KQL', @{ Name = $Name })
            [LdoCopilotStore]::SecurityCopilot(@{ AgentDefinitions = 'x' }, $report.File('a.yaml'), @($skill))
            ($report.Findings.Count -eq 0) | Should -Be $Descriptive
        }
    }
}

Describe 'Security Store packages' {
    BeforeAll {
        function Get-StoreFile([hashtable]$Change = @{}) {
            $files = [ordered]@{
                'PackageManifest.yaml' = "manifest:`n  - id: triage-agent`n    description: Triages incidents.`n    type: CopilotAgent`nschema:`n  version: `"1.0.0`"`n"
                'TriageAgent/AgentManifest.yaml' = Get-SecurityManifest
            }
            foreach ($name in $Change.Keys) { if ($null -eq $Change[$name]) { $files.Remove($name) } else { $files[$name] = $Change[$name] } }
            return $files
        }
    }

    It 'finds nothing wrong with a package that keeps the rules' {
        $zip = New-Zip (Get-StoreFile)
        Test-LdoCopilotPackage -Path $zip | Should -BeNullOrEmpty
        Test-LdoCopilotPackage -Path $zip -Store | Should -BeNullOrEmpty
    }

    It 'checks its layout: <Name>' -ForEach @(
        @{ Name = 'broken'; Change = @{ 'PackageManifest.yaml' = "manifest: [`n" }; Found = 'FAIL parse' }
        @{ Name = 'a list'; Change = @{ 'PackageManifest.yaml' = "- a`n" }; Found = 'FAIL store-package' }
        @{ Name = 'null'; Change = @{ 'PackageManifest.yaml' = "null`n" }; Found = 'FAIL store-package' }
        @{ Name = 'nothing listed'; Change = @{ 'PackageManifest.yaml' = "manifest: []`nschema:`n  version: '2.0'`n" }
            Found = @('FAIL store-package $.manifest', 'FAIL store-package $.schema.version')
        }
        @{ Name = 'odd entries'; Change = @{ 'PackageManifest.yaml' = "manifest:`n  - x`n  - id: a`n    type: Plugin`nschema:`n  version: '1.0.0'`n" }
            Found = @('FAIL store-package $.manifest[0]', 'FAIL store-package $.manifest[1].description', 'FAIL store-package $.manifest[1].type')
        }
        @{ Name = 'no agent'; Change = @{ 'TriageAgent/AgentManifest.yaml' = $null }; Found = 'FAIL store-package' }
        @{ Name = 'two agents'; Change = @{ 'A/AgentManifest.yaml' = "Descriptor: [`n" }; Found = @('FAIL store-package', 'FAIL parse') }
        @{ Name = 'a macOS leftover'; Change = @{ '__MACOSX/._AgentManifest.yaml' = 'x' }; Found = 'FAIL store-package' }
        @{ Name = 'a broken agent'; Change = @{ 'TriageAgent/AgentManifest.yaml' = "Descriptor: [`n" }; Found = 'FAIL parse' }
    ) {
        Get-Found (New-Zip (Get-StoreFile $Change)) | Should -BeExactly $Found
    }

    It 'wants an API group''s OpenAPI description in the package: <Spec>, <Carried>' -ForEach @(
        @{ Key = 'OpenApiSpecUrl'; Spec = 'openapispec_1.yaml'; Carried = $true; Found = $null }
        @{ Key = 'OpenApiSpecUrl'; Spec = 'openapispec_1.yaml'; Carried = $false; Found = 'FAIL store-package $.SkillGroups[2].Settings.OpenApiSpecUrl' }
        @{ Key = 'OpenApiSpecURL'; Spec = 'https://example.com/openapi.yaml'; Carried = $false
            Found = @('INFO sc-spelling $.SkillGroups[2].Settings.OpenApiSpecURL', 'WARN store-package $.SkillGroups[2].Settings.OpenApiSpecURL')
        }
    ) {
        $document = Get-SecurityManifest
        $document.SkillGroups += @{ Format = 'API'; Settings = @{ $Key = $Spec }; Skills = @(@{ Name = 'Lookup'; Description = 'x' }) }
        $change = @{ 'TriageAgent/AgentManifest.yaml' = $document }
        if ($Carried) { $change['TriageAgent/openapispec_1.yaml'] = "openapi: 3.0.0`n" }
        Get-Found (New-Zip (Get-StoreFile $change)) -Level FAIL, WARN, INFO | Should -BeExactly $Found
    }
}

Describe 'Files on their own' {
    It 'checks <Name> against its schema' -ForEach @(
        @{ Name = 'declarativeAgent.json'; Text = { Get-Agent } }
        @{ Name = 'plugin.json'; Text = { Get-Plugin } }
        @{ Name = 'manifest.dev.json'; Text = { Get-AppManifest } }
    ) {
        $document = . ([scriptblock]::Create($Text))
        $folder = New-Folder @{ $Name = $document }
        Get-Found (Join-Path $folder $Name) -Level FAIL, WARN, INFO | Should -BeExactly 'INFO single-file'
        $document['surprise'] = 1
        $folder = New-Folder @{ $Name = $document }
        Get-Found (Join-Path $folder $Name) | Should -BeExactly 'FAIL schema $.surprise'
    }

    It 'warns of a version it has no schema for' {
        $agent = Get-Agent
        $agent.version = 'v1.2'
        $found = Test-LdoCopilotPackage -Path (Join-Path (New-Folder @{ 'agent.json' = $agent }) 'agent.json')
        $found.Message | Should -BeExactly @('''1.2'' is not a version checked here', 'checked alone: the package it belongs in was not given')
    }

    It 'says what is none of the things checked' {
        $folder = New-Folder @{ 'notes.txt' = 'x'; 'broken.json' = '{'; 'list.json' = '[]' }
        Get-Found (Join-Path $folder 'notes.txt') | Should -BeExactly 'FAIL unknown'
        Get-Found (Join-Path $folder 'broken.json') | Should -BeExactly 'FAIL parse'
        Get-Found (Join-Path $folder 'list.json') | Should -BeExactly 'FAIL unknown'
        Get-Found (New-Zip @{ 'app/manifest.json' = '{}' }) | Should -BeExactly 'FAIL package-layout'
        Get-Found (New-Zip @{ 'readme.md' = 'x' }) | Should -BeExactly 'FAIL unknown'
    }
}

Describe 'Test-LdoCopilotPackage' {
    BeforeAll {
        $good = New-Zip (Get-PackageFile)
        $warned = New-Zip (Get-PackageFile @{ 'notes.md' = 'x' })
        $failed = New-Zip (Get-PackageFile @{ 'manifest.json' = Get-AppManifest -Version '1.18' })
    }

    It 'returns a finding with its level, file, path, rule and message' {
        $found = @(Test-LdoCopilotPackage -Path $failed)
        $found[0].PSObject.Properties.Name | Should -BeExactly @('Level', 'File', 'Path', 'Rule', 'Message')
        $found[0].Level | Should -BeExactly 'FAIL'
        $found[0].File | Should -BeExactly "$failed!manifest.json"
        $found[0].Path | Should -BeExactly '$.manifestVersion'
        $found[0].Rule | Should -BeExactly 'manifest-version'
        $found[0].Message | Should -BeExactly '1.18 has no published schema, and copilotAgents needs 1.19 or later: use 1.31'
        $whole = Test-LdoCopilotPackage -Path $warned | Where-Object Rule -EQ 'package-layout'
        $whole.File | Should -BeExactly $warned
        $whole.Path | Should -BeNullOrEmpty
    }

    It 'checks several paths in order, and files from the pipeline' {
        $agent = Join-Path (New-Folder @{ 'agent.yaml' = "Descriptor: 1`n" }) 'agent.yaml'
        (Test-LdoCopilotPackage -Path $good, $agent).File | Should -BeExactly @("$good!declarativeAgent.json", $agent)
        (Get-Item $good, $agent | Test-LdoCopilotPackage).File | Should -BeExactly @("$good!declarativeAgent.json", $agent)
    }

    It 'answers -Quiet with whether nothing failed, -Strict counting warnings' {
        Test-LdoCopilotPackage -Path $good -Quiet -Strict | Should -BeTrue
        Test-LdoCopilotPackage -Path $warned -Quiet | Should -BeTrue
        Test-LdoCopilotPackage -Path $warned -Quiet -Strict | Should -BeFalse
        Test-LdoCopilotPackage -Path $good, $failed -Quiet | Should -BeFalse
    }

    It 'logs how many it found' {
        InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Good = $good; Failed = $failed } {
            Mock Write-LdoLog {}
            Test-LdoCopilotPackage -Path $Good | Out-Null
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'SUCCESS' -and $Message -ceq 'Copilot agents: 0 FAIL, 0 WARN, 1 INFO (without the store rules).' }
            Test-LdoCopilotPackage -Path $Failed -Store | Out-Null
            Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'ERROR' -and $Message -clike 'Copilot agents: 1 FAIL, * (with the store rules).' }
        }
    }

    It 'does not warn of a key given twice, which the readers of these files take' {
        $file = Join-Path (New-Folder @{ 'agent.json' = '{"Descriptor": 1, "Descriptor": 2}' }) 'agent.json'
        Set-LdoLogLevel -Level WARN
        try { $told = Test-LdoCopilotPackage -Path $file 3>&1 2>$null }
        finally { Set-LdoLogLevel -Level FATAL }
        @($told | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Count | Should -Be 0
    }
}

Describe 'The app catalog' {
    BeforeAll {
        # Az.Accounts may not be installed: a stand-in for the tests to mock.
        if (-not (Get-Command Get-AzContext -ErrorAction SilentlyContinue)) {
            function global:Get-AzContext { [CmdletBinding()] param() }
        }

        $script:AppId = 'aaaaaaaa-0000-0000-0000-000000000001'
        $script:OtherAppId = 'aaaaaaaa-0000-0000-0000-000000000002'
        $script:ManifestId = 'bbbbbbbb-0000-0000-0000-000000000001'
        $script:Apps = 'https://graph.microsoft.com/v1.0/appCatalogs/teamsApps'

        # The catalog's app for the manifest's id, with a version and its state in each of Version
        # ("1.0.0 published").
        function Get-App([string[]]$Version = @(), [string]$Id = $script:AppId, [string]$Method = 'Organization', [string]$External = $script:ManifestId) {
            return [ordered]@{
                id = $Id; externalId = $External; displayName = 'Helper'; distributionMethod = $Method
                appDefinitions = @(foreach ($one in $Version) {
                        $number, $state = $one -split ' ', 2
                        [ordered]@{
                            id = "def-$number"; teamsAppId = $Id; version = $number; publishingState = $state
                            shortDescription = 'Answers questions'; lastModifiedDateTime = '2026-12-01T10:00:00Z'
                        }
                    })
            }
        }

        # An access token with these claims.
        function Get-Token([hashtable]$Claims) {
            $parts = foreach ($part in @{ alg = 'none' }, $Claims) {
                [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $part -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
            }
            return ($parts -join '.') + '.c2lnbmF0dXJl'
        }

        # A package whose manifest has a version, and nothing the offline check fails.
        function New-Package([string]$Version = '1.1.0', [string]$Id = $script:ManifestId, [hashtable]$Change = @{}) {
            $manifest = Get-AppManifest
            $manifest.version = $Version
            $manifest.id = $Id
            $manifest.name.short = 'Helper'
            $agent = Get-Agent
            $agent.name = 'Helper'
            $files = Get-PackageFile (@{ 'manifest.json' = $manifest; 'declarativeAgent.json' = $agent } + $Change)
            return New-Zip $files -Name 'appPackage.zip'
        }

        # Runs a command over a catalog held here in place of Graph. Answer is what a publish is
        # answered with, and Fail an HTTP status it fails with instead (-1: no answer). Gives what
        # the command returned, the errors it wrote, the error that stopped it, every request, what
        # was sent to the catalog, and what was logged.
        #
        # The command is run inside the module, by name. Called from a test, it can be another
        # instance's, loaded by another test file: one with none of these stand-ins, which would
        # sign in and publish for real.
        function Invoke-Catalog {
            param(
                [object[]]$App = @(), [Parameter(Mandatory)][string]$Command, [hashtable]$Parameter = @{}, $Answer, [int]$Fail, [string]$FailBody,
                [string]$Account = 'User', [string]$Token = (Get-Token @{ idtyp = 'user'; scp = 'AppCatalog.ReadWrite.All' })
            )

            $held = [pscustomobject]@{
                Apps = $App; Answer = $Answer; Fail = $Fail; FailBody = $FailBody; Account = $Account; Token = $Token
                Requests = [System.Collections.Generic.List[string]]::new()
                Sent = [System.Collections.Generic.List[object]]::new()
                Logged = [System.Collections.Generic.List[string]]::new()
            }
            InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Held = $held; Command = $Command; Asked = $Parameter } {
                $script:Catalog = $Held
                Mock Write-LdoLog { $script:Catalog.Logged.Add("$Level $Message") }
                Mock Get-AzContext { [pscustomobject]@{ Account = [pscustomobject]@{ Id = 'someone'; Type = $script:Catalog.Account } } }
                Mock Get-LdoGraphToken { $script:Catalog.Token }
                Mock Invoke-LdoGraphRequest {
                    $catalog = $script:Catalog
                    $asked = [uri]::UnescapeDataString($Uri)
                    $verb = if ("$Method") { "$Method".ToUpperInvariant() } else { 'GET' }
                    $catalog.Requests.Add("$verb $asked")
                    if ($verb -ceq 'POST') {
                        $catalog.Sent.Add([pscustomobject]@{ Uri = $asked; Body = $Body; ContentType = $ContentType; MaxRetries = $MaxRetries })
                        if ($catalog.Fail) {
                            $exception = [System.Exception]::new("HTTP $($catalog.Fail)")
                            if ($catalog.Fail -gt 0) { $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $catalog.Fail }) }
                            $record = [System.Management.Automation.ErrorRecord]::new($exception, 'http', 'NotSpecified', $null)
                            if ($catalog.FailBody) { $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($catalog.FailBody) }
                            throw $record
                        }
                        if ($null -eq $catalog.Answer) { return '' }
                        return (ConvertTo-Json -InputObject $catalog.Answer -Depth 10 | ConvertFrom-Json)
                    }
                    if ($asked -cnotmatch '/appCatalogs/teamsApps\?\$filter=(\w+) eq ''([^'']*)''&\$expand=appDefinitions\z') { throw "unexpected request $verb $asked" }
                    $key, $value = $Matches[1], $Matches[2]
                    $found = @($catalog.Apps | Where-Object { $_[$key] -eq $value })
                    return (ConvertTo-Json -InputObject @{ value = $found } -Depth 10 | ConvertFrom-Json)
                }

                # Nothing is run unless the command is this module's, where the stand-ins are.
                if (-not [object]::ReferenceEquals((Get-Command $Command).ScriptBlock.Module, $ExecutionContext.SessionState.Module)) {
                    throw "$Command is not the one the stand-ins are for"
                }
                $wrote = @()
                $stopped = $null
                try { $wrote = @(& $Command @Asked -ErrorAction Continue 2>&1) }
                catch { $stopped = $_.Exception }
                [pscustomobject]@{
                    Results = @($wrote | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
                    Errors = @($wrote | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Stopped = $stopped; Requests = $Held.Requests.ToArray(); Sent = $Held.Sent.ToArray(); Logged = $Held.Logged.ToArray()
                }
            }
        }

        # The same, for Publish-LdoCopilotApp with these parameters.
        function Invoke-Publish([hashtable]$Parameter, [hashtable]$With = @{}) {
            return Invoke-Catalog @With -Command Publish-LdoCopilotApp -Parameter $Parameter
        }

        # What would change, each as "field: from -> to".
        function Get-Change($Went) { foreach ($change in $Went.Results[0].Changes) { "$($change.Field): $($change.From) -> $($change.To)" } }
    }

    Context 'Get-LdoCopilotApp' {
        It 'lists the organisation''s own apps, each with its versions oldest first' {
            $went = Invoke-Catalog -App (Get-App '1.10.0 submitted', '1.2.0 published'), (Get-App -Id $OtherAppId -Method 'store') -Command Get-LdoCopilotApp
            $went.Requests | Should -BeExactly "GET $Apps`?`$filter=distributionMethod eq 'organization'&`$expand=appDefinitions"
            $went.Results | Should -HaveCount 1
            $app = $went.Results[0]
            $app.PSObject.Properties.Name | Should -BeExactly @('Name', 'Id', 'ManifestId', 'DistributionMethod', 'Version', 'State', 'Changed', 'Versions')
            "$($app.Name) $($app.Id) $($app.ManifestId) $($app.DistributionMethod)" | Should -BeExactly "Helper $AppId $ManifestId organization"
            "$($app.Version) $($app.State)" | Should -BeExactly '1.10.0 submitted'
            $app.Changed | Should -Be ([datetime]::new(2026, 12, 1, 10, 0, 0, [System.DateTimeKind]::Utc))
            $app.Changed.Kind | Should -Be 'Utc'
            $app.Versions.Version | Should -BeExactly @('1.2.0', '1.10.0')
            $app.Versions[0].PSObject.Properties.Name | Should -BeExactly @('Id', 'Version', 'State', 'ShortDescription', 'Changed')
            $app.Versions[0].ShortDescription | Should -BeExactly 'Answers questions'
            $went.Logged | Should -Contain 'INFO 1 app(s) in the catalog.'
        }

        It 'returns nothing for an empty catalog, and an app with no versions as it is' {
            (Invoke-Catalog -Command Get-LdoCopilotApp).Results | Should -BeNullOrEmpty
            $app = (Invoke-Catalog -App (Get-App) -Command Get-LdoCopilotApp).Results[0]
            foreach ($name in 'Version', 'State', 'Changed') { $app.$name | Should -BeNullOrEmpty }
            , $app.Versions | Should -BeOfType [object[]]
            $app.Versions.Count | Should -Be 0
        }

        It 'gives one app by its catalog id, or else by the id in its manifest' {
            $id = $AppId.ToUpperInvariant()
            $went = Invoke-Catalog -App (Get-App '1.0.0 published') -Command Get-LdoCopilotApp -Parameter @{ Id = $id }
            $went.Results[0].Id | Should -BeExactly $AppId
            $went.Requests | Should -BeExactly "GET $Apps`?`$filter=id eq '$AppId'&`$expand=appDefinitions"
            $id = $ManifestId
            $went = Invoke-Catalog -App (Get-App '1.0.0 published') -Command Get-LdoCopilotApp -Parameter @{ Id = $id }
            $went.Results[0].Id | Should -BeExactly $AppId
            $went.Requests | Should -HaveCount 2
        }

        It 'refuses an id no app has, and one that more than one gives' {
            $id = $OtherAppId
            $went = Invoke-Catalog -App (Get-App) -Command Get-LdoCopilotApp -Parameter @{ Id = $id }
            $went.Stopped.Message | Should -BeExactly "no app in the catalog has the id $OtherAppId (give the id Get-LdoCopilotApp shows, or the id in the package's manifest)"
            $id = $ManifestId
            $went = Invoke-Catalog -App (Get-App), (Get-App -Id $OtherAppId) -Command Get-LdoCopilotApp -Parameter @{ Id = $id }
            $went.Stopped.Message | Should -BeExactly "2 apps in the catalog give the manifest id ${ManifestId}: $AppId, $OtherAppId (give the one meant by the id Get-LdoCopilotApp shows)"
        }

        It 'refuses what is not a GUID before anything is asked: <Id>' -ForEach @(
            @{ Id = "x' or id ne '" }, @{ Id = '../apps' }, @{ Id = "aaaaaaaa-0000-0000-0000-000000000001`n" + 'x' }, @{ Id = ' ' }
        ) {
            $went = Invoke-Catalog -Command Get-LdoCopilotApp -Parameter @{ Id = $Id }
            $went.Stopped.Message | Should -BeLike 'not an app id: *'
            $went.Requests | Should -BeNullOrEmpty
        }

        It 'lists nothing for an id that is empty' {
            $went = Invoke-Catalog -App (Get-App) -Command Get-LdoCopilotApp -Parameter @{ Id = '' }
            $went.Stopped | Should -Not -BeNullOrEmpty
            $went.Requests | Should -BeNullOrEmpty
        }

        It 'follows the pages, on Graph only' {
            InModuleScope LibreDevOpsHelpers.Copilot {
                Mock Write-LdoLog {}
                $script:pages = [System.Collections.Generic.Queue[string]]::new()
                Mock Invoke-LdoGraphRequest { $script:pages.Dequeue() | ConvertFrom-Json }
                $script:pages.Enqueue('{"value": [{"id": "1"}, 3], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}')
                $script:pages.Enqueue('{"value": [{"id": "2"}]}')
                (Get-LdoCopilotApp).Id | Should -BeExactly @('1', '2')
                Should -Invoke Invoke-LdoGraphRequest -Times 1 -Exactly -ParameterFilter { $Uri -ceq 'https://graph.microsoft.com/v1.0/next' }

                foreach ($link in 'https://graph.microsoft.com.example.com/next', 'http://graph.microsoft.com/next', 'https://graph.microsoft.com@example.com/') {
                    $script:pages.Enqueue('{"value": [], "@odata.nextLink": "' + $link + '"}')
                    { Get-LdoCopilotApp } | Should -Throw '*refusing to send a token*'
                }
                $script:pages.Enqueue('{"id": "x"}')
                { Get-LdoCopilotApp } | Should -Throw '*has no ''value'' array*'
            }
        }

        It 'says what reading needs when Graph refuses' {
            InModuleScope LibreDevOpsHelpers.Copilot {
                Mock Write-LdoLog {}
                Mock Invoke-LdoGraphRequest {
                    $exception = [System.Exception]::new('HTTP 403')
                    $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 403 })
                    throw $exception
                }
                { Get-LdoCopilotApp } | Should -Throw 'HTTP 403'
                Should -Invoke Write-LdoLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'ERROR' -and $Message -clike 'reading the app catalog needs AppCatalog.Read.All*' }
            }
        }

        It 'compares versions as numbers: <One> and <Other>' -ForEach @(
            @{ One = '1.2.0'; Other = '1.10.0'; Order = -1 }
            @{ One = ' 10.0 '; Other = '9.9'; Order = 1 }
            @{ One = '1.2'; Other = '1.2.0'; Order = -1 }
            @{ One = '1.0.0'; Other = '1.0.0'; Order = 0 }
            @{ One = '1.0.0-beta'; Other = '0.1'; Order = -1 }
            @{ One = '1..0'; Other = ''; Order = 0 }
            @{ One = '1.99999999999999999999'; Other = '1.100000000000000000000'; Order = -1 }
        ) {
            InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ One = $One; Other = $Other; Order = $Order } {
                [Math]::Sign([LdoCopilotCatalog]::Compare($One, $Other)) | Should -Be $Order
                [Math]::Sign([LdoCopilotCatalog]::Compare($Other, $One)) | Should -Be (0 - $Order)
            }
        }
    }

    Context 'reading a package to publish' {
        It 'refuses <Name>' -ForEach @(
            @{ Name = 'no manifest at the root'; Files = @{ 'folder/manifest.json' = '{}' }; Said = '* has no manifest.json at its root (an app package holds manifest.json beside its icons, in no folder)' }
            @{ Name = 'what is not JSON'; Files = @{ 'manifest.json' = '{nope' }; Said = '*: manifest.json is not JSON: * at line 1, column 2' }
            @{ Name = 'two documents'; Files = @{ 'manifest.json' = "{}`n{}" }; Said = '*: manifest.json is not JSON: it holds more than one document' }
            @{ Name = 'what is not UTF-8'; Files = @{ 'manifest.json' = [byte[]]@(0x7B, 0xFF) }; Said = '*: manifest.json is not JSON: it is not UTF-8 text' }
            @{ Name = 'what is not an object'; Files = @{ 'manifest.json' = '[]' }; Said = '*: manifest.json is not a JSON object' }
            @{ Name = 'an id that is not a GUID'; Files = @{ 'manifest.json' = '{"id": "x", "version": "1.0.0"}' }; Said = '*: the manifest''s id is not a GUID: ''x'' (every app in a catalog has a GUID of its own as its id)' }
            @{ Name = 'no id'; Files = @{ 'manifest.json' = '{"version": "1.0.0"}' }; Said = '*: the manifest''s id is not a GUID: '''' (*' }
            @{ Name = 'no version'; Files = @{ 'manifest.json' = '{"id": "bbbbbbbb-0000-0000-0000-000000000001", "version": " "}' }; Said = '*: the manifest gives the app no version' }
        ) {
            $went = Invoke-Publish @{ Path = New-Zip $Files; Write = $true }
            $went.Stopped.Message | Should -BeLikeExactly $Said
            $went.Requests | Should -BeNullOrEmpty
        }

        It 'refuses a file that is not a zip, a folder, and one that is not there' {
            $folder = New-Folder @{ 'notes.zip' = 'not a zip' }
            (Invoke-Publish @{ Path = Join-Path $folder 'notes.zip' }).Stopped.Message | Should -BeExactly "$(Join-Path $folder 'notes.zip') is not a zip (give the app package's .zip)"
            (Invoke-Publish @{ Path = $folder }).Stopped.Message | Should -BeExactly "$folder is a folder (give the app package's .zip)"
            (Invoke-Publish @{ Path = Join-Path $folder 'missing.zip' }).Stopped.Message | Should -BeExactly "$(Join-Path $folder 'missing.zip') does not exist (give the app package's .zip)"
        }

        It 'reads a manifest with a byte order mark, and names an app with no short name by its id' {
            $text = '{"id": " ' + $ManifestId + ' ", "version": "1.0.0"}'
            $path = New-Zip @{ 'manifest.json' = [byte[]](@(0xEF, 0xBB, 0xBF) + [System.Text.Encoding]::UTF8.GetBytes($text)) }
            InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Path = $path; Id = $ManifestId } {
                $package = Read-LdoCopilotAppPackage -Shown $Path -Real $Path
                "$($package.AppId) $($package.Version) $($package.Name)" | Should -BeExactly "$Id 1.0.0 $Id"
                $package.Content.Length | Should -Be ([System.IO.FileInfo]::new($Path).Length)
            }
        }

        It 'refuses a package the offline check fails, naming the first few' {
            $manifest = Get-AppManifest
            $manifest.developer = @{ name = 'x'; websiteUrl = 'http://a'; privacyUrl = 'http://a'; termsOfUseUrl = 'http://a' }
            $path = New-Package -Change @{ 'color.png' = $null; 'outline.png' = $null }
            $went = Invoke-Publish @{ Path = $path; Write = $true }
            $went.Stopped.Message | Should -BeLikeExactly "$path fails 2 check(s): $path!manifest.json `$.icons.color: *; $path!manifest.json `$.icons.outline: * (see them all with Test-LdoCopilotPackage -Path '$path')"
            $path = New-Zip (Get-PackageFile @{ 'manifest.json' = $manifest; 'color.png' = $null; 'outline.png' = $null })
            $went = Invoke-Publish @{ Path = $path; Write = $true }
            $went.Stopped.Message | Should -BeLikeExactly "$path fails 5 check(s): *; and 2 more (see them all with *"
            $went.Requests | Should -BeNullOrEmpty
        }
    }

    Context 'who is signed in' {
        It 'refuses an application by its Az context: <_>' -ForEach @('ServicePrincipal', 'ManagedService', 'ClientAssertion') {
            # Before the package is even looked at.
            $went = Invoke-Publish @{ Path = 'missing.zip'; Write = $true } -With @{ Account = $_ }
            $went.Stopped.Message | Should -BeExactly "Azure PowerShell is signed in as an application ($_) (Graph publishes an app only for a signed-in user, and has no application permission for it: sign in as a person with Connect-AzAccount)"
            $went.Requests | Should -BeNullOrEmpty
        }

        It 'refuses an application by its Graph token: <Claims>' -ForEach @(
            @{ Claims = @{ idtyp = 'app'; roles = @('AppCatalog.ReadWrite.All') } }
            @{ Claims = @{ roles = @('AppCatalog.ReadWrite.All') } }
        ) {
            $went = Invoke-Publish @{ Path = New-Package; Write = $true } -With @{ Account = 'AccessToken'; Token = Get-Token $Claims }
            $went.Stopped.Message | Should -BeLikeExactly 'Azure PowerShell is signed in as an application (Graph publishes an app only for a signed-in user, *'
            $went.Requests | Should -BeNullOrEmpty
        }

        It 'reads whose a token is: <Kind>' -ForEach @(
            @{ Claims = @{ idtyp = 'user' }; Kind = 'user' }
            @{ Claims = @{ scp = 'User.Read'; roles = @('x'); name = "Zo$([char]0xEB) ???>>>" }; Kind = 'user' }
            @{ Claims = @{ idtyp = ''; scp = ''; roles = @() }; Kind = 'unknown' }
            @{ Claims = @{ roles = @('x') }; Kind = 'app' }
        ) {
            InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Token = Get-Token $Claims; Kind = $Kind } {
                [LdoCopilotCatalog]::IdentityOf($Token) | Should -BeExactly $Kind
                [LdoCopilotCatalog]::IdentityOf('opaque') | Should -BeExactly 'unknown'
                [LdoCopilotCatalog]::IdentityOf('a.!!.c') | Should -BeExactly 'unknown'
                [LdoCopilotCatalog]::IdentityOf('a.WzFd.c') | Should -BeExactly 'unknown'
            }
        }

        It 'shows the token to nobody' {
            $token = Get-Token @{ idtyp = 'user'; scp = 'AppCatalog.Submit' }
            foreach ($with in @{ Fail = 403 }, @{ Fail = -1 }, @{ Answer = @{ error = @{ message = 'No' } } }, @{}) {
                $went = Invoke-Publish @{ Path = New-Package; Write = $true } -With ($with + @{ Token = $token })
                $said = $went | Out-String -Width 4096
                $said += "$($went.Logged) $($went.Errors) $($went.Results | ConvertTo-Json -Depth 5) $($went.Requests)"
                $said | Should -Not -BeLike "*$($token.Split('.')[1])*"
            }
        }
    }

    Context 'Publish-LdoCopilotApp' {
        It 'only says what it would publish without -Write' {
            $went = Invoke-Publish @{ Path = New-Package }
            $went.Results | Should -HaveCount 1
            $went.Results[0].PSObject.Properties.Name | Should -BeExactly @('App', 'Package', 'Result', 'Changes')
            "$($went.Results[0].App) $($went.Results[0].Package) $($went.Results[0].Result)" | Should -BeExactly 'Helper appPackage.zip to change'
            Get-Change $went | Should -BeExactly @('version:  -> 1.1.0', 'state:  -> published')
            $went.Requests | Should -BeExactly "GET $Apps`?`$filter=externalId eq '$ManifestId'&`$expand=appDefinitions"
            $went.Logged | Should -Contain 'INFO 1 app(s) to change, 0 as asked already (-Write makes the changes).'
        }

        It 'sends the zip as it is, once, with -Write' {
            $path = New-Package
            $went = Invoke-Publish @{ Path = $path; Write = $true; MaxRetries = 7 } -With @{ Answer = @{ id = $AppId; externalId = $ManifestId } }
            $went.Results[0].Result | Should -BeExactly 'changed'
            $went.Errors | Should -BeNullOrEmpty
            $went.Sent | Should -HaveCount 1
            $sent = $went.Sent[0]
            "$($sent.Uri) $($sent.ContentType) $($sent.MaxRetries)" | Should -BeExactly "$Apps application/zip 1"
            , $sent.Body | Should -BeOfType [byte[]]
            [Convert]::ToBase64String($sent.Body) | Should -BeExactly ([Convert]::ToBase64String([System.IO.File]::ReadAllBytes($path)))
            $went.Logged | Should -Contain 'INFO Changed 1 app(s); 0 as asked already.'
        }

        It 'submits a package for review' {
            $went = Invoke-Publish @{ Path = New-Package; Review = $true; Write = $true }
            $went.Results[0].Result | Should -BeExactly 'submitted for review'
            Get-Change $went | Should -BeExactly @('version:  -> 1.1.0', 'state:  -> submitted')
            $went.Sent.Uri | Should -BeExactly "$Apps`?requiresReview=true"
            $went.Logged | Should -Contain 'INFO 1 app(s) submitted for review.'
        }

        It 'does not publish an app the catalog holds already' {
            $went = Invoke-Publish @{ Path = New-Package; Write = $true } -With @{ App = Get-App '1.0.0 published' }
            $went.Results[0].Result | Should -BeExactly "in the catalog already as $AppId (a new version goes with -Update $AppId)"
            $went.Results[0].Changes.Count | Should -Be 0
            $went.Sent | Should -BeNullOrEmpty
            $went.Logged | Should -Contain "WARN App Helper was in the catalog already as $AppId (a new version goes with -Update $AppId): left alone."
        }

        It 'does not send a version the catalog refuses: <Version>' -ForEach @(
            @{ Version = '0.9.0'; Said = 'given the version 0.9.0, and the catalog takes none starting with 0' }
            @{ Version = '1.0.0-beta'; Said = 'given the version ''1.0.0-beta'', and the catalog takes only numbers separated by dots, such as 1.2.0' }
        ) {
            InModuleScope LibreDevOpsHelpers.Copilot -Parameters @{ Version = $Version; Said = $Said } {
                $plan = Get-LdoCopilotPublishPlan -Package ([pscustomobject]@{ AppId = 'x'; Version = $Version })
                $plan.Problem | Should -BeExactly $Said
                $plan.Changes.Count | Should -Be 0
            }
        }

        It 'publishes a new version of an app: <Held>, review <Review>' -ForEach @(
            @{ Held = @('1.0.0 published'); Review = $false; Change = @('version: 1.0.0 -> 1.1.0') }
            @{ Held = @('1.0.0 published', '1.0.1 rejected'); Review = $true; Change = @('version: 1.0.1 -> 1.1.0', 'state: rejected -> submitted') }
            @{ Held = @(); Review = $false; Change = @('version:  -> 1.1.0', 'state:  -> published') }
        ) {
            foreach ($id in $AppId, $ManifestId) {
                $went = Invoke-Publish @{ Path = New-Package; Update = $id; Review = $Review; Write = $true } -With @{ App = Get-App $Held }
                Get-Change $went | Should -BeExactly $Change
                $went.Sent.Uri | Should -BeExactly "$Apps/$AppId/appDefinitions$(if ($Review) { '?requiresReview=true' })"
                $went.Results[0].Result | Should -BeExactly $(if ($Review) { 'submitted for review' } else { 'changed' })
            }
        }

        It 'leaves a version the app has as asked: <State>, review <Review>' -ForEach @(
            @{ State = 'published'; Review = $false }, @{ State = 'published'; Review = $true }, @{ State = 'submitted'; Review = $true }
        ) {
            $went = Invoke-Publish @{ Path = New-Package; Update = $AppId; Review = $Review; Write = $true } -With @{ App = Get-App '1.0.0 published', "1.1.0 $State" }
            $went.Results[0].Result | Should -BeExactly 'as asked already'
            $went.Sent | Should -BeNullOrEmpty
            $went.Logged | Should -Contain 'INFO Changed 0 app(s); 1 as asked already.'
        }

        It 'leaves alone a version that cannot be published: <Said>' -ForEach @(
            @{ App = @{ Version = '1.1.0 submitted' }; Said = 'waiting for review of version 1.1.0 already' }
            @{ App = @{ Version = '1.1.0 rejected' }; Said = 'rejected at version 1.1.0 (a later version can be published)' }
            @{ App = @{ Version = '1.1.0' }; Said = 'at version 1.1.0 in the catalog already (state unknown)' }
            @{ App = @{ Version = '1.2.0 published', '1.0.0 published' }; Said = 'at version 1.2.0 in the catalog already, later than the package''s 1.1.0' }
            @{ App = @{ Method = 'store' }; Said = 'a store app, which only its publisher updates' }
            @{ App = @{ Method = '' }; Said = 'a store app, which only its publisher updates' }
            @{ App = @{ External = 'cccccccc-0000-0000-0000-000000000001' }; Said = 'published from another manifest: the app''s manifest id is cccccccc-0000-0000-0000-000000000001, the package''s bbbbbbbb-0000-0000-0000-000000000001' }
        ) {
            $went = Invoke-Publish @{ Path = New-Package; Update = $AppId; Write = $true } -With @{ App = Get-App @App }
            $went.Results[0].Result | Should -BeExactly $Said
            $went.Sent | Should -BeNullOrEmpty
        }

        It 'takes the manifest''s id in any capitals' {
            $went = Invoke-Publish @{ Path = New-Package -Id $ManifestId.ToUpperInvariant(); Update = $AppId } -With @{ App = Get-App '1.0.0 published' }
            $went.Results[0].Result | Should -BeExactly 'to change'
        }

        It 'does not take an empty -Update for a new app' {
            $went = Invoke-Publish @{ Path = New-Package; Update = ''; Write = $true }
            $went.Stopped | Should -Not -BeNullOrEmpty
            $went.Requests | Should -BeNullOrEmpty
        }

        It 'reads a refusal in an answer that says it went well' {
            $refused = @{
                error = @{
                    code = 'BadRequest'; message = 'Bad request'
                    innerError = @{
                        code = 'UnableToParseTeamsAppManifest'
                        details = @(
                            @{ code = 'VersionHasMajorLessThan1'; message = 'App version shouldn''t start with ''0'''; target = 'version' }
                            @{ message = 'Short name is too long'; target = 'name.short' }
                        )
                    }
                }
            }
            $went = Invoke-Publish @{ Path = New-Package; Write = $true } -With @{ Answer = $refused }
            $went.Results[0].Result | Should -BeExactly 'failed'
            $went.Errors | Should -HaveCount 1
            $went.Errors[0].Exception.Reason | Should -BeExactly 'App catalog (Microsoft Graph): version: App version shouldn''t start with ''0'' (VersionHasMajorLessThan1); name.short: Short name is too long'
            $went.Errors[0].Exception.Hint | Should -BeLikeExactly '*1.0.0 or later*'
            $went = Invoke-Publish @{ Path = New-Package; Write = $true } -With @{ Answer = @{ error = @{ message = 'No' } } }
            $went.Errors[0].Exception.Message | Should -BeExactly 'App catalog (Microsoft Graph): No'
            $went = Invoke-Publish @{ Path = New-Package; Write = $true } -With @{ Answer = @{ error = @{} } }
            $went.Errors[0].Exception.Message | Should -BeExactly 'App catalog (Microsoft Graph): the package was refused'
        }

        It 'sends once when it fails, and says what to do: <Fail>' -ForEach @(
            @{ Fail = 403; Said = 'publishing needs a delegated Graph token with AppCatalog.ReadWrite.All*' }
            @{ Fail = 503; Said = 'it was not sent again, in case it was taken: look before repeating it*' }
            @{ Fail = -1; Said = 'it was not sent again, in case it was taken: look before repeating it*' }
            @{ Fail = 400; Body = '{"error": {"code": "VersionContainsOnlyNumbersDotSeparated"}}'; Said = 'the catalog takes versions of numbers separated by dots only*' }
            @{ Fail = 409; Body = '{"error": {"code": "Conflict"}}'; Said = $null }
        ) {
            $went = Invoke-Publish @{ Path = New-Package; Write = $true } -With @{ Fail = $Fail; FailBody = $Body }
            $went.Results[0].Result | Should -BeExactly 'failed'
            $went.Errors | Should -HaveCount 1
            $went.Sent | Should -HaveCount 1
            $told = @($went.Logged | Where-Object { $_ -clike 'ERROR *' })
            if ($Said) { $told | Should -BeLikeExactly "ERROR $Said" } else { $told | Should -BeNullOrEmpty }
        }

        It 'stops at a check that refuses even under -ErrorAction SilentlyContinue' {
            # Pester runs every test inside a try, where a bare throw always stops. This runs in a
            # runspace of its own, where nothing is above the call.
            $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
            $shell = [powershell]::Create()
            try {
                $null = $shell.AddScript({
                        param($manifest, $good, $bad)
                        Import-Module $manifest -Force
                        $global:Asked = 0
                        $module = @(Get-Module -All -Name LibreDevOpsHelpers.Copilot)[0]
                        & $module {
                            function script:Invoke-LdoGraphRequest { $global:Asked++; [pscustomobject]@{ value = @() } }
                            function script:Get-LdoGraphToken { 'opaque' }
                            function script:Get-AzContext { }
                            function script:Write-LdoLog { }
                        }
                        # Nothing is run unless the stand-in is what the module would call.
                        if (-not (& $module { (Get-Command Invoke-LdoGraphRequest).ScriptBlock.ToString() -clike '*Asked*' })) { return [pscustomobject]@{ StandIn = $false } }
                        $returned = @(Publish-LdoCopilotApp -Path $bad -Write -ErrorAction SilentlyContinue)
                        $refused = $global:Asked
                        $fine = @(Publish-LdoCopilotApp -Path $good -Write -ErrorAction SilentlyContinue)
                        [pscustomobject]@{ StandIn = $true; Returned = $returned.Count; Refused = $refused; Fine = $fine[0].Result; Asked = $global:Asked }
                    }).AddArgument($manifest).AddArgument((New-Package)).AddArgument((New-Package -Change @{ 'color.png' = $null }))
                $found = @($shell.Invoke())[0]
                $found.StandIn | Should -BeTrue
                $found.Returned | Should -Be 0
                $found.Refused | Should -Be 0
                # The stand-in is in place: a package that is not refused is looked for, then sent.
                $found.Fine | Should -BeExactly 'changed'
                $found.Asked | Should -Be 2
            }
            finally { $shell.Dispose() }
        }
    }
}
