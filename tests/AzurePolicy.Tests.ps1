BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1') -Force

    # The shared cases (tests/shared, copied from ldo-cli's tests/fakes/shared): the contract
    # this module and ldo azure policy eval both meet. Read with ConvertFrom-LdoJson, which keeps
    # keys in order and numbers as JSON has them, as the cases need.
    function Get-SharedCase([string]$Name) {
        $file = Join-Path $PSScriptRoot 'shared' "$Name.json"
        foreach ($case in (ConvertFrom-LdoJson -Path $file).cases) { @{ Name = $case.name; Case = $case } }
    }
    $script:policyCases = @(Get-SharedCase 'policy-eval')
}

BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force

    # Keep the suite output clean; these commands log a summary at INFO and WARN by design.
    Set-LdoLogLevel -Level ERROR

    $script:Shared = ConvertFrom-LdoJson -Path (Join-Path $PSScriptRoot 'shared' 'policy-eval.json')
    $script:Aliases = $script:Shared.aliases
    $script:Now = '2026-12-01T10:00:00Z'
    $script:Group = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app'

    # JSON with its keys sorted, so two values compare however their keys were written.
    function ConvertTo-CanonicalJson([object]$Value) {
        function Step([object]$Item) {
            if ($Item -is [System.Collections.IDictionary]) {
                $sorted = [ordered]@{}
                foreach ($key in ([string[]]@($Item.Keys) | Sort-Object -CaseSensitive)) { $sorted[$key] = Step $Item[$key] }
                return $sorted
            }
            if ($Item -is [System.Collections.IList]) { return , @(foreach ($member in $Item) { Step $member }) }
            return $Item
        }
        return (Step $Value) | ConvertTo-Json -Depth 50 -Compress
    }

    function New-StorageAccount([hashtable]$Properties = @{}, [hashtable]$Tags = $null) {
        $resource = [ordered]@{
            type = 'Microsoft.Storage/storageAccounts'
            name = 'stapp'
            id = "$script:Group/providers/Microsoft.Storage/storageAccounts/stapp"
            location = 'uksouth'
            properties = $Properties
        }
        if ($null -ne $Tags) { $resource.tags = $Tags }
        return $resource
    }

    # A definition as a policy library keeps it: deny a resource without the tag, the effect a
    # parameter.
    $script:RequireTag = @'
{
  "name": "require-tag",
  "properties": {
    "displayName": "Require a tag on resources",
    "mode": "Indexed",
    "parameters": {
      "tagName": { "type": "String", "defaultValue": "owner" },
      "effect": { "type": "String", "allowedValues": ["Deny", "Audit", "Disabled"], "defaultValue": "Deny" }
    },
    "policyRule": {
      "if": {
        "field": "[concat('tags[', parameters('tagName'), ']')]",
        "exists": false
      },
      "then": { "effect": "[parameters('effect')]" }
    }
  }
}
'@
    $script:PublicBlobs = [ordered]@{
        mode = 'All'
        policyRule = [ordered]@{
            if = [ordered]@{
                allOf = @(
                    [ordered]@{ field = 'type'; equals = 'Microsoft.Storage/storageAccounts' },
                    [ordered]@{ field = 'Microsoft.Storage/storageAccounts/allowBlobPublicAccess'; equals = $true }
                )
            }
            then = [ordered]@{ effect = 'deny' }
        }
    }
    # A definition with a list parameter, whose items are each one of its allowed values.
    $script:Zones = [ordered]@{
        name = 'zones'
        mode = 'All'
        parameters = [ordered]@{ zones = [ordered]@{ type = 'Array'; allowedValues = @('1', '2', '3'); defaultValue = @() } }
        policyRule = $script:PublicBlobs.policyRule
    }
}

Describe 'LibreDevOpsHelpers.AzurePolicy' {
    It 'exports <_>' -ForEach @('Get-LdoAzurePolicyAlias', 'Test-LdoAzurePolicyDefinition', 'Invoke-LdoAzurePolicyTest') {
        Get-Command -Module LibreDevOpsHelpers -Name $_ | Should -Not -BeNullOrEmpty
    }
}

Describe 'Test-LdoAzurePolicyDefinition: the shared cases' {
    It 'decides <Name> as ldo does' -ForEach $policyCases {
        $now = if ($Case.Contains('now')) { $Case.now } else { $script:Now }
        $arguments = @{ Definition = $Case.definition; Resource = @(, $Case.resource); Alias = @(, $script:Aliases); Now = $now }
        if ($Case.Contains('parameters')) { $arguments.Parameter = $Case.parameters }
        if ($Case.Contains('related')) { $arguments.Related = $Case.related }

        $result = Test-LdoAzurePolicyDefinition @arguments 3>$null

        $result.Outcome | Should -BeExactly $Case.expect -Because $result.Reason
        if ($Case.Contains('resource_after')) {
            ConvertTo-CanonicalJson $result.ResourceAfter | Should -BeExactly (ConvertTo-CanonicalJson $Case.resource_after)
        }
    }
}

Describe 'Test-LdoAzurePolicyDefinition' {
    BeforeAll {
        $script:DefinitionFile = Join-Path $TestDrive 'require-tag.json'
        Set-Content -LiteralPath $script:DefinitionFile -Value $script:RequireTag -Encoding utf8NoBOM
        $script:AliasFile = Join-Path $TestDrive 'aliases.json'
        Set-Content -LiteralPath $script:AliasFile -Value ($script:Aliases | ConvertTo-Json -Depth 20) -Encoding utf8NoBOM
    }

    It 'reads a definition file and says where in it each condition is' {
        $result = Test-LdoAzurePolicyDefinition -Path $script:DefinitionFile -Resource (New-StorageAccount) -AliasPath $script:AliasFile -Explain -Now $script:Now 3>$null

        $result.Definition | Should -BeExactly 'require-tag'
        $result.Outcome | Should -BeExactly 'Deny'
        $result.Acts | Should -BeTrue
        $result.Reason | Should -BeExactly 'the if is true, so Azure applies Deny'
        $result.Resource | Should -BeExactly "$script:Group/providers/Microsoft.Storage/storageAccounts/stapp"
        $result.Trace[0].Path | Should -BeExactly 'if'
        $result.Trace[0].Condition | Should -BeExactly 'field tags[owner] exists false'
        $result.Trace[0].Where | Should -BeExactly "$($script:DefinitionFile):11:13"
    }

    It 'gives no trace unless asked' {
        $result = Test-LdoAzurePolicyDefinition -Path $script:DefinitionFile -Resource (New-StorageAccount) -AliasPath $script:AliasFile -Now $script:Now 3>$null
        $result.Trace | Should -HaveCount 0
    }

    It 'reads a definition written in YAML' {
        $yaml = Join-Path $TestDrive 'public-blobs.yaml'
        Set-Content -LiteralPath $yaml -Encoding utf8NoBOM -Value @'
properties:
  mode: All
  policyRule:
    if:
      field: Microsoft.Storage/storageAccounts/allowBlobPublicAccess
      equals: true
    then:
      effect: audit
'@
        $result = Test-LdoAzurePolicyDefinition -Path $yaml -Resource (New-StorageAccount @{ allowBlobPublicAccess = $true }) -AliasPath $script:AliasFile -Explain -Now $script:Now 3>$null

        $result.Definition | Should -BeExactly 'public-blobs'
        $result.Outcome | Should -BeExactly 'Audit'
        $result.Trace[0].Where | Should -BeExactly "$($yaml):5:7"
    }

    It 'reads a file of resources written <Name>' -ForEach @(
        @{ Name = 'as a list'; Text = '[{"type": "Microsoft.Storage/storageAccounts", "name": "a"}, {"type": "Microsoft.Storage/storageAccounts", "name": "b", "tags": {"owner": "me"}}]'; Count = 2 }
        @{ Name = 'as az list gives them'; Text = '{"value": [{"type": "Microsoft.Storage/storageAccounts", "name": "a"}]}'; Count = 1 }
        @{ Name = 'one alone'; Text = '{"type": "Microsoft.Storage/storageAccounts", "name": "a"}'; Count = 1 }
    ) {
        $file = Join-Path $TestDrive 'resources.json'
        Set-Content -LiteralPath $file -Value $Text -Encoding utf8NoBOM

        $results = @(Test-LdoAzurePolicyDefinition -Path $script:DefinitionFile -ResourcePath $file -AliasPath $script:AliasFile -Now $script:Now 3>$null)

        $results | Should -HaveCount $Count
        $results[0].Outcome | Should -BeExactly 'Deny'
        if ($Count -eq 2) { $results[1].Outcome | Should -BeExactly 'compliant' }
    }

    It 'takes resources from the pipeline as ConvertFrom-Json gives them' {
        $resources = '[{"type": "Microsoft.Storage/storageAccounts", "name": "a", "tags": {"owner": "me"}}, {"type": "Microsoft.Storage/storageAccounts", "name": "b"}]' | ConvertFrom-Json

        $results = @($resources | Test-LdoAzurePolicyDefinition -Path $script:DefinitionFile -AliasPath $script:AliasFile -Now $script:Now 3>$null)

        ($results.Outcome -join ',') | Should -BeExactly 'compliant,Deny'
        ($results.Acts -join ',') | Should -BeExactly 'False,True'
    }

    It 'takes parameter values from a file in Azure''s shape and from -Parameter, the last winning' {
        $file = Join-Path $TestDrive 'parameters.json'
        Set-Content -LiteralPath $file -Encoding utf8NoBOM -Value '{"parameters": {"tagName": {"value": "costCentre"}, "effect": {"value": "Audit"}}}'

        $fromFile = Test-LdoAzurePolicyDefinition -Path $script:DefinitionFile -Resource (New-StorageAccount -Tags @{ owner = 'me' }) -ParameterPath $file -AliasPath $script:AliasFile -Now $script:Now 3>$null
        $both = Test-LdoAzurePolicyDefinition -Path $script:DefinitionFile -Resource (New-StorageAccount -Tags @{ owner = 'me' }) -ParameterPath $file -Parameter @{ effect = 'Disabled' } -AliasPath $script:AliasFile -Now $script:Now 3>$null

        $fromFile.Outcome | Should -BeExactly 'Audit'
        $both.Outcome | Should -BeExactly 'Disabled'
        $both.Acts | Should -BeFalse
    }

    It 'reads the aliases of a document already read' {
        $result = Test-LdoAzurePolicyDefinition -Definition $script:PublicBlobs -Resource (New-StorageAccount @{ allowBlobPublicAccess = $true }) -Alias $script:Aliases 3>$null
        $result.Outcome | Should -BeExactly 'Deny'
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'both -Path and -Definition'; Arguments = @{ Path = 'x.json'; Definition = @{}; Resource = @{} }; Message = '*one of them*' }
        @{ Name = 'neither -Path nor -Definition'; Arguments = @{ Resource = @{} }; Message = '*one of them*' }
        @{ Name = 'no resources'; Arguments = @{ Definition = 'PublicBlobs' }; Message = '*no resources to evaluate*' }
        @{ Name = 'a parameter the definition has not'; Arguments = @{ Definition = 'RequireTag'; Resource = 'storage'; Parameter = @{ nope = 1 } }; Message = 'require-tag has no parameter nope (its parameters: tagName, effect)' }
        @{ Name = 'a value outside the allowed values, compared exactly'; Arguments = @{ Definition = 'RequireTag'; Resource = 'storage'; Parameter = @{ effect = 'deny' } }; Message = 'require-tag: "deny" is not an allowed value of effect (its allowed values, compared exactly: "Deny", "Audit", "Disabled")' }
        @{ Name = 'an item outside the allowed values of a list'; Arguments = @{ Definition = 'Zones'; Resource = 'storage'; Parameter = @{ zones = @('1', '4') } }; Message = 'zones: "4" is not an allowed value of zones (its allowed values, compared exactly: "1", "2", "3")' }
        @{ Name = 'items outside the allowed values of a list'; Arguments = @{ Definition = 'Zones'; Resource = 'storage'; Parameter = @{ zones = @('4', '1', '5') } }; Message = 'zones: "4", "5" are not allowed values of zones (its allowed values, compared exactly: "1", "2", "3")' }
        @{ Name = 'a value of the wrong type'; Arguments = @{ Definition = 'RequireTag'; Resource = 'storage'; Parameter = @{ tagName = 3 } }; Message = 'require-tag: parameter tagName is a String, not 3' }
        @{ Name = 'a time that is not one'; Arguments = @{ Definition = 'PublicBlobs'; Resource = 'storage'; Now = 'soon' }; Message = "-Now takes a date and time, not 'soon'*" }
        @{ Name = 'a resource without a type'; Arguments = @{ Definition = 'PublicBlobs'; Resource = @{ name = 'x' } }; Message = 'resource 1 has no type*' }
    ) {
        $arguments = @{} + $Arguments
        if ($arguments.Definition -is [string]) {
            $arguments.Definition = switch -CaseSensitive ($arguments.Definition) {
                'RequireTag' { ConvertFrom-LdoJson -Content $script:RequireTag }
                'Zones' { $script:Zones }
                default { $script:PublicBlobs }
            }
        }
        if ($arguments.Resource -is [string]) { $arguments.Resource = New-StorageAccount }
        { Test-LdoAzurePolicyDefinition @arguments -Alias $script:Aliases 3>$null } | Should -Throw $Message
    }

    It 'refuses an alias the aliases do not have, saying how to check' {
        $definition = ConvertFrom-LdoJson -Content '{"mode": "All", "policyRule": {"if": {"field": "Microsoft.Storage/storageAccounts/nothing", "equals": 1}, "then": {"effect": "deny"}}}'
        { Test-LdoAzurePolicyDefinition -Definition $definition -Resource (New-StorageAccount) -Alias $script:Aliases } |
            Should -Throw 'Microsoft.Storage/storageAccounts/nothing is not an alias of Microsoft.Storage/storageAccounts*'
    }

    It 'says how to fetch the aliases an Indexed rule needs' {
        $definition = ConvertFrom-LdoJson -Content '{"mode": "Indexed", "policyRule": {"if": {"field": "name", "exists": true}, "then": {"effect": "audit"}}}'
        { Test-LdoAzurePolicyDefinition -Definition $definition -Resource @{ type = 'Microsoft.Web/sites'; name = 'app' } -AliasPath $script:AliasFile } |
            Should -Throw "*fetch them with Get-LdoAzurePolicyAlias -Type Microsoft.Web -SavePath $($script:AliasFile))"
    }

    It 'refuses a rule in a resource provider mode' {
        $definition = ConvertFrom-LdoJson -Content '{"mode": "Microsoft.Kubernetes.Data", "policyRule": {"if": {"field": "name", "exists": true}, "then": {"effect": "audit"}}}'
        { Test-LdoAzurePolicyDefinition -Definition $definition -Resource (New-StorageAccount) } |
            Should -Throw "*mode 'Microsoft.Kubernetes.Data' is evaluated by its resource provider*"
    }

    It 'refuses a file that holds no rule, naming it' {
        $file = Join-Path $TestDrive 'empty-rule.json'
        Set-Content -LiteralPath $file -Value '{"properties": {"mode": "All"}}' -Encoding utf8NoBOM
        { Test-LdoAzurePolicyDefinition -Path $file -Resource (New-StorageAccount) } | Should -Throw "$file holds no policy rule*"
    }

    It 'refuses a file of JSON that is not JSON' {
        $file = Join-Path $TestDrive 'broken.json'
        Set-Content -LiteralPath $file -Value '{"properties": ' -Encoding utf8NoBOM
        { Test-LdoAzurePolicyDefinition -Path $file -Resource (New-StorageAccount) } | Should -Throw "*$file*"
    }

    It 'refuses a file that is not one of aliases' {
        $file = Join-Path $TestDrive 'not-aliases.json'
        Set-Content -LiteralPath $file -Value '{"hello": 1}' -Encoding utf8NoBOM
        { Test-LdoAzurePolicyDefinition -Definition $script:PublicBlobs -Resource (New-StorageAccount) -AliasPath $file } |
            Should -Throw "$file is not a file of aliases*"
    }

    It 'gives failed for a function Azure fails on, which denies a request' {
        $definition = ConvertFrom-LdoJson -Content '{"mode": "All", "policyRule": {"if": {"value": "[substring(field(''name''), 0, 40)]", "equals": "x"}, "then": {"effect": "audit"}}}'
        $result = Test-LdoAzurePolicyDefinition -Definition $definition -Resource (New-StorageAccount) 3>$null
        $result.Outcome | Should -BeExactly 'failed'
        $result.Acts | Should -BeTrue
        $result.Reason | Should -BeLike '*Azure fails the evaluation, and a failed evaluation denies a request.'
    }
}

Describe 'Invoke-LdoAzurePolicyTest' {
    BeforeEach {
        $script:Library = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $script:Definitions = Join-Path $script:Library 'definitions'
        $script:Tests = Join-Path $script:Library 'tests'
        New-Item -ItemType Directory -Path (Join-Path $script:Definitions 'tags'), (Join-Path $script:Tests 'tags') | Out-Null
        Set-Content -LiteralPath (Join-Path $script:Definitions 'tags' 'require-tag.json') -Value $script:RequireTag -Encoding utf8NoBOM
        Set-Content -LiteralPath (Join-Path $script:Tests 'aliases.json') -Value ($script:Aliases | ConvertTo-Json -Depth 20) -Encoding utf8NoBOM
        $script:TestFile = Join-Path $script:Tests 'tags' 'require-tag.yaml'
        Set-Content -LiteralPath $script:TestFile -Encoding utf8NoBOM -Value @'
cases:
  - name: A resource without the tag
    resource:
      type: Microsoft.Storage/storageAccounts
      name: stapp
    expect: deny
  - name: A resource with it
    resource:
      type: Microsoft.Storage/storageAccounts
      name: stapp
      tags:
        owner: platform
    expect: compliant
  - name: Audit when asked
    parameters:
      effect: Audit
    resource:
      type: Microsoft.Storage/storageAccounts
      name: stapp
    expect: Audit
'@
    }

    It 'passes each case whose outcome is the one expected' {
        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now 6>$null)

        $results | Should -HaveCount 3
        ($results | Where-Object Passed) | Should -HaveCount 3
        $results[0].Definition | Should -BeExactly 'require-tag'
        $results[0].Case | Should -BeExactly 'A resource without the tag'
        $results[0].Expect | Should -BeExactly 'Deny'
        $results[0].Outcome | Should -BeExactly 'Deny'
        $results[0].Detail | Should -BeNullOrEmpty
        $results[0].Where | Should -BeExactly "$($script:TestFile):2:5"
        $results[0].Trace | Should -HaveCount 0
    }

    It 'fails a case whose outcome is another, with its reason and trace' {
        (Get-Content -Raw -LiteralPath $script:TestFile).Replace('expect: compliant', 'expect: deny') | Set-Content -LiteralPath $script:TestFile -Encoding utf8NoBOM

        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now 3>$null 2>$null)

        $failed = @($results | Where-Object { -not $_.Passed })
        $failed | Should -HaveCount 1
        $failed[0].Expect | Should -BeExactly 'Deny'
        $failed[0].Outcome | Should -BeExactly 'compliant'
        $failed[0].Detail | Should -BeExactly 'the if is false, so the resource is compliant'
        $failed[0].Trace.Count | Should -BeGreaterThan 0
    }

    It 'runs only the cases named with -Case, in any case' {
        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Case 'audit WHEN asked' -Now $script:Now 6>$null)
        $results | Should -HaveCount 1
        $results[0].Outcome | Should -BeExactly 'Audit'
    }

    It 'reads the aliases in the tests folder unless told where they are' {
        Remove-Item -LiteralPath (Join-Path $script:Tests 'aliases.json')
        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now 3>$null 2>$null)

        $results[0].Outcome | Should -BeExactly 'error'
        $results[0].Detail | Should -BeLike '*the aliases given do not say whether Microsoft.Storage/storageAccounts has them*'
    }

    It 'fails a definition with no test file' {
        Remove-Item -LiteralPath $script:TestFile
        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now 3>$null 2>$null)

        $results | Should -HaveCount 1
        $results[0].Passed | Should -BeFalse
        $results[0].Case | Should -BeNullOrEmpty
        $results[0].Detail | Should -BeExactly "no test file named require-tag.yaml under $($script:Tests)"
    }

    It 'refuses two test files of one name' {
        Copy-Item -LiteralPath $script:TestFile -Destination (Join-Path $script:Tests 'require-tag.yml')
        { Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now } | Should -Throw '*have one name, so neither can be matched to a definition*'
    }

    It 'says what is wrong in a test file, and where' {
        Set-Content -LiteralPath $script:TestFile -Encoding utf8NoBOM -Value @'
cases:
  - name: An outcome that is not one
    resource:
      type: Microsoft.Storage/storageAccounts
    expect: refuse
  - name: A key a case has not
    resource:
      type: Microsoft.Storage/storageAccounts
    expected: Deny
'@
        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now 3>$null 2>$null)
        $details = @($results.Detail)

        $details | Should -Contain "$($script:TestFile):5:13: expect is an effect, compliant, not_applicable or failed, not 'refuse'"
        $details | Should -Contain "$($script:TestFile):9:15: 'expected' is not a key of a case"
        $details | Should -Contain "$($script:TestFile):6:5: the case has no expect"
    }

    It 'fails a definition that cannot be read' {
        Set-Content -LiteralPath (Join-Path $script:Definitions 'tags' 'require-tag.json') -Value '{"properties": {}}' -Encoding utf8NoBOM
        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now 3>$null 2>$null)

        $results | Should -HaveCount 1
        $results[0].Definition | Should -BeExactly 'require-tag'
        $results[0].Detail | Should -BeLike '*holds no policy rule'
    }

    It 'takes the definitions in the order of their paths' {
        Set-Content -LiteralPath (Join-Path $script:Definitions 'a-first.json') -Value $script:RequireTag.Replace('"require-tag"', '"a-first"') -Encoding utf8NoBOM
        Copy-Item -LiteralPath $script:TestFile -Destination (Join-Path $script:Tests 'a-first.yaml')

        $results = @(Invoke-LdoAzurePolicyTest -Path $script:Definitions -TestPath $script:Tests -Now $script:Now 6>$null)

        ($results.Definition | Select-Object -Unique) -join ',' | Should -BeExactly 'a-first,require-tag'
    }

    It 'refuses a path that is neither a file nor a folder' {
        { Invoke-LdoAzurePolicyTest -Path (Join-Path $script:Library 'nowhere') -TestPath $script:Tests } | Should -Throw '*is neither a file nor a folder'
    }
}

Describe 'Get-LdoAzurePolicyAlias' {
    BeforeAll {
        # The providers API's answer for Microsoft.Storage, cut down as ldo-cli's fake is: one
        # alias with no defaultPath, so its newest API version's path is read, and one with no
        # name, left out.
        $script:StorageProvider = @'
{
  "id": "/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Storage",
  "namespace": "Microsoft.Storage",
  "resourceTypes": [
    {
      "resourceType": "storageAccounts",
      "capabilities": "CrossResourceGroupResourceMove, SupportsTags, SupportsLocation",
      "aliases": [
        { "name": "Microsoft.Storage/storageAccounts/minimumTlsVersion", "defaultPath": "properties.minimumTlsVersion", "defaultMetadata": { "type": "String", "attributes": "Modifiable" }, "paths": [] },
        { "name": "Microsoft.Storage/storageAccounts/sku.name", "paths": [ { "apiVersions": ["2019-06-01"], "path": "sku.oldName" }, { "apiVersions": ["2023-05-01", "2022-09-01"], "path": "sku.name" } ] },
        { "name": "", "defaultPath": "properties.nothing" }
      ]
    },
    { "resourceType": "storageAccounts/blobServices", "capabilities": "None", "aliases": [] }
  ]
}
'@
    }

    It 'lists the aliases of a type from the providers API' {
        InModuleScope LibreDevOpsHelpers.AzurePolicy -Parameters @{ Provider = $script:StorageProvider } {
            param($Provider)
            Mock Assert-LdoCommand {}
            Mock Assert-LdoLastExitCode {}
            $script:answer = $Provider
            function az { $script:azArgs = $args; $global:LASTEXITCODE = 0; return $script:answer }

            $found = @(Get-LdoAzurePolicyAlias -Type 'microsoft.storage/STORAGEACCOUNTS' 6>$null)

            $found | Should -HaveCount 2
            $found[0].ResourceType | Should -BeExactly 'Microsoft.Storage/storageAccounts'
            $found[0].Alias | Should -BeExactly 'Microsoft.Storage/storageAccounts/minimumTlsVersion'
            $found[0].Modifiable | Should -BeTrue
            $found[1].Path | Should -BeExactly 'sku.name'
            $found[1].Modifiable | Should -BeFalse
            ($script:azArgs -join ' ') | Should -BeExactly 'rest --method get --url /providers/microsoft.storage --uri-parameters api-version=2021-04-01 $expand=resourceTypes/aliases -o json'
        }
    }

    It 'saves them to a file, keeping the types already there' {
        $file = Join-Path $TestDrive 'saved' 'aliases.json'
        InModuleScope LibreDevOpsHelpers.AzurePolicy -Parameters @{ Provider = $script:StorageProvider; File = $file; Shared = $script:Aliases } {
            param($Provider, $File, $Shared)
            Mock Assert-LdoCommand {}
            Mock Assert-LdoLastExitCode {}
            $script:answer = $Provider
            function az { $global:LASTEXITCODE = 0; return $script:answer }
            New-Item -ItemType Directory -Path (Split-Path $File) -Force | Out-Null
            Set-Content -LiteralPath $File -Value ($Shared | ConvertTo-Json -Depth 20) -Encoding utf8NoBOM

            Get-LdoAzurePolicyAlias -Type Microsoft.Storage -SavePath $File 6>$null | Should -BeNullOrEmpty

            $saved = ConvertFrom-LdoJson -Path $File
            $saved.version | Should -Be 1
            $saved.resourceTypes.Contains('Microsoft.Network/networkSecurityGroups') | Should -BeTrue
            $saved.resourceTypes['Microsoft.Storage/storageAccounts/blobServices'].capabilities | Should -HaveCount 1
            $storage = $saved.resourceTypes['Microsoft.Storage/storageAccounts']
            $storage.aliases['Microsoft.Storage/storageAccounts/minimumTlsVersion'].modifiable | Should -BeTrue
            $storage.aliases['Microsoft.Storage/storageAccounts/sku.name'].Contains('modifiable') | Should -BeFalse
            $storage.aliases.Contains('Microsoft.Storage/storageAccounts/allowBlobPublicAccess') | Should -BeFalse
            (Get-Content -Raw -LiteralPath $File) | Should -Match '^\{\r?\n  "version": 1,\r?\n  "resourceTypes": \{'
        }
    }

    It 'names a provider the API does not have' {
        InModuleScope LibreDevOpsHelpers.AzurePolicy {
            Mock Assert-LdoCommand {}
            # What az's stderr is with 2>&1: error records, not a thrown error.
            function az {
                $global:LASTEXITCODE = 1
                [System.Management.Automation.ErrorRecord]::new([System.Exception]::new("Not Found({`"error`":{`"code`":`"InvalidResourceNamespace`",`"message`":`"The resource namespace 'Microsoft.Nothing' is invalid.`"}})"), 'NativeCommandError', 'NotSpecified', $null)
            }

            { Get-LdoAzurePolicyAlias -Type Microsoft.Nothing 6>$null } | Should -Throw "no resource provider Microsoft.Nothing (check the namespace's spelling, such as Microsoft.Network)"
        }
    }

    It 'names a type the provider does not have' {
        InModuleScope LibreDevOpsHelpers.AzurePolicy -Parameters @{ Provider = $script:StorageProvider } {
            param($Provider)
            Mock Assert-LdoCommand {}
            Mock Assert-LdoLastExitCode {}
            $script:answer = $Provider
            function az { $global:LASTEXITCODE = 0; return $script:answer }

            { Get-LdoAzurePolicyAlias -Type Microsoft.Storage/fileShares 6>$null } |
                Should -Throw 'no resource type Microsoft.Storage/fileShares (the types of a provider are listed by giving its namespace alone)'
        }
    }

    It 'refuses <_> before calling az' -ForEach @('storageAccounts', 'Microsoft.Storage/', 'Microsoft.Storage/storage accounts', "Microsoft.Storage`n") {
        $name = $_
        InModuleScope LibreDevOpsHelpers.AzurePolicy -Parameters @{ Name = $name } {
            param($Name)
            Mock Assert-LdoCommand {}
            function az { throw 'az was called' }

            { Get-LdoAzurePolicyAlias -Type $Name } | Should -Throw '*is not a resource type or a provider namespace*'
            Should -Invoke Assert-LdoCommand -Times 0
        }
    }
}

Describe 'Azure Policy expressions' {
    It 'evaluates <Text> as Azure does' -ForEach @(
        @{ Text = "concat('a', 'b', 'c')"; Expected = 'abc' }
        @{ Text = "toLower(replace('A-B', '-', ''))"; Expected = 'ab' }
        @{ Text = "length(split('a,b,c', ','))"; Expected = 3 }
        @{ Text = "if(equals(1, 1), 'yes', 'no')"; Expected = 'yes' }
        @{ Text = "padLeft('7', 3, '0')"; Expected = '007' }
        @{ Text = "string(createObject('a', 1))"; Expected = '{"a":1}' }
        @{ Text = "ipRangeContains('10.0.0.0/8', '10.1.2.3')"; Expected = $true }
        @{ Text = "addDays('2026-12-01T10:00:00Z', 1)"; Expected = '2026-12-02T10:00:00.0000000Z' }
    ) {
        InModuleScope LibreDevOpsHelpers.AzurePolicy -Parameters @{ Text = $Text } {
            param($Text)
            [LdoPolicyExpression]::Evaluate([LdoPolicyExpression]::Parse($Text), [LdoPolicyScope]::new())
        } | Should -BeExactly $Expected
    }

    It 'says where an expression cannot be read' {
        InModuleScope LibreDevOpsHelpers.AzurePolicy {
            $said = try { [void][LdoPolicyExpression]::Parse("concat('a',)"); '' } catch { $_.Exception.Message }
            $said | Should -BeLike "')' cannot start a value, at character 12 of ``[concat('a',)``] (an expression is calls*"
        }
    }

    It 'refuses a function a rule cannot call' {
        InModuleScope LibreDevOpsHelpers.AzurePolicy {
            { [LdoPolicyExpression]::Evaluate([LdoPolicyExpression]::Parse("listKeys('x', '2020-01-01')"), [LdoPolicyScope]::new()) } |
                Should -Throw 'listKeys() is a template function a policy rule cannot call*'
        }
    }
}
