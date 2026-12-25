# LibreDevOps Helpers

Enterprise grade PowerShell helper modules for Azure, Terraform, Microsoft Graph, and the
surrounding DevOps tooling. The toolkit wraps common CLIs (Terraform, Azure CLI, Checkov, Trivy,
Packer, Docker, and more) with idempotent, testable functions, and ships a consistent logging
framework.

Every command uses the `Ldo` prefix (for example `Invoke-LdoTerraformPlan`) so the helpers never
clash with built-in cmdlets or other modules.

## Requirements

- PowerShell 7.2 or later.
- The external CLIs used by a given function must be on `PATH` (for example `terraform`, `az`,
  `checkov`, `trivy`, `packer`, `docker`). Use `Assert-LdoChocoPath` / `Assert-LdoHomebrewPath`
  to bootstrap a package manager, or `Assert-LdoCommand` to fail fast when a tool is missing.

## Installation

```powershell
Install-Module -Name LibreDevOpsHelpers -Scope CurrentUser
Import-Module LibreDevOpsHelpers
```

Nested modules auto-load with the root module. You can also import a single nested module:

```powershell
Import-Module LibreDevOpsHelpers.Terraform
```

## Conventions

- All public commands are prefixed with `Ldo` and use approved PowerShell verbs.
- Every command has comment-based help. Use `Get-Help <Command> -Full` for parameters and
  examples.
- Functions validate their input, throw on failure (they never call `exit`), and check the exit
  code of any native CLI they invoke.
- Logging goes through `Write-LdoLog`, which writes to the correct stream and never pollutes a
  function's return value. It emits the OpenTelemetry wire format by default (one OTLP/JSON
  export request per line, which a collector ingests directly); switch to a human-readable line
  with `Set-LdoLogFormat -Format Text`, or to the older flat record with
  `Set-LdoLogFormat -Format Json`. Control verbosity with `Set-LdoLogLevel`. Both default to the
  `LDO_LOG_FORMAT` / `LDO_LOG_LEVEL` environment variables when set.
- Requests go through the proxy that `HTTPS_PROXY` names, apart from the hosts in `NO_PROXY`. For one
  that wants NTLM or Kerberos, run [Px](https://github.com/genotrance/px) or
  [cntlm](https://cntlm.sourceforge.net/) on your machine and name that:
  `$env:HTTPS_PROXY = 'http://127.0.0.1:3128'`.

## Quick start

```powershell
# Plan Terraform and scan the plan with Checkov
$code = './terraform'
Invoke-LdoTerraformInit -CodePath $code -InitArgs '-input=false'
Invoke-LdoTerraformPlan -CodePath $code
Convert-LdoTerraformPlanToJson -CodePath $code
Invoke-LdoCheckov -CodePath $code

# Sign in to Azure with a service principal (secret as a SecureString)
$secret = Read-Host -AsSecureString
Connect-LdoAzureCli -Method ClientSecret -ClientId $id -ClientSecret $secret -TenantId $tenant
```

## Modules and commands

### Logger
Levelled, timestamped logging routed to non-output streams. The OpenTelemetry wire format by
default, with an optional flat JSON record and a human-readable text format.
- `Write-LdoLog`, `Set-LdoLogLevel`, `Get-LdoLogLevel`, `Set-LdoLogFormat`, `Get-LdoLogFormat`

Five formats, selected per call with `-Format` or globally with `Set-LdoLogFormat` /
`LDO_LOG_FORMAT`:

| Format | What it emits |
| --- | --- |
| `Otlp` | **Default.** One complete OTLP/JSON `ExportLogsServiceRequest` per line, carrying one record. The collector-contrib `otlpjsonfile` receiver reads it directly, with no parser stack, no severity mapping and no timestamp layout to configure. |
| `OtlpIndented` | The same payload, pretty-printed. Not newline-delimited, so local debugging only. |
| `Json` | One compact flat object per line. Borrows OpenTelemetry's vocabulary (the severity numbers, the `service.*` semantic conventions) but is NOT OTLP: ingesting it needs a parser stack, typically a `filelog` receiver with `json_parser` and `severity_parser`. Roughly a third of the bytes, and easier to query in a backend that is not OTel-aware, such as Azure Monitor via KQL. |
| `JsonIndented` | The same record, pretty-printed. Local debugging only. |
| `Text` | Human-readable coloured line for interactive CLI use. |

In `Otlp` mode `service.name`, `service.version` and `deployment.environment` become resource
attributes rather than record fields, because that is where the OTel data model puts them, and the
ambient trace context becomes `traceId` / `spanId`. An id that is not valid hex of the right width
is dropped rather than emitted, since one bad id makes a collector reject the whole payload; when
no trace id is set, a correlation id that is a GUID seeds one, so a run is one trace for free.

### Utils
General purpose helpers shared across the toolkit.
- `Test-LdoPath`, `Assert-LdoCommand`, `Assert-LdoEnvironmentVariable`, `Assert-LdoLastExitCode`
- `Get-LdoPublicIpAddress`, `Get-LdoOperatingSystem`
- `New-LdoPassword`, `New-LdoRandomSequence`
- `ConvertTo-LdoBoolean`, `ConvertTo-LdoNull`

### Secrets
Passwords and tokens kept in the operating system's own store: Windows Credential Manager, the macOS
keychain or the Linux keyring. The ldo CLI reads the same ones, so `ldo secret set snow-dev` and
`Set-LdoSecret snow-dev` save the same secret.
- `Set-LdoSecret` asks for a secret without showing it, saves it and reads it back.
- `Get-LdoSecret` returns it as a SecureString, or as text with `-AsPlainText`.
- `Test-LdoSecret` says whether one is saved, and `Remove-LdoSecret` removes it.

```powershell
Set-LdoSecret snow-dev
Get-LdoServiceNowSecurityIncident -Mine -Credential ([pscredential]::new('ana', (Get-LdoSecret snow-dev)))

# Windows only: a credential that another program saved, by the name 'cmdkey /list' shows for it.
Get-LdoSecret -Target 'git:https://github.com' -AsPlainText
```

| On | It is kept in | Needs |
| --- | --- | --- |
| Windows | Credential Manager, as a generic credential called `ldo:snow-dev` | nothing |
| macOS 10.15 or later | your login keychain, as the account `snow-dev` of the service `ldo` | nothing |
| Linux | the Secret Service: GNOME Keyring, KWallet, or KeePassXC with its Secret Service integration on | `secret-tool` (`libsecret-tools` on Debian and Ubuntu, `libsecret` on Fedora and RHEL) and an unlocked keyring |

Only your own account can read them, but any program running as you can. They keep a secret out of
files and shell history. They do not protect it from malware on your machine. WSL, containers and
build agents usually have no keyring running: pass the secret in there as before.

### Json
JSON read as people write it: keys kept in order and case-sensitive, every digit of a big number
kept, and strings never turned into dates. The twin of the ldo CLI's `ldo json` commands, and the
two agree exactly: both test suites run the same cases (`tests/shared`).
- `ConvertFrom-LdoJson` reads one document or several (JSON lines, or documents back to back)
- `Repair-LdoJson` fixes what is nearly JSON (comments, trailing commas, single quotes, unquoted
  keys, Python's `True` and `None`, `NaN`) and returns the text, otherwise as written
- `Test-LdoJson` lists every problem in a file, or every `.json` under a folder, with its line and
  column; `-Quiet` answers whether it passed, and `-SchemaPath` checks each document against a
  JSON Schema too
- `Get-LdoJsonValue` reads a field path such as `alert.mitre[].tactic` or `items[-1].name`
- `Merge-LdoJson` lays documents over each other: a deep merge by default, or an RFC 7396 merge
  patch with `-Patch`; `-Lists` chooses how lists combine, and `-Strict` refuses a key nothing
  before had (a typo in an overlay)
- `Invoke-LdoJsonPatch` applies a JSON Patch (RFC 6902): changes in order, all or nothing, that
  can insert into a list, move and copy values, and `test` that a value is what it expects first
- `Get-LdoJsonPlace` finds the line and column of each key and value of JSON text by its path, so
  a check on part of a file can say where in the file it found something
- `Read-LdoJsonSchema` reads a JSON Schema (draft 7, and what later drafts share with it) with
  nothing installed, refusing one that uses what it cannot check, such as a `$ref` to a URL,
  rather than half checking it. Its `Check` method says what a document breaks of it

`-Repair` (logging each fix with its line and column) and `-Expand` (JSON held in a string, such
as a Logic App definition) work on all of them but `Invoke-LdoJsonPatch`, which patches JSON as
it is, and `Get-LdoJsonPlace`, which places it as written.

```powershell
# Each environment's settings, the base with its overlay laid over it.
Merge-LdoJson -Path ./base.json, ./prod.json -Lists by-key=name -Strict | ConvertTo-LdoYaml

# What each overlay changed, and from what.
Merge-LdoJson -Path ./base.json, ./prod.json -Changes | Format-Table Path, Change, From, To, File
```

### Yaml
- `ConvertTo-LdoYaml` writes block-style YAML, quoting only what a YAML 1.1 or 1.2 reader could
  read as something else (`yes`, `12:30`, `2026-09-24`, `0x1F`), and keeping a multi-line string's
  ending exactly (`|-`, `|` or `|+`). It writes what `ldo json show --yaml` writes.
- `Get-LdoYamlValue` gets values out of YAML by the same paths as `Get-LdoJsonValue`, with
  nothing installed. It reads YAML as YAML 1.2 does, as yq does (`yes`, `12:30` and
  `2026-09-24` stay strings, `010` is ten), fills in anchors and `<<` merges, and refuses a custom
  tag such as `!reference`, naming the line and column. It reads what `ldo yaml get` reads.
- `Test-LdoYaml` lists every problem in a file, or every `.yaml` and `.yml` under a folder, with
  its line and column: what stops it being read, and what Terraform's `yamldecode` or YAML 1.1
  reads differently (`on` and `yes` are booleans to Terraform, keys too, and `2026-09-24` becomes
  `2026-09-24T00:00:00Z`). `-Quiet -Strict` answers whether it passed. It finds what
  `ldo yaml check` finds.
- `-SchemaPath` on `Test-LdoYaml` and `Test-LdoJson` checks each document against a JSON Schema,
  placing each problem at the key or value at fault: a misspelt key names the key meant
  (`statuss: not a key here: did you mean status?`), and a key marked `deprecated` is a warning.
  It finds what `ldo yaml check --schema` finds.
- `Get-LdoYamlPlace` reads YAML text once and gives the line and column of each key and value by
  its path, as `Get-LdoJsonPlace` does for JSON, so a check on what a file holds can place what it
  finds as written.
- `ConvertFrom-LdoYaml` reads YAML through yq, or the powershell-yaml module

```powershell
# Every image a deployment runs, and each job's script after its anchors are filled in.
Get-LdoYamlValue -Path ./deploy.yaml -Field 'spec.template.spec.containers[].image'
Get-LdoYamlValue -Path ./.gitlab-ci.yml -Field 'build.script' -Detailed

# Stop a build when a detection rule would not deploy as written, or breaks its schema.
if (-not (Test-LdoYaml -Path ./custom-detections -SchemaPath ./custom-detection.schema.json -Quiet -Strict)) {
    throw 'check the rules'
}
```

### Graph
Resilient Microsoft Graph and Azure REST helpers.
- `Invoke-LdoWithRetry`, `Invoke-LdoGraphRequest`, `Get-LdoGraphToken`, `Clear-LdoGraphTokenCache`,
  `Get-LdoGraphErrorDetail`

### Pim
Privileged Identity Management for whoever is signed in, and nobody else: Entra roles by name,
Azure roles with `-Scope`, groups with `-Group` (and `-Owner`). Each is the twin of an `ldo pim`
command and plans the same requests.
- `Get-LdoPimRole` lists the roles you can activate, hold now or are waiting on. With roles named
  it gives each one's settings too: how long it may be active, and whether it asks for MFA, a
  justification, a ticket or approval.
- `Enable-LdoPimRole` activates roles and `Disable-LdoPimRole` ends what was activated. Both only
  say what they would change unless given `-Write`. Every role is read before any request is sent,
  a role already as asked or waiting for approval is left alone, one run sends 20 requests at most
  unless `-MaxChanges` raises it, and each is sent once.

```powershell
Get-LdoPimRole                                                    # yours, in all three areas
Enable-LdoPimRole 'Global Reader' -Reason 'Reviewing sign-ins'           # says what it would ask for
Enable-LdoPimRole 'Global Reader' -Reason 'Reviewing sign-ins' -Write    # and now asks
Enable-LdoPimRole Owner -Scope /subscriptions/00000000-0000-0000-0000-000000000000 -Reason 'Change 123' -Duration 2h -Write
Disable-LdoPimRole 'Global Reader' -Write
```

Azure roles use the Azure CLI's sign-in. Entra roles and groups use the Az context's Graph token,
which must be a person's and carry the PIM permissions listed in `Get-Help Enable-LdoPimRole -Full`.
Azure PowerShell's own sign-in may not have them. If so, get a token as yourself through an app
registration that has, and hand it over. The Terraform in `ldo`'s
[deploy/app-registration](https://github.com/libre-devops/ldo-cli/blob/main/deploy/app-registration/README.md)
makes one, when `pim` is in its `write_areas`:

```powershell
Connect-AzAccount -AccountId alice@contoso.example -AccessToken $armToken -MicrosoftGraphAccessToken $graphToken
```

### AzurePowerShell
Az PowerShell authentication.
- `Connect-LdoAzurePowerShell`, `Connect-LdoAzurePowerShellClientSecret`,
  `Connect-LdoAzurePowerShellManagedIdentity`, `Connect-LdoAzurePowerShellDeviceCode`,
  `Test-LdoAzurePowerShellConnection`, `Disconnect-LdoAzurePowerShell`

### AzureCli
Azure CLI install and authentication.
- `Install-LdoAzureCli`, `Connect-LdoAzureCli`, `Connect-LdoAzureCliClientSecret`,
  `Connect-LdoAzureCliOidc`, `Connect-LdoAzureCliManagedIdentity`, `Connect-LdoAzureCliDeviceCode`,
  `Test-LdoAzureCliConnection`, `Disconnect-LdoAzureCli`

### AzureKeyVault
Temporary network access rules for Key Vaults.
- `Add-LdoKeyVaultCurrentIpRule`, `Remove-LdoKeyVaultCurrentIpRule`

### AzureStorage
Temporary network access rules for storage accounts.
- `Add-LdoStorageCurrentIpRule`, `Remove-LdoStorageCurrentIpRule`

### AzureNsg
Network security group rule management.
- `Add-LdoNsgCurrentIpRule`, `Remove-LdoNsgRule`

### AzurePolicy
Azure Policy definitions, offline. Each is the twin of an `ldo azure policy` command, and both
meet the shared cases in `tests/shared/policy-eval.json`; the aliases file and the YAML test files
are the ldo CLI's, so one policy library is tested by either.
- `Test-LdoAzurePolicyDefinition` evaluates a definition (the whole of it, its properties or its
  rule alone, in JSON or YAML) against resources as Resource Manager returns them, in Azure's
  order: the effect, the mode, whether the rule applies, then the rule. Each resource's outcome is
  the effect Azure applies, `compliant`, `not_applicable`, `Disabled` or `failed` (a function that
  fails, which denies a request), with the reason, the resource as Append or Modify leaves it, and
  with `-Explain` each condition evaluated, at its line and column.
- `Invoke-LdoAzurePolicyTest` runs each definition's test cases (a YAML file of its name under the
  tests folder) and gives each case's result; a missing test file, or a problem in one, fails at
  its line and column.
- `Get-LdoAzurePolicyAlias` reads the aliases of resource types from the providers API through
  `az rest`, and with `-SavePath` adds them to the aliases file the other two read, so nothing
  else reads from Azure.

```powershell
Get-LdoAzurePolicyAlias -Type Microsoft.Storage/storageAccounts, Microsoft.Network -SavePath ./tests/aliases.json
az resource list -g rg-app -o json | ConvertFrom-Json |
    Test-LdoAzurePolicyDefinition -Path ./definitions/require-tag.json -AliasPath ./tests/aliases.json -Parameter @{ effect = 'Deny' } |
    Where-Object Acts
Invoke-LdoAzurePolicyTest -Path ./library/definitions -TestPath ./tests/definitions -AliasPath ./tests/aliases.json
```

### AzureFunctionApps
Function app packaging, deployment, settings, and access rules.
- `Compress-LdoFunctionAppSource`, `Invoke-LdoFunctionAppZipDeploy`,
  `Get-LdoFunctionAppDefaultUrl`, `Set-LdoFunctionAppSetting`,
  `Add-LdoFunctionAppCurrentIpRule`, `Remove-LdoFunctionAppCurrentIpRule`

### AzureDevOps
Azure DevOps organization lookup and Terraform module token injection.
- `Get-LdoAzureDevOpsOrgId`, `Invoke-LdoAzureDevOpsTokenReplacement`,
  `Invoke-LdoAzureDevOpsTokenReplacementRevert`

### Terraform
End to end Terraform workflow helpers.
- `Invoke-LdoTerraformValidate`, `Invoke-LdoTerraformFmtCheck`, `Invoke-LdoTerraformInit`,
  `Invoke-LdoTerraformWorkspaceSelect`, `Invoke-LdoTerraformPlan`, `Invoke-LdoTerraformPlanDestroy`,
  `Invoke-LdoTerraformApply`, `Invoke-LdoTerraformDestroy`, `Convert-LdoTerraformPlanToJson`,
  `Get-LdoTerraformStackFolders`

### Terraform.AzureImport
Import existing Azure resources into Terraform state from a plan.
- `Get-LdoTerraformImportResourceId`, `Invoke-LdoTerraformImportFromPlan`

### TerraformDocs
Formatting and README generation for Terraform code.
- `Format-LdoTerraform`, `Format-LdoTerraformCode`, `Format-LdoTerraformVariables`,
  `Format-LdoTerraformOutputs`, `Get-LdoTerraformFileContent`, `Set-LdoTerraformFileContent`,
  `Update-LdoReadmeWithTerraformDocs`

### Tenv
Terraform version management via tenv.
- `Install-LdoTenv`, `Test-LdoTenv`, `Invoke-LdoTenvTerraformInstall`

### TfPolicy
[Terraform policy](https://developer.hashicorp.com/terraform/policy): install the `tfpolicy` CLI, and
check policies and their tests. Nothing here needs an HCP Terraform account. Judging a real plan does:
HCP Terraform does that, with the folder attached to it as a policy set.
- `Install-LdoTfPolicy`, `Assert-LdoTfPolicy`
- `Format-LdoTfPolicy` formats `.policy.hcl` and `.policytest.hcl` files, which `terraform fmt`
  passes over. `-Check` changes nothing, and throws when a file is not formatted.
- `Invoke-LdoTfPolicyLint` checks them against the
  [Libre DevOps standard](https://libredevops.org/docs/documents/terraform-policy-standards).
- `Invoke-LdoTfPolicyValidate` runs `tfpolicy validate` on every folder of policies, which checks the
  attributes they read against the lowest and the highest provider version they allow.
- `Invoke-LdoTfPolicyTest` runs the tests, then fixes each condition and filter in a scratch copy to
  check that a test breaks. A policy without tests, and a condition or filter no test depends on, are
  failures.
- `Invoke-LdoTfPolicyCheck` runs all four over the same folders, and shows every problem in one run.

```powershell
Install-LdoTfPolicy -Version 0.5.0
Format-LdoTfPolicy -PolicyPath ./policies -TestPath ./tests
Invoke-LdoTfPolicyCheck -PolicyPath ./policies -TestPath ./tests
```

### Packer
Packer build workflow.
- `Invoke-LdoPackerInit`, `Invoke-LdoPackerValidate`, `Invoke-LdoPackerBuild`,
  `Invoke-LdoPackerWorkflow`

### Checkov
Checkov install and scanning.
- `Install-LdoCheckov`, `Invoke-LdoCheckov`

### Trivy
Trivy install and configuration scanning.
- `Install-LdoTrivy`, `Invoke-LdoTrivy`

### Docker
Docker build and push.
- `Assert-LdoDockerExists`, `Build-LdoDockerImage`, `Push-LdoDockerImage`

### Choco / Homebrew
Package manager bootstrapping.
- `Assert-LdoChocoPath`, `Assert-LdoHomebrewPath`

### Python
Virtual environments, dependency install, and pytest.
- `New-LdoVenv`, `Initialize-LdoVenv`, `Use-LdoVenv`, `Clear-LdoVenv`, `Remove-LdoVenv`,
  `Invoke-LdoPythonInstallRequirements`, `Remove-LdoPythonPackages`, `Invoke-LdoPytestRun`

### Uv
The [uv](https://docs.astral.sh/uv/) Python package and version manager: install/detect, Python
version management, project and dependency workflow, and the pip interface.
- `Install-LdoUv`, `Test-LdoUv`
- `Install-LdoUvPython`, `Get-LdoUvPython`, `Set-LdoUvPythonPin`
- `New-LdoUvVenv`, `Invoke-LdoUvSync`, `Invoke-LdoUvLock`, `Add-LdoUvPackage`, `Remove-LdoUvPackage`
- `Invoke-LdoUvRun`, `Invoke-LdoUvPipInstall`, `Invoke-LdoUvPipUninstall`

### Defender
Microsoft Defender across four surfaces: Defender for Cloud (`az security`), Defender for
Endpoint / XDR (Graph Security API + Defender for Endpoint API), Defender Antivirus (Windows), and
Defender for Endpoint on Linux (`mdatp`).
- Cloud: `Get-LdoDefenderSecureScore`, `Get-LdoDefenderRecommendation`, `Get-LdoDefenderPlan`, `Set-LdoDefenderPlan`
- Endpoint/XDR: `Get-LdoDefenderAlert`, `Invoke-LdoDefenderHuntingQuery`, `Invoke-LdoDefenderDeviceIsolation`, `Invoke-LdoDefenderAvScan`
- `Invoke-LdoDefenderPivot` says where an IP address, a file's hash or a user has been seen: one
  advanced hunting query over every Defender XDR table with a column for it, answering with each
  table and column, how many events, and the first and the last. It takes a list of indicators, up
  to 1000 in a query, and names the tables and columns the tenant does not have, so "not seen" is
  never said of somewhere that was not searched. The twin of `ldo xdr pivot`: both write the same
  query and meet the same shared cases (`tests/shared/pivot.json`).

  ```powershell
  Invoke-LdoDefenderPivot -Kind ip -Indicator 203.0.113.7
  Get-Content ./hashes.txt | Invoke-LdoDefenderPivot -Kind hash -Start (Get-Date).AddDays(-30)
  Invoke-LdoDefenderPivot -Kind user -Indicator alice@contoso.example -ShowQuery   # the KQL, and nothing run
  ```
- `Set-LdoDefenderIncident` assigns, classifies, resolves, tags and comments on Defender XDR
  incidents, and only says what it would change unless given `-Write`. An incident already as
  asked is left alone, so the same command run twice changes nothing the second time; every
  incident is read before any is changed; one run changes 20 at most unless `-MaxChanges` raises
  it; and a comment is sent once and never tried again. It needs
  `SecurityIncident.ReadWrite.All` and a role such as Security Operator. The twin of
  `ldo xdr incidents` assign, status, classify, close, comment and tag: both plan the same
  changes and meet the same shared cases (`tests/shared/incident-changes.json`).

  ```powershell
  Set-LdoDefenderIncident -Id 12345, 12346 -AssignToMe            # says what it would change
  Set-LdoDefenderIncident -Id 12345, 12346 -AssignToMe -Write     # and now changes it
  Set-LdoDefenderIncident -Id 12345 -Status Resolved -Classification FalsePositive -Determination NotMalicious -ResolvingComment 'A known scanner' -Write
  Get-Content ./incidents.txt | Set-LdoDefenderIncident -AddTag reviewed -Comment 'Seen in the weekly review' -Write
  ```
- Windows AV: `Get-LdoDefenderAvStatus`, `Start-LdoDefenderAvScan`, `Update-LdoDefenderAvSignature`, `Add-LdoDefenderAvExclusion`
- Linux (mdatp): `Get-LdoMdatpHealth`, `Start-LdoMdatpScan`, `Update-LdoMdatpDefinition`, `Add-LdoMdatpExclusion`

### ServiceNow
Security incidents (`sn_si_incident`) through the Table API. The instance must have Security
Incident Response. Each is the twin of an `ldo snow sir` command.
- `Get-LdoServiceNowSecurityIncident` lists the open ones, or all with `-All`; `-Mine` and `-Query`
  narrow them.
- `Get-LdoServiceNowField` gives the fields this instance has, and `Get-LdoServiceNowChoice` what
  each may be set to.
- `New-LdoServiceNowSecurityIncident` raises one, and only says what it would raise unless given
  `-Write`. Every value is checked against the instance first, by the name or label people read.
  An open one with the same short description is left alone, and a new one is sent once.

```powershell
$env:SNOW_INSTANCE_URL = 'https://dev12345.service-now.com'
Get-LdoServiceNowSecurityIncident -Mine -Credential (Get-Credential)
Get-LdoServiceNowChoice severity
New-LdoServiceNowSecurityIncident 'Phishing email reported by finance' -Field @{ category = 'Phishing'; severity = 'High' } -Write
```

Sign in with `-Credential`, or as an OAuth application with `-ClientId` and `-ClientSecret` (a
SecureString), or as a person through that application with all three. Left out, they are read
from `SNOW_INSTANCE_USERNAME`, `SNOW_INSTANCE_PASSWORD`, `SNOW_CLIENT_ID` and `SNOW_CLIENT_SECRET`.
Nothing is kept or logged. To keep the password between sessions, see [Secrets](#secrets).

### Kql
Custom detection rules and KQL, offline. Each is the twin of an `ldo xdr detections` command, and
both meet the same shared cases in `tests/shared`.
- `Test-LdoKqlSyntax` parses a query, or a rule's, with Kusto.Language, each diagnostic at its line
  and column in the file; `Invoke-LdoDetectionGate` runs it, the schema and the limits below on a
  folder of rules.
- `Test-LdoDetectionRule` checks each continuous (NRT) rule against the limits Defender runs a rule
  continuously within. With `-ActionTypePath`, each `ActionType` value a rule or hunt compares is
  checked against Defender's list of each table's action types (as
  [XDRInternals](https://xdrinternals.com/ActionTypeSchema-latest.json) publishes it), with the
  value meant. With `-ExclusionPath`, each exclusion is checked as it is written and against the
  rules and the calendar.
- `Get-LdoDetectionRuleQuery` gives each rule's query as it is deployed, with the exclusions in
  force appended, as the Terraform module appends them.

```powershell
Test-LdoDetectionRule -Path ./rules, ./hunts -ActionTypePath ./action-types.json -ExclusionPath ./exclusions
(Get-LdoDetectionRuleQuery -Path ./rules/endpoint/lolbin-remote-download.yaml -ExclusionPath ./exclusions).Query
```

### Copilot
Copilot agents: Microsoft 365 Copilot app packages, agent skills, Security Copilot manifests and
Security Store packages, checked offline, and the organisation's app catalog. The twin of the ldo
CLI's `ldo copilot validate` (the same findings, in the same words) and `ldo copilot apps`.
- `Test-LdoCopilotPackage` takes folders, zips and files, and checks each as what it turns out to
  be. A folder that is no package itself is searched for them, so a repository of agents is checked
  in one run. Each finding is a `FAIL`, `WARN` or `INFO` with its file, its JSON path and a rule
  such as `manifest-version`. `-Store` adds Marketplace policy 1140.9 and the Security Store's
  review; `-Quiet` answers whether anything failed, and `-Strict` counts a warning too.
- `Get-LdoCopilotApp` lists the organisation's own apps in the catalog, each with its latest version,
  its state (published, submitted for review, or rejected), its two ids and every version. `-Id`
  gives one app, by its catalog id or the id in its manifest.
- `Publish-LdoCopilotApp` publishes an app package, `-Update` a new version of an app, and `-Review`
  submits it for an administrator to review instead. It only says what it would publish unless given
  `-Write`. The package is checked offline first, and one that fails is refused; an app, or a version
  of it, that the catalog holds already is left alone, so a second run publishes nothing; and the
  package is sent once, never again after a failure.

An app package is checked against Microsoft's schemas for the versions it declares (app manifest
1.19 to 1.31, declarative agent 1.6 to 1.9, API plugin 2.1 to 2.4), which come with the module, and
then against what they leave out: icon sizes, the files it names, its version, its layout and size.
Nothing is sent anywhere, and a zip is read in memory, never unpacked to disk.

```powershell
Test-LdoCopilotPackage -Path ./agents | Where-Object Level -NE INFO | Format-List

# Stop a build when an agent would be refused as it is.
if (-not (Test-LdoCopilotPackage -Path ./dist/agent.zip -Store -Quiet)) { throw 'the agent is not ready' }

Publish-LdoCopilotApp -Path ./dist/agent.zip           # says what it would publish
Publish-LdoCopilotApp -Path ./dist/agent.zip -Write    # and now publishes it
```

Reading the catalog needs `AppCatalog.Read.All` on the Graph token. Publishing needs
`AppCatalog.ReadWrite.All` (`AppCatalog.Submit` is enough for `-Review`), and a new version of an app
also needs the Teams Service Administrator role or higher. Graph publishes an app only for a
signed-in user, so a service principal or a managed identity is refused. Azure PowerShell's own
token carries none of these unless an administrator has consented to them for Azure PowerShell. An
app just published can take a day or two to be listed.

### LogicApps
Consumption Logic App workflow tooling. The offline half checks a definition against the contract
the platform enforces, with no network access and nothing deployed; the online half asks the
resource provider to validate it without creating anything.

The contract is not taste, it is what Azure rejects: a definition arrives in one of three shapes, a
wrapper's `parameters` block holds VALUES while a bare definition's holds DECLARATIONS, every
declared parameter needs a value by deploy time or the engine returns `InvalidTemplate`, and a
native `Workflow` dispatch action's target is checked at PUT time (`NestedWorkflowNotFound`).
- Shape: `ConvertFrom-LdoLogicAppExport` unwraps the designer code view, an ARM resource GET or a
  bare definition, keeping values and declarations separate so the round-trip trap cannot bite
- Offline gate: `Get-LdoLogicAppParameterStatus`, `Test-LdoLogicAppDefinition`,
  `Assert-LdoLogicAppDefinition`, `Test-LdoLogicAppExpression`, and Logic Apps' own schema
  through `Get-LdoLogicAppSchema`
- Provider verdict, nothing deployed: `Test-LdoLogicAppDeployment`
- Round trip: `Export-LdoLogicAppDefinition`, `Compare-LdoLogicAppDefinition`
- Lifting between estates: `Add-LdoLogicAppParameterDefault`, `Update-LdoLogicAppReference`
- Estate reads: `Get-LdoLogicAppConnection`, `Get-LdoLogicAppConnectionReference`,
  `Get-LdoLogicAppDeployOrder`

`Test-LdoLogicAppDefinition` reads every expression in the triggers, actions (however nested) and
outputs, as Azure does when it saves a workflow: one it cannot read, or a call to a function the
language does not have (naming the one meant), is an error placed at its line and column, and a
deprecated function is a warning. `Test-LdoLogicAppExpression` checks a single value the same way.
With `-Schema` the definition is checked against Logic Apps' own schema too, corrected for what the
runtime takes (Microsoft's of 2018 refuses much it runs, and misses the actions inside loops and
conditions): a misspelt action type, a retry policy with no such type, an HTTP call with no
method. The corrected schema is the ldo CLI's file, under Microsoft's MIT licence, and
`Get-LdoLogicAppSchema` gives its path for `Test-LdoJson -SchemaPath` or an editor. The ldo CLI's
`logicapp check` gives the same findings at the same places.

`Get-LdoLogicAppConnectionReference` answers the question a definition can be audited on alone:
which `$connections` keys does it USE, and does each resolve against what was wired? A definition
names its connections by an arbitrary key, that key has to match the one supplied at deploy time,
and nothing checks it, so a mismatch saves, deploys, and only fails when the workflow runs.

```powershell
# Fail the build naming every parameter that will not have a value at deploy time.
Get-ChildItem ./templates/*.json.tftpl | Assert-LdoLogicAppDefinition

# What Azure and its schema would refuse, and where.
Test-LdoLogicAppDefinition -Path ./dist/router.json -Schema -Detailed | Format-Table Line, Column, Rule, Message

# One value: concatt() is not a function the workflow definition language has: did you mean concat()?
Test-LdoLogicAppExpression "@{concatt('SIR-', triggerBody()?['id'])}"

# Every definition in an estate that reaches for a connection key nobody wired.
Get-ChildItem ./dist/*.json | Get-LdoLogicAppConnectionReference | Where-Object { $_.Wired -eq $false }

# The estate's distinct connection keys, and how many workflows use each. A key used once is
# usually a typo or a leftover from a designer session.
Get-ChildItem ./dist/*.json | Get-LdoLogicAppConnectionReference |
    Group-Object Name | Select-Object Name, Count

# Ask Azure whether it would accept this, without deploying it.
Test-LdoLogicAppDeployment -Path ./export.json -ResourceGroupName rg-soc-uks-dev-01
```

### Github
GitHub Actions helpers.
- `Get-LdoGitHubActionsInput`

### GitLab
The [glab](https://gitlab.com/gitlab-org/cli) CLI plus helpers for PowerShell running inside GitLab
CI/CD pipelines: install/detect/auth, pipelines, merge requests, releases, CI/CD variables, and
pipeline runtime helpers.
- `Install-LdoGlab`, `Test-LdoGlab`, `Connect-LdoGlab`
- `Invoke-LdoGlabPipeline`, `Get-LdoGlabPipeline`, `Wait-LdoGlabPipeline`
- `New-LdoGlabMergeRequest`, `New-LdoGlabRelease`, `Set-LdoGlabCiVariable`, `Get-LdoGlabCiVariable`
- `Get-LdoGitLabCiVariable`, `Set-LdoGitLabCiOutput`, `Write-LdoGitLabCiSection`

### Pester
Custom Pester operators and a test runner.
- `Register-LdoPesterAssertion`, `Invoke-LdoPesterTest`, `Test-LdoZeroExitCode`,
  `Test-LdoCommandOutputMatch`

## Helper scripts

The repository root contains orchestration scripts that import the module and call its functions:

- `Run-Docker.ps1` builds and optionally pushes a Docker image.
- `Terraform-Import.ps1` plans, converts to JSON, and imports existing Azure resources.
- `Terraform-Release.ps1` formats code, sorts variables and outputs, regenerates the README, and
  optionally tags a release.
- `Delete-Modules.ps1` resets and reinstalls the module from the PowerShell Gallery.
- `Publish-ToPSGallery.ps1` and `Publish-ToGitHubPackages.ps1` publish the module.

## Development

```powershell
# Lint and test (installs PSScriptAnalyzer and Pester if missing)
./Invoke-Tests.ps1
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the module coding standards.

## License

Licensed under the [MIT License](https://raw.githubusercontent.com/libre-devops/powershell-helpers/main/LICENSE).

Made by Libre DevOps.
