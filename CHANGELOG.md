# Changelog

All notable changes to LibreDevOpsHelpers are recorded here.

## 3.9.0

### Added
- `Set-LdoSecret`, `Get-LdoSecret`, `Test-LdoSecret` and `Remove-LdoSecret` keep passwords and tokens in
  Windows Credential Manager, the macOS keychain or the Linux keyring. The ldo CLI reads the same ones,
  from 0.23.0. On Windows, `Get-LdoSecret -Target` also reads a credential that another program saved.

## 3.8.2

### Fixed
- `Test-LdoAzurePolicyDefinition` and `Invoke-LdoAzurePolicyTest` check each item of a list parameter
  against its allowed values, as Azure does. They compared the list as a whole, and refused 48 of
  Microsoft's built-in definitions with their own defaults. An empty list of allowed values, which one
  more has, limits nothing.
- The help of `Get-LdoPimRole` and `Enable-LdoPimRole` lists every Graph permission they need. It left
  out the ones that read the names of Entra roles and groups.

## 3.8.1

### Fixed
- `Invoke-LdoTerraformGraphImportFromPlan` imports the rules. It gave Terraform a folder named
  `$CodePath`, so every import failed and only a dry run worked. It lists the rules once, where one list
  for each resource met Graph's limit of ten a minute, and it stops when they cannot be listed, where it
  said there was nothing to import.
- `Export-LdoCustomDetectionRule` writes a rule's `lookback`, `event_grouping_kind`, `incident` and
  `log_analytics_workspace_ids`, where they are not what Defender does by itself, as
  `ldo xdr detections export` does. They were left out of the file, and
  `terraform-msgraph-xdr-custom-detection-rules` sets back what a file does not give.
- `ConvertTo-LdoDetectionRuleBody` sends those four too, and `ConvertTo-LdoCanonicalDetectionRule`
  takes them in any case, as the Terraform module does.
- An exclusion may name the entity kinds `ai_agents`, `registry_keys` and `teams_messages`, which the
  Terraform module now maps.
- `Format-LdoTfPolicy` works when the shell came to the folder through a link. It said that
  `terraform fmt` could not read every file.
- The Terraform policy commands check every file and folder on Linux, where two names may differ only
  in capitals. One of the two was passed over.
- `Invoke-LdoTfPolicyTest` does not run tests in a linked folder, which `Invoke-LdoTfPolicyLint` says
  is not checked.
- `Invoke-LdoTfPolicyLint` reports an empty name, such as `input ""`.
- `Format-LdoTfPolicy` leaves what is not UTF-8 in a file as it is. It wrote U+FFFD in its place.
- `Invoke-LdoTfPolicyLint` reports a file that is not UTF-8, and `Invoke-LdoTfPolicyTest` names the
  file it cannot read.
- The Terraform policy commands check a file whose name starts with a dot, which tfpolicy reads too.
- `Invoke-LdoTfPolicyLint` reports a target such as `"/"`. It ended with an error of PowerShell's own.

## 3.8.0

### Added
- Terraform policy (`tfpolicy`), HashiCorp's policy language for Terraform:
  - `Install-LdoTfPolicy` and `Assert-LdoTfPolicy`. The download is checked against its published
    SHA-256.
  - `Invoke-LdoTfPolicyValidate` checks policies against the provider schemas.
  - `Invoke-LdoTfPolicyTest` runs their tests, then checks that the tests prove something: it fixes
    each condition and filter in a scratch copy, and a test has to break. `tfpolicy test` passes a
    folder with no tests, a skipped test, and a test that gets the failure it expects from another
    policy.
  - `Invoke-LdoTfPolicyLint` checks policies and tests against the
    [Libre DevOps standard](https://libredevops.org/docs/documents/terraform-policy-standards).
  - `Format-LdoTfPolicy` formats policy files, which `terraform fmt` passes over.
  - `Invoke-LdoTfPolicyCheck` runs all four checks.

## 3.7.0

### Added
- A JSON Schema may use `propertyNames` and `dependencies` (key names, or a schema), and `\p{L}` and
  the other Unicode general categories in a `pattern`, wherever one is read (`Read-LdoJsonSchema`,
  and `-SchemaPath` on `Test-LdoYaml` and `Test-LdoJson`). A key that is not among those
  `propertyNames` lists is told with the name meant, as `additionalProperties: false` tells one. A
  schema that says it is draft 4 is read as draft 7. As the ldo CLI reads them.
- `Test-LdoCopilotPackage`, the twin of `ldo copilot validate`: checks Copilot agents offline.
  Microsoft 365 Copilot app packages, and the declarative agents, API plugins and skills in them,
  against Microsoft's own schemas for the versions they declare (shipped in the module) and what the
  schemas leave out; Security Copilot manifests against Microsoft's manifest reference; and
  Security Store packages. It takes folders, zips and files, and searches a folder of agents.
  `-Store` adds the store rules: Marketplace policy 1140.9 and the Security Store's review.
  `-Quiet` answers whether anything failed, and `-Strict` counts a warning. A zip is read in
  memory, never unpacked to disk.
- `Get-LdoCopilotApp` and `Publish-LdoCopilotApp`, the twins of `ldo copilot apps list`, `show` and
  `publish`: the organisation's apps in its catalog, with each version and its state, and an app
  package published to it, or with `-Update` a new version of an app. Publishing only says what it
  would do unless given `-Write`: the package is checked offline first, an app or a version the
  catalog holds already is left alone, and the package is sent once. `-Review` submits it for an
  administrator to review. Graph publishes only for a signed-in user, so a service principal or a
  managed identity is refused.
- `Invoke-LdoGraphRequest` sends a `[byte[]]` body as it is, such as a zip's. It was turned into JSON.
- `Get-LdoPimRole`, `Enable-LdoPimRole` and `Disable-LdoPimRole`, the twins of `ldo pim`: the Entra
  roles, Azure roles and groups that whoever is signed in is eligible for in Privileged Identity
  Management, what each one's settings ask, and activating or deactivating them. Nothing is sent
  unless given `-Write`. Every role is read before any request is sent, one already as asked or
  waiting for approval is left alone, one run sends 20 requests at most unless `-MaxChanges`
  raises it, and each is sent once.
- `Get-LdoServiceNowSecurityIncident`, `Get-LdoServiceNowField`, `Get-LdoServiceNowChoice` and
  `New-LdoServiceNowSecurityIncident`, the twins of `ldo snow sir`: ServiceNow security incidents
  listed, and raised with every value checked against the instance first. Nothing is raised unless
  given `-Write`, an open one with the same short description is left alone, and a new one is sent
  once. Signs in with a username and password, or OAuth as an application or a person.

### Changed
- `Get-LdoDefenderPlan` without a name returns one object per plan. It returned a single object with
  the plans under `value`, so a script that reads `.value` no longer needs to.

### Fixed
- An Azure role deactivated in the last few minutes is said to be that. Azure goes on listing it as
  assigned with no end, and will not activate it again until it stops, so `Enable-LdoPimRole` called it
  active already and `Disable-LdoPimRole` said it was assigned outright.
- A missing or an expired Azure PowerShell sign-in fails at once. It was tried five times over half
  a minute, as if the network were down.
- The example for `Get-LdoDefenderSecureScore` reads the score where it is, in `percentage`.
- A JSON Schema `pattern` counts a character past U+FFFF, such as an emoji, as one character: `^.$`
  did not match one, as it does in the ldo CLI.
- JSON nested hundreds deep, or broken some 80 levels down, ended the PowerShell session in
  `ConvertFrom-LdoJson` and everything that reads JSON through it. Maps and lists are read to 500
  deep, and deeper is an error that says so.
- A sign-in whose app has no permission for the API asked for says so, naming both, and fails at
  once. It said to sign in again, which is refused the same way, or was tried five times.
- `Invoke-LdoGraphRequest` keeps the web cmdlet's debug output off: it printed the access token
  when `$DebugPreference` was `Continue`.

## 3.6.0

### Added
- `Invoke-LdoDefenderPivot`, the twin of `ldo xdr pivot`: where an IP address, a file's hash (MD5,
  SHA-1 or SHA-256, told apart by length) or a user has been seen in Defender XDR. It writes one
  advanced hunting query over every table with a column for the kind, runs it through
  `Invoke-LdoDefenderHuntingQuery`, and returns each table and column an indicator was seen in,
  with how many events and the first and the last. An IPv4 address is also looked for as IPv6
  writes it, and counted as one. A table or a column the tenant does not have is skipped and named
  in the log, and it throws when none of the tables could be searched. `-Table` narrows it,
  `-Start` and `-End` set the window (the last 7 days by default), `-ShowQuery` returns the KQL
  and runs nothing, and `-Detailed` returns what was searched beside the sightings. It meets the
  shared cases the ldo CLI meets (`tests/shared/pivot.json`), and holds the same tables and
  columns (`pivot-tables.json`, beside the module).
- `Set-LdoDefenderIncident`, the twin of `ldo xdr incidents` assign, status, classify, close,
  comment and tag: triage of Defender XDR incidents through the Graph security API. It reads each
  incident and returns what it would change about it (`-AssignedTo`, `-AssignToMe` or `-Unassign`;
  `-Status`; `-Classification` with its `-Determination`, as the portal pairs them;
  `-ResolvingComment`; `-AddTag` and `-RemoveTag`; `-Comment`), and changes nothing unless given
  `-Write`. An incident already as asked is left alone, so the same command run twice changes
  nothing the second time, and a comment already on an incident is not added again. Every
  incident is read before any is changed, one run changes 20 at most unless `-MaxChanges` raises
  it, a change that fails stops the run and the incidents returned say how far it got, and an
  incident merged into another is left alone. A comment is sent once and never tried again, and a
  check that refuses stops the function even under `-ErrorAction SilentlyContinue`. It needs
  `SecurityIncident.ReadWrite.All` and a role such as Security Operator, and meets the shared
  cases the ldo CLI meets (`tests/shared/incident-changes.json`).

## 3.5.0

### Added
- The AzurePolicy module: Azure Policy definitions evaluated and tested offline, each the twin of
  an `ldo azure policy` command, meeting the same shared cases (`tests/shared/policy-eval.json`).
  `Test-LdoAzurePolicyDefinition` gives what Azure would do to each resource (the effect it
  applies, `compliant`, `not_applicable`, `Disabled` or `failed`) and why, the resource as Append
  or Modify leaves it, and with `-Explain` each condition evaluated at its line and column.
  `Invoke-LdoAzurePolicyTest` runs each definition's YAML test cases, the ldo CLI's format, so one
  policy library is tested by either. `Get-LdoAzurePolicyAlias` reads resource types' aliases
  from the providers API through `az rest`, and with `-SavePath` adds them to the aliases file the
  other two read, in the ldo CLI's shape.

### Changed
- `Test-LdoDetectionRule -ActionTypePath` knows six more tables have an `ActionType` column
  (`CloudDnsEvents`, `CloudPolicyEnforcementEvents`, `DataSecurityBehaviors`,
  `DataSecurityEvents`, `DisruptionAndResponseEvents` and `IdentityEvents`), as the ldo CLI does
  now that its tables are the ones Microsoft's advanced hunting reference lists: a query that
  reads one is checked only when the lists given name that table too.

## 3.4.1

### Fixed
- `Test-LdoDetectionRule -ActionTypePath` no longer reports an empty value as an unknown action
  type (`ActionType != ""` asks whether there is one), and reads a character written by its code
  in a compared string (`\u0043`, `\x43`) as Kusto reads it.
- `Test-LdoDetectionRule -ExclusionPath`: a name that is one rule's id and another's file name is
  judged by both, as it is applied to both, and not by the first alone; and a second YAML document
  in an exclusions file is an error, where it had been ignored: Terraform refuses the file. An
  unquoted `yes`, `no`, `on` or `off` (or `y`, `n`) among an exclusion's `values`, `rules` or
  `columns` is an error too: Terraform reads it as true or false, and the module refuses it.
- `Get-LdoDetectionRuleQuery` lists a column's values in order of code point, as the ldo CLI and
  the Terraform module do: a character past U+FFFF had been listed before those from U+E000.

## 3.4.0

### Added
- `Test-LdoDetectionRule -ActionTypePath`: each `ActionType` value a rule or hunt compares (`==`,
  `=~`, `in`, `startswith` and the like) checked against Defender's list of each table's action
  types, JSON or YAML in the shape XDRInternals publishes, several read together. A value Defender
  never writes is an error at its line and column, with the value meant; a value that differs only
  in case is one with `==` and fine with `=~`. A query reading a table with no list
  (`CloudAppEvents`) is not checked. The twin of `ldo xdr detections check --action-types`: both
  meet `tests/shared/detection-action-types.json`.
- `Test-LdoDetectionRule -ExclusionPath` and `-Today`: each exclusion (`kind`, `values`, `rules`,
  `reason`, `expires`, and optionally `ticket` and `columns`) checked as it is written, and against
  the rules: past its date is an error, within 30 days of it a warning, and so is naming a rule
  there is not, or one that maps nothing of its kind.
- `Get-LdoDetectionRuleQuery`: each rule's query as it is deployed, with the exclusions in force
  appended as one `where`, as the Terraform module (4.1.0) and `ldo xdr detections test
  --exclusions` append it: both meet `tests/shared/detection-exclusions.json`.
- `Get-LdoYamlPlace`: the line and column of each key and value of YAML text by its path, the twin
  of `Get-LdoJsonPlace`.

### Changed
- `Test-LdoDetectionRule` counts warnings apart from errors, and logs each at its level.

## 3.3.0

### Added
- `Test-LdoDetectionRule`, the twin of the ldo CLI's `ldo xdr detections check`: each continuous
  (NRT, `frequency: PT0S`) custom detection rule checked offline against the limits Defender runs
  a rule continuously within, reading the query with Kusto.Language. One table from Microsoft's
  list, read first; only the operators and functions of Azure Monitor's transformations (with what
  to write instead of `has_any`, `has_all`, `in~` or `between`); no comments; regular expressions
  as quoted strings; and not `EmailEvents`' latest delivery columns. Each problem is returned and
  logged with its file, line and column. Both meet `tests/shared/detection-continuous.json`, and
  agree finding for finding on every rule of the xdr-detections example repository and the
  Terraform module's catalogue.

### Changed
- `Test-LdoKqlSyntax` places each diagnostic at its line and column in its source
  (`KQL syntax: rules/endpoint/x.yaml:14:5: Query operator expected. (KS176)`), where it gave a
  character position counted from the start of the query, and `-PassThru` objects carry `Line`
  and `Column`. `-Path` takes a detection rule (`.yaml` or `.yml`) and parses its query: one
  written as a literal block (`query: |`) keeps its lines as the file's, so its diagnostics map
  exactly, as `ldo xdr detections test` places the emulator's; one written another way is placed
  at its start, with the line and position in the query beside the code.
- `Test-LdoDetectionRuleFile`, and so `Invoke-LdoDetectionGate`, give a rule's query errors at
  their line and column in the rule's file, and fail a continuous rule outside the limits for
  running continuously (`Test-LdoDetectionRule`).

## 3.2.0

### Added
- `Invoke-LdoJsonPatch`, the twin of the ldo CLI's `core.json_patch`: a JSON Patch (RFC 6902)
  applied to a document, in order and all or nothing, so a patch can insert into a list, move and
  copy values, and `test` a value before changing anything. A change that cannot be made throws,
  naming it by its number, and the document given is never changed. Both meet
  `tests/shared/json-patch.json`.
- `Test-LdoLogicAppExpression`, the twin of the ldo CLI's `logicapps.expressions`: what Azure
  would refuse of the Workflow Definition Language expressions a string value holds, offline. One
  it cannot read is an `expression-syntax` error naming the character, a function the language
  does not have an `expression-unknown-function` error naming the one meant, and a deprecated
  function an `expression-deprecated` warning. Both meet `tests/shared/wdl-expressions.json`.
- `Test-LdoLogicAppDefinition -Schema` (and `Assert-LdoLogicAppDefinition -Schema`) checks a
  definition against Logic Apps' own schema, corrected for what the runtime takes, offline: the
  ldo CLI's file, under Microsoft's MIT licence, which `Get-LdoLogicAppSchema` gives the path of.
  Each problem is placed at its line and column in the file as written, Terraform tokens and all,
  as `ldo logicapp check --schema` places it, and a value a token has yet to fill in is passed
  over.
- `Get-LdoJsonPlace`, the twin of the ldo CLI's `core.json_text.Places`: the line and column of
  each key and value of JSON text, by its path.

### Changed
- JSON Schema checks (`Read-LdoJsonSchema`, and `-SchemaPath` on `Test-LdoJson` and
  `Test-LdoYaml`) choose the form a value fits by its fixed keys, such as a `type` naming the
  kind of thing: a misspelt `type: Htpp` says it is not one of the types the forms allow, with
  the one meant, rather than what the first form wants. Text an `enum` lists in several cases
  (`None` and `none`) is named once. `additionalItems` beside an `items` that is not a list is
  passed over, as it has no effect, and a refused keyword is named where it is written, even when
  a `$ref` led there. Forms are checked only as far as they are needed, which keeps large schemas
  quick.
- `Test-LdoLogicAppDefinition` reads every expression in a definition's triggers, actions (however
  nested) and outputs, so one Azure would refuse to save fails the check, as it does in
  `ldo logicapp check`. Its findings carry `Line` and `Column`, empty for a finding about the file
  as a whole, and `Assert-LdoLogicAppDefinition` names them.

### Fixed
- `Test-LdoLogicAppDefinition` and `Get-LdoLogicAppParameterStatus` wrote errors under strict
  mode for a definition with an empty `parameters`, `triggers` or `actions` block, the shape a
  designer export often has.

## 3.1.0

### Added
- A Json module, the twin of the ldo CLI's `ldo json` commands: `ConvertFrom-LdoJson`,
  `Repair-LdoJson`, `Test-LdoJson`, `Get-LdoJsonValue` and `Merge-LdoJson`. It reads JSON as it
  was written (keys in order and case-sensitive, big numbers whole, strings never turned into
  dates), repairs what is nearly JSON when asked and logs each fix, and merges documents deeply or
  as an RFC 7396 merge patch. The two agree through one set of test cases, `tests/shared`, that
  both suites run.
- `ConvertTo-LdoYaml -Indent`, for the spaces per level.
- `Get-LdoYamlValue`, the twin of the ldo CLI's `ldo yaml get`: values out of YAML by the paths
  `Get-LdoJsonValue` reads, with nothing installed. YAML is read as YAML 1.2 reads it, as yq
  reads it, so `yes`, `on`, `12:30` and `2026-09-24` stay strings and `010` is ten;
  anchors, aliases and `<<` merges are filled in; and a custom tag (`!Ref`, `!reference`), a tab
  in the indentation, a YAML bomb and nesting past 100 are refused, naming the line and column. A
  key given twice is a warning. Its reader and the ldo CLI's agree through `tests/shared`.
- `Test-LdoYaml`, the twin of the ldo CLI's `ldo yaml check`: what stops YAML files being read,
  and where readers disagree on what they hold, each with its line and column. It names what
  Terraform's `yamldecode` does, since it reads YAML neither as 1.2 nor as 1.1 does: `yes`, `no`,
  `on`, `off`, `y` and `n` are booleans to it (keys too, so the keys `on` and `yes` are one key),
  a date is rewritten as `2026-09-24T00:00:00Z`, and `.nan` is refused. It flags numbers YAML 1.1
  reads differently (`010` is 8 there) too.
- `Read-LdoJsonSchema`, and `-SchemaPath` on `Test-LdoYaml` and `Test-LdoJson`, the twins of
  `--schema` on the ldo CLI's `ldo yaml check` and `ldo json check`: each document is checked
  against a JSON Schema too, with nothing to install, each problem placed at its line and column.
  A key the schema does not have names the key meant (`statuss: not a key here: did you mean
  status?`), a value not allowed names the nearest choice, and `anyOf` and `oneOf` say what is
  wrong with the form that fits best, or which keys are needed. A key marked `deprecated` is a
  warning. A schema using what it cannot check, such as a `$ref` to a URL, is refused, naming it.
  A `pattern` is read as JSON Schema reads it (ECMA 262), not as .NET does. Both agree through
  `tests/shared`.

### Fixed
- `ConvertTo-LdoYaml` wrote a map holding a key named `Keys` wrongly: PowerShell reads `.Keys` on
  such a map as that key's value. Maps' keys are read with `get_Keys()` now, throughout the Json
  and Yaml modules.
- `ConvertTo-LdoYaml` wrote a multi-line string as `|` whatever its ending, so a string with no
  final line break read back with one. It now writes `|-`, `|` or `|+` as the string ends, and
  quotes a string it cannot write as a block (one starting with a space, or with a line ending in
  a space).
- `ConvertTo-LdoYaml` left plain some strings that YAML 1.1 readers (PyYAML, yamllint, Ansible)
  read as something else: `12:30` (a number), `2026-09-24` (a date), `0x1F`, `.inf`, `y` and `N`.
  They are quoted now, and control characters inside quotes are escaped (a tab was written raw).

### Changed
- `ConvertTo-LdoYaml` writes a float as Python does, `1.0`, `1.0e-07`, `.nan` or `.inf`, where it
  wrote `1`, `1E-07` or `NaN`, so a whole float reads back as a float. A date is written in ISO
  8601, `"2026-12-04T10:00:00.0000000Z"`, where it was `12/04/2026 10:00:00`.

## 3.0.1

### Fixed
- `Invoke-LdoTerraformPlanDestroy` now writes `tfplan-destroy.plan` by default, the file
  `Invoke-LdoTerraformDestroy` applies by default. It wrote `tfplan.plan.destroy`, so the pair
  called with their defaults (as every Libre DevOps module's `just destroy` does) planned one file
  and then failed to find the other. A caller that names `-PlanFile` on both is unaffected.

## 3.0.0

### Changed
- **Breaking: `Otlp` is now the default log format.** `Write-LdoLog` emitted the flat `Json`
  record by default; it now emits the OpenTelemetry wire format. Anything parsing the output of a
  LibreDevOpsHelpers command expecting flat `level` / `message` / `severity_number` fields will
  need either updating or pinning back with `Set-LdoLogFormat -Format Json`, `-Format Json` per
  call, or `LDO_LOG_FORMAT=json`. Nothing else about `Json` changed, and it remains fully
  supported: it is still the better shape for a backend that is not OTel-aware, such as Azure
  Monitor queried with KQL.
- An unrecognised `LDO_LOG_FORMAT` now degrades to `Otlp` rather than `Json`, following the
  default. The degradation is still silent and deliberate: a typo in a logging preference must
  never stop the thing being logged about.

### Added
- `Write-LdoLog` gains `Otlp` and `OtlpIndented` formats, which emit the OpenTelemetry wire
  format: one complete OTLP/JSON `ExportLogsServiceRequest` per line, carrying one record. The
  collector-contrib `otlpjsonfile` receiver reads that directly, with no parser stack, no severity
  mapping and no timestamp layout to configure. `Otlp` is the default; `-Format`,
  `Set-LdoLogFormat` and `LDO_LOG_FORMAT` all still select any of the five.
  - `service.name`, `service.version` and `deployment.environment` become resource attributes
    rather than fields on the record, because that is where the OTel data model puts them.
    `invocation` and `correlation_id` stay log record attributes, since they describe one event.
    The message becomes `body` rather than an attribute called `message`.
  - The ambient trace context becomes `traceId` and `spanId`. An id that is not valid hex of the
    right width is DROPPED rather than emitted, because one invalid id makes a collector reject
    the whole payload, and a logging preference must never fail the thing it is logging about.
    When no trace id is set, a correlation id that is a GUID seeds one (a GUID is 16 bytes, which
    is exactly a trace id), so a run whose entry point only set a correlation id is still one
    trace.
  - Encoding follows OTLP's JSON rules rather than stock proto3 where the two differ: timestamps
    and 64-bit integers are strings, `severityNumber` is the integer and not the enum name, ids
    are hex and not base64, and every attribute value is a typed `AnyValue`. Verified by parsing
    the output against the `opentelemetry-proto` `ExportLogsServiceRequest` message with unknown
    fields rejected.

### Fixed
- The `Json` format's help no longer claims to be aligned to the OpenTelemetry log data model. It
  borrows OTel's vocabulary (the severity numbers, the `service.*` semantic conventions) but emits
  a flat object rather than the `resourceLogs`/`scopeLogs`/`logRecords` envelope, so an OTLP
  endpoint will not accept it and ingesting it needs a parser stack. This module was always meant
  to emit something a collector could eat directly, and until now it did not.

## 2.12.0

### Added
- `Get-LdoLogicAppConnectionReference` reports the `$connections` keys a definition actually USES,
  which is the side a definition can be audited from on its own. A definition names its managed
  connections by an arbitrary key, that key has to match the key supplied at deploy time, and
  nothing checks it: the workflow saves, deploys, and only fails when it runs. `Wired` states
  whether each reference resolves against the export's own `$connections` value, and is `$null`
  rather than `$false` for a bare definition, where the question is not answerable from the file.
  Triggers are walked as well as actions, because an incident trigger reaches for a connection
  exactly as an action does.

### Fixed
- `Get-LdoLogicAppDeployOrder` no longer reports a dependency that does not exist. It derived the
  dispatch graph by searching the definition TEXT for `/workflows/<name>`, so a watchdog carrying a
  list of the workflows it monitors read as a dispatcher and was pushed into a tier of its own. It
  now walks the action graph and counts only a native `Workflow` action's `inputs.host.workflow.id`,
  which is the only thing ARM resolves at PUT time. Found by running the module against a real
  24-workflow estate, where it invented a fourth tier for a workflow with no dispatch action at all.
  The walk descends into `Scope`, `Foreach`, `Until`, `If`/`else` and `Switch` cases, so a router
  that dispatches from inside a Switch is no longer missed either.

## 2.11.1

### Fixed
- Every PSScriptAnalyzer finding across the tree cleared (38 to 0). `Invoke-Tests.ps1` only throws
  on Error severity, so Warning-level findings had accumulated unnoticed against the CONTRIBUTING
  rule that the analyzer must be clean.
  - `Send-LdoSplunkHecEvent` took a parameter named `$Event`, which shadows the PowerShell
    automatic variable of that name. Renamed to `$EventData` with `[Alias('Event')]`, so existing
    callers are unaffected.
  - Two nested Kql helpers used plural nouns (`ConvertTo-SnakeItems`, `ConvertTo-CamelItems`).
    Renamed to the singular; both are internal to their enclosing function and never exported.
  - Two `Join-Path` calls passed three or more positional arguments; they now name `-Path`,
    `-ChildPath` and `-AdditionalChildPath`.
  - Four `OutputType` attributes widened to admit the `Object[]` that `@()` actually produces, and
    the remaining whitespace findings formatted with the repo's own settings. No behaviour changes.

### Changed
- CI installs the Conftest and Trivy CLIs through `Install-LdoConftest` and `Install-LdoTrivy`
  before running the suite. Both suites skip themselves when their CLI is absent, so on a bare
  runner the nine tests covering the gate logic (deny handling, `-SoftFail`, `-FailOnWarn`,
  HIGH/CRITICAL failure and waiver discovery) never ran, leaving the security gates unverified on
  every push. CI now reports 480 passing and 0 skipped, up from 471 passing and 9 skipped.

## 2.11.0

### Added
- New `LibreDevOpsHelpers.LogicApps` module for Consumption Logic App workflows, covering the
  authoring round trip. The offline commands need no network access and deploy nothing; the
  provider check creates nothing and costs nothing.
  - `ConvertFrom-LdoLogicAppExport` detects and unwraps the three shapes Azure hands you (the
    designer code view, an ARM resource GET, and a bare definition), returning the definition, the
    wrapper's parameter VALUES and the declarations separately. A bare definition reports no values
    at all, which is what stops its declarations being misread as values.
  - `Get-LdoLogicAppParameterStatus`, `Test-LdoLogicAppDefinition` and
    `Assert-LdoLogicAppDefinition` check every declared parameter has a value by deploy time, from
    a defaultValue, the pasted wrapper, or a deployment tool input. `$connections` is exempt because
    a deployment tool generates it, and `SecureString` / `SecureObject` are never satisfied by a
    wrapper so the secret stays out of the definition, the plan and the state. Anything left over
    is what the engine rejects with `InvalidTemplate`, "the value for the workflow parameter is not
    provided".
  - `Test-LdoLogicAppDeployment` posts a definition to the Logic Apps validate endpoint for the
    resource provider's own verdict without deploying it.
  - `Export-LdoLogicAppDefinition` reads deployed workflows back out to disk, and
    `Compare-LdoLogicAppDefinition` diffs two definitions structurally across shapes, so drift
    review is a JSON path diff rather than archaeology.
  - `Add-LdoLogicAppParameterDefault` back-fills each wrapper value onto its declaration so an
    export is self-sufficient on its own, and `Update-LdoLogicAppReference` rewrites the absolute
    ARM ids that tie a definition to one estate.
  - `Get-LdoLogicAppConnection` extracts the managed API connections and whether each authenticates
    with a managed identity. `Get-LdoLogicAppDeployOrder` derives deployment tiers from the
    definitions themselves, because a native `Workflow` dispatch action's target is validated at PUT
    time (`NestedWorkflowNotFound`), and throws on a dispatch cycle.
  - Templates are read without rendering: the token scanner tracks quoting, escapes and brace
    nesting, because a token in value position (`"interval": ${x}`) has to gain quotes or the
    result will not parse.

## 2.8.0

### Added
- `ConvertTo-LdoDetectionRuleBody`: converts an analyst rule (YAML file or parsed object) into
  the exact Graph detectionRules request body the Terraform module would send: values
  canonicalised, snake_case keys to the Graph camelCase shape, alert title and description
  defaulted, and only the first authored MITRE tactic included (the live service rejects more).
- `Test-LdoDetectionRuleDeployment`: live API preflight for a rule. Graph has no dry run, so the
  rule deploys under a random `ldo-preflight-*` id with status forced to disabled and a marked
  display name, then deletes itself; create rejections (single tactic, mandatory entity
  combinations, asset entity requirement, device group existence) surface before Terraform ever
  runs. Deletion lag and 404s are treated as clean; other delete failures warn with the inert
  disabled rule named for later cleanup. Quota warning documented (the rules API enforces an
  hourly per tenant and app quota, roughly 300 calls observed live): a spot check, not a bulk
  gate.

## 2.7.0

### Added
- `Remove-LdoDetectionRuleId`: strips the server assigned id from exported detection rule files
  (YAML by precise text surgery so comments survive, JSON by rewrite; `-Backup` writes .bak
  copies). For backups and cross tenant portability, where files should re-create rules as new
  instead of aligning with existing ones.
- `Export-LdoCustomDetectionRule -ExcludeId`: the same intent at export time; the id and its
  provenance note never enter the files.

## 2.6.0

### Added
- New `LibreDevOpsHelpers.Yaml` submodule: `ConvertTo-LdoYaml`, a PowerShell native YAML emitter
  for analyst facing files (two space indent, literal block scalars for multiline strings such as
  KQL, minimal quoting, deterministic key order from `[ordered]` input, inline `{}` / `[]`).
  `ConvertFrom-LdoYaml` moved here from the Kql submodule (same export, no caller change).
- `Get-LdoCustomDetectionRule`: list or get Defender XDR custom detection rules with nextLink
  paging; a 403 logs the two unlocks (app roles, or admin consenting the delegated
  CustomDetection permissions to the Azure CLI application, since the CLI cannot request those
  scopes itself).
- `Export-LdoCustomDetectionRule`: the brownfield half of detections as code. Every rule becomes
  one file under `<OutDir>/<category>/` (category = kebab case of the first ATT&CK tactic),
  converted from Graph camelCase to the terraform-msgraph-xdr-custom-detection-rules snake_case
  authoring schema. The server assigned rule id is kept on purpose so `terraform import`
  addresses and later plans line up; legacy shape rules (category, mitreTechniques,
  impactedAssets, responseActions, period strings) convert best endeavours with anything
  unconvertible emitted as a TODO comment, never silently dropped. `-Format Json` writes the same
  spec as JSON (a conversion convenience; export notes go to the log since JSON carries no
  comments).
- New `LibreDevOpsHelpers.Terraform.GraphImport` submodule, the Graph sibling of
  `Terraform.AzureImport`: `Get-LdoTerraformGraphImportResourceId` (resolves the msgraph
  provider's `<url>/<id>?api-version=<v>` import id, matching planned body id first, then an
  unambiguous display name) and `Invoke-LdoTerraformGraphImportFromPlan` (walks a plan's managed
  msgraph_resource creations, writes a manifest CSV, imports each, `-DryRun` supported). Custom
  detection rules are the first supported collection.

## 2.5.1

### Added
- `ConvertTo-LdoCanonicalDetectionRule`: best endeavours value normalisation for analyst authored
  detection rules, mirroring the terraform-msgraph-xdr-custom-detection-rules module so the CI
  schema gate and the Terraform plan never disagree: status, severity and isolation types
  lowercase; frequencies and technique ids uppercase; tactics resolve case and separator
  insensitively to the canonical ATT&CK spelling (including British DefenceEvasion to the API's
  DefenseEvasion). `Test-LdoDetectionRuleFile` applies it before the JSON Schema check. Keys stay
  strict; unknown values still fail with the canonical list named.

## 2.5.0

### Added
- New `LibreDevOpsHelpers.Kql` submodule: the detections-as-code validation gate.
  - `Install-LdoKustoLanguage`: downloads and caches the Microsoft.Azure.Kusto.Language
    assembly (the library behind the product's own KQL editors) for offline parsing.
  - `Test-LdoKqlSyntax`: offline KQL syntax validation for queries or files, with labelled
    diagnostics and a `-PassThru` object mode.
  - `Test-LdoDefenderHuntingQuery`: validates a query against the tenant's real advanced
    hunting schema via `security/runHuntingQuery`; queries run verbatim by default, a trailing
    `| take 1` is opt in through `-AppendTake` (appending an operator can interact badly with a
    query that already ends in one). Needs `ThreatHunting.Read.All`.
  - `ConvertFrom-LdoYaml`: YAML parsing through yq when available, with a powershell-yaml
    fallback, so CI and local runs share one code path.
  - `Test-LdoDetectionRuleFile` and `Invoke-LdoDetectionGate`: the per-file and per-directory
    pull request gate for analyst authored custom detection YAML (parse, optional JSON Schema
    via `Test-Json`, offline KQL syntax, optional remote hunting validation), reporting through
    the findings summary and failing CI when any rule is broken.

### Changed
- `Invoke-LdoDefenderHuntingQuery` gains optional `-Timespan`, `-ApiVersion`, `-MaxRetries`
  and `-Raw` (full response with the result schema instead of just rows). Existing callers are
  unaffected.

## 2.4.3

### Changed
- The dance restore restores exactly what was captured. A null captured value means the property
  was UNSET at capture time, so the restore now applies the platform default (public network
  access Enabled, default action Allow) instead of an invented lockdown. ARM reads an
  Allow-with-no-rules Key Vault back as a null `defaultAction`, and the old fallback stamped
  Deny over vaults that were open by design (caught live: the rotation exemplar's vault lost its
  deliberate public posture after every danced run). The locked-down fallback now applies only
  to a standalone `Remove` that never had a paired `Add`.

### Added
- `-RuleOnly` on `Remove-LdoKeyVaultCurrentIpRule` and `Remove-LdoStorageCurrentIpRule`: remove
  just the runner IP rule and leave the network configuration untouched, for runs whose own
  Terraform apply changes the danced resource (restoring the pre-run capture would overwrite
  what Terraform wrote).
- `Test-LdoTerraformPlanChangesResource`: true when a plan JSON creates, updates, or deletes a
  resource of a given type and name, so the terraform-azure engine can switch to the rule-only
  removal automatically.

## 2.4.2

### Fixed
- `Add-LdoKeyVaultCurrentIpRule` crashed under `Set-StrictMode` whenever the vault existed: the
  state capture read `publicNetworkAccess` and `networkAcls` at the top level of `az keyvault show`
  output, but Key Vault nests them under `properties` (unlike the flat `az storage account show`).
  The capture now shapes the object with a JMESPath `--query`, which also guarantees every key
  exists (null when unset). Proven live against a vault that had tripped the crash in CI.
- Paired-Remove clobber after a `-SoftFail` skip, in both the Key Vault and Storage dances: when
  `Add` skipped because the target did not exist yet (the stack creates it), the `finally`-block
  `Remove` found the freshly created resource, had no cached state, and "restored" the
  locked-down fallback (public network access Disabled, default action Deny) over the network
  configuration the run's own apply had just written. `Add` now records the skip and the paired
  `Remove` skips too, leaving the resource exactly as the run applied it.

## 2.4.1

### Changed
- `Invoke-LdoTrivy` now discovers a committed ignore file (`.trivyignore.yaml`, `.trivyignore.yml`,
  or `.trivyignore`) by walking up from the code path to the enclosing git repository root, nearest
  file first, instead of looking only in the code path itself. A repo-root `.trivyignore.yaml`
  therefore covers every stack folder scanned individually (`examples/complete` and friends)
  without per-stack copies, and a stack-local file still wins. Without a git root only the code
  path is searched, so a stray ignore file outside the repository can never silently waive
  findings.
- Documented the path-scoping gotcha for waivers on findings inside downloaded modules: Trivy
  reports such paths under the module's source address plus the path relative to the scan target,
  so literal repo-relative paths never match; scope with a doublestar glob such as
  `**/.terraform/modules/key_vault/main.tf`.

## 2.4.0

### Added
- `-SoftFail` on the firewall dance functions: `Add-LdoKeyVaultCurrentIpRule`,
  `Remove-LdoKeyVaultCurrentIpRule`, `Add-LdoStorageCurrentIpRule`,
  `Remove-LdoStorageCurrentIpRule`, and `Add-LdoNspCurrentIpRule`. Opt-in (never the default):
  when the target resource does not exist the function logs a warning ("does not exist, so
  cannot append the runner IP; skipping") and returns instead of failing, so a pipeline whose
  stack creates the resource itself survives the first run and dances normally from the next
  run onward. Absence is the ONLY condition softened: authentication, network, or any other
  failure still throws, so real problems never masquerade as a first run.
- The Key Vault probe distinguishes soft-deleted vaults with its own warning: the coming apply
  resurrects them with their previous network ACLs, so the run behaves like a later run wearing
  a first-run disguise.
- Pester coverage for the Network Security Perimeter module surface (previously untested) and
  for the new `-SoftFail` parameter across all three families.

## 2.1.0

### Added
- `Write-LdoLog` now emits structured JSON by default (newline-delimited JSON, one object
  per line) carrying a UTC ISO-8601 `timestamp`, `level`, `invocation` and `message`,
  ready for ingestion by log aggregators such as Splunk, Elasticsearch or Azure Monitor.
- `Get-LdoLogLevel` to read the current minimum log level (companion to `Set-LdoLogLevel`).
- `-Format Text` (per call) and `Set-LdoLogFormat` / `Get-LdoLogFormat` to switch between
  JSON and the previous human-readable coloured line format. A `JsonIndented` format is also
  available as an opt-in for local debugging (pretty-printed, not newline-delimited). The
  default can also be set via the `LDO_LOG_FORMAT` environment variable, and the minimum level
  via `LDO_LOG_LEVEL`.
- `-Data` parameter on `Write-LdoLog` for merging extra structured properties (for example
  correlation IDs or resource names) into the JSON record.
- New `LibreDevOpsHelpers.Uv` module wrapping the [uv](https://docs.astral.sh/uv/) Python package
  and version manager: `Install-LdoUv`, `Test-LdoUv`, `Install-LdoUvPython`, `Get-LdoUvPython`,
  `Set-LdoUvPythonPin`, `New-LdoUvVenv`, `Invoke-LdoUvSync`, `Invoke-LdoUvLock`, `Add-LdoUvPackage`,
  `Remove-LdoUvPackage`, `Invoke-LdoUvRun`, `Invoke-LdoUvPipInstall`, `Invoke-LdoUvPipUninstall`.
- New `LibreDevOpsHelpers.Defender` module spanning four Microsoft Defender surfaces: Defender for
  Cloud (`az security`: `Get-LdoDefenderSecureScore`, `Get-LdoDefenderRecommendation`,
  `Get-LdoDefenderPlan`, `Set-LdoDefenderPlan`); Defender for Endpoint / XDR via the Graph Security
  API and Defender for Endpoint API (`Get-LdoDefenderAlert`, `Invoke-LdoDefenderHuntingQuery`,
  `Invoke-LdoDefenderDeviceIsolation`, `Invoke-LdoDefenderAvScan`); Defender Antivirus on Windows
  (`Get-LdoDefenderAvStatus`, `Start-LdoDefenderAvScan`, `Update-LdoDefenderAvSignature`,
  `Add-LdoDefenderAvExclusion`); and Defender for Endpoint on Linux via `mdatp` (`Get-LdoMdatpHealth`,
  `Start-LdoMdatpScan`, `Update-LdoMdatpDefinition`, `Add-LdoMdatpExclusion`).
- New `LibreDevOpsHelpers.GitLab` module wrapping the [glab](https://gitlab.com/gitlab-org/cli) CLI
  and adding helpers for PowerShell running inside GitLab CI/CD pipelines: `Install-LdoGlab`,
  `Test-LdoGlab`, `Connect-LdoGlab`, `Invoke-LdoGlabPipeline`, `Get-LdoGlabPipeline`,
  `Wait-LdoGlabPipeline`, `New-LdoGlabMergeRequest`, `New-LdoGlabRelease`, `Set-LdoGlabCiVariable`,
  `Get-LdoGlabCiVariable`, `Get-LdoGitLabCiVariable`, `Set-LdoGitLabCiOutput`, and
  `Write-LdoGitLabCiSection` (collapsible/timed CI log sections). Tokens are passed via SecureString
  and piped through stdin so they never reach the command line or logs.

### Changed
- INFO and SUCCESS messages now route through `Write-Information` (a tagged, capturable
  information-stream record) in JSON mode instead of `Write-Host`; Text mode keeps coloured
  `Write-Host` output for interactive CLI use. WARN/ERROR/DEBUG stream routing is unchanged.
- The default log output is now JSON rather than plain text. Anything that parsed the old
  text lines should either parse JSON or opt back in with `-Format Text` / `Set-LdoLogFormat`.
- Terraform functions now assert that `terraform` is on PATH before running, so a missing CLI
  fails with a clear message. `Invoke-LdoTerraformInit` defaults to `-input=false` for
  non-interactive CI unless the caller already passes `-input`. `Convert-LdoTerraformPlanToJson`
  verifies the `terraform show` exit code before writing, so a failure no longer leaves a corrupt
  or empty JSON file.
- `Get-LdoPublicIpAddress` now accepts `-TimeoutSec` (default 15) and validates that the endpoint
  returned a real IP address, rather than passing an error page through as the result.
- Python functions now use the shared `Assert-LdoLastExitCode` for uniform native-failure handling,
  and `Invoke-LdoPytestRun` asserts its `-PythonExe` is on PATH before running.
- TerraformDocs functions now use the shared `Assert-LdoCommand` / `Assert-LdoLastExitCode` helpers
  and validate `CodePath`. `Update-LdoReadmeWithTerraformDocs` verifies the `terraform-docs` exit
  code and writes the README in a single step, so a failure no longer leaves a half-written README.
  `Set-LdoTerraformFileContent` now writes UTF-8.
- `Invoke-LdoTerraformImportFromPlan` is hardened: it asserts the Azure CLI/terraform are present
  and signed in up front, checks the exit code of every `terraform import` (a failed import is no
  longer reported as success and the run now throws if any import fails), and drops the broken `--%`
  token from the import call. `Get-LdoTerraformImportResourceId` now scopes its `az resource list`
  and Resource Graph fallbacks by resource group/subscription so a same-named resource elsewhere
  can't be matched and imported by mistake, and it validates the resolved subscription id.

## 2.0.0

### Changed (breaking)
- Every public command was renamed to use the `Ldo` prefix (for example `Invoke-TerraformPlan`
  is now `Invoke-LdoTerraformPlan`). There are no backwards-compatible aliases. Callers must
  update to the new names.
- Minimum supported PowerShell is now 7.2.
- `FunctionsToExport` in the manifest is now an explicit list of all exported commands.

### Added
- Comment-based help, `[CmdletBinding()]`, `[OutputType()]`, and parameter validation across
  every function.
- A Pester test suite covering every module, plus an analyzer-clean PSScriptAnalyzer pass run by
  `Invoke-Tests.ps1` and a GitHub Actions lint and test workflow.
- Shared `LibreDevOpsHelpers.Utils` helpers `Assert-LdoLastExitCode` and `Get-LdoPublicIpAddress`,
  now reused across the Azure resource and tooling modules.
- New and completed functionality: split temporary IP access rules into explicit add/remove
  functions for Key Vault, storage, NSG, and function apps; `Connect-LdoAzureCliManagedIdentity`;
  secure-string handling for Azure DevOps PATs and Docker registry credentials; and Pester custom
  Should operators with `Register-LdoPesterAssertion`.

### Fixed
- Numerous correctness bugs surfaced during the rewrite, including `Invoke-TerraformDestroy`
  ignoring its destroy arguments, the Trivy skip-policy arguments being concatenated into one
  token, the Azure DevOps org lookup dereferencing the response before its null check, the NSG
  rule helper ignoring port and prefix parameters, and the Pester runner referencing an undefined
  configuration variable.
- Functions no longer call `exit` or use `Invoke-Expression`; native CLI failures are detected via
  exit-code checks.

## 1.2.0

### Added
- New `LibreDevOpsHelpers.Graph` module with reusable helpers for Microsoft Graph
  and other Azure REST APIs:
  - `Invoke-WithRetry`: retry wrapper with exponential backoff, jitter, Retry-After
    support, and a configurable list of retryable status codes so non-transient
    errors fail fast.
  - `Get-GraphToken`: per-resource token cache that auto-refreshes near expiry and
    handles both plaintext and SecureString tokens across Az.Accounts versions.
  - `Get-GraphErrorDetail`: extracts the real Graph error code and message from the
    response body.
  - `Invoke-GraphRequest`: request wrapper that adds the bearer token, retries
    transient failures, and refreshes the token once on a 401.
  - `Clear-GraphTokenCache`: clears the cached token for one resource or all.

### Fixed
- `New-Password` referenced a function that did not exist, which made it throw on
  use. The random sequence generator is now a module-scope function and is called
  correctly.
- The Utils module no longer exports a function name that was never defined.

### Changed
- `Publish-ToPSGallery.ps1` now accepts `-WorkingDirectory` and `-ApiKey`, resolves
  the key from `PSGALLERY_TOKEN` or `NUGET_API_KEY`, and validates the manifest
  before publishing.

## 1.1.2

- Earlier releases. See git history for details.
