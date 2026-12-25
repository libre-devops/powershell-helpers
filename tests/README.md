# Tests

Pester tests for LibreDevOpsHelpers. One `*.Tests.ps1` file per module, named after
the module it covers.

## Running

From the repository root:

```powershell
./Invoke-Tests.ps1
```

This runs PSScriptAnalyzer across the module source and then the full Pester suite.
To run a single module's tests:

```powershell
Invoke-Pester ./tests/Logger.Tests.ps1
```

## Conventions

- Tests must not require network access, an Azure context, or installed external
  CLIs. Mock those boundaries with `Mock`.
- Import the module once in a `BeforeAll` block from the manifest so the prefixed
  command names resolve exactly as a consumer would see them.

- The one exception is the end of `Secrets.Tests.ps1`, which saves a secret of its own in the real
  store of Windows or macOS and removes it. On Linux it does so only with `LDO_TEST_KEYRING=1`, which
  needs `secret-tool` and an unlocked keyring.

## Shared cases

`tests/shared` holds cases the ldo CLI's tests run too, so the two agree exactly rather than
roughly: reading and repairing JSON (`json.json`), field paths (`paths.json`), merging
(`merge.json`), patching it (`json-patch.json`), checking it against a JSON Schema
(`json-schema.json`), writing YAML (`yaml-write.json`), reading it (`yaml-read.json`), checking
it (`yaml-check.json`), reading Logic Apps' expressions (`wdl-expressions.json`),
evaluating Azure Policy definitions (`policy-eval.json`), pivoting on an indicator in Defender
(`pivot.json`), changing Defender incidents (`incident-changes.json`), saving and reading secrets
(`keychain.json`), and reading and checking Terraform policies (`tfpolicy-read.json` and
`tfpolicy-lint.json`). They are copied from ldo-cli's
`tests/fakes/shared`, which is where they change; copy them here again after a change, and never edit
them only here. The tables of `pivot.json` are also what the Defender module ships as
`pivot-tables.json`: a test fails until that file holds them too.

