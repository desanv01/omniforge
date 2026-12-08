# E9.2 Terraform plan evidence

`packages.contracts.detection.terraform_plan_evidence.parse_terraform_plan_evidence` accepts supplied UTF-8 JSON plan bytes and a caller-assigned, non-secret source ID. The immutable receipt binds bytes within the size limit to their SHA-256 and length, including input that fails parsing. Input above 8 MiB returns the source ID, length and `limit_exceeded` without hashing. The profile also caps JSON depth at 64 and resource changes at 10,000.

The supported `format_version` strings are exactly `1.0`, `1.1` and `1.2`. These are JSON format versions independent of the Terraform CLI version. Future format versions and state exports return `unsupported`. Malformed JSON or malformed selected metadata returns `malformed` with no partial rows. A syntactically valid but unrecognized action sequence or resource mode is labeled `unsupported` at its own field, with the unrecognized text omitted. [HashiCorp JSON format](https://developer.hashicorp.com/terraform/internals/json-format) · [Terraform v1.1.0 format emitter](https://github.com/hashicorp/terraform/blob/v1.1.0/internal/command/jsonplan/plan.go) · [Terraform v1.2.0 format emitter](https://github.com/hashicorp/terraform/blob/v1.2.0/internal/command/jsonplan/plan.go) · [Terraform v1.15.0 format emitter and action mapping](https://github.com/hashicorp/terraform/blob/v1.15.0/internal/command/jsonplan/plan.go)

Each `resource_changes` entry keeps its original JSON pointer, its absolute address with a hash of the exact decoded address, the previous address when present, and the deposed key when present. String instance keys in the displayed addresses are replaced with a fixed placeholder. Address hashes distinguish instances that render identically after redaction. Resource and module names remain visible as address metadata. Source order is preserved and the digest and pointer link a row back to the original artifact held by the caller.

The projection reports resource mode, the allowlisted action sequence and change kind, and whether import metadata is present. It distinguishes both delete/create orders and a create/forget replacement. It reports the supplied applyable flag, the presence of deferred resource changes and action invocations, and the plan's reported coverage. Missing completeness yields `unknown`; `complete: false` or observed deferrals yield `incomplete`; `errored: true` yields `errored`. A `complete` result reflects the plan's declaration and only covers the supported projection.

The parser scans the syntax of skipped values without decoding them as JSON values. The receipt omits original bytes, attributes and sensitivity masks, variables, outputs, state bodies, provider configuration, import identities, generated configuration and invocation payloads. Drift and deferred rows are outside the resource change projection. Changes are observations from the supplied artifact. Authenticity and real infrastructure effects require independent evidence.

## Focused verification

Run from the rebuild root with the installed Python 3.11 interpreter.

```powershell
python -B -m unittest discover -s tests/contracts/detection -p test_terraform_plan_evidence.py -v
```

Eight tests passed on 8 December 2026. Invented fixtures covered supported formats, all allowlisted sequences, byte and address identity, secret-shaped data omission, incomplete and errored plans, unsupported input and row semantics, malformed JSON and metadata, and byte, depth and row limits. Verification used only the local parser and invented bytes.
