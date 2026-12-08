# P07 / E6 source edit proposal admission

`services.api.source.remediation_proposal.admit_proposal` takes the focused
editor's version 1 JSON export and a caller-resolved `VerifiedSourceBinding`.
The binding carries the current case and revision, committed association,
selected member path, independently pinned snapshot SHA-256, and complete
immutable supplied snapshot. The caller establishes read access and resolves
these inputs before invoking the adapter. Fields in the browser export are
compared with that binding.

The adapter admits one whole-member replacement. It requires the explicitly
unapplied envelope, canonical base64, and the declared candidate size and
SHA-256. It caps the JSON body at 96 KiB, each text body at 65,536 bytes, and each
text body at 2,000 lines. It rejects stale or foreign case, revision and
association fields and rejects an alternate member path even when it carries
identical bytes. Admission reuses the preview's original snapshot validator
to rebuild the snapshot without projecting any edits. It checks the pinned
snapshot digest, selected member digest and full original length before calling
the existing preview gate to validate and project the `ByteEdit`.

The selected original and replacement must be valid UTF-8 and agree on BOM
presence. The original determines the LF or CRLF policy, with LF as the
default for originals without line breaks. A replacement with no line breaks
can preserve either policy. Mixed line endings, bare CR, and unsupported
control characters are rejected. The returned preview marks application and
execution as unperformed.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p 'test_remediation_*.py' -v
```

All 22 tests passed in the installed Windows Python 3.11 environment, including
six new proposal checks. The synthetic end-to-end fixture uses the editor's
JSON shape and replacement bytes with UTF-8 BOM, CRLF, and a non-ASCII character.
It verifies exact equality with a direct preview and checks the original and
other members, including a duplicate-content member and a binary member. The
suite also checks LF and empty files, stale or foreign context, invalid
bindings, malformed envelopes, base64, digests, and encoding boundaries.
Test instrumentation confirms partial original bytes and text format mismatches
are rejected before invoking the preview projection.

The next mounting step is a request-local resolver that supplies the current
case grant, committed association and trusted snapshot-to-member binding, then
rechecks freshness before returning preview metadata. Independent source review,
locked-dependency CI, and authenticated route verification remain pending.
