# E9.3 file digest rule evidence

`evaluate_file_digest_rule` computes SHA-256 over authorized bytes supplied by the caller. A `FileDigestRule` takes a stable rule ID, a revision and up to 1,000 unique lowercase SHA-256 literals. This is the literal format already admitted by the project's STIX file-hash exchange. Selecting a literal and its rule revision is a caller action. The profile supports exact SHA-256 equality and returns explicit refusal codes for other algorithms, rule schemas and malformed literals.

`compare_file_digest_rules` reports which digests were added to or removed from one rule's supplied list. It binds both rule identities and refuses different indicator lists that share a rule ID and revision. List order has no effect on the rule identity or comparison.

The evaluator accepts up to 8 MiB and binds the exact supplied bytes' SHA-256 and length to the half-open range, declared artifact size, caller source and artifact IDs, rule revision and identity, and result schema. The immutable receipt contains metadata only. The caller keeps the original artifact and supplies its total size and range. Coverage describes that declared scope.

| Supplied scope | Outcome |
| --- | --- |
| Bytes cover the declared artifact from offset zero and the digest is listed | `match` |
| Bytes cover the declared artifact from offset zero and the digest is absent | `known_empty` |
| A proper subrange, missing size, or missing bytes | `unknown` |

A supplied `b""` at offset zero with declared size zero can match the empty artifact's SHA-256. Missing bytes have no hash or byte range. Partial and size-unknown bytes still receive an evidence digest, and their match outcome stays `unknown`. `known_empty` applies only to the supplied artifact and rule revision. Configured analyzers, acquisition, and broader source coverage require separate evidence.

## Focused verification

From the rebuild root, run the focused suite with Python 3.11.

```powershell
python -B -m unittest discover -s tests/contracts/detection -p test_file_digest_rules.py -v
```

Eight tests passed on 8 December 2026. Invented fixtures cover exact match and nonmatch, zero-length and absent bytes, partial and unknown coverage, range and revision binding, list changes, bounds and refusals, and a digest literal imported by the existing STIX exchange.
