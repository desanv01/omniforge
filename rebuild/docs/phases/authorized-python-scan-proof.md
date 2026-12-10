# P07 authorized Python scanner observation

`compose_python_observer` is disabled by default. Opt-in uses the existing
application engine, configured evidence root and committed preview catalog. The
operation takes an authenticated `PrincipalContext`, a case UUID and an evidence
association UUID. The catalog and live grant select the exact association revision,
snapshot and member. The scoped evidence reader verifies the original stored bytes.
The operation also checks that the stored bytes equal the catalog member and
rechecks current authority after the read and before returning the receipt.

The operation uses the shipped passive Python wildcard-import rule with its fixed
ruleset version and digest. It returns an immutable receipt with case and association
revisions, snapshot and member digests, rule and parser versions, coverage digest,
outcome and suspected finding identities with byte spans. There are no source paths,
snippets or bodies in the receipt. The spans refer to the committed association
named by the receipt. This reports one selected member's rule outcome.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_authorized_python_scan.py -v
```

Five focused tests passed on Windows Python 3.11. They used temporary evidence and
catalog files, the real resolver, range reader and scanner, and synthetic grant and
association rows. The tests verified exact offsets, deterministic receipts, source
privacy and refusal after final grant revocation or storage corruption. The source
contained an inert test statement that would raise if executed.
The failure tests verify that replacement errors carry neither the triggering
exception nor its private diagnostic and that the operation performs no extra
read. Uninitialized and malformed principal contexts are refused before lookup.
The error mapper checks the metadata dictionary and key types before reading the
status. A regression confirms that malformed metadata triggers the fixed storage
error without invoking dictionary or key hooks.

The existing catalog provides all membership pins. A future mount can reuse the
authenticated principal dependency and the existing composition inputs. HTTP,
PostgreSQL and deployment storage verification remain separate.
