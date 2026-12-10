# P07.03 passive Python wildcard-import scan

`scan_python_wildcard_imports` evaluates one software-quality rule over one supplied `.py` member. It flags `from … import *` because an explicit import makes dependencies easier to identify. The engine uses the shipped Python 3.11 structure contract to locate `ImportFrom` declarations, then checks the declaration tokens for the `*` operator. The source is parsed without executing it or resolving imports. Ordinary imports, multiplication, comments and string literals fall outside the rule.

The caller supplies a `SourceTreeRequest` and independently expected snapshot hash, member path, member SHA-256 and member byte count. The scanner rebuilds the verified snapshot and refuses a mismatch before inspection. The caller also supplies the exact `v1` ruleset version and ruleset SHA-256, independently of the source identity. The ruleset digest binds its engine and grammar, fixed predicate, rule ID and review message. The coverage method binds that digest and the Python patch version.

Each reported observation uses the existing passive finding identity contract with `suspected` status. Its source revision is the verified snapshot identity and its evidence carries the exact original half-open byte range and member SHA-256. The supplied case and scope identify where to group observations. The evidence association uses the snapshot member UUID, which is provisional source identity. A durable case association requires the separate storage workflow. The selected member's ranges are registered in the existing coverage ledger and can be verified with `resolve_covered_range`. The report omits source bodies, import labels and parser diagnostics.

A completed scan reports `findings` or `no_match` for the selected member and rule. The other members remain `unreported`. An unsupported extension, encoding or Python runtime yields `unsupported`. Invalid syntax and method limits yield `incomplete` without reporting a subset or a negative result. The inherited parser bounds include 64 KiB per selected member, 4,096 AST nodes, depth 64 and 256 declaration locations. Coverage limits the scan to eight registered findings per member. A complete scan establishes coverage only for this syntax rule on the supplied member.

## Focused verification

From the rebuild root on Python 3.11, run the focused suite.

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_python_wildcard_import_scan.py -v
```

Six tests passed on 9 December 2026. Invented source verifies exact CRLF and multibyte ranges through the shipped range resolver, deterministic findings and revision binding, inert nonmatches, unrelated unreported members, unsupported and incomplete outcomes, overflow, and independent snapshot and ruleset admission.
