# Owned local diagnostic marker snapshot

This opt-in contract selects only `diagnostic.ndjson` under an explicitly supplied
absolute caller-owned synthetic fixture root. There is no discovery, tailing,
fallback, system log integration or external backend. `select` pins root device
and inode plus file device/inode/size/mtime/ctime. `snapshot` reads only that
selected generation through one read-only descriptor and rejects changed path or
descriptor metadata before/after reading and after coverage processing. It checks
exact EOF, rejects links/reparse traversal, nonregular files and multiple hard
links, and closes its descriptor on success or refusal. A later append or rotation
requires a fresh explicit selection. No historical selection silently advances.

The fixed source is `owned-local-marker-fixture-v1`, mapping `synthetic-marker-v1`.
Windows and POSIX local filesystems with positive stable inode/device metadata
are supported candidates; filesystems lacking these checks refuse. POSIX uses
O_NOFOLLOW/O_NONBLOCK when available; Windows uses lstat reparse checks and pinned
descriptor identity before reads. This is an observational race check, not an
adversarial filesystem transaction: privileged metadata restoration, inode reuse,
transient swaps restored between checks and changes after the final check remain
outside the guarantee. Root ownership and exclusivity are caller responsibilities;
ACLs, hostile shared roots, network filesystems and production logs are unsupported.

Limits are 1 MiB original file bytes, 1–100 distinct expected ASCII token IDs of
at most 100 characters, and an inclusive source-event window of at most one day.
The shipped marker_coverage function owns coverage and calls shipped NDJSON
admission; this adapter does no additional event parsing or rule execution.
Malformed/unsupported/missing evidence remains unresolved under shipped semantics.
UTF-8 transport failures and file-integrity failures produce one fixed detached
`local_marker_feed_refused` diagnostic without paths or contents. Output contains
only fixed integrity semantics, exact input/coverage receipt hashes and metadata
from coverage. Source completeness/authenticity and active alerts are unestablished.
Even complete selected fixture coverage is not an external-source or live alert
claim. The native external backend remains open.

Focused tests use only newly created temporary synthetic fixtures and the actual
local descriptor reader, including a known marker and unselected decoy, missing
marker, append/reselection, rotation, changes during reading/coverage, link and
size/nonregular refusal, invalid context and malformed batch unknown behavior.
When Windows denies creation of a symlink, the test exercises reparse metadata
refusal explicitly; that is not actual OS symlink proof. No system/customer logs,
target access, authentication, scanner, services, network, installation or Git
operation is used. Actual result is recorded after the single focused run.

Initial focused run: 5 tests in 0.347 seconds, four passed and one test assertion
failed. Windows denied symlink creation (privilege unavailable); the fallback
metadata-refusal assertion ran inside that OSError handler and inherited its
exception context. A bounded test-only correction moves the assertion outside
the handler. Adapter source is unchanged. Actual OS symlink proof is unavailable
in this environment; the reparse admission branch is exercised with synthetic
stat metadata. One corrected focused verification follows.

Corrected verification on 2 December 2026: **5 tests passed in 0.189 seconds**,
exit 0. Installed Python command: `python -B -m unittest discover -s
tests/contracts/detection -p test_local_marker_feed.py -v`, with UTF-8 mode.
These are the complete two focused runs; no other module was run. Exact final
three-file hashes are sent to Main separately. Independent review, integration
and any external/native backend proof remain separate gates.
