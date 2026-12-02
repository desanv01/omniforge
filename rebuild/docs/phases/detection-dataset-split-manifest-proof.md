# Supplied dataset split manifest

The pure `build` contract accepts bounded tuples of shipped EventProvenance
objects, explicit receipt-keyed memberships and separate shipped metrics.Label
objects. It re-admits event primitives through the shipped provenance constructor;
no additional event parser or rule evaluator is introduced. Derived receipt hashes
are recomputed rather than trusted. Missing fields on exact forged objects receive
the same fixed refusal as other invalid inputs, without exception context.

The immutable `omniforge.dataset-split-manifest.v1` metadata binds dataset version,
label revision, original receipt identities, exact content SHA-256 and length,
split membership, effective labels and aggregate counts. Sorted receipt entries
and canonical ASCII JSON produce a stable whole-manifest SHA-256 independent of
tuple ordering. Each admitted receipt requires exactly one tuning/held_out
membership. Duplicate or conflicting source/event identities, duplicate receipt
memberships, duplicate labels and foreign references are refused. Absent labels
are unknown, canonically equivalent to explicit unknown labels. Label revision is
a caller-supplied identity, not an attestation of label correctness.

Exact underlying content-digest overlap across splits is refused even with
different event IDs, sources, timestamps or receipt identities. Within-split
repeated content under distinct event identities remains valid. This establishes
exact supplied byte separation only. Equivalent recodings, overlapping semantic
events and statistical independence remain caller responsibilities. Counts and
labels describe supplied inventory only; no source completeness or detection
quality is inferred. Version and label revision use 1–100 ASCII token characters.
There are at most 1000 events/memberships/labels and 8 MiB aggregate original
bytes, alongside the shipped per-event bounds. Projection contains no original
bytes, source/event names or timestamps; receipt identity binds their provenance.

Synthetic proof covers canonical ordering, digest context changes, counts,
unknown labels, immutability, content omission, cross-split content overlap,
within-split repeats, duplicate/conflicting/foreign references, forged objects
and bounds. Shipped provenance and metrics dependencies match Main's delivered
copies. No acquisition, runtime, detector execution, scanner, DB, network,
installation, shared edit or Git operation is part of this slice. Final run
evidence and exact file hashes are reported after the focused module run.

On 2 December 2026 the single focused synthetic run passed **6 tests in 0.052
seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/detection -p test_dataset_manifest.py -v`, using the already
installed Python environment and UTF-8 mode. No other test module was run.
Exact final three-file SHA-256 hashes are handed to Main separately to avoid a
self-referential proof hash. Independent review and integration remain pending.
