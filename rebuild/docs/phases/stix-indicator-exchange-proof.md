# Offline STIX Indicator exchange profile

Reference: [OASIS STIX 2.1 Standard, 10 June 2021](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html),
especially common properties/versioning, Indicator, Bundle and pattern examples.
This closed profile supports a bundle containing only Indicators and one literal
positive equality for IPv4, DNS domain or file SHA-256. It recognizes exactly
`[ipv4-addr:value = '192.0.2.18']`,
`[domain-name:value = 'portal.synthetic.test']`, or
`[file:hashes.'SHA-256' = '<64 lowercase hex characters>']` forms. It never runs
a pattern. Operators, qualifiers, escaping, general grammar and other patterns
are refused. IPv4 must be canonical dotted decimal; DNS is lowercase ASCII,
2+ labels, at most 253 characters, labels 1–63 with no edge hyphens. No DNS
resolution or IDNA conversion occurs. Hash equality is syntax admission only.

Root requires type=bundle and id, with optional objects. Omission means an empty
supplied snapshot; when present, objects must contain 1–1000 items. Explicit
objects:[] refuses, and empty canonical export omits objects. Every Indicator requires
type=indicator, spec_version=2.1, id, created_by_ref, created, modified, pattern,
pattern_type=stix, pattern_version=2.1, valid_from and explicit boolean revoked.
Only confidence and valid_until are optional. IDs are canonical UUIDv4 with the
appropriate STIX type prefix. Timestamps use the supported exact UTC millisecond
form; broader precision/offsets refuse. Modified cannot precede created or exceed
the explicit as-of observation. Valid-until must exceed valid-from. Confidence
is 0–100 or absent (unknown), never invented. Revoked, expired, not-yet-valid and
within supplied validity remain distinct; validity grants no execution permission.

The trusted caller supplies an externally verified VerifiedFeedScope with a
bounded scope token and expected creator identity reference, plus explicit as-of;
there is no ambient clock or default feed. Each supplied created_by_ref must
match that reference. The contract checks consistency, not external authentication:
constructing this value from untrusted bundle claims is unsupported. Source
creator objects, signatures, source coverage and provenance authenticity are not
verified. Supplied bundle/object/creator IDs, exact input digest/size, creation,
modification, validity, confidence and normalized object digests remain available
in detached metadata. Coverage stays unknown, authority unestablished.

Pure import_bundle, compare and export_bundle admit at most 1 MiB, 1000 objects,
container depth three, pattern length 320 and scope token length 100. All other
strings are fixed or bounded timestamps/IDs/patterns; keys are closed. Duplicate
JSON keys and any duplicate object ID refuse, including multiple versions of one
object in a bundle. No last-wins selection. Missing forged-object fields and
malformed input return fixed detached stix_indicator_exchange_refused diagnostics.
Export/comparison re-admit original bytes, not forged derived fields.

Comparisons require identical verified scope/creator bindings. Older as-of is
stale; identical as-of/exact bytes is replay; same as-of/different bytes is a
conflict without change rows. Later observations with regressed object versions
return stale_object_revision without changes. Same modified time/different
canonical object data refuses; changed creation/creator or any changed revision
after revocation refuses. New revisions require later modification time. These
are consistency gates, not authenticity proof. Addition/absence tracks supplied
object IDs only, never semantic merging or actual deletion. Revocation is retained
explicitly rather than conflated with absence. Empty snapshots prove no cleanup.

Canonical export preserves every admitted field/value and optional-field presence,
sorts object IDs/JSON keys and appends newline. Formatting and original object
order are not retained. Exact-source and normalized digests stay separate. No
unsupported fields are silently stripped: names/descriptions, labels, indicator
types, external references, markings, extensions, other STIX objects and general
patterns refuse. This is an interoperable narrow profile, not full STIX support,
TAXII, enrichment, blocking, evidence/asset authority or an evaluation engine.

Focused fixtures are invented documentation IPv4 addresses, synthetic.test names
and dummy digests only. Existing CycloneDX and detection importer conventions
were read without edits. No feed acquisition, destinations, backend, rule action,
credential, DB, WSL, package, installation or Git operation is involved. Official
documentation research is the only network use. Actual focused evidence follows.

On 3 December 2026 the single focused installed-Python run passed **6 tests in
0.070 seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/detection -p test_stix_indicator_exchange.py -v`, with UTF-8
mode. No other test module was run. Final three-file SHA-256 hashes are returned
to Main separately; independent review and integration remain separate gates.

## Empty Bundle correction

Independent review found the first delivery incorrectly required objects and
admitted an explicit empty list. OASIS STIX 2.1 section 8.1 defines objects as
optional and specifies one or more objects when present. The root admission and
canonical export now preserve this distinction. The existing empty-candidate
test uses omission and still yields supplied-only absence, unknown coverage and
no deletion authority. A new focused regression proves omitted-object round-trip
and explicit empty-list refusal. No other gates or pattern semantics changed.

Prior freeze, with the original six-test pass above retained:
source `011329757795f185c9073d31aeca8c522c987e995d733811e69d6b30ebcdf982`;
test `8c21f2f8a195a80f0b1cc116a900d96b11faa01f2a203ab6356e7cb2592089a9`;
proof `34c0c38e57abc8f975ce922b7bfd0c0a8e77b4ec7a051a37dc852f0ed904621c`.
One changed focused module run follows; revised hashes are reported separately.

Corrected focused verification on 3 December 2026: **7 tests passed in 0.090
seconds**, exit 0, using the same installed Python, UTF-8 mode and command above.
No other test module or feed/runtime operation was performed.
