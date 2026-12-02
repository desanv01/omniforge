# CycloneDX supplied component inventory profile

This offline importer supports a closed profile of the official
[CycloneDX 1.6 JSON reference](https://cyclonedx.org/docs/1.6/json/).
The admitted root has exactly bomFormat=CycloneDX, specVersion=1.6, explicit
serialNumber, positive integer version and a components array. A serial is a
canonical nonzero lowercase UUID URN. Each flat component has exactly type,
group, name, version and bom-ref; supported types are application, framework and
library. Identifiers/version strings use 1–128 ASCII token characters from
letters, digits and `_.+:/@-`, beginning with a letter/digit. BOM-local references
must be unique and cannot use the BOM-Link prefix. These are deliberately tighter
rules than the full specification. No generic CycloneDX-schema validation claim
is made.

Import accepts immutable UTF-8 bytes up to 1 MiB, at most 1000 components, JSON
container depth at most three, and revision at most 2147483647. Duplicate JSON
keys, nonfinite constants, duplicate references and duplicate type/group/name
keys refuse the entire input. Multi-version instances of the same key are
ambiguous and refused even with distinct references. Fixed detached refusal is
`cyclonedx_inventory_refused`; original parser messages are not returned.

Stable comparison identity is the caller-declared scope plus exact component
type/group/name within the same declared serial lineage. It excludes component
version and BOM-local ref. This is a supplied inventory matching convention, not
cross-document asset authority or a globally verified package identifier. Group
or name changes therefore appear as supplied removal/addition rather than a
guessed rename. Versions compare exact strings, not package-manager ordering.
Different scope/serial comparisons refuse. A lower candidate revision is stale;
equal revision/exact source hash is exact replay; equal revision/different source
hash is conflict even when merely recoded. Those states return no change rows.
Higher revisions produce version retained/changed and conservative added/removed
rows over the supplied union. Even an empty candidate proves no real uninstall,
deployment change or inventory completeness. Completeness stays unknown and
authority unestablished. Serial/revision claims themselves are unverified.

Normalized re-export is valid JSON for this admitted profile, preserving every
admitted field/value including serial/revision and original BOM-local refs, with
sorted keys/components and deterministic newline. Exact original SHA-256/size
remain distinct from normalized SHA-256; whitespace, member order and component
array order are not retained. Input bytes remain immutable privately in the
receipt; metadata omits them. Export/comparison re-admit original bytes rather
than trust forged derived fields. Unknown fields refuse instead of silently
dropping data: metadata, properties, dependencies, services, nested components,
licenses, hashes, purl, CPE, external references, vulnerabilities, compositions,
signatures and other full-spec states are unsupported. No normalized output is
represented as preserving an arbitrary richer legacy BOM.

The focused invented fixture models an Aurora JSON library upgrade, Harbor Cache
removal and Mariner Codec addition, with local ref reassignment. Tests also cover
stale/replay/same-revision conflict, normalization, ambiguity, unsupported fields,
malformed inputs, bounds and an empty candidate. No vulnerability checks,
provenance inference, package fetching, URL following, selector discovery,
executable loading, app mounting, DB/network runtime, install, WSL, Git or shared
edits occur. This advances the E9.4 SBOM intake slice only; indicator exchange
and other profiles remain open. Focused execution and final hashes follow.

On 2 December 2026 the single installed-Python focused run passed **6 tests in
0.024 seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/source -p test_cyclonedx_inventory.py -v`, with UTF-8 mode.
No other module was run. Exact final three-file SHA-256 hashes are reported to
Main separately, avoiding a self-referential proof hash. Independent review and
integration remain Main's gates.
