# Supplied embedding observations and fixed independent benchmark declarations

This is a pure E3.1 source slice: immutable supplied numeric observations, bounded original/query/recipe bindings, standard-library cosine ranking and fixed D/E benchmark declarations. It does not load, run, install, acquire or verify an encoder/model/artifact; it has no SQL, database, runtime/transport, filesystem acquisition, environment/config lookup, authority observer or default application mount. Existing source and dependencies remain unchanged. A caller can supply mathematically valid numbers without ever running a model; the returned metadata explicitly says that execution and authority are unverified.

## Fixed representation and provenance

`packages.contracts.investigation.embedding_observation` supports exactly384 components. Inputs must be an exact tuple of exact finite Python floats, each in[-1,1]; bool, integers, subclasses, arbitrary arrays/mappings, missing slots and nonprimitive nested fields are refused without conversion/copy/serialization hooks. Input byte arrays, UUID/hash/revision scalars, tuple cardinalities and string lengths are positively bounded before reconstruction or canonical serialization. Whole originals are at most1,024 bytes and8 members. Original snapshots are rebuilt through the shipped public `SuppliedEvidence` and `Snapshot` constructors, including strict original UTF-8/hash/size/case validation, before their identity is used. There is no byte excerpt or tokenizer/truncation assertion.

The vector representation is **little-endian IEEE754 binary32**, dimension384, exactly1,536 bytes, with no header. Encoding ID is `ieee754-binary32-little-endian-positive-zero-v1`. Each supplied float is rounded using explicit `<384f` pack/unpack. Every zero is then replaced with positive0.0 **after** rounding, including a negative nonzero value that underflows to binary32 negative zero, and packed again in the same explicit order. Vector SHA256 covers exactly those final bytes. Finite range is checked before packing; the sum of squared rounded components must be within1e-5 of1.0. This squared-L2-norm admission tolerance is a numeric contract, not measured model quality. The library does not silently renormalize a nonunit vector. Returned components are the detached rounded values. Float64 values inside one binary32 rounding cell intentionally share canonical vector bytes.

`Recipe` binds independently declared model-artifact, tokenizer-artifact, runtime-artifact and transform manifest SHA256 values, dimension and encoding. A separately expected recipe identity is required to construct/rank observations. The hashes are supplied metadata declarations; they are not local artifact checks, licenses, inference receipts or saved authority. Changing a recipe manifest changes the recipe identity even if vector bytes stay equal.

`Subject` binds either a whole original (case/corpus/association/revision/original SHA/size) or a query (case/corpus/query-set/public query identity/text SHA/size). Whole-original/query subject identities have a new `supplied-embedding-subject-v1` domain. They are **not** the FTS adapter's document IDs, existing byte locations or citations. Later adapters must explicitly map exact original bindings rather than substitute these hashes into accepted FTS/range contracts. Query identity comes from the public versioned query fixture in this benchmark; the generic query-subject builder alone does not prove a caller's query ID corresponds to a real admitted fixture. The fixture evaluator independently reconstructs and checks that complete binding.

Observation readmission reconstructs exact bounded subjects/recipes and recomputes the canonical numeric digest. Metadata emits only subject/corpus/original/recipe/vector hashes, counts/revision and fixed encoding/authority fields, omitting raw case/association IDs, original/query text and vector components. No raw `asdict`, deepcopy or canonical method on supplied metadata is needed. Malformed/forged objects produce fixed `EmbeddingObservationError` after leaving the original exception handler. An admitted but foreign/stale case, corpus, selection, query binding or recipe produces distinct fixed `EmbeddingScopeError`, with no supplied trace in diagnostics. Neither error grants access or proves a model operation.

## D/E corpus, independent gold and controls

`infra.investigation.vector_benchmark_fixture.build_fixture()` rebuilds all declarations **before observation admission**. Fixed fixture version is `synthetic-vector-retrieval-v1`; independently declared query/gold versions are separate from the previous FTS cohort. The fixed manifest SHA256 observed in the focused suite is:

`d82ecd33ab26596f1559fe239a3218c2636c6c71aa75a86a297758be254877c2`

Evaluation requires an independently expected copy. The manifest binds both corpus snapshots, each public query-set identity, explicit known/empty/unknown gold and isolation/expansion controls. The fixture has6 exact English original strings and4 queries in development,6 other exact originals and6 queries in evaluation. Each original is revision1, UTF-8 without BOM, whitespace addition or trailing newline. Original IDs/cases/bytes are disjoint across D/E. Case E intentionally also declares one unexpanded association without bytes or an embedding; it is outside the six admitted scoring members and remains reported as unexpanded, not absent or embedded-empty.

The declarations implement the separately reviewed plan verbatim:

| Split/query | Intended relevant member declaration |
|---|---|
| Dq1 completed backup | D1 |
| Dq2 could not write archive | D2 |
| Dq3 guide discussion | D3 |
| Dq4 truncated audit outcome | unknown |
| Eq1 unsuccessful authentication | E1 |
| Eq2 restored access | E2 |
| Eq3 absent-settings service failure | E4 |
| Eq4 recovered service | E5 |
| Eq5 confirmed malware quarantine | known empty set |
| Eq6 stopped audit sensor | unknown |

Exact originals/query strings and separate labels are source declarations, not generated by nearest-neighbor results. An unscored foreign case deliberately duplicates E1's exact bytes/hash under a different case, association and corpus identity. Its subject is different and cannot enter the evaluation selection. This control is not part of either scoring split. The source tests prove foreign same-byte membership and unknown coverage are distinct; they do not prove a database permission policy. All scopes here are passive supplied metadata, not authenticated grants.

The labels precede supplied numeric observations and are independent of any encoder output. They are visible worker-authored synthetic judgments, not secret unseen holdout labels, independent human acceptance, model training independence or population sampling. No old FTS label, score, result or timing is reused as vector truth. D/E aggregates are not combined or used to tune a threshold. The new source only makes these declarations/manifest available for independent review and a future qualified benchmark.

## Ranking, unknowns and the independent P@2 denominator

`rank_supplied` readmits complete observations, requires the same declared recipe/case/corpus and exact expected whole-original subjects, and rejects duplicates or foreign/stale membership. Missing observations produce an unresolved ranking with **no partial candidate set**. Complete empty selection yields `supported_empty`; complete nonempty selection yields all admitted candidates. Distances are computed from the same detached binary32 values using standard-library dot products/norms and cosine distance. Numerical endpoints are clamped to[0,2] for floating roundoff; ordering is distance ascending, then scoped subject identity for exact ties. This is a local reference, not pgvector parity or ANN recall evidence.

The fixture checks query observations against reconstructed public query-set/query-text bindings and recipe before scoring. Missing queries remain unresolved, unknown gold remains independently unlabelled even when a complete ranking exists, and the unexpanded association remains a separate coverage count. Foreign/stale observations refuse the whole request instead of becoming unlabelled/empty rows. Evaluation reports only the six admitted members and explicitly declines whole-case expansion/completeness. Returned numeric values and IDs are candidate metadata, never facts, findings or byte citations.

**Precision@2 is matched top-two candidates divided by2 in every assessed query**, including a complete ranking that has fewer than two eligible results. Empty slots count against the fixed two-slot retrieval budget. One returned relevant candidate therefore yields1/2, not1/1. A complete zero-candidate ranking with known empty gold yields0/2; recall is null because the relevance denominator is zero. Unknown gold or incomplete observations have **no score**, rather than a padded zero. Recall@2 is matched divided by independently declared relevant count when that count is positive. The result also reports actual returned, expected, matched, missing and extra counts. No F1, threshold, similarity-based abstention, model winner or quality acceptance is fabricated. Foreign gold in a complete ranking is a scope refusal.

The known-empty Eq5 still receives numeric top-two candidates when six supplied vectors exist. Those are two extras, with P@2=0/2 and undefined recall, not a claimed successful empty-answer prediction. This distinction is exercised directly. Scores apply only to the complete, labelled per-query cohort; unknown rows remain visible. `Rate` and the public `Snapshot`, `SuppliedEvidence`, `QueryFixture`, `QueryFixtures` identity builders are reused where their semantics match. The existing generic `Scores.precision` has a different denominator, so it is deliberately not relabelled P@2.

`evaluate_split` constructs its bounded JSON projection only from newly admitted/owned values. It emits split/fixture/corpus/recipe hashes, candidate subject IDs/distances, distinct states and metrics, with a32,768-byte cap. It omits full text, raw vectors and case/association IDs, and fixes `quality_claim=false`, `model_executed=false` and unverified supplied-numeric authority. The frozen report stores that already-built string; there is no serializer that deep-copies a caller-supplied report tree.

## Actual focused evidence and limits

Portable command under existing installed Python with sibling source on `PYTHONPATH`:

`python -B -m unittest tests.contracts.investigation.test_embedding_observation -v`

**One focused new-module run:14 tests PASS,0.576 seconds, zero failures/errors/skips.** The run printed the fixed manifest above. No earlier failing or repeated run occurred. Tests cover little-endian known bytes and size, signed zeros/underflow, binary32 rounding and post-round norm, invalid dimensions/types/nonfinite/zero/nonunit vectors, exact forged/uninitialized/partial nested models, no copy/serialization/hash/equality hooks on rejected metadata, original bytes/revisions/recipe identities, fixed gold/splits/same-byte foreign/unexpanded controls, cosine0/1/2 and exact ties, pre-scoring foreign/stale/duplicate refusals, independent fixed-two precision for zero/one results, unknown/missing query/document distinctions, known-empty extras, deterministic ordering and bounded content-free projection.

The supplied basis vectors in tests are separately hard-coded numeric protocol examples. Their useful-looking scores are engineered unit-test behavior, **not** observations from MiniLM, ONNX, pgvector or any encoder. No model, tokenizer, artifact roster, license, inference, hardware/time/memory/CPU locality, no-egress policy, SQL, extension, connection, provider or production authority was exercised or admitted. Test duration measures the test module only. No real semantic quality, floating parity with PostgreSQL, native interruption/cleanup, actual reindex/delete/restore, selection acceptance or deployment follows.

Actual qualified encoder and pgvector lifecycle implementations remain later gates. This slice only demonstrates that changed original/revision/recipe changes its supplied observation binding, missing/interrupted observations cannot be scored as absence, and canonical supplied vector bytes are reproducible. It does not implement durable CAS, tombstones, artifact custody or regeneration from actual model inference. The separately accepted plan's artifact/version/license/dependency, scoped access/reindex/interrupt/delete/restore, no-egress, hard execution bounds and independent real benchmark obligations remain open. Graph, evidence-linked relations and contextual-memory work are not narrowed or waived. Main owns independent review, exact delivery/CI, runtime release and full E3 disposition.
