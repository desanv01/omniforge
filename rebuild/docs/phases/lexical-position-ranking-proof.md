# E7 offline ranking by first literal position

`apply_lexical_position` compares one fixed candidate with the shipped hit-count ranker. It accepts a shipped detached query or exact-search page receipt and requires the exact policy digest and an independently expected reference-ranking digest. For complete receipts with at least two matched documents, it sorts by the earliest exact literal byte position in each document, using the reference order for ties. Early mentions can make a document easier to scan, but a misleading heading can outrank a later relevant mention.

The candidate keeps every matched association and every original range and location identity. It inherits the shipped cap of 128 matches per query and preserves both the explicit status and the original order of capped, unsupported, and unknown receipts. Its scope is the supplied snapshot. It receives no document bodies, relevance labels, scoring plan, or provider, and inherits the shipped reference's range provenance.

## Focused verification

```text
python -B -m unittest tests.contracts.investigation.test_lexical_position_ranking -v
Ran 5 tests in 0.043s
OK
```

The comparison fixture runs the shipped public literal search on newly invented text. The test pins the variant, reference receipt set, separate document judgments, and the shipped paired scoring plan. The ranker runs with search, file, and socket access blocked after receipt capture. The fixture author declared the judgments separately from the inputs within the test module. This is a deterministic regression benchmark assembled in the same work session, with no independent blind-holdout claim.

| Split | Case | Hit-count reciprocal rank | First-position reciprocal rank |
| --- | --- | ---: | ---: |
| Development | Direct mention versus glossary | 0.5 | 1.0 |
| Held-out fixture | Relevant opening mention | 0.5 | 1.0 |
| Held-out fixture | Misleading opening heading | 1.0 | 0.5 |
| Held-out fixture | Tied positions | 1.0 | 1.0 |
| Held-out fixture | Missing judgment | Unknown | Unknown |
| Held-out fixture | Known empty query result | 1.0 | 1.0 |
| Held-out fixture | Relevant document lacking the literal | 0.0 | 0.0 |

The fixture uses first relevant reciprocal rank, with full credit for an assessed empty result and an explicit unknown when judgments are missing. The shipped acceptance comparator returns `reject_on_supplied_metadata` under the pinned no-regression policy. The early heading causes a known quality regression, and the literal miss prevents agreement with one known positive judgment. Reapplying the baseline reproduces all seven reference identities. This reapplication exercises detached outputs only.

After the common shipped ranking, the candidate made 11 extra match visits and supplied 10 sort keys across the fixture. A separate local timing sample on the same prebuilt receipts used precomputed reference pins and one warmup for each path. Forty passes over seven receipts took 99.837 ms for hit-count ranking and 151.372 ms for the candidate path, including reference admission and pin verification. This single sequential sample excludes literal retrieval, measurement of external costs, and general performance claims. The comparator uses fixed fixture usage values of 1 ms, zero model tokens, and zero cost so its output is repeatable. The run used no model or provider.
