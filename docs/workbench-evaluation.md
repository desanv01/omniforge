# Workbench offline comparisons

Use a scenario to compare two equality checks on an exported event file. Use an experiment to test the order of suggestions in one case. These features take no action on the original system. Neither uses a model, external judge, paid API or deployment target.

## Comparing supplied events

Select an original in one of the two structured [passive reader formats](workbench-passive.md). Windows event summaries and JSON logs map to the same UTC time, supplied time and offset, arrival, event type, entity and outcome fields. The preview lists field availability, known time bounds, provided zones, missing timestamps and arrival counts. Delays are reported per row when both clocks are present and ordered. Coverage outside the supplied rows remains unknown.

For example, compare two reported outcomes on one entity. Supply the selected association ID and the following values.

| Input | Example |
| --- | --- |
| kind | json_logs |
| field | outcome |
| baseline | failure |
| candidate | success |
| filter_field | entity |
| filter_value | demo |
| mode | replay |
| previous_id | null for the first version |

The field and optional filter may use event_type, entity or outcome. Equality is exact. A known filter mismatch is excluded from both arms and counted separately. A missing filter value stays unknown. A missing comparison value or supplied truth label also stays unknown. Each included row contributes to exactly one of TP, FP, TN, FN or unknown on each side. Missing-data diagnostics can overlap. The rule never receives the supplied truth as input.

Replay and shadow are local comparison modes over the same supplied observations. The record keeps them separate from native output, actual alerts and human action. No native tool runs. No alert is inferred. Changing a filter, mode or candidate appends a revision that references the previous record. Changing the baseline, field or original starts a distinct series. A stale revision cannot replace the latest comparison.

## Comparing suggestion order

The documents, tasks and detection scopes each use four tuning and four held-out synthetic examples. Their small size supports repeatable engineering checks only. The maximum is 128 paired examples in total for one experiment.

1. The preview checks the split for repeated origins, normalized queries and duplicate source choices. Only tuning scores and citations are returned. The ranking function receives the query and choice text alone.
2. The fixed exact baseline uses a case-sensitive substring. The lexical challenger requires all case-folded words and prefers fewer words, breaking ties by original order. A deliberately narrow challenger requires the entire choice to equal the query.
3. Tuning selects a challenger only if it gains correct answers without losing any correct pair. The saved experiment opens the independent held-out answer key after that choice. Both challengers remain in the record, including failed comparisons. The fixture code and answers are versioned in the local release. This separation protects the tuning interface and does not hide the fixtures from a person with source access.
4. The scorer checks the first cited choice or an expected empty result. Each citation pins the synthetic origin, choice index, half-open byte range and passage digest. Citation fidelity counts correct citations among judged returned choices. Confusion counts assess whether a result was expected. A wrong first choice can count as a positive classification while failing citation fidelity.
5. A challenger needs correct answers on every judged pair, a strict gain on both splits, at least four held-out pairs, no missing judgment or required measurement and a known way back. The detection fixture deliberately leaves one example unjudged to demonstrate an inconclusive decision.

Each paired run measures elapsed microseconds for ranking and retained Python input and result object sizes in bytes. The budget is 1,500 ms and 1 MiB per example. This excludes application overhead and temporary allocations. Peak process memory, electricity and hardware costs remain unmeasured. Model tokens and paid usage are zero. Recovery replays decisions and citations against the frozen inputs using the saved measurements. Timing observations are historical metadata and are not independently remeasured during restore.

## Promotion and reversal

The owner must explicitly select an eligible candidate and provide a reason. The application checks current access and the latest experiment and pointer. Promotion saves the previous version for the chosen case and scope. Rollback references that exact promotion. A duplicate or superseded decision is refused. After reversal, run a fresh experiment before promoting again.

For an example, search the document suggestions for **review ready** with the choices **Draft awaiting review**, **Ready for Review** and **Training notes**. The exact rule returns no match. After explicit lexical promotion the second choice matches. Rollback restores the empty result. A change in document suggestions leaves task and detection suggestions alone. Saved originals, citations, search indexes, alerts and executable behavior remain unchanged.

Scenario revisions, experiments, promotions and reversals share a 128-record case limit and the remaining v5 appendix capacity. Keep the original file available. If a source, grant, revision or evidence check fails, refresh the authorized case before trying again.
