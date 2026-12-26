# Local detection review on Windows

This separate Defense profile runs a case review using supplied files. It needs no model key. The application cannot install a rule, claim an observed alert or infer prevention from an offline match. No external source is connected by default.

## Launch

Use 64-bit Windows, PowerShell 7 and the build tools and pinned local PostgreSQL image in the [Cases guide](personal-cases.md). The preparation command uses the locked dependencies, builds a static interface and a Go executable, and creates two isolated local databases. It requires a new private directory.

```powershell
$root = Join-Path $env:LOCALAPPDATA 'OmniForge-Defense'
./scripts/personal.ps1 -Action PrepareDefense -ProfileRoot $root
./scripts/personal.ps1 -Action RunDefense -ProfileRoot $root
```

Open [the Defense sign-in page](http://127.0.0.1:8807/login/) after the ready message. Use the private setup code in that profile once, choose an owner password and keep both private. The live session uses a Defense-specific cookie and validates the current owner generation. Use separate browser origins for all installations. The launcher rejects the earlier default ports 8787 and 8797. Do not expose the loopback port. Never copy an earlier database, session file or setup code into this profile.

Ctrl+C in the launcher stops the processes and their owned databases. Launch with `RunDefense` again to reopen the same private profile. For history-only recovery use `DefenseHistoryOnly` with that same profile. [History coverage](personal-defense-history.md) describes the read-only legacy operations. No earlier installation is migrated. Keep its executable and its data together.

## Walk through a decision

1. In Cases, create a fresh case. Open **Detection** and select **Attach 8-event sample**.
2. Compare the service-start rule with the candidate that also requires an unapproved start. Preview reveals evaluation labels. Treat these events as reviewed from then on.
3. Inspect missing times, exclusions and counts. Acknowledge any exclusions before freezing. Select **Freeze and compare**.
4. Check the expected counts below. Open P3 and N2 with the keyboard or mouse. Confirm the highlighted JSON, original file, half-open byte range and hashes. Go back to results.
5. Keep the baseline and record why P3 matters. Export the Markdown review. Treat the file as private, because event identifiers and owner text remain visible.
6. Stop and restart the app. Return to the same case, open Detection, then History. Reopen the review. Opening reads stored outcomes. **Rerun** performs a fresh evaluation of the pinned inputs and saves a new linked result.

| Rule | True positives | False alarms | True negatives | Misses | Recall |
|---|---:|---:|---:|---:|---:|
| Service start | 3 | 2 | 2 | 1 | 75% |
| Unapproved service start | 2 | 1 | 3 | 2 | 50% |

The candidate avoids the alarm on N2 and misses P3. A smaller false-alarm count alone cannot settle the choice. These invented labels do not establish accuracy on unseen data.

## Input and result limits

The case can contain larger files. The paired evaluator accepts at most 2 MiB and 1,000 records across both inputs. JSONL, JSON array and CSV records have a 65,535-byte limit. For a single supplied UTF-8 Sysmon process creation Event 1 version 5 XML document, the evidence reader limits the file to 1 MiB. Provide the true ingest time for this document. Real-world source compatibility has a separate qualification step.

A JSONL example follows. Use one object per line and a unique event identifier. Labels are attack, benign, unknown or disputed. Keep label information out of features.

```json
{"event_id":"P1","label":"attack","fields":{"service":"svc-P1","action":"start","approved":false}}
```

Branches are alternatives. Conditions inside each branch must all hold. Supported comparisons are equality and substring checks with an explicit case option. This evaluator has its own version. Missing fields can yield an unknown outcome. The review records exclusions, unknowns, the paired subset, counts and nullable rates separately. If different events are scored, or no pair is eligible, no direct comparison or candidate preference is available. In a bounded time window both endpoints are inclusive.

A review records a preference. A fresh replay can differ after an engine change. To resolve an interrupted save, reopen history before starting a new one. The browser reuses the pending key for the same request. Changing a request while keeping its key causes a conflict.

## Save and restore a private case

1. Open the case, then **Detection → Recovery → Preview recovery package**. Check the title, original byte totals, saved records, operation summaries and checksums. Use the full recovery package to preserve decisions and comparisons. The ordinary case package omits Defense history.
2. Choose **Download recovery package** after reviewing the warning. The browser verifies the exact size and SHA-256 before saving. A change to the case or its history requires another preview. Keep the file in private storage. It is unencrypted and includes original bytes, which can contain sensitive information. Record a trusted checksum separately. A checksum alone cannot identify the author.
3. Sign in to a fresh, empty Defense profile. Open **Cases → Restore package**, choose the file and preview it. Compare the checksum with your retained copy and review all inclusions. Changing the file clears consent. After confirmation, select **Restore case**. A different case cannot overwrite an occupied destination. If interrupted, preserve both profiles and retry the exact file in the same destination.
4. Reopen saved comparisons and decisions, verify citations against the originals, then explicitly rerun a comparison. Verify the new result and retain the original profile and package. Export Markdown and JSON reports separately. A portable file preserves case records and report inputs, without retaining downloaded report files.

The v3 package preserves the exact v1 case or v2 case and inert investigation history, with a separate Defense appendix. A Defense restore accepts earlier formats. Jobs stay inactive, approvals expire and no model or external source starts. Current sessions, grants, connection settings and secrets stay outside the package. Historical Go records remain with the original profile. Earlier applications cannot import v3. For rollback, close the Defense process and start the older application against its own unchanged profile.

A case can have up to 64 distinct originals totaling 64 MiB, 128 associations and 128 notes. Encoded metadata, structure and a 128 MiB whole-file limit also apply. Defense can hold up to 512 saved records and 16 MiB of record bodies. A refusal to add data can mean that the next change would prevent recovery. Keep the profile, save the current package and open another case. If older metadata blocks export, preserve the full profile and review the incompatible record. No record is silently omitted.

## Evidence lab and review history

1. Attach a local event file under Cases. In Detection, open **Evidence lab**. Choose its profile, time semantics and field map. Save a version with a reason to reuse it. Keep the actual source distinct from later observations and any tuning set.
2. For exploratory analysis, apply an exact filter, group or time bucket and inspect the quality counts and source references. The visible page can be smaller than the set counted. A saved filter uses its recorded mapping. Opening its results for evaluation marks those inputs reviewed, including replay.
3. For a fresh study, save a dataset and baseline **before** previewing evaluation records. Choose a separate tuning file. Check the support and limitations of any proposed change. Applying a suggestion edits a draft only. Save the two rules before comparing their results on the same dataset. Use independent labels for any claim about performance on unseen data.
4. Record the reason for any label correction. A correction produces a new dataset revision. The original is unchanged. A result tied to saved versions can be rerun exactly. Return to Evidence lab to revise it so the labels cannot silently revert to the attachment. Restoring an old definition appends another revision.
5. In **Operations**, open a saved comparison, reserve its replay and run it explicitly. Pause before execution or request a stop during evaluation. After an interruption, reopen the operation by ID and inspect the last recorded state before deciding whether to resume. Pages show 50 jobs at a time with pending work first. The original result remains available if a late replay is discarded.

## Advisory and investigation review

Import a saved advisory catalog and optional inventory as case files. **Advisories** retains their separate dates and source evidence. Treat matching names as review leads. Record a decision and reason for that revision. New information can reopen review without replacing a previous judgment.

In **Investigations**, start with a question or a reviewed advisory. Set out the stages in order and declare which earlier observations they need. Inspect supporting and conflicting citations in the original attachment. Record missing intervals and alternatives. A blocked dependency stays visible. Keep judgments about observation, detection and prevention separate.

These views operate on the files you supply. Use the private recovery package for advisory, stage and revision history and inert operation summaries.

## Verification

The comparison checks use synthetic data and do not require an external source. Run these commands from the rebuild directory.

```powershell
uv run --locked --no-sync python -B -m unittest tests.contracts.detection.test_defense_engine
uv run --locked --no-sync python -B -m infra.core.defense_openapi
```

The schema generator uses the pinned tooling in `rebuild/infra/core/client-tooling`. It has no database or session access. The PostgreSQL journey in `tests/integration/core/group3_defense.py` runs against the disposable hosted core fixture. The separate packaged browser test under `tests/e2e/group3` requires an explicitly disposable owner, a private fixture directory and an exact loopback origin. It must never point at a personal profile. Exercise setup, then start a new process against the same test profile and reopen its synthetic case before claiming restart coverage.
