# Reviewing supplied observations

The Workbench reads one committed synthetic original at a time. It does not contact a host, open a device, follow a link, run a command or collect traffic. The preview describes only the supplied bytes. A successful read leaves source coverage and authenticity unknown.

## Accepted files

Choose a reader explicitly. Each accepts at most 256 KiB and 128 records. Apart from classic PCAP, use UTF-8 JSON with exactly three top-level fields. For example, a supplied exchange and a later attempt can share one file.

~~~json
{
  "version": 1,
  "kind": "exchange",
  "records": [
    {
      "id": "sample-1",
      "entity": "handbook",
      "method": "GET",
      "status": 200,
      "attempt": 1,
      "recorded_at": "2026-12-26T02:03:04+02:00",
      "aliases": ["guide"],
      "freshness": "stale",
      "variant": "original",
      "omissions": ["body", "headers"]
    },
    {
      "id": "sample-2",
      "entity": "handbook",
      "method": "GET",
      "status": 200,
      "attempt": 2,
      "recorded_at": "2026-12-26T00:04:04Z",
      "variant": "original",
      "omissions": ["body", "headers"]
    }
  ]
}
~~~

Records must have distinct labels within a file. Labels use up to 96 ASCII letters, digits, periods, underscores, colons or hyphens and start with a letter or digit. Digests are 64 lowercase SHA-256 hexadecimal digits. Timestamps require an explicit RFC 3339 offset or Z. The original timestamp accompanies its UTC projection. Omitted optional values remain unknown. A malformed row refuses the entire file without affecting other files.

| Reader | Required record fields | Optional fields and interpretation |
| --- | --- | --- |
| endpoint | event_id | timestamp, event_type, entity, outcome, arrival, ground_truth. One supplied event summary per row. |
| windows_events | RecordID as a label | SystemTime, EventID as an integer from 0 to 65535, Computer, Outcome, Arrival, GroundTruth. Use a JSON projection of an exported event. Raw event logs and XML are outside this reader. |
| json_logs | event_id | timestamp, event_type, entity, outcome, arrival, ground_truth. Use structured records without free-form message bodies. |
| inventory | entity, category | version, observed_at, aliases, freshness. Aliases never merge independent entities. |
| dependencies | name, ecosystem | version, scope. Ecosystems are npm, pypi, maven, go or other. Scope is runtime, build, development or unknown. Supply a manifest summary without installation instructions. |
| cloud | resource, service | region, public_access and encrypted. The latter two are declared booleans. Effective access remains unknown. |
| digest_rules | rule_id, version, algorithm, indicators | Use sha256 and 1–64 distinct digests. Optional observed_sha256 checks a supplied digest against that list. No file is opened to obtain a digest. |
| indicators | type, value | Use sha256 or label. Optional observed_at records supplied time. Presence elsewhere remains unknown. |
| android | package | A dotted package name with optional version_code, min_sdk, target_sdk, permissions, allow_backup, backup_rules and signing. Supply a report only. |
| exchange | id, entity, method, attempt, variant, omissions | status, recorded_at, aliases, freshness, original_id, body_sha256. Method is historical GET, HEAD or POST. Never include raw bodies, URLs or headers. |
| pcap | Binary classic PCAP 2.4, Ethernet | Packet header times, capture lengths and byte ranges only. Nanoseconds are decimal strings to avoid loss of precision. Payloads remain in the original. PCAPNG, unsupported links and malformed suffixes are refused. |

Android permissions are a list of at most 64 labels. The signing object contains certificate_sha256 and a list of distinct schemes from v1 through v4. The allow_backup flag is a boolean. Backup rules can be declared, absent or unknown. This reader does not open an APK, validate a signature or infer effective device settings.

For exchanges and inventory, freshness is current, stale or unknown as supplied. Up to 16 aliases are allowed. Omission markers are body, headers, cookies, query, fragment, form or timing. A redacted variant requires an earlier original_id in the same file, matching attempt, entity, method, time and status. It must retain the original omission markers. The existing Review example and HAR import remain separate.

## Reading a comparison

Windows events and JSON logs normalize to the same event fields. A supplied outcome is success, failure or unknown. A supplied ground truth is positive, negative or unknown. They remain independent. Ingestion delay is the whole millisecond difference between arrival and event time. An absent or earlier arrival leaves delay unknown. The preview reports observed time bounds, supplied zones and missing-time and missing-label counts. An observed interval does not establish complete coverage.

The workbench-passive-v1 reader binds each observation to its source ID, case, committed association, revision, original digest, reader and ordinal. Two origins with identical bytes retain distinct observation IDs. Record a finding against the selected observation with a title, severity and reason. Severity is unknown, info, low, medium, high or critical.

Each subsequent review names the original finding and its latest revision. A decision can be agrees, contradicts or uncertain. Reviewers can revise severity while preserving the earlier value. A retest cites another observation of the same subject and records observed, not_observed or unknown with a reason. Exchange retests require a higher attempt number. A redacted view of the same attempt is insufficient. The application never infers remediation from missing evidence.

At most 256 finding, review and retest records can share a case, subject to the smaller remaining v5 capacity. Recovery replays each referenced observation against its original bytes, checks revision order and regenerates the stored projection. A stale branch, missing source or changed projection fails verification.
