# E9.2 endpoint event evidence

`parse_endpoint_event_evidence` imports one supplied Windows Event XML record for Microsoft-Windows-Sysmon/Operational, Event ID 1 (process creation), event definition version 5. It matches the Windows Event XML namespace, provider name and GUID, and channel. The input accepts UTF-8 and UTF-16 XML 1.0, including an optional byte-order mark. Other providers, event IDs, versions, containers, and binary `.evtx` files have no supported import path in this profile. [Windows Event Schema](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-schema) · [Rendering Events](https://learn.microsoft.com/en-us/windows/win32/wes/rendering-events) · [Sysmon event descriptions](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) · [Version 5 example on Microsoft Learn Q&A](https://learn.microsoft.com/en-ie/answers/questions/265713/sysmon-utctime-and-other-fields-are-wrong-in-dnsqu)

The immutable receipt uses `EventProvenance` for the caller-supplied source ID, source event ID and ingest time, exact-byte SHA-256 and length, and versioned evidence identity. The normalized row includes the context above, event record ID when supplied, the process GUID and PID, and parent process GUID and PID when supplied. Process and parent IDs come from named `EventData` members. The process ID on the `System/Execution` element describes the event logger's execution context and is outside the projection. Original bytes and the provenance object that holds them stay out of the returned receipt. The caller keeps the original artifact. [Windows event system properties](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-systempropertiestype-complextype)

Event time comes from the record's `System/TimeCreated/@SystemTime` as an observation supplied by the export. The profile accepts `Z` or `+00:00` and up to nine fractional digits. It preserves the decoded original timestamp text and offset, with UTC truncated to microseconds for the project's datetime contract. When `TimeCreated` is absent the event time is `unknown`. Raw time and timestamps outside the bounded profile return refusal codes. Ingest time is validated separately with the existing provenance contract. [Windows event system time](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-systempropertiestype-complextype)

Expat only delivers character data to the projection while an allowlisted text element is open. Command lines, environment values, credential fields, user names and paths are outside the projection. The profile refuses XML document types, entity declarations and external entity processing, processing instructions, XInclude and external schema hints. Input is limited to 2 MiB, 16 levels, 512 elements and 128 characters per selected field. Selected values are bounded and validated, duplicate selected fields are rejected, and refusal codes omit the source text.

Each accepted receipt covers one supplied record. Source coverage remains `unknown`, and the provider labels describe the export's contents. Configured capture, collection, monitoring, source authenticity and capture completeness are separate evidence gates.

## Focused verification

From the rebuild root on Python 3.11, run the following command.

```powershell
python -B -m unittest discover -s tests/contracts/detection -p test_endpoint_event_evidence.py -v
```

Eight tests passed on 8 December 2026 using invented XML bytes. They cover both encodings, exact-byte identity, detached provenance, distinct event and ingest times, omitted payload text, active XML refusals, unsupported versions and event shapes, malformed metadata and parser limits.
