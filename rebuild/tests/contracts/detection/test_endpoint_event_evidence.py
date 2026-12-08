"""Invented Windows event XML bytes for the passive Sysmon import profile."""

from dataclasses import FrozenInstanceError, asdict
from datetime import datetime, timezone
from hashlib import sha256
import unittest
from unittest.mock import patch

from packages.contracts.detection import endpoint_event_evidence as endpoint
from packages.contracts.detection.event_provenance import EventProvenance


NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
PROVIDER = "Microsoft-Windows-Sysmon"
PROVIDER_GUID = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PROCESS_GUID = "{12345678-AbCd-4000-9000-000000000001}"
PARENT_GUID = "{12345678-AbCd-4000-9000-000000000002}"
EVENT_TIME = "2026-12-08T03:20:11.987654321Z"
INGEST_TIME = "2026-12-08T11:21:12+08:00"
SOURCE = {"source_id": "invented-workstation-export", "source_event_id": "export-item-7", "ingest_timestamp": INGEST_TIME}


def event_xml():
    return f'''<Event xmlns="{NAMESPACE}">
    <System>
      <Provider Name="{PROVIDER}" Guid="{PROVIDER_GUID}" />
      <EventID>1</EventID><Version>5</Version>
      <TimeCreated SystemTime="{EVENT_TIME}" />
      <EventRecordID>7</EventRecordID>
      <Execution ProcessID="999" ThreadID="1000" />
      <Channel>{CHANNEL}</Channel><Computer>host-invented.invalid</Computer>
    </System>
    <EventData>
      <Data Name="UtcTime">2026-12-08 03:20:09.123</Data>
      <Data Name="ProcessGuid">{PROCESS_GUID}</Data><Data Name="ProcessId"> 41 </Data>
      <Data Name="ParentProcessGuid">{PARENT_GUID}</Data><Data Name="ParentProcessId">17</Data>
    </EventData>
    </Event>'''


class EndpointEventEvidenceTests(unittest.TestCase):
    def parse(self, text):
        return endpoint.parse_endpoint_event_evidence(text.encode() if isinstance(text, str) else text, **SOURCE)

    def refuses(self, text, code):
        with self.assertRaisesRegex(endpoint.EndpointEventEvidenceError, f"^{code}$") as caught:
            self.parse(text)
        return caught.exception

    def test_exact_bytes_and_detached_existing_provenance(self):
        raw = event_xml().encode()
        evidence = self.parse(raw)
        expected = EventProvenance(SOURCE["source_id"], SOURCE["source_event_id"], endpoint.PROFILE, raw,
                                   "2026-12-08T03:20:11.987654Z", INGEST_TIME)
        self.assertEqual(evidence.evidence_identity, expected.identity)
        self.assertEqual(evidence.source_id, SOURCE["source_id"])
        self.assertEqual(evidence.source_event_id, SOURCE["source_event_id"])
        self.assertEqual(evidence.source_sha256, sha256(raw).hexdigest())
        self.assertEqual(evidence.byte_count, len(raw))
        self.assertEqual((evidence.event_id, evidence.event_version, evidence.event_record_id), (1, 5, 7))
        self.assertEqual((evidence.provider, evidence.channel), (PROVIDER, CHANNEL))
        self.assertEqual((evidence.process_guid, evidence.process_id), (PROCESS_GUID.lower(), 41))
        self.assertEqual((evidence.parent_process_guid, evidence.parent_process_id), (PARENT_GUID.lower(), 17))
        self.assertEqual(evidence.source_coverage, "unknown")
        self.assertNotIn("original_bytes", asdict(evidence))
        self.assertNotIn("provenance", asdict(evidence))
        self.assertNotEqual(self.parse(raw + b"\n").evidence_identity, evidence.evidence_identity)
        with self.assertRaises(FrozenInstanceError):
            evidence.source_id = "changed"

    def test_utf8_and_utf16_xml_exports(self):
        for raw in (("\ufeff" + event_xml()).encode(),
                    ('<?xml version="1.0" encoding="UTF-16"?>' + event_xml()).encode("utf-16"),
                    b"\xfe\xff" + event_xml().encode("utf-16be")):
            with self.subTest(prefix=raw[:12]):
                evidence = self.parse(raw)
                self.assertEqual(evidence.source_sha256, sha256(raw).hexdigest())
                self.assertEqual(evidence.process_id, 41)

    def test_system_time_and_ingest_time_have_independent_provenance(self):
        evidence = self.parse(event_xml().replace(EVENT_TIME, EVENT_TIME[:-1] + "+00:00"))
        self.assertEqual(evidence.event_time.original, EVENT_TIME[:-1] + "+00:00")
        self.assertEqual(evidence.event_time.offset, "+00:00")
        self.assertEqual(evidence.event_time.utc, datetime(2026, 12, 8, 3, 20, 11, 987654, timezone.utc))
        self.assertEqual(evidence.ingest_time.utc, datetime(2026, 12, 8, 3, 21, 12, tzinfo=timezone.utc))
        self.assertEqual(evidence.ingest_time.original, INGEST_TIME)
        evidence = self.parse(event_xml().replace(f'<TimeCreated SystemTime="{EVENT_TIME}" />', "")
                              .replace("<EventRecordID>7</EventRecordID>", ""))
        self.assertEqual(evidence.event_time.provenance, "unknown")
        self.assertIsNone(evidence.event_time.original)
        self.assertIsNone(evidence.event_record_id)
        for timestamp in ("2026-12-08T03:20:11", "2026-12-08T03:20:11-00:00", "2026-12-08T03:20:11+08:00",
                          "2026-12-08T03:20:11.1234567890Z"):
            self.refuses(event_xml().replace(EVENT_TIME, timestamp), "malformed_event_time")
        self.refuses(event_xml().replace(EVENT_TIME, "2026-02-30T03:20:11Z"), "invalid_event_timestamp")
        self.refuses(event_xml().replace(f'SystemTime="{EVENT_TIME}"', 'RawTime="1"'), "unsupported_event_time")

    def test_skips_unneeded_text_and_omits_it_even_from_serializable_projection(self):
        secret = "invented-unneeded-payload"
        payload = "".join(f'<Data Name="{name}">{secret}</Data>' for name in
                          ("CommandLine", "ParentCommandLine", "Environment", "Credential", "Image", "User"))
        xml = event_xml().replace("</EventData>", payload + "</EventData>")
        original = endpoint._EventProjection.text

        def only_metadata(projection, text):
            self.assertNotIn(secret, text)
            self.assertNotIn("host-invented", text)
            original(projection, text)

        with patch.object(endpoint._EventProjection, "text", only_metadata):
            evidence = self.parse(xml)
        self.assertNotIn(secret, repr(evidence))
        self.assertNotIn(secret, repr(asdict(evidence)))
        self.assertNotIn("host-invented", repr(asdict(evidence)))

    def test_xml_active_constructs_are_refused(self):
        for prefix in ("<!DOCTYPE Event>", '<!DOCTYPE Event [<!ENTITY placeholder "invented">]>',
                       '<!DOCTYPE Event SYSTEM "urn:invented:unused">',
                       '<?xml-stylesheet href="urn:invented:unused"?>'):
            with self.subTest(prefix=prefix):
                error = self.refuses(prefix + event_xml(), "active_xml")
                self.assertIsNone(error.__context__)
        self.refuses(("<!DOCTYPE Event>" + event_xml()).encode("utf-16"), "active_xml")
        self.refuses(event_xml().replace("</EventData>",
                    '<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="urn:invented:unused"/></EventData>'),
                    "active_xml")
        self.refuses(event_xml().replace("<Event xmlns=", '<Event xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                    'xsi:schemaLocation="urn:invented:unused" xmlns='), "active_xml")

    def test_unsupported_provider_channel_id_version_and_container(self):
        for old, new in ((PROVIDER_GUID, "{00000000-0000-0000-0000-000000000000}"), (CHANNEL, "Other/Operational"),
                         (f'Name="{PROVIDER}"', 'Name="Invented"'), ("<EventID>1", "<EventID>5"),
                         ("<Version>5", "<Version>6"), (NAMESPACE, "urn:wrong-namespace")):
            with self.subTest(old=old):
                self.refuses(event_xml().replace(old, new, 1), "unsupported_event")
        self.refuses("<Events>" + event_xml() + "</Events>", "unsupported_event")
        self.refuses('<?xml version="1.1"?>' + event_xml(), "unsupported_xml_format")

    def test_wrong_shape_duplicate_fields_and_out_of_range_numbers(self):
        for xml in (event_xml().replace("<Version>5</Version>", ""),
                    event_xml().replace("</System>", "</System><System/>"),
                    event_xml().replace("</EventData>", '<Data Name="ProcessId">42</Data></EventData>'),
                    event_xml().replace('Name="ProcessId"> 41 ', 'Name="ProcessId">4294967296'),
                    event_xml().replace("<EventRecordID>7", "<EventRecordID>18446744073709551616"),
                    event_xml().replace(PROCESS_GUID, "invented-rejected-value"),
                    event_xml().replace("> 41 </Data>", "><nested/>41</Data>")):
            self.refuses(xml, "malformed_event")
        error = self.refuses(event_xml().replace("</Event>", "<invented-rejected-value"), "malformed_xml")
        self.assertIsNone(error.__context__)

    def test_byte_depth_element_and_selected_field_limits(self):
        for raw in (b"", b" " * (endpoint.MAX_ORIGINAL_BYTES + 1)):
            self.refuses(raw, "invalid_original_bytes")
        depth = "<Extra>" * endpoint.MAX_XML_DEPTH + "</Extra>" * endpoint.MAX_XML_DEPTH
        self.refuses(event_xml().replace("</EventData>", depth + "</EventData>"), "xml_structure_limit")
        self.refuses(event_xml().replace("</EventData>", "<Extra/>" * endpoint.MAX_XML_ELEMENTS + "</EventData>"),
                     "xml_structure_limit")
        field = "9" * (endpoint.MAX_FIELD_CHARACTERS + 1)
        self.refuses(event_xml().replace("> 41 </Data>", f">{field}</Data>"), "malformed_event")


if __name__ == "__main__":
    unittest.main()
