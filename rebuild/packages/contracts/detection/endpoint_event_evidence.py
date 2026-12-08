"""Passive projection of a single supplied Windows Sysmon event XML export."""

from dataclasses import dataclass, replace
import re
from typing import Literal
from xml.parsers import expat

from packages.contracts.detection.event_provenance import (
    EventProvenance,
    EventProvenanceError,
    MAX_ORIGINAL_BYTES,
    ObservedTime,
)


PROFILE = "windows-sysmon-process-create-xml-v1"
EVENT_ID = 1
EVENT_VERSION = 5
PROVIDER = "Microsoft-Windows-Sysmon"
PROVIDER_GUID = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
MAX_XML_DEPTH = 16
MAX_XML_ELEMENTS = 512
MAX_FIELD_CHARACTERS = 128

_NS = EVENT_NAMESPACE + " "
_XINCLUDE = "http://www.w3.org/2001/XInclude "
_SCHEMA_LOCATION = "http://www.w3.org/2001/XMLSchema-instance "
_SYSTEM_TEXT = frozenset({"EventID", "Version", "Channel", "EventRecordID"})
_PROCESS_TEXT = frozenset({"ProcessGuid", "ProcessId", "ParentProcessGuid", "ParentProcessId"})
_UINT = re.compile(r"[0-9]{1,20}")
_GUID = re.compile(r"\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}")
_SYSTEM_TIME = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?(Z|\+00:00)"
)


class EndpointEventEvidenceError(ValueError):
    """Stable refusal code without XML text, attributes, or Expat diagnostics."""


@dataclass(frozen=True)
class EndpointEventEvidence:
    source_id: str
    source_event_id: str
    source_sha256: str
    byte_count: int
    evidence_identity: str
    event_time: ObservedTime
    ingest_time: ObservedTime
    event_record_id: int | None
    process_guid: str
    process_id: int
    parent_process_guid: str | None
    parent_process_id: int | None
    profile: str = PROFILE
    provider: str = PROVIDER
    channel: str = CHANNEL
    event_id: int = EVENT_ID
    event_version: int = EVENT_VERSION
    source_coverage: Literal["unknown"] = "unknown"


def _reject_active(*_args):
    raise EndpointEventEvidenceError("active_xml")


def _xml_declaration(version, encoding, _standalone):
    if version != "1.0" or (encoding and encoding.lower() not in {"utf-8", "utf-16", "utf-16le", "utf-16be"}):
        raise EndpointEventEvidenceError("unsupported_xml_format")


class _EventProjection:
    def __init__(self):
        self.stack: list[str] = []
        self.containers: set[str] = set()
        self.fields: dict[str, str] = {}
        self.element_count = 0
        self.text_key: str | None = None
        self.leaf_depth: int | None = None
        self.parser = expat.ParserCreate(namespace_separator=" ")
        self.parser.StartElementHandler = self.start
        self.parser.EndElementHandler = self.end
        self.parser.XmlDeclHandler = _xml_declaration
        self.parser.StartDoctypeDeclHandler = _reject_active
        self.parser.EntityDeclHandler = _reject_active
        self.parser.ExternalEntityRefHandler = _reject_active
        self.parser.ProcessingInstructionHandler = _reject_active
        self.parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def start(self, name: str, attributes: dict[str, str]) -> None:
        self.element_count += 1
        self.stack.append(name)
        depth = len(self.stack)
        if depth > MAX_XML_DEPTH or self.element_count > MAX_XML_ELEMENTS:
            raise EndpointEventEvidenceError("xml_structure_limit")
        if name.startswith(_XINCLUDE) or any(
            _SCHEMA_LOCATION + key in attributes for key in ("schemaLocation", "noNamespaceSchemaLocation")
        ):
            _reject_active()
        if self.leaf_depth is not None:
            raise EndpointEventEvidenceError("malformed_event")
        if depth == 1 and name != _NS + "Event":
            raise EndpointEventEvidenceError("unsupported_event")
        if depth == 2 and name in {_NS + "System", _NS + "EventData"}:
            if name in self.containers:
                raise EndpointEventEvidenceError("malformed_event")
            self.containers.add(name)
        if depth != 3 or not name.startswith(_NS):
            return

        parent = self.stack[-2]
        local_name = name[len(_NS):]
        if parent == _NS + "System" and local_name == "Provider":
            self._set_field("Provider", attributes.get("Name", ""))
            self._set_field("ProviderGuid", attributes.get("Guid", ""))
        elif parent == _NS + "System" and local_name == "TimeCreated":
            if "RawTime" in attributes:
                raise EndpointEventEvidenceError("unsupported_event_time")
            self._set_field("SystemTime", attributes.get("SystemTime", ""))
        elif parent == _NS + "System" and local_name in _SYSTEM_TEXT:
            self._begin_text(local_name)
        elif parent == _NS + "EventData" and local_name == "Data" and attributes.get("Name") in _PROCESS_TEXT:
            self._begin_text(attributes["Name"])

    def _set_field(self, key: str, value: str) -> None:
        if key in self.fields or len(value) > MAX_FIELD_CHARACTERS:
            raise EndpointEventEvidenceError("malformed_event")
        self.fields[key] = value
        self.leaf_depth = len(self.stack)

    def _begin_text(self, key: str) -> None:
        self._set_field(key, "")
        self.text_key = key
        self.parser.CharacterDataHandler = self.text

    def text(self, content: str) -> None:
        key = self.text_key
        assert key is not None  # Registered only while a selected text field is open.
        value = self.fields[key]
        if len(value) + len(content) > MAX_FIELD_CHARACTERS:
            raise EndpointEventEvidenceError("malformed_event")
        self.fields[key] = value + content

    def end(self, _name: str) -> None:
        if self.leaf_depth == len(self.stack):
            self.parser.CharacterDataHandler = None
            self.text_key = None
            self.leaf_depth = None
        self.stack.pop()

    def parse(self, raw: bytes) -> dict[str, str]:
        try:
            self.parser.Parse(raw, True)
        except (expat.ExpatError, LookupError):
            pass
        else:
            if self.containers == {_NS + "System", _NS + "EventData"}:
                return self.fields
            raise EndpointEventEvidenceError("malformed_event")
        raise EndpointEventEvidenceError("malformed_xml")


def _unsigned(text: str, bits: int) -> int:
    if _UINT.fullmatch(text.strip(" \t\n\r")):
        result = int(text)
        if result < 1 << bits:
            return result
    raise EndpointEventEvidenceError("malformed_event")


def _guid(text: str) -> str:
    if _GUID.fullmatch(text):
        return text.lower()
    raise EndpointEventEvidenceError("malformed_event")


def _provenance_time(original: str | None) -> str | None:
    if original is None:
        return None
    match = _SYSTEM_TIME.fullmatch(original)
    if match is None:
        raise EndpointEventEvidenceError("malformed_event_time")
    base, fraction, offset = match.groups()
    return base + (fraction or "")[:7] + offset


def parse_endpoint_event_evidence(
    original_bytes: bytes, *, source_id: str, source_event_id: str, ingest_timestamp: str,
) -> EndpointEventEvidence:
    """Import Event ID 1 version 5, retaining only allowlisted metadata and provenance.

    Source identifiers and ingest time are caller-supplied. The event time is the
    export's SystemTime observation. Configured capture is a separate operation.
    """
    if type(original_bytes) is not bytes or not 1 <= len(original_bytes) <= MAX_ORIGINAL_BYTES:
        raise EndpointEventEvidenceError("invalid_original_bytes")
    fields = _EventProjection().parse(original_bytes)
    if not {"Provider", "ProviderGuid", "Channel", "EventID", "Version"}.issubset(fields):
        raise EndpointEventEvidenceError("malformed_event")
    if (fields["Provider"] != PROVIDER or fields["ProviderGuid"].lower() != PROVIDER_GUID
            or fields["Channel"] != CHANNEL or _unsigned(fields["EventID"], 16) != EVENT_ID
            or _unsigned(fields["Version"], 8) != EVENT_VERSION):
        raise EndpointEventEvidenceError("unsupported_event")
    if not {"ProcessGuid", "ProcessId"}.issubset(fields):
        raise EndpointEventEvidenceError("malformed_event")

    original_time = fields.get("SystemTime")
    try:
        provenance = EventProvenance(
            source_id=source_id, event_id=source_event_id, mapping_version=PROFILE,
            original_bytes=original_bytes, event_timestamp=_provenance_time(original_time),
            ingest_timestamp=ingest_timestamp,
        )
    except EventProvenanceError as error:
        raise EndpointEventEvidenceError(str(error)) from None
    return EndpointEventEvidence(
        source_id=provenance.source_id, source_event_id=provenance.event_id,
        source_sha256=provenance.sha256, byte_count=provenance.byte_count,
        evidence_identity=provenance.identity, event_time=replace(provenance.event_time, original=original_time),
        ingest_time=provenance.ingest_time,
        event_record_id=_unsigned(fields["EventRecordID"], 64) if "EventRecordID" in fields else None,
        process_guid=_guid(fields["ProcessGuid"]), process_id=_unsigned(fields["ProcessId"], 32),
        parent_process_guid=_guid(fields["ParentProcessGuid"]) if "ParentProcessGuid" in fields else None,
        parent_process_id=_unsigned(fields["ParentProcessId"], 32) if "ParentProcessId" in fields else None,
    )
