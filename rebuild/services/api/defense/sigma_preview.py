"""Review-only Sysmon numeric translation. No YAML or connector input.

The parent verifies one owned JSON rule against one supplied XML original
using the existing numeric evaluator. Only the numeric conjunction and its
closed first-party metadata enter this fixed child. No original text, authored
title or UUID, XML, path, query or conversion options enter the translator.
The isolated launcher owns dependency custody, clocks, resource limits, empty
stderr, positive exit and all cleanup before accepting verify_output().
"""
from hashlib import sha256
import json
import re
import sys


ARGUMENT = "--fixed-local-sigma-v1"
MAX_INPUT = 2048
MAX_OUTPUT = 4096
VERSIONS = {"pysigma": "2.5.0", "pysigma-pipeline-sysmon": "3.1.0", "pysigma-backend-splunk": "3.3.0"}
_LICENSE = "20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331"
_INPUT = "omniforge.sysmon-numeric-translation-request.v1"
_OUTPUT = "omniforge.sysmon-splunk-review.v1"
_PROFILE = "sysmon-process-create-numeric-row-v1"
_FIELDS = {"EventID": "event_id", "ProcessId": "process_id", "ParentProcessId": "parent_process_id"}
_FIXED = {"title": "Local numeric review", "id": "00000000-0000-4000-8000-000000000001"}
_SOURCE = {"product": "windows", "category": "process_creation"}
_TRANSFORMS = ("sysmon_process_creation_eventid", "sysmon_process_creation_logsource")
_PINS = ("rule_sha256", "rule_identity", "compiled_sha256", "evidence_sha256",
         "source_sha256", "result_sha256")
_LOCAL = {"schema": "omniforge.supplied-numeric-preview.v1", "profile": "windows-sysmon-process-create-xml-v1",
          "source_coverage": "unknown", "native_equivalence": "not_established", "level": "offline_match",
          "actual_alert": "not_established", "deployed_rule": "not_established",
          "derivation": "derived_typed_numeric_fields"}


class SigmaPreviewError(ValueError):
    """Fixed protocol refusal. The caller retains normal numeric input errors."""


def _encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _hash(value):
    return sha256(_encoded(value)).hexdigest()


MAPPING_SHA256 = _hash({"schema": "numeric-sysmon-mapping-v1", "profile": _PROFILE,
                        "mapping": {"fields": sorted(_FIELDS.items()), "revision": "sysmon-numeric-v1"}})
PROFILE_SHA256 = _hash([_INPUT, _OUTPUT, _LOCAL, VERSIONS, _LICENSE, _FIXED, _SOURCE, _TRANSFORMS,
                        MAPPING_SHA256, "splunk.default", "implicit-and", "EventID=1", MAX_INPUT, MAX_OUTPUT])


def _sha(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _require(valid):
    if not valid:
        raise SigmaPreviewError("invalid_sigma_projection")


def _parse(raw):
    try:
        return json.loads(raw.decode("ascii"))
    except (ValueError, RecursionError):
        pass
    raise SigmaPreviewError("invalid_sigma_projection")


def _decode(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT)
    data = _parse(raw)
    _require(type(data) is dict and set(data) == {"schema", "profile_sha256", "selection", "local"}
             and data["schema"] == _INPUT and data["profile_sha256"] == PROFILE_SHA256)
    selection, local = data["selection"], data["local"]
    _require(type(selection) is dict and 1 <= len(selection) <= 3 and selection.keys() <= _FIELDS.keys())
    for field, number in selection.items():
        _require(type(number) is int and 0 <= number < 2 ** (16 if field == "EventID" else 32))
    _require(type(local) is dict and set(local) == set(_LOCAL) | set(_PINS) |
             {"status", "missing", "mapping_sha256", "start", "end"})
    _require(all(local[k] == v for k, v in _LOCAL.items()) and all(_sha(local[k]) for k in _PINS)
             and local["mapping_sha256"] == MAPPING_SHA256
             and type(local["start"]) is int and local["start"] == 0
             and type(local["end"]) is int and 1 <= local["end"] <= 2 << 20
             and local["status"] in ("match", "no_match", "unknown")
             and (local["missing"] == [] or
                  local["missing"] == ["ParentProcessId"] and "ParentProcessId" in selection)
             and (local["status"] == "unknown") == bool(local["missing"]))
    # The shipped profile derives Sysmon Event 1 only. Missing prerequisites
    # have priority over a literal mismatch in that evaluator.
    if not local["missing"]:
        if selection.get("EventID", 1) != 1:
            _require(local["status"] == "no_match")
        elif len(selection) == 1 and "EventID" in selection:
            _require(local["status"] == "match")
    predicates = [{"row_field": _FIELDS[k], "equals": v} for k, v in sorted(selection.items())]
    compiled = {"schema": "omniforge.rule-compile-preview.v1", "profile": _PROFILE,
                "rule_identity": local["rule_identity"], "source_sha256": local["rule_sha256"],
                "mapping_sha256": MAPPING_SHA256, "predicates": predicates}
    _require(_hash(compiled) == local["compiled_sha256"]
             and _hash({k: v for k, v in local.items() if k != "result_sha256"}) == local["result_sha256"])
    # Also rejects duplicate keys, non-canonical integers, trailing or incomplete frames.
    _require(raw == _encoded(data) + b"\n")
    return data


def request_bytes(original: bytes, rule_source: bytes, *, ingested_at: str,
                  expected_result_sha256: str) -> bytes:
    """Parent port. Require owner admission and an independent local preview pin."""
    from .analysis_rules import numeric_preview

    local = numeric_preview(original, rule_source, ingested_at=ingested_at)
    if not _sha(expected_result_sha256) or local["result_sha256"] != expected_result_sha256:
        raise SigmaPreviewError("stale_numeric_preview")
    # numeric_preview has already strictly decoded these same immutable bytes,
    # rejecting duplicates, unsupported fields, mappings, depth and operators.
    selection = json.loads(rule_source.decode("utf-8"))["detection"]["selection"]
    raw = _encoded({"schema": _INPUT, "profile_sha256": PROFILE_SHA256,
                    "local": local, "selection": selection}) + b"\n"
    _decode(raw)
    return raw


def _query(selection):
    # Exact pinned pipeline adds one condition even when EventID is explicit.
    return "EventID=1 " + " ".join(f"{k}={v}" for k, v in sorted(selection.items()))


def _receipt(data):
    selection, local = data["selection"], data["local"]
    query = _query(selection)
    condition = ("sysmon_event_id_added" if "EventID" not in selection else
                 "sysmon_event_id_repeated" if selection["EventID"] == 1 else "sysmon_event_id_conflict")
    diagnostics = [condition, "backend_field_mapping_unverified", "native_execution_not_performed"]
    if local["missing"]:
        diagnostics.append("missing_parent_local_unknown")
    return {"schema": _OUTPUT, "profile_sha256": PROFILE_SHA256, "request_sha256": _hash(data),
            "versions": VERSIONS.copy(), "license_sha256": _LICENSE, "pipeline": "sysmon",
            "backend": "splunk.default", "mapping_sha256": MAPPING_SHA256,
            "source_sha256": local["source_sha256"], "rule_sha256": local["rule_sha256"],
            "rule_identity": local["rule_identity"], "compiled_sha256": local["compiled_sha256"],
            "evidence_sha256": local["evidence_sha256"], "local_result_sha256": local["result_sha256"],
            "local_status": local["status"], "diagnostics": diagnostics,
            "status": "translated_for_review", "review_query": query,
            "query_sha256": sha256(query.encode("ascii")).hexdigest(),
            "native_equivalence": "not_established", "native_result": "not_observed",
            "actual_alert": "not_established", "deployed_rule": "not_established",
            "source_coverage": "unknown", "connector_allowed": False}


def verify_output(request: bytes, response: bytes) -> dict:
    """Parent port after settlement. No backend-provided free text is relayed."""
    expected = _receipt(_decode(request))
    if (type(response) is not bytes or len(response) > MAX_OUTPUT
            or response != _encoded(expected) + b"\n"):
        raise SigmaPreviewError("sigma_translation_mismatch")
    return expected


def _qualified():
    from importlib.metadata import distribution

    # The isolated environment's full package/file roster is the launcher's
    # responsibility. Check these direct versions and retained notices too.
    for name, version in VERSIONS.items():
        dist = distribution(name)
        if dist.version != version:
            return False
        path = name.replace("-", "_") + "-" + version + ".dist-info/licenses/LICENSE"
        with dist.locate_file(path).open("rb") as stream:
            raw = stream.read(26527)
            if len(raw) != 26526 or stream.read(1) or sha256(raw).hexdigest() != _LICENSE:
                return False
    return True


def _convert(selection):
    from sigma.backends.splunk import SplunkBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.rule import SigmaRule

    # No YAML loader, plugin discovery, arbitrary backend, output template,
    # path, deployment or environment-selected processing pipeline.
    rule = SigmaRule.from_dict({**_FIXED, "logsource": _SOURCE.copy(),
                                "detection": {"selection": selection.copy(), "condition": "selection"}})
    backend = SplunkBackend(processing_pipeline=sysmon_pipeline(), collect_errors=False)
    output = backend.convert(SigmaCollection([rule]), output_format="default")
    if (backend.last_processing_pipeline.applied_ids != set(_TRANSFORMS)
            or rule.logsource.service != "sysmon" or rule.logsource.product != "windows"
            or rule.logsource.category != "process_creation"):
        return None
    return output


def _run(source, destination):
    try:
        raw = source.read(MAX_INPUT + 1)
        if type(raw) is not bytes or len(raw) > MAX_INPUT or source.read(1) != b"":
            return 2
        data = _decode(raw)
    except Exception:
        return 2
    try:
        if _qualified() is not True:
            return 3
    except Exception:
        return 3
    try:
        receipt = _receipt(data)
        output = _convert(data["selection"].copy())
    except Exception:
        return 4
    if (type(output) is not list or len(output) != 1 or type(output[0]) is not str
            or output[0] != receipt["review_query"]):
        return 5
    try:
        wire = _encoded(receipt) + b"\n"
        if len(wire) > MAX_OUTPUT or destination.write(wire) != len(wire):
            return 7
        destination.flush()
    except Exception:
        return 7
    return 0


def main():
    if (sys.argv[1:] != [ARGUMENT] or not sys.flags.isolated or not sys.flags.ignore_environment
            or not sys.flags.safe_path or not sys.flags.dont_write_bytecode):
        return 2
    return _run(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
