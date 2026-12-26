"""Publish a fixed, reviewed output under the current case transaction.

The case owner lock must already be held. Publish immutable content before
making its association visible. Failure after the file copy can leave an
unreferenced content-addressed blob, never a readable partial association.
"""
from hashlib import sha256
import os
from uuid import uuid4

from sqlalchemy import text

from packages.contracts.evidence.capture import parse_capture
from services.api import db, evidence
from services.api.errors import Problem
from . import base_capacity, store

_NAMES = {"cisa-kev.json": "application/json", "splunk-audit.jsonl": "application/x-ndjson",
          "splunk-alert.jsonl": "application/x-ndjson", "audit-projection.jsonl": "application/x-ndjson"}


def _copy(root, original, pin):
    stage = root / "staging" / (str(uuid4()) + ".source")
    # A temporary copy is owned only after exclusive creation. A failed
    # publisher retains its own incomplete .publish item for reconciliation.
    stream = stage.open("xb")
    try:
        with stream:
            if stream.write(original) != len(original):
                raise OSError()
            stream.flush()
            os.fsync(stream.fileno())
        if not evidence.publish_file(root, stage.name, pin.sha256, len(original),
                                     temporary_path=lambda: root / "staging" / (str(uuid4()) + ".publish")):
            raise OSError()
    finally:
        stage.unlink()


def publish(log, original, origin, name):
    if (not log.writable or name not in _NAMES or type(original) is not bytes or len(original) > 25 << 20
            or not origin.association_id.int or origin.association_revision != 1
            or sha256(original).hexdigest() != origin.sha256):
        store.corrupt()
    # These rows remain invisible until the caller commits. Use the actual
    # assigned IDs, defaults and timestamp in the shared recovery preflight.
    args = {"hash": origin.sha256, "bytes": len(original), "id": uuid4()}
    log.conn.execute(text("""INSERT INTO artifacts(id,sha256,bytes)
        VALUES(:id,:hash,:bytes) ON CONFLICT(sha256) DO NOTHING"""), args)
    artifact = log.conn.execute(text("""SELECT id FROM artifacts
        WHERE sha256=:hash AND bytes=:bytes"""), args).scalar_one_or_none()
    if artifact is None:
        store.corrupt()
    log.conn.execute(text("""INSERT INTO artifact_associations
        (id,case_id,artifact_id,source_id,original_name,media_type,captured_at,captured_at_original,
         captured_at_offset,captured_at_provenance,publication_status,revision,stage_name)
        VALUES (:id,:case,:artifact,:source,:name,:mime,:captured_at,:captured_at_original,
         :captured_at_offset,:captured_at_provenance,'committed',1,'')"""),
        {"id": origin.association_id, "case": log.case_id, "artifact": artifact, "source": uuid4(),
         "name": name, "mime": _NAMES[name], **parse_capture(None)})
    base_capacity.preflight(log.conn, log.case_id, log.owner, log.case_revision)
    # Match the reconciler's association-before-blob lock order.
    db.lock(log.conn, "blob:" + origin.sha256)
    try:
        _copy(log.session.root, original, origin)
    except OSError:
        pass
    else:
        if log.origin(origin, limit=25 << 20) != original:
            store.corrupt()
        return
    raise Problem(503, "publication_unavailable", "storage", "Publication could not be verified.")
