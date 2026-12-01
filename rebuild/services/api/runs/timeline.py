"""Trusted caller-bound read-only page adapter; no repository or model identity input."""
from itertools import islice
from uuid import UUID

from packages.contracts.investigation.run_timeline import MAX_SEQUENCE, project_timeline
from services.api.runs.contracts import RunEvent, RunEventPage


MAX_PAGE_EVENTS = 100
_MESSAGES = {
    "invalid_context": "Supply a trusted fixed run and read-only callbacks.",
    "invalid_window": "Supply a bounded run timeline window.",
    "forbidden": "Current run timeline authority is unavailable.",
    "reader_failed": "The run timeline page is unavailable.",
    "invalid_page": "The run timeline page failed validation.",
}


class RunTimelineCapabilityError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_MESSAGES[code])


def _uuid(value):
    if type(value) is not UUID:
        raise ValueError()
    bits = value.int
    if type(bits) is not int or not 0 < bits < 2**128:
        raise ValueError()
    return UUID(int=bits)


def bind_run_timeline(run_id, *, current_authority, read_page):
    """Bind from authenticated caller context, never from model arguments.

    Both callbacks are synchronous, caller-owned and read-only. Authority takes
    no arguments and must return exactly True for this fixed caller/run. Reader
    takes (fixed_run_uuid, after_sequence, limit) and supplies one original
    RunEventPage. It must bound/settle its own read and release resources before
    returning a stable page. This adapter owns no DB/transaction/connection and
    cannot impose a wall-clock deadline or stop a blocking callback.
    """
    invalid = False
    try:
        fixed_run = _uuid(run_id)
        if not callable(current_authority) or not callable(read_page):
            invalid = True
    except Exception:
        invalid = True
    if invalid:
        raise RunTimelineCapabilityError("invalid_context")

    def authorize():
        allowed = False
        try:
            allowed = current_authority() is True
        except Exception:
            pass
        if not allowed:
            raise RunTimelineCapabilityError("forbidden")

    def read_timeline(*, after_sequence=0, limit=25):
        if (type(after_sequence) is not int or not 0 <= after_sequence <= MAX_SEQUENCE or
                type(limit) is not int or not 1 <= limit <= MAX_PAGE_EVENTS):
            raise RunTimelineCapabilityError("invalid_window")
        authorize()
        failed = False
        try:
            page = read_page(fixed_run, after_sequence, limit)
        except Exception:
            failed = True
        if failed:
            raise RunTimelineCapabilityError("reader_failed")
        invalid_page = False
        try:
            # Do not reserialize/revalidate the DTO: that could inspect payloads.
            if type(page) is not RunEventPage:
                raise ValueError()
            fields = page.__dict__.copy()
            if any(name not in fields for name in
                   ("schema_version", "run_id", "items", "next_after", "has_more")):
                raise ValueError()
            version, page_run = fields["schema_version"], fields["run_id"]
            items, next_after, has_more = fields["items"], fields["next_after"], fields["has_more"]
            if (type(version) is not int or version != 1 or _uuid(page_run) != fixed_run or
                    type(items) is not list or
                    type(next_after) is not int or not 0 <= next_after <= MAX_SEQUENCE or
                    type(has_more) is not bool):
                raise ValueError()
            captured = tuple(islice(items, limit + 1))
            if len(captured) > limit or has_more and len(captured) != limit:
                raise ValueError()
            # Snapshot ALL rows before timestamp projection can call tzinfo.
            # Never serialize, copy or inspect the original payload value.
            metadata_keys = ("run_id", "schema_version", "sequence", "type",
                             "attempt_id", "occurred_at")
            detached = []
            for item in captured:
                if type(item) is not RunEvent:
                    raise ValueError()
                original = item.__dict__
                if any(name not in original for name in metadata_keys):
                    raise ValueError()
                metadata = {name: original[name] for name in metadata_keys}
                metadata["run_id"] = _uuid(metadata["run_id"])
                if metadata["attempt_id"] is not None:
                    metadata["attempt_id"] = _uuid(metadata["attempt_id"])
                detached.append(RunEvent.model_construct(**metadata, payload={}))
            projected = project_timeline(fixed_run, tuple(detached),
                                         after_sequence=after_sequence, has_more=has_more)
            if next_after != projected.next_after or has_more and next_after == MAX_SEQUENCE:
                raise ValueError()
        except Exception:
            invalid_page = True
        if invalid_page:
            raise RunTimelineCapabilityError("invalid_page")
        authorize()  # Discard the projection if current access was revoked.
        return projected

    return read_timeline
