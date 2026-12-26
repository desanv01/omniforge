"""Consent and case receipts for explicitly requested, offline integrations."""
from datetime import datetime, timedelta, timezone
import json
import re
from uuid import UUID, uuid4

from sqlalchemy import text

from services.api import db
from services.api.defense.engine_inputs import encoded
from services.api.errors import Problem
from . import access, connections_fixture as fixture

LOCAL_TABLES = ("workbench_connections", "workbench_connection_ops", "workbench_sync",
                "workbench_outbox", "workbench_inbox")

DDL = """CREATE TABLE workbench_connections (
    case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    connector text NOT NULL, scope_hash char(64) NOT NULL,
    consent_version bigint NOT NULL CHECK (consent_version > 0),
    state text NOT NULL CHECK (state IN ('enabled','paused','disabled','revoked')),
    position bigint NOT NULL DEFAULT 0 CHECK (position >= 0),
    pending jsonb CHECK (jsonb_typeof(pending)='object'),
    PRIMARY KEY (case_id,owner_id,connector)
);
CREATE TABLE workbench_connection_ops (
    case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    operation_hash char(64) NOT NULL, request_hash char(64) NOT NULL,
    connector text NOT NULL, scope_hash char(64) NOT NULL, consent_version bigint NOT NULL,
    outcome text NOT NULL, preview_id uuid, at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (case_id,owner_id,operation_hash)
);""" + "".join(f"""
CREATE TABLE {table} (
    id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    connector text NOT NULL, scope_hash char(64) NOT NULL, consent_version bigint NOT NULL,
    event_hash char(64) NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen boolean NOT NULL DEFAULT false,
    UNIQUE (case_id,owner_id,connector,event_hash)
);""" for table in LOCAL_TABLES[2:])

IDS = tuple(fixture.POLICIES)
SCENARIOS = fixture.SCENARIOS
_TRANSITIONS = {"enable": "enabled", "disable": "disabled", "pause": "paused", "revoke": "revoked"}
_JOURNALS = {"sync": "workbench_sync", "outbound": "workbench_outbox",
             "inbound": "workbench_inbox", "local": "workbench_inbox"}
_HASH = re.compile("[a-f0-9]{64}")
_PEER = fixture.ScriptedPeer()


def _require(ok):
    if not ok:
        raise Problem(422, "invalid_integration", "validation", "Choose a configured offline integration.")


def _current(ok):
    if not ok:
        raise Problem(409, "integration_changed", "conflict", "Refresh permissions and request a new preview.")


def _identifier(value):
    try:
        return type(value) is str and len(value) == 36 and UUID(value).int != 0 and str(UUID(value)) == value
    except ValueError:
        return False


def _arguments(binding, key, action, payload, connector):
    _require(type(binding) is str and _HASH.fullmatch(binding) and type(action) is str and type(payload) is dict)
    if action == "status":
        _require(key is None and not payload and connector is None)
        return None, None
    _require(type(connector) is str and connector in IDS and type(key) is str and re.fullmatch("[!-~]{1,128}", key))
    version = payload.get("consent_version")
    _require(type(version) is int and 0 <= version < 2**53 - 1)
    fields = {"consent_version"}
    if action == "preview":
        fields.update(("expected_revision", "expected_generation", "scenario"))
        _require(type(payload.get("expected_revision")) is int and 1 <= payload["expected_revision"] < 2**31
                 and type(payload.get("expected_generation")) is int and 0 <= payload["expected_generation"] < 2**31
                 and type(payload.get("scenario")) is str and payload["scenario"] in SCENARIOS)
        if "source_id" in payload:
            fields.add("source_id")
            _require((connector == "local" or fixture.POLICIES[connector].kind is not None)
                     and _identifier(payload["source_id"]))
    elif action in ("confirm", "read"):
        fields.add("id")
        _require(_identifier(payload.get("id")))
        if action == "confirm":
            fields.add("approval_digest")
            _require(type(payload.get("approval_digest")) is str and _HASH.fullmatch(payload["approval_digest"]))
        else:
            _require(connector in ("local", "inbound"))
    else:
        _require(action in _TRANSITIONS)
    _require(payload.keys() == fields)
    return db.digest(["workbench-integration", key]), db.digest([action, connector, payload, binding])


def _source(connector, record, case_id):
    if record is None:
        return None
    if record["kind"] not in ("finding", "finding_retest"):
        raise ValueError("Unexpected source")
    data = record["data"]
    origin = data["evidence"]["origin"]
    observation = data["evidence"]["observation"]
    if (connector != "local" and data["kind"] != fixture.POLICIES[connector].kind
            or origin["case_id"] != str(case_id) or origin["association_id"] != data["association_id"]
            or observation["id"] != data["observation_id"]):
        raise ValueError("Unexpected observation")
    return dict(record_id=record["id"], association_id=origin["association_id"], kind=data["kind"],
                observation_id=observation["id"], captured_at=observation["fields"].get("utc_timestamp"))


def _receipt(connector, source):
    if connector not in IDS or fixture.POLICIES[connector].direction not in ("sync", "outbound"):
        raise ValueError("Unexpected receipt")
    return dict(connection_id=connector, version=fixture.VERSION, proof="offline_fixture",
                permission=fixture.POLICIES[connector].permission, source=source,
                window=fixture.WINDOW, freshness="training_only", observation=fixture.observation(connector))


def validator(record, prior, package, defense, review):
    """Rebuild only inert, fixed local summaries and links to already validated observations."""
    try:
        connector = record["data"]["connection_id"]
        refs = record["references"]
        source = _source(connector, prior[refs[0]], package.snapshot.case.id) if refs else None
        if (record["kind"] == "integration_receipt" and len(refs) <= 1
                and encoded(record["data"]) == encoded(_receipt(connector, source))):
            return
    except (KeyError, TypeError, AttributeError, IndexError, ValueError, RecursionError):
        pass
    raise ValueError("Invalid integration receipt")


class _Store:
    def __init__(self, links):
        self.links = links
        self.scope = access.current(links.conn, links.owner_id, lock=True)
        self.pin = db.digest([str(value) for value in (self.scope.id, self.scope.owner,
                              self.scope.generation, links.case_id, links.access_revision)])
        self.rows = {row["connector"]: dict(row) for row in self.sql("""
            SELECT * FROM workbench_connections WHERE case_id=:case AND owner_id=:owner""").mappings()}

    def sql(self, statement, **params):
        return self.links.conn.execute(text(statement), {**self.links.scope, "pin": self.pin, **params})

    def state(self, connector):
        row = self.rows.get(connector)
        if row and row["scope_hash"] == self.pin:
            return row
        # An old workspace or grant can retain no usable consent or cursor.
        return dict(connector=connector, state="disabled", scope_hash=self.pin, position=0, pending=None,
                    consent_version=row["consent_version"]+1 if row else 0)

    def now(self):
        return self.sql("SELECT clock_timestamp()").scalar_one().astimezone(timezone.utc)

    def generation(self):
        return self.sql("""SELECT COALESCE(max(generation),0) FROM workbench_records
            WHERE case_id=:case""").scalar_one()

    def source(self, connector, identity):
        if identity is None:
            return None
        record = self.sql("""SELECT entry FROM workbench_records WHERE case_id=:case AND owner_id=:owner
            AND workspace_id=:space AND id=:id""", space=self.scope.id, id=UUID(identity)).scalar_one_or_none()
        _current(record is not None and record["id"] == identity)
        try:
            return _source(connector, record, self.links.case_id)
        except (KeyError, ValueError, TypeError):
            _current(False)

    def previous(self, operation, request, row):
        old = self.sql("""SELECT * FROM workbench_connection_ops WHERE case_id=:case AND owner_id=:owner
            AND operation_hash=:op""", op=operation).mappings().one_or_none()
        if old is not None:
            _current(old["scope_hash"] == self.pin and old["request_hash"] == request
                     and old["connector"] == row["connector"] and old["consent_version"] == row["consent_version"])
        return old

    def save(self, row, operation, request, outcome):
        connector = row["connector"]
        pending = row["pending"]
        self.sql("""INSERT INTO workbench_connections
            (case_id,owner_id,connector,scope_hash,consent_version,state,position,pending)
            VALUES (:case,:owner,:connector,:pin,:version,:state,:position,CAST(:pending AS jsonb))
            ON CONFLICT(case_id,owner_id,connector) DO UPDATE SET
              scope_hash=excluded.scope_hash,consent_version=excluded.consent_version,state=excluded.state,
              position=excluded.position,pending=excluded.pending""",
            connector=connector, version=row["consent_version"], state=row["state"], position=row["position"],
            pending=json.dumps(pending) if pending else None)
        self.sql("""INSERT INTO workbench_connection_ops
            (case_id,owner_id,operation_hash,request_hash,connector,scope_hash,consent_version,outcome,preview_id)
            VALUES (:case,:owner,:op,:request,:connector,:pin,:version,:outcome,:preview)""",
            op=operation, request=request, connector=connector, version=row["consent_version"], outcome=outcome,
            preview=UUID(pending["id"]) if pending and outcome == "preview" else None)
        self.rows[connector] = row

    def read(self, row, identity):
        _current(self.sql("""UPDATE workbench_inbox SET seen=true WHERE case_id=:case AND owner_id=:owner
            AND connector=:connector AND scope_hash=:pin AND consent_version=:version AND id=:id
            AND at>clock_timestamp()-interval '30 days'""", connector=row["connector"],
            version=row["consent_version"], id=identity).rowcount == 1)

    def view(self, outcome, preview=None):
        items = []
        for connector, policy in fixture.POLICIES.items():
            row = self.state(connector)
            items.append(dict(id=connector, label=policy.label, direction=policy.direction,
                              permission=policy.permission, state=row["state"], consent_version=row["consent_version"],
                              cursor=row["position"] if row["state"] == "enabled" else 0, manual=True, live=False))
        inbox = self.sql("""SELECT i.id,i.connector,i.at,i.seen FROM workbench_inbox i
            JOIN workbench_connections c USING(case_id,owner_id,connector,scope_hash,consent_version)
            WHERE i.case_id=:case AND i.owner_id=:owner AND i.scope_hash=:pin AND c.state='enabled'
            AND i.connector IN ('inbound','local') AND i.at>clock_timestamp()-interval '30 days'
            ORDER BY i.at DESC,i.id DESC LIMIT 50""").mappings()
        notifications = [dict(id=str(item["id"]), connection_id=item["connector"], status="ready",
                              received_at=item["at"].astimezone(timezone.utc).isoformat(), read=item["seen"])
                         for item in inbox]
        return dict(connections=items, inbox=notifications, outcome=outcome, preview=preview)

    def deliver(self, row, preview, publish, operation, request):
        connector = row["connector"]
        table = _JOURNALS[fixture.POLICIES[connector].direction]
        sequence = row["position"] + 1
        event = fixture.event_hash(connector, db.digest([self.pin, row["consent_version"]]), sequence)
        identity = UUID(preview["id"])
        inserted = self.sql(f"""INSERT INTO {table}
            (case_id,owner_id,id,connector,scope_hash,consent_version,event_hash)
            VALUES (:case,:owner,:id,:connector,:pin,:version,:event) ON CONFLICT DO NOTHING RETURNING id""",
            id=identity, connector=connector, version=row["consent_version"], event=event).scalar_one_or_none()
        _current(inserted == identity)
        if table != "workbench_inbox":
            _require(callable(publish))
            entry = dict(id=str(identity), kind="integration_receipt", generation=self.generation()+1,
                         case_revision=self.links.revision, created_at=self.now().isoformat(),
                         references=[preview["source_id"]] if preview["source_id"] else [],
                         data=_receipt(connector, preview["source"]))
            publish(self.links, entry, operation, request)
            saved = self.sql("""SELECT entry FROM workbench_records WHERE case_id=:case AND owner_id=:owner
                AND workspace_id=:space AND id=:id""", space=self.scope.id, id=identity).scalar_one_or_none()
            _current(saved is not None and encoded({k: v for k, v in saved.items() if k != "sha256"}) == encoded(entry))
        # Publication, independent delivery journal and cursor are committed together.
        _current(self.now() < datetime.fromisoformat(preview["expires_at"]))
        row["position"] = sequence


def _preview(store, row, binding):
    pending = row["pending"]
    connector = row["connector"]
    policy = fixture.POLICIES[connector]
    _current(row["state"] == "enabled" and pending and pending["binding"] == db.digest(binding)
             and pending["revision"] == store.links.revision and pending["generation"] == store.generation())
    source = store.source(connector, pending["source_id"])
    view = dict(id=pending["id"], connection_id=connector, expires_at=pending["expires_at"],
                owner_id=str(store.links.owner_id), case_id=str(store.links.case_id), workspace_id=str(store.scope.id),
                consent_version=row["consent_version"], scenario=pending["scenario"], permission=policy.permission,
                destination=fixture.identity(connector), fields=list(policy.fields), window=fixture.WINDOW,
                omissions=["original files", "credentials", "message text", "personal data", "external traffic"],
                limits=dict(fixture.LIMITS), cost_ceiling=0, proof="offline_fixture", source=source,
                source_id=pending["source_id"], sample=fixture.page(connector),
                retention=("Local status visible for 30 days under current consent."
                           if policy.direction in ("local", "inbound") else "Keep the offline receipt with the case."))
    approval = db.digest([fixture.VERSION, store.pin, row["position"], pending["revision"], pending["generation"],
                          pending["binding"], view])
    return dict(view, approval_digest=approval)


def _prior(store, row, binding, operation, request):
    old = store.previous(operation, request, row)
    if old is None:
        return None
    if old["preview_id"] is not None:
        _current(row["pending"] and row["pending"]["id"] == str(old["preview_id"]))
        view = _preview(store, row, binding)
        _current(view["approval_digest"] == row["pending"]["approval_digest"]
                 and store.now() < datetime.fromisoformat(view["expires_at"]))
        return store.view("preview", view)
    return store.view(old["outcome"])


def _change(row, action):
    target = _TRANSITIONS[action]
    _current(row["state"] != target and (target != "paused" or row["state"] == "enabled"))
    row.update(state=target, consent_version=row["consent_version"] + 1, pending=None)
    if target in ("disabled", "revoked"):
        row["position"] = 0
    return target


def _plan(store, row, payload, binding):
    row["pending"] = dict(id=str(uuid4()), expires_at=(store.now()+timedelta(minutes=2)).isoformat(),
                          binding=db.digest(binding), scenario=payload["scenario"], source_id=payload.get("source_id"),
                          revision=payload["expected_revision"], generation=payload["expected_generation"])
    preview = _preview(store, row, binding)
    row["pending"]["approval_digest"] = preview["approval_digest"]
    return preview


def _confirmed(store, row, payload, binding):
    _current(row["state"] == "enabled" and row["consent_version"] == payload["consent_version"]
             and row["pending"] and row["pending"]["id"] == payload["id"])
    preview = _preview(store, row, binding)
    _current(preview["approval_digest"] == payload["approval_digest"] == row["pending"]["approval_digest"])
    return preview


def execute(transaction, binding, key, action, payload, *, connection_id=None, publish=None):
    """All writes use an owner transaction with current case and grant locks and a release check."""
    operation, request = _arguments(binding, key, action, payload, connection_id)
    with transaction(write=action != "status") as links:
        store = _Store(links)
        if action == "status":
            return store.view("status")
        row = store.state(connection_id)
        if previous := _prior(store, row, binding, operation, request):
            return previous
        _current(payload["consent_version"] == row["consent_version"])
        if action in _TRANSITIONS:
            outcome = _change(row, action)
            store.save(row, operation, request, outcome)
            return store.view(outcome)
        _current(row["state"] == "enabled")
        if action == "read":
            store.read(row, UUID(payload["id"]))
            store.save(row, operation, request, "read")
            return store.view("read")
        if action == "preview":
            preview = _plan(store, row, payload, binding)
            store.save(row, operation, request, "preview")
            return store.view("preview", preview)
        preview = _confirmed(store, row, payload, binding)
        started = store.now()
        if started >= datetime.fromisoformat(preview["expires_at"]):
            row["pending"] = None
            store.save(row, operation, request, "expired")
            return store.view("expired")
        position = row["position"]

    # The scripted peer has no persistent side effect. Do not hold a grant
    # lock while awaiting a reply. Re-read every authority before delivery.
    reply = _PEER.respond(preview, position)
    with transaction(write=True) as links:
        store = _Store(links)
        row = store.state(connection_id)
        if previous := _prior(store, row, binding, operation, request):
            return previous
        _current(_confirmed(store, row, payload, binding) == preview and row["position"] == position)
        now = store.now()
        if not started <= now < min(started + timedelta(seconds=fixture.LIMITS["seconds"]),
                                    datetime.fromisoformat(preview["expires_at"])):
            outcome = "late"
        else:
            outcome = _PEER.verify(preview, position, reply)
        if outcome == "success":
            store.deliver(row, preview, publish, operation, request)
            _current(started <= store.now() < started + timedelta(seconds=fixture.LIMITS["seconds"]))
        row["pending"] = None
        store.save(row, operation, request, outcome)
        return store.view(outcome)
