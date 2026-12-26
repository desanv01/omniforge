"""Read-only inventory of frozen synthetic sources. No connection discovery or DDL."""
import ast
from hashlib import sha256
import json
from pathlib import Path
import re

_ROOT = Path(__file__).resolve().parents[2]
_HISTORY = {
    "db/schema.sql": "609efc56192b217e8ba8be35d59003c4c57638c228af1116d7f04becd522b20b",
    "db/commands.go": "2fd0f6713c5bfe2b0ffb408070d226aa952216c68f1517a8f5852f516f588668",
    "db/llm_usage.go": "7f5917970e04189f86ee0311c5563e30737ea6fcb73a533ad839471408cef86a",
}
_CORE = "d66b8b90b4cfbeb0c8bd4f416d2ed45a2b87528d56c62a7a72fef5fef1235980"
_TRAFFIC = "59c8c6909a657471b719c696dd800e0276a457f420309838b0761154dae531b0"
CONDITIONAL = frozenset({"llm_usage", "llm_records"})
# Policy codes are field dispositions, never a claim that archival has succeeded.
POLICIES = {
    "identity": ("converted", "row_identity", "compare_scoped_key"),
    "time": ("converted", "row_time", "compare_offset_and_instant"),
    "reference": ("converted", "finding_context", "resolve_or_block"),
    "case": ("converted", "synthetic_projection", "validate_case_and_compare_original"),
    "authority": ("excluded", "active_authority", "verify_absence"),
    "reentry": ("excluded", "restricted_reference", "count_only_and_require_fresh_setup"),
    "sensitive": ("unsupported", "inseparable_or_unreviewed", "stop_before_read"),
    "history": ("unsupported", "inert_archive_required", "require_authorized_original_and_reopen"),
    "derived": ("excluded", "derived_index", "rebuild_from_verified_originals"),
}
_AUTHORITY = set("""
    main_sessions scheduler_state agent_triggers mcp_servers tools agent_visibility
    agent_skill_visibility intercept_pending notification_channels principals case_grants
    idempotency run_outbox run_scheduler_submissions run_cancel_targets owner_oidc_state
    workbench_connections workbench_connection_ops workbench_outbox workbench_ide_leases
    workbench_index_requests
""".split())
_SENSITIVE = set("""
    settings llm_profiles security_sources llm_records agent_prompt_vars server_logs
    exchanges exchange_bodies blob_refs traffic_evidence_snapshots provider_profile_versions
    provider_enrollments
""".split())


def _policy(table, field):
    if table == "defensive_cases":
        return {"id": "identity", "finding_id": "reference", "created_at": "time", "payload": "case"}[field]
    if field in {"credential_ref", "api_key_hint", "llm_profile_id", "active_llm_profile_id"}:
        return "reentry"
    if table in _AUTHORITY or field in {
        "auth", "api_key", "secret_cipher", "token_hash", "enabled", "queued", "queue_mode",
        "grant_id", "lease_id", "approval_digest", "proof", "can_write", "session_id",
        "token", "session_hash", "capability_hash", "credential_hash", "recovery_proof_hash",
    }:
        return "authority"
    if table == "ex_fts":
        return "derived"
    if table in _SENSITIVE or field in {"config", "env", "options", "operations", "snapshot"}:
        return "sensitive"
    return "history"


def _read(path, pin):
    source = (_ROOT.parent / path).read_text("utf-8")
    if sha256(source.encode()).hexdigest() != pin:
        raise ValueError("declaration_drift")
    return source


# Deliberately limited to the pinned declarations. Do not accept SQL as input.
_FIELD = re.compile(
    r"(?:^|,|\bADD COLUMN (?:IF NOT EXISTS )?)\s*([a-z_]\w*)\s+"
    r"(BIGSERIAL|BIGINT|INT|INTEGER|TEXT|TIMESTAMPTZ|JSONB|CIDR|BOOLEAN|DOUBLE PRECISION|"
    r"UUID|BYTEA|CHAR\(\d+\)|SMALLINT|BLOB|REAL|TSVECTOR|VARCHAR\(\d+\))(\[\])?(?=\s|,|\)|$)", re.I)
_TYPE = {"int": "integer", "bigserial": "bigint", "timestamptz": "timestamp with time zone"}


def _declarations(sql):
    tables = {}
    for match in re.finditer(r"\b(CREATE|ALTER) TABLE (?:IF NOT EXISTS )?(?:public\.)?(\w+)\s*([^;]+)", sql):
        action, name, body = match.groups()
        if action == "CREATE":
            tables[name] = {}
            body = body.strip()[1:]
        elif "ADD COLUMN" not in body:
            continue
        for field, sql_type, array in _FIELD.findall(body):
            kind = sql_type.lower()
            if kind.startswith("varchar("):
                kind = kind.replace("varchar(", "character varying(")
            elif kind.startswith("char("):
                kind = kind.replace("char(", "character(")
            tables[name][field] = _TYPE.get(kind, kind) + array
    return tables


def _types(store, migration):
    if store == "history":
        raw = "\n".join(_read(path, pin) for path, pin in _HISTORY.items())
        tables = _declarations(re.sub(r"--.*", "", raw))
        if len(tables) != 64:
            raise ValueError("history_declaration")
    elif store == "traffic":
        text = _read("traffic/traffic.go", _TRAFFIC)
        tables = _declarations(text.split("const indexSchema = ", 1)[1].split("// ftsSchema", 1)[0])
        tables["ex_fts"] = {"content": ""}
    elif store == "core":
        paths = sorted((_ROOT / "migrations/versions").glob("00*.py"))
        scripts = [path.read_text("utf-8") for path in paths]
        versions = [path.stem for path in paths]
        if sha256("".join(scripts).encode()).hexdigest() != _CORE or migration not in versions:
            raise ValueError("core_declaration")
        # The SQL in each literal ends at its quote even if the semicolon was omitted.
        tables = _declarations(";".join(
            node.value for script in scripts[:versions.index(migration) + 1]
            for node in ast.walk(ast.parse(script))
            if isinstance(node, ast.Constant) and isinstance(node.value, str)))
        tables["alembic_version"] = {"version_num": "character varying(32)"}
    else:
        raise ValueError("unknown_store")
    return tables


def field_register(store, migration=None):
    return {table: {field: _policy(table, field) for field in fields}
            for table, fields in _types(store, migration).items()}


def history_register():
    return field_register("history")


# Each query returns [schema, owner relation, object name, ...definition].
# Never return source rows or mutable sequence values. Internal FK triggers have
# unstable names and are represented by their constraint definitions.
_RELATIONS = """
    FROM pg_catalog.pg_class c JOIN ns n ON n.oid=c.relnamespace
"""
_QUERIES = {
    "schemas": "SELECT nspname, '', '', true FROM ns",
    "tables": """SELECT n.nspname,c.relname,'',c.relkind::text,c.relpersistence::text,
                c.relrowsecurity,c.relforcerowsecurity""" + _RELATIONS + "WHERE c.relkind IN ('r','p','f')",
    "columns": """SELECT n.nspname,c.relname,a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),
                a.attnum,NOT a.attnotnull,pg_catalog.pg_get_expr(d.adbin,d.adrelid),
                a.attidentity::text,a.attgenerated::text""" + _RELATIONS + """
                JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
                LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
                WHERE a.attnum>0 AND NOT a.attisdropped AND c.relkind IN ('r','p','f','v','m')""",
    "constraints": """SELECT n.nspname,c.relname,k.conname,k.contype::text,k.convalidated,
                pg_catalog.pg_get_constraintdef(k.oid)""" + _RELATIONS + """
                JOIN pg_catalog.pg_constraint k ON k.conrelid=c.oid""",
    "indexes": """SELECT n.nspname,c.relname,i.relname,pg_catalog.pg_get_indexdef(x.indexrelid),
                x.indisvalid,x.indisready""" + _RELATIONS + """
                JOIN pg_catalog.pg_index x ON x.indrelid=c.oid
                JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid""",
    "sequences": """SELECT n.nspname,c.relname,'',pg_catalog.format_type(s.seqtypid,NULL),
                s.seqstart,s.seqincrement,s.seqmin,s.seqmax,s.seqcache,s.seqcycle,
                pg_catalog.pg_describe_object(d.refclassid,d.refobjid,d.refobjsubid)""" + _RELATIONS + """
                JOIN pg_catalog.pg_sequence s ON s.seqrelid=c.oid
                LEFT JOIN pg_catalog.pg_depend d ON d.objid=c.oid AND d.classid='pg_catalog.pg_class'::regclass
                AND d.deptype IN ('a','i')""",
    "views": """SELECT n.nspname,c.relname,'',c.relkind::text,pg_catalog.pg_get_viewdef(c.oid)"""
             + _RELATIONS + "WHERE c.relkind IN ('v','m')",
    "triggers": """SELECT n.nspname,c.relname,t.tgname,t.tgenabled::text,
                pg_catalog.pg_get_triggerdef(t.oid)""" + _RELATIONS + """
                JOIN pg_catalog.pg_trigger t ON t.tgrelid=c.oid WHERE NOT t.tgisinternal""",
    "routines": """SELECT n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),
                p.prokind::text,CASE WHEN p.prokind!='a' THEN pg_catalog.pg_get_functiondef(p.oid) END
                FROM pg_catalog.pg_proc p JOIN ns n ON n.oid=p.pronamespace""",
}


def _snapshot(engine, store, version, migration):
    return dict(engine=engine, store=store, version=version, migration=migration,
                objects={name: [] for name in _QUERIES})


def postgres_snapshot(connection, *, store):
    """Default psycopg tuple rows. Caller owns the read-only consistent transaction."""
    if store not in {"history", "core"}:
        raise ValueError("unknown_store")
    with connection.cursor() as cursor:
        cursor.execute("""SELECT current_setting('transaction_read_only'),
                        current_setting('transaction_isolation'),current_setting('server_version_num')""")
        readonly, isolation, version = cursor.fetchone()
        if readonly != "on" or isolation not in {"repeatable read", "serializable"}:
            raise ValueError("snapshot_not_frozen")
        result = _snapshot("postgresql", store, version, None)
        for name, query in _QUERIES.items():
            cursor.execute("""WITH ns AS (SELECT oid,nspname FROM pg_catalog.pg_namespace
                            WHERE nspname !~ '^pg_' AND nspname <> 'information_schema') """
                           + query + " ORDER BY 1,2,3")
            result["objects"][name] = [list(row) for row in cursor.fetchall()]
        if store == "core":
            if not any(row[:4] == ["public", "alembic_version", "", "r"]
                       for row in result["objects"]["tables"]):
                raise ValueError("core_version_missing")
            cursor.execute("SELECT version_num FROM ONLY public.alembic_version LIMIT 2")
            versions = cursor.fetchall()
            if len(versions) != 1:
                raise ValueError("core_version_ambiguous")
            result["migration"] = versions[0][0]
        return result


def sqlite_snapshot(connection):
    """Caller supplies a query_only transaction on an isolated, settled copy."""
    if not connection.in_transaction or connection.execute("PRAGMA query_only").fetchone()[0] != 1:
        raise ValueError("snapshot_not_frozen")
    if len(connection.execute("PRAGMA database_list").fetchall()) != 1:
        raise ValueError("unexpected_sqlite_store")
    version = connection.execute("SELECT sqlite_version()").fetchone()[0]
    result = _snapshot("sqlite", "traffic", version, connection.execute("PRAGMA user_version").fetchone()[0])
    objects = result["objects"]
    objects["schemas"].append(["main", "", "", True])
    for kind, name, table, sql in connection.execute(
            "SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name"):
        group = {"index": "indexes", "table": "tables", "view": "views", "trigger": "triggers"}[kind]
        objects[group].append(["main", table, "" if kind in {"table", "view"} else name, sql])
        # No PRAGMAs on unknown or virtual tables. sqlite_schema still binds their SQL.
        if kind != "table" or table not in {"exchanges", "exchange_bodies", "blob_refs"}:
            continue
        for cid, field, typ, required, default, pk, hidden in connection.execute(
                "SELECT * FROM pragma_table_xinfo(?, 'main')", (table,)):
            objects["columns"].append(["main", table, field, typ.lower(), cid, not required, default, pk, hidden])
        for row in connection.execute("SELECT * FROM pragma_foreign_key_list(?, 'main')", (table,)):
            objects["constraints"].append(["main", table, f"{row[0]}:{row[1]}", *row[2:]])
    return result


def _index(snapshot):
    if set(snapshot) != {"engine", "store", "version", "migration", "objects"} or set(snapshot["objects"]) != set(_QUERIES):
        raise ValueError("partial_snapshot")
    index = {}
    for group, rows in snapshot["objects"].items():
        index[group] = {}
        for row in rows:
            key = tuple(row[:3])
            if len(row) < 4 or any(type(part) is not str for part in key) or key in index[group]:
                raise ValueError("ambiguous_object")
            index[group][key] = row[3:]
    return index


def assert_declarations(snapshot):
    """Independently check code table and field identities/types on a trusted DDL baseline."""
    index = _index(snapshot)
    store = snapshot["store"]
    types = _types(store, snapshot["migration"])
    traffic = store == "traffic"
    schema = "main" if traffic else "public"
    if (snapshot["engine"] != ("sqlite" if traffic else "postgresql")
            or set(index["schemas"]) != {(schema, "", "")}
            or traffic and snapshot["migration"] != 0):
        raise ValueError("schema_drift")
    actual = {table for _, table, _ in index["tables"]}
    expected = set(types)
    if traffic:
        if "ex_fts" in actual:
            expected.update({"ex_fts_data", "ex_fts_idx", "ex_fts_docsize", "ex_fts_config"})
        else:
            expected.remove("ex_fts")
        del types["ex_fts"]
    elif store == "history":
        expected -= CONDITIONAL - actual
    if actual != expected or set(index["tables"]) != {(schema, table, "") for table in expected}:
        raise ValueError("table_drift")
    columns = {(schema, table, field): kind for table, fields in types.items()
               if table in actual for field, kind in fields.items()}
    if {key: value[0] for key, value in index["columns"].items()} != columns:
        raise ValueError("column_drift")
    return {"tables": len(actual), "columns": len(columns), "conditional": sorted(actual & (CONDITIONAL | {"ex_fts"}))}


def compare_schema(expected, actual):
    """Use a separately initialized pinned baseline. Return counts only."""
    static = assert_declarations(expected)
    left, right = _index(expected), _index(actual)
    matches = all(json.dumps(expected[key]) == json.dumps(actual[key])
                  for key in ("engine", "store", "version", "migration"))
    counts = {}
    for group, items in left.items():
        other = right[group]
        missing, extra = items.keys() - other.keys(), other.keys() - items.keys()
        changed = sum(json.dumps(items[key]) != json.dumps(other[key]) for key in items.keys() & other.keys())
        # Shape-equivalent replacements are candidates only, never an automatic rename.
        removed = {json.dumps(items[key]) for key in missing}
        possible_renames = sum(json.dumps(other[key]) in removed for key in extra)
        counts[group] = dict(missing=len(missing), additional=len(extra), changed=changed,
                             possible_renames=possible_renames)
        matches &= not (missing or extra or changed)
    return dict(matches=matches, counts=counts, expected=static,
                conditional_present=len({row[1] for row in right["tables"]} & (CONDITIONAL | {"ex_fts"})))
