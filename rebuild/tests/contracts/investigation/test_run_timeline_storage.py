"""Synthetic SQL-shape/authority tests; never acquire a database connection."""
from datetime import datetime, timezone
import json
import traceback
import unittest
from uuid import UUID

from services.api.runs.timeline_storage import (
    AUTHORITY_SQL, PAGE_SQL, RunTimelineStorageError, bind_run_timeline_storage,
)
from services.api.streams import PrincipalContext


RUN, PRINCIPAL, OTHER = UUID(int=41), UUID(int=42), UUID(int=43)
TOKEN = "a" * 64
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def row(sequence=1, watermark=2, **changes):
    value = dict(page_run_id=RUN, next_event_sequence=watermark, run_id=RUN,
                 schema_version=1, sequence=sequence, type="queued", attempt_id=None,
                 occurred_at=NOW)
    value.update(changes)
    return value


def empty(watermark=1):
    return dict(page_run_id=RUN, next_event_sequence=watermark,
                **{name:None for name in ("run_id","schema_version","sequence","type","attempt_id","occurred_at")})


class Result:
    def __init__(self, connection, value, is_page=False):
        self.connection=connection;self.value=value;self.is_page=is_page;self.closed=0
    def scalar_one_or_none(self): return self.value
    def mappings(self): return self
    def fetchmany(self, count):
        self.connection.fetch_counts.append(count)
        return self.value
    def close(self):
        self.closed+=1
        if self.connection.on_close is not None: self.connection.on_close(self)
        if self.is_page and self.connection.close_page_failure: raise RuntimeError("PRIVATE_CLOSE")


class Connection:
    def __init__(self, rows=None, authorities=(PRINCIPAL,PRINCIPAL)):
        self.rows=[row()] if rows is None else rows
        self.authorities=iter(authorities);self.calls=[];self.results=[];self.fetch_counts=[]
        self.isolation="READ COMMITTED";self.page_failure=False;self.close_page_failure=False
        self.closed=False;self.invalidated=False;self.isolation_calls=0;self.on_close=None
    def get_isolation_level(self):
        self.isolation_calls+=1
        return self.isolation
    def execute(self, sql, parameters):
        query=str(sql);self.calls.append((query,dict(parameters)))
        if query==AUTHORITY_SQL:
            result=Result(self,next(self.authorities))
        elif query==PAGE_SQL:
            if self.page_failure: raise RuntimeError("PRIVATE_QUERY")
            result=Result(self,self.rows,True)
        else: raise AssertionError("Unexpected SQL")
        self.results.append(result)
        return result
    def commit(self): raise AssertionError("Connection lifetime is caller owned")
    rollback=close=begin=commit


def bind(connection, principal=None, run=RUN):
    return bind_run_timeline_storage(connection, principal or PrincipalContext(PRINCIPAL,TOKEN),run)


class TimelineStorageProof(unittest.TestCase):
    def refusal(self, code, callback):
        with self.assertRaises(RunTimelineStorageError) as caught: callback()
        error=caught.exception
        self.assertEqual(error.code,code)
        self.assertIsNone(error.__context__);self.assertIsNone(error.__cause__)
        self.assertNotIn("PRIVATE",str(error)+repr(error)+json.dumps(error.__dict__)+
                         "".join(traceback.format_exception(error)))

    def test_01_metadata_query_is_bounded_parameterized_and_payload_free(self):
        connection=Connection([row(1,4),row(2,4,type="succeeded"),row(3,4,type="cleanup_unresolved")])
        result=bind(connection)(limit=2)
        self.assertEqual([query for query,_ in connection.calls],[AUTHORITY_SQL,PAGE_SQL,AUTHORITY_SQL])
        for _,parameters in connection.calls:
            self.assertEqual((parameters["principal"],parameters["token"],parameters["run"]),(PRINCIPAL,TOKEN,RUN))
        self.assertEqual(connection.calls[1][1]["take"],3)
        self.assertEqual(connection.fetch_counts,[4])
        normalized=" ".join(PAGE_SQL.lower().split())
        for denied in ("payload","scope_snapshot","select *","r.*","e.*"):
            self.assertNotIn(denied,normalized)
        self.assertIn("order by sequence limit :take",normalized)
        self.assertIn("left join lateral",normalized)
        self.assertNotIn(TOKEN,PAGE_SQL)
        self.assertEqual(tuple(e.sequence for e in result.entries),(1,2))
        self.assertTrue(result.has_more and result.partial)
        self.assertTrue(result.entries[1].terminal_looking_label)
        self.assertNotIn("payload",result.canonical_json())
        self.assertTrue(all(item.closed==1 for item in connection.results))

    def test_02_denied_missing_or_rotated_token_and_grant_never_query_events(self):
        for value in (None,OTHER,True,"PRIVATE_PRINCIPAL"):
            connection=Connection(authorities=(value,))
            self.refusal("forbidden",bind(connection))
            self.assertEqual(len(connection.calls),1)
            self.assertTrue(all(item.closed==1 for item in connection.results))
        connection=Connection([])
        self.refusal("forbidden",bind(connection)) # gate revoked between statements
        self.assertEqual(len(connection.calls),2)

    def test_03_revocation_after_page_discards_projection(self):
        connection=Connection(authorities=(PRINCIPAL,None))
        self.refusal("forbidden",bind(connection))
        self.assertEqual(len(connection.calls),3)
        self.assertTrue(all(item.closed==1 for item in connection.results))

    def test_04_authorized_empty_window_and_cursor_ahead_are_distinct(self):
        connection=Connection([empty()])
        result=bind(connection)()
        self.assertEqual(result.entries,());self.assertEqual(result.next_after,0)
        self.assertEqual(result.authority,"supplied_metadata_only")
        result=bind(Connection([empty(4)]))(after_sequence=3)
        self.assertTrue(result.partial)
        self.refusal("cursor_ahead",lambda:bind(Connection([empty(4)]))(after_sequence=4))
        self.refusal("cursor_ahead",lambda:bind(Connection([empty()]))(after_sequence=99))

    def test_05_cross_run_duplicate_gap_and_malformed_gate_refuse(self):
        cases=[[row(run_id=OTHER)],[row(page_run_id=OTHER)],[row(schema_version=True)],
               [row(sequence=True)],[row(type="PRIVATE_TYPE")],[row(occurred_at=None)],
               [row(1,4),row(1,4)],[row(1,4),row(3,4)],
               [row(1,3)],[empty(4)],[row(next_event_sequence=True)],
               [row(1,4),row(2,5)],[row(extra="PRIVATE_EXTRA")],
               [row(1,4),row(2,4),row(3,4),row(4,5)]]
        for rows in cases:
            connection=Connection(rows)
            self.refusal("reader_failed",lambda:bind(connection)(limit=2))
            self.assertTrue(all(item.closed==1 for item in connection.results))

    def test_06_current_context_is_snapshotted_and_invalid_context_refuses(self):
        principal=PrincipalContext(UUID(int=PRINCIPAL.int),TOKEN)
        run=UUID(int=RUN.int);connection=Connection()
        capability=bind(connection,principal,run)
        object.__setattr__(principal.principal_id,'int',OTHER.int)
        object.__setattr__(principal,'token_digest','b'*64)
        object.__setattr__(run,'int',OTHER.int)
        capability()
        self.assertEqual(connection.calls[0][1],{'principal':PRINCIPAL,'token':TOKEN,'run':RUN})
        for value in (None,object(),{"principal_id":PRINCIPAL,"token_digest":TOKEN}):
            self.refusal("invalid_context",lambda value=value:bind_run_timeline_storage(Connection(),value,RUN))
        self.refusal("invalid_context",lambda:bind(Connection(),run=str(RUN)))

    def test_07_bounds_and_read_committed_refusal_precede_event_query(self):
        for key,value in (("limit",True),("limit",101),("after_sequence",-1),("after_sequence",2**63)):
            connection=Connection()
            self.refusal("invalid_window",lambda key=key,value=value:bind(connection)(**{key:value}))
            self.assertEqual(connection.calls,[])
        connection=Connection();connection.isolation="REPEATABLE READ"
        self.refusal("forbidden",bind(connection));self.assertEqual(connection.calls,[])

    def test_08_query_and_result_cleanup_failure_have_fixed_no_result_errors(self):
        for attribute in ('page_failure','close_page_failure'):
            connection=Connection();setattr(connection,attribute,True)
            self.refusal("reader_failed",bind(connection))
            self.assertTrue(all(item.closed==1 for item in connection.results))

    def test_09_dead_or_ambiguous_connection_refuses_before_isolation_or_sql(self):
        for attribute,value in (('invalidated',True),('closed',True),('invalidated',None),
                                ('closed',0),('invalidated',0)):
            connection=Connection();setattr(connection,attribute,value)
            self.refusal('forbidden',bind(connection))
            self.assertEqual(connection.isolation_calls,0)
            self.assertEqual(connection.calls,[])

    def test_10_invalidation_between_each_guarded_stage_never_reconnects(self):
        for stage in ('isolation','authority','page'):
            connection=Connection()
            if stage=='isolation':
                def isolation():
                    connection.isolation_calls+=1
                    connection.invalidated=True
                    return 'READ COMMITTED'
                connection.get_isolation_level=isolation
            else:
                def invalidate(result):
                    if result.is_page is (stage=='page'): connection.invalidated=True
                connection.on_close=invalidate
            self.refusal('forbidden',bind(connection))
            expected=[] if stage=='isolation' else [AUTHORITY_SQL] if stage=='authority' else [AUTHORITY_SQL,PAGE_SQL]
            self.assertEqual([query for query,_ in connection.calls],expected)
            self.assertEqual(connection.isolation_calls,1)
            self.assertTrue(all(result.closed==1 for result in connection.results))


if __name__ == '__main__': unittest.main()
