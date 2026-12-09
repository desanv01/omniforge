"""Opt-in owned SQLite routing metadata, borrowed connection, no default mount."""
import os
from pathlib import Path
import sqlite3
import stat

from adapters.models.routing_attempt_accounting import Snapshot, restore, usage


class CheckpointStorageError(RuntimeError):
    def __init__(self):
        super().__init__("Routing checkpoint scope or commit unavailable; retain unknown state.")


def require(value):
    if value is not True:
        raise CheckpointStorageError()


class SQLiteRoutingCheckpoint:
    """Single synchronous custodian. Caller owns root, connection and fresh scope.

    Unknown commit poisons this adapter permanently. Closing the borrowed
    connection and authoritative restart reconciliation remain app-owned.
    """
    def __init__(self, connection, *, root, baseline, round_number, current_scope):
        require(type(connection) is sqlite3.Connection and type(baseline) is Snapshot
                and type(round_number) is int and 1 <= round_number <= 16 and callable(current_scope))
        require(not baseline.records or baseline.records[-1].round < round_number)
        require(not any(row.status == "pending" for row in baseline.records))
        self.connection, self.baseline, self.round_number = connection, baseline, round_number
        self.scope, self.unknown, self.busy = current_scope, False, False
        self.root = Path(root).absolute()
        require(not self.root.is_symlink() and self.root.is_dir())
        self.root = self.root.resolve(strict=True)
        require(not connection.in_transaction)
        databases = connection.execute("pragma database_list").fetchall()
        require(len(databases) == 1 and databases[0][1] == "main" and bool(databases[0][2]))
        self.path = Path(databases[0][2]).absolute()
        require(not self.path.is_symlink() and self.path.resolve(strict=True).parent == self.root)
        self.stamps = self._stamps()
        self._current()
        connection.execute("pragma busy_timeout=100")
        connection.execute("pragma synchronous=FULL")
        require(connection.execute("pragma synchronous").fetchone()[0] == 2)
        self.key = (str(baseline.run_id), baseline.revision, round_number)
        self.seed = baseline.model_dump_json().encode()
        require(len(self.seed) <= 65536)

    def _stamps(self):
        values = []
        for path, directory in ((self.root, True), (self.path, False)):
            info = path.stat(follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            if os.name == "posix":
                require(info.st_uid == os.geteuid() and not info.st_mode & 0o022)
            values.append((info.st_dev, info.st_ino))
        return tuple(values)

    def _current(self):
        require(not self.unknown and self.scope(self.baseline.run_id, self.baseline.revision, self.round_number) is True)
        require(self._stamps() == self.stamps)
        databases = self.connection.execute("pragma database_list").fetchall()
        require(len(databases) == 1 and Path(databases[0][2]).absolute() == self.path)

    def _decode(self, raw):
        value = restore(raw, run_id=self.baseline.run_id, revision=self.baseline.revision)
        require(value.model_dump_json().encode() == raw and value.budget == self.baseline.budget
                and value.profiles == self.baseline.profiles)
        require(all(row.round <= self.round_number for row in value.records))
        return value

    def _row(self):
        row = self.connection.execute("select substr(seed,1,65537),substr(value,1,65537),length(seed),length(value) "
            "from routing_attempt_checkpoints where run_id=? and revision=? and round_number=?", self.key).fetchone()
        require(row is not None and row[0] == self.seed and row[2] <= 65536 and row[3] <= 65536)
        self._decode(row[1])
        return row[1]

    def _transaction(self, operation, *, verify=None):
        require(not self.busy and not self.unknown and not self.connection.in_transaction)
        self.busy = True
        try:
            self._current()
            self.connection.execute("begin immediate")
            self.connection.execute("savepoint routing_checkpoint_custody")
            self._current()
            result = operation()
            self._current()
            require(self.connection.in_transaction)
            # Rollback/rebegin loses this savepoint even when in_transaction
            # becomes true again. No callback runs between witness and commit.
            self.connection.execute("release savepoint routing_checkpoint_custody")
            if verify is not None:
                require(verify() == result)
            self.connection.commit()
            self._current()  # failed post-commit freshness is deliberately ambiguous
            require(not self.connection.in_transaction)
            if verify is not None:
                require(verify() == result)
            return result
        except BaseException as error:
            self.unknown = True
            if self.connection.in_transaction:
                try:
                    self.connection.rollback()
                except BaseException:
                    pass
            if not isinstance(error, Exception):
                raise
            raise CheckpointStorageError() from None
        finally:
            self.busy = False

    def create(self):
        """Explicit one-time provisioning; existing operation/round refuses reuse."""
        def operation():
            self.connection.execute("create table if not exists routing_attempt_checkpoints "
                "(run_id text not null, revision integer not null, round_number integer not null, "
                "seed blob not null, value blob not null, primary key(run_id,revision,round_number))")
            self.connection.execute("insert into routing_attempt_checkpoints values(?,?,?,?,?)", (*self.key, self.seed, self.seed))
            return self.seed
        return self._transaction(operation, verify=self._row)

    def read(self):
        return self._transaction(self._row, verify=self._row)

    def __call__(self, expected, replacement, *, exclusive):
        require(type(exclusive) is bool)
        old, new = self._decode(expected), self._decode(replacement)
        require(new.records and new.records[-1].round == self.round_number)
        if exclusive:
            require(len(new.records) == len(old.records) + 1 and new.records[:-1] == old.records
                    and new.records[-1].status == "pending")
            total = usage(new)
            require(total.calls <= new.budget.calls and total.charged_input <= new.budget.input_tokens
                    and total.charged_output <= new.budget.output_tokens)
        else:
            require(new.records[-1].status == "final")
            if len(new.records) == len(old.records) + 1:
                require(new.records[:-1] == old.records and not new.records[-1].dispatched)
            elif old != new:
                require(len(new.records) == len(old.records))
                require(old.records[:-1] == new.records[:-1] and old.records[-1].status == "pending")
                before, after = old.records[-1], new.records[-1]
                require(all(getattr(before, name) == getattr(after, name) for name in
                            ("round", "ordinal", "role", "profile_id", "revision", "dispatched", "reserved_input", "reserved_output")))
                require(after.charged_input >= before.charged_input and after.charged_output >= before.charged_output)
        def operation():
            current = self._row()
            require(current == expected if exclusive else current in (expected, replacement))
            if current != replacement:
                self.connection.execute("update routing_attempt_checkpoints set value=? "
                    "where run_id=? and revision=? and round_number=? and value=?", (replacement, *self.key, expected))
                require(self.connection.execute("select changes()").fetchone()[0] == 1)
            return replacement
        return self._transaction(operation, verify=self._row)
