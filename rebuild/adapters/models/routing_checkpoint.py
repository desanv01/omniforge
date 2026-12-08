"""Opt-in app-owned CAS acknowledgement over canonical accounting snapshots.

The trusted commit port must atomically compare expected bytes or recognize exact
settled replay, durably commit replacement and return those exact bytes AFTER
commit. exclusive=True forbids equal-replacement replay for new pending claims.
No storage implementation, provider authority or crash-retry permission here.
"""
from adapters.models.routing_attempt_accounting import Snapshot, admission, reconcile, require, usage


class RoutingCheckpoint:
    def __init__(self, snapshot, *, round_number, commit):
        require(type(snapshot) is Snapshot and callable(commit)
                and type(round_number) is int and 1 <= round_number <= 16)
        require(not any(row.round >= round_number for row in snapshot.records))
        require(admission(snapshot, elapsed_seconds=0, canceled=False).reason == "ready")
        self.snapshot = snapshot
        self.round_number, self.commit = round_number, commit
        self.unknown = self.busy = False

    def __call__(self, result):
        require(not self.unknown and not self.busy)
        self.busy = True
        try:
            candidate = reconcile(self.snapshot, run_id=self.snapshot.run_id, revision=self.snapshot.revision,
                                  round_number=self.round_number, result=result)
            if candidate.records[-1].status == "pending":
                require(len(candidate.records) > len(self.snapshot.records))
                total = usage(candidate)
                require(total.calls <= candidate.budget.calls and total.charged_input <= candidate.budget.input_tokens
                        and total.charged_output <= candidate.budget.output_tokens)
            expected = self.snapshot.model_dump_json().encode()
            replacement = candidate.model_dump_json().encode()
            require(len(expected) <= 65536 and len(replacement) <= 65536)
            acknowledged = self.commit(expected, replacement, exclusive=candidate.records[-1].status == "pending")
            require(type(acknowledged) is bytes and acknowledged == replacement)
            self.snapshot = candidate
            return True
        except BaseException:
            self.unknown = True  # includes failed CAS/commit then lost ack/control
            raise
        finally:
            self.busy = False
