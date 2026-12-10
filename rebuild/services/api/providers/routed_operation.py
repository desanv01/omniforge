"""Detached default-off server composition. No HTTP/default app mounting."""
from dataclasses import dataclass, field, replace
from pathlib import Path
import sqlite3
import math
import time

from adapters.models.contracts import ReadOnlyContext, Usage
from adapters.models.routing_attempt_accounting import Snapshot, admission, reconcile, usage
from adapters.models.routing_checkpoint import RoutingCheckpoint
from adapters.models.routing_gateway import GatewayResult, RoutingGateway
from services.api.providers.routing_checkpoint_sqlite import SQLiteRoutingCheckpoint


@dataclass(frozen=True)
class AdmittedRouteOperation:
    """Produced ONLY by a trusted server admission port, never request binding.

    Snapshot.run_id is the server operation identity; context.case_id is distinct.
    Current case/profile grants remain the existing context authority closure.
    """
    snapshot: Snapshot
    context: ReadOnlyContext = field(repr=False)
    round_number: int
    role: str
    root: Path = field(repr=False)


@dataclass(frozen=True)
class RoutedOperationReceipt:
    disposition: str
    canonical_usage: Usage | None
    canonical_snapshot: Snapshot | None = field(default=None, repr=False)
    gateway_result: GatewayResult | None = field(default=None, repr=False)
    durable_readback: bool = False
    connection_settled: bool = True


def _close_owned(connection):
    connection.close()


def run_routed_operation(*, enabled=False, admit, current, open_connection, gateway, store, elapsed_seconds):
    """Ports are trusted server code; never deserialize them from user metadata.

    open_connection returns a new exclusively owned connection, with existing
    operation/round storage already provisioned. This function always attempts
    its exact close once. It never creates/reuses a database implicitly.
    """
    if enabled is not True:
        return RoutedOperationReceipt("disabled", None)
    connection, binding, port = None, None, None
    canonical, routed = None, None
    local_checkpoint_result = None
    disposition, durable, settled, control = "refused", False, True, None
    started = time.monotonic()
    try:
        binding = admit()
        if (type(binding) is not AdmittedRouteOperation or type(binding.snapshot) is not Snapshot
                or type(binding.context) is not ReadOnlyContext or type(gateway) is not RoutingGateway
                or type(binding.root) is not Path and not isinstance(binding.root, Path)
                or type(binding.round_number) is not int or type(binding.role) is not str):
            raise ValueError()
        # Revalidate detached serialized metadata, including all restored records.
        snapshot = Snapshot.model_validate_json(binding.snapshot.model_dump_json())
        if admission(snapshot, elapsed_seconds=elapsed_seconds, canceled=binding.context.canceled()).reason != "ready":
            raise ValueError()
        if any(row.round >= binding.round_number for row in snapshot.records):
            raise ValueError()
        if not any(plan.role == binding.role for plan in gateway.policy.roles):
            raise ValueError()
        if any((destination.profile.id, destination.profile.revision) not in snapshot.profiles
               for destination in gateway.destinations.values()):
            raise ValueError()
        def fresh(run_id, revision, round_number):
            # The port must reread server operation ownership/grants, not echo
            # a client claim. Exact binding includes context capability objects.
            return (current(binding) == binding and run_id == snapshot.run_id
                    and revision == snapshot.revision and round_number == binding.round_number)
        if not fresh(snapshot.run_id, snapshot.revision, binding.round_number):
            raise ValueError()
        connection = open_connection(binding)  # retained before adapter inspection
        if type(connection) is not sqlite3.Connection:
            raise ValueError()
        adapter = SQLiteRoutingCheckpoint(connection, root=binding.root, baseline=snapshot,
                                          round_number=binding.round_number, current_scope=fresh)
        # Fresh exclusive round: existing persisted prefix must match admission.
        if adapter.read() != snapshot.model_dump_json().encode():
            raise ValueError()
        port = RoutingCheckpoint(snapshot, round_number=binding.round_number, commit=adapter)
        remaining = admission(snapshot, elapsed_seconds=elapsed_seconds + math.ceil(time.monotonic() - started),
                              canceled=binding.context.canceled()).remaining
        if remaining is None:
            raise ValueError()
        def checkpoint(result):
            nonlocal local_checkpoint_result
            local_checkpoint_result = result  # provenance is THIS invocation's callback
            return port(result)
        routed = gateway.complete(binding.role, binding.context, {"messages": [
            {"role": "user", "content": binding.context.objective}]}, remaining, store=store, checkpoint=checkpoint)
        canonical = port.snapshot
        if not port.unknown and not adapter.unknown:
            readback = adapter.read()
            durable = readback == canonical.model_dump_json().encode()
        disposition = "completed" if routed.stop_reason == "succeeded" and durable else "blocked"
        if port.unknown or adapter.unknown:
            disposition = "unknown"
    except BaseException as error:
        if port is not None:
            if routed is None:
                routed = local_checkpoint_result
            canonical = port.snapshot
        disposition = "unknown" if port is not None else "refused"
        if not isinstance(error, Exception):
            control = error
    finally:
        if connection is not None:
            try:
                _close_owned(connection)
            except BaseException as error:
                settled, disposition = False, "unknown"
                if control is None and not isinstance(error, Exception):
                    control = error
    if disposition == "completed":
        try:
            if not (durable and settled and current(binding) == binding
                    and binding.context.canceled() is False):
                disposition = "unknown"
        except BaseException as error:
            disposition = "unknown"
            if control is None and not isinstance(error, Exception):
                control = error
    # If commit acknowledgement was lost, expose conservative original-attempt
    # spending without claiming it is the durable snapshot or redispatchable.
    if disposition == "unknown" and routed is not None and binding is not None and routed.attempts:
        try:
            canonical = reconcile(binding.snapshot, run_id=binding.snapshot.run_id, revision=binding.snapshot.revision,
                                  round_number=binding.round_number, result=routed)
        except Exception:
            pass
        durable = False
    if disposition != "completed" and routed is not None:
        routed = replace(routed, response=None, selected_profile=None)
    receipt = RoutedOperationReceipt(disposition, usage(canonical) if canonical is not None else None,
                                     canonical, routed, durable, settled)
    if control is not None:
        # In-memory gateway/port evidence remains owned by their objects; caller
        # must checkpoint/control-log interruption. No successful receipt emitted.
        raise control
    return receipt
