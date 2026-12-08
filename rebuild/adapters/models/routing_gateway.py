"""Role routing over explicit existing transports; no client, endpoint or app wiring.

Single synchronous operation. Injected transports must honor timeout and own
settlement; this layer neither preempts a blocking port nor adds hidden retries.
"""
from dataclasses import dataclass, field
import json
import math
import re
import time
from typing import Callable, Literal
from uuid import UUID

from pydantic import Field, model_validator

from adapters.models.contracts import Budget, DTO, Measurement, Profile, ReadOnlyContext, Transport, Usage
from adapters.models.deepseek import ProviderFailure, validate_profile
from adapters.secrets.store import CredentialRef, SecretStore, SecretStoreError, SecretValue


Role = Literal["planner", "investigator", "reviewer"]
RetryCode = Literal["provider_unavailable", "provider_rate_limit", "provider_timeout"]
MAX_BYTES = 65536


class CheckpointRefused(RuntimeError):
    """No retry: persistence acknowledgement is absent or ambiguous."""


class RolePlan(DTO):
    role: Role
    profiles: tuple[UUID, ...] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def unique(self):
        if len(set(self.profiles)) != len(self.profiles) or any(value.int == 0 for value in self.profiles):
            raise ValueError("Distinct explicit profile identities required")
        return self


class FallbackRule(DTO):
    source: UUID
    target: UUID
    errors: tuple[RetryCode, ...] = Field(min_length=1, max_length=3)

    @model_validator(mode="after")
    def unique(self):
        if self.source == self.target or not self.source.int or not self.target.int or len(set(self.errors)) != len(self.errors):
            raise ValueError("Distinct fallback edge required")
        return self


class RoutingPolicy(DTO):
    version: Literal[1] = 1
    roles: tuple[RolePlan, ...] = Field(min_length=1, max_length=3)
    fallbacks: tuple[FallbackRule, ...] = Field(default=(), max_length=32)
    max_attempts: int = Field(ge=1, le=16)
    attempt_seconds: int = Field(ge=1, le=300)

    @model_validator(mode="after")
    def unique(self):
        if len({plan.role for plan in self.roles}) != len(self.roles):
            raise ValueError("One plan per role required")
        if len({(edge.source, edge.target) for edge in self.fallbacks}) != len(self.fallbacks):
            raise ValueError("One policy per edge required")
        return self


@dataclass(frozen=True)
class Destination:
    profile: Profile = field(repr=False)
    transport: Transport = field(repr=False)
    privacy_domain: str
    canceled: Callable[[], bool] = field(default=lambda: False, repr=False)


@dataclass(frozen=True)
class Attempt:
    ordinal: int
    role: str
    profile_id: UUID
    revision: int
    dispatched: bool
    error: str | None
    usage: Usage
    status: Literal["pending", "final"] = "final"


@dataclass(frozen=True)
class GatewayResult:
    attempts: tuple[Attempt, ...]
    usage: Usage
    stop_reason: str
    error: str | None
    selected_profile: UUID | None = None
    response: dict | None = field(default=None, repr=False)


def _require(value, error="invalid_schema"):
    if value is not True:
        raise ProviderFailure(error)


def _plain(value, depth=0, counts=None):
    if counts is None:
        counts = [0, 0]
    counts[0] += 1
    _require(depth <= 16 and counts[0] <= 4096)
    if type(value) is dict:
        _require(len(value) <= 128 and all(type(key) is str and len(key) <= 256 for key in value))
        for key in value:
            counts[1] += len(key.encode("utf-8"))
        _require(counts[1] <= MAX_BYTES)
        return {key: _plain(item, depth + 1, counts) for key, item in value.items()}
    if type(value) is list:
        _require(len(value) <= 128)
        return [_plain(item, depth + 1, counts) for item in value]
    _require(value is None or type(value) in (str, int, float, bool))
    if type(value) is str:
        _require(len(value) <= MAX_BYTES - counts[1])
        counts[1] += len(value.encode("utf-8"))
        _require(counts[1] <= MAX_BYTES)
    if type(value) is int:
        _require(-(2**63) <= value <= 2**63 - 1)
    if type(value) is float:
        _require(math.isfinite(value))
    return value


def _snapshot(value):
    value = _plain(value)
    _require(len(json.dumps(value, allow_nan=False).encode("utf-8")) <= MAX_BYTES)
    return value


def _usage(dispatched=False, reserve=0, maximum=0, response=None):
    raw = response.get("usage") if type(response) is dict else None
    counts = []
    for key in ("prompt_tokens", "completion_tokens"):
        value = raw.get(key) if type(raw) is dict else None
        counts.append(value if type(value) is int and 0 <= value <= 2**63 - 1 else None)
    if not dispatched:
        counts = [0, 0]
    def measurement(value):
        return Measurement(value=value, state="unknown" if value is None else "known",
                           provenance="provider reported; not independently metered" if dispatched else "not dispatched")
    return Usage(int(dispatched), measurement(counts[0]), measurement(counts[1]),
                 reserved_input=reserve, reserved_output=maximum,
                 known_input_subtotal=counts[0] or 0, known_output_subtotal=counts[1] or 0,
                 charged_input=max(reserve, counts[0] or 0), charged_output=max(maximum, counts[1] or 0))


def _aggregate(attempts):
    def measure(name):
        values = [getattr(attempt.usage, name) for attempt in attempts if attempt.dispatched]
        unknown = any(value.state == "unknown" for value in values)
        return Measurement(value=None if unknown else sum(value.value for value in values),
                           state="unknown" if unknown else "known",
                           provenance="per-attempt reported subtotal; unknown attempts remain unknown")
    names = ("reserved_input", "reserved_output", "known_input_subtotal", "known_output_subtotal", "charged_input", "charged_output")
    return Usage(sum(attempt.dispatched for attempt in attempts), measure("input_tokens"), measure("output_tokens"),
                 **{name: sum(getattr(attempt.usage, name) for attempt in attempts) for name in names})


def _failure(error, default):
    if type(error) is ProviderFailure and type(error.code) is str and error.code in ProviderFailure.CODES:
        return error.code
    if type(error) is SecretStoreError:
        return {"missing": "credential_missing", "denied": "credential_denied", "unsupported": "credential_unsupported",
                "unavailable": "credential_unavailable"}.get(error.code, "credential_storage")
    return "provider_timeout" if isinstance(error, TimeoutError) else default


class RoutingGateway:
    """One explicit fallback responsibility; last_result survives control interruption.

    Configuration/ports are trusted application input, never provider/model
    instructions. No concurrency, implicit retry, tool execution or durable ledger.
    """
    def __init__(self, policy: RoutingPolicy, destinations: tuple[Destination, ...], *, clock=time.monotonic):
        _require(type(policy) is RoutingPolicy and type(destinations) is tuple and 1 <= len(destinations) <= 16)
        self.policy = RoutingPolicy.model_validate_json(policy.model_dump_json())
        self.destinations = {}
        for destination in destinations:
            _require(type(destination) is Destination and type(destination.profile) is Profile)
            profile = destination.profile
            _require(type(profile.id) is UUID and profile.id.int > 0 and type(profile.credential_ref) is CredentialRef)
            validate_profile(profile)  # existing exact DeepSeek endpoint boundary
            _require(type(destination.privacy_domain) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", destination.privacy_domain) is not None)
            _require(callable(destination.canceled) and callable(destination.transport.complete))
            _require(profile.id not in self.destinations)
            self.destinations[profile.id] = destination
        _require(all(identifier in self.destinations for plan in self.policy.roles for identifier in plan.profiles))
        _require(all(edge.source in self.destinations and edge.target in self.destinations for edge in self.policy.fallbacks))
        self.clock, self.running, self.last_result = clock, False, None

    def complete(self, role: Role, context: ReadOnlyContext, payload: dict, budget: Budget, *, store: SecretStore,
                 checkpoint=None):
        _require(not self.running, "forbidden")
        self.running = True
        attempts, response, selected = [], None, None
        error, reason, control = None, "route_exhausted", None
        last_time = None
        def publish():
            self.last_result = GatewayResult(tuple(attempts), _aggregate(attempts), "in_progress", None)
        def acknowledge():
            if checkpoint is not None:
                try:
                    accepted = checkpoint(self.last_result)
                except Exception:
                    raise CheckpointRefused() from None
                if accepted is not True:
                    raise CheckpointRefused()
        publish()
        def now():
            nonlocal last_time
            value = self.clock()
            _require(type(value) in (float, int) and math.isfinite(value)
                     and (last_time is None or value >= last_time), "provider_timeout")
            last_time = value
            return value
        def authority(profile):
            try:
                allowed = context.authorize_profile(profile)
            except Exception:
                raise ProviderFailure("forbidden") from None
            _require(allowed is True, "forbidden")
        def check_limits(deadline, destination=None):
            try:
                stopped = context.canceled()
                local = destination.canceled() if destination is not None else False
            except Exception:
                raise ProviderFailure("canceled") from None
            _require(stopped is False and local is False, "canceled")
            _require(now() < deadline, "provider_timeout")
        try:
            _require(type(context) is ReadOnlyContext and type(budget) is Budget)
            _require(checkpoint is None or callable(checkpoint), "forbidden")
            _require(type(role) is str and role in ("planner", "investigator", "reviewer"), "forbidden")
            budget = Budget.model_validate(budget.model_dump())
            policy, destinations = self.policy, dict(self.destinations)
            started = now()
            global_deadline = started + budget.wall_seconds
            request = _snapshot(payload)
            _require(type(request) is dict and "messages" in request
                     and set(request) <= {"model", "messages", "tools", "response_format", "tool_choice", "temperature", "stream", "max_tokens"})
            _require(request.get("stream", False) is False)
            maximum = request.get("max_tokens", 512)
            _require(type(maximum) is int and 1 <= maximum <= 512)
            plan = next((plan for plan in policy.roles if plan.role == role), None)
            _require(plan is not None, "forbidden")
            previous, previous_error = None, None
            for identifier in plan.profiles:
                totals = _aggregate(attempts)
                if totals.calls >= min(budget.calls, policy.max_attempts):
                    error, reason = "budget", "budget"
                    break
                destination = destinations[identifier]
                profile = destination.profile
                dispatched, reserve, cap, returned = False, 0, 0, None
                deadline = None
                attempt_index = None
                checkpoint_refused = False
                attempt_error, blocked_reason, secret = None, None, None
                try:
                    check_limits(global_deadline)
                    deadline = min(global_deadline, now() + policy.attempt_seconds)
                    if previous is not None:
                        edge = next((edge for edge in policy.fallbacks
                                     if edge.source == previous.profile.id and edge.target == identifier), None)
                        if edge is None or previous_error not in edge.errors:
                            blocked_reason = "policy_denied"
                            raise ProviderFailure("forbidden")
                        if destination.privacy_domain != previous.privacy_domain or profile.endpoint != previous.profile.endpoint:
                            blocked_reason = "privacy_denied"
                            raise ProviderFailure("forbidden")
                    check_limits(deadline, destination)
                    validate_profile(profile)
                    authority(profile)
                    check_limits(deadline, destination)
                    cap = min(maximum, budget.output_tokens - totals.charged_output)
                    current_request = _snapshot({**request, "model": profile.model, "stream": False, "max_tokens": cap})
                    reserve = len(json.dumps(current_request).encode("utf-8")) + 1024
                    _require(cap > 0 and totals.charged_input + reserve <= budget.input_tokens, "budget")
                    secret = store.get(profile.credential_ref)
                    _require(type(secret) is SecretValue, "credential_unavailable")
                    authority(profile)
                    check_limits(deadline, destination)
                    timeout = deadline - now()
                    _require(timeout > 0, "provider_timeout")
                    dispatched = True  # record possible spending BEFORE the single trusted port call
                    attempt_index = len(attempts)
                    attempts.append(Attempt(attempt_index + 1, role, identifier, profile.revision, True, None,
                                            _usage(True, reserve, cap), "pending"))
                    publish()
                    checkpoint_refused = checkpoint is not None
                    acknowledge()
                    checkpoint_refused = False
                    # Persistence may block or revoke authority; do not spend
                    # using the timeout computed before that boundary.
                    if checkpoint is not None:
                        authority(profile)
                        check_limits(deadline, destination)
                        timeout = deadline - now()
                        _require(timeout > 0, "provider_timeout")
                    returned = destination.transport.complete(profile, secret, current_request, timeout)
                except CheckpointRefused:
                    checkpoint_refused = True
                    attempt_error = "provider_unavailable"
                except Exception as failure:
                    attempt_error = _failure(failure, "provider_unavailable")
                except BaseException as failure:
                    attempt_error, control = "provider_unavailable", failure
                finally:
                    if type(secret) is SecretValue:
                        secret.clear()
                if checkpoint_refused:
                    error, reason = "provider_unavailable", "interrupted" if control is not None else "checkpoint_unknown"
                    break  # retain the prepublished pending row, never finalize/retry it
                usage = _usage(dispatched, reserve if dispatched else 0, cap if dispatched else 0, returned)
                terminal_error = attempt_error is not None and attempt_error not in (
                    "provider_unavailable", "provider_timeout", "provider_rate_limit")
                if dispatched and control is None and not terminal_error:
                    try:
                        check_limits(deadline, destination)
                        authority(profile)
                        check_limits(deadline, destination)
                        _require(totals.charged_input + usage.charged_input <= budget.input_tokens
                                 and totals.charged_output + usage.charged_output <= budget.output_tokens, "budget")
                        if attempt_error is None:
                            returned = _snapshot(returned)
                            _require(type(returned) is dict and type(returned.get("choices")) is list and len(returned["choices"]) == 1)
                            choice = returned["choices"][0]
                            _require(type(choice) is dict and type(choice.get("message")) is dict
                                     and choice["message"].get("role") == "assistant"
                                     and choice.get("finish_reason") in ("stop", "tool_calls"))
                            check_limits(deadline, destination)
                    except Exception as failure:
                        attempt_error = _failure(failure, "invalid_schema")
                    except BaseException as failure:
                        attempt_error, control = "provider_unavailable", failure
                if attempt_index is None:
                    attempts.append(Attempt(len(attempts) + 1, role, identifier, profile.revision, dispatched, attempt_error, usage))
                else:
                    attempts[attempt_index] = Attempt(attempt_index + 1, role, identifier, profile.revision,
                                                      dispatched, attempt_error, usage)
                publish()
                timed_out_before_ack = (dispatched and checkpoint is not None and deadline is not None
                                        and attempt_error == "provider_timeout" and last_time is not None
                                        and last_time >= deadline)
                acknowledge()  # final row must commit before publication or fallback
                if control is not None:
                    error, reason = "provider_unavailable", "interrupted"
                    break
                if checkpoint is not None and dispatched and (attempt_error is None or attempt_error in
                        ("provider_unavailable", "provider_timeout", "provider_rate_limit")):
                    # Final persistence is another blocking authority boundary.
                    # Refusal leaves the exact acknowledged spend finalized.
                    authority(profile)
                    check_limits(global_deadline if timed_out_before_ack else deadline, destination)
                if attempt_error is None:
                    response, selected, reason, error = returned, identifier, "succeeded", None
                    break
                error = attempt_error
                if blocked_reason is not None:
                    reason = blocked_reason
                    break
                if not dispatched or attempt_error not in ("provider_unavailable", "provider_timeout", "provider_rate_limit"):
                    reason = "authority_denied" if attempt_error == "forbidden" else attempt_error
                    break
                previous, previous_error = destination, attempt_error
        except CheckpointRefused:
            error, reason = "provider_unavailable", "checkpoint_unknown"
        except Exception as failure:
            error = _failure(failure, "invalid_schema")
            reason = error
        except BaseException as failure:
            error, reason, control = "provider_unavailable", "interrupted", failure
        finally:
            self.last_result = GatewayResult(tuple(attempts), _aggregate(attempts), reason, error, selected, response)
            self.running = False
        if control is not None:
            raise control
        return self.last_result
