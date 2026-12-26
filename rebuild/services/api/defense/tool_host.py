"""Optional one-shot Windows host for two fixed, local review tools.

Only server configuration supplies the trusted, stable, private tooling venv
root and its real base Python image. Their complete immutable package, native
library, source and interpreter custody is an installation prerequisite.
The child uses no shell, credentials, inherited environment or site startup.
Job limits constrain process count and committed memory. This is not a sandbox
for untrusted binaries. Outer process supervision must still cover a stalled
OS call, interpreter failure or uncertain native cleanup.
"""
from collections.abc import Callable
from dataclasses import dataclass, field
import os
from pathlib import Path
from threading import Lock
from time import monotonic

from . import aggregate, sigma_preview, tool_host_child as child
from .tool_host_windows import Canceled, Owner, check_current


WORK_SECONDS = 20
SETTLEMENT_SECONDS = 5
_TOOLS = {"aggregate": aggregate, "sigma": sigma_preview}
_BUSY = Lock()
_uncertain = False


class ToolError(Exception):
    """Public failures contain only fixed, bounded observations."""
    def __init__(self, code, *, settled=True, exit_code=None):
        super().__init__(code)
        self.code = code
        self.settled = settled
        self.exit_code = exit_code

    def observation(self):
        return {"code": self.code, "settled": self.settled, "exit_code": self.exit_code}


def _admit(host, name, request):
    if type(name) is not str or name not in _TOOLS or type(request) is not bytes:
        raise ToolError("tool_input")
    tool = _TOOLS[name]
    _, flag, limit, cap, _ = child.PROFILES[name]
    if (flag, limit, cap) != (tool.ARGUMENT, tool.MAX_INPUT, tool.MAX_OUTPUT):
        raise ToolError("tool_unavailable")
    try:
        tool._decode(request)
    except Exception:
        tool = None
    if tool is None:
        raise ToolError("tool_input")
    if os.name != "nt" or not isinstance(host.root, Path) or not isinstance(host.executable, Path):
        raise ToolError("tool_unavailable")
    child.environment(host.root, host.executable)
    child.target(name)
    return tool


def _invoke(host, name, request, current):
    global _uncertain
    if _uncertain:
        raise ToolError("tool_unsettled", settled=False)
    deadline = monotonic() + WORK_SECONDS
    phase, code, result, owner, settled = "tool_unavailable", None, None, None, True
    try:
        tool = _admit(host, name, request)
        check_current(current)
        if monotonic() >= deadline:
            raise TimeoutError()
        owner = Owner()
        phase = "tool_start"
        owner.start(host.root, host.executable, name, request, deadline, current=current)
        phase = "tool_exit"
        code = owner.wait(deadline, current=current)
        if type(code) is not int or code != 0:
            code = code if type(code) is int and code in (2, 3, 4, 5, 6, 7, 8, 9) else None
        else:
            phase = "tool_output"
            result = owner.response(tool.MAX_OUTPUT)
        if monotonic() >= deadline:
            raise TimeoutError()
    except Canceled:
        phase, result = "tool_canceled", None
    except ToolError as error:
        phase = error.code
    except TimeoutError:
        phase, result = "tool_timeout", None
    except Exception:
        result = None
    finally:
        if owner is not None:
            settled = False
            try:
                final = deadline + SETTLEMENT_SECONDS
                settled = owner.settle(final) is True and monotonic() < final
            except Exception:
                pass
            finally:
                if not settled:
                    _uncertain = True
    if not settled:
        raise ToolError("tool_unsettled", settled=False, exit_code=code)
    if result is not None:
        try:
            verified = tool.verify_output(request, result)
            check_current(current)
            if monotonic() < deadline:
                return verified
            phase = "tool_timeout"
        except Canceled:
            phase = "tool_canceled"
        except Exception:
            pass
    raise ToolError(phase, exit_code=code)


@dataclass(frozen=True)
class Host:
    root: Path = field(repr=False)
    executable: Path = field(repr=False)

    def run(self, name: str, request: bytes, *, current: Callable[[], bool] | None = None) -> dict:
        """Run outside case transactions with reauthorized server-built bytes.

        Supply a bounded, trusted session/operation check for case work. Only
        exact True permits progress. Omit it only for standalone qualification.
        """
        if not _BUSY.acquire(blocking=False):
            raise ToolError("tool_busy")
        try:
            return _invoke(self, name, request, current)
        finally:
            _BUSY.release()
