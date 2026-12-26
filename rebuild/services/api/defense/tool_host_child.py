"""Standalone fixed Windows child. No site initialization or path arguments."""
import ctypes as ct
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import runpy
import sys


# These files are shipped with the host. Update their pins only on review.
PROFILES = {
    "aggregate": ("aggregate.py", "--fixed-local-aggregate-v1", 262144, 2048,
                  "c40ef5634f2ba0a14fc4ec263fa1198e8e985523772c6d3590cc00aabdbd8eee"),
    "sigma": ("sigma_preview.py", "--fixed-local-sigma-v1", 2048, 4096,
              "c174e10cf88267880eb47326c12ce66b03e9705c6eee27f6e33e4fe45d5110b8"),
}


def _need(value):
    if not value:
        raise ValueError("tool_profile")


def _absolute(path):
    _need(path.is_absolute() and re.fullmatch(r'[A-Za-z]:\\[^"\x00-\x1f]+', str(path))
          and len(str(path)) <= 512 and path.resolve(strict=True) == path)
    return path


def environment(root, executable):
    """Require an explicit real base interpreter and only this dedicated venv."""
    _absolute(root)
    _absolute(executable)
    _need(executable.name.lower() == "python.exe" and executable.is_file())
    with _absolute(root / "pyvenv.cfg").open("rb") as stream:
        raw = stream.read(4097)
    _need(len(raw) <= 4096)
    values = {}
    for line in raw.decode("utf-8").splitlines():
        key, sep, value = line.partition("=")
        key = key.strip().lower()
        _need(sep and key not in values)
        values[key] = value.strip()
    home = Path(values["home"])
    _need(values.get("implementation") == "CPython" and values.get("version_info") == "3.11"
          and values.get("prompt") == "omniforge-local-defense-tools"
          and values.get("include-system-site-packages") == "false" and home.is_absolute()
          and re.fullmatch(r'[A-Za-z]:\\[^"\x00-\x1f]+', str(home))
          and (home / "python.exe").resolve(strict=True) == executable)
    site = _absolute(root / "Lib" / "site-packages")
    _need(site.is_dir())
    return site


def target(name):
    filename, _, _, _, expected = PROFILES[name]
    source = _absolute(Path(__file__).with_name(filename))
    with source.open("rb") as stream:
        raw = stream.read(32769)
    _need(len(raw) <= 32768 and sha256(raw).hexdigest() == expected)
    return source


def _guard(event, args):
    # Defense in depth for trusted dependencies. Native code is still trusted.
    if (event.startswith(("socket.", "subprocess.", "os.spawn", "os.exec"))
            or event in {"os.system", "os.startfile", "os.remove", "os.rename", "os.mkdir", "os.rmdir"}
            or event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)):
        raise PermissionError("tool_read_only")


def _startup():
    f = sys.flags
    _need(os.name == "nt" and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 11)
          and ct.sizeof(ct.c_void_p) == 8 and f.isolated and f.ignore_environment and f.safe_path
          and f.no_site and f.dont_write_bytecode and not f.optimize and "site" not in sys.modules
          and len(sys.argv) == 3 and _absolute(Path(sys.argv[0])) == Path(__file__))
    _, flag, value = sys.argv
    name, = [k for k, profile in PROFILES.items() if flag == profile[1]]
    _need(re.fullmatch("[1-9][0-9]{0,18}", value))
    executable = Path(sys.executable)
    site = environment(Path.cwd(), executable)
    _need(Path(sys._base_executable) == executable and Path(sys.base_prefix) == executable.parent
          and all(Path(item).is_relative_to(executable.parent) for item in sys.path))
    sys.addaudithook(_guard)
    # Load this one fixed adjacent source before admitting the tooling packages.
    profile = runpy.run_path(str(target(name)), run_name="_fixed_local_profile")
    _, argument, limit, cap, _ = PROFILES[name]
    _need((profile["ARGUMENT"], profile["MAX_INPUT"], profile["MAX_OUTPUT"]) == (argument, limit, cap))
    sys.path.append(str(site))
    return profile["_run"], int(value), limit


def _request(handle, limit):
    """The sole inherited input section is read-only. It never uses a disk file."""
    dll = ct.WinDLL("kernel32", use_last_error=True)
    ptr, dword = ct.c_void_p, ct.c_uint32
    dll.MapViewOfFile.argtypes = (ptr, dword, dword, dword, ct.c_size_t)
    dll.MapViewOfFile.restype = ptr
    dll.UnmapViewOfFile.argtypes = dll.CloseHandle.argtypes = (ptr,)
    try:
        address = dll.MapViewOfFile(handle, 4, 0, 0, limit + 4)
        _need(address)
        try:
            size = int.from_bytes(ct.string_at(address, 4), "little")
            _need(0 < size <= limit)
            raw = ct.string_at(address + 4, size)
        finally:
            _need(dll.UnmapViewOfFile(address))
    finally:
        _need(dll.CloseHandle(handle))
    return raw


def main():
    try:
        run, handle, limit = _startup()
    except Exception:
        return 8
    try:
        with BytesIO(_request(handle, limit)) as source:
            return run(source, sys.stdout.buffer)
    except Exception:
        return 9


if __name__ == "__main__":
    raise SystemExit(main())
