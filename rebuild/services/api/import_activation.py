"""Explicit Linux managed-import installation, durable grants and DB binding."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.engine import make_url

from services.api.db import MIGRATION, migration_at
from services.api.errors import Problem
from services.api.settings import import_config, unique_config

CAPACITY = "import-v1-capacity"
BUDGET = "import-v1-budget"
PURPOSE = "omniforge-managed-import-v1"
MAX_BLOCKS = 16


def unavailable():
    return Problem(503, "import_application_unavailable", "storage", "Managed import installation is unavailable")


def require_context(context, principal_id=None):
    from services.api.streams import PrincipalContext
    if type(context) is not PrincipalContext:
        raise Problem(401, "authentication_required", "unauthenticated", "Bearer authentication required")
    if principal_id is not None and principal_id != context.principal_id:
        raise Problem(403, "grant_required", "forbidden", "Case grant required")
    return context.principal_id


def platform():
    if sys.platform != "linux":
        raise unavailable()


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def private_directory(path):
    if (not path.is_absolute() or path.resolve(strict=True) != path or path.is_symlink()
            or not path.is_dir() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077):
        raise unavailable()


def parse_mounts(raw):
    """Bounded kernel mount metadata; no payload or device data is read."""
    if not 0 < len(raw) <= 1024 * 1024:
        raise unavailable()
    result = []
    for line in raw.decode("utf-8", errors="strict").splitlines():
        fields = line.split()
        try:
            separator = fields.index("-")
            if separator < 6 or len(fields) != separator + 4:
                raise ValueError()
            unescape = lambda value: re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)
            record = {"id": int(fields[0]), "device": fields[2], "root": unescape(fields[3]),
                      "point": PurePosixPath(unescape(fields[4])), "type": fields[separator + 1],
                      "source": unescape(fields[separator + 2]),
                      "options": set(fields[5].split(",")) | set(fields[separator + 3].split(","))}
            if record["id"] <= 0 or not record["point"].is_absolute() or not re.fullmatch(r"[0-9]+:[0-9]+", record["device"]):
                raise ValueError()
        except (ValueError, IndexError):
            raise unavailable() from None
        result.append(record)
        if len(result) > 8192:
            raise unavailable()
    if len({item["id"] for item in result}) != len(result):
        raise unavailable()
    return result


def mount_metadata():
    with Path("/proc/self/mountinfo").open("rb") as source:
        return parse_mounts(source.read(1024 * 1024 + 1))


def kernel_device(major, minor):
    """Reject direct volatile block devices using kernel identity, not aliases.

    Device-mapper/RAID/network-backed block stacks are not recursively attested;
    the operator remains responsible for their actual durable backing.
    """
    if type(major) is not int or type(minor) is not int or not 0 < major < 2**20 or not 0 <= minor < 2**32:
        raise unavailable()
    if major in (1, 7):  # Linux RAM disk and loop majors, regardless of /dev alias.
        raise unavailable()
    device = Path(f"/sys/dev/block/{major}:{minor}").resolve(strict=True)
    if not device.is_relative_to(Path("/sys/devices")):
        raise unavailable()
    volatile = r"(?:loop|ram|zram)[0-9]+(?:p[0-9]+)?"
    if any(re.fullmatch(volatile, part) for part in device.parts):
        raise unavailable()
    descriptor = os.open(device / "uevent", open_flags())
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise unavailable()
        raw = source.read(4097)
    if not 0 < len(raw) <= 4096:
        raise unavailable()
    values = {}
    for line in raw.decode("ascii", errors="strict").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in values or len(values) >= 64:
            raise unavailable()
        values[key] = value
    name = values.get("DEVNAME", "")
    if (values.get("MAJOR") != str(major) or values.get("MINOR") != str(minor)
            or not re.fullmatch(r"[A-Za-z0-9_.!+-]{1,128}", name) or name != device.name
            or re.fullmatch(volatile, name)):
        raise unavailable()


def descriptor_mount(descriptor, records):
    with Path(f"/proc/self/fdinfo/{descriptor}").open("rb") as source:
        raw = source.read(4097)
    identifiers = re.findall(rb"^mnt_id:\s*([0-9]+)\s*$", raw, re.M)
    if len(raw) > 4096 or len(identifiers) != 1:
        raise unavailable()
    matches = [record for record in records if record["id"] == int(identifiers[0])]
    if len(matches) != 1:
        raise unavailable()
    mount = matches[0]
    forbidden = {"ro", "nobarrier", "barrier=0", "data=writeback", "noload", "norecovery", "volatile"}
    if (mount["type"] not in {"ext4", "xfs"} or mount["root"] != "/"
            or not mount["source"].startswith("/dev/")
            or re.match(r"/dev/(loop|ram|zram)[0-9]", mount["source"])
            or "rw" not in mount["options"] or forbidden & mount["options"]
            or sum(record["device"] == mount["device"] and record["root"] == "/" for record in records) != 1):
        raise unavailable()
    info = os.fstat(descriptor)
    if f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}" != mount["device"]:
        raise unavailable()
    kernel_device(os.major(info.st_dev), os.minor(info.st_dev))
    return mount["id"]


def open_flags(*, directory=False):
    platform()
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | (os.O_DIRECTORY if directory else 0)


def storage_paths(root, paths=(), *, descriptor=None, path=None):
    """One verified ext4/xfs primary block mount for every managed resource."""
    records = mount_metadata()
    base = os.open(root, open_flags(directory=True))
    try:
        if Path(os.readlink(f"/proc/self/fd/{base}")) != root:
            raise unavailable()
        expected = descriptor_mount(base, records)
        for resource in paths:
            handle = os.open(resource, open_flags())
            try:
                info = os.fstat(handle)
                if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    raise unavailable()
                if descriptor_mount(handle, records) != expected or Path(os.readlink(f"/proc/self/fd/{handle}")) != resource:
                    raise unavailable()
            finally:
                os.close(handle)
        if descriptor is not None:
            if descriptor_mount(descriptor, records) != expected or Path(os.readlink(f"/proc/self/fd/{descriptor}")) != path:
                raise unavailable()
    finally:
        os.close(base)


def read_record(path, *, durable=False, root=None):
    if path.is_symlink() or path.resolve(strict=True) != path:
        raise unavailable()
    # FIFO opens cannot wait for a peer; final symlinks cannot be followed. Check
    # the opened descriptor's metadata before attempting a single payload read.
    descriptor = os.open(path, open_flags())
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or not 0 < info.st_size <= 8192):
            raise unavailable()
        storage_paths(root or path.parent, descriptor=source.fileno(), path=path)
        raw = source.read(8193)
        if not 0 < len(raw) <= 8192:
            raise unavailable()
        body = json.loads(raw, object_pairs_hook=unique_config)
        if durable:
            # A writer may have died after full write but before fsync. A reader
            # must establish durability itself before treating bytes as authority.
            os.fsync(source.fileno())
    if durable:
        sync_directory(path.parent)
    return body, raw


def write_record(path, body):
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        if output.write(raw) != len(raw):
            raise OSError("Short installation write")
        output.flush()
        os.fsync(output.fileno())
    sync_directory(path.parent)


def context_key(settings):
    url = make_url(settings.database_url)
    body = [str(settings.artifact_root), url.database, url.username]
    return "managed-import:" + hashlib.sha256(json.dumps(body).encode()).hexdigest()


def installation_lock(conn, settings, *, shared):
    key = int.from_bytes(hashlib.sha256(context_key(settings).encode()).digest()[:8], "big", signed=True)
    name = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
    conn.execute(text(f"SELECT {name}(:key)"), {"key": key})


def connection_identity(conn, settings, cluster=None):
    import_config({"profile": "local-managed-v1", "manifest": str(settings.imports)},
                  settings.artifact_root, settings.database_url)
    url = make_url(settings.database_url)
    actual = conn.execute(text("""SELECT current_database(),current_user,session_user,current_schema(),
        (SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=current_database()),
        (SELECT system_identifier::text FROM pg_control_system()),
        (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)""")).one()
    if (tuple(actual[:5]) != (url.database, url.username, url.username, "public", url.username)
            or actual[6] is not False or migration_at(conn) != MIGRATION
            or not re.fullmatch(r"[1-9][0-9]{0,19}", actual[5]) or cluster is not None and actual[5] != cluster):
        raise unavailable()
    return actual[5]


def grant(installation, block):
    return {"version": 1, "installation": str(installation), "block": block}


@dataclass(frozen=True)
class ApplicationActivation:
    settings: object
    root: Path
    manifest: Path
    cluster: str
    identity: str
    installation: UUID

    @classmethod
    def load(cls, settings):
        platform()
        path = import_config({"profile": "local-managed-v1", "manifest": str(settings.imports)},
                             settings.artifact_root, settings.database_url)
        body, raw = read_record(path, root=settings.artifact_root)
        url = make_url(settings.database_url)
        try:
            installation = UUID(body["installation"])
            expected = {"version": 1, "purpose": PURPOSE, "installation": str(installation),
                        "root": str(settings.artifact_root), "database": url.database, "role": url.username,
                        "cluster": body["cluster"]}
            if (body != expected or type(body["version"]) is not int or installation.int == 0
                    or type(body["cluster"]) is not str or not re.fullmatch(r"[1-9][0-9]{0,19}", body["cluster"])):
                raise ValueError()
        except (KeyError, TypeError, ValueError, AttributeError):
            raise unavailable() from None
        active = cls(settings, settings.artifact_root, path, body["cluster"], hashlib.sha256(raw).hexdigest(), installation)
        active.read_slots(durable=False)
        return active

    def check_root(self):
        platform()
        for path in (self.root, self.root / "staging", self.root / "blobs", self.root / BUDGET, self.root / CAPACITY):
            private_directory(path)
        storage_paths(self.root, (self.root / "staging", self.root / "blobs", self.root / BUDGET, self.root / CAPACITY))
        if (self.root / "staging").stat().st_dev != (self.root / "blobs").stat().st_dev:
            raise unavailable()
        _, raw = read_record(self.manifest, root=self.root)
        if hashlib.sha256(raw).hexdigest() != self.identity:
            raise unavailable()

    def check_connection(self, conn):
        self.read_slots(durable=False)
        connection_identity(conn, self.settings, self.cluster)

    def check_reserved_slot(self, slot):
        private_directory(self.root / BUDGET / slot)
        storage_paths(self.root, (self.root / BUDGET / slot,))
        sync_directory(self.root / BUDGET)

    def check_member_files(self, envelope):
        paths = []
        for member in envelope.members:
            paths.extend((self.root / "staging" / member.stage, self.root / "blobs" / member.sha256))
            paths.extend(self.root / "staging" / f"import-v1-{envelope.slot}-{envelope.operation_id}-{member.role}-{index}.publish"
                         for index in range(1, 5))
        storage_paths(self.root, tuple(path for path in paths if path.exists() or path.is_symlink()))

    def slots(self, conn, *, locked=False):
        self.check_root()
        if not locked:
            installation_lock(conn, self.settings, shared=True)
        return self.read_slots(durable=True)

    def read_slots(self, *, durable):
        self.check_root()
        # Durably revalidate manifest, seal and grant directory before allocation,
        # disclosure, fallback or file access. No startup repair or resetting.
        _, raw = read_record(self.manifest, durable=durable, root=self.root)
        if hashlib.sha256(raw).hexdigest() != self.identity:
            raise unavailable()
        seal, _ = read_record(self.root / CAPACITY / "ready", durable=durable, root=self.root)
        if seal != {"manifest_sha256": self.identity}:
            raise unavailable()
        names = []
        with os.scandir(self.root / CAPACITY) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > MAX_BLOCKS + 1:
                    raise unavailable()
        blocks = len(names) - 1
        expected_names = {"ready"} | {f"{index:02}.grant" for index in range(1, blocks + 1)}
        if not 1 <= blocks <= MAX_BLOCKS or set(names) != expected_names:
            raise unavailable()
        for block in range(1, blocks + 1):
            body, _ = read_record(self.root / CAPACITY / f"{block:02}.grant", durable=durable, root=self.root)
            if (type(body) is not dict or body != grant(self.installation, block) or type(body.get("block")) is not int
                    or type(body.get("version")) is not int):
                raise unavailable()
        slots = tuple(f"{index:02}" for index in range(blocks * 16))
        # A removed tail grant must not hide already-charged out-of-range slots.
        reservations = []
        with os.scandir(self.root / BUDGET) as entries:
            for count, entry in enumerate(entries, 1):
                if count > 256 or entry.name not in slots or entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    raise unavailable()
                reservations.append(self.root / BUDGET / entry.name)
        storage_paths(self.root, tuple(reservations))
        return slots

    def check_database(self, engine):
        self.read_slots(durable=False)
        with engine.begin() as conn:
            self.check_connection(conn)
            self.slots(conn)


def setup(settings, engine, *, extend=False):
    platform()
    import_config({"profile": "local-managed-v1", "manifest": str(settings.imports)},
                  settings.artifact_root, settings.database_url)
    root = settings.artifact_root
    for path in (root, root / "staging", root / "blobs"):
        private_directory(path)
    storage_paths(root, (root / "staging", root / "blobs"))
    if (root / "staging").stat().st_dev != (root / "blobs").stat().st_dev:
        raise unavailable()
    existing = (settings.imports, root / BUDGET, root / CAPACITY)
    active = ApplicationActivation.load(settings) if extend else None
    if not extend and any(path.exists() or path.is_symlink() for path in existing):
        raise unavailable()
    with engine.begin() as conn:
        cluster = connection_identity(conn, settings)
        # Stable root/endpoint/DB/role key exists before UUID generation. An
        # interrupted or competing initializer cannot mint a different lock.
        installation_lock(conn, settings, shared=False)
        if extend:
            active.check_connection(conn)
            slots = active.slots(conn, locked=True)
            block = len(slots) // 16 + 1
            if block > MAX_BLOCKS:
                raise unavailable()
            write_record(root / CAPACITY / f"{block:02}.grant", grant(active.installation, block))
            active.slots(conn, locked=True)
            return {"status": "extended", "blocks": block, "capacity": block * 16}
        if any(path.exists() or path.is_symlink() for path in existing):
            raise unavailable()
        installation = uuid4()
        (root / BUDGET).mkdir(mode=0o700)
        (root / CAPACITY).mkdir(mode=0o700)
        sync_directory(root)
        url = make_url(settings.database_url)
        body = {"version": 1, "purpose": PURPOSE, "installation": str(installation), "root": str(root),
                "database": url.database, "role": url.username, "cluster": cluster}
        write_record(settings.imports, body)
        identity = hashlib.sha256(read_record(settings.imports, root=root)[1]).hexdigest()
        write_record(root / CAPACITY / "01.grant", grant(installation, 1))
        write_record(root / CAPACITY / "ready", {"manifest_sha256": identity})
        active = ApplicationActivation.load(settings)
        active.slots(conn, locked=True)
        return {"status": "initialized", "blocks": 1, "capacity": 16}
