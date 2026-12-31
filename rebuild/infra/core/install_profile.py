"""Explicit Windows local PostgreSQL profile; no discovery, pull or deletion."""
import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import threading
import time
from uuid import UUID, uuid4

IMAGE = 'sha256:32ebb7185baf2c9d38f91684417d140c0745aeff5082dfbb62edb330c2af6197'
HOST = 'npipe:////./pipe/dockerDesktopLinuxEngine'
OWNER = 'omniforge.windows-core.v1'
MAX_JSON = 1024 * 1024
FILES = ('postgres-password', 'auth-token', 'config.json', 'resource-receipt.json', 'operation.lock')
PROVENANCE = 'prepare-provenance.json'


class ProfileError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__('Local core profile unavailable')


def need(value, code='ownership_unconfirmed'):
    if not value:
        raise ProfileError(code)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'invalid_state')
        result[key] = value
    return result


def decode(raw):
    need(type(raw) is bytes and len(raw) <= MAX_JSON, 'invalid_state')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


class WindowsPorts:
    """Only this adapter performs Windows/Docker operations; tests inject a fake."""
    def __init__(self):
        need(os.name == 'nt', 'windows_required')
        self.docker = shutil.which('docker.exe')
        need(self.docker and Path(self.docker).is_absolute(), 'tool_unavailable')
        self.sid = self._sid()

    def run(self, args, *, absent=None):
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
        buffers, failures = [bytearray(), bytearray()], []
        def read(index, pipe):
            try:
                while chunk := pipe.read(8192):
                    if len(buffers[index]) + len(chunk) > MAX_JSON:
                        failures.append(True)
                        process.kill()
                        break
                    buffers[index].extend(chunk)
            except Exception:
                failures.append(True)
            finally:
                pipe.close()
        readers = [threading.Thread(target=read, args=(i, pipe), daemon=True)
                   for i, pipe in enumerate((process.stdout, process.stderr))]
        for reader in readers:
            reader.start()
        try:
            process.wait(timeout=35)
        except BaseException as error:
            process.kill()
            process.wait(timeout=5)
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ProfileError('tool_unavailable') from None
        finally:
            for reader in readers:
                reader.join(timeout=5)
        need(not failures and not any(reader.is_alive() for reader in readers), 'tool_unavailable')
        if absent is not None and process.returncode == 1:
            name, kind = absent
            expected = (
                f'Error response from daemon: get {name}: no such volume',
                f'Error: No such {kind}: {name}',
                f'Error: No such object: {name}',
                f'Error response from daemon: No such {kind}: {name}')
            if bytes(buffers[1]).decode('utf-8', errors='strict').strip() in expected:
                return None
        need(process.returncode == 0, 'tool_unavailable')
        return bytes(buffers[0]).strip()

    def docker_call(self, args):
        return self.run([self.docker, '--host', HOST, *args])

    def absent(self, kind, name):
        need(self.run([self.docker, '--host', HOST, kind, 'inspect', name],
                      absent=(name, kind)) is None, 'resource_exists')

    def inspect_optional(self, kind, name):
        need(kind in ('container', 'volume'), 'invalid_action')
        raw = self.run([self.docker, '--host', HOST, kind, 'inspect', name], absent=(name, kind))
        if raw is None:
            return None
        value = decode(raw)
        need(type(value) is list and len(value) == 1 and type(value[0]) is dict)
        return value[0]

    def _sid(self):
        import csv
        raw = self.run([str(Path(os.environ['SystemRoot']) / 'System32' / 'whoami.exe'),
                        '/user', '/fo', 'csv', '/nh']).decode('mbcs')
        rows = list(csv.reader(raw.splitlines()))
        need(len(rows) == 1 and len(rows[0]) == 2
             and re.fullmatch(r'S-1-5-[0-9-]{1,180}', rows[0][1]), 'acl_unconfirmed')
        return rows[0][1]

    def _security(self):
        adv = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        ptr = ctypes.c_void_p
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ptr), ptr]
        adv.GetSecurityDescriptorDacl.argtypes = [ptr, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ptr), ctypes.POINTER(wintypes.BOOL)]
        adv.GetSecurityDescriptorOwner.argtypes = [ptr, ctypes.POINTER(ptr), ctypes.POINTER(wintypes.BOOL)]
        adv.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ptr, ptr, ptr, ptr]
        adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
        adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ptr), ptr, ctypes.POINTER(ptr), ptr, ctypes.POINTER(ptr)]
        adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
        adv.GetSecurityDescriptorControl.argtypes = [ptr, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD)]
        adv.GetAce.argtypes = [ptr, wintypes.DWORD, ctypes.POINTER(ptr)]
        adv.ConvertSidToStringSidW.argtypes = [ptr, ctypes.POINTER(wintypes.LPWSTR)]
        kernel.LocalFree.argtypes = [ptr]
        kernel.LocalFree.restype = ptr
        return adv, kernel

    def protect(self, root):
        adv, kernel = self._security()
        descriptor, owner, dacl = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        try:
            need(adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                f'O:{self.sid}D:P(A;OICI;FA;;;{self.sid})', 1, ctypes.byref(descriptor), None), 'acl_unconfirmed')
            need(adv.GetSecurityDescriptorOwner(descriptor, ctypes.byref(owner), ctypes.byref(defaulted))
                 and adv.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted))
                 and present.value and dacl.value, 'acl_unconfirmed')
            need(adv.SetNamedSecurityInfoW(str(root), 1, 0x80000005, owner, None, dacl, None) == 0, 'acl_unconfirmed')
        finally:
            if descriptor.value:
                kernel.LocalFree(descriptor)
        self.private(root, protected=True)

    def private(self, path, protected=False):
        adv, kernel = self._security()
        descriptor, owner, dacl = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        def sid_string(pointer):
            value = wintypes.LPWSTR()
            try:
                need(adv.ConvertSidToStringSidW(pointer, ctypes.byref(value)), 'acl_unconfirmed')
                return value.value
            finally:
                if value:
                    kernel.LocalFree(ctypes.cast(value, ctypes.c_void_p))
        try:
            need(adv.GetNamedSecurityInfoW(str(path), 1, 5, ctypes.byref(owner), None,
                 ctypes.byref(dacl), None, ctypes.byref(descriptor)) == 0 and dacl.value, 'acl_unconfirmed')
            control, revision = wintypes.WORD(), wintypes.DWORD()
            need(adv.GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision)), 'acl_unconfirmed')
            need(not protected or control.value & 0x1000, 'acl_unconfirmed')
            need(sid_string(owner) == self.sid, 'acl_unconfirmed')
            # ACL header: revision byte, reserved byte, size WORD, ace_count WORD.
            count = ctypes.c_ushort.from_address(dacl.value + 4).value
            need(count == 1, 'acl_unconfirmed')
            ace = ctypes.c_void_p()
            need(adv.GetAce(dacl, 0, ctypes.byref(ace)), 'acl_unconfirmed')
            ace_type, flags = ctypes.string_at(ace, 2)
            mask = ctypes.c_uint32.from_address(ace.value + 4).value
            need(ace_type == 0 and not flags & ~0x13 and mask == 0x1f01ff
                 and sid_string(ctypes.c_void_p(ace.value + 8)) == self.sid, 'acl_unconfirmed')
        finally:
            if descriptor.value:
                kernel.LocalFree(descriptor)

    @contextmanager
    def lock(self, root):
        import msvcrt
        with (root / 'operation.lock').open('r+b') as handle:
            # A second handle cannot read the owner's locked byte. Check its
            # identity first, then use nonblocking LockFile to distinguish a
            # byte conflict from access denial (both map to CRT errno 13).
            _lock_identity(root, self, handle)
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            for function in (kernel.LockFile, kernel.UnlockFile):
                function.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                     wintypes.DWORD, wintypes.DWORD]
                function.restype = wintypes.BOOL
            native = msvcrt.get_osfhandle(handle.fileno())
            if not kernel.LockFile(native, 0, 0, 1, 0):
                error = ctypes.get_last_error()
                if error == 33:  # ERROR_LOCK_VIOLATION
                    raise ProfileError('operation_busy')
                raise ctypes.WinError(error)
            try:
                _lock_file(root, self, handle)
                yield handle
            finally:
                if not kernel.UnlockFile(native, 0, 0, 1, 0):
                    raise ctypes.WinError(ctypes.get_last_error())

    def port(self):
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            return reservation.getsockname()[1]

    def pause(self, seconds=1):
        time.sleep(seconds)

    def clock(self):
        return time.monotonic()


def local(path):
    """Validate an existing local chain, allowing an absent leaf."""
    need(isinstance(path, Path) and path.is_absolute(), "invalid_root")
    if os.name == "nt":
        need(re.fullmatch(r"[a-zA-Z]:", path.drive) and ":" not in str(path)[2:]
             and ctypes.windll.kernel32.GetDriveTypeW(path.anchor) == 3, "invalid_root")
    need(".." not in path.parts, "invalid_root")
    for node in (*reversed(path.parents), path):
        try:
            info = node.lstat()
        except FileNotFoundError:
            need(node == path, "invalid_root")
            break
        need(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
             and (node == path or stat.S_ISDIR(info.st_mode)), "invalid_root")


def canonical(root, *, new=False):
    need(isinstance(root, Path) and root.is_absolute() and root.resolve() == root, 'invalid_root')
    need(',' not in str(root) and all(ord(char) >= 32 for char in str(root)), 'invalid_root')
    source = Path(__file__).resolve().parents[2]
    need(root != source and source not in root.parents and root not in source.parents, 'invalid_root')
    need(root.parent.is_dir(), 'invalid_root')
    for path in (root.parent, *root.parent.parents):
        info = path.lstat()
        need(not path.is_symlink() and not getattr(info, 'st_file_attributes', 0) & 0x400, 'invalid_root')
    if new:
        need(not root.exists() and not root.is_symlink(), 'root_exists')
    else:
        node(root, directory=True)
    return root


def node(path, *, directory=False):
    info = path.lstat()
    need(not path.is_symlink() and not getattr(info, 'st_file_attributes', 0) & 0x400
         and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)), 'invalid_root')
    return info


def read(root, name, ports):
    path = root / name
    node(path)
    ports.private(path)
    with path.open('rb') as stream:
        value = stream.read(MAX_JSON + 1)
    need(len(value) <= MAX_JSON, 'invalid_state')
    return value


def write(root, name, value, ports, *, fresh=False):
    path = root / name
    if not fresh:
        node(path)
        ports.private(path)
    if name in ('resource-receipt.json', PROVENANCE) and not fresh:
        # Preserve the last valid ownership pointer until a complete private
        # replacement exists. Failed staging is retained, never globally swept.
        temporary = root / ('.' + name.removesuffix('.json') + '-' + uuid4().hex + '.tmp')
        with temporary.open('xb') as stream:
            ports.private(temporary)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        ports.private(temporary)
        os.replace(temporary, path)
        ports.private(path)
        return
    with path.open('xb' if fresh else 'wb') as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    ports.private(path)


def one(ports, args):
    value = decode(ports.docker_call(args))
    need(type(value) is list and len(value) == 1 and type(value[0]) is dict)
    return value[0]


def labels(receipt):
    return {'omniforge.profile': OWNER, 'omniforge.installation': receipt['installation_id']}


def volume_pin(value, receipt):
    need(value['Name'] == receipt['volume'] and value['Labels'] == labels(receipt)
         and value['Driver'] == 'local' and value['Scope'] == 'local'
         and not value.get('Options') and type(value['CreatedAt']) is str)
    return digest({key: value[key] for key in ('Name', 'Labels', 'Driver', 'Scope', 'Options', 'CreatedAt')})


def _lock_identity(root, ports, handle):
    # Metadata/ACL queries do not read locked bytes through another handle.
    named = node(root / 'operation.lock')
    ports.private(root / 'operation.lock')
    opened = os.fstat(handle.fileno())
    need(stat.S_ISREG(opened.st_mode) and (opened.st_dev, opened.st_ino)
         == (named.st_dev, named.st_ino), 'ownership_unconfirmed')


def _lock_file(root, ports, handle=None):
    if handle is None:
        need(read(root, 'operation.lock', ports) == b'0', 'invalid_state')
        return
    _lock_identity(root, ports, handle)
    handle.seek(0)
    need(handle.read(2) == b'0', 'invalid_state')
    handle.seek(0)


def _receipt(root, ports):
    canonical(root)
    ports.private(root, protected=True)
    receipt = decode(read(root, 'resource-receipt.json', ports))
    keys = {'version', 'installation_id', 'root_device', 'root_inode', 'container', 'container_id',
            'volume', 'volume_pin', 'image_id', 'port', 'database', 'role', 'stage', 'config_sha256'}
    need(type(receipt) is dict and set(receipt) == keys and type(receipt['version']) is int
         and receipt['version'] == 1, 'invalid_state')
    identifier = UUID(receipt['installation_id'])
    need(identifier.version == 4 and str(identifier) == receipt['installation_id'], 'invalid_state')
    stem = identifier.hex
    need(receipt['container'] == 'omniforge-core-' + stem and receipt['volume'] == 'omniforge-core-' + stem + '-data'
         and receipt['database'] == 'omniforge_rebuild_' + stem and receipt['role'] == 'omniforge_rebuild'
         and type(receipt['port']) is int and 1024 <= receipt['port'] <= 65535, 'invalid_state')
    info = root.stat()
    need(type(receipt['root_device']) is int and type(receipt['root_inode']) is int
         and receipt['root_inode'] > 0, 'invalid_state')
    need((info.st_dev, info.st_ino) == (receipt['root_device'], receipt['root_inode']))
    return receipt


def checked(root, ports, *, lock_handle=None):
    from services.api.settings import Settings
    receipt = _receipt(root, ports)
    need(receipt['stage'] == 'ready', 'partial_state')
    need(re.fullmatch(r'[0-9a-f]{64}', receipt['container_id'])
         and re.fullmatch(r'sha256:[0-9a-f]{64}', receipt['image_id']), 'invalid_state')
    for path in (root / 'artifacts', root / 'artifacts/staging', root / 'artifacts/blobs'):
        node(path, directory=True)
        ports.private(path)
    config_raw = read(root, 'config.json', ports)
    need(hashlib.sha256(config_raw).hexdigest() == receipt['config_sha256'])
    password = read(root, 'postgres-password', ports).decode('ascii')
    token = read(root, 'auth-token', ports).decode('ascii')
    need(re.fullmatch(r'[A-Za-z0-9_-]{64}', password) and re.fullmatch(r'[A-Za-z0-9_-]{64}', token), 'invalid_state')
    expected = configuration(root, receipt, password)
    need(decode(config_raw) == expected)
    Settings(expected['database_url'], Path(expected['artifact_root']))
    _lock_file(root, ports, lock_handle)
    return receipt


def configuration(root, receipt, password):
    from sqlalchemy.engine import URL
    return {'database_url': URL.create('postgresql+psycopg', username=receipt['role'], password=password,
        host='127.0.0.1', port=receipt['port'], database=receipt['database']).render_as_string(hide_password=False),
        'artifact_root': str(root / 'artifacts')}


def _secret_sources(secret):
    """Exact spellings of an already admitted local path; never resolve/open it."""
    sources = [secret]
    local = re.fullmatch(r'([A-Za-z]):\\([^/:]+)', secret)
    if local:
        components = local[2].split('\\')
        if all(component not in ('', '.', '..') for component in components):
            sources.append('/run/desktop/mnt/host/' + local[1].lower() + '/' + '/'.join(components))
    return tuple(sources)


def _health_command(receipt):
    return 'pg_isready -h 127.0.0.1 -p 5432 -U ' + receipt['role'] + ' -d ' + receipt['database']


def owned(root, receipt, ports, *, require_tcp_health=False, startup_probe=False):
    def check_volume():
        volume = one(ports, ['volume', 'inspect', receipt['volume']])
        need(volume_pin(volume, receipt) == receipt['volume_pin'])

    def inspect_state():
        container = one(ports, ['container', 'inspect', receipt['container_id']])
        state = _container_state(root, receipt, container)
        if require_tcp_health:
            need(container['Config'].get('Healthcheck', {}).get('Test') == ['CMD-SHELL', _health_command(receipt)],
                 'health_probe_unconfirmed')
        return state

    if startup_probe:
        # Only after both targets passed sequential preflight under the
        # same lock. Join even on failure and keep the volume error primary.
        # A slow volume check must not age a completed process observation.
        need(require_tcp_health)
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=1) as pool:
            volume = pool.submit(check_volume)
            try:
                state = inspect_state()
            except Exception:
                volume.result()
                raise
            # Completion can race the response. A healthy observation
            # always needs a new check after the volume is confirmed.
            refresh = not volume.done() or (state.get('Health') or {}).get('Status') == 'healthy'
            volume.result()
        if refresh:
            current = inspect_state()
            need(all(current.get(key) == state.get(key) for key in ('StartedAt', 'Pid', 'Status')),
                 'store_start_changed')
            return current
        return state
    check_volume()
    return inspect_state()


def _container_state(root, receipt, container):
    config, host = container['Config'], container['HostConfig']
    need(container['Id'] == receipt['container_id'] and container['Name'] == '/' + receipt['container']
         and container['Image'] == receipt['image_id'] and config['Image'] == IMAGE
         and config.get('Labels') == labels(receipt))
    need(host['NetworkMode'] == 'bridge' and host['RestartPolicy']['Name'] == 'no'
         and not host['Privileged'] and not host.get('AutoRemove') and not host.get('PublishAllPorts')
         and not host.get('Binds') and not host.get('CapAdd') and not host.get('Devices'))
    bindings = {'5432/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(receipt['port'])}]}
    need(host['PortBindings'] == bindings)
    mounts = container['Mounts']
    observed_mounts = {(item['Destination'], item['Type'],
         item.get('Name') if item['Type'] == 'volume' else item['Source'], item['RW']) for item in mounts}
    need(len(mounts) == 2 and any(observed_mounts == {
        ('/var/lib/postgresql/data', 'volume', receipt['volume'], True),
        ('/run/secrets/postgres-password', 'bind', source, False)}
        for source in _secret_sources(str(root / 'postgres-password'))))
    environment = config['Env']
    need('POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password' in environment
         and 'POSTGRES_USER=' + receipt['role'] in environment
         and 'POSTGRES_DB=' + receipt['database'] in environment
         and not any(item.startswith('POSTGRES_PASSWORD=') for item in environment))
    state = container['State']
    need(not state.get('Paused') and not state.get('Restarting') and not state.get('Dead'))
    need(state['Status'] in ('created', 'exited', 'running')
         and type(state['Running']) is bool and state['Running'] == (state['Status'] == 'running'))
    if state['Running']:
        need(container['NetworkSettings']['Ports'] == bindings)
    return state


def _prepare_plan(root, receipt):
    return {'root': str(root), **{key: receipt[key] for key in (
        'installation_id', 'root_device', 'root_inode', 'container', 'volume',
        'image_id', 'port', 'database', 'role')}, 'labels': labels(receipt)}


def observe_partial(root, ports, *, exclusive_custody=False):
    """Read-only current partial state; caller owns exclusive external namespace custody.

    The guarantee covers the original absence checks through this observation,
    excluding outside create/replacement/start operations throughout. The local
    lock alone excludes only cooperating profile operations. An unrecorded create
    result matches intent only under that caller guarantee. No receipt is upgraded
    and no lifecycle authority is returned.
    """
    need(exclusive_custody is True, 'exclusive_custody_required')
    initial = _receipt(root, ports)
    need(initial['stage'] == 'preparing', 'partial_state')
    _lock_file(root, ports)
    with ports.lock(root) as handle:
        need(handle is not None, 'ownership_unconfirmed')
        receipt = _receipt(root, ports)
        need(receipt == initial and receipt['stage'] == 'preparing', 'partial_state')
        _lock_file(root, ports, handle)
        need(receipt['image_id'] == IMAGE, 'ownership_unconfirmed')
        # Missing historical provenance is never reconstructed from resource labels.
        need((root / PROVENANCE).exists(), 'partial_provenance_missing')
        raw = read(root, PROVENANCE, ports)
        proof = decode(raw)
        need(type(proof) is dict and set(proof) == {
            'version', 'plan', 'absent_before_create', 'volume_attempted',
            'volume_pin', 'container_attempted', 'container_id'}, 'invalid_state')
        need(type(proof['version']) is int and proof['version'] == 1
             and encoded(proof['plan']) == encoded(_prepare_plan(root, receipt))
             and proof['absent_before_create'] == ['container', 'volume'], 'ownership_unconfirmed')
        need(type(proof['volume_attempted']) is bool and type(proof['container_attempted']) is bool
             and (not proof['container_attempted'] or proof['volume_attempted']), 'invalid_state')
        for field in ('volume_pin', 'container_id'):
            value = proof[field]
            need(value is None or type(value) is str and re.fullmatch('[0-9a-f]{64}', value), 'invalid_state')
        need(proof['volume_pin'] is None or proof['volume_attempted'], 'invalid_state')
        need(not proof['container_attempted'] or proof['volume_pin'] is not None, 'invalid_state')
        need(proof['container_id'] is None or proof['container_attempted'], 'invalid_state')
        for field in ('volume_pin', 'container_id'):
            value = receipt[field]
            need(value is None or value == proof[field], 'ownership_unconfirmed')
        image = one(ports, ['image', 'inspect', IMAGE])
        need(image['Id'] == IMAGE and image['Os'] == 'linux' and image['Architecture'] == 'amd64', 'image_unavailable')
        volume = ports.inspect_optional('volume', receipt['volume'])
        container = ports.inspect_optional('container', receipt['container'])
        volume_status, container_status = 'absent', 'absent'
        volume_identity = container_identity = 'absent'
        if volume is not None:
            need(proof['volume_attempted'], 'ownership_unconfirmed')
            observed_pin = volume_pin(volume, receipt)
            need(proof['volume_pin'] is None or observed_pin == proof['volume_pin'])
            volume_status = 'present'
            volume_identity = 'recorded' if proof['volume_pin'] is not None else 'intent_matched'
        if container is not None:
            need(proof['container_attempted'] and volume is not None, 'ownership_unconfirmed')
            identifier = container.get('Id')
            need(type(identifier) is str and re.fullmatch('[0-9a-f]{64}', identifier), 'ownership_unconfirmed')
            need(proof['container_id'] is None or proof['container_id'] == identifier)
            state = _container_state(root, {**receipt, 'container_id': identifier}, container)
            need(not state['Running'], 'partial_running')
            need(type(state.get('Pid')) is int and state['Pid'] == 0
                 and type(state.get('ExitCode')) is int and type(state.get('OOMKilled')) is bool, 'partial_state')
            need(state['Status'] != 'created' or state['ExitCode'] == 0 and not state['OOMKilled'], 'partial_state')
            container_status = 'created' if state['Status'] == 'created' else 'stopped'
            container_identity = 'recorded' if proof['container_id'] is not None else 'intent_matched'
        # Re-observe protected pointers; no file or resource mutation is performed.
        need(read(root, PROVENANCE, ports) == raw and _receipt(root, ports) == receipt)
        _lock_file(root, ports, handle)
        return {'status': 'partial_observed', 'installation_id': receipt['installation_id'],
                'ready': False, 'volume': volume_status, 'container': container_status,
                'volume_identity': volume_identity, 'container_identity': container_identity,
                'volume_attempted': proof['volume_attempted'], 'container_attempted': proof['container_attempted'],
                'shutdown': ('not_applicable' if container is None else 'never_started' if container_status == 'created'
                             else 'clean_exit' if state['ExitCode'] == 0 and not state['OOMKilled'] else 'unconfirmed'),
                'application': 'not_supervised'}


def prepare(root, ports):
    from services.api.settings import Settings
    canonical(root, new=True)
    image = one(ports, ['image', 'inspect', IMAGE])
    need(image['Id'] == IMAGE and image['Os'] == 'linux' and image['Architecture'] == 'amd64', 'image_unavailable')
    root.mkdir()
    ports.protect(root)  # No credential bytes exist before ACL protection/readback.
    info = root.stat()
    identifier = uuid4()
    receipt = {'version': 1, 'installation_id': str(identifier), 'root_device': info.st_dev,
        'root_inode': info.st_ino, 'container': 'omniforge-core-' + identifier.hex, 'container_id': None,
        'volume': 'omniforge-core-' + identifier.hex + '-data', 'volume_pin': None,
        'image_id': image['Id'], 'port': ports.port(), 'database': 'omniforge_rebuild_' + identifier.hex,
        'role': 'omniforge_rebuild', 'stage': 'preparing', 'config_sha256': None}
    need(type(receipt['port']) is int and 1024 <= receipt['port'] <= 65535, 'port_unavailable')
    write(root, 'resource-receipt.json', encoded(receipt), ports, fresh=True)
    write(root, 'operation.lock', b'0', ports, fresh=True)
    with ports.lock(root):
        ports.absent('container', receipt['container'])
        ports.absent('volume', receipt['volume'])
        proof = {'version': 1, 'plan': _prepare_plan(root, receipt),
            'absent_before_create': ['container', 'volume'], 'volume_attempted': False,
            'volume_pin': None, 'container_attempted': False, 'container_id': None}
        write(root, PROVENANCE, encoded(proof), ports, fresh=True)
        password = secrets.token_urlsafe(48)
        write(root, 'postgres-password', password.encode('ascii'), ports, fresh=True)
        write(root, 'auth-token', secrets.token_urlsafe(48).encode('ascii'), ports, fresh=True)
        for name in ('artifacts', 'artifacts/staging', 'artifacts/blobs'):
            (root / name).mkdir()
            ports.private(root / name)
        config = configuration(root, receipt, password)
        Settings(config['database_url'], Path(config['artifact_root']))
        raw = encoded(config)
        write(root, 'config.json', raw, ports, fresh=True)
        receipt['config_sha256'] = hashlib.sha256(raw).hexdigest()
        arguments = [value for key, value in labels(receipt).items() for value in ('--label', key + '=' + value)]
        proof['volume_attempted'] = True
        write(root, PROVENANCE, encoded(proof), ports)
        ports.docker_call(['volume', 'create', '--driver', 'local', *arguments, receipt['volume']])
        receipt['volume_pin'] = volume_pin(one(ports, ['volume', 'inspect', receipt['volume']]), receipt)
        proof['volume_pin'] = receipt['volume_pin']
        write(root, PROVENANCE, encoded(proof), ports)
        write(root, 'resource-receipt.json', encoded(receipt), ports)
        proof['container_attempted'] = True
        write(root, PROVENANCE, encoded(proof), ports)
        raw_id = ports.docker_call(['container', 'create', '--pull', 'never', '--platform', 'linux/amd64',
            '--name', receipt['container'], *arguments, '--restart', 'no', '--network', 'bridge',
            '--publish', f"127.0.0.1:{receipt['port']}:5432",
            '--mount', f"type=volume,src={receipt['volume']},dst=/var/lib/postgresql/data",
            '--mount', f"type=bind,src={root / 'postgres-password'},dst=/run/secrets/postgres-password,readonly",
            '--env', 'POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password',
            '--env', 'POSTGRES_USER=' + receipt['role'], '--env', 'POSTGRES_DB=' + receipt['database'],
            '--health-cmd', _health_command(receipt),
            '--health-interval', '2s', '--health-timeout', '2s', '--health-retries', '30', IMAGE])
        identifier_text = raw_id.decode('ascii')
        need(re.fullmatch(r'[0-9a-f]{64}', identifier_text), 'partial_state')
        receipt['container_id'] = identifier_text
        state = owned(root, receipt, ports)
        proof['container_id'] = identifier_text
        write(root, PROVENANCE, encoded(proof), ports)
        need(state['Status'] == 'created' and state['Running'] is False, 'partial_state')
        receipt['stage'] = 'ready'
        write(root, 'resource-receipt.json', encoded(receipt), ports)
    return {'status': 'prepared', 'installation_id': receipt['installation_id'], 'database': 'stopped', 'application': 'not_supervised'}


def lifecycle(action, root, ports):
    need(action in ('start', 'stop', 'status'), 'invalid_action')
    checked(root, ports)
    with ports.lock(root) as lock_handle:
        need(lock_handle is not None, 'ownership_unconfirmed')
        receipt = checked(root, ports, lock_handle=lock_handle)
        state = owned(root, receipt, ports)
        if action == 'start':
            deadline = ports.clock() + 90
            if not state['Running']:
                ports.docker_call(['container', 'start', receipt['container_id']])
            for attempt in range(60):
                need(ports.clock() < deadline, 'start_unconfirmed')
                state = owned(root, receipt, ports)
                if state['Running'] and state.get('Health', {}).get('Status') == 'healthy':
                    need(ports.clock() < deadline, 'start_unconfirmed')
                    break
                need(state['Running'], 'start_unconfirmed')
                ports.pause()
            else:
                raise ProfileError('start_unconfirmed')
        elif action == 'stop' and state['Running']:
            ports.docker_call(['container', 'stop', '--time', '20', receipt['container_id']])
            state = owned(root, receipt, ports)
            need(not state['Running'] and state['Status'] == 'exited' and state.get('ExitCode') == 0, 'stop_unconfirmed')
        if action == 'stop' and state['Status'] == 'exited':
            need(state.get('ExitCode') == 0, 'stop_unconfirmed')
        return {'status': 'observed', 'installation_id': receipt['installation_id'],
                'database': 'running' if state['Running'] else 'stopped',
                'health': state.get('Health', {}).get('Status', 'not_running') if state['Running'] else 'not_running',
                'shutdown': 'not_stopped' if state['Running'] else ('never_started' if state['Status'] == 'created' else
                    ('clean_exit' if state.get('ExitCode') == 0 else 'unconfirmed')),
                'application': 'not_supervised'}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ProfileError('invalid_arguments')


def main(argv=None, *, ports=None):
    parser = _Parser(prog='omniforge-local-core', description=__doc__)
    parser.add_argument('action', choices=('prepare', 'start', 'stop', 'status', 'partial-status'))
    parser.add_argument('private_root', type=Path)
    parser.add_argument('--exclusive-operation-custody', action='store_true')
    try:
        args = parser.parse_args(argv)
        need(not args.exclusive_operation_custody or args.action == 'partial-status', 'invalid_arguments')
        adapter = ports if ports is not None else WindowsPorts()
        if args.action == 'partial-status':
            result = observe_partial(args.private_root, adapter, exclusive_custody=args.exclusive_operation_custody)
        else:
            result = prepare(args.private_root, adapter) if args.action == 'prepare' else lifecycle(args.action, args.private_root, adapter)
        print(json.dumps(result, sort_keys=True))
        return 0
    except KeyboardInterrupt:
        print('{"code":"cancelled","status":"unconfirmed"}')
        return 130
    except Exception as error:
        code = error.code if type(error) is ProfileError else 'operation_unconfirmed'
        print(json.dumps({'status': 'unconfirmed', 'code': code}, sort_keys=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
