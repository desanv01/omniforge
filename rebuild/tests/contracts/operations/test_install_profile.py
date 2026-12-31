"""Synthetic ports only: never invokes Windows ACL tools or a Docker engine."""
from contextlib import contextmanager, nullcontext, redirect_stdout
import copy
import io
import json
from pathlib import Path, PureWindowsPath
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from infra.core import install_profile as profile


class Ports:
    def __init__(self):
        self.calls, self.protected = [], set()
        self.volume, self.container = None, None
        self.fail, self.busy, self.bad_acl = None, False, False
        self.elapsed = 0
        self.healthy = True

    def protect(self, root):
        # Root protection must precede any credential, receipt or directory.
        assert list(root.iterdir()) == []
        self.protected.add(root)

    def private(self, path, protected=False):
        assert any(path == root or root in path.parents for root in self.protected)
        profile.need(not self.bad_acl, 'acl_unconfirmed')

    @contextmanager
    def lock(self, root):
        profile.need(not self.busy, 'operation_busy')
        with (root / 'operation.lock').open('r+b') as handle:
            yield handle

    def absent(self, kind, name):
        self.calls.append((kind, 'absent', name))
        profile.need(not (self.container if kind == 'container' else self.volume), 'resource_exists')

    def inspect_optional(self, kind, name):
        self.calls.append((kind, 'inspect', name))
        return copy.deepcopy(self.container if kind == 'container' else self.volume)

    def port(self):
        return 35432

    def clock(self):
        return self.elapsed

    def pause(self):
        self.elapsed += 2

    def docker_call(self, args):
        self.calls.append(tuple(args))
        if self.fail == tuple(args[:2]):
            raise RuntimeError('HOSTILE_SECRET_SENTINEL')
        action = tuple(args[:2])
        if action == ('image', 'inspect'):
            result = [{'Id': profile.IMAGE, 'Os': 'linux', 'Architecture': 'amd64'}]
        elif action == ('volume', 'create'):
            labels = dict(args[i+1].split('=', 1) for i, item in enumerate(args) if item == '--label')
            self.volume = {'Name': args[-1], 'Labels': labels, 'Driver': 'local',
                           'Scope': 'local', 'Options': None, 'CreatedAt': '2026-12-01T00:00:00Z'}
            return args[-1].encode()
        elif action == ('volume', 'inspect'):
            result = [self.volume]
        elif action == ('container', 'create'):
            labels = dict(args[i+1].split('=', 1) for i, item in enumerate(args) if item == '--label')
            environment = [args[i+1] for i, item in enumerate(args) if item == '--env']
            binding = args[args.index('--publish') + 1].split(':')[1]
            secret_mount = [args[i+1] for i, item in enumerate(args) if item == '--mount'][1]
            secret = secret_mount.split(',src=', 1)[1].split(',dst=', 1)[0]
            self.container = {'Id': 'a'*64, 'Name': '/' + args[args.index('--name')+1],
                'Image': profile.IMAGE, 'Config': {'Image': profile.IMAGE, 'Labels': labels, 'Env': environment},
                'HostConfig': {'NetworkMode': 'bridge', 'RestartPolicy': {'Name': 'no'},
                    'Privileged': False, 'AutoRemove': False, 'PublishAllPorts': False, 'Binds': None,
                    'CapAdd': None, 'Devices': [], 'PortBindings': {'5432/tcp': [{'HostIp': '127.0.0.1', 'HostPort': binding}]}},
                'Mounts': [{'Destination': '/var/lib/postgresql/data', 'Type': 'volume',
                            'Name': self.volume['Name'], 'RW': True},
                           {'Destination': '/run/secrets/postgres-password', 'Type': 'bind', 'Source': secret, 'RW': False}],
                'State': copy.deepcopy(getattr(self, 'initial_state', {'Status': 'created', 'Running': False, 'ExitCode': 0})),
                'NetworkSettings': {'Ports': {}}}
            if self.container['State']['Running']:
                self.container['NetworkSettings']['Ports'] = copy.deepcopy(self.container['HostConfig']['PortBindings'])
            return b'a'*64
        elif action == ('container', 'inspect'):
            result = [self.container]
        elif action == ('container', 'start'):
            self.container['State'] = {'Status': 'running', 'Running': True, 'ExitCode': 0,
                                       'Health': {'Status': 'healthy' if self.healthy else 'starting'}}
            self.container['NetworkSettings']['Ports'] = copy.deepcopy(self.container['HostConfig']['PortBindings'])
            return b'a'*64
        elif action == ('container', 'stop'):
            self.container['State'] = {'Status': 'exited', 'Running': False, 'ExitCode': 0}
            self.container['NetworkSettings']['Ports'] = {}
            return b'a'*64
        else:
            raise AssertionError('Unexpected synthetic command')
        return profile.encoded(result)


class InstallProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='omniforge-install-synthetic-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / 'new-profile'
        self.ports = Ports()

    def prepared(self):
        result = profile.prepare(self.root, self.ports)
        self.assertEqual(result['database'], 'stopped')
        return result

    def partial(self, boundary):
        original = self.ports.docker_call
        def interrupted(args):
            action = tuple(args[:2])
            if boundary == 'before_volume' and action == ('volume', 'create'):
                raise RuntimeError('synthetic interruption')
            if boundary == 'before_container' and action == ('container', 'create'):
                raise RuntimeError('synthetic interruption')
            result = original(args)
            if boundary == 'lost_volume' and action == ('volume', 'create'):
                raise RuntimeError('synthetic lost result')
            if boundary == 'lost_container' and action == ('container', 'create'):
                self.ports.container['State'].update(Pid=0, OOMKilled=False)
                raise RuntimeError('synthetic lost result')
            return result
        with patch.object(self.ports, 'docker_call', side_effect=interrupted):
            with self.assertRaises(RuntimeError):
                profile.prepare(self.root, self.ports)

    def test_partial_provenance_order_and_absent_or_lost_results_read_only(self):
        for boundary, expected in (
            ('before_volume', ('absent', 'absent', 'absent', 'absent')),
            ('lost_volume', ('present', 'absent', 'intent_matched', 'absent')),
            ('before_container', ('present', 'absent', 'recorded', 'absent')),
            ('lost_container', ('present', 'created', 'recorded', 'intent_matched')),
        ):
            with self.subTest(boundary=boundary):
                self.root = Path(self.temp.name).resolve() / boundary
                self.ports = Ports()
                self.partial(boundary)
                proof = profile.decode((self.root / profile.PROVENANCE).read_bytes())
                self.assertEqual(proof['absent_before_create'], ['container', 'volume'])
                self.assertTrue(proof['volume_attempted'])
                names = [call[:2] for call in self.ports.calls]
                self.assertLess(names.index(('container', 'absent')), names.index(('volume', 'absent')))
                self.assertLess(names.index(('volume', 'absent')), names.index(('volume', 'create')) if ('volume', 'create') in names else len(names))
                files = {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()}
                resources = copy.deepcopy((self.ports.volume, self.ports.container))
                self.ports.calls.clear()
                original_read = profile.read
                def metadata_only(root, name, ports):
                    self.assertIn(name, ('resource-receipt.json', profile.PROVENANCE, 'operation.lock'))
                    return original_read(root, name, ports)
                with patch.object(profile, 'read', side_effect=metadata_only), patch.object(profile, 'configuration', side_effect=AssertionError('No credentials/config')):
                    result = profile.observe_partial(self.root, self.ports, exclusive_custody=True)
                self.assertEqual(tuple(result[key] for key in ('volume', 'container', 'volume_identity', 'container_identity')), expected)
                self.assertIs(result['ready'], False)
                self.assertEqual(files, {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()})
                self.assertEqual(resources, (self.ports.volume, self.ports.container))
                self.assertTrue(all(call[1] == 'inspect' for call in self.ports.calls))
                with self.assertRaises(profile.ProfileError) as denied:
                    profile.lifecycle('stop', self.root, self.ports)
                self.assertEqual(denied.exception.code, 'partial_state')

    def test_partial_requires_custody_and_historical_provenance_is_not_inferred(self):
        self.partial('before_volume')
        self.ports.calls.clear()
        for custody in (False, 1, None):
            with self.assertRaises(profile.ProfileError) as caught:
                profile.observe_partial(self.root, self.ports, exclusive_custody=custody)
            self.assertEqual(caught.exception.code, 'exclusive_custody_required')
        (self.root / profile.PROVENANCE).unlink()  # Owned synthetic historical fixture.
        with self.assertRaises(profile.ProfileError) as caught:
            profile.observe_partial(self.root, self.ports, exclusive_custody=True)
        self.assertEqual(caught.exception.code, 'partial_provenance_missing')
        self.assertEqual(self.ports.calls, [])

    def test_partial_preexisting_names_never_get_absence_proof(self):
        for kind in ('volume', 'container'):
            with self.subTest(kind=kind):
                self.root = Path(self.temp.name).resolve() / kind
                self.ports = Ports()
                setattr(self.ports, kind, {'foreign': 'preserve'})
                with self.assertRaises(profile.ProfileError):
                    profile.prepare(self.root, self.ports)
                self.assertFalse((self.root / profile.PROVENANCE).exists())
                with self.assertRaises(profile.ProfileError) as caught:
                    profile.observe_partial(self.root, self.ports, exclusive_custody=True)
                self.assertEqual(caught.exception.code, 'partial_provenance_missing')
                self.assertEqual(getattr(self.ports, kind), {'foreign': 'preserve'})

    def test_partial_foreign_running_changed_volume_and_unknown_inspect_refuse(self):
        self.partial('lost_container')
        container, volume = copy.deepcopy(self.ports.container), copy.deepcopy(self.ports.volume)
        mutations = (
            lambda: self.ports.container['Config']['Labels'].update({'foreign': 'yes'}),
            lambda: self.ports.container['HostConfig'].update(Privileged=True),
            lambda: self.ports.container['Mounts'][0].update(Name='foreign'),
            lambda: self.ports.container['State'].update(Status='running', Running=True),
            lambda: self.ports.container['State'].update(Pid=12),
            lambda: self.ports.volume.update(CreatedAt='replaced'),
        )
        for mutation in mutations:
            self.ports.container, self.ports.volume = copy.deepcopy(container), copy.deepcopy(volume)
            mutation()
            with self.assertRaises(profile.ProfileError):
                profile.observe_partial(self.root, self.ports, exclusive_custody=True)
        self.ports.container, self.ports.volume = container, volume
        with patch.object(self.ports, 'inspect_optional', side_effect=profile.ProfileError('tool_unavailable')):
            with self.assertRaises(profile.ProfileError) as caught:
                profile.observe_partial(self.root, self.ports, exclusive_custody=True)
        self.assertEqual(caught.exception.code, 'tool_unavailable')
        self.assertFalse(any(call[:2] in (('container', 'start'), ('container', 'stop')) for call in self.ports.calls))

    def test_partial_stopped_is_not_a_clean_shutdown_or_readiness_promise(self):
        self.partial('lost_container')
        for exit_code, oom in ((0, False), (137, True)):
            self.ports.container['State'] = {'Status': 'exited', 'Running': False, 'Pid': 0, 'ExitCode': exit_code, 'OOMKilled': oom}
            result = profile.observe_partial(self.root, self.ports, exclusive_custody=True)
            self.assertEqual(result['container'], 'stopped')
            self.assertEqual(result['shutdown'], 'clean_exit' if exit_code == 0 else 'unconfirmed')
            self.assertIs(result['ready'], False)

    def test_partial_pre_create_checkpoint_failure_cannot_create(self):
        original = profile.write
        def fail(root, name, raw, ports, **kwargs):
            if name == profile.PROVENANCE:
                raise OSError('synthetic checkpoint failure')
            return original(root, name, raw, ports, **kwargs)
        with patch.object(profile, 'write', side_effect=fail):
            with self.assertRaises(OSError):
                profile.prepare(self.root, self.ports)
        self.assertFalse(any(call[1] == 'create' for call in self.ports.calls))

    def test_partial_changed_plan_or_root_pin_refused_before_resource_inspection(self):
        self.partial('before_container')
        path = self.root / profile.PROVENANCE
        original = profile.decode(path.read_bytes())
        for candidate in ({**original, 'plan': {**original['plan'], 'root_inode': original['plan']['root_inode'] + 1}},
                          {**original, 'absent_before_create': ['volume']},
                          {**original, 'volume_attempted': 1}):
            path.write_bytes(profile.encoded(candidate))
            self.ports.calls.clear()
            with self.assertRaises(profile.ProfileError):
                profile.observe_partial(self.root, self.ports, exclusive_custody=True)
            self.assertEqual(self.ports.calls, [])

    def test_ready_v1_without_companion_keeps_original_lifecycle(self):
        self.prepared()
        (self.root / profile.PROVENANCE).unlink()
        self.assertEqual(profile.lifecycle('status', self.root, self.ports)['shutdown'], 'never_started')
        self.assertEqual(profile.lifecycle('start', self.root, self.ports)['health'], 'healthy')
        self.assertEqual(profile.lifecycle('stop', self.root, self.ports)['shutdown'], 'clean_exit')

    def test_partial_cli_is_fixed_metadata_and_explicit_custody(self):
        self.partial('before_container')
        for flag, expected in (([], 1), (['--exclusive-operation-custody'], 0)):
            output = io.StringIO()
            with redirect_stdout(output):
                code = profile.main(['partial-status', str(self.root), *flag], ports=self.ports)
            self.assertEqual(code, expected)
            self.assertNotIn(str(self.root), output.getvalue())
            self.assertNotIn('postgres-password', output.getvalue())
        self.assertFalse(any(call[:2] in (('container', 'start'), ('container', 'stop')) for call in self.ports.calls))

    def test_prepare_start_status_stop_preserve_exact_resources(self):
        prepared = self.prepared()
        receipt = profile.checked(self.root, self.ports)
        self.assertEqual(receipt['image_id'], profile.IMAGE)
        self.assertEqual(set(profile.decode((self.root/'config.json').read_bytes())), {'database_url', 'artifact_root'})
        files = {path.relative_to(self.root): path.read_bytes() for path in self.root.rglob('*') if path.is_file()}
        self.assertEqual(profile.lifecycle('status', self.root, self.ports)['database'], 'stopped')
        self.assertEqual(profile.lifecycle('start', self.root, self.ports)['health'], 'healthy')
        self.assertEqual(profile.lifecycle('start', self.root, self.ports)['installation_id'], prepared['installation_id'])
        self.assertEqual(profile.lifecycle('stop', self.root, self.ports)['shutdown'], 'clean_exit')
        self.assertEqual(profile.lifecycle('stop', self.root, self.ports)['database'], 'stopped')
        self.assertEqual(files, {path.relative_to(self.root): path.read_bytes() for path in self.root.rglob('*') if path.is_file()})
        self.assertEqual(sum(call[:2] == ('container', 'start') for call in self.ports.calls), 1)
        for call in self.ports.calls:
            self.assertFalse(set(call) & {'rm', 'prune', 'pull', 'ls', 'ps'})
        create = next(call for call in self.ports.calls if call[:2] == ('container', 'create'))
        self.assertIn('--pull', create)
        self.assertIn('never', create)
        self.assertNotIn((self.root/'postgres-password').read_text(), ' '.join(create))

    def test_existing_root_and_alias_refused_before_docker(self):
        self.root.mkdir()
        sentinel = self.root / 'preserve'
        sentinel.write_bytes(b'original')
        with self.assertRaises(profile.ProfileError):
            profile.prepare(self.root, self.ports)
        self.assertEqual(self.ports.calls, [])
        self.assertEqual(sentinel.read_bytes(), b'original')
        with self.assertRaises(profile.ProfileError):
            profile.canonical(self.root.parent / 'bad,path', new=True)

    def test_prepare_health_command_probes_explicit_tcp(self):
        self.prepared()
        receipt = profile.checked(self.root, self.ports)
        create = next(call for call in self.ports.calls if call[:2] == ('container', 'create'))
        command = create[create.index('--health-cmd') + 1]
        self.assertEqual(command.split(), ['pg_isready', '-h', '127.0.0.1', '-p', '5432',
                                          '-U', receipt['role'], '-d', receipt['database']])

    def test_prepare_rejects_owned_running_or_exited_initial_state(self):
        for status in ('running', 'exited'):
            with self.subTest(status=status):
                root = self.root.parent / ('unexpected-' + status)
                ports = Ports()
                ports.initial_state = {'Status': status, 'Running': status == 'running', 'ExitCode': 0}
                # Use the real ownership validator, not a fabricated validator refusal.
                with patch.object(profile, 'owned', wraps=profile.owned) as verified:
                    with self.assertRaises(profile.ProfileError) as rejected:
                        profile.prepare(root, ports)
                self.assertEqual(rejected.exception.code, 'partial_state')
                self.assertEqual(verified.call_count, 1)
                receipt = profile.decode((root/'resource-receipt.json').read_bytes())
                self.assertEqual(receipt['stage'], 'preparing')
                self.assertEqual(ports.container['State'], ports.initial_state)
                self.assertIsNotNone(ports.volume)
                self.assertTrue((root/'postgres-password').is_file())
                self.assertFalse(any(call[:2] in (('container', 'start'), ('container', 'stop')) for call in ports.calls))

    def test_partial_failure_preserved_and_cannot_control(self):
        self.ports.fail = ('container', 'create')
        with self.assertRaises(RuntimeError):
            profile.prepare(self.root, self.ports)
        self.assertEqual(profile.decode((self.root/'resource-receipt.json').read_bytes())['stage'], 'preparing')
        self.assertIsNotNone(self.ports.volume)
        self.assertTrue((self.root/'postgres-password').is_file())
        self.ports.calls.clear()
        with self.assertRaises(profile.ProfileError) as refused:
            profile.lifecycle('stop', self.root, self.ports)
        self.assertEqual(refused.exception.code, 'partial_state')
        self.assertEqual(self.ports.calls, [])

    def test_acl_config_duplicate_and_root_pin_refusals(self):
        self.prepared()
        original = (self.root/'resource-receipt.json').read_bytes()
        receipt = profile.decode(original)
        for field, wrong in [('version', True), ('root_inode', receipt['root_inode'] + 1), ('container_id', 'foreign'), ('port', True)]:
            with self.subTest(field=field):
                (self.root/'resource-receipt.json').write_bytes(profile.encoded({**receipt, field: wrong}))
                with self.assertRaises(profile.ProfileError):
                    profile.lifecycle('start', self.root, self.ports)
        (self.root/'resource-receipt.json').write_bytes(original)
        self.ports.bad_acl = True
        with self.assertRaises(profile.ProfileError) as acl:
            profile.lifecycle('start', self.root, self.ports)
        self.assertEqual(acl.exception.code, 'acl_unconfirmed')
        self.ports.bad_acl = False
        with self.assertRaises(profile.ProfileError):
            profile.decode(b'{"version":1,"version":1}')
        (self.root/'config.json').write_bytes(b'{}')
        with self.assertRaises(profile.ProfileError):
            profile.lifecycle('start', self.root, self.ports)

    def test_foreign_mount_label_image_network_and_volume_refused(self):
        self.prepared()
        baseline = copy.deepcopy(self.ports.container)
        volume = copy.deepcopy(self.ports.volume)
        variants = []
        for mutate in (lambda c: c.update(Id='b'*64), lambda c: c.update(Image='sha256:'+'b'*64),
                       lambda c: c['Config']['Labels'].update({'omniforge.installation': 'foreign'}),
                       lambda c: c['Mounts'][0].update(Name='foreign'),
                       lambda c: c['HostConfig']['PortBindings']['5432/tcp'][0].update(HostIp='0.0.0.0'),
                       lambda c: c['HostConfig'].update(Privileged=True)):
            candidate = copy.deepcopy(baseline)
            mutate(candidate)
            variants.append(candidate)
        for variant in variants:
            self.ports.container = variant
            with self.assertRaises(profile.ProfileError):
                profile.lifecycle('stop', self.root, self.ports)
        self.ports.container = baseline
        self.ports.volume['CreatedAt'] = 'changed'
        with self.assertRaises(profile.ProfileError):
            profile.lifecycle('start', self.root, self.ports)
        self.ports.volume = volume
        self.assertFalse(any(call[:2] in (('container', 'start'), ('container', 'stop')) for call in self.ports.calls))

    def test_bounded_health_busy_lock_and_unclean_exit(self):
        self.prepared()
        self.ports.healthy = False
        with self.assertRaises(profile.ProfileError) as timeout:
            profile.lifecycle('start', self.root, self.ports)
        self.assertEqual(timeout.exception.code, 'start_unconfirmed')
        self.assertLessEqual(self.ports.elapsed, 90)
        self.assertTrue(self.ports.container['State']['Running'])
        self.ports.busy = True
        with self.assertRaises(profile.ProfileError) as busy:
            profile.lifecycle('stop', self.root, self.ports)
        self.assertEqual(busy.exception.code, 'operation_busy')
        self.ports.busy = False
        self.ports.container['State'] = {'Status': 'exited', 'Running': False, 'ExitCode': 137}
        self.assertEqual(profile.lifecycle('status', self.root, self.ports)['shutdown'], 'unconfirmed')
        with self.assertRaises(profile.ProfileError) as unclean:
            profile.lifecycle('stop', self.root, self.ports)
        self.assertEqual(unclean.exception.code, 'stop_unconfirmed')

    def test_fixed_cli_failure_and_cancellation_without_raw_values(self):
        self.ports.fail = ('image', 'inspect')
        output = io.StringIO()
        with redirect_stdout(output):
            code = profile.main(['prepare', str(self.root)], ports=self.ports)
        self.assertEqual(code, 1)
        self.assertNotIn('HOSTILE_SECRET', output.getvalue())
        self.assertEqual(json.loads(output.getvalue())['code'], 'operation_unconfirmed')
        with patch.object(profile, 'prepare', side_effect=KeyboardInterrupt):
            output = io.StringIO()
            with redirect_stdout(output):
                code = profile.main(['prepare', str(self.root)], ports=self.ports)
        self.assertEqual(code, 130)
        self.assertEqual(json.loads(output.getvalue()), {'code': 'cancelled', 'status': 'unconfirmed'})

    def test_foreign_preexisting_volume_is_preserved(self):
        self.ports.volume = {'foreign': 'preserve'}
        with self.assertRaises(profile.ProfileError) as existing:
            profile.prepare(self.root, self.ports)
        self.assertEqual(existing.exception.code, 'resource_exists')
        self.assertEqual(self.ports.volume, {'foreign': 'preserve'})
        self.assertFalse((self.root/'postgres-password').exists())

    def test_cli_child_cancellation_and_timeout_settle_before_diagnostic(self):
        # No adapter initialization, Windows security call or process creation.
        adapter = object.__new__(profile.WindowsPorts)
        for failure in (KeyboardInterrupt(), subprocess.TimeoutExpired('inert', 35)):
            child = Mock(stdout=io.BytesIO(b''), stderr=io.BytesIO(b''))
            child.wait.side_effect = [failure, 0]
            with patch.object(profile.subprocess, 'Popen', return_value=child):
                with self.assertRaises(KeyboardInterrupt if isinstance(failure, KeyboardInterrupt) else profile.ProfileError):
                    adapter.run(['inert'])
            child.kill.assert_called_once()
            self.assertEqual(child.wait.call_count, 2)

    def test_receipt_replacement_failure_preserves_prior_pointer(self):
        self.prepared()
        path = self.root / 'resource-receipt.json'
        original = path.read_bytes()
        changed = {**profile.decode(original), 'stage': 'preparing'}
        for boundary in ('fsync', 'replace'):
            with self.subTest(boundary=boundary):
                with patch.object(profile.os, boundary, side_effect=OSError('HOSTILE_SECRET_SENTINEL')):
                    with self.assertRaises(OSError):
                        profile.write(self.root, path.name, profile.encoded(changed), self.ports)
                self.assertEqual(path.read_bytes(), original)
        retained = list(self.root.glob('.resource-receipt-*.tmp'))
        self.assertEqual(len(retained), 2)
        self.assertTrue(all(item.is_file() for item in retained))
        profile.write(self.root, path.name, profile.encoded(changed), self.ports)
        self.assertEqual(profile.decode(path.read_bytes()), changed)
        self.assertEqual(len(list(self.root.glob('.resource-receipt-*.tmp'))), 2)

    def test_malformed_cli_arguments_are_fixed_and_do_not_touch_ports(self):
        for arguments in (['HOSTILE_SECRET_SENTINEL'], ['status'],
                          ['status', str(self.root), '--HOSTILE_SECRET_SENTINEL']):
            with self.subTest(arguments=arguments):
                output = io.StringIO()
                with redirect_stdout(output):
                    code = profile.main(arguments, ports=self.ports)
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(output.getvalue()), {'code': 'invalid_arguments', 'status': 'unconfirmed'})
                self.assertNotIn('HOSTILE_SECRET', output.getvalue())
        self.assertEqual(self.ports.calls, [])

    def test_exact_windows_and_desktop_secret_bind_representations(self):
        self.prepared()
        receipt = profile.checked(self.root, self.ports)
        root = PureWindowsPath(r'C:\Synthetic\CaseSensitive\Profile')
        original = r'C:\Synthetic\CaseSensitive\Profile\postgres-password'
        desktop = '/run/desktop/mnt/host/c/Synthetic/CaseSensitive/Profile/postgres-password'
        self.assertEqual(profile._secret_sources(original), (original, desktop))
        for allowed in (original, desktop):
            with self.subTest(allowed=allowed):
                self.ports.container['Mounts'][1]['Source'] = allowed
                self.assertEqual(profile.owned(root, receipt, self.ports)['Status'], 'created')
        for refused in (
                r'c:\Synthetic\CaseSensitive\Profile\postgres-password',
                r'C:\synthetic\CaseSensitive\Profile\postgres-password',
                'C:/Synthetic/CaseSensitive/Profile/postgres-password',
                '/host_mnt/c/Synthetic/CaseSensitive/Profile/postgres-password',
                '/run/desktop/mnt/host/C/Synthetic/CaseSensitive/Profile/postgres-password',
                '/run/desktop/mnt/host/d/Synthetic/CaseSensitive/Profile/postgres-password',
                '/run/desktop/mnt/host/c/synthetic/CaseSensitive/Profile/postgres-password',
                '/run/desktop/mnt/host/c/Synthetic/CaseSensitive/Profile/../Profile/postgres-password',
                '/run/desktop/mnt/host/c/Synthetic/CaseSensitive/Profile/./postgres-password',
                '/run/desktop/mnt/host/c//Synthetic/CaseSensitive/Profile/postgres-password',
                desktop + '/', desktop + '-near', '/prefix' + desktop):
            with self.subTest(refused=refused):
                self.ports.container['Mounts'][1]['Source'] = refused
                with self.assertRaises(profile.ProfileError):
                    profile.owned(root, receipt, self.ports)
        # This pure spelling expansion does not map UNC, relative, drive-relative,
        # slash aliases or traversal-bearing inputs to a Desktop path.
        for unsupported in (r'\\server\share\secret', r'C:relative\secret',
                            r'C:\Synthetic\..\secret', 'C:/Synthetic/secret'):
            self.assertEqual(profile._secret_sources(unsupported), (unsupported,))

    def test_held_lock_uses_owned_handle_without_second_named_byte_read(self):
        self.prepared()
        held = [False]
        original_lock, original_read = self.ports.lock, profile.read
        @contextmanager
        def locked(root):
            with original_lock(root) as handle:
                held[0] = True
                try:
                    yield handle
                finally:
                    held[0] = False
        def guarded_read(root, name, ports):
            if name == 'operation.lock' and held[0]:
                raise PermissionError('Synthetic Windows byte lock rejects second read')
            return original_read(root, name, ports)
        with patch.object(self.ports, 'lock', locked), patch.object(profile, 'read', side_effect=guarded_read):
            for action in ('status', 'start', 'status', 'stop', 'status'):
                with self.subTest(action=action):
                    result = profile.lifecycle(action, self.root, self.ports)
                    self.assertEqual(result['status'], 'observed')
        self.assertEqual((self.root/'operation.lock').read_bytes(), b'0')

    def lock_fixture(self):
        self.root.mkdir()
        self.ports.protect(self.root)
        path = self.root / 'operation.lock'
        path.write_bytes(b'0')
        return path

    @unittest.skipUnless(profile.os.name == 'nt', 'Windows byte-range locks')
    def test_duplicate_windows_lock_preserves_owner_then_allows_reentry(self):
        self.lock_fixture()
        lock = profile.WindowsPorts.lock
        with lock(self.ports, self.root) as owner:
            for _ in range(2):
                with self.assertRaises(profile.ProfileError) as error:
                    with lock(self.ports, self.root):
                        self.fail('Second handle entered the protected operation')
                self.assertEqual(error.exception.code, 'operation_busy')
                profile._lock_file(self.root, self.ports, owner)
        with lock(self.ports, self.root) as next_owner:
            self.assertEqual(next_owner.read(), b'0')

    def test_windows_lock_conflict_precedes_read_and_does_not_hide_access_denial(self):
        path = self.lock_fixture()
        kernel, crt = Mock(), Mock()
        crt.get_osfhandle.return_value = 31
        kernel.LockFile.return_value = False
        denied = PermissionError(13, 'Synthetic denial')
        for code, expected in ((33, profile.ProfileError), (5, PermissionError)):
            with self.subTest(code=code), path.open('r+b') as stream:
                handle = Mock(wraps=stream)
                handle.read.side_effect = PermissionError(13, 'Synthetic locked byte')
                kernel.reset_mock()
                with (patch.object(Path, 'open', return_value=nullcontext(handle)),
                      patch.dict('sys.modules', msvcrt=crt),
                      patch.object(profile.ctypes, 'WinDLL', create=True, return_value=kernel),
                      patch.object(profile.ctypes, 'get_last_error', create=True, return_value=code),
                      patch.object(profile.ctypes, 'WinError', create=True, return_value=denied),
                      self.assertRaises(expected) as error):
                    with profile.WindowsPorts.lock(self.ports, self.root):
                        self.fail('Failed acquisition yielded the handle')
                if code == 33:
                    self.assertEqual(error.exception.code, 'operation_busy')
                else:
                    self.assertIs(error.exception, denied)
                handle.read.assert_not_called()
                kernel.LockFile.assert_called_once_with(31, 0, 0, 1, 0)
                kernel.UnlockFile.assert_not_called()

    def test_windows_lock_revalidates_acl_identity_and_contents_before_yield(self):
        path = self.lock_fixture()
        kernel, crt = Mock(), Mock()
        crt.get_osfhandle.return_value = 31
        kernel.LockFile.return_value = kernel.UnlockFile.return_value = True
        actual = path.stat()
        different = Mock(st_mode=actual.st_mode, st_dev=actual.st_dev, st_ino=actual.st_ino + 1)
        for checks, acl, content, expected, acquired in (
            ([different], [None], b'0', 'ownership_unconfirmed', False),
            ([actual, different], [None, None], b'0', 'ownership_unconfirmed', True),
            ([actual], [profile.ProfileError('acl_unconfirmed')], b'0', 'acl_unconfirmed', False),
            ([actual], [None, profile.ProfileError('acl_unconfirmed')], b'0', 'acl_unconfirmed', True),
            ([actual, actual], [None, None], b'00', 'invalid_state', True),
        ):
            with self.subTest(expected=expected, acquired=acquired):
                path.write_bytes(content)
                kernel.reset_mock()
                with (patch.dict('sys.modules', msvcrt=crt),
                      patch.object(profile.ctypes, 'WinDLL', create=True, return_value=kernel),
                      patch.object(profile.os, 'fstat', side_effect=checks),
                      patch.object(self.ports, 'private', side_effect=acl),
                      self.assertRaises(profile.ProfileError) as error):
                    with profile.WindowsPorts.lock(self.ports, self.root):
                        self.fail('Unverified lock yielded the handle')
                self.assertEqual(error.exception.code, expected)
                if acquired:
                    kernel.LockFile.assert_called_once_with(31, 0, 0, 1, 0)
                    kernel.UnlockFile.assert_called_once_with(31, 0, 0, 1, 0)
                else:
                    kernel.LockFile.assert_not_called()
                    kernel.UnlockFile.assert_not_called()

    def test_lock_content_identity_and_post_lock_config_remain_checked(self):
        self.prepared()
        lock = self.root / 'operation.lock'
        lock.write_bytes(b'x')
        with self.assertRaises(profile.ProfileError):
            profile.lifecycle('status', self.root, self.ports)
        lock.write_bytes(b'0')
        with lock.open('r+b') as handle:
            opened = profile.os.fstat(handle.fileno())
            wrong = Mock(st_mode=opened.st_mode, st_dev=opened.st_dev, st_ino=opened.st_ino + 1)
            with patch.object(profile.os, 'fstat', return_value=wrong):
                with self.assertRaises(profile.ProfileError):
                    profile._lock_file(self.root, self.ports, handle)
        @contextmanager
        def changed_after_lock(root):
            with lock.open('r+b') as handle:
                (root/'config.json').write_bytes(b'{}')
                yield handle
        self.ports.calls.clear()
        with patch.object(self.ports, 'lock', changed_after_lock):
            with self.assertRaises(profile.ProfileError):
                profile.lifecycle('start', self.root, self.ports)
        self.assertEqual(self.ports.calls, [])


if __name__ == '__main__':
    unittest.main()
