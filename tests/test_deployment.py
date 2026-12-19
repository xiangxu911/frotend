import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location('morrow_deploy_receiver', Path(__file__).resolve().parents[1] / 'scripts/deploy_receiver.py')
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)
SHA = 'a' * 40


class DeploymentBoundaryTest(unittest.TestCase):
    def archive(self, extra=(), marker=SHA + '\n'):
        content = io.BytesIO()
        with tarfile.open(fileobj=content, mode='w:gz') as result:
            for name in ('app.py', 'wsgi.py', 'requirements.txt', 'package-lock.json', 'nook-release-sha'):
                value = (marker if name == 'nook-release-sha' else 'fixture').encode()
                member = tarfile.TarInfo(name)
                member.size = len(value)
                result.addfile(member, io.BytesIO(value))
            for member in extra:
                result.addfile(member, io.BytesIO(b'x' * member.size) if member.isfile() else None)
        content.seek(0)
        return tarfile.open(fileobj=content, mode='r:gz')

    def test_only_deploy_command_with_exact_sha_and_run_id_is_accepted(self):
        self.assertEqual(receiver.parse_command('deploy ' + SHA + ' 123-1'), (SHA, '123-1'))
        for value in ('', 'bash', 'deploy main 123-1', 'deploy ' + SHA + ' ../bad',
                      'deploy ' + SHA + ' 123-1; id', 'deploy ' + SHA + ' 123-1\n'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                receiver.parse_command(value)

    def test_gateway_hands_only_validated_protocol_to_the_fixed_sudo_command(self):
        calls = []

        class Input:
            def __init__(self):
                self.data = bytearray()
                self.closed = False
            def write(self, value):
                self.data.extend(value)
            def close(self):
                self.closed = True

        class Child:
            def __init__(self, argv, **kwargs):
                calls.append(argv)
                self.stdin = Input()
            def wait(self):
                calls.append(bytes(self.stdin.data))
                return 0

        self.assertEqual(receiver.handoff_to_root('deploy ' + SHA + ' 123-1', io.BytesIO(b'archive'), Child), 0)
        self.assertEqual(calls[0], receiver.ROOT_HANDOFF)
        self.assertEqual(calls[1], f'deploy {SHA} 123-1\narchive'.encode())
        with self.assertRaises(ValueError):
            receiver.handoff_to_root('id', io.BytesIO(), Child)

    def test_archive_root_and_platform_paths_are_rejected(self):
        for name in ('//server/share', 'C:/Windows/system.ini', '././../escape', 'a/./b'):
            member = tarfile.TarInfo(name)
            with self.subTest(name=name), self.archive([member]) as archive, self.assertRaises(ValueError):
                receiver.checked_members(archive, SHA)

    def test_snapshot_restore_rejects_links_and_paths_outside_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            content = io.BytesIO()
            with tarfile.open(fileobj=content, mode='w:gz') as archive:
                for name, kind in (('data', tarfile.DIRTYPE), ('data/file', tarfile.REGTYPE)):
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    member.size = 1 if kind == tarfile.REGTYPE else 0
                    archive.addfile(member, io.BytesIO(b'x') if member.size else None)
            content.seek(0)
            with tarfile.open(fileobj=content, mode='r:gz') as archive:
                receiver.restore_data_snapshot(archive, destination)
            self.assertEqual((destination / 'data/file').read_bytes(), b'x')

            content = io.BytesIO()
            with tarfile.open(fileobj=content, mode='w:gz') as archive:
                member = tarfile.TarInfo('../outside')
                member.size = 1
                archive.addfile(member, io.BytesIO(b'x'))
            content.seek(0)
            with tarfile.open(fileobj=content, mode='r:gz') as archive, self.assertRaises(ValueError):
                receiver.restore_data_snapshot(archive, destination)

    def test_build_runs_in_a_restricted_systemd_unit(self):
        captured = []
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source'
            source.mkdir()
            with mock.patch.object(receiver, 'run', side_effect=lambda args, **kwargs: captured.append(args)):
                receiver._build_command(source, 'morrow-build-test', ['/usr/bin/true'])
        args = captured[0]
        self.assertEqual(args[0], receiver.SYSTEMD_RUN)
        self.assertIn(f'--uid={receiver.BUILD_USER}', args)
        self.assertIn(f'--property=InaccessiblePaths={receiver.SHARED}', args)
        self.assertIn(f'--property=InaccessiblePaths={receiver.BACKUPS}', args)
        self.assertIn(['/usr/bin/true'][-1], args)
        self.assertNotIn(receiver.SYSTEMCTL, args)

    def test_complete_checked_source_is_accepted(self):
        with self.archive() as archive:
            self.assertEqual(len(receiver.checked_members(archive, SHA)), 5)
        with self.archive(marker='b' * 40 + '\n') as archive, self.assertRaises(ValueError):
            receiver.checked_members(archive, SHA)

    def test_paths_links_runtime_files_and_duplicates_are_rejected(self):
        for name in ('../escape', '/absolute', 'static/../../escape', 'static\\escape',
                     '.env', '.venv/bin/python', 'data/nook.db', '.git/config', 'node_modules/a', 'app.py'):
            member = tarfile.TarInfo(name)
            with self.subTest(name=name), self.archive([member]) as archive, self.assertRaises(ValueError):
                receiver.checked_members(archive, SHA)
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE):
            member = tarfile.TarInfo('static/link')
            member.type = kind
            member.linkname = '/etc/passwd'
            with self.subTest(kind=kind), self.archive([member]) as archive, self.assertRaises(ValueError):
                receiver.checked_members(archive, SHA)

    def test_archive_limits_prevent_unbounded_upload_and_expansion(self):
        with self.archive() as archive, mock.patch.object(receiver, 'MAX_EXPANDED', 1), self.assertRaises(ValueError):
            receiver.checked_members(archive, SHA)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'upload.tar.gz'
            with mock.patch.object(receiver, 'MAX_ARCHIVE', 2), self.assertRaises(ValueError):
                receiver.receive_archive(io.BytesIO(b'123'), target)
            self.assertEqual(target.stat().st_size, 0)

    def test_readiness_requires_the_app_marker_and_legacy_is_only_for_old_rollbacks(self):
        def response(value):
            stream=io.BytesIO(json.dumps(value).encode())
            stream.status=200
            return stream
        with mock.patch.object(receiver.urllib.request,'urlopen',return_value=response({'service':'morrow','ok':True})):
            self.assertTrue(receiver.healthy())
        with mock.patch.object(receiver.time,'sleep'),mock.patch.object(receiver.urllib.request,'urlopen',side_effect=lambda *a,**k:response({'service':'other','ok':True})) as get:
            self.assertFalse(receiver.healthy())
            self.assertTrue(all('/api/health/live' in call.args[0] for call in get.call_args_list))
        missing=receiver.urllib.error.HTTPError('http://localhost/health',404,'missing',None,None)
        with mock.patch.object(receiver.urllib.request,'urlopen',side_effect=[missing,response({'authed':False})]):
            self.assertTrue(receiver.healthy(allow_legacy=True))
        unavailable=receiver.urllib.error.HTTPError('http://localhost/health',503,'unavailable',None,None)
        with mock.patch.object(receiver.time,'sleep'),mock.patch.object(receiver.urllib.request,'urlopen',side_effect=unavailable) as get:
            self.assertFalse(receiver.healthy(allow_legacy=True))
            self.assertTrue(all('/api/health/live' in call.args[0] for call in get.call_args_list))

    @unittest.skipUnless(os.name == 'posix', 'Requires Linux deployment filesystem semantics')
    def test_failed_readiness_restores_previous_release_and_data(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / 'app'
            shared = root / 'shared'
            previous = root / 'releases/previous'
            previous.mkdir(parents=True)
            (root / 'staging').mkdir()
            (base / 'backups').mkdir()
            config_dir = base / 'etc/morrow'
            config_dir.mkdir(parents=True)
            (shared / 'data').mkdir(parents=True)
            (shared / 'data/original').write_text('before update')
            (root / 'current').symlink_to(previous)
            source = io.BytesIO()
            with self.archive() as archive, tarfile.open(fileobj=source, mode='w:gz') as package:
                for member in archive:
                    package.addfile(member, archive.extractfile(member))
            source.seek(0)
            commands = []

            def fake_run(args, **kwargs):
                commands.append(args)
                if args == ['/usr/bin/systemctl', 'start', 'morrow'] and (root / 'current').resolve() != previous:
                    (shared / 'data/original').write_text('failed candidate changed data')

            accounts = {
                receiver.APP_USER: SimpleNamespace(pw_uid=1001, pw_gid=1001),
                receiver.BUILD_USER: SimpleNamespace(pw_uid=1002, pw_gid=1002),
            }
            with (mock.patch.object(receiver, 'ROOT', root),
                  mock.patch.object(receiver, 'RELEASES', root / 'releases'),
                  mock.patch.object(receiver, 'STAGING', root / 'staging'),
                  mock.patch.object(receiver, 'SHARED', shared),
                  mock.patch.object(receiver, 'BACKUPS', base / 'backups'),
                  mock.patch.object(receiver, 'DEPLOY_CONFIG', config_dir / 'deploy.json'),
                  mock.patch('pwd.getpwnam', side_effect=accounts.__getitem__),
                  mock.patch.object(receiver.os, 'getgrouplist', side_effect=lambda _name, gid: [gid]),
                  mock.patch.object(receiver, '_open_deploy_lock', return_value=(root / 'test.lock').open('w+')),
                  mock.patch.object(receiver.os, 'chown'), mock.patch.object(receiver, 'run', side_effect=fake_run),
                  mock.patch.object(receiver, 'healthy', side_effect=[False, True])):
                with self.assertRaisesRegex(RuntimeError, 'did not become ready'):
                    receiver.deploy(SHA, '123-1', source)
            self.assertEqual((root / 'current').resolve(), previous)
            self.assertEqual((shared / 'data/original').read_text(), 'before update')
            self.assertEqual((base / 'backups/deploy-123-1/failed-data/original').read_text(), 'failed candidate changed data')
            self.assertEqual(commands[-1], ['/usr/bin/systemctl', 'start', 'morrow'])
            self.assertTrue(all('morrow-tunnel' not in command for command in commands))


if __name__ == '__main__':
    unittest.main()
