#!/usr/bin/env python3
"""Restricted Morrow deployment gateway and root-owned receiver.

The SSH account is unprivileged. Its authorized key must force this script and
use OpenSSH's ``restrict`` option. The unprivileged path validates the original
SSH command, then invokes one exact sudoers command. The root path accepts only
a validated protocol header followed by a bounded source archive.
"""

import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:  # Windows can run the protocol and archive regression tests.
    fcntl = None
try:
    import pwd
except ImportError:  # Windows can run the protocol and archive regression tests.
    pwd = None

ROOT = Path('/opt/morrow')
RUNTIME = ROOT / 'runtime'
RUNTIME_BIN = RUNTIME / 'bin'
RUNTIME_PYTHON = RUNTIME / 'python'
PYTHON = RUNTIME_BIN / 'python3.11'
RELEASES = ROOT / 'releases'
STAGING = ROOT / 'staging'
SHARED = ROOT / 'shared'
BACKUPS = Path('/var/backups/morrow')
DEPLOY_CONFIG = Path('/etc/morrow/deploy.json')
DEPLOY_CONFIG_DIR = DEPLOY_CONFIG.parent
APP_USER = 'morrow'
BUILD_USER = 'morrow-build'
DEPLOY_USER = 'morrow-deploy'
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024
MAX_MEMBERS = 10000
MAX_COMMAND_BYTES = 128
ROOT_RECEIVER_ARG = '--root-receiver'
RECEIVER_PATH = Path('/usr/local/sbin/morrow-deploy-receiver')
SUDOERS_PATH = Path('/etc/sudoers.d/morrow-deploy')
ROOT_HANDOFF = [
    '/usr/bin/sudo', '-n', '--', str(PYTHON), str(RECEIVER_PATH), ROOT_RECEIVER_ARG,
]
SYSTEMD_RUN = '/usr/bin/systemd-run'
SYSTEMCTL = '/usr/bin/systemctl'


def parse_command(command):
    match = re.fullmatch(r'deploy ([0-9a-f]{40}) ([0-9]{1,20}-[0-9]{1,10})', command)
    if not match:
        raise ValueError('Only a checked release deployment is allowed.')
    return match.groups()


def parse_protocol_header(stream):
    line = stream.readline(MAX_COMMAND_BYTES + 1)
    if len(line) > MAX_COMMAND_BYTES or not line.endswith(b'\n'):
        raise ValueError('Invalid deployment protocol header.')
    try:
        command = line[:-1].decode('ascii')
    except UnicodeDecodeError as exc:
        raise ValueError('Invalid deployment protocol header.') from exc
    return parse_command(command)


def handoff_to_root(command, stream, popen=None):
    """Pass only the validated Morrow protocol to the fixed privileged helper."""
    sha, request_id = parse_command(command)
    popen = popen or subprocess.Popen
    child = popen(ROOT_HANDOFF, stdin=subprocess.PIPE, close_fds=True)
    try:
        child.stdin.write(f'deploy {sha} {request_id}\n'.encode('ascii'))
        shutil.copyfileobj(stream, child.stdin, length=1024 * 1024)
    except BrokenPipeError:
        pass
    finally:
        if child.stdin and not child.stdin.closed:
            child.stdin.close()
    return child.wait()


def _owned_directory(path, owner_uid, *, private=False):
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise ValueError(f'Required Morrow directory is missing: {path}') from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid:
        raise ValueError(f'Unsafe Morrow directory ownership: {path}')
    if info.st_mode & 0o022 or (private and info.st_mode & 0o077):
        raise ValueError(f'Unsafe Morrow directory permissions: {path}')
    return info


def _owned_regular_file(path, owner_uid, *, private=False):
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise ValueError(f'Required Morrow file is missing: {path}') from exc
    if not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid:
        raise ValueError(f'Unsafe Morrow file ownership: {path}')
    if info.st_mode & 0o022 or (private and info.st_mode & 0o077):
        raise ValueError(f'Unsafe Morrow file permissions: {path}')
    return info


def validate_layout():
    """Refuse symlinks, writable parents, or non-Morrow service data paths."""
    if os.geteuid() != 0:
        raise ValueError('The privileged receiver must run as root.')
    if pwd is None:
        raise ValueError('The privileged receiver requires Linux account lookup.')
    app = pwd.getpwnam(APP_USER)
    builder = pwd.getpwnam(BUILD_USER)
    deployer = pwd.getpwnam(DEPLOY_USER)
    if (app.pw_uid == 0 or builder.pw_uid == 0 or deployer.pw_uid == 0
            or len({app.pw_uid, builder.pw_uid, deployer.pw_uid}) != 3):
        raise ValueError('Morrow app, build, and deploy accounts must be separate non-root users.')
    if (app.pw_gid in os.getgrouplist(BUILD_USER, builder.pw_gid)
            or builder.pw_gid in os.getgrouplist(APP_USER, app.pw_gid)
            or app.pw_gid in os.getgrouplist(DEPLOY_USER, deployer.pw_gid)
            or builder.pw_gid in os.getgrouplist(DEPLOY_USER, deployer.pw_gid)):
        raise ValueError('The Morrow app, build, and deploy accounts must not share groups.')

    for path in (Path('/opt'), ROOT, RUNTIME, RUNTIME_BIN, RUNTIME_PYTHON,
                 RELEASES, STAGING, SHARED, Path('/var'),
                 Path('/var/backups'), BACKUPS):
        _owned_directory(path, 0, private=(path == BACKUPS))
    python_info = PYTHON.lstat()
    if stat.S_ISLNK(python_info.st_mode):
        python_target = PYTHON.resolve(strict=True)
        if not python_target.is_relative_to(RUNTIME_PYTHON.resolve(strict=True)):
            raise ValueError('The managed Python interpreter must stay inside its root-owned runtime directory.')
        parent = python_target.parent
        while parent != RUNTIME_PYTHON.parent:
            _owned_directory(parent, 0)
            parent = parent.parent
        _owned_regular_file(python_target, 0)
    else:
        _owned_regular_file(PYTHON, 0)
    _owned_directory(Path('/usr'), 0)
    _owned_directory(Path('/usr/local'), 0)
    _owned_directory(RECEIVER_PATH.parent, 0)
    _owned_regular_file(RECEIVER_PATH, 0)
    _owned_directory(SUDOERS_PATH.parent, 0)
    _owned_regular_file(SUDOERS_PATH, 0)
    expected_sudoers = (
        f'{DEPLOY_USER} ALL=(root) NOPASSWD: {PYTHON} {RECEIVER_PATH} {ROOT_RECEIVER_ARG}\n'
    )
    if SUDOERS_PATH.read_text(encoding='utf-8') != expected_sudoers:
        raise ValueError('The Morrow deploy sudoers rule does not match the single permitted command.')
    _owned_directory(DEPLOY_CONFIG_DIR, 0)
    _owned_directory(SHARED / 'data', app.pw_uid, private=True)
    _owned_regular_file(SHARED / 'morrow.env', app.pw_uid, private=True)

    current = ROOT / 'current'
    try:
        link_info = current.lstat()
    except FileNotFoundError as exc:
        raise ValueError('Morrow must be bootstrapped before deployments.') from exc
    if not stat.S_ISLNK(link_info.st_mode) or link_info.st_uid != 0:
        raise ValueError('The Morrow current pointer must be a root-owned symlink.')
    target = current.resolve(strict=True)
    if target.parent != RELEASES.resolve(strict=True) or not target.is_dir():
        raise ValueError('The Morrow current pointer must target a release under /opt/morrow/releases.')
    _owned_directory(target, 0)

    if DEPLOY_CONFIG.exists() or DEPLOY_CONFIG.is_symlink():
        _owned_regular_file(DEPLOY_CONFIG, 0)


def _read_deploy_config():
    if not DEPLOY_CONFIG.exists():
        return {}
    _owned_regular_file(DEPLOY_CONFIG, 0)
    try:
        config = json.loads(DEPLOY_CONFIG.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('Invalid root-managed deployment configuration.') from exc
    if not isinstance(config, dict) or set(config) - {'pip_index_url', 'npm_registry'}:
        raise ValueError('Deployment configuration contains unsupported fields.')
    for name in ('pip_index_url', 'npm_registry'):
        value = config.get(name)
        if value is None:
            continue
        if not isinstance(value, str) or len(value) > 2048:
            raise ValueError('Invalid package registry URL.')
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError('Package registry URLs must use HTTPS and contain no credentials.')
    return config


def checked_members(archive, sha):
    members, seen, total = [], set(), 0
    for member in archive:
        raw_name = member.name
        if not raw_name or '\x00' in raw_name or '\\' in raw_name:
            raise ValueError('Unsafe archive path.')
        # GNU tar emits a leading ./ for the root directory and its children.
        name_input = raw_name
        while name_input.startswith('./'):
            name_input = name_input[2:]
        if not name_input and member.isdir():
            continue
        path = PurePosixPath(name_input)
        if (path.is_absolute() or not path.parts or '..' in path.parts or '.' in path.parts
                or (path.parts and ':' in path.parts[0])
                or any(part in {'.', '..'} for part in name_input.split('/'))):
            raise ValueError('Unsafe archive path.')
        name = path.as_posix()
        if (name in {'.env', '.venv', 'data', 'node_modules', '.git'}
                or any(name.startswith(prefix + '/') for prefix in ('.env', '.venv', 'data', 'node_modules', '.git'))
                or name in seen or not (member.isfile() or member.isdir()) or member.size < 0):
            raise ValueError('Unsafe or duplicate archive member.')
        seen.add(name)
        total += member.size
        if total > MAX_EXPANDED or len(seen) > MAX_MEMBERS:
            raise ValueError('Source archive exceeds deployment limits.')
        members.append((member, name))

    required = {'app.py', 'wsgi.py', 'requirements.txt', 'package-lock.json', 'nook-release-sha'}
    files = {name for member, name in members if member.isfile()}
    if not required.issubset(files):
        raise ValueError('Incomplete release archive.')
    marker = next(member for member, name in members if name == 'nook-release-sha')
    if marker.size != 41 or archive.extractfile(marker).read(42) != (sha + '\n').encode('ascii'):
        raise ValueError('Source commit does not match the requested version.')
    return members


def receive_archive(stream, target):
    size = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, 'wb') as output:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_ARCHIVE:
                raise ValueError('Source archive is too large.')
            output.write(chunk)


def run(args, *, cwd=None, env=None, log=None, timeout=900):
    subprocess.run(args, cwd=cwd, env=env, stdout=log, stderr=log, check=True, timeout=timeout)


def _build_command(source, unit, command, *, environment=None, config=None, log=None):
    args = [
        SYSTEMD_RUN, '--quiet', '--wait', '--pipe', '--collect', f'--unit={unit}',
        f'--uid={BUILD_USER}', f'--working-directory={source}',
        '--property=ProtectSystem=strict', '--property=ProtectHome=yes',
        '--property=PrivateTmp=yes', '--property=PrivateDevices=yes',
        '--property=NoNewPrivileges=yes', '--property=RestrictSUIDSGID=yes',
        f'--property=ReadWritePaths={source}',
        f'--property=InaccessiblePaths={SHARED}',
        f'--property=InaccessiblePaths={BACKUPS}',
        f'--property=InaccessiblePaths={DEPLOY_CONFIG_DIR}',
        f'--property=InaccessiblePaths=/usr/local/sbin/morrow-deploy-receiver',
    ]
    for key, value in (environment or {}).items():
        args.append(f'--setenv={key}={value}')
    args.extend(command)
    run(args, cwd=source, log=log, timeout=1800)


def _finalize_release(release, app_gid):
    """Make immutable-by-app release files readable to the non-root runtime."""
    for folder, dirs, files in os.walk(release, topdown=False, followlinks=False):
        folder_path = Path(folder)
        for name in files:
            path = folder_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                resolved = path.resolve(strict=False)
                allowed_shared_links = {SHARED / 'morrow.env', SHARED / 'data'}
                if not (resolved.is_relative_to(release) or resolved.is_relative_to('/usr')
                        or resolved in allowed_shared_links):
                    raise ValueError('Build output contains an out-of-scope symlink.')
                os.chown(path, 0, app_gid, follow_symlinks=False)
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('Build output contains a special file.')
            executable = bool(info.st_mode & 0o111)
            os.chown(path, 0, app_gid, follow_symlinks=False)
            path.chmod(0o550 if executable else 0o440)
        for name in dirs:
            path = folder_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                resolved = path.resolve(strict=False)
                allowed_shared_links = {SHARED / 'morrow.env', SHARED / 'data'}
                if not (resolved.is_relative_to(release) or resolved.is_relative_to('/usr')
                        or resolved in allowed_shared_links):
                    raise ValueError('Build output contains an out-of-scope symlink.')
                os.chown(path, 0, app_gid, follow_symlinks=False)
            else:
                if not stat.S_ISDIR(info.st_mode):
                    raise ValueError('Build output contains a special directory entry.')
                os.chown(path, 0, app_gid, follow_symlinks=False)
                path.chmod(0o550)
        os.chown(folder_path, 0, app_gid, follow_symlinks=False)
        folder_path.chmod(0o550)


def healthy(*, allow_legacy=False):
    for _ in range(30):
        try:
            with urllib.request.urlopen('http://127.0.0.1:5151/api/health/live', timeout=2) as response:
                if response.status == 200 and json.load(response) == {'service': 'morrow', 'ok': True}:
                    return True
        except urllib.error.HTTPError as exc:
            if allow_legacy and exc.code == 404:
                try:
                    with urllib.request.urlopen('http://127.0.0.1:5151/api/auth/check', timeout=2) as response:
                        if response.status == 200 and json.load(response) == {'authed': False}:
                            return True
                except (OSError, ValueError):
                    pass
        except (OSError, ValueError):
            pass
        time.sleep(1)
    return False


def switch_to(target):
    temporary = ROOT / '.current-next'
    if temporary.is_symlink() or temporary.exists():
        temporary.unlink()
    temporary.symlink_to(target)
    temporary.replace(ROOT / 'current')


def restore_data_snapshot(archive, destination):
    """Restore only regular files/directories below the fixed data directory."""
    root = destination / 'data'
    for member in archive.getmembers():
        path = PurePosixPath(member.name)
        if (path.is_absolute() or not path.parts or path.parts[0] != 'data'
                or '..' in path.parts or '.' in path.parts
                or any(part in {'.', '..'} for part in member.name.split('/'))
                or not (member.isdir() or member.isfile())):
            raise ValueError('Unsafe Morrow data snapshot.')
        target = destination.joinpath(*path.parts)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True, mode=0o700)
        else:
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with archive.extractfile(member) as source, target.open('xb') as output:
                shutil.copyfileobj(source, output)
            target.chmod(0o600)
    if not root.is_dir():
        raise ValueError('Morrow data snapshot is missing its data directory.')


def validate_data_tree(root):
    """Reject links and special files before taking a root-owned snapshot."""
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('Morrow data path must be a real directory.')
    for folder, dirs, files in os.walk(root, topdown=True, followlinks=False):
        for name in dirs + files:
            item = (Path(folder) / name).lstat()
            if not (stat.S_ISDIR(item.st_mode) or stat.S_ISREG(item.st_mode)):
                raise ValueError('Morrow data contains a link or special file.')


def _open_deploy_lock():
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(ROOT / 'deploy.lock', flags, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        os.close(fd)
        raise ValueError('Unsafe deployment lock file.')
    return os.fdopen(fd, 'r+')


def deploy(sha, request_id, stream):
    if fcntl is None or pwd is None:
        raise RuntimeError('The deployment receiver requires Linux account lookup and file locking.')
    app = pwd.getpwnam(APP_USER)
    builder = pwd.getpwnam(BUILD_USER)
    app_groups = os.getgrouplist(APP_USER, app.pw_gid)
    builder_groups = os.getgrouplist(BUILD_USER, builder.pw_gid)
    if app.pw_uid == 0 or builder.pw_uid == 0 or app.pw_uid == builder.pw_uid:
        raise ValueError('Morrow runtime and build accounts must be separate non-root users.')
    if app.pw_gid in builder_groups or builder.pw_gid in app_groups:
        raise ValueError('Morrow runtime and build accounts must not share a group.')

    release_name = sha[:12] + '-' + request_id
    final_release = RELEASES / release_name
    build_root = STAGING / release_name
    source = build_root / 'source'
    previous = (ROOT / 'current').resolve(strict=True)
    if previous.parent != RELEASES.resolve(strict=True) or not previous.is_dir():
        raise ValueError('Morrow current pointer must target an existing release.')
    if (SHARED / 'data').is_symlink() or (SHARED / 'morrow.env').is_symlink():
        raise ValueError('Morrow shared data and environment must not be symlinks.')
    validate_data_tree(SHARED / 'data')
    if final_release.exists() or final_release.is_symlink() or build_root.exists() or build_root.is_symlink():
        raise ValueError('This deployment request has already been received.')
    if shutil.disk_usage(ROOT).free < 2 * 1024**3:
        raise ValueError('Not enough free space for a deployment.')

    with _open_deploy_lock() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        work = BACKUPS / ('deploy-' + request_id)
        work.mkdir(mode=0o700)
        archive_path = work / 'source.tar.gz'
        archive_ready = False
        release_ready = False
        switched = False
        stopped = False
        snapshot = work / 'before-update.tar.gz'
        try:
            receive_archive(stream, archive_path)
            archive_ready = True
            build_root.mkdir(mode=0o711)
            source.mkdir(mode=0o750)
            with tarfile.open(archive_path, 'r:gz') as archive:
                members = checked_members(archive, sha)
                for member, name in members:
                    target = source / name
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with archive.extractfile(member) as input_file, target.open('xb') as output_file:
                            shutil.copyfileobj(input_file, output_file)
                        target.chmod(0o750 if member.mode & 0o111 else 0o640)

            for folder, dirs, files in os.walk(source, topdown=False, followlinks=False):
                for name in files:
                    os.chown(Path(folder) / name, builder.pw_uid, builder.pw_gid, follow_symlinks=False)
                for name in dirs:
                    os.chown(Path(folder) / name, builder.pw_uid, builder.pw_gid, follow_symlinks=False)
                os.chown(folder, builder.pw_uid, builder.pw_gid, follow_symlinks=False)
                os.chmod(folder, 0o750)

            config = _read_deploy_config()
            home = str(source / '.build-home')
            Path(home).mkdir(mode=0o700)
            os.chown(home, builder.pw_uid, builder.pw_gid)
            base_env = {
                'HOME': home,
                'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                'PIP_NO_CACHE_DIR': '1',
                'PIP_DISABLE_PIP_VERSION_CHECK': '1',
                'npm_config_cache': str(source / '.npm-cache'),
            }
            pip = [PYTHON, '-m', 'pip', 'install', '--disable-pip-version-check',
                   '--no-cache-dir', '--timeout', '30', '--retries', '2']
            pip[0:3] = [str(source / '.venv/bin/python'), '-m', 'pip']
            if config.get('pip_index_url'):
                pip += ['--index-url', config['pip_index_url']]
            npm = ['/usr/bin/npm', 'ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund']
            if config.get('npm_registry'):
                npm += ['--registry', config['npm_registry']]

            with (work / 'build.log').open('x', encoding='utf-8') as log:
                print('Preparing the checked release in an isolated build account.', flush=True)
                _build_command(source, f'morrow-build-{request_id}-venv',
                               [PYTHON, '-m', 'venv', str(source / '.venv')],
                               environment=base_env, log=log)
                _build_command(source, f'morrow-build-{request_id}-pip',
                               pip + ['-r', str(source / 'requirements.txt'), 'gunicorn>=23,<24'],
                               environment=base_env, config=config, log=log)
                _build_command(source, f'morrow-build-{request_id}-npm', npm,
                               environment=base_env, config=config, log=log)
                environment = {
                    **base_env,
                    'PYTHON_DOTENV_DISABLED': '1',
                    'AUTH_PASSWORD': 'deployment-test-only',
                    'SECRET_KEY': 'deployment-test-secret-only',
                    'FLASK_DEBUG': '0',
                    'DB_PATH': str(source / '.preflight-empty.db'),
                }
                _build_command(source, f'morrow-build-{request_id}-preflight',
                               [str(source / '.venv/bin/python'), '-c',
                                "import app; c=app.app.test_client(); assert c.get('/').status_code==200; "
                                "assert c.get('/api/version').status_code==401; "
                                "assert c.post('/api/login',json={'password':'deployment-test-only'}).status_code==200; "
                                "assert c.get('/api/chat/sessions').status_code==200"],
                               environment=environment, log=log)

            (source / '.preflight-empty.db').unlink(missing_ok=True)
            shutil.rmtree(home)
            npm_cache = source / '.npm-cache'
            if npm_cache.exists():
                shutil.rmtree(npm_cache)
            os.replace(source, final_release)
            build_root.rmdir()
            os.symlink(SHARED / 'morrow.env', final_release / '.env')
            os.symlink(SHARED / 'data', final_release / 'data')
            _finalize_release(final_release, app.pw_gid)
            os.chown(final_release / '.env', 0, app.pw_gid, follow_symlinks=False)
            os.chown(final_release / 'data', 0, app.pw_gid, follow_symlinks=False)
            release_ready = True

            print('Taking a Morrow-only private snapshot and switching releases.', flush=True)
            run([SYSTEMCTL, 'stop', 'morrow'])
            stopped = True
            validate_data_tree(SHARED / 'data')
            with tarfile.open(snapshot, 'x:gz') as backup:
                backup.add(SHARED / 'data', arcname='data', recursive=True)
            switch_to(final_release)
            switched = True
            run([SYSTEMCTL, 'start', 'morrow'])
            if not healthy():
                raise RuntimeError('The new release did not become ready.')
        except Exception:
            if stopped:
                run([SYSTEMCTL, 'stop', 'morrow'])
                if switched:
                    failed_data = work / 'failed-data'
                    os.replace(SHARED / 'data', failed_data)
                    with tarfile.open(snapshot, 'r:gz') as backup:
                        restore_data_snapshot(backup, SHARED)
                    for folder, dirs, files in os.walk(SHARED / 'data', followlinks=False):
                        os.chown(folder, app.pw_uid, app.pw_gid, follow_symlinks=False)
                        for name in files:
                            os.chown(Path(folder) / name, app.pw_uid, app.pw_gid, follow_symlinks=False)
                    switch_to(previous)
                run([SYSTEMCTL, 'start', 'morrow'])
                if not healthy(allow_legacy=True):
                    raise RuntimeError('Rollback needs administrator attention.')
                print('Previous release restored and checked.', flush=True)
            raise
        finally:
            if not release_ready and (build_root.exists() or build_root.is_symlink()):
                shutil.rmtree(build_root, ignore_errors=True)
            if not release_ready and final_release.exists():
                shutil.rmtree(final_release, ignore_errors=True)
            if not archive_ready and archive_path.exists():
                archive_path.unlink(missing_ok=True)
        print('Morrow deployment completed: ' + sha, flush=True)


def _root_receiver(stream):
    if os.geteuid() != 0:
        raise ValueError('The privileged receiver must run as root.')
    sha, request_id = parse_protocol_header(stream)
    validate_layout()
    deploy(sha, request_id, stream)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if argv == [ROOT_RECEIVER_ARG]:
            _root_receiver(sys.stdin.buffer)
            return 0
        if argv:
            raise ValueError('Unsupported receiver mode.')
        if os.geteuid() == 0:
            raise ValueError('Root mode must use the fixed root-receiver argument.')
        command = os.environ.get('SSH_ORIGINAL_COMMAND', '')
        return handoff_to_root(command, sys.stdin.buffer)
    except Exception:
        print('Deployment rejected or failed; inspect the root-only Morrow deployment log.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
