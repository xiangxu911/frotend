#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
if [[ "$(printenv MORROW_STAGE1_CLEAN 2>/dev/null || true)" != 1 ]]; then
  exec /usr/bin/env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C LC_ALL=C MORROW_STAGE1_CLEAN=1 /usr/bin/bash --noprofile --norc "$0" "$@"
fi
UV_VERSION=0.14.0
PYTHON_VERSION=3.11.18
PYTHON_BUILD=20261215
ROOT=/opt/morrow
RUNTIME=$ROOT/runtime
MARKER=.morrow-stage1-complete
LOCK=/run/lock/morrow-stage1.lock
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
trap 'rc=$?; printf "ERROR: stage 1 failed at line %s (exit %s)\n" "$LINENO" "$rc" >&2; exit "$rc"' ERR
[[ "$(id -u)" == 0 ]] || fail 'Must run as root.'
grep -Eq '^ID="?alinux"?$' /etc/os-release || fail 'Expected Alibaba Cloud Linux.'
for c in curl sha256sum tar install stat readlink find awk getent flock mktemp env realpath dirname ln; do command -v "$c" >/dev/null || fail "Missing command: $c"; done
case "$(uname -m)" in
 x86_64) UV_TARGET=x86_64-unknown-linux-gnu; UV_SHA=5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9; PY_TARGET=x86_64-unknown-linux-gnu; PY_SHA=5f30d27b1b62ad31d6a229d8da25a8d331fecde5ee64f8aef0ed53be0dadd0a3 ;;
 aarch64) UV_TARGET=aarch64-unknown-linux-gnu; UV_SHA=8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef; PY_TARGET=aarch64-unknown-linux-gnu; PY_SHA=d7724ebe89a9e37ebd1e973f618c691dc434dd588994b41847215689a2e3bba0 ;;
 *) fail "Unsupported architecture: $(uname -m)" ;;
esac
BODY="uv=$UV_VERSION
uv-target=$UV_TARGET
uv-sha256=$UV_SHA
python=$PYTHON_VERSION+$PYTHON_BUILD
python-target=$PY_TARGET
python-sha256=$PY_SHA"
[[ -d /run/lock && ! -L /run/lock && "$(stat -c %u /run/lock)" == 0 ]] || fail 'Unsafe /run/lock.'
if [[ ! -e "$LOCK" && ! -L "$LOCK" ]]; then (umask 077; set -o noclobber; : > "$LOCK") 2>/dev/null || true; fi
[[ -f "$LOCK" && ! -L "$LOCK" && "$(stat -c %u "$LOCK")" == 0 && "$(stat -c %a "$LOCK")" == 600 && "$(stat -c %h "$LOCK")" == 1 ]] || fail 'Unsafe lock file.'
exec 9<"$LOCK"
flock -n 9 || fail 'Another stage 1 process holds the lock.'
[[ -d /opt && ! -L /opt && "$(stat -c %u /opt)" == 0 ]] || fail 'Unsafe /opt.'
(( (8#$(stat -c %a /opt) & 8#022) == 0 )) || fail '/opt is group/world writable.'
for a in morrow morrow-build morrow-deploy; do getent passwd "$a" >/dev/null 2>&1 && fail "Account exists: $a"; done
for p in /etc/morrow /var/backups/morrow /etc/systemd/system/morrow.service /usr/local/sbin/morrow-deploy-receiver /etc/sudoers.d/morrow-deploy; do [[ ! -e "$p" && ! -L "$p" ]] || fail "Resource exists: $p"; done
checkdir() { [[ -d "$1" && ! -L "$1" && "$(stat -c %u "$1")" == 0 && "$(stat -c %a "$1")" == 755 ]] || fail "Unsafe directory: $1"; }
validate() {
 t=$1; required=$2
 checkdir "$t"; checkdir "$t/bin"; checkdir "$t/python"
 while IFS= read -r -d '' x; do
  [[ "$(stat -c %u "$x")" == 0 ]] || fail "Non-root object: $x"
  if [[ -L "$x" ]]; then q=$(readlink -f "$x") || fail "Broken link: $x"; [[ "$q" == "$t/"* ]] || fail "Escaping link: $x"
  elif [[ -f "$x" ]]; then [[ "$(stat -c %h "$x")" == 1 ]] || fail "Hard link: $x"; (( (8#$(stat -c %a "$x") & 8#022) == 0 )) || fail "Writable file: $x"
  elif [[ -d "$x" ]]; then (( (8#$(stat -c %a "$x") & 8#022) == 0 )) || fail "Writable directory: $x"
  else fail "Special file: $x"; fi
 done < <(find "$t" -mindepth 1 -print0)
 if [[ "$required" == 1 ]]; then [[ -f "$t/$MARKER" && ! -L "$t/$MARKER" && "$(stat -c %h "$t/$MARKER")" == 1 && "$(cat "$t/$MARKER")" == "$BODY" ]] || fail 'Invalid marker.'
 else [[ ! -e "$t/$MARKER" && ! -L "$t/$MARKER" ]] || fail 'Unexpected marker in staging.'; fi
 [[ -x "$t/bin/uv" && "$("$t/bin/uv" --version | awk '{print $2}')" == "$UV_VERSION" ]] || fail 'uv version check failed.'
 [[ -x "$t/bin/python3.11" ]] || fail 'Python executable missing.'
 q=$(readlink -f "$t/bin/python3.11"); [[ "$q" == "$t/python/"* ]] || fail 'Python outside runtime.'
 "$t/bin/python3.11" -c "import sys; assert sys.version_info[:3] == (3,11,18), sys.version"
 "$t/bin/python3.11" -m pip --version >/dev/null
}
if [[ -e "$ROOT" || -L "$ROOT" ]]; then checkdir "$ROOT"; fi
if [[ -e "$RUNTIME/$MARKER" || -L "$RUNTIME/$MARKER" ]]; then
 [[ -f "$RUNTIME/$MARKER" && ! -L "$RUNTIME/$MARKER" && "$(stat -c %u "$RUNTIME/$MARKER")" == 0 && "$(stat -c %a "$RUNTIME/$MARKER")" == 600 && "$(stat -c %h "$RUNTIME/$MARKER")" == 1 && "$(cat "$RUNTIME/$MARKER")" == "$BODY" ]] || fail 'Invalid completion marker.'
 validate "$RUNTIME" 1
 echo 'Stage 1 already complete and validated.'
 exit 0
fi
[[ ! -e "$RUNTIME" && ! -L "$RUNTIME" ]] || fail 'Unmarked runtime exists; refusing takeover.'
if [[ -e "$ROOT" ]]; then
  while IFS= read -r -d '' stale; do
    [[ -d "$stale" && ! -L "$stale" ]] || fail "Invalid stale stage workspace: $stale"
    [[ "$(stat -c %u "$stale")" == 0 && "$(stat -c %a "$stale")" == 700 ]] || fail "Untrusted stale stage workspace: $stale"
    rm -rf --one-file-system -- "$stale"
  done < <(find "$ROOT" -mindepth 1 -maxdepth 1 -name '.stage1-work.*' -print0)
  x=$(find "$ROOT" -mindepth 1 -maxdepth 1 -print -quit)
  [[ -z "$x" ]] || fail "Unmarked Morrow resource exists: $x"
else
  install -d -o root -g root -m 0755 "$ROOT"
fi
checkdir "$ROOT"
WORK=$(mktemp -d "$ROOT/.stage1-work.XXXXXXXX")
chmod 0700 "$WORK"
trap 'rc=$?; if [[ -d "$WORK" && ! -L "$WORK" && "$(stat -c %u "$WORK")" == 0 && "$(stat -c %a "$WORK")" == 700 ]]; then rm -rf -- "$WORK"; fi; exit "$rc"' EXIT
STAGE=$WORK/runtime
mkdir -m 0755 "$STAGE" "$STAGE/bin" "$STAGE/python"
mkdir -m 0700 "$WORK/home" "$WORK/uv-cache" "$WORK/py-cache" "$WORK/mirror" "$WORK/mirror/$PYTHON_BUILD"
if [[ -x /usr/bin/python3 ]]; then
  SYS_PRESENT=1
  SYS_PY=$(readlink -f /usr/bin/python3)
  SYS_VER=$(/usr/bin/python3 --version 2>&1)
  SYS_SHA=$(sha256sum "$SYS_PY" | awk '{print $1}')
else
  SYS_PRESENT=0
fi
[[ "$PATH" == /usr/sbin:/usr/bin:/sbin:/bin ]] || fail 'PATH isolation failed.'
UV_ARCH=$WORK/uv.tar.gz
curl --disable --fail --location --silent --show-error --proto '=https' --tlsv1.2 "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$UV_TARGET.tar.gz" --output "$UV_ARCH"
printf '%s  %s\n' "$UV_SHA" "$UV_ARCH" | sha256sum --check -
tar -xzf "$UV_ARCH" -C "$WORK" --no-same-owner --no-same-permissions "uv-$UV_TARGET/uv"
install -o root -g root -m 0755 "$WORK/uv-$UV_TARGET/uv" "$STAGE/bin/uv"
PY_ARCHIVE=cpython-$PYTHON_VERSION+$PYTHON_BUILD-$PY_TARGET-install_only_stripped.tar.gz
curl --disable --fail --location --silent --show-error --proto '=https' --tlsv1.2 "https://github.com/astral-sh/python-build-standalone/releases/download/$PYTHON_BUILD/cpython-$PYTHON_VERSION%2B$PYTHON_BUILD-$PY_TARGET-install_only_stripped.tar.gz" --output "$WORK/$PY_ARCHIVE"
printf '%s  %s\n' "$PY_SHA" "$WORK/$PY_ARCHIVE" | sha256sum --check -
cp "$WORK/$PY_ARCHIVE" "$WORK/mirror/$PYTHON_BUILD/$PY_ARCHIVE"
env -i HOME="$WORK/home" PATH=/usr/bin:/bin LANG=C LC_ALL=C UV_NO_MODIFY_PATH=1 UV_CACHE_DIR="$WORK/uv-cache" UV_PYTHON_CACHE_DIR="$WORK/py-cache" UV_PYTHON_INSTALL_DIR="$STAGE/python" UV_PYTHON_BIN_DIR="$STAGE/bin" UV_PYTHON_CPYTHON_BUILD="$PYTHON_BUILD" UV_PYTHON_INSTALL_MIRROR="file://$WORK/mirror" "$STAGE/bin/uv" --no-config python install --managed-python --reinstall "$PYTHON_VERSION"
chmod -R go-w -- "$STAGE"
while IFS= read -r -d '' link; do
  resolved=$(readlink -f "$link") || fail "Broken staged symlink: $link"
  case "$resolved" in
    "$STAGE"/*)
      relative=$(realpath --relative-to="$(dirname "$link")" "$resolved") || fail "Cannot relativize staged symlink: $link"
      ln -sfn -- "$relative" "$link"
      ;;
    *) fail "Staged symlink escapes runtime: $link -> $resolved" ;;
  esac
done < <(find "$STAGE" -type l -print0)
validate "$STAGE" 0
"$STAGE/bin/python3.11" -m venv "$WORK/venv-check"
"$WORK/venv-check/bin/python" -m pip --version >/dev/null
if [[ "$SYS_PRESENT" == 1 ]]; then
  [[ "$(readlink -f /usr/bin/python3)" == "$SYS_PY" && "$(/usr/bin/python3 --version 2>&1)" == "$SYS_VER" && "$(sha256sum "$SYS_PY" | awk '{print $1}')" == "$SYS_SHA" ]] || fail 'System Python changed.'
else
  [[ ! -e /usr/bin/python3 && ! -L /usr/bin/python3 ]] || fail 'System Python appeared during installation.'
fi
[[ "$PATH" == /usr/sbin:/usr/bin:/sbin:/bin ]] || fail 'PATH changed.'
printf '%s\n' "$BODY" > "$STAGE/$MARKER"
chown root:root "$STAGE/$MARKER"; chmod 0600 "$STAGE/$MARKER"
validate "$STAGE" 1
[[ ! -e "$RUNTIME" && ! -L "$RUNTIME" ]] || fail 'Runtime appeared during install.'
mv -T "$STAGE" "$RUNTIME"
validate "$RUNTIME" 1
printf 'Stage 1 complete: %s; %s\n' "$("$RUNTIME/bin/uv" --version)" "$("$RUNTIME/bin/python3.11" --version 2>&1)"

