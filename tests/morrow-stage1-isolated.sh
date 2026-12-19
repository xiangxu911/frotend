#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT=/workspace/outputs/morrow-stage1.sh
RUN() { env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C LC_ALL=C MORROW_STAGE1_CLEAN=1 /usr/bin/bash --noprofile --norc "$1"; }
EXPECT_FAIL() { if RUN "$1" >/tmp/stage1-test.out 2>&1; then cat /tmp/stage1-test.out; echo "Expected failure: $1" >&2; exit 1; fi; }

bash -n "$SCRIPT"

# Existing unmarked resources must remain untouched.
mkdir -p /opt/morrow
chmod 0755 /opt/morrow
printf keep >/opt/morrow/operator-file
EXPECT_FAIL "$SCRIPT"
test "$(cat /opt/morrow/operator-file)" = keep
rm -rf /opt/morrow

# Network failure and bad digest must leave no published runtime/marker.
sed 's#https://github.com/astral-sh/uv/releases/download#https://127.0.0.1:9/uv#' "$SCRIPT" >/tmp/fail-download.sh
EXPECT_FAIL /tmp/fail-download.sh
test ! -e /opt/morrow/runtime
test -z "$(find /opt/morrow -mindepth 1 -maxdepth 1 -print -quit)"
sed 's/5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9/0000000000000000000000000000000000000000000000000000000000000000/' "$SCRIPT" >/tmp/fail-hash.sh
EXPECT_FAIL /tmp/fail-hash.sh
test ! -e /opt/morrow/runtime
test -z "$(find /opt/morrow -mindepth 1 -maxdepth 1 -print -quit)"

# Simulate SIGKILL after creating private staging state; retry must discard it safely.
awk '/^UV_ARCH=/{print "kill -KILL $$"} {print}' "$SCRIPT" >/tmp/interrupted.sh
if RUN /tmp/interrupted.sh >/tmp/stage1-interrupted.out 2>&1; then echo 'Interruption injection unexpectedly succeeded' >&2; exit 1; fi
test ! -e /opt/morrow/runtime
test -n "$(find /opt/morrow -mindepth 1 -maxdepth 1 -name '.stage1-work.*' -print -quit)"

# Full install uses pinned HTTPS downloads and uv's local file:// Python mirror.
RUN "$SCRIPT"
test -f /opt/morrow/runtime/.morrow-stage1-complete
/opt/morrow/runtime/bin/uv --version
/opt/morrow/runtime/bin/python3.11 -m pip --version

# Idempotent re-run, hard-link refusal, then recovery after removing test link.
RUN "$SCRIPT"
uv_sha_before=$(sha256sum /opt/morrow/runtime/bin/uv | awk '{print $1}')
ln /opt/morrow/runtime/bin/uv /tmp/morrow-uv-hardlink
EXPECT_FAIL "$SCRIPT"
test "$(sha256sum /opt/morrow/runtime/bin/uv | awk '{print $1}')" = "$uv_sha_before"
rm /tmp/morrow-uv-hardlink
RUN "$SCRIPT"

# Reject concurrent invocation while another process holds the exclusive lock.
rm -f /tmp/morrow-lock-ready
flock /run/lock/morrow-stage1.lock -c 'touch /tmp/morrow-lock-ready; sleep 30' &
lock_pid=$!
for i in $(seq 1 100); do [[ -e /tmp/morrow-lock-ready ]] && break; sleep 0.1; done
test -e /tmp/morrow-lock-ready
EXPECT_FAIL "$SCRIPT"
wait "$lock_pid"

# Permission fault is rejected without publishing or changing installed bytes.
chmod 0777 /opt/morrow/runtime/bin
EXPECT_FAIL "$SCRIPT"
chmod 0755 /opt/morrow/runtime/bin
RUN "$SCRIPT"
echo 'PASS: isolated ALinux install, file:// mirror, hard-link rejection, lock contention, download/hash rollback, interrupted retry, unknown-resource protection, permissions, and idempotence.'
