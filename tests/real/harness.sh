#!/bin/bash
# Runs a real ceserver next to the test program, both as an unprivileged user.
#
#   harness.sh <directory holding ceserver> <port> [32]
#
# Prints the target's addresses as one JSON line, then passes stdin and stdout
# through to the target. Everything stops when stdin is closed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ceserver_dir=$1
port=$2
if [ "$(id -u)" = 0 ]; then
  # Work on copies: root's home, for one, is closed to other users
  copy=$(mktemp -d /tmp/ceserver-harness.XXXXXX)
  cp "$ceserver_dir/ceserver" "$ceserver_dir"/libceserver-extension_*.so \
    "$here"/harness.sh "$here"/*.c "$copy/"
  chown -R 4242:4242 "$copy"
  # Only drops rights: an unused uid, no capability, no way to get any back
  exec setpriv --reuid=4242 --regid=4242 --clear-groups --inh-caps=-all --bounding-set=-all \
    --no-new-privs env -i HOME=/tmp PATH=/usr/bin:/bin LANG=C.UTF-8 CESERVER_COPY="$copy" \
    bash "$copy/harness.sh" "$copy" "${@:2}"
fi
work=$(mktemp -d /tmp/ceserver-harness.XXXXXX)
server=
cleanup() {
  [ -n "$server" ] && kill "$server" 2>/dev/null || true
  rm -rf "$work" ${CESERVER_COPY:+"$CESERVER_COPY"}
}
trap cleanup EXIT
if [ "${3:-}" = 32 ]; then
  gcc -m32 -O1 -nostdlib -static -ffreestanding -fno-stack-protector -fno-pie -no-pie \
    -o "$work/ce_target" "$here/target32.c"
else
  gcc -O1 -o "$work/ce_target" "$here/target.c" -pthread
fi
gcc -shared -fPIC -o "$work/bind_local.so" "$here/bind_local.c" -ldl
LD_PRELOAD="$work/bind_local.so" "$ceserver_dir/ceserver" -p "$port" \
  > /dev/null 2>&1 < /dev/null &
server=$!
for _ in $(seq 100); do  # wait until it listens
  (exec 3<> "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  sleep 0.05
done
"$work/ce_target"
