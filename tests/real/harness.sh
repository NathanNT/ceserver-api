#!/bin/bash
# Runs a real ceserver next to the test program, both as the calling user,
# which must not be root.
#
#   harness.sh <directory holding ceserver> <port> [32 | quest | quest2 | MiB of test data]
#
# Prints the target's addresses as one JSON line, then passes stdin and stdout
# through to the target. Everything stops when stdin is closed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ceserver_dir=$1
port=$2
if [ "$(id -u)" = 0 ]; then
  echo "Run this as an ordinary user. With WSL: wsl -u nobody --exec bash ..." >&2
  exit 1
fi
work=$(mktemp -d /tmp/ceserver-harness.XXXXXX)
server=
cleanup() {
  [ -n "$server" ] && kill "$server" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
arguments=
case ${3:-} in
  32) gcc -m32 -O1 -nostdlib -static -ffreestanding -fno-stack-protector -fno-pie -no-pie \
        -o "$work/ce_target" "$here/target32.c" ;;
  quest) gcc -O1 -fno-toplevel-reorder -o "$work/ce_target" "$here/quest.c" -pthread ;;
  quest2) gcc -O1 -fno-toplevel-reorder -DVERSION=2 -o "$work/ce_target" "$here/quest.c" -pthread ;;
  *) gcc -O1 -o "$work/ce_target" "$here/target.c" -pthread; arguments=${3:-} ;;
esac
gcc -shared -fPIC -o "$work/bind_local.so" "$here/bind_local.c" -ldl
LD_PRELOAD="$work/bind_local.so" "$ceserver_dir/ceserver" -p "$port" \
  > /dev/null 2>&1 < /dev/null &
server=$!
for _ in $(seq 100); do  # wait until it listens
  (exec 3<> "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  sleep 0.05
done
"$work/ce_target" $arguments
