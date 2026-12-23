#!/usr/bin/env bash
# Boot a DragonFly BSD cloud image under QEMU and generate a native
# disklabel64 canary image with DragonFly's own tools, then verify it with buse.
#
# Uses the anyvm-org/dragonflybsd-builder qcow2 image, which has sshd enabled
# and root authorized for the release's host key.
#
# Usage:
#   scripts/vm-canary-dragonfly.sh
#
# Environment:
#   BUSE_VM_DIR    cache/run directory (default: <repo>/target/vm/dragonfly)
#   BUSE_VM_PORT   host TCP port forwarded to guest SSH (default: 2226)
#   BUSE_VM_KEEP   set to 1 to leave the VM running after the canary run
#   BUSE_VM_FRESH  set to 1 to delete the overlay disk before booting
#
# Host requirements: QEMU (x86_64 guest), curl, zstd, ssh/scp, and ssh-keygen.
# On non-x86 hosts the guest runs under TCG.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VM_DIR=${BUSE_VM_DIR:-$ROOT/target/vm/dragonfly}
PORT=${BUSE_VM_PORT:-2226}
KEEP=${BUSE_VM_KEEP:-0}
FRESH=${BUSE_VM_FRESH:-0}
QEMU_PIDFILE=$VM_DIR/qemu.pid
CANARY_DIR=$VM_DIR/canaries

DFLY_VERSION=${BUSE_DFLY_VERSION:-6.4.2}
ANYVM_VERSION=${BUSE_DFLY_ANYVM_VERSION:-v2.0.8}
IMAGE_NAME="dragonflybsd-${DFLY_VERSION}.qcow2"
IMAGE_URL="https://github.com/anyvm-org/dragonflybsd-builder/releases/download/${ANYVM_VERSION}/${IMAGE_NAME}.zst"
BASE_IMAGE=$VM_DIR/$IMAGE_NAME
SSH_KEY=$VM_DIR/dragonflybsd-${DFLY_VERSION}-host.id_rsa
SSH_KEY_URL="https://github.com/anyvm-org/dragonflybsd-builder/releases/download/${ANYVM_VERSION}/dragonflybsd-${DFLY_VERSION}-host.id_rsa"
QEMU_BIN=qemu-system-x86_64

mkdir -p "$VM_DIR" "$CANARY_DIR"

for cmd in "$QEMU_BIN" qemu-img cargo rustc curl zstd ssh scp; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    exit 1
  fi
done

if [ ! -f "$BASE_IMAGE" ]; then
  if [ ! -f "$BASE_IMAGE.zst" ]; then
    echo "==> downloading $IMAGE_NAME.zst (~890 MiB) into $VM_DIR"
    curl -fL --retry 3 -o "$BASE_IMAGE.zst.part" "$IMAGE_URL"
    mv "$BASE_IMAGE.zst.part" "$BASE_IMAGE.zst"
  fi
  echo "==> decompressing $IMAGE_NAME.zst"
  zstd -d -f "$BASE_IMAGE.zst" -o "$BASE_IMAGE"
fi

if [ ! -f "$SSH_KEY" ]; then
  echo "==> downloading DragonFly host SSH key"
  curl -fL --retry 3 -o "$SSH_KEY.part" "$SSH_KEY_URL"
  mv "$SSH_KEY.part" "$SSH_KEY"
fi
chmod 600 "$SSH_KEY"

if [ -f "$QEMU_PIDFILE" ]; then
  old_pid=$(cat "$QEMU_PIDFILE" 2>/dev/null || true)
  if [ -n "${old_pid:-}" ] && kill -0 "$old_pid" 2>/dev/null; then
    echo "==> stopping previous VM (pid $old_pid)"
    kill "$old_pid" 2>/dev/null || true
    sleep 1
  fi
  rm -f "$QEMU_PIDFILE"
fi
VM_DISK="$VM_DIR/vm.qcow2"
BACKING_MARKER="$VM_DIR/backing-image"
if [ "$FRESH" = 1 ] || { [ -f "$VM_DISK" ] && [ "$(cat "$BACKING_MARKER" 2>/dev/null || true)" != "$IMAGE_NAME" ]; }; then
  rm -f "$VM_DISK"
fi
if [ ! -f "$VM_DISK" ]; then
  qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$VM_DISK" >/dev/null
  printf '%s\n' "$IMAGE_NAME" > "$BACKING_MARKER"
fi

HOST_OS=$(uname -s)
HOST_ARCH=$(uname -m)
ACCEL=tcg
CPU=max
if [ "$HOST_ARCH" = x86_64 ] || [ "$HOST_ARCH" = amd64 ]; then
  if [ "$HOST_OS" = Linux ] && [ -w /dev/kvm ]; then
    ACCEL=kvm
    CPU=host
  elif [ "$HOST_OS" = Darwin ]; then
    ACCEL=hvf
    CPU=host
  fi
fi
QEMU_ARGS=(
  -name buse-dragonfly-canary
  -machine pc
  -cpu "$CPU"
  -accel "$ACCEL"
  -m 2048
  -smp 2
  -display none
  -daemonize
  -pidfile "$QEMU_PIDFILE"
  -serial "file:$VM_DIR/serial.log"
  -drive "file=$VM_DISK,format=qcow2,if=ide"
  -netdev "user,id=n1,hostfwd=tcp:127.0.0.1:$PORT-:22"
  -device virtio-net-pci,netdev=n1
  -object rng-random,id=rng0,filename=/dev/urandom
  -device virtio-rng-pci,rng=rng0
)

SSH_READY=0
cleanup() {
  if [ "$KEEP" = 1 ]; then
    echo "==> keeping VM running (pid $(cat "$QEMU_PIDFILE" 2>/dev/null || echo '?'))"
    echo "    ssh -i $SSH_KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p $PORT root@127.0.0.1"
  elif [ -f "$QEMU_PIDFILE" ]; then
    pid=$(cat "$QEMU_PIDFILE" 2>/dev/null || true)
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      if [ "$SSH_READY" = 1 ]; then
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          -o LogLevel=ERROR -o ConnectTimeout=3 -p "$PORT" root@127.0.0.1 \
          'sh -c "sync; /sbin/shutdown -p now"' >/dev/null 2>&1 || true
        for _ in $(seq 1 20); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.5
        done
      fi
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$QEMU_PIDFILE"
  fi
}
trap cleanup EXIT

echo "==> booting DragonFly BSD $DFLY_VERSION ($ACCEL) on SSH port $PORT"
"$QEMU_BIN" "${QEMU_ARGS[@]}"

SSH_OPTS=(
  -i "$SSH_KEY"
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=3
  -p "$PORT"
)
vm_ssh() { ssh "${SSH_OPTS[@]}" root@127.0.0.1 "$@"; }

echo "==> waiting for SSH"
ready=0
for _ in $(seq 1 120); do
  if vm_ssh 'sh -c true' >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [ "$ready" != 1 ]; then
  echo "DragonFly guest SSH did not become ready; last serial output:" >&2
  tail -80 "$VM_DIR/serial.log" >&2 || true
  exit 1
fi
SSH_READY=1

echo "==> generating native DragonFly disklabel64 canary"
# Create a 64 MiB vnode disk, write a virgin disklabel64 with packid "canary",
# restore a prototype with two partitions, tag them, and detach.  Offsets in
# the ASCII prototype are in display blocks (1024 bytes) relative to the
# partition data base (1 MiB), so the resulting slices start at 2 MiB and
# 18 MiB.
vm_ssh 'sh -s' <<'EOF'
set -eu
rm -f /tmp/canary-d64.img /tmp/label.txt /tmp/tag-a /tmp/tag-b
dd if=/dev/zero of=/tmp/canary-d64.img bs=1024 count=65536
vnconfig -u /dev/vn0 >/dev/null 2>&1 || true
vnconfig -c /dev/vn0 /tmp/canary-d64.img
disklabel64 -r -w /dev/vn0 auto canary
disklabel64 -r /dev/vn0 > /tmp/label.txt
cat >> /tmp/label.txt <<'LABEL'
  a: 16384 1024 4.2BSD
  b: 8192 17408 swap
LABEL
disklabel64 -R -r /dev/vn0 /tmp/label.txt
disklabel64 -r /dev/vn0
printf CANARY-D64-A > /tmp/tag-a
printf CANARY-D64-B > /tmp/tag-b
dd if=/tmp/tag-a of=/dev/vn0 bs=512 seek=4096 conv=sync,notrunc
dd if=/tmp/tag-b of=/dev/vn0 bs=512 seek=36864 conv=sync,notrunc
vnconfig -u /dev/vn0
EOF
scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -P "$PORT" root@127.0.0.1:/tmp/canary-d64.img \
  "$CANARY_DIR/dragonfly-disklabel64.img" >/dev/null

echo "==> verifying canary with buse"
BUSE_BIN="$ROOT/target/release/buse"
if [ ! -x "$BUSE_BIN" ]; then
  cargo build --manifest-path "$ROOT/Cargo.toml" --release --locked >/dev/null
fi
parts=$("$BUSE_BIN" parts "file:$CANARY_DIR/dragonfly-disklabel64.img")
printf '%s\n' "$parts"
printf '%s\n' "$parts" | grep -q 'scheme: disklabel64'
printf '%s\n' "$parts" | grep -q 'disk_id: canary'
printf '%s\n' "$parts" | grep -q 'name=a start=2097152 size=16777216'
printf '%s\n' "$parts" | grep -q 'name=b start=18874368 size=8388608'
printf 'DragonFly disklabel64 canary OK: %s\n' "$CANARY_DIR/dragonfly-disklabel64.img"
