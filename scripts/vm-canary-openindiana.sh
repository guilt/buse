#!/usr/bin/env bash
# Boot an OpenIndiana Hipster cloud image under QEMU and generate a native
# Sun VTOC canary image with illumos's own disk tools, then verify it with buse.
#
# Usage:
#   scripts/vm-canary-openindiana.sh
#
# Environment:
#   BUSE_VM_DIR   cache/run directory (default: <repo>/target/vm/openindiana)
#   BUSE_VM_PORT  host TCP port forwarded to guest SSH (default: 2225)
#   BUSE_VM_KEEP  set to 1 to leave the VM running after the canary run
#   BUSE_VM_FRESH set to 1 to delete the overlay disk before booting
#
# Host requirements: QEMU (x86_64 guest), curl, zstd, ssh/scp, ssh-keygen, and
# an ISO builder for the NoCloud seed (macOS hdiutil, or genisoimage/xorriso).
# On non-x86 hosts the guest runs under TCG, so first boot can take a while.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VM_DIR=${BUSE_VM_DIR:-$ROOT/target/vm/openindiana}
PORT=${BUSE_VM_PORT:-2225}
KEEP=${BUSE_VM_KEEP:-0}
FRESH=${BUSE_VM_FRESH:-0}
SSH_KEY=$VM_DIR/id_ed25519
QEMU_PIDFILE=$VM_DIR/qemu.pid
CANARY_DIR=$VM_DIR/canaries

OI_VERSION=${BUSE_OI_VERSION:-20261107}
IMAGE_NAME="OI-hipster-cloudimage-${OI_VERSION}.img"
IMAGE_URL="https://dlc.openindiana.org/isos/hipster/${OI_VERSION}/${IMAGE_NAME}.zst"
BASE_IMAGE=$VM_DIR/$IMAGE_NAME
QEMU_BIN=qemu-system-x86_64
# The illumos metadata agent matches the guest NIC by MAC address.
MAC=52:54:00:12:34:56

mkdir -p "$VM_DIR" "$CANARY_DIR"

for cmd in "$QEMU_BIN" qemu-img cargo rustc curl zstd ssh scp ssh-keygen; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    exit 1
  fi
done

if [ ! -f "$BASE_IMAGE" ]; then
  if [ ! -f "$BASE_IMAGE.zst" ]; then
    echo "==> downloading $IMAGE_NAME.zst (~880 MiB) into $VM_DIR"
    curl -fL --retry 3 -o "$BASE_IMAGE.zst.part" "$IMAGE_URL"
    mv "$BASE_IMAGE.zst.part" "$BASE_IMAGE.zst"
  fi
  echo "==> decompressing $IMAGE_NAME.zst"
  zstd -d -f "$BASE_IMAGE.zst" -o "$BASE_IMAGE"
fi

if [ ! -f "$SSH_KEY" ]; then
  ssh-keygen -t ed25519 -N '' -f "$SSH_KEY" -q
fi
PUBKEY=$(cat "$SSH_KEY.pub")

SEED_DIR="$VM_DIR/seed"
mkdir -p "$SEED_DIR"
cat > "$SEED_DIR/meta-data" <<EOF
instance-id: buse-openindiana-canary-1
hostname: buse-oi
EOF
# OpenIndiana's metadata agent is not Python cloud-init: it needs the blank
# line after #cloud-config and network-config version 1.
cat > "$SEED_DIR/user-data" <<EOF
#cloud-config

users:
 - name: root
   ssh_authorized_keys:
   - $PUBKEY
EOF
cat > "$SEED_DIR/network-config" <<EOF
network:
 version: 1
 config:
 - type: physical
   name: net0
   mac_address: "$MAC"
   subnets:
   - type: dhcp4
EOF
SEED_ISO="$VM_DIR/seed.iso"
rm -f "$SEED_ISO"
if [ "$(uname -s)" = Darwin ]; then
  hdiutil makehybrid -o "$SEED_ISO" -iso -joliet -default-volume-name cidata "$SEED_DIR" >/dev/null
elif command -v genisoimage >/dev/null 2>&1; then
  genisoimage -quiet -output "$SEED_ISO" -volid cidata -joliet -rock \
    "$SEED_DIR/user-data" "$SEED_DIR/meta-data" "$SEED_DIR/network-config"
elif command -v xorriso >/dev/null 2>&1; then
  xorriso -as mkisofs -o "$SEED_ISO" -volid cidata -joliet -rock "$SEED_DIR" >/dev/null 2>&1
else
  echo "need hdiutil, genisoimage or xorriso to build the seed ISO" >&2
  exit 1
fi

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
  qemu-img create -f qcow2 -F raw -b "$BASE_IMAGE" "$VM_DISK" >/dev/null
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
  -name buse-openindiana-canary
  -machine q35
  -cpu "$CPU"
  -accel "$ACCEL"
  -m 4096
  -smp 4
  -display none
  -daemonize
  -pidfile "$QEMU_PIDFILE"
  -serial "file:$VM_DIR/serial.log"
  -drive "file=$VM_DISK,format=qcow2,if=virtio"
  -drive "file=$SEED_ISO,format=raw,media=cdrom,readonly=on"
  -netdev "user,id=n1,hostfwd=tcp:127.0.0.1:$PORT-:22"
  -device "virtio-net-pci,netdev=n1,mac=$MAC"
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
          'sync; /usr/sbin/shutdown -y -g 0 -i 5' >/dev/null 2>&1 || true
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

echo "==> booting OpenIndiana $OI_VERSION ($ACCEL) on SSH port $PORT"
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

echo "==> waiting for SSH (first boot under TCG can take several minutes)"
ready=0
for _ in $(seq 1 240); do
  if vm_ssh true >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 5
done
if [ "$ready" != 1 ]; then
  echo "OpenIndiana guest SSH did not become ready; last serial output:" >&2
  tail -100 "$VM_DIR/serial.log" >&2 || true
  exit 1
fi
SSH_READY=1

echo "==> generating native Sun VTOC canary"
# Create a 64 MiB file, attach it as a labeled lofi device, replace its VTOC
# with fmthard (starts must be aligned on cylinder boundaries), tag slices
# s0/s1, detach, and copy the image out.
vm_ssh 'set -eu
rm -f /tmp/canary-vtoc.img /tmp/vtoc.data /tmp/tag-a /tmp/tag-b
dd if=/dev/zero of=/tmp/canary-vtoc.img bs=1024 count=65536
dev=$(/usr/sbin/lofiadm -l -a /tmp/canary-vtoc.img)
echo "lofi device: $dev"
cat > /tmp/vtoc.data <<'"'"'EOF'"'"'
0 2 0 2048 32768
1 3 1 34816 16384
EOF
disk=$(basename "$dev")
disk=${disk%p*}
echo "disk: $disk"
/usr/sbin/fmthard -n CANARY -s /tmp/vtoc.data "/dev/rdsk/${disk}s2"
/usr/sbin/prtvtoc "/dev/rdsk/${disk}s2" || true
printf CANARY-VTOC-A > /tmp/tag-a
printf CANARY-VTOC-B > /tmp/tag-b
dd if=/tmp/tag-a of="/dev/rdsk/${disk}s0" bs=512 count=1 conv=sync
dd if=/tmp/tag-b of="/dev/rdsk/${disk}s1" bs=512 count=1 conv=sync
/usr/sbin/lofiadm -d "$dev"
'
scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -P "$PORT" root@127.0.0.1:/tmp/canary-vtoc.img \
  "$CANARY_DIR/openindiana-vtoc.img" >/dev/null

echo "==> verifying canary with buse"
BUSE_BIN="$ROOT/target/release/buse"
if [ ! -x "$BUSE_BIN" ]; then
  cargo build --manifest-path "$ROOT/Cargo.toml" --release --locked >/dev/null
fi
parts=$("$BUSE_BIN" parts "file:$CANARY_DIR/openindiana-vtoc.img")
printf '%s\n' "$parts"
printf '%s\n' "$parts" | grep -q 'scheme: vtoc'
printf '%s\n' "$parts" | grep -q 'disk_id: CANARY'
printf '%s\n' "$parts" | grep -q 'name=s0 start=1048576'
printf '%s\n' "$parts" | grep -q 'name=s1 start=17825792'
printf '%s\n' "$parts" | grep -q 'name=s2 start=0 size=65011712'
printf 'OpenIndiana VTOC canary OK: %s\n' "$CANARY_DIR/openindiana-vtoc.img"
