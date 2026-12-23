#!/usr/bin/env bash
# Boot a FreeBSD cloud image under QEMU and generate native partition-table
# canary images with FreeBSD's own disk tools, then verify them with buse.
#
# Usage:
#   scripts/vm-canary-freebsd.sh
#
# Environment:
#   BUSE_VM_DIR   cache/run directory (default: <repo>/target/vm/freebsd)
#   BUSE_VM_PORT  host TCP port forwarded to guest SSH (default: 2224)
#   BUSE_VM_KEEP  set to 1 to leave the VM running after the canary run
#   BUSE_VM_FRESH set to 1 to delete the overlay disk before booting
#
# Host requirements: QEMU, curl, xz, ssh/scp, ssh-keygen, and an ISO builder
# for the nuageinit seed (macOS hdiutil, or cloud-localds/genisoimage/xorriso).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VM_DIR=${BUSE_VM_DIR:-$ROOT/target/vm/freebsd}
PORT=${BUSE_VM_PORT:-2224}
KEEP=${BUSE_VM_KEEP:-0}
FRESH=${BUSE_VM_FRESH:-0}
SSH_KEY=$VM_DIR/id_ed25519
QEMU_PIDFILE=$VM_DIR/qemu.pid
CANARY_DIR=$VM_DIR/canaries

FREEBSD_VERSION=${BUSE_FREEBSD_VERSION:-15.2-RELEASE}
HOST_OS=$(uname -s)
HOST_ARCH=$(uname -m)
FREEBSD_ARCH=${BUSE_FREEBSD_ARCH:-auto}
if [ "$FREEBSD_ARCH" = auto ]; then
  case "$HOST_ARCH" in
    arm64|aarch64) FREEBSD_ARCH=aarch64 ;;
    x86_64|amd64) FREEBSD_ARCH=amd64 ;;
    *)
      echo "unsupported host architecture: $HOST_ARCH" >&2
      exit 1
      ;;
  esac
fi
case "$FREEBSD_ARCH" in
  arm64|aarch64)
    FREEBSD_ARCH=aarch64
    IMAGE_ARCH=arm64-aarch64
    QEMU_BIN=qemu-system-aarch64
    ;;
  amd64|x86_64)
    FREEBSD_ARCH=amd64
    IMAGE_ARCH=amd64
    QEMU_BIN=qemu-system-x86_64
    ;;
  *)
    echo "unsupported FreeBSD architecture: $FREEBSD_ARCH" >&2
    exit 1
    ;;
esac
IMAGE_NAME="FreeBSD-${FREEBSD_VERSION}-${IMAGE_ARCH}-BASIC-CLOUDINIT-ufs.qcow2"
IMAGE_URL="https://download.freebsd.org/releases/VM-IMAGES/${FREEBSD_VERSION}/${FREEBSD_ARCH}/Latest/${IMAGE_NAME}.xz"
BASE_IMAGE=$VM_DIR/$IMAGE_NAME

mkdir -p "$VM_DIR" "$CANARY_DIR"

for cmd in "$QEMU_BIN" qemu-img cargo rustc curl xz ssh scp ssh-keygen; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    exit 1
  fi
done

if [ ! -f "$BASE_IMAGE" ]; then
  if [ ! -f "$BASE_IMAGE.xz" ]; then
    echo "==> downloading $IMAGE_NAME.xz into $VM_DIR"
    curl -fL --retry 3 -o "$BASE_IMAGE.xz.part" "$IMAGE_URL"
    mv "$BASE_IMAGE.xz.part" "$BASE_IMAGE.xz"
  fi
  echo "==> decompressing $IMAGE_NAME.xz"
  xz -dkf "$BASE_IMAGE.xz"
fi

if [ ! -f "$SSH_KEY" ]; then
  ssh-keygen -t ed25519 -N '' -f "$SSH_KEY" -q
fi
PUBKEY=$(cat "$SSH_KEY.pub")

SEED_DIR="$VM_DIR/seed"
mkdir -p "$SEED_DIR"
cat > "$SEED_DIR/user-data" <<EOF
#cloud-config
hostname: buse-canary
ssh_pwauth: false
disable_root: false
ssh_authorized_keys:
  - $PUBKEY
users:
  - name: freebsd
    shell: /bin/sh
    groups: wheel
    ssh_authorized_keys:
      - $PUBKEY
network:
  ethernets:
    vtnet0:
      dhcp4: true
runcmd:
  - echo '-S115200 -Dh' > /boot.config
  - sysrc sshd_enable=YES
  - service sshd restart
EOF
cat > "$SEED_DIR/meta-data" <<EOF
instance-id: buse-freebsd-canary-1
local-hostname: buse-canary
EOF
SEED_ISO="$VM_DIR/seed.iso"
rm -f "$SEED_ISO"
if [ "$HOST_OS" = Darwin ]; then
  hdiutil makehybrid -o "$SEED_ISO" -iso -joliet -default-volume-name cidata "$SEED_DIR" >/dev/null
elif command -v cloud-localds >/dev/null 2>&1; then
  cloud-localds "$SEED_ISO" "$SEED_DIR/user-data" "$SEED_DIR/meta-data"
elif command -v genisoimage >/dev/null 2>&1; then
  genisoimage -quiet -output "$SEED_ISO" -volid cidata -joliet -rock \
    "$SEED_DIR/user-data" "$SEED_DIR/meta-data"
elif command -v xorriso >/dev/null 2>&1; then
  xorriso -as mkisofs -o "$SEED_ISO" -volid cidata -joliet -rock "$SEED_DIR" >/dev/null 2>&1
else
  echo "need hdiutil, cloud-localds, genisoimage or xorriso to build the seed ISO" >&2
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
  qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$VM_DISK" 20G >/dev/null
  printf '%s\n' "$IMAGE_NAME" > "$BACKING_MARKER"
fi

ACCEL=kvm
[ "$HOST_OS" = Darwin ] && ACCEL=hvf
QEMU_ARGS=(
  -name buse-freebsd-canary
  -m 2048
  -smp 2
  -display none
  -daemonize
  -pidfile "$QEMU_PIDFILE"
  -serial "file:$VM_DIR/serial.log"
  -drive "file=$VM_DISK,format=qcow2,if=virtio"
  -drive "file=$SEED_ISO,format=raw,if=virtio,readonly=on"
  -netdev "user,id=n1,hostfwd=tcp:127.0.0.1:$PORT-:22"
  -device virtio-net-pci,netdev=n1
)
if [ "$FREEBSD_ARCH" = aarch64 ]; then
  QEMU_ARGS+=(-machine virt -cpu host -accel "$ACCEL")
  CODE_FD=""
  VARS_SRC=""
  for d in "${BUSE_QEMU_SHARE:-}" \
           "$(dirname "$(command -v "$QEMU_BIN")")/../share/qemu" \
           /opt/homebrew/share/qemu /usr/share/qemu; do
    if [ -n "$d" ] && [ -f "$d/edk2-aarch64-code.fd" ]; then
      CODE_FD="$d/edk2-aarch64-code.fd"
      VARS_SRC="$d/edk2-aarch64-vars.fd"
      break
    fi
  done
  if [ -z "$CODE_FD" ]; then
    for d in /usr/share/AAVMF /usr/share/edk2/aarch64; do
      if [ -f "$d/AAVMF_CODE.fd" ]; then
        CODE_FD="$d/AAVMF_CODE.fd"
        VARS_SRC="$d/AAVMF_VARS.fd"
        break
      fi
    done
  fi
  if [ -z "$CODE_FD" ] || [ -z "$VARS_SRC" ]; then
    echo "could not find aarch64 UEFI firmware (edk2-aarch64-code.fd or AAVMF_CODE.fd)" >&2
    exit 1
  fi
  if [ ! -f "$VM_DIR/vars.fd" ]; then
    cp "$VARS_SRC" "$VM_DIR/vars.fd"
  fi
  QEMU_ARGS+=(
    -drive "if=pflash,format=raw,readonly=on,file=$CODE_FD"
    -drive "if=pflash,format=raw,file=$VM_DIR/vars.fd"
  )
else
  if [ "$HOST_ARCH" = arm64 ] || [ "$HOST_ARCH" = aarch64 ]; then
    ACCEL=tcg
    CPU=max
  else
    CPU=host
    if [ "$HOST_OS" = Darwin ]; then
      ACCEL=hvf
    fi
  fi
  QEMU_ARGS+=(-machine q35 -cpu "$CPU" -accel "$ACCEL")
fi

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
          'sync; shutdown -p now' >/dev/null 2>&1 || true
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

echo "==> booting FreeBSD $FREEBSD_VERSION ($ACCEL) on SSH port $PORT"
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
for _ in $(seq 1 180); do
  if vm_ssh true >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [ "$ready" != 1 ]; then
  echo "FreeBSD guest SSH did not become ready; last serial output:" >&2
  tail -80 "$VM_DIR/serial.log" >&2 || true
  exit 1
fi
SSH_READY=1

echo "==> generating native FreeBSD disklabel canary"
# Create a 64 MiB raw image, attach it as md(4), install a BSD disklabel via
# gpart, write recognisable tags, and detach it.  gpart's BSD scheme is the
# native FreeBSD path and is available on both amd64 and arm64 cloud images
# (bsdlabel is not installed on the arm64 image).
vm_ssh 'set -eu
rm -f /tmp/canary-disklabel.img /tmp/tag-a /tmp/tag-b
dd if=/dev/zero of=/tmp/canary-disklabel.img bs=1024 count=65536 status=none
md=$(mdconfig -a -t vnode -f /tmp/canary-disklabel.img)
echo "md device: $md"
gpart create -s BSD "$md"
gpart add -t freebsd-ufs -b 16 -s 32768 "$md"
gpart add -t freebsd-swap -b 32784 -s 16384 "$md"
printf CANARY-FBSD-A > /tmp/tag-a
printf CANARY-FBSD-B > /tmp/tag-b
dd if=/tmp/tag-a of="/dev/$md" bs=512 seek=16 conv=sync,notrunc status=none
dd if=/tmp/tag-b of="/dev/$md" bs=512 seek=32784 conv=sync,notrunc status=none
gpart show "$md"
mdconfig -d -u "${md#md}"
'
scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -P "$PORT" root@127.0.0.1:/tmp/canary-disklabel.img \
  "$CANARY_DIR/freebsd-disklabel.img" >/dev/null

echo "==> verifying canary with buse"
BUSE_BIN="$ROOT/target/release/buse"
if [ ! -x "$BUSE_BIN" ]; then
  cargo build --manifest-path "$ROOT/Cargo.toml" --release --locked >/dev/null
fi
parts=$("$BUSE_BIN" parts "file:$CANARY_DIR/freebsd-disklabel.img")
printf '%s\n' "$parts"
printf '%s\n' "$parts" | grep -q 'scheme: disklabel'
printf '%s\n' "$parts" | grep -q 'name=a start=8192'
printf '%s\n' "$parts" | grep -q 'name=b '
printf 'FreeBSD canary OK: %s\n' "$CANARY_DIR/freebsd-disklabel.img"
