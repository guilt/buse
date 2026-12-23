#!/usr/bin/env bash
# Boot an Ubuntu 26.04 cloud image under QEMU and run tests/platform_linux.rs
# against a real Linux kernel: ublk (ublk_drv + the `ublk` tool built from
# ublksrv) and iSCSI (open-iscsi `iscsiadm` + `iscsi_tcp`).
#
# Usage:
#   scripts/vm-test-linux-platform.sh
#
# Environment:
#   BUSE_VM_DIR   where the VM disk, base image and SSH key live
#                 (default: <repo>/target/vm/linux)
#   BUSE_VM_PORT  host TCP port forwarded to the guest's SSH (default: 2222)
#   BUSE_VM_KEEP  set to 1 to leave the VM running after the tests
#   BUSE_VM_FRESH set to 1 to delete the overlay disk and re-provision ublksrv/open-iscsi
#
# Host requirements: QEMU (macOS: `brew install qemu`), Rust with rustup,
# curl, ssh/scp. On macOS arm64 QEMU uses HVF acceleration; on Linux x86_64
# it uses KVM. The guest image is ~900 MB and is cached in BUSE_VM_DIR.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VM_DIR=${BUSE_VM_DIR:-$ROOT/target/vm/linux}
PORT=${BUSE_VM_PORT:-2222}
KEEP=${BUSE_VM_KEEP:-0}
FRESH=${BUSE_VM_FRESH:-0}
SSH_KEY=$VM_DIR/id_ed25519
QEMU_PIDFILE=$VM_DIR/qemu.pid

mkdir -p "$VM_DIR"

HOST_OS=$(uname -s)
HOST_ARCH=$(uname -m)
case "$HOST_ARCH" in
  arm64|aarch64)
    GUEST_ARCH=arm64
    TARGET=aarch64-unknown-linux-musl
    QEMU_BIN=qemu-system-aarch64
    ;;
  x86_64)
    GUEST_ARCH=amd64
    TARGET=x86_64-unknown-linux-musl
    QEMU_BIN=qemu-system-x86_64
    ;;
  *)
    echo "unsupported host architecture: $HOST_ARCH" >&2
    exit 1
    ;;
esac

for cmd in "$QEMU_BIN" qemu-img cargo rustc curl ssh scp ssh-keygen; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    [ "$cmd" = "$QEMU_BIN" ] && echo "  install QEMU first (macOS: brew install qemu)" >&2
    exit 1
  fi
done

# ------------------------------------------------------------------ base image
IMAGE_NAME="ubuntu-26.04-server-cloudimg-$GUEST_ARCH.img"
IMAGE_URL="https://cloud-images.ubuntu.com/releases/resolute/release/$IMAGE_NAME"
BASE_IMAGE="$VM_DIR/$IMAGE_NAME"
if [ ! -f "$BASE_IMAGE" ]; then
  echo "==> downloading $IMAGE_NAME (~900 MB) into $VM_DIR"
  curl -fL --retry 3 -o "$BASE_IMAGE.part" "$IMAGE_URL"
  mv "$BASE_IMAGE.part" "$BASE_IMAGE"
fi

# --------------------------------------------------------------- cross builds
if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    echo "==> adding Rust target $TARGET"
    rustup target add "$TARGET"
  fi
fi

LINKER_FLAGS=""
if [ "$HOST_OS" = Darwin ]; then
  RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
  RUST_LLD="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin/rust-lld"
  LINKER_FLAGS="-C linker=$RUST_LLD"
fi

echo "==> building static buse and platform_linux tests for $TARGET"
RUSTFLAGS="$LINKER_FLAGS" cargo build --manifest-path "$ROOT/Cargo.toml" --release --features iscsi --target "$TARGET"
RUSTFLAGS="$LINKER_FLAGS" cargo test --manifest-path "$ROOT/Cargo.toml" \
  --features iscsi --target "$TARGET" --test platform_linux --no-run
BUSE_BIN="$ROOT/target/$TARGET/release/buse"
TEST_BIN=$(ls -t "$ROOT"/target/"$TARGET"/debug/build/buse/*/out/platform_linux-* 2>/dev/null \
  | grep -v '\.d$' | head -n 1 || true)
if [ -z "$TEST_BIN" ] || [ ! -x "$TEST_BIN" ]; then
  echo "could not locate the platform_linux test binary" >&2
  exit 1
fi
echo "    buse:  $BUSE_BIN"
echo "    tests: $TEST_BIN"

# ------------------------------------------------------------- ssh key + seed
if [ ! -f "$SSH_KEY" ]; then
  ssh-keygen -t ed25519 -N '' -f "$SSH_KEY" -q
fi
PUBKEY=$(cat "$SSH_KEY.pub")

SEED_DIR="$VM_DIR/seed"
mkdir -p "$SEED_DIR"
cat > "$SEED_DIR/user-data" <<EOF
#cloud-config
users:
  - name: buse
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $PUBKEY
ssh_pwauth: false
package_update: false
package_upgrade: false
EOF
cat > "$SEED_DIR/meta-data" <<EOF
instance-id: buse-linux-test-1
local-hostname: buse-test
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
  echo "need cloud-localds, genisoimage, xorriso or hdiutil to build the cloud-init seed" >&2
  exit 1
fi

# ------------------------------------------------------------------ VM overlay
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
if [ "$FRESH" = 1 ]; then
  rm -f "$VM_DISK"
fi
if [ ! -f "$VM_DISK" ]; then
  qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$VM_DISK" 20G >/dev/null
fi

QEMU_ARGS=(
  -name buse-linux-test
  -m 2048
  -smp 4
  -display none
  -daemonize
  -pidfile "$QEMU_PIDFILE"
  -serial "file:$VM_DIR/serial.log"
  -drive "file=$VM_DISK,format=qcow2,if=virtio"
  -drive "file=$SEED_ISO,format=raw,if=virtio"
  -netdev "user,id=n1,hostfwd=tcp:127.0.0.1:$PORT-:22"
  -device virtio-net-pci,netdev=n1
)

if [ "$GUEST_ARCH" = arm64 ]; then
  ACCEL=hvf
  [ "$HOST_OS" = Linux ] && ACCEL=kvm
  QEMU_ARGS+=(-machine virt -cpu host -accel "$ACCEL")
  # UEFI firmware: Homebrew edk2 first, then distro AAVMF.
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
  ACCEL=kvm
  [ "$HOST_OS" = Darwin ] && ACCEL=hvf
  QEMU_ARGS+=(-machine q35 -cpu host -accel "$ACCEL")
fi

cleanup() {
  if [ "$KEEP" = 1 ]; then
    echo "==> keeping VM running (pid $(cat "$QEMU_PIDFILE" 2>/dev/null || echo '?'))"
    echo "    ssh -i $SSH_KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p $PORT buse@127.0.0.1"
  elif [ -f "$QEMU_PIDFILE" ]; then
    pid=$(cat "$QEMU_PIDFILE" 2>/dev/null || true)
    if [ -n "${pid:-}" ]; then
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$QEMU_PIDFILE"
  fi
}
trap cleanup EXIT

echo "==> booting Ubuntu 26.04 ($GUEST_ARCH, $ACCEL) on SSH port $PORT"
"$QEMU_BIN" "${QEMU_ARGS[@]}"

SSH_OPTS=(
  -i "$SSH_KEY"
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=3
  -p "$PORT"
)
vm_ssh() { ssh "${SSH_OPTS[@]}" buse@127.0.0.1 "$@"; }
vm_scp() { scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -P "$PORT" "$@"; }

echo "==> waiting for SSH"
ready=0
for _ in $(seq 1 120); do
  if vm_ssh true 2>/dev/null; then
    ready=1
    break
  fi
  if ! kill -0 "$(cat "$QEMU_PIDFILE" 2>/dev/null || echo 0)" 2>/dev/null; then
    echo "QEMU exited unexpectedly; serial log tail:" >&2
    tail -n 20 "$VM_DIR/serial.log" >&2 || true
    exit 1
  fi
  sleep 1
done
if [ "$ready" != 1 ]; then
  echo "timed out waiting for SSH; serial log tail:" >&2
  tail -n 20 "$VM_DIR/serial.log" >&2 || true
  exit 1
fi

# Wait for cloud-init to finish setting up the sudo rule.
for _ in $(seq 1 60); do
  if vm_ssh 'sudo -n true' 2>/dev/null; then
    break
  fi
  sleep 1
done

if ! vm_ssh 'test -x /usr/local/sbin/ublk' 2>/dev/null; then
  echo "==> building ublksrv (ublk tool) inside the VM (first run only)"
  vm_ssh 'bash -euxo pipefail -s' <<'REMOTE'
sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  gcc g++ make autoconf automake libtool pkg-config liburing-dev \
  ca-certificates git e2fsprogs
rm -rf /tmp/ublksrv
git clone --depth 1 https://github.com/ublk-org/ublksrv.git /tmp/ublksrv
cd /tmp/ublksrv
autoreconf -i
./configure
make -j"$(nproc)"
sudo make install
REMOTE
fi

if ! vm_ssh 'command -v iscsiadm >/dev/null 2>&1' 2>/dev/null; then
  echo "==> installing open-iscsi inside the VM (first run only)"
  vm_ssh 'sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && \
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq open-iscsi'
fi

echo "==> copying test binaries into the VM"
vm_scp "$BUSE_BIN" buse@127.0.0.1:/tmp/buse
vm_scp "$TEST_BIN" buse@127.0.0.1:/tmp/platform_linux

echo "==> running tests/platform_linux.rs inside the VM"
vm_ssh 'chmod +x /tmp/buse /tmp/platform_linux && \
  sudo env BUSE_BIN=/tmp/buse /tmp/platform_linux --ignored --test-threads=1 --nocapture'
