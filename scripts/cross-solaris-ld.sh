#!/bin/bash
# Linker wrapper for cross-compiling illumos/Solaris binaries.
#
# illumos/Solaris libc exports the stack-protector and unwinder symbols, and
# base illumos systems may not ship libssp.so.0 or a libgcc_s in the default
# library path. Drop explicit -lssp/-lgcc_s arguments from rustc and link
# libgcc statically so the binary only depends on the base OS libraries.
set -euo pipefail

args=()
for arg in "$@"; do
    if [[ "$arg" == "-lssp" || "$arg" == "-lgcc_s" ]]; then
        continue
    fi
    args+=("$arg")
done

exec "${CROSS_TOOLCHAIN_PREFIX}gcc" -static-libgcc "${args[@]}"
