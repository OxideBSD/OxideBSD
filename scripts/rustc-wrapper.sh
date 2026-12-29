#!/bin/sh
# RUSTC_WRAPPER for every rustc OxideBSD's build runs (`.cargo/config.toml`, and
# `toolchain/bin/oxidebsd-rustc-wrapper` for the std crates): the build machine's paths are mapped
# to fixed ones, so no program, kernel module or the kernel carries `/home/<user>/...` in its panic
# locations or debug info. Invoked as `rustc-wrapper.sh <rustc> <args...>`.
#
#   this tree        -> /usr/src/oxidebsd
#   $CARGO_HOME      -> /usr/src/cargo   (the crates.io sources)
#   $RUSTUP_HOME     -> /usr/src/rustup  (the `rust-src` that build-std compiles)
#
# `OxideBSD-doc/CLEANUP.md`: the C side is `-ffile-prefix-map` (musl-gcc.specs, the clang wrappers,
# the GCC and LLVM builds), and `tools/leakscan.sh` checks the result.
real=$1
shift
root=$(cd "${0%/*}/.." && pwd -P)
set -- "--remap-path-prefix=${CARGO_HOME:-${HOME:-/nonexistent}/.cargo}=/usr/src/cargo" \
    "--remap-path-prefix=${RUSTUP_HOME:-${HOME:-/nonexistent}/.rustup}=/usr/src/rustup" "$@"
# A checkout reached through a symlink is also named by its logical path.
logical=$(cd "${0%/*}/.." && pwd -L)
[ "$logical" = "$root" ] || set -- "--remap-path-prefix=$logical=/usr/src/oxidebsd" "$@"
exec "$real" "--remap-path-prefix=$root=/usr/src/oxidebsd" "$@"
