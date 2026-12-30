#!/bin/sh
# Builds and runs dnsfuzz (ASan + UBSan) against musl's resolver parsing.
#   tools/hostfuzz/dns/run.sh [iterations] [seed]
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../../..
musl=$root/external/mit/musl
out=${DNSFUZZ_OUT:-${TMPDIR:-/tmp}/dnsfuzz}
mkdir -p "$out"
# musl's headers only (the generated bits/alltypes.h comes from the cross sysroot), the host's libc
# for what the parsing code calls (memcpy and friends: same ABI).
cc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -w -D_GNU_SOURCE \
	-nostdinc -isystem "$(cc -print-file-name=include)" \
	-I "$musl/src/include" -I "$musl/src/internal" -I "$musl/arch/x86_64" -I "$musl/arch/generic" \
	-I "$musl/include" -I "$root/toolchain/x86_64-unknown-oxidebsd/include" \
	-o "$out/dnsfuzz" "$here/dnsfuzz.c" \
	"$musl/src/network/dns_parse.c" "$musl/src/network/dn_expand.c" \
	"$musl/src/network/dn_skipname.c" "$musl/src/network/ns_parse.c" 2>&1 | head -30
"$out/dnsfuzz" "$@"
