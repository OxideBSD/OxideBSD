#!/bin/bash
# Lists the files under DIR (default target/destdir, the install tree) that still carry the build
# machine's absolute paths, most occurrences first. Exit 1 if any do.
#
#   tools/leakscan.sh [DIR]
#
# Looks for this checkout's real path, $HOME, and CARGO_HOME/RUSTUP_HOME. A shipped image must
# say /usr/src/oxidebsd instead (scripts/rustc-wrapper.sh, `-ffile-prefix-map`).
set -u
cd "$(dirname "$0")/.." || exit 2
dir=${1:-target/destdir}
root=$(pwd -P)
pats=("$root" "${HOME:-/nonexistent-home}" "${CARGO_HOME:-}" "${RUSTUP_HOME:-}")
args=()
for p in "${pats[@]}"; do [ -n "$p" ] && args+=(-e "$p"); done
out=$(grep -rlaF "${args[@]}" "$dir" 2>/dev/null | while IFS= read -r f; do
    printf '%6d %s\n' "$(grep -aoF "${args[@]}" "$f" | wc -l)" "$f"
done | sort -rn)
[ -z "$out" ] && exit 0
printf '%s\n' "$out"
exit 1
