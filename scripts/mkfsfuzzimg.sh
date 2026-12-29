#!/bin/sh
# mkfsfuzzimg.sh OUT: the disk tests/fs_image_fuzz_syscall_smoke.rs boots: the system's root plus
# damaged FAT volumes, GPT partitions labelled fz00, fz01, ... (/dev/gpt/fz00 ...). Each is one of
# three clean FAT volumes, an oxfs one and an ISO 9660 one (makefs, xorriso, from one tree) put
# through tools/fsfuzz_mutate.py (FAT: fz*, oxfs: oz*, ISO: iz*) with its own
# seed: the same disk every build. regress/fsfuzz-syscall-smoke/run.sh walks them.
set -eu

if [ $# -ne 1 ]; then
    echo "usage: mkfsfuzzimg.sh out.img" >&2
    exit 1
fi
OUT="$1"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="$REPO_ROOT/target/host-tools/x86_64-unknown-linux-gnu/release"
ROOT_IMG="$REPO_ROOT/target/images/root.img"
for f in "$TOOLS/makefs" "$TOOLS/mkimg" "$ROOT_IMG"; do
    if [ ! -e "$f" ]; then
        echo "mkfsfuzzimg.sh: $f is missing (cargo build makes it)" >&2
        exit 1
    fi
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/mkfsfuzzimg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
T="$WORK/tree"
mkdir -p "$T/sub/deeper" "$T/many" "$T/Mixed Case Dir/inner"
printf 'hello, FAT\n' > "$T/README.TXT"
printf 'long\n' > "$T/a long file name.text"
printf 'mixed\n' > "$T/Mixed Case.Txt"
printf 'caf\303\251\n' > "$T/caf$(printf '\303\251').txt"
: > "$T/empty"
printf 'kernel\n' > "$T/sub/deeper/kernel"
seq 1 20000 > "$T/sub/big.bin"
seq 1 3000 > "$T/Mixed Case Dir/inner/a rather long name for a file.dat"
i=0
while [ $i -lt 120 ]; do
    printf '%d\n' $i > "$T/many/file$i"
    i=$((i + 1))
done

STAMP=1760000000
"$TOOLS/makefs" -t msdos -T $STAMP -o fat_type=12,volume_label=FAT12 -s 4m "$WORK/f12.img" "$T" > /dev/null
"$TOOLS/makefs" -t msdos -T $STAMP -o fat_type=16,volume_label=FAT16 -s 8m "$WORK/f16.img" "$T" > /dev/null
"$TOOLS/makefs" -t msdos -T $STAMP -o fat_type=32,volume_label=FAT32 -s 36m "$WORK/f32.img" "$T" > /dev/null

# 30 FAT12, 20 FAT16, 6 FAT32.
args=""
n=0
seed=1
for spec in "12 30" "16 20" "32 6"; do
    set -- $spec
    k=0
    while [ $k -lt "$2" ]; do
        name=$(printf 'fz%02d' $n)
        python3 "$REPO_ROOT/tools/fsfuzz_mutate.py" "$WORK/f$1.img" "$WORK/$name.img" $seed
        case $1 in
        12|16) type=fat16b ;;
        *) type=fat32lba ;;
        esac
        args="$args -p $type/$name:=$WORK/$name.img"
        n=$((n + 1))
        seed=$((seed + 1))
        k=$((k + 1))
    done
done
# oxfs and ISO 9660 images: the same tree, damaged in the first 256 KiB. 12 and 12.
"$TOOLS/makefs" -t oxfs -T $STAMP -s 16m -o label=OXFUZZ "$WORK/oxfs.img" "$T" > /dev/null
xorriso -as mkisofs -quiet -R -J -V FUZZ -o "$WORK/iso.img" "$T" > /dev/null 2>&1
for spec in "oz oxfs oxfs 12" "iz iso fat32lba 12"; do
    set -- $spec
    k=0
    while [ $k -lt "$4" ]; do
        name=$(printf '%s%02d' "$1" $k)
        python3 "$REPO_ROOT/tools/fsfuzz_mutate.py" "$WORK/$2.img" "$WORK/$name.img" $seed meta
        args="$args -p $3/$name:=$WORK/$name.img"
        seed=$((seed + 1))
        k=$((k + 1))
    done
done
rm -f "$OUT"
# shellcheck disable=SC2086
"$TOOLS/mkimg" -s gpt -o "$OUT" -p "oxfs/rootfs:=$ROOT_IMG" $args
