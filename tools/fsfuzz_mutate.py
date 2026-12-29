#!/usr/bin/env python3
"""fsfuzz_mutate.py IN OUT SEED [fat|meta]: write a copy of the FAT image IN with some of its metadata damaged,
the same way every time for one SEED. For tests/fs_image_fuzz_syscall_smoke.rs (a hostile USB stick).

The damage aims at what a driver trusts: the boot sector's geometry (bytes per sector, cluster
size, FAT sizes, root entries, total sectors, FSInfo and root cluster), the FATs (chains that loop,
point at themselves, past the end, into the reserved clusters, or cross), and directory entries
(start clusters, sizes, attribute and name bytes, long-name checksums and ordinals)."""
import random
import struct
import sys


def le(b, off, n):
    return int.from_bytes(b[off:off + n], "little")


def mutate_meta(img, rng):
    """For images with no FAT knowledge here (oxfs, ISO 9660): their metadata sits at the start, so
    damage the first 256 KiB: bytes, bits, field-sized values, a sector over another, a zeroed
    sector, a run of garbage."""
    zone = min(len(img), 256 * 1024)
    interesting = [0, 1, 2, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x100000000,
                   0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF]
    for _ in range(1 + rng.randrange(10)):
        kind = rng.randrange(7)
        # Half of them in the first 16 KiB, where the superblock/descriptors and the first tables are.
        hi = zone if rng.randrange(2) else min(zone, 16 * 1024)
        off = rng.randrange(0, hi)
        if kind == 0:
            img[off] = rng.randrange(256)
        elif kind == 1:
            img[off] ^= 1 << rng.randrange(8)
        elif kind == 2:
            n = rng.choice([2, 4, 8])
            off &= ~(n - 1)
            img[off:off + n] = (rng.choice(interesting) & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        elif kind == 3:
            n = rng.choice([2, 4, 8])
            off &= ~(n - 1)
            img[off:off + n] = (rng.choice(interesting) & ((1 << (8 * n)) - 1)).to_bytes(n, "big")
        elif kind == 4:
            a, b = rng.randrange(0, zone) // 512 * 512, rng.randrange(0, zone) // 512 * 512
            img[b:b + 512] = img[a:a + 512]
        elif kind == 5:
            a = rng.randrange(0, zone) // 512 * 512
            img[a:a + 512] = bytes([rng.choice([0, 0xFF])]) * 512
        else:
            n = rng.randrange(1, 64)
            img[off:off + n] = bytes(rng.randrange(256) for _ in range(min(n, len(img) - off)))


def main():
    src, dst, seed = sys.argv[1], sys.argv[2], int(sys.argv[3])
    mode = sys.argv[4] if len(sys.argv) > 4 else "fat"
    if mode == "meta":
        rng = random.Random(seed * 104729 + 7)
        img = bytearray(open(src, "rb").read())
        mutate_meta(img, rng)
        open(dst, "wb").write(img)
        return
    rng = random.Random(seed * 7919 + 13)
    img = bytearray(open(src, "rb").read())
    bps = le(img, 11, 2) or 512
    spc = img[13] or 1
    rsvd = le(img, 14, 2)
    nfats = img[16]
    root_ents = le(img, 17, 2)
    fatsz = le(img, 22, 2) or le(img, 36, 4)
    fat_start = rsvd * bps
    fat_bytes = fatsz * bps
    root_start = fat_start + nfats * fat_bytes
    root_bytes = root_ents * 32
    data_start = root_start + root_bytes
    # Where directories live: the first clusters after the root (makefs lays them out in order).
    dir_zone = (root_start, min(len(img), data_start + 64 * 1024))
    fat_zone = (fat_start, min(len(img), fat_start + min(fat_bytes, 16 * 1024)))

    def pick(zone):
        return rng.randrange(zone[0], max(zone[0] + 1, zone[1]))

    interesting = [0, 1, 2, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0xFFFFFFFF, 0x0FFFFFFF, 0x0FFFFFF7,
                   0x0FFFFFF8, 0xFFF, 0xFF7, 0xFF8, 0xFFF7, 0xFFF8, 0x80000000, 0x7FFFFFFF]
    for _ in range(1 + rng.randrange(10)):
        kind = rng.randrange(10)
        if kind == 0:  # a boot-sector field
            off = rng.choice([11, 13, 14, 16, 17, 19, 21, 22, 32, 36, 40, 44, 48, 50, 510, rng.randrange(0, 90)])
            n = rng.choice([1, 2, 4])
            val = rng.choice(interesting) & ((1 << (8 * n)) - 1)
            img[off:off + n] = val.to_bytes(n, "little")
        elif kind == 1:  # a FAT entry
            off = pick(fat_zone)
            n = rng.choice([1, 2, 4])
            img[off:off + n] = (rng.choice(interesting) & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        elif kind == 2:  # a directory entry's cluster or size field
            ents = [o for o in range(dir_zone[0], dir_zone[1] - 32, 32)
                    if img[o] not in (0, 0xE5) and img[o + 11] != 0x0F]
            if ents:
                o = rng.choice(ents)
                f = rng.choice([(20, 2), (26, 2), (28, 4), (11, 1)])
                img[o + f[0]:o + f[0] + f[1]] = (rng.choice(interesting) & ((1 << (8 * f[1])) - 1)).to_bytes(f[1], "little")
        elif kind == 3:  # a long-name entry's ordinal, checksum or characters
            ents = [o for o in range(dir_zone[0], dir_zone[1] - 32, 32) if img[o + 11] == 0x0F]
            if ents:
                o = rng.choice(ents)
                img[o + rng.choice([0, 13, 12, 26, rng.randrange(1, 32)])] = rng.randrange(256)
        elif kind == 4:  # a byte anywhere in the metadata zones
            img[pick(rng.choice([dir_zone, fat_zone, (0, 512)]))] = rng.randrange(256)
        elif kind == 5:  # a bit flip in the metadata zones
            img[pick(rng.choice([dir_zone, fat_zone, (0, 512)]))] ^= 1 << rng.randrange(8)
        elif kind == 6:  # a directory sector over another (a loop in the tree, doubled names)
            a, b = pick(dir_zone) // 512 * 512, pick(dir_zone) // 512 * 512
            img[b:b + 512] = img[a:a + 512]
        elif kind == 7:  # a FAT sector zeroed or filled
            a = pick(fat_zone) // 512 * 512
            img[a:a + 512] = bytes([rng.choice([0, 0xFF])]) * 512
        elif kind == 8:  # a run of garbage in the directory zone
            a = pick(dir_zone)
            n = rng.randrange(1, 64)
            img[a:a + n] = bytes(rng.randrange(256) for _ in range(min(n, len(img) - a)))
        else:  # a byte in the data
            img[rng.randrange(data_start, len(img))] = rng.randrange(256)
    open(dst, "wb").write(img)


main()
