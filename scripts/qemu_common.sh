#!/bin/sh
# NOT executable on its own -- sourced (`. scripts/qemu_common.sh`) by both scripts/qemu_runner.sh
# (Limine, cargo's own `runner=`) and scripts/run_multiboot2_smoke.sh (a real Multiboot2 boot, via
# either Limine's own multiboot2 protocol or real GRUB). Extracted so the loader-agnostic parts of
# driving QEMU for this kernel live in exactly one place -- see CLAUDE.md's Multiboot2 section.
#
# What's shared here, and why: the never-`-M q35` constraint and the fixed IDE topology (real ATA
# disk on ide.1/unit0, boot medium on ide.0/unit0) are properties of *this kernel's own driver*
# (sys/drivers/ata.rs), not of any one bootloader -- every boot path needs the identical topology.
# Firmware/OVMF selection and the isa-debug-exit wedge-guard/exit-code translation are QEMU/host
# concerns, equally loader-agnostic. Deliberately NOT here: ISO staging (Limine's own ISO layout
# and GRUB's are unrelated) and any bootloader-specific config-file content -- those stay in each
# caller, along with `qemu_runner.sh`'s own interactive `cargo run` vs `cargo test` split
# (`run_multiboot2_smoke.sh` is always test-shaped, so it never needs that split at all).
#
# Caller contract: set $QEMU_DISK_IMAGE (and $QEMU_DISK_FRESH=1 for a disk zeroed every boot),
# $QEMU_ISO_PATH, and $QEMU_HEADLESS_TEST (1 to add
# `-device isa-debug-exit` + `-display none` up front, 0/unset for an interactive display) *before*
# sourcing this file. After sourcing, "$@" holds the complete, ready-to-exec QEMU argv; a caller
# either `exec`s it directly (interactive mode) or passes it to
# `qemu_common_run_test_and_translate_exit` below (headless mode).
#
# Building "$@" via top-level `set --` statements here (rather than a function the caller calls) is
# deliberate, not incidental: POSIX sh functions get their own private positional parameters, so a
# function can't mutate its caller's "$@" the way sourcing a plain script body can.

: "${QEMU_DISK_IMAGE:?qemu_common.sh: QEMU_DISK_IMAGE must be set before sourcing}"
: "${QEMU_ISO_PATH:?qemu_common.sh: QEMU_ISO_PATH must be set before sourcing}"

# The data disk: a copy of the system image build.rs makes (target/images/disk.img, RAM_FLOOR.md
# §4.5), sparse, and on a filesystem that can (btrfs, XFS) a reflink, so copying is instant.
# $QEMU_DISK_FRESH=1 (tests) copies it every boot. Otherwise a missing disk is copied; and with
# $QEMU_DISK_MANAGED=1 (the dev disk) it's replaced when the sets' contents changed since
# (target/images/sets.sha256, recorded beside the disk as <disk>.sets) -- losing whatever was
# changed on it -- unless OXIDEBSD_KEEP_DISK=1.
# QEMU_DISK_SOURCE: the image a fresh disk is copied from (the bootable one, for a disk-boot test).
disk_source=${QEMU_DISK_SOURCE:-target/images/disk.img}
sets_hash=$(cat target/images/sets.sha256 2>/dev/null)
if [ ! -f "$disk_source" ] || [ -z "$sets_hash" ]; then
    echo "qemu_common.sh: $disk_source is missing -- run cargo build first" >&2
    exit 1
fi
copy_disk() {
    rm -f "$QEMU_DISK_IMAGE"
    cp --reflink=auto --sparse=always "$disk_source" "$QEMU_DISK_IMAGE"
    echo "$sets_hash" > "$QEMU_DISK_IMAGE.sets"
}
if [ "${QEMU_DISK_FRESH:-0}" = 1 ] || [ ! -e "$QEMU_DISK_IMAGE" ]; then
    copy_disk
elif [ "${QEMU_DISK_MANAGED:-0}" = 1 ] && [ "$(cat "$QEMU_DISK_IMAGE.sets" 2>/dev/null)" != "$sets_hash" ]; then
    if [ -n "${OXIDEBSD_KEEP_DISK:-}" ]; then
        echo "qemu_common.sh: the system changed, but OXIDEBSD_KEEP_DISK is set: keeping $QEMU_DISK_IMAGE as it is" >&2
    else
        echo "qemu_common.sh: the system changed: replacing $QEMU_DISK_IMAGE with the new image -- local changes on it are gone (OXIDEBSD_KEEP_DISK=1 keeps it)" >&2
        copy_disk
    fi
fi

# Guest RAM in MiB: $OXIDEBSD_QEMU_MEM, default 8192. The console-install floor is 128
# (OxideBSD-doc ROADMAP.md, v0.3.0 item 6).
# Accelerator: KVM when the host has it, else TCG. $OXIDEBSD_QEMU_ACCEL=tcg forces emulation:
# under KVM a CPU model (-cpu) only changes what CPUID reports, and the host still runs any newer
# instruction; TCG traps it, as the real CPU would -- the way to check the first-generation ISA
# baseline (CLAUDE.md: OXIDEBSD_QEMU_CPU=Opteron_G1 OXIDEBSD_QEMU_ACCEL=tcg).
if [ "${OXIDEBSD_QEMU_ACCEL:-}" = tcg ]; then
    set -- -accel tcg -m "${OXIDEBSD_QEMU_MEM:-8192}" -nic user,model=rtl8139
else
    set -- -accel kvm -accel tcg -m "${OXIDEBSD_QEMU_MEM:-8192}" -nic user,model=rtl8139
fi
# Serial on stdio. A test also logs it to a file, which the stall guard below watches.
if [ "${QEMU_HEADLESS_TEST:-0}" = 1 ]; then
    QEMU_SERIAL_LOG=$(mktemp target/qemu_test_serial.XXXXXX)
    set -- "$@" -chardev "stdio,id=ser0,logfile=$QEMU_SERIAL_LOG" -serial chardev:ser0
else
    set -- "$@" -serial stdio
fi
# CPU model: $OXIDEBSD_QEMU_CPU (e.g. `max`); QEMU's default (`qemu64`) has no SMEP or SMAP, so
# exercising them (USERMEM.md section 5.3) needs one that does.
if [ -n "${OXIDEBSD_QEMU_CPU:-}" ]; then
    set -- "$@" -cpu "$OXIDEBSD_QEMU_CPU"
fi

# Opt-in QEMU monitor on a plain TCP port -- see qemu_runner.sh's git history/CLAUDE.md's test-
# architecture section for the real, non-interactive use this unlocks (scripted `sendkey`).
if [ -n "${OXIDEBSD_QEMU_MONITOR:-}" ]; then
    set -- "$@" -monitor "tcp:127.0.0.1:${OXIDEBSD_QEMU_MONITOR},server,nowait"
fi
# A test's monitor commands (qemu_runner.sh's QEMU_MONITOR_INPUT: `sendkey` for real key
# presses), on a Unix socket of the test's own, sent once the log shows $QEMU_MONITOR_INPUT_AFTER.
monitor_socket=""
if [ -n "${QEMU_MONITOR_INPUT:-}" ]; then
    monitor_socket=$(mktemp -u target/qemu_monitor.XXXXXX)
    set -- "$@" -monitor "unix:$monitor_socket,server,nowait"
fi

# Real emulated xHCI controller + USB keyboard, opt-in only -- see sys/drivers/usb's own module
# doc comment. Off by default: QEMU's default i440fx machine already wires up a PS/2 keyboard, so
# an always-on USB one would double-push every keystroke.
if [ "${OXIDEBSD_QEMU_USB:-0}" = 1 ]; then
    set -- "$@" -device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0
    # $OXIDEBSD_QEMU_USB_HUB=1 interposes a USB hub, so the stick enumerates behind it (route
    # strings, hub class config, TT; INSTALLER.md step 5). The stick hangs off the hub, not the
    # root port.
    storage_port=""
    if [ "${OXIDEBSD_QEMU_USB_HUB:-0}" = 1 ]; then
        set -- "$@" -device usb-hub,bus=xhci.0,port=2
        storage_port=",port=2.1" # the hub sits on controller port 2; the stick on the hub's port 1
    fi
    # A USB mass-storage stick: $OXIDEBSD_QEMU_USB_DISK is its backing image (raw). Exercises
    # Bulk-Only Transport (INSTALLER.md step 5).
    if [ -n "${OXIDEBSD_QEMU_USB_DISK:-}" ]; then
        set -- "$@" -drive "if=none,id=usbdisk,format=raw,file=$OXIDEBSD_QEMU_USB_DISK" \
            -device "usb-storage,bus=xhci.0${storage_port},drive=usbdisk"
    fi
fi

if [ "${QEMU_HEADLESS_TEST:-0}" = 1 ]; then
    # -no-reboot: a guest reset (every ring-0 fault and kernel panic reboots) ends QEMU at once,
    # so a test fails on its first fault instead of rebooting into the same fault until it times
    # out, burying the cause under a thousand repeats.
    set -- "$@" -device isa-debug-exit,iobase=0xf4,iosize=0x04 -display none -no-reboot
fi

# Real ATA data disk pinned explicitly to the secondary channel's master (ide.1, unit 0), boot
# medium on the primary channel's master (ide.0, unit 0) -- see CLAUDE.md's "Real disk persistence"
# section for why a bare `-cdrom` collides with this. Deliberately never `-M q35`: q35 drops the
# legacy PIIX IDE controller the real ATA disk-persistence device below depends on -- staying on
# the default (unstated) i440fx machine type keeps this working under both BIOS and UEFI, since
# OVMF loads fine there via a single combined `-bios` image with no `-M` change needed.
#
# The data disk is IDE, virtio-blk or SATA: $OXIDEBSD_QEMU_DISK (`ide`/`virtio`/`sata`) overrides
# the caller's $QEMU_DISK_DEFAULT (`ide` unless set). virtio is modern-only (`disable-legacy=on`),
# which is all sys/drivers/virtio.rs speaks; the kernel prefers it when both could be present.
# `sata` is port 0 of an ICH9 AHCI controller of its own (`sata0.0`, if it's the first).
case "${OXIDEBSD_QEMU_DISK:-${QEMU_DISK_DEFAULT:-ide}}" in
    virtio) data_disk="virtio-blk-pci,drive=oxfsdisk,disable-legacy=on" ;;
    ide) data_disk="ide-hd,drive=oxfsdisk,bus=ide.1,unit=0" ;;
    sata) data_disk="ich9-ahci,id=sysahci -device ide-hd,drive=oxfsdisk,bus=sysahci.0" ;;
    *)
        echo "qemu_common.sh: OXIDEBSD_QEMU_DISK must be ide, virtio or sata" >&2
        exit 1
        ;;
esac
case "${OXIDEBSD_QEMU_CDROM:-virtio-scsi}" in
    virtio-scsi) boot_cd="-device virtio-scsi-pci,id=scsi0 -device scsi-cd,drive=isocd,bus=scsi0.0" ;;
    ide) boot_cd="-device ide-cd,drive=isocd,bus=ide.0,unit=0" ;;
    *)
        echo "qemu_common.sh: OXIDEBSD_QEMU_CDROM must be ide or virtio-scsi" >&2
        exit 1
        ;;
esac
# shellcheck disable=SC2086 # $boot_cd and $data_disk are deliberately several words
set -- "$@" \
    -drive "if=none,id=oxfsdisk,format=raw,file=$QEMU_DISK_IMAGE" \
    -device $data_disk
# QEMU_NO_ISO=1: no CD, the firmware boots the disk.
if [ "${QEMU_NO_ISO:-0}" != 1 ]; then
    set -- "$@" -drive "if=none,id=isocd,media=cdrom,file=$QEMU_ISO_PATH" $boot_cd
fi
# QEMU_EXTRA_ARGS: more devices a test wants (words, no spaces in them), after the boot CD's
# controller (virtio-scsi `scsi0`), which they may use.
# shellcheck disable=SC2086
set -- "$@" ${QEMU_EXTRA_ARGS:-}

qemu_common_find_ovmf() {
    if [ -n "${OXIDEBSD_OVMF_PATH:-}" ]; then
        printf '%s\n' "$OXIDEBSD_OVMF_PATH"
        return 0
    fi
    for p in \
        /usr/share/edk2/x64/OVMF.4m.fd \
        /usr/share/edk2-ovmf/x64/OVMF.fd \
        /usr/share/OVMF/OVMF.fd \
        /usr/share/ovmf/x64/OVMF.fd \
        /usr/share/qemu/OVMF.fd
    do
        if [ -e "$p" ]; then
            printf '%s\n' "$p"
            return 0
        fi
    done
    return 1
}

# Firmware selection: UEFI by default (this project's own choice -- real hardware today is
# UEFI-first), BIOS via OXIDEBSD_FIRMWARE=bios. OVMF itself is a host QEMU prerequisite, like
# qemu-system-x86_64 already is -- not vendored.
FIRMWARE="${OXIDEBSD_FIRMWARE:-uefi}"
if [ "$FIRMWARE" = "bios" ] && [ "${QEMU_NO_ISO:-0}" = 1 ]; then
    set -- "$@" -boot order=c
elif [ "$FIRMWARE" = "bios" ]; then
    set -- "$@" -boot order=d
elif [ "$FIRMWARE" = "uefi" ]; then
    OVMF_PATH="$(qemu_common_find_ovmf)" || {
        echo "qemu_common.sh: no OVMF firmware found for UEFI boot (the default)." >&2
        echo "  Install a package providing it (e.g. edk2-ovmf), or set OXIDEBSD_OVMF_PATH." >&2
        echo "  Set OXIDEBSD_FIRMWARE=bios to boot via BIOS instead." >&2
        exit 1
    }
    if [ -n "${QEMU_UEFI_VARS:-}" ]; then
        # The firmware's variables in a file of their own that keeps what's written (EFIRT.md
        # §8.1): OVMF's code read-only and a copy of its variable store, made from OVMF's
        # template when the file is missing, as two flash devices instead of the one -bios image.
        ovmf_dir=$(dirname "$OVMF_PATH")
        ovmf_code=$(ls "$ovmf_dir"/OVMF_CODE.4m.fd "$ovmf_dir"/OVMF_CODE.fd 2>/dev/null | head -n 1)
        ovmf_vars=$(ls "$ovmf_dir"/OVMF_VARS.4m.fd "$ovmf_dir"/OVMF_VARS.fd 2>/dev/null | head -n 1)
        if [ -z "$ovmf_code" ] || [ -z "$ovmf_vars" ]; then
            echo "qemu_common.sh: QEMU_UEFI_VARS needs OVMF_CODE and OVMF_VARS beside $OVMF_PATH" >&2
            exit 1
        fi
        [ -f "$QEMU_UEFI_VARS" ] || cp "$ovmf_vars" "$QEMU_UEFI_VARS"
        set -- "$@" -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code" \
            -drive "if=pflash,format=raw,file=$QEMU_UEFI_VARS"
    else
        set -- "$@" -bios "$OVMF_PATH"
    fi
else
    echo "qemu_common.sh: unknown OXIDEBSD_FIRMWARE '$FIRMWARE' (expected 'uefi' or 'bios')" >&2
    exit 1
fi

# Real, wedge-safe headless boot-and-check: launches QEMU with "$@" appended after $1 (the
# timeout, in seconds), waits for it to exit on its own -- killing it and exiting 124 if it doesn't
# (the same "kill QEMU from the host, since nothing inside a genuinely stuck guest can rescue
# itself" idiom scripts/run_posix_pilot_supervised.sh already uses) -- then translates the real
# isa-debug-exit code (sys/qemu.rs's QemuExitCode) into a plain pass/fail exit status.
qemu_common_run_test_and_translate_exit() {
    timeout_secs="$1"
    shift

    # Serial console input for the test (qemu_runner.sh's QEMU_SERIAL_INPUT): QEMU reads its stdio
    # from a FIFO this script holds open, and the file goes in once the log shows
    # $QEMU_SERIAL_INPUT_AFTER. Otherwise a background QEMU's stdin is /dev/null: no input.
    serial_fifo=""
    trap 'rm -f ${serial_fifo:+"$serial_fifo"} ${monitor_socket:+"$monitor_socket"}' EXIT
    if [ -n "${QEMU_SERIAL_INPUT:-}" ]; then
        serial_fifo=$(mktemp -u target/qemu_serial_in.XXXXXX)
        mkfifo "$serial_fifo"
        qemu-system-x86_64 "$@" <"$serial_fifo" &
        exec 3>"$serial_fifo"
    else
        qemu-system-x86_64 "$@" &
    fi
    qemu_pid=$!
    # Killed (an outer `timeout`, Ctrl-C), this script takes its QEMU with it: left running, an
    # orphaned QEMU holds cargo's output pipe open, and cargo waits on it forever.
    trap 'kill "$qemu_pid" 2>/dev/null; exit 143' TERM INT HUP
    serial_sent=0
    # Lets a host-side script (or a human) find and kill this exact QEMU instance without
    # pattern-matching its argv.
    echo "$qemu_pid" > target/qemu_runner.pid

    # Stall guard: no new serial output for $OXIDEBSD_TEST_STALL_SECS seconds (default 600; 0
    # turns it off) means the guest is wedged.
    stall_secs="${OXIDEBSD_TEST_STALL_SECS:-600}"
    elapsed=0
    quiet=0
    last_size=-1
    while kill -0 "$qemu_pid" 2>/dev/null; do
        if [ "$elapsed" -ge "$timeout_secs" ]; then
            echo "qemu_common.sh: timed out after ${timeout_secs}s, killing QEMU (pid $qemu_pid)" >&2
            kill "$qemu_pid" 2>/dev/null || true
            wait "$qemu_pid" 2>/dev/null || true
            rm -f "${QEMU_SERIAL_LOG:-}"
            exit 124
        fi
        size=$(stat -c %s "${QEMU_SERIAL_LOG:-/dev/null}" 2>/dev/null || echo 0)
        if [ "$size" = "$last_size" ]; then
            quiet=$((quiet + 1))
        else
            quiet=0
            last_size=$size
        fi
        # A test that boots the real system (tests/ram_floor_boot.rs) has nothing to report through:
        # it passes when the serial console shows $QEMU_PASS_PATTERN and fails at
        # $QEMU_FAIL_PATTERN (extended regular expressions).
        if [ -n "${QEMU_FAIL_PATTERN:-}" ] && grep -aEq "$QEMU_FAIL_PATTERN" "${QEMU_SERIAL_LOG:-/dev/null}"; then
            echo "qemu_common.sh: FAILED: the console showed /$QEMU_FAIL_PATTERN/" >&2
            kill "$qemu_pid" 2>/dev/null || true
            wait "$qemu_pid" 2>/dev/null || true
            rm -f "${QEMU_SERIAL_LOG:-}"
            exit 1
        fi
        if [ -n "${QEMU_PASS_PATTERN:-}" ] && grep -aEq "$QEMU_PASS_PATTERN" "${QEMU_SERIAL_LOG:-/dev/null}"; then
            echo "qemu_common.sh: passed: the console showed /$QEMU_PASS_PATTERN/ after ${elapsed}s"
            kill "$qemu_pid" 2>/dev/null || true
            wait "$qemu_pid" 2>/dev/null || true
            rm -f "${QEMU_SERIAL_LOG:-}"
            exit 0
        fi
        if [ -n "$serial_fifo" ] && [ "$serial_sent" = 0 ] &&
            grep -aqF "$QEMU_SERIAL_INPUT_AFTER" "${QEMU_SERIAL_LOG:-/dev/null}"; then
            cat "$QEMU_SERIAL_INPUT" >&3
            serial_sent=1
        fi
        if [ -n "$monitor_socket" ] && [ "${monitor_sent:-0}" = 0 ] &&
            grep -aqF "$QEMU_MONITOR_INPUT_AFTER" "${QEMU_SERIAL_LOG:-/dev/null}"; then
            python3 "$REPO_ROOT/scripts/qemu_monitor_send.py" "$monitor_socket" "$QEMU_MONITOR_INPUT" ||
                echo "qemu_common.sh: sending the monitor commands failed" >&2
            monitor_sent=1
        fi
        if [ "$stall_secs" -gt 0 ] && [ "$quiet" -ge "$stall_secs" ]; then
            echo "qemu_common.sh: HUNG: no serial output for ${stall_secs}s, killing QEMU (pid $qemu_pid; OXIDEBSD_TEST_STALL_SECS)" >&2
            kill "$qemu_pid" 2>/dev/null || true
            wait "$qemu_pid" 2>/dev/null || true
            rm -f "${QEMU_SERIAL_LOG:-}"
            exit 124
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done

    exit_code=0
    wait "$qemu_pid" || exit_code=$?
    rm -f "${QEMU_SERIAL_LOG:-}"

    # QemuExitCode::Success (0x10) -> real QEMU exit code (0x10<<1)|1 = 33; anything else is a
    # failure (QemuExitCode::Failed = 0x11 -> 35, or a genuine crash/signal exit).
    if [ "$exit_code" -eq 33 ]; then
        exit 0
    elif [ "$exit_code" -eq 0 ]; then
        # QEMU exits 0 when the guest resets under -no-reboot, or powers off: either way the test
        # never reported, which is a failure, not a pass.
        echo "qemu_common.sh: FAILED: the guest rebooted or powered off without reporting a result (a fault or panic: see the last lines above)" >&2
        exit 1
    else
        exit "$exit_code"
    fi
}
