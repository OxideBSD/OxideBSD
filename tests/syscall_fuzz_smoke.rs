//! Boots the full kernel with every module, then spawns `regress/syscall-fuzz-smoke/` as pid 1: a
//! structure-aware system call fuzzer (see that crate's own doc comment for what it does and what
//! fails a round). Memory calls so far; files, processes, signals and sockets follow.
//!
//! Same `SYS_TEST_EXIT` convention as `tests/wx_syscall_smoke.rs`.
#![no_std]
#![no_main]

extern crate alloc;

use core::panic::PanicInfo;

use oxidebsd::boot::BootInfo;
use oxidebsd::limine_entry_point;
use oxidebsd::qemu::{QemuExitCode, exit_qemu};
use oxidebsd::serial_println;
use oxidebsd::syscall::oxidebsd_register_syscall;

limine_entry_point!(main);

/// Must match `regress/syscall-fuzz-smoke/src/main.rs`'s own `SYS_TEST_EXIT` constant -- no
/// shared crate across this ABI boundary, same convention every other regress/kernel pair here
/// uses.
const SYS_TEST_EXIT: u64 = 9999;
/// The fuzzer's test-only hook (same rule): step 0 copies `TARGETS` kernel addresses to the user
/// buffer in `a1`, step 1 returns which kernel canaries changed (a bit each: 1 static, 2 heap).
const SYS_TEST_FUZZ: u64 = 9994;

/// Kernel memory a syscall with an unchecked user pointer would write or read: a static and a heap
/// block, each starting with `MAGIC` (so a leak into user memory is recognisable) and filled with a
/// pattern the check compares against. The sweep aims syscall arguments at them.
const MAGIC: [u8; 8] = *b"KSECRET!";
/// Kernel read-only data to aim at (a `const` has no address).
static MAGIC_RODATA: [u8; 8] = MAGIC;

#[repr(C, align(4096))]
struct Canary([u8; 4096]);

const fn canary_pattern(seed: u8) -> Canary {
    let mut a = [0u8; 4096];
    let mut i = 0;
    while i < 4096 {
        a[i] = (i as u8).wrapping_mul(31).wrapping_add(seed);
        i += 1;
    }
    let mut j = 0;
    while j < 8 {
        a[j] = MAGIC[j];
        j += 1;
    }
    Canary(a)
}

static mut CANARY_STATIC: Canary = canary_pattern(0x5a);
static HEAP_CANARY: spin::Once<u64> = spin::Once::new();
const STATIC_SEED: u8 = 0x5a;
const HEAP_SEED: u8 = 0x33;
const TARGETS: usize = 16;

fn canary_intact(addr: u64, seed: u8) -> bool {
    let want = canary_pattern(seed);
    // SAFETY: `addr` is one of the canary blocks, 4096 live bytes; read volatile so a write by the
    // kernel is not optimised past.
    (0..4096).all(|i| unsafe { core::ptr::read_volatile((addr as *const u8).add(i)) } == want.0[i])
}

extern "C" fn fuzz_handler(step: u64, a1: u64, _a2: u64, _a3: u64) -> i64 {
    let stat = (&raw const CANARY_STATIC) as u64;
    let heap = *HEAP_CANARY.get().expect("heap canary made at boot");
    match step {
        0 => {
            let local = 0u8;
            let phys = oxidebsd::memory::phys_mem_offset().as_u64();
            let targets: [u64; TARGETS] = [
                stat,
                heap,
                fuzz_handler as usize as u64,
                (&raw const MAGIC_RODATA) as u64,
                (&raw const local) as u64,
                phys,
                phys + 0x1000,
                0xffff_8000_0000_0000,
                0xffff_ffff_8000_0000,
                0xffff_ffff_a000_0000,
                0xffff_ffff_ffff_f000,
                oxidebsd::memory::allocator::HEAP_START as u64,
                0x7fff_ffff_fff8,
                0x8000_0000_0000,
                u64::MAX - 7,
                0xffff_c000_0000_0000,
            ];
            // SAFETY: plain integers viewed as bytes.
            let bytes = unsafe { core::slice::from_raw_parts(targets.as_ptr().cast::<u8>(), TARGETS * 8) };
            match oxidebsd::memory::usercopy::copyout(bytes, oxidebsd::memory::usercopy::UserPtr::new(a1)) {
                Ok(()) => TARGETS as i64,
                Err(e) => -(e as i64),
            }
        }
        1 => (!canary_intact(stat, STATIC_SEED) as i64) | ((!canary_intact(heap, HEAP_SEED) as i64) << 1),
        _ => -1,
    }
}

extern "C" fn test_exit_handler(code: u64, _arg1: u64, _arg2: u64, _arg3: u64) -> i64 {
    serial_println!(
        "syscall_fuzz_smoke: child reported {}",
        if code == 0 { "PASS" } else { "FAIL" }
    );
    exit_qemu(if code == 0 {
        QemuExitCode::Success
    } else {
        QemuExitCode::Failed
    });
    oxidebsd::hlt_loop();
}

fn main(boot_info: &'static BootInfo) -> ! {
    let (mut mapper, mut frame_allocator) = oxidebsd::init(boot_info);
    let physical_memory_offset = x86_64::VirtAddr::new(boot_info.physical_memory_offset);

    // Every module, as at boot: part 3 reads /proc/meminfo.
    const NATIVE_ABI_MOD: &[u8] = include_bytes!(env!("NATIVE_ABI_MOD_PATH"));
    const NATIVE_ABI_PANIC_SYMBOL: &str = env!("NATIVE_ABI_MOD_PANIC_SYMBOL");
    oxidebsd::module::load(
        "native_abi",
        NATIVE_ABI_MOD,
        NATIVE_ABI_PANIC_SYMBOL,
        false,
    )
    .unwrap_or_else(|e| panic!("failed to load the native_abi module: {e:?}"));
    // close, lseek, fstat, ioctl, ftruncate, fsync, fdatasync (VFS.md §6.4).
    const VFS_MOD: &[u8] = include_bytes!(env!("VFS_MOD_PATH"));
    const VFS_PANIC_SYMBOL: &str = env!("VFS_MOD_PANIC_SYMBOL");
    oxidebsd::module::load("vfs", VFS_MOD, VFS_PANIC_SYMBOL, false)
        .unwrap_or_else(|e| panic!("failed to load the vfs module: {e:?}"));

    // vfork(2) (COW.md §7), as at boot: BusyBox's spawn() and musl's vfork() call it.
    const VFORK_MOD: &[u8] = include_bytes!(env!("VFORK_MOD_PATH"));
    const VFORK_PANIC_SYMBOL: &str = env!("VFORK_MOD_PANIC_SYMBOL");
    oxidebsd::module::load(
        "vfork",
        VFORK_MOD,
        VFORK_PANIC_SYMBOL,
        false,
    )
    .unwrap_or_else(|e| panic!("failed to load the vfork module: {e:?}"));

    // Populates SYS_KILL/SYS_SIGACTION/SYS_SIGPROCMASK/SYS_SIGRETURN -- musl's own fork() path
    // blocks and restores signals around the real SYS_FORK.
    const SIGNAL_MOD: &[u8] = include_bytes!(env!("SIGNAL_MOD_PATH"));
    const SIGNAL_PANIC_SYMBOL: &str = env!("SIGNAL_MOD_PANIC_SYMBOL");
    oxidebsd::module::load(
        "signal",
        SIGNAL_MOD,
        SIGNAL_PANIC_SYMBOL,
        false,
    )
    .unwrap_or_else(|e| panic!("failed to load the signal module: {e:?}"));

    // Populates fcntl/ioctl/dup and friends -- stdio's isatty() probe and the fixture's fds.
    const POSIX_COMPAT_MOD: &[u8] = include_bytes!(env!("POSIX_COMPAT_MOD_PATH"));
    const POSIX_COMPAT_PANIC_SYMBOL: &str = env!("POSIX_COMPAT_MOD_PANIC_SYMBOL");
    oxidebsd::module::load(
        "posix_compat",
        POSIX_COMPAT_MOD,
        POSIX_COMPAT_PANIC_SYMBOL,
        false,
    )
    .unwrap_or_else(|e| panic!("failed to load the posix_compat module: {e:?}"));

    // Populates SYS_CLOCK_GETTIME -- tmpnam()/tmpfile()'s random names are seeded from it.
    const CLOCK_MOD: &[u8] = include_bytes!(env!("CLOCK_MOD_PATH"));
    const CLOCK_PANIC_SYMBOL: &str = env!("CLOCK_MOD_PANIC_SYMBOL");
    oxidebsd::module::load(
        "clock",
        CLOCK_MOD,
        CLOCK_PANIC_SYMBOL,
        false,
    )
    .unwrap_or_else(|e| panic!("failed to load the clock module: {e:?}"));

    // The data disk first, as kernel_main does: oxfs mounts the system image on it.
    oxidebsd::drivers::disk::init(&mut frame_allocator, &mut mapper, physical_memory_offset);

    // The file system modules, as at boot: oxfs mounts the system image, then procfs and tmpfs.
    oxidebsd::kernel_main::load_file_systems();

    // poll(2), for /dev/klog's readiness.
    const SOCKET_MOD: &[u8] = include_bytes!(env!("SOCKET_MOD_PATH"));
    const SOCKET_PANIC_SYMBOL: &str = env!("SOCKET_MOD_PANIC_SYMBOL");
    oxidebsd::module::load(
        "socket",
        SOCKET_MOD,
        SOCKET_PANIC_SYMBOL,
        false,
    )
    .unwrap_or_else(|e| panic!("failed to load the socket module: {e:?}"));

    // sysctl(2) itself.
    const SYSCTL_MOD: &[u8] = include_bytes!(env!("SYSCTL_MOD_PATH"));
    const SYSCTL_PANIC_SYMBOL: &str = env!("SYSCTL_MOD_PANIC_SYMBOL");
    oxidebsd::module::load(
        "sysctl",
        SYSCTL_MOD,
        SYSCTL_PANIC_SYMBOL,
        false,
    )
    .unwrap_or_else(|e| panic!("failed to load the sysctl module: {e:?}"));

    oxidebsd::fs::fd::init();

    assert_eq!(
        oxidebsd_register_syscall(SYS_TEST_EXIT, test_exit_handler),
        0,
        "SYS_TEST_EXIT registration failed -- number collided with a real syscall?"
    );

    HEAP_CANARY.call_once(|| alloc::boxed::Box::leak(alloc::boxed::Box::new(canary_pattern(HEAP_SEED))) as *mut Canary as u64);
    assert_eq!(
        oxidebsd_register_syscall(SYS_TEST_FUZZ, fuzz_handler),
        0,
        "SYS_TEST_FUZZ registration failed -- number collided with a real syscall?"
    );

    const SYSCALL_FUZZ_SMOKE_ELF: &[u8] = include_bytes!(env!("SYSCALL_FUZZ_SMOKE_ELF_PATH"));
    serial_println!(
        "syscall_fuzz_smoke: spawning syscall-fuzz-smoke as pid 1 ({} byte ELF)",
        SYSCALL_FUZZ_SMOKE_ELF.len()
    );
    let pid1 = oxidebsd::process::spawn(SYSCALL_FUZZ_SMOKE_ELF, None)
        .unwrap_or_else(|e| panic!("failed to spawn syscall-fuzz-smoke: {e:?}"));

    oxidebsd::process::scheduler::start(pid1)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    oxidebsd::test_panic_handler(info)
}
