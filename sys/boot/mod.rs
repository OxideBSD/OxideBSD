//! Limine boot-protocol glue: the request statics Limine scans for at load time, plus a thin
//! `BootInfo` shim and a `limine_entry_point!` macro that together replace the old `bootloader`
//! crate's `entry_point!(fn) -> fn(&'static BootInfo) -> !` calling convention with a byte-
//! compatible one -- every existing call site across `sys/main.rs`/`sys/lib.rs`/every
//! `tests/*.rs` file keeps dereferencing `boot_info.physical_memory_offset` unchanged; only the
//! `use`/macro-invocation lines at the top of each file need to change. See CLAUDE.md's boot
//! section for why: Limine's HHDM offset and memory map are direct analogs of the old
//! `bootloader::BootInfo`'s `physical_memory_offset`/`memory_map` fields, and everything
//! downstream of `oxidebsd::init` (GDT/IDT/frame allocator/heap) already treated those two values
//! as the only real inputs from the bootloader.

#[cfg(feature = "multiboot2")]
pub mod multiboot2;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use limine::memmap::Entry;
#[cfg(not(feature = "multiboot2"))]
use limine::request::FramebufferRequest;
use limine::request::{
    EfiMemmapRequest, EfiRequest, ExecutableCmdlineRequest, HhdmRequest, MemmapRequest, ModulesRequest, RsdpRequest,
};
use limine::{BaseRevision, RequestsEndMarker, RequestsStartMarker};

#[used]
#[unsafe(link_section = ".requests_start")]
static REQUESTS_START: RequestsStartMarker = RequestsStartMarker::new();

#[unsafe(link_section = ".requests")]
static BASE_REVISION: BaseRevision = BaseRevision::new();

#[unsafe(link_section = ".requests")]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::new();

#[unsafe(link_section = ".requests")]
static MEMMAP_REQUEST: MemmapRequest = MemmapRequest::new();

#[unsafe(link_section = ".requests")]
static CMDLINE_REQUEST: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new();

#[unsafe(link_section = ".requests")]
#[cfg(not(feature = "multiboot2"))]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();

#[unsafe(link_section = ".requests")]
static RSDP_REQUEST: RsdpRequest = RsdpRequest::new();

/// Files the boot loader loads beside the kernel (`module_path:` in `limine.conf`): today
/// `/boot/fsconf` (`kern::fsconf`).
#[unsafe(link_section = ".requests")]
static MODULES_REQUEST: ModulesRequest = ModulesRequest::new();

/// The EFI system table and memory map, for UEFI's runtime services (`efirt`, OxideBSD-doc
/// `EFIRT.md` §3). No response under BIOS.
#[unsafe(link_section = ".requests")]
static EFI_REQUEST: EfiRequest = EfiRequest::new();

#[unsafe(link_section = ".requests")]
static EFI_MEMMAP_REQUEST: EfiMemmapRequest = EfiMemmapRequest::new();

#[used]
#[unsafe(link_section = ".requests_end")]
static REQUESTS_END: RequestsEndMarker = RequestsEndMarker::new();

/// Replaces `bootloader::BootInfo`. Field name `physical_memory_offset` (not `hhdm_offset`) is
/// deliberate: every existing call site (`sys/main.rs`, every `tests/*.rs` file) dereferences
/// exactly this field name today, and keeping it means none of those lines need to change --
/// only the `use`/entry-point-macro lines do. `memory_map` is Limine's own entry-pointer-array
/// shape (`&[&Entry]`, not `&[Entry]` -- Limine's wire format is an array of pointers, see
/// `limine::request::MemmapRespData::entries`), consumed directly by
/// `memory::BootInfoFrameAllocator`.
pub struct BootInfo {
    pub physical_memory_offset: u64,
    pub memory_map: &'static [&'static Entry],
}

/// A second, simpler copy of the HHDM offset (also carried on `BootInfo` itself), set the same
/// moment `read_boot_info` runs -- needed because `sys/console/vga.rs`'s `WRITER` is a
/// `spin::LazyLock`, initialized on its *first* access, which is the very first `serial_println!`/
/// `serial_print!` call in `kernel_main` -- before `oxidebsd::init(boot_info)` (and thus before
/// anything could plumb the real `BootInfo` value into `vga.rs` as a normal argument) ever runs.
/// A plain `AtomicU64` (not another `static mut` dance) since this only ever needs a single
/// plain integer, set once, read from arbitrary places thereafter.
static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Limine's Higher-Half Direct Map offset -- the amount to add to a real physical address to get
/// a virtual address the kernel can dereference. **Real physical memory below 1 MiB (the VGA text
/// buffer at physical `0xb8000`, in particular) is not identity-mapped under Limine the way
/// `bootloader` v0.9 used to map it** -- found live: `vga.rs`'s old bare `0xb8000` pointer
/// page-faulted with an empty IDT still installed (this runs before `cpu::interrupts::init_idt`),
/// escalating straight to a triple fault. Every direct physical-memory access from here on needs
/// to go through this offset instead of assuming a fixed low address is directly dereferenceable.
/// Panics if called before `read_boot_info` has run -- true only for code that would run before
/// `kmain` itself, which doesn't exist in this kernel.
pub fn hhdm_offset() -> u64 {
    let offset = HHDM_OFFSET.load(Ordering::Relaxed);
    assert_ne!(
        offset, 0,
        "hhdm_offset() called before read_boot_info()/multiboot2::init_from_mbi()"
    );
    offset
}

/// Sets `HHDM_OFFSET` for boot paths other than plain Limine -- `read_boot_info` (Limine) sets it
/// directly since it lives in this same file; `boot::multiboot2::init_from_mbi` calls this instead
/// (its own `MULTIBOOT2_HHDM_OFFSET` is a different value from whatever Limine would have chosen).
/// Without this, `hhdm_offset()` panics the moment anything calls it under multiboot2 -- found
/// live: `drivers::fbdev::current_fb_geometry` (backing `/dev/fb0`, hence doom's own framebuffer
/// mmap) calls it to recover a framebuffer's real physical address from `FbInfo::address`, which
/// only makes sense if this offset matches whatever one `FbInfo::address` was actually computed
/// with.
#[cfg(feature = "multiboot2")]
pub(crate) fn set_hhdm_offset(offset: u64) {
    HHDM_OFFSET.store(offset, Ordering::Relaxed);
}

/// Boot-path-agnostic framebuffer descriptor -- `console::framebuffer` consumes this shape instead
/// of `limine::framebuffer::Framebuffer` directly, since the Multiboot2 boot path
/// (`boot::multiboot2`) has its own, completely different mechanism for a framebuffer (a header
/// request tag plus its own info-tag layout) with no access to Limine's own request/response
/// mechanism at all. Field shapes mirror `limine::framebuffer::Framebuffer`'s own (not
/// coincidentally -- that's the mechanism this type was extracted from) so the Limine-side
/// conversion below is a plain field-for-field copy.
#[derive(Clone, Copy)]
pub struct FbInfo {
    pub address: u64,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
}

/// The primary framebuffer this boot reported, if any, in the boot-path-agnostic `FbInfo` shape.
///
/// Under the plain Limine boot path (this function, `multiboot2`'s own sibling below handles the
/// other one): unlike the legacy VGA text buffer, a real, Limine-mapped linear framebuffer
/// genuinely exists under both BIOS and UEFI (Limine sets one up itself either way, no legacy
/// hardware assumption involved), and `Framebuffer::address()` is already a valid, directly
/// dereferenceable pointer -- no HHDM offset math needed, unlike every other raw physical address
/// this file hands out. Backs `console::framebuffer`, which rasterizes `console::vga`'s own real
/// ANSI/VT100-driven text buffer onto it: the real VGA text buffer at physical `0xb8000` isn't
/// backed by anything at all under Limine (found live: a bare `0xb8000`-based pointer page-faulted
/// with no IDT installed yet, escalating to a triple fault, confirmed under both BIOS and UEFI --
/// `bootloader` v0.9's own `map_physical_memory` feature used to map literally all of physical
/// memory, legacy MMIO holes included, so this never came up before), so `console::vga::Writer`
/// now targets a plain in-memory shadow buffer instead (see that module's own `SHADOW_BUFFER` doc
/// comment) and this framebuffer is what actually makes its content visible.
#[cfg(not(feature = "multiboot2"))]
pub fn primary_framebuffer() -> Option<FbInfo> {
    // Read once, at boot: the response lives in bootloader-reclaimable memory, which the kernel
    // takes back once the heap exists (`memory::reclaim_bootloader_memory`).
    static FB: spin::Once<Option<FbInfo>> = spin::Once::new();
    *FB.call_once(read_primary_framebuffer)
}

#[cfg(not(feature = "multiboot2"))]
fn read_primary_framebuffer() -> Option<FbInfo> {
    let fb = FRAMEBUFFER_REQUEST
        .response()
        .and_then(|r| r.framebuffers().first().copied())?;
    Some(FbInfo {
        address: fb.address() as u64,
        width: fb.width,
        height: fb.height,
        pitch: fb.pitch,
        bpp: fb.bpp,
        red_mask_size: fb.red_mask_size,
        red_mask_shift: fb.red_mask_shift,
        green_mask_size: fb.green_mask_size,
        green_mask_shift: fb.green_mask_shift,
        blue_mask_size: fb.blue_mask_size,
        blue_mask_shift: fb.blue_mask_shift,
    })
}

/// Multiboot2 sibling of the function above -- delegates to `boot::multiboot2`'s own parsed
/// framebuffer info tag (spec section 3.6.9). Limine's own `FRAMEBUFFER_REQUEST` never gets a
/// response at all when booted this way (that request/response mechanism is Limine-native-
/// protocol-only) -- found live: a real multiboot2 boot reached a working `hush` prompt (confirmed
/// via the serial-mirrored console log) with a genuinely black screen, since nothing had ever
/// populated a real framebuffer for `console::framebuffer` to find. Fixed by adding a real
/// Multiboot2 framebuffer *request* header tag (this file's own `global_asm!` block) and parsing
/// the loader's own framebuffer *info* tag it produces in response (`boot::multiboot2::
/// primary_framebuffer`).
#[cfg(feature = "multiboot2")]
pub fn primary_framebuffer() -> Option<FbInfo> {
    multiboot2::primary_framebuffer()
}

/// The real ACPI RSDP (Root System Description Pointer)'s address, if Limine found one -- the
/// entry point `cpu::hpet::init` walks (RSDP -> RSDT/XSDT -> the `"HPET"` table) to find the real
/// HPET hardware, if any. **Already a directly dereferenceable virtual pointer, not a physical
/// one** -- unlike everything the RSDP itself then points to (RSDT/XSDT and every subsequent ACPI
/// table address are real physical addresses, needing `hhdm_offset()` like any other raw physical
/// access in this codebase). Confirmed via the vendored `limine` crate's own doc comment: its
/// `RsdpRequest`/`RsdpResponse` say the returned address is physical **only** at base revision 3
/// specifically -- every other revision, including this project's own `BaseRevision::
/// MAX_SUPPORTED` (`6`, see `BASE_REVISION` above), gets a virtual one, same as
/// `primary_framebuffer`'s own address above. `None` if Limine's own ACPI/firmware probe found no
/// RSDP at all (not expected on any real or QEMU x86_64 target, but handled the same "absence
/// logged, not fatal" way every other optional hardware probe in this codebase already is).
/// The contents of the boot module whose path ends in `name` (e.g. `/boot/fsconf`), if the boot
/// loader loaded one. None under Multiboot2, which loads no modules here.
pub fn boot_module(name: &str) -> Option<&'static [u8]> {
    // The module list and its paths live in bootloader-reclaimable memory (the data itself
    // doesn't): the list is copied once, at boot (`snapshot`).
    MODULES.call_once(read_modules).iter().find(|(path, _)| path.ends_with(name)).map(|&(_, data)| data)
}

static MODULES: spin::Once<alloc::vec::Vec<(alloc::string::String, &'static [u8])>> = spin::Once::new();

fn read_modules() -> alloc::vec::Vec<(alloc::string::String, &'static [u8])> {
    let Some(response) = MODULES_REQUEST.response() else { return alloc::vec::Vec::new() };
    response.modules().iter().map(|m| (alloc::string::String::from(m.path()), m.data())).collect()
}

pub fn rsdp_address() -> Option<u64> {
    // As `boot_module`: read once, before the response's memory is reclaimed.
    static RSDP: spin::Once<Option<u64>> = spin::Once::new();
    *RSDP.call_once(|| RSDP_REQUEST.response().map(|r| r.address as u64))
}

/// The EFI system table's address (in the HHDM, at this base revision), if the firmware is UEFI.
pub fn efi_system_table() -> Option<u64> {
    // As `boot_module`: read once, before the response's memory is reclaimed.
    static TABLE: spin::Once<Option<u64>> = spin::Once::new();
    *TABLE.call_once(|| EFI_REQUEST.response().map(|r| r.address as u64).filter(|&a| a != 0))
}

/// A copy of the EFI memory map, and its descriptors' size, if the firmware is UEFI: the map
/// itself lives in bootloader-reclaimable memory.
pub fn efi_memory_map() -> Option<&'static (alloc::vec::Vec<u8>, usize)> {
    static MAP: spin::Once<Option<(alloc::vec::Vec<u8>, usize)>> = spin::Once::new();
    MAP.call_once(|| EFI_MEMMAP_REQUEST.response().map(|r| (r.memmap().to_vec(), r.desc_size as usize))).as_ref()
}

/// Reads every bootloader response the kernel uses after boot, so nothing reads them once the
/// memory they live in is reclaimed (`memory::reclaim_bootloader_memory`). The heap must exist.
pub fn snapshot() {
    #[cfg(not(feature = "multiboot2"))]
    let _ = primary_framebuffer();
    let _ = boot_module("");
    let _ = rsdp_address();
    let _ = efi_system_table();
    let _ = efi_memory_map();
}

/// Whether the kernel was booted with `no-ata` on its Limine command line (`limine.conf`'s
/// `kernel_cmdline:`, or the equivalent on real hardware boot media) -- a real, deliberate safety
/// gate for a first attempt at booting on real hardware, not something this codebase's own QEMU-
/// based workflow ever needs to set. `sys/drivers/ata.rs`'s legacy IDE PIO driver probes fixed
/// legacy ports (`0x1F0`-`0x1F7`/`0x170`-`0x177`) unconditionally, and `sys/modules/oxfs`'s mount-or-
/// format logic will genuinely *format* (destructively overwrite) whatever real disk it finds
/// there if the superblock doesn't already match this exact build -- safe under QEMU, where those
/// ports are either genuinely absent or a predictable, disposable emulated disk, but a real risk
/// on physical hardware that still exposes a legacy-IDE-compatible/CSM mode mapping an actual
/// drive onto those same ports. Set this flag (rather than trusting real hardware's own firmware
/// CSM/legacy-IDE setting alone) to skip `ata::init()` entirely and force `oxfs` into its
/// original, always-safe, pure-in-memory fallback. It skips every data-disk probe
/// (`drivers::disk::init`), virtio-blk included, since a hypervisor's virtio disk is just as real
/// to format; `no-disk` is the same token under a name that says so.
static ATA_DISABLED: AtomicBool = AtomicBool::new(false);

pub fn ata_disabled() -> bool {
    ATA_DISABLED.load(Ordering::Relaxed)
}

/// `-s` on the kernel command line: boot init into single-user mode (FreeBSD's `RB_SINGLE`).
static SINGLE_USER: AtomicBool = AtomicBool::new(false);

pub fn single_user() -> bool {
    SINGLE_USER.load(Ordering::Relaxed)
}

/// `mfsroot` on the kernel command line: the root is the memory disk made from the boot module
/// of that name, not a disk's partition (an install medium's, `INSTALLER.md` §4).
static MFSROOT: AtomicBool = AtomicBool::new(false);

pub fn mfsroot() -> bool {
    MFSROOT.load(Ordering::Relaxed)
}

/// The programs `init=` and `init_path=` name for pid 1, as one colon-separated list (`init=`'s
/// first), or empty. Recorded before the heap exists, so in a fixed buffer.
static INIT_PATHS: spin::Mutex<([u8; 512], usize)> = spin::Mutex::new(([0; 512], 0));

fn add_init_paths(list: &str) {
    let mut guard = INIT_PATHS.lock();
    let (buf, len) = &mut *guard;
    for path in list.split(':').filter(|p| !p.is_empty()) {
        let sep = usize::from(*len > 0);
        if *len + sep + path.len() > buf.len() {
            return;
        }
        if sep == 1 {
            buf[*len] = b':';
        }
        buf[*len + sep..*len + sep + path.len()].copy_from_slice(path.as_bytes());
        *len += sep + path.len();
    }
}

/// `init=<path>` (Linux's) and `init_path=<path>[:<path>...]` (FreeBSD's) on the kernel command
/// line: the programs to try as pid 1, in order, instead of the embedded `/sbin/init`
/// (`process::init::pid1_program`). `None` if neither was given.
pub fn init_paths() -> Option<alloc::string::String> {
    let guard = INIT_PATHS.lock();
    let (buf, len) = &*guard;
    (*len > 0).then(|| alloc::string::String::from_utf8_lossy(&buf[..*len]).into_owned())
}

/// What the kernel command line asks for. Dash tokens are boot flags in the BSD `boot -s` style
/// (`-s` single-user, `-D` dual console, `-h` serial console, as in FreeBSD; they combine, as in
/// `-sD`); the rest are kernel options. Unknown tokens of either kind are ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootFlags {
    /// `no-ata` (or `no-disk`): see `ata_disabled`.
    pub no_ata: bool,
    /// `-s`, alone or combined (`-sv`): see `single_user`.
    pub single_user: bool,
    /// `mfsroot`: see `mfsroot`.
    pub mfsroot: bool,
    /// `console.underline=color`: show underlined console text as a color, not a stroke.
    pub underline_color: bool,
    /// `-D`: a dual console, the screen and COM1 (FreeBSD's `RB_MULTIPLE`).
    pub dual_console: bool,
    /// `-h`: the serial console, COM1 only (FreeBSD's `RB_SERIAL`).
    pub serial_console: bool,
    /// `pti=on|off` (also spelled `kpti=` and `meltdown=`): forces kernel page-table isolation
    /// on or off (`cpu::pti`); unset, it's on only for CPUs Meltdown affects.
    pub pti: Option<bool>,
}

pub fn parse_cmdline(cmdline: &str) -> BootFlags {
    let mut flags = BootFlags::default();
    for token in cmdline.split_whitespace() {
        if token == "no-ata" || token == "no-disk" {
            flags.no_ata = true;
        } else if token == "mfsroot" {
            flags.mfsroot = true;
        } else if let Some(mode) = token.strip_prefix("console.underline=") {
            flags.underline_color = mode == "color";
        } else if let Some(value) = ["pti=", "kpti=", "meltdown="]
            .iter()
            .find_map(|prefix| token.strip_prefix(prefix))
        {
            match value {
                "on" => flags.pti = Some(true),
                "off" => flags.pti = Some(false),
                _ => {}
            }

        } else if let Some(letters) = token.strip_prefix('-')
            && !letters.is_empty()
            && letters.chars().all(|c| c.is_ascii_alphabetic())
        {
            flags.single_user |= letters.contains('s');
            flags.dual_console |= letters.contains('D');
            flags.serial_console |= letters.contains('h');
        }
    }
    flags
}

/// Records the kernel command line's flags and tunables. Called once per boot path:
/// `read_boot_info` (Limine) or `multiboot2::parse_mmap` (the Multiboot2 command-line tag); a
/// test kernel may call it again with its own tokens before `oxidebsd::init`.
pub fn apply_cmdline(cmdline: &str) {
    let flags = parse_cmdline(cmdline);
    ATA_DISABLED.store(flags.no_ata, Ordering::Relaxed);
    SINGLE_USER.store(flags.single_user, Ordering::Relaxed);
    MFSROOT.store(flags.mfsroot, Ordering::Relaxed);
    crate::cpu::pti::request(flags.pti);
    if flags.underline_color {
        crate::console::vga::set_underline_mode(crate::console::vga::UnderlineMode::Color);
    }
    crate::tty::console::set_outputs(
        !flags.serial_console || flags.dual_console,
        flags.serial_console || flags.dual_console,
    );
    *INIT_PATHS.lock() = ([0; 512], 0);
    if let Some(path) = cmdline.split_whitespace().find_map(|t| t.strip_prefix("init=")) {
        add_init_paths(path);
    }
    if let Some(list) = cmdline.split_whitespace().find_map(|t| t.strip_prefix("init_path=")) {
        add_init_paths(list);
    }
    for token in cmdline.split_whitespace() {
        if let Some((name, value)) = token.split_once('=')
            && name.contains('.')
            && name != "console.underline"
        {
            crate::kern::kern_sysctl::set_tunable(name, value);
        }
    }
}

/// Path pid 1 is started from.
pub const INIT_PATH: &[u8] = b"/sbin/init";

/// Panics if Limine didn't honor the requested base revision -- called once, first thing, from
/// `limine_entry_point!`'s generated `kmain`, before anything else touches a Limine response.
pub fn check_base_revision() {
    if !BASE_REVISION.is_supported() {
        panic!(
            "Limine did not support the requested base revision (actual: {:?})",
            BASE_REVISION.actual_revision()
        );
    }
}

/// Reads Limine's HHDM and memory-map responses into a genuinely `'static` `BootInfo` -- backed
/// by a `static mut` write-once slot (same idiom `cpu::gdt.rs`'s own ring-0 stacks use: a plain
/// `static` never written through a real `&mut` gets interned into `.rodata` by the optimizer and
/// would make this whole function pointless, since the point is to actually construct the value
/// at runtime from Limine's responses). Called exactly once, from `limine_entry_point!`'s
/// generated `kmain`, before `oxidebsd::init` ever runs.
pub fn read_boot_info() -> &'static BootInfo {
    static mut BOOT_INFO: Option<BootInfo> = None;

    let hhdm = HHDM_REQUEST
        .response()
        .expect("Limine did not answer the HHDM request");
    let memmap = MEMMAP_REQUEST
        .response()
        .expect("Limine did not answer the memory map request");
    if let Some(r) = CMDLINE_REQUEST.response() {
        apply_cmdline(r.cmdline());
    }

    HHDM_OFFSET.store(hhdm.offset, Ordering::Relaxed);

    unsafe {
        BOOT_INFO = Some(BootInfo {
            physical_memory_offset: hhdm.offset,
            memory_map: memmap.entries(),
        });
        (&raw const BOOT_INFO).as_ref().unwrap().as_ref().unwrap()
    }
}

/// Drop-in replacement for `bootloader::entry_point!`. Expands to a real `kmain` symbol (matching
/// the new kernel linker script's `ENTRY(kmain)`) that checks the base revision, reads
/// `BootInfo`, and calls through to `$path` with the exact same `fn(&'static BootInfo) -> !`
/// shape every caller already uses -- so migrating a call site is exactly two lines:
/// `use bootloader::{BootInfo, entry_point};` -> `use oxidebsd::boot::BootInfo; use
/// oxidebsd::limine_entry_point;`, and `entry_point!(main);` -> `limine_entry_point!(main);`.
#[macro_export]
macro_rules! limine_entry_point {
    ($path:path) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn kmain() -> ! {
            $crate::boot::check_base_revision();
            let boot_info: &'static $crate::boot::BootInfo = $crate::boot::read_boot_info();
            let f: fn(&'static $crate::boot::BootInfo) -> ! = $path;
            f(boot_info)
        }
    };
}
