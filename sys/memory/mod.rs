//! Physical/virtual memory management: this file is the frame allocator and phys-mem mapping
//! init (formerly `memory.rs`, top-level); `allocator` is the kernel heap allocator, `address_space`
//! is per-process page-table management (`AddressSpace::new`/`fork`/`new_excluding_user`).

pub mod address_space;
pub mod allocator;
pub mod kstack;
pub mod pagecache;
pub mod refs;
pub mod usercopy;
pub mod vm_meter;
pub mod wx;

use core::sync::atomic::{AtomicU64, Ordering};

use limine::memmap::{Entry, MEMMAP_USABLE};
use spin::Mutex;
use x86_64::PhysAddr;
use x86_64::VirtAddr;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{
    FrameAllocator, FrameDeallocator, OffsetPageTable, PageTable, PhysFrame, Size4KiB,
};

use crate::serial_println;

/// The pages from `start` to `end`, both included: `Page::range_inclusive` without its step past the
/// last page. That step is `VirtAddr::new(end + 4096)`, which panics when `end` is the last page of
/// the user range (`0x7fff_ffff_f000`): the next address is not canonical. A mapping that ends at the
/// top of user space (a `MAP_FIXED` mmap, `shmat` at an address, an ELF segment) walks its pages with
/// this, never with `range_inclusive`.
pub fn pages_inclusive(
    start: x86_64::structures::paging::Page<Size4KiB>,
    end: x86_64::structures::paging::Page<Size4KiB>,
) -> impl Iterator<Item = x86_64::structures::paging::Page<Size4KiB>> + Clone {
    let (first, last) = (start.start_address().as_u64() >> 12, end.start_address().as_u64() >> 12);
    // `n << 12` rebuilds the page's address exactly (the shift only dropped its twelve low zero bits),
    // and `new_truncate` takes it as canonical, which it is: it is `start` or `end` or between them.
    (first..=last).map(|n| {
        x86_64::structures::paging::Page::containing_address(VirtAddr::new_truncate(n << 12))
    })
}

/// Builds a mapper over Limine's existing page tables.
///
/// # Safety
///
/// The complete physical memory must be mapped at `physical_memory_offset` (Limine's HHDM --
/// Higher-Half Direct Map -- is already established by the time `kmain` runs, unconditionally, no
/// feature flag needed), and this function must be called at most once to avoid aliasing `&mut`
/// references to the level 4 table.
pub unsafe fn init(physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
    serial_println!(
        "[boot] mapping page tables (physical memory offset {:?})",
        physical_memory_offset
    );
    let level_4_table = unsafe { active_level_4_table(physical_memory_offset) };
    no_execute_direct_map(level_4_table, physical_memory_offset);
    let mapper = unsafe { OffsetPageTable::new(level_4_table, physical_memory_offset) };
    serial_println!("[boot] page table mapper ready");
    mapper
}

/// First level-4 slot past the direct map: module data (384), kernel stacks (385) and the heap
/// (386) start here.
const DIRECT_MAP_END_SLOT: usize = 384;

/// Sets `NO_EXECUTE` on every level-4 entry of the direct map (from the HHDM offset up to slot
/// 384), so no page of physical memory is executable through it (THREAT_MODEL.md §3.3). The loader
/// maps it writable and executable, in huge pages; the top level covers all of it, and every
/// address space shares these entries. Nothing runs from the direct map: the kernel image and
/// module text are in slot 511.
fn no_execute_direct_map(level_4_table: &mut PageTable, physical_memory_offset: VirtAddr) {
    let nx = crate::cpu::nx::no_execute();
    let first = usize::from(physical_memory_offset.p4_index());
    for entry in level_4_table.iter_mut().take(DIRECT_MAP_END_SLOT).skip(first) {
        if !entry.is_unused() {
            entry.set_flags(entry.flags() | nx);
        }
    }
    x86_64::instructions::tlb::flush_all();
}

/// # Safety
///
/// Same requirements as `init`.
unsafe fn active_level_4_table(physical_memory_offset: VirtAddr) -> &'static mut PageTable {
    let (level_4_table_frame, _flags) = Cr3::read();
    unsafe { frame_to_page_table(level_4_table_frame, physical_memory_offset) }
}

/// Views an arbitrary physical frame as a page table, through the physical-memory-offset window.
/// Used both for the currently-active level 4 table (`active_level_4_table`) and, by
/// `src/address_space.rs`, for a not-yet-active one.
///
/// # Safety
///
/// `physical_memory_offset` must be where Limine's HHDM mapped all of physical memory (same
/// requirement as `init`), `frame` must actually contain a valid, live page table, and the
/// caller must ensure no other `&mut` view of the same frame exists concurrently.
pub unsafe fn frame_to_page_table(
    frame: PhysFrame,
    physical_memory_offset: VirtAddr,
) -> &'static mut PageTable {
    let virt = physical_memory_offset + frame.start_address().as_u64();
    let page_table_ptr: *mut PageTable = virt.as_mut_ptr();

    unsafe { &mut *page_table_ptr }
}

/// A `FrameAllocator` that hands out frames from Limine's reported usable regions of the
/// physical memory map, in order, never reusing a frame.
///
/// **Plain index/cursor state, not a rebuild-and-skip iterator.** This used to be `next: usize`
/// with `allocate_frame` calling `self.usable_frames().nth(self.next)` -- rebuilding the entire
/// `filter`/`map`/`flat_map`/`step_by` chain from region zero and re-walking `self.next` items
/// *every single call*, an O(n) cost per allocation and O(n²) total across n allocations. Utterly
/// invisible at boot's original scale (a few thousand frames total), but a real, measured
/// multi-minute-plus stall once a single caller needs tens of thousands (`allocator::init_heap`
/// mapping a heap anywhere near its 128 MiB ceiling, or `module::map_region` mapping
/// `sys/modules/oxfs`'s own object once its embedded BusyBox roster grew to ~300 applets -- see
/// CLAUDE.md's BusyBox section): at 32,000 frames, n² is roughly a billion iterator steps, each
/// one slow under QEMU's software TCG on top of being pure waste. A first fix tried storing a live
/// `Box<dyn Iterator<...>>` instead (O(1) amortized `next()` per call) -- wrong, not just
/// suboptimal: `BootInfoFrameAllocator::init` runs *before* `allocator::init_heap`, which needs a
/// working frame allocator to map the heap's own pages in the first place, so any heap allocation
/// this constructor makes (`Box::new` included) reliably panics ("memory allocation ... failed")
/// with no heap to satisfy it -- a real chicken-and-egg dependency, not a hypothetical one, hit and
/// diagnosed live. `region_index`/`frame_number` below is plain `Copy` state: `region_index` only
/// ever increases, bounded by Limine's own memory map's small, fixed region count, so total extra
/// work *across the allocator's entire lifetime* is O(regions), not O(frames) -- no heap, no
/// boxing, no dynamic dispatch needed at all.
pub struct BootInfoFrameAllocator {
    memory_map: &'static [&'static Entry],
    region_index: usize,
    frame_number: u64,
    /// Head of a real, reusable free list -- see `FrameDeallocator`'s own impl below for the
    /// mechanism and why it's safe to add on top of the bump-only design above without
    /// resurrecting the exact `Box`/heap-during-construction trap that design's own doc comment
    /// warns about.
    free_list: Option<PhysFrame>,
    /// Free runs of frames, `[start, end)` frame numbers, sorted and disjoint: the boot loader's
    /// memory and what the walk above hadn't reached, both as `reclaim_bootloader_memory` hands
    /// them over (on the heap, so empty until then). Single frames come off the highest run's top,
    /// contiguous buffers (`allocate_contiguous`) off the lowest run that fits, so DMA keeps the
    /// low memory 32-bit devices need.
    ranges: alloc::vec::Vec<(u64, u64)>,
}

impl BootInfoFrameAllocator {
    /// # Safety
    ///
    /// The passed memory map must be valid; in particular, all frames it marks `MEMMAP_USABLE`
    /// must actually be unused.
    pub unsafe fn init(memory_map: &'static [&'static Entry]) -> Self {
        let usable_regions = memory_map
            .iter()
            .filter(|region| region.type_ == MEMMAP_USABLE)
            .count();
        let usable_bytes = usable_ram_bytes_in(memory_map);
        // Published globally (see `usable_ram_bytes` below) *before* anything downstream sizes
        // itself off of it -- `allocator::compute_heap_size` reads it immediately after this
        // call returns, and `process::kernel_stack_size`/`user_stack_pages` read it lazily, the
        // first time a process is ever created (always after this point).
        USABLE_RAM_BYTES.store(usable_bytes, Ordering::Relaxed);
        // Bootloader-reclaimable memory joins the allocator later (`reclaim_bootloader_memory`),
        // so the reference counts cover it too.
        let frame_limit = memory_map
            .iter()
            .filter(|region| region.type_ == MEMMAP_USABLE || region.type_ == limine::memmap::MEMMAP_BOOTLOADER_RECLAIMABLE)
            .map(|region| (region.base + region.length) / 4096)
            .max()
            .unwrap_or(0);
        refs::FRAME_LIMIT.store(frame_limit, Ordering::Relaxed);
        serial_println!(
            "[boot] frame allocator ready: {} usable region(s), {} KiB total",
            usable_regions,
            usable_bytes / 1024
        );
        // Where the rest of the machine's memory is, by the loader's types: what a low-memory
        // boot is short of shows here first.
        let kib = |ty: u64| memory_map.iter().filter(|r| r.type_ == ty).map(|r| r.length).sum::<u64>() / 1024;
        serial_println!(
            "[boot] memory map (KiB): usable {}, bootloader-reclaimable {}, kernel+modules {}, acpi-reclaimable {}, acpi-nvs {}, framebuffer {}, reserved {}",
            kib(limine::memmap::MEMMAP_USABLE),
            kib(limine::memmap::MEMMAP_BOOTLOADER_RECLAIMABLE),
            kib(limine::memmap::MEMMAP_EXECUTABLE_AND_MODULES),
            kib(limine::memmap::MEMMAP_ACPI_RECLAIMABLE),
            kib(limine::memmap::MEMMAP_ACPI_NVS),
            kib(limine::memmap::MEMMAP_FRAMEBUFFER),
            kib(limine::memmap::MEMMAP_RESERVED)
        );

        BootInfoFrameAllocator {
            memory_map,
            region_index: 0,
            frame_number: 0,
            free_list: None,
            ranges: alloc::vec::Vec::new(),
        }
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        loop {
            if let Some(frame) = self.allocate_unreclaimed() {
                return Some(frame);
            }
            // Out of memory: take back frames the page cache holds for files no process uses,
            // least recently used first, one file at a time, until one is free.
            // SAFETY: the cache hands over only frames no address space maps.
            if !pagecache::reclaim(&mut |frame| unsafe { self.deallocate_frame(frame) }) {
                return None;
            }
        }
    }
}

impl BootInfoFrameAllocator {
    /// `allocate_frame` without reclaiming from the page cache.
    fn allocate_unreclaimed(&mut self) -> Option<PhysFrame> {
        // Reuse first.
        if let Some(frame) = self.free_list.take() {
            let offset = phys_mem_offset();
            let next_ptr = (offset + frame.start_address().as_u64()).as_ptr::<u64>();
            // SAFETY: frame was previously handed to deallocate_frame, which wrote a real next-
            // pointer (or the NONE sentinel) into its first 8 bytes through this same window.
            let next = unsafe { next_ptr.read() };
            self.free_list = if next == u64::MAX {
                None
            } else {
                Some(PhysFrame::containing_address(PhysAddr::new(next)))
            };
            FRAMES_IN_USE.fetch_add(1, Ordering::Relaxed);
            return Some(frame);
        }
        loop {
            let Some(region) = self.memory_map.get(self.region_index).copied() else {
                // The walk is done: the top of the highest free run (no heap use: only shrinks).
                let last = self.ranges.last_mut()?;
                last.1 -= 1;
                let frame_number = last.1;
                if last.0 == last.1 {
                    self.ranges.pop();
                }
                FRAMES_IN_USE.fetch_add(1, Ordering::Relaxed);
                return Some(PhysFrame::containing_address(PhysAddr::new(frame_number * 4096)));
            };
            if region.type_ != MEMMAP_USABLE {
                self.region_index += 1;
                continue;
            }
            // Real Limine memory-map entries for USABLE regions are always 4096-byte aligned
            // (protocol guarantee), so a plain byte-to-frame-number division is exact here --
            // no rounding needed the way an arbitrary region's `base`/`length` might.
            let start_frame_number = region.base / 4096;
            let end_frame_number = (region.base + region.length) / 4096;
            if self.frame_number < start_frame_number {
                self.frame_number = start_frame_number;
            }
            if self.frame_number >= end_frame_number {
                self.region_index += 1;
                continue;
            }
            let frame_number = self.frame_number;
            self.frame_number += 1;
            FRAMES_IN_USE.fetch_add(1, Ordering::Relaxed);
            return Some(PhysFrame::containing_address(x86_64::PhysAddr::new(
                frame_number * 4096,
            )));
        }
    }
}

/// Real frame reuse, closing the "no frame deallocation anywhere" gap CLAUDE.md long documented as
/// a permanent limitation -- added once the expanded POSIX conformance pilot's own several-hundred
/// real `fork`+`execve`+`exit` cycles per boot made the cost of never reclaiming concrete (see
/// `memory::address_space::AddressSpace::teardown`'s own doc comment for the actual reclaim logic
/// and why it's safe; this impl is purely the storage mechanism).
///
/// **An intrusive singly-linked free list stored in the freed frames themselves**, not a
/// `Vec<PhysFrame>` -- deliberately: this allocator is constructed *before* `allocator::init_heap`
/// (see `init`'s own doc comment above), so anything requiring the heap to exist yet would
/// resurrect the exact chicken-and-egg trap that same comment already documents hitting once for a
/// boxed-iterator attempt. A `Vec`-based free list would only ever be *populated* well after the
/// heap exists (real teardown happens during process exit, long past boot) — but a data structure
/// whose safety depends on "well, nothing calls this early in practice" is worse than one that's
/// unconditionally heap-free by construction. Each freed frame's own first 8 bytes (viewed through
/// the phys-mem-offset window, the same technique every other cross-address-space frame access in
/// this codebase already uses) store the *previous* free-list head's physical address, or
/// `u64::MAX` as a real "list ends here" sentinel (never a valid frame-aligned address — every real
/// frame address is 4 KiB-aligned, so its low 12 bits are always zero, `u64::MAX`'s never are).
impl FrameDeallocator<Size4KiB> for BootInfoFrameAllocator {
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        let offset = phys_mem_offset();
        let next_ptr = (offset + frame.start_address().as_u64()).as_mut_ptr::<u64>();
        let prev_head = self
            .free_list
            .map(|f| f.start_address().as_u64())
            .unwrap_or(u64::MAX);
        // SAFETY: frame was just handed back by a caller asserting it's no longer referenced by
        // any live mapping (see AddressSpace::teardown's own doc comment for why that's true for
        // every frame it passes here) -- safe to overwrite its content with free-list bookkeeping.
        unsafe { next_ptr.write(prev_head) };
        self.free_list = Some(frame);
        FRAMES_IN_USE.fetch_sub(1, Ordering::Relaxed);
    }
}

impl BootInfoFrameAllocator {
    /// Puts a frame nobody was handed onto the free list, without counting it as given back (the
    /// walk's stretches `allocate_contiguous` passes over).
    ///
    /// # Safety
    /// Nothing may use `frame`.
    unsafe fn add_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        let next_ptr = (phys_mem_offset() + frame.start_address().as_u64()).as_mut_ptr::<u64>();
        let prev_head = self.free_list.map(|f| f.start_address().as_u64()).unwrap_or(u64::MAX);
        // SAFETY: the caller's.
        unsafe { next_ptr.write(prev_head) };
        self.free_list = Some(frame);
    }

    /// `pages` physically contiguous frames, all below `limit` (a physical address), or `None`.
    /// Never takes frames it then gives up on: the lowest free run that fits, or, before
    /// `reclaim_bootloader_memory` has made the runs, the walk's next stretch long enough (what
    /// it passes over goes to the free list). No heap use.
    fn allocate_contiguous(&mut self, pages: u64, limit: u64) -> Option<PhysAddr> {
        let limit_frame = limit / 4096;
        if pages == 0 {
            return None;
        }
        // The lowest run with room below the limit (sorted, so the first that fits).
        if let Some(i) = self.ranges.iter().position(|&(start, end)| end - start >= pages && start + pages <= limit_frame) {
            let start = self.ranges[i].0;
            self.ranges[i].0 += pages;
            if self.ranges[i].0 == self.ranges[i].1 {
                self.ranges.remove(i);
            }
            FRAMES_IN_USE.fetch_add(pages, Ordering::Relaxed);
            return Some(PhysAddr::new(start * 4096));
        }
        // The walk, still going before the reclaim.
        while let Some(region) = self.memory_map.get(self.region_index).copied() {
            if region.type_ != MEMMAP_USABLE {
                self.region_index += 1;
                continue;
            }
            let first = self.frame_number.max(region.base / 4096);
            let end = (region.base + region.length) / 4096;
            if first >= limit_frame {
                return None; // ascending: every later region is above the limit too
            }
            if first + pages <= end && first + pages <= limit_frame {
                self.frame_number = first + pages;
                FRAMES_IN_USE.fetch_add(pages, Ordering::Relaxed);
                return Some(PhysAddr::new(first * 4096));
            }
            // Too short: its frames stay the allocator's, on the free list.
            for n in first..end {
                // SAFETY: never handed out (the walk hadn't reached it), so nothing uses it.
                unsafe { self.add_frame(PhysFrame::containing_address(PhysAddr::new(n * 4096))) };
            }
            self.frame_number = end;
            self.region_index += 1;
        }
        None
    }
}

/// `pages` physically contiguous frames (below 4 GiB with `below_4g`), from the global frame
/// allocator, or `None`: for DMA buffers (`drivers::dma`), which a device reaches by physical
/// address. Never leaves behind frames it tried and gave up on.
pub fn allocate_contiguous(pages: usize, below_4g: bool) -> Option<PhysAddr> {
    let limit = if below_4g { 1 << 32 } else { u64::MAX };
    with_frame_allocator(|fa| fa.allocate_contiguous(pages as u64, limit))
}

/// Takes back the memory the boot loader leaves the kernel once it's done
/// (`MEMMAP_BOOTLOADER_RECLAIMABLE`: UEFI boot services' memory, Limine's own data, its stack and
/// page tables): 42 MB of a 64 MB UEFI machine, against 4 MB under BIOS. Once, as soon as the heap
/// exists (`kernel_main::run_real_system`), after the boot responses the kernel keeps are copied
/// (`boot::snapshot`).
///
/// Kept: the page tables the kernel runs on (Limine built them, and every address space shares
/// their kernel half), found by walking the active ones, and the boot stack this runs on (the
/// frames around it). The frame allocator's copy of the memory map moves to the heap first: it
/// walked Limine's.
pub fn reclaim_bootloader_memory() {
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;
    use limine::memmap::MEMMAP_BOOTLOADER_RECLAIMABLE;
    use x86_64::structures::paging::{PageTable, PageTableFlags};
    let offset = phys_mem_offset();

    // Every page table frame reachable from the active level 4 table (huge pages end a walk).
    fn tables(frame: u64, level: u8, offset: VirtAddr, out: &mut BTreeSet<u64>) {
        out.insert(frame);
        if level == 1 {
            return;
        }
        // SAFETY: a live page table, through the physical-memory window, only read.
        let table = unsafe { &*(offset + frame).as_ptr::<PageTable>() };
        for entry in table.iter() {
            let flags = entry.flags();
            if flags.contains(PageTableFlags::PRESENT) && !flags.contains(PageTableFlags::HUGE_PAGE) {
                tables(entry.addr().as_u64(), level - 1, offset, out);
            }
        }
    }
    let mut keep = BTreeSet::new();
    let (l4, _) = x86_64::registers::control::Cr3::read();
    tables(l4.start_address().as_u64(), 4, offset, &mut keep);
    // The stack this runs on: the frames around it.
    let rsp: u64;
    // SAFETY: reads RSP.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp) };
    if let Some(phys) = translate_kernel(rsp) {
        let here = phys & !0xfff;
        for i in 0..=64u64 {
            keep.insert(here.saturating_sub(i * 4096));
            keep.insert(here + i * 4096);
        }
    }

    with_frame_allocator(|fa| {
        // The memory map, moved to the heap: the allocator walks it lazily.
        let entries: &'static [Entry] = Vec::leak(
            fa.memory_map.iter().map(|e| Entry { base: e.base, length: e.length, type_: e.type_ }).collect(),
        );
        let reclaim: Vec<(u64, u64)> = entries
            .iter()
            .filter(|e| e.type_ == MEMMAP_BOOTLOADER_RECLAIMABLE)
            .map(|e| (e.base, e.length))
            .collect();
        fa.memory_map = Vec::leak(entries.iter().collect());
        // Free runs, not single frames: DMA buffers need contiguous memory, and the drivers take
        // theirs after this (`allocate_contiguous`).
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut reclaimed = 0u64;
        for (base, length) in reclaim {
            let first = base.div_ceil(4096);
            let end = (base + length) / 4096;
            let mut run_start = first;
            for n in first..=end {
                // A kept frame (a page table the kernel runs on, its stack) ends a run. Nothing
                // else in it is used: every boot response the kernel reads was copied.
                if n == end || keep.contains(&(n * 4096)) {
                    if n > run_start {
                        runs.push((run_start, n));
                        reclaimed += (n - run_start) * 4096;
                    }
                    run_start = n + 1;
                }
            }
        }
        // What the walk hadn't reached joins them, and the walk ends.
        for region in &fa.memory_map[fa.region_index.min(fa.memory_map.len())..] {
            if region.type_ != MEMMAP_USABLE {
                continue;
            }
            let first = fa.frame_number.max(region.base / 4096);
            let end = (region.base + region.length) / 4096;
            if first < end {
                runs.push((first, end));
            }
        }
        fa.region_index = fa.memory_map.len();
        runs.extend(fa.ranges.drain(..));
        runs.sort_unstable();
        for (start, end) in runs {
            match fa.ranges.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => fa.ranges.push((start, end)),
            }
        }
        USABLE_RAM_BYTES.fetch_add(reclaimed, Ordering::Relaxed);
        serial_println!("[boot] reclaimed {} KiB of boot loader memory ({} page tables and the boot stack kept)", reclaimed / 1024, keep.len());
    });
}

/// The physical address of kernel virtual address `va` under the active page tables.
pub(crate) fn translate_kernel(va: u64) -> Option<u64> {
    use x86_64::structures::paging::{OffsetPageTable, Translate};
    let (l4, _) = x86_64::registers::control::Cr3::read();
    let offset = phys_mem_offset();
    // SAFETY: the active level 4 table, through the physical-memory window, only read.
    let table = unsafe { &mut *(offset + l4.start_address().as_u64()).as_mut_ptr() };
    // SAFETY: as above.
    let mapper = unsafe { OffsetPageTable::new(table, offset) };
    mapper.translate_addr(VirtAddr::new(va)).map(|p| p.as_u64())
}

/// Frames handed out by the frame allocator and not given back: everything the kernel and every
/// process hold (`vm.stats.vm.*`, SYSCTL.md §10). Every physical frame goes through the allocator,
/// DMA buffers and page tables included, so this is exact.
static FRAMES_IN_USE: AtomicU64 = AtomicU64::new(0);

/// `(usable frames, frames in use)`.
pub fn frame_counts() -> (u64, u64) {
    (usable_ram_bytes() / 4096, FRAMES_IN_USE.load(Ordering::Relaxed))
}

fn usable_ram_bytes_in(memory_map: &[&Entry]) -> u64 {
    memory_map
        .iter()
        .filter(|region| region.type_ == MEMMAP_USABLE)
        .map(|region| region.length)
        .sum()
}

/// Total usable physical RAM this boot's memory map reported, in bytes -- set once by
/// `BootInfoFrameAllocator::init`. Lets sizing decisions elsewhere (`allocator::compute_heap_size`,
/// `process::kernel_stack_size`/`user_stack_pages`) scale to whatever RAM this particular boot
/// actually has instead of assuming a fixed target machine. `0` until `init` has run.
static USABLE_RAM_BYTES: AtomicU64 = AtomicU64::new(0);

pub fn usable_ram_bytes() -> u64 {
    USABLE_RAM_BYTES.load(Ordering::Relaxed)
}

/// `usable_ram_bytes` for modules, which size their pools from it (oxfs's cache and tmpfs).
pub extern "C" fn oxidebsd_physmem_bytes() -> u64 {
    usable_ram_bytes()
}

/// Global home for the frame allocator and the bootloader's physical-memory offset, promoted out
/// of `main.rs`'s local variables once process creation (`sys/process.rs`'s `spawn`/`fork`/
/// `execve` paths) needs both from arbitrary syscall contexts, not just at boot. Populated exactly
/// once, via `install_global_memory_state`, right after `oxidebsd::init` returns.
static FRAME_ALLOCATOR: Mutex<Option<BootInfoFrameAllocator>> = Mutex::new(None);
static PHYS_MEM_OFFSET: Mutex<Option<VirtAddr>> = Mutex::new(None);

/// Called once by `oxidebsd::init` as it starts: where physical memory is mapped (the HHDM), for
/// `phys_mem_offset`.
pub(crate) fn install_phys_mem_offset(offset: VirtAddr) {
    *PHYS_MEM_OFFSET.lock() = Some(offset);
}

/// Called once by `oxidebsd::init` as it ends, before any module loads: hands the frame allocator
/// to `with_frame_allocator` (moved, not copied: its state must stay singular). Boot code after it
/// maps through `GlobalFrameAllocator`.
pub(crate) fn install_frame_allocator(frame_allocator: BootInfoFrameAllocator) {
    *FRAME_ALLOCATOR.lock() = Some(frame_allocator);
}

/// Runs `f` with exclusive access to the global frame allocator. Panics if
/// `install_global_memory_state` hasn't run yet.
pub fn with_frame_allocator<R>(f: impl FnOnce(&mut BootInfoFrameAllocator) -> R) -> R {
    let mut guard = FRAME_ALLOCATOR.lock();
    f(guard.as_mut().expect("frame allocator not yet installed"))
}

/// One frame (not zeroed) from the global frame allocator.
pub fn allocate_frame() -> Option<PhysFrame<Size4KiB>> {
    with_frame_allocator(|fa| fa.allocate_frame())
}

/// Gives back a frame `allocate_frame` returned.
///
/// # Safety
///
/// Nothing maps or uses `frame` any more.
pub unsafe fn free_frame(frame: PhysFrame<Size4KiB>) {
    // SAFETY: the caller vouches for `frame`.
    with_frame_allocator(|fa| unsafe { fa.deallocate_frame(frame) })
}

/// The global frame allocator as an `x86_64` `FrameAllocator`, taking its lock for each frame:
/// what `oxidebsd::init` hands back, for boot code that maps memory (drivers, the module loader).
pub struct GlobalFrameAllocator;

// SAFETY: frames come from the global allocator, which hands each out once.
unsafe impl FrameAllocator<Size4KiB> for GlobalFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        allocate_frame()
    }
}

impl FrameDeallocator<Size4KiB> for GlobalFrameAllocator {
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        // SAFETY: the caller vouches for `frame`.
        unsafe { free_frame(frame) }
    }
}

/// A mapper over the active level 4 table, for the kernel's half (the same in every address
/// space). For boot code: one core, nothing else mapping kernel memory meanwhile.
pub fn kernel_mapper() -> OffsetPageTable<'static> {
    let offset = phys_mem_offset();
    let (l4, _) = Cr3::read();
    // SAFETY: CR3's level 4 table is live and reachable through the physical-memory window.
    unsafe { OffsetPageTable::new(frame_to_page_table(l4, offset), offset) }
}

/// Whether the frame allocator is locked: never while a process sleeps (COW.md §4.4), which
/// `scheduler::schedule` checks.
pub fn frame_allocator_locked() -> bool {
    FRAME_ALLOCATOR.is_locked()
}

/// `with_frame_allocator` for a page-fault handler: `None` instead of spinning when the lock is
/// already held -- the fault may have interrupted kernel code holding it, which would otherwise
/// deadlock on a single core.
pub fn try_with_frame_allocator<R>(f: impl FnOnce(&mut BootInfoFrameAllocator) -> R) -> Option<R> {
    let mut guard = FRAME_ALLOCATOR.try_lock()?;
    Some(f(guard.as_mut()?))
}

/// `phys_mem_offset`, or `None` before `install_global_memory_state` has run.
pub fn try_phys_mem_offset() -> Option<VirtAddr> {
    *PHYS_MEM_OFFSET.lock()
}

/// The bootloader's physical-memory offset (see `init`'s own doc comment). Panics if
/// `install_global_memory_state` hasn't run yet.
pub fn phys_mem_offset() -> VirtAddr {
    PHYS_MEM_OFFSET
        .lock()
        .expect("phys mem offset not yet installed")
}
