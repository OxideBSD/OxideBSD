use alloc::collections::BTreeSet;
use alloc::sync::Arc;

use spin::Mutex;

use x86_64::{PhysAddr, VirtAddr};
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::page_table::PageTableEntry;
use x86_64::structures::paging::{
    FrameAllocator, FrameDeallocator, OffsetPageTable, PageTable, PageTableFlags, PhysFrame,
    Size4KiB,
};

use crate::memory::frame_to_page_table;
use crate::memory::pagecache::{self, EntryId};
use crate::process::mm::VmState;

/// Marks a leaf page-table entry as **not** exclusively owned by the address space it's mapped
/// into — real SysV `shmat` (`fs::sysv_shm::do_shmat`) and real fd-backed `MAP_SHARED` mmap
/// (`process::mm::do_mmap_file_backed`) both set this on every leaf they map, since both point
/// multiple processes' own page tables at the *same* physical frames (a real, separately-owned
/// backing store — `SEGMENTS`' own `frames: Vec<PhysFrame>` for shm, `MMAP_FILE_CACHE` for
/// fd-backed mmap). `free_table_level` below (`AddressSpace::teardown`'s own recursive walk) checks
/// this on every leaf and skips freeing any that carries it — the sole mechanism that makes real
/// per-address-space frame reclaim safe to add without also reworking either subsystem's own
/// already-established "detach releases a reference/count, doesn't necessarily unmap" cleanup
/// timing (see `fs::sysv_shm::detach_all_for_exit`'s own doc comment, which explicitly still never
/// unmaps on a real process exit). Reuses `PageTableFlags::BIT_9`, one of the hardware-ignored
/// "available for OS use" bits (9-11) — unused anywhere else in this codebase before this.
///
/// **Fixed**: `copy_table_level`'s own real eager-copy `fork()` path now special-cases a leaf
/// carrying this flag — instead of copying its content into a freshly allocated private frame (the
/// treatment every other leaf gets), it aliases the *exact same* physical frame into the child's
/// table, matching real POSIX fork() semantics for an inherited `shmat`/`MAP_SHARED` mapping (a
/// write through either process's own mapping is genuinely visible through the other's). Still
/// always safe for `teardown` to skip freeing regardless of how many address spaces now alias it —
/// see that method's own doc comment. `fs::sysv_shm::inherit_attachments_for_fork` is the matching
/// `nattch`/attach-list bookkeeping half for the SysV case, called right after `AddressSpace::fork`
/// from `do_fork_from_current`; a fd-backed `MAP_SHARED` mmap's own `ThreadGroupShared::
/// mmap_file_regions` bookkeeping is deliberately *not* given the same treatment (out of scope —
/// no live caller needed it, and it's a fresh `ThreadGroupShared` per forked child regardless, same
/// as every other `ThreadGroupShared` field) — the underlying page content is still correctly
/// shared either way, only that list's own refcount/writeback tracking stays unaware of the child's
/// implicit inheritance, a narrower and already-precedented gap (matches `shmat`'s own "mapping
/// never unmaps on exit" laissez-faire tracking).
pub const SHARED_LEAF: PageTableFlags = PageTableFlags::BIT_9;

/// Marks a leaf as a page cache frame (`memory::pagecache`), always alongside `SHARED_LEAF`: one
/// file page mapped read-only into every process running or privately mapping the file.
/// `process::mm::do_mprotect` replaces such a page with a private copy before making it writable,
/// where a `MAP_SHARED` or SysV leaf is shared on purpose and made writable in place.
pub const CACHED_LEAF: PageTableFlags = PageTableFlags::BIT_10;

/// Marks a `PROT_NONE` user page (`process::mm::do_mprotect`): the entry is not present, so ring 3
/// and the kernel's copy routines fault on it, but it keeps its frame and its other flags for
/// `mprotect` to restore. Owned like any other user leaf: copied by `fork`, freed by teardown and
/// `munmap`. The hardware ignores every bit of a non-present entry.
///
/// `PROT_NONE` used to be a *present* leaf without `USER_ACCESSIBLE`, which every walk here takes
/// for kernel-owned: `fork` shared the frame with the child instead of copying it, and whichever
/// side made it accessible again and exited freed a frame the other still mapped.
pub const PROT_NONE_LEAF: PageTableFlags = PageTableFlags::BIT_11;

/// Marks a `SHARED_LEAF` page its owner allows to be written: a `MAP_SHARED` mapping of a file
/// open for writing, a SysV segment attached without `SHM_RDONLY`, the framebuffer. Without it,
/// `mprotect` refuses to make the page writable (`EACCES`): otherwise a read-only mapping of a
/// file could be made writable and change the frames every other mapping of it shares.
pub const MAY_WRITE_LEAF: PageTableFlags = PageTableFlags::BIT_52;

/// Marks a private page shared copy-on-write after fork (OxideBSD-doc `COW.md`): mapped without
/// `WRITABLE`, though the process may write it; the first write faults, and
/// `process::mm::try_resolve_cow` gives the writer its own copy (or, when no other address space
/// maps the frame any more, `memory::refs`, just makes it writable). A `PROT_NONE` page keeps it
/// too.
pub const COW_LEAF: PageTableFlags = PageTableFlags::BIT_53;

/// Marks a not-present user page of a page cache mapping not filled yet (OxideBSD-doc
/// `DEMANDPAGE.md` §3): its address bits hold the cache entry (20 bits) and the file page (20
/// bits), its `USER_ACCESSIBLE` and `NO_EXECUTE` the permissions the page gets when the first touch
/// fills it (`process::mm::try_fill_file_page`). Owns no frame. Never with `PROT_NONE_LEAF`.
pub const FILE_LEAF: PageTableFlags = PageTableFlags::BIT_54;

/// Marks a page of a `MAP_SHARED|MAP_ANON` mapping: a frame this address space owns, counted in
/// `memory::refs` like a private one (so it is freed when the last address space drops it, not left
/// to a separate store as `SHARED_LEAF` frames are), but shared *writable* across `fork`: the child
/// maps the same frame with the same flags, no copy-on-write, so each sees the other's writes. Never
/// with `COW_LEAF`. A `PROT_NONE` page keeps it too.
pub const SHARED_ANON_LEAF: PageTableFlags = PageTableFlags::BIT_55;

/// Whether `entry` is a `FILE_LEAF` page: `Some((cache entry, file page, executable))`.
pub fn file_entry(entry: &PageTableEntry) -> Option<(u64, u64, bool)> {
    let flags = entry.flags();
    if flags.contains(PageTableFlags::PRESENT) || !flags.contains(FILE_LEAF) {
        return None;
    }
    let payload = entry.addr().as_u64() >> 12;
    Some((payload & 0xf_ffff, payload >> 20, !flags.contains(PageTableFlags::NO_EXECUTE)))
}

/// Makes `entry` a `FILE_LEAF` page for page `file_page` of cache entry `id`. `None` if they don't
/// fit its 20-bit fields (the caller fills the page now instead).
pub fn set_file_entry(entry: &mut PageTableEntry, id: u64, file_page: u64, executable: bool) -> Option<()> {
    if id > 0xf_ffff || file_page > 0xf_ffff {
        return None;
    }
    let mut flags = FILE_LEAF | PageTableFlags::USER_ACCESSIBLE;
    if !executable {
        flags |= crate::cpu::nx::no_execute();
    }
    entry.set_addr(PhysAddr::new((file_page << 20 | id) << 12), flags);
    Some(())
}

/// The level-1 entry for `va` under `l4`, making the tables that lead to it if they're missing
/// (user tables, as `map_to_with_table_flags` makes them). `None` out of memory, or past a huge
/// page.
pub fn leaf_entry_or_create(
    l4: &mut PageTable,
    physical_memory_offset: VirtAddr,
    va: VirtAddr,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
) -> Option<&'static mut PageTableEntry> {
    let indexes = [va.p4_index(), va.p3_index(), va.p2_index()];
    let mut table: &mut PageTable = l4;
    for index in indexes {
        let entry = &mut table[index];
        if entry.is_unused() {
            let frame = frame_allocator.allocate_frame()?;
            // SAFETY: a fresh frame, zeroed before it's linked in.
            unsafe { frame_to_page_table(frame, physical_memory_offset) }.zero();
            entry.set_frame(
                frame,
                PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE,
            );
        }
        let flags = entry.flags();
        if !flags.contains(PageTableFlags::PRESENT) || flags.contains(PageTableFlags::HUGE_PAGE) {
            return None;
        }
        let frame = entry.frame().ok()?;
        // SAFETY: a present, non-huge entry points at a live page table, reachable through the
        // physical-memory window; the caller's `&mut` to `l4` stands for the whole tree.
        table = unsafe { frame_to_page_table(frame, physical_memory_offset) };
    }
    // SAFETY: as above; `frame_to_page_table`'s tables live as long as the address space.
    Some(unsafe { &mut *(&mut table[va.p1_index()] as *mut PageTableEntry) })
}

/// Whether `entry` is a `PROT_NONE` user page (`PROT_NONE_LEAF`).
pub fn is_prot_none(entry: &PageTableEntry) -> bool {
    let flags = entry.flags();
    !flags.contains(PageTableFlags::PRESENT) && flags.contains(PROT_NONE_LEAF)
}

/// The level-1 entry for `va` in the tables under `l4`, present or not, if the tables leading to
/// it exist (and none is a huge page).
pub fn leaf_entry(l4: &mut PageTable, physical_memory_offset: VirtAddr, va: VirtAddr) -> Option<&mut PageTableEntry> {
    let indexes = [va.p4_index(), va.p3_index(), va.p2_index()];
    let mut table = l4;
    for index in indexes {
        let flags = table[index].flags();
        if !flags.contains(PageTableFlags::PRESENT) || flags.contains(PageTableFlags::HUGE_PAGE) {
            return None;
        }
        let frame = table[index].frame().ok()?;
        // SAFETY: a present, non-huge entry points at a live page table, reachable through the
        // physical-memory window; the caller's `&mut` to `l4` stands for the whole tree.
        table = unsafe { frame_to_page_table(frame, physical_memory_offset) };
    }
    Some(&mut table[va.p1_index()])
}

/// The lowest page-aligned address in `[from, end)` whose level-1 entry is in use (present, or
/// `PROT_NONE`, or not filled yet), skipping every absent table whole. A call that walks a range the
/// caller chose (`munmap`, `mprotect`) must use this, not a page at a time: `munmap(p, 1 << 46)` is a
/// valid request, with interrupts masked for the whole call, and a walk of every page in it takes
/// hours. `end` must be at most `VM_MAXUSER` (so every address walked is canonical).
pub fn next_leaf(l4: &mut PageTable, physical_memory_offset: VirtAddr, from: u64, end: u64) -> Option<u64> {
    let mut va = from & !0xfff;
    while va < end {
        let v = VirtAddr::new(va);
        let mut table: &mut PageTable = &mut *l4;
        let mut skip = None;
        for (index, span) in [(v.p4_index(), 1u64 << 39), (v.p3_index(), 1 << 30), (v.p2_index(), 1 << 21)] {
            let flags = table[index].flags();
            let frame = if flags.contains(PageTableFlags::PRESENT) && !flags.contains(PageTableFlags::HUGE_PAGE) {
                table[index].frame().ok()
            } else {
                None
            };
            let Some(frame) = frame else {
                skip = Some(span);
                break;
            };
            // SAFETY: a present, non-huge entry points at a live page table, reachable through the
            // physical-memory window; the caller's `&mut` to `l4` stands for the whole tree.
            table = unsafe { frame_to_page_table(frame, physical_memory_offset) };
        }
        match skip {
            Some(span) => va = (va & !(span - 1)).checked_add(span)?,
            None => {
                if !table[v.p1_index()].is_unused() {
                    return Some(va);
                }
                va += 4096;
            }
        }
    }
    None
}

/// A separate top-level page table — a distinct virtual address space from the kernel's own.
///
/// New address spaces start as a **shallow** copy of the kernel's own level 4 table: the copy is
/// just 512 raw entries (pointers to lower-level tables), so it shares every one of the kernel's
/// existing mappings (code, heap, stacks, the physical-memory-offset window) with the original,
/// rather than duplicating them. That's deliberate — the kernel must stay identically mapped and
/// reachable no matter which address space is active, since interrupt/exception handlers run in
/// the *kernel's* context regardless of what was running when they fired. Only entries this
/// address space adds later (e.g. a loaded ELF's segments) are actually new and private to it.
///
/// `level_4_frame` is `Arc`-wrapped so real `clone(2)`/`CLONE_VM` threads can genuinely share one
/// address space (`share()` below) rather than each getting their own eager copy the way `fork()`
/// does — `Clone` on this whole type is just an `Arc::clone` refcount bump, safe and cheap.
#[derive(Clone)]
pub struct AddressSpace {
    level_4_frame: Arc<PhysFrame>,
    /// The KPTI user table (`cpu::pti`): a second L4 the CPU runs on in ring 3, mapping this
    /// address space's user half plus only the entry area, never the rest of the kernel. `None`
    /// when KPTI is off, where `level_4_frame` is used in both rings. Shared across CLONE_VM
    /// threads like `level_4_frame`. Its user-half L4 entries are filled lazily, on fault
    /// (`pti::mirror_user_l4`); its one kernel-half entry is the shared entry template.
    user_level_4_frame: Option<Arc<PhysFrame>>,
    /// The page cache entries this address space maps frames of (`memory::pagecache`), shared
    /// by its threads like the table itself.
    cached: Arc<Mutex<BTreeSet<EntryId>>>,
    /// The memory bookkeeping (`brk`, `mmap` regions, SysV shm attachments, ...) for the mappings
    /// in this table, shared by everything that shares the table: threads and a vfork child
    /// alike (FreeBSD's `vmspace`). `fork` starts an empty one, filled by `mm::inherit_vm_for_fork`.
    vm: Arc<Mutex<VmState>>,
}

impl AddressSpace {
    /// Creates a new address space seeded with the kernel's current mappings.
    ///
    /// **Only safe to call when the currently active table's low half (user-space entries) is
    /// already empty** -- this clones *all* 512 entries unconditionally, not just the kernel
    /// half, so if the active table already has real user mappings (i.e. this is called from
    /// inside an already-running process, not at boot against the kernel's own address space),
    /// the result silently *aliases* those mappings into the new table instead of leaving room
    /// for fresh ones. True for `process::spawn` (only ever called while the *kernel's own*
    /// address space -- no user mappings at all -- is active) but **not** for `AddressSpace::fork`
    /// or `process::do_execve`'s replacement address space, both of which run with the calling
    /// process's own, already-populated address space active and need `fork`/
    /// `new_excluding_user` below instead.
    ///
    /// # Errors
    ///
    /// `Err(())` on real frame exhaustion -- see `build_from_active`'s own doc comment for the
    /// real-crash-vs-real-`ENOMEM` reasoning this and every other constructor here now shares. No
    /// partial state to clean up on this path: the single allocation below is the only one this
    /// constructor ever does (the rest is a plain, non-allocating raw-entry clone), so a failure
    /// here never left anything behind. `#[allow(clippy::result_unit_err)]`: no real error-detail
    /// type exists anywhere in this codebase's own OOM paths yet (see `build_from_active`'s own
    /// doc comment) -- every caller only ever branches on `Ok`/`Err`, never inspects the value.
    #[allow(clippy::result_unit_err)]
    pub fn new(
        physical_memory_offset: VirtAddr,
        frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    ) -> Result<Self, ()> {
        let new_frame = frame_allocator.allocate_frame().ok_or(())?;
        let (active_frame, _flags) = Cr3::read();

        // SAFETY: physical_memory_offset is the bootloader's phys-memory mapping (same
        // requirement as memory::init); active_frame is CR3's own live level 4 table, read fresh
        // above, and new_frame was just allocated so nothing else can be viewing it yet.
        let (active_table, new_table) = unsafe {
            (
                frame_to_page_table(active_frame, physical_memory_offset),
                frame_to_page_table(new_frame, physical_memory_offset),
            )
        };
        *new_table = active_table.clone();

        let user_level_4_frame = build_user_table(physical_memory_offset, frame_allocator)?;
        Ok(AddressSpace {
            level_4_frame: Arc::new(new_frame),
            user_level_4_frame,
            cached: Arc::default(),
            vm: Arc::default(),
        })
    }

    /// Builds a fresh address space that shares every one of the currently active table's
    /// kernel-only mappings but excludes its user-accessible ones entirely (used by
    /// `process::do_execve`, which needs a totally clean user address space, not the calling
    /// process's inherited one). Thin wrapper over the same recursive walk `fork` uses, just
    /// without copying user leaves at all -- see `copy_table_level`'s own doc comment for why a
    /// naive "clone everything, then zero out low addresses" approach (an earlier, broken version
    /// of this code) doesn't work: the low canonical range is not purely user (the Multiboot2
    /// boot path's kernel-only identity window sits below `usercopy::VM_MINUSER`) -- the only
    /// thing that reliably distinguishes "safe to share" from "must be fresh" at *any* level is
    /// the `USER_ACCESSIBLE` flag itself, which the MMU's own hierarchical walk requires to be set
    /// at *every* level down to a user page (so a clear `USER_ACCESSIBLE` bit anywhere guarantees
    /// nothing user-facing exists beneath it, safe to alias as-is).
    ///
    /// # Errors
    ///
    /// `Err(())` on real frame exhaustion -- see `build_from_active`'s own doc comment.
    pub(crate) fn new_excluding_user(
        physical_memory_offset: VirtAddr,
        frame_allocator: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
    ) -> Result<Self, ()> {
        Self::build_from_active(physical_memory_offset, frame_allocator, false)
    }

    /// Builds a **deep** copy of the currently active address space's user-space mappings into a
    /// fresh child -- the `fork()` half of `fork()`/`execve()`/`wait()` (`sys/process.rs`'s
    /// `do_fork_from_current`). Kernel-only subtrees are shared (aliased) with the parent, exactly
    /// like `new_excluding_user`; every subtree that leads to at least one user-accessible leaf
    /// page is instead freshly allocated and recursed into, and each user leaf itself is copied
    /// byte-for-byte (via the phys-mem-offset window, the same technique `elf::load` already uses
    /// to write segment bytes) into a freshly allocated frame. No copy-on-write -- a full eager
    /// copy, matching this codebase's existing correctness-over-cleverness bias (see e.g.
    /// `BootInfoFrameAllocator`'s own no-reuse policy).
    ///
    /// # Errors
    ///
    /// `Err(())` on real frame exhaustion -- see `build_from_active`'s own doc comment for why
    /// this no longer panics (matches `process::KernelStack::new`'s own real-`ENOMEM`-not-a-
    /// kernel-panic fix). Still panics on an unexpected huge page (`copy_table_level`'s own
    /// `assert!`) -- nothing here creates one, so encountering one means a future change violated
    /// that assumption, a real logic bug rather than a resource limit any caller could recover
    /// from.
    ///
    /// # Safety requirement, not enforced by the type system
    ///
    /// Must only be called on the **currently active** address space (`self`'s level 4 frame must
    /// be what `CR3` currently points at) -- real `fork()` always forks the calling process, which
    /// is necessarily active mid-syscall (`do_fork_from_current` runs synchronously on the
    /// caller's own kernel stack with its own CR3 still loaded), so this holds for every call site
    /// this codebase has -- but a hypothetical future caller trying to fork some other, non-running
    /// process would silently copy the *wrong* table.
    #[allow(clippy::result_unit_err)] // see AddressSpace::new's own identical allow.
    pub fn fork(
        &self,
        physical_memory_offset: VirtAddr,
        frame_allocator: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
    ) -> Result<AddressSpace, ()> {
        let mut child = Self::build_from_active(physical_memory_offset, frame_allocator, true)?;
        // The child aliases the parent's cached frames (they're `SHARED_LEAF`), so uses them too.
        child.cached = Arc::new(Mutex::new(pagecache::fork_uses(&self.cached)));
        // The fault trampoline's scratch page is written on the way to delivering every fault
        // signal, SIGKILL from the OOM killer included: shared copy-on-write, that write could
        // itself need a frame there isn't, and the signal would never land. Each side gets its own
        // now, while a failure can still fail the fork.
        let scratch = VirtAddr::new(crate::process::fault_trampoline::FAULT_SCRATCH_VA);
        if self.unshare(&child, scratch, physical_memory_offset, frame_allocator).is_err() {
            // SAFETY: the child was never active.
            unsafe { child.teardown(physical_memory_offset, frame_allocator) };
            return Err(());
        }
        // The parent's writable private pages just became copy-on-write: drop the TLB entries
        // that still let it write them.
        x86_64::instructions::tlb::flush_all();
        Ok(child)
    }

    /// Ends the sharing of the private page at `va` between `self` and `child`, just forked from
    /// it: the child gets a copy, the parent the frame (writable again if it was). Nothing to do
    /// if the page isn't mapped or isn't copy-on-write.
    fn unshare(
        &self,
        child: &AddressSpace,
        va: VirtAddr,
        physical_memory_offset: VirtAddr,
        frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    ) -> Result<(), ()> {
        // SAFETY: both live tables; the child isn't active and the caller is the only user of
        // either during fork.
        let (parent_l4, child_l4) = unsafe {
            (
                frame_to_page_table(*self.level_4_frame, physical_memory_offset),
                frame_to_page_table(*child.level_4_frame, physical_memory_offset),
            )
        };
        let Some(parent) = leaf_entry(parent_l4, physical_memory_offset, va) else { return Ok(()) };
        let flags = parent.flags();
        if !flags.contains(PageTableFlags::PRESENT) || !flags.contains(COW_LEAF) {
            return Ok(());
        }
        let old = parent.frame().map_err(|_| ())?;
        let own = (flags - COW_LEAF) | PageTableFlags::WRITABLE;
        let copy = frame_allocator.allocate_frame().ok_or(())?;
        let src = (physical_memory_offset + old.start_address().as_u64()).as_ptr::<u8>();
        let dst = (physical_memory_offset + copy.start_address().as_u64()).as_mut_ptr::<u8>();
        // SAFETY: the shared frame and one just allocated, through the physical-memory window.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, 4096) };
        parent.set_flags(own);
        let child_entry = leaf_entry(child_l4, physical_memory_offset, va).ok_or(())?;
        child_entry.set_addr(copy.start_address(), own);
        // The child's reference to the old frame is gone; the parent's is the only one left.
        super::refs::release(old);
        Ok(())
    }

    /// Shared implementation behind `new_excluding_user`/`fork`: allocates a fresh level 4 table
    /// and recursively walks it against the currently active one via `copy_table_level`.
    ///
    /// **Real, not-a-kernel-panic `ENOMEM` on frame exhaustion** -- same motivation as
    /// `process::KernelStack::new`'s own fix (`sys/process/mod.rs`): a real `fork()`/`execve()`
    /// hitting resource exhaustion mid-copy must fail that one syscall, not take the whole kernel
    /// down. Requires `FrameDeallocator` now, not just `FrameAllocator` (tightened from this
    /// function's own prior bound): a `copy_table_level` failure partway through can leave `child`
    /// holding a real, partially-built subtree that must be freed before returning the error, or
    /// every one of its already-allocated frames leaks permanently. That cleanup reuses
    /// `free_table_level` directly rather than needing any new walk of its own -- safe to call on
    /// a partially-built table for the same reason `AddressSpace::teardown` (which also uses it)
    /// documents `child` is completely `zero()`'d immediately before `copy_table_level` ever
    /// starts, so every entry `copy_table_level` didn't get to yet is still `!PRESENT`, and
    /// `free_table_level` already skips every non-`PRESENT` entry outright -- it only ever touches
    /// exactly the (real, exclusively-owned) subset this call actually built.
    fn build_from_active(
        physical_memory_offset: VirtAddr,
        frame_allocator: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
        copy_user_leaves: bool,
    ) -> Result<AddressSpace, ()> {
        let new_frame = frame_allocator.allocate_frame().ok_or(())?;
        let (active_frame, _flags) = Cr3::read();

        // SAFETY: physical_memory_offset is the bootloader's phys-memory mapping (same
        // requirement as memory::init); active_frame is CR3's own live level 4 table; new_frame
        // was just allocated so nothing else can be viewing it yet.
        let (active_table, new_table) = unsafe {
            (
                frame_to_page_table(active_frame, physical_memory_offset),
                frame_to_page_table(new_frame, physical_memory_offset),
            )
        };
        new_table.zero();
        if copy_table_level(
            active_table,
            new_table,
            4,
            physical_memory_offset,
            frame_allocator,
            copy_user_leaves,
        )
        .is_err()
        {
            // See this function's own doc comment: new_table is fully zeroed except for whatever
            // copy_table_level actually managed to build before failing, so this frees exactly
            // that (and nothing it never touched) before also freeing new_frame itself.
            free_table_level(new_table, 4, physical_memory_offset, frame_allocator);
            // SAFETY: new_frame was never activated as CR3 (this AddressSpace never got past this
            // constructor), and free_table_level just above only ever frees content strictly
            // beneath it, never the frame itself -- exclusively ours to free here.
            unsafe { frame_allocator.deallocate_frame(new_frame) };
            return Err(());
        }

        let user_level_4_frame = match build_user_table(physical_memory_offset, frame_allocator) {
            Ok(u) => u,
            Err(()) => {
                free_table_level(new_table, 4, physical_memory_offset, frame_allocator);
                // SAFETY: new_frame was never activated; free_table_level only freed content
                // beneath it, so the frame itself is still ours to return.
                unsafe { frame_allocator.deallocate_frame(new_frame) };
                return Err(());
            }
        };
        Ok(AddressSpace {
            level_4_frame: Arc::new(new_frame),
            user_level_4_frame,
            cached: Arc::default(),
            vm: Arc::default(),
        })
    }

    /// Returns a new `AddressSpace` handle sharing the exact same underlying level 4 table (an
    /// `Arc::clone` refcount bump, no new frame, no copying) — real `clone(2)`'s `CLONE_VM`
    /// semantics (`process::lifecycle::do_clone`), distinct from `fork`'s eager private copy
    /// above. A write through either handle's own mapping is genuinely visible through the other,
    /// since both ultimately point `CR3`/`mapper()` at the identical physical level 4 frame.
    pub(crate) fn share(&self) -> AddressSpace {
        AddressSpace {
            level_4_frame: Arc::clone(&self.level_4_frame),
            user_level_4_frame: self.user_level_4_frame.as_ref().map(Arc::clone),
            cached: Arc::clone(&self.cached),
            vm: Arc::clone(&self.vm),
        }
    }

    /// Builds a mapper over this address space's own level 4 table, independent of whichever
    /// address space `CR3` currently points at — lets a loader map pages into a not-yet-active
    /// address space.
    ///
    /// # Safety
    ///
    /// `physical_memory_offset` must be where the bootloader mapped all of physical memory (same
    /// requirement as `memory::init`), and there must be no other live `&mut` view of this
    /// address space's level 4 table.
    pub unsafe fn mapper(&self, physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
        let level_4_table =
            unsafe { frame_to_page_table(*self.level_4_frame, physical_memory_offset) };
        unsafe { OffsetPageTable::new(level_4_table, physical_memory_offset) }
    }

    /// Switches to this address space by writing `CR3`.
    ///
    /// # Safety
    ///
    /// Every mapping the currently-running code needs (its own instructions, stack, and anything
    /// an interrupt handler might touch) must already be present in this address space — true by
    /// construction for a freshly-`new`'d one, but code that later removes kernel entries from a
    /// process's address space must not activate it from a context that depends on what it removed.
    pub unsafe fn activate(&self) {
        let kphys = self.level_4_frame.start_address().as_u64();
        let uphys = match &self.user_level_4_frame {
            Some(f) => f.start_address().as_u64(),
            None => kphys,
        };
        // Load the kernel table now (ring 0). With PCID this carries PCID 1 and flushes it (the
        // incoming process's kernel table maps a different user half than PCID 1 last held).
        let cr3 = crate::cpu::pti::activate_cr3(kphys);
        // SAFETY: `cr3` is a page-aligned table frame plus, with PCID on, a PCID in its low bits;
        // switching the active address space is this method's purpose. Raw `mov cr3` rather than
        // `Cr3::write` so the PCID and no-flush bits are exactly what `cpu::pti` chose.
        unsafe { core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags)) };
        // Record both CR3 values for the entry/exit asm: the kernel table (PCID 1, kept across a
        // syscall) on entry, the user table (PCID 2, flushed) on the way back to ring 3. With no
        // user table they are equal and the asm skips the switch via `PTI_ON`.
        crate::cpu::entry::set_active_cr3(
            crate::cpu::pti::kernel_cr3(kphys),
            crate::cpu::pti::user_cr3(uphys),
        );
        // The map the anonymous-memory fault reads (`mm::try_fill_anon`).
        crate::process::mm::set_current_vm(Arc::as_ptr(&self.vm), kphys);
    }

    /// Real reclaim: frees every frame this address space privately owns -- every
    /// `USER_ACCESSIBLE` leaf (the actual ELF image/stack/heap/private-anon-mmap content) and every
    /// `USER_ACCESSIBLE` intermediate page-table frame (PDPT/PD/PT) beneath this table, then this
    /// address space's own level 4 frame -- back to `frame_allocator`'s real free list (see
    /// `memory::BootInfoFrameAllocator`'s own `FrameDeallocator` impl). Closes the "no frame
    /// deallocation anywhere" gap for the common case (ordinary process exit/`execve`); still never
    /// frees anything genuinely *shared* across address spaces -- `free_table_level` recognizes and
    /// skips those specifically (`SHARED_LEAF`) rather than never encountering them -- see this
    /// method's own safety section.
    ///
    /// # Why this is always safe
    ///
    /// **Every frame this walk touches is exclusively owned by this one address space.** Two
    /// separate guarantees combine to make that true, both already established elsewhere in this
    /// codebase rather than invented here:
    /// - **Every page-table *structure* frame (levels 2-4) is always freshly allocated per address
    ///   space, never shared** -- `copy_table_level`'s own doc comment already establishes this: a
    ///   kernel-only (non-`USER_ACCESSIBLE`) entry is the *only* thing ever aliased across address
    ///   spaces, and this walk -- like that one -- never recurses into or touches one.
    /// - **Every `USER_ACCESSIBLE` leaf frame not marked `SHARED_LEAF` is genuinely private.** Fork
    ///   never shares a leaf either (a real eager copy, not COW -- same doc comment). The two real
    ///   exceptions that *can* alias a leaf across address spaces -- SysV `shmat`
    ///   (`fs::sysv_shm::do_shmat`) and fd-backed `MAP_SHARED` mmap
    ///   (`process::mm::do_mmap_file_backed`) -- both mark every leaf they map with `SHARED_LEAF`
    ///   (see that constant's own doc comment), which `free_table_level` below checks and skips.
    ///   Deliberately *not* relying on those regions already being unmapped by the time this method
    ///   runs -- `fs::sysv_shm::detach_all_for_exit`'s own doc comment explicitly documents that a
    ///   real process exit never unmaps shm PTEs at all (only `nattch`-decrements), so a page-table
    ///   walk here genuinely can still find them present; `SHARED_LEAF` is what makes that safe
    ///   regardless of either subsystem's own cleanup-call ordering or timing.
    ///
    /// # Safety
    ///
    /// This address space's level 4 frame must **not** be the one `CR3` currently names -- freeing
    /// a frame still backing the live page table (or still holding code/data the CPU is actively
    /// executing/reading through it) would hand out memory that's still in use. Both real call
    /// sites (`process::lifecycle::do_execve`'s old-address-space discard, always called *after*
    /// `new_address_space.activate()` already switched `CR3` away; and process reaping in
    /// `do_wait4`, which only ever reaps an already-`Zombie` process -- one that stopped running,
    /// and thus stopped being the active `CR3`, back when it originally called `do_exit`) satisfy
    /// this by construction, not by convention alone.
    ///
    /// **Real `clone(2)`/`CLONE_VM` threads (`share()` above) share this exact `Arc`.** If any
    /// other `Process`/`AddressSpace` handle still holds a clone of it, this whole free walk would
    /// be unsound -- it assumes exclusive ownership of every frame it touches (see "Why this is
    /// always safe" above), an assumption that only holds for the *last* surviving handle. So this
    /// checks `Arc::strong_count` first and, if anything else is still sharing it, does nothing at
    /// all beyond dropping `self`'s own reference -- the real free walk only ever runs once, when
    /// whichever thread tears down last gets here and finds itself alone.
    pub unsafe fn teardown(
        self,
        physical_memory_offset: VirtAddr,
        frame_allocator: &mut impl FrameDeallocator<Size4KiB>,
    ) {
        if Arc::strong_count(&self.level_4_frame) > 1 {
            // Still shared with at least one other thread in the same address space -- just drop
            // our own reference (implicit, `self` goes out of scope here) and leave the real walk
            // for whichever handle tears down last.
            return;
        }
        // SAFETY: level_4_frame is this address space's own table, guaranteed not to be the active
        // CR3 by this method's own safety contract -- no other code can be viewing it concurrently.
        // strong_count == 1, confirmed just above, so no sibling AddressSpace handle exists either.
        let table = unsafe { frame_to_page_table(*self.level_4_frame, physical_memory_offset) };
        free_table_level(table, 4, physical_memory_offset, frame_allocator);
        // SAFETY: this exact frame is what the walk above has now fully emptied of live content --
        // safe to return to the allocator's own free list, same as every leaf/table frame it just
        // freed.
        unsafe { frame_allocator.deallocate_frame(*self.level_4_frame) };
        // The user table, if any: its user-half entries alias the kernel table's subtrees (just
        // freed) and its one kernel-half entry is the shared entry template -- nothing beneath it
        // is this address space's own, so free only the frame itself. `strong_count == 1` holds
        // here for the same reason the kernel frame's did (both Arcs are cloned together).
        if let Some(user) = self.user_level_4_frame {
            // SAFETY: not the active table (same contract as the kernel frame above), and the walk
            // never descends into it.
            unsafe { frame_allocator.deallocate_frame(*user) };
        }
        // Its cached frames were left alone (`SHARED_LEAF`); the cache frees them once unused.
        pagecache::release_all(&self.cached, frame_allocator);
    }
}

impl AddressSpace {
    /// How many private pages (present or `PROT_NONE`, not `SHARED_LEAF`) this address space maps:
    /// the OOM killer's measure of a process (COW.md §6.1). A page fork still shares counts for
    /// each sharer, as resident memory does in `ps`.
    pub fn private_pages(&self, physical_memory_offset: VirtAddr) -> u64 {
        // SAFETY: read only; single core, and the caller holds the process table, so the address
        // space can't be torn down under the walk.
        let table = unsafe { frame_to_page_table(*self.level_4_frame, physical_memory_offset) };
        count_private_level(table, 4, physical_memory_offset)
    }

    /// Records that this address space maps frames of page cache entry `id`.
    pub fn use_cached(&self, id: EntryId) {
        pagecache::add_use(&self.cached, id);
    }

    /// This address space's memory bookkeeping (`VmState`). Lock after the process table, if both.
    pub fn vm(&self) -> spin::MutexGuard<'_, VmState> {
        self.vm.lock()
    }

    /// Identifies the address space (its PML4's physical address): threads share one.
    pub fn id(&self) -> u64 {
        self.level_4_frame.start_address().as_u64()
    }

    /// The data frames mapped into this address space's user half. A `SHARED_LEAF` frame (SysV
    /// shared memory, a `MAP_SHARED` file page) is counted once across every call that passes the
    /// same `shared` set. Reads the tables through the HHDM; doesn't change them.
    pub fn count_user_frames(&self, physical_memory_offset: VirtAddr, shared: &mut BTreeSet<u64>) -> u64 {
        // SAFETY: a live table of this address space, only read.
        let table = unsafe { frame_to_page_table(*self.level_4_frame, physical_memory_offset) };
        count_table_level(table, 4, physical_memory_offset, shared)
    }
}

/// Builds this address space's KPTI user table, or `None` when KPTI is off. A fresh L4 mapping
/// only the entry area (the shared template in slot 511); its user half is filled lazily on fault
/// (`pti::mirror_user_l4`), never eagerly, so a process reaches ring 3 and faults each region in
/// once.
fn build_user_table(
    physical_memory_offset: VirtAddr,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
) -> Result<Option<Arc<PhysFrame>>, ()> {
    if !crate::cpu::pti::enabled() {
        return Ok(None);
    }
    let l4e = crate::cpu::pti::entry_template_l4e();
    assert!(l4e != 0, "KPTI on but the entry template isn't built");
    let frame = frame_allocator.allocate_frame().ok_or(())?;
    // SAFETY: a freshly allocated frame, viewed through the phys-mem window; exclusively ours.
    let table = unsafe { frame_to_page_table(frame, physical_memory_offset) };
    table.zero();
    table[crate::cpu::pti::ENTRY_L4_SLOT].set_addr(
        PhysAddr::new(l4e & 0x000f_ffff_ffff_f000),
        PageTableFlags::from_bits_truncate(l4e),
    );
    Ok(Some(Arc::new(frame)))
}

fn count_table_level(table: &PageTable, level: u8, pmo: VirtAddr, shared: &mut BTreeSet<u64>) -> u64 {
    let mut n = 0;
    for entry in table.iter() {
        let flags = entry.flags();
        if level == 1 && is_prot_none(entry) {
            if !flags.contains(SHARED_LEAF) || shared.insert(entry.addr().as_u64()) {
                n += 1;
            }
            continue;
        }
        if !flags.contains(PageTableFlags::PRESENT) || !flags.contains(PageTableFlags::USER_ACCESSIBLE) {
            continue;
        }
        let Ok(frame) = entry.frame() else { continue };
        if level == 1 {
            if !flags.contains(SHARED_LEAF) || shared.insert(frame.start_address().as_u64()) {
                n += 1;
            }
            continue;
        }
        // SAFETY: a present next-level table, only read.
        let child = unsafe { frame_to_page_table(frame, pmo) };
        n += count_table_level(child, level - 1, pmo, shared);
    }
    n
}

/// Recursively walks and frees every `USER_ACCESSIBLE` frame beneath `table` at `level` (`4` =
/// PML4 down to `1` = the leaf level -- same level numbering `copy_table_level` above uses) --
/// the free-side mirror of that function's own copy walk. See `AddressSpace::teardown`'s own doc
/// comment for why every frame this function frees is guaranteed to be exclusively owned by this
/// one address space.
fn free_table_level(
    table: &mut PageTable,
    level: u8,
    physical_memory_offset: VirtAddr,
    frame_allocator: &mut impl FrameDeallocator<Size4KiB>,
) {
    for i in 0..512usize {
        let entry = &table[i];
        if level == 1 && is_prot_none(entry) {
            let frame = PhysFrame::<Size4KiB>::containing_address(entry.addr());
            if !entry.flags().contains(SHARED_LEAF) && super::refs::release(frame) {
                // SAFETY: a private PROT_NONE leaf no other address space maps (`refs`).
                unsafe { frame_allocator.deallocate_frame(frame) };
            }
            continue;
        }
        if !entry.flags().contains(PageTableFlags::PRESENT)
            || !entry.flags().contains(PageTableFlags::USER_ACCESSIBLE)
        {
            // Absent, or kernel-only (and therefore shared, per this function's own doc comment) --
            // never ours to touch.
            continue;
        }
        if level == 1 {
            // A real leaf: skip it entirely if it's marked SHARED_LEAF (see that constant's own
            // doc comment) -- some other subsystem's own backing store still owns this exact
            // frame, possibly still mapped into another process's page table too. Every other
            // leaf here is exclusively this address space's own (see AddressSpace::teardown's own
            // doc comment), safe to free directly.
            if !entry.flags().contains(SHARED_LEAF) {
                let frame = entry.frame().expect("present leaf entry must have a frame");
                // A private frame forked address spaces still share stays (`refs`).
                if super::refs::release(frame) {
                    // SAFETY: private leaf no other address space maps -- see
                    // AddressSpace::teardown's own doc comment.
                    unsafe { frame_allocator.deallocate_frame(frame) };
                }
            }
            continue;
        }
        // A non-leaf USER_ACCESSIBLE entry: always this address space's own private table
        // structure (see AddressSpace::teardown's own doc comment -- SHARED_LEAF only ever marks
        // an actual leaf, never an intermediate table), so always safe to recurse into and free.
        let frame = entry
            .frame()
            .expect("present non-leaf entry must have a frame");
        // SAFETY: physical_memory_offset is the bootloader's phys-memory mapping; frame is a real,
        // live next-level table -- and, per AddressSpace::teardown's own safety contract, this
        // whole address space is no longer the active one, so no concurrent view of it exists.
        let child_table = unsafe { frame_to_page_table(frame, physical_memory_offset) };
        free_table_level(
            child_table,
            level - 1,
            physical_memory_offset,
            frame_allocator,
        );
        // SAFETY: this now-emptied table structure frame is exclusively this address space's own.
        unsafe { frame_allocator.deallocate_frame(frame) };
    }
}

/// `AddressSpace::private_pages`'s walk (`count_table_level` without the shared pages).
fn count_private_level(table: &PageTable, level: u8, physical_memory_offset: VirtAddr) -> u64 {
    let mut pages = 0;
    for entry in table.iter() {
        if level == 1 && is_prot_none(entry) {
            pages += u64::from(!entry.flags().contains(SHARED_LEAF));
            continue;
        }
        let flags = entry.flags();
        if !flags.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE) {
            continue;
        }
        if level == 1 {
            pages += u64::from(!flags.contains(SHARED_LEAF));
            continue;
        }
        // SAFETY: a present user table entry below the leaf level, read only.
        let next = unsafe { frame_to_page_table(PhysFrame::containing_address(entry.addr()), physical_memory_offset) };
        pages += count_private_level(next, level - 1, physical_memory_offset);
    }
    pages
}

/// A private page's flags once fork shares it: a writable page keeps the right to write as
/// `COW_LEAF` and loses `WRITABLE`; a read-only one is just shared.
fn cow_flags(flags: PageTableFlags) -> PageTableFlags {
    if flags.contains(PageTableFlags::WRITABLE) {
        (flags - PageTableFlags::WRITABLE) | COW_LEAF
    } else {
        flags
    }
}

/// Recursively walks `parent`'s `level` (`4` = PML4, `3` = PDPT, `2` = PD, `1` = PT -- the leaf
/// level, where entries point at actual 4 KiB data frames rather than further tables) alongside
/// `child` (already zeroed by the caller), populating `child` entry-by-entry:
///
/// - A present entry that is **not** `USER_ACCESSIBLE` is guaranteed, by the MMU's own
///   hierarchical walk requirements, to lead to nothing but kernel-only content -- safe to alias
///   directly (`child[i] = parent[i].clone()`) without recursing any further.
/// - A present, `USER_ACCESSIBLE` entry at the **leaf** level (`level == 1`) is an actual user
///   page. If `copy_user_leaves` is `false` (building an `execve` target's fresh address space),
///   it's simply skipped, leaving `child`'s slot unused. If `true` (forking), a fresh frame is
///   allocated and the parent's bytes are copied into it (via the phys-mem-offset window), and
///   `child[i]` is pointed at the copy with the same flags.
/// - A present, `USER_ACCESSIBLE` entry above the leaf level leads to *at least one* user page
///   somewhere beneath it (possibly alongside purely-kernel siblings under the same entry -- e.g.
///   PML4 index 0 hosts both the Multiboot2 boot path's kernel-only identity window and every
///   userland ELF's load address). It can't be aliased *or* skipped outright:
///   `child` gets its own fresh, zeroed next-level table, and this function recurses into it.
///
/// # Errors
///
/// `Err(())` on real frame exhaustion -- deliberately leaves `child` exactly as it stood at the
/// point of failure (whatever was already fully built stays built, everything not yet reached
/// stays zeroed/absent) rather than unwinding any partial state itself. `build_from_active`'s own
/// single top-level `free_table_level` sweep over the *whole* table already correctly frees
/// exactly that partial subset and nothing else (see its own doc comment) -- so there's no need
/// for this function, or its own recursive calls, to do any cleanup of their own on this path.
fn copy_table_level(
    parent: &mut PageTable,
    child: &mut PageTable,
    level: u8,
    physical_memory_offset: VirtAddr,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    copy_user_leaves: bool,
) -> Result<(), ()> {
    for i in 0..512usize {
        let entry = &parent[i];
        if level == 1 && is_prot_none(entry) {
            // A PROT_NONE user page: copied (or, if shared, aliased) like the present ones below,
            // and still PROT_NONE in the child.
            if !copy_user_leaves {
                continue;
            }
            let src_frame = PhysFrame::<Size4KiB>::containing_address(entry.addr());
            if entry.flags().contains(SHARED_LEAF) {
                child[i].set_addr(src_frame.start_address(), entry.flags());
                continue;
            }
            if entry.flags().contains(SHARED_ANON_LEAF) {
                // Shared anonymous memory stays shared: one more holder of the frame, no copy.
                super::refs::share(src_frame)?;
                child[i].set_addr(src_frame.start_address(), entry.flags());
                continue;
            }
            // Shared copy-on-write, as a present private page below (COW.md §3).
            super::refs::share(src_frame)?;
            let flags = cow_flags(entry.flags());
            parent[i].set_addr(src_frame.start_address(), flags);
            child[i].set_addr(src_frame.start_address(), flags);
            continue;
        }
        if level == 1 && file_entry(entry).is_some() {
            // A page cache page not filled yet: the child fills it from the same entry, which
            // `fork_uses` counts as the child's too.
            if copy_user_leaves {
                child[i] = entry.clone();
            }
            continue;
        }
        if !entry.flags().contains(PageTableFlags::PRESENT) {
            continue;
        }
        if !entry.flags().contains(PageTableFlags::USER_ACCESSIBLE) {
            // Kernel-only beneath this entry, guaranteed by the MMU's hierarchy rules -- share it
            // as-is, whether it's itself a leaf or points to a further table.
            child[i] = entry.clone();
            continue;
        }

        assert!(
            !entry.flags().contains(PageTableFlags::HUGE_PAGE),
            "address space copy: unexpected huge page at level {level} -- nothing in this \
             codebase creates one"
        );

        if level == 1 {
            // A real user leaf page.
            if !copy_user_leaves {
                continue;
            }
            let src_frame = entry.frame().expect("present leaf entry must have a frame");
            if entry.flags().contains(SHARED_LEAF) {
                // A real SysV shmat/MAP_SHARED leaf: its backing frame is owned by a separate
                // store (`fs::sysv_shm::SEGMENTS`/`MMAP_FILE_CACHE`), not by this address space --
                // real fork() semantics inherit the *same* live sharing, not a private snapshot.
                // Alias the identical frame instead of copying: no new allocation, no memcpy, and
                // the child's own write is genuinely visible to every other attached process, same
                // as an unrelated process's own independent shmat/mmap already is. See
                // SHARED_LEAF's own doc comment -- this closes the "known minor gap" that comment
                // used to flag here. The matching attach-count bookkeeping half (so a later
                // shmdt/exit in either process decrements exactly once) lives in
                // `fs::sysv_shm::inherit_attachments_for_fork`, called from `do_fork_from_current`
                // once the child is actually in the process table.
                child[i].set_frame(src_frame, entry.flags());
                continue;
            }
            if entry.flags().contains(SHARED_ANON_LEAF) {
                // A MAP_SHARED|MAP_ANON page: the same frame in both, one more reference, both
                // writable as they were: the child's writes are the parent's, and the other way.
                super::refs::share(src_frame)?;
                child[i].set_frame(src_frame, entry.flags());
                continue;
            }
            // A private page: shared with the child copy-on-write (COW.md §3) -- the same frame in
            // both, one more reference, neither side writable until a write fault copies it.
            super::refs::share(src_frame)?;
            let flags = cow_flags(entry.flags());
            parent[i].set_frame(src_frame, flags);
            child[i].set_frame(src_frame, flags);
            continue;
        }

        // Mixed (or purely user) subtree above the leaf level: child needs its own private,
        // fresh table here, then recurse.
        let parent_next = entry
            .frame()
            .expect("present non-leaf entry must have a frame");
        let child_next_frame = frame_allocator.allocate_frame().ok_or(())?;
        // SAFETY: physical_memory_offset is the bootloader's phys-memory mapping; parent_next is a
        // real, live next-level table (entry is PRESENT and not a leaf at this level);
        // child_next_frame was just allocated, so nothing else can be viewing it yet.
        let (parent_next_table, child_next_table) = unsafe {
            (
                frame_to_page_table(parent_next, physical_memory_offset),
                frame_to_page_table(child_next_frame, physical_memory_offset),
            )
        };
        child_next_table.zero();
        child[i].set_frame(child_next_frame, entry.flags());
        copy_table_level(
            parent_next_table,
            child_next_table,
            level - 1,
            physical_memory_offset,
            frame_allocator,
            copy_user_leaves,
        )?;
    }
    Ok(())
}
