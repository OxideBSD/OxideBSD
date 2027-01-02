use core::sync::atomic::{AtomicU64, Ordering};

use pc_keyboard::layouts::{AnyLayout, Azerty, Colemak, De105Key, Dvorak104Key, FiSe105Key, Jis109Key, No105Key, Uk105Key, Us104Key};
use pc_keyboard::{DecodedKey, HandleControl, KeyCode, PS2Keyboard, ScancodeSet1};
use spin::Mutex;
use x86_64::instructions::port::Port;
use x86_64::registers::control::Cr2;
use x86_64::structures::idt::PageFaultErrorCode;

use crate::cpu::pic::{self, PIC_1_OFFSET, PIC_2_OFFSET};
use crate::cpu::trap::{self, SPURIOUS_VECTOR, TrapFrame};
use crate::reboot::reboot;
use crate::serial_println;

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
enum InterruptIndex {
    Timer = PIC_1_OFFSET,
    Keyboard,
}

impl InterruptIndex {
    fn as_u8(self) -> u8 {
        self as u8
    }
}

static TICKS: AtomicU64 = AtomicU64::new(0);

/// NMIs taken since boot (`dispatch`), and how many of them interrupted ring 3.
static NMI_COUNT: AtomicU64 = AtomicU64::new(0);
static NMI_FROM_USER: AtomicU64 = AtomicU64::new(0);

/// NMIs taken since boot: all of them, and those that interrupted ring 3.
pub fn nmi_counts() -> (u64, u64) {
    (NMI_COUNT.load(Ordering::Relaxed), NMI_FROM_USER.load(Ordering::Relaxed))
}

/// Number of timer interrupts handled since boot.
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

/// `sec` seconds and `nsec` nanoseconds as timer ticks, rounded up. Every timeout a program gives
/// the kernel goes through this (or `timeval_ticks`): `tv_sec` is any `i64`, and plain arithmetic on
/// it panics with overflow checks on and wraps to a wrong deadline without them. It saturates;
/// `u64::MAX` ticks is "never".
pub fn timespec_ticks(sec: u64, nsec: u64) -> u64 {
    let hz = crate::cpu::pit::TIMER_HZ as u64;
    sec.saturating_mul(hz).saturating_add(nsec.saturating_mul(hz).div_ceil(1_000_000_000))
}

/// `timespec_ticks` for a `timeval` (microseconds).
pub fn timeval_ticks(sec: u64, usec: u64) -> u64 {
    let hz = crate::cpu::pit::TIMER_HZ as u64;
    sec.saturating_mul(hz).saturating_add(usec.saturating_mul(hz).div_ceil(1_000_000))
}

/// The tick `delta` ticks from now; saturates like `timespec_ticks`.
pub fn ticks_from_now(delta: u64) -> u64 {
    ticks().saturating_add(delta)
}

/// Handlers sharing one line: PCI INTx lines are shared (a virtio disk and the rtl8139 routinely
/// land on the same one), so every handler on a line runs for each interrupt and must check its
/// own device's status before acting.
const HANDLERS_PER_IRQ: usize = 4;

type IrqHandlerSlot = Mutex<[Option<fn()>; HANDLERS_PER_IRQ]>;

/// One slot per possible IRQ line (0-15); only 2-15 are ever populated -- 0/1 are permanently
/// owned by the timer/keyboard's own dedicated handlers below, never routed through this table.
/// Lets a driver whose IRQ line isn't known until runtime (e.g. read from a PCI device's
/// interrupt-line register during `drivers::rtl8139::probe_and_init`) claim a vector without the
/// static `IDT` needing to change shape.
static IRQ_HANDLERS: [IrqHandlerSlot; 16] = [const { Mutex::new([None; HANDLERS_PER_IRQ]) }; 16];

/// Registers `handler` to be called whenever `irq` fires. Must be paired with a subsequent
/// `pic::unmask_irq(irq)` -- until that call, the line stays masked at the controller and
/// `handler` is simply never invoked. Both calls should happen inside
/// `x86_64::instructions::interrupts::without_interrupts` to close the race where the line fires
/// between registration and unmasking.
pub fn register_irq_handler(irq: u8, handler: fn()) {
    assert!(
        (2..16).contains(&irq),
        "IRQ 0/1 are reserved for the timer/keyboard"
    );
    let mut slots = IRQ_HANDLERS[irq as usize].lock();
    if slots.contains(&Some(handler)) {
        return;
    }
    let free = slots.iter_mut().find(|s| s.is_none()).expect("too many handlers sharing one IRQ line");
    *free = Some(handler);
}

/// IRQ lines 2-15: dispatched through `IRQ_HANDLERS`, doing nothing but the EOI if the line has
/// no registered handler (a spurious or not-yet-claimed IRQ) -- and always sending the EOI, since
/// skipping it leaves the line masked at the controller forever, not just for this one interrupt.
/// One that came in from ring 3 then runs the network's interrupt work (`net::softnet`): no kernel
/// lock can be held there.
fn irq(line: u8, from_user: bool) {
    let handlers = *IRQ_HANDLERS[line as usize].lock();
    for handler in handlers.into_iter().flatten() {
        handler();
    }
    unsafe {
        pic::notify_end_of_interrupt(PIC_1_OFFSET + line);
    }
    if from_user {
        crate::net::softnet();
    }
}

// MapLettersToUnicode (not Ignore) so Ctrl+<letter> decodes to the corresponding C0 control code
// (Ctrl+C => 0x03, Ctrl+D => 0x04, etc.) instead of being silently dropped to the plain letter --
// the terminal's line discipline gives them their meaning (`crate::tty`).
static KEYBOARD: Mutex<PS2Keyboard<AnyLayout, ScancodeSet1>> = Mutex::new(PS2Keyboard::new(
    ScancodeSet1::new(),
    AnyLayout::Us104Key(Us104Key),
    HandleControl::MapLettersToUnicode,
));

/// The keyboard layouts (`INSTALLER.md` §7), by NetBSD's and OpenBSD's encoding names, for PS/2
/// and USB keyboards alike (USB's keys are fed through `KEYBOARD` too).
const ENCODINGS: [(&str, fn() -> AnyLayout); 10] = [
    ("us", || AnyLayout::Us104Key(Us104Key)),
    ("uk", || AnyLayout::Uk105Key(Uk105Key)),
    ("de", || AnyLayout::De105Key(De105Key)),
    ("fr", || AnyLayout::Azerty(Azerty)),
    ("us.dvorak", || AnyLayout::Dvorak104Key(Dvorak104Key)),
    ("us.colemak", || AnyLayout::Colemak(Colemak)),
    ("jp", || AnyLayout::Jis109Key(Jis109Key)),
    ("no", || AnyLayout::No105Key(No105Key)),
    ("fi", || AnyLayout::FiSe105Key(FiSe105Key)),
    ("sv", || AnyLayout::FiSe105Key(FiSe105Key)),
];

/// `ENCODINGS`' index of the layout in use.
static ENCODING: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The keyboard layout's name (`wsconsctl keyboard.encoding`).
pub fn keyboard_encoding() -> &'static str {
    ENCODINGS[ENCODING.load(Ordering::Relaxed)].0
}

/// Every layout's name, for `wsconsctl` to list.
pub fn keyboard_encodings() -> impl Iterator<Item = &'static str> {
    ENCODINGS.iter().map(|(n, _)| *n)
}

/// Switches the keyboard to layout `name`; `false` if there's none of that name. Keys held down
/// and the modifiers' state start afresh.
pub fn set_keyboard_encoding(name: &str) -> bool {
    let Some(i) = ENCODINGS.iter().position(|(n, _)| *n == name) else { return false };
    x86_64::instructions::interrupts::without_interrupts(|| {
        *KEYBOARD.lock() = PS2Keyboard::new(ScancodeSet1::new(), ENCODINGS[i].1(), HandleControl::MapLettersToUnicode);
    });
    ENCODING.store(i, Ordering::Relaxed);
    true
}

pub fn init_idt() {
    serial_println!(
        "[boot] loading IDT: exceptions 0-31, timer (vector {:#x}), keyboard (vector {:#x}), \
         IRQ2-15 (vectors {:#x}-{:#x}, unclaimed until a driver calls register_irq_handler)",
        InterruptIndex::Timer.as_u8(),
        InterruptIndex::Keyboard.as_u8(),
        PIC_1_OFFSET + 2,
        PIC_1_OFFSET + 15,
    );
    trap::init();
    serial_println!("[boot] IDT loaded");
}

/// Remaps the PIC pair's interrupt vectors and unmasks the timer/keyboard lines. Must run after
/// `init_idt` and before interrupts are enabled, so every unmasked IRQ already has a handler
/// installed.
pub fn init_pics() {
    serial_println!(
        "[boot] remapping PIC1/PIC2 to vectors {:#x}/{:#x}",
        PIC_1_OFFSET,
        PIC_2_OFFSET
    );
    unsafe {
        pic::init();
        // Explicit, not inherited from `pic::init()`'s own mask save/restore -- that preserves
        // whatever mask was already in place, which under real BIOS + the old `bootloader` crate
        // happened to leave IRQ0 (PIT timer)/IRQ1 (keyboard) unmasked by default, so this was
        // never needed before. Limine masks *both* the legacy PIC and the IOAPIC unconditionally
        // before handing off to the kernel (a real, documented protocol guarantee, not a bug) --
        // found live: with no explicit unmask here, `cpu::tsc::init()`'s own PIT-tick calibration
        // busy-wait (see that module's doc comment) spun forever, since the timer IRQ genuinely
        // never fired. Every other IRQ line (e.g. `drivers::rtl8139`'s own) already unmasks itself
        // explicitly once its own handler is registered -- timer/keyboard get the same treatment
        // here instead of relying on inherited firmware state, which is the more robust design
        // regardless of boot protocol.
        pic::unmask_irq(0);
        pic::unmask_irq(1);
    }
    serial_println!("[boot] PICs initialized and unmasked");
}

/// Every trap, by vector (`cpu::trap` built the frame).
pub(crate) fn dispatch(frame: &mut TrapFrame) {
    const TIMER: u64 = InterruptIndex::Timer as u64;
    const KEYBOARD: u64 = InterruptIndex::Keyboard as u64;
    const IRQ_LAST: u64 = PIC_1_OFFSET as u64 + 15;
    const MSI_FIRST: u64 = crate::cpu::apic::MSI_VECTOR_BASE as u64;
    const MSI_LAST: u64 = MSI_FIRST + crate::cpu::apic::MSI_VECTORS as u64 - 1;
    match frame.vector {
        14 => page_fault_handler(frame),
        8 => double_fault_handler(frame),
        // Counted, nothing more: an NMI can land while the kernel holds any lock (printing takes
        // four), so its handler must take none.
        2 => {
            NMI_COUNT.fetch_add(1, Ordering::Relaxed);
            if frame.from_user() {
                NMI_FROM_USER.fetch_add(1, Ordering::Relaxed);
            }
        }
        // `int3` in the kernel: a debugging aid, logged and resumed.
        3 if !frame.from_user() => {
            serial_println!("EXCEPTION: BREAKPOINT\n{:#x?}", frame);
        }
        0..32 => exception(frame),
        TIMER => timer_interrupt_handler(frame),
        KEYBOARD => keyboard_interrupt_handler(frame),
        34..=IRQ_LAST => irq((frame.vector - PIC_1_OFFSET as u64) as u8, frame.from_user()),
        MSI_FIRST..=MSI_LAST => crate::cpu::apic::dispatch_msi(frame.vector),
        SPURIOUS_VECTOR => {
            serial_println!("[trap] spurious interrupt at ip {:#x}", frame.rip);
        }
        _ => unreachable!("trap vector {} has no stub", frame.vector),
    }
}

/// The exceptions every vector below 32 can raise: name and the signal ring 3 gets for it. The
/// signals are the BSD and Linux ones: `#DE`/`#MF`/`#XM` are arithmetic (`SIGFPE`), `#DB`/`#BP`
/// are traps for a debugger (`SIGTRAP`), `#UD` is `SIGILL`, a segment or alignment fault is
/// `SIGBUS`, and everything else ring 3 can cause is a protection fault (`SIGSEGV`). Reserved
/// vectors are listed for the log; nothing raises them.
const EXCEPTIONS: [(&str, u64); 32] = {
    use crate::process::{SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGTRAP};
    [
        ("#DE divide error", SIGFPE),
        ("#DB debug", SIGTRAP),
        ("NMI", 0),
        ("#BP breakpoint", SIGTRAP),
        ("#OF overflow", SIGSEGV),
        ("#BR bound range exceeded", SIGSEGV),
        ("#UD invalid opcode", SIGILL),
        ("#NM device not available", SIGFPE),
        ("#DF double fault", 0),
        ("coprocessor segment overrun", SIGFPE),
        ("#TS invalid TSS", SIGSEGV),
        ("#NP segment not present", SIGBUS),
        ("#SS stack-segment fault", SIGBUS),
        ("#GP general protection fault", SIGSEGV),
        ("#PF page fault", SIGSEGV),
        ("reserved (15)", SIGSEGV),
        ("#MF x87 floating-point error", SIGFPE),
        ("#AC alignment check", SIGBUS),
        ("#MC machine check", 0),
        ("#XM SIMD floating-point error", SIGFPE),
        ("#VE virtualization exception", SIGSEGV),
        ("#CP control protection", SIGSEGV),
        ("reserved (22)", SIGSEGV),
        ("reserved (23)", SIGSEGV),
        ("reserved (24)", SIGSEGV),
        ("reserved (25)", SIGSEGV),
        ("reserved (26)", SIGSEGV),
        ("reserved (27)", SIGSEGV),
        ("#HV hypervisor injection", SIGSEGV),
        ("#VC VMM communication", SIGSEGV),
        ("#SX security exception", SIGSEGV),
        ("reserved (31)", SIGSEGV),
    ]
};

/// Every exception without a handler of its own. In ring 3 it's the offending process's problem:
/// it gets `EXCEPTIONS`' signal. In the kernel it's a kernel bug: reboot. Before these all had
/// gates, a ring-3 divide by zero found vector 0 not present, which escalated to a double fault
/// and rebooted the machine.
fn exception(frame: &mut TrapFrame) {
    // Inside a firmware call (`efirt`): that call fails, the kernel goes on.
    if crate::efirt::fixup_fault(frame) {
        return;
    }
    let (name, signal) = EXCEPTIONS[frame.vector as usize];
    if frame.from_user() && signal != 0 && user_fault(frame, name, signal, None) {
        return;
    }
    serial_println!("EXCEPTION: {} (error code {:#x})\n{:#x?}", name, frame.error_code, frame);
    reboot();
}

/// Sends the current process `signal` for a fault it took in ring 3, and resumes it in the fault
/// trampoline, which delivers the signal from a real system call (`process::fault_trampoline`).
/// False when there's no process to blame (pid 0, at boot).
fn user_fault(frame: &mut TrapFrame, name: &str, signal: u64, fault_addr: Option<u64>) -> bool {
    let pid = crate::process::scheduler::current_pid();
    if pid == 0 {
        return false;
    }
    // Real Linux logs "segfault at ADDR ip IP" for the same reason: without it a ring-3 crash is
    // just an exit status. Added chasing ninja's first on-target SIGSEGV.
    if let Some(addr) = fault_addr {
        serial_println!(
            "[fault] pid {} ring-3 {} at {:#x} ip {:#x} (error {:#x}) -> signal {}",
            pid,
            name,
            addr,
            frame.rip,
            frame.error_code,
            signal
        );
    } else {
        serial_println!(
            "[fault] pid {} ring-3 {} ip {:#x} (error {:#x}) -> signal {}",
            pid,
            name,
            frame.rip,
            frame.error_code,
            signal
        );
    }
    crate::process::init::note_fault(pid, frame.rip, fault_addr);
    // For a core (`kern::kern_core`): the registers as the fault found them.
    let fs_base = x86_64::registers::model_specific::FsBase::read().as_u64();
    crate::kern::kern_core::note_fault(pid, [
        frame.r15, frame.r14, frame.r13, frame.r12, frame.rbp, frame.rbx, frame.r11, frame.r10, frame.r9, frame.r8,
        frame.rax, frame.rcx, frame.rdx, frame.rsi, frame.rdi, u64::MAX, frame.rip, frame.cs, frame.rflags,
        frame.rsp, frame.ss, fs_base, 0, frame.ss, frame.ss, 0, 0,
    ]);
    // Force-delivered: see `signals::force_fault_signal`'s own doc comment for why a plain
    // `do_kill` self-signal (which respects the blocked mask, right for an async `kill()`) isn't
    // safe for a signal a fault generated synchronously. Safe from here for the same reason
    // `timer_interrupt_handler`'s calls into `process::table()` are: interrupt gates run with IF
    // clear, on one core.
    crate::process::signals::force_fault_signal(pid, signal);
    // Only the resume RIP changes, to a kernel-authored, user-executable trampoline page. RSP,
    // RFLAGS and the selectors stay as they were: the process's own, still valid.
    frame.rip = crate::process::fault_trampoline::FAULT_TRAMPOLINE_VA;
    true
}

/// A ring-3 page fault terminates (or, if it has a handler, signals) just the offending process;
/// a kernel-mode one, a real kernel bug, reboots.
///
/// `signal_for_user_fault` decides `SIGBUS` (a reference into a real fd-backed mapping's own
/// reserved-but-unbacked tail — `mmap/11-2.c`/`11-3.c` in the conformance pilot) vs. `SIGSEGV`
/// (every other unmapped/invalid ring-3 reference); `deliver_pending_signal`, reached via the
/// trampoline, resolves the real disposition.
fn page_fault_handler(frame: &mut TrapFrame) {
    // Inside a firmware call (`efirt`), first: its page table isn't the process's, so nothing
    // below (copy-on-write, demand paging, stack growth) may try to resolve the fault.
    if crate::efirt::fixup_fault(frame) {
        return;
    }
    let error_code = PageFaultErrorCode::from_bits_truncate(frame.error_code);
    // KPTI lazy user-half mirror: a ring-3 fault on a 512 GiB region the user table hasn't got yet
    // just copies the L4 entry from the kernel table and retries (`cpu::pti::mirror_user_l4`).
    if frame.from_user()
        && let Ok(fault_addr) = Cr2::read()
        && crate::cpu::pti::mirror_user_l4(fault_addr.as_u64())
    {
        return;
    }
    // A write to a copy-on-write page, from ring 3 or from a copy routine in ring 0 (COW.md §4.2),
    // gets the writer its own copy and retries; a not-present fault on a page cache page not
    // filled yet gets it filled (DEMANDPAGE.md §4), and one in the stack reserve gets its page
    // (`mm::try_grow_user_stack`), from either ring. With no frame for any of these, the OOM
    // killer frees one (COW.md §6) or the fault goes the usual way below.
    if let Ok(fault_addr) = Cr2::read() {
        let addr = fault_addr.as_u64();
        let resolved = if error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION) {
            if error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE) {
                crate::process::mm::try_resolve_cow(addr)
            } else {
                None
            }
        } else {
            // A page cache page's first touch (DEMANDPAGE.md §4), else anonymous memory's
            // (VMMAP.md §5), else stack growth.
            let write = error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE);
            let exec = error_code.contains(PageFaultErrorCode::INSTRUCTION_FETCH);
            match crate::process::mm::try_fill_file_page(addr, frame.from_user()) {
                Some(crate::process::mm::FileFill::Done) => Some(true),
                Some(crate::process::mm::FileFill::NoMemory) => Some(false),
                Some(crate::process::mm::FileFill::Failed) => None,
                None => crate::process::mm::try_fill_anon(addr, write, exec)
                    .or_else(|| crate::process::mm::try_fill_file_region(addr, write, exec, frame.from_user()))
                    .or_else(|| crate::process::mm::try_grow_user_stack(addr)),
            }
        };
        match resolved {
            Some(true) => return,
            Some(false) => match crate::process::oom::out_of_memory(frame.from_user()) {
                crate::process::oom::Outcome::Retry => return,
                crate::process::oom::Outcome::KillFaulter => {
                    if user_fault(frame, "page fault, out of memory", crate::process::SIGKILL, Some(addr)) {
                        return;
                    }
                }
                crate::process::oom::Outcome::Fail => {}
            },
            None => {}
        }
    }
    let interrupted_ring3 = frame.from_user();
    if interrupted_ring3 && let Ok(fault_addr) = Cr2::read() {
        let pid = crate::process::scheduler::current_pid();
        if pid != 0 {
            let sig = crate::process::signal_for_user_fault(pid, fault_addr.as_u64());
            if user_fault(frame, "page fault", sig, Some(fault_addr.as_u64())) {
                return;
            }
        }
    }
    // A fault on user memory inside a copy routine fails the copy with EFAULT (USERMEM.md §5.2).
    if !interrupted_ring3
        && let Ok(addr) = Cr2::read()
        && crate::memory::usercopy::fixup_fault(frame, addr.as_u64())
    {
        return;
    }
    if let Ok(addr) = Cr2::read()
        && crate::memory::kstack::is_guard(addr.as_u64())
    {
        serial_println!(
            "EXCEPTION: KERNEL STACK OVERFLOW (pid {})",
            crate::process::scheduler::current_pid()
        );
    }
    // Name a SMEP or SMAP violation: kernel code ran or touched a user page outside the copy
    // routines (a bug those protections exist to catch, USERMEM.md §5.3).
    if !interrupted_ring3
        && let Ok(addr) = Cr2::read()
        && addr.as_u64() < crate::memory::usercopy::VM_MAXUSER
        && error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION)
    {
        if error_code.contains(PageFaultErrorCode::INSTRUCTION_FETCH) {
            serial_println!("EXCEPTION: SMEP: the kernel executed a user page");
        } else if crate::cpu::smap::enabled() {
            serial_println!("EXCEPTION: SMAP: the kernel touched a user page outside the copy routines");
        }
    }
    serial_println!(
        "EXCEPTION: PAGE FAULT\naccessed address: {:?}\nerror code: {:?}\n{:#x?}",
        Cr2::read(),
        error_code,
        frame
    );
    reboot();
}

fn double_fault_handler(frame: &mut TrapFrame) -> ! {
    if let Ok(addr) = Cr2::read()
        && crate::memory::kstack::is_guard(addr.as_u64())
    {
        serial_println!(
            "EXCEPTION: KERNEL STACK OVERFLOW (pid {}) at {:?}",
            crate::process::scheduler::current_pid(),
            addr
        );
    }
    serial_println!("EXCEPTION: DOUBLE FAULT\n{:#x?}", frame);
    reboot();
}

/// How many timer ticks (`TIMER_HZ = 100`, see `cpu::pit.rs`) a process gets before it's
/// preempted — `4` ticks = 40ms, a fairly conventional interactive quantum (in the same ballpark
/// as classic Linux's old `HZ=100` default). Only ever consulted for a process actually caught
/// running ring-3 (user-mode) code — see `timer_interrupt_handler`'s own doc comment.
pub(crate) const PREEMPT_QUANTUM_TICKS: u64 = 4;

/// Real preemption lives here: on top of the tick/sleeper-wake bookkeeping this handler has always
/// done, it now also decides whether to force a reschedule.
///
/// **Deliberately scoped to ring-3 only** — checked via the saved `CS`'s RPL bits (the
/// CPU's own record of what was interrupted, not anything this handler has to track itself): a
/// hardware interrupt gate automatically switches onto `TSS.RSP0` (this process's own kernel
/// stack, kept in sync by `gdt::set_kernel_stack` on every context switch) whenever it catches
/// ring-3 code, so by the time this function runs, we're already on the right stack to suspend
/// this exact process via an ordinary `scheduler::schedule()` call. Ring-0 code (a syscall handler,
/// another IRQ handler, this very function's own housekeeping) is never preempted — deliberately,
/// not just "not implemented yet": user-mode code never holds a kernel `spin::Mutex` or touches
/// module static state, so scoping preemption to ring-3 sidesteps auditing every critical section
/// in this codebase for preemption-safety. See `scheduler.rs`'s own module doc comment for why
/// calling `schedule()` directly from this trap handler is sound even though it may
/// not return for an arbitrary stretch of wall-clock time.
///
/// **EOI is sent before the possible `schedule()` call, not after** — load-bearing, not stylistic.
/// `schedule()` can switch away to a completely different process for an arbitrary amount of time
/// before this exact call returns (i.e. before this exact process is picked again); until the EOI
/// is sent, the PIC still considers IRQ0 "in service" and won't deliver *any* further timer
/// interrupt to anyone — which would freeze not just future preemption but every other
/// `ticks()`-gated wakeup in this file (sleepers, POSIX timers, `SIGALRM`, ...) for good.
fn timer_interrupt_handler(frame: &mut TrapFrame) {
    let now = TICKS.fetch_add(1, Ordering::Relaxed) + 1;

    // The network's interrupt work, when it came in from ring 3 (`net::softnet`): packets that
    // arrived while the kernel ran with interrupts off, and TCP's retransmission deadlines.
    if frame.from_user() {
        crate::net::softnet();
    }

    // Wake any process blocked in `process::do_nanosleep` (`BlockReason::Sleeping`) whose deadline
    // has now passed -- the same "IRQ handler reaches directly into `process::table()`" shape
    // terminal input uses to wake its readers, driven by this timer IRQ instead. A syscall
    // (`SFMASK` clears `IF`) or `schedule()` (`without_interrupts`) can't be interrupted holding
    // this lock, but kernel-context code running with interrupts on can: boot's `spawn`, or a test
    // calling a handler directly as pid 0. Spinning here would then deadlock the only core (found
    // live: `tests/poll_smoke.rs`, since retired), so a contended tick skips this bookkeeping -- every deadline is
    // `now >= deadline`, so the next tick catches up.
    if let Some(mut table) = crate::process::table().try_lock() {
        // Real per-process CPU-time accounting (`Process::cpu_ticks`, see its own doc comment) --
        // the process this tick actually interrupted is the one that was consuming the CPU for it.
        // `current_pid() == 0` only at boot, before any real process exists.
        let current = crate::process::scheduler::current_pid();
        if current != 0
            && let Some(proc) = table.get_mut(&current)
        {
            proc.cpu_ticks += 1;
            if !frame.from_user() {
                proc.sys_ticks += 1;
            }
            crate::process::sched_4bsd::charge_tick(proc);
        }
        if now.is_multiple_of(crate::cpu::pit::TIMER_HZ as u64) {
            crate::process::sched_4bsd::schedcpu(&mut table);
            crate::process::limits::cpu_limits(&mut table);
        }
        crate::kern::kern_synch::tick(&table, now);
        crate::kern::kern_synch::expire_sleeps(&mut table, now);
        // Terminal reads whose VTIME ran out.
        crate::tty::expire_timers(&mut table, now);
        // Disk waits re-check every tick, in case a completion interrupt was lost.
        crate::drivers::dma::wake_disk_waiters(&mut table);
        for (&pid, proc) in table.iter_mut() {
            // A doomed process (`process::doom`) whose sleep site went back to sleep looks again.
            crate::process::doom::rewake(pid, proc);
            if let crate::process::ProcState::Blocked(
                crate::process::BlockReason::Sleeping(deadline)
                | crate::process::BlockReason::Polling(deadline),
            ) = proc.state
                && now >= deadline
            {
                proc.state = crate::process::ProcState::Ready;
                crate::process::scheduler::enqueue_ready(pid);
            }

            // Real `mq_timedsend`/`mq_timedreceive` deadline expiry (`crate::fs::mqueue`) -- same
            // "IRQ handler reaches directly into `process::table()`" shape `Sleeping` just above
            // already established; `u64::MAX` (the plain `mq_send`/`mq_receive` wrapper's "no
            // timeout" case) never realistically matches `now` within this kernel's lifetime, so
            // no separate `Option`-typed deadline is needed. `do_mq_timedsend`/`do_mq_timedreceive`
            // re-check the real condition after waking, same discipline `Sleeping` establishes.
            if let crate::process::ProcState::Blocked(
                crate::process::BlockReason::WaitingForMqData(_, deadline)
                | crate::process::BlockReason::WaitingForMqSpace(_, deadline),
            ) = proc.state
                && now >= deadline
            {
                proc.state = crate::process::ProcState::Ready;
                crate::process::scheduler::enqueue_ready(pid);
            }

            // Real `semtimedop` deadline expiry (`crate::fs::sysv_sem`) -- same dual-wake shape
            // `WaitingForMqData`/`WaitingForMqSpace` just above already establish; `u64::MAX` (the
            // plain, non-timed `semop` wrapper's case) never realistically matches `now`.
            // `do_semop`/`do_semtimedop` re-check the whole op array from scratch after waking,
            // same discipline `Sleeping` establishes.
            if let crate::process::ProcState::Blocked(crate::process::BlockReason::WaitingForSemOp(
                _,
                _,
                _,
                deadline,
            )) = proc.state
                && now >= deadline
            {
                proc.state = crate::process::ProcState::Ready;
                crate::process::scheduler::enqueue_ready(pid);
            }

            // Real `sigtimedwait` deadline expiry (`process::signals::do_sigtimedwait`) -- same
            // dual-wake shape `WaitingForSemOp`/`WaitingForMqData` just above already establish;
            // `u64::MAX` (the plain `sigwaitinfo`/`sigwait` case) never realistically matches
            // `now`. `do_sigtimedwait`'s own loop re-checks `pending_signals & wait_set` fresh
            // after waking, same discipline `Sleeping` establishes.
            if let crate::process::ProcState::Blocked(
                crate::process::BlockReason::WaitingForSpecificSignal(_, deadline),
            ) = proc.state
                && now >= deadline
            {
                proc.state = crate::process::ProcState::Ready;
                crate::process::scheduler::enqueue_ready(pid);
            }

            // Real `FUTEX_WAIT` deadline expiry (`process::do_futex`) -- same dual-wake shape
            // `WaitingForSpecificSignal`/`WaitingForSemOp` just above already establish; `u64::MAX`
            // (a null `to`, the plain "wait forever" case) never realistically matches `now`.
            // `do_futex`'s own post-wake check re-verifies the real deadline fresh, same
            // discipline `Sleeping` establishes -- this scan only needs to flip `state` back to
            // `Ready` so that check gets a chance to run at all.
            if let crate::process::ProcState::Blocked(crate::process::BlockReason::WaitingForFutex(
                _,
                _,
                deadline,
            )) = proc.state
                && now >= deadline
            {
                proc.state = crate::process::ProcState::Ready;
                crate::process::scheduler::enqueue_ready(pid);
            }

            // `SYS_SETITIMER`'s `ITIMER_REAL` expiry (also backs real `alarm()`, a thin musl-side
            // wrapper around it -- see `process::do_setitimer`'s own doc comment). Just sets the
            // pending bit, the same simple, already-established pattern `process::do_kill`'s own
            // self-targeting case uses (`me.pending_signals |= ...`) -- real delivery/default
            // termination happens naturally at this exact process's own next syscall-dispatch tail
            // (`sys/syscall.rs`'s `deliver_pending_signal`), not from here. Deliberately *not* the
            // stronger immediate-termination path `do_kill`'s cross-process branch uses for a
            // no-handler target: doing that here would mean re-locking `process::table()` (or
            // calling `terminate_process`, which does its own locking) while this exact lock is
            // still held for the surrounding scan -- a real deadlock against `spin::Mutex`'s
            // non-reentrant guarantee. Sufficient for this kernel's actual use case (`ping`'s own
            // real usage pattern: a tight loop of individually non-blocking `recvfrom` calls, each
            // its own syscall) -- a process genuinely blocked elsewhere (`BlockReason::Sleeping`/
            // `WaitingForPipeData`/...) won't see this promptly, the same documented, accepted gap
            // `do_kill`'s own doc comment already calls out for a handler-installed cross-process
            // signal.
            if let Some(deadline) = proc.real_timer_deadline
                && now >= deadline
            {
                proc.pending_signals |= 1 << (crate::process::SIGALRM - 1);
                proc.real_timer_deadline = if proc.real_timer_interval_ticks > 0 {
                    Some(now.saturating_add(proc.real_timer_interval_ticks))
                } else {
                    None
                };
                // A process genuinely `Blocked` (`pause`/`nanosleep`/`sigwait`/a plain `mq_receive`)
                // waiting specifically on this signal must be woken here, or it hangs forever --
                // this expiry only sets the pending bit, unlike `do_kill`'s own `Action::SetPending`
                // arm, whose callers already wire these same four hooks in. Safe to call
                // unconditionally: each hook only fires if `proc`'s own state actually matches its
                // one relevant `BlockReason`, a no-op otherwise. Found live via
                // `clock_settime/4-1.c` (a real `alarm()`-shaped `SIGALRM` expiry while the target
                // sits in `sigwait()`) permanently hanging the POSIX conformance pilot.
                crate::process::signals::wake_if_paused(pid, proc, crate::process::SIGALRM);
                crate::process::signals::wake_if_sigwaiting(pid, proc, crate::process::SIGALRM);
                crate::process::signals::wake_if_sleeping(pid, proc, crate::process::SIGALRM);
                crate::process::signals::wake_if_mq_waiting(pid, proc, crate::process::SIGALRM);
                crate::process::signals::wake_if_futex_waiting(pid, proc, crate::process::SIGALRM);
            }

            // `SYS_TIMER_CREATE`'s own per-timer expiry (`Process::posix_timers`, batch items
            // 6-10 of `OxideBSD-doc/MISSING_POSIX_SYSCALLS.md`) -- same simple pending-bit-only delivery
            // as `real_timer_deadline` just above (no forced cross-process wake here either, same
            // reasoning), plus a real `timer_getoverrun` count: an expiry whose signal is *still*
            // pending from a previous, undelivered expiry increments `overrun` instead of getting
            // lost silently.
            for i in 0..proc.posix_timers.len() {
                // `newly_signaled` carries a just-set signal number past the end of `slot`'s own
                // borrow (of `proc.posix_timers[i]`, not all of `proc`) -- calling the wake hooks
                // below needs `&mut Process` (the whole struct), which can't coexist with a live
                // sub-borrow from array indexing, even though the two touch disjoint fields.
                let mut newly_signaled = None;
                let Some(slot) = proc.posix_timers[i].as_mut() else {
                    continue;
                };
                // A live wall-clock comparison, not the (possibly stale) tick-domain `deadline`,
                // for a timer armed via `TIMER_ABSTIME` against `CLOCK_REALTIME` -- see
                // `PosixTimer::realtime_target`'s own doc comment for why this is what lets a
                // later `clock_settime(CLOCK_REALTIME, ...)` correctly retarget an already-armed
                // timer with zero extra bookkeeping on the `clock_settime` side.
                // `CLOCK_PROCESS_CPUTIME_ID`/`CLOCK_THREAD_CPUTIME_ID` timers compare against
                // `proc.cpu_ticks` (real per-process CPU time), not wall-clock `now` -- a direct
                // field read, not a call to `timers::timer_now(proc, ...)`, since that takes
                // `&Process` and can't coexist with `slot`'s own live sub-borrow of
                // `proc.posix_timers` (same disjoint-field-access pattern this loop's own
                // `proc.pending_signals` accesses below already rely on).
                let timer_now = if crate::process::timers::is_cputime_clock(slot.clockid) {
                    proc.cpu_ticks
                } else {
                    now
                };
                // Real, non-tick-quantized expiry+overrun path -- see `PosixTimer::deadline_ns`'s
                // own doc comment for exactly when `do_timer_settime` populates this (a relative-
                // mode `CLOCK_REALTIME`/`CLOCK_MONOTONIC` timer, real HPET present). Checked
                // first: mutually exclusive with `realtime_target`/tick `deadline` below by
                // construction (`deadline_ns` is only ever `Some` when both of those are meant to
                // be ignored). `elapsed`/`ns_overrun_extra` fold in however many whole intervals
                // have really elapsed since `deadline_ns` in one shot -- real, exact
                // `elapsed_ns / interval_ns` arithmetic, the same "catch-up" technique real
                // Linux's own `hrtimer_forward()` uses, since this kernel checks at the existing
                // 100Hz tick cadence rather than firing one real interrupt per interval (`cpu::
                // hpet`'s own module doc comment has the full story on why that's deliberate).
                let mut ns_overrun_extra: u32 = 0;
                let fired = if let Some(deadline_ns) = slot.deadline_ns {
                    match crate::cpu::hpet::now_ns() {
                        Some(now_ns) if now_ns >= deadline_ns => {
                            if let Some(periods) =
                                (now_ns - deadline_ns).checked_div(slot.interval_ns)
                            {
                                let elapsed = periods + 1;
                                slot.deadline_ns =
                                    Some(deadline_ns.saturating_add(elapsed.saturating_mul(slot.interval_ns)));
                                ns_overrun_extra = (elapsed - 1) as u32;
                            } else {
                                slot.deadline_ns = None;
                            }
                            true
                        }
                        _ => false,
                    }
                } else if let Some(target) = slot.realtime_target {
                    crate::cpu::rtc::unix_epoch_now_precise() >= target
                } else if let Some(deadline) = slot.deadline {
                    timer_now >= deadline
                } else {
                    false
                };
                if fired {
                    if slot.signo != 0 {
                        let sig = slot.signo;
                        // A real-time signal's "already pending" state is its own `rt_queue`
                        // entry, not the flat `pending_signals` bit -- `take_deliverable_signal`
                        // unconditionally pops from `rt_queue` for any `sig >= SIGRTMIN` found
                        // set in `pending_signals`, so setting the bit here without also pushing
                        // a real queue entry would panic the kernel on an empty-Vec pop the next
                        // time this signal is delivered (found via audit, not live -- currently
                        // unreachable only because `do_timer_create` rejects RT `sigev_signo`;
                        // this fix removes that dependency so either side can change safely).
                        let already_pending = if sig >= crate::process::SIGRTMIN {
                            !proc.rt_queue[(sig - crate::process::SIGRTMIN) as usize].is_empty()
                        } else {
                            proc.pending_signals & (1 << (sig - 1)) != 0
                        };
                        if already_pending {
                            slot.overrun = slot.overrun.saturating_add(1 + ns_overrun_extra);
                        } else {
                            slot.overrun = ns_overrun_extra;
                            let info = crate::process::QueuedSigInfo {
                                code: crate::process::SI_TIMER,
                                pid: 0,
                                uid: 0,
                                value: 0,
                            };
                            if sig >= crate::process::SIGRTMIN {
                                proc.rt_queue[(sig - crate::process::SIGRTMIN) as usize].push(info);
                            } else {
                                proc.pending_siginfo[sig as usize] = info;
                            }
                            proc.pending_signals |= 1 << (sig - 1);
                            newly_signaled = Some(sig);
                        }
                    }
                    // Only the *first* expiry of an abstime-armed `CLOCK_REALTIME` timer needs
                    // real wall-clock precision -- a periodic reload falls back to plain
                    // tick-domain `interval_ticks`, same simplification `PosixTimer::
                    // realtime_target`'s own doc comment already flags.
                    slot.realtime_target = None;
                    slot.deadline = if slot.interval_ticks > 0 {
                        Some(timer_now.saturating_add(slot.interval_ticks))
                    } else {
                        None
                    };
                }
                // `slot`'s own borrow of `proc.posix_timers[i]` ends here -- only now can `proc`
                // be reborrowed whole for the wake hooks below. Same hang this section's own
                // `real_timer_deadline` sibling above just got fixed for, via a real POSIX timer
                // instead of `alarm()`/`setitimer()` -- a process sitting in `pause`/`nanosleep`/
                // `sigwait`/a plain `mq_receive` waiting on a `timer_create`-armed signal (e.g.
                // `clock_settime/4-1.c`'s own `sigwait()` for a `TIMER_ABSTIME` timer) would
                // otherwise never wake once this loop merely set the pending bit.
                if let Some(signo) = newly_signaled {
                    crate::process::signals::wake_if_paused(pid, proc, signo);
                    crate::process::signals::wake_if_sigwaiting(pid, proc, signo);
                    crate::process::signals::wake_if_sleeping(pid, proc, signo);
                    crate::process::signals::wake_if_mq_waiting(pid, proc, signo);
                    crate::process::signals::wake_if_futex_waiting(pid, proc, signo);
                }
            }
        }
    }

    // Must happen before the preemption check below can call scheduler::schedule() -- see this
    // function's own doc comment.
    unsafe {
        pic::notify_end_of_interrupt(InterruptIndex::Timer.as_u8());
    }

    // Polled, not IRQ-driven -- see `drivers::usb`'s own module doc comment for why. Once per
    // tick (100 Hz) is plenty for human typing speed; cost when no USB keyboard was ever found is
    // a single relaxed atomic load. A no-op until `drivers::usb::init` has actually found and
    // brought up a controller + HID boot-keyboard device.
    crate::drivers::usb::poll();

    // Ring check via the CPU's own saved CS RPL bits (`& 0x3`), not e.g. `scheduler::current_pid()`
    // state -- see this function's own doc comment for why ring-3-only is the deliberate scope.
    let interrupted_ring3 = frame.from_user();
    // A thread caught mid-`fault_trampoline` (its own store into the *shared-per-address-space*
    // `RAX_SCRATCH_OFFSET` cell, immediately followed by the `syscall` that reads it back) must
    // never be preempted -- doing so lets a sibling `CLONE_THREAD` thread interleave its own pass
    // through the same physical page before this one resumes, clobbering the stashed `rax` with
    // the sibling's own value. See `fault_trampoline::RAX_SCRATCH_OFFSET`'s own doc comment for the
    // real bug this closes (`pthread_mutex_trylock/4-3.c`, a genuine `CRASH(139)` this caused).
    // Deferring for one tick is enough: by the next tick the thread has long since finished this
    // few-cycle sequence and is safe to preempt/redirect normally again. Also covers the restore
    // stub at `STUB_OFFSET` -- it reads/consumes the same shared scratch cells (now also
    // `RCX_SCRATCH_OFFSET`/`R11_SCRATCH_OFFSET`/`TRUE_RFLAGS_OFFSET`/`TRUE_RESUME_RIP_OFFSET`, not
    // just `RAX_SCRATCH_OFFSET`) and is exposed to the identical interleaving risk.
    let ip = frame.rip;
    let mid_fault_trampoline = interrupted_ring3
        && ((crate::process::fault_trampoline::FAULT_TRAMPOLINE_VA
            ..crate::process::fault_trampoline::FAULT_TRAMPOLINE_VA
                + crate::process::fault_trampoline::CODE_LEN)
            .contains(&ip)
            || (crate::process::fault_trampoline::FAULT_TRAMPOLINE_VA
                + crate::process::fault_trampoline::STUB_OFFSET
                ..crate::process::fault_trampoline::FAULT_TRAMPOLINE_VA
                    + crate::process::fault_trampoline::STUB_OFFSET
                    + crate::process::fault_trampoline::STUB_LEN)
                .contains(&ip));
    if interrupted_ring3 && !mid_fault_trampoline {
        // Priority preemption, checked every tick rather than at the end of the quantum: a ready
        // thread in a better run queue (`sched_4bsd`: real-time first, then time-sharing priority)
        // takes the CPU within a tick. No lock this handler holds conflicts with the table's.
        //
        // Real per-process quantum (`Process::quantum_ticks_left`'s own doc comment) replacing a
        // purely global-clock-phase check -- decremented here, once per tick this exact process is
        // found actually running, rather than checking whether the *global* tick counter's phase
        // happens to line up. One combined table lookup for both this and the priority check above.
        let (current_key, quantum_expired) = {
            let mut table = crate::process::table().lock();
            match table.get_mut(&crate::process::scheduler::current_pid()) {
                Some(p) => {
                    p.quantum_ticks_left = p.quantum_ticks_left.saturating_sub(1);
                    (crate::process::sched_4bsd::key(p), p.quantum_ticks_left == 0)
                }
                None => (u32::MAX, false),
            }
        };
        let higher_priority_ready = crate::process::scheduler::ready_queue_has_better_than(current_key);
        let key_signal = KEY_RESCHEDULE.swap(false, Ordering::Relaxed);
        if higher_priority_ready || quantum_expired || key_signal {
            crate::process::scheduler::schedule();
        }

        // Real signal delivery for a ring-3 process making no syscalls of its own -- a tight,
        // purely userspace-computational loop (e.g. `pthread_atfork/3-3.c`'s own worker thread,
        // whose `while(do_it) pthread_atfork(...)` loop never traps into the kernel at all).
        // `syscall::deliver_pending_signal` only ever runs from a real syscall's own dispatch tail
        // or `sigreturn` -- a signal set pending via `do_kill`/an itimer/POSIX-timer expiry on a
        // process that never makes another syscall would otherwise sit pending forever, hanging
        // any caller (or `sigwait`-ing sibling thread) that depends on it. Checked on every tick,
        // independent of the preemption decision above (real signal delivery isn't gated by
        // scheduling quantum) -- by the time execution reaches here, whether or not `schedule()`
        // was just called, `current_pid()` always names the exact process `frame` belongs to
        // (a preempted process's own call into `schedule()` above only "returns" once *that same*
        // process is re-selected -- see `scheduler.rs`'s own module doc comment).
        //
        // `pending & !blocked != 0` is a safe, sufficient proxy for "something is really
        // deliverable": `record_pending`/`do_kill`'s own `Action::Discard` arm never sets the
        // pending bit at all for a `SIG_IGN` disposition, so a set-and-unblocked bit here always
        // means a real handler invocation or a real default-disposition resolution (including
        // `Terminate`) is waiting. Reuses the exact same real, kernel-authored trampoline page
        // `page_fault_handler`'s own fault-to-signal redirect already established (see
        // `fault_trampoline`'s own module doc comment for why signals are delivered from a
        // system call) -- but stashes the real, true
        // interrupted `(rip, rsp, rflags)` first (`Process::preempted_resume`), unlike the
        // page-fault case: a page fault's own "resume" point is the faulting instruction itself
        // (real POSIX doesn't define resuming past an unhandled fault as portable anyway), but
        // this is *ordinary*, otherwise-uninterrupted ring-3 code -- resuming it after a handler
        // returns (or immediately, if no handler fires) must land back on the real original
        // instruction, not the trampoline's own internal `syscall`.
        let pid = crate::process::scheduler::current_pid();
        // Only redirect `instruction_pointer` the *first* tick a deliverable signal is found --
        // NOT unconditionally on every tick this remains true. Found live, the hard way: an
        // unconditional per-tick redirect actively prevents forward progress rather than being
        // the harmless idempotent no-op it looks like -- once redirected, the process needs a few
        // real cycles to run the trampoline's own `mov`+`syscall` and reach `syscall_dispatch`
        // (which is what actually clears the pending bit); slamming `instruction_pointer` back to
        // the trampoline's *start* on every subsequent tick, before that ever completes, resets
        // that progress every ~10ms forever -- a real, self-inflicted livelock, not a race. Once
        // `preempted_resume` is `Some`, the process is trusted to already be correctly on its way
        // through the trampoline on its own; this only fires again for a *genuinely new* signal
        // becoming deliverable after the previous one was actually consumed (`preempted_resume`
        // cleared by `syscall_dispatch`'s own `SYS_FAULT_PUMP` handling).
        // Real, live-found correctness gap: skip entirely while a signal handler is already
        // running (`!signal_stack.is_empty()`) -- this kernel's own `deliver_pending_signal`
        // chaining (`do_sigreturn` re-checking for a further deliverable signal, see that
        // function's own doc comment) already guarantees strict lowest-signal-number-first
        // delivery order across a chain of several deliverable signals, entirely via real
        // syscalls (the handler's own eventual `sigreturn`) -- no timer help is ever needed
        // there, and a currently-running handler is *always* going to make that real syscall
        // shortly (when it returns through its restorer), so this mechanism's own reason for
        // existing (a thread making *no* syscalls of its own at all) doesn't apply mid-handler.
        // Found live: a real RT-signal ordering regression (`rt_signal_syscall_smoke`'s own part
        // 3, `sigqueue/7-1.c`'s scenario) -- a timer tick landing at the *exact* instant a lower-
        // numbered signal's handler was about to execute its first instruction (a real, valid,
        // narrow window: `mask_to_add` only blocks the signal *being delivered*, not siblings)
        // found the higher-numbered sibling already pending+unblocked too and redirected *that*
        // one in first, delivering strictly out of the kernel's own documented order -- a real
        // regression this mechanism must never cause, since the ordinary chaining path already
        // had this covered without it.
        let should_redirect = {
            let mut table = crate::process::table().lock();
            table.get_mut(&pid).is_some_and(|p| {
                // A handler left by `siglongjmp` would keep `signal_stack` non-empty for good.
                if p.pending_signals & !p.blocked_signals != 0 {
                    crate::process::prune_stale_signal_frames(p, frame.rsp);
                }
                let deliverable = (p.pending_signals & !p.blocked_signals != 0 && p.signal_stack.is_empty())
                    || p.doomed.is_some();
                if deliverable && p.preempted_resume.is_none() {
                    p.preempted_resume = Some((frame.rip, frame.rsp, frame.rflags));
                    true
                } else {
                    false
                }
            })
        };
        if should_redirect {
            // Only the resume RIP changes, into a kernel-authored, user-executable trampoline
            // page. RSP/RFLAGS/the segment selectors are left exactly as they were. Same
            // technique `user_fault` uses.
            frame.rip = crate::process::fault_trampoline::FAULT_TRAMPOLINE_VA;
        }
    }
}

/// Runs one already-decoded key through the same echo/Ctrl+C/Ctrl+Z/`push_byte` handling
/// `keyboard_interrupt_handler` always has -- factored out so `drivers::usb::hid_keyboard`'s
/// synthetic PS/2-shaped byte feed (see `feed_synthetic_scancode` below) gets identical shift-
/// state, caps-lock, signal-interception, and echo behavior for free, with zero duplicated logic.
/// A USB keyboard only ever has to produce Scan Code Set 1 bytes; everything past decode is
/// shared. Deliberately never touches the PIC -- `keyboard_interrupt_handler` (the only caller
/// actually inside a real hardware IRQ) sends its own EOI unconditionally after calling this,
/// whether or not this returns early.
///
/// **Return value, found live via a real crash**: `true` means the process this interrupt
/// actually landed on (`scheduler::current_pid()`) is no longer `Running` -- the caller must call
/// `scheduler::schedule()` itself, right after its own EOI, exactly like `timer_interrupt_handler`
/// already does for ring-3 preemption (same "EOI before schedule()" ordering — see that function's
/// own doc comment). Without this, a Ctrl+C/Ctrl+Z that terminates or stops the *currently
/// running* process only updates its `Process` table entry (`Zombie`/`Stopped`) -- nothing stops
/// the plain `iretq` this interrupt would otherwise take back into that exact process's own,
/// still-live ring-3 instruction stream. That "zombie/stopped but still actually executing" window
/// (up to a full preemption quantum) is real, not theoretical: found live running the fbdoom port
/// (a real, tight, never-blocking `for(;;) doomgeneric_Tick();` loop, so extremely likely to make
/// another syscall inside that exact window) -- `Ctrl+C` mid-game reliably panicked the whole
/// kernel (`activate_and_prepare: picked a process with no address space`). Root cause: the
/// process's very next `usleep()` (`process::timers::do_nanosleep`) unconditionally overwrote its
/// already-`Zombie` state with `Blocked(Sleeping(deadline))` and blocked normally -- once that
/// deadline passed, `timer_interrupt_handler`'s own sleeper-wake loop dutifully re-`Ready`'d and
/// re-enqueued what was, by every real invariant this codebase depends on, supposed to be a dead
/// process -- and by the time the scheduler actually popped it, its address space had already been
/// torn down by the deferred zombie-reap path that assumed nothing could ever touch that entry
/// again. Every other blocking primitive in this codebase (`pause`, pipe/mqueue/futex waits, ...)
/// has the identical latent hazard for the same reason; forcing an immediate, synchronous
/// reschedule here closes all of them at the actual source, rather than auditing every blocking
/// syscall to check `state == Zombie`/`Stopped` before overwriting it.
/// Normalizes `pc-keyboard`'s own `Return`/`NumpadEnter` decode (`DecodedKey::Unicode('\n')`, LF)
/// to the real terminal convention for the Enter key (`\r`, CR, `0x0D`) -- a real, genuine bug
/// found live via nano's own save dialog silently never confirming (see CLAUDE.md's
/// ncurses/nano/nvi section for the full writeup). Every real terminal and every curses/readline
/// program's own shortcut table (nano's own `^M`/`\r` -> `do_enter` binding, `usr.bin/nano/src/
/// global.c`) is built around a physical Enter key sending CR raw -- ICRNL-style translation to
/// LF is a later, optional *tty-driver* step (real canonical mode only), never what the key
/// itself produces. `pc-keyboard`'s own `Us104Key` layout collapses `Return` straight to Unicode
/// LF instead, which broke exactly the code paths relying on the real `\r` convention (nano's own
/// prompt-confirmation logic, `acquire_an_answer` in `usr.bin/nano/src/prompt.c`, checks only the
/// shortcut table) -- masked in the main editor by its own separate, more permissive fallback
/// (`nano.c`'s own `input == '\r' || input == '\n'` check for newline insertion specifically).
///
/// **Deliberately scoped to the `Return`/`NumpadEnter` key itself, not a blanket `\n` -> `\r`
/// rewrite**: Ctrl+J legitimately decodes to the same Unicode LF via `pc-keyboard`'s own
/// `HandleControl` mapping, and is a real, distinct keystroke (nano's own `^J` -> `do_justify`
/// binding) that must stay LF -- a blanket rewrite would make the two indistinguishable.
fn normalize_enter_key(code: KeyCode, key: DecodedKey) -> DecodedKey {
    if matches!(code, KeyCode::Return | KeyCode::NumpadEnter)
        && let DecodedKey::Unicode('\n') = key
    {
        DecodedKey::Unicode('\r')
    } else {
        key
    }
}

/// One decoded key, from either keyboard path: a navigation/editing key becomes the escape
/// sequence a Linux console sends (what `TERM=linux`'s terminfo, which pid 1 advertises, tells
/// programs to expect), everything else goes through `handle_decoded_key`.
fn dispatch_key(code: KeyCode, key: DecodedKey) -> bool {
    if let Some(seq) = console_key_sequence(code, &key) {
        return crate::tty::console::keyboard(seq);
    }
    handle_decoded_key(normalize_enter_key(code, key))
}

/// Linux console key sequences (`kcuu1`/`khome`/`kdch1`/`kf1`/... in the `linux` terminfo entry).
/// pc-keyboard reports these keys as `RawKey` -- they used to be dropped entirely, so no program
/// ever saw an arrow or function key -- except Delete, which it decodes as DEL (0x7f), and Backspace, as BS
/// (0x08). A Linux console sends DEL for Backspace (matching `VERASE`, see
/// `crate::tty::default_termios`) and `ESC [ 3 ~` for Delete, so both are rewritten too.
/// Ctrl+H still produces BS: only the Backspace key itself is matched.
fn console_key_sequence(code: KeyCode, key: &DecodedKey) -> Option<&'static [u8]> {
    let seq: &'static [u8] = match (code, key) {
        (KeyCode::ArrowUp | KeyCode::Numpad8, DecodedKey::RawKey(_)) => b"\x1b[A",
        (KeyCode::ArrowDown | KeyCode::Numpad2, DecodedKey::RawKey(_)) => b"\x1b[B",
        (KeyCode::ArrowRight | KeyCode::Numpad6, DecodedKey::RawKey(_)) => b"\x1b[C",
        (KeyCode::ArrowLeft | KeyCode::Numpad4, DecodedKey::RawKey(_)) => b"\x1b[D",
        (KeyCode::Home | KeyCode::Numpad7, DecodedKey::RawKey(_)) => b"\x1b[1~",
        (KeyCode::Insert | KeyCode::Numpad0, DecodedKey::RawKey(_)) => b"\x1b[2~",
        (KeyCode::End | KeyCode::Numpad1, DecodedKey::RawKey(_)) => b"\x1b[4~",
        (KeyCode::PageUp | KeyCode::Numpad9, DecodedKey::RawKey(_)) => b"\x1b[5~",
        (KeyCode::PageDown | KeyCode::Numpad3, DecodedKey::RawKey(_)) => b"\x1b[6~",
        (KeyCode::Delete | KeyCode::NumpadPeriod, DecodedKey::Unicode('\u{7f}')) => b"\x1b[3~",
        (KeyCode::Backspace, DecodedKey::Unicode('\u{8}')) => b"\x7f",
        // The function keys, as `kf1`..`kf12` in the `linux` terminfo entry.
        (KeyCode::F1, DecodedKey::RawKey(_)) => b"\x1b[[A",
        (KeyCode::F2, DecodedKey::RawKey(_)) => b"\x1b[[B",
        (KeyCode::F3, DecodedKey::RawKey(_)) => b"\x1b[[C",
        (KeyCode::F4, DecodedKey::RawKey(_)) => b"\x1b[[D",
        (KeyCode::F5, DecodedKey::RawKey(_)) => b"\x1b[[E",
        (KeyCode::F6, DecodedKey::RawKey(_)) => b"\x1b[17~",
        (KeyCode::F7, DecodedKey::RawKey(_)) => b"\x1b[18~",
        (KeyCode::F8, DecodedKey::RawKey(_)) => b"\x1b[19~",
        (KeyCode::F9, DecodedKey::RawKey(_)) => b"\x1b[20~",
        (KeyCode::F10, DecodedKey::RawKey(_)) => b"\x1b[21~",
        (KeyCode::F11, DecodedKey::RawKey(_)) => b"\x1b[23~",
        (KeyCode::F12, DecodedKey::RawKey(_)) => b"\x1b[24~",
        _ => return None,
    };
    Some(seq)
}

/// One decoded key, as input to the console terminal, in UTF-8. Echo, `^C`/`^Z` and line editing
/// are the terminal's line discipline (`crate::tty`).
fn handle_decoded_key(key: DecodedKey) -> bool {
    match key {
        DecodedKey::Unicode(character) => crate::tty::console::keyboard(character.encode_utf8(&mut [0; 4]).as_bytes()),
        // Modifier and lock keys, and anything else with no byte to deliver.
        _ => false,
    }
}

fn keyboard_interrupt_handler(frame: &mut TrapFrame) {
    let mut port: Port<u8> = Port::new(0x60);
    // SAFETY: 0x60 is the PS/2 controller's data port; reading it is how a keyboard IRQ is
    // acknowledged at the hardware level, and it's only ever read here.
    let scancode: u8 = unsafe { port.read() };

    // Real, externally-triggered timing jitter (a human keystroke, at whatever exact cycle count
    // it happened to land) -- feeds `sys/random.rs`'s persistent entropy pool. Unconditional, not
    // gated on how the scancode later decodes, so every keyboard IRQ contributes.
    crate::random::mix_entropy(scancode as u64);

    // Scoped so KEYBOARD's own lock is dropped before the possible `schedule()` call below --
    // holding it across a real context switch (which can run arbitrary other code, including a
    // *different* keyboard IRQ once this one's own EOI has gone out) would deadlock this
    // single-locked-at-all resource against itself.
    let must_reschedule = {
        let mut keyboard = KEYBOARD.lock();
        if let Ok(Some(key_event)) = keyboard.add_byte(scancode) {
            // Captured here, before `process_keyevent` below discards release information for
            // nearly every key -- see `console::keyevents`'s own doc comment.
            crate::console::keyevents::record_raw_key_event(&key_event);
            let code = key_event.code;
            match keyboard.process_keyevent(key_event) {
                Some(key) => dispatch_key(code, key),
                None => false,
            }
        } else {
            false
        }
    };

    unsafe {
        pic::notify_end_of_interrupt(InterruptIndex::Keyboard.as_u8());
    }

    // See `handle_decoded_key`'s own doc comment for why this can't just be an ordinary `iretq`
    // back into a process a Ctrl+C/Ctrl+Z just terminated/stopped. Same "EOI before schedule()"
    // ordering `timer_interrupt_handler`'s own ring-3 preemption already establishes.
    // Only when user code was interrupted: an interrupt that landed in the kernel -- notably the
    // scheduler's own idle loop, `wait_for_ready` -- must not call `schedule()` again from inside
    // it. That nested call would take the next runnable process and return into the idle loop,
    // which then halts with a process marked Running that never runs (found live: the shell
    // hung after Ctrl+D ended a `cat`). The idle loop picks up whatever became runnable itself.
    if must_reschedule && frame.from_user() {
        crate::process::scheduler::schedule();
    }
}

/// A USB keystroke's signal (or a serial console's, `request_reschedule`) stopped or killed the
/// current process: the timer interrupt, which polls the USB keyboard, reschedules if it
/// interrupted user code (see `keyboard_interrupt_handler` for why only then).
static KEY_RESCHEDULE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Console input from an interrupt with no frame to hand (`register_irq_handler`'s handlers, the
/// serial console's) stopped or killed the current process: the next timer tick reschedules.
pub(crate) fn request_reschedule() {
    KEY_RESCHEDULE.store(true, Ordering::Relaxed);
}

/// Feeds one synthesized PS/2 Scan Code Set 1 byte through the exact same decode pipeline a real
/// PS/2 IRQ uses (`KEYBOARD`'s `add_byte`/`process_keyevent`, then `handle_decoded_key`) -- the
/// integration point `drivers::usb::hid_keyboard` calls once per synthesized make/break byte
/// after diffing a HID boot-keyboard report against its previous one. Not itself inside a real
/// hardware IRQ (called from `drivers::usb::poll()`, in turn called once per timer tick), so
/// unlike `keyboard_interrupt_handler` it never touches the PIC.
pub(crate) fn feed_synthetic_scancode(byte: u8) {
    // Scoped so KEYBOARD's own lock is dropped before the possible `schedule()` call below -- see
    // `keyboard_interrupt_handler`'s own identical comment.
    let must_reschedule = {
        let mut keyboard = KEYBOARD.lock();
        if let Ok(Some(key_event)) = keyboard.add_byte(byte) {
            crate::console::keyevents::record_raw_key_event(&key_event);
            let code = key_event.code;
            match keyboard.process_keyevent(key_event) {
                Some(key) => dispatch_key(code, key),
                None => false,
            }
        } else {
            false
        }
    };
    // Left to the timer interrupt, which knows whether it interrupted user code.
    if must_reschedule {
        KEY_RESCHEDULE.store(true, Ordering::Relaxed);
    }
}
