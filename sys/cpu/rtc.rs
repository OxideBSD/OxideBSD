//! A minimal driver for the CMOS/MC146818 real-time clock -- the standard PC wall-clock chip,
//! battery-backed and running independently of anything this kernel does. See
//! <https://wiki.osdev.org/CMOS>. Read fresh on every `CLOCK_REALTIME` request
//! (`sys/syscall.rs`'s `sys_clock_gettime`) rather than cached at boot: the chip is always there
//! and reading it is cheap, so there's no drift/staleness tradeoff to make the way there would be
//! deriving wall-clock time from `src/pit.rs`'s tick count instead.
//!
//! Known simplifications: doesn't wait out an in-progress RTC update before reading (a real read
//! landing mid-tick can be off by up to a second, extremely rare and self-correcting on the next
//! call -- not worth the standard double-read-until-stable dance for a clock nothing here needs
//! sub-second wall-clock accuracy from) and assumes the 21st century (`year` is `2000 + CMOS
//! year`, no century register read). Sub-second resolution isn't offered at all --
//! `sys_clock_gettime`'s `CLOCK_REALTIME` always reports `tv_nsec = 0`.

use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use x86_64::instructions::port::Port;

const CMOS_INDEX: u16 = 0x70;
const CMOS_DATA: u16 = 0x71;

const REG_SECONDS: u8 = 0x00;
const REG_MINUTES: u8 = 0x02;
const REG_HOURS: u8 = 0x04;
const REG_DAY: u8 = 0x07;
const REG_MONTH: u8 = 0x08;
const REG_YEAR: u8 = 0x09;
/// Status Register B: bit 2 set means binary (not BCD) values; bit 1 set means 24-hour (not
/// 12-hour) mode.
const REG_STATUS_B: u8 = 0x0B;

fn cmos_read(register: u8) -> u8 {
    let mut index: Port<u8> = Port::new(CMOS_INDEX);
    let mut data: Port<u8> = Port::new(CMOS_DATA);
    unsafe {
        index.write(register);
        data.read()
    }
}

fn bcd_to_binary(value: u8) -> u8 {
    (value & 0x0F) + (value >> 4) * 10
}

/// The chip's current date/time as `(year, month, day, hour, minute, second)`, all in binary
/// (never raw BCD) regardless of which mode Status Register B reports.
fn read_datetime() -> (u32, u8, u8, u8, u8, u8) {
    let mut second = cmos_read(REG_SECONDS);
    let mut minute = cmos_read(REG_MINUTES);
    let mut hour = cmos_read(REG_HOURS);
    let mut day = cmos_read(REG_DAY);
    let mut month = cmos_read(REG_MONTH);
    let mut year = cmos_read(REG_YEAR);

    let status_b = cmos_read(REG_STATUS_B);
    let is_binary = status_b & 0x04 != 0;
    let is_24_hour = status_b & 0x02 != 0;

    if !is_binary {
        second = bcd_to_binary(second);
        minute = bcd_to_binary(minute);
        // The PM bit (0x80) sits alongside the BCD hour value even in 12-hour mode -- masked off
        // before converting, then folded back in below.
        hour = bcd_to_binary(hour & 0x7F) | (hour & 0x80);
        day = bcd_to_binary(day);
        month = bcd_to_binary(month);
        year = bcd_to_binary(year);
    }
    if !is_24_hour && hour & 0x80 != 0 {
        hour = ((hour & 0x7F) + 12) % 24;
    } else {
        hour &= 0x7F;
    }

    (2000 + year as u32, month, day, hour, minute, second)
}

/// Days since the Unix epoch (1970-01-01) for a given proleptic Gregorian civil date. Howard
/// Hinnant's well-known `days_from_civil` algorithm -- correct for any year representable in
/// `i64`, no leap-year branching needed.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let year_of_era = (y - era * 400) as u64;
    // March-based month index (Mar=0 .. Feb=11): Hinnant's `mp = (m + 9) % 12`. Was `+ 10` -- a
    // silent off-by-one that pushed *every* date forward by one month's length (30 days in
    // September, 31 in most others, and -337 for a February date), found when `ls -l` showed
    // "Oct 21" on Sep 21; BusyBox's own `date -u` in the guest agreed with `ls`, so the kernel
    // clock itself was wrong, not the formatters.
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index as u64 + 2) / 5 + day as u64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era as i64 - 719_468
}

/// The RTC's current reading as a Unix epoch timestamp (seconds).
pub fn unix_epoch_seconds() -> i64 {
    let (year, month, day, hour, minute, second) = read_datetime();
    let days = days_from_civil(year as i64, month as u32, day as u32);
    days * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64
}

/// Just the chip's current month (`1..=12`) -- cheap enough to read standalone (raw port I/O,
/// same as every other function here) without needing a full `unix_epoch_seconds`-style
/// timestamp. Safe to call before `crate::init` has run anything else: no heap/paging/interrupt
/// dependency, identical to `unix_epoch_seconds`'s own reasoning. The one real caller today is
/// `kernel_main.rs`'s boot-time seasonal greetings (Pride Month, the spooky month).
pub fn current_month() -> u8 {
    read_datetime().1
}

/// Exposed to `sys/modules/oxfs` (see `sys/module.rs`'s `resolve_external_symbol`) for real
/// `st_mtime`/`st_ctime` tracking (`write_inode_data`/`resize_inode_data`) -- a relocated module
/// can't call kernel functions directly, only through this hand-curated symbol table, the same
/// shape `oxidebsd_current_uid`/`_gid` already established for identity. Whole-second precision,
/// same tier `crate::fs::sysv_msg`'s own real `stime`/`rtime`/`ctime` already uses.
///
/// **Uses `unix_epoch_now_precise` (calibrated `ticks()`), not a fresh `unix_epoch_seconds()`
/// hardware read** -- found live chasing real disk-I/O slowness (see CLAUDE.md's bmake section):
/// oxfs calls this on *every* file write/touch for mtime/ctime/atime, and `unix_epoch_seconds()`
/// is a real, trapped CMOS port round-trip (`cmos_read`, 7+ separate `out`/`in` pairs) each time --
/// real, avoidable overhead under QEMU's TCG on a call this hot, when a calibrated-once, then
/// pure-arithmetic path already existed for exactly this (`sys_clock_gettime`'s own
/// `CLOCK_REALTIME` backend). Also a real *correctness* fix, not just speed: before this, a file's
/// `st_mtime` (fresh RTC read) and `time(NULL)`/`CLOCK_REALTIME` (calibrated ticks) could disagree
/// by however much the two independently-read clocks drift apart -- now both come from the same
/// calibrated source.
pub(crate) extern "C" fn oxidebsd_unix_time() -> i64 {
    unix_epoch_now_precise().0
}

/// Real, calibrated mapping between `interrupts::ticks()` and this chip's own wall-clock reading --
/// see `unix_epoch_now_precise`'s own doc comment for why a single calibration point beats reading
/// the RTC fresh on every call once real sub-second precision is needed. `spin::Mutex<Option<i64>>`,
/// not `spin::Once` -- lazily calibrated on first read same as before, but now also **re**-
/// calibrated by `set_unix_epoch` (real `clock_settime(CLOCK_REALTIME, ...)` support, see that
/// function's own doc comment), which a one-shot `Once` can't express.
static REALTIME_BASE_TICKS: spin::Mutex<Option<i64>> = spin::Mutex::new(None);

/// `machdep.wall_cmos_clock` (FreeBSD's name): the chip keeps local time, as Windows keeps it,
/// not UTC. rc(8) sets it from `/etc/wall_cmos_clock`, before `adjkerntz(8)` sets
/// `kern.utc_offset`; once both are known the clock is corrected by that offset (`correct`).
pub static WALL_CMOS_CLOCK: AtomicBool = AtomicBool::new(false);
/// Whether `kern.utc_offset` has been set this boot (0 is a real offset, so it can't tell).
static UTC_OFFSET_KNOWN: AtomicBool = AtomicBool::new(false);
/// Seconds the chip's reading is ahead of UTC, taken away at calibration: the offset in effect
/// when the correction was made, once; 0 for a chip keeping UTC.
static RTC_AHEAD: AtomicI64 = AtomicI64::new(0);
static CORRECTED: AtomicBool = AtomicBool::new(false);

/// After `machdep.wall_cmos_clock` or `kern.utc_offset` (minutes east, `offset`) is set: with
/// a chip keeping local time and the zone known, the clock is corrected once per boot by the
/// zone's offset then -- at calibration, or at once if it was calibrated already. A later offset
/// (daylight saving time, from cron's `adjkerntz`) changes nothing: the chip is read only at
/// calibration, and the time the kernel keeps is UTC either way. Whether the clock moved.
pub fn correct(offset_set: Option<i32>) -> bool {
    if offset_set.is_some() {
        UTC_OFFSET_KNOWN.store(true, Ordering::Relaxed);
    }
    if !WALL_CMOS_CLOCK.load(Ordering::Relaxed) || !UTC_OFFSET_KNOWN.load(Ordering::Relaxed) {
        return false;
    }
    let offset = offset_set.unwrap_or_else(|| crate::kern::kern_sysctl::UTC_OFFSET.load(Ordering::Relaxed));
    let mut guard = REALTIME_BASE_TICKS.lock();
    if CORRECTED.swap(true, Ordering::Relaxed) {
        return false;
    }
    let ahead = offset as i64 * 60;
    RTC_AHEAD.store(ahead, Ordering::Relaxed);
    match guard.as_mut() {
        Some(base) => {
            *base -= ahead * crate::cpu::pit::TIMER_HZ as i64;
            ahead != 0
        }
        None => false,
    }
}

fn realtime_base_ticks() -> i64 {
    let mut guard = REALTIME_BASE_TICKS.lock();
    match *guard {
        Some(base) => base,
        None => {
            let hz = crate::cpu::pit::TIMER_HZ as i64;
            let utc = unix_epoch_seconds() - RTC_AHEAD.load(Ordering::Relaxed);
            let base = utc * hz - crate::cpu::interrupts::ticks() as i64;
            *guard = Some(base);
            base
        }
    }
}

/// Real, sub-second-precision wall-clock time, as `(tv_sec, tv_nsec)` -- unlike
/// `unix_epoch_seconds` above (kept as-is, still used by SysV IPC's own `stime`/`rtime`/`ctime`,
/// which only ever need whole seconds), this backs `CLOCK_REALTIME` in `sys_clock_gettime`, which
/// real POSIX `nanosleep(2)` conformance tests genuinely check to sub-second precision. Found
/// live: `nanosleep/1-1.c`/`2-1.c` sleep for as little as a handful of nanoseconds and then expect
/// `clock_gettime` to observe *some* elapsed time -- a fixed `tv_nsec = 0` can never show that
/// unless the RTC's own 1 Hz second boundary happens to land inside the sleep by pure luck (it
/// almost never does), so both tests failed regardless of how correct `nanosleep`'s own real sleep
/// duration was.
///
/// Calibrates a fixed `ticks() -> real seconds` offset exactly once, lazily, on first call
/// (`base = unix_epoch_seconds() * TIMER_HZ - ticks()`), then derives every later reading purely
/// from `interrupts::ticks()` against that fixed base -- the same real, `TIMER_HZ`-cadence
/// technique `CLOCK_MONOTONIC` already uses, just shifted by a real wall-clock epoch instead of
/// starting at `0`. Deliberately *not* re-reading the RTC on every call the way `unix_epoch_seconds`
/// does: mixing a fresh RTC second-boundary read with a `ticks()`-derived sub-second offset that
/// isn't phase-locked to that same boundary would make `tv_sec`/`tv_nsec` disagree with each other
/// (a real, if usually brief, backward jump every time the two disagree) -- a single calibration
/// point avoids that by construction, at the honest cost of the RTC's own already-documented
/// "doesn't wait out an in-progress update" off-by-one-second risk applying once, at calibration
/// time, rather than on every read (a real improvement, not just a wash).
/// The time of boot (`ticks() == 0`) as `(seconds, microseconds)` since the epoch:
/// `kern.boottime`. Moves with `set_unix_epoch`, as the BSDs' boot time moves with the clock.
pub fn boot_time() -> (i64, i64) {
    let hz = crate::cpu::pit::TIMER_HZ as i64;
    let base = realtime_base_ticks();
    (base.div_euclid(hz), base.rem_euclid(hz) * 1_000_000 / hz)
}

pub fn unix_epoch_now_precise() -> (i64, i64) {
    let hz = crate::cpu::pit::TIMER_HZ as i64;
    let base = realtime_base_ticks();
    let total_ticks = crate::cpu::interrupts::ticks() as i64 + base;
    (total_ticks / hz, (total_ticks % hz) * 1_000_000_000 / hz)
}

/// Real `clock_settime(CLOCK_REALTIME, ...)` support -- recalibrates the base so a later
/// `unix_epoch_now_precise()` reads back `(sec, nsec)` immediately (real `clock_gettime`
/// round-trips). Closes the Open POSIX Test Suite pilot's `clock_settime/1-1.c` et al.
///
/// `PosixTimer::realtime_target` makes `interrupts::timer_interrupt_handler`'s own per-tick scan
/// compare against a live wall-clock reading instead of a tick count baked in at arm time -- a
/// real, live re-derivation rather than a cached value this function would otherwise have to hunt
/// down and shift. `process::timers::do_clock_nanosleep` is *not* similarly self-sufficient,
/// though it looks like it should be: its own recompute only runs after a blocked process already
/// wakes, which never happens on its own if this call moves the target *into the past* (nothing
/// here touches `ticks()`). The caller (`sys_clock_settime`) is responsible for the active nudge
/// that case needs -- see `process::timers::wake_realtime_sleepers_after_clock_change`'s own doc
/// comment.
pub fn set_unix_epoch(sec: i64, nsec: i64) {
    let hz = crate::cpu::pit::TIMER_HZ as i64;
    let now_ticks = crate::cpu::interrupts::ticks() as i64;
    let target_total_ticks = sec.saturating_mul(hz).saturating_add(nsec.saturating_mul(hz) / 1_000_000_000);
    *REALTIME_BASE_TICKS.lock() = Some(target_total_ticks.saturating_sub(now_ticks));
}

#[cfg(test)]
#[test_case]
fn test_days_from_civil_known_dates() {
    // Reference values from `date -u -d <date> +%s`, divided by 86400 -- one per shape of month
    // (the Jan/Feb year-shift, a leap day, a 30-day month, year end) so an off-by-one in the
    // month index can't hide behind a coincidence.
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2001, 9, 9), 11_574);
    assert_eq!(days_from_civil(2024, 2, 29), 19_782);
    assert_eq!(days_from_civil(2026, 1, 1), 20_454);
    assert_eq!(days_from_civil(2026, 9, 21), 20_717);
    assert_eq!(days_from_civil(2026, 12, 31), 20_818);
}
