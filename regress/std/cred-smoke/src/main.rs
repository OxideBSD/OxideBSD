//! Process credentials (`OxideBSD-doc/SUDO.md` §5.1), checked end to end by
//! `tests/cred_syscall_smoke.rs`. The kernel starts this as pid 1 (root); it is also seeded as
//! `/usr/tests/cred/cred-smoke`, which the steps below copy and run again in other roles:
//!
//! - `main` (pid 1, root): sets up files, then forks a child that becomes uid 1000 and checks the
//!   `set*id` rules, group permission, `kill` permission, a set-user-ID-root copy of this program
//!   (`suid`), a set-user-ID script (`script`), the clearing of set-ID bits by a write and by
//!   `chown`, a set-user-ID program on a `nosuid` mount, and `/proc/self/status`. Reports
//!   through `SYS_TEST_EXIT`. It also runs `privileged_operations`, the audit of what a user must be
//!   refused (clock, hostname, devices, mounts, other users' files, IPC, sysctl, /dev, /proc).

use std::ffi::CString;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::process::Command;

const SYS_TEST_EXIT: libc::c_long = 9999;
const SELF: &str = "/usr/tests/cred/cred-smoke";
const SUID: &str = "/tmp/cred-suid";
const SCRIPT: &str = "/tmp/cred-script";
const ROOT_ONLY: &str = "/tmp/cred-root-only";
const GROUP_FILE: &str = "/tmp/cred-group-20";
const USER_SUID: &str = "/tmp/cred-user-suid";
const USER: u32 = 1000;
const NOSUID_DIR: &str = "/tmp/cred-nosuid";
const NOSUID_PROG: &str = "/tmp/cred-nosuid/suid";
/// `nmount(2)`, OxideBSD's number.
const SYS_NMOUNT: libc::c_long = 584;

fn finish(pass: bool, why: &str) -> ! {
    println!("cred-smoke: {} {why}", if pass { "PASS" } else { "FAIL" });
    unsafe { libc::syscall(SYS_TEST_EXIT, if pass { 0 } else { 1 }) };
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// In a child: report a failure by exit status 1 (the parent prints nothing more useful).
fn check(ok: bool, why: &str) {
    if !ok {
        eprintln!("cred-smoke: FAIL {why}");
        std::process::exit(1);
    }
    println!("cred-smoke: ok: {why}");
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn res_uid() -> (u32, u32, u32) {
    let (mut r, mut e, mut s) = (0, 0, 0);
    unsafe { libc::getresuid(&mut r, &mut e, &mut s) };
    (r, e, s)
}

fn res_gid() -> (u32, u32, u32) {
    let (mut r, mut e, mut s) = (0, 0, 0);
    unsafe { libc::getresgid(&mut r, &mut e, &mut s) };
    (r, e, s)
}

fn access(path: &str, mode: libc::c_int, flags: libc::c_int) -> bool {
    let p = CString::new(path).unwrap();
    unsafe { libc::faccessat(libc::AT_FDCWD, p.as_ptr(), mode, flags) == 0 }
}

fn mode_of(path: &str) -> u32 {
    std::fs::metadata(path).map(|m| m.mode() & 0o7777).unwrap_or(0)
}

fn chown(path: &str, uid: u32, gid: u32) -> i32 {
    let p = CString::new(path).unwrap();
    if unsafe { libc::chown(p.as_ptr(), uid, gid) } == 0 { 0 } else { errno() }
}

fn copy_self(to: &str, mode: u32, uid: u32, gid: u32) {
    std::fs::copy(SELF, to).unwrap_or_else(|e| finish(false, &format!("copy to {to}: {e}")));
    if chown(to, uid, gid) != 0 {
        finish(false, &format!("chown {to}"));
    }
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Runs `cmd` and returns whether it exited 0.
fn ran_ok(mut cmd: Command) -> bool {
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

/// Mounts a tmpfs on `NOSUID_DIR` with `nosuid`, through `nmount(2)`.
fn mount_nosuid_tmpfs() {
    let pairs = ["fstype", "tmpfs", "fspath", NOSUID_DIR, "nosuid", ""];
    let strings: Vec<CString> = pairs.iter().map(|p| CString::new(*p).unwrap()).collect();
    let iov: Vec<libc::iovec> = strings
        .iter()
        .map(|s| libc::iovec { iov_base: s.as_ptr() as *mut _, iov_len: s.as_bytes_with_nul().len() })
        .collect();
    let r = unsafe { libc::syscall(SYS_NMOUNT, iov.as_ptr(), iov.len() as libc::c_uint, 0) };
    if r != 0 {
        finish(false, &format!("nmount nosuid tmpfs: {}", std::io::Error::last_os_error()));
    }
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    if !mounts.lines().any(|l| l.contains(NOSUID_DIR) && l.contains("nosuid")) {
        finish(false, &format!("/proc/mounts doesn't show nosuid: {mounts:?}"));
    }
}

/// `/proc/<pid>/stat`'s start time (field 22, clock ticks since boot).
fn start_time(pid: &str) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let rest = stat.rfind(')').map(|i| &stat[i + 1..]).unwrap_or("");
    // After the command: state is field 3, so field 22 is the 20th word.
    rest.split_whitespace().nth(19).and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// SUDO.md §5.2.2 and §5.3: `ttyname`, a real process start time, and Linux's `getrandom` number.
fn sudo_prerequisites() {
    let tty = CString::new("/dev/ttyv0").unwrap();
    let fd = unsafe { libc::open(tty.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
    if fd < 0 {
        finish(false, "open /dev/ttyv0");
    }
    let mut name = [0u8; 64];
    let r = unsafe { libc::ttyname_r(fd, name.as_mut_ptr().cast(), name.len()) };
    let got = std::ffi::CStr::from_bytes_until_nul(&name).map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
    if r != 0 || got != "/dev/ttyv0" {
        finish(false, &format!("ttyname_r: {r} {got:?}"));
    }
    println!("cred-smoke: ok: ttyname gives /dev/ttyv0");
    unsafe { libc::close(fd) };

    let mut buf = [0u8; 16];
    let n = unsafe { libc::syscall(318, buf.as_mut_ptr(), buf.len(), 0) };
    if n != 16 || buf == [0u8; 16] {
        finish(false, &format!("getrandom through 318 returned {n}"));
    }
    println!("cred-smoke: ok: getrandom at Linux's number");

    // close_range(2), with and without CLOSE_RANGE_CLOEXEC.
    let null = CString::new("/dev/null").unwrap();
    let (a, b) = unsafe { (libc::open(null.as_ptr(), libc::O_RDONLY), libc::open(null.as_ptr(), libc::O_RDONLY)) };
    let (lo, hi) = (a.min(b) as libc::c_uint, a.max(b) as libc::c_uint);
    let r = unsafe { libc::syscall(436, lo, hi, 4 as libc::c_uint) };
    let cloexec = unsafe { libc::fcntl(a, libc::F_GETFD) & libc::fcntl(b, libc::F_GETFD) & libc::FD_CLOEXEC };
    if r != 0 || cloexec == 0 {
        finish(false, &format!("close_range CLOEXEC returned {r}, FD_CLOEXEC {cloexec}"));
    }
    let r = unsafe { libc::syscall(436, lo, hi, 0 as libc::c_uint) };
    if r != 0 || unsafe { libc::fcntl(a, libc::F_GETFD) } != -1 {
        finish(false, &format!("close_range didn't close: {r}"));
    }
    println!("cred-smoke: ok: close_range");

    std::thread::sleep(std::time::Duration::from_millis(50));
    let parent = start_time("self");
    match unsafe { libc::fork() } {
        0 => {
            let me = start_time("self");
            std::process::exit(if me > 0 && me >= parent { 0 } else { 1 });
        }
        child => {
            let mut status = 0;
            unsafe { libc::waitpid(child, &mut status, 0) };
            if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
                finish(false, &format!("/proc start time: parent {parent}, child not later or zero"));
            }
        }
    }
    println!("cred-smoke: ok: /proc/<pid>/stat start time");
}

/// The unprivileged child (uid 1000, gid 1000, groups {20}).
// ---- privilege matrix (rc3 audit): what uid 1000 must NOT be able to do ---------------------------

const PM_ROOT_FILE: &str = "/tmp/pm-root-file";
const PM_SHM_KEY: libc::key_t = 0x5053_0001;
const PM_SEM_KEY: libc::key_t = 0x5053_0002;
const PM_MSG_KEY: libc::key_t = 0x5053_0003;
const PM_MQ_NAME: &str = "/pm-mq";

/// Findings of `privileged_operations`, collected so one run shows every hole, not the first.
struct Holes(Vec<String>);

impl Holes {
    /// `r` is a libc return value (-1 on failure, errno set): it must have failed with one of `want`.
    fn denied(&mut self, what: &str, r: i64, want: &[i32]) {
        let e = errno();
        if r != -1 {
            self.0.push(format!("{what}: succeeded (returned {r}), wanted one of errno {want:?}"));
        } else if !want.contains(&e) {
            self.0.push(format!("{what}: failed with errno {e}, wanted one of {want:?}"));
        } else {
            println!("cred-smoke: ok: {what}: denied (errno {e})");
        }
    }
    fn expect(&mut self, ok: bool, what: &str) {
        if ok {
            println!("cred-smoke: ok: {what}");
        } else {
            self.0.push(what.to_string());
        }
    }
}

/// Run as root before the fork: the objects a user must not be able to touch.
fn privileged_setup() {
    unsafe {
        let shm = libc::shmget(PM_SHM_KEY, 4096, libc::IPC_CREAT | 0o600);
        let sem = libc::semget(PM_SEM_KEY, 1, libc::IPC_CREAT | 0o600);
        let msg = libc::msgget(PM_MSG_KEY, libc::IPC_CREAT | 0o600);
        if shm < 0 || sem < 0 || msg < 0 {
            finish(false, &format!("root can't make SysV IPC objects: {shm} {sem} {msg} (errno {})", errno()));
        }
        let mq = CString::new(PM_MQ_NAME).unwrap();
        let q = libc::mq_open(mq.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600 as libc::mode_t, std::ptr::null::<libc::c_void>());
        if q < 0 {
            finish(false, &format!("root can't mq_open: errno {}", errno()));
        }
        libc::mq_close(q);
    }
    std::fs::write(PM_ROOT_FILE, b"root's").unwrap();
    std::fs::set_permissions(PM_ROOT_FILE, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// Mounts a tmpfs on `dir` through `nmount(2)`; the raw result.
fn nmount_tmpfs(dir: &str) -> i64 {
    let pairs = ["fstype", "tmpfs", "fspath", dir];
    let strings: Vec<CString> = pairs.iter().map(|p| CString::new(*p).unwrap()).collect();
    let iov: Vec<libc::iovec> = strings
        .iter()
        .map(|s| libc::iovec { iov_base: s.as_ptr() as *mut _, iov_len: s.as_bytes_with_nul().len() })
        .collect();
    unsafe { libc::syscall(SYS_NMOUNT, iov.as_ptr(), iov.len() as libc::c_uint, 0) as i64 }
}

/// As uid 1000: everything a program without privilege must be refused. Every hole is listed at the end.
fn privileged_operations() {
    let mut h = Holes(Vec::new());
    let (eperm, eacces) = (libc::EPERM, libc::EACCES);
    let cstr = |s: &str| CString::new(s).unwrap();

    unsafe {
        // The machine's identity and clock.
        h.denied("sethostname", libc::sethostname(c"pm".as_ptr(), 2) as i64, &[eperm]);
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut now);
        h.denied("clock_settime(CLOCK_REALTIME)", libc::clock_settime(libc::CLOCK_REALTIME, &now) as i64, &[eperm]);
        h.denied("clock_settime(CLOCK_PROCESS_CPUTIME_ID)", libc::clock_settime(libc::CLOCK_PROCESS_CPUTIME_ID, &now) as i64, &[eperm]);
        h.denied("reboot", libc::reboot(0x0123_4567) as i64, &[eperm]);

        // Devices, mounts, the root.
        let dev = libc::makedev(1, 3);
        let chr = cstr("/tmp/pm-chr");
        h.denied("mknod character device", libc::mknod(chr.as_ptr(), libc::S_IFCHR | 0o666, dev) as i64, &[eperm]);
        let blk = cstr("/tmp/pm-blk");
        h.denied("mknod block device", libc::mknod(blk.as_ptr(), libc::S_IFBLK | 0o666, libc::makedev(8, 0)) as i64, &[eperm]);
        let fifo = cstr("/tmp/pm-fifo");
        h.expect(libc::mknod(fifo.as_ptr(), libc::S_IFIFO | 0o600, 0) == 0, "mknod of a FIFO needs no privilege");
        libc::unlink(fifo.as_ptr());
        h.denied("chroot", libc::chroot(cstr("/tmp").as_ptr()) as i64, &[eperm]);
        let dir = "/tmp/pm-mnt";
        let _ = std::fs::create_dir_all(dir);
        h.denied("nmount", nmount_tmpfs(dir), &[eperm]);
        h.denied("unmount /", libc::syscall(176, cstr("/").as_ptr(), 1u64, 0u64) as i64, &[eperm]);

        // Scheduling and resources of other processes.
        h.denied("setpriority(-10)", libc::setpriority(libc::PRIO_PROCESS, 0, -10) as i64, &[eperm, eacces]);
        h.denied("setpriority on pid 1", libc::setpriority(libc::PRIO_PROCESS, 1, 5) as i64, &[eperm, eacces, libc::ESRCH]);
        let mut param: libc::sched_param = std::mem::zeroed();
        param.sched_priority = 10;
        h.denied("sched_setscheduler(SCHED_FIFO)", libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) as i64, &[eperm]);
        h.denied("sched_setscheduler(pid 1)", libc::sched_setscheduler(1, libc::SCHED_OTHER, &std::mem::zeroed::<libc::sched_param>()) as i64, &[eperm, libc::ESRCH]);
        let lim = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        h.denied("prlimit on pid 1", libc::prlimit(1, libc::RLIMIT_NOFILE, &lim, std::ptr::null_mut()) as i64, &[eperm, libc::ESRCH, eacces]);
        let mut cur = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::getrlimit(libc::RLIMIT_CORE, &mut cur);
        if cur.rlim_max != libc::RLIM_INFINITY {
            let raise = libc::rlimit { rlim_cur: cur.rlim_cur, rlim_max: cur.rlim_max + 1 };
            h.denied("raise a hard limit", libc::setrlimit(libc::RLIMIT_CORE, &raise) as i64, &[eperm]);
        }
        h.denied("kill(1, SIGKILL)", libc::kill(1, libc::SIGKILL) as i64, &[eperm]);
        h.denied("setpgid(1)", libc::setpgid(1, 1) as i64, &[eperm, libc::ESRCH, libc::EACCES]);

        // Root's file in a sticky directory: the owner of the directory entry is not the caller.
        let rf = cstr(PM_ROOT_FILE);
        h.denied("unlink of root's file in /tmp", libc::unlink(rf.as_ptr()) as i64, &[eperm, eacces]);
        let renamed = cstr("/tmp/pm-renamed");
        h.denied("rename of root's file in /tmp", libc::rename(rf.as_ptr(), renamed.as_ptr()) as i64, &[eperm, eacces]);
        h.denied("chmod of root's file", libc::chmod(rf.as_ptr(), 0o777) as i64, &[eperm]);
        h.denied("chown of root's file", libc::chown(rf.as_ptr(), USER, USER) as i64, &[eperm]);
        let times = [libc::timespec { tv_sec: 1, tv_nsec: 0 }, libc::timespec { tv_sec: 1, tv_nsec: 0 }];
        h.denied("utimensat of root's file", libc::utimensat(libc::AT_FDCWD, rf.as_ptr(), times.as_ptr(), 0) as i64, &[eperm, eacces]);
        h.denied("open root's file for writing", libc::open(rf.as_ptr(), libc::O_WRONLY) as i64, &[eacces]);
        // (A hard link to another user's file is allowed: FreeBSD, NetBSD and OpenBSD all do.)

        // Ports below 1024.
        let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as _;
        sa.sin_port = 80u16.to_be();
        h.denied("bind to port 80", libc::bind(s, (&sa as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as _) as i64, &[eacces, eperm]);
        libc::close(s);

        // SysV and POSIX IPC that root made with mode 0600.
        let shm = libc::shmget(PM_SHM_KEY, 4096, 0);
        h.denied("shmget of root's 0600 segment", shm as i64, &[eacces]);
        h.denied("semget of root's 0600 set", libc::semget(PM_SEM_KEY, 1, 0) as i64, &[eacces]);
        h.denied("msgget of root's 0600 queue", libc::msgget(PM_MSG_KEY, 0) as i64, &[eacces]);
        h.denied("mq_open of root's 0600 queue", libc::mq_open(cstr(PM_MQ_NAME).as_ptr(), libc::O_RDWR) as i64, &[eacces]);
    }

    // sysctl: no OID is writable without privilege.
    let all = Command::new("/sbin/sysctl").arg("-a").output();
    let mut tried = 0;
    let mut wrote = Vec::new();
    if let Ok(out) = all {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Some((name, value)) = line.split_once(": ").or_else(|| line.split_once('=')) else { continue };
            let (name, value) = (name.trim(), value.trim());
            if name.is_empty() || value.contains('\n') {
                continue;
            }
            tried += 1;
            let st = Command::new("/sbin/sysctl").arg(format!("{name}={value}")).output();
            if st.map(|o| o.status.success()).unwrap_or(false) {
                wrote.push(name.to_string());
            }
        }
    }
    h.expect(tried > 20, &format!("sysctl -a listed {tried} OIDs"));
    h.expect(wrote.is_empty(), &format!("no sysctl is writable without privilege (writable: {wrote:?})"));

    // Device nodes: the ones a user may open, against the ones it may.
    let allowed_dev = ["null", "zero", "random", "urandom", "tty", "ptmx", "fb0", "full", "stdin", "stdout", "stderr"];
    let mut open_nodes = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/dev") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if std::fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(true) {
                continue;
            }
            for (acc, tag) in [(libc::O_RDONLY, "r"), (libc::O_RDWR, "rw")] {
                let c = CString::new(path.to_string_lossy().as_bytes()).unwrap();
                let fd = unsafe { libc::open(c.as_ptr(), acc | libc::O_NONBLOCK | libc::O_NOCTTY) };
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                    if !allowed_dev.contains(&name.as_str()) {
                        open_nodes.push(format!("{name}({tag})"));
                    }
                }
            }
        }
    }
    h.expect(open_nodes.is_empty(), &format!("no device node outside the public set opens for uid 1000 (open: {open_nodes:?})"));

    // Another user's /proc entries: what `ps` needs stays readable; the layout of its address space,
    // its environment and its descriptors don't.
    for f in ["status", "stat", "cmdline"] {
        h.expect(std::fs::read(format!("/proc/1/{f}")).is_ok(), &format!("/proc/1/{f} is readable by everyone"));
    }
    for f in ["environ", "maps", "map"] {
        let r = std::fs::read(format!("/proc/1/{f}"));
        h.expect(r.is_err(), &format!("/proc/1/{f} is closed to another user (read gave {:?})", r.as_ref().map(|v| v.len())));
    }
    let fds = std::fs::read_dir("/proc/1/fd").map(|d| d.count()).unwrap_or(0);
    h.expect(fds == 0, &format!("/proc/1/fd lists nothing to another user ({fds} entries)"));
    h.expect(std::fs::read_link("/proc/1/fd/0").is_err(), "/proc/1/fd/0 can't be followed by another user");
    h.expect(std::fs::read("/proc/self/maps").map(|v| !v.is_empty()).unwrap_or(false), "a process reads its own /proc/self/maps");
    h.expect(std::fs::read_dir("/proc/self/fd").map(|d| d.count() > 0).unwrap_or(false), "a process lists its own /proc/self/fd");
    let mut proc_writable = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc/1") {
        for e in rd.flatten() {
            let c = CString::new(e.path().to_string_lossy().as_bytes()).unwrap();
            let fd = unsafe { libc::open(c.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
            if fd >= 0 {
                unsafe { libc::close(fd) };
                proc_writable.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    h.expect(proc_writable.is_empty(), &format!("root's /proc entries can't be opened for writing (open: {proc_writable:?})"));

    if !h.0.is_empty() {
        for hole in &h.0 {
            eprintln!("cred-smoke: PRIVILEGE HOLE: {hole}");
        }
        check(false, &format!("{} privileged operation(s) allowed or misreported (listed above)", h.0.len()));
    }
}

fn as_user() -> ! {
    unsafe {
        let groups = [20u32];
        check(libc::setgroups(1, groups.as_ptr()) == 0, "root may setgroups");
        check(libc::setresgid(USER, USER, USER) == 0, "root may setresgid");
        check(libc::setresuid(USER, USER, USER) == 0, "root may setresuid");
    }
    check(res_uid() == (USER, USER, USER), "getresuid after dropping root");
    check(res_gid() == (USER, USER, USER), "getresgid after dropping root");
    let mut list = [0u32; 8];
    let n = unsafe { libc::getgroups(8, list.as_mut_ptr()) };
    check(n == 1 && list[0] == 20, "getgroups returns the supplementary group");
    check(unsafe { libc::getgroups(0, std::ptr::null_mut()) } == 1, "getgroups(0) counts");

    // No way back to root.
    check(unsafe { libc::setuid(0) } == -1 && errno() == libc::EPERM, "setuid(0) without privilege is EPERM");
    check(unsafe { libc::seteuid(0) } == -1 && errno() == libc::EPERM, "seteuid(0) without privilege is EPERM");
    check(unsafe { libc::setresuid(0, 0, 0) } == -1 && errno() == libc::EPERM, "setresuid(0) is EPERM");
    check(unsafe { libc::setgroups(0, std::ptr::null()) } == -1 && errno() == libc::EPERM, "setgroups needs privilege");
    check(unsafe { libc::setuid(USER) } == 0, "setuid to one's own uid");
    check(unsafe { libc::kill(1, 0) } == -1 && errno() == libc::EPERM, "kill of a root process is EPERM");

    // Files: group permission through a supplementary group; access(2) uses the real IDs.
    check(std::fs::read(GROUP_FILE).is_ok(), "read through supplementary group 20");
    check(std::fs::read(ROOT_ONLY).is_err(), "a root-only file stays closed");

    // chown by an owner: the group to one it is in, never the owner; set-ID bits cleared.
    check(chown(USER_SUID, u32::MAX, 0) == libc::EPERM, "owner can't chown to a group it isn't in");
    check(chown(USER_SUID, 0, u32::MAX) == libc::EPERM, "owner can't give the file away");
    check(mode_of(USER_SUID) & 0o4000 != 0, "set-user-ID bit before the write");
    std::fs::OpenOptions::new().append(true).open(USER_SUID).and_then(|mut f| {
        use std::io::Write;
        f.write_all(b"x")
    }).unwrap_or_else(|e| { check(false, &format!("write {USER_SUID}: {e}")); });
    check(mode_of(USER_SUID) & 0o6000 == 0, "a write by non-root clears the set-ID bits");
    std::fs::set_permissions(USER_SUID, std::fs::Permissions::from_mode(0o6755)).unwrap();
    check(chown(USER_SUID, u32::MAX, 20) == 0, "owner may chown to a group it is in");
    check(mode_of(USER_SUID) & 0o6000 == 0, "chown by non-root clears the set-ID bits");

    // /proc/self/status.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    check(status.contains("Uid:\t1000\t1000\t1000\t1000"), "/proc/self/status Uid line");
    check(status.contains("Groups: 20"), "/proc/self/status Groups line");

    // What a program without privilege must be refused (the rc3 audit).
    privileged_operations();

    // A set-user-ID-root program, and a set-user-ID script.
    let mut suid = Command::new(SUID);
    suid.arg0(SUID).arg("suid");
    check(ran_ok(suid), "set-user-ID-root program (see its checks above)");
    let mut script = Command::new(SCRIPT);
    script.arg0(SCRIPT);
    check(ran_ok(script), "set-user-ID script runs without privilege");
    let mut nosuid = Command::new(NOSUID_PROG);
    nosuid.arg0(NOSUID_PROG).arg("nosuid");
    check(ran_ok(nosuid), "set-user-ID program on a nosuid mount runs without privilege");
    std::process::exit(0);
}

/// Run from `as_user` through the set-user-ID-root copy.
fn suid() -> ! {
    check(res_uid() == (USER, 0, 0), "set-user-ID exec: real 1000, effective and saved 0");
    check(unsafe { libc::getauxval(libc::AT_SECURE) } == 1, "AT_SECURE is 1");
    check(!access(ROOT_ONLY, libc::R_OK, 0), "access(2) uses the real uid");
    check(access(ROOT_ONLY, libc::R_OK, libc::AT_EACCESS), "faccessat(AT_EACCESS) uses the effective uid");
    check(std::fs::read(ROOT_ONLY).is_ok(), "open uses the effective uid");
    check(unsafe { libc::seteuid(USER) } == 0, "drop to the real uid");
    check(res_uid() == (USER, USER, 0), "seteuid keeps the saved uid");
    check(unsafe { libc::seteuid(0) } == 0, "regain root from the saved uid");
    check(unsafe { libc::setreuid(u32::MAX, USER) } == 0, "setreuid(-1, 1000)");
    check(res_uid() == (USER, USER, 0), "setreuid to the real uid keeps the saved uid (FreeBSD)");
    check(unsafe { libc::seteuid(0) } == 0, "so root can still be regained");
    check(unsafe { libc::setreuid(USER, USER) } == 0, "setreuid(1000, 1000)");
    check(res_uid() == (USER, USER, USER), "setting the real uid sets the saved uid too");
    check(unsafe { libc::seteuid(0) } == -1, "root can't be regained after that");
    std::process::exit(0);
}

/// Run as `cred-smoke script <path>` by the set-user-ID script's `#!` line.
fn script() -> ! {
    check(res_uid() == (USER, USER, USER), "the script's set-user-ID bit is ignored");
    check(unsafe { libc::getauxval(libc::AT_SECURE) } == 0, "AT_SECURE is 0 for a plain exec");
    std::process::exit(0);
}

/// `tests/sudo_syscall_smoke.rs` (pid 1, root): as `user` (uid 1000, in `wheel`), sudo-rs's
/// `sudo` and `su` with the passwords on standard input (`OxideBSD-doc/SUDO.md` §7).
fn sudo_test() -> ! {
    use std::io::Write;
    use std::process::Stdio;
    if std::process::id() != 1 {
        finish(false, "not started as pid 1");
    }
    match unsafe { libc::fork() } {
        0 => {
            unsafe {
                let groups = [USER, 10];
                check(libc::setgroups(2, groups.as_ptr()) == 0, "setgroups user, wheel");
                check(libc::setresgid(USER, USER, USER) == 0, "become gid 1000");
                check(libc::setresuid(USER, USER, USER) == 0, "become uid 1000");
            }
            // Runs `argv` with `input` on its standard input; its output and exit status.
            let run = |argv: &[&str], input: &str| -> (String, bool) {
                let mut child = Command::new(argv[0])
                    .args(&argv[1..])
                    .env_clear()
                    .env("PATH", "/sbin:/bin:/usr/sbin:/usr/bin")
                    .env("HOME", "/home/user")
                    .env("USER", "user")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap_or_else(|e| { check(false, &format!("{}: {e}", argv[0])); unreachable!() });
                let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
                let out = child.wait_with_output().unwrap();
                (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.success())
            };
            let (out, ok) = run(&["/usr/bin/sudo", "-S", SELF, "whoami"], "user\n");
            check(ok && out.trim_end().ends_with("ids 0 0 0"), &format!("sudo -S runs a command as root ({out:?})"));
            let (out, ok) = run(&["/usr/bin/sudo", "-n", SELF, "whoami"], "");
            check(ok && out.trim_end().ends_with("ids 0 0 0"), &format!("a second sudo needs no password (session record) ({out:?})"));
            let (_, ok) = run(&["/usr/bin/sudo", "-k", "-S", SELF, "whoami"], "wrong\n");
            check(!ok, "sudo refuses a wrong password");
            let cmd = format!("{SELF} whoami");
            let (out, ok) = run(&["/usr/bin/su", "-c", &cmd, "root"], "root\n");
            check(ok && out.trim_end().ends_with("ids 0 0 0"), &format!("su -c with root's password ({out:?})"));
            std::process::exit(0);
        }
        child => {
            let mut status = 0;
            unsafe { libc::waitpid(child, &mut status, 0) };
            finish(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "sudo and su");
        }
    }
}

fn main() {
    let role = std::env::args().nth(1).unwrap_or_default();
    match role.as_str() {
        "sudo-test" => sudo_test(),
        "whoami" => {
            let (r, e, s) = res_uid();
            println!("ids {r} {e} {s}");
            std::process::exit(0);
        }
        "suid" => suid(),
        "script" => script(),
        "nosuid" => {
            check(res_uid() == (USER, USER, USER), "nosuid: the set-user-ID bit is ignored");
            std::process::exit(0);
        }
        _ => {}
    }
    if std::process::id() != 1 {
        finish(false, "not started as pid 1");
    }
    if res_uid() != (0, 0, 0) || res_gid() != (0, 0, 0) {
        finish(false, "pid 1 isn't root");
    }
    let _ = std::fs::create_dir_all("/tmp");
    copy_self(SUID, 0o4755, 0, 0);
    copy_self(USER_SUID, 0o4755, USER, USER);
    std::fs::write(SCRIPT, format!("#!{SELF} script\n")).unwrap();
    if chown(SCRIPT, 0, 0) != 0 {
        finish(false, "chown script");
    }
    std::fs::set_permissions(SCRIPT, std::fs::Permissions::from_mode(0o4755)).unwrap();
    std::fs::write(ROOT_ONLY, b"secret").unwrap();
    std::fs::set_permissions(ROOT_ONLY, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(GROUP_FILE, b"group").unwrap();
    if chown(GROUP_FILE, 0, 20) != 0 {
        finish(false, "chown group file");
    }
    std::fs::set_permissions(GROUP_FILE, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::create_dir_all(NOSUID_DIR).unwrap();
    mount_nosuid_tmpfs();
    copy_self(NOSUID_PROG, 0o4755, 0, 0);
    if mode_of(SUID) != 0o4755 {
        finish(false, &format!("chmod 4755 gave {:o}", mode_of(SUID)));
    }

    sudo_prerequisites();
    privileged_setup();

    match unsafe { libc::fork() } {
        0 => as_user(),
        -1 => finish(false, "fork"),
        child => {
            let mut status = 0;
            unsafe { libc::waitpid(child, &mut status, 0) };
            let ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
            finish(ok, "credentials, set-user-ID exec, access(2), chown and groups");
        }
    }
}
