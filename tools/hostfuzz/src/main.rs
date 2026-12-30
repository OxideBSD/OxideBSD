//! Host-side mutation fuzzer for the parsers OxideBSD's kernel and userland share (the on-disk
//! formats: partition tables, oxfs, FAT, ISO 9660; the text formats: fstab, passwd, group, ttys,
//! crontab, mtree, termcap-style capabilities, syslog; certificates; regexes; EFI device paths; the
//! DHCP and tar parsers; the USB configuration descriptor walkers, copied out of the kernel's sources
//! by build.rs). DNS replies (musl's parser, C) have their own driver: `dns/run.sh`.
//!
//! No cargo-fuzz here: a seeded xorshift mutates hand-written seeds (bit flips, byte
//! replacement, insertion, deletion, splices, interesting integers) and calls each target under
//! `catch_unwind`; a watchdog thread aborts on a call that takes longer than `HANG_SECS`. Fixed
//! seed, so a run repeats. A failing input is written to `$HOSTFUZZ_OUT` (default `./findings`).
//!
//! Build from outside the repo (the repo's `.cargo/config.toml` forces the OxideBSD target and
//! build-std, which a host tool can't use; cargo reads config from the working directory):
//!
//!     cd /tmp && RUSTC_BOOTSTRAP=1 cargo build --release --manifest-path <repo>/tools/hostfuzz/Cargo.toml --target-dir /tmp/hostfuzz-target
//!     cd <repo>/tools/hostfuzz && /tmp/hostfuzz-target/release/hostfuzz [target|all] [iterations] [seed]
//!
//! (Run from `tools/hostfuzz`: the oxdoc seeds are read from `../../share/man`.)

use std::cell::Cell;
use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[allow(dead_code)]
mod dhcp;
#[allow(dead_code)]
mod tarfmt;
/// The kernel's own USB descriptor parsers, copied out of sys/drivers/usb by build.rs.
#[allow(dead_code)]
mod usbparse {
    include!(concat!(env!("OUT_DIR"), "/usb_parsers.rs"));
}

const HANG_SECS: u64 = 10;
static CALL_STARTED_MS: AtomicU64 = AtomicU64::new(0);
static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

const INTERESTING: &[&[u8]] = &[
    &[0x00],
    &[0xff],
    &[0x7f],
    &[0x80],
    &[0xff, 0xff],
    &[0xff, 0xff, 0xff, 0xff],
    &[0x00, 0x00, 0x00, 0x80],
    &[0xff, 0xff, 0xff, 0x7f],
    &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
    b"\n",
    b"\\",
    b":",
    b"*",
    b"[",
    b"]",
    b"(",
    b")",
    b"{",
    b"}",
    b"\0",
    b"%",
    b"=",
    b"\xff\xfe",
    b"\xc3\x28",
    b"99999999999999999999",
    b"-1",
];

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut v = seeds[rng.below(seeds.len())].clone();
    for _ in 0..1 + rng.below(6) {
        match rng.below(8) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            2 => {
                let i = rng.below(v.len() + 1);
                v.insert(i, rng.next() as u8);
            }
            3 if !v.is_empty() => {
                let i = rng.below(v.len());
                v.remove(i);
            }
            4 => {
                let tok = INTERESTING[rng.below(INTERESTING.len())];
                if !v.is_empty() && rng.below(2) == 0 {
                    let i = rng.below(v.len());
                    for (k, b) in tok.iter().enumerate() {
                        if i + k < v.len() {
                            v[i + k] = *b;
                        }
                    }
                } else {
                    let i = rng.below(v.len() + 1);
                    for (k, b) in tok.iter().enumerate() {
                        v.insert(i + k, *b);
                    }
                }
            }
            5 if v.len() > 2 => {
                // Duplicate a chunk.
                let a = rng.below(v.len());
                let b = a + rng.below((v.len() - a).min(64));
                let chunk: Vec<u8> = v[a..b].to_vec();
                let at = rng.below(v.len() + 1);
                for (k, c) in chunk.iter().enumerate() {
                    v.insert(at + k, *c);
                }
            }
            6 if v.len() > 2 => {
                // Truncate.
                let n = rng.below(v.len());
                v.truncate(n.max(1));
            }
            _ => {
                // Splice with another seed.
                let o = &seeds[rng.below(seeds.len())];
                if !o.is_empty() {
                    let a = rng.below(o.len());
                    let b = a + rng.below((o.len() - a).min(128));
                    let at = rng.below(v.len() + 1);
                    for (k, c) in o[a..b].iter().enumerate() {
                        v.insert(at + k, *c);
                    }
                }
            }
        }
        if v.len() > 1 << 20 {
            v.truncate(1 << 20);
        }
    }
    v
}

fn s(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

type Target = (&'static str, fn() -> Vec<Vec<u8>>, fn(&[u8]));

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// ---- targets ----

fn t_part(b: &[u8]) {
    if b.len() < 16 {
        return;
    }
    let ss = [512u32, 1024, 2048, 4096, 513, 0][(b[0] % 6) as usize];
    let sectors = u64::from_le_bytes(b[1..9].try_into().unwrap()) >> (b[9] % 64);
    let body = &b[10..];
    let split = (b[10 % b.len()] as usize * body.len()) / 256;
    let (head, tail) = body.split_at(split.min(body.len()));
    if let Some(t) = part::parse(head, tail, ss, sectors) {
        let _ = format!("{:?}", t);
    }
    let _ = part::parse(body, &[], ss, sectors);
    let _ = part::parse_guid(&text(b));
}
fn seeds_part() -> Vec<Vec<u8>> {
    let mut mbr = vec![0u8; 1024 + 16];
    mbr[0] = 0;
    mbr[9] = 20;
    mbr[10 + 510] = 0x55;
    mbr[10 + 511] = 0xaa;
    mbr[10 + 446 + 4] = 0xee;
    mbr[10 + 446 + 8..10 + 446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[10 + 446 + 12..10 + 446 + 16].copy_from_slice(&0xffffu32.to_le_bytes());
    let mut gpt = mbr.clone();
    gpt.resize(10 + 512 * 40, 0);
    gpt[10 + 512..10 + 520].copy_from_slice(b"EFI PART");
    gpt[10 + 520..10 + 524].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    gpt[10 + 524..10 + 528].copy_from_slice(&92u32.to_le_bytes());
    vec![mbr, gpt]
}

fn t_cd9660(b: &[u8]) {
    use cd9660_format as c;
    let _ = c::descriptor(b);
    for (_, r) in c::records(b) {
        let _ = c::plain_name(r.name);
        let _ = c::joliet_name(r.name);
        let mut rr = c::RockRidge::default();
        rr.parse(r.system_use);
        rr.parse(b);
    }
    if b.len() >= 17 {
        let _ = c::time7(b);
        let _ = c::time17(b);
    }
}
fn seeds_cd9660() -> Vec<Vec<u8>> {
    let mut rec = vec![0u8; 34 + 8];
    rec[0] = 42;
    rec[2..6].copy_from_slice(&5u32.to_le_bytes());
    rec[10..14].copy_from_slice(&2048u32.to_le_bytes());
    rec[32] = 1;
    rec[33] = b'A';
    let mut vd = vec![0u8; 2048];
    vd[0] = 1;
    vd[1..6].copy_from_slice(b"CD001");
    vd[156..156 + 34].copy_from_slice(&rec[..34]);
    let su = b"RRIP\x04\x01NM\x08\x01\x00abcPX\x2c\x01".to_vec();
    let mut r2 = rec.clone();
    r2.extend_from_slice(&su);
    r2[0] = r2.len() as u8;
    vec![vd, rec, r2]
}

fn t_oxfs(b: &[u8]) {
    use oxfs_format as o;
    if b.len() >= o::BLOCK_SIZE {
        let mut blk = [0u8; o::BLOCK_SIZE];
        blk.copy_from_slice(&b[..o::BLOCK_SIZE]);
        let _ = o::Superblock::decode(&blk);
        for idx in [0usize, 1, 7, 100, 1000, usize::MAX / 2] {
            if idx < 64 {
                if o::dir_record_used(&blk, idx) {
                    let _ = o::dir_record_name(&blk, idx);
                    let _ = o::dir_record_inode(&blk, idx);
                }
            }
        }
    }
    // `unpack_inode` takes one inode slot (`INODE_STRIDE` bytes): shorter input is the caller's bug.
    let mut slot = [0u8; o::INODE_STRIDE];
    let n = b.len().min(o::INODE_STRIDE);
    slot[..n].copy_from_slice(&b[..n]);
    let ino = o::unpack_inode(&slot);
    let mut out = [0u8; o::INODE_STRIDE];
    o::pack_inode(&ino, &mut out);
}
fn seeds_oxfs() -> Vec<Vec<u8>> {
    let mut v = vec![0u8; 4096];
    v[..8].copy_from_slice(b"OXFS\0\0\0\0");
    vec![v, vec![0u8; 512], vec![0xffu8; 4096]]
}

fn t_msdos(b: &[u8]) {
    use msdosfs_format as m;
    let _ = m::Bpb::read_boot_sector(b);
    if b.len() >= 32 {
        let e = m::DirEntry::read(b);
        let _ = format!("{:?}", e.name);
        let mut out = [0u16; m::LFN_CHARS];
        let _ = m::read_lfn_entry(b, &mut out);
    }
    if let Some(cp) = m::codepage::Codepage::parse(b) {
        let mut at = 0;
        while at < b.len() {
            let before = at;
            let _ = cp.decode(b, &mut at);
            if at <= before {
                break;
            }
        }
        let mut o = [0u8; 2];
        for c in text(b).chars().take(64) {
            let _ = cp.encode(c, &mut o);
        }
    }
    let _ = m::codepage::parse_text(&text(b), |_, _| {}, |_| {});
    for kind in [m::FatType::Fat12, m::FatType::Fat16, m::FatType::Fat32] {
        if b.len() >= 8 {
            let _ = m::fat::get(kind, (b[0] as u32) % 8, b);
        }
    }
}
fn seeds_msdos() -> Vec<Vec<u8>> {
    let bpb = msdosfs_format::Bpb::fat32(1 << 20, 8, 0x1234, *b"OXIDE      ").unwrap();
    let mut sec = vec![0u8; 512];
    bpb.write_boot_sector(&mut sec).unwrap();
    vec![sec, s("# codepage\n0x80 0x00c7\n0x81 0x00fc\n"), vec![0x41, b'A', 0, b'B', 0, 0x0f, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]
}

fn t_mtree(b: &[u8]) {
    let t = text(b);
    let _ = mtree::Spec::parse(&t);
    let _ = mtree::Spec::parse_lenient(&t);
    if let Some(v) = mtree::unvis(&t) {
        let _ = mtree::vis(&v);
    }
    let _ = mtree::vis(b);
}
fn seeds_mtree() -> Vec<Vec<u8>> {
    vec![s("/set type=file uid=0 gid=0 mode=0644\n. type=dir mode=0755\n    bin type=dir mode=0755\n    ls mode=0755 size=100 sha256=abcd\n    ..\n..\n"), s("a\\040b type=link link=x\\ny\n")]
}

fn t_getcap(b: &[u8]) {
    let t = text(b);
    let db = getcap::Db::parse(&t);
    let names: Vec<String> = db.names().map(String::from).collect();
    for n in names.iter().take(16) {
        if let Some(e) = db.get(n) {
            for c in e.cap_names().take(32).map(String::from).collect::<Vec<_>>() {
                let _ = (e.flag(&c), e.num(&c), e.string(&c), e.has(&c));
            }
        }
    }
    let class = logincap::Class::from_text(&t, "default");
    let _ = (class.string("path"), class.flag("x"), class.number("n", 5), class.size("cputime"), class.time("t"));
    let _ = class.path("/home/u");
    let _ = class.environment("u", "/home/u");
    let _ = logincap::parse_size(&t);
    let _ = logincap::parse_time(&t);
}
fn seeds_getcap() -> Vec<Vec<u8>> {
    vec![s("default:\\\n\t:path=/bin /usr/bin:\\\n\t:cputime=infinity:umask=022:tc=base:\nbase|Base class:\\\n\t:datasize=64M:openfiles=256:setenv=A=b,C=d:\n"), s("a|b|c:x:y#4:z=\\072:tc=a:\n")]
}

fn t_cert(b: &[u8]) {
    use libcertstore as c;
    let _ = c::name::subject_hash(b);
    let _ = c::name::subject_display(b);
    let _ = c::name::name_hash(b);
    let _ = c::pem::decode_all(b);
    let _ = c::certdata::parse(&text(b));
    let _ = c::sha1::sha1(b);
    let _ = c::pem::encode(b);
}
fn seeds_cert() -> Vec<Vec<u8>> {
    vec![
        s("-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END CERTIFICATE-----\n"),
        vec![0x30, 0x1c, 0x30, 0x0a, 0x31, 0x08, 0x30, 0x06, 0x06, 0x03, 0x55, 0x04, 0x03, 0x30, 0x06, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x30, 0x00, 0x30, 0x00, 0x05, 0x00],
        s("CKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE\nCKA_LABEL UTF8 \"x\"\nCKA_VALUE MULTILINE_OCTAL\n\\060\\003\\002\\001\\001\nEND\n"),
    ]
}

fn t_efivar(b: &[u8]) {
    use efivar as e;
    if let Some(nodes) = e::devpath::parse(b) {
        let _ = nodes.len();
    }
    let _ = e::devpath::to_text(b);
    let _ = e::devpath::hard_drive(b);
    let _ = e::devpath::file(b);
    let _ = e::parse_order(b);
    let t = text(b);
    let _ = e::parse_boot_number(&t);
    let _ = e::Guid::parse(&t);
    let _ = e::guid::split_name(&t);
}
fn seeds_efivar() -> Vec<Vec<u8>> {
    let mut v = efivar::devpath::hard_drive_gpt(1, 2048, 4096, [7; 16]);
    v.extend(efivar::devpath::file_path("\\EFI\\BOOT\\BOOTX64.EFI"));
    v.extend(efivar::devpath::end());
    vec![v, s("Boot0001"), s("8be4df61-93ca-11d2-aa0d-00e098032b8c-BootOrder")]
}

fn t_mode(b: &[u8]) {
    if let Ok(m) = mode::parse(&text(b)) {
        let _ = format!("{:?}", m);
    }
}
fn seeds_mode() -> Vec<Vec<u8>> {
    vec![s("u=rwx,g=rx,o=r"), s("a+x,go-w,u+s"), s("0755"), s("u=g,o+X")]
}

fn t_regex(b: &[u8]) {
    use posixre::{CompileFlags, ExecFlags, Regex};
    if b.is_empty() {
        return;
    }
    let flags = CompileFlags(b[0] as u32 & 0xf);
    let rest = &b[1..];
    let split = rest.iter().position(|&c| c == 0xff).unwrap_or(rest.len());
    let (pat, hay) = rest.split_at(split);
    let hay = hay.get(1..).unwrap_or(&[]);
    if let Ok(re) = Regex::new(pat, flags) {
        for ef in [ExecFlags::NONE, ExecFlags::NOTBOL, ExecFlags(3)] {
            let _ = re.is_match(hay, ef);
            let _ = re.find(hay, ef);
            let _ = re.captures(hay, ef);
        }
    }
}
fn seeds_regex() -> Vec<Vec<u8>> {
    let mk = |f: u8, p: &str, h: &str| {
        let mut v = vec![f];
        v.extend_from_slice(p.as_bytes());
        v.push(0xff);
        v.extend_from_slice(h.as_bytes());
        v
    };
    vec![
        mk(1, "(a|b)*c\\{2,3\\}[[:alpha:]]+^$", "ababcc"),
        mk(1, "(a*)*b", "aaaaaaaaaaaaaaaaaaaaaaaac"),
        mk(0, "\\(a\\)\\1\\{1,5\\}", "aaaa"),
        mk(3, "x{1,255}y?|[^a-z]\\b\\w", "XXXX yyy"),
        mk(1, "((((((((((a))))))))))\\10", "aa"),
    ]
}

fn t_cron(b: &[u8]) {
    let t = text(b);
    let _ = libcron::parse(&t, true);
    let _ = libcron::parse(&t, false);
}
fn seeds_cron() -> Vec<Vec<u8>> {
    vec![s("SHELL=/bin/sh\nMAILTO=root\n*/5 0-23/2 1,15 * mon-fri root echo hi\n@reboot root /etc/rc.local\n@daily x y\n"), s("0 0 * * 7 date >> /tmp/x 2>&1\n60 25 32 13 8 cmd\n")]
}

fn t_fstab(b: &[u8]) {
    let t = text(b);
    let _ = fstab::parse(&t);
    let _ = fstab::parse_mounted(&t);
}
fn seeds_fstab() -> Vec<Vec<u8>> {
    vec![s("/dev/ada0p2 / oxfs rw 1 1\n/dev/ada0p1 /boot/efi msdosfs rw,noatime 0 2\ntmpfs /dev/shm tmpfs rw,size=64m 0 0\n# c\n"), s("/dev/sd0a on / type oxfs (local, wxallowed)\n")]
}

fn t_pwd(b: &[u8]) {
    let t = text(b);
    let _ = pwd::parse(&t);
    let _ = pwd::parse_line(&t);
    let _ = grp::parse_groups(&t);
    let _ = grp::parse_group_line(&t);
}
fn seeds_pwd() -> Vec<Vec<u8>> {
    vec![s("root:*:0:0:daemon:0:0:Charlie &:/root:/bin/sh\nuser:$2b$10$abc:1000:1000::0:0:User:/home/user:/bin/sh\n"), s("wheel:*:0:root,user\nusers:*:100:\n"), s("root::0:0::/root:/bin/sh\n")]
}

fn t_ttyent(b: &[u8]) {
    let _ = ttyent::parse(&text(b));
}
fn seeds_ttyent() -> Vec<Vec<u8>> {
    vec![s("console \"/usr/libexec/getty std.9600\" vt100 on secure\nttyv0 \"/usr/libexec/getty Pc\" xterm on window=\"/usr/X11R6/bin/xdm\"\n")]
}

fn t_syslog(b: &[u8]) {
    let _ = syslog::pri::parse_prefix(b);
    let _ = syslog::pri::parse_priority(&text(b));
    let m = syslog::msg::Message::parse(b, true);
    let m2 = syslog::msg::Message::parse(b, false);
    let st = syslog::time::local(0);
    let _ = m.rfc3164_line(&st, "h", "");
    let _ = m2.rfc5424_line(&st, "h");
    let _ = syslog::msg::escape(b);
}
fn seeds_syslog() -> Vec<Vec<u8>> {
    vec![s("<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8"), s("<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\"] An application event"), s("<0>x"), s("<191>")]
}

fn t_oxdoc(b: &[u8]) {
    use liboxdoc::{Device, Options};
    let input = text(b);
    for device in [Device::Utf8, Device::Html, Device::Lint, Device::Tree] {
        let opts = Options { device, ..Options::default() };
        let _ = liboxdoc::format(&input, "fuzz", &opts);
    }
    let _ = liboxdoc::format(&input, "fuzz", &Options { device: Device::Ascii, width: 1 + (b.first().copied().unwrap_or(0) as usize % 200), synopsis_only: b.len() % 2 == 0, ..Options::default() });
}
/// Real pages from `share/man` (`HOSTFUZZ_MAN`, default `../../share/man`): small ones, an mdoc and
/// a man(7) spread, plus the tbl and eqn ones.
fn seeds_oxdoc() -> Vec<Vec<u8>> {
    let root = std::env::var("HOSTFUZZ_MAN").unwrap_or_else(|_| "../../share/man".into());
    let mut out = Vec::new();
    let mut paths = Vec::new();
    if let Ok(dirs) = std::fs::read_dir(&root) {
        for d in dirs.flatten() {
            if let Ok(files) = std::fs::read_dir(d.path()) {
                for f in files.flatten() {
                    paths.push(f.path());
                }
            }
        }
    }
    paths.sort();
    for (i, p) in paths.iter().enumerate() {
        let want = p.to_string_lossy().contains("/tbl.") || p.to_string_lossy().contains("/eqn.") || i % 9 == 0;
        if want && let Ok(b) = std::fs::read(p) && b.len() < 12_000 {
            out.push(b);
        }
    }
    out.push(s(".TH X 1\n.SH NAME\nx \\- y\n.TS\nl l.\na\tb\n.TE\n.EQ\nx sup 2\n.EN\n"));
    out
}

fn t_sh_parse(b: &[u8]) {
    let src = text(b);
    if let Ok(list) = libsh::parse::parse(&src) {
        let _ = format!("{:?}", list);
    }
    let _ = libsh::parse::parse_lines(&src);
}
fn seeds_sh() -> Vec<Vec<u8>> {
    vec![
        s("for i in 1 2 3; do echo $i; done\nwhile read x; do case $x in a*) echo A;; *) :;; esac; done < /etc/passwd\n"),
        s("f() { local a=${1:-x}; echo \"${a%%.*}\" $((1+2*3)) `date` $(echo hi) | tr a b > /dev/null 2>&1 & }; f; if [ -n \"$a\" ] && ! false || true; then :; fi\n"),
        s("cat <<EOF\n$x ${y:+z}\nEOF\ncat <<-'EOT'\n\tq\nEOT\n(echo sub; { echo grp; })\n"),
        s("a=1 b=2 cmd 3>&1 4<&- 5<>f >|x >>y <&3; ${a:?bad} ${#a} ${a##*/} $((a<<2|b&~c))\n"),
    ]
}

fn t_flate(b: &[u8]) {
    let _ = flate::inflate::decompress_with_limit(b, 1 << 22);
    let _ = flate::inflate::decompress_prefix(b, 1 << 22);
    let _ = flate::gzip::decompress_with_limit(b, 1 << 22);
    let _ = flate::gzip::Header::parse(b);
    let _ = flate::zlib::decompress_with_limit(b, 1 << 22);
}
fn seeds_flate() -> Vec<Vec<u8>> {
    let data = b"hello hello hello hello, OxideBSD! 0123456789 0123456789 0123456789".repeat(20);
    let gz = flate::gzip::compress(&data, 6);
    let raw = gz[10..gz.len() - 8].to_vec();
    vec![gz, raw, flate::gzip::compress(b"", 1), flate::gzip::compress(&data[..5], 0)]
}

fn t_dhcp(b: &[u8]) {
    if let Ok(r) = dhcp::packet::parse(b) {
        let mut notes = Vec::new();
        if let Ok(l) = dhcp::lease::Lease::from_ack("em0", &r, 1_000_000, &mut notes) {
            let text = l.render();
            let _ = dhcp::lease::Lease::parse(&text, "em0");
            let _ = dhcp::lease::resolv_conf(&l);
        }
    }
    let t = text(b);
    let _ = dhcp::lease::Lease::parse(&t, "em0");
    let _ = dhcp::lease::parse_date(&t);
    let _ = dhcp::packet::sanitize_name(b);
}
fn seeds_dhcp() -> Vec<Vec<u8>> {
    let mut p = vec![0u8; 240];
    p[0] = 2;
    p[1] = 1;
    p[2] = 6;
    p[4..8].copy_from_slice(&0x1234u32.to_be_bytes());
    p[16..20].copy_from_slice(&[10, 0, 2, 15]);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, 5, 1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 2, 2, 6, 8, 10, 0, 2, 3, 10, 0, 2, 4, 15, 5, b'l', b'a', b'b', b'.', b'x', 51, 4, 0, 0, 14, 16, 58, 4, 0, 0, 7, 8, 59, 4, 0, 0, 12, 12, 54, 4, 10, 0, 2, 2, 255]);
    vec![p, s("lease {\n  interface \"em0\";\n  fixed-address 10.0.2.15;\n  option subnet-mask 255.255.255.0;\n  renew 3 2026/12/30 10:00:00;\n}\n")]
}

fn t_tar(b: &[u8]) {
    use tarfmt::{header, pattern};
    if b.len() >= header::BLOCK {
        let mut blk = [0u8; header::BLOCK];
        blk.copy_from_slice(&b[..header::BLOCK]);
        let _ = header::parse(&blk);
    }
    let mut pax = header::Pax::default();
    let _ = pax.parse(b);
    let _ = header::get_num(b);
    let split = b.len() / 2;
    let (p, n) = b.split_at(split);
    let _ = pattern::glob(p, n);
    let _ = pattern::excludes(p, n);
    let _ = pattern::includes(p, n);
    if let Ok(rule) = pattern::Subst::parse(p) {
        let _ = pattern::substitute(&[rule], n, pattern::Target::Name);
    }
}
fn seeds_tar() -> Vec<Vec<u8>> {
    let mut blk = vec![0u8; 512];
    blk[..5].copy_from_slice(b"a.txt");
    blk[100..107].copy_from_slice(b"0000644");
    blk[124..135].copy_from_slice(b"00000000005");
    blk[148..156].copy_from_slice(b"        ");
    blk[156] = b'0';
    blk[257..263].copy_from_slice(b"ustar\0");
    let sum: u32 = blk.iter().map(|&c| c as u32).sum();
    blk[148..155].copy_from_slice(format!("{:06o}\0", sum).as_bytes());
    vec![blk, s("30 mtime=1234567890.123456789\n11 path=a/b\n"), s("*.o\0src/foo.o"), s("/old/new/gp\0old/x")]
}

fn t_usb(b: &[u8]) {
    // What the driver relies on: an endpoint it configures is a real one (number 1..=15, not the
    // control endpoint, whose context it would overwrite) of the right direction.
    if let Some(c) = usbparse::storage::parse_bot_config(b) {
        assert!(c.in_ep & 0x80 != 0 && c.out_ep & 0x80 == 0, "bot endpoint direction");
        assert!(c.in_ep & 0x0F != 0 && c.out_ep & 0x0F != 0, "bot endpoint 0 (the control endpoint)");
        assert!(c.in_max_packet <= 0x7FF && c.out_max_packet <= 0x7FF, "bot max packet");
    }
    if let Some(c) = usbparse::hid::parse_hid_keyboard_config(b) {
        assert!(c.endpoint_address & 0x80 != 0, "hid endpoint direction");
        assert!(c.endpoint_address & 0x0F != 0, "hid endpoint 0 (the control endpoint)");
        assert!(c.max_packet_size <= 0x7FF, "hid max packet");
    }
}
fn seeds_usb() -> Vec<Vec<u8>> {
    let cfg = |len: u16, iface: [u8; 9], eps: &[[u8; 7]]| {
        let mut v = vec![9, 2, len as u8, (len >> 8) as u8, 1, 1, 0, 0x80, 50];
        v.extend_from_slice(&iface);
        for e in eps {
            v.extend_from_slice(e);
        }
        v
    };
    let bot = cfg(32, [9, 4, 0, 0, 2, 8, 6, 0x50, 0], &[[7, 5, 0x81, 2, 0, 2, 0], [7, 5, 0x02, 2, 0, 2, 0]]);
    let kbd = cfg(34, [9, 4, 0, 0, 1, 3, 1, 1, 0], &[[7, 5, 0x81, 3, 8, 0, 10]]);
    let mut kbd_hid = kbd.clone();
    kbd_hid.splice(18..18, [9, 0x21, 0x11, 1, 0, 1, 0x22, 63, 0]);
    vec![bot, kbd, kbd_hid]
}

fn targets() -> Vec<Target> {
    vec![
        ("part", seeds_part, t_part),
        ("cd9660", seeds_cd9660, t_cd9660),
        ("oxfs", seeds_oxfs, t_oxfs),
        ("msdosfs", seeds_msdos, t_msdos),
        ("mtree", seeds_mtree, t_mtree),
        ("getcap", seeds_getcap, t_getcap),
        ("cert", seeds_cert, t_cert),
        ("efivar", seeds_efivar, t_efivar),
        ("mode", seeds_mode, t_mode),
        ("regex", seeds_regex, t_regex),
        ("cron", seeds_cron, t_cron),
        ("fstab", seeds_fstab, t_fstab),
        ("pwd", seeds_pwd, t_pwd),
        ("ttyent", seeds_ttyent, t_ttyent),
        ("syslog", seeds_syslog, t_syslog),
        ("oxdoc", seeds_oxdoc, t_oxdoc),
        ("sh", seeds_sh, t_sh_parse),
        ("flate", seeds_flate, t_flate),
        ("dhcp", seeds_dhcp, t_dhcp),
        ("tar", seeds_tar, t_tar),
        ("usb", seeds_usb, t_usb),
    ]
}

thread_local! {
    static CURRENT: Cell<(&'static str, u64)> = const { Cell::new(("", 0)) };
}
static HANG_INPUT: std::sync::Mutex<Option<(String, Vec<u8>)>> = std::sync::Mutex::new(None);

fn save(out: &str, name: &str, kind: &str, n: u64, input: &[u8]) -> String {
    let _ = std::fs::create_dir_all(out);
    let path = format!("{out}/{name}-{kind}-{n}.bin");
    let _ = std::fs::write(&path, input);
    path
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // `hostfuzz replay TARGET FILE`: runs one saved input (a finding), letting a panic show.
    if args.get(1).map(String::as_str) == Some("replay") {
        let (Some(name), Some(file)) = (args.get(2), args.get(3)) else {
            eprintln!("usage: hostfuzz replay TARGET FILE");
            std::process::exit(2);
        };
        let input = std::fs::read(file).expect("can't read the input");
        let Some((_, _, run)) = targets().into_iter().find(|(n, _, _)| n == name) else {
            eprintln!("no target {name}");
            std::process::exit(2);
        };
        run(&input);
        println!("{name}: {file}: no panic");
        return;
    }
    let which = args.get(1).map(String::as_str).unwrap_or("all").to_string();
    let iters: u64 = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(200_000);
    let seed: u64 = args.get(3).and_then(|a| a.parse().ok()).unwrap_or(0x9e37_79b9_7f4a_7c15);
    let out = std::env::var("HOSTFUZZ_OUT").unwrap_or_else(|_| "findings".into());
    EPOCH.get_or_init(Instant::now);

    // The hang watchdog: aborts the process, naming the input, if one call runs too long.
    let out_wd = out.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let started = CALL_STARTED_MS.load(Ordering::Relaxed);
            if started == 0 {
                continue;
            }
            let now = EPOCH.get().unwrap().elapsed().as_millis() as u64;
            if now.saturating_sub(started) > HANG_SECS * 1000 {
                if let Some((name, input)) = HANG_INPUT.lock().unwrap().clone() {
                    let p = save(&out_wd, &name, "hang", now, &input);
                    eprintln!("HANG in {name}: {} bytes saved to {p}", input.len());
                }
                std::process::exit(3);
            }
        }
    });

    panic::set_hook(Box::new(|_| {}));
    let mut summary: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    let mut total_findings = 0;
    for (name, seeds, run) in targets() {
        if which != "all" && which != name {
            continue;
        }
        let seeds = seeds();
        let mut rng = Rng(seed ^ (name.len() as u64 * 0x1234_5678_9abc_def1) | 1);
        let mut findings = 0u64;
        let mut seen: std::collections::HashSet<String> = Default::default();
        // The seeds themselves first.
        let corpus: Vec<Vec<u8>> = seeds.clone();
        for n in 0..iters {
            let input = if (n as usize) < corpus.len() { corpus[n as usize].clone() } else { mutate(&mut rng, &corpus) };
            CURRENT.with(|c| c.set((name, n)));
            *HANG_INPUT.lock().unwrap() = Some((name.to_string(), input.clone()));
            CALL_STARTED_MS.store(EPOCH.get().unwrap().elapsed().as_millis() as u64 + 1, Ordering::Relaxed);
            let msg: std::sync::Arc<std::sync::Mutex<String>> = Default::default();
            let m2 = msg.clone();
            panic::set_hook(Box::new(move |info| {
                let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
                let text = info.payload().downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_default();
                *m2.lock().unwrap() = format!("{loc}: {text}");
            }));
            let r = panic::catch_unwind(AssertUnwindSafe(|| run(&input)));
            CALL_STARTED_MS.store(0, Ordering::Relaxed);
            if r.is_err() {
                let why = msg.lock().unwrap().clone();
                if seen.insert(why.clone()) {
                    let p = save(&out, name, "panic", n, &input);
                    println!("PANIC {name} #{n}: {why}  ({} bytes -> {p})", input.len());
                    findings += 1;
                }
            }
        }
        summary.insert(name, (iters, findings));
        total_findings += findings;
    }
    println!("--- summary ---");
    for (name, (n, f)) in &summary {
        println!("{name:10} {n:>9} runs, {f} distinct panics");
    }
    std::process::exit(if total_findings == 0 { 0 } else { 1 });
}
