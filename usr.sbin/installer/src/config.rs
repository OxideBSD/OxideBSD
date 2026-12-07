//! The answers to an install: from an `installerconfig` file (`installer -f`, OxideBSD-doc
//! `INSTALLER.md` §9.4), or, with the screens, from the user.
//!
//! An `installerconfig` is FreeBSD's: a preamble of shell variable assignments, then optionally a
//! line `#!/bin/sh` and a script run in the new system once it's installed. The preamble is run
//! with `/bin/sh`, as bsdinstall does, so it may use anything the shell can; what's read from it
//! is `PARTITIONS`, `DISTRIBUTIONS`, and OxideBSD's `HOSTNAME`, `KEYMAP` and `ROOTPASS`.

use std::process::Command;

use part::{Kind, Scheme, Table};

/// One partition to make.
#[derive(Clone, Debug, PartialEq)]
pub struct PartSpec {
    /// Its size in bytes; `None` for `auto`, what's left.
    pub size: Option<u64>,
    pub kind: Kind,
    /// Where it's mounted (an oxfs partition): `/`, `/usr`, ...
    pub mount: Option<String>,
}

/// Where the guided layout goes on its disk (`INSTALLER.md` §9.5).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Guided {
    /// `WHOLE` on a disk with no table, `BESIDE` on one with: a disk is erased only when asked.
    Auto,
    /// The whole disk, erasing whatever it holds.
    Whole,
    /// Its largest free space, every partition already there kept.
    Beside,
}

/// How the disk is laid out.
#[derive(Clone, Debug, PartialEq)]
pub enum Layout {
    /// The guided layout on this disk, or on the first one.
    Guided { disk: Option<String>, how: Guided },
    /// These partitions, in a new table of `scheme`, on `disk`.
    Explicit { disk: String, scheme: Scheme, parts: Vec<PartSpec> },
    /// Disks laid out by hand -- in the partition editor, or in a shell -- and what each
    /// partition is for, on any of them.
    Edited { disks: Vec<DiskUse> },
}

/// One disk of `Layout::Edited`.
#[derive(Clone, Debug, PartialEq)]
pub struct DiskUse {
    pub disk: String,
    /// The table the partition editor made, written at the install; `None` keeps the disk's own
    /// (partitioned in a shell).
    pub table: Option<Table>,
    pub parts: Vec<Use>,
}

/// A partition already on the disk, and what it's for.
#[derive(Clone, Debug, PartialEq)]
pub struct Use {
    /// Its number in the table.
    pub index: u32,
    /// `Oxfs` (with `mount`), `Efi` or `Swap`.
    pub kind: Kind,
    pub mount: Option<String>,
    /// A new file system on it (an EFI system partition, or an oxfs, may be kept as it is).
    pub newfs: bool,
    /// An oxfs kept and grown to fill its partition, made larger (`growfs`).
    pub grow: bool,
}

/// How a network interface is set up (`rc.conf`'s `ifconfig_<if>`).
#[derive(Clone, Debug, PartialEq)]
pub enum Net {
    Dhcp,
    /// `inet address/prefix`, and the default route's gateway.
    Static { addr: String, router: Option<String> },
    Off,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Iface {
    pub name: String,
    pub net: Net,
}

/// A user to make (`pw useradd`).
#[derive(Clone, Debug, PartialEq)]
pub struct User {
    pub name: String,
    pub full_name: String,
    pub password: String,
    /// In `wheel`: may use `su` and `sudo`.
    pub wheel: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub layout: Layout,
    /// The sets' file names, `base.tar.zst` first.
    pub sets: Vec<String>,
    pub hostname: Option<String>,
    pub keymap: Option<String>,
    pub rootpass: Option<String>,
    /// The script after the preamble's `#!/bin/sh` line, run in the new system.
    pub script: Option<String>,
    /// The interfaces' settings; one not named keeps the base set's (`rl0` by DHCP).
    pub ifaces: Vec<Iface>,
    /// `resolv.conf`'s name servers, for interfaces set by hand.
    pub nameservers: Vec<String>,
    /// The zone (`Europe/Berlin`, `UTC`), else the base set's (none: UTC).
    pub timezone: Option<String>,
    /// The CMOS clock keeps local time (`/etc/wall_cmos_clock`), as Windows keeps it.
    pub wall_cmos_clock: bool,
    pub users: Vec<User>,
}

impl Config {
    /// The answers nothing has given yet: the guided layout on the first disk, the base set.
    pub fn new() -> Config {
        Config {
            layout: Layout::Guided { disk: None, how: Guided::Auto },
            sets: parse_sets(""),
            hostname: None,
            keymap: None,
            rootpass: None,
            script: None,
            ifaces: Vec::new(),
            nameservers: Vec::new(),
            timezone: None,
            wall_cmos_clock: false,
            users: Vec::new(),
        }
    }
}

/// The guided layout's partitions on a blank disk: a BIOS boot partition, an EFI system
/// partition (FreeBSD's 260 MiB), and `/` over the rest.
pub fn guided_parts() -> Vec<PartSpec> {
    vec![
        PartSpec { size: Some(512 << 10), kind: Kind::BiosBoot, mount: None },
        PartSpec { size: Some(260 << 20), kind: Kind::Efi, mount: None },
        PartSpec { size: None, kind: Kind::Oxfs, mount: Some("/".into()) },
    ]
}

/// `512K`, `260M`, `20G`, `1T` or plain bytes.
pub fn parse_size(s: &str) -> Option<u64> {
    let (digits, shift) = match s.as_bytes().last()?.to_ascii_uppercase() {
        b'K' => (&s[..s.len() - 1], 10),
        b'M' => (&s[..s.len() - 1], 20),
        b'G' => (&s[..s.len() - 1], 30),
        b'T' => (&s[..s.len() - 1], 40),
        _ => (s, 0),
    };
    digits.parse::<u64>().ok()?.checked_mul(1 << shift).filter(|&n| n > 0)
}

/// A partition type's name: OxideBSD's, and FreeBSD's where one means the same.
fn parse_kind(s: &str) -> Option<Kind> {
    match s {
        "bios" | "freebsd-boot" => Some(Kind::BiosBoot),
        "freebsd-swap" => Some(Kind::Swap),
        _ => Kind::parse(s),
    }
}

/// `BESIDE` or `WHOLE`: the guided layout's place, said outright.
fn parse_guided(s: &str) -> Option<Guided> {
    match s {
        "BESIDE" => Some(Guided::Beside),
        "WHOLE" => Some(Guided::Whole),
        _ => None,
    }
}

/// `PARTITIONS`: `DEFAULT`, `[disk] [BESIDE | WHOLE]` (the guided layout on it), or FreeBSD's
/// `disk [scheme] { size type [mountpoint], ... }`.
pub fn parse_partitions(s: &str) -> Result<Layout, String> {
    let s = s.trim();
    if s.is_empty() || s == "DEFAULT" {
        return Ok(Layout::Guided { disk: None, how: Guided::Auto });
    }
    let (head, body) = match s.find('{') {
        Some(i) => {
            let body = s[i + 1..].trim_end();
            let body = body.strip_suffix('}').ok_or("PARTITIONS: no closing }")?;
            (&s[..i], Some(body))
        }
        None => (s, None),
    };
    let words: Vec<&str> = head.split_whitespace().collect();
    let Some(body) = body else {
        let (disk, how) = match words.as_slice() {
            [w] => match parse_guided(w) {
                Some(how) => (None, how),
                None => (Some(w.to_string()), Guided::Auto),
            },
            [disk, w] => (Some(disk.to_string()), parse_guided(w).ok_or("PARTITIONS: a scheme without partitions")?),
            _ => return Err(format!("PARTITIONS: `{head}`: expected a disk and BESIDE or WHOLE")),
        };
        return Ok(Layout::Guided { disk, how });
    };
    let (disk, scheme) = match words.as_slice() {
        [disk] => (disk.to_string(), None),
        [disk, scheme] => (disk.to_string(), Some(*scheme)),
        _ => return Err(format!("PARTITIONS: `{head}`: expected a disk and a scheme")),
    };
    let scheme = match scheme.map(|s| s.to_ascii_uppercase()).as_deref() {
        None | Some("GPT") => Scheme::Gpt,
        Some("MBR") => Scheme::Mbr,
        Some(other) => return Err(format!("PARTITIONS: {other}: the schemes are GPT and MBR")),
    };
    let mut parts = Vec::new();
    for item in body.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let w: Vec<&str> = item.split_whitespace().collect();
        let (size, kind, mount) = match w.as_slice() {
            [size, kind] => (*size, *kind, None),
            [size, kind, mount] => (*size, *kind, Some(mount.to_string())),
            _ => return Err(format!("PARTITIONS: `{item}`: expected size type [mountpoint]")),
        };
        let size = if size == "auto" { None } else { Some(parse_size(size).ok_or(format!("PARTITIONS: {size}: not a size"))?) };
        let kind = parse_kind(kind).ok_or(format!("PARTITIONS: {kind}: not a partition type"))?;
        if let Some(m) = &mount {
            if kind != Kind::Oxfs || !m.starts_with('/') {
                return Err(format!("PARTITIONS: `{item}`: only an oxfs partition is mounted, on an absolute path"));
            }
        }
        parts.push(PartSpec { size, kind, mount });
    }
    if parts.iter().filter(|p| p.size.is_none()).count() > 1 {
        return Err("PARTITIONS: only one partition may be auto".into());
    }
    if !parts.iter().any(|p| p.mount.as_deref() == Some("/")) {
        return Err("PARTITIONS: no oxfs partition is mounted on /".into());
    }
    Ok(Layout::Explicit { disk, scheme, parts })
}

/// `DISTRIBUTIONS`: the set files, `base.tar.zst` always among them and first.
pub fn parse_sets(s: &str) -> Vec<String> {
    let mut sets = vec!["base.tar.zst".to_string()];
    for w in s.split_whitespace() {
        if !sets.iter().any(|x| x == w) {
            sets.push(w.to_string());
        }
    }
    add_required_sets(&mut sets);
    sets
}

/// A compiler set needs `comp` (the headers and libraries): added after `base` if missing.
pub fn add_required_sets(sets: &mut Vec<String>) {
    let compiler = sets.iter().any(|s| s == "clang.tar.zst" || s == "gcc.tar.zst");
    if compiler && !sets.iter().any(|s| s == "comp.tar.zst") {
        sets.insert(sets.len().min(1), "comp.tar.zst".to_string());
    }
}

/// Splits an `installerconfig` into its preamble and the script after `#!/bin/sh`.
pub fn split(text: &str) -> (&str, Option<&str>) {
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_end() == "#!/bin/sh" {
            return (&text[..at], Some(&text[at..]));
        }
        at += line.len();
    }
    (text, None)
}

/// Reads `installerconfig` file `path`: its preamble run by `/bin/sh` for the variables.
pub fn read(path: &str) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (preamble, script) = split(&text);
    let pre = "/tmp/installer.preamble";
    std::fs::write(pre, preamble).map_err(|e| format!("{pre}: {e}"))?;
    let out = Command::new("/bin/sh")
        .args(["-c", r#". "$1" && printf '%s\0' "$PARTITIONS" "$DISTRIBUTIONS" "$HOSTNAME" "$KEYMAP" "$ROOTPASS""#, "sh", pre])
        .output()
        .map_err(|e| format!("/bin/sh: {e}"))?;
    let _ = std::fs::remove_file(pre);
    if !out.status.success() {
        return Err(format!("{path}: its preamble failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let values: Vec<String> = out.stdout.split(|&b| b == 0).map(|v| String::from_utf8_lossy(v).into_owned()).collect();
    let get = |i: usize| values.get(i).filter(|v| !v.is_empty()).cloned();
    Ok(Config {
        layout: parse_partitions(&get(0).unwrap_or_default())?,
        sets: parse_sets(&get(1).unwrap_or_default()),
        hostname: get(2),
        keymap: get(3),
        rootpass: get(4),
        script: script.map(str::to_string),
        ..Config::new()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitions() {
        let guided = |disk: Option<&str>, how| Ok(Layout::Guided { disk: disk.map(str::to_string), how });
        assert_eq!(parse_partitions("DEFAULT"), guided(None, Guided::Auto));
        assert_eq!(parse_partitions(""), guided(None, Guided::Auto));
        assert_eq!(parse_partitions("ide0"), guided(Some("ide0"), Guided::Auto));
        assert_eq!(parse_partitions("BESIDE"), guided(None, Guided::Beside));
        assert_eq!(parse_partitions("ide0 WHOLE"), guided(Some("ide0"), Guided::Whole));
        assert_eq!(parse_partitions(" virt1  BESIDE "), guided(Some("virt1"), Guided::Beside));
        let l = parse_partitions("ide0 GPT { 512K bios, 260M efi, 2G oxfs /, auto oxfs /home, 1G swap }").unwrap();
        let Layout::Explicit { disk, scheme, parts } = l else { panic!() };
        assert_eq!((disk.as_str(), scheme), ("ide0", Scheme::Gpt));
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0], PartSpec { size: Some(512 << 10), kind: Kind::BiosBoot, mount: None });
        assert_eq!(parts[3], PartSpec { size: None, kind: Kind::Oxfs, mount: Some("/home".into()) });
        assert_eq!(parts[4].kind, Kind::Swap);
        assert!(matches!(parse_partitions("virt0 MBR { auto oxfs / }"), Ok(Layout::Explicit { scheme: Scheme::Mbr, .. })));
        for bad in [
            "ide0 GPT { auto oxfs /, auto oxfs /usr }",
            "ide0 GPT { 1G oxfs /usr }",
            "ide0 GPT { 1G efi /boot }",
            "ide0 ZFS { auto oxfs / }",
            "ide0 GPT { 1Q oxfs / }",
            "ide0 GPT { auto oxfs /",
            "ide0 GPT",
            "ide0 beside",
            "ide0 BESIDE WHOLE",
        ] {
            assert!(parse_partitions(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sets_and_script() {
        assert_eq!(parse_sets("clang.tar.zst base.tar.zst"), ["base.tar.zst", "comp.tar.zst", "clang.tar.zst"]);
        assert_eq!(parse_sets("comp.tar.zst gcc.tar.zst"), ["base.tar.zst", "comp.tar.zst", "gcc.tar.zst"]);
        assert_eq!(parse_sets(""), ["base.tar.zst"]);
        let (pre, script) = split("PARTITIONS=DEFAULT\n#!/bin/sh\necho hi\n");
        assert_eq!(pre, "PARTITIONS=DEFAULT\n");
        assert_eq!(script, Some("#!/bin/sh\necho hi\n"));
        assert_eq!(split("A=1\n"), ("A=1\n", None));
    }
}
