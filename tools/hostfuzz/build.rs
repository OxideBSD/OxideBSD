//! Copies the kernel's USB descriptor parsers (sys/drivers/usb/{storage,hid_keyboard}.rs) out of
//! their files verbatim, so the `usb` target fuzzes the code the kernel really runs, not a copy that
//! can drift. Those files can't be built on the host (they use the kernel's types), but these
//! functions are plain slice walks. Fields and functions are made `pub` here; nothing else changes.
use std::{env, fs, path::Path};

/// The text of the item starting at the first line that begins with `head`, to its closing brace.
fn item(src: &str, head: &str) -> String {
    let start = src
        .lines()
        .scan(0usize, |pos, l| {
            let at = *pos;
            *pos += l.len() + 1;
            Some((at, l))
        })
        .find(|(_, l)| l.starts_with(head))
        .unwrap_or_else(|| panic!("hostfuzz/build.rs: no `{head}` in the kernel source"))
        .0;
    let rest = &src[start..];
    let mut depth = 0i32;
    let mut seen = false;
    for (i, c) in rest.char_indices() {
        match c {
            '{' => {
                depth += 1;
                seen = true;
            }
            '}' => {
                depth -= 1;
                if seen && depth == 0 {
                    return rest[..=i].to_string();
                }
            }
            _ => {}
        }
    }
    panic!("hostfuzz/build.rs: `{head}` has no closing brace");
}

fn public_struct(text: &str) -> String {
    text.lines()
        .map(|l| {
            if l.starts_with("struct ") {
                format!("pub {l}")
            } else if l.starts_with("    ") && !l.starts_with("     ") && l.contains(':') && !l.trim_start().starts_with("//") {
                format!("    pub {}", l.trim_start())
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn main() {
    let usb = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sys/drivers/usb");
    let storage = fs::read_to_string(usb.join("storage.rs")).expect("storage.rs");
    let hid = fs::read_to_string(usb.join("hid_keyboard.rs")).expect("hid_keyboard.rs");
    println!("cargo:rerun-if-changed={}", usb.join("storage.rs").display());
    println!("cargo:rerun-if-changed={}", usb.join("hid_keyboard.rs").display());
    let consts: String = storage
        .lines()
        .filter(|l| {
            l.starts_with("const CLASS_MASS_STORAGE")
                || l.starts_with("const SUBCLASS_SCSI_TRANSPARENT")
                || l.starts_with("const PROTOCOL_BULK_ONLY")
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let out = format!(
        "pub mod storage {{\n{consts}\n{}\n\n{}\n}}\npub mod hid {{\n{}\n\n{}\n}}\n",
        public_struct(&item(&storage, "struct BotConfig")),
        item(&storage, "fn parse_bot_config").replacen("fn ", "pub fn ", 1),
        public_struct(&item(&hid, "struct HidKeyboardConfig")),
        item(&hid, "fn parse_hid_keyboard_config").replacen("fn ", "pub fn ", 1),
    );
    fs::write(Path::new(&env::var("OUT_DIR").unwrap()).join("usb_parsers.rs"), out).unwrap();
}
