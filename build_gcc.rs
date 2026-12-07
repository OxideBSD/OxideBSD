// GCC and GNU binutils (OxideBSD-doc GCC.md), included by build.rs. The compilers are built by
// scripts/build_gcc_toolchain.sh: the cross ones into toolchain/gcc, the ones that run on
// OxideBSD into target/gcc/stage, which becomes the `gcc` dist set.

/// Files whose contents say the vendored sources changed: each tree's version and OxideBSD's
/// patched target files.
const GCC_SOURCE_STAMPS: &[&str] = &[
    "scripts/build_gcc_toolchain.sh",
    "external/gpl3/gcc/gcc/BASE-VER",
    "external/gpl3/gcc/gcc/config.gcc",
    "external/gpl3/gcc/gcc/config/oxidebsd.h",
    "external/gpl3/gcc/gcc/config/oxidebsd-stdint.h",
    "external/gpl3/gcc/libgcc/config.host",
    "external/gpl3/binutils/bfd/version.m4",
    "external/gpl3/binutils/bfd/config.bfd",
    "external/gpl3/binutils/bfd/elf.c",
    "external/gpl3/binutils/ld/configure.tgt",
    "external/gpl3/binutils/ld/emulparams/elf_x86_64_oxidebsd.sh",
    "external/lgpl3/gmp/configure",
    "external/lgpl3/mpfr/configure",
    "external/lgpl3/mpc/configure",
];

/// Runs one stage of the script, unless `done` exists and `stamp` records the same inputs. A
/// changed input starts the stage's build directories afresh: configure doesn't notice most.
fn run_gcc_stage(stage: &str, sysroot: &Path, prefix: &Path, work: &Path, done: &Path) {
    use sha2::Digest;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hash = sha2::Sha256::new();
    for rel in GCC_SOURCE_STAMPS {
        let path = root.join(rel);
        println!("cargo:rerun-if-changed={}", path.display());
        hash.update(std::fs::read(&path).unwrap_or_else(|e| {
            panic!("{}: {e} (git submodule update --init external/gpl3/* external/lgpl3/*)", path.display())
        }));
    }
    hash.update(sysroot.as_os_str().as_encoded_bytes());
    let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let stamp = work.join(format!("{stage}.stamp"));
    if done.exists() && std::fs::read_to_string(&stamp).is_ok_and(|s| s == digest) {
        return;
    }
    if std::fs::read_to_string(&stamp).is_ok_and(|s| s != digest) {
        std::fs::remove_dir_all(work).unwrap_or_else(|e| panic!("{}: {e}", work.display()));
    }
    std::fs::create_dir_all(work).unwrap();
    let mut command = Command::new("sh");
    command
        .arg(root.join("scripts/build_gcc_toolchain.sh"))
        .arg(stage)
        .arg(sysroot)
        .arg(prefix)
        .arg(work);
    // The configure scripts must pick their own compilers, and make its own jobs.
    for var in ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "AR", "RANLIB", "MFLAGS", "CARGO_MAKEFLAGS", "DEBUG", "TARGET", "HOST"] {
        command.env_remove(var);
    }
    let status = command.status().unwrap_or_else(|e| panic!("failed to run build_gcc_toolchain.sh: {e}"));
    assert!(status.success(), "building the {stage} GCC toolchain failed: {status} (logs in {})", work.display());
    std::fs::write(&stamp, digest).unwrap();
}

/// The cross toolchain, then the one that runs on OxideBSD; returns the latter's staged tree.
fn build_gcc_toolchain(musl_sysroot: &Path) -> PathBuf {
    let prefix = toolchain_dir().join("gcc");
    let cross_work = toolchain_dir().join("build/gcc-cross");
    run_gcc_stage("cross", musl_sysroot, &prefix, &cross_work, &prefix.join("bin/x86_64-unknown-oxidebsd-g++"));
    let work = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/gcc");
    let stage = work.join("stage");
    run_gcc_stage("native", musl_sysroot, &prefix, &work, &stage.join("usr/bin/g++"));
    stage
}

/// Whether the staged file `rel` (under `usr/`) belongs to an installed system: the compilers,
/// the binary tools and the C++ runtime, not binutils' own libraries and headers, libtool files,
/// manuals or GCC's header fixing.
fn gcc_installs(rel: &str) -> bool {
    if rel.contains("/install-tools/") || rel.ends_with(".la") || rel.ends_with("-gdb.py") || rel.ends_with("/lto-wrapper") {
        return false;
    }
    rel.starts_with("bin/")
        || rel.starts_with("libexec/gcc/")
        || rel.starts_with("lib/gcc/")
        || rel.starts_with("include/c++/")
        || rel.starts_with("x86_64-unknown-oxidebsd/")
        || matches!(rel, "lib/libstdc++.a" | "lib/libstdc++exp.a" | "lib/libsupc++.a")
}

/// `GCC_FILES` and `GCC_LINKS` for distrib/install.mtree's `./usr` tree: files with the same
/// contents (the drivers' several names, the tools GCC looks for under its target directory) are
/// one file with several names.
fn write_gcc_manifest(stage: &Path) -> PathBuf {
    use sha2::Digest;
    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("gcc_manifest.rs");

    let usr = stage.join("usr");
    let mut files = collect_dir_files(&usr);
    files.retain(|(rel, _)| gcc_installs(rel.trim_start_matches('/')));
    files.sort();
    let mut first: std::collections::HashMap<[u8; 32], String> = std::collections::HashMap::new();
    let mut src = String::from("pub static GCC_FILES: &[(&str, &[u8])] = &[\n");
    let mut links = String::from("pub static GCC_LINKS: &[(&str, &str)] = &[\n");
    for (rel, abs) in &files {
        let data = std::fs::read(abs).unwrap_or_else(|e| panic!("{}: {e}", abs.display()));
        let digest: [u8; 32] = sha2::Sha256::digest(&data).into();
        match first.get(&digest) {
            Some(name) if !data.is_empty() => links.push_str(&format!("    ({rel:?}, {name:?}),\n")),
            _ => {
                first.insert(digest, rel.clone());
                src.push_str(&format!("    ({rel:?}, include_bytes!({:?})),\n", abs.display()));
            }
        }
    }
    src.push_str("];\n");
    links.push_str("];\n");
    src.push_str(&links);
    std::fs::write(&out_path, src).unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}
