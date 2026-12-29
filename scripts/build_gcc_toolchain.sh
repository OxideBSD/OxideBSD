#!/bin/sh
# Builds OxideBSD's GCC and GNU binutils (external/gpl3, external/lgpl3); build_gcc.rs runs it.
#
#   build_gcc_toolchain.sh cross  SYSROOT PREFIX WORK
#   build_gcc_toolchain.sh native SYSROOT PREFIX WORK
#
# cross: the build host's compilers for OxideBSD, installed into PREFIX.
# native: binutils and GCC that run on OxideBSD (a Canadian cross with PREFIX's compilers),
# installed into WORK/stage as the system's /usr.
#
# SYSROOT is musl's (include/ and lib/); build directories go under WORK and are reused.
set -e

stage=$1
sysroot=$2
prefix=$3
work=$4
root=$(cd "$(dirname "$0")/.." && pwd)
target=x86_64-unknown-oxidebsd
binutils_src=$root/external/gpl3/binutils
gcc_src=$root/external/gpl3/gcc
build=$("$gcc_src/config.guess")
jobs=$(nproc)
export MAKEFLAGS="-j$jobs"
export PATH="$prefix/bin:$PATH"
# musl guards its stack protector; configure only knows that of glibc.
export gcc_cv_libc_provides_ssp=yes
# What is built names this tree /usr/src/oxidebsd, not the build machine's path (__FILE__ in cc1's
# and ld's diagnostics, libgcc's debug info; build.rs `SOURCE_DIR_IN_IMAGE`).
map="-ffile-prefix-map=$root=/usr/src/oxidebsd"
# A fresh checkout's time stamps are in no order: never regenerate autotools output (the trees
# carry it), nor build info manuals.
keep="ACLOCAL=true AUTOMAKE=true AUTOCONF=true AUTOHEADER=true MAKEINFO=true"

# run LOG COMMAND...: output to LOG, its tail shown if the command fails.
run() {
    log=$1
    shift
    "$@" > "$log" 2>&1 || {
        echo "build_gcc_toolchain.sh: failed: $* (in $PWD), the end of $log:" >&2
        tail -n 40 "$log" >&2
        exit 1
    }
}

# in_dir DIR CONFIGURE ARGS...: enters DIR, configured once.
in_dir() {
    dir=$1
    configure=$2
    shift 2
    mkdir -p "$dir"
    cd "$dir"
    [ -f Makefile ] || run configure.log "$configure" "$@" MAKEINFO=true
}

make_install() {
    run make.log make $keep
    run install.log make $keep "$@"
}

# strip_build_paths: in GCC's build directory, configured: the configure line the drivers print
# for `gcc -v` ("Configured with:", gcc/configargs.h) names this tree /usr/src/oxidebsd, not the
# build machine's path; the -ffile-prefix-map option's own left side reads BUILD_DIR.
strip_build_paths() {
    run configure-gcc.log make $keep configure-gcc
    sed -i -e "s#-ffile-prefix-map=$root=#-ffile-prefix-map=BUILD_DIR=#g" -e "s#$root#/usr/src/oxidebsd#g" gcc/configargs.h
}

# What the cross and the native GCC share: C and C++, the runtime static (/lib/libgcc_s.so.1 is
# LLVM's libunwind), hardened defaults, the permanent x86-64-v1 baseline.
gcc_flags="--enable-languages=c,c++ --enable-threads=posix --disable-shared --disable-multilib
    --disable-nls --disable-bootstrap --disable-werror --disable-lto --disable-libcc1
    --disable-libsanitizer --disable-libgomp --disable-libquadmath --disable-libssp
    --disable-libvtv --disable-libatomic --disable-libstdcxx-pch
    --enable-default-pie --enable-default-ssp --with-arch=x86-64 --with-tune=generic"
binutils_flags="--disable-nls --disable-werror --disable-gprofng --disable-gdb --disable-sim
    --enable-default-execstack=no --enable-deterministic-archives"

case $stage in
cross)
    echo "== cross binutils"
    in_dir "$work/binutils-cross" "$binutils_src/configure" --target=$target --prefix="$prefix" \
        --with-sysroot="$sysroot" $binutils_flags CFLAGS="-g -O2 $map" CXXFLAGS="-g -O2 $map"
    make_install install
    echo "== cross gcc"
    in_dir "$work/gcc-cross" "$gcc_src/configure" --target=$target --prefix="$prefix" \
        --with-sysroot="$sysroot" --with-native-system-header-dir=/include $gcc_flags \
        CFLAGS="-g -O2 $map" CXXFLAGS="-g -O2 $map" \
        CFLAGS_FOR_TARGET="-g -O2 $map" CXXFLAGS_FOR_TARGET="-g -O2 $map"
    make_install install
    ;;
native)
    # The target's headers and libraries where the configure scripts look for them.
    mkdir -p "$work/sysroot/usr"
    ln -sfn "$sysroot/include" "$work/sysroot/usr/include"
    ln -sfn "$sysroot/lib" "$work/sysroot/usr/lib"
    ln -sfn "$sysroot/include" "$work/sysroot/include"
    ln -sfn "$sysroot/lib" "$work/sysroot/lib"

    echo "== binutils"
    in_dir "$work/binutils" "$binutils_src/configure" --build="$build" --host=$target \
        --target=$target --prefix=/usr --disable-shared --disable-plugins $binutils_flags \
        CFLAGS="-O2 $map" CXXFLAGS="-O2 $map"
    make_install DESTDIR="$work/stage" install-strip

    # GMP, MPFR and MPC are static libraries only GCC links, configured as for any musl system
    # so they need no patches. Plain x86_64 keeps GMP's assembly at the x86-64-v1 baseline;
    # GMP 6.3.0's configure test doesn't compile as C23.
    dep() {
        name=$1
        shift
        echo "== $name"
        in_dir "$work/$name" "$root/external/lgpl3/$name/configure" --build="$build" \
            --host=x86_64-unknown-linux-musl --prefix="$work/deps" --disable-shared \
            --enable-static CC=$target-gcc AR=$target-ar RANLIB=$target-ranlib NM=$target-nm \
            CFLAGS="-O2 -std=gnu17 $map" "$@"
        make_install install
    }
    dep gmp
    dep mpfr --with-gmp="$work/deps"
    dep mpc --with-gmp="$work/deps" --with-mpfr="$work/deps"

    echo "== gcc"
    in_dir "$work/gcc" "$gcc_src/configure" --build="$build" --host=$target --target=$target \
        --prefix=/usr --with-build-sysroot="$work/sysroot" --with-gmp="$work/deps" \
        --with-mpfr="$work/deps" --with-mpc="$work/deps" --disable-plugin --enable-host-pie \
        --enable-host-bind-now $gcc_flags CFLAGS="-O2 $map" CXXFLAGS="-O2 $map" \
        CFLAGS_FOR_TARGET="-g -O2 $map" CXXFLAGS_FOR_TARGET="-g -O2 $map"
    strip_build_paths
    make_install DESTDIR="$work/stage" install-strip
    ;;
*)
    echo "usage: build_gcc_toolchain.sh cross|native SYSROOT PREFIX WORK" >&2
    exit 64
    ;;
esac
