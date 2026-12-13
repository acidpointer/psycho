use std::env;
use std::process;

fn main() {
    println!("cargo:rerun-if-changed=c_src/mimalloc/include");
    println!("cargo:rerun-if-changed=c_src/mimalloc/src");
    println!("cargo:rerun-if-changed=c_src/psycho_static.c");

    let mut build = cc::Build::new();

    build.include("c_src/mimalloc/include");
    build.include("c_src/mimalloc/src");
    // `psycho_static.c` includes upstream `static.c` unchanged and adds the
    // exact block queries used by Psycho's mimalloc game heap.
    build.file("c_src/psycho_static.c");
    // Checked free validates every freed pointer against the page map and
    // committed capacity, and precomputes the reciprocal used for exact
    // block-start tests without a division. The block-start query requires it.
    build.define("MI_FREE_IS_CHECKED", "1");
    // Keyed free-list links: a free block's first word is a link only its page
    // can decode. A stale write over a released block then truncates the list
    // instead of redirecting the next allocation, and Psycho's block query can
    // recognize a block that is already free. MI_SECURE is not used: level 2
    // and above adds guard pages that fragment 32-bit address space.
    build.define("MI_ENCODE_FREELIST", "1");

    let target_os = require_env("CARGO_CFG_TARGET_OS");
    let target_family = require_env("CARGO_CFG_TARGET_FAMILY");
    let target_arch = require_env("CARGO_CFG_TARGET_ARCH");

    if target_family != "windows" {
        build.flag("-Wno-error=date-time");
    }

    if env::var_os("CARGO_FEATURE_OVERRIDE").is_some() {
        // Overriding malloc is only available on windows in shared mode, but we
        // only ever build a static lib.
        if target_family != "windows" {
            build.define("MI_MALLOC_OVERRIDE", None);
        }
    }

    if env::var_os("CARGO_FEATURE_SECURE").is_some() {
        build.define("MI_SECURE", "4");
    }

    let dynamic_tls = env::var("CARGO_FEATURE_LOCAL_DYNAMIC_TLS").is_ok();

    if target_family == "unix" && target_os != "haiku" {
        if dynamic_tls {
            build.flag_if_supported("-ftls-model=local-dynamic");
        } else {
            build.flag_if_supported("-ftls-model=initial-exec");
        }
    }

    if (target_os == "linux" || target_os == "android")
        && env::var_os("CARGO_FEATURE_NO_THP").is_some()
    {
        build.define("MI_NO_THP", "1");
    }

    if env::var_os("CARGO_FEATURE_DEBUG").is_some()
        || (env::var_os("CARGO_FEATURE_DEBUG_IN_DEBUG").is_some() && cfg!(debug_assertions))
    {
        build.define("MI_DEBUG", "3");
        build.define("MI_SHOW_ERRORS", "1");
    } else {
        // Remove heavy debug assertions etc
        build.define("MI_DEBUG", "0");
    }

    if build.get_compiler().is_like_msvc() {
        build.cpp(true);
    }

    build.compile("mimalloc");

    // on armv6 we need to link with libatomic
    if target_os == "linux" && target_arch == "arm" {
        // Embrace the atomic capability library across various platforms.
        // For instance, on certain platforms, llvm has relocated the atomic of the arm32 architecture to libclang_rt.builtins.a
        // while some use libatomic.a, and others use libatomic_ops.a.
        let atomic_name = env::var("DEP_ATOMIC").unwrap_or("atomic".to_owned());
        println!("cargo:rustc-link-lib={}", atomic_name);
    }

    // Link with libs needed on Windows
    if target_os == "windows" {
        // https://github.com/microsoft/mimalloc/blob/af21001f7a65eafb8fb16460b018ebf9d75e2ad8/CMakeLists.txt#L487
        let libs = ["psapi", "shell32", "user32", "advapi32", "bcrypt"];

        for lib in libs {
            println!("cargo:rustc-link-lib={}", lib);
        }
    }

    fn require_env(name: &str) -> String {
        match env::var(name) {
            Ok(value) => value,
            Err(err) => {
                println!("cargo:warning={name} not defined: {err}");
                eprintln!("{name} not defined: {err}");
                process::exit(1);
            }
        }
    }
}
