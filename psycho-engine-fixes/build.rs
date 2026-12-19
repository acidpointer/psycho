use shadow_rs::ShadowBuilder;
use std::env;
use std::path::PathBuf;

#[path = "../build_support/version_resource.rs"]
mod version_resource;

fn main() {
    let Some(manifest_dir) = env::var_os("CARGO_MANIFEST_DIR") else {
        println!(
            "cargo:warning=CARGO_MANIFEST_DIR is not set for psycho-engine-fixes build script"
        );
        std::process::exit(1);
    };
    let manifest_dir = PathBuf::from(manifest_dir);
    let def_file = manifest_dir.join("psycho_engine_fixes.def");

    println!("cargo:rustc-cdylib-link-arg=-Wl,--exclude-all-symbols");
    println!("cargo:rustc-cdylib-link-arg={}", def_file.display());
    // rustc's generated export list names the `extern "system"` exports
    // undecorated, while i686 stdcall symbols carry `@N`. ld's stdcall fixup
    // resolves them to the intended exports; enabling it explicitly keeps that
    // result and silences the per-symbol notice.
    println!("cargo:rustc-cdylib-link-arg=-Wl,--enable-stdcall-fixup");

    let repository = manifest_dir.parent().unwrap_or(manifest_dir.as_path());
    version_resource::embed(
        &version_resource::Product {
            product_name: "Psycho Engine Fixes",
            file_description: "Psycho Engine Fixes engine core",
            internal_name: "psycho_engine_fixes",
            original_filename: "psycho_engine_fixes.dll",
        },
        &version_resource::git_version(repository),
    );
    version_resource::watch_git(repository, &[manifest_dir.as_path()]);

    if let Err(err) = ShadowBuilder::builder().build() {
        println!("cargo:warning=shadow-rs build failed: {err}");
        std::process::exit(1);
    }
}
