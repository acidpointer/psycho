use std::env;
use std::path::PathBuf;

#[path = "../build_support/version_resource.rs"]
mod version_resource;

fn main() {
    let Some(manifest_dir) = env::var_os("CARGO_MANIFEST_DIR") else {
        println!(
            "cargo:warning=CARGO_MANIFEST_DIR is not set for psycho-engine-fixes-helper build script"
        );
        std::process::exit(1);
    };
    let manifest_dir = PathBuf::from(manifest_dir);
    let def_file = manifest_dir.join("psycho_engine_fixes_helper.def");

    println!("cargo:rustc-cdylib-link-arg=-Wl,--exclude-all-symbols");
    println!("cargo:rustc-cdylib-link-arg={}", def_file.display());

    let repository = manifest_dir.parent().unwrap_or(manifest_dir.as_path());
    version_resource::embed(
        &version_resource::Product {
            product_name: "Psycho Engine Fixes",
            file_description: "Psycho Engine Fixes xNVSE helper",
            internal_name: "psycho_engine_fixes_helper",
            original_filename: "psycho_engine_fixes_helper.dll",
        },
        &version_resource::git_version(repository),
    );
    version_resource::watch_git(repository, &[manifest_dir.as_path()]);
}
