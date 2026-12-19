use std::env;
use std::path::PathBuf;

#[path = "../build_support/version_resource.rs"]
mod version_resource;

fn main() {
    let Some(manifest_dir) = env::var_os("CARGO_MANIFEST_DIR") else {
        println!("cargo:warning=CARGO_MANIFEST_DIR is not set for atom build script");
        std::process::exit(1);
    };
    let manifest_dir = PathBuf::from(manifest_dir);
    let repository = manifest_dir.parent().unwrap_or(manifest_dir.as_path());

    version_resource::embed(
        &version_resource::Product {
            product_name: "Atom",
            file_description: "Atom gameplay plugin for xNVSE",
            internal_name: "atom",
            original_filename: "atom.dll",
        },
        &version_resource::git_version(repository),
    );
    version_resource::watch_git(repository, &[manifest_dir.as_path()]);
}
