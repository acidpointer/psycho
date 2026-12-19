//! Shared build-script support: a standard Windows VERSIONINFO resource for
//! every shipped Psycho DLL.
//!
//! Purpose: give each DLL the product, author, and version metadata that
//! Windows shows in file properties and that antivirus reputation heuristics
//! expect from attributable software.
//!
//! Ownership: included by each cdylib crate's `build.rs` through
//! `#[path = "../build_support/version_resource.rs"] mod version_resource;`.
//! The calling crate owns its product strings; this module owns git version
//! discovery, RC generation, `windres` invocation, and the link argument.
//!
//! Invariants: the resource adds only a `.rsrc` section. It adds no code,
//! import, export, TLS callback, or startup work. Release tags `vX.Y.Z` and
//! `vX.Y.Z-rc.N` map to numeric version `X.Y.Z.0`; untagged builds report
//! `0.0.0.0` with a `dev-<commit>` string, suffixed `-dirty` for a modified
//! worktree.
//!
//! Failure: a missing `OUT_DIR`, an unwritable script, or a failing MinGW
//! resource compiler fails the build. `windres` ships with the required
//! `i686-w64-mingw32` binutils; `WINDRES` overrides its path.
//!
//! Performance: build time only; two short git queries and one `windres` run.

// Each including build script uses a subset; OMV supplies its own git values.
#![allow(dead_code)]

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Product strings owned by the calling crate. Values must not contain `"`.
pub struct Product<'a> {
    pub product_name: &'a str,
    pub file_description: &'a str,
    pub internal_name: &'a str,
    pub original_filename: &'a str,
}

/// Git state used for version strings.
pub struct GitVersion {
    pub tag: String,
    pub commit: String,
    pub dirty: bool,
}

fn git_value(repository: &Path, arguments: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    let value = value.trim();
    (!value.is_empty() && !value.contains(['\r', '\n'])).then(|| value.to_owned())
}

/// Read the exact release tag, commit, and dirty state of `repository`.
/// Missing git or metadata yields an empty tag and an `unknown` commit.
pub fn git_version(repository: &Path) -> GitVersion {
    let tag = git_value(repository, &["describe", "--tags", "--exact-match"]).unwrap_or_default();
    let commit =
        git_value(repository, &["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned());
    let dirty = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()
        .ok()
        .is_some_and(|output| output.status.success() && !output.stdout.is_empty());
    GitVersion { tag, commit, dirty }
}

/// Rerun the build script when the checked-out commit, tags, or the given
/// source paths change, so local version strings stay current.
pub fn watch_git(repository: &Path, sources: &[&Path]) {
    let git_directory = repository.join(".git");
    for path in ["HEAD", "packed-refs", "refs/heads", "refs/tags"] {
        println!(
            "cargo:rerun-if-changed={}",
            git_directory.join(path).display()
        );
    }
    for source in sources {
        println!("cargo:rerun-if-changed={}", source.display());
    }
}

/// Numeric `major.minor.patch` from `vX.Y.Z` or `vX.Y.Z-suffix`.
fn tag_version(tag: &str) -> Option<[u16; 3]> {
    let core = tag.strip_prefix('v')?.split('-').next()?;
    let mut parts = core.split('.').map(|part| part.parse::<u16>().ok());
    let version = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}

fn fail(message: &str) -> ! {
    println!("cargo:warning={message}");
    std::process::exit(1);
}

/// Compile the VERSIONINFO resource and link it into the crate's cdylib.
pub fn embed(product: &Product<'_>, git: &GitVersion) {
    let Some(out_dir) = env::var_os("OUT_DIR") else {
        fail("OUT_DIR is not set for the version resource");
    };
    let out_dir = PathBuf::from(out_dir);

    let [major, minor, patch] = tag_version(&git.tag).unwrap_or([0, 0, 0]);
    let mut version_text = if git.tag.is_empty() {
        let short = git.commit.get(..12).unwrap_or(&git.commit);
        format!("dev-{short}")
    } else {
        git.tag.clone()
    };
    if git.dirty {
        version_text.push_str("-dirty");
    }
    // Git refs and hashes cannot contain quotes; keep RC literals well formed
    // whatever the environment supplied.
    version_text.retain(|character| character.is_ascii_graphic() && character != '"');

    let Product {
        product_name,
        file_description,
        internal_name,
        original_filename,
    } = product;
    let script = format!(
        r#"1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3F
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x2
FILESUBTYPE 0x0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "acidpointer"
      VALUE "FileDescription", "{file_description}"
      VALUE "FileVersion", "{version_text}"
      VALUE "InternalName", "{internal_name}"
      VALUE "OriginalFilename", "{original_filename}"
      VALUE "ProductName", "{product_name}"
      VALUE "ProductVersion", "{version_text}"
      VALUE "Comments", "https://github.com/acidpointer/psycho"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );

    let script_path = out_dir.join("version.rc");
    let object_path = out_dir.join("version.o");
    if let Err(error) = std::fs::write(&script_path, script) {
        fail(&format!("failed to write the version resource: {error}"));
    }
    let windres = env::var("WINDRES").unwrap_or_else(|_| "i686-w64-mingw32-windres".to_owned());
    match Command::new(&windres)
        .args(["--input-format=rc", "--output-format=coff", "--input"])
        .arg(&script_path)
        .arg("--output")
        .arg(&object_path)
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => fail(&format!(
            "{windres} failed with {status} for the version resource"
        )),
        Err(error) => fail(&format!(
            "failed to run {windres} for the version resource: {error}"
        )),
    }
    println!("cargo:rustc-cdylib-link-arg={}", object_path.display());
    println!("cargo:rerun-if-env-changed=WINDRES");
}
