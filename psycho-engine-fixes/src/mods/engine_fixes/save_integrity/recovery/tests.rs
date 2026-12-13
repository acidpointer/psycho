//! Exercise actual Win32 file sharing, comparison, flush and publication.

use std::{fs, path::PathBuf};

use super::*;

struct Slot(PathBuf);

impl Slot {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("psycho-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> CString {
        CString::new(self.0.join(name).to_str().unwrap()).unwrap()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn preserve_distinguishes_both_files_and_missing_cosaves() {
    let slot = Slot::new("paired");
    let save = slot.path("test.fos");
    let first = slot.path("test.fos.psycho-1");
    let original = [SAVE_MAGIC.as_slice(), &[1; 65536]].concat();
    fs::write(slot.0.join("test.fos"), &original).unwrap();
    let mut side = vec![1; 65537];
    fs::write(slot.0.join("test.nvse"), &side).unwrap();
    let reader = DurableFile::open_read_only(&save).unwrap();
    assert_eq!(preserve(&save).unwrap(), first);
    assert_eq!(preserve(&save).unwrap(), first);
    side[65536] = 2;
    fs::write(slot.0.join("test.nvse"), &side).unwrap();
    assert_eq!(preserve(&save).unwrap(), slot.path("test.fos.psycho-2"));
    assert_eq!(
        fs::read(slot.0.join("test.nvse.psycho-1")).unwrap()[65536],
        1
    );
    assert_eq!(fs::read(slot.0.join("test.nvse.psycho-2")).unwrap(), side);
    fs::remove_file(slot.0.join("test.nvse")).unwrap();
    for _ in 0..2 {
        assert_eq!(preserve(&save).unwrap(), slot.path("test.fos.psycho-3"));
    }
    assert!(!slot.0.join("test.nvse.psycho-3").exists());
    drop(reader);
    let mut changed = original.clone();
    changed[65536] = 2;
    fs::write(slot.0.join("test.fos"), &changed).unwrap();
    assert_eq!(preserve(&save).unwrap(), slot.path("test.fos.psycho-4"));
    assert_eq!(
        fs::read(slot.0.join("test.fos.psycho-1")).unwrap(),
        original
    );
    assert_eq!(fs::read(slot.0.join("test.fos.psycho-4")).unwrap(), changed);
    assert_eq!(fs::read(slot.0.join("test.fos")).unwrap(), changed);
}

#[test]
fn busy_source_and_interrupted_generations_do_not_publish_mixed_files() {
    let slot = Slot::new("interrupted");
    let save = slot.path("test.fos");
    fs::write(slot.0.join("test.fos"), SAVE_MAGIC).unwrap();
    fs::write(slot.0.join("test.nvse"), b"current").unwrap();
    fs::write(slot.0.join("test.nvse.psycho-1"), b"orphan").unwrap();
    fs::write(slot.0.join("test.fos.psycho-2.part"), b"partial").unwrap();
    let writer = open_existing_file_for_flush(&slot.path("test.nvse")).unwrap();
    assert!(preserve(&save).is_err());
    assert_eq!(fs::read_dir(&slot.0).unwrap().count(), 4);
    drop(writer);
    assert_eq!(preserve(&save).unwrap(), slot.path("test.fos.psycho-3"));
    assert_eq!(
        fs::read(slot.0.join("test.nvse.psycho-3")).unwrap(),
        b"current"
    );
    assert_eq!(
        fs::read(slot.0.join("test.nvse.psycho-1")).unwrap(),
        b"orphan"
    );
    assert_eq!(
        fs::read(slot.0.join("test.fos.psycho-2.part")).unwrap(),
        b"partial"
    );
    assert!(!slot.0.join("test.fos.psycho-1").exists());
    fs::remove_file(slot.0.join("test.nvse.psycho-1")).unwrap();
    assert_eq!(preserve(&save).unwrap(), slot.path("test.fos.psycho-3"));
    assert!(!slot.0.join("test.fos.psycho-1").exists());
}

#[test]
fn full_archive_keeps_every_older_generation_and_the_source() {
    let slot = Slot::new("full");
    fs::write(slot.0.join("test.fos"), SAVE_MAGIC).unwrap();
    for i in 1..=32 {
        fs::write(slot.0.join(format!("test.fos.psycho-{i}")), [i]).unwrap();
    }
    assert!(preserve(&slot.path("test.fos")).is_err());
    assert_eq!(fs::read(slot.0.join("test.fos")).unwrap(), SAVE_MAGIC);
    assert_eq!(fs::read_dir(&slot.0).unwrap().count(), 33);
    for i in 1..=32 {
        assert_eq!(
            fs::read(slot.0.join(format!("test.fos.psycho-{i}"))).unwrap(),
            [i]
        );
    }
}

#[test]
#[ignore = "set PSYCHO_RECOVERY_INPUT to an offline copy of a save and adjacent co-save"]
fn preserve_actual_save_pair() {
    let input = PathBuf::from(std::env::var_os("PSYCHO_RECOVERY_INPUT").unwrap());
    let slot = Slot::new("real");
    for extension in ["fos", "nvse"] {
        fs::copy(
            input.with_extension(extension),
            slot.0.join(format!("save.{extension}")),
        )
        .unwrap();
    }
    for _ in 0..2 {
        assert_eq!(
            preserve(&slot.path("save.fos")).unwrap(),
            slot.path("save.fos.psycho-1")
        );
    }
    for extension in ["fos", "nvse"] {
        let original = fs::read(input.with_extension(extension)).unwrap();
        for suffix in ["", ".psycho-1"] {
            assert_eq!(
                fs::read(slot.0.join(format!("save.{extension}{suffix}"))).unwrap(),
                original
            );
        }
    }
    assert_eq!(fs::read_dir(&slot.0).unwrap().count(), 4);
}
