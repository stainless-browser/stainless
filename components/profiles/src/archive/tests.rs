use super::*;
use crate::tests::{browser, data, synthetic_app};
use tempfile::TempDir;

const PASSPHRASE: &str = "synthetic passphrase";
const FAST: u8 = 4;

struct Fixture {
    home: TempDir,
    store: Store,
    profile: ProfileMetadata,
}

fn write_profile(folder: &Path) {
    fs::create_dir_all(folder.join("Default/Empty")).unwrap();
    fs::write(folder.join("Last Version"), b"157.0.8103.2").unwrap();
    fs::write(folder.join("Default/Preferences"), b"{}").unwrap();
    fs::write(folder.join("Default/Stainless Vault"), b"synthetic vault").unwrap();
    fs::write(folder.join("Default/History"), vec![7; 200_000]).unwrap();
    fs::write(folder.join("Default/Nothing"), b"").unwrap();
    fs::write(
        folder
            .join("Default")
            .join("a long synthetic name ".repeat(8)),
        b"long",
    )
    .unwrap();
}

fn fixture() -> Fixture {
    let home = tempfile::tempdir().unwrap();
    let store = Store::for_home(home.path()).unwrap();
    write_profile(&home.path().join("Library/Application Support/Stainless"));
    let app = synthetic_app(home.path(), &browser(2));
    let profile = store
        .import_preview("Synthetic profile", &app)
        .unwrap()
        .profile;
    Fixture {
        home,
        store,
        profile,
    }
}

impl Fixture {
    fn file(&self) -> PathBuf {
        self.home.path().join("backup.age")
    }

    fn export(&self) -> Result<ArchivePreview> {
        self.store.export_with(
            &ArchiveSource::Managed(self.profile.id.clone()),
            &self.file(),
            PASSPHRASE,
            FAST,
        )
    }

    fn directories(&self) -> usize {
        fs::read_dir(
            self.home
                .path()
                .join("Library/Application Support/Stainless Profiles/profiles"),
        )
        .unwrap()
        .count()
    }

    /// Writes a backup with this content, as a changed Stainless could.
    fn forge(&self, manifest: &serde_json::Value, files: &[(&str, tar::EntryType, &[u8])]) {
        let mut output =
            age::Writer::new(File::create(self.file()).unwrap(), PASSPHRASE, FAST).unwrap();
        let mut archive = tar::Builder::new(&mut output);
        let text = serde_json::to_vec(manifest).unwrap();
        let mut add = |name: &str, kind, content: &[u8]| {
            let mut header = header(kind, content.len() as u64, 0);
            // The tar crate refuses to write such names itself.
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            archive.append(&header, content).unwrap();
        };
        add(MANIFEST, tar::EntryType::Regular, &text);
        for (name, kind, content) in files {
            add(name, *kind, content);
        }
        archive.finish().unwrap();
        drop(archive);
        output.finish().unwrap();
    }

    fn forged_manifest(&self, path: &str) -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "created_unix_seconds": 0,
            "label": "Synthetic",
            "browser": browser(2),
            "bytes": 4,
            "entries": [{"kind": "file", "path": path,
                // Of "data".
                "sha256": "3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7"}],
        })
    }
}

#[test]
fn restores_a_whole_profile_from_one_encrypted_file() {
    let fixture = fixture();
    let exported = fixture.export().unwrap();
    assert_eq!(exported.label, "Synthetic profile");
    assert_eq!(exported.browser, browser(2));
    assert_eq!(exported.files, 6);
    assert_eq!(exported.chromium_profiles, ["Default"]);
    assert!(exported.has_vault);
    let content = fs::read(fixture.file()).unwrap();
    for plain in ["Default", "synthetic", "Synthetic", "157.0"] {
        assert!(
            !content
                .windows(plain.len())
                .any(|window| window == plain.as_bytes()),
            "{plain} is readable"
        );
    }
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(fixture.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let shown = preview(&fixture.file(), PASSPHRASE).unwrap();
    assert_eq!(shown.bytes, exported.bytes);
    // Another Mac has none of the original.
    let other = tempfile::tempdir().unwrap();
    let store = Store::for_home(other.path()).unwrap();
    let restored = store
        .import(&fixture.file(), PASSPHRASE, "Restored", Some(&browser(3)))
        .unwrap();
    assert_eq!(restored.label, "Restored");
    assert_eq!(restored.last_browser, Some(browser(2)));
    assert_eq!(store.list().unwrap(), std::slice::from_ref(&restored));
    assert_eq!(
        inventory(&data(other.path(), &restored.id), false).unwrap(),
        inventory(&data(fixture.home.path(), &fixture.profile.id), false).unwrap()
    );
}

#[test]
fn backs_up_the_profile_without_the_chooser() {
    let fixture = fixture();
    let main = |build| {
        fixture.store.export_with(
            &ArchiveSource::Main(synthetic_app(fixture.home.path(), &browser(build))),
            &fixture.file(),
            PASSPHRASE,
            FAST,
        )
    };
    assert!(main(3).is_err());
    assert_eq!(main(2).unwrap().files, 6);
}

#[test]
fn keeps_other_files_and_leaves_nothing_behind_after_a_failure() {
    let fixture = fixture();
    let source = ArchiveSource::Managed(fixture.profile.id.clone());
    let profile = data(fixture.home.path(), &fixture.profile.id);
    fs::write(fixture.file(), b"another file").unwrap();
    assert!(fixture.export().is_err());
    assert_eq!(fs::read(fixture.file()).unwrap(), b"another file");
    fs::remove_file(fixture.file()).unwrap();

    let export = |file: &Path, passphrase| {
        fixture
            .store
            .export_with(&source, file, passphrase, FAST)
            .map(|_| ())
    };
    assert!(export(&fixture.file(), "too short").is_err());
    assert!(export(&profile.join("backup.age"), PASSPHRASE).is_err());
    std::os::unix::fs::symlink("/etc/hosts", profile.join("Default/link")).unwrap();
    assert!(export(&fixture.file(), PASSPHRASE).is_err());
    fs::remove_file(profile.join("Default/link")).unwrap();
    std::os::unix::fs::symlink("synthetic", profile.join("SingletonLock")).unwrap();
    assert!(export(&fixture.file(), PASSPHRASE).is_err());
    let left: Vec<_> = fs::read_dir(fixture.home.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().contains("backup"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_damaged_backup_restores_nothing() {
    let fixture = fixture();
    fixture.export().unwrap();
    let directories = fixture.directories();
    let import = |passphrase, build: Option<u64>| {
        fixture.store.import(
            &fixture.file(),
            passphrase,
            "Restored",
            build.map(browser).as_ref(),
        )
    };
    assert!(import("another passphrase", None).is_err());
    let error = import(PASSPHRASE, Some(1)).unwrap_err();
    assert!(error.to_string().contains("newer Stainless"));

    let content = fs::read(fixture.file()).unwrap();
    // In the last file, and in the end that follows all files.
    for length in [content.len() - 70_000, content.len() - 1] {
        fs::write(fixture.file(), &content[..length]).unwrap();
        assert!(import(PASSPHRASE, None).is_err());
    }
    let mut changed = content.clone();
    changed[100_000] ^= 1;
    fs::write(fixture.file(), changed).unwrap();
    assert!(import(PASSPHRASE, None).is_err());
    assert_eq!(fixture.directories(), directories);
    assert_eq!(
        fixture.store.list().unwrap(),
        std::slice::from_ref(&fixture.profile)
    );

    fs::write(fixture.file(), content).unwrap();
    import(PASSPHRASE, None).unwrap();
}

#[test]
fn a_backup_cannot_write_outside_its_profile_or_add_files() {
    use tar::EntryType::{Regular, Symlink};
    let fixture = fixture();
    let directories = fixture.directories();
    let good = fixture.forged_manifest("file");
    let mut newer = good.clone();
    newer["schema_version"] = 2.into();
    newer["future"] = true.into();
    let cases = [
        (
            fixture.forged_manifest("../file"),
            vec![("data/../file", Regular)],
        ),
        (
            fixture.forged_manifest("/tmp/file"),
            vec![("/tmp/file", Regular)],
        ),
        (good.clone(), vec![("data/other", Regular)]),
        (good.clone(), vec![("data/file", Symlink)]),
        (
            good.clone(),
            vec![("data/file", Regular), ("data/more", Regular)],
        ),
        (good.clone(), vec![]),
        (newer, vec![("data/file", Regular)]),
    ];
    for (manifest, files) in cases {
        let files: Vec<_> = files
            .into_iter()
            .map(|(name, kind)| (name, kind, b"data".as_slice()))
            .collect();
        fixture.forge(&manifest, &files);
        let error = fixture
            .store
            .import(&fixture.file(), PASSPHRASE, "Restored", None)
            .unwrap_err();
        assert_eq!(fixture.directories(), directories, "{error:#}");
    }
    fixture.forge(&good, &[("data/file", Regular, b"Data")]);
    assert!(
        fixture
            .store
            .import(&fixture.file(), PASSPHRASE, "Restored", None)
            .is_err()
    );
    fixture.forge(&good, &[("data/file", Regular, b"data")]);
    fixture
        .store
        .import(&fixture.file(), PASSPHRASE, "Restored", None)
        .unwrap();
}
