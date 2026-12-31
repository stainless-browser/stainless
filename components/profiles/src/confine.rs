//! Keeps the program that lists and creates profiles away from what is in them.

use crate::Store;
use anyhow::{Context, Result};
use std::ffi::CString;
use std::path::Path;

/// What the program is about to do. Both keep it from every profile's data and from the network.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Task {
    /// Reads the names. In the user's folder, it can only open those, the locks and the app.
    List,
    /// Also adds one to the audit log, for which it starts Apple's `security`.
    Create,
}

/// A text of the sandbox language. Paths can have quotes in them.
fn quoted(path: &Path) -> Result<String> {
    let path = path.to_str().context("This path is not valid text")?;
    Ok(format!(
        "\"{}\"",
        path.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

impl Store {
    /// For the whole process, and for good.
    pub(crate) fn confine(&self, task: Task, home: &Path, app: &Path) -> Result<()> {
        let home = quoted(&home.canonicalize()?)?;
        let app = quoted(&app.canonicalize().context("Cannot find the app")?)?;
        let root = quoted(&self.root)?;
        let updater = quoted(&self.root.with_file_name("Stainless Updater"))?;
        let original = quoted(&self.root.with_file_name("Stainless"))?;
        // Creating a folder of ours in it ends with a sync of this one.
        let support = quoted(self.root.parent().context("No folder for profiles")?)?;
        let backups = quoted(&self.root.join("backups"))?;
        let mut profile = "(version 1)(allow default)(deny network*)".to_owned();
        if task == Task::List {
            profile += &format!(
                "(deny process-fork)(deny process-exec*)
                (deny mach-lookup (global-name-prefix \"com.apple.security\")
                    (global-name \"com.apple.SecurityServer\"))
                (deny file-read-data file-write* (subpath {home}))
                (allow file-read-data (subpath {app}) (literal {support}))
                (allow file-read-data file-write* (subpath {root}) (subpath {updater}))"
            );
        }
        profile += &format!(
            "(deny file-read-data file-write*
                (subpath {original})
                (require-all (subpath {backups}) (require-not (literal {backups})))
                (require-all (subpath {root})
                    (regex #\"/profiles/[^/]+/(cache|data|failed-[^/]+)/\")))"
        );
        stainless_sandbox::enter(&CString::new(profile)?)
            .context("The sandbox for profile names did not start")
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::fs;
    use std::io::ErrorKind::PermissionDenied;
    use std::net::TcpListener;
    use std::process::Command;

    /// The sandbox is for a whole process and for good, so a test runs itself in another one.
    fn in_another_process(name: &str) -> bool {
        const INSIDE: &str = "STAINLESS_PROFILES_TEST_SANDBOX";
        if std::env::var_os(INSIDE).is_some() {
            return true;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("confine::tests::{name}")])
            .env(INSIDE, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
        false
    }

    /// Enters the sandbox and checks what both tasks must not do.
    fn confined(task: Task, home: &Path) -> Store {
        let home = home.join("a \"quoted\" home");
        fs::create_dir(&home).unwrap();
        let store = Store::for_home(&home).unwrap();
        let profile = store.create("Synthetic").unwrap();
        let app = home.join("Stainless.app");
        fs::create_dir(&app).unwrap();
        fs::write(app.join("Info.plist"), "text").unwrap();
        let profile = store.root.join("profiles").join(profile.id.to_string());
        let secrets = [
            profile.join("data/Default/History"),
            profile.join("failed-synthetic/Default/History"),
            store.root.join("backups/b-synthetic/data/History"),
            store.root.with_file_name("Stainless/Default/History"),
        ];
        for secret in &secrets {
            fs::create_dir_all(secret.parent().unwrap()).unwrap();
            fs::write(secret, "text").unwrap();
            fs::read(secret).unwrap();
        }
        let server = TcpListener::bind("127.0.0.1:0").unwrap();

        store.confine(task, &home, &app).unwrap();
        for secret in &secrets {
            assert_eq!(fs::read(secret).unwrap_err().kind(), PermissionDenied);
            assert_eq!(fs::write(secret, "").unwrap_err().kind(), PermissionDenied);
            let folder = fs::read_dir(secret.parent().unwrap());
            assert_eq!(folder.unwrap_err().kind(), PermissionDenied);
        }
        let connection = std::net::TcpStream::connect(server.local_addr().unwrap());
        assert_eq!(connection.unwrap_err().kind(), PermissionDenied);
        fs::read(app.join("Info.plist")).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
        store
    }

    #[test]
    fn listing_can_only_read_names() {
        if !in_another_process("listing_can_only_read_names") {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let other = home.path().join("a \"quoted\" home.txt");
        fs::write(&other, "text").unwrap();
        let store = confined(Task::List, home.path());
        fs::read(other).unwrap();
        let document = store.root.ancestors().nth(3).unwrap().join("Documents");
        assert_eq!(
            fs::write(document, "").unwrap_err().kind(),
            PermissionDenied
        );
        let program = Command::new("/usr/bin/true").status();
        assert_eq!(program.unwrap_err().kind(), PermissionDenied);
    }

    #[test]
    fn creating_adds_a_profile_without_reading_others() {
        if !in_another_process("creating_adds_a_profile_without_reading_others") {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let store = confined(Task::Create, home.path());
        store.create("Another").unwrap();
        assert_eq!(store.list().unwrap().len(), 2);
        assert!(Command::new("/usr/bin/true").status().unwrap().success());
    }
}
