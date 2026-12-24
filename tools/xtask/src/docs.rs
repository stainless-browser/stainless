//! Packages the documentation of one source revision for offline reading.

use anyhow::{Context, Result, ensure};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub const NAME: &str = "stainless-docs.zip";

/// Lines outside fenced code blocks, where Markdown has headings and links.
fn prose(markdown: &str) -> impl Iterator<Item = &str> {
    let mut fenced = false;
    markdown.lines().filter(move |line| {
        let fence = line.trim_start().starts_with("```");
        if fence {
            fenced = !fenced;
        }
        !fence && !fenced
    })
}

/// Link and image targets inside this repository, without titles.
fn links(markdown: &str) -> Vec<String> {
    let mut links = Vec::new();
    // A paragraph can break a line inside the link text, never inside the target.
    for line in prose(markdown) {
        // Inline code can show link syntax.
        let line: String = line.split('`').step_by(2).collect::<Vec<_>>().join("code");
        for (start, end) in [("](", ')'), ("src=\"", '"'), ("href=\"", '"')] {
            for part in line.split(start).skip(1) {
                let target = part.split(end).next().unwrap_or_default();
                let target = target.split_whitespace().next().unwrap_or_default();
                if !target.is_empty() && !target.contains(':') {
                    links.push(target.to_owned());
                }
            }
        }
    }
    links
}

/// Resolves a link target relative to the page, as a path below the repository root.
fn resolve(page: &Path, target: &str) -> Result<PathBuf> {
    let path = target.split('#').next().unwrap_or_default();
    if path.is_empty() {
        return Ok(page.to_owned());
    }
    let mut resolved = page.parent().context("Page has no parent")?.to_owned();
    for component in Path::new(path).components() {
        match component {
            Component::Normal(name) => resolved.push(name),
            Component::CurDir => {}
            Component::ParentDir if resolved.pop() => {}
            _ => anyhow::bail!("{} links outside the repository: {target}", page.display()),
        }
    }
    Ok(resolved)
}

fn is_markdown(path: &Path) -> bool {
    path.extension().is_some_and(|extension| extension == "md")
}

/// The docs, the top-level pages and the files they link to. Linked folders hold source code.
fn contents(root: &Path) -> Result<BTreeSet<PathBuf>> {
    let mut pages: Vec<PathBuf> = Vec::new();
    for directory in ["", "docs"] {
        for entry in fs::read_dir(root.join(directory))? {
            let path = Path::new(directory).join(entry?.file_name());
            if is_markdown(&path) {
                pages.push(path);
            }
        }
    }
    let mut found: BTreeSet<_> = [PathBuf::from("docs"), PathBuf::from("LICENSE")].into();
    while let Some(page) = pages.pop() {
        if !found.insert(page.clone()) {
            continue;
        }
        let markdown = fs::read_to_string(root.join(&page))
            .with_context(|| format!("Cannot read {}", page.display()))?;
        for target in links(&markdown) {
            let linked = resolve(&page, &target)?;
            ensure!(
                root.join(&linked).exists(),
                "{} links to a missing file: {target}",
                page.display()
            );
            if is_markdown(&linked) {
                pages.push(linked);
            } else if !root.join(&linked).is_dir() {
                found.insert(linked);
            }
        }
    }
    Ok(found)
}

/// Writes the documentation of `revision`. The same revision always gives the same bytes.
pub fn write(root: &Path, revision: &str, destination: &Path) -> Result<()> {
    let result = Command::new("git")
        .current_dir(root)
        // ZIP entries carry local times.
        .env("TZ", "UTC")
        // Stored entries do not depend on the compression library's version.
        .args(["archive", "--format=zip", "-0", "--prefix=stainless-docs/"])
        .arg("-o")
        .arg(destination)
        .arg(revision)
        .arg("--")
        .args(contents(root)?)
        .output()
        .context("Cannot run git to package the documentation")?;
    ensure!(
        result.status.success(),
        "Cannot package the documentation: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(())
}

/// Checks that a package carries exactly the documentation of its source revision.
pub fn verify(root: &Path, revision: &str, package: &Path) -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let expected = temporary.path().join(NAME);
    write(root, revision, &expected)?;
    ensure!(
        fs::read(package.join(NAME)).with_context(|| format!("Package lacks {NAME}"))?
            == fs::read(expected)?,
        "Packaged documentation differs from the source revision's documentation"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The anchors GitHub gives a page's headings.
    fn anchors(markdown: &str) -> BTreeSet<String> {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut anchors = BTreeSet::new();
        for line in prose(markdown) {
            let text = line.trim_start_matches('#');
            if text.len() == line.len() || !text.starts_with(' ') {
                continue;
            }
            // A linked heading is named by its text alone.
            let mut heading = String::new();
            for (index, part) in text.split("](").enumerate() {
                let part = if index == 0 {
                    part
                } else {
                    part.split_once(')').map_or("", |(_, rest)| rest)
                };
                heading.push_str(part);
            }
            let anchor: String = heading
                .trim()
                .to_lowercase()
                .chars()
                .filter(|letter| letter.is_alphanumeric() || " -_".contains(*letter))
                .map(|letter| if letter == ' ' { '-' } else { letter })
                .collect();
            let count = seen.entry(anchor.clone()).or_default();
            anchors.insert(if *count == 0 {
                anchor
            } else {
                format!("{anchor}-{count}")
            });
            *count += 1;
        }
        anchors
    }

    #[test]
    fn every_relative_link_and_anchor_resolves() {
        let root = root();
        let mut broken = Vec::new();
        for page in contents(&root).unwrap() {
            if !is_markdown(&page) {
                continue;
            }
            let markdown = fs::read_to_string(root.join(&page)).unwrap();
            for target in links(&markdown) {
                let linked = resolve(&page, &target).unwrap();
                if let Some((_, anchor)) = target.split_once('#')
                    && is_markdown(&linked)
                    && !anchors(&fs::read_to_string(root.join(linked)).unwrap()).contains(anchor)
                {
                    broken.push(format!("{}: {target}", page.display()));
                }
            }
        }
        assert_eq!(broken, [""; 0]);
    }

    #[test]
    fn links_skip_code_and_other_sites() {
        let markdown = "[a](a.md#x) ![b](i/b.png \"title\") [c](https://c.example/)\n\
            `[d](d.md)` <img src=\"e.png\">\n```text\n[f](f.md)\n```\n[g](#h)";
        assert_eq!(links(markdown), ["a.md#x", "i/b.png", "e.png", "#h"]);
        let page = Path::new("docs/page.md");
        assert_eq!(resolve(page, "../a.md#x").unwrap(), Path::new("a.md"));
        assert_eq!(resolve(page, "#h").unwrap(), page);
        assert!(resolve(page, "../../a.md").is_err());
        assert!(resolve(page, "/etc/hosts").is_err());
        assert_eq!(
            anchors("# A `b` C, d\n## [Link](x.md) e\n### E\n### E\n#no\n"),
            ["a-b-c-d", "link-e", "e", "e-1"].map(String::from).into()
        );
    }

    #[test]
    fn package_carries_exactly_the_revisions_documentation() {
        let repository = tempfile::tempdir().unwrap();
        let root = repository.path();
        fs::create_dir(root.join("docs")).unwrap();
        fs::write(root.join("README.md"), "[docs](docs/a.md)").unwrap();
        fs::write(root.join("LICENSE"), "synthetic").unwrap();
        fs::write(
            root.join("docs/a.md"),
            "[data](../data.json) [code](../src)",
        )
        .unwrap();
        fs::create_dir(root.join("src")).unwrap();
        fs::write(root.join("src/code.rs"), "").unwrap();
        fs::write(root.join("data.json"), "{}").unwrap();
        fs::write(root.join("private.txt"), "not linked").unwrap();
        for arguments in [
            &["init", "-q"][..],
            &["add", "."],
            &[
                "-c",
                "user.name=Synthetic",
                "-c",
                "user.email=synthetic@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "synthetic",
            ],
        ] {
            let status = Command::new("git")
                .current_dir(root)
                .args(arguments)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let package = tempfile::tempdir().unwrap();
        assert!(verify(root, "HEAD", package.path()).is_err());
        let archive = package.path().join(NAME);
        write(root, "HEAD", &archive).unwrap();
        verify(root, "HEAD", package.path()).unwrap();

        // Entries are stored, so names and contents are readable in the raw bytes.
        let bytes = String::from_utf8_lossy(&fs::read(&archive).unwrap()).into_owned();
        for name in ["README.md", "LICENSE", "docs/a.md", "data.json"] {
            assert!(bytes.contains(&format!("stainless-docs/{name}")), "{name}");
        }
        assert!(!bytes.contains("private.txt") && !bytes.contains("code.rs"));

        let mut changed = fs::read(&archive).unwrap();
        changed.push(0);
        fs::write(&archive, changed).unwrap();
        assert!(verify(root, "HEAD", package.path()).is_err());

        fs::write(root.join("docs/a.md"), "[gone](gone.md)").unwrap();
        let error = write(root, "HEAD", &archive).unwrap_err().to_string();
        assert!(error.contains("missing file: gone.md"), "{error}");
    }
}
