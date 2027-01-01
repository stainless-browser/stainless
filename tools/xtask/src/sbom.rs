//! SPDX 2.3 and CycloneDX 1.6 SBOMs for a packaged preview.
//!
//! Both documents are a pure function of the package's build manifest and `Cargo.lock`, the
//! source revision's `chromium/services-inputs.json` and the product commit's time, so
//! release CI regenerates them and compares the bytes.

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use stainless_release::{is_hex, sha256, sha256_reader};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub(super) const SPDX_NAME: &str = "stainless-sbom.spdx.json";
pub(super) const CYCLONEDX_NAME: &str = "stainless-sbom.cdx.json";
const HOME: &str = "https://github.com/stainless-browser/stainless";
const TOOL: &str = "stainless-xtask";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Engine,
    EngineDependency,
    Patch,
    Crate,
    LocalService,
    FilterList,
    Tor,
}

#[derive(Debug, PartialEq, Eq)]
struct Component {
    kind: Kind,
    name: String,
    version: String,
    /// Where the exact bytes or revision come from, in SPDX download-location form.
    location: Option<String>,
    sha256: Option<String>,
    /// An SPDX license identifier, when the inputs record one.
    license: Option<String>,
    purl: Option<String>,
    /// False for inputs used to build the browser that are not part of it.
    shipped: bool,
}

pub(super) struct Inputs<'a> {
    pub build: &'a Value,
    pub cargo_lock: &'a str,
    pub services: &'a Value,
    /// Committer time of the product revision, in Unix seconds.
    pub created: u64,
}

pub(super) struct Documents {
    pub spdx: Vec<u8>,
    pub cyclonedx: Vec<u8>,
}

fn text<'a>(value: &'a Value, what: &str) -> Result<&'a str> {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .with_context(|| format!("SBOM input lacks {what}"))
}

fn digest<'a>(value: &'a Value, what: &str) -> Result<&'a str> {
    let hash = text(value, what)?;
    ensure!(
        is_hex(hash, 64),
        "SBOM input has an invalid SHA-256 for {what}"
    );
    Ok(hash)
}

fn engine(build: &Value) -> Result<Component> {
    let source = &build["source"]["chromium"];
    let revision = text(&source["revision"], "the Chromium revision")?;
    ensure!(
        is_hex(revision, 40),
        "SBOM input has an invalid Chromium revision"
    );
    let version = text(&source["version"], "the Chromium version")?;
    let repository = text(&source["repository"], "the Chromium repository")?;
    Ok(Component {
        kind: Kind::Engine,
        name: "chromium".into(),
        version: version.into(),
        location: Some(format!("git+{repository}@{revision}")),
        sha256: None,
        license: Some("BSD-3-Clause".into()),
        purl: Some(format!(
            "pkg:generic/chromium@{version}?vcs_url=git%2B{repository}%40{revision}"
        )),
        shipped: true,
    })
}

/// `gclient revinfo --actual` prints one `path: origin` line per resolved dependency, or
/// `path: None` for one the platform does not check out. An origin is a Git repository
/// (`https://host/repo.git@revision`), a CIPD package (`https://host/p/package/+/instance`)
/// or a storage object named after its content (`gs://bucket/object`). The engine's own line
/// is skipped: `engine` records it.
fn engine_dependencies(build: &Value) -> Result<Vec<Component>> {
    let listing = text(
        &build["resolved_dependencies"],
        "resolved Chromium dependencies",
    )?;
    let mut components = Vec::new();
    for line in listing.lines().filter(|line| !line.trim().is_empty()) {
        let (path, origin) = line
            .split_once(": ")
            .with_context(|| format!("Unrecognized resolved dependency line: {line}"))?;
        if path == "src" || origin == "None" {
            continue;
        }
        let (version, location) = if let Some(object) = origin.strip_prefix("gs://") {
            (object.rsplit('/').next().unwrap_or_default(), origin.into())
        } else if !origin.starts_with("https://") {
            bail!("Resolved dependency is not an HTTPS or storage source: {line}")
        } else if let Some((url, revision)) = origin.rsplit_once('@') {
            (revision, format!("git+{url}@{revision}"))
        } else if let Some((_, instance)) = origin.rsplit_once("/+/") {
            (instance, origin.into())
        } else {
            bail!("Resolved dependency has no revision: {line}")
        };
        ensure!(
            !version.is_empty(),
            "Resolved dependency has no revision: {line}"
        );
        components.push(Component {
            kind: Kind::EngineDependency,
            name: path.into(),
            version: version.into(),
            location: Some(location),
            sha256: None,
            license: None,
            purl: None,
            shipped: true,
        });
    }
    ensure!(
        !components.is_empty(),
        "The build manifest resolves no Chromium dependency"
    );
    Ok(components)
}

fn patches(build: &Value) -> Result<Vec<Component>> {
    let revision = text(&build["product_revision"], "the product revision")?;
    build["patches"]
        .as_array()
        .context("SBOM input lacks the patch list")?
        .iter()
        .map(|patch| {
            let path = text(&patch["path"], "a patch path")?;
            Ok(Component {
                kind: Kind::Patch,
                name: path.into(),
                version: revision.into(),
                location: Some(format!("git+{HOME}.git@{revision}#{path}")),
                sha256: Some(digest(&patch["sha256"], path)?.into()),
                license: Some("Apache-2.0".into()),
                purl: None,
                shipped: true,
            })
        })
        .collect()
}

/// The ad and tracker lists. Packages from before Stainless had them record none.
fn filter_lists(build: &Value) -> Result<Vec<Component>> {
    let Some(lists) = build.get("filter_lists") else {
        return Ok(Vec::new());
    };
    lists
        .as_array()
        .context("SBOM input has an invalid list of filter lists")?
        .iter()
        .map(|list| {
            let name = text(&list["name"], "a filter list name")?;
            Ok(Component {
                kind: Kind::FilterList,
                name: name.into(),
                version: text(&list["version"], name)?.into(),
                location: Some(text(&list["url"], name)?.into()),
                sha256: Some(digest(&list["sha256"], name)?.into()),
                license: Some(text(&list["license"], name)?.into()),
                purl: None,
                shipped: true,
            })
        })
        .collect()
}

/// The Tor Project's archive and the sources of what is in it. Packages without Tor record none.
fn tor(build: &Value) -> Result<Vec<Component>> {
    let Some(bundle) = build.get("tor") else {
        return Ok(Vec::new());
    };
    let component = |name: &str, source: &Value, license: Option<&str>| -> Result<_> {
        Ok(Component {
            kind: Kind::Tor,
            name: name.into(),
            version: text(&source["version"], name)?.into(),
            location: Some(text(&source["url"], name)?.into()),
            sha256: Some(digest(&source["sha256"], name)?.into()),
            license: license.map(str::to_owned),
            purl: None,
            shipped: true,
        })
    };
    let mut components = vec![component("tor-expert-bundle", bundle, None)?];
    for source in bundle["sources"]
        .as_array()
        .context("SBOM input lists no sources of Tor")?
    {
        let name = text(&source["name"], "a source of Tor")?;
        let license = text(&source["license"], name)?;
        components.push(component(name, source, Some(license))?);
    }
    // Comes in the archive, and its source is not in a release.
    if let Some(transport) = bundle.get("transport") {
        let name = text(&transport["name"], "the program for bridges")?;
        components.push(Component {
            kind: Kind::Tor,
            name: name.into(),
            version: text(&transport["version"], name)?.into(),
            location: None,
            sha256: None,
            license: Some(text(&transport["license"], name)?.into()),
            purl: None,
            shipped: true,
        });
    }
    Ok(components)
}

/// Reads the `[[package]]` tables of a version 4 `Cargo.lock`. Workspace members have no
/// `source`; every other package must come from crates.io with a checksum.
fn crates(lock: &str) -> Result<Vec<Component>> {
    ensure!(
        lock.lines().any(|line| line == "version = 4"),
        "Unsupported Cargo.lock format"
    );
    let mut components = Vec::new();
    for table in lock.split("[[package]]\n").skip(1) {
        let field = |name: &str| {
            table.lines().find_map(|line| {
                line.strip_prefix(name)?
                    .strip_prefix(" = \"")?
                    .strip_suffix('"')
            })
        };
        let name = field("name").context("Cargo.lock package has no name")?;
        let version = field("version")
            .with_context(|| format!("Cargo.lock package {name} has no version"))?;
        let Some(source) = field("source") else {
            continue;
        };
        ensure!(
            source == CRATES_IO,
            "Cargo.lock package {name} comes from an unexpected source: {source}"
        );
        let checksum = field("checksum")
            .filter(|checksum| is_hex(checksum, 64))
            .with_context(|| format!("Cargo.lock package {name} has no valid checksum"))?;
        components.push(Component {
            kind: Kind::Crate,
            name: name.into(),
            version: version.into(),
            location: Some(format!(
                "https://crates.io/api/v1/crates/{name}/{version}/download"
            )),
            sha256: Some(checksum.into()),
            license: None,
            purl: Some(format!("pkg:cargo/{name}@{version}")),
            shipped: true,
        });
    }
    ensure!(!components.is_empty(), "Cargo.lock lists no dependency");
    Ok(components)
}

fn local_services(services: &Value) -> Result<Vec<Component>> {
    let mut components = Vec::new();
    for (name, source) in services["sources"]
        .as_object()
        .context("Local-service inputs list no sources")?
    {
        let revision = text(&source["revision"], name)?;
        components.push(Component {
            kind: Kind::LocalService,
            name: name.clone(),
            version: format!("{}+{revision}", text(&source["version"], name)?),
            location: Some(text(&source["url"], name)?.into()),
            sha256: Some(digest(&source["sha256"], name)?.into()),
            license: Some(text(&source["license"], name)?.into()),
            purl: None,
            shipped: source["build_only"] != true,
        });
    }
    for (name, source) in services["embedded_sources"]
        .as_object()
        .context("Local-service inputs list no embedded sources")?
    {
        let parent = text(&source["parent"], name)?;
        components.push(Component {
            kind: Kind::LocalService,
            name: format!("{parent}/{}", text(&source["path"], name)?),
            version: text(&source["version"], name)?.into(),
            location: source["repository"].as_str().map(str::to_owned),
            sha256: Some(digest(&source["sha256"], name)?.into()),
            license: None,
            purl: None,
            shipped: true,
        });
    }
    Ok(components)
}

fn components(inputs: &Inputs) -> Result<Vec<Component>> {
    let mut all = vec![engine(inputs.build)?];
    all.extend(engine_dependencies(inputs.build)?);
    all.extend(patches(inputs.build)?);
    all.extend(crates(inputs.cargo_lock)?);
    all.extend(local_services(inputs.services)?);
    all.extend(filter_lists(inputs.build)?);
    all.extend(tor(inputs.build)?);
    let mut seen = BTreeSet::new();
    for component in &all {
        ensure!(
            seen.insert((component.kind as u8, &component.name, &component.version)),
            "Duplicate SBOM component: {} {}",
            component.name,
            component.version
        );
    }
    Ok(all)
}

/// Days-to-civil conversion (proleptic Gregorian), so the timestamp needs no clock crate.
fn timestamp(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let second = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second / 3_600,
        second % 3_600 / 60,
        second % 60
    )
}

fn identifier(index: usize, name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '.' {
                character
            } else {
                '-'
            }
        })
        .collect();
    format!("{index}-{safe}")
}

struct Product<'a> {
    version: &'a str,
    revision: &'a str,
    /// Identifies this exact set of inputs in both documents.
    fingerprint: String,
}

fn product<'a>(inputs: &'a Inputs) -> Result<Product<'a>> {
    let revision = text(&inputs.build["product_revision"], "the product revision")?;
    ensure!(
        is_hex(revision, 40),
        "SBOM input has an invalid product revision"
    );
    let mut material = serde_json::to_vec(inputs.build)?;
    material.extend_from_slice(inputs.cargo_lock.as_bytes());
    material.extend(serde_json::to_vec(inputs.services)?);
    Ok(Product {
        version: text(
            &inputs.build["source"]["product"]["version"],
            "the product version",
        )?,
        revision,
        fingerprint: sha256_reader(material.as_slice())?,
    })
}

fn spdx(inputs: &Inputs, product: &Product, components: &[Component]) -> Value {
    let root = "SPDXRef-Stainless";
    let mut packages = vec![json!({
        "SPDXID": root,
        "name": "Stainless",
        "versionInfo": product.version,
        "downloadLocation": format!("git+{HOME}.git@{}", product.revision),
        "filesAnalyzed": false,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "Apache-2.0",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "APPLICATION",
    })];
    let mut relationships = vec![json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root,
    })];
    for (index, component) in components.iter().enumerate() {
        let id = format!("SPDXRef-{}", identifier(index, &component.name));
        let mut package = json!({
            "SPDXID": id,
            "name": component.name,
            "versionInfo": component.version,
            "downloadLocation": component.location.as_deref().unwrap_or("NOASSERTION"),
            "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": component.license.as_deref().unwrap_or("NOASSERTION"),
            "copyrightText": "NOASSERTION",
        });
        if let Some(hash) = &component.sha256 {
            package["checksums"] = json!([{"algorithm": "SHA256", "checksumValue": hash}]);
        }
        if let Some(purl) = &component.purl {
            package["externalRefs"] = json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }]);
        }
        packages.push(package);
        relationships.push(if component.shipped {
            json!({"spdxElementId": root, "relationshipType": "CONTAINS", "relatedSpdxElement": id})
        } else {
            json!({"spdxElementId": id, "relationshipType": "BUILD_TOOL_OF", "relatedSpdxElement": root})
        });
    }
    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("Stainless {}", product.version),
        "documentNamespace": format!("{HOME}/sbom/{}/{}", product.version, product.fingerprint),
        "creationInfo": {
            "created": timestamp(inputs.created),
            "creators": [format!("Tool: {TOOL}")],
        },
        "packages": packages,
        "relationships": relationships,
    })
}

fn cyclonedx(inputs: &Inputs, product: &Product, components: &[Component]) -> Value {
    let root = "stainless";
    let hex = &product.fingerprint;
    // An RFC 9562 version 8 (custom) UUID taken from the input fingerprint.
    let serial = format!(
        "urn:uuid:{}-{}-8{}-8{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    );
    let mut listed = Vec::new();
    let mut references = Vec::new();
    for (index, component) in components.iter().enumerate() {
        let reference = identifier(index, &component.name);
        let mut entry = json!({
            "type": match component.kind {
                Kind::Patch => "file",
                Kind::FilterList => "data",
                _ => "library",
            },
            "bom-ref": reference,
            "name": component.name,
            "version": component.version,
            "scope": if component.shipped { "required" } else { "excluded" },
        });
        if let Some(hash) = &component.sha256 {
            entry["hashes"] = json!([{"alg": "SHA-256", "content": hash}]);
        }
        if let Some(license) = &component.license {
            entry["licenses"] = json!([{"license": {"id": license}}]);
        }
        if let Some(purl) = &component.purl {
            entry["purl"] = json!(purl);
        }
        if let Some(location) = &component.location {
            let (kind, url) = match location.strip_prefix("git+") {
                Some(url) => ("vcs", url),
                None => ("distribution", location.as_str()),
            };
            entry["externalReferences"] = json!([{"type": kind, "url": url}]);
        }
        listed.push(entry);
        references.push(reference);
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp(inputs.created),
            "tools": {"components": [{"type": "application", "name": TOOL}]},
            "component": {
                "type": "application",
                "bom-ref": root,
                "name": "Stainless",
                "version": product.version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "externalReferences": [
                    {"type": "vcs", "url": format!("{HOME}.git@{}", product.revision)},
                ],
            },
        },
        "components": listed,
        "dependencies": [{"ref": root, "dependsOn": references}],
    })
}

pub(super) fn generate(inputs: &Inputs) -> Result<Documents> {
    let components = components(inputs)?;
    let product = product(inputs)?;
    let render = |document: Value| -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(&document)?;
        bytes.push(b'\n');
        Ok(bytes)
    };
    Ok(Documents {
        spdx: render(spdx(inputs, &product, &components))?,
        cyclonedx: render(cyclonedx(inputs, &product, &components))?,
    })
}

/// Generates both documents from the package directory's build manifest and `Cargo.lock`.
fn for_package(directory: &Path, services: &Path, created: u64) -> Result<Documents> {
    let build: Value = serde_json::from_slice(
        &fs::read(directory.join("stainless-build.json")).context("Missing the build manifest")?,
    )
    .context("Malformed build manifest")?;
    let lock = directory.join("Cargo.lock");
    ensure!(
        build["cargo_lock_sha256"].as_str() == Some(&sha256(&lock)?),
        "The packaged Cargo.lock is not the one the browser was built with"
    );
    let services: Value = serde_json::from_slice(
        &fs::read(services).with_context(|| format!("Cannot read {}", services.display()))?,
    )
    .context("Malformed local-service inputs")?;
    generate(&Inputs {
        build: &build,
        cargo_lock: &fs::read_to_string(&lock)?,
        services: &services,
        created,
    })
}

pub(super) fn write(directory: &Path, services: &Path, created: u64) -> Result<()> {
    let documents = for_package(directory, services, created)?;
    fs::write(directory.join(SPDX_NAME), documents.spdx)?;
    fs::write(directory.join(CYCLONEDX_NAME), documents.cyclonedx)?;
    Ok(())
}

/// Refuses a package whose SBOMs are missing or differ from what its own inputs produce.
pub(super) fn verify(directory: &Path, services: &Path, created: u64) -> Result<()> {
    let documents = for_package(directory, services, created)?;
    for (name, expected) in [
        (SPDX_NAME, documents.spdx),
        (CYCLONEDX_NAME, documents.cyclonedx),
    ] {
        let actual = match fs::read(directory.join(name)) {
            Ok(actual) => actual,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                bail!("Package lacks {name}; repackage from a revision that generates SBOMs")
            }
            Err(error) => return Err(error).with_context(|| format!("Cannot read {name}")),
        };
        ensure!(
            actual == expected,
            "{name} does not match the package's build manifest, Cargo.lock and local-service inputs"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPDX_SCHEMA: &str = "spdx-2.3.schema.json";
    const CYCLONEDX_SCHEMA: &str = "bom-1.6.schema.json";

    const LOCK: &str = "# generated\nversion = 4\n\n\
        [[package]]\nname = \"fixture-crate\"\nversion = \"1.2.3\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
        checksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\
        dependencies = [\n \"other-crate\",\n]\n\n\
        [[package]]\nname = \"other-crate\"\nversion = \"0.4.0\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
        checksum = \"2222222222222222222222222222222222222222222222222222222222222222\"\n\n\
        [[package]]\nname = \"xtask\"\nversion = \"0.1.0\"\ndependencies = [\n \"fixture-crate\",\n]\n";

    fn build() -> Value {
        json!({
            "product_revision": "a".repeat(40),
            "cargo_lock_sha256": sha256_reader(LOCK.as_bytes()).unwrap(),
            "source": {
                "chromium": {
                    "repository": "https://chromium.invalid/src.git",
                    "revision": "b".repeat(40),
                    "version": "160.0.1.2",
                },
                "product": {"version": "0.1.0-preview.99"},
            },
            "patches": [
                {"path": "chromium/patches/0001-fixture.patch", "sha256": "3".repeat(64)},
            ],
            "filter_lists": [
                {
                    "name": "Fixture List", "version": "202601020304", "license": "CC-BY-SA-3.0",
                    "url": "https://lists.invalid/fixture.txt", "sha256": "7".repeat(64),
                },
            ],
            "tor": {
                "version": "8.0", "url": "https://tor.invalid/bundle.tar.gz", "sha256": "8".repeat(64),
                "sources": [{
                    "name": "tor", "version": "0.0.8", "license": "GPL-3.0-only",
                    "url": "https://tor.invalid/tor-0.0.8.tar.gz", "sha256": "9".repeat(64),
                }],
                "transport": {"name": "lyrebird", "version": "0.0.9", "license": "BSD-2-Clause"},
            },
            "resolved_dependencies": format!(
                "src: https://chromium.invalid/src.git@{}\n\
                 src/third_party/fixture: https://deps.invalid/fixture.git@{}\n\
                 src/third_party/unused: None\n\
                 src/tools/packaged:fixture/mac-arm64: https://packages.invalid/p/fixture/mac-arm64/+/Instance-12\n\
                 src/test/data:object-9f: gs://bucket.invalid/data/object-9f\n",
                "b".repeat(40),
                "c".repeat(40)
            ),
        })
    }

    fn services() -> Value {
        json!({
            "sources": {
                "speech": {
                    "version": "1.0.0", "revision": "d".repeat(40), "license": "MIT",
                    "url": "https://sources.invalid/speech.tar.gz", "sha256": "4".repeat(64),
                },
                "voice-data": {
                    "version": "2.0.0", "revision": "e".repeat(40), "license": "GPL-3.0-or-later",
                    "url": "https://sources.invalid/voice.tar.gz", "sha256": "5".repeat(64),
                    "build_only": true,
                },
            },
            "embedded_sources": {
                "header": {
                    "version": "3.0.0", "parent": "speech", "path": "include/header.hpp",
                    "sha256": "6".repeat(64),
                },
            },
        })
    }

    fn documents(build: &Value, lock: &str, services: &Value) -> Result<(Value, Value)> {
        let documents = generate(&Inputs {
            build,
            cargo_lock: lock,
            services,
            created: 1_800_000_000,
        })?;
        Ok((
            serde_json::from_slice(&documents.spdx)?,
            serde_json::from_slice(&documents.cyclonedx)?,
        ))
    }

    #[test]
    fn both_documents_list_every_input_with_its_version_and_hash() {
        let (spdx, cyclonedx) = documents(&build(), LOCK, &services()).unwrap();
        // name, version, SHA-256, shipped
        let expected = [
            ("chromium", "160.0.1.2".to_owned(), None, true),
            ("src/third_party/fixture", "c".repeat(40), None, true),
            (
                "src/tools/packaged:fixture/mac-arm64",
                "Instance-12".into(),
                None,
                true,
            ),
            ("src/test/data:object-9f", "object-9f".into(), None, true),
            (
                "chromium/patches/0001-fixture.patch",
                "a".repeat(40),
                Some("3".repeat(64)),
                true,
            ),
            ("fixture-crate", "1.2.3".into(), Some("1".repeat(64)), true),
            ("other-crate", "0.4.0".into(), Some("2".repeat(64)), true),
            (
                "speech",
                format!("1.0.0+{}", "d".repeat(40)),
                Some("4".repeat(64)),
                true,
            ),
            (
                "voice-data",
                format!("2.0.0+{}", "e".repeat(40)),
                Some("5".repeat(64)),
                false,
            ),
            (
                "speech/include/header.hpp",
                "3.0.0".into(),
                Some("6".repeat(64)),
                true,
            ),
            (
                "Fixture List",
                "202601020304".into(),
                Some("7".repeat(64)),
                true,
            ),
            (
                "tor-expert-bundle",
                "8.0".into(),
                Some("8".repeat(64)),
                true,
            ),
            ("tor", "0.0.8".into(), Some("9".repeat(64)), true),
            ("lyrebird", "0.0.9".into(), None, true),
        ];
        let packages = spdx["packages"].as_array().unwrap();
        let listed = cyclonedx["components"].as_array().unwrap();
        // The described product comes first in SPDX; the workspace's own crate is not listed.
        assert_eq!(packages.len(), expected.len() + 1);
        assert_eq!(listed.len(), expected.len());
        for (index, (name, version, hash, shipped)) in expected.iter().enumerate() {
            let package = &packages[index + 1];
            assert_eq!(package["name"], *name);
            assert_eq!(package["versionInfo"], *version);
            assert_eq!(
                package["checksums"][0]["checksumValue"].as_str(),
                hash.as_deref(),
                "{name}"
            );
            let component = &listed[index];
            assert_eq!(component["name"], *name);
            assert_eq!(component["version"], *version);
            assert_eq!(component["hashes"][0]["content"].as_str(), hash.as_deref());
            assert_eq!(
                component["scope"],
                if *shipped { "required" } else { "excluded" }
            );
        }
        assert_eq!(listed[5]["purl"], "pkg:cargo/fixture-crate@1.2.3");
        assert_eq!(
            listed[8]["licenses"][0]["license"]["id"],
            "GPL-3.0-or-later"
        );
        assert_eq!(listed[4]["type"], "file");
        assert_eq!(listed[10]["type"], "data");
        assert_eq!(listed[10]["licenses"][0]["license"]["id"], "CC-BY-SA-3.0");
        assert_eq!(
            listed[2]["externalReferences"][0]["url"],
            "https://packages.invalid/p/fixture/mac-arm64/+/Instance-12"
        );
        assert_eq!(
            listed[3]["externalReferences"][0],
            json!({"type": "distribution", "url": "gs://bucket.invalid/data/object-9f"})
        );
        assert_eq!(
            listed[1]["externalReferences"][0],
            json!({"type": "vcs", "url": format!("https://deps.invalid/fixture.git@{}", "c".repeat(40))})
        );
    }

    fn schema(name: &str) -> Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/sbom-schemas")
            .join(name);
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    /// Lists where a document breaks its official schema, including string formats.
    fn violations(schema_name: &str, document: &Value) -> Vec<String> {
        // The CycloneDX schema refers to these two by relative URL.
        let registry = jsonschema::Registry::new()
            .add(
                "http://cyclonedx.org/schema/spdx.schema.json",
                schema("spdx.schema.json"),
            )
            .unwrap()
            .add(
                "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                schema("jsf-0.82.schema.json"),
            )
            .unwrap()
            .prepare()
            .unwrap();
        jsonschema::options()
            .with_registry(&registry)
            .should_validate_formats(true)
            .build(&schema(schema_name))
            .unwrap()
            .iter_errors(document)
            .map(|error| format!("{}: {error}", error.instance_path()))
            .collect()
    }

    fn assert_official_schemas(spdx: &Value, cyclonedx: &Value) {
        assert_eq!(violations(SPDX_SCHEMA, spdx), [""; 0]);
        assert_eq!(violations(CYCLONEDX_SCHEMA, cyclonedx), [""; 0]);
    }

    #[test]
    fn documents_validate_against_the_official_schemas() {
        let (spdx, cyclonedx) = documents(&build(), LOCK, &services()).unwrap();
        assert_official_schemas(&spdx, &cyclonedx);

        // The repository's own crates and local-service inputs, with their real licenses.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
        let services =
            serde_json::from_slice(&fs::read(root.join("chromium/services-inputs.json")).unwrap())
                .unwrap();
        let mut build = build();
        build["cargo_lock_sha256"] = json!(sha256_reader(lock.as_bytes()).unwrap());
        let (spdx, cyclonedx) = documents(&build, &lock, &services).unwrap();
        assert_official_schemas(&spdx, &cyclonedx);
    }

    #[test]
    fn official_schemas_reject_broken_documents() {
        let (spdx, cyclonedx) = documents(&build(), LOCK, &services()).unwrap();
        for (schema_name, document, pointer, invalid) in [
            (SPDX_SCHEMA, &spdx, "/packages/0/SPDXID", json!(7)),
            (
                SPDX_SCHEMA,
                &spdx,
                "/relationships/0/relationshipType",
                json!("SHIPS"),
            ),
            (CYCLONEDX_SCHEMA, &cyclonedx, "/serialNumber", json!("1")),
            (
                CYCLONEDX_SCHEMA,
                &cyclonedx,
                "/metadata/timestamp",
                json!("yesterday"),
            ),
            // Resolved through the separate license schema.
            (
                CYCLONEDX_SCHEMA,
                &cyclonedx,
                "/components/8/licenses/0/license/id",
                json!("Synthetic-1.0"),
            ),
        ] {
            let mut document = document.clone();
            *document.pointer_mut(pointer).unwrap() = invalid;
            assert!(!violations(schema_name, &document).is_empty(), "{pointer}");
        }
    }

    #[test]
    fn documents_carry_the_fields_their_formats_require() {
        let (spdx, cyclonedx) = documents(&build(), LOCK, &services()).unwrap();
        assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
        assert_eq!(spdx["dataLicense"], "CC0-1.0");
        assert_eq!(spdx["SPDXID"], "SPDXRef-DOCUMENT");
        assert_eq!(spdx["creationInfo"]["created"], "2027-01-15T08:00:00Z");
        assert_eq!(
            spdx["creationInfo"]["creators"],
            json!(["Tool: stainless-xtask"])
        );
        assert!(
            spdx["documentNamespace"].as_str().unwrap().starts_with(
                "https://github.com/stainless-browser/stainless/sbom/0.1.0-preview.99/"
            )
        );
        let mut identifiers = BTreeSet::new();
        for package in spdx["packages"].as_array().unwrap() {
            let id = package["SPDXID"].as_str().unwrap();
            assert!(
                id.strip_prefix("SPDXRef-").is_some_and(|rest| rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')),
                "{id}"
            );
            assert!(identifiers.insert(id), "{id}");
            for field in [
                "name",
                "downloadLocation",
                "licenseConcluded",
                "licenseDeclared",
                "copyrightText",
            ] {
                assert!(package[field].is_string(), "{id} {field}");
            }
            assert_eq!(package["filesAnalyzed"], false);
        }
        let relationships = spdx["relationships"].as_array().unwrap();
        assert_eq!(relationships.len(), identifiers.len());
        assert_eq!(relationships[0]["relationshipType"], "DESCRIBES");
        for relationship in relationships {
            for end in ["spdxElementId", "relatedSpdxElement"] {
                let id = relationship[end].as_str().unwrap();
                assert!(id == "SPDXRef-DOCUMENT" || identifiers.contains(id), "{id}");
            }
        }
        assert_eq!(
            relationships
                .iter()
                .filter(|relationship| relationship["relationshipType"] == "BUILD_TOOL_OF")
                .count(),
            1
        );

        assert_eq!(cyclonedx["bomFormat"], "CycloneDX");
        assert_eq!(cyclonedx["specVersion"], "1.6");
        assert_eq!(cyclonedx["version"], 1);
        let serial = cyclonedx["serialNumber"].as_str().unwrap();
        let groups: Vec<_> = serial
            .strip_prefix("urn:uuid:")
            .unwrap()
            .split('-')
            .collect();
        assert_eq!(
            groups.iter().map(|group| group.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(groups.concat().bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(
            cyclonedx["metadata"]["component"]["version"],
            "0.1.0-preview.99"
        );
        let references: BTreeSet<_> = cyclonedx["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|component| component["bom-ref"].as_str().unwrap())
            .collect();
        let depends: Vec<_> = cyclonedx["dependencies"][0]["dependsOn"]
            .as_array()
            .unwrap()
            .iter()
            .map(|reference| reference.as_str().unwrap())
            .collect();
        assert_eq!(references.len(), depends.len());
        assert!(
            depends
                .iter()
                .all(|reference| references.contains(reference))
        );
    }

    #[test]
    fn output_is_reproducible_and_follows_every_input() {
        let render = |build: &Value, lock: &str, services: &Value, created| {
            let documents = generate(&Inputs {
                build,
                cargo_lock: lock,
                services,
                created,
            })
            .unwrap();
            (documents.spdx, documents.cyclonedx)
        };
        let base = render(&build(), LOCK, &services(), 1_800_000_000);
        assert_eq!(base, render(&build(), LOCK, &services(), 1_800_000_000));
        let mut patched = build();
        patched["patches"][0]["sha256"] = json!("7".repeat(64));
        let mut other_services = services();
        other_services["sources"]["speech"]["sha256"] = json!("8".repeat(64));
        for changed in [
            render(&patched, LOCK, &services(), 1_800_000_000),
            render(
                &build(),
                &LOCK.replace("1.2.3", "1.2.4"),
                &services(),
                1_800_000_000,
            ),
            render(&build(), LOCK, &other_services, 1_800_000_000),
            render(&build(), LOCK, &services(), 1_800_000_001),
        ] {
            assert_ne!(changed.0, base.0);
            assert_ne!(changed.1, base.1);
        }
    }

    #[test]
    fn refuses_incomplete_or_unpinned_inputs() {
        let mut cases: Vec<(Value, String, Value, &str)> = Vec::new();
        let mut value = build();
        value["patches"][0]["sha256"] = json!("short");
        cases.push((value, LOCK.into(), services(), "invalid SHA-256"));
        let mut value = build();
        value["resolved_dependencies"] = json!("src/third_party/fixture: https://deps.invalid/x\n");
        cases.push((value, LOCK.into(), services(), "no revision"));
        let mut value = build();
        value["resolved_dependencies"] =
            json!("src/third_party/fixture: http://deps.invalid/x@1\n");
        cases.push((
            value,
            LOCK.into(),
            services(),
            "not an HTTPS or storage source",
        ));
        let mut value = build();
        value["resolved_dependencies"] = json!("src/test/data:object: gs://bucket.invalid/data/\n");
        cases.push((value, LOCK.into(), services(), "no revision"));
        let mut value = build();
        value["resolved_dependencies"] = json!("");
        cases.push((
            value,
            LOCK.into(),
            services(),
            "resolved Chromium dependencies",
        ));
        let mut value = build();
        value["source"]["chromium"]["revision"] = json!("main");
        cases.push((value, LOCK.into(), services(), "invalid Chromium revision"));
        cases.push((
            build(),
            LOCK.replace(
                "registry+https://github.com/rust-lang/crates.io-index",
                "git+https://example.invalid/x",
            ),
            services(),
            "unexpected source",
        ));
        cases.push((
            build(),
            LOCK.replace(&"2".repeat(64), "none"),
            services(),
            "no valid checksum",
        ));
        cases.push((
            build(),
            LOCK.replace("version = 4", "version = 3"),
            services(),
            "Unsupported",
        ));
        let mut value = services();
        value["sources"]["speech"]["license"] = json!("");
        cases.push((build(), LOCK.into(), value, "lacks speech"));
        let mut value = build();
        value["patches"] = json!([value["patches"][0], value["patches"][0]]);
        cases.push((value, LOCK.into(), services(), "Duplicate SBOM component"));
        for (build, lock, services, expected) in cases {
            let error = documents(&build, &lock, &services).unwrap_err().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn verification_refuses_missing_stale_or_edited_sboms() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let services_path = path.join("services-inputs.json");
        fs::write(&services_path, serde_json::to_vec(&services()).unwrap()).unwrap();
        fs::write(path.join("Cargo.lock"), LOCK).unwrap();
        fs::write(
            path.join("stainless-build.json"),
            serde_json::to_vec(&build()).unwrap(),
        )
        .unwrap();
        let missing = verify(path, &services_path, 1_800_000_000)
            .unwrap_err()
            .to_string();
        assert!(
            missing.contains("Package lacks stainless-sbom.spdx.json"),
            "{missing}"
        );

        write(path, &services_path, 1_800_000_000).unwrap();
        verify(path, &services_path, 1_800_000_000).unwrap();

        let cyclonedx = path.join(CYCLONEDX_NAME);
        let original = fs::read_to_string(&cyclonedx).unwrap();
        fs::write(
            &cyclonedx,
            original.replace("fixture-crate", "another-crate"),
        )
        .unwrap();
        let edited = verify(path, &services_path, 1_800_000_000)
            .unwrap_err()
            .to_string();
        assert!(
            edited.contains("stainless-sbom.cdx.json does not match"),
            "{edited}"
        );
        fs::write(&cyclonedx, original).unwrap();

        fs::write(path.join("Cargo.lock"), LOCK.replace("0.4.0", "0.4.1")).unwrap();
        let stale = verify(path, &services_path, 1_800_000_000)
            .unwrap_err()
            .to_string();
        assert!(
            stale.contains("not the one the browser was built with"),
            "{stale}"
        );
        fs::write(path.join("Cargo.lock"), LOCK).unwrap();

        let mut other = services();
        other["sources"]["speech"]["version"] = json!("1.0.1");
        fs::write(&services_path, serde_json::to_vec(&other).unwrap()).unwrap();
        assert!(verify(path, &services_path, 1_800_000_000).is_err());
    }

    #[test]
    fn checked_in_inputs_are_covered() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
        let listed = crates(&lock).unwrap();
        let external = lock.matches("\nsource = \"").count();
        assert!(external > 100, "{external}");
        assert_eq!(listed.len(), external);
        let services: Value =
            serde_json::from_slice(&fs::read(root.join("chromium/services-inputs.json")).unwrap())
                .unwrap();
        let local = local_services(&services).unwrap();
        assert_eq!(
            local.len(),
            services["sources"].as_object().unwrap().len()
                + services["embedded_sources"].as_object().unwrap().len()
        );
        assert!(local.iter().any(|component| !component.shipped));
    }

    /// Opt-in: point STAINLESS_SBOM_PACKAGE at a directory holding a published package's
    /// `stainless-build.json` and `Cargo.lock` to cover real `gclient revinfo` output.
    #[test]
    #[ignore = "needs STAINLESS_SBOM_PACKAGE"]
    fn published_package_inputs_generate_both_documents() {
        let package = std::env::var_os("STAINLESS_SBOM_PACKAGE")
            .expect("set STAINLESS_SBOM_PACKAGE to a downloaded package directory");
        let package = Path::new(&package);
        let services =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../chromium/services-inputs.json");
        // STAINLESS_SBOM_OUTPUT keeps the generated documents for inspection.
        let temporary = tempfile::tempdir().unwrap();
        let output = std::env::var_os("STAINLESS_SBOM_OUTPUT")
            .map_or_else(|| temporary.path().to_owned(), std::path::PathBuf::from);
        for name in ["stainless-build.json", "Cargo.lock"] {
            fs::copy(package.join(name), output.join(name)).unwrap();
        }
        write(&output, &services, 1_800_000_000).unwrap();
        verify(&output, &services, 1_800_000_000).unwrap();
        let build: Value =
            serde_json::from_slice(&fs::read(package.join("stainless-build.json")).unwrap())
                .unwrap();
        let resolved = build["resolved_dependencies"]
            .as_str()
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("src: ") && !line.ends_with(": None"))
            .count();
        let cyclonedx: Value =
            serde_json::from_slice(&fs::read(output.join(CYCLONEDX_NAME)).unwrap()).unwrap();
        let spdx: Value =
            serde_json::from_slice(&fs::read(output.join(SPDX_NAME)).unwrap()).unwrap();
        assert_official_schemas(&spdx, &cyclonedx);
        let listed = cyclonedx["components"].as_array().unwrap();
        let count = |prefix: &str| {
            listed
                .iter()
                .filter(|component| component["name"].as_str().unwrap().starts_with(prefix))
                .count()
        };
        assert_eq!(count("src/"), resolved);
        assert_eq!(
            count("chromium/patches/"),
            build["patches"].as_array().unwrap().len()
        );
        println!(
            "{} components: {resolved} Chromium dependencies, {} patches",
            listed.len(),
            count("chromium/patches/")
        );
    }

    #[test]
    fn timestamps_are_utc_calendar_dates() {
        for (seconds, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_797_618_336, "2026-12-18T18:25:36Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(timestamp(seconds), expected);
        }
    }
}
