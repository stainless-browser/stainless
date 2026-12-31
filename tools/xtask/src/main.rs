mod chromium;
mod docs;
mod filter_lists;
mod local_services;
mod package;
mod profiles;
#[cfg(test)]
mod public_formats;
mod reapi;
mod release_notes;
mod sbom;
mod smoke;
mod tor;
mod update_keys;
mod update_patches;

use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use stainless_release::{Product, is_hex, macos_version, sha256};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    repository: String,
    revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RustToolchain {
    version: String,
    archive_url: String,
    sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Platform {
    os: String,
    arch: String,
    minimum_macos: String,
    minimum_xcode: String,
    minimum_sdk: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    chromium: Source,
    depot_tools: Source,
    rust: RustToolchain,
    platform: Platform,
    product: Product,
    patches: Vec<PathBuf>,
}

struct Workspace {
    root: PathBuf,
    cache: PathBuf,
    manifest: Manifest,
    developer_dir: Option<PathBuf>,
    reapi: Option<reapi::Cache>,
}

impl Workspace {
    fn load() -> Result<Self> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .context("Cannot locate repository root")?
            .to_owned();
        let manifest: Manifest =
            serde_json::from_slice(&fs::read(root.join("chromium/manifest.json"))?)
                .context("Invalid Chromium manifest")?;
        ensure!(manifest.schema_version == 1, "Unsupported source manifest");
        ensure!(
            is_hex(&manifest.chromium.revision, 40),
            "Chromium must use a full revision"
        );
        ensure!(
            is_hex(&manifest.depot_tools.revision, 40),
            "depot_tools must use a full revision"
        );
        ensure!(
            manifest.chromium.repository == "https://chromium.googlesource.com/chromium/src.git",
            "Untrusted Chromium source"
        );
        ensure!(
            manifest.depot_tools.repository
                == "https://chromium.googlesource.com/chromium/tools/depot_tools.git",
            "Untrusted depot_tools source"
        );
        manifest.product.validate()?;
        for patch in &manifest.patches {
            ensure!(
                patch.starts_with("chromium/patches")
                    && patch
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_))),
                "Patch path escapes the repository"
            );
        }
        let cache = std::env::var_os("STAINLESS_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                    .join("Library/Caches/StainlessBuild")
            });
        ensure!(cache.is_absolute(), "STAINLESS_CACHE_DIR must be absolute");
        ensure!(
            !cache.starts_with(&root),
            "Keep Chromium history outside the Stainless repository"
        );
        ensure!(
            !cache
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir)),
            "The build cache path cannot contain parent-directory components"
        );
        ensure!(
            !cache.to_string_lossy().contains(char::is_whitespace),
            "Chromium's source/cache path cannot contain whitespace"
        );
        let developer_dir = if std::env::consts::OS == "macos" {
            let explicit = std::env::var_os("DEVELOPER_DIR").filter(|value| !value.is_empty());
            let selected = if explicit.is_none() {
                output(Command::new("xcode-select").arg("-p"))?
            } else {
                String::new()
            };
            choose_developer_directory(
                explicit,
                &selected,
                Path::new("/Applications/Xcode.app/Contents/Developer"),
            )
        } else {
            None
        };
        ensure!(
            developer_dir
                .as_ref()
                .is_none_or(|directory| directory.is_absolute()),
            "DEVELOPER_DIR must identify an absolute Xcode developer directory"
        );
        Ok(Self {
            root,
            cache,
            manifest,
            developer_dir,
            reapi: reapi::Cache::from_env()?,
        })
    }

    fn checkout(&self) -> PathBuf {
        self.cache
            .join("chromium")
            .join(&self.manifest.chromium.revision)
    }

    fn source(&self) -> PathBuf {
        self.checkout().join("src")
    }
    fn depot(&self) -> PathBuf {
        self.cache
            .join("depot_tools")
            .join(&self.manifest.depot_tools.revision)
    }
    // Cache-mode builds use their own directory, so cached objects never reach packaging.
    fn output_name(&self) -> &'static str {
        if self.reapi.is_some() {
            reapi::CACHE_OUTPUT
        } else {
            reapi::OFFLINE_OUTPUT
        }
    }

    fn output(&self) -> PathBuf {
        self.source().join(self.output_name())
    }

    fn reapi_salt(&self) -> Result<reapi::Salt> {
        reapi::Salt::new(
            &output(self.command("xcodebuild").arg("-version"))?,
            &output(
                self.command("xcrun")
                    .args(["--sdk", "macosx", "--show-sdk-build-version"]),
            )?,
        )
    }

    fn helper_binary(&self, name: &str) -> PathBuf {
        self.root
            .join("target/aarch64-apple-darwin/release")
            .join(name)
    }

    fn updater_binary(&self) -> PathBuf {
        self.helper_binary("stainless-update")
    }

    fn lock_cache(&self) -> Result<std::fs::File> {
        fs::create_dir_all(&self.cache)?;
        ensure!(
            !fs::canonicalize(&self.cache)?.starts_with(fs::canonicalize(&self.root)?),
            "Build cache resolves inside the Stainless checkout"
        );
        let lock = std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(
                self.cache
                    .join(format!(".source-{}.lock", self.manifest.chromium.revision)),
            )?;
        lock.try_lock_exclusive().context(
            "Another Stainless source/build/package operation uses this cache. Wait or choose another STAINLESS_CACHE_DIR"
        )?;
        Ok(lock)
    }

    fn chromium_command(&self, tool: &str) -> Result<Command> {
        let mut command = self.command(self.depot().join(tool));
        let mut paths = vec![self.depot()];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        command
            .env("PATH", std::env::join_paths(paths)?)
            .env_remove("GOOGLE_API_KEY")
            .env_remove("GOOGLE_DEFAULT_CLIENT_ID")
            .env_remove("GOOGLE_DEFAULT_CLIENT_SECRET")
            .env_remove("FORCE_MAC_TOOLCHAIN")
            .env("DEPOT_TOOLS_DIR", self.depot())
            .env("DEPOT_TOOLS_BOOTSTRAP_PYTHON3", "1")
            .env("DEPOT_TOOLS_UPDATE", "0")
            .env("DEPOT_TOOLS_METRICS", "0")
            .env("DEPOT_TOOLS_WIN_TOOLCHAIN", "0");
        command.envs(lfs_passthrough(
            std::env::var("GIT_CONFIG_COUNT").ok().as_deref(),
        )?);
        reapi::scrub_environment(&mut command);
        Ok(command)
    }

    /// The interpreter for the script fixtures: the pinned depot_tools Python once
    /// bootstrap has installed it, else `python3` from PATH when it is new enough. The
    /// `python3` that ships with Xcode is too old for them.
    fn fixture_python(&self) -> Result<Command> {
        if self.depot().join("python3_bin_reldir.txt").is_file() {
            return self.chromium_command("python-bin/python3");
        }
        let found = output(self.command("python3").args([
            "-c",
            "import sys; print('%d.%d' % sys.version_info[:2])",
        ]))
        .context(
            "The script fixtures need Python. Run ./tools/stainless bootstrap for the pinned interpreter, or put python3 3.11 or newer on PATH",
        )?;
        ensure!(
            python_runs_fixtures(found.trim()),
            "The script fixtures need Python 3.11 or newer; python3 on PATH is {}. Run ./tools/stainless bootstrap for the pinned interpreter, or put a newer python3 first on PATH",
            found.trim()
        );
        Ok(self.command("python3"))
    }

    fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        if let Some(directory) = &self.developer_dir {
            command.env("DEVELOPER_DIR", directory);
        }
        command
    }

    fn doctor(&self) -> Result<()> {
        ensure!(
            std::env::consts::OS == "macos" && std::env::consts::ARCH == "aarch64",
            "Source builds currently require Apple Silicon macOS"
        );
        let xcode = output(self.command("xcodebuild").arg("-version"))
            .context("Full Xcode could not be used. Point DEVELOPER_DIR at an installed Xcode 26.6+ developer directory and accept its license. Command Line Tools selection alone does not mean Xcode is absent")?;
        let version = xcode
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("Xcode "))
            .context("Cannot determine Xcode version")?;
        ensure!(
            macos_version(version)? >= macos_version(&self.manifest.platform.minimum_xcode)?,
            "Xcode {} or newer is required; found {version}",
            self.manifest.platform.minimum_xcode
        );
        let sdk = output(
            self.command("xcrun")
                .args(["--sdk", "macosx", "--show-sdk-version"]),
        )?;
        ensure!(
            macos_version(sdk.trim())? >= macos_version(&self.manifest.platform.minimum_sdk)?,
            "macOS SDK {} or newer is required; found {}",
            self.manifest.platform.minimum_sdk,
            sdk.trim()
        );
        let service_inputs: serde_json::Value = serde_json::from_slice(
            &fs::read(self.root.join("chromium/services-inputs.json"))
                .context("Cannot read chromium/services-inputs.json")?,
        )?;
        if let Some(note) = local_services::xcode_mismatch(&service_inputs, &xcode, &sdk)? {
            eprintln!("Warning: {note}");
        }
        output(self.command("xcrun").args(["metal", "--version"]))
            .context("The selected Xcode is missing its Metal compiler. Run DEVELOPER_DIR=/path/to/Xcode.app/Contents/Developer xcodebuild -downloadComponent MetalToolchain, then retry doctor")?;
        let rust = output(Command::new("rustc").arg("--version"))?;
        ensure!(
            rust.split_whitespace().nth(1) == Some(self.manifest.rust.version.as_str()),
            "Use pinned Rust {}",
            self.manifest.rust.version
        );
        let memory: u64 = output(Command::new("sysctl").args(["-n", "hw.memsize"]))?
            .trim()
            .parse()?;
        ensure!(
            memory >= 16 * 1024 * 1024 * 1024,
            "At least 16 GiB RAM is required for a Chromium build"
        );
        fs::create_dir_all(&self.cache)?;
        let usage = output(Command::new("df").arg("-Pk").arg(&self.cache))?;
        let (device, available) = parse_disk_usage(&usage)?;
        let disk: serde_json::Value = serde_json::to_value(
            plist::Value::from_reader_xml(
                &run_output(
                    Command::new("diskutil")
                        .args(["info", "-plist"])
                        .arg(device),
                )?
                .stdout[..],
            )
            .context("Cannot inspect the build volume")?,
        )?;
        ensure!(
            disk["FilesystemType"] == "apfs",
            "Chromium requires an APFS build volume"
        );
        ensure!(
            available >= 100 * 1024 * 1024 * 1024,
            "Need at least 100 GiB free for source/build output"
        );
        println!(
            "Apple Silicon macOS; {version}; SDK {}; Rust {}; {} GiB available",
            sdk.trim(),
            self.manifest.rust.version,
            available / 1024 / 1024 / 1024
        );
        if let Some(directory) = &self.developer_dir {
            println!("Process-local developer directory: {}", directory.display());
        }
        println!("{}", reapi::describe(self.reapi.as_ref()));
        if let Some(cache) = &self.reapi {
            println!("Compile cache platform: {}", self.reapi_salt()?.platform());
            cache.check_reachable()?;
            println!("Compile cache reachable at {}", cache.address);
        }
        Ok(())
    }

    fn fetch(&self, jobs: usize) -> Result<()> {
        fs::create_dir_all(&self.cache)?;
        self.prepare_depot_tools()?;
        self.configure_checkout()?;
        let patched = if self.source().join(".git").exists() {
            self.check_source_revision()?;
            self.check_patch_state()?
        } else {
            false
        };
        if patched {
            // gclient refuses to sync a checkout with local edits, and the applied patch
            // stack is one. The earlier sync finished before the stack was applied, so
            // confirm its result instead of repeating it.
            println!(
                "Chromium is already at the pinned revision with the complete patch stack; \
                 checking dependency checkouts instead of syncing"
            );
            self.check_dependency_revisions()?;
        } else {
            run(self
                .chromium_command("gclient")?
                .current_dir(self.checkout())
                .args(["sync", "--no-history", "--nohooks", "--revision"])
                .arg(format!("src@{}", self.manifest.chromium.revision))
                .arg(format!("--jobs={jobs}")))?;
            self.check_source_revision()?;
        }
        self.apply_patches()
    }

    fn check_dependency_revisions(&self) -> Result<()> {
        let revisions = |actual: bool| -> Result<String> {
            let mut command = self.chromium_command("gclient")?;
            command.current_dir(self.checkout()).arg("revinfo");
            if actual {
                command.arg("--actual");
            }
            output(&mut command)
        };
        let (count, mismatches) = dependency_mismatches(&revisions(false)?, &revisions(true)?);
        ensure!(
            count > 0,
            "The pinned DEPS lists no Git dependency; the checkout in {} is incomplete",
            self.checkout().display()
        );
        ensure!(
            mismatches.is_empty(),
            "{} Chromium dependency checkouts differ from the pinned DEPS:\n{}\nRestore them, or move {} aside and run bootstrap again",
            mismatches.len(),
            mismatches.join("\n"),
            self.checkout().display()
        );
        println!("{count} Git dependency checkouts match the pinned DEPS");
        Ok(())
    }

    fn prepare_depot_tools(&self) -> Result<()> {
        pinned_git_checkout(&self.depot(), &self.manifest.depot_tools)?;
        run(self
            .chromium_command("ensure_bootstrap")?
            .current_dir(self.depot()))?;
        ensure!(
            self.depot().join("python3_bin_reldir.txt").is_file(),
            "Pinned depot_tools bootstrap did not initialize its Python shim"
        );
        let python = output(
            self.chromium_command("python-bin/python3")?
                .arg("--version"),
        )
        .context("Pinned depot_tools Python is unavailable after bootstrap")?;
        println!("Pinned depot_tools runtime: {}", python.trim());
        Ok(())
    }

    fn configure_checkout(&self) -> Result<()> {
        fs::create_dir_all(self.checkout())?;
        let config = Self::gclient_configuration(&self.manifest.chromium.repository, false);
        let config_path = self.checkout().join(".gclient");
        if config_path.exists() {
            let existing = fs::read_to_string(&config_path)?;
            ensure!(
                existing == config
                    || existing
                        == Self::gclient_configuration(&self.manifest.chromium.repository, true),
                "Existing .gclient differs; refusing to overwrite"
            );
            if existing == config {
                return Ok(());
            }
        }
        fs::write(config_path, config)?;
        Ok(())
    }

    fn check_source_revision(&self) -> Result<()> {
        let revision = output(
            Command::new("git")
                .arg("-C")
                .arg(self.source())
                .args(["rev-parse", "HEAD"]),
        )?;
        ensure!(
            revision.trim() == self.manifest.chromium.revision,
            "Chromium checkout is on another revision"
        );
        Ok(())
    }

    fn patch_command(&self) -> Command {
        let mut command = Command::new("git");
        command.arg("-C").arg(self.source()).arg("apply");
        command
    }

    fn patch_paths(&self) -> Vec<PathBuf> {
        self.manifest
            .patches
            .iter()
            .map(|path| self.root.join(path))
            .collect()
    }

    fn check_patch_state(&self) -> Result<bool> {
        let patches = self.patch_paths();
        let temporary = tempfile::tempdir()?;
        let index = temporary.path().join("expected-index");
        run(Command::new("git")
            .arg("-C")
            .arg(self.source())
            .env("GIT_INDEX_FILE", &index)
            .args(["read-tree", "HEAD"]))?;
        // Check the final tree, including patches that overlap earlier hunks.
        for patch in &patches {
            run(self
                .patch_command()
                .env("GIT_INDEX_FILE", &index)
                .arg("--cached")
                .arg(patch))?;
        }
        let comparison = Command::new("git")
            .arg("-C")
            .arg(self.source())
            .env("GIT_INDEX_FILE", &index)
            .args(["diff", "--exit-code", "--quiet"])
            .output()
            .context("Cannot compare Chromium with the complete expected patch tree")?;
        ensure!(
            matches!(comparison.status.code(), Some(0 | 1)),
            "Cannot inspect Chromium patch state: {}",
            String::from_utf8_lossy(&comparison.stderr)
        );
        if comparison.status.success() {
            return Ok(true);
        }
        let clean = output(Command::new("git").arg("-C").arg(self.source()).args([
            "status",
            "--porcelain",
            "--untracked-files=no",
        ]))?;
        ensure!(
            clean.is_empty(),
            "Chromium has unrecognized edits; preserve them before syncing"
        );
        Ok(false)
    }

    fn apply_patches(&self) -> Result<()> {
        self.check_source_revision()?;
        if !self.check_patch_state()? {
            for patch in self.patch_paths() {
                run(self.patch_command().arg(patch))?;
            }
            ensure!(
                self.check_patch_state()?,
                "Chromium does not match the complete applied patch stack; preserve it for inspection"
            );
        }
        println!("Pinned Chromium revision and complete patch stack verified");
        Ok(())
    }

    // The checked-in GN args plus the product version and build that the
    // browser's About and version pages show ahead of Chromium's version, and
    // the release notes for its What's New page, and the pinned filter lists.
    fn gn_args(&self) -> Result<String> {
        let mut args = fs::read_to_string(self.root.join("chromium/args.gn"))?;
        if !args.is_empty() && !args.ends_with('\n') {
            args.push('\n');
        }
        let product = &self.manifest.product;
        args.push_str(&format!(
            "stainless_product_version = \"{}\"\nstainless_product_build = {}\nstainless_release_notes = \"{}\"\n",
            product.version,
            product.build,
            release_notes::encoded(&self.root, product)?
        ));
        args.push_str(&filter_lists::Manifest::load(&self.root)?.gn_args(&self.root)?);
        Ok(args)
    }

    // Sources, hooks, GN and the browser compile, without the updater, its AppKit
    // checks or a packageable build manifest.
    fn compile(&self, jobs: usize, native_tests: bool) -> Result<()> {
        self.doctor()?;
        self.prepare_depot_tools()?;
        self.configure_checkout()?;
        self.apply_patches()?;
        run(self
            .chromium_command("gclient")?
            .current_dir(self.checkout())
            .arg("runhooks"))?;
        fs::create_dir_all(self.output())?;
        let native_runtimes = local_services::build(self)?;
        let args = self.gn_args()?;
        if let Some(cache) = &self.reapi {
            cache.check_reachable()?;
            reapi::write_profile(&self.source(), &self.output(), cache, &self.reapi_salt()?)?;
            fs::write(self.output().join("args.gn"), reapi::cache_args(&args)?)?;
        } else {
            reapi::require_uncached(&self.output(), None)?;
            fs::write(self.output().join("args.gn"), args)?;
        }
        run(self
            .chromium_command("gn")?
            .current_dir(self.source())
            .args(["gen", self.output_name(), "--fail-on-unused-args"]))?;
        let mut browser_build = self.chromium_command("autoninja")?;
        browser_build
            .current_dir(self.source())
            .args(["-C", self.output_name()])
            .args(reapi::siso_arguments(self.reapi.as_ref(), jobs))
            .args(["chrome", "chromedriver"]);
        if native_tests {
            browser_build.args([
                "stainless_command_palette_tests",
                "stainless_local_resource_tests",
                "stainless_privacy_unittests",
            ]);
        }
        let compiled = run(&mut browser_build);
        if self.reapi.is_some() {
            reapi::report(&self.output())?;
        }
        compiled?;
        local_services::stage(self, &native_runtimes, &self.output().join("Stainless.app"))?;
        Ok(())
    }

    fn build(&self, jobs: usize, native_tests: bool) -> Result<()> {
        self.compile(jobs, native_tests)?;
        run(self
            .command("cargo")
            .current_dir(&self.root)
            .env(
                "MACOSX_DEPLOYMENT_TARGET",
                &self.manifest.platform.minimum_macos,
            )
            .args([
                "build",
                "--locked",
                "--release",
                "--target",
                "aarch64-apple-darwin",
                "--package",
                "stainless-updater",
            ])
            .args(
                package::BROWSER_HELPERS
                    .iter()
                    .flat_map(|name| ["--package", name]),
            ))?;
        run(self
            .command("/bin/bash")
            .arg(self.root.join("tools/xtask/macos/strip_rust.sh"))
            .arg(self.updater_binary())
            .args(package::BROWSER_HELPERS.map(|name| self.helper_binary(name))))?;
        let app = self.output().join("Stainless.app");
        package::stage_browser_helpers(self, &app)?;
        tor::stage(self, &app)?;
        package::sign_inside_out(&app)?;
        package::build_ui(self, &self.updater_binary())?;
        self.write_build_manifest(native_tests)?;
        Ok(())
    }

    fn gclient_configuration(repository: &str, legacy: bool) -> String {
        // A named custom hook without an action suppresses the upstream Xcode installer.
        let hooks = if legacy {
            ""
        } else {
            ", 'custom_hooks': [{'name': 'mac_toolchain'}]"
        };
        format!(
            "solutions = [{{'name': 'src', 'url': '{repository}', 'managed': False, 'deps_file': 'DEPS', 'custom_deps': {{}}, 'custom_vars': {{'checkout_pgo_profiles': False}}{hooks}}}]\ntarget_os = ['mac']\n"
        )
    }

    fn write_build_manifest(&self, native_tests: bool) -> Result<()> {
        let patches: Result<Vec<_>> = self
            .manifest
            .patches
            .iter()
            .map(|path| {
                Ok(serde_json::json!({"path": path, "sha256": sha256(&self.root.join(path))?}))
            })
            .collect();
        let mut data = serde_json::json!({
            "schema_version": 1,
            "source": self.manifest,
            "product_revision": output(Command::new("git").current_dir(&self.root).args(["rev-parse", "HEAD"]))?.trim(),
            "dirty": !output(Command::new("git").current_dir(&self.root).args(["status", "--porcelain"]))?.is_empty(),
            "patches": patches?,
            "filter_lists": filter_lists::Manifest::load(&self.root)?.provenance(),
            "tor": tor::Bundle::load(&self.root)?,
            "gn_args_sha256": sha256(&self.output().join("args.gn"))?,
            "xcode": output(self.command("xcodebuild").arg("-version"))?.trim(),
            "sdk": output(self.command("xcrun").args(["--sdk", "macosx", "--show-sdk-version"]))?.trim(),
            "metal": output(self.command("xcrun").args(["metal", "--version"]))?.trim(),
            "rustc": output(Command::new("rustc").arg("--version"))?.trim(),
            "depot_python": output(self.chromium_command("python-bin/python3")?.arg("--version"))?.trim(),
            "cargo_lock_sha256": sha256(&self.root.join("Cargo.lock"))?,
            "browser_executable_sha256": sha256(&self.output().join("Stainless.app/Contents/MacOS/Stainless"))?,
            "native_browser_test_sha256": if native_tests {
                Some(sha256(&self.output().join("stainless_command_palette_tests"))?)
            } else {
                None
            },
            "native_resource_test_sha256": if native_tests {
                Some(sha256(&self.output().join("stainless_local_resource_tests"))?)
            } else {
                None
            },
            "updater_executable_sha256": sha256(&self.updater_binary())?,
            "vpn_executable_sha256": sha256(&self.helper_binary("stainless-vpn"))?,
            "tor_executable_sha256": sha256(&self.helper_binary("stainless-tor"))?,
            "rust_target": "aarch64-apple-darwin",
            "macos_deployment_target": self.manifest.platform.minimum_macos,
            "updater_ui_sha256": sha256(&self.root.join("target/native/Stainless Updater"))?,
            "profile_chooser_version": stainless_profiles::native::PROTOCOL_VERSION,
            "profile_recovery_version": stainless_profiles::native::RECOVERY_VERSION,
            "profile_safe_mode_version": stainless_profiles::native::SAFE_MODE_VERSION,
            "managed_safe_mode_version": stainless_profiles::app::MANAGED_SAFE_MODE_VERSION,
            "profile_guest_version": stainless_profiles::native::GUEST_VERSION,
            "managed_guest_version": stainless_profiles::app::MANAGED_GUEST_VERSION,
            "profile_relay_version": stainless_profiles::native::RELAY_VERSION,
            "managed_relay_version": stainless_profiles::app::MANAGED_RELAY_VERSION,
            "branding_renderer_sha256": sha256(&self.root.join("target/native/render-icon"))?,
            "dmg_renderer_sha256": sha256(&self.root.join("target/native/render-dmg-background"))?,
            "branding_logo_sha256": sha256(&self.root.join("chromium/branding/stainless-logo.png"))?,
            "branding_icon_sha256": sha256(&self.root.join("chromium/branding/stainless-icon.png"))?,
            "chromium_deps_sha256": sha256(&self.source().join("DEPS"))?,
            "local_services": local_services::provenance(self)?,
            "resolved_dependencies": output(self.chromium_command("gclient")?
                .current_dir(self.checkout()).args(["revinfo", "--actual"]))?,
            "swift": output(self.command("xcrun").args(["--sdk", "macosx", "swiftc", "--version"]))?.trim(),
            "macos": output(Command::new("sw_vers").arg("-productVersion"))?.trim(),
        });
        if let Some(cache) = &self.reapi {
            data["reapi_cache"] = cache.provenance(&self.reapi_salt()?);
        }
        fs::write(
            self.output().join("stainless-build.json"),
            serde_json::to_vec_pretty(&data)?,
        )?;
        Ok(())
    }

    fn security_status(&self, report: Option<&Path>) -> Result<()> {
        let version = self
            .manifest
            .chromium
            .version
            .as_deref()
            .context("Missing pinned Chromium version")?;
        chromium::check(version, &self.manifest.chromium.revision, report)
    }
}

fn pinned_git_checkout(path: &Path, source: &Source) -> Result<()> {
    if !path.join(".git").exists() {
        ensure!(
            !path.exists(),
            "Refusing to overwrite an existing non-Git tool directory"
        );
        fs::create_dir_all(path)?;
        run(Command::new("git").arg("init").arg("--quiet").arg(path))?;
        run(Command::new("git")
            .arg("-C")
            .arg(path)
            .args(["remote", "add", "origin"])
            .arg(&source.repository))?;
        run(Command::new("git")
            .arg("-C")
            .arg(path)
            .args(["fetch", "--quiet", "--depth=1", "origin"])
            .arg(&source.revision))?;
        run(Command::new("git").arg("-C").arg(path).args([
            "checkout",
            "--quiet",
            "--detach",
            "FETCH_HEAD",
        ]))?;
    }
    let revision = output(
        Command::new("git")
            .arg("-C")
            .arg(path)
            .args(["rev-parse", "HEAD"]),
    )?;
    ensure!(
        revision.trim() == source.revision,
        "Tool checkout revision mismatch: {}",
        path.display()
    );
    ensure!(
        output(Command::new("git").arg("-C").arg(path).args([
            "status",
            "--porcelain",
            "--untracked-files=no"
        ]))?
        .is_empty(),
        "Pinned tool checkout has local edits: {}",
        path.display()
    );
    Ok(())
}

fn choose_developer_directory(
    explicit: Option<OsString>,
    selected: &str,
    standard: &Path,
) -> Option<PathBuf> {
    if let Some(directory) = explicit {
        return Some(PathBuf::from(directory));
    }
    if selected.trim() == "/Library/Developer/CommandLineTools" && standard.is_dir() {
        return Some(standard.to_owned());
    }
    if selected.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(selected.trim()))
    }
}

/// Whether a `major.minor` Python version has what the script fixtures use
/// (`hashlib.file_digest`, new in 3.11).
fn python_runs_fixtures(version: &str) -> bool {
    version
        .split_once('.')
        .and_then(|(major, minor)| Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?)))
        .is_some_and(|version| version >= (3, 11))
}

/// Compares `gclient revinfo` with `gclient revinfo --actual`. Returns how many Git
/// dependencies DEPS pins and a line for each whose checkout is missing or elsewhere.
/// Package-store entries print differently in the two listings and are not Git checkouts.
fn dependency_mismatches(expected: &str, actual: &str) -> (usize, Vec<String>) {
    fn git_pins(text: &str) -> BTreeMap<&str, &str> {
        text.lines()
            .filter_map(|line| line.split_once(": "))
            .filter(|(_, address)| {
                address.starts_with("https://")
                    && !address.contains("chrome-infra-packages.appspot.com")
                    && address.rsplit_once('@').is_some()
            })
            .collect()
    }
    let expected = git_pins(expected);
    let actual = git_pins(actual);
    let mismatches = expected
        .iter()
        .filter(|(path, _)| **path != "src")
        .filter_map(|(path, pinned)| match actual.get(path) {
            Some(found) if found == pinned => None,
            Some(found) => Some(format!("  {path}: expected {pinned}, found {found}")),
            None => Some(format!("  {path}: expected {pinned}, found no checkout")),
        })
        .collect();
    (expected.len(), mismatches)
}

/// Git configuration, as environment variables, that turns the host's Git LFS filter off for
/// a child process. The Chromium checkout is built from LFS pointers, never LFS content: a
/// host filter would either download unused prebuilt libraries or, when `git-lfs` is not on
/// PATH, fail the sync. Entries are appended after any the caller already passes.
fn lfs_passthrough(existing_count: Option<&str>) -> Result<Vec<(String, String)>> {
    const SETTINGS: [(&str, &str); 4] = [
        ("filter.lfs.process", ""),
        ("filter.lfs.smudge", ""),
        ("filter.lfs.clean", ""),
        ("filter.lfs.required", "false"),
    ];
    let first: usize = match existing_count.map(str::trim) {
        None | Some("") => 0,
        Some(count) => count
            .parse()
            .with_context(|| format!("GIT_CONFIG_COUNT is not a number: {count}"))?,
    };
    let mut variables = vec![(
        "GIT_CONFIG_COUNT".to_owned(),
        (first + SETTINGS.len()).to_string(),
    )];
    for (offset, (key, value)) in SETTINGS.iter().enumerate() {
        variables.push((
            format!("GIT_CONFIG_KEY_{}", first + offset),
            (*key).to_owned(),
        ));
        variables.push((
            format!("GIT_CONFIG_VALUE_{}", first + offset),
            (*value).to_owned(),
        ));
    }
    Ok(variables)
}

fn parse_disk_usage(text: &str) -> Result<(String, u64)> {
    let row = text
        .lines()
        .nth(1)
        .context("Cannot inspect the build cache volume")?;
    let mut fields = row.split_whitespace();
    let device = fields.next().context("Missing disk device")?;
    ensure!(
        device.starts_with("/dev/"),
        "Build cache must reside on a local APFS disk"
    );
    let available = fields
        .nth(2)
        .context("Missing available disk capacity")?
        .parse::<u64>()?;
    Ok((
        device.to_owned(),
        available
            .checked_mul(1024)
            .context("Disk capacity overflow")?,
    ))
}

fn run(command: &mut Command) -> Result<()> {
    eprintln!("Running: {command:?}");
    let status = command
        .status()
        .with_context(|| format!("Cannot start {command:?}"))?;
    ensure!(status.success(), "Command failed ({status}): {command:?}");
    Ok(())
}

fn run_output(command: &mut Command) -> Result<Output> {
    let output = command
        .output()
        .with_context(|| format!("Cannot start {command:?}"))?;
    ensure!(
        output.status.success(),
        "Command failed: {command:?}\n{}{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(output)
}

fn output(command: &mut Command) -> Result<String> {
    String::from_utf8(run_output(command)?.stdout).context("Command output is not UTF-8")
}

fn parse_jobs(args: &mut Vec<OsString>) -> Result<usize> {
    if let Some(position) = args.iter().position(|arg| arg == "--jobs") {
        ensure!(position + 1 < args.len(), "--jobs needs a positive integer");
        let jobs = args
            .remove(position + 1)
            .to_string_lossy()
            .parse::<usize>()?;
        args.remove(position);
        ensure!((1..=64).contains(&jobs), "--jobs must be between 1 and 64");
        Ok(jobs)
    } else {
        Ok(8)
    }
}

fn main() {
    if let Err(error) = execute() {
        eprintln!("Stainless: {error:#}");
        std::process::exit(1);
    }
}

fn execute() -> Result<()> {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|argument| argument == "profiles") {
        return profiles::execute(&args[1..]);
    }
    let jobs = parse_jobs(&mut args)?;
    let command = args
        .first()
        .and_then(|arg| arg.to_str())
        .unwrap_or("help")
        .to_owned();
    if command == "help" || command == "--help" {
        println!(
            "Usage: ./tools/stainless COMMAND [--jobs N]\n\
            doctor          Check the macOS build prerequisites\n\
            bootstrap       Verify the host and fetch pinned Chromium/depot_tools\n\
            fetch           Fetch/apply source only (does not require full Xcode)\n\
            patch-check     Verify the pinned checkout and patch stack\n\
            compile         Compile chrome and driver only, without updater/AppKit checks or a packageable manifest\n\
            build           Compile chrome, driver, updater; --native-tests also links native fixtures\n\
            test            Run Rust tests and compile the native updater UI\n\
            profiles        Opt-in profile registry, launch and cold migration tools\n\
            package         Bundle the app, DMG, update ZIP/feed, notices/manifests\n\
            smoke PATH      Exercise a full browser with synthetic local fixtures\n\
            update-key create|check PATH  Make or test an update signing key (terminal only)\n\
            update-patches PACKAGE PREVIOUS...  Add patches from older packages, before signing\n\
            sign-update PACKAGE KEY...  Sign a package's update feed with key files\n\
            publish PATH    Upload a verified package to a draft prerelease for release CI\n\
            verify-release PATH  Re-verify downloaded release assets (release CI)\n\
            update-filter-lists  Pin the newest ad and tracker lists\n\
            security-status [--report PATH]  Check the pin against current Chromium stable\n\
            \n\
            Set STAINLESS_REAPI_ADDRESS=127.0.0.1:PORT to compile/build into out/StainlessCache\n\
            through a local cache-only Siso action cache; package never uses it."
        );
        return Ok(());
    }
    let native_tests = if matches!(command.as_str(), "build" | "compile") {
        args.iter()
            .position(|argument| argument == "--native-tests")
            .map(|position| args.remove(position))
            .is_some()
    } else {
        false
    };
    let workspace = Workspace::load()?;
    if !matches!(
        command.as_str(),
        "publish"
            | "smoke"
            | "verify-release"
            | "security-status"
            | "update-key"
            | "update-patches"
            | "sign-update"
    ) {
        ensure!(
            args.len() == 1,
            "Unexpected arguments; run ./tools/stainless help"
        );
    }
    let _source_lock = if matches!(
        command.as_str(),
        "bootstrap" | "fetch" | "patch-check" | "compile" | "build" | "package" | "smoke"
    ) {
        Some(workspace.lock_cache()?)
    } else {
        None
    };
    match command.as_str() {
        "doctor" => workspace.doctor(),
        "bootstrap" => {
            workspace.doctor()?;
            workspace.fetch(jobs)
        }
        "fetch" => workspace.fetch(jobs),
        "patch-check" => workspace.apply_patches(),
        "update-filter-lists" => filter_lists::update(&workspace.root),
        "compile" => workspace.compile(jobs, native_tests),
        "build" => workspace.build(jobs, native_tests),
        "test" => {
            ensure!(args.len() == 1, "Unexpected test arguments");
            run(workspace
                .command("cargo")
                .current_dir(&workspace.root)
                .args(["test", "--locked", "--workspace"]))?;
            for script in [
                "tests/local_services_test.py",
                "tests/browser_sandbox_test.py",
                "tools/push_fixture/test_fixture.py",
                "tests/release_script_test.py",
                "tests/chromium_monitor_test.py",
            ] {
                run(workspace.fixture_python()?.arg(workspace.root.join(script)))?;
            }
            package::build_ui(
                &workspace,
                &workspace.root.join("target/debug/stainless-update"),
            )
        }
        "package" => package::package(&workspace),
        "smoke" => {
            ensure!(
                args.len() == 2,
                "smoke requires an exact Stainless.app path"
            );
            let report = workspace.root.join("target/browser-smoke.json");
            smoke::check(&workspace, Path::new(&args[1]), &report)
        }
        "update-key" => update_keys::execute(&args[1..]),
        "update-patches" => {
            ensure!(
                args.len() >= 3,
                "update-patches requires a package directory and at least one older package"
            );
            let previous: Vec<_> = args[2..].iter().map(PathBuf::from).collect();
            update_patches::create(Path::new(&args[1]), &previous)
        }
        "sign-update" => {
            ensure!(
                args.len() >= 3,
                "sign-update requires a package directory and at least one key file"
            );
            let keys: Vec<_> = args[2..].iter().map(PathBuf::from).collect();
            update_keys::sign_package(Path::new(&args[1]), &keys)
        }
        "publish" => {
            ensure!(
                args.len() == 2,
                "publish requires an exact package directory"
            );
            package::publish(&workspace, Path::new(&args[1]))
        }
        "verify-release" => {
            ensure!(
                args.len() == 2,
                "verify-release requires an exact downloaded release directory"
            );
            package::verify_release(&workspace, Path::new(&args[1]))
        }
        "security-status" => match &args[1..] {
            [] => workspace.security_status(None),
            [flag, path] if flag == "--report" => workspace.security_status(Some(Path::new(path))),
            _ => bail!("security-status accepts only --report PATH"),
        },
        _ => bail!("Unknown command {command}; run ./tools/stainless help"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrades_only_the_known_generated_checkout_configuration() {
        let fixture = tempfile::tempdir().unwrap();
        let mut workspace = Workspace::load().unwrap();
        workspace.cache = fixture.path().join("cache");
        fs::create_dir_all(workspace.checkout()).unwrap();
        let path = workspace.checkout().join(".gclient");
        fs::write(
            &path,
            Workspace::gclient_configuration(&workspace.manifest.chromium.repository, true),
        )
        .unwrap();
        workspace.configure_checkout().unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            Workspace::gclient_configuration(&workspace.manifest.chromium.repository, false)
        );
        fs::write(&path, "# synthetic user customization\n").unwrap();
        assert!(workspace.configure_checkout().is_err());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# synthetic user customization\n"
        );
    }

    #[test]
    fn uses_installed_xcode_when_command_line_tools_are_selected() {
        let fixture = tempfile::tempdir().unwrap();
        let developer = fixture.path().join("Xcode.app/Contents/Developer");
        fs::create_dir_all(&developer).unwrap();
        assert_eq!(
            choose_developer_directory(None, "/Library/Developer/CommandLineTools", &developer),
            Some(developer)
        );
    }

    #[test]
    fn preserves_explicit_or_selected_xcode_over_the_standard_fallback() {
        let fixture = tempfile::tempdir().unwrap();
        let developer = fixture.path().join("Xcode.app/Contents/Developer");
        fs::create_dir_all(&developer).unwrap();
        let explicit = OsString::from("/synthetic/Custom-Xcode.app/Contents/Developer");
        assert_eq!(
            choose_developer_directory(
                Some(explicit.clone()),
                "/Library/Developer/CommandLineTools",
                &developer
            ),
            Some(PathBuf::from(explicit))
        );
        assert_eq!(
            choose_developer_directory(
                None,
                "/synthetic/Selected-Xcode.app/Contents/Developer",
                &developer
            ),
            Some(PathBuf::from(
                "/synthetic/Selected-Xcode.app/Contents/Developer"
            ))
        );
    }

    #[test]
    fn script_fixtures_refuse_a_python_older_than_3_11() {
        for supported in ["3.11", "3.13", "4.0"] {
            assert!(python_runs_fixtures(supported), "{supported}");
        }
        for unsupported in ["3.9", "3.10", "2.7", "3", "", "three.eleven"] {
            assert!(!python_runs_fixtures(unsupported), "{unsupported}");
        }
    }

    #[test]
    fn doctor_names_the_xcode_that_local_services_pin() {
        let inputs = serde_json::json!({"tools": {"xcode": {
            "version": "27.2", "build": "27B52", "sdk": "27.2"
        }}});
        let pinned = "Xcode 27.2\nBuild version 27B52\n";
        assert_eq!(
            local_services::xcode_mismatch(&inputs, pinned, "27.2\n").unwrap(),
            None
        );
        let note =
            local_services::xcode_mismatch(&inputs, "Xcode 26.6\nBuild version 17G1\n", "26.5")
                .unwrap()
                .unwrap();
        assert!(note.contains("need Xcode 27.2 (build 27B52) with SDK 27.2"));
        assert!(note.contains("found Xcode 26.6, Build version 17G1 with SDK 26.5"));
        assert!(
            local_services::xcode_mismatch(&inputs, pinned, "27.1")
                .unwrap()
                .is_some()
        );
        assert!(local_services::xcode_mismatch(&serde_json::json!({}), pinned, "27.2").is_err());
    }

    #[test]
    fn dependency_check_compares_git_pins_and_ignores_package_stores() {
        let expected = "src: https://source.example/src.git\n\
            src/third_party/alpha: https://source.example/alpha.git@1111\n\
            src/third_party/beta: https://source.example/beta.git@2222\n\
            src/third_party/gamma: https://source.example/gamma.git@3333\n\
            src/tools:pkg/${arch}: https://chrome-infra-packages.appspot.com/pkg/${arch}@version:1\n\
            src/data:blob-aa: gs://bucket/blob-aa\n";
        let matching = "src: https://source.example/src.git@0000\n\
            src/third_party/alpha: https://source.example/alpha.git@1111\n\
            src/third_party/beta: https://source.example/beta.git@2222\n\
            src/third_party/gamma: https://source.example/gamma.git@3333\n\
            src/tools:pkg/${arch}: https://chrome-infra-packages.appspot.com/p/pkg/mac-arm64/+/abc\n\
            src/data:blob-aa: gs://bucket/blob-aa\n";
        assert_eq!(dependency_mismatches(expected, matching), (3, Vec::new()));

        let drifted = "src: https://source.example/src.git@0000\n\
            src/third_party/alpha: https://source.example/alpha.git@1111\n\
            src/third_party/beta: https://source.example/beta.git@9999\n\
            src/third_party/gamma: None\n";
        let (count, mismatches) = dependency_mismatches(expected, drifted);
        assert_eq!(count, 3);
        assert_eq!(
            mismatches,
            [
                "  src/third_party/beta: expected https://source.example/beta.git@2222, found https://source.example/beta.git@9999",
                "  src/third_party/gamma: expected https://source.example/gamma.git@3333, found no checkout",
            ]
        );
        assert_eq!(dependency_mismatches("", "").0, 0);
    }

    #[test]
    fn lfs_passthrough_appends_after_entries_the_caller_already_passes() {
        let fresh = lfs_passthrough(None).unwrap();
        assert_eq!(fresh[0], ("GIT_CONFIG_COUNT".to_owned(), "4".to_owned()));
        assert!(fresh.contains(&(
            "GIT_CONFIG_KEY_0".to_owned(),
            "filter.lfs.process".to_owned()
        )));
        assert!(fresh.contains(&("GIT_CONFIG_VALUE_3".to_owned(), "false".to_owned())));

        let appended = lfs_passthrough(Some("2")).unwrap();
        assert_eq!(appended[0].1, "6");
        assert!(appended.iter().all(|(name, _)| {
            name == "GIT_CONFIG_COUNT" || !(name.ends_with("_0") || name.ends_with("_1"))
        }));
        assert!(appended.contains(&(
            "GIT_CONFIG_KEY_5".to_owned(),
            "filter.lfs.required".to_owned()
        )));
        assert_eq!(lfs_passthrough(Some("")).unwrap()[0].1, "4");
        assert!(lfs_passthrough(Some("many")).is_err());
    }

    #[test]
    fn checkout_survives_a_host_lfs_filter_without_git_lfs() {
        let fixture = tempfile::tempdir().unwrap();
        let repository = fixture.path().join("repository");
        let config = fixture.path().join("gitconfig");
        fs::create_dir_all(&repository).unwrap();
        fs::write(
            &config,
            "[filter \"lfs\"]\n\tprocess = stainless-absent-lfs filter-process\n\
             \tsmudge = stainless-absent-lfs smudge -- %f\n\
             \tclean = stainless-absent-lfs clean -- %f\n\trequired = true\n\
             [user]\n\tname = Fixture\n\temail = fixture@example.invalid\n",
        )
        .unwrap();
        let git = |arguments: &[&str], passthrough: bool| {
            let mut command = Command::new("git");
            command
                .arg("-C")
                .arg(&repository)
                .args(arguments)
                .env("GIT_CONFIG_GLOBAL", &config)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env_remove("GIT_CONFIG_COUNT");
            if passthrough {
                command.envs(lfs_passthrough(None).unwrap());
            }
            command.output().unwrap().status.success()
        };
        let pointer = "version https://git-lfs.github.com/spec/v1\n\
                       oid sha256:0000000000000000000000000000000000000000000000000000000000000000\n\
                       size 1\n";
        assert!(git(&["init", "--quiet"], true));
        fs::write(
            repository.join(".gitattributes"),
            "*.bin filter=lfs -text\n",
        )
        .unwrap();
        fs::write(repository.join("library.bin"), pointer).unwrap();
        assert!(git(&["add", "."], true));
        assert!(git(
            &["commit", "--quiet", "--no-gpg-sign", "-m", "fixture"],
            true
        ));

        fs::remove_file(repository.join("library.bin")).unwrap();
        assert!(!git(&["checkout", "--", "library.bin"], false));
        assert!(git(&["checkout", "--", "library.bin"], true));
        assert_eq!(
            fs::read_to_string(repository.join("library.bin")).unwrap(),
            pointer
        );
    }

    #[test]
    fn resolves_diskutil_device_from_df_instead_of_passing_a_subdirectory() {
        let report = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk99s9 1000 100 900 10% /Volumes/Synthetic Disk\n";
        assert_eq!(
            parse_disk_usage(report).unwrap(),
            ("/dev/disk99s9".to_string(), 900 * 1024)
        );
        assert!(parse_disk_usage("Filesystem\nmalformed\n").is_err());
        assert!(
            parse_disk_usage("Filesystem\n//synthetic/share 1000 100 900 10% /Volumes/Share\n")
                .is_err()
        );
    }

    #[test]
    fn validates_checked_in_source_manifest() {
        let workspace = Workspace::load().unwrap();
        assert_eq!(
            workspace.manifest.chromium.version.as_deref(),
            Some("160.0.8195.45")
        );
        assert_eq!(
            workspace.manifest.chromium.revision,
            "c939902b6dafdbe4085a31c5703569f2efd56588"
        );
    }

    #[test]
    fn generated_gn_args_add_the_displayed_product_version() {
        let workspace = Workspace::load().unwrap();
        let checked_in = fs::read_to_string(workspace.root.join("chromium/args.gn")).unwrap();
        let args = workspace.gn_args().unwrap();
        let product = &workspace.manifest.product;
        assert_eq!(
            args,
            format!(
                "{checked_in}stainless_product_version = \"{}\"\nstainless_product_build = {}\nstainless_release_notes = \"{}\"\n{}",
                product.version,
                product.build,
                release_notes::encoded(&workspace.root, product).unwrap(),
                filter_lists::Manifest::load(&workspace.root)
                    .unwrap()
                    .gn_args(&workspace.root)
                    .unwrap()
            )
        );
        assert!(
            reapi::cache_args(&args)
                .unwrap()
                .ends_with(&args[checked_in.len()..])
        );
    }

    #[test]
    fn bounds_compile_concurrency() {
        assert_eq!(parse_jobs(&mut vec!["build".into()]).unwrap(), 8);
        assert_eq!(
            parse_jobs(&mut vec!["build".into(), "--jobs".into(), "4".into()]).unwrap(),
            4
        );
        assert!(parse_jobs(&mut vec!["--jobs".into(), "0".into()]).is_err());
        assert!(parse_jobs(&mut vec!["--jobs".into()]).is_err());
    }

    #[test]
    fn accepts_overlapping_patches_and_rejects_extra_edits() {
        let fixture = tempfile::tempdir().unwrap();
        let mut workspace = Workspace::load().unwrap();
        workspace.root = fixture.path().join("product");
        workspace.cache = fixture.path().join("cache");
        workspace.manifest.patches = vec![
            PathBuf::from("chromium/patches/fixture.patch"),
            PathBuf::from("chromium/patches/second.patch"),
        ];
        fs::create_dir_all(workspace.source()).unwrap();
        fs::create_dir_all(workspace.root.join("chromium/patches")).unwrap();
        run(Command::new("git")
            .arg("-C")
            .arg(workspace.source())
            .args(["init", "--quiet"]))
        .unwrap();
        fs::write(
            workspace.source().join("fixture.txt"),
            "synthetic baseline\none\ntwo\nthree\nfour\nfive\nsix\nseven\n",
        )
        .unwrap();
        run(Command::new("git")
            .arg("-C")
            .arg(workspace.source())
            .args(["add", "fixture.txt"]))
        .unwrap();
        run(Command::new("git").arg("-C").arg(workspace.source()).args([
            "-c",
            "user.name=Synthetic Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "--no-gpg-sign",
            "-m",
            "Record synthetic baseline",
        ]))
        .unwrap();
        fs::write(
            workspace.source().join("fixture.txt"),
            "synthetic patched value\none\ntwo\nthree\nfour\nfive\nsix\nseven\n",
        )
        .unwrap();
        let patch = output(
            Command::new("git")
                .arg("-C")
                .arg(workspace.source())
                .args(["diff", "--binary"]),
        )
        .unwrap();
        fs::write(workspace.root.join("chromium/patches/fixture.patch"), patch).unwrap();
        run(Command::new("git")
            .arg("-C")
            .arg(workspace.source())
            .args(["add", "fixture.txt"]))
        .unwrap();
        fs::write(
            workspace.source().join("fixture.txt"),
            "synthetic final value\none\ntwo\nthree\nfour\nfive\nsix\nseven\n",
        )
        .unwrap();
        let second = output(
            Command::new("git")
                .arg("-C")
                .arg(workspace.source())
                .args(["diff", "--binary"]),
        )
        .unwrap();
        fs::write(workspace.root.join("chromium/patches/second.patch"), second).unwrap();
        assert!(workspace.check_patch_state().unwrap());
        fs::write(
            workspace.source().join("fixture.txt"),
            "synthetic final value\none\ntwo\nthree\nfour\nfive\nsix\nseven\n\nunrelated synthetic edit\n",
        )
        .unwrap();
        assert!(workspace.check_patch_state().is_err());
    }
}
