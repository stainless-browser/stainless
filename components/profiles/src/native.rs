use crate::archive::{self, ArchivePreview, ArchiveSource};
use crate::confine::Task;
use crate::modes::{LaunchRequest, Mode};
use crate::protocol::{MAX_REQUEST_BYTES, MetadataOperation, MetadataRequest, MetadataResponse};
use crate::{BackupCatalog, BackupId, ProfileId, REGISTRY_VERSION, Store, age, app, safe_storage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: u32 = 1;
pub const RECOVERY_VERSION: u32 = 1;
pub const SAFE_MODE_VERSION: u32 = 1;
pub const GUEST_VERSION: u32 = 1;
pub const RELAY_VERSION: u32 = 1;
pub const HELPER_PATH: &str =
    "Contents/Helpers/Stainless Updater.app/Contents/Resources/stainless-update";

#[derive(Clone, Copy)]
pub enum Operation {
    Metadata,
    Launch,
    Recovery,
}

impl Operation {
    pub fn from_command(command: &str) -> Option<Self> {
        match command {
            "profile-metadata" => Some(Self::Metadata),
            "profile-launch" => Some(Self::Launch),
            "profile-recovery" => Some(Self::Recovery),
            _ => None,
        }
    }
}

/// A request to change managed profiles, for the audit log. Launches are left out: a record of
/// them would reveal when someone browses, and Guest and Incognito must leave no trace.
pub struct Decision {
    pub action: &'static str,
    /// What was changed, by random ID and never by the name that the user chose. Set even if
    /// reporting the result failed afterwards.
    pub committed: Option<String>,
}

impl Decision {
    fn requested(action: &'static str) -> Option<Self> {
        Some(Self {
            action,
            committed: None,
        })
    }
}

fn commit(decision: &mut Option<Decision>, detail: String) {
    if let Some(decision) = decision {
        decision.committed = Some(detail);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeLaunch {
    protocol_version: u32,
    #[serde(default)]
    profile_id: Option<ProfileId>,
    mode: Mode,
    #[serde(default)]
    safe_mode: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRecovery {
    protocol_version: u32,
    request: RecoveryOperation,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum RecoveryOperation {
    List {
        after: Option<BackupId>,
    },
    Backup {
        profile_id: ProfileId,
        confirmed: bool,
    },
    Restore {
        backup_id: BackupId,
        label: String,
        confirmed: bool,
    },
    /// Without an ID it is the profile that Stainless uses without the chooser.
    Export {
        profile_id: Option<ProfileId>,
        file: PathBuf,
        passphrase: Zeroizing<String>,
        keychain_keys: bool,
        confirmed: bool,
    },
    Inspect {
        file: PathBuf,
        passphrase: Zeroizing<String>,
    },
    Import {
        file: PathBuf,
        passphrase: Zeroizing<String>,
        label: String,
        confirmed: bool,
    },
}

#[derive(Serialize)]
struct Reply<'a> {
    protocol_version: u32,
    state: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: Option<MetadataResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog: Option<BackupCatalog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_id: Option<BackupId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive: Option<ArchivePreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    safe_mode: Option<bool>,
}

impl<'a> Reply<'a> {
    fn new(state: &'a str, message: &'a str) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            state,
            message,
            metadata: None,
            catalog: None,
            backup_id: None,
            archive: None,
            safe_mode: None,
        }
    }
}

fn report(output: &mut impl Write, state: &str, message: &str) -> Result<()> {
    write_reply(output, Reply::new(state, message))
}

fn write_reply(output: &mut impl Write, reply: Reply<'_>) -> Result<()> {
    serde_json::to_writer(&mut *output, &reply)?;
    output.write_all(b"\n")?;
    output
        .flush()
        .context("Cannot report native profile result")
}

pub fn report_error(output: &mut impl Write, error: &anyhow::Error) -> Result<()> {
    report(output, "error", &format!("{error:#}"))
}

/// One local native invocation, never an ambient renderer or metadata launch capability.
/// Sets `decision` once a valid request asks for a change.
pub fn execute(
    operation: Operation,
    app_path: &Path,
    executable: &Path,
    home: &Path,
    input: impl Read,
    output: &mut impl Write,
    decision: &mut Option<Decision>,
) -> Result<()> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_REQUEST_BYTES,
        "Native profile request is too large"
    );
    let metadata = match operation {
        Operation::Metadata => Some(MetadataRequest::parse(&bytes)?),
        _ => None,
    };
    let launch = match operation {
        Operation::Launch => {
            let launch: NativeLaunch =
                serde_json::from_slice(&bytes).context("Invalid native profile launch request")?;
            ensure!(
                launch.protocol_version == PROTOCOL_VERSION,
                "Unsupported native profile launch protocol"
            );
            ensure!(
                matches!(
                    launch.mode,
                    Mode::Standard | Mode::Incognito | Mode::Guest | Mode::Relay
                ),
                "The native chooser supports only Standard, Incognito, Guest or Relay"
            );
            ensure!(
                !launch.safe_mode || launch.mode == Mode::Standard,
                "Startup Safe Mode applies only to a managed Standard profile, not Incognito"
            );
            ensure!(
                launch.profile_id.is_some() != matches!(launch.mode, Mode::Guest | Mode::Relay),
                "Guest and Relay use their own memory-only profile; other modes need a managed profile"
            );
            Some((
                launch.profile_id,
                if launch.safe_mode {
                    LaunchRequest::safe_mode()
                } else {
                    LaunchRequest::new(launch.mode, None)?
                },
            ))
        }
        _ => None,
    };
    let recovery = match operation {
        Operation::Recovery => {
            let recovery: NativeRecovery = serde_json::from_slice(&bytes)
                .context("Invalid native profile recovery request")?;
            ensure!(
                recovery.protocol_version == PROTOCOL_VERSION,
                "Unsupported native profile recovery protocol"
            );
            match &recovery.request {
                RecoveryOperation::Backup { confirmed, .. }
                | RecoveryOperation::Restore { confirmed, .. }
                | RecoveryOperation::Export { confirmed, .. }
                | RecoveryOperation::Import { confirmed, .. } => ensure!(
                    *confirmed,
                    "Backup and clone-restore require explicit confirmation"
                ),
                RecoveryOperation::List { .. } | RecoveryOperation::Inspect { .. } => {}
            }
            if let RecoveryOperation::Restore { label, .. }
            | RecoveryOperation::Import { label, .. } = &recovery.request
            {
                crate::validate_label(label)?;
            }
            if let RecoveryOperation::Export { file, .. }
            | RecoveryOperation::Inspect { file, .. }
            | RecoveryOperation::Import { file, .. } = &recovery.request
            {
                ensure!(file.is_absolute(), "Use an absolute path for the backup");
            }
            Some(recovery.request)
        }
        _ => None,
    };
    *decision = match (&metadata, &recovery) {
        (Some(request), _) if matches!(request.request, MetadataOperation::Create { .. }) => {
            Decision::requested("create-profile")
        }
        (_, Some(RecoveryOperation::Backup { .. } | RecoveryOperation::Export { .. })) => {
            Decision::requested("back-up-profile")
        }
        (_, Some(RecoveryOperation::Restore { .. } | RecoveryOperation::Import { .. })) => {
            Decision::requested("restore-profile")
        }
        _ => None,
    };
    let store = Store::at_home(home)?;
    if let Some(request) = &metadata {
        let task = match request.request {
            MetadataOperation::List {} => Task::List,
            MetadataOperation::Create { .. } => Task::Create,
        };
        store.confine(task, home, app_path)?;
    }
    let exclusive = matches!(
        recovery,
        Some(
            RecoveryOperation::Backup { .. }
                | RecoveryOperation::Restore { .. }
                | RecoveryOperation::Export { .. }
                | RecoveryOperation::Import { .. }
        )
    );
    let _installation = store.installation_lock(exclusive)?;
    let (app, browser) = app::identity(app_path)?;
    let packaged = fs::canonicalize(app.join(HELPER_PATH))?;
    ensure!(
        packaged.starts_with(&app) && fs::canonicalize(executable)? == packaged,
        "Managed profiles require this installed app's bundled helper; no developer or cached runner fallback is allowed"
    );
    let helper_info = plist::Value::from_file(
        app.join("Contents/Helpers/Stainless Updater.app/Contents/Info.plist"),
    )
    .context("Cannot read the bundled native profile runtime manifest")?;
    let helper_info = helper_info
        .as_dictionary()
        .context("Invalid native profile runtime manifest")?;
    ensure!(
        helper_info
            .get("CFBundleIdentifier")
            .and_then(plist::Value::as_string)
            == Some("dev.stainless.browser.updater")
            && helper_info
                .get("StainlessProfileChooserVersion")
                .and_then(plist::Value::as_unsigned_integer)
                == Some(u64::from(PROTOCOL_VERSION)),
        "This app does not support native profile chooser version 1; install a compatible browser"
    );
    if recovery.is_some() {
        ensure!(
            helper_info
                .get("StainlessProfileRecoveryVersion")
                .and_then(plist::Value::as_unsigned_integer)
                == Some(u64::from(RECOVERY_VERSION)),
            "This app does not support native profile recovery version 1; install a compatible browser"
        );
    }
    app::require_managed_modes(&app)?;
    if launch
        .as_ref()
        .is_some_and(|(_, request)| request.mode() == Mode::Guest)
    {
        ensure!(
            helper_info
                .get("StainlessProfileGuestVersion")
                .and_then(plist::Value::as_unsigned_integer)
                == Some(u64::from(GUEST_VERSION)),
            "This helper does not support memory-only Guest version 1; install a compatible app"
        );
        app::require_managed_guest(&app)?;
    }
    if launch
        .as_ref()
        .is_some_and(|(_, request)| request.mode() == Mode::Relay)
    {
        ensure!(
            helper_info
                .get("StainlessProfileRelayVersion")
                .and_then(plist::Value::as_unsigned_integer)
                == Some(u64::from(RELAY_VERSION)),
            "This helper does not support Relay version 1; install a compatible app"
        );
        app::require_managed_relay(&app)?;
    }
    if launch
        .as_ref()
        .is_some_and(|(_, request)| request.is_safe_mode())
    {
        ensure!(
            helper_info
                .get("StainlessProfileSafeModeVersion")
                .and_then(plist::Value::as_unsigned_integer)
                == Some(u64::from(SAFE_MODE_VERSION)),
            "This helper does not support startup Safe Mode version 1; install a compatible app. No normal-launch fallback is used"
        );
        app::require_managed_safe_mode(&app)?;
    }
    store.initialize_locked()?;
    if let Some(request) = metadata {
        let creating = decision.is_some();
        let metadata = store.metadata(request)?;
        if let Some(profile) = metadata.profiles.first().filter(|_| creating) {
            commit(decision, format!("Created profile {}.", profile.id));
        }
        write_reply(
            output,
            Reply {
                metadata: Some(metadata),
                ..Reply::new("metadata", "Local profile metadata.")
            },
        )?;
    }
    if let Some(request) = recovery {
        match request {
            RecoveryOperation::List { after } => write_reply(
                output,
                Reply {
                    catalog: Some(store.backup_catalog(&browser, after.as_ref())?),
                    ..Reply::new(
                        "backups",
                        "Backup metadata only; file integrity is verified on restore.",
                    )
                },
            )?,
            RecoveryOperation::Backup { profile_id, .. } => {
                let id = store.backup_locked(&profile_id)?;
                let committed = id.to_string();
                commit(
                    decision,
                    format!("Backed up profile {profile_id} as {committed}."),
                );
                write_reply(
                    output,
                    Reply {
                        backup_id: Some(id),
                        ..Reply::new("backed_up", "Verified cold backup committed. The source profile was not changed.")
                    },
                ).with_context(|| format!(
                    "Backup {committed} was committed but its acknowledgement failed; refresh backups before retrying"
                ))?;
            }
            RecoveryOperation::Restore {
                backup_id, label, ..
            } => {
                let profile = store.restore_locked(&backup_id, &label, Some(&browser))?;
                let committed = profile.id.to_string();
                commit(
                    decision,
                    format!("Restored backup {backup_id} as new profile {committed}."),
                );
                write_reply(
                    output,
                    Reply {
                        metadata: Some(MetadataResponse {
                            protocol_version: crate::protocol::PROTOCOL_VERSION,
                            registry_version: REGISTRY_VERSION,
                            profiles: vec![profile],
                        }),
                        ..Reply::new("restored", "A new managed identity was registered. Existing roots and backup were retained; no app or Keychain item was restored.")
                    },
                ).with_context(|| format!(
                    "Restored profile {committed} was registered but its acknowledgement failed; refresh profiles before retrying"
                ))?;
            }
            RecoveryOperation::Export {
                profile_id,
                file,
                passphrase,
                keychain_keys,
                ..
            } => {
                let name = profile_id.as_ref().map_or_else(
                    || "the main profile".to_owned(),
                    |id| format!("profile {id}"),
                );
                let source = profile_id
                    .map_or_else(|| ArchiveSource::Main(app.clone()), ArchiveSource::Managed);
                let keychain = safe_storage::keychain(home);
                let archive = store.export_locked(
                    &source,
                    &file,
                    &passphrase,
                    keychain_keys.then_some(&keychain),
                    age::WORK_FACTOR,
                )?;
                commit(decision, format!("Saved {name} to an encrypted file."));
                write_reply(
                    output,
                    Reply {
                        archive: Some(archive),
                        ..Reply::new("exported", "The encrypted file was saved and checked.")
                    },
                )
                .context("The encrypted file was saved, but reporting it failed")?;
            }
            RecoveryOperation::Inspect { file, passphrase } => write_reply(
                output,
                Reply {
                    archive: Some(archive::preview(&file, &passphrase)?),
                    ..Reply::new("inspected", "Restoring checks every file.")
                },
            )?,
            RecoveryOperation::Import {
                file,
                passphrase,
                label,
                ..
            } => {
                let profile = store.import_locked(
                    &file,
                    &passphrase,
                    &label,
                    Some(&browser),
                    &safe_storage::keychain(home),
                    archive::ASK_FIRST,
                )?;
                let committed = profile.id.to_string();
                commit(
                    decision,
                    format!("Restored an encrypted file as new profile {committed}."),
                );
                write_reply(
                    output,
                    Reply {
                        metadata: Some(MetadataResponse {
                            protocol_version: crate::protocol::PROTOCOL_VERSION,
                            registry_version: REGISTRY_VERSION,
                            profiles: vec![profile],
                        }),
                        ..Reply::new("imported", "The encrypted file was restored as a new profile.")
                    },
                ).with_context(|| format!(
                    "Restored profile {committed} was registered but its acknowledgement failed; refresh profiles before retrying"
                ))?;
            }
        }
    }
    if let Some((id, request)) = launch {
        let started = || {
            write_reply(
                output,
                Reply {
                    safe_mode: request.is_safe_mode().then_some(true),
                    ..Reply::new(
                        "started",
                        if request.is_safe_mode() {
                            "Safe Mode process started: extensions/background apps and previous-session restoration are off for this launch. Saved configuration/session data are retained. Process creation is not profile health."
                        } else if request.mode() == Mode::Guest {
                            "Guest started on a private RAM disk. Downloads are blocked; everything is erased when it closes. This is not a browser health confirmation."
                        } else if request.mode() == Mode::Relay {
                            "The Relay profile started. Its window says when it is connected. This is not a browser health confirmation."
                        } else {
                            "The owned browser process started. This is not a browser health confirmation."
                        },
                    )
                },
            )
        };
        match &id {
            Some(id) => store.launch_observed(id, &app, &request, started),
            None => store.launch_in_memory_observed(&app, &request, started),
        }
        .with_context(|| if request.is_safe_mode() {
            "Safe Mode did not complete successfully. Profile data and its compatibility floor were retained. Close any remaining browser normally, then retry or use Backup / Restore to recover a new identity"
        } else {
            "Managed browser launch did not complete successfully"
        })?;
        write_reply(
            output,
            Reply {
                safe_mode: request.is_safe_mode().then_some(true),
                ..Reply::new(
                    "exited",
                    if request.is_safe_mode() {
                        "Safe Mode browser closed; ownership released. Choose Open Standard to return to normal startup. Previous-session data were retained; Safe Mode tabs were not saved for restoration."
                    } else if request.mode() == Mode::Guest {
                        "Guest closed; its RAM disk was ejected and its data erased."
                    } else if request.mode() == Mode::Relay {
                        "The Relay profile closed; its RAM disk was ejected and its data erased. Files that you saved stay."
                    } else {
                        "Managed browser closed; ownership released."
                    },
                )
            },
        )?;
    }
    Ok(())
}
