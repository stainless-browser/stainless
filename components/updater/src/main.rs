use anyhow::{Context, Result, ensure};
use fs2::FileExt;
use stainless_audit::bundle::Environment;
use stainless_profiles::native;
use stainless_updater::{
    Locations, Status, activity, bundle, history, install, mirrors, network, offline, privacy,
    state_folder, trust, write_json,
};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

fn main() {
    if let Some(operation) = std::env::args_os()
        .nth(1)
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(native::Operation::from_command)
    {
        if let Err(error) = native_profiles(operation) {
            if let Err(report_error) = native::report_error(&mut std::io::stdout(), &error) {
                eprintln!("Cannot report native profile failure: {report_error:#}");
            }
            eprintln!("Stainless profiles: {error:#}");
            std::process::exit(1);
        }
        return;
    }
    if std::env::args_os()
        .nth(1)
        .is_some_and(|command| command == privacy::COMMAND)
    {
        if let Err(error) = record_privacy_change() {
            eprintln!("Stainless updater: cannot record a changed setting: {error:#}");
            std::process::exit(1);
        }
        return;
    }
    match execute() {
        Ok(status) => {
            if let Err(error) = serde_json::to_writer(std::io::stdout(), &status) {
                eprintln!("Cannot report updater status: {error}");
                std::process::exit(1);
            }
        }
        Err(error) => {
            let status = Status::new("error", format!("{error:#}"));
            if let Err(report_error) = serde_json::to_writer(std::io::stdout(), &status) {
                eprintln!("Cannot report updater failure: {report_error}");
            }
            eprintln!("Stainless updater: {error:#}");
            std::process::exit(1);
        }
    }
}

fn native_profiles(operation: native::Operation) -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3 && args[1] == "--app",
        "Native profile operations require only --app and one typed request on stdin"
    );
    let home = std::env::var_os("HOME").context("HOME is unset")?;
    let mut decision = None;
    let result = native::execute(
        operation,
        Path::new(&args[2]),
        &std::env::current_exe()?,
        Path::new(&home),
        std::io::stdin(),
        &mut std::io::stdout(),
        &mut decision,
    );
    if let Some(decision) = decision {
        history::record_profile_change(&state_folder(Path::new(&home)), &decision, &result);
    }
    result
}

/// The log has its own lock, so a running update does not lose the event.
fn record_privacy_change() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [_, flag, app, change @ ..] = args.as_slice() else {
        anyhow::bail!("Name the app and the changed setting");
    };
    ensure!(flag == "--app", "Name the app and the changed setting");
    let locations = Locations::for_app(Path::new(app))?;
    history::record_privacy_change(&locations.state, &privacy::Change::parse(change)?)
}

fn execute() -> Result<Status> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() >= 3 && args[1] == "--app",
        "Usage: stainless-update COMMAND --app /Applications/Stainless.app [--observed-start]"
    );
    let operation = args[0].to_str().context("Invalid operation")?;
    ensure!(
        args.len() == 3
            || (operation == "reconcile" && args.len() == 4 && args[3] == "--observed-start"),
        "Unexpected updater arguments"
    );
    let locations = Locations::for_app(Path::new(&args[2]))?;
    let lock = locations.lock("state.lock")?;
    lock.try_lock_exclusive()
        .context("Another updater operation is already in progress")?;
    let result = (|| -> Result<Status> {
        Ok(match operation {
            "authorize" => {
                let mut input = Zeroizing::new(String::new());
                std::io::stdin().take(4097).read_to_string(&mut input)?;
                network::save_token(input.trim())?;
                Status::new(
                    "authorized",
                    "Optional read-only GitHub token saved in the macOS Keychain.",
                )
            }
            "forget" => {
                network::delete_token()?;
                Status::new(
                    "unauthorized",
                    "Optional GitHub token removed. Public preview updates continue anonymously.",
                )
            }
            "status" => install::status(&locations)?,
            "check" => {
                let current = bundle::product(&locations.app)?;
                let client = network::PreviewClient::new(
                    network::token()?,
                    trust::Trust::compiled_in(&locations.state)?,
                )?;
                let download = tempfile::tempdir_in(&locations.state)?;
                // Damaged mirrors must not stop updates from GitHub.
                let (mirrors, damaged) = match mirrors::load(&locations.state) {
                    Ok(mirrors) => (mirrors, None),
                    Err(error) => (Vec::new(), Some(format!("Mirrors: {error:#}"))),
                };
                let mut check = client.check(
                    &network::Installed {
                        product: &current,
                        app: &locations.app,
                        os_version: &install::os_version()?,
                        staged: install::staged(&locations).as_ref(),
                    },
                    &mirrors,
                    download.path(),
                    |build| install::reject_failed_build(&locations, build),
                )?;
                let mirror_only = !check.failures.is_empty();
                check.failures.extend(damaged);
                for failure in &check.failures {
                    eprintln!("Stainless updater: source failed: {failure}");
                }
                let mut status = match &check.update {
                    Some(update) => {
                        let mut status = install::stage(&locations, &update.feed, &update.payload)?;
                        if let Some(mirror) = &update.mirror
                            && !matches!(update.payload, network::Payload::Staged)
                        {
                            status.message =
                                format!("{} Downloaded from {}.", status.message, mirror.as_str());
                        }
                        status
                    }
                    None if mirror_only => {
                        Status::new("current", "The mirror lists no newer preview.")
                    }
                    None => Status::new("current", "No newer preview is available.")
                        .with_warning(trust::freshness_warning(&locations.state)),
                }
                .with_warning(trust::security_warning(&locations.state, current.build));
                if !check.failures.is_empty() {
                    status.message = format!(
                        "{} Sources that failed: {}",
                        status.message,
                        check.failures.join(" | ")
                    );
                }
                status
            }
            "import" => {
                let feed_file = offline::chosen_path(std::io::stdin())?;
                let current = bundle::product(&locations.app)?;
                let copy = tempfile::tempdir_in(&locations.state)?;
                let update = offline::read(
                    &feed_file,
                    &trust::Trust::compiled_in(&locations.state)?,
                    &current,
                    &install::os_version()?,
                    copy.path(),
                    |build| install::reject_failed_build(&locations, build),
                )?;
                match update {
                    Some(update) => install::stage(&locations, &update.feed, &update.payload)?,
                    None => Status::new("current", "This file holds the installed version."),
                }
                .with_warning(trust::security_warning(&locations.state, current.build))
            }
            "mirrors" => {
                // An unreadable list still opens the editor, so that it can be replaced.
                let (message, mirrors) = match mirrors::load(&locations.state) {
                    Ok(mirrors) => (String::new(), mirrors),
                    Err(error) => (format!("{error:#}"), Vec::new()),
                };
                let mut status = Status::new("mirrors", message);
                status.mirrors = Some(
                    mirrors
                        .iter()
                        .map(|mirror| mirror.as_str().to_owned())
                        .collect(),
                );
                status
            }
            "set-mirrors" => {
                let mut input = String::new();
                std::io::stdin()
                    .take(mirrors::MAX_SETTING_BYTES + 1)
                    .read_to_string(&mut input)?;
                ensure!(
                    input.len() as u64 <= mirrors::MAX_SETTING_BYTES,
                    "The list of update mirrors is too long"
                );
                let chosen = mirrors::parse_lines(&input)?;
                mirrors::save(&locations.state, &chosen)?;
                Status::new(
                    "mirrors_saved",
                    if chosen.is_empty() {
                        "No update mirrors. Updates come from GitHub only."
                    } else {
                        "Update mirrors saved. They are used only when GitHub fails."
                    },
                )
            }
            "activity" => {
                let request = activity::Request::read(std::io::stdin())?;
                let browser = stainless_profiles::app::browser(&locations.app)?;
                let environment = Environment {
                    stainless: browser.product.version.to_string(),
                    build: browser.product.build,
                    chromium: browser.chromium_version,
                    macos: install::os_version()?,
                };
                activity::perform(&history::open(&locations.state)?, request, environment)?
            }
            "install" => install::install(&locations)?,
            "reconcile" => install::reconcile(
                &locations,
                args.get(3).is_some_and(|arg| arg == "--observed-start"),
            )?,
            _ => anyhow::bail!("Unknown updater operation"),
        })
    })();
    history::record(&locations.state, operation, &result);
    let status = match result {
        Ok(status) => status,
        Err(error) => {
            if !matches!(operation, "status" | "reconcile" | "mirrors" | "activity") {
                write_json(
                    &locations.state.join("status.json"),
                    &Status::new("error", format!("{error:#}")),
                )
                .context("Update failed and its error status could not be saved")?;
            }
            return Err(error);
        }
    };
    if !matches!(operation, "status" | "mirrors" | "activity") {
        write_json(&locations.state.join("status.json"), &status)?;
    }
    Ok(status)
}
