use anyhow::{Context, Result};
use clap::Parser;
use daemonix::Daemonize;
use rust_i18n::t;
use std::path::PathBuf;
use tracing::{error, info};

use encfs::{config, fs::EncFs};
use typed_fuse::mount;

rust_i18n::i18n!("locales", fallback = "en");

// Helper functions for translated help text
fn help_main_about() -> String {
    t!("help.encfs.about").to_string()
}

fn help_main_foreground() -> String {
    t!("help.encfs.foreground").to_string()
}

fn help_main_verbose() -> String {
    t!("help.encfs.verbose").to_string()
}

fn help_main_debug() -> String {
    t!("help.encfs.debug").to_string()
}

fn help_main_single_thread() -> String {
    t!("help.encfs.single_thread").to_string()
}

fn help_main_public() -> String {
    t!("help.encfs.public").to_string()
}

fn help_main_extpass() -> String {
    t!("help.encfs.extpass").to_string()
}

fn help_main_stdinpass() -> String {
    t!("help.encfs.stdinpass").to_string()
}

fn help_main_read_only() -> String {
    t!("help.encfs.read_only").to_string()
}

fn help_main_no_default_permissions() -> String {
    t!("help.encfs.no_default_permissions").to_string()
}

fn help_main_fsname() -> String {
    t!("help.encfs.fsname").to_string()
}

fn help_main_root() -> String {
    t!("help.encfs.root").to_string()
}

fn help_main_mount_point() -> String {
    t!("help.encfs.mount_point").to_string()
}

#[cfg(feature = "telemetry")]
fn help_main_otel_endpoint() -> String {
    t!("help.encfs.otel_endpoint").to_string()
}

fn help_main_trace() -> String {
    t!("help.encfs.trace").to_string()
}

#[cfg(target_os = "macos")]
fn help_main_no_apple_xattr() -> String {
    t!("help.encfs.no_apple_xattr").to_string()
}

#[cfg(target_os = "macos")]
fn help_main_touchid() -> String {
    t!("help.encfs.touchid").to_string()
}

#[cfg(target_os = "macos")]
fn help_main_idle_timeout() -> String {
    t!("help.encfs.idle_timeout").to_string()
}

#[cfg(target_os = "macos")]
fn help_main_idle_ignore() -> String {
    t!("help.encfs.idle_ignore").to_string()
}

#[derive(Parser, Debug)]
#[command(author, version = encfs::build_info::VERSION, before_help = encfs::build_info::banner("encfs"), about = help_main_about(), long_about = None, arg_required_else_help = true)]
struct Args {
    #[arg(short, long, help = help_main_foreground())]
    foreground: bool,

    #[arg(short, long, help = help_main_verbose())]
    verbose: bool,

    #[arg(short, help = help_main_debug())]
    debug: bool,

    #[arg(long, help = help_main_trace())]
    trace: bool,

    #[arg(short = 's', help = help_main_single_thread())]
    single_thread: bool,

    #[arg(long, help = help_main_public())]
    public: bool,

    #[arg(long, help = help_main_extpass())]
    extpass: Option<String>,

    #[arg(short = 'S', long = "stdinpass", help = help_main_stdinpass())]
    stdinpass: bool,

    #[arg(short = 'r', long, help = help_main_read_only())]
    read_only: bool,

    #[arg(long, help = help_main_no_default_permissions())]
    no_default_permissions: bool,

    #[arg(long, value_name = "NAME", help = help_main_fsname())]
    fsname: Option<String>,

    #[cfg(feature = "telemetry")]
    #[arg(
        long,
        value_name = "URL",
        value_parser = encfs::telemetry::parse_endpoint,
        help = help_main_otel_endpoint()
    )]
    otel_endpoint: Option<encfs::telemetry::Endpoint>,

    #[cfg(target_os = "macos")]
    #[arg(long, help = help_main_no_apple_xattr())]
    no_apple_xattr: bool,

    #[cfg(target_os = "macos")]
    #[arg(long, help = help_main_touchid())]
    touchid: bool,

    #[cfg(target_os = "macos")]
    #[arg(
        long,
        value_name = "MINUTES",
        default_value_t = 10,
        value_parser = clap::value_parser!(u64).range(1..),
        requires = "touchid",
        help = help_main_idle_timeout()
    )]
    idle_timeout: u64,

    #[cfg(target_os = "macos")]
    #[arg(long, value_name = "PROCESS", requires = "touchid", help = help_main_idle_ignore())]
    idle_ignore: Vec<String>,

    #[arg(help = help_main_root())]
    root: PathBuf,

    #[arg(help = help_main_mount_point())]
    mount_point: PathBuf,
}

fn main() -> Result<()> {
    encfs::security::harden_process();
    encfs::init_locale();

    let args = Args::parse();

    let verbose = args.verbose || args.debug;
    let foreground = args.foreground || args.debug;

    #[cfg(feature = "telemetry")]
    let telemetry = match args.otel_endpoint.clone() {
        Some(endpoint) => Some(encfs::init_logging_with_telemetry(
            verbose, args.trace, endpoint,
        )),
        None => {
            encfs::init_logging(verbose, args.trace);
            None
        }
    };
    #[cfg(not(feature = "telemetry"))]
    encfs::init_logging(verbose, args.trace);

    info!(
        "{}",
        t!(
            "main.mounting",
            root = args.root.display(),
            mount_point = args.mount_point.display()
        )
    );

    // Try to find config file - check .encfs7, .encfs6.xml, then legacy .encfs5
    let v7_config_path = args.root.join(".encfs7");
    let v6_config_path = args.root.join(".encfs6.xml");
    let legacy_config_path = args.root.join(".encfs5");

    let config_path = if v7_config_path.exists() {
        v7_config_path
    } else if v6_config_path.exists() {
        v6_config_path
    } else if legacy_config_path.exists() {
        info!("{}", t!("main.using_legacy_config"));
        legacy_config_path
    } else {
        error!(
            "{}",
            t!("main.no_config_file_found", root = args.root.display())
        );
        return Err(anyhow::anyhow!("{}", t!("main.no_config_file_found_short")));
    };

    let config =
        config::EncfsConfig::load(&config_path).context(t!("main.failed_to_load_config"))?;
    if let Some(warning) = config.legacy_xattr_warning() {
        eprintln!("{}", warning);
    }
    #[cfg(target_os = "macos")]
    let xattrs_available = config.xattrs_available();
    let directory_iv = config.directory_iv;

    let mut password = if let Some(prog) = args.extpass {
        use std::process::Command;
        let output = Command::new("sh")
            .arg("-c")
            .arg(&prog)
            .env("RootDir", &args.root)
            .output()
            .context(t!("main.failed_to_run_extpass"))?;
        if !output.status.success() {
            return Err(anyhow::anyhow!("{}", t!("main.extpass_program_failed")));
        }
        String::from_utf8(output.stdout)?.trim_end().to_string()
    } else if args.stdinpass {
        use std::io::Read;
        let mut pw = String::new();
        std::io::stdin().read_to_string(&mut pw)?;
        pw.trim_end().to_string()
    } else {
        rpassword::prompt_password(&t!("main.password_prompt"))
            .context(t!("main.failed_to_read_password"))?
    };

    let cipher_result = config.get_cipher(&password);
    zeroize::Zeroize::zeroize(&mut password);

    match cipher_result {
        Ok(cipher) => {
            info!("{}", t!("main.successfully_decrypted"));

            // Resolve paths before daemonizing: Daemonize chdirs to "/", which
            // would break relative root/mount_point paths.
            let root = args
                .root
                .canonicalize()
                .with_context(|| format!("invalid root directory {}", args.root.display()))?;
            let mount_point = args
                .mount_point
                .canonicalize()
                .with_context(|| format!("invalid mount point {}", args.mount_point.display()))?;

            // In directory IV mode the root's sidecar must exist before any
            // name can be resolved. Checked here so a damaged volume fails
            // on the terminal rather than after daemonizing.
            if config.directory_iv {
                encfs::diriv::ensure_root(&root, !args.read_only)?;
            }

            // On-demand mode: Touch ID once before the mount comes up, then
            // again whenever the idle lock engages.
            #[cfg(target_os = "macos")]
            let touchid = args.touchid.then(|| {
                encfs::touchid::TouchId::new(t!(
                    "main.touchid_reason",
                    mount_point = mount_point.display()
                ))
            });
            #[cfg(target_os = "macos")]
            let unlock = touchid.as_ref().map(|touchid| {
                move || -> Result<()> {
                    use encfs::idle_lock::Authenticator;
                    touchid.authenticate().map_err(|error| {
                        anyhow::anyhow!("{}", t!("main.touchid_failed", error = error))
                    })
                }
            });
            #[cfg(not(target_os = "macos"))]
            let unlock: Option<fn() -> Result<()>> = None;

            // What has to run after any fork: trace export, whose threads
            // wouldn't survive one, then the initial unlock, so
            // LocalAuthentication is never used across a fork. Export stops
            // (and sends what it holds) when `exporting` drops, after the
            // mount ends.
            #[cfg(feature = "telemetry")]
            let exporting = std::cell::OnceCell::new();
            let startup = || -> Result<()> {
                #[cfg(feature = "telemetry")]
                if let Some(telemetry) = &telemetry {
                    let _ = exporting.set(telemetry.start()?);
                }
                if let Some(unlock) = &unlock {
                    unlock()?;
                }
                Ok(())
            };
            #[cfg(feature = "telemetry")]
            let startup_needed = unlock.is_some() || telemetry.is_some();
            #[cfg(not(feature = "telemetry"))]
            let startup_needed = unlock.is_some();

            // Daemonize unless foreground mode is requested. This must happen
            // before the FUSE session is created (forking after libfuse has
            // initialized process state is unsafe). The daemon runs the
            // startup step before the parent exits, so its errors still reach
            // the terminal.
            if foreground {
                startup()?;
            } else {
                daemonize(startup_needed.then_some(&startup as &dyn Fn() -> Result<()>))?;
            }

            // The mount table lists this as the mount source (type
            // `fuse.encfs`).
            let fs_name = encfs::mount_source_name(
                &args
                    .fsname
                    .clone()
                    .unwrap_or_else(|| encfs::default_fsname(&root)),
            );

            let fs = EncFs::new(root, cipher, config)
                .with_read_only(args.read_only)
                .with_mount_point(mount_point.clone());
            #[cfg(target_os = "macos")]
            let fs = match touchid {
                Some(touchid) => {
                    use encfs::idle_lock::{DEFAULT_IGNORED_PROCESSES, IdleLock};
                    info!(
                        "{}",
                        t!("main.touchid_unlocked", minutes = args.idle_timeout)
                    );
                    let ignored = DEFAULT_IGNORED_PROCESSES
                        .iter()
                        .map(|name| name.to_string())
                        .chain(args.idle_ignore);
                    fs.with_idle_lock(IdleLock::new(
                        std::time::Duration::from_secs(args.idle_timeout * 60),
                        Box::new(touchid),
                        ignored,
                    ))
                }
                None => fs,
            };

            let mut mount_config = mount::MountConfig {
                subtype: Some("encfs".to_string()),
                allow_other: args.public,
                default_permissions: !args.no_default_permissions,
                read_only: args.read_only,
                ..mount::MountConfig::new(fs_name)
            };
            apply_cache_ttls(&mut mount_config, directory_iv);
            // macFUSE then refuses `com.apple.*` attributes itself, so the
            // per-file provenance and Finder metadata macOS manages never
            // reach the filesystem (or its encrypted xattr storage).
            #[cfg(target_os = "macos")]
            if args.no_apple_xattr {
                mount_config.extra_options.push("noapplexattr".to_string());
            }
            // Where extended attributes are unavailable, macFUSE would store
            // them in AppleDouble `._` files instead; refuse those so the
            // volume stays as an earlier version left it.
            #[cfg(target_os = "macos")]
            if !xattrs_available {
                mount_config.extra_options.push("noappledouble".to_string());
            }

            mount::mount_blocking(fs, &mount_point, &mount_config, args.single_thread)?;
        }
        Err(e) => {
            error!("{}", t!("main.failed_to_decrypt_key", error = e));

            return Err(e);
        }
    }

    Ok(())
}

/// Positive entry/attribute cache TTL for forward `directory_iv` mounts.
/// Directory IV mode assumes all backing-directory changes happen through the
/// live mount (`DirIvCache`), so caching positive lookups longer is safe.
const DIRECTORY_IV_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Configures kernel entry/attribute cache TTLs on `mount_config`.
///
/// Forward `directory_iv` mounts use a 60s positive `entry_ttl` and `attr_ttl`
/// while leaving `negative_ttl` at the 1s default; non-`directory_iv` mounts keep
/// all TTLs at the 1s default so external backing-directory writers (e.g. Dropbox)
/// remain visible.
fn apply_cache_ttls(mount_config: &mut mount::MountConfig, directory_iv: bool) {
    if directory_iv {
        mount_config.entry_ttl = DIRECTORY_IV_CACHE_TTL;
        mount_config.attr_ttl = DIRECTORY_IV_CACHE_TTL;
    }
}

/// Detach into the background. With `ready`, the parent waits for the daemon
/// to run it and exits non-zero (with the error on the terminal) if it fails,
/// instead of exiting successfully before the daemon has been checked.
fn daemonize(ready: Option<&dyn Fn() -> Result<()>>) -> Result<()> {
    use daemonix::Outcome;
    use std::io::{Read, Write};

    let daemon_error = |e: &dyn std::fmt::Display| {
        let error_msg = t!("main.failed_to_daemonize", error = e);
        error!("{}", error_msg);
        anyhow::anyhow!("{}", error_msg)
    };

    let Some(ready) = ready else {
        Daemonize::new().start().map_err(|e| daemon_error(&e))?;
        info!("{}", t!("main.daemonized_successfully"));
        return Ok(());
    };

    let (mut reader, mut writer) = std::io::pipe()?;
    match Daemonize::new().execute() {
        Outcome::Parent(Ok(_)) => {
            drop(writer);
            // EOF arrives once the daemon reports or exits.
            let mut status = String::new();
            reader.read_to_string(&mut status)?;
            match status.strip_prefix("ok") {
                Some("") => std::process::exit(0),
                _ if status.is_empty() => Err(daemon_error(&"daemon exited during startup")),
                _ => {
                    let message = status.strip_prefix("error: ").unwrap_or(&status);
                    error!("{}", message);
                    Err(anyhow::anyhow!("{}", message))
                }
            }
        }
        Outcome::Parent(Err(e)) => Err(daemon_error(&e)),
        Outcome::Child(Ok(_)) => {
            drop(reader);
            info!("{}", t!("main.daemonized_successfully"));
            let result = ready();
            let _ = match &result {
                Ok(()) => writer.write_all(b"ok"),
                Err(e) => writer.write_all(format!("error: {e}").as_bytes()),
            };
            drop(writer);
            result
        }
        Outcome::Child(Err(e)) => Err(daemon_error(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn directory_iv_uses_longer_positive_cache_ttls() {
        let mut config = mount::MountConfig::new("encfs@test");
        apply_cache_ttls(&mut config, true);
        assert_eq!(config.entry_ttl, Duration::from_secs(60));
        assert_eq!(config.attr_ttl, Duration::from_secs(60));
        assert_eq!(config.negative_ttl, typed_fuse_core::DEFAULT_TTL);

        let session = mount::build_session_config(&config, false);
        assert_eq!(session.entry_ttl, Duration::from_secs(60));
        assert_eq!(session.attr_ttl, Duration::from_secs(60));
        assert_eq!(session.negative_ttl, typed_fuse_core::DEFAULT_TTL);
    }

    #[test]
    fn non_directory_iv_keeps_default_cache_ttls() {
        let mut config = mount::MountConfig::new("encfs@test");
        apply_cache_ttls(&mut config, false);
        assert_eq!(config.entry_ttl, typed_fuse_core::DEFAULT_TTL);
        assert_eq!(config.attr_ttl, typed_fuse_core::DEFAULT_TTL);
        assert_eq!(config.negative_ttl, typed_fuse_core::DEFAULT_TTL);
    }
}
