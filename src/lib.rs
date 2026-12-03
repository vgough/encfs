pub mod build_info;
pub mod config;
pub mod config_binary;
pub mod config_proto;
mod conflict;
#[cfg(target_os = "macos")]
mod console_log;
pub mod constants;
pub mod crypto;
pub mod diriv;
pub mod fs;
pub mod fsck;
pub mod idle_lock;
pub mod recrypt;
pub mod reverse_fs;
pub mod rpc;
pub mod security;
pub mod symlink_target;
#[cfg(feature = "telemetry")]
pub mod telemetry;
#[cfg(target_os = "macos")]
pub mod touchid;
pub mod xattr_name;

rust_i18n::i18n!("locales", fallback = "en");

/// Install the CLI tracing subscriber with output on stderr and, on macOS,
/// send warnings, errors, and idle-lock transitions to the unified log.
/// Verbose mode sets the stderr level to DEBUG and retains target-specific directives,
/// and logs each filesystem operation's span as it closes, with its timing.
/// Trace mode (`--trace`) additionally enables TRACE-level spans and events.
pub fn init_logging(verbose: bool, trace: bool) {
    use tracing_subscriber::util::SubscriberInitExt;
    logging_subscriber(&LogLevel::from_env(verbose, trace)).init();
}

/// [`init_logging`], with places for exporting operation spans and log
/// events to the OpenTelemetry collector at `endpoint` (see [`telemetry`]).
/// Events go to stderr until [`telemetry::Pending::start`], which must come
/// after any fork, and to the collector instead from then on, at the same
/// level. Warnings and errors still reach stderr too (which a daemon has
/// pointed nowhere), and so do the events of crates whose events aren't
/// exported.
#[cfg(feature = "telemetry")]
pub fn init_logging_with_telemetry(
    verbose: bool,
    trace: bool,
    endpoint: telemetry::Endpoint,
) -> telemetry::Pending {
    use tracing_subscriber::util::SubscriberInitExt;
    let level = LogLevel::from_env(verbose, trace);
    let (exporter, pending) = telemetry::deferred_layer(endpoint, &level);
    logging_subscriber_with_telemetry(&level, exporter, pending.exporting.clone()).init();
    pending
}

/// The crates whose log events are exported with `--otel-endpoint` (see
/// [`telemetry`]), at any level. Leaving out everything else also leaves out
/// the exporter's own events (and those of its HTTP client), so exporting
/// never produces more to export.
#[cfg(feature = "telemetry")]
fn exported_log_targets() -> tracing_subscriber::filter::Targets {
    use tracing_subscriber::filter::LevelFilter;
    tracing_subscriber::filter::Targets::new()
        .with_target(env!("CARGO_CRATE_NAME"), LevelFilter::TRACE)
        .with_target("typed_fuse", LevelFilter::TRACE)
}

/// Which events are logged: those `RUST_LOG` names, or INFO and above
/// without it, and DEBUG and above (keeping `RUST_LOG`'s target-specific
/// directives) in verbose mode. Wherever events are sent.
#[derive(Clone, Debug)]
pub(crate) struct LogLevel {
    /// `-v` or `-d`.
    verbose: bool,
    /// `--trace`.
    trace: bool,
    /// `RUST_LOG`, when set.
    directives: Option<String>,
}

impl LogLevel {
    /// The level `RUST_LOG`, `verbose` (`-v`/`-d`), and `trace` (`--trace`) set.
    pub(crate) fn from_env(verbose: bool, trace: bool) -> Self {
        use tracing_subscriber::filter::EnvFilter;
        Self {
            verbose,
            trace,
            directives: std::env::var(EnvFilter::DEFAULT_ENV).ok(),
        }
    }

    /// The level without `RUST_LOG`, for tests, which mustn't depend on how
    /// they are run.
    #[cfg(test)]
    pub(crate) fn without_env(verbose: bool) -> Self {
        Self {
            verbose,
            trace: false,
            directives: None,
        }
    }

    /// The filter for events at this level.
    pub(crate) fn filter(&self) -> tracing_subscriber::filter::EnvFilter {
        use tracing_subscriber::filter::{EnvFilter, LevelFilter};
        let filter = match &self.directives {
            Some(directives) => EnvFilter::new(directives),
            None => EnvFilter::default().add_directive(LevelFilter::INFO.into()),
        };
        if self.trace {
            filter.add_directive(LevelFilter::TRACE.into())
        } else if self.verbose {
            filter.add_directive(LevelFilter::DEBUG.into())
        } else {
            filter
        }
    }
}

fn stderr_ansi() -> bool {
    use std::io::IsTerminal;
    match std::env::var("RUST_LOG_STYLE").as_deref() {
        Ok("always") => true,
        Ok("never") => false,
        _ => std::io::stderr().is_terminal(),
    }
}

/// The CLI subscriber without telemetry: stderr and (on macOS) the unified log
/// layer, attached directly to a `Registry` with static callsite filtering.
fn logging_subscriber(level: &LogLevel) -> impl tracing::Subscriber + Send + Sync {
    logging_subscriber_to(level, std::io::stderr, stderr_ansi())
}

/// [`logging_subscriber`], writing what would go to stderr to `writer`.
fn logging_subscriber_to<W>(
    level: &LogLevel,
    writer: W,
    ansi: bool,
) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    with_local_layers(
        tracing_subscriber::registry(),
        level,
        level.filter(),
        writer,
        ansi,
    )
}

/// The CLI subscriber with `exporter` directly on the registry, ahead of the
/// stderr layer and (on macOS) the unified log layer. While `exporting` is
/// set, the events of [`exported_log_targets`] below WARN are exported
/// instead of going to stderr.
#[cfg(feature = "telemetry")]
fn logging_subscriber_with_telemetry<L>(
    level: &LogLevel,
    exporter: L,
    exporting: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> impl tracing::Subscriber + Send + Sync
where
    L: tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync + 'static,
{
    logging_subscriber_with_telemetry_to(level, exporter, exporting, std::io::stderr, stderr_ansi())
}

/// [`logging_subscriber_with_telemetry`], writing what would go to stderr to `writer`.
#[cfg(feature = "telemetry")]
fn logging_subscriber_with_telemetry_to<L, W>(
    level: &LogLevel,
    exporter: L,
    exporting: std::sync::Arc<std::sync::atomic::AtomicBool>,
    writer: W,
    ansi: bool,
) -> impl tracing::Subscriber + Send + Sync
where
    L: tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync + 'static,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    use std::sync::atomic::Ordering;
    use tracing_subscriber::filter::{FilterExt, LevelFilter, dynamic_filter_fn};
    use tracing_subscriber::prelude::*;

    // While exporting, stderr leaves out the events below WARN that are
    // exported. It keeps warnings and errors, which would otherwise be lost
    // with a collector that can't be reached or refuses them, and other
    // crates' events (the exporter's own among them) at the usual level.
    // Checked for every event and span since it changes while running, so it
    // is installed only on the telemetry path; `with_max_level_hint(TRACE)`
    // leaves `level`'s more restrictive hint in place via `cmp::min`.
    let exported = exported_log_targets();
    let local = dynamic_filter_fn(move |metadata, _| {
        !exporting.load(Ordering::Relaxed)
            || *metadata.level() <= tracing::Level::WARN
            || !exported.would_enable(metadata.target(), metadata.level())
    })
    .with_max_level_hint(LevelFilter::TRACE);

    with_local_layers(
        tracing_subscriber::registry().with(exporter),
        level,
        level.filter().and(local),
        writer,
        ansi,
    )
}

/// Attaches the stderr `fmt` layer (filtered by `filter`) and, on macOS, the
/// unified log layer onto `base`.
fn with_local_layers<S, F, W>(
    base: S,
    level: &LogLevel,
    filter: F,
    writer: W,
    ansi: bool,
) -> impl tracing::Subscriber + Send + Sync
where
    S: tracing::Subscriber
        + for<'span> tracing_subscriber::registry::LookupSpan<'span>
        + Send
        + Sync
        + 'static,
    F: tracing_subscriber::layer::Filter<S> + Send + Sync + 'static,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    use tracing_subscriber::fmt::format::FmtSpan;
    use tracing_subscriber::prelude::*;

    // A closing span reports `time.busy` and `time.idle`. The macOS unified
    // log layer sees only events, never these, so it is unaffected.
    let span_events = if level.verbose || level.trace {
        FmtSpan::CLOSE
    } else {
        FmtSpan::NONE
    };
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(ansi)
        .with_span_events(span_events)
        .with_filter(filter);
    let subscriber = base.with(stderr);
    #[cfg(target_os = "macos")]
    let subscriber = subscriber.with(console_log::layer());
    subscriber
}

/// Initialize the locale from environment variables according to POSIX precedence.
///
/// Inspects `LC_ALL`, then `LC_MESSAGES`, then `LANG` (e.g., "en_US.UTF-8") and sets the
/// rust-i18n locale accordingly. Strips encoding suffixes and maps POSIX-style
/// locale names to rust-i18n locale keys.
pub fn init_locale() {
    let env_locale = std::env::var("LC_ALL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("LC_MESSAGES").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("LANG").ok().filter(|s| !s.is_empty()));

    if let Some(lang) = env_locale {
        // Strip encoding suffix like ".UTF-8"
        let normalized = lang.split('.').next().unwrap_or("en_US");

        // Replace underscores with hyphens (e.g., "de_DE" -> "de-DE")
        // rust_i18n will automatically fall back from regional variant to base
        // language (e.g., "de-DE" -> "de") and then to the configured fallback ("en")
        let locale = normalized.replace('_', "-");

        rust_i18n::set_locale(&locale);
    }
}

/// The name a forward mount of `root` gives itself unless `--fsname`
/// overrides it, before [`mount_source_name`]: `encfs@<root>`, so tools can
/// find the directory behind a mount, as cryfs allows with `cryfs@<dir>`.
pub fn default_fsname(root: &std::path::Path) -> String {
    format!("encfs@{}", root.to_string_lossy())
}

/// The mount source to report for `name` (normally the root directory), as
/// the mount table will show it. typed-fuse escapes commas for libfuse, but
/// FreeBSD's `mount_fusefs` splits its options on commas again without
/// honoring escapes, so there they become `_`, as gocryptfs does.
pub fn mount_source_name(name: &str) -> String {
    if cfg!(target_os = "freebsd") {
        name.replace(',', "_")
    } else {
        name.to_string()
    }
}

/// Capture helpers shared by unit tests.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Arc, Mutex};

    /// What a `fmt` subscriber writes, kept in memory: give it
    /// `move || writer.clone()` as its writer.
    #[derive(Clone, Default)]
    pub(crate) struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Captured {
        /// Everything written so far.
        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A span exporter that keeps every span it is given.
    #[cfg(feature = "telemetry")]
    #[derive(Clone, Debug, Default)]
    pub(crate) struct CollectedSpans(Arc<Mutex<Vec<opentelemetry_sdk::trace::SpanData>>>);

    #[cfg(feature = "telemetry")]
    impl CollectedSpans {
        /// The spans exported so far.
        pub(crate) fn spans(&self) -> Vec<opentelemetry_sdk::trace::SpanData> {
            self.0.lock().unwrap().clone()
        }
    }

    #[cfg(feature = "telemetry")]
    impl opentelemetry_sdk::trace::SpanExporter for CollectedSpans {
        async fn export(
            &self,
            batch: Vec<opentelemetry_sdk::trace::SpanData>,
        ) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.lock().unwrap().extend(batch);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use sha1::{Digest, Sha1};
    use std::fs::File;
    use std::os::unix::fs::FileExt;
    use std::path::PathBuf;

    #[test]
    fn mount_source_name_keeps_commas_except_on_freebsd() {
        let expected = if cfg!(target_os = "freebsd") {
            "/data/a_b c"
        } else {
            "/data/a,b c"
        };
        assert_eq!(crate::mount_source_name("/data/a,b c"), expected);
    }

    #[test]
    fn test_decrypt_filenames() -> anyhow::Result<()> {
        // Use local test fixtures directory
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let config_path = root.join("encfs6-std.xml");

        if !config_path.exists() {
            panic!("Test fixtures not found at {:?}", config_path);
        }

        let config = crate::config::EncfsConfig::load(&config_path)?;
        let password = "test";
        let cipher = config.get_cipher(password)?;

        println!("Successfully decrypted volume key");

        // Test the known encrypted filename
        let encrypted_name = "MhAO8Ckgt67m1cSrFU9HHiNT";
        let iv = 0; // Root directory IV is 0
        let (decrypted_bytes, _) = cipher.decrypt_filename(encrypted_name, iv)?;
        let decrypted =
            String::from_utf8(decrypted_bytes).expect("Decrypted filename should be valid UTF-8");

        println!("Decrypted: {} -> {}", encrypted_name, decrypted);
        assert_eq!(
            decrypted, "DESIGN.md",
            "Expected encrypted filename to decrypt to DESIGN.md"
        );

        // Read and decrypt the file content
        let encrypted_file_path = root.join(encrypted_name);
        let file = File::open(&encrypted_file_path)?;

        // Read and decrypt file header to get file IV
        let mut header = [0u8; 8];
        file.read_at(&mut header, 0)?;
        let file_iv = cipher.decrypt_header(&mut header, 0)?;
        println!("File IV: {:016x}", file_iv.as_u128());

        // Get file size (excluding header)
        let metadata = file.metadata()?;
        let encrypted_size = metadata.len();
        let content_size = encrypted_size - 8; // subtract header size

        // Use FileDecoder to read and decrypt
        let decoder = crate::crypto::file::FileDecoder::new_from_config(
            cipher.as_ref(),
            &file,
            file_iv,
            &config.file_codec_params(),
            false,
        );

        let mut decrypted_content = vec![0u8; content_size as usize];
        let bytes_read = decoder.read_at(&mut decrypted_content, 0)?;
        decrypted_content.truncate(bytes_read);

        println!("Decrypted {} bytes of content", decrypted_content.len());

        // Calculate SHA1 hash of decrypted content
        let hash = Sha1::digest(&decrypted_content);
        let hash_hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();

        println!("SHA1 hash: {}", hash_hex);

        // Verify the expected hash
        let expected_hash = "4240880c2ecba8d2315bad8b27b8674cc59b268c";
        assert_eq!(
            hash_hex, expected_hash,
            "SHA1 hash of decrypted file content should match expected value"
        );

        println!("File content verification successful!");

        Ok(())
    }

    #[test]
    fn test_paranoia_mode() -> anyhow::Result<()> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let config_path = root.join("encfs6-paranoia.xml");

        if !config_path.exists() {
            panic!("Test fixtures not found at {:?}", config_path);
        }

        let config = crate::config::EncfsConfig::load(&config_path)?;
        let password = "test";
        let cipher = config.get_cipher(password)?;

        // Setup EncFs to use decrypt_path
        let encfs = crate::fs::EncFs::new(root.clone(), cipher, config.clone());

        // Encrypted path components
        // Directory: U,-Aj0Ha7VZMhbnuv-vx1DZu
        // File: oLzPfqHeYSwSUZe7LeCArzcm
        let encrypted_rel_path = PathBuf::from("U,-Aj0Ha7VZMhbnuv-vx1DZu/oLzPfqHeYSwSUZe7LeCArzcm");

        let (decrypted_path, path_iv) = encfs
            .decrypt_path(&encrypted_rel_path)
            .expect("decrypt_path failed");
        let decrypted_lossy = decrypted_path.to_string_lossy();
        println!("Decrypted path: {}", decrypted_lossy);

        assert!(decrypted_lossy.ends_with("DESIGN.md"));

        // Verify path IV is non-zero (due to chaining)
        println!("Path IV: {:016x}", path_iv);
        assert!(path_iv != 0, "Path IV should be non-zero due to chaining");

        // Read and decrypt the file content
        let encrypted_file_path = root.join(encrypted_rel_path);
        let file = File::open(&encrypted_file_path)?;

        // Read file header and decrypt to get file_iv
        let mut header = [0u8; 8];
        file.read_at(&mut header, 0)?;

        // Use path_iv for external IV chaining (paranoia mode)
        let file_iv = encfs.cipher.decrypt_header(&mut header, path_iv)?;
        println!("File IV from header: {:016x}", file_iv.as_u128());

        let metadata = file.metadata()?;
        let content_size = metadata.len() - 8;

        let decoder = crate::crypto::file::FileDecoder::new_from_config(
            encfs.cipher.as_ref(),
            &file,
            file_iv,
            &config.file_codec_params(),
            false,
        );

        let mut decrypted_content = vec![0u8; content_size as usize];
        let bytes_read = decoder.read_at(&mut decrypted_content, 0)?;
        decrypted_content.truncate(bytes_read);

        println!("Decrypted {} bytes of content", decrypted_content.len());

        // Calculate SHA1 hash of decrypted content
        let hash = Sha1::digest(&decrypted_content);
        let hash_hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();

        println!("SHA1 hash: {}", hash_hex);

        // Verify the hash matches the expected value (same as std test - same content)
        assert_eq!(
            hash_hex, "4240880c2ecba8d2315bad8b27b8674cc59b268c",
            "SHA1 hash of decrypted paranoia-mode file content should match expected value"
        );

        Ok(())
    }

    #[test]
    fn trace_flag_enables_trace_spans_and_events() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        #[tracing::instrument(level = "trace", skip_all)]
        fn traced_helper() {
            tracing::trace!("inside traced helper");
        }

        let run = |trace: bool| {
            let mut level = crate::LogLevel::without_env(false);
            level.trace = trace;
            let buf = BufWriter::default();
            let subscriber = crate::logging_subscriber_to(&level, buf.clone(), false);
            tracing::subscriber::with_default(subscriber, traced_helper);
            String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
        };

        let without_trace = run(false);
        assert!(
            !without_trace.contains("traced_helper")
                && !without_trace.contains("inside traced helper"),
            "unexpected trace output when disabled: {without_trace}"
        );

        let with_trace = run(true);
        assert!(
            with_trace.contains("traced_helper") && with_trace.contains("inside traced helper"),
            "missing trace output when enabled: {with_trace}"
        );
    }

    struct CaptureMeta(
        std::sync::Arc<std::sync::Mutex<Option<&'static tracing::Metadata<'static>>>>,
    );

    impl CaptureMeta {
        fn capture(emit: impl FnOnce()) -> &'static tracing::Metadata<'static> {
            let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
            tracing::subscriber::with_default(Self(captured.clone()), emit);
            captured
                .lock()
                .unwrap()
                .expect("callsite metadata captured")
        }
    }

    impl tracing::Subscriber for CaptureMeta {
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }

        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::TRACE)
        }

        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            *self.0.lock().unwrap() = Some(span.metadata());
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            *self.0.lock().unwrap() = Some(event.metadata());
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn probe_metadatas() -> (
        &'static tracing::Metadata<'static>,
        &'static tracing::Metadata<'static>,
        &'static tracing::Metadata<'static>,
        &'static tracing::Metadata<'static>,
    ) {
        let debug_span = CaptureMeta::capture(|| {
            let _ = tracing::debug_span!(target: env!("CARGO_CRATE_NAME"), "probe_debug");
        });
        let trace_span = CaptureMeta::capture(|| {
            let _ = tracing::trace_span!(target: env!("CARGO_CRATE_NAME"), "probe_trace");
        });
        let info_event = CaptureMeta::capture(|| {
            tracing::info!(target: env!("CARGO_CRATE_NAME"), "probe_info");
        });
        let transition_event = CaptureMeta::capture(|| {
            tracing::info!(
                name: crate::idle_lock::TRANSITION_EVENT,
                target: env!("CARGO_CRATE_NAME"),
                "probe_transition"
            );
        });
        (debug_span, trace_span, info_event, transition_event)
    }

    #[test]
    fn default_subscriber_disables_debug_and_trace_callsites() {
        use tracing::Subscriber;
        use tracing::level_filters::LevelFilter;

        let (debug_span, trace_span, info_event, transition_event) = probe_metadatas();

        let buf = crate::test_support::Captured::default();
        let writer = buf.clone();
        let default_sub = crate::logging_subscriber_to(
            &crate::LogLevel::without_env(false),
            move || writer.clone(),
            false,
        );
        assert_eq!(default_sub.max_level_hint(), Some(LevelFilter::INFO));
        assert!(default_sub.register_callsite(debug_span).is_never());
        assert!(default_sub.register_callsite(trace_span).is_never());
        assert!(!default_sub.register_callsite(info_event).is_never());
        assert!(!default_sub.register_callsite(transition_event).is_never());

        let writer = buf;
        let verbose_sub = crate::logging_subscriber_to(
            &crate::LogLevel::without_env(true),
            move || writer.clone(),
            false,
        );
        assert_eq!(verbose_sub.max_level_hint(), Some(LevelFilter::DEBUG));
        assert!(!verbose_sub.register_callsite(debug_span).is_never());
        assert!(verbose_sub.register_callsite(trace_span).is_never());
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn telemetry_subscriber_disables_trace_callsites_unless_trace_flag_set() {
        use tracing::Subscriber;
        use tracing::level_filters::LevelFilter;

        let (debug_span, trace_span, _, _) = probe_metadatas();
        let endpoint = crate::telemetry::parse_endpoint("http://unused").unwrap();

        let buf = crate::test_support::Captured::default();
        let writer = buf.clone();
        let level = crate::LogLevel::without_env(false);
        let (layer, pending) = crate::telemetry::deferred_layer(endpoint.clone(), &level);
        let default_sub = crate::logging_subscriber_with_telemetry_to(
            &level,
            layer,
            pending.exporting.clone(),
            move || writer.clone(),
            false,
        );
        assert_eq!(default_sub.max_level_hint(), Some(LevelFilter::DEBUG));
        assert!(!default_sub.register_callsite(debug_span).is_never());
        assert!(default_sub.register_callsite(trace_span).is_never());

        let writer = buf;
        let mut trace_level = crate::LogLevel::without_env(false);
        trace_level.trace = true;
        let (layer, pending) = crate::telemetry::deferred_layer(endpoint, &trace_level);
        let trace_sub = crate::logging_subscriber_with_telemetry_to(
            &trace_level,
            layer,
            pending.exporting.clone(),
            move || writer.clone(),
            false,
        );
        assert_eq!(trace_sub.max_level_hint(), Some(LevelFilter::TRACE));
        assert!(!trace_sub.register_callsite(trace_span).is_never());
    }
}
