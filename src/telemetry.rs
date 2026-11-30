//! Export filesystem operation traces and log events to an OpenTelemetry
//! collector over OTLP/HTTP (`encfs --otel-endpoint <URL>`, built with
//! `--features telemetry`).
//!
//! Two signals are exported:
//! - **Traces:** the DEBUG span every [`crate::fs::EncFs`] operation runs in,
//!   which names entries by backing path alone.
//! - **Logs:** the events that would otherwise go to stderr, at the same level
//!   (INFO, DEBUG with `-v`/`-d`, or what `RUST_LOG` says), from this crate and
//!   typed-fuse only. An event logged inside an operation's span carries that
//!   span's trace and span IDs. Such events are also span events, whatever
//!   the log level, as the span layer has its own filter.
//!
//! While export runs, stderr no longer gets the exported events below WARN:
//! the destination depends only on `--otel-endpoint`, the level only on
//! `-v`/`-d`/`RUST_LOG`. Warnings and errors still go to stderr as well, so
//! in the foreground they aren't lost when the collector can't be reached or
//! refuses logs (a daemon's stderr goes nowhere), and so do other crates'
//! events (such as the exporter's own), at the level `RUST_LOG` or `-v`/`-d`
//! set.
//!
//! The exporters run threads of their own (the batch processors and the HTTP
//! client), and threads don't survive a fork. So logging starts with empty
//! slots for the exporting layers ([`deferred_layer`]), and stderr keeps
//! the events until [`Pending::start`] fills them, once `encfs` has
//! daemonized. That way errors before then (a wrong password, a collector
//! that can't be reached) still reach the terminal.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::{Key, KeyValue};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{LogExporter, Protocol, SpanExporter, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{SdkLogger, SdkLoggerProvider};
use opentelemetry_sdk::trace::{SdkTracer, SdkTracerProvider};
use rust_i18n::t;
use tracing::warn;
use tracing_subscriber::filter::{FilterExt, LevelFilter, Targets};
use tracing_subscriber::{Layer, Registry, reload};

/// Where OTLP/HTTP receives traces, relative to the collector's base URL.
const TRACES_PATH: &str = "/v1/traces";

/// Where OTLP/HTTP receives logs, relative to the collector's base URL.
const LOGS_PATH: &str = "/v1/logs";

/// The name traces are reported under unless `OTEL_SERVICE_NAME` or
/// `OTEL_RESOURCE_ATTRIBUTES` gives one.
const SERVICE_NAME: &str = "encfs";

type SpanLayer = tracing_opentelemetry::OpenTelemetryLayer<Registry, SdkTracer>;
type LogLayer = OpenTelemetryTracingBridge<SdkLoggerProvider, SdkLogger>;

/// An OpenTelemetry collector's base URL, as in `OTEL_EXPORTER_OTLP_ENDPOINT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    base: String,
}

impl Endpoint {
    /// Where traces are sent.
    pub fn traces(&self) -> String {
        format!("{}{TRACES_PATH}", self.base)
    }

    /// Where logs are sent.
    pub fn logs(&self) -> String {
        format!("{}{LOGS_PATH}", self.base)
    }
}

/// Parses `--otel-endpoint`: the collector's base URL, as in
/// `OTEL_EXPORTER_OTLP_ENDPOINT`, to which each signal's path is appended
/// (`http://host:4318` sends traces to `http://host:4318/v1/traces` and logs
/// to `http://host:4318/v1/logs`). A URL that already ends in one of those
/// paths names the same base.
pub fn parse_endpoint(value: &str) -> Result<Endpoint, String> {
    let invalid =
        |error: &dyn std::fmt::Display| t!("telemetry.invalid_endpoint", error = error).to_string();
    let uri: http::Uri = value.parse().map_err(|e| invalid(&e))?;
    let scheme = match uri.scheme_str() {
        Some(scheme @ ("http" | "https")) => scheme,
        _ => return Err(invalid(&t!("telemetry.endpoint_scheme"))),
    };
    let authority = match uri.authority() {
        Some(authority) if !authority.host().is_empty() => authority,
        _ => return Err(invalid(&t!("telemetry.endpoint_host"))),
    };
    if uri.query().is_some() {
        return Err(invalid(&t!("telemetry.endpoint_query")));
    }
    let path = uri.path().trim_end_matches('/');
    let path = [TRACES_PATH, LOGS_PATH]
        .into_iter()
        .find_map(|signal| path.strip_suffix(signal))
        .unwrap_or(path);
    Ok(Endpoint {
        base: format!("{scheme}://{authority}{path}"),
    })
}

/// The layers that will export to `endpoint`, and the means to start them.
/// They go directly on the [`Registry`]; until [`Pending::start`] they do
/// nothing.
///
/// The span layer's filter is fixed, independent of `RUST_LOG` and `-v`:
/// DEBUG for this crate, which is where the operation spans are, so the
/// events inside them are kept as span events. The log layer's filter is
/// stderr's (see [`crate::LogLevel`]) for
/// [`crate::EXPORTED_LOG_TARGETS`].
/// The filters sit outside the reloadable layers so they are registered
/// once, when logging is installed.
pub(crate) fn deferred_layer(
    endpoint: Endpoint,
    level: &crate::LogLevel,
) -> (impl Layer<Registry> + Send + Sync, Pending) {
    let (spans, span_handle) = reload::Layer::new(None::<SpanLayer>);
    let spans =
        spans.with_filter(Targets::new().with_target(env!("CARGO_CRATE_NAME"), LevelFilter::DEBUG));
    let (logs, log_handle) = reload::Layer::new(None::<LogLayer>);
    let logs =
        logs.with_filter(level.filter().and(
            Targets::new().with_targets(
                crate::EXPORTED_LOG_TARGETS.map(|target| (target, LevelFilter::TRACE)),
            ),
        ));
    let pending = Pending {
        spans: span_handle,
        logs: log_handle,
        exporting: Arc::default(),
        endpoint,
    };
    (spans.and_then(logs), pending)
}

/// Export that has been set up in the subscriber but not started.
pub struct Pending {
    spans: reload::Handle<Option<SpanLayer>, Registry>,
    logs: reload::Handle<Option<LogLayer>, Registry>,
    /// Set while exporting; stderr gets no exported events below WARN then.
    pub(crate) exporting: Arc<AtomicBool>,
    endpoint: Endpoint,
}

impl Pending {
    /// Starts exporting, and stops logging exported events below WARN to
    /// stderr. Call it after
    /// daemonizing: it starts threads. Spans and logs are sent in batches;
    /// the returned guard sends the last ones when it is dropped.
    pub fn start(&self) -> Result<Telemetry> {
        let spans = SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(self.endpoint.traces())
            .build()
            .context(t!("telemetry.exporter_failed"))?;
        let logs = LogExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(self.endpoint.logs())
            .build()
            .context(t!("telemetry.exporter_failed"))?;
        let tracer_provider = SdkTracerProvider::builder()
            .with_batch_exporter(spans)
            .with_resource(resource())
            .build();
        let logger_provider = SdkLoggerProvider::builder()
            .with_batch_exporter(logs)
            .with_resource(resource())
            .build();
        self.install(tracer_provider, logger_provider)
    }

    /// Exports spans through `tracer_provider` and log events through
    /// `logger_provider` from now on, instead of logging them to stderr.
    pub(crate) fn install(
        &self,
        tracer_provider: SdkTracerProvider,
        logger_provider: SdkLoggerProvider,
    ) -> Result<Telemetry> {
        let tracer = tracer_provider.tracer(SERVICE_NAME);
        // Making the bridge logs an SDK notice (its logger has no name, and
        // can't be given one) that is no use to anyone here.
        let bridge = tracing::dispatcher::with_default(&tracing::Dispatch::none(), || {
            OpenTelemetryTracingBridge::new(&logger_provider)
        });
        let telemetry = Telemetry {
            providers: Some((tracer_provider, logger_provider)),
            spans: self.spans.clone(),
            logs: self.logs.clone(),
            exporting: self.exporting.clone(),
        };
        // On failure, dropping `telemetry` undoes whatever was done.
        self.spans
            .reload(Some(tracing_opentelemetry::layer().with_tracer(tracer)))
            .context(t!("telemetry.exporter_failed"))?;
        self.logs
            .reload(Some(bridge))
            .context(t!("telemetry.exporter_failed"))?;
        // Off stderr only now that the log layer is in place, so that no
        // event goes neither there nor to the collector.
        self.exporting.store(true, Ordering::Relaxed);
        Ok(telemetry)
    }
}

/// Running export. Dropping it sends log events to stderr again, stops
/// exporting, and sends the spans and logs not yet sent.
pub struct Telemetry {
    /// Taken when dropped, so the providers shut down before the guard goes.
    providers: Option<(SdkTracerProvider, SdkLoggerProvider)>,
    spans: reload::Handle<Option<SpanLayer>, Registry>,
    logs: reload::Handle<Option<LogLayer>, Registry>,
    exporting: Arc<AtomicBool>,
}

impl Drop for Telemetry {
    fn drop(&mut self) {
        // Back on stderr before the log layer goes, so that no event goes
        // neither there nor to the collector; then the exporters shut down
        // and send what they hold.
        self.exporting.store(false, Ordering::Relaxed);
        let _ = self.spans.reload(None);
        let _ = self.logs.reload(None);
        let providers = self.providers.take();
        let errors: Vec<_> = providers
            .iter()
            .flat_map(|(tracer_provider, logger_provider)| {
                [tracer_provider.shutdown(), logger_provider.shutdown()]
            })
            .filter_map(Result::err)
            .collect();
        drop(providers);
        for error in errors {
            warn!("{}", t!("telemetry.shutdown_failed", error = error));
        }
    }
}

/// The resource traces and logs are reported with: what the SDK detects from the
/// environment, named `encfs` unless the environment names it, with this
/// build's version. Nothing about the volume or mount point.
fn resource() -> Resource {
    let named = Resource::builder()
        .build()
        .get(&Key::from_static_str("service.name"))
        .is_some_and(|name| !name.as_str().starts_with("unknown_service"));
    let builder = Resource::builder()
        .with_attribute(KeyValue::new("service.version", crate::build_info::VERSION));
    if named {
        builder.build()
    } else {
        builder.with_service_name(SERVICE_NAME).build()
    }
}

#[cfg(test)]
mod tests {
    use super::parse_endpoint;
    use opentelemetry::logs::AnyValue;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::logs::{LogBatch, LogExporter, SdkLoggerProvider};
    use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};
    use std::sync::{Arc, Mutex};
    use tracing::{debug, info};

    /// An exported log record: its body, and the span it was logged in.
    type Record = (String, Option<opentelemetry::trace::SpanId>);

    #[derive(Clone, Debug, Default)]
    struct Logs(Arc<Mutex<Vec<Record>>>);
    impl LogExporter for Logs {
        async fn export(&self, batch: LogBatch<'_>) -> OTelSdkResult {
            let mut logs = self.0.lock().unwrap();
            for (record, _) in batch.iter() {
                let body = match record.body() {
                    Some(AnyValue::String(body)) => body.to_string(),
                    other => format!("{other:?}"),
                };
                logs.push((body, record.trace_context().map(|cx| cx.span_id)));
            }
            Ok(())
        }
    }

    #[derive(Clone, Debug, Default)]
    struct Spans(Arc<Mutex<Vec<SpanData>>>);
    impl SpanExporter for Spans {
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            self.0.lock().unwrap().extend(batch);
            Ok(())
        }
    }

    /// What the subscriber would have written to stderr.
    #[derive(Clone, Default)]
    struct Stderr(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Stderr {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Logs events before, during and after export, as `encfs` does around
    /// `Pending::start`, and returns what reached stderr, the exported log
    /// records, and the exported spans.
    fn log_around_export(verbose: bool) -> (String, Vec<Record>, Vec<SpanData>) {
        // Whatever `RUST_LOG` the tests run with.
        let level = crate::LogLevel::without_env(verbose);
        let (layer, pending) =
            super::deferred_layer(parse_endpoint("http://unused").unwrap(), &level);
        let stderr = Stderr::default();
        let writer = stderr.clone();
        let subscriber = crate::logging_subscriber_to(
            &level,
            layer,
            Some(pending.exporting.clone()),
            move || writer.clone(),
            false,
        );
        let (logs, spans) = (Logs::default(), Spans::default());
        tracing::subscriber::with_default(subscriber, || {
            info!("info before start");
            let tracer_provider = SdkTracerProvider::builder()
                .with_simple_exporter(spans.clone())
                .build();
            let logger_provider = SdkLoggerProvider::builder()
                .with_simple_exporter(logs.clone())
                .build();
            let telemetry = pending.install(tracer_provider, logger_provider).unwrap();
            info!("info while exporting");
            debug!("debug while exporting");
            tracing::warn!("warning while exporting");
            info!(target: "opentelemetry_sdk", "exporter's info");
            debug!(target: "opentelemetry_sdk", "exporter's debug");
            tracing::warn!(target: "opentelemetry_sdk", "exporter's warning");
            tracing::debug_span!("operation").in_scope(|| info!("info in a span"));
            drop(telemetry);
            info!("info after stop");
        });
        let stderr = String::from_utf8(stderr.0.lock().unwrap().clone()).unwrap();
        let logs = logs.0.lock().unwrap().clone();
        let spans = spans.0.lock().unwrap().clone();
        (stderr, logs, spans)
    }

    /// With `--otel-endpoint`, events go to stderr until export starts and
    /// to the collector instead while it runs, at the level stderr would
    /// have had; `-v`/`-d` change only that level. Warnings and errors go to
    /// stderr as well, and events that aren't exported go there alone.
    #[test]
    fn telemetry_exports_log_events_instead_of_stderr() {
        for verbose in [false, true] {
            let (stderr, logs, spans) = log_around_export(verbose);
            assert!(stderr.contains("info before start"), "{stderr}");
            assert!(stderr.contains("info after stop"), "{stderr}");
            assert!(!stderr.contains("info while exporting"), "{stderr}");
            assert!(!stderr.contains("debug while exporting"), "{stderr}");
            assert!(!stderr.contains("in a span"), "{stderr}");
            // Kept in case the collector never gets it.
            assert!(stderr.contains("warning while exporting"), "{stderr}");
            // Not exported, so kept at the usual level: a collector that
            // can't be reached, and how to find out why.
            assert!(stderr.contains("exporter's warning"), "{stderr}");
            assert!(stderr.contains("exporter's info"), "{stderr}");
            assert_eq!(stderr.contains("exporter's debug"), verbose, "{stderr}");
            // The bridge's notice about its logger's empty name.
            assert!(!stderr.contains("Logger name is empty"), "{stderr}");

            let bodies: Vec<_> = logs.iter().map(|(body, _)| body.as_str()).collect();
            let mut expected = vec!["info while exporting"];
            if verbose {
                expected.push("debug while exporting");
            }
            expected.extend(["warning while exporting", "info in a span"]);
            assert_eq!(bodies, expected, "verbose: {verbose}");

            // The event inside a span is linked to it, and kept in it.
            let span = spans.iter().find(|span| span.name == "operation").unwrap();
            assert_eq!(span.events.len(), 1, "{:?}", span.events);
            let (_, span_id) = logs.last().unwrap();
            assert_eq!(*span_id, Some(span.span_context.span_id()));
            for (_, span_id) in &logs[..logs.len() - 1] {
                assert_eq!(*span_id, None);
            }
        }
    }

    #[test]
    fn endpoint_is_a_base_url_for_each_signal_path() {
        for (given, expected) in [
            ("http://localhost:4318", "http://localhost:4318"),
            ("http://localhost:4318/", "http://localhost:4318"),
            ("https://otel.example", "https://otel.example"),
            ("https://otel.example/otlp/", "https://otel.example/otlp"),
            ("http://127.0.0.1:4318/v1/traces", "http://127.0.0.1:4318"),
            ("http://[::1]:4318/v1/traces/", "http://[::1]:4318"),
            (
                "http://localhost:4318/otlp/v1/logs",
                "http://localhost:4318/otlp",
            ),
        ] {
            let endpoint = parse_endpoint(given).unwrap_or_else(|e| panic!("{given}: {e}"));
            assert_eq!(
                endpoint.traces(),
                format!("{expected}/v1/traces"),
                "{given}"
            );
            assert_eq!(endpoint.logs(), format!("{expected}/v1/logs"), "{given}");
        }
    }

    #[test]
    fn endpoint_must_be_an_http_url_with_a_host() {
        for given in [
            "",
            "localhost:4318",
            "/v1/traces",
            "ftp://localhost:4318",
            "grpc://localhost:4317",
            "http://localhost:4318/?token=1",
            "http://local host",
        ] {
            assert!(parse_endpoint(given).is_err(), "{given}");
        }
    }
}
