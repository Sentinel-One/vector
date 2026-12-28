use chrono::Utc;
use std::{
    task::Poll,
    time::{Duration, Instant},
};

use futures::{stream, Stream, StreamExt};
use serde_with::serde_as;
use vector_lib::codecs::BytesDeserializerConfig;
use vector_lib::config::log_schema;
use vector_lib::configurable::configurable_component;
use vector_lib::lookup::lookup_v2::OptionalValuePath;
use vector_lib::lookup::{owned_value_path, path, OwnedValuePath};
use vector_lib::{
    config::{LegacyKey, LogNamespace},
    schema::Definition,
};
use vrl::value::Kind;

use crate::{
    config::{DataType, SourceConfig, SourceContext, SourceOutput},
    event::{EstimatedJsonEncodedSizeOf, Event},
    internal_events::{InternalLogsBytesReceived, InternalLogsEventsReceived, StreamClosedError},
    shutdown::ShutdownSignal,
    trace::{ConsoleMute, TraceSubscription},
    SourceSender,
};

/// Configuration for the `internal_logs` source.
#[serde_as]
#[configurable_component(source(
    "internal_logs",
    "Expose internal log messages emitted by the running Vector instance."
))]
#[derive(Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct InternalLogsConfig {
    /// Overrides the name of the log field used to add the current hostname to each event.
    ///
    /// By default, the [global `log_schema.host_key` option][global_host_key] is used.
    ///
    /// Set to `""` to suppress this key.
    ///
    /// [global_host_key]: https://vector.dev/docs/reference/configuration/global-options/#log_schema.host_key
    host_key: Option<OptionalValuePath>,

    /// Overrides the name of the log field used to add the current process ID to each event.
    ///
    /// By default, `"pid"` is used.
    ///
    /// Set to `""` to suppress this key.
    #[serde(default = "default_pid_key")]
    pid_key: OptionalValuePath,

    /// The namespace to use for logs. This overrides the global setting.
    #[configurable(metadata(docs::hidden))]
    #[serde(default)]
    log_namespace: Option<bool>,

    /// Stops Vector writing its own logs to the console while this source is running.
    ///
    /// Use this when this source already ships Vector's logs, so they aren't shipped twice.
    /// It affects the whole process, not just this source. The console stays on until the
    /// topology has started, so configuration and startup errors are still shown, and comes
    /// back on when this source stops: at shutdown, when a reload removes it, or if it fails.
    ///
    /// Logs written while the console is muted reach only this source. Keep `drain_timeout`
    /// above `0`, so the logs from just before shutdown (such as "Vector has stopped." or the
    /// error from a component that crashed) are still sent.
    #[serde(default)]
    disable_console_logs: bool,

    /// How long, in seconds, this source keeps sending the logs already waiting in its queue
    /// once Vector starts shutting down.
    ///
    /// Sending stops as soon as the queue is empty, so this is only an upper bound. It keeps logs
    /// from just before shutdown, such as "Vector has stopped." or the error from a component that
    /// crashed right after startup. Set to `0` to stop at once and drop any queued logs.
    #[serde(default = "default_drain_timeout")]
    #[serde_as(as = "serde_with::DurationSecondsWithFrac<f64>")]
    #[configurable(metadata(docs::human_name = "Drain Timeout"))]
    #[configurable(metadata(docs::examples = 5.0, docs::examples = 0.5))]
    drain_timeout: Duration,
}

const fn default_drain_timeout() -> Duration {
    Duration::from_millis(500)
}

fn default_pid_key() -> OptionalValuePath {
    OptionalValuePath::from(owned_value_path!("pid"))
}

impl_generate_config_from_default!(InternalLogsConfig);

impl Default for InternalLogsConfig {
    fn default() -> InternalLogsConfig {
        InternalLogsConfig {
            host_key: None,
            pid_key: default_pid_key(),
            log_namespace: None,
            disable_console_logs: false,
            drain_timeout: default_drain_timeout(),
        }
    }
}

impl InternalLogsConfig {
    /// Generates the `schema::Definition` for this component.
    fn schema_definition(&self, log_namespace: LogNamespace) -> Definition {
        let host_key = self
            .host_key
            .clone()
            .unwrap_or(log_schema().host_key().cloned().into())
            .path
            .map(LegacyKey::Overwrite);
        let pid_key = self.pid_key.clone().path.map(LegacyKey::Overwrite);

        // There is a global and per-source `log_namespace` config.
        // The source config overrides the global setting and is merged here.
        BytesDeserializerConfig
            .schema_definition(log_namespace)
            .with_standard_vector_source_metadata()
            .with_source_metadata(
                InternalLogsConfig::NAME,
                host_key,
                &owned_value_path!("host"),
                Kind::bytes().or_undefined(),
                Some("host"),
            )
            .with_source_metadata(
                InternalLogsConfig::NAME,
                pid_key,
                &owned_value_path!("pid"),
                Kind::integer(),
                None,
            )
    }
}

#[async_trait::async_trait]
#[typetag::serde(name = "internal_logs")]
impl SourceConfig for InternalLogsConfig {
    async fn build(&self, cx: SourceContext) -> crate::Result<super::Source> {
        let host_key = self
            .host_key
            .clone()
            .unwrap_or(log_schema().host_key().cloned().into())
            .path;
        let pid_key = self.pid_key.clone().path;

        let subscription = TraceSubscription::subscribe();

        let log_namespace = cx.log_namespace(self.log_namespace);

        Ok(Box::pin(run(
            host_key,
            pid_key,
            subscription,
            cx.out,
            cx.shutdown,
            log_namespace,
            self.disable_console_logs,
            self.drain_timeout,
        )))
    }

    fn outputs(&self, global_log_namespace: LogNamespace) -> Vec<SourceOutput> {
        let schema_definition =
            self.schema_definition(global_log_namespace.merge(self.log_namespace));

        vec![SourceOutput::new_maybe_logs(
            DataType::Log,
            schema_definition,
        )]
    }

    fn can_acknowledge(&self) -> bool {
        false
    }
}

async fn run(
    host_key: Option<OwnedValuePath>,
    pid_key: Option<OwnedValuePath>,
    mut subscription: TraceSubscription,
    mut out: SourceSender,
    shutdown: ShutdownSignal,
    log_namespace: LogNamespace,
    disable_console_logs: bool,
    drain_timeout: Duration,
) -> Result<(), ()> {
    // Logged before muting, so the console says where its logs went. Dropped when this
    // source stops (shutdown, reload or panic), which unmutes the console.
    let _console_mute = disable_console_logs.then(|| {
        warn!(message = "Console logging disabled while the `internal_logs` source is running.");
        ConsoleMute::acquire()
    });

    let hostname = crate::get_hostname();
    let pid = std::process::id();

    // Chain any log events that were captured during early buffering to the front,
    // and then continue with the normal stream of internal log events.
    let buffered_events = subscription.buffered_events().await;
    let mut rx = until_shutdown_then_drain(
        stream::iter(buffered_events.into_iter().flatten()).chain(subscription.into_stream()),
        shutdown,
        drain_timeout,
    );

    // Note: This loop, or anything called within it, MUST NOT generate
    // any logs that don't break the loop, as that could cause an
    // infinite loop since it receives all such logs.
    while let Some(mut log) = rx.next().await {
        // TODO: Should this actually be in memory size?
        let byte_size = log.estimated_json_encoded_size_of().get();
        let json_byte_size = log.estimated_json_encoded_size_of();
        // This event doesn't emit any log
        emit!(InternalLogsBytesReceived { byte_size });
        emit!(InternalLogsEventsReceived {
            count: 1,
            byte_size: json_byte_size,
        });

        if let Ok(hostname) = &hostname {
            let legacy_host_key = host_key.as_ref().map(LegacyKey::Overwrite);
            log_namespace.insert_source_metadata(
                InternalLogsConfig::NAME,
                &mut log,
                legacy_host_key,
                path!("host"),
                hostname.to_owned(),
            );
        }

        let legacy_pid_key = pid_key.as_ref().map(LegacyKey::Overwrite);
        log_namespace.insert_source_metadata(
            InternalLogsConfig::NAME,
            &mut log,
            legacy_pid_key,
            path!("pid"),
            pid,
        );

        log_namespace.insert_standard_vector_source_metadata(
            &mut log,
            InternalLogsConfig::NAME,
            Utc::now(),
        );

        if (out.send_event(Event::from(log)).await).is_err() {
            // this wont trigger any infinite loop considering it stops the component
            emit!(StreamClosedError { count: 1 });
            return Err(());
        }
    }

    Ok(())
}

/// Like `take_until(shutdown)`, except that once shutdown is signaled it still yields the events
/// already queued, for up to `drain_timeout`, before ending. Otherwise logs from just before
/// shutdown are dropped, such as the reason a component crashed right after startup, which can be
/// queued here before this source has caught up.
fn until_shutdown_then_drain<S: Stream + Unpin>(
    stream: S,
    shutdown: ShutdownSignal,
    drain_timeout: Duration,
) -> impl Stream<Item = S::Item> {
    let mut rx = Box::pin(stream.take_until(shutdown));
    let mut drain_until = None;
    stream::poll_fn(move |cx| {
        if !rx.is_stopped() {
            match rx.as_mut().poll_next(cx) {
                // Shutdown was signaled: drain below.
                Poll::Ready(None) if rx.is_stopped() => {}
                other => return other,
            }
        }
        // Includes the time spent sending each event downstream.
        let drain_until = *drain_until.get_or_insert_with(|| Instant::now() + drain_timeout);
        if Instant::now() >= drain_until {
            return Poll::Ready(None);
        }
        // Only what is ready now: `Pending` means the queue is empty, so end the stream.
        match rx.as_mut().get_pin_mut().poll_next(cx) {
            Poll::Pending => Poll::Ready(None),
            ready => ready,
        }
    })
}

#[cfg(test)]
mod tests {
    use futures::Stream;
    use tokio::time::{sleep, Duration};
    use vector_lib::event::Value;
    use vector_lib::lookup::OwnedTargetPath;
    use vrl::value::kind::Collection;

    use super::*;
    use crate::{
        event::Event,
        test_util::{
            collect_ready,
            components::{assert_source_compliance, SOURCE_TAGS},
        },
        trace,
    };

    #[test]
    fn generates_config() {
        crate::test_util::test_generate_config::<InternalLogsConfig>();
    }

    /// The console is left alone by default, and queued logs are drained for half a second.
    #[test]
    fn console_and_drain_options_defaults_and_parse() {
        let config: InternalLogsConfig = toml::from_str("").unwrap();
        assert!(!config.disable_console_logs);
        assert_eq!(config.drain_timeout, Duration::from_millis(500));

        let config: InternalLogsConfig =
            toml::from_str("disable_console_logs = true\ndrain_timeout = 0").unwrap();
        assert!(config.disable_console_logs);
        assert_eq!(config.drain_timeout, Duration::ZERO);
    }

    /// The source holds a console mute while it runs, only with `disable_console_logs`, and
    /// releases it when it stops (here dropped, as on shutdown, reload or panic). Counted against
    /// a baseline since other tests in the process may hold mutes.
    #[tokio::test]
    async fn mutes_console_only_while_running_with_disable_console_logs() {
        for disable_console_logs in [false, true] {
            let baseline = trace::console_mutes();
            let (out, _rx) = SourceSender::new_test();
            let mut source = Box::pin(run(
                None,
                None,
                TraceSubscription::subscribe(),
                out,
                ShutdownSignal::noop(),
                LogNamespace::Legacy,
                disable_console_logs,
                Duration::ZERO,
            ));
            // Runs until it waits for the early buffer, past where the mute is taken.
            assert!(futures::poll!(source.as_mut()).is_pending());
            assert_eq!(
                trace::console_mutes(),
                baseline + usize::from(disable_console_logs),
                "disable_console_logs = {disable_console_logs}"
            );
            drop(source);
            assert_eq!(trace::console_mutes(), baseline);
        }
    }

    /// Before shutdown everything passes through, and the stream ends with its input.
    #[tokio::test]
    async fn passes_events_through_until_input_ends() {
        let read: Vec<_> = until_shutdown_then_drain(
            stream::iter([0, 1, 2]),
            ShutdownSignal::noop(),
            Duration::from_secs(5),
        )
        .collect()
        .await;
        assert_eq!(read, [0, 1, 2]);
    }

    /// Events already queued when shutdown is signaled are still read, so logs from just before
    /// shutdown (such as a component's crash reason right after startup) are not dropped. A plain
    /// `take_until(shutdown)` yields none of them, since it checks the shutdown signal first.
    #[tokio::test]
    async fn reads_queued_events_after_shutdown() {
        let (trigger, shutdown, _tripwire) = ShutdownSignal::new_wired();
        let (tx, rx) = futures::channel::mpsc::unbounded();
        for i in 0..3 {
            tx.unbounded_send(i).unwrap();
        }
        trigger.cancel();

        // `tx` is still alive, so the stream ends only because the queue is empty.
        let read: Vec<_> = until_shutdown_then_drain(rx, shutdown, Duration::from_secs(5))
            .collect()
            .await;
        assert_eq!(read, [0, 1, 2]);
        drop(tx);
    }

    /// A zero `drain_timeout` stops at shutdown, dropping what is queued.
    #[tokio::test]
    async fn zero_drain_timeout_reads_nothing_after_shutdown() {
        let (trigger, shutdown, _tripwire) = ShutdownSignal::new_wired();
        trigger.cancel();

        let read = until_shutdown_then_drain(stream::repeat(0), shutdown, Duration::ZERO)
            .count()
            .await;
        assert_eq!(read, 0);
    }

    /// A component that keeps logging cannot hold shutdown open: draining stops at the timeout.
    #[tokio::test]
    async fn shutdown_drain_stops_at_timeout() {
        let (trigger, shutdown, _tripwire) = ShutdownSignal::new_wired();
        trigger.cancel();
        let drain_timeout = Duration::from_millis(50);

        let start = Instant::now();
        let read = until_shutdown_then_drain(stream::repeat(0), shutdown, drain_timeout)
            .count()
            .await;
        let elapsed = start.elapsed();
        assert!(read > 0);
        assert!(elapsed >= drain_timeout, "stopped early: {elapsed:?}");
        // Loose bound, so a slow machine cannot make this flaky.
        assert!(
            elapsed < Duration::from_secs(5),
            "did not stop: {elapsed:?}"
        );
    }

    // This test is fairly overloaded with different cases.
    //
    // Unfortunately, this can't be easily split out into separate test
    // cases because `consume_early_buffer` (called within the
    // `start_source` helper) panics when called more than once.
    #[tokio::test]
    async fn receives_logs() {
        trace::init(false, false, "debug", 10);
        trace::reset_early_buffer();

        assert_source_compliance(&SOURCE_TAGS, run_test()).await;
    }

    async fn run_test() {
        let test_id: u8 = rand::random();
        let start = chrono::Utc::now();

        error!(message = "Before source started without span.", %test_id);

        let span = error_span!(
            "source",
            component_kind = "source",
            component_id = "foo",
            component_type = "internal_logs",
        );
        let _enter = span.enter();

        error!(message = "Before source started.", %test_id);

        let rx = start_source().await;

        error!(message = "After source started.", %test_id);

        {
            let nested_span = error_span!(
                "nested span",
                component_kind = "bar",
                component_new_field = "baz",
                component_numerical_field = 1,
                ignored_field = "foobarbaz",
            );
            let _enter = nested_span.enter();
            error!(message = "In a nested span.", %test_id);
        }

        sleep(Duration::from_millis(1)).await;
        let mut events = collect_ready(rx).await;
        let test_id = Value::from(test_id.to_string());
        events.retain(|event| event.as_log().get("test_id") == Some(&test_id));

        let end = chrono::Utc::now();

        assert_eq!(events.len(), 4);

        assert_eq!(
            events[0].as_log()["message"],
            "Before source started without span.".into()
        );
        assert_eq!(
            events[1].as_log()["message"],
            "Before source started.".into()
        );
        assert_eq!(
            events[2].as_log()["message"],
            "After source started.".into()
        );
        assert_eq!(events[3].as_log()["message"], "In a nested span.".into());

        for (i, event) in events.iter().enumerate() {
            let log = event.as_log();
            let timestamp = *log["timestamp"]
                .as_timestamp()
                .expect("timestamp isn't a timestamp");
            assert!(timestamp >= start);
            assert!(timestamp <= end);
            assert_eq!(log["metadata.kind"], "event".into());
            assert_eq!(log["metadata.level"], "ERROR".into());
            // The first log event occurs outside our custom span
            if i == 0 {
                assert!(log.get("vector.component_id").is_none());
                assert!(log.get("vector.component_kind").is_none());
                assert!(log.get("vector.component_type").is_none());
            } else if i < 3 {
                assert_eq!(log["vector.component_id"], "foo".into());
                assert_eq!(log["vector.component_kind"], "source".into());
                assert_eq!(log["vector.component_type"], "internal_logs".into());
            } else {
                // The last event occurs in a nested span. Here, we expect
                // parent fields to be preserved (unless overwritten), new
                // fields to be added, and filtered fields to not exist.
                assert_eq!(log["vector.component_id"], "foo".into());
                assert_eq!(log["vector.component_kind"], "bar".into());
                assert_eq!(log["vector.component_type"], "internal_logs".into());
                assert_eq!(log["vector.component_new_field"], "baz".into());
                assert_eq!(log["vector.component_numerical_field"], 1.into());
                assert!(log.get("vector.ignored_field").is_none());
            }
        }
    }

    async fn start_source() -> impl Stream<Item = Event> + Unpin {
        let (tx, rx) = SourceSender::new_test();

        let source = InternalLogsConfig::default()
            .build(SourceContext::new_test(tx, None))
            .await
            .unwrap();
        tokio::spawn(source);
        sleep(Duration::from_millis(1)).await;
        trace::stop_early_buffering();
        rx
    }

    #[test]
    fn output_schema_definition_vector_namespace() {
        let config = InternalLogsConfig::default();

        let definitions = config
            .outputs(LogNamespace::Vector)
            .remove(0)
            .schema_definition(true);

        let expected_definition =
            Definition::new_with_default_metadata(Kind::bytes(), [LogNamespace::Vector])
                .with_meaning(OwnedTargetPath::event_root(), "message")
                .with_metadata_field(
                    &owned_value_path!("vector", "source_type"),
                    Kind::bytes(),
                    None,
                )
                .with_metadata_field(
                    &owned_value_path!(InternalLogsConfig::NAME, "pid"),
                    Kind::integer(),
                    None,
                )
                .with_metadata_field(
                    &owned_value_path!("vector", "ingest_timestamp"),
                    Kind::timestamp(),
                    None,
                )
                .with_metadata_field(
                    &owned_value_path!(InternalLogsConfig::NAME, "host"),
                    Kind::bytes().or_undefined(),
                    Some("host"),
                );

        assert_eq!(definitions, Some(expected_definition))
    }

    #[test]
    fn output_schema_definition_legacy_namespace() {
        let mut config = InternalLogsConfig::default();

        let pid_key = "pid_a_pid_a_pid_pid_pid";

        config.pid_key = OptionalValuePath::from(owned_value_path!(pid_key));

        let definitions = config
            .outputs(LogNamespace::Legacy)
            .remove(0)
            .schema_definition(true);

        let expected_definition = Definition::new_with_default_metadata(
            Kind::object(Collection::empty()),
            [LogNamespace::Legacy],
        )
        .with_event_field(
            &owned_value_path!("message"),
            Kind::bytes(),
            Some("message"),
        )
        .with_event_field(&owned_value_path!("source_type"), Kind::bytes(), None)
        .with_event_field(&owned_value_path!(pid_key), Kind::integer(), None)
        .with_event_field(&owned_value_path!("timestamp"), Kind::timestamp(), None)
        .with_event_field(
            &owned_value_path!("host"),
            Kind::bytes().or_undefined(),
            Some("host"),
        );

        assert_eq!(definitions, Some(expected_definition))
    }
}
