use ::sph::{ReturnSender, SinkCounters};
use async_trait::async_trait;
use futures::{future, stream::BoxStream, FutureExt, StreamExt};
use metrics::counter;
use vector_lib::{
    configurable::configurable_component,
    event::{EventArray, EventContainer},
    sink::StreamSink,
};

use crate::{
    config::{AcknowledgementsConfig, GenerateConfig, Input, SinkConfig, SinkContext},
    sinks::{Healthcheck, VectorSink},
};

/// Configuration for the `sph` sink.
#[configurable_component(sink(
    "sph",
    "Send events back to the static protocol head stream they arrived on."
))]
#[derive(Clone, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct SphSinkConfig {}

impl GenerateConfig for SphSinkConfig {
    fn generate_config() -> toml::Value {
        toml::Value::try_from(Self::default()).unwrap()
    }
}

#[async_trait]
#[typetag::serde(name = "sph")]
impl SinkConfig for SphSinkConfig {
    async fn build(&self, cx: SinkContext) -> crate::Result<(VectorSink, Healthcheck)> {
        let handle = crate::sph::handle(&cx.extra_context, &cx.globals)?;
        let sink = SphSink {
            returns: handle.register_sink(SinkCounters {
                bytes_sent: cx.bytes_sent.clone(),
                events_sent: counter!("component_sent_events_total"),
                event_bytes_sent: counter!("component_sent_event_bytes_total"),
            }),
        };
        Ok((VectorSink::Stream(Box::new(sink)), future::ok(()).boxed()))
    }

    fn input(&self) -> Input {
        Input::all()
    }

    /// The sph source tracks every batch itself and the reply router always settles returned
    /// events, so there is nothing for sources to opt into.
    fn acknowledgements(&self) -> &AcknowledgementsConfig {
        &AcknowledgementsConfig::DEFAULT
    }
}

struct SphSink {
    returns: ReturnSender,
}

#[async_trait]
impl StreamSink<EventArray> for SphSink {
    async fn run(self: Box<Self>, mut input: BoxStream<'_, EventArray>) -> Result<(), ()> {
        let mut result = Ok(());
        while let Some(array) = input.next().await {
            if let Err(array) = self.returns.send(array).await {
                error!(
                    message = "Sph stopped; dropping events.",
                    count = array.len()
                );
                result = Err(());
                break;
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_config() {
        crate::test_util::test_generate_config::<SphSinkConfig>();
    }

    #[tokio::test]
    async fn sent_bytes_series_exists_at_zero_after_build() {
        crate::test_util::components::init_test();
        let cx = SinkContext {
            globals: vector_lib::config::GlobalOptions {
                sph: Some(toml::from_str("address = \"127.0.0.1:0\"").unwrap()),
                ..Default::default()
            },
            ..SinkContext::default()
        };

        let (_sink, _healthcheck) = SphSinkConfig::default().build(cx).await.unwrap();

        assert_eq!(crate::test_util::components::sent_bytes_total(), Some(0.0));
    }

    #[tokio::test]
    async fn sent_events_series_exists_at_zero_after_build() {
        crate::test_util::components::init_test();
        let cx = SinkContext {
            globals: vector_lib::config::GlobalOptions {
                sph: Some(toml::from_str("address = \"127.0.0.1:0\"").unwrap()),
                ..Default::default()
            },
            ..SinkContext::default()
        };

        let (_sink, _healthcheck) = SphSinkConfig::default().build(cx).await.unwrap();

        let sent_events: Vec<_> = vector_lib::metrics::Controller::get()
            .unwrap()
            .capture_metrics()
            .into_iter()
            .filter(|metric| metric.name() == "component_sent_events_total")
            .map(|metric| metric.value().clone())
            .collect();
        assert_eq!(
            sent_events,
            vec![vector_lib::event::MetricValue::Counter { value: 0.0 }]
        );
    }

    #[tokio::test]
    async fn sent_event_bytes_series_exists_at_zero_after_build() {
        crate::test_util::components::init_test();
        let cx = SinkContext {
            globals: vector_lib::config::GlobalOptions {
                sph: Some(toml::from_str("address = \"127.0.0.1:0\"").unwrap()),
                ..Default::default()
            },
            ..SinkContext::default()
        };

        let (_sink, _healthcheck) = SphSinkConfig::default().build(cx).await.unwrap();

        let sent_event_bytes: Vec<_> = vector_lib::metrics::Controller::get()
            .unwrap()
            .capture_metrics()
            .into_iter()
            .filter(|metric| metric.name() == "component_sent_event_bytes_total")
            .map(|metric| metric.value().clone())
            .collect();
        assert_eq!(
            sent_event_bytes,
            vec![vector_lib::event::MetricValue::Counter { value: 0.0 }]
        );
    }
}
