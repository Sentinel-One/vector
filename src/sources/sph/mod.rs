use futures::FutureExt;
use vector_lib::{
    config::{DataType, LogNamespace, SourceOutput},
    configurable::configurable_component,
    internal_event::{CountByteSize, InternalEventHandle as _},
    schema::Definition,
    sensitive_string::SensitiveString,
    EstimatedJsonEncodedSizeOf,
};
use vrl::value::Kind;

use crate::{
    config::{GenerateConfig, SourceConfig, SourceContext},
    internal_events::{EventsReceived, StreamClosedError},
    sources::Source,
};

const BATCH_SIZE: usize = 1000;

/// Configuration for the `sph` source.
#[configurable_component(source(
    "sph",
    "Receive events pushed to the static protocol head by a peer presenting one of this source's tokens."
))]
#[derive(Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SphSourceConfig {
    /// Bearer tokens that route a peer's stream to this source.
    ///
    /// Listing both the old and the new token allows rotating it without downtime.
    #[configurable(metadata(docs::examples = "${SPH_TOKEN}"))]
    tokens: Vec<SensitiveString>,

    /// The namespace to use for logs. This overrides the global setting.
    #[configurable(metadata(docs::hidden))]
    #[serde(default)]
    log_namespace: Option<bool>,
}

impl GenerateConfig for SphSourceConfig {
    fn generate_config() -> toml::Value {
        toml::from_str(r#"tokens = ["${SPH_TOKEN}"]"#).unwrap()
    }
}

#[async_trait::async_trait]
#[typetag::serde(name = "sph")]
impl SourceConfig for SphSourceConfig {
    async fn build(&self, cx: SourceContext) -> crate::Result<Source> {
        let handle = crate::sph::handle(&cx.extra_context, &cx.globals)?;
        let log_namespace = cx.log_namespace(self.log_namespace);
        // Claimed, not activated: a source built by a reload that then fails never runs, and
        // events queued for it would be dropped and counted as delivered.
        let claim = handle.claim_source(&cx.key.to_string(), &self.tokens, log_namespace)?;
        let mut out = cx.out;
        let mut shutdown = cx.shutdown;
        Ok(Box::pin(
            async move {
                let mut interest = claim.activate();
                let events_received = register!(EventsReceived);
                let mut buffer = Vec::with_capacity(BATCH_SIZE);
                loop {
                    let received = tokio::select! {
                        biased;
                        _ = &mut shutdown => 0,
                        received = interest.recv_many(&mut buffer, BATCH_SIZE) => received,
                    };
                    if received == 0 {
                        break Ok(());
                    }
                    events_received.emit(CountByteSize(
                        received,
                        buffer.estimated_json_encoded_size_of(),
                    ));
                    if out.send_batch(buffer.drain(..)).await.is_err() {
                        emit!(StreamClosedError { count: received });
                        break Err(());
                    }
                }
            }
            .boxed(),
        ))
    }

    fn outputs(&self, global_log_namespace: LogNamespace) -> Vec<SourceOutput> {
        let log_namespace = global_log_namespace.merge(self.log_namespace);
        vec![SourceOutput::new_maybe_logs(
            DataType::all_bits(),
            Definition::new_with_default_metadata(Kind::any(), [log_namespace]),
        )]
    }

    fn can_acknowledge(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_config() {
        crate::test_util::test_generate_config::<SphSourceConfig>();
    }
}
