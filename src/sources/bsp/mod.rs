/// This file is NOT part of the open-source components licensed under the Mozilla Public License, v. 2.0 (MPL-2.0).
/// Proprietary and Confidential – © 2025 Observo Inc.
/// Unauthorized copying, modification, distribution, or disclosure of this file, via any medium, is strictly prohibited.
/// This file is distributed separately and is not subject to the terms of the MPL-2.0.
use ::bsp::config::InputConfig;
pub use ::bsp::BspConfig;
use vector_lib::{
    config::{DataType, LogNamespace, SourceOutput},
    schema::Definition,
    source::Source,
    Result,
};

use crate::config::{Resource, SourceConfig, SourceContext};

#[async_trait::async_trait]
#[typetag::serde(name = "bsp")]
impl SourceConfig for BspConfig {
    async fn build(&self, cx: SourceContext) -> Result<Source> {
        self.build_source(cx.key.id().to_owned(), cx.shutdown)
    }

    fn outputs(&self, global_log_namespace: LogNamespace) -> Vec<SourceOutput> {
        // BSP emits no events; the output only exists so the source can be wired to a sink.
        vec![SourceOutput::new_maybe_logs(
            DataType::Log,
            Definition::default_for_namespace(&[global_log_namespace].into()),
        )]
    }

    fn resources(&self) -> Vec<Resource> {
        match &self.input {
            InputConfig::Tcp(input) => vec![input.address.as_tcp_resource()],
            InputConfig::Udp(input) => vec![input.address.as_udp_resource()],
            InputConfig::UnixStream(_) | InputConfig::UnixDatagram(_) => vec![],
        }
    }

    fn can_acknowledge(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod scenario_tests {
    // Deliberately not gated on `bsp/test-scenarios`, as in `src/sources/scol/mod.rs`: run these
    // with `-F observo-test`, so `-F observo` alone fails to build the tests rather than skipping
    // them.
    use ::bsp::test_scenarios as s;
    use vector_lib::source::Source;

    use super::BspConfig;
    use crate::{
        config::{SourceConfig, SourceContext},
        SourceSender,
    };

    /// Starts BSP the way a config file does: through the `bsp` type tag, then `build`.
    async fn start(config: BspConfig) -> Source {
        let mut table = toml::Value::try_from(&config).unwrap();
        table
            .as_table_mut()
            .unwrap()
            .insert("type".to_owned(), "bsp".into());
        let source: Box<dyn SourceConfig> = table.try_into().unwrap();
        let (tx, _rx) = SourceSender::new_test();
        source
            .build(SourceContext::new_test(tx, None))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn update_tcp_proxies_to_upstream_and_captures_exact_bytes() {
        s::update_tcp_proxies_to_upstream_and_captures_exact_bytes(start).await;
    }

    #[tokio::test]
    async fn update_udp_forwards_datagrams_relays_replies_and_captures_indexes() {
        s::update_udp_forwards_datagrams_relays_replies_and_captures_indexes(start).await;
    }
}

#[cfg(test)]
mod config_tests {
    use super::BspConfig;

    #[test]
    fn generate_config() {
        crate::test_util::test_generate_config::<BspConfig>();
    }
}
