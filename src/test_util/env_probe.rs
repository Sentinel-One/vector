//! Checks that a source passes its context's `envp` to its decoder, by decoding an event with VRL
//! that reads an environment variable only that pattern allows.

use std::{future::Future, time::Duration};

use futures::StreamExt;
use vector_lib::{config::LogNamespace, shutdown::ShutdownSignal};
use vrl::value::Value;

use crate::{
    config::{SourceConfig, SourceContext},
    SourceSender,
};

/// Builds the source from `config` (TOML, without `decoding`) and checks the first event it
/// decodes once `send` has provided the input.
pub async fn assert_decoder_reads_env_var<T>(config: &str, send: impl Future<Output = ()>)
where
    T: SourceConfig + serde::de::DeserializeOwned,
{
    crate::test_util::trace_init();
    let path = std::env::var("PATH").expect("PATH must be set for this test");
    let config: T = toml::from_str(&format!(
        r#"{config}
        [decoding]
        codec = "vrl"
        vrl.source = '. = {{ "env": get_env_var("PATH") ?? "default" }}'
        "#
    ))
    .unwrap();
    let (tx, mut rx) = SourceSender::new_test();
    let schema_definitions = config
        .outputs(LogNamespace::Legacy)
        .into_iter()
        .filter_map(|output| Some((output.port.clone(), output.schema_definition(true)?)))
        .collect();
    let mut cx = SourceContext::new_test(tx, Some(schema_definitions));
    let (trigger, shutdown, _) = ShutdownSignal::new_wired();
    cx.shutdown = shutdown;
    cx.envp = Some("PATH".parse().unwrap());

    let source = tokio::spawn(config.build(cx).await.unwrap());
    send.await;
    let event = tokio::time::timeout(Duration::from_secs(10), rx.next())
        .await
        .expect("no event decoded")
        .expect("source stopped before decoding an event");
    assert_eq!(event.as_log().get("env"), Some(&Value::from(path)));

    trigger.cancel();
    drop(rx);
    tokio::time::timeout(Duration::from_secs(10), source)
        .await
        .expect("source did not stop")
        .unwrap()
        .ok();
}
