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

    #[test]
    fn generated_config_schema_unchanged_from_snapshot() {
        crate::test_util::config_schema::assert_config_schema_snapshot::<BspConfig>(
            "lib/observo/private/bsp/testdata/config_schema.json",
        );
    }

    const CAPTURE_MINIMAL: &str = r#"
capture:
  endpoint: https://control-agent:9443
  run_id: run-1
  auth:
    token:
      type: inline
      value: s3cr3t
"#;

    const CAPTURE_FULL: &str = r#"
capture:
  endpoint: https://control-agent:9443
  run_id: run-2
  auth:
    token:
      type: file
      path: /var/run/secrets/token
      reload_interval_secs: 5
  tls:
    enabled: true
    ca_file: /etc/ssl/ca.pem
  connect_timeout_secs: 2
  reconnect_backoff:
    initial_secs: 0.5
    max: 60
  limits:
    max_sessions: 10
    max_bytes: 1000000
    max_bytes_per_sec: 2000
    max_session_bytes: 3000
    finish_timeout_secs: 7
"#;

    /// Inputs covering every `mode`, each with optional fields both absent and set, using
    /// the `*_secs` aliases where they exist.
    fn inputs() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                r#"
input:
  mode: tcp
  address: 0.0.0.0:9000
"#,
                CAPTURE_MINIMAL,
            ),
            (
                r#"
input:
  mode: tcp
  address: systemd#3
  keepalive:
    time_secs: 30
  tls:
    enabled: true
    crt_file: /etc/ssl/crt.pem
    key_file: /etc/ssl/key.pem
  permit_origin: [10.0.0.0/8, 192.168.1.1/32]
  receive_buffer_bytes: 65536
  connection_limit: 100
  max_connection_duration_secs: 600
  shutdown_timeout_secs: 10
  handshake_timeout: 2.5
  max_chunk_bytes: 4096
  upstream:
    address: 127.0.0.1:9001
    connect_timeout_secs: 1
    capture:
      sampling:
        rate: 0.5
      buffer_bytes: 1024
"#,
                CAPTURE_FULL,
            ),
            (
                r#"
input:
  mode: udp
  address: 0.0.0.0:514
"#,
                CAPTURE_MINIMAL,
            ),
            (
                r#"
input:
  mode: udp
  address: 0.0.0.0:514
  max_length: 9000
  receive_buffer_bytes: 1048576
  permit_origin: [10.0.0.0/8]
  session_idle_timeout_secs: 15
  upstream:
    address: 127.0.0.1:5140
    max_peers: 64
"#,
                CAPTURE_MINIMAL,
            ),
            (
                r#"
input:
  mode: unix_stream
  path: /run/bsp.sock
"#,
                CAPTURE_MINIMAL,
            ),
            (
                r#"
input:
  mode: unix_stream
  path: /run/bsp.sock
  socket_file_mode: 0o660
  connection_limit: 5
  shutdown_timeout: 3
  max_chunk_bytes: 2048
  upstream:
    path: /run/upstream.sock
    connect_timeout: 0.25
"#,
                CAPTURE_MINIMAL,
            ),
            (
                r#"
input:
  mode: unix_datagram
  path: /run/bsp.dgram
"#,
                CAPTURE_MINIMAL,
            ),
            (
                r#"
input:
  mode: unix_datagram
  path: /run/bsp.dgram
  socket_file_mode: 384
  max_length: 1500
  session_idle_timeout: 30
  upstream:
    path: /run/upstream.dgram
    max_peers: 8
    capture:
      sampling:
        rate: 0.25
"#,
                CAPTURE_FULL,
            ),
        ]
    }

    fn capture_minimal() -> serde_json::Value {
        serde_json::json!({
            "endpoint": "https://control-agent:9443",
            "run_id": "run-1",
            "auth": { "token": { "type": "inline", "value": "s3cr3t" } },
            "tls": null,
            "connect_timeout": 5.0,
            "reconnect_backoff": { "initial": 1.0, "max": 30.0 },
            "limits": {
                "max_sessions": 200,
                "max_bytes": 2147483648u64,
                "max_bytes_per_sec": 10485760,
                "max_session_bytes": 268435456,
                "finish_timeout": 30.0
            }
        })
    }

    fn capture_full() -> serde_json::Value {
        serde_json::json!({
            "endpoint": "https://control-agent:9443",
            "run_id": "run-2",
            "auth": {
                "token": { "type": "file", "path": "/var/run/secrets/token", "reload_interval": 5.0 }
            },
            "tls": {
                "enabled": true,
                "verify_certificate": null,
                "verify_hostname": null,
                "alpn_protocols": null,
                "ca_file": "/etc/ssl/ca.pem",
                "crt_file": null,
                "key_file": null,
                "key_pass": null,
                "server_name": null
            },
            "connect_timeout": 2.0,
            "reconnect_backoff": { "initial": 0.5, "max": 60.0 },
            "limits": {
                "max_sessions": 10,
                "max_bytes": 1000000,
                "max_bytes_per_sec": 2000,
                "max_session_bytes": 3000,
                "finish_timeout": 7.0
            }
        })
    }

    fn default_upstream_capture(rate: f64) -> serde_json::Value {
        serde_json::json!({ "sampling": { "rate": rate }, "buffer_bytes": 4194304 })
    }

    /// Expected serialized `input` for each entry of [`inputs`], in order, and which capture
    /// block it pairs with.
    fn expected() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({
                "input": {
                    "mode": "tcp",
                    "address": "0.0.0.0:9000",
                    "keepalive": null,
                    "tls": null,
                    "permit_origin": null,
                    "receive_buffer_bytes": null,
                    "connection_limit": null,
                    "max_connection_duration": null,
                    "shutdown_timeout": 30.0,
                    "handshake_timeout": 10.0,
                    "max_chunk_bytes": 1048576,
                    "upstream": null
                },
                "capture": capture_minimal()
            }),
            serde_json::json!({
                "input": {
                    "mode": "tcp",
                    "address": "systemd#3",
                    "keepalive": { "time_secs": 30 },
                    "tls": {
                        "client_metadata_key": null,
                        "enabled": true,
                        "verify_certificate": null,
                        "verify_hostname": null,
                        "alpn_protocols": null,
                        "ca_file": null,
                        "crt_file": "/etc/ssl/crt.pem",
                        "key_file": "/etc/ssl/key.pem",
                        "key_pass": null,
                        "server_name": null
                    },
                    "permit_origin": ["10.0.0.0/8", "192.168.1.1/32"],
                    "receive_buffer_bytes": 65536,
                    "connection_limit": 100,
                    "max_connection_duration": 600.0,
                    "shutdown_timeout": 10.0,
                    "handshake_timeout": 2.5,
                    "max_chunk_bytes": 4096,
                    "upstream": {
                        "address": "127.0.0.1:9001",
                        "connect_timeout": 1.0,
                        "capture": { "sampling": { "rate": 0.5 }, "buffer_bytes": 1024 }
                    }
                },
                "capture": capture_full()
            }),
            serde_json::json!({
                "input": {
                    "mode": "udp",
                    "address": "0.0.0.0:514",
                    "max_length": 65535,
                    "receive_buffer_bytes": null,
                    "permit_origin": null,
                    "session_idle_timeout": 60.0,
                    "upstream": null
                },
                "capture": capture_minimal()
            }),
            serde_json::json!({
                "input": {
                    "mode": "udp",
                    "address": "0.0.0.0:514",
                    "max_length": 9000,
                    "receive_buffer_bytes": 1048576,
                    "permit_origin": ["10.0.0.0/8"],
                    "session_idle_timeout": 15.0,
                    "upstream": {
                        "address": "127.0.0.1:5140",
                        "max_peers": 64,
                        "capture": default_upstream_capture(1.0)
                    }
                },
                "capture": capture_minimal()
            }),
            serde_json::json!({
                "input": {
                    "mode": "unix_stream",
                    "path": "/run/bsp.sock",
                    "socket_file_mode": null,
                    "connection_limit": null,
                    "shutdown_timeout": 30.0,
                    "max_chunk_bytes": 1048576,
                    "upstream": null
                },
                "capture": capture_minimal()
            }),
            serde_json::json!({
                "input": {
                    "mode": "unix_stream",
                    "path": "/run/bsp.sock",
                    "socket_file_mode": 432,
                    "connection_limit": 5,
                    "shutdown_timeout": 3.0,
                    "max_chunk_bytes": 2048,
                    "upstream": {
                        "path": "/run/upstream.sock",
                        "connect_timeout": 0.25,
                        "capture": default_upstream_capture(1.0)
                    }
                },
                "capture": capture_minimal()
            }),
            serde_json::json!({
                "input": {
                    "mode": "unix_datagram",
                    "path": "/run/bsp.dgram",
                    "socket_file_mode": null,
                    "max_length": 65535,
                    "session_idle_timeout": 60.0,
                    "upstream": null
                },
                "capture": capture_minimal()
            }),
            serde_json::json!({
                "input": {
                    "mode": "unix_datagram",
                    "path": "/run/bsp.dgram",
                    "socket_file_mode": 384,
                    "max_length": 1500,
                    "session_idle_timeout": 30.0,
                    "upstream": {
                        "path": "/run/upstream.dgram",
                        "max_peers": 8,
                        "capture": default_upstream_capture(0.25)
                    }
                },
                "capture": capture_full()
            }),
        ]
    }

    /// TOML has no null; an absent optional field is what `null` stands for.
    fn without_nulls(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(object) => serde_json::Value::Object(
                object
                    .into_iter()
                    .filter(|(_, value)| !value.is_null())
                    .map(|(key, value)| (key, without_nulls(value)))
                    .collect(),
            ),
            other => other,
        }
    }

    /// The expected JSON is also fed back in as JSON and TOML configs, so all three formats
    /// must keep accepting the same shape.
    #[test]
    fn config_yaml_toml_json_shapes_round_trip_unchanged() {
        let inputs = inputs();
        let expected = expected();
        assert_eq!(inputs.len(), expected.len());

        for ((input, capture), expected) in inputs.into_iter().zip(expected) {
            let yaml = format!("{input}{capture}");
            let from_yaml: BspConfig = serde_yaml::from_str(&yaml)
                .unwrap_or_else(|error| panic!("YAML rejected ({error}):\n{yaml}"));
            let from_json: BspConfig = serde_json::from_value(expected.clone())
                .unwrap_or_else(|error| panic!("JSON rejected ({error}):\n{expected}"));
            let toml_config = toml::to_string(&without_nulls(expected.clone())).unwrap();
            let from_toml: BspConfig = toml::from_str(&toml_config)
                .unwrap_or_else(|error| panic!("TOML rejected ({error}):\n{toml_config}"));

            assert_eq!(
                serde_json::to_value(&from_yaml).unwrap(),
                expected,
                "{yaml}"
            );
            assert_eq!(
                serde_json::to_value(&from_json).unwrap(),
                expected,
                "{yaml}"
            );
            assert_eq!(
                serde_json::to_value(&from_toml).unwrap(),
                expected,
                "{yaml}"
            );
        }
    }
}
