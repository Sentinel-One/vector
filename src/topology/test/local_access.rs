use std::collections::HashMap;

use rstest::rstest;
use vector_lib::config::LocalAccess;

use crate::{
    config::{self, Config, ConfigDiff, Format},
    extra_context::ExtraContext,
    topology::builder::TopologyPieces,
};

async fn build_errors(yaml: &str, local_access: LocalAccess) -> Vec<String> {
    let mut config: Config = config::load_from_str(yaml, Format::Yaml).expect("config must load");
    config.local_access = local_access;
    let diff = ConfigDiff::initial(&config);
    match TopologyPieces::build(&config, &diff, HashMap::new(), ExtraContext::default()).await {
        Ok(_) => vec![],
        Err(errors) => errors.into_iter().map(String::from).collect(),
    }
}

fn source_config(source: &str) -> String {
    format!(
        "sources:\n  local:\n{source}\nsinks:\n  out:\n    type: blackhole\n    inputs: [local]\n"
    )
}

fn sink_config(sink: &str) -> String {
    format!(
        "sources:\n  in:\n    type: static_metrics\nsinks:\n  local:\n{sink}\n    inputs: [in]\n"
    )
}

#[rstest]
#[case::file_source(
    "    type: file\n    include: [/tmp/vector-local-access/*.log]",
    "`file` source"
)]
#[case::exec_source(
    "    type: exec\n    mode: scheduled\n    command: [echo]",
    "`exec` source"
)]
#[case::file_descriptor_source(
    "    type: file_descriptor\n    fd: 999",
    "`file_descriptor` source"
)]
#[case::journald_source("    type: journald", "`journald` source")]
#[case::kubernetes_logs_source("    type: kubernetes_logs", "`kubernetes_logs` source")]
#[case::docker_logs_source("    type: docker_logs", "`docker_logs` source")]
#[case::socket_unix_stream_source(
    "    type: socket\n    mode: unix_stream\n    path: /tmp/vector-local-access.sock",
    "`socket` source in `unix_stream` mode"
)]
#[case::socket_unix_datagram_source(
    "    type: socket\n    mode: unix_datagram\n    path: /tmp/vector-local-access.sock",
    "`socket` source in `unix_datagram` mode"
)]
#[case::syslog_unix_source(
    "    type: syslog\n    mode: unix\n    path: /tmp/vector-local-access.sock",
    "`syslog` source in `unix` mode"
)]
#[case::statsd_unix_source(
    "    type: statsd\n    mode: unix\n    path: /tmp/vector-local-access.sock",
    "`statsd` source in `unix` mode"
)]
#[case::dnstap_unix_source(
    "    type: dnstap\n    mode: unix\n    socket_path: /tmp/vector-local-access.sock",
    "`dnstap` source in `unix` mode"
)]
#[tokio::test]
async fn local_source_refused_without_enable_local(#[case] source: &str, #[case] what: &str) {
    assert_eq!(
        build_errors(&source_config(source), LocalAccess::Disabled).await,
        vec![format!("Source \"local\": {what} needs local access")]
    );
}

#[rstest]
#[case::file_sink(
    "    type: file\n    path: /tmp/vector-local-access.log\n    encoding:\n      codec: json",
    "`file` sink"
)]
#[case::socket_unix_stream_sink(
    "    type: socket\n    mode: unix_stream\n    path: /tmp/vector-local-access.sock\n    encoding:\n      codec: json",
    "`socket` sink in `unix_stream` mode"
)]
#[case::statsd_unix_sink(
    "    type: statsd\n    mode: unix\n    path: /tmp/vector-local-access.sock",
    "`statsd` sink in `unix` mode"
)]
#[tokio::test]
async fn local_sink_refused_without_enable_local(#[case] sink: &str, #[case] what: &str) {
    assert_eq!(
        build_errors(&sink_config(sink), LocalAccess::Disabled).await,
        vec![format!("Sink \"local\": {what} needs local access")]
    );
}

// The `socket` sink has no `unix_datagram` mode on macOS.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn socket_unix_datagram_sink_refused_without_enable_local() {
    let sink = "    type: socket\n    mode: unix_datagram\n    path: /tmp/vector-local-access.sock\n    encoding:\n      codec: json";
    assert_eq!(
        build_errors(&sink_config(sink), LocalAccess::Disabled).await,
        vec![
            "Sink \"local\": `socket` sink in `unix_datagram` mode needs local access".to_string()
        ]
    );
}

#[rstest]
#[case::stdin_source("    type: stdin")]
#[case::host_metrics_source("    type: host_metrics")]
#[case::socket_tcp_source("    type: socket\n    mode: tcp\n    address: 127.0.0.1:0")]
#[tokio::test]
async fn non_local_source_builds_without_enable_local(#[case] source: &str) {
    assert_eq!(
        build_errors(&source_config(source), LocalAccess::Disabled).await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn local_source_builds_with_enable_local() {
    let source = "    type: socket\n    mode: unix_datagram\n    path: /tmp/vector-local-access-enabled.sock";
    assert_eq!(
        build_errors(&source_config(source), LocalAccess::Enabled).await,
        Vec::<String>::new()
    );
}
