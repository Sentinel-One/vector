use vector_lib::config::proxy::ProxyConfig;

use super::{config::LokiConfig, healthcheck::healthcheck, sink::LokiSink};
use crate::{
    http::HttpClient,
    sinks::prelude::*,
    sinks::util::test::{build_test_server, load_sink},
    test_util,
};
use vector_lib::config::log_schema;

#[test]
fn generate_config() {
    test_util::test_generate_config::<LokiConfig>();
}

#[tokio::test]
async fn interpolate_labels() {
    let config = load_sink::<LokiConfig>(
        r#"
        endpoint = "http://localhost:3100"
        labels = {label1 = "{{ foo }}", label2 = "some-static-label", label3 = "{{ foo }}", "{{ foo }}" = "{{ foo }}"}
        encoding.codec = "json"
        remove_label_fields = true
    "#,
    )
    .unwrap();
    let cx = SinkContext::default();
    let client = config.build_client(cx).unwrap();
    let mut sink = LokiSink::new(
        config,
        client,
        crate::config::SinkContext::default().bytes_sent,
    )
    .unwrap();

    let mut e1 = Event::Log(LogEvent::from("hello world"));

    e1.as_mut_log().insert("foo", "bar");

    let mut record = sink.encoder.encode_event(e1).unwrap();

    // HashMap -> Vec doesn't like keeping ordering
    record.labels.sort();

    // The final event should have timestamps and labels removed
    let expected_line = serde_json::to_string(&serde_json::json!({
        "message": "hello world",
    }))
    .unwrap();

    assert_eq!(record.event.event, expected_line);

    assert_eq!(record.labels[0], ("bar".to_string(), "bar".to_string()));
    assert_eq!(record.labels[1], ("label1".to_string(), "bar".to_string()));
    assert_eq!(
        record.labels[2],
        ("label2".to_string(), "some-static-label".to_string())
    );
    // make sure we can reuse fields across labels.
    assert_eq!(record.labels[3], ("label3".to_string(), "bar".to_string()));
}

#[tokio::test]
async fn use_label_from_dropped_fields() {
    let config = load_sink::<LokiConfig>(
        r#"
            endpoint = "http://localhost:3100"
            labels.bar = "{{ foo }}"
            encoding.codec = "json"
            encoding.except_fields = ["foo"]
        "#,
    )
    .unwrap();
    let cx = SinkContext::default();
    let client = config.build_client(cx).unwrap();
    let mut sink = LokiSink::new(
        config,
        client,
        crate::config::SinkContext::default().bytes_sent,
    )
    .unwrap();

    let mut e1 = Event::Log(LogEvent::from("hello world"));

    e1.as_mut_log().insert("foo", "bar");

    let record = sink.encoder.encode_event(e1).unwrap();

    let expected_line = serde_json::to_string(&serde_json::json!({
        "message": "hello world",
    }))
    .unwrap();

    assert_eq!(record.event.event, expected_line);

    assert_eq!(record.labels[0], ("bar".to_string(), "bar".to_string()));
}

#[tokio::test]
async fn healthcheck_includes_auth() {
    let mut config = load_sink::<LokiConfig>(
        r#"
            endpoint = "http://localhost:3100"
            labels = {test_name = "placeholder"}
            encoding.codec = "json"
			auth.strategy = "basic"
			auth.user = "username"
			auth.password = "some_password"
        "#,
    )
    .unwrap();

    let addr = test_util::next_addr();
    let endpoint = format!("http://{}", addr);
    config.endpoint = endpoint
        .clone()
        .parse::<http::Uri>()
        .expect("could not create URI")
        .into();

    let (rx, _trigger, server) = build_test_server(addr);
    tokio::spawn(server);

    let tls =
        TlsSettings::from_options(config.tls.as_ref()).expect("could not create TLS settings");
    let proxy = ProxyConfig::default();
    let app_info = crate::app_info();
    let client = HttpClient::new(tls, &proxy, &app_info).expect("could not create HTTP client");

    healthcheck(config.clone(), client)
        .await
        .expect("healthcheck failed");

    let output = rx.take(1).collect::<Vec<_>>().await;
    assert_eq!(
        Some(&http::header::HeaderValue::from_static(
            "Basic dXNlcm5hbWU6c29tZV9wYXNzd29yZA=="
        )),
        output[0].0.headers.get("authorization")
    );
}

#[tokio::test]
async fn healthcheck_grafana_cloud() {
    test_util::trace_init();
    let config = load_sink::<LokiConfig>(
        r#"
            endpoint = "http://logs-prod-us-central1.grafana.net"
            encoding.codec = "json"
            labels = {test_name = "placeholder"}
        "#,
    )
    .unwrap();

    let tls =
        TlsSettings::from_options(config.tls.as_ref()).expect("could not create TLS settings");
    let proxy = ProxyConfig::default();
    let app_info = crate::app_info();
    let client = HttpClient::new(tls, &proxy, &app_info).expect("could not create HTTP client");

    healthcheck(config, client)
        .await
        .expect("healthcheck failed");
}

#[tokio::test]
async fn timestamp_out_of_range() {
    let config = load_sink::<LokiConfig>(
        r#"
        endpoint = "http://localhost:3100"
        labels = {label1 = "{{ foo }}", label2 = "some-static-label", label3 = "{{ foo }}", "{{ foo }}" = "{{ foo }}"}
        encoding.codec = "json"
    "#,
    )
    .unwrap();
    let cx = SinkContext::default();
    let client = config.build_client(cx).unwrap();
    let mut sink = LokiSink::new(
        config,
        client,
        crate::config::SinkContext::default().bytes_sent,
    )
    .unwrap();

    let mut e1 = LogEvent::from("hello world");
    if let Some(timestamp_key) = log_schema().timestamp_key_target_path() {
        let date = chrono::NaiveDate::from_ymd_opt(1677, 9, 21)
            .unwrap()
            .and_hms_nano_opt(0, 12, 43, 145_224_191)
            .unwrap()
            .and_local_timezone(chrono::Utc)
            .unwrap();
        e1.insert(timestamp_key, date);
    }
    let e1 = Event::Log(e1);

    assert!(sink.encoder.encode_event(e1).is_none());
}

#[tokio::test]
async fn structured_metadata_as_json() {
    let config = load_sink::<LokiConfig>(
        r#"
        endpoint = "http://localhost:3100"
        labels = {test = "structured_metadata"}
        structured_metadata.bar = "{{ foo }}"
        encoding.codec = "json"
        encoding.except_fields = ["foo"]
        "#,
    )
    .unwrap();
    let cx = SinkContext::default();
    let client = config.build_client(cx).unwrap();
    let mut sink = LokiSink::new(
        config,
        client,
        crate::config::SinkContext::default().bytes_sent,
    )
    .unwrap();

    let mut e1 = Event::Log(LogEvent::from("hello world"));
    e1.as_mut_log().insert("foo", "bar");

    let event = sink.encoder.encode_event(e1).unwrap();
    let body = serde_json::json!(event.event);
    let expected_metadata = serde_json::json!({"bar": "bar"});

    assert_eq!(body[2], expected_metadata);
}

#[tokio::test]
async fn sent_bytes_series_exists_after_build() {
    let config: LokiConfig = toml::from_str(
        r#"
        endpoint = "http://127.0.0.1:1"
        encoding.codec = "json"
        labels = {a = "b"}
    "#,
    )
    .unwrap();
    crate::test_util::components::assert_sent_bytes_series_after_build(config).await;
}

#[tokio::test]
async fn sent_bytes_counts_only_successful_requests() {
    test_util::components::init_test();

    // Builds a sink that sends one event to a server answering with `status`.
    let send_one = |status: http::StatusCode| async move {
        let addr = test_util::next_addr();
        let (_rx, trigger, server) =
            crate::sinks::util::test::build_test_server_status(addr, status);
        tokio::spawn(server);

        let config: LokiConfig = toml::from_str(&format!(
            r#"
            endpoint = "http://{addr}"
            encoding.codec = "json"
            labels = {{a = "b"}}
        "#
        ))
        .unwrap();
        let (sink, _) = config
            .build(crate::config::SinkContext::default())
            .await
            .unwrap();
        sink.run_events(vec![Event::Log(LogEvent::from("hello"))])
            .await
            .unwrap();
        drop(trigger);
    };

    // A rejected request (400 is not retried) adds nothing to the counter.
    send_one(http::StatusCode::BAD_REQUEST).await;
    assert_eq!(test_util::components::sent_bytes_total(), Some(0.0));

    send_one(http::StatusCode::NO_CONTENT).await;
    assert!(test_util::components::sent_bytes_total().unwrap() > 0.0);
}
