use std::{net::SocketAddr, time::Duration};

use ::sph::{
    opentelemetry_proto::proto::{
        common::v1::{any_value::Value as PbValue, AnyValue},
        logs::v1::LogRecord,
        metrics::v1::{metric, number_data_point, Gauge, Metric, NumberDataPoint},
    },
    proto::{close, data::Payload, message::Msg, sph_client::SphClient, Close, Data, Message},
};
use futures::stream;
use tonic::{transport::Endpoint, Code, Request, Status, Streaming};
use vector_lib::{event::MetricValue, metrics::Controller};

use crate::{
    config::{self, format::Format, Config},
    test_util::{next_addr, start_topology, trace_init},
    topology::RunningTopology,
};

const TOKEN: &str = "token-a";

#[derive(Debug, PartialEq)]
enum Reply {
    Data {
        batch: String,
        body: String,
    },
    Close {
        batch: String,
        status: close::Status,
    },
}

fn config(address: SocketAddr, components: &str) -> Config {
    config::load_from_str(
        &format!("[sph]\naddress = \"{address}\"\n{components}"),
        Format::Toml,
    )
    .unwrap()
}

async fn start(components: &str) -> (RunningTopology, SocketAddr) {
    trace_init();
    let address = next_addr();
    let (topology, _) = start_topology(config(address, components), false).await;
    (topology, address)
}

fn log(batch: &str, message: &str) -> Message {
    data(
        batch,
        Payload::Log(LogRecord {
            body: Some(string(message)),
            ..Default::default()
        }),
    )
}

fn gauge(batch: &str) -> Message {
    data(
        batch,
        Payload::Metric(Metric {
            name: "g".into(),
            data: Some(metric::Data::Gauge(Gauge {
                data_points: vec![NumberDataPoint {
                    value: Some(number_data_point::Value::AsInt(1)),
                    ..Default::default()
                }],
            })),
            ..Default::default()
        }),
    )
}

fn data(batch: &str, payload: Payload) -> Message {
    Message {
        batch_id: batch.into(),
        msg: Some(Msg::Data(Data {
            payload: Some(payload),
        })),
    }
}

fn close(batch: &str) -> Message {
    Message {
        batch_id: batch.into(),
        msg: Some(Msg::Close(Close::default())),
    }
}

fn string(value: &str) -> AnyValue {
    AnyValue {
        value: Some(PbValue::StringValue(value.into())),
    }
}

/// Strings as is; key-value lists as sorted `k=v` pairs.
fn body_text(body: Option<AnyValue>) -> String {
    match body.and_then(|body| body.value) {
        Some(PbValue::StringValue(value)) => value,
        Some(PbValue::KvlistValue(list)) => {
            let mut pairs: Vec<String> = list
                .values
                .into_iter()
                .map(|kv| format!("{}={}", kv.key, body_text(kv.value)))
                .collect();
            pairs.sort();
            pairs.join(",")
        }
        other => format!("{other:?}"),
    }
}

fn reply(message: Message) -> Reply {
    match message.msg {
        Some(Msg::Data(Data {
            payload: Some(Payload::Log(record)),
        })) => Reply::Data {
            batch: message.batch_id,
            body: body_text(record.body),
        },
        Some(Msg::Close(close)) => Reply::Close {
            batch: message.batch_id,
            status: close.status(),
        },
        other => panic!("unexpected reply {other:?}"),
    }
}

/// Sends `messages`, half-closes, and collects replies until the server ends the stream.
async fn process(
    address: SocketAddr,
    token: Option<&str>,
    messages: Vec<Message>,
) -> Result<Vec<Reply>, Status> {
    let exchange = async {
        let mut client = SphClient::connect(format!("http://{address}"))
            .await
            .unwrap();
        let mut request = Request::new(stream::iter(messages));
        if let Some(token) = token {
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
        }
        let mut replies = client.process(request).await?.into_inner();
        let mut received = Vec::new();
        while let Some(message) = replies.message().await? {
            received.push(reply(message));
        }
        Ok(received)
    };
    tokio::time::timeout(Duration::from_secs(20), exchange)
        .await
        .expect("sph exchange timed out")
}

fn closed(batch: &str, status: close::Status) -> Reply {
    Reply::Close {
        batch: batch.into(),
        status,
    }
}

fn returned(batch: &str, body: &str) -> Reply {
    Reply::Data {
        batch: batch.into(),
        body: body.into(),
    }
}

/// Replies of one batch, in order; batches interleave freely on the stream.
fn of_batch(replies: &[Reply], batch: &str) -> Vec<&'static str> {
    replies
        .iter()
        .filter_map(|reply| match reply {
            Reply::Data { batch: b, .. } if b == batch => Some("data"),
            Reply::Close { batch: b, .. } if b == batch => Some("close"),
            _ => None,
        })
        .collect()
}

#[cfg(feature = "transforms-remap")]
#[tokio::test]
async fn events_return_through_remap_before_their_batch_closes() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[transforms.tag]
type = "remap"
inputs = ["in"]
source = '.added = "x"'

[sinks.out]
type = "sph"
inputs = ["tag"]
"#
    ))
    .await;

    let replies = process(
        address,
        Some(TOKEN),
        vec![
            log("b1", "one"),
            log("b2", "two"),
            log("b1", "three"),
            close("b1"),
            close("b2"),
        ],
    )
    .await
    .unwrap();

    assert_eq!(of_batch(&replies, "b1"), vec!["data", "data", "close"]);
    assert_eq!(of_batch(&replies, "b2"), vec!["data", "close"]);
    for expected in [
        returned("b1", "added=x,message=one"),
        returned("b1", "added=x,message=three"),
        returned("b2", "added=x,message=two"),
        closed("b1", close::Status::Delivered),
        closed("b2", close::Status::Delivered),
    ] {
        assert!(
            replies.contains(&expected),
            "{expected:?} missing in {replies:?}"
        );
    }
    topology.stop().await;
}

/// The Lua transform re-creates events without their finalizers: the batch closes as soon as the
/// originals are dropped, and the untagged copies are dropped by sph.
#[cfg(feature = "transforms-lua")]
#[tokio::test]
async fn batch_closes_without_data_when_lua_drops_batch_notifier() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[transforms.lua]
type = "lua"
inputs = ["in"]
version = "2"
hooks.process = """function (event, emit)
    emit(event)
end
"""

[sinks.out]
type = "sph"
inputs = ["lua"]
"#
    ))
    .await;

    let replies = process(address, Some(TOKEN), vec![log("b1", "one"), close("b1")])
        .await
        .unwrap();

    assert_eq!(replies, vec![closed("b1", close::Status::Delivered)]);
    topology.stop().await;
}

#[cfg(feature = "sinks-blackhole")]
#[tokio::test]
async fn only_close_returns_when_pipeline_ends_in_another_sink() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "blackhole"
inputs = ["in"]
"#
    ))
    .await;

    let replies = process(
        address,
        Some(TOKEN),
        vec![log("b1", "one"), log("b1", "two"), close("b1")],
    )
    .await
    .unwrap();

    assert_eq!(replies, vec![closed("b1", close::Status::Delivered)]);
    topology.stop().await;
}

#[tokio::test]
async fn stream_routes_to_the_source_owning_its_token() {
    let (topology, address) = start(
        r#"
[sources.a]
type = "sph"
tokens = ["token-a"]

[sources.b]
type = "sph"
tokens = ["token-b"]

[sinks.out]
type = "sph"
inputs = ["a", "b"]
"#,
    )
    .await;

    let (a, b) = tokio::join!(
        process(
            address,
            Some("token-a"),
            vec![log("b1", "for-a"), close("b1")]
        ),
        process(
            address,
            Some("token-b"),
            vec![log("b1", "for-b"), close("b1")]
        ),
    );

    assert_eq!(
        a.unwrap(),
        vec![
            returned("b1", "for-a"),
            closed("b1", close::Status::Delivered)
        ]
    );
    assert_eq!(
        b.unwrap(),
        vec![
            returned("b1", "for-b"),
            closed("b1", close::Status::Delivered)
        ]
    );
    topology.stop().await;
}

#[tokio::test]
async fn every_listed_token_routes_to_the_source_during_rotation() {
    let (topology, address) = start(
        r#"
[sources.in]
type = "sph"
tokens = ["old", "new"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#,
    )
    .await;

    for token in ["old", "new"] {
        let replies = process(address, Some(token), vec![log("b1", token), close("b1")])
            .await
            .unwrap();
        assert_eq!(
            replies,
            vec![
                returned("b1", token),
                closed("b1", close::Status::Delivered)
            ]
        );
    }
    topology.stop().await;
}

#[tokio::test]
async fn close_only_probe_gets_delivered_close_for_registered_token() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;

    let replies = process(address, Some(TOKEN), vec![close("probe")])
        .await
        .unwrap();

    assert_eq!(replies, vec![closed("probe", close::Status::Delivered)]);
    topology.stop().await;
}

#[tokio::test]
async fn unregistered_token_is_not_found_and_missing_token_is_unauthenticated() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;

    let unknown = process(address, Some("other"), vec![close("probe")])
        .await
        .unwrap_err();
    assert_eq!(unknown.code(), Code::NotFound);
    assert!(unknown.message().contains("no source is registered"));

    let missing = process(address, None, vec![close("probe")])
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::Unauthenticated);
    assert!(missing.message().contains("bearer token"));
    topology.stop().await;
}

/// The slow sink keeps the first batch from finishing, so the second `Data` hits a closing batch.
#[cfg(feature = "sinks-blackhole")]
#[tokio::test]
async fn data_after_close_fails_the_stream_with_invalid_argument() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "blackhole"
inputs = ["in"]
rate = 1
"#
    ))
    .await;

    let error = process(
        address,
        Some(TOKEN),
        vec![
            log("b1", "one"),
            log("b1", "two"),
            close("b1"),
            log("b1", "late"),
        ],
    )
    .await
    .unwrap_err();

    assert_eq!(error.code(), Code::InvalidArgument);
    assert!(error.message().contains("already closed"));
    topology.stop().await;
}

fn counter(name: &str) -> f64 {
    Controller::get()
        .unwrap()
        .capture_metrics()
        .into_iter()
        .filter(|metric| metric.name() == name)
        .map(|metric| match metric.value() {
            MetricValue::Counter { value } => *value,
            _ => 0.0,
        })
        .sum()
}

fn histogram_samples(name: &str) -> u64 {
    Controller::get()
        .unwrap()
        .capture_metrics()
        .into_iter()
        .filter(|metric| metric.name() == name)
        .map(|metric| match metric.value() {
            MetricValue::AggregatedHistogram { count, .. } => *count,
            _ => 0,
        })
        .sum()
}

/// The slow sink keeps the batch in flight while the peer goes away.
#[cfg(feature = "sinks-blackhole")]
#[tokio::test]
async fn batch_is_abandoned_when_peer_disconnects_before_close() {
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;

    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "blackhole"
inputs = ["in"]
rate = 1
"#
    ))
    .await;
    let before = counter("sph_batches_abandoned");

    let mut client = SphClient::connect(format!("http://{address}"))
        .await
        .unwrap();
    let (outbound, messages) = mpsc::channel(4);
    for message in [log("b1", "one"), log("b1", "two"), close("b1")] {
        outbound.send(message).await.unwrap();
    }
    let mut request = Request::new(ReceiverStream::new(messages));
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
    let replies = client.process(request).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop((replies, outbound, client));

    let abandoned = async {
        while counter("sph_batches_abandoned") <= before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), abandoned)
        .await
        .expect("batch was not abandoned");
    topology.stop().await;
}

#[tokio::test]
async fn returned_metric_is_rejected_since_only_logs_go_back() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;

    let replies = process(address, Some(TOKEN), vec![gauge("b1"), close("b1")])
        .await
        .unwrap();

    assert_eq!(replies, vec![closed("b1", close::Status::Rejected)]);
    topology.stop().await;
}

#[tokio::test]
async fn sph_source_fails_to_build_without_global_sph() {
    trace_init();
    let config = config::load_from_str(
        r#"
[sources.in]
type = "sph"
tokens = ["t"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#,
        Format::Toml,
    )
    .unwrap();

    assert!(
        RunningTopology::start_init_validated(config, Default::default())
            .await
            .is_none()
    );
}

#[cfg(feature = "sinks-blackhole")]
#[tokio::test]
async fn reload_adding_a_source_with_a_taken_token_fails_and_the_owner_keeps_it() {
    let owner = format!(
        r#"
[sources.owner]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["owner"]
"#
    );
    let (mut topology, address) = start(&owner).await;
    let with_thief = format!(
        r#"{owner}
[sources.thief]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.thief_out]
type = "blackhole"
inputs = ["thief"]
"#
    );

    let reloaded = topology
        .reload_config_and_respawn(config(address, &with_thief), Default::default())
        .await;

    assert_eq!(reloaded, Ok(false));
    let replies = process(address, Some(TOKEN), vec![log("b1", "kept"), close("b1")])
        .await
        .unwrap();
    assert_eq!(
        replies,
        vec![
            returned("b1", "kept"),
            closed("b1", close::Status::Delivered)
        ]
    );
    topology.stop().await;
}

#[tokio::test]
async fn reload_moves_routing_from_dropped_token_to_added_token() {
    let components = |token: &str| {
        format!(
            r#"
[sources.in]
type = "sph"
tokens = ["{token}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
        )
    };
    let (mut topology, address) = start(&components("token-old")).await;

    let reloaded = topology
        .reload_config_and_respawn(
            config(address, &components("token-new")),
            Default::default(),
        )
        .await;

    assert_eq!(reloaded, Ok(true));
    let old = process(address, Some("token-old"), vec![close("probe")]).await;
    assert_eq!(old.unwrap_err().code(), Code::NotFound);
    let new = process(
        address,
        Some("token-new"),
        vec![log("b1", "moved"), close("b1")],
    )
    .await
    .unwrap();
    assert_eq!(
        new,
        vec![
            returned("b1", "moved"),
            closed("b1", close::Status::Delivered)
        ]
    );
    topology.stop().await;
}

#[tokio::test]
async fn batch_left_open_when_peer_stops_sending_closes_as_errored() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;

    let replies = process(
        address,
        Some(TOKEN),
        vec![log("open", "cut"), log("done", "whole"), close("done")],
    )
    .await
    .unwrap();

    assert_eq!(of_batch(&replies, "open"), vec!["data", "close"]);
    assert!(replies.contains(&closed("open", close::Status::Errored)));
    assert!(replies.contains(&closed("done", close::Status::Delivered)));
    topology.stop().await;
}

/// Slow-peer pipelines: one reply queued per stream, so sph soon waits on a peer that stops
/// reading.
fn slow_peer_components(routers: usize, reply_timeout: &str) -> String {
    format!(
        r#"reply_routers = {routers}
reply_timeout = {reply_timeout}
queue_capacity = 1

[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    )
}

/// A peer that sends three large events and reads nothing. Its receive window takes a fraction
/// of one reply, the reply queue takes the second, and the third leaves a router waiting.
async fn stalled_peer(address: SocketAddr) -> Streaming<Message> {
    let channel = Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .initial_stream_window_size(Some(1024))
        .connect()
        .await
        .unwrap();
    let large = "x".repeat(40_000);
    let messages = vec![
        log("stalled", &large),
        log("stalled", &large),
        log("stalled", &large),
        close("stalled"),
    ];
    let mut request = Request::new(stream::iter(messages));
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
    let replies = SphClient::new(channel)
        .process(request)
        .await
        .unwrap()
        .into_inner();
    tokio::time::sleep(Duration::from_millis(300)).await;
    replies
}

async fn quick_exchange(address: SocketAddr) -> Vec<Reply> {
    process(
        address,
        Some(TOKEN),
        vec![log("quick", "fast"), close("quick")],
    )
    .await
    .unwrap()
}

async fn final_status(mut replies: Streaming<Message>) -> Status {
    let drained = async {
        loop {
            match replies.message().await {
                Ok(Some(_)) => {}
                Ok(None) => break Status::ok("stream ended"),
                Err(status) => break status,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), drained)
        .await
        .expect("stream did not end")
}

#[tokio::test]
async fn peer_not_reading_replies_is_cancelled_counted_and_unblocks_the_only_router() {
    let (topology, address) = start(&slow_peer_components(1, "0.5")).await;
    let before = counter("sph_slow_read_timeouts");
    let stalled = stalled_peer(address).await;

    let quick = quick_exchange(address).await;

    assert_eq!(
        quick,
        vec![
            returned("quick", "fast"),
            closed("quick", close::Status::Delivered)
        ]
    );
    let status = final_status(stalled).await;
    assert_eq!(status.code(), Code::Cancelled);
    assert_eq!(status.message(), "replies were not read in time");
    assert!(counter("sph_slow_read_timeouts") > before);
    topology.stop().await;
}

#[tokio::test]
async fn router_waiting_on_stalled_peer_does_not_hold_up_other_peers() {
    let (topology, address) = start(&slow_peer_components(2, "60")).await;
    let stalled = stalled_peer(address).await;

    let quick = tokio::time::timeout(Duration::from_secs(5), quick_exchange(address))
        .await
        .expect("held up behind the stalled peer");

    assert_eq!(
        quick,
        vec![
            returned("quick", "fast"),
            closed("quick", close::Status::Delivered)
        ]
    );
    drop(stalled);
    topology.stop().await;
}

#[tokio::test]
async fn stop_completes_while_a_peer_is_not_reading() {
    let (topology, address) = start(&slow_peer_components(1, "1")).await;
    let _stalled = stalled_peer(address).await;

    tokio::time::timeout(Duration::from_secs(10), topology.stop())
        .await
        .expect("stop hung on the stalled peer");
}

#[tokio::test]
async fn reply_write_time_is_recorded_for_data_and_close_replies() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;
    let before = histogram_samples("sph_reply_write_duration_ns");

    let replies = quick_exchange(address).await;

    assert_eq!(replies.len(), 2);
    assert!(histogram_samples("sph_reply_write_duration_ns") >= before + 2);
    topology.stop().await;
}

fn tagged_counter(name: &str, tag: &str, value: &str) -> f64 {
    Controller::get()
        .unwrap()
        .capture_metrics()
        .into_iter()
        .filter(|metric| metric.name() == name)
        .filter(|metric| metric.tags().and_then(|tags| tags.get(tag)) == Some(value))
        .map(|metric| match metric.value() {
            MetricValue::Counter { value } => *value,
            _ => 0.0,
        })
        .sum()
}

/// Sends `messages`, half-closes, and returns the raw replies once the server ends the stream.
async fn process_raw(address: SocketAddr, messages: Vec<Message>) -> Vec<Message> {
    let exchange = async {
        let mut client = SphClient::connect(format!("http://{address}"))
            .await
            .unwrap();
        let mut request = Request::new(stream::iter(messages));
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
        let mut replies = client.process(request).await.unwrap().into_inner();
        let mut received = Vec::new();
        while let Some(message) = replies.message().await.unwrap() {
            received.push(message);
        }
        received
    };
    tokio::time::timeout(Duration::from_secs(20), exchange)
        .await
        .expect("sph exchange timed out")
}

#[tokio::test]
async fn sink_counts_the_bytes_of_the_data_it_returns_as_sent_bytes() {
    use prost::Message as _;

    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.back]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;
    let before = tagged_counter("component_sent_bytes_total", "component_id", "back");

    let replies = process_raw(
        address,
        vec![log("b1", "one"), log("b1", "two"), close("b1")],
    )
    .await;
    let returned: usize = replies
        .into_iter()
        .filter_map(|reply| match reply.msg {
            Some(Msg::Data(data)) => Some(data.encoded_len()),
            _ => None,
        })
        .sum();

    assert_ne!(returned, 0);
    assert_eq!(
        tagged_counter("component_sent_bytes_total", "component_id", "back") - before,
        returned as f64
    );
    topology.stop().await;
}

#[tokio::test]
async fn message_over_the_size_limit_fails_the_stream_with_the_decode_error() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;

    let error = process(
        address,
        Some(TOKEN),
        vec![log("b1", &"x".repeat(5 << 20)), close("b1")],
    )
    .await
    .unwrap_err();

    assert_eq!(error.code(), Code::OutOfRange);
    assert!(error.message().contains("too large"), "{error:?}");
    topology.stop().await;
}

/// The slow sink fills every queue up to the sph source, so sph is waiting to hand over an event
/// when the peer goes away.
#[cfg(feature = "sinks-blackhole")]
#[tokio::test]
async fn peer_leaving_is_noticed_while_the_source_queue_is_full() {
    let (topology, address) = start(&format!(
        r#"queue_capacity = 1

[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "blackhole"
inputs = ["in"]
rate = 1
"#
    ))
    .await;
    let before = counter("sph_batches_abandoned");

    let mut client = SphClient::connect(format!("http://{address}"))
        .await
        .unwrap();
    let messages: Vec<Message> = (0..5000).map(|n| log("b1", &n.to_string())).collect();
    let mut request = Request::new(stream::iter(messages));
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
    let replies = client.process(request).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop((replies, client));

    let abandoned = async {
        while counter("sph_batches_abandoned") <= before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), abandoned)
        .await
        .expect("the departed peer was not noticed");
    // Not stopped: a graceful stop would drain the queued events at one per second.
    drop(topology);
}

#[tokio::test]
async fn rejected_streams_are_counted_by_reason() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;
    let missing_before = tagged_counter("sph_auth_failures", "reason", "missing_token");
    let unknown_before = tagged_counter("sph_auth_failures", "reason", "unknown_token");

    process(address, None, vec![close("probe")])
        .await
        .unwrap_err();
    process(address, Some("other"), vec![close("probe")])
        .await
        .unwrap_err();
    process(address, Some("other"), vec![close("probe")])
        .await
        .unwrap_err();

    assert_eq!(
        tagged_counter("sph_auth_failures", "reason", "missing_token") - missing_before,
        1.0
    );
    assert_eq!(
        tagged_counter("sph_auth_failures", "reason", "unknown_token") - unknown_before,
        2.0
    );
    topology.stop().await;
}

fn sph_sink_buffer_errors(buffer: &str) -> Vec<String> {
    trace_init();
    config::load_from_str(
        &format!(
            r#"
[sph]
address = "127.0.0.1:0"

[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]

[sinks.out.buffer]
{buffer}
"#
        ),
        Format::Toml,
    )
    .err()
    .unwrap_or_default()
}

#[test]
fn sph_sink_with_a_disk_buffer_is_rejected() {
    assert_eq!(
        sph_sink_buffer_errors("type = \"disk\"\nmax_size = 268435488"),
        vec![
            "Sink \"out\": sph sinks require a single memory buffer with `when_full: block`"
                .to_owned()
        ]
    );
}

#[test]
fn sph_sink_with_a_drop_newest_buffer_is_rejected() {
    assert_eq!(
        sph_sink_buffer_errors("type = \"memory\"\nwhen_full = \"drop_newest\""),
        vec![
            "Sink \"out\": sph sinks require a single memory buffer with `when_full: block`"
                .to_owned()
        ]
    );
}

#[test]
fn sph_sink_with_a_blocking_memory_buffer_is_accepted() {
    assert_eq!(
        sph_sink_buffer_errors("type = \"memory\"\nmax_events = 10\nwhen_full = \"block\""),
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn message_over_max_message_size_fails_the_stream_and_is_counted() {
    let (topology, address) = start(&format!(
        r#"max_message_size = 1024

[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.out]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;
    let before = tagged_counter("sph_protocol_errors", "reason", "message_too_large");

    let small = process(
        address,
        Some(TOKEN),
        vec![log("b1", &"x".repeat(900)), close("b1")],
    )
    .await
    .unwrap();
    let error = process(
        address,
        Some(TOKEN),
        vec![log("b2", &"x".repeat(2000)), close("b2")],
    )
    .await
    .unwrap_err();

    assert_eq!(of_batch(&small, "b1"), vec!["data", "close"]);
    assert_eq!(error.code(), Code::OutOfRange);
    assert_eq!(
        tagged_counter("sph_protocol_errors", "reason", "message_too_large") - before,
        1.0
    );
    topology.stop().await;
}

#[tokio::test]
async fn sink_counts_only_the_events_it_returns_as_sent_events() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.counted]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;
    let before = tagged_counter("component_sent_events_total", "component_id", "counted");

    let replies = process(
        address,
        Some(TOKEN),
        vec![log("b1", "one"), gauge("b1"), log("b1", "two"), close("b1")],
    )
    .await
    .unwrap();

    assert_eq!(of_batch(&replies, "b1"), vec!["data", "data", "close"]);
    assert_eq!(
        tagged_counter("component_sent_events_total", "component_id", "counted") - before,
        2.0
    );
    topology.stop().await;
}

#[tokio::test]
async fn sink_counts_event_bytes_only_for_the_events_it_returns() {
    let (topology, address) = start(&format!(
        r#"
[sources.in]
type = "sph"
tokens = ["{TOKEN}"]

[sinks.sized]
type = "sph"
inputs = ["in"]
"#
    ))
    .await;
    let event_bytes =
        || tagged_counter("component_sent_event_bytes_total", "component_id", "sized");
    let before = event_bytes();

    let rejected = process(address, Some(TOKEN), vec![gauge("b1"), close("b1")])
        .await
        .unwrap();
    let after_rejected = event_bytes();
    let returned = process(address, Some(TOKEN), vec![log("b2", "one"), close("b2")])
        .await
        .unwrap();

    assert_eq!(rejected, vec![closed("b1", close::Status::Rejected)]);
    assert_eq!(after_rejected, before);
    assert_eq!(of_batch(&returned, "b2"), vec!["data", "close"]);
    assert_ne!(event_bytes(), after_rejected);
    topology.stop().await;
}
