use chrono::{DateTime, Utc};
use opentelemetry_proto::proto::{
    common::v1::{any_value, AnyValue, ArrayValue, KeyValue, KeyValueList},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
    metrics::v1::{ResourceMetrics, ScopeMetrics},
    trace::v1::{ResourceSpans, ScopeSpans},
};
use vector_core::{
    config::{log_schema, LogNamespace},
    event::{Event, LogEvent},
};
use vrl::{
    owned_value_path,
    path::OwnedTargetPath,
    value::{ObjectMap, Value},
};

use crate::proto::{data::Payload, Data};

/// Inbound records carry no resource or scope, so they are wrapped in empty ones to reuse the
/// `opentelemetry` source's conversions.
pub(crate) fn into_events(payload: Payload, log_namespace: LogNamespace) -> Vec<Event> {
    match payload {
        Payload::Log(record) => ResourceLogs {
            scope_logs: vec![ScopeLogs {
                log_records: vec![record],
                ..Default::default()
            }],
            ..Default::default()
        }
        .into_event_iter(log_namespace)
        .collect(),
        Payload::Metric(metric) => ResourceMetrics {
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![metric],
                ..Default::default()
            }],
            ..Default::default()
        }
        .into_event_iter()
        .collect(),
        Payload::Trace(span) => ResourceSpans {
            scope_spans: vec![ScopeSpans {
                spans: vec![span],
                ..Default::default()
            }],
            ..Default::default()
        }
        .into_event_iter()
        .collect(),
    }
}

/// Only logs go back to the peer for now; `None` for metrics and traces.
pub(crate) fn into_data(event: Event) -> Option<Data> {
    match event {
        Event::Log(log) => Some(Data {
            payload: Some(Payload::Log(log_record(log))),
        }),
        Event::Metric(_) | Event::Trace(_) => None,
    }
}

const ATTRIBUTES: &str = "attributes";
const TRACE_ID: &str = "trace_id";
const SPAN_ID: &str = "span_id";
const SEVERITY_TEXT: &str = "severity_text";
const SEVERITY_NUMBER: &str = "severity_number";
const FLAGS: &str = "flags";
const DROPPED_ATTRIBUTES_COUNT: &str = "dropped_attributes_count";
const OBSERVED_TIMESTAMP: &str = "observed_timestamp";
const TIMESTAMP: &str = "timestamp";
/// Written by the inbound conversion but not representable on a bare `LogRecord`.
const RESOURCES: &str = "resources";
const SCOPE: &str = "scope";

/// Mirrors `opentelemetry_proto::logs`: OTel fields live at the event root (legacy namespace) or
/// under `%opentelemetry` (vector namespace). Legacy fields with no OTel counterpart stay in the
/// body, so nothing a transform added is lost.
fn log_record(mut log: LogEvent) -> LogRecord {
    let namespace = log.namespace();
    let mut take = |key: &str| log.remove(&otel_path(namespace, key));
    let attributes = take(ATTRIBUTES);
    let trace_id = take(TRACE_ID);
    let span_id = take(SPAN_ID);
    let severity_text = take(SEVERITY_TEXT);
    let severity_number = take(SEVERITY_NUMBER);
    let flags = take(FLAGS);
    let dropped_attributes_count = take(DROPPED_ATTRIBUTES_COUNT);
    let observed_timestamp = take(OBSERVED_TIMESTAMP);
    let _ = take(RESOURCES);
    let _ = take(SCOPE);
    let timestamp = match namespace {
        LogNamespace::Legacy => {
            if let Some(path) = log_schema().source_type_key_target_path() {
                log.remove(path);
            }
            log_schema()
                .timestamp_key_target_path()
                .and_then(|path: &OwnedTargetPath| log.remove(path))
        }
        LogNamespace::Vector => log.remove(&otel_path(namespace, TIMESTAMP)),
    };
    let (value, _) = log.into_parts();
    let body = match (namespace, value) {
        (_, Value::Null) => None,
        (LogNamespace::Legacy, Value::Object(mut fields)) => Some(legacy_body(&mut fields)),
        (_, value) => Some(value),
    };

    LogRecord {
        time_unix_nano: timestamp.as_ref().and_then(nanos).unwrap_or_default(),
        observed_time_unix_nano: observed_timestamp
            .as_ref()
            .and_then(nanos)
            .unwrap_or_default(),
        severity_number: severity_number
            .and_then(|value| value.as_integer())
            .and_then(|number| i32::try_from(number).ok())
            .unwrap_or_default(),
        severity_text: severity_text
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default(),
        body: body.map(any_value),
        attributes: match attributes {
            Some(Value::Object(map)) => key_values(map),
            _ => Vec::new(),
        },
        dropped_attributes_count: dropped_attributes_count
            .and_then(|value| value.as_integer())
            .and_then(|count| u32::try_from(count).ok())
            .unwrap_or_default(),
        flags: flags
            .and_then(|value| value.as_integer())
            .and_then(|flags| u32::try_from(flags).ok())
            .unwrap_or_default(),
        trace_id: trace_id.as_ref().and_then(hex_bytes).unwrap_or_default(),
        span_id: span_id.as_ref().and_then(hex_bytes).unwrap_or_default(),
    }
}

fn otel_path(namespace: LogNamespace, key: &str) -> OwnedTargetPath {
    match namespace {
        LogNamespace::Legacy => OwnedTargetPath::event(owned_value_path!(key)),
        LogNamespace::Vector => OwnedTargetPath::metadata(owned_value_path!("opentelemetry", key)),
    }
}

/// A lone message becomes the body as is; anything else is sent as a key-value body.
fn legacy_body(fields: &mut ObjectMap) -> Value {
    let message_key = log_schema()
        .message_key()
        .map(ToString::to_string)
        .unwrap_or_default();
    if fields.len() == 1 && fields.contains_key(message_key.as_str()) {
        fields.remove(message_key.as_str()).unwrap_or(Value::Null)
    } else {
        Value::Object(std::mem::take(fields))
    }
}

fn nanos(value: &Value) -> Option<u64> {
    value
        .as_timestamp()
        .and_then(DateTime::<Utc>::timestamp_nanos_opt)
        .and_then(|nanos| u64::try_from(nanos).ok())
}

fn hex_bytes(value: &Value) -> Option<Vec<u8>> {
    value.as_bytes().and_then(|bytes| hex::decode(bytes).ok())
}

fn key_values(map: ObjectMap) -> Vec<KeyValue> {
    map.into_iter()
        .map(|(key, value)| KeyValue {
            key: key.into(),
            value: Some(any_value(value)),
        })
        .collect()
}

fn any_value(value: Value) -> AnyValue {
    let value = match value {
        Value::Bytes(bytes) => Some(any_value::Value::StringValue(
            String::from_utf8_lossy(&bytes).into_owned(),
        )),
        Value::Integer(int) => Some(any_value::Value::IntValue(int)),
        Value::Float(float) => Some(any_value::Value::DoubleValue(float.into_inner())),
        Value::Boolean(bool) => Some(any_value::Value::BoolValue(bool)),
        Value::Timestamp(timestamp) => Some(any_value::Value::StringValue(timestamp.to_rfc3339())),
        Value::Regex(regex) => Some(any_value::Value::StringValue(regex.as_str().to_owned())),
        Value::Object(map) => Some(any_value::Value::KvlistValue(KeyValueList {
            values: key_values(map),
        })),
        Value::Array(array) => Some(any_value::Value::ArrayValue(ArrayValue {
            values: array.into_iter().map(any_value).collect(),
        })),
        Value::Null => None,
    };
    AnyValue { value }
}

#[cfg(test)]
mod tests {
    use opentelemetry_proto::proto::common::v1::any_value::Value as PbValue;
    use vrl::btreemap;

    use super::*;

    fn string(value: &str) -> AnyValue {
        AnyValue {
            value: Some(PbValue::StringValue(value.to_owned())),
        }
    }

    fn inbound_record() -> LogRecord {
        LogRecord {
            time_unix_nano: 1_700_000_000_000_000_001,
            observed_time_unix_nano: 1_700_000_000_000_000_002,
            severity_number: 9,
            severity_text: "INFO".into(),
            body: Some(string("hello")),
            attributes: vec![KeyValue {
                key: "k".into(),
                value: Some(string("v")),
            }],
            dropped_attributes_count: 3,
            flags: 1,
            trace_id: vec![0xab; 16],
            span_id: vec![0xcd; 8],
        }
    }

    fn round_trip(namespace: LogNamespace) -> LogRecord {
        let mut events = into_events(Payload::Log(inbound_record()), namespace);
        assert_eq!(events.len(), 1);
        match into_data(events.remove(0)) {
            Some(Data {
                payload: Some(Payload::Log(record)),
            }) => record,
            other => panic!("expected a log payload, got {other:?}"),
        }
    }

    #[test]
    fn log_record_round_trips_through_legacy_namespace() {
        assert_eq!(round_trip(LogNamespace::Legacy), inbound_record());
    }

    #[test]
    fn log_record_round_trips_through_vector_namespace() {
        assert_eq!(round_trip(LogNamespace::Vector), inbound_record());
    }

    #[test]
    fn legacy_fields_without_otel_counterpart_are_kept_in_a_kv_body() {
        let mut event = into_events(Payload::Log(inbound_record()), LogNamespace::Legacy).remove(0);
        event.as_mut_log().insert("added", 7);
        let record = match into_data(event) {
            Some(Data {
                payload: Some(Payload::Log(record)),
            }) => record,
            other => panic!("expected a log payload, got {other:?}"),
        };
        assert_eq!(
            record.body,
            Some(any_value(Value::from(btreemap! {
                "message" => "hello",
                "added" => 7,
            })))
        );
    }

    #[test]
    fn metrics_and_traces_are_not_sent_back() {
        let metric = into_events(
            Payload::Metric(opentelemetry_proto::proto::metrics::v1::Metric {
                name: "m".into(),
                data: Some(opentelemetry_proto::proto::metrics::v1::metric::Data::Gauge(
                    opentelemetry_proto::proto::metrics::v1::Gauge {
                        data_points: vec![opentelemetry_proto::proto::metrics::v1::NumberDataPoint {
                            value: Some(
                                opentelemetry_proto::proto::metrics::v1::number_data_point::Value::AsInt(1),
                            ),
                            ..Default::default()
                        }],
                    },
                )),
                ..Default::default()
            }),
            LogNamespace::Legacy,
        );
        assert_eq!(metric.len(), 1);
        assert_eq!(into_data(metric.into_iter().next().unwrap()), None);
    }
}
