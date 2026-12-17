use std::time::Duration;

use serde_with::serde_as;
use vector_config::{configurable_component, schema::generate_root_schema};

/// Timeouts in fractional milliseconds.
#[serde_as]
#[configurable_component]
#[derive(Clone, Debug, PartialEq)]
pub struct MillisTimeouts {
    /// A required timeout.
    #[serde_as(as = "serde_with::DurationMilliSecondsWithFrac<f64>")]
    total: Duration,

    /// An optional timeout.
    #[serde(default)]
    #[serde_as(as = "Option<serde_with::DurationMilliSecondsWithFrac<f64>>")]
    idle: Option<Duration>,
}

fn property(name: &str) -> serde_json::Value {
    let schema = serde_json::to_value(generate_root_schema::<MillisTimeouts>().unwrap()).unwrap();
    schema["properties"][name].clone()
}

#[test]
fn fractional_millis_duration_schema_is_a_float_number_in_milliseconds() {
    let total = property("total");
    assert_eq!(total["type"], "number");
    assert_eq!(total["_metadata"]["docs::numeric_type"], "float");
    assert_eq!(total["_metadata"]["docs::type_unit"], "milliseconds");
}

#[test]
fn optional_fractional_millis_duration_schema_is_a_nullable_float_number_in_milliseconds() {
    let idle = property("idle");
    assert_eq!(idle["type"], serde_json::json!(["number", "null"]));
    assert_eq!(idle["_metadata"]["docs::numeric_type"], "float");
    assert_eq!(idle["_metadata"]["docs::type_unit"], "milliseconds");
}

/// Optional durations in the other supported units.
#[serde_as]
#[configurable_component]
#[derive(Clone, Debug, PartialEq)]
pub struct OtherOptionalDurations {
    /// Whole milliseconds.
    #[serde(default)]
    #[serde_as(as = "Option<serde_with::DurationMilliSeconds<u64>>")]
    whole_ms: Option<Duration>,

    /// Fractional seconds.
    #[serde(default)]
    #[serde_as(as = "Option<serde_with::DurationSecondsWithFrac<f64>>")]
    frac_secs: Option<Duration>,
}

#[test]
fn optional_whole_millis_and_fractional_seconds_schemas_carry_their_unit() {
    let schema =
        serde_json::to_value(generate_root_schema::<OtherOptionalDurations>().unwrap()).unwrap();
    let meta = |name: &str| schema["properties"][name]["_metadata"].clone();
    assert_eq!(meta("whole_ms")["docs::numeric_type"], "uint");
    assert_eq!(meta("whole_ms")["docs::type_unit"], "milliseconds");
    assert_eq!(meta("frac_secs")["docs::numeric_type"], "float");
    assert_eq!(meta("frac_secs")["docs::type_unit"], "seconds");
}

#[test]
fn fractional_millis_durations_deserialize_with_sub_millisecond_precision() {
    let parsed: MillisTimeouts = toml::from_str("total = 1.5\nidle = 250").unwrap();
    assert_eq!(
        parsed,
        MillisTimeouts {
            total: Duration::from_micros(1500),
            idle: Some(Duration::from_millis(250))
        }
    );

    let parsed: MillisTimeouts = toml::from_str("total = 30000").unwrap();
    assert_eq!(
        parsed,
        MillisTimeouts {
            total: Duration::from_secs(30),
            idle: None
        }
    );
}
