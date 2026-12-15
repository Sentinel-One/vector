//! Snapshot guard for a component's generated configuration schema.
//!
//! Schema definition names embed the Rust module path of each type, so the
//! snapshot inlines every `$ref`, and it drops documentation. Moving a config
//! type between crates or editing its docs leaves the snapshot unchanged, while
//! any change to what users can write in YAML/TOML/JSON (field names, types,
//! tags, defaults, required fields, bounds) fails the test.

use std::path::Path;

use serde_json::{Map, Value};

use crate::{schema::generate_root_schema, Configurable};

const UPDATE_ENV: &str = "UPDATE_CONFIG_SCHEMA_SNAPSHOTS";

/// Compares `T`'s generated schema with the snapshot at `path`. Run with
/// `UPDATE_CONFIG_SCHEMA_SNAPSHOTS=1` to rewrite the snapshot after an intentional schema change.
pub fn assert_config_schema_snapshot<T: Configurable + 'static>(path: &Path) {
    let root = serde_json::to_value(generate_root_schema::<T>().expect("schema generates"))
        .expect("schema serializes");
    let definitions = root
        .get("definitions")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut root = root;
    root.as_object_mut()
        .expect("root schema is an object")
        .remove("definitions");
    let actual = sorted(strip_docs(inline_refs(root, &definitions, &mut Vec::new())));

    // Compared as text: without serde_json's `float_roundtrip` feature, parsing the
    // snapshot back can be off by one ULP on large bounds like 2^53 - 1.
    let actual = serde_json::to_string_pretty(&actual).expect("schema serializes") + "\n";
    if std::env::var_os(UPDATE_ENV).is_some_and(|value| value == "1") {
        std::fs::write(path, actual).expect("snapshot writes");
    } else {
        let expected = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        similar_asserts::assert_eq!(
            expected,
            actual,
            "generated config schema differs from {}; if the change is \
             intentional and backward compatible, rerun with {UPDATE_ENV}=1",
            path.display()
        );
    }
}

/// Orders object keys. Some feature sets turn on serde_json's `preserve_order`, under which keys
/// keep the order the schema generator inserted them in, so the snapshot would depend on features.
fn sorted(value: Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .map(|(key, value)| (key, sorted(value)))
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_iter()
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

/// Removes documentation (`title`, `description`, `_metadata`), which does not affect what
/// configs are accepted. Keys of a `properties` map are config field names, so they are kept
/// even when a field is literally called `description`.
fn strip_docs(value: Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .filter(|(key, _)| !matches!(key.as_str(), "title" | "description" | "_metadata"))
                .map(|(key, value)| {
                    let value = match (key.as_str(), value) {
                        ("properties", Value::Object(fields)) => Value::Object(
                            fields
                                .into_iter()
                                .map(|(name, schema)| (name, strip_docs(schema)))
                                .collect(),
                        ),
                        (_, value) => strip_docs(value),
                    };
                    (key, value)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(strip_docs).collect()),
        other => other,
    }
}

/// `stack` holds the definitions being expanded, so a recursive type becomes a
/// `$recursiveRef` to its unqualified name instead of expanding forever.
fn inline_refs(value: Value, definitions: &Map<String, Value>, stack: &mut Vec<String>) -> Value {
    match value {
        Value::Object(object) => match object.get("$ref").and_then(Value::as_str) {
            Some(reference) => {
                let name = reference.trim_start_matches("#/definitions/").to_string();
                let short = name.rsplit("::").next().unwrap_or(&name).to_string();
                let siblings = object
                    .into_iter()
                    .filter(|(key, _)| key != "$ref")
                    .map(|(key, value)| (key, inline_refs(value, definitions, stack)))
                    .collect::<Vec<_>>();
                let target = if stack.contains(&name) {
                    serde_json::json!({ "$recursiveRef": short })
                } else {
                    let definition = definitions
                        .get(&name)
                        .unwrap_or_else(|| panic!("unresolved schema reference {name}"))
                        .clone();
                    stack.push(name);
                    let inlined = inline_refs(definition, definitions, stack);
                    stack.pop();
                    inlined
                };
                let mut merged = match target {
                    Value::Object(target) => target,
                    other => Map::from_iter([("allOf".to_string(), Value::Array(vec![other]))]),
                };
                merged.extend(siblings);
                Value::Object(merged)
            }
            None => Value::Object(
                object
                    .into_iter()
                    .map(|(key, value)| (key, inline_refs(value, definitions, stack)))
                    .collect(),
            ),
        },
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| inline_refs(item, definitions, stack))
                .collect(),
        ),
        other => other,
    }
}
