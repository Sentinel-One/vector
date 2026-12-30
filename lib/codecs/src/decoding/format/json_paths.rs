use actson::feeder::PushJsonFeeder;
use actson::options::JsonParserOptionsBuilder;
use actson::{JsonEvent, JsonParser};
use bytes::Bytes;
use derivative::Derivative;
use lookup::OwnedValuePath;
use smallvec::{smallvec, SmallVec};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use vector_config::configurable_component;
use vector_core::{
    config::{DataType, LogNamespace},
    event::{Event, LogEvent},
    schema,
};
use vrl::value::{Kind, Value};

use super::{default_lossy, Deserializer};

/// Operations that can be performed on JSON paths
#[configurable_component]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PathOperation {
    /// Emit the value whole: an object or array is one event, not one per member.
    Identity,
    /// Emit each element of the array whole, as its own event. A value that isn't an array emits
    /// nothing.
    Explode,
    /// Like `identity`, but a value that isn't a string is emitted as its text.
    Bytes,
    /// Suppress the value: emit nothing.
    Drop,
}

fn default_wildcard() -> String {
    "*".to_string()
}

/// A single path rule: the operation to perform plus the wildcard character used
/// to interpret this rule's key.
#[configurable_component]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRule {
    /// The operation to perform on values at this path.
    #[serde(alias = "operation")]
    pub op: PathOperation,

    /// The match-any wildcard segment for this rule's key. Defaults to `*`;
    /// override it (e.g. `_`) to use a literal `*` as an object key.
    #[serde(default = "default_wildcard")]
    pub wildcard: String,
}

impl PathRule {
    fn new(op: PathOperation, wildcard: String) -> Self {
        Self { op, wildcard }
    }
}

impl From<PathOperation> for PathRule {
    fn from(op: PathOperation) -> Self {
        Self::new(op, default_wildcard())
    }
}

/// Configuration for path-based operations
#[configurable_component]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathOperationConfig {
    /// Map of JSON paths (as strings) to the rule to apply at each path.
    ///
    /// Keys may be written as `.` (root), `.meta`, or `meta`. A single
    /// leading `.` is optional and stripped on load, so `.` ≡ `""`,
    /// `.meta` ≡ `meta`, `.a.b` ≡ `a.b`. Two keys that normalize to the
    /// same value (e.g. `.meta` and `meta`) are rejected at load time.
    ///
    /// Segments are separated by `.`. Inside a segment, `\uXXXX` (four hex
    /// digits) is the character with that code point, so
    /// `@odata\u002enextLink` matches the single key `@odata.nextLink` and
    /// `\u002a` is a literal `*` rather than the wildcard. Any other `\` is
    /// literal. Config languages that process escapes themselves (JSON,
    /// jsonnet, Lua, TOML and YAML double-quoted strings) need the backslash
    /// doubled: `"@odata\\u002enextLink"`.
    ///
    /// A key segment equal to the rule's wildcard (default `*`) matches any
    /// single key. Rules are resolved specific-first: at each segment a
    /// concrete key is tried before the wildcard, and a path that the
    /// concrete rules lead to but don't settle falls back to the wildcard
    /// rules beside them, so the rule whose first concrete segment is
    /// leftmost wins. Less specific rules don't apply beneath a written rule.
    ///
    /// Each match emits an event `{expr, data}`: the matched path and its
    /// value. In `expr` a `.` inside a key is written `\u002e`, and a `\`
    /// that starts a `\uXXXX` sequence is written `\u005c`, always with
    /// lowercase hex. A rule key spelled differently (uppercase hex, an
    /// escaped ordinary character, `\u002a`) still matches, but compare `expr`
    /// against this spelling; such keys are logged at load. Array elements add
    /// no path segment, so they're matched at the array's path, and `a.b`
    /// also reaches `b` in objects inside the array `a`, at any nesting. A
    /// wildcard rule with deeper rules below it never emits objects or
    /// arrays: it descends into them for the deeper rules, and emits the
    /// scalars it reaches directly, one event per element for scalars in
    /// arrays. Deeper rules still match inside a value that is emitted or
    /// exploded whole, so its contents can be emitted again.
    #[serde(deserialize_with = "deserialize_paths")]
    pub paths: BTreeMap<String, PathRule>,
}

impl PathOperationConfig {
    /// Create a new configuration with at least one path
    pub fn new(first_path: OwnedValuePath, first_rule: PathRule) -> Self {
        let mut paths = BTreeMap::new();
        paths.insert(first_path.to_string(), first_rule);
        Self { paths }
    }

    /// Add a rule to the configuration (builder pattern)
    pub fn with_rule(mut self, path: OwnedValuePath, rule: PathRule) -> Self {
        self.paths.insert(path.to_string(), rule);
        self
    }

    /// Create from HashMap (fallible, for compatibility)
    pub fn from_map(paths: HashMap<OwnedValuePath, PathRule>) -> Result<Self, String> {
        if paths.is_empty() {
            return Err("At least one path must be configured".to_string());
        }
        Ok(Self {
            paths: paths.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        })
    }
}

/// Normalize a user-facing path key into the internal runtime form
/// produced by `ParserState::current_path()`.
///
/// - `.` and `""` both mean root → stored as `""`
/// - A single leading `.` on non-root keys is stripped (`.meta` → `meta`)
/// - Everything else is left as-is (including `..meta`, `meta.`, etc.)
fn normalize_config_key(k: &str) -> &str {
    match k {
        "." | "" => "",
        s if s.starts_with('.') => &s[1..],
        s => s,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Segment {
    Concrete(String),
    Wildcard,
}

impl Segment {
    fn unescape(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(at) = rest.find("\\u") {
            out.push_str(&rest[..at]);
            let tail = &rest[at..];
            match Self::escaped_char(tail) {
                Some(c) => {
                    out.push(c);
                    rest = &tail[6..];
                }
                None => {
                    out.push('\\');
                    rest = &tail[1..];
                }
            }
        }
        out.push_str(rest);
        out
    }

    fn escaped_char(s: &str) -> Option<char> {
        s.strip_prefix("\\u")
            .and_then(|rest| rest.get(..4))
            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .and_then(char::from_u32)
    }

    fn expr_spelling(segments: &[Segment], wildcard: &str) -> String {
        segments
            .iter()
            .map(|segment| match segment {
                Segment::Concrete(name) => Segment::escape(name),
                Segment::Wildcard => Cow::Borrowed(wildcard),
            })
            .collect::<Vec<_>>()
            .join(".")
    }

    fn escape(segment: &str) -> Cow<'_, str> {
        let needs = |(at, c): (usize, char)| match c {
            '.' => Some("\\u002e"),
            '\\' if Self::escaped_char(&segment[at..]).is_some() => Some("\\u005c"),
            _ => None,
        };
        if segment.char_indices().any(|ic| needs(ic).is_some()) {
            Cow::Owned(segment.char_indices().fold(
                String::with_capacity(segment.len() + 6),
                |mut out, (at, c)| {
                    match needs((at, c)) {
                        Some(escaped) => out.push_str(escaped),
                        None => out.push(c),
                    }
                    out
                },
            ))
        } else {
            Cow::Borrowed(segment)
        }
    }
}

fn canonical_segments(key: &str, wildcard: &str) -> Vec<Segment> {
    if key.is_empty() {
        Vec::new()
    } else {
        key.split('.')
            .map(|segment| {
                if segment == wildcard {
                    Segment::Wildcard
                } else {
                    Segment::Concrete(Segment::unescape(segment))
                }
            })
            .collect()
    }
}

fn deserialize_paths<'de, D>(de: D) -> Result<BTreeMap<String, PathRule>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    use serde::Deserialize;

    let raw: BTreeMap<String, PathRule> = BTreeMap::deserialize(de)?;

    {
        let mut seen: BTreeMap<Vec<Segment>, &str> = BTreeMap::new();
        for (k, rule) in &raw {
            let canonical = canonical_segments(normalize_config_key(k), &rule.wildcard);
            let spelling = Segment::expr_spelling(&canonical, &rule.wildcard);
            if spelling != normalize_config_key(k) {
                tracing::info!(
                    message = "A json_paths rule key is spelled differently from the `expr` of its matches; compare `expr` against the latter.",
                    key = %k,
                    expr = %spelling,
                );
            }
            if let Some(prev) = seen.get(&canonical) {
                return Err(D::Error::custom(format!(
                    "duplicate path key after normalization: {:?} and {:?} resolve to the same path",
                    prev, k
                )));
            }
            seen.insert(canonical, k);
        }
    }

    Ok(raw
        .into_iter()
        .map(|(k, rule)| (normalize_config_key(&k).to_string(), rule))
        .collect())
}

/// The rules as written. A node without an `op` only leads to deeper rules.
#[derive(Debug)]
struct RuleTrie {
    concrete: BTreeMap<String, RuleTrie>,
    default: Option<Box<RuleTrie>>,
    op: Option<PathOperation>,
    is_wildcard: bool,
}

impl RuleTrie {
    fn node(is_wildcard: bool) -> Self {
        Self {
            concrete: BTreeMap::new(),
            default: None,
            op: None,
            is_wildcard,
        }
    }

    fn insert(self, segments: &[Segment], op: PathOperation) -> RuleTrie {
        let RuleTrie {
            mut concrete,
            default,
            op: current,
            is_wildcard,
        } = self;
        match segments.split_first() {
            None => RuleTrie {
                concrete,
                default,
                op: Some(op),
                is_wildcard,
            },
            Some((Segment::Wildcard, rest)) => {
                let child = default
                    .map(|node| *node)
                    .unwrap_or_else(|| RuleTrie::node(true));
                RuleTrie {
                    concrete,
                    default: Some(Box::new(child.insert(rest, op))),
                    op: current,
                    is_wildcard,
                }
            }
            Some((Segment::Concrete(name), rest)) => {
                let child = concrete
                    .remove(name)
                    .unwrap_or_else(|| RuleTrie::node(false));
                concrete.insert(name.clone(), child.insert(rest, op));
                RuleTrie {
                    concrete,
                    default,
                    op: current,
                    is_wildcard,
                }
            }
        }
    }

    fn has_children(&self) -> bool {
        !self.concrete.is_empty() || self.default.is_some()
    }

    /// The nodes a child segment `key` (or any other segment, for `None`) reaches from `nodes`, in
    /// the same precedence order: each node's concrete child before its wildcard child.
    fn children<'a>(nodes: &[&'a RuleTrie], key: Option<&str>) -> Vec<&'a RuleTrie> {
        nodes
            .iter()
            .flat_map(|node| {
                key.and_then(|key| node.concrete.get(key))
                    .into_iter()
                    .chain(node.default.as_deref())
            })
            .collect()
    }
}

/// The rule each path resolves to. A path that a concrete rule leads to but doesn't settle falls
/// back to the wildcard rules beside it, so the rule whose first concrete segment is leftmost wins.
#[derive(Debug)]
struct PathRules {
    concrete: BTreeMap<String, PathRules>,
    default: Option<Box<PathRules>>,
    op: PathOperation,
    /// A wildcard rule with deeper rules skips containers so the deeper rules see their contents.
    descends: bool,
}

impl PathRules {
    fn resolve(candidates: &[&RuleTrie]) -> Self {
        let written = candidates.iter().position(|node| node.op.is_some());
        // A written rule is final for its subtree, so less specific rules don't reach below it.
        let visible = &candidates[..written.map_or(candidates.len(), |index| index + 1)];
        let keys: BTreeSet<&str> = visible
            .iter()
            .flat_map(|node| node.concrete.keys().map(String::as_str))
            .collect();
        let defaults = RuleTrie::children(visible, None);
        let source = written.map(|index| candidates[index]);
        Self {
            concrete: keys
                .into_iter()
                .map(|key| {
                    let children = RuleTrie::children(visible, Some(key));
                    (key.to_string(), Self::resolve(&children))
                })
                .collect(),
            default: (!defaults.is_empty()).then(|| Box::new(Self::resolve(&defaults))),
            op: source
                .and_then(|node| node.op)
                .unwrap_or(PathOperation::Drop),
            descends: source.is_some_and(|node| node.is_wildcard && node.has_children()),
        }
    }

    fn lookup(&self, path: &[String]) -> Option<&PathRules> {
        let mut node = self;
        for segment in path {
            node = node.concrete.get(segment).or(node.default.as_deref())?;
        }
        Some(node)
    }

    fn parse_frame(
        &self,
        streaming_state: &mut StreamingParserState,
        bytes_slice: &[u8],
        log_namespace: LogNamespace,
    ) -> vector_common::Result<SmallVec<[Event; 1]>> {
        let mut byte_offset = 0usize;
        let total_len = bytes_slice.len();
        while byte_offset < total_len {
            if streaming_state.parser.feeder.is_full() {
                self.drain_parser_events(streaming_state)?;
                if streaming_state.parser.feeder.is_full() {
                    return Err("JSON feeder is full and cannot accept more bytes".into());
                }
            }

            let pushed = streaming_state
                .parser
                .feeder
                .push_bytes(&bytes_slice[byte_offset..]);
            if pushed == 0 {
                return Err("JSON feeder could not accept bytes (0 bytes pushed)".into());
            }
            byte_offset += pushed;
        }

        self.drain_parser_events(streaming_state)?;

        let mut result = SmallVec::new();
        let events_to_emit = std::mem::take(&mut streaming_state.state.events);

        for (expr, data) in events_to_emit {
            let mut map = vrl::value::ObjectMap::new();
            map.insert("expr".into(), Value::from(expr));
            map.insert("data".into(), data);

            let log = LogEvent::from_map(map, vector_core::event::EventMetadata::default());
            let _ = log_namespace;

            result.push(Event::Log(log));
        }

        Ok(result)
    }

    /// Process events from the parser until NeedMoreInput or None
    fn drain_parser_events(
        &self,
        streaming_state: &mut StreamingParserState,
    ) -> Result<(), String> {
        loop {
            match streaming_state
                .parser
                .next_event()
                .map_err(|e| format!("JSON parsing error: {:?}", e))?
            {
                Some(JsonEvent::NeedMoreInput) => break,
                Some(event) => {
                    self.process_event_with_streaming_state(streaming_state, event)?;
                }
                None => break,
            }
        }
        Ok(())
    }

    fn process_event_with_streaming_state(
        &self,
        streaming_state: &mut StreamingParserState,
        event: JsonEvent,
    ) -> Result<(), String> {
        self.process_event(&mut streaming_state.state, event, &streaming_state.parser)
    }

    fn process_event(
        &self,
        state: &mut ParserState,
        event: JsonEvent,
        parser: &JsonParser<PushJsonFeeder>,
    ) -> Result<(), String> {
        match event {
            JsonEvent::StartObject => {
                state
                    .value_stack
                    .push(ValueBuilder::Object(BTreeMap::new()));
            }
            JsonEvent::EndObject => {
                if let Some(ValueBuilder::Object(map)) = state.value_stack.pop() {
                    let value =
                        Value::Object(map.into_iter().map(|(k, v)| (k.into(), v)).collect());
                    self.handle_value_and_pop_if_in_object(state, value)?;
                }
            }
            JsonEvent::StartArray => {
                let should_explode = self
                    .lookup(&state.path)
                    .map(|node| node.op == PathOperation::Explode)
                    .unwrap_or(false);

                state.value_stack.push(ValueBuilder::Array(Vec::new()));

                if should_explode && state.explode_stack_len.is_none() {
                    state.explode_stack_len = Some(state.value_stack.len());
                }
            }
            JsonEvent::EndArray => {
                let is_exploded = state.explode_stack_len == Some(state.value_stack.len());

                if let Some(ValueBuilder::Array(arr)) = state.value_stack.pop() {
                    if is_exploded {
                        state.explode_stack_len = None;
                    } else {
                        self.handle_value(state, Value::Array(arr))?;
                    }
                }

                // Only an array that is an object field value has a `FieldName` segment to pop.
                if matches!(state.value_stack.last(), Some(ValueBuilder::Object(_))) {
                    state.pop_path();
                }
            }
            JsonEvent::FieldName => {
                let field_name = parser
                    .current_str()
                    .map_err(|e| format!("Error reading field name: {:?}", e))?
                    .to_string();
                state.push_path(field_name);
            }
            JsonEvent::ValueString => {
                let s = parser
                    .current_str()
                    .map_err(|e| format!("Error reading string: {:?}", e))?
                    .to_string();
                let value = Value::from(s);
                self.handle_value_and_pop_if_in_object(state, value)?;
            }
            JsonEvent::ValueInt => {
                let i: i64 = parser
                    .current_int()
                    .map_err(|e| format!("Error reading int: {:?}", e))?;
                let value = Value::from(i);
                self.handle_value_and_pop_if_in_object(state, value)?;
            }
            JsonEvent::ValueFloat => {
                let f: f64 = parser
                    .current_float()
                    .map_err(|e| format!("Error reading float: {:?}", e))?;
                let value = Value::from(f);
                self.handle_value_and_pop_if_in_object(state, value)?;
            }
            JsonEvent::ValueTrue => {
                self.handle_value_and_pop_if_in_object(state, Value::from(true))?;
            }
            JsonEvent::ValueFalse => {
                self.handle_value_and_pop_if_in_object(state, Value::from(false))?;
            }
            JsonEvent::ValueNull => {
                self.handle_value_and_pop_if_in_object(state, Value::Null)?;
            }
            JsonEvent::NeedMoreInput => {}
        }
        Ok(())
    }

    fn handle_value(&self, state: &mut ParserState, value: Value) -> Result<(), String> {
        let inside_exploded_array = state.explode_stack_len == Some(state.value_stack.len())
            && matches!(state.value_stack.last(), Some(ValueBuilder::Array(_)));

        let is_container = matches!(value, Value::Object(_) | Value::Array(_));
        let in_array = matches!(state.value_stack.last(), Some(ValueBuilder::Array(_)));

        let emitted: Option<Value> = if inside_exploded_array {
            Some(value.clone())
        } else {
            match self.lookup(&state.path) {
                Some(node) if node.descends && is_container => None,
                // Array elements share the array's path, so they match its rule too; the array is
                // emitted whole at its end.
                Some(node) if in_array && !node.descends => None,
                Some(node) => match node.op {
                    PathOperation::Identity => Some(value.clone()),
                    PathOperation::Bytes => Some(value_to_bytes(&value)),
                    PathOperation::Explode | PathOperation::Drop => None,
                },
                None => None,
            }
        };

        if let Some(data) = emitted {
            let expr = state.current_path();
            state.events.push((expr, data));
        }

        if !inside_exploded_array {
            if let Some(parent) = state.value_stack.last_mut() {
                match parent {
                    ValueBuilder::Object(map) => {
                        if let Some(key) = state.path.last() {
                            map.insert(key.clone(), value);
                        }
                    }
                    ValueBuilder::Array(arr) => {
                        arr.push(value);
                    }
                }
            }
        }

        Ok(())
    }

    fn handle_value_and_pop_if_in_object(
        &self,
        state: &mut ParserState,
        value: Value,
    ) -> Result<(), String> {
        self.handle_value(state, value)?;
        if matches!(state.value_stack.last(), Some(ValueBuilder::Object(_))) {
            state.pop_path();
        }
        Ok(())
    }
}

/// Config used to build a `JsonPathDeserializer`.
#[configurable_component]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPathDeserializerConfig {
    /// Path-based operation configuration
    pub config: PathOperationConfig,

    /// JSON-specific decoding options
    #[serde(default, skip_serializing_if = "vector_core::serde::is_default")]
    pub options: JsonPathDeserializerOptions,
}

impl JsonPathDeserializerConfig {
    /// Creates a new `JsonPathDeserializerConfig`.
    pub fn new(config: PathOperationConfig, options: JsonPathDeserializerOptions) -> Self {
        Self { config, options }
    }

    /// Build a `JsonPathDeserializerFactory` from this configuration.
    pub fn build(&self) -> JsonPathDeserializerFactory {
        JsonPathDeserializerFactory::new(&self.config, &self.options)
    }

    /// Return the type of event built by this deserializer.
    pub fn output_type(&self) -> DataType {
        DataType::Log
    }

    /// The schema produced by the deserializer.
    pub fn schema_definition(&self, log_namespace: LogNamespace) -> schema::Definition {
        match log_namespace {
            LogNamespace::Legacy => {
                schema::Definition::empty_legacy_namespace().unknown_fields(Kind::json())
            }
            LogNamespace::Vector => {
                schema::Definition::new_with_default_metadata(Kind::json(), [log_namespace])
            }
        }
    }
}

fn default_feeder_capacity() -> usize {
    8192
}

/// JSON-specific decoding options for path-based decoder.
#[configurable_component]
#[derive(Debug, Clone, PartialEq, Eq, Derivative)]
#[derivative(Default)]
pub struct JsonPathDeserializerOptions {
    /// Determines whether or not to replace invalid UTF-8 sequences instead of failing.
    #[serde(
        default = "default_lossy",
        skip_serializing_if = "vector_core::serde::is_default"
    )]
    #[derivative(Default(value = "default_lossy()"))]
    pub lossy: bool,

    /// Initial capacity for the JSON feeder buffer.
    #[serde(
        default = "default_feeder_capacity",
        skip_serializing_if = "vector_core::serde::is_default"
    )]
    #[derivative(Default(value = "default_feeder_capacity()"))]
    pub feeder_capacity: usize,
}

/// Deserializer that builds `Event`s from JSON using path-based operations.
///
/// This deserializer maintains parser state across calls to support streaming,
/// allowing JSON to be split across multiple `parse()` calls.
pub struct JsonPathDeserializer {
    rules: Arc<PathRules>,

    lossy: bool,

    /// Streaming parser state
    parser_state: StreamingParserState,

    feeder_capacity: usize,
}

/// U+FFFD, which lossy mode puts in place of invalid UTF-8.
const REPLACEMENT_CHARACTER_UTF8: &[u8] = &[0xEF, 0xBF, 0xBD];

/// State maintained across parse() calls for streaming
struct StreamingParserState {
    parser: JsonParser<PushJsonFeeder>,
    state: ParserState,
    utf8_tail: Vec<u8>,
}

impl StreamingParserState {
    fn take_lossy_utf8(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut input = std::mem::take(&mut self.utf8_tail);
        input.extend_from_slice(bytes);
        let mut out = Vec::with_capacity(input.len());
        let mut rest = input.as_slice();
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    out.extend_from_slice(valid.as_bytes());
                    rest = &[];
                }
                Err(error) => {
                    let (valid, after) = rest.split_at(error.valid_up_to());
                    out.extend_from_slice(valid);
                    match error.error_len() {
                        Some(len) => {
                            out.extend_from_slice(REPLACEMENT_CHARACTER_UTF8);
                            rest = &after[len..];
                        }
                        None => {
                            self.utf8_tail = after.to_vec();
                            rest = &[];
                        }
                    }
                }
            }
        }
        out
    }
}

/// Builds `JsonPathDeserializer`s that share one compiled set of path rules.
#[derive(Debug, Clone)]
pub struct JsonPathDeserializerFactory {
    rules: Arc<PathRules>,
    lossy: bool,
    feeder_capacity: usize,
}

impl JsonPathDeserializerFactory {
    /// Creates a new `JsonPathDeserializerFactory`.
    pub fn new(config: &PathOperationConfig, options: &JsonPathDeserializerOptions) -> Self {
        let trie = config
            .paths
            .iter()
            .fold(RuleTrie::node(false), |trie, (key, rule)| {
                trie.insert(&canonical_segments(key, &rule.wildcard), rule.op)
            });

        Self {
            rules: Arc::new(PathRules::resolve(&[&trie])),
            lossy: options.lossy,
            feeder_capacity: options.feeder_capacity,
        }
    }

    /// Builds a `JsonPathDeserializer` with no parser state.
    pub fn build(&self) -> JsonPathDeserializer {
        JsonPathDeserializer {
            rules: Arc::clone(&self.rules),
            lossy: self.lossy,
            feeder_capacity: self.feeder_capacity,
            parser_state: JsonPathDeserializer::new_parser_state(self.feeder_capacity),
        }
    }
}

impl JsonPathDeserializer {
    /// Creates a new `JsonPathDeserializer`.
    pub fn new(config: &PathOperationConfig, options: &JsonPathDeserializerOptions) -> Self {
        JsonPathDeserializerFactory::new(config, options).build()
    }

    /// Builds a parser with no residual state.
    ///
    /// Used for a new deserializer, for each clone, and to recover after a parse error — actson's
    /// push parser cannot resynchronise once it reports a syntax error, so the only way back is a
    /// new parser.
    fn new_parser_state(feeder_capacity: usize) -> StreamingParserState {
        let feeder = PushJsonFeeder::with_capacity(feeder_capacity);
        let parser_options = JsonParserOptionsBuilder::default()
            .with_streaming(true)
            .build();
        StreamingParserState {
            parser: JsonParser::new_with_options(feeder, parser_options),
            state: ParserState::new(),
            utf8_tail: Vec::new(),
        }
    }
}

/// Internal state for tracking during parsing
#[derive(Debug)]
struct ParserState {
    /// Current path segments
    path: Vec<String>,
    /// Stack of values being built
    value_stack: Vec<ValueBuilder>,
    /// Events that have been emitted
    events: Vec<(String, Value)>,
    /// `value_stack.len()` of the array being exploded, if any (nested arrays share its path)
    explode_stack_len: Option<usize>,
}

#[derive(Debug)]
enum ValueBuilder {
    Object(BTreeMap<String, Value>),
    Array(Vec<Value>),
}

impl ParserState {
    fn new() -> Self {
        Self {
            path: Vec::with_capacity(8),
            value_stack: Vec::with_capacity(8),
            events: Vec::with_capacity(16),
            explode_stack_len: None,
        }
    }

    /// Build current path string from segments. Only called when emitting an
    /// event, so the trie lookups on the hot path stay allocation-free.
    fn current_path(&self) -> String {
        let mut out = String::with_capacity(self.path.iter().map(|s| s.len() + 1).sum());
        self.path.iter().enumerate().for_each(|(i, segment)| {
            if i > 0 {
                out.push('.');
            }
            out.push_str(&Segment::escape(segment));
        });
        out
    }

    fn push_path(&mut self, segment: String) {
        self.path.push(segment);
    }

    fn pop_path(&mut self) {
        self.path.pop();
    }
}

fn value_to_bytes(value: &Value) -> Value {
    match value {
        Value::Bytes(bytes) => Value::Bytes(bytes.clone()),
        other => Value::Bytes(other.to_string().into()),
    }
}

impl Deserializer for JsonPathDeserializer {
    fn parse(
        &mut self,
        bytes: Bytes,
        log_namespace: LogNamespace,
    ) -> vector_common::Result<SmallVec<[Event; 1]>> {
        if bytes.is_empty() {
            return Ok(smallvec![]);
        }

        let bytes_slice = if self.lossy {
            self.parser_state.take_lossy_utf8(&bytes)
        } else {
            bytes.to_vec()
        };

        // Any failure below leaves actson in an error state and `ParserState.path` /
        // `value_stack` holding fragments of the half-parsed document. actson's push parser cannot
        // resynchronise after a syntax error, and `Error::ParsingError` is continuable, so without
        // this the source would keep calling a permanently wrecked parser: every later frame on
        // this stream fails or decodes against stale path residue. Discard the state so the next
        // frame starts from a clean parser.
        let result = self
            .rules
            .parse_frame(&mut self.parser_state, &bytes_slice, log_namespace);
        if result.is_err() {
            self.parser_state = Self::new_parser_state(self.feeder_capacity);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookup::owned_value_path;

    #[test]
    fn test_identity_operation() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"meta": {"source": "foo"}}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 1);
        let log = events[0].as_log();
        assert_eq!(log["expr"], "meta".into());
    }

    #[test]
    fn test_explode_operation() {
        let config = PathOperationConfig::new(
            owned_value_path!("results", "records"),
            PathOperation::Explode.into(),
        );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"results": {"records": [{"log": "bar"}, {"log": "baz"}]}}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].as_log()["expr"], "results.records".into());
        assert_eq!(events[1].as_log()["expr"], "results.records".into());
    }

    #[test]
    fn test_bytes_operation() {
        let config =
            PathOperationConfig::new(owned_value_path!("tail"), PathOperation::Bytes.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"tail": "foo bar baz"}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 1);
        let log = events[0].as_log();
        assert_eq!(log["expr"], "tail".into());
    }

    #[test]
    fn test_multiple_operations() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(
                    owned_value_path!("results", "records"),
                    PathOperation::Explode.into(),
                )
                .with_rule(owned_value_path!("tail"), PathOperation::Bytes.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(
            r#"{"meta": {"source": "foo"}, "results": {"records": [{"log": "bar"}, {"log": "baz"}]}, "tail": "foo bar baz"}"#,
        );
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 4);

        let exprs: Vec<Value> = events.iter().map(|e| e.as_log()["expr"].clone()).collect();

        assert!(exprs.contains(&"meta".into()));
        assert!(
            exprs
                .iter()
                .filter(|e| *e == &Value::from("results.records"))
                .count()
                == 2
        );
        assert!(exprs.contains(&"tail".into()));
    }

    #[test]
    fn test_order_preservation() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(
                    owned_value_path!("results", "records"),
                    PathOperation::Explode.into(),
                )
                .with_rule(owned_value_path!("tail"), PathOperation::Bytes.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(
            r#"{"meta": {"source": "foo"}, "results": {"records": [{"log": "bar"}, {"log": "baz"}]}, "tail": "foo bar baz"}"#,
        );
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        let exprs: Vec<Value> = events.iter().map(|e| e.as_log()["expr"].clone()).collect();

        assert_eq!(events.len(), 4);
        assert_eq!(exprs[0], "meta".into());
        assert_eq!(exprs[1], "results.records".into());
        assert_eq!(exprs[2], "results.records".into());
        assert_eq!(exprs[3], "tail".into());
    }

    #[test]
    fn test_multiple_concatenated_json() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(
                    owned_value_path!("results", "records"),
                    PathOperation::Explode.into(),
                );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(
            r#"{"meta": {"source": "first"}, "results": {"records": [{"log": "a"}]}}{"meta": {"source": "second"}, "results": {"records": [{"log": "b"}, {"log": "c"}]}}"#,
        );
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 5);

        let exprs: Vec<Value> = events.iter().map(|e| e.as_log()["expr"].clone()).collect();

        assert_eq!(exprs[0], "meta".into());
        assert_eq!(exprs[1], "results.records".into());
        assert_eq!(exprs[2], "meta".into());
        assert_eq!(exprs[3], "results.records".into());
        assert_eq!(exprs[4], "results.records".into());

        let first_meta = &events[0].as_log()["data"];
        let second_meta = &events[2].as_log()["data"];
        assert_ne!(first_meta, second_meta);
    }

    #[test]
    fn test_newline_delimited_json() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(
                    owned_value_path!("results", "records"),
                    PathOperation::Explode.into(),
                );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(
            r#"{"meta": {"source": "line1"}, "results": {"records": [{"log": "x"}]}}
{"meta": {"source": "line2"}, "results": {"records": [{"log": "y"}]}}
{"meta": {"source": "line3"}, "results": {"records": [{"log": "z"}]}}"#,
        );
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 6);

        let exprs: Vec<Value> = events.iter().map(|e| e.as_log()["expr"].clone()).collect();

        for i in 0..3 {
            assert_eq!(exprs[i * 2], "meta".into());
            assert_eq!(exprs[i * 2 + 1], "results.records".into());
        }
    }

    #[test]
    fn test_streaming_maintains_state_across_calls() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(
                    owned_value_path!("results", "records"),
                    PathOperation::Explode.into(),
                );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let chunk1 = Bytes::from(
            r#"{"meta": {"source": "first"}, "results": {"records": [{"log": {"a":"b"}}]}}"#,
        );
        let result1 = deserializer.parse(chunk1, LogNamespace::Vector).unwrap();
        assert_eq!(result1.len(), 2);

        let chunk2 = Bytes::from(
            r#"{"meta": {"source": "second"}, "results": {"records": [{"log": "b"}]}}"#,
        );
        let result2 = deserializer.parse(chunk2, LogNamespace::Vector).unwrap();
        assert_eq!(result2.len(), 2);

        assert_eq!(result1[0].as_log()["expr"], "meta".into());
        assert_eq!(result2[0].as_log()["expr"], "meta".into());
    }

    #[test]
    fn test_multiple_parse_calls_with_complete_objects() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(
                    owned_value_path!("results", "records"),
                    PathOperation::Explode.into(),
                );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let frame1 =
            Bytes::from(r#"{"meta": {"source": "first"}, "results": {"records": [{"log": "a"}]}}"#);
        let events1 = deserializer.parse(frame1, LogNamespace::Vector).unwrap();

        assert_eq!(events1.len(), 2);
        assert_eq!(events1[0].as_log()["expr"], "meta".into());
        assert_eq!(events1[1].as_log()["expr"], "results.records".into());

        let frame2 = Bytes::from(
            r#"{"meta": {"source": "second"}, "results": {"records": [{"log": "b"}, {"log": "c"}]}}"#,
        );
        let events2 = deserializer.parse(frame2, LogNamespace::Vector).unwrap();

        assert_eq!(events2.len(), 3);
        assert_eq!(events2[0].as_log()["expr"], "meta".into());
        assert_eq!(events2[1].as_log()["expr"], "results.records".into());
        assert_eq!(events2[2].as_log()["expr"], "results.records".into());

        let first_meta = &events1[0].as_log()["data"];
        let second_meta = &events2[0].as_log()["data"];
        assert_ne!(first_meta, second_meta);
    }

    #[test]
    fn test_split_json_object_across_parse_calls() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(
                    owned_value_path!("results", "records"),
                    PathOperation::Explode.into(),
                );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let chunk1 =
            Bytes::from(r#"{"meta": {"source": "foo"}, "results": {"records": [{"log": "ba"#);
        let result1 = deserializer.parse(chunk1, LogNamespace::Vector).unwrap();

        assert_eq!(result1.len(), 1);
        assert_eq!(result1[0].as_log()["expr"], "meta".into());

        let chunk2 = Bytes::from(r#"r"}]}}"#);
        let result2 = deserializer.parse(chunk2, LogNamespace::Vector).unwrap();

        assert_eq!(result2.len(), 1);
        assert_eq!(result2[0].as_log()["expr"], "results.records".into());

        let log_value = &result2[0].as_log()["data"];
        let obj = log_value.as_object().expect("data should be an object");
        assert_eq!(obj.get("log"), Some(&Value::from("bar")));
    }

    #[test]
    fn test_invalid_path_validation() {
        assert!(OwnedValuePath::try_from("".to_string()).is_err());
        assert!(OwnedValuePath::try_from("[0]".to_string()).is_ok());

        assert!(OwnedValuePath::try_from(".".to_string()).is_ok());
        assert!(OwnedValuePath::try_from("meta".to_string()).is_ok());
        assert!(OwnedValuePath::try_from("results.records".to_string()).is_ok());
    }

    #[test]
    fn test_empty_config_rejected() {
        let empty_map: HashMap<OwnedValuePath, PathRule> = HashMap::new();
        let result = PathOperationConfig::from_map(empty_map);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "At least one path must be configured");
    }

    #[test]
    fn test_duplicate_paths_handled() {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into())
                .with_rule(owned_value_path!("meta"), PathOperation::Bytes.into());

        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());
        let input = Bytes::from(r#"{"meta": "test"}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 1);
        assert!(matches!(events[0].as_log()["data"], Value::Bytes(_)));
    }

    #[test]
    fn test_multiple_arrays_at_same_depth() {
        let config =
            PathOperationConfig::new(owned_value_path!("array1"), PathOperation::Explode.into())
                .with_rule(owned_value_path!("array2"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"array1": [1, 2], "array2": [3, 4, 5]}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 5);

        let array1_events: Vec<_> = events
            .iter()
            .filter(|e| e.as_log()["expr"] == "array1".into())
            .collect();
        let array2_events: Vec<_> = events
            .iter()
            .filter(|e| e.as_log()["expr"] == "array2".into())
            .collect();

        assert_eq!(array1_events.len(), 2);
        assert_eq!(array2_events.len(), 3);
    }

    #[test]
    fn test_explode_with_deeply_nested_objects() {
        let config =
            PathOperationConfig::new(owned_value_path!("events"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(
            r#"{"events": [{"id": 1, "user": {"name": "Alice", "profile": {"age": 30}}}]}"#,
        );

        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].as_log()["expr"], "events".into());

        let data = &events[0].as_log()["data"];
        let obj = data.as_object().expect("data should be an object");
        assert_eq!(obj.get("id"), Some(&Value::Integer(1)));
    }

    #[test]
    fn test_explode_primitive_array() {
        let config =
            PathOperationConfig::new(owned_value_path!("numbers"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"numbers": [1, 2, 3]}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 3);

        for event in &events {
            assert_eq!(event.as_log()["expr"], "numbers".into());
        }

        assert_eq!(events[0].as_log()["data"], Value::Integer(1));
        assert_eq!(events[1].as_log()["data"], Value::Integer(2));
        assert_eq!(events[2].as_log()["data"], Value::Integer(3));
    }

    #[test]
    fn test_explode_string_array() {
        let config =
            PathOperationConfig::new(owned_value_path!("items"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"items": ["a", "b", "c"]}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 3);

        assert_eq!(events[0].as_log()["data"], Value::from("a"));
        assert_eq!(events[1].as_log()["data"], Value::from("b"));
        assert_eq!(events[2].as_log()["data"], Value::from("c"));
    }

    #[test]
    fn test_explode_mixed_primitive_array() {
        let config =
            PathOperationConfig::new(owned_value_path!("mixed"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"mixed": [1, "two", true, null]}"#);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(events.len(), 4);

        assert_eq!(events[0].as_log()["data"], Value::Integer(1));
        assert_eq!(events[1].as_log()["data"], Value::from("two"));
        assert_eq!(events[2].as_log()["data"], Value::from(true));
        assert_eq!(events[3].as_log()["data"], Value::Null);
    }

    #[test]
    fn test_large_complex_nested_json_with_explode() {
        let config = PathOperationConfig::new(
            owned_value_path!("departments"),
            PathOperation::Identity.into(),
        )
        .with_rule(
            owned_value_path!("departments", "teams"),
            PathOperation::Explode.into(),
        )
        .with_rule(owned_value_path!("metrics"), PathOperation::Identity.into());

        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let large_json = r#"{
  "company": "Acme Corporation",
  "year": 2024,
  "metrics": {
    "revenue": 1000000,
    "employees": 250,
    "growth_rate": 0.15
  },
  "departments": {
    "name": "Engineering",
    "budget": 5000000,
    "teams": [
      {
        "team_id": 1,
        "team_name": "Backend Team",
        "location": "San Francisco",
        "members": [
          {
            "id": 101,
            "name": "Alice Johnson",
            "role": "Senior Engineer",
            "skills": ["Rust", "Python", "Docker"],
            "projects": [
              {"name": "API Gateway", "status": "active", "priority": "high"},
              {"name": "Data Pipeline", "status": "completed", "priority": "medium"}
            ]
          },
          {
            "id": 102,
            "name": "Bob Smith",
            "role": "Tech Lead",
            "skills": ["Go", "Kubernetes", "PostgreSQL"],
            "projects": [
              {"name": "Microservices", "status": "active", "priority": "critical"},
              {"name": "Monitoring", "status": "active", "priority": "high"}
            ]
          },
          {
            "id": 103,
            "name": "Carol White",
            "role": "Engineer",
            "skills": ["JavaScript", "React", "Node.js"],
            "projects": [
              {"name": "Admin Dashboard", "status": "planning", "priority": "medium"}
            ]
          }
        ],
        "quarterly_goals": {
          "q1": "Improve latency by 50%",
          "q2": "Launch new API version",
          "q3": "Scale to 10M requests/day",
          "q4": "Reduce costs by 30%"
        }
      },
      {
        "team_id": 2,
        "team_name": "Frontend Team",
        "location": "New York",
        "members": [
          {
            "id": 201,
            "name": "David Brown",
            "role": "Senior Engineer",
            "skills": ["TypeScript", "React", "GraphQL"],
            "projects": [
              {"name": "User Portal", "status": "active", "priority": "critical"},
              {"name": "Mobile App", "status": "active", "priority": "high"}
            ]
          },
          {
            "id": 202,
            "name": "Emma Davis",
            "role": "UI/UX Engineer",
            "skills": ["CSS", "Figma", "Accessibility"],
            "projects": [
              {"name": "Design System", "status": "completed", "priority": "high"}
            ]
          }
        ],
        "quarterly_goals": {
          "q1": "Redesign homepage",
          "q2": "Mobile-first approach",
          "q3": "A11y compliance",
          "q4": "Performance optimization"
        }
      },
      {
        "team_id": 3,
        "team_name": "Data Science Team",
        "location": "Austin",
        "members": [
          {
            "id": 301,
            "name": "Frank Miller",
            "role": "Data Scientist",
            "skills": ["Python", "TensorFlow", "SQL"],
            "projects": [
              {"name": "Recommendation Engine", "status": "active", "priority": "critical"},
              {"name": "Anomaly Detection", "status": "research", "priority": "medium"}
            ]
          },
          {
            "id": 302,
            "name": "Grace Lee",
            "role": "ML Engineer",
            "skills": ["PyTorch", "Kubernetes", "MLOps"],
            "projects": [
              {"name": "Model Training Pipeline", "status": "active", "priority": "high"}
            ]
          },
          {
            "id": 303,
            "name": "Henry Wilson",
            "role": "Data Analyst",
            "skills": ["R", "Tableau", "Statistics"],
            "projects": [
              {"name": "Business Intelligence", "status": "active", "priority": "medium"}
            ]
          }
        ],
        "quarterly_goals": {
          "q1": "Deploy ML model v2",
          "q2": "Real-time predictions",
          "q3": "Expand datasets by 5x",
          "q4": "Automated retraining"
        }
      }
    ]
  }
}"#;

        assert!(
            large_json.len() > 1024,
            "JSON should be larger than 1KB, got {} bytes",
            large_json.len()
        );

        let input = Bytes::from(large_json);
        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        assert_eq!(
            events.len(),
            5,
            "Expected 5 events: 2 identity + 3 exploded teams"
        );

        let metrics_events: Vec<_> = events
            .iter()
            .filter(|e| e.as_log()["expr"] == "metrics".into())
            .collect();
        assert_eq!(metrics_events.len(), 1);
        let metrics_obj = metrics_events[0].as_log()["data"]
            .as_object()
            .expect("metrics data should be an object");
        assert_eq!(metrics_obj.get("revenue"), Some(&Value::Integer(1000000)));
        assert_eq!(metrics_obj.get("employees"), Some(&Value::Integer(250)));

        let dept_events: Vec<_> = events
            .iter()
            .filter(|e| e.as_log()["expr"] == "departments".into())
            .collect();
        assert_eq!(dept_events.len(), 1);
        let dept_obj = dept_events[0].as_log()["data"]
            .as_object()
            .expect("departments data should be an object");
        assert_eq!(dept_obj.get("name"), Some(&Value::from("Engineering")));
        assert_eq!(dept_obj.get("budget"), Some(&Value::Integer(5000000)));

        let team_events: Vec<_> = events
            .iter()
            .filter(|e| e.as_log()["expr"] == "departments.teams".into())
            .collect();
        assert_eq!(team_events.len(), 3, "Expected 3 exploded team events");

        let team = team_events[0].as_log()["data"]
            .as_object()
            .expect("team data should be an object");
        assert_eq!(team.get("team_id"), Some(&Value::Integer(1)));
        assert_eq!(team.get("team_name"), Some(&Value::from("Backend Team")));
        assert_eq!(team.get("location"), Some(&Value::from("San Francisco")));

        let members = team
            .get("members")
            .and_then(|v| v.as_array())
            .expect("members should be an array");
        assert_eq!(members.len(), 3, "Backend team should have 3 members");

        let member = members[0].as_object().expect("member should be an object");
        assert_eq!(member.get("id"), Some(&Value::Integer(101)));
        assert_eq!(member.get("name"), Some(&Value::from("Alice Johnson")));
        assert_eq!(member.get("role"), Some(&Value::from("Senior Engineer")));

        let skills = member
            .get("skills")
            .and_then(|v| v.as_array())
            .expect("skills should be an array");
        assert_eq!(skills.len(), 3);
        assert_eq!(skills[0], Value::from("Rust"));

        let projects = member
            .get("projects")
            .and_then(|v| v.as_array())
            .expect("projects should be an array");
        assert_eq!(projects.len(), 2);
        let project = projects[0]
            .as_object()
            .expect("project should be an object");
        assert_eq!(project.get("name"), Some(&Value::from("API Gateway")));
        assert_eq!(project.get("status"), Some(&Value::from("active")));

        let goals = team
            .get("quarterly_goals")
            .and_then(|v| v.as_object())
            .expect("quarterly_goals should be an object");
        assert_eq!(
            goals.get("q1"),
            Some(&Value::from("Improve latency by 50%"))
        );

        let team2 = team_events[1].as_log()["data"]
            .as_object()
            .expect("team data should be an object");
        assert_eq!(team2.get("team_id"), Some(&Value::Integer(2)));
        assert_eq!(team2.get("team_name"), Some(&Value::from("Frontend Team")));

        let members2 = team2
            .get("members")
            .and_then(|v| v.as_array())
            .expect("members should be an array");
        assert_eq!(members2.len(), 2, "Frontend team should have 2 members");

        let team3 = team_events[2].as_log()["data"]
            .as_object()
            .expect("team data should be an object");
        assert_eq!(team3.get("team_id"), Some(&Value::Integer(3)));
        assert_eq!(
            team3.get("team_name"),
            Some(&Value::from("Data Science Team"))
        );

        let members3 = team3
            .get("members")
            .and_then(|v| v.as_array())
            .expect("members should be an array");
        assert_eq!(members3.len(), 3, "Data Science team should have 3 members");
    }

    #[test]
    fn test_bad_json() {
        let config =
            PathOperationConfig::new(owned_value_path!("data"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{invalid json}"#);

        let result = deserializer.parse(input, LogNamespace::Vector);
        assert!(result.is_err(), "Should fail on malformed JSON");
    }

    #[test]
    fn test_partial_json_then_bogus() {
        let config =
            PathOperationConfig::new(owned_value_path!("items"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        // First parse with partial but valid JSON
        let input1 = Bytes::from(r#"{"items": [1"#);
        let result1 = deserializer.parse(input1, LogNamespace::Vector);
        assert!(
            result1.is_ok(),
            "Partial JSON should be accepted in streaming mode"
        );

        // Now send completely invalid JSON that cannot be parsed
        let input2 = Bytes::from(r#"xxx invalid xxx"#);
        let result2 = deserializer.parse(input2, LogNamespace::Vector);
        assert!(result2.is_err(), "Should fail on bogus continuation");
    }

    #[test]
    fn test_explode_on_non_array() {
        let config =
            PathOperationConfig::new(owned_value_path!("user"), PathOperation::Explode.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"user": {"id": 1, "name": "Alice"}}"#);

        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();
        assert_eq!(
            events.len(),
            0,
            "Explode on non-array should produce no events"
        );
    }

    #[test]
    fn test_normalized_path_keys_are_equivalent() {
        use crate::decoding::{Deserializer, DeserializerConfig};
        use vector_common::limits::OperationalLimits;

        // Each inner slice is a class of keys that should normalize to the same
        // runtime key, and therefore produce identical output for the same input.
        let equivalence_classes: &[&[&str]] = &[&[".", ""], &[".meta", "meta"], &[".a.b", "a.b"]];

        let input = r#"{"meta":{"x":1},"a":{"b":42}}"#;

        for class in equivalence_classes {
            let mut counts: Vec<(String, usize)> = Vec::new();
            for key in class.iter() {
                let toml_config = format!(
                    "codec = \"json_paths\"\n[config.paths.\"{}\"]\nop = \"identity\"\n",
                    key
                );
                let cfg: DeserializerConfig = toml::from_str(&toml_config)
                    .unwrap_or_else(|e| panic!("toml parse for key {:?}: {}", key, e));
                let deser = cfg
                    .build(OperationalLimits::default(), None)
                    .unwrap()
                    .build();
                let events = match deser {
                    Deserializer::JsonPaths(mut d) => {
                        d.parse(Bytes::from(input), LogNamespace::Vector).unwrap()
                    }
                    _ => panic!("expected JsonPaths"),
                };
                counts.push((key.to_string(), events.len()));
            }
            eprintln!("class {:?}: {:?}", class, counts);
            let first = counts[0].1;
            for (key, count) in &counts {
                assert_eq!(
                    *count, first,
                    "key {:?} produced {} events, expected {} (equivalence class {:?})",
                    key, count, first, class
                );
            }
        }
    }

    #[test]
    fn test_normalized_path_keys_collision_errors() {
        use crate::decoding::DeserializerConfig;

        let toml_config = r#"
codec = "json_paths"
[config.paths.".meta"]
op = "identity"
[config.paths.meta]
op = "explode"
"#;
        let result: Result<DeserializerConfig, _> = toml::from_str(toml_config);
        assert!(result.is_err(), "duplicate path keys should be rejected");
        let err = result.unwrap_err().to_string();
        eprintln!("collision error: {}", err);
        assert!(
            err.contains("duplicate"),
            "error message should mention duplicate, got: {}",
            err
        );
    }

    #[test]
    fn test_identity_for_array() {
        let config =
            PathOperationConfig::new(owned_value_path!("items"), PathOperation::Identity.into());
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let input = Bytes::from(r#"{"items": [1, 2, 3, 4, 5]}"#);

        let events = deserializer.parse(input, LogNamespace::Vector).unwrap();

        // Find the event that contains the complete array
        let array_event = events
            .iter()
            .find(|e| {
                e.as_log()["expr"] == Value::from("items")
                    && matches!(e.as_log()["data"], Value::Array(_))
            })
            .expect("Should have an event with the full array");

        assert_eq!(array_event.as_log()["expr"], Value::from("items"));

        let arr = array_event.as_log()["data"]
            .as_array()
            .expect("data should be an array");

        assert_eq!(arr.len(), 5);
        assert_eq!(arr[0], Value::Integer(1));
        assert_eq!(arr[1], Value::Integer(2));
        assert_eq!(arr[2], Value::Integer(3));
        assert_eq!(arr[3], Value::Integer(4));
        assert_eq!(arr[4], Value::Integer(5));
    }

    fn wildcard_config(entries: &[(&str, PathOperation, &str)]) -> PathOperationConfig {
        let paths = entries
            .iter()
            .map(|(key, op, wildcard)| {
                (
                    (*key).to_string(),
                    PathRule {
                        op: *op,
                        wildcard: (*wildcard).to_string(),
                    },
                )
            })
            .collect();
        PathOperationConfig { paths }
    }

    fn parse_all(config: &PathOperationConfig, input: &str) -> Vec<(String, Value)> {
        let mut deserializer =
            JsonPathDeserializer::new(config, &JsonPathDeserializerOptions::default());
        deserializer
            .parse(Bytes::from(input.to_owned()), LogNamespace::Vector)
            .unwrap()
            .iter()
            .map(|event| {
                let log = event.as_log();
                (
                    log["expr"].to_string_lossy().into_owned(),
                    log["data"].clone(),
                )
            })
            .collect()
    }

    #[test]
    fn test_wildcard_identity_emits_each_scalar_child() {
        let config = wildcard_config(&[("record.*", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"record": {"a": 1, "b": "two", "c": true}}"#);

        assert_eq!(
            events,
            vec![
                ("record.a".to_string(), Value::from(1)),
                ("record.b".to_string(), Value::from("two")),
                ("record.c".to_string(), Value::from(true)),
            ]
        );
    }

    #[test]
    fn test_wildcard_identity_descends_when_deeper_rule_exists() {
        let config = wildcard_config(&[
            ("record.*", PathOperation::Identity, "*"),
            ("record.*.*", PathOperation::Identity, "*"),
        ]);
        let events = parse_all(
            &config,
            r#"{"record": {"scalar": 1, "nested": {"x": 10, "y": 20}}}"#,
        );

        assert_eq!(
            events,
            vec![
                ("record.scalar".to_string(), Value::from(1)),
                ("record.nested.x".to_string(), Value::from(10)),
                ("record.nested.y".to_string(), Value::from(20)),
            ]
        );
    }

    #[test]
    fn test_wildcard_identity_leaf_emits_whole_container() {
        let config = wildcard_config(&[("record.*", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"record": {"nested": {"x": 10}}}"#);

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "record.nested");
        let obj = events[0].1.as_object().expect("data should be an object");
        assert_eq!(obj.get("x"), Some(&Value::from(10)));
    }

    #[test]
    fn test_concrete_identity_emits_whole_container_even_with_deeper_rule() {
        let config = wildcard_config(&[
            ("record", PathOperation::Identity, "*"),
            ("record.teams", PathOperation::Explode, "*"),
        ]);
        let events = parse_all(
            &config,
            r#"{"record": {"name": "eng", "teams": [{"id": 1}, {"id": 2}]}}"#,
        );

        assert_eq!(events.len(), 3);
        assert_eq!(events[0].0, "record.teams");
        assert_eq!(events[1].0, "record.teams");
        assert_eq!(events[2].0, "record");
        let record = events[2].1.as_object().expect("record is object");
        assert_eq!(record.get("name"), Some(&Value::from("eng")));
        assert_eq!(record.get("teams"), None);
    }

    #[test]
    fn test_drop_shadows_wildcard_identity() {
        let config = wildcard_config(&[
            ("record.*", PathOperation::Identity, "*"),
            ("record.secret", PathOperation::Drop, "*"),
        ]);
        let events = parse_all(&config, r#"{"record": {"keep": 1, "secret": 2}}"#);

        assert_eq!(events, vec![("record.keep".to_string(), Value::from(1))]);
    }

    #[test]
    fn test_custom_wildcard_char_keeps_literal_star_usable() {
        let config = wildcard_config(&[
            ("record._", PathOperation::Identity, "_"),
            ("record.*", PathOperation::Drop, "_"),
        ]);
        let events = parse_all(&config, r#"{"record": {"*": "literal-star", "b": 2}}"#);

        assert_eq!(events, vec![("record.b".to_string(), Value::from(2))]);
    }

    #[test]
    fn test_wildcard_explode() {
        let config = wildcard_config(&[("record.*", PathOperation::Explode, "*")]);
        let events = parse_all(&config, r#"{"record": {"nums": [1, 2, 3]}}"#);

        assert_eq!(
            events,
            vec![
                ("record.nums".to_string(), Value::from(1)),
                ("record.nums".to_string(), Value::from(2)),
                ("record.nums".to_string(), Value::from(3)),
            ]
        );
    }

    #[test]
    fn test_map_form_config_parses() {
        let json = serde_json::json!({
            "paths": {
                "result.records": {"op": "explode"},
                "requestToken": {"operation": "bytes"},
            }
        });
        let config: PathOperationConfig = serde_json::from_value(json).unwrap();
        let events = parse_all(
            &config,
            r#"{"result": {"records": [{"log": "a"}, {"log": "b"}]}, "requestToken": "tok"}"#,
        );

        assert_eq!(events.len(), 3);
        assert_eq!(events[0].0, "result.records");
        assert_eq!(events[1].0, "result.records");
        assert_eq!(events[2].0, "requestToken");
        assert!(matches!(events[2].1, Value::Bytes(_)));
    }

    #[test]
    fn test_wildcard_collision_across_wildcard_chars_rejected() {
        let json = serde_json::json!({
            "paths": {
                "a.*": {"op": "identity", "wildcard": "*"},
                "a._": {"op": "explode", "wildcard": "_"},
            }
        });
        let result: Result<PathOperationConfig, _> = serde_json::from_value(json);
        assert!(
            result.is_err(),
            "colliding wildcard rules should be rejected"
        );
        assert!(result.unwrap_err().to_string().contains("duplicate"));
    }

    #[test]
    fn test_wildcard_descend_split_across_parse_calls() {
        let config = wildcard_config(&[
            ("record.*", PathOperation::Identity, "*"),
            ("record.*.*", PathOperation::Identity, "*"),
        ]);
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        let chunk1 = Bytes::from(r#"{"record": {"scalar": 1, "nested": {"x": 1"#);
        let events1 = deserializer.parse(chunk1, LogNamespace::Vector).unwrap();
        assert_eq!(events1.len(), 1);
        assert_eq!(events1[0].as_log()["expr"], "record.scalar".into());

        let chunk2 = Bytes::from(r#"0}}}"#);
        let events2 = deserializer.parse(chunk2, LogNamespace::Vector).unwrap();
        assert_eq!(events2.len(), 1);
        assert_eq!(events2[0].as_log()["expr"], "record.nested.x".into());
        assert_eq!(events2[0].as_log()["data"], Value::from(10));
    }

    #[test]
    fn test_azure_nsg_flow_logs_denormalized() {
        let config = wildcard_config(&[
            ("records.*", PathOperation::Identity, "*"),
            ("records.resourceId", PathOperation::Drop, "*"),
            ("records.*.*", PathOperation::Identity, "*"),
            ("records.*.*.*", PathOperation::Identity, "*"),
            ("records.*.*.*.*", PathOperation::Identity, "*"),
            ("records.*.*.*.flowTuples", PathOperation::Explode, "*"),
        ]);

        let input = r#"{
            "records": [
                {
                    "time": "2024-01-01T00:00:00.0000000Z",
                    "systemId": "11111111-1111-1111-1111-111111111111",
                    "category": "NetworkSecurityGroupFlowEvent",
                    "resourceId": "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000000/RESOURCEGROUPS/EXAMPLE-RG/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/EXAMPLE-NSG",
                    "operationName": "NetworkSecurityGroupFlowEvents",
                    "properties": {
                        "Version": 1,
                        "flows": [
                            {
                                "rule": "DefaultRule_AllowVnetInBound",
                                "flows": [
                                    {
                                        "mac": "AABBCCDDEE01",
                                        "flowTuples": [
                                            "1700000001,192.0.2.1,10.0.0.1,40001,443,T,I,A"
                                        ]
                                    }
                                ]
                            },
                            {
                                "rule": "UserRule_allow-ssh-inbound",
                                "flows": [
                                    {
                                        "mac": "AABBCCDDEE01",
                                        "flowTuples": [
                                            "1700000002,192.0.2.2,10.0.0.1,40002,22,T,I,A",
                                            "1700000003,192.0.2.3,10.0.0.1,40003,22,T,I,A"
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                },
                {
                    "time": "2024-06-15T12:30:45.1230000Z",
                    "systemId": "22222222-2222-2222-2222-222222222222",
                    "category": "NetworkSecurityGroupFlowEvent",
                    "resourceId": "/SUBSCRIPTIONS/99999999-9999-9999-9999-999999999999/RESOURCEGROUPS/EXAMPLE-RG-2/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/EXAMPLE-NSG-2",
                    "operationName": "NetworkSecurityGroupFlowEvents",
                    "properties": {
                        "Version": 2,
                        "flows": [
                            {
                                "rule": "DefaultRule_DenyAllInBound",
                                "flows": [
                                    {
                                        "mac": "AABBCCDDEE02",
                                        "flowTuples": [
                                            "1700000004,198.51.100.1,10.0.0.1,40004,53,U,I,D"
                                        ]
                                    }
                                ]
                            },
                            {
                                "rule": "UserRule_deny-telnet",
                                "flows": [
                                    {
                                        "mac": "AABBCCDDEE03",
                                        "flowTuples": [
                                            "1700000005,198.51.100.2,10.0.0.1,40005,23,T,I,D",
                                            "1700000006,198.51.100.3,10.0.0.1,40006,23,T,I,D",
                                            "1700000007,198.51.100.4,10.0.0.1,40007,23,T,I,D"
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                }
            ]
        }"#;

        let events = parse_all(&config, input);

        let expected: Vec<(String, Value)> = vec![
            (
                "records.time".into(),
                Value::from("2024-01-01T00:00:00.0000000Z"),
            ),
            (
                "records.systemId".into(),
                Value::from("11111111-1111-1111-1111-111111111111"),
            ),
            (
                "records.category".into(),
                Value::from("NetworkSecurityGroupFlowEvent"),
            ),
            (
                "records.operationName".into(),
                Value::from("NetworkSecurityGroupFlowEvents"),
            ),
            ("records.properties.Version".into(), Value::from(1)),
            (
                "records.properties.flows.rule".into(),
                Value::from("DefaultRule_AllowVnetInBound"),
            ),
            (
                "records.properties.flows.flows.mac".into(),
                Value::from("AABBCCDDEE01"),
            ),
            (
                "records.properties.flows.flows.flowTuples".into(),
                Value::from("1700000001,192.0.2.1,10.0.0.1,40001,443,T,I,A"),
            ),
            (
                "records.properties.flows.rule".into(),
                Value::from("UserRule_allow-ssh-inbound"),
            ),
            (
                "records.properties.flows.flows.mac".into(),
                Value::from("AABBCCDDEE01"),
            ),
            (
                "records.properties.flows.flows.flowTuples".into(),
                Value::from("1700000002,192.0.2.2,10.0.0.1,40002,22,T,I,A"),
            ),
            (
                "records.properties.flows.flows.flowTuples".into(),
                Value::from("1700000003,192.0.2.3,10.0.0.1,40003,22,T,I,A"),
            ),
            (
                "records.time".into(),
                Value::from("2024-06-15T12:30:45.1230000Z"),
            ),
            (
                "records.systemId".into(),
                Value::from("22222222-2222-2222-2222-222222222222"),
            ),
            (
                "records.category".into(),
                Value::from("NetworkSecurityGroupFlowEvent"),
            ),
            (
                "records.operationName".into(),
                Value::from("NetworkSecurityGroupFlowEvents"),
            ),
            ("records.properties.Version".into(), Value::from(2)),
            (
                "records.properties.flows.rule".into(),
                Value::from("DefaultRule_DenyAllInBound"),
            ),
            (
                "records.properties.flows.flows.mac".into(),
                Value::from("AABBCCDDEE02"),
            ),
            (
                "records.properties.flows.flows.flowTuples".into(),
                Value::from("1700000004,198.51.100.1,10.0.0.1,40004,53,U,I,D"),
            ),
            (
                "records.properties.flows.rule".into(),
                Value::from("UserRule_deny-telnet"),
            ),
            (
                "records.properties.flows.flows.mac".into(),
                Value::from("AABBCCDDEE03"),
            ),
            (
                "records.properties.flows.flows.flowTuples".into(),
                Value::from("1700000005,198.51.100.2,10.0.0.1,40005,23,T,I,D"),
            ),
            (
                "records.properties.flows.flows.flowTuples".into(),
                Value::from("1700000006,198.51.100.3,10.0.0.1,40006,23,T,I,D"),
            ),
            (
                "records.properties.flows.flows.flowTuples".into(),
                Value::from("1700000007,198.51.100.4,10.0.0.1,40007,23,T,I,D"),
            ),
        ];

        assert_eq!(events, expected);
        assert!(
            !events.iter().any(|(expr, _)| expr == "records.resourceId"),
            "resourceId must be dropped"
        );
    }

    #[test]
    fn test_wildcard_is_per_rule() {
        let config = wildcard_config(&[
            ("foo.*", PathOperation::Identity, "*"),
            ("bar.*", PathOperation::Identity, "_"),
        ]);
        let events = parse_all(
            &config,
            r#"{"foo": {"a": 1, "b": 2}, "bar": {"*": 9, "other": 8}}"#,
        );

        assert_eq!(
            events,
            vec![
                ("foo.a".to_string(), Value::from(1)),
                ("foo.b".to_string(), Value::from(2)),
                ("bar.*".to_string(), Value::from(9)),
            ]
        );
    }

    #[test]
    fn test_different_wildcard_chars_share_branch() {
        let config = wildcard_config(&[
            ("record._", PathOperation::Identity, "_"),
            ("record.*.deep", PathOperation::Explode, "*"),
        ]);
        let events = parse_all(&config, r#"{"record": {"x": 5, "grp": {"deep": [1, 2]}}}"#);

        assert_eq!(
            events,
            vec![
                ("record.x".to_string(), Value::from(5)),
                ("record.grp.deep".to_string(), Value::from(1)),
                ("record.grp.deep".to_string(), Value::from(2)),
            ]
        );
    }

    #[test]
    fn test_multichar_and_empty_wildcard() {
        let config = wildcard_config(&[("record.__ANY__", PathOperation::Identity, "__ANY__")]);
        let events = parse_all(&config, r#"{"record": {"alpha": 1, "beta": 2}}"#);
        assert_eq!(
            events,
            vec![
                ("record.alpha".to_string(), Value::from(1)),
                ("record.beta".to_string(), Value::from(2)),
            ]
        );

        let config = wildcard_config(&[("record.*", PathOperation::Identity, "")]);
        let events = parse_all(&config, r#"{"record": {"*": 7, "other": 8}}"#);
        assert_eq!(events, vec![("record.*".to_string(), Value::from(7))]);
    }

    #[test]
    fn test_literal_star_mid_path_and_with_explode() {
        let config = wildcard_config(&[("a.*.b", PathOperation::Identity, "_")]);
        let events = parse_all(&config, r#"{"a": {"*": {"b": 5}}}"#);
        assert_eq!(events, vec![("a.*.b".to_string(), Value::from(5))]);

        let config = wildcard_config(&[("record.*", PathOperation::Explode, "_")]);
        let events = parse_all(&config, r#"{"record": {"*": [1, 2, 3]}}"#);
        assert_eq!(
            events,
            vec![
                ("record.*".to_string(), Value::from(1)),
                ("record.*".to_string(), Value::from(2)),
                ("record.*".to_string(), Value::from(3)),
            ]
        );
    }

    #[test]
    fn test_wildcard_char_inside_segment_is_literal() {
        let config = wildcard_config(&[("a.b*c.d", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"a": {"b*c": {"d": 7}, "other": {"d": 8}}}"#);
        assert_eq!(events, vec![("a.b*c.d".to_string(), Value::from(7))]);
    }

    #[test]
    fn test_dot_as_wildcard_is_inert() {
        let config = wildcard_config(&[("a.b", PathOperation::Identity, ".")]);
        let events = parse_all(&config, r#"{"a": {"b": 5, "c": 6}}"#);
        assert_eq!(events, vec![("a.b".to_string(), Value::from(5))]);
    }

    #[test]
    fn identity_on_an_array_emits_only_the_whole_array() {
        let input = r#"{"owner": "1", "tags": ["A", "B"], "rows": [{"id": 1}, [2, 3]], "logEvents": [{"id": "1"}]}"#;
        let expected = vec![
            ("owner".to_string(), Value::from("1")),
            (
                "tags".to_string(),
                Value::Array(vec![Value::from("A"), Value::from("B")]),
            ),
            (
                "rows".to_string(),
                Value::Array(vec![
                    Value::Object([("id".into(), Value::from(1))].into_iter().collect()),
                    Value::Array(vec![Value::from(2), Value::from(3)]),
                ]),
            ),
            (
                "logEvents".to_string(),
                Value::Object([("id".into(), Value::from("1"))].into_iter().collect()),
            ),
        ];
        let concrete = wildcard_config(&[
            ("owner", PathOperation::Identity, "*"),
            ("tags", PathOperation::Identity, "*"),
            ("rows", PathOperation::Identity, "*"),
            ("logEvents", PathOperation::Explode, "*"),
        ]);
        let wildcard = wildcard_config(&[
            ("*", PathOperation::Identity, "*"),
            ("logEvents", PathOperation::Explode, "*"),
        ]);

        assert_eq!(parse_all(&concrete, input), expected);
        assert_eq!(parse_all(&wildcard, input), expected);
    }

    #[test]
    fn bytes_on_an_array_emits_only_the_whole_array() {
        let config = wildcard_config(&[("tags", PathOperation::Bytes, "*")]);
        assert_eq!(
            parse_all(&config, r#"{"tags": ["A", "B"]}"#),
            vec![("tags".to_string(), Value::from(r#"["A", "B"]"#))]
        );
    }

    const DESCENT_INPUT: &str =
        r#"{"record": {"a": 1, "meta": {"k": "v"}, "tags": ["A", {"x": 2}, [3]]}}"#;

    fn descent_config(op: PathOperation) -> PathOperationConfig {
        wildcard_config(&[
            ("record.*", op, "*"),
            ("record.*.*", PathOperation::Identity, "*"),
        ])
    }

    #[test]
    fn descending_wildcard_still_emits_scalar_array_elements() {
        assert_eq!(
            parse_all(&descent_config(PathOperation::Identity), DESCENT_INPUT),
            vec![
                ("record.a".to_string(), Value::from(1)),
                ("record.meta.k".to_string(), Value::from("v")),
                ("record.tags".to_string(), Value::from("A")),
                ("record.tags.x".to_string(), Value::from(2)),
                ("record.tags".to_string(), Value::from(3)),
            ]
        );
    }

    #[test]
    fn descending_wildcard_explode_emits_whole_elements_and_deeper_matches_inside_them() {
        assert_eq!(
            parse_all(&descent_config(PathOperation::Explode), DESCENT_INPUT),
            vec![
                ("record.meta.k".to_string(), Value::from("v")),
                ("record.tags".to_string(), Value::from("A")),
                ("record.tags.x".to_string(), Value::from(2)),
                (
                    "record.tags".to_string(),
                    Value::Object([("x".into(), Value::from(2))].into_iter().collect()),
                ),
                (
                    "record.tags".to_string(),
                    Value::Array(vec![Value::from(3)]),
                ),
            ]
        );
    }

    #[test]
    fn descending_wildcard_sees_through_lists_of_lists_and_explode_splits_only_the_outer_one() {
        let input = r#"{"record": {"grid": [["A", {"x": 1}], [["B"], 2]]}}"#;
        let x = || ("record.grid.x".to_string(), Value::from(1));
        let grid = |value: Value| ("record.grid".to_string(), value);

        assert_eq!(
            parse_all(&descent_config(PathOperation::Identity), input),
            vec![
                grid(Value::from("A")),
                x(),
                grid(Value::from("B")),
                grid(Value::from(2)),
            ]
        );
        assert_eq!(
            parse_all(&descent_config(PathOperation::Explode), input),
            vec![
                x(),
                grid(Value::Array(vec![
                    Value::from("A"),
                    Value::Object([("x".into(), Value::from(1))].into_iter().collect()),
                ])),
                grid(Value::Array(vec![
                    Value::Array(vec![Value::from("B")]),
                    Value::from(2),
                ])),
            ]
        );
        assert_eq!(
            parse_all(&descent_config(PathOperation::Drop), input),
            vec![x()]
        );
    }

    #[test]
    fn concrete_and_wildcard_paths_reach_through_arrays_at_every_level_and_nesting_depth() {
        // `{"<field>": [[..[{..}, {..}]..]], "d": 0}` with the array nested `depth` deep.
        fn object(field: &str, depth: usize, members: &[String]) -> String {
            format!(
                r#"{{"{field}":{}{}{},"d":0}}"#,
                "[".repeat(depth),
                members.join(","),
                "]".repeat(depth)
            )
        }
        let configs = [
            wildcard_config(&[("a.b.c.v", PathOperation::Identity, "*")]),
            wildcard_config(&[
                ("a.*.c.*", PathOperation::Identity, "*"),
                ("a.*.c.d", PathOperation::Drop, "*"),
            ]),
            wildcard_config(&[("*.*.*.v", PathOperation::Identity, "*")]),
        ];
        let expected: Vec<_> = (1..=4)
            .map(|v| ("a.b.c.v".to_string(), Value::from(v)))
            .collect();

        (1..=3).for_each(|a_depth| {
            (1..=3).for_each(|b_depth| {
                (1..=3).for_each(|c_depth| {
                    let leaf = |v: i64| format!(r#"{{"v":{v},"d":0}}"#);
                    let c = |vs: &[i64]| {
                        object(
                            "c",
                            c_depth,
                            &vs.iter().map(|&v| leaf(v)).collect::<Vec<_>>(),
                        )
                    };
                    let b = |cs: Vec<String>| object("b", b_depth, &cs);
                    let doc = object(
                        "a",
                        a_depth,
                        &[b(vec![c(&[1, 2]), c(&[3])]), b(vec![c(&[4])])],
                    );
                    configs.iter().for_each(|config| {
                        assert_eq!(
                            parse_all(config, &doc),
                            expected,
                            "config: {config:?}, doc: {doc}"
                        );
                    });
                });
            });
        });
    }

    fn object(entries: &[(&str, Value)]) -> Value {
        Value::Object(
            entries
                .iter()
                .map(|(key, value)| ((*key).into(), value.clone()))
                .collect(),
        )
    }

    fn ev(expr: &str, data: Value) -> (String, Value) {
        (expr.to_string(), data)
    }

    #[test]
    fn concrete_rule_falls_back_to_the_wildcard_beside_it_for_unmatched_deeper_segments() {
        let config = wildcard_config(&[
            ("a.*.c.*", PathOperation::Identity, "*"),
            ("a.b.c.d", PathOperation::Drop, "*"),
        ]);
        assert_eq!(
            parse_all(
                &config,
                r#"{"a": {"b": {"c": {"v": 1, "d": 0}}, "x": {"c": {"v": 2, "d": 0}}}}"#
            ),
            vec![
                ev("a.b.c.v", Value::from(1)),
                ev("a.x.c.v", Value::from(2)),
                ev("a.x.c.d", Value::from(0)),
            ]
        );
    }

    #[test]
    fn concrete_rule_falls_back_to_the_wildcard_through_arrays() {
        let config = wildcard_config(&[
            ("a.*.c.*", PathOperation::Identity, "*"),
            ("a.b.c.d", PathOperation::Drop, "*"),
        ]);
        assert_eq!(
            parse_all(
                &config,
                r#"{"a": [{"b": [[{"c": [{"v": 1, "d": 0}]}]]}, {"x": {"c": {"v": 2, "d": 0}}}]}"#
            ),
            vec![
                ev("a.b.c.v", Value::from(1)),
                ev("a.x.c.v", Value::from(2)),
                ev("a.x.c.d", Value::from(0)),
            ]
        );
    }

    #[test]
    fn leftmost_concrete_segment_takes_precedence_over_a_later_one() {
        let config = wildcard_config(&[
            ("a.b.*", PathOperation::Drop, "*"),
            ("a.*.c", PathOperation::Identity, "*"),
            ("a.*.c.z", PathOperation::Identity, "*"),
        ]);
        assert_eq!(
            parse_all(
                &config,
                r#"{"a": {"b": {"c": {"z": 1}, "e": 2}, "x": {"c": {"z": 3}}}}"#
            ),
            vec![
                ev("a.x.c.z", Value::from(3)),
                ev("a.x.c", object(&[("z", Value::from(3))])),
            ]
        );
    }

    #[test]
    fn the_rule_whose_first_concrete_segment_is_leftmost_wins() {
        let scalar = r#"{"a": {"b": {"c": 1}}}"#;
        let array = r#"{"a": {"b": {"c": [1, 2]}}}"#;
        let identity = || vec![ev("a.b.c", Value::from(1))];
        let bytes = || vec![ev("a.b.c", Value::from("1"))];
        let whole = || {
            vec![ev(
                "a.b.c",
                Value::Array(vec![Value::from(1), Value::from(2)]),
            )]
        };
        let elements = || vec![ev("a.b.c", Value::from(1)), ev("a.b.c", Value::from(2))];
        type Case = (
            &'static str,
            &'static [(&'static str, PathOperation)],
            &'static str,
            Vec<(String, Value)>,
        );
        let cases: Vec<Case> = vec![
            (
                "a fully concrete rule beats every wildcard",
                &[
                    ("a.b.c", PathOperation::Identity),
                    ("a.b.*", PathOperation::Bytes),
                    ("a.*.c", PathOperation::Drop),
                ],
                scalar,
                identity(),
            ),
            (
                "concrete up to the 2nd segment beats concrete up to the 1st",
                &[
                    ("a.b.*", PathOperation::Identity),
                    ("a.*.c", PathOperation::Bytes),
                ],
                scalar,
                identity(),
            ),
            (
                "concrete at the 1st segment beats a wildcard there",
                &[
                    ("a.*.c", PathOperation::Identity),
                    ("*.b.c", PathOperation::Bytes),
                ],
                scalar,
                identity(),
            ),
            (
                "a concrete 1st segment beats more concrete segments after a wildcard",
                &[
                    ("a.*.*", PathOperation::Bytes),
                    ("*.b.c", PathOperation::Identity),
                ],
                scalar,
                bytes(),
            ),
            (
                "a filler concrete segment falls back to the nearest wildcard first",
                &[
                    ("a.b.q", PathOperation::Drop),
                    ("a.*.c", PathOperation::Identity),
                    ("*.b.c", PathOperation::Bytes),
                ],
                scalar,
                identity(),
            ),
            (
                "a filler concrete segment falls back as far as the root wildcard",
                &[
                    ("a.b.q", PathOperation::Drop),
                    ("*.b.c", PathOperation::Bytes),
                ],
                scalar,
                bytes(),
            ),
            (
                "a written drop wins like any other rule",
                &[
                    ("a.b.c", PathOperation::Drop),
                    ("a.*.c", PathOperation::Identity),
                ],
                scalar,
                vec![],
            ),
            (
                "concrete identity beats wildcard explode",
                &[
                    ("a.b.c", PathOperation::Identity),
                    ("a.b.*", PathOperation::Explode),
                ],
                array,
                whole(),
            ),
            (
                "concrete explode beats wildcard identity",
                &[
                    ("a.b.c", PathOperation::Explode),
                    ("a.b.*", PathOperation::Identity),
                ],
                array,
                elements(),
            ),
            (
                "concrete drop beats wildcard explode",
                &[
                    ("a.b.c", PathOperation::Drop),
                    ("a.b.*", PathOperation::Explode),
                ],
                array,
                vec![],
            ),
            (
                "earlier concrete explode beats later concrete identity",
                &[
                    ("a.*.*", PathOperation::Explode),
                    ("*.b.c", PathOperation::Identity),
                ],
                array,
                elements(),
            ),
            (
                "filler falls back to the nearest wildcard explode",
                &[
                    ("a.b.q", PathOperation::Drop),
                    ("a.*.c", PathOperation::Explode),
                    ("*.b.c", PathOperation::Identity),
                ],
                array,
                elements(),
            ),
            (
                "winning explode on a scalar emits nothing",
                &[
                    ("a.b.c", PathOperation::Explode),
                    ("a.b.*", PathOperation::Identity),
                ],
                scalar,
                vec![],
            ),
        ];

        cases
            .into_iter()
            .for_each(|(name, rules, input, expected)| {
                let entries: Vec<_> = rules.iter().map(|(path, op)| (*path, *op, "*")).collect();
                assert_eq!(
                    parse_all(&wildcard_config(&entries), input),
                    expected,
                    "case: {name}"
                );
            });
    }

    #[test]
    fn filler_concrete_node_inherits_a_descending_wildcard() {
        let config = wildcard_config(&[
            ("records.*", PathOperation::Identity, "*"),
            ("records.*.*", PathOperation::Identity, "*"),
            ("records.properties.flows", PathOperation::Explode, "*"),
        ]);
        assert_eq!(
            parse_all(
                &config,
                r#"{"records": {"time": "T", "properties": {"Version": 1, "flows": ["f1", "f2"]}}}"#
            ),
            vec![
                ev("records.time", Value::from("T")),
                ev("records.properties.Version", Value::from(1)),
                ev("records.properties.flows", Value::from("f1")),
                ev("records.properties.flows", Value::from("f2")),
            ]
        );
    }

    #[test]
    fn filler_concrete_node_inherits_a_leaf_wildcard_and_is_emitted_whole() {
        let config = wildcard_config(&[
            ("a.*", PathOperation::Identity, "*"),
            ("a.b.d", PathOperation::Drop, "*"),
        ]);
        assert_eq!(
            parse_all(&config, r#"{"a": {"b": {"d": 1, "x": 2}, "c": 3}}"#),
            vec![
                ev(
                    "a.b",
                    object(&[("d", Value::from(1)), ("x", Value::from(2))])
                ),
                ev("a.c", Value::from(3)),
            ]
        );
    }

    #[test]
    fn filler_concrete_node_inherits_a_wildcard_explode() {
        let config = wildcard_config(&[
            ("a.*", PathOperation::Explode, "*"),
            ("a.b.d", PathOperation::Identity, "*"),
        ]);
        assert_eq!(
            parse_all(&config, r#"{"a": {"b": [1, 2], "c": [3]}}"#),
            vec![
                ev("a.b", Value::from(1)),
                ev("a.b", Value::from(2)),
                ev("a.c", Value::from(3)),
            ]
        );
    }

    #[test]
    fn written_concrete_rule_is_final_for_its_subtree() {
        let config = wildcard_config(&[
            ("records.*", PathOperation::Identity, "*"),
            ("records.*.*", PathOperation::Identity, "*"),
            ("records.properties", PathOperation::Identity, "*"),
        ]);
        assert_eq!(
            parse_all(
                &config,
                r#"{"records": {"time": "T", "properties": {"Version": 1}, "other": {"Version": 3}}}"#
            ),
            vec![
                ev("records.time", Value::from("T")),
                ev("records.properties", object(&[("Version", Value::from(1))])),
                ev("records.other.Version", Value::from(3)),
            ]
        );
    }

    #[test]
    fn written_wildcard_rule_under_a_concrete_segment_is_final_for_its_subtree() {
        let config = wildcard_config(&[
            ("a.*", PathOperation::Identity, "*"),
            ("*.b.c", PathOperation::Identity, "*"),
        ]);
        assert_eq!(
            parse_all(&config, r#"{"a": {"b": {"c": 1}}, "z": {"b": {"c": 2}}}"#),
            vec![
                ev("a.b", object(&[("c", Value::from(1))])),
                ev("z.b.c", Value::from(2)),
            ]
        );
    }

    #[test]
    fn descending_wildcard_drop_emits_only_deeper_matches() {
        assert_eq!(
            parse_all(&descent_config(PathOperation::Drop), DESCENT_INPUT),
            vec![
                ("record.meta.k".to_string(), Value::from("v")),
                ("record.tags.x".to_string(), Value::from(2)),
            ]
        );
    }

    #[test]
    fn test_top_level_array_emits_nothing_and_does_not_underflow_path() {
        let config = wildcard_config(&[(".", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"[1, 2, 3]"#);
        assert_eq!(events, vec![]);
    }

    #[test]
    fn test_top_level_array_does_not_corrupt_path_for_following_object() {
        let config = wildcard_config(&[("a", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"[1, 2, 3]{"a": 5}"#);
        assert_eq!(events, vec![("a".to_string(), Value::from(5))]);
    }

    // ---- parser isolation and recovery (OBE-11567) --------------------------------------------

    fn test_deserializer() -> JsonPathDeserializer {
        let config = PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into());
        JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default())
    }

    fn test_factory() -> JsonPathDeserializerFactory {
        let config =
            PathOperationConfig::new(owned_value_path!("meta"), PathOperation::Identity.into());
        JsonPathDeserializerFactory::new(&config, &JsonPathDeserializerOptions::default())
    }

    fn parse_ok(d: &mut JsonPathDeserializer, raw: &str) -> usize {
        d.parse(Bytes::from(raw.to_owned()), LogNamespace::Vector)
            .expect("should parse")
            .len()
    }

    /// Deserializers built from one factory are separate parsers, not handles to the same one.
    ///
    /// A deserializer is built per connection, so a shared parser would let one client's bytes land
    /// in the middle of another client's document.
    #[test]
    fn clones_do_not_share_parser_state() {
        let factory = test_factory();
        let mut first = factory.build();
        let mut second = factory.build();

        // `first` is left mid-document, with an unterminated object.
        assert_eq!(parse_ok(&mut first, r#"{"meta": {"source": "#), 0);

        // `second` must see a clean parser: a whole document decodes normally.
        assert_eq!(
            parse_ok(&mut second, r#"{"meta": {"source": "foo"}}"#),
            1,
            "a clone inherited another parser's half-open document"
        );
    }

    /// The mirror of the above: one client's bytes must not be able to complete another's
    /// half-open object, which would forge an event out of two senders' data.
    #[test]
    fn a_clone_cannot_complete_another_clones_document() {
        let factory = test_factory();
        let mut victim = factory.build();
        let mut attacker = factory.build();

        assert_eq!(parse_ok(&mut victim, r#"{"meta": {"source": "#), 0);

        // On a shared parser these bytes would close the victim's half-open object and emit an
        // event stitched from two senders. On its own the fragment is not valid JSON, so an error
        // is the expected outcome; what matters is that no event is produced either way.
        let emitted = attacker
            .parse(Bytes::from(r#""spoofed"}}"#), LogNamespace::Vector)
            .map(|events| events.len())
            .unwrap_or(0);
        assert_eq!(
            emitted, 0,
            "one clone completed another clone's document, forging an event"
        );
    }

    /// A malformed frame must not wedge the parser: actson cannot resynchronise after a syntax
    /// error, and parse errors are continuable, so without a reset every later frame on this
    /// stream would fail forever.
    #[test]
    fn parser_recovers_after_a_malformed_frame() {
        let mut deserializer = test_deserializer();

        assert_eq!(
            parse_ok(&mut deserializer, r#"{"meta": {"source": "foo"}}"#),
            1
        );

        assert!(
            deserializer
                .parse(Bytes::from("xxx not json xxx"), LogNamespace::Vector)
                .is_err(),
            "a malformed frame should be reported as an error"
        );

        assert_eq!(
            parse_ok(&mut deserializer, r#"{"meta": {"source": "bar"}}"#),
            1,
            "the parser stayed wedged after a malformed frame"
        );
    }

    /// Residue from an abandoned document must not leak into the next one — a disconnect
    /// mid-object leaves `path` and `value_stack` populated.
    #[test]
    fn abandoned_document_does_not_corrupt_the_next_one() {
        let mut deserializer = test_deserializer();

        assert_eq!(parse_ok(&mut deserializer, r#"{"meta": {"source": "#), 0);
        assert!(deserializer
            .parse(Bytes::from("!!!"), LogNamespace::Vector)
            .is_err());

        let events = deserializer
            .parse(
                Bytes::from(r#"{"meta": {"source": "clean"}}"#),
                LogNamespace::Vector,
            )
            .expect("should parse after the reset");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].as_log()["expr"], "meta".into());
    }

    /// The feature must survive the fix: a document split across frames still decodes within one
    /// parser. Isolation must not be achieved by simply resetting on every call.
    #[test]
    fn a_document_split_across_frames_still_decodes() {
        let mut deserializer = test_deserializer();

        assert_eq!(parse_ok(&mut deserializer, r#"{"meta": {"sou"#), 0);
        assert_eq!(
            parse_ok(&mut deserializer, r#"rce": "foo"}}"#),
            1,
            "streaming across frames broke"
        );
    }

    fn explode_data(path: &str, chunks: &[&str]) -> Vec<String> {
        let config = PathOperationConfig::new(
            path.split('.')
                .filter(|segment| !segment.is_empty())
                .fold(OwnedValuePath::root(), |acc, segment| {
                    acc.with_field_appended(segment)
                }),
            PathOperation::Explode.into(),
        );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        chunks
            .iter()
            .flat_map(|chunk| {
                deserializer
                    .parse(Bytes::from(chunk.to_string()), LogNamespace::Vector)
                    .unwrap()
            })
            .map(|event| serde_json::to_string(&event.as_log()["data"]).unwrap())
            .collect()
    }

    #[test]
    fn explode_keeps_every_element_for_arrays_nested_in_elements() {
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "r",
                r#"{"r":[{"a":1},{"a":2}]}"#,
                &[r#"{"a":1}"#, r#"{"a":2}"#],
            ),
            ("r", r#"{"r":[{"c":[1,2]}]}"#, &[r#"{"c":[1,2]}"#]),
            ("r", r#"{"r":[{"c":[[1]]}]}"#, &[r#"{"c":[[1]]}"#]),
            (
                "r",
                r#"{"r":[{"c":[{"d":[1]}]}]}"#,
                &[r#"{"c":[{"d":[1]}]}"#],
            ),
            ("r", r#"{"r":[{"o":{"c":[1]}}]}"#, &[r#"{"o":{"c":[1]}}"#]),
            ("r", r#"{"r":[[1,2],[3]]}"#, &["[1,2]", "[3]"]),
            (
                "r",
                r#"{"r":[{"c":[[1]]},{"a":2}]}"#,
                &[r#"{"c":[[1]]}"#, r#"{"a":2}"#],
            ),
            (
                "r",
                r#"{"r":[{"a":1},{"c":[[1]]}]}"#,
                &[r#"{"a":1}"#, r#"{"c":[[1]]}"#],
            ),
            (
                "r",
                r#"{"x":[[1,2]],"r":[{"a":1},{"a":2}]}"#,
                &[r#"{"a":1}"#, r#"{"a":2}"#],
            ),
            (
                "r",
                r#"{"r":[{"a":1},{"a":2}],"x":[[1,2]]}"#,
                &[r#"{"a":1}"#, r#"{"a":2}"#],
            ),
            (
                ".",
                r#"[{"c":[[1]]},{"a":2}]"#,
                &[r#"{"c":[[1]]}"#, r#"{"a":2}"#],
            ),
            (".", r#"[{"a":1},{"a":2}]"#, &[r#"{"a":1}"#, r#"{"a":2}"#]),
            (
                "r",
                r#"{"r":[{"c":[[]]},{"a":2}]}"#,
                &[r#"{"c":[[]]}"#, r#"{"a":2}"#],
            ),
            (
                "r",
                r#"{"r":[{"c":[[[1]]]},{"a":2}]}"#,
                &[r#"{"c":[[[1]]]}"#, r#"{"a":2}"#],
            ),
            ("r", r#"{"r":[[[1],[2]],[[3]]]}"#, &["[[1],[2]]", "[[3]]"]),
        ];

        cases.iter().for_each(|(path, doc, expected)| {
            assert_eq!(&explode_data(path, &[doc]), expected, "doc: {doc}");
        });
    }

    fn events_for_rules(rules: &[(&str, PathOperation)], doc: &str) -> Vec<(String, String)> {
        let to_path = |dotted: &str| {
            dotted
                .split('.')
                .fold(OwnedValuePath::root(), |acc, segment| {
                    acc.with_field_appended(segment)
                })
        };
        let (first_path, first_op) = rules[0];
        let config = rules[1..].iter().fold(
            PathOperationConfig::new(to_path(first_path), first_op.into()),
            |config, (path, op)| config.with_rule(to_path(path), (*op).into()),
        );
        let mut deserializer =
            JsonPathDeserializer::new(&config, &JsonPathDeserializerOptions::default());

        deserializer
            .parse(Bytes::from(doc.to_string()), LogNamespace::Vector)
            .unwrap()
            .into_iter()
            .map(|event| {
                let log = event.as_log();
                (
                    log["expr"].to_string_lossy().into_owned(),
                    serde_json::to_string(&log["data"]).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn path_operations_apply_to_objects_inside_arrays_nested_to_depth_1_through_4() {
        const OBJECTS: &str = r#"{"id":1,"tags":["a","b"]},{"id":2,"tags":["c"]}"#;
        fn ev(expr: &str, data: &str) -> (String, String) {
            (expr.to_string(), data.to_string())
        }
        let wrapped = |depth: usize| format!("{}{OBJECTS}{}", "[".repeat(depth), "]".repeat(depth));

        type Case = (
            &'static str,
            &'static [(&'static str, PathOperation)],
            fn(usize) -> Vec<(String, String)>,
        );
        let cases: &[Case] = &[
            (
                "identity on a scalar field",
                &[("r.id", PathOperation::Identity)],
                |_| vec![ev("r.id", "1"), ev("r.id", "2")],
            ),
            (
                "bytes on a scalar field",
                &[("r.id", PathOperation::Bytes)],
                |_| vec![ev("r.id", r#""1""#), ev("r.id", r#""2""#)],
            ),
            (
                "identity on an array field emits only the whole array",
                &[("r.tags", PathOperation::Identity)],
                |_| vec![ev("r.tags", r#"["a","b"]"#), ev("r.tags", r#"["c"]"#)],
            ),
            (
                "explode on an array field",
                &[("r.tags", PathOperation::Explode)],
                |_| {
                    vec![
                        ev("r.tags", r#""a""#),
                        ev("r.tags", r#""b""#),
                        ev("r.tags", r#""c""#),
                    ]
                },
            ),
            (
                "drop on one field leaves the sibling field's events",
                &[
                    ("r.id", PathOperation::Drop),
                    ("r.tags", PathOperation::Identity),
                ],
                |_| vec![ev("r.tags", r#"["a","b"]"#), ev("r.tags", r#"["c"]"#)],
            ),
            (
                "identity and explode on sibling fields keep document order",
                &[
                    ("r.id", PathOperation::Identity),
                    ("r.tags", PathOperation::Explode),
                ],
                |_| {
                    vec![
                        ev("r.id", "1"),
                        ev("r.tags", r#""a""#),
                        ev("r.tags", r#""b""#),
                        ev("r.id", "2"),
                        ev("r.tags", r#""c""#),
                    ]
                },
            ),
            (
                "explode on the outermost array yields its direct elements",
                &[("r", PathOperation::Explode)],
                |depth| match depth {
                    1 => vec![
                        ev("r", r#"{"id":1,"tags":["a","b"]}"#),
                        ev("r", r#"{"id":2,"tags":["c"]}"#),
                    ],
                    _ => vec![ev(
                        "r",
                        &format!(
                            "{}{OBJECTS}{}",
                            "[".repeat(depth - 1),
                            "]".repeat(depth - 1)
                        ),
                    )],
                },
            ),
        ];

        (1..=4).for_each(|depth| {
            let doc = format!(r#"{{"r":{}}}"#, wrapped(depth));
            cases.iter().for_each(|(name, rules, expected)| {
                assert_eq!(
                    events_for_rules(rules, &doc),
                    expected(depth),
                    "case: {name}, depth: {depth}, doc: {doc}"
                );
            });
        });
    }

    #[test]
    fn path_operations_apply_to_attributes_of_objects_nested_in_arrays_of_objects() {
        const INNER_1: &str = r#"{"k":10,"tags":["a","b"]},{"k":11,"tags":["c"]}"#;
        const INNER_2: &str = r#"{"k":20,"tags":["d"]}"#;
        fn ev(expr: &str, data: &str) -> (String, String) {
            (expr.to_string(), data.to_string())
        }
        fn wrap(items: &str, depth: usize) -> String {
            format!("{}{items}{}", "[".repeat(depth), "]".repeat(depth))
        }

        type Case = (
            &'static str,
            &'static [(&'static str, PathOperation)],
            fn(usize) -> Vec<(String, String)>,
        );
        let cases: &[Case] = &[
            (
                "explode on the tags of the inner objects",
                &[("r.inner.tags", PathOperation::Explode)],
                |_| {
                    ["a", "b", "c", "d"]
                        .into_iter()
                        .map(|tag| ev("r.inner.tags", &format!(r#""{tag}""#)))
                        .collect()
                },
            ),
            (
                "identity on a scalar of the inner objects",
                &[("r.inner.k", PathOperation::Identity)],
                |_| {
                    vec![
                        ev("r.inner.k", "10"),
                        ev("r.inner.k", "11"),
                        ev("r.inner.k", "20"),
                    ]
                },
            ),
            (
                "bytes on a scalar of the inner objects",
                &[("r.inner.k", PathOperation::Bytes)],
                |_| {
                    vec![
                        ev("r.inner.k", r#""10""#),
                        ev("r.inner.k", r#""11""#),
                        ev("r.inner.k", r#""20""#),
                    ]
                },
            ),
            (
                "drop on a scalar leaves the sibling explode intact",
                &[
                    ("r.inner.k", PathOperation::Drop),
                    ("r.inner.tags", PathOperation::Explode),
                ],
                |_| {
                    ["a", "b", "c", "d"]
                        .into_iter()
                        .map(|tag| ev("r.inner.tags", &format!(r#""{tag}""#)))
                        .collect()
                },
            ),
            (
                "drop on the inner array does not suppress a deeper explode",
                &[
                    ("r.inner", PathOperation::Drop),
                    ("r.inner.tags", PathOperation::Explode),
                ],
                |_| {
                    ["a", "b", "c", "d"]
                        .into_iter()
                        .map(|tag| ev("r.inner.tags", &format!(r#""{tag}""#)))
                        .collect()
                },
            ),
            (
                "outer scalar and inner explode keep document order",
                &[
                    ("r.id", PathOperation::Identity),
                    ("r.inner.tags", PathOperation::Explode),
                ],
                |_| {
                    vec![
                        ev("r.id", "1"),
                        ev("r.inner.tags", r#""a""#),
                        ev("r.inner.tags", r#""b""#),
                        ev("r.inner.tags", r#""c""#),
                        ev("r.id", "2"),
                        ev("r.inner.tags", r#""d""#),
                    ]
                },
            ),
            (
                "inner scalar and inner explode keep document order",
                &[
                    ("r.inner.k", PathOperation::Identity),
                    ("r.inner.tags", PathOperation::Explode),
                ],
                |_| {
                    vec![
                        ev("r.inner.k", "10"),
                        ev("r.inner.tags", r#""a""#),
                        ev("r.inner.tags", r#""b""#),
                        ev("r.inner.k", "11"),
                        ev("r.inner.tags", r#""c""#),
                        ev("r.inner.k", "20"),
                        ev("r.inner.tags", r#""d""#),
                    ]
                },
            ),
            (
                "explode on the inner array yields its direct elements per outer object",
                &[("r.inner", PathOperation::Explode)],
                |inner_depth| match inner_depth {
                    1 => vec![
                        ev("r.inner", r#"{"k":10,"tags":["a","b"]}"#),
                        ev("r.inner", r#"{"k":11,"tags":["c"]}"#),
                        ev("r.inner", r#"{"k":20,"tags":["d"]}"#),
                    ],
                    _ => vec![
                        ev("r.inner", &wrap(INNER_1, inner_depth - 1)),
                        ev("r.inner", &wrap(INNER_2, inner_depth - 1)),
                    ],
                },
            ),
        ];

        (1..=2).for_each(|outer_depth| {
            (1..=2).for_each(|inner_depth| {
                let outer_1 = format!(r#"{{"id":1,"inner":{}}}"#, wrap(INNER_1, inner_depth));
                let outer_2 = format!(r#"{{"id":2,"inner":{}}}"#, wrap(INNER_2, inner_depth));
                let doc = format!(
                    r#"{{"r":{}}}"#,
                    wrap(&format!("{outer_1},{outer_2}"), outer_depth)
                );
                cases.iter().for_each(|(name, rules, expected)| {
                    assert_eq!(
                        events_for_rules(rules, &doc),
                        expected(inner_depth),
                        "case: {name}, outer depth: {outer_depth}, inner depth: {inner_depth}, doc: {doc}"
                    );
                });
            });
        });
    }

    #[test]
    fn explode_keeps_every_element_when_array_of_arrays_is_split_across_parse_calls() {
        let cases: &[(&[&str], &[&str])] = &[
            (
                &[r#"{"r":[{"c":[["#, r#"1]]},{"a":2}]}"#],
                &[r#"{"c":[[1]]}"#, r#"{"a":2}"#],
            ),
            (
                &[r#"{"r":[{"c":[[1]"#, r#"]},{"a":2}]}"#],
                &[r#"{"c":[[1]]}"#, r#"{"a":2}"#],
            ),
            (&[r#"{"r":[[1,"#, r#"2],[3]]}"#], &["[1,2]", "[3]"]),
        ];

        cases.iter().for_each(|(chunks, expected)| {
            assert_eq!(&explode_data("r", chunks), expected, "chunks: {chunks:?}");
        });
    }

    #[test]
    fn explode_emits_one_event_per_geojson_feature_with_nested_polygon_rings() {
        let features = (0..3)
            .map(|i| {
                format!(
                    r#"{{"type":"Feature","properties":{{"id":{i}}},"geometry":{{"type":"Polygon","coordinates":[[[0.5,1.5],[2.5,3.5],[0.5,1.5]],[[1.0,1.0],[2.0,2.0],[1.0,1.0]]]}}}}"#
                )
            })
            .collect::<Vec<_>>();
        let doc = format!(
            r#"{{"type":"FeatureCollection","features":[{}]}}"#,
            features.join(",")
        );

        let out = explode_data("features", &[&doc]);

        assert_eq!(out.len(), 3);
        out.iter().enumerate().for_each(|(i, data)| {
            let parsed: serde_json::Value = serde_json::from_str(data).unwrap();
            assert_eq!(parsed["properties"]["id"], i);
            assert_eq!(
                parsed["geometry"]["coordinates"].as_array().unwrap().len(),
                2
            );
        });
    }

    #[test]
    fn explode_emits_every_element_of_a_large_document_of_arrays_of_arrays() {
        let n = 5_000;
        let doc = format!(
            r#"{{"r":[{}]}}"#,
            (0..n)
                .map(|i| format!(r#"{{"i":{i},"c":[[{i}]]}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );

        let out = explode_data("r", &[&doc]);

        assert_eq!(out.len(), n);
        assert_eq!(
            out[n - 1],
            format!(r#"{{"c":[[{}]],"i":{}}}"#, n - 1, n - 1)
        );
    }

    /// Two documents and a third, concatenated, that between them split every kind of token: keys
    /// (one with a multi-byte character), escapes, literals, numbers, raw multi-byte characters,
    /// empty containers and the whitespace between tokens and between documents.
    const TRICKLE_INPUT: &str = concat!(
        r#"{"meta": {"name": "h\u00e9llo \"q\" \\ \ud83d\ude00", "raw": "héllo 😀 ü", "clé": "v","#,
        r#" "ok": true, "no": false, "nil": null, "n": -12.5e+3, "i": 42, "zero": 0, "empty": "","#,
        r#" "eo": {}, "ea": []},"#,
        "\n  \"records\": [{\"id\": 1, \"tags\": [\"a\", \"b\"], \"deep\": {\"x\": [1, [2, 3]]}},",
        "\t{\"id\": 2, \"tags\": [], \"deep\": {\"x\": []}}],\r\n",
        r#" "blob": {"k": [true, null, 1.5]}}"#,
        "\n",
        r#"{"meta":{"name":"second"},"records":[{"id":3,"tags":["c"],"deep":{"x":[4]}}],"blob":{"k":[]}}"#,
        r#"{"records":[]} "#,
    );

    fn trickle_configs() -> Vec<(&'static str, PathOperationConfig)> {
        vec![
            (
                "concrete identity, explode and bytes",
                wildcard_config(&[
                    ("meta", PathOperation::Identity, "*"),
                    ("records", PathOperation::Explode, "*"),
                    ("blob", PathOperation::Bytes, "*"),
                ]),
            ),
            (
                "wildcards descending past concrete rules",
                wildcard_config(&[
                    ("meta.*", PathOperation::Identity, "*"),
                    ("records.id", PathOperation::Identity, "*"),
                    ("records.tags", PathOperation::Explode, "*"),
                    ("records.deep.*", PathOperation::Identity, "*"),
                    ("blob", PathOperation::Drop, "*"),
                ]),
            ),
            (
                "a leaf wildcard emitting each top-level value whole",
                wildcard_config(&[("*", PathOperation::Identity, "*")]),
            ),
            (
                "bytes under a descending wildcard",
                wildcard_config(&[
                    ("*", PathOperation::Drop, "*"),
                    ("*.*", PathOperation::Bytes, "*"),
                ]),
            ),
        ]
    }

    fn trickle_options() -> [JsonPathDeserializerOptions; 2] {
        [
            JsonPathDeserializerOptions::default(),
            JsonPathDeserializerOptions {
                lossy: false,
                ..Default::default()
            },
        ]
    }

    /// The events one deserializer yields when fed `pieces` in turn, as frames.
    fn parse_pieces<'a>(
        config: &PathOperationConfig,
        options: &JsonPathDeserializerOptions,
        pieces: impl IntoIterator<Item = &'a [u8]>,
    ) -> Vec<(String, Value)> {
        let mut deserializer = JsonPathDeserializer::new(config, options);
        pieces
            .into_iter()
            .flat_map(|piece| {
                deserializer
                    .parse(Bytes::copy_from_slice(piece), LogNamespace::Vector)
                    .unwrap()
            })
            .map(|event| {
                let log = event.as_log();
                (
                    log["expr"].to_string_lossy().into_owned(),
                    log["data"].clone(),
                )
            })
            .collect()
    }

    #[test]
    fn trickle_input_parsed_whole_keeps_escapes_and_multibyte_characters() {
        let config = wildcard_config(&[("meta.*", PathOperation::Identity, "*")]);
        trickle_options().iter().for_each(|options| {
            let events = parse_pieces(&config, options, [TRICKLE_INPUT.as_bytes()]);
            assert_eq!(
                events[..3],
                [
                    ev("meta.name", Value::from("h\u{e9}llo \"q\" \\ 😀")),
                    ev("meta.raw", Value::from("héllo 😀 ü")),
                    ev("meta.clé", Value::from("v")),
                ],
                "lossy: {}",
                options.lossy
            );
        });
    }

    #[test]
    fn frames_of_any_size_yield_the_same_events_as_the_whole_input() {
        let input = TRICKLE_INPUT.as_bytes();
        trickle_configs().iter().for_each(|(name, config)| {
            trickle_options().iter().for_each(|options| {
                let whole = parse_pieces(config, options, [input]);
                assert!(!whole.is_empty(), "{name}");
                [1, 2, 3, 4, 5, 7, 13, 64].into_iter().for_each(|size| {
                    assert_eq!(
                        parse_pieces(config, options, input.chunks(size)),
                        whole,
                        "{name}, lossy: {}, frames of {size} bytes",
                        options.lossy
                    );
                });
            });
        });
    }

    #[test]
    fn input_split_in_two_anywhere_yields_the_same_events_as_the_whole_input() {
        let input = TRICKLE_INPUT.as_bytes();
        trickle_configs().iter().for_each(|(name, config)| {
            trickle_options().iter().for_each(|options| {
                let whole = parse_pieces(config, options, [input]);
                (0..=input.len()).for_each(|at| {
                    let (head, tail) = input.split_at(at);
                    assert_eq!(
                        parse_pieces(config, options, [head, tail]),
                        whole,
                        "{name}, lossy: {}, split at byte {at}",
                        options.lossy
                    );
                });
            });
        });
    }

    #[test]
    fn multibyte_character_split_across_frames_is_kept_whole() {
        let config = wildcard_config(&[("s", PathOperation::Identity, "*")]);
        let input = r#"{"s": "é😀"}"#.as_bytes();
        trickle_options().iter().for_each(|options| {
            (8..input.len() - 2).for_each(|at| {
                let (head, tail) = input.split_at(at);
                assert_eq!(
                    parse_pieces(&config, options, [head, tail]),
                    [ev("s", Value::from("é😀"))],
                    "lossy: {}, split at byte {at}",
                    options.lossy
                );
            });
        });
    }

    #[test]
    fn lossy_replaces_invalid_utf8_the_same_however_the_input_is_split() {
        let config = wildcard_config(&[("s", PathOperation::Identity, "*")]);
        let input: &[u8] = b"{\"s\": \"a\xc3b\xff\xe2\x82c\"}";
        let expected = [ev("s", Value::from("a\u{fffd}b\u{fffd}\u{fffd}c"))];
        let options = JsonPathDeserializerOptions::default();
        assert_eq!(parse_pieces(&config, &options, [input]), expected);
        (0..=input.len()).for_each(|at| {
            let (head, tail) = input.split_at(at);
            assert_eq!(
                parse_pieces(&config, &options, [head, tail]),
                expected,
                "split at byte {at}"
            );
        });
    }

    fn load_paths(keys: &[&str]) -> Result<crate::decoding::DeserializerConfig, toml::de::Error> {
        let paths: String = keys
            .iter()
            .map(|key| format!("[config.paths.'{key}']\nop = \"identity\"\n"))
            .collect();
        toml::from_str(&format!("codec = \"json_paths\"\n{paths}"))
    }

    #[test]
    fn escaped_dot_rule_matches_only_the_flat_key_containing_the_dot() {
        let config = wildcard_config(&[(r"@odata\u002enextLink", PathOperation::Identity, "*")]);
        let events = parse_all(
            &config,
            r#"{"@odata": {"nextLink": "nested"}, "@odata.nextLink": "flat"}"#,
        );
        assert_eq!(
            events,
            vec![ev(r"@odata\u002enextLink", Value::from("flat"))]
        );
    }

    #[test]
    fn escaped_dot_with_uppercase_hex_matches_the_flat_key() {
        let config = wildcard_config(&[(r"a\u002Eb", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"a.b": 1, "a": {"b": 2}}"#);
        assert_eq!(events, vec![ev(r"a\u002eb", Value::from(1))]);
    }

    #[test]
    fn unescaped_dot_rule_matches_only_nested_keys() {
        let config = wildcard_config(&[("a.b", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"a.b": 1, "a": {"b": 2}}"#);
        assert_eq!(events, vec![ev("a.b", Value::from(2))]);
    }

    #[test]
    fn escaped_wildcard_char_is_a_literal_key_not_the_wildcard() {
        let config = wildcard_config(&[(r"\u002a", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"*": 1, "x": 2}"#);
        assert_eq!(events, vec![ev("*", Value::from(1))]);
    }

    #[test]
    fn backslash_not_starting_a_valid_escape_stays_literal() {
        let config = wildcard_config(&[
            (r"a\b", PathOperation::Identity, "*"),
            (r"c\u12", PathOperation::Identity, "*"),
            (r"d\ud800", PathOperation::Identity, "*"),
            (r"e\u00é9", PathOperation::Identity, "*"),
            (r"f\u00pq", PathOperation::Identity, "*"),
        ]);
        let events = parse_all(
            &config,
            r#"{"a\\b": 1, "c\\u12": 2, "d\\ud800": 3, "e\\u00é9": 4, "f\\u00pq": 6, "ab": 5}"#,
        );
        assert_eq!(
            events,
            vec![
                ev(r"a\b", Value::from(1)),
                ev(r"c\u12", Value::from(2)),
                ev(r"d\ud800", Value::from(3)),
                ev(r"e\u00é9", Value::from(4)),
                ev(r"f\u00pq", Value::from(6)),
            ]
        );
    }

    #[test]
    fn literal_escape_text_in_a_key_is_expressible_and_renders_back_escaped() {
        let config = wildcard_config(&[(r"r\u005cu0041", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"r\\u0041": 1, "rA": 2}"#);
        assert_eq!(events, vec![ev(r"r\u005cu0041", Value::from(1))]);
    }

    #[test]
    fn wildcard_match_renders_dots_and_escape_like_backslashes_in_expr() {
        let config = wildcard_config(&[("*", PathOperation::Identity, "*")]);
        let events = parse_all(
            &config,
            r#"{"x.y": 1, "p\\q": 2, "r\\u0041": 3, "plain": 4}"#,
        );
        assert_eq!(
            events,
            vec![
                ev(r"x\u002ey", Value::from(1)),
                ev(r"p\q", Value::from(2)),
                ev(r"r\u005cu0041", Value::from(3)),
                ev("plain", Value::from(4)),
            ]
        );
    }

    #[test]
    fn rule_keys_with_backslashes_load_without_error() {
        assert!(load_paths(&[r"a\xb", r"a\", r"\u"]).is_ok());
    }

    #[test]
    fn escaped_and_unescaped_dot_keys_load_as_distinct_rules() {
        assert!(load_paths(&[r"a\u002eb", "a.b"]).is_ok());
    }

    #[test]
    fn keys_equal_after_unescaping_are_rejected_as_duplicates() {
        [[r".a\u002eb", r"a\u002eb"], [r"a\u002eb", r"a\u002Eb"]]
            .into_iter()
            .for_each(|keys| {
                let error = load_paths(&keys).unwrap_err().to_string();
                assert!(error.contains("duplicate path key"), "{keys:?}: {error}");
            });
    }

    #[test]
    fn expr_spelling_of_rule_keys_is_canonical() {
        [
            (r"@odata\u002enextLink", r"@odata\u002enextLink"),
            (r"@odata\u002EnextLink", r"@odata\u002enextLink"),
            (r"\u0061b", "ab"),
            (r"\u002a", "*"),
            ("*.x", "*.x"),
            (r"r\u005cu0041", r"r\u005cu0041"),
            (r"f\u00pq", r"f\u00pq"),
            (r"\u0061\u0062", "ab"),
            (r"x\\u002e", r"x\\u002e"),
        ]
        .into_iter()
        .for_each(|(key, want)| {
            assert_eq!(
                Segment::expr_spelling(&canonical_segments(key, "*"), "*"),
                want,
                "key {key:?}"
            );
        });
    }

    #[test]
    #[tracing_test::traced_test]
    fn rule_key_spelled_unlike_its_expr_is_logged_at_load() {
        load_paths(&[r"@odata\u002EnextLink"]).unwrap();
        assert!(logs_contain("spelled differently from the `expr`"));
        assert!(logs_contain(r"expr=@odata\u002enextLink"));
    }

    #[test]
    #[tracing_test::traced_test]
    fn canonical_rule_keys_are_not_logged_at_load() {
        load_paths(&[r"@odata\u002enextLink", ".a.b", "*.c"]).unwrap();
        assert!(!logs_contain("spelled differently from the `expr`"));
    }

    #[test]
    fn several_escapes_in_one_segment_decode_including_at_its_edges() {
        let config = wildcard_config(&[(r"\u0061\u0062", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"ab": 1, "a": {"b": 2}}"#);
        assert_eq!(events, vec![ev("ab", Value::from(1))]);
    }

    #[test]
    fn several_escaped_dots_make_one_flat_key() {
        let config = wildcard_config(&[(r"a\u002eb\u002ec", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"a.b.c": 1, "a": {"b": {"c": 2}}}"#);
        assert_eq!(events, vec![ev(r"a\u002eb\u002ec", Value::from(1))]);
    }

    #[test]
    fn escaped_dot_key_below_a_nested_segment() {
        let config = wildcard_config(&[(r"p.q\u002er", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"p": {"q.r": 1, "q": {"r": 2}}}"#);
        assert_eq!(events, vec![ev(r"p.q\u002er", Value::from(1))]);
    }

    #[test]
    fn literal_backslash_before_a_valid_escape_stays_and_the_escape_decodes() {
        let config = wildcard_config(&[(r"x\\u002e", PathOperation::Identity, "*")]);
        let events = parse_all(&config, r#"{"x\\.": 1, "x\\": {"": 2}}"#);
        assert_eq!(events, vec![ev(r"x\\u002e", Value::from(1))]);
    }
}
