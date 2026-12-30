//! A collection of support structures that are used in the process of decoding
//! bytes into events.

mod error;
pub mod format;
pub mod framing;

use crate::decoding::format::{VrlDeserializer, VrlDeserializerConfig, VrlDeserializerFactory};
use crate::internal_events::codecs::DecoderDeserializeError;
use bytes::{Bytes, BytesMut};
pub use error::StreamDecodingError;
pub use format::{
    ActionConfig, AppendConfig, AssembledDeserializer, AssembledDeserializerConfig,
    AssembledDeserializerFactory, AssemblerConfig, EmitConfig, FlushConfig, FlushMetadata,
    ForeachConfig, IfConfig, JsonValue, MergeConfig, ResetConfig,
};
pub use format::{
    BoxedDeserializer, BytesDeserializer, BytesDeserializerConfig, CsvDeserializer,
    CsvDeserializerConfig, CsvDeserializerOptions, GelfDeserializer, GelfDeserializerConfig,
    GelfDeserializerOptions, InfluxdbDeserializer, InfluxdbDeserializerConfig, JsonDeserializer,
    JsonDeserializerConfig, JsonDeserializerOptions, JsonPathDeserializer,
    JsonPathDeserializerConfig, JsonPathDeserializerFactory, JsonPathDeserializerOptions,
    NativeDeserializer, NativeDeserializerConfig, NativeJsonDeserializer,
    NativeJsonDeserializerConfig, NativeJsonDeserializerOptions, ProtobufDeserializer,
    ProtobufDeserializerConfig, ProtobufDeserializerFactory, ProtobufDeserializerOptions,
    StrataDeserializer, StrataDeserializerConfig, StrataDeserializerOptions,
};
#[cfg(feature = "syslog")]
pub use format::{SyslogDeserializer, SyslogDeserializerConfig, SyslogDeserializerOptions};
pub use framing::{
    BoxedFramer, BoxedFramingError, BytesDecoder, BytesDecoderConfig, CharacterDelimitedDecoder,
    CharacterDelimitedDecoderConfig, CharacterDelimitedDecoderOptions, ChunkedGelfDecoder,
    ChunkedGelfDecoderConfig, ChunkedGelfDecoderFactory, ChunkedGelfDecoderOptions, FramingError,
    LengthDelimitedDecoder, LengthDelimitedDecoderConfig, NetflowDecoder, NetflowDecoderConfig,
    NetflowDecoderFactory, NetflowDecoderOptions, NewlineDelimitedDecoder,
    NewlineDelimitedDecoderConfig, NewlineDelimitedDecoderOptions, OctetCountingDecoder,
    OctetCountingDecoderConfig, OctetCountingDecoderOptions, StrataSnappyDecoder,
    StrataSnappyDecoderConfig, StrataSnappyDecoderOptions,
};
use smallvec::SmallVec;
use std::fmt::Debug;
use std::net::IpAddr;
use vector_common::limits::{FramingLimits, OperationalLimits};
use vector_config::configurable_component;
use vector_core::{
    config::{DataType, LogNamespace},
    emit,
    event::Event,
    schema,
};

use self::format::{
    AvroDeserializer, AvroDeserializerConfig, AvroDeserializerFactory, AvroDeserializerOptions,
};

/// An error that occurred while decoding structured events from a byte stream /
/// byte messages.
#[derive(Debug)]
pub enum Error {
    /// The error occurred while producing byte frames from the byte stream /
    /// byte messages.
    FramingError(BoxedFramingError),
    /// The error occurred while parsing structured events from a byte frame.
    ParsingError(vector_common::Error),
    /// Parsing failed in a way the deserializer was configured not to resume from.
    FatalParsingError(vector_common::Error),
}

/// Wraps a deserializer error that should end the stream rather than only fail its frame.
#[derive(Debug)]
pub struct NonResumable(pub vector_common::Error);

impl std::fmt::Display for NonResumable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for NonResumable {}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FramingError(error) => write!(formatter, "FramingError({})", error),
            Self::ParsingError(error) => write!(formatter, "ParsingError({})", error),
            Self::FatalParsingError(error) => write!(formatter, "FatalParsingError({})", error),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::FramingError(Box::new(error))
    }
}

impl StreamDecodingError for Error {
    fn can_continue(&self) -> bool {
        match self {
            Self::FramingError(error) => error.can_continue(),
            Self::ParsingError(_) => true,
            Self::FatalParsingError(_) => false,
        }
    }
}

/// Framing configuration.
///
/// Framing handles how events are separated when encoded in a raw byte form, where each event is
/// a frame that must be prefixed, or delimited, in a way that marks where an event begins and
/// ends within the byte stream.
#[configurable_component]
#[derive(Clone, Debug, PartialEq, Eq)]
#[serde(tag = "method", rename_all = "snake_case")]
#[configurable(metadata(docs::enum_tag_description = "The framing method."))]
pub enum FramingConfig {
    /// Byte frames are passed through as-is according to the underlying I/O boundaries (for example, split between messages or stream segments).
    Bytes(BytesDecoderConfig),

    /// Byte frames which are delimited by a chosen character.
    CharacterDelimited(CharacterDelimitedDecoderConfig),

    /// Byte frames for netflow.
    Netflow {
        /// Options for the netflow decoder.
        netflow_decoder: NetflowDecoderOptions,
    },

    /// Byte frames which are prefixed by an unsigned big-endian 32-bit integer indicating the length.
    LengthDelimited(LengthDelimitedDecoderConfig),

    /// Byte frames which are delimited by a newline character.
    NewlineDelimited(NewlineDelimitedDecoderConfig),

    /// Byte frames according to the [octet counting][octet_counting] format.
    ///
    /// [octet_counting]: https://tools.ietf.org/html/rfc6587#section-3.4.1
    OctetCounting(OctetCountingDecoderConfig),

    /// Byte frames which are chunked GELF messages.
    ///
    /// [chunked_gelf]: https://go2docs.graylog.org/current/getting_in_log_data/gelf.html
    ChunkedGelf(ChunkedGelfDecoderConfig),

    /// Byte frames for Palo Alto Strata logs with snappy compression.
    ///
    /// Handles the Strata log format where each record has a header line followed by
    /// snappy-compressed payload data.
    StrataSnappy(StrataSnappyDecoderConfig),
}

impl From<BytesDecoderConfig> for FramingConfig {
    fn from(config: BytesDecoderConfig) -> Self {
        Self::Bytes(config)
    }
}

impl From<CharacterDelimitedDecoderConfig> for FramingConfig {
    fn from(config: CharacterDelimitedDecoderConfig) -> Self {
        Self::CharacterDelimited(config)
    }
}

impl From<LengthDelimitedDecoderConfig> for FramingConfig {
    fn from(config: LengthDelimitedDecoderConfig) -> Self {
        Self::LengthDelimited(config)
    }
}

impl From<NewlineDelimitedDecoderConfig> for FramingConfig {
    fn from(config: NewlineDelimitedDecoderConfig) -> Self {
        Self::NewlineDelimited(config)
    }
}

impl From<OctetCountingDecoderConfig> for FramingConfig {
    fn from(config: OctetCountingDecoderConfig) -> Self {
        Self::OctetCounting(config)
    }
}

impl From<ChunkedGelfDecoderConfig> for FramingConfig {
    fn from(config: ChunkedGelfDecoderConfig) -> Self {
        Self::ChunkedGelf(config)
    }
}

impl From<NetflowDecoderConfig> for FramingConfig {
    fn from(config: NetflowDecoderConfig) -> Self {
        Self::Netflow {
            netflow_decoder: config.netflow_decoder_options,
        }
    }
}

impl From<StrataSnappyDecoderConfig> for FramingConfig {
    fn from(config: StrataSnappyDecoderConfig) -> Self {
        Self::StrataSnappy(config)
    }
}

impl FramingConfig {
    /// Whether frames can end anywhere in the input, rather than at a boundary the input
    /// defines (a line, a delimiter, a length prefix, the end of a message).
    pub const fn emits_partial_frames(&self) -> bool {
        match self {
            FramingConfig::Bytes(config) => config.bytes.emits_partial_frames(),
            _ => false,
        }
    }

    /// Build the `FramerFactory` from this configuration.
    ///
    /// `limits` is only consumed by framers that decompress (currently `chunked_gelf`) or buffer
    /// an incomplete frame (`character_delimited`, `newline_delimited`); it is threaded through
    /// here so no framer has to reach for process state.
    pub fn build(&self, limits: OperationalLimits) -> FramerFactory {
        match self {
            FramingConfig::Bytes(config) => FramerFactory::Bytes(config.clone()),
            FramingConfig::CharacterDelimited(config) => {
                FramerFactory::CharacterDelimited(config.clone(), limits.framing)
            }
            FramingConfig::LengthDelimited(config) => {
                FramerFactory::LengthDelimited(config.clone())
            }
            FramingConfig::Netflow { netflow_decoder } => FramerFactory::Netflow(
                NetflowDecoderConfig {
                    netflow_decoder_options: netflow_decoder.clone(),
                }
                .build(),
            ),
            FramingConfig::NewlineDelimited(config) => {
                FramerFactory::NewlineDelimited(config.clone(), limits.framing)
            }
            FramingConfig::OctetCounting(config) => {
                FramerFactory::OctetCounting(config.clone(), limits.framing)
            }
            FramingConfig::ChunkedGelf(config) => {
                FramerFactory::ChunkedGelf(config.build(limits.compression))
            }
            FramingConfig::StrataSnappy(config) => FramerFactory::StrataSnappy(config.clone()),
        }
    }
}

/// Builds a `Framer` for each unit of input (a connection, a datagram, a message), holding any state
/// that every unit built from the same configuration must share.
#[derive(Debug, Clone)]
pub enum FramerFactory {
    /// Builds a `BytesDecoder`.
    Bytes(BytesDecoderConfig),
    /// Builds a `CharacterDelimitedDecoder`.
    CharacterDelimited(CharacterDelimitedDecoderConfig, FramingLimits),
    /// Builds a `LengthDelimitedDecoder`.
    LengthDelimited(LengthDelimitedDecoderConfig),
    /// Builds a `NewlineDelimitedDecoder`.
    NewlineDelimited(NewlineDelimitedDecoderConfig, FramingLimits),
    /// Builds an `OctetCountingDecoder`.
    OctetCounting(OctetCountingDecoderConfig, FramingLimits),
    /// Builds a `NetflowDecoder` sharing the factory's template cache.
    Netflow(NetflowDecoderFactory),
    /// Builds a `ChunkedGelfDecoder` sharing the factory's partially received messages.
    ChunkedGelf(ChunkedGelfDecoderFactory),
    /// Builds a `StrataSnappyDecoder`.
    StrataSnappy(StrataSnappyDecoderConfig),
}

impl FramerFactory {
    /// Builds a `Framer` for a unit received from `peer`, or for a unit with no peer identity.
    pub(crate) fn build(&self, peer: Option<IpAddr>) -> Framer {
        match self {
            FramerFactory::Bytes(config) => Framer::Bytes(config.build()),
            FramerFactory::CharacterDelimited(config, limits) => {
                Framer::CharacterDelimited(config.build(*limits))
            }
            FramerFactory::LengthDelimited(config) => Framer::LengthDelimited(config.build()),
            FramerFactory::NewlineDelimited(config, limits) => {
                Framer::NewlineDelimited(config.build(*limits))
            }
            FramerFactory::OctetCounting(config, limits) => {
                Framer::OctetCounting(config.build(*limits))
            }
            FramerFactory::Netflow(factory) => Framer::Netflow(factory.build(peer)),
            FramerFactory::ChunkedGelf(factory) => Framer::ChunkedGelf(factory.build()),
            FramerFactory::StrataSnappy(config) => Framer::StrataSnappy(config.build()),
        }
    }
}

/// Produce byte frames from a byte stream / byte message.
#[derive(Debug)]
pub enum Framer {
    /// Uses a `BytesDecoder` for framing.
    Bytes(BytesDecoder),
    /// Uses a `CharacterDelimitedDecoder` for framing.
    CharacterDelimited(CharacterDelimitedDecoder),
    /// Uses a `LengthDelimitedDecoder` for framing.
    LengthDelimited(LengthDelimitedDecoder),
    /// Uses a `NewlineDelimitedDecoder` for framing.
    NewlineDelimited(NewlineDelimitedDecoder),
    /// Uses a `OctetCountingDecoder` for framing.
    OctetCounting(OctetCountingDecoder),
    /// Uses a `NetflowDecoder` for framing.
    Netflow(NetflowDecoder),
    /// Uses an opaque `Framer` implementation for framing.
    Boxed(BoxedFramer),
    /// Uses a `ChunkedGelfDecoder` for framing.
    ChunkedGelf(ChunkedGelfDecoder),
    /// Uses a `StrataSnappyDecoder` for framing.
    StrataSnappy(StrataSnappyDecoder),
}

impl tokio_util::codec::Decoder for Framer {
    type Item = Bytes;
    type Error = BoxedFramingError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self {
            Framer::Bytes(framer) => framer.decode(src),
            Framer::CharacterDelimited(framer) => framer.decode(src),
            Framer::LengthDelimited(framer) => framer.decode(src),
            Framer::NewlineDelimited(framer) => framer.decode(src),
            Framer::OctetCounting(framer) => framer.decode(src),
            Framer::Netflow(framer) => framer.decode(src),
            Framer::Boxed(framer) => framer.decode(src),
            Framer::ChunkedGelf(framer) => framer.decode(src),
            Framer::StrataSnappy(framer) => framer.decode(src),
        }
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self {
            Framer::Bytes(framer) => framer.decode_eof(src),
            Framer::CharacterDelimited(framer) => framer.decode_eof(src),
            Framer::LengthDelimited(framer) => framer.decode_eof(src),
            Framer::NewlineDelimited(framer) => framer.decode_eof(src),
            Framer::OctetCounting(framer) => framer.decode_eof(src),
            Framer::Netflow(framer) => framer.decode(src),
            Framer::Boxed(framer) => framer.decode_eof(src),
            Framer::ChunkedGelf(framer) => framer.decode_eof(src),
            Framer::StrataSnappy(framer) => framer.decode_eof(src),
        }
    }
}

/// Deserializer configuration.
#[configurable_component]
#[derive(Clone, Debug, PartialEq, Eq)]
#[serde(tag = "codec", rename_all = "snake_case")]
#[configurable(description = "Configures how events are decoded from raw bytes.")]
#[configurable(metadata(docs::enum_tag_description = "The codec to use for decoding events."))]
pub enum DeserializerConfig {
    /// Uses the raw bytes as-is.
    Bytes,

    /// Decodes the raw bytes as CSV data.
    ///
    /// Uses csv-core's zero-alloc DFA parser which handles quoted fields
    /// with embedded newlines and supports streaming partial data.
    Csv(CsvDeserializerConfig),

    /// Decodes the raw bytes as [JSON][json].
    ///
    /// [json]: https://www.json.org/
    Json(JsonDeserializerConfig),

    /// Decodes the raw bytes as [protobuf][protobuf].
    ///
    /// [protobuf]: https://protobuf.dev/
    Protobuf(ProtobufDeserializerConfig),

    #[cfg(feature = "syslog")]
    /// Decodes the raw bytes as a Syslog message.
    ///
    /// Decodes either as the [RFC 3164][rfc3164]-style format ("old" style) or the
    /// [RFC 5424][rfc5424]-style format ("new" style, includes structured data).
    ///
    /// [rfc3164]: https://www.ietf.org/rfc/rfc3164.txt
    /// [rfc5424]: https://www.ietf.org/rfc/rfc5424.txt
    Syslog(SyslogDeserializerConfig),

    /// Decodes the raw bytes as [native Protocol Buffers format][vector_native_protobuf].
    ///
    /// This codec is **[experimental][experimental]**.
    ///
    /// [vector_native_protobuf]: https://github.com/vectordotdev/vector/blob/master/lib/vector-core/proto/event.proto
    /// [experimental]: https://vector.dev/highlights/2022-03-31-native-event-codecs
    Native,

    /// Decodes the raw bytes as [native JSON format][vector_native_json].
    ///
    /// This codec is **[experimental][experimental]**.
    ///
    /// [vector_native_json]: https://github.com/vectordotdev/vector/blob/master/lib/codecs/tests/data/native_encoding/schema.cue
    /// [experimental]: https://vector.dev/highlights/2022-03-31-native-event-codecs
    NativeJson(NativeJsonDeserializerConfig),

    /// Decodes the raw bytes as a [GELF][gelf] message.
    ///
    /// This codec is experimental for the following reason:
    ///
    /// The GELF specification is more strict than the actual Graylog receiver.
    /// Vector's decoder currently adheres more strictly to the GELF spec, with
    /// the exception that some characters such as `@`  are allowed in field names.
    ///
    /// Other GELF codecs such as Loki's, use a [Go SDK][implementation] that is maintained
    /// by Graylog, and is much more relaxed than the GELF spec.
    ///
    /// Going forward, Vector will use that [Go SDK][implementation] as the reference implementation, which means
    /// the codec may continue to relax the enforcement of specification.
    ///
    /// [gelf]: https://docs.graylog.org/docs/gelf
    /// [implementation]: https://github.com/Graylog2/go-gelf/blob/v2/gelf/reader.go
    Gelf(GelfDeserializerConfig),

    /// Decodes the raw bytes as an [Influxdb Line Protocol][influxdb] message.
    ///
    /// [influxdb]: https://docs.influxdata.com/influxdb/cloud/reference/syntax/line-protocol
    Influxdb(InfluxdbDeserializerConfig),

    /// Decodes the raw bytes as as an [Apache Avro][apache_avro] message.
    ///
    /// [apache_avro]: https://avro.apache.org/
    Avro {
        /// Apache Avro-specific encoder options.
        avro: AvroDeserializerOptions,
    },

    /// Decodes JSON with JSONPath-based extraction and array explosion.
    ///
    /// Allows selective extraction of fields from JSON documents using JSONPath expressions,
    /// with support for exploding arrays into individual events.
    JsonPaths(JsonPathDeserializerConfig),

    /// Decodes the raw bytes as a string and passes them as input to a [VRL][vrl] program.
    ///
    /// [vrl]: https://vector.dev/docs/reference/vrl
    Vrl(VrlDeserializerConfig),

    /// Decodes Palo Alto Strata log format with header metadata enrichment.
    ///
    /// This codec is designed for Palo Alto Strata Logging Service logs that are
    /// compressed with snappy. It automatically extracts S3 metadata from the header
    /// and enriches each log event.
    Strata(StrataDeserializerConfig),

    /// Decodes with an inner codec, then rewrites, re-arranges and fans out its events with a
    /// program of actions that can carry values from one event to the next.
    Assembled(AssembledDeserializerConfig),
}

impl From<BytesDeserializerConfig> for DeserializerConfig {
    fn from(_: BytesDeserializerConfig) -> Self {
        Self::Bytes
    }
}

impl From<JsonDeserializerConfig> for DeserializerConfig {
    fn from(config: JsonDeserializerConfig) -> Self {
        Self::Json(config)
    }
}

#[cfg(feature = "syslog")]
impl From<SyslogDeserializerConfig> for DeserializerConfig {
    fn from(config: SyslogDeserializerConfig) -> Self {
        Self::Syslog(config)
    }
}

impl From<GelfDeserializerConfig> for DeserializerConfig {
    fn from(config: GelfDeserializerConfig) -> Self {
        Self::Gelf(config)
    }
}

impl From<NativeDeserializerConfig> for DeserializerConfig {
    fn from(_: NativeDeserializerConfig) -> Self {
        Self::Native
    }
}

impl From<NativeJsonDeserializerConfig> for DeserializerConfig {
    fn from(config: NativeJsonDeserializerConfig) -> Self {
        Self::NativeJson(config)
    }
}

impl From<InfluxdbDeserializerConfig> for DeserializerConfig {
    fn from(config: InfluxdbDeserializerConfig) -> Self {
        Self::Influxdb(config)
    }
}

impl From<JsonPathDeserializerConfig> for DeserializerConfig {
    fn from(config: JsonPathDeserializerConfig) -> Self {
        Self::JsonPaths(config)
    }
}

impl From<StrataDeserializerConfig> for DeserializerConfig {
    fn from(config: StrataDeserializerConfig) -> Self {
        Self::Strata(config)
    }
}

impl DeserializerConfig {
    /// Build the `DeserializerFactory` from this configuration, doing all fallible and expensive
    /// preparation (compiling VRL, loading descriptors, parsing schemas) once. `limits` bound
    /// deserializers that buffer state across frames. `envp` are the environment variables
    /// VRL may read.
    pub fn build(
        &self,
        limits: OperationalLimits,
        envp: Option<&vector_core::config::EnvNamePattern>,
    ) -> vector_common::Result<DeserializerFactory> {
        Ok(match self {
            DeserializerConfig::Avro { avro } => DeserializerFactory::Avro(
                AvroDeserializerConfig {
                    avro_options: avro.clone(),
                }
                .build(),
            ),
            DeserializerConfig::Bytes => DeserializerFactory::Bytes,
            DeserializerConfig::Csv(config) => DeserializerFactory::Csv(config.clone()),
            DeserializerConfig::Json(config) => DeserializerFactory::Json(config.clone()),
            DeserializerConfig::Protobuf(config) => DeserializerFactory::Protobuf(config.build()?),
            #[cfg(feature = "syslog")]
            DeserializerConfig::Syslog(config) => DeserializerFactory::Syslog(config.clone()),
            DeserializerConfig::Native => DeserializerFactory::Native,
            DeserializerConfig::NativeJson(config) => {
                DeserializerFactory::NativeJson(config.clone())
            }
            DeserializerConfig::Gelf(config) => DeserializerFactory::Gelf(config.clone()),
            DeserializerConfig::Influxdb(config) => DeserializerFactory::Influxdb(config.clone()),
            DeserializerConfig::JsonPaths(config) => DeserializerFactory::JsonPaths(config.build()),
            DeserializerConfig::Vrl(config) => DeserializerFactory::Vrl(config.build(envp)?),
            DeserializerConfig::Strata(config) => DeserializerFactory::Strata(config.clone()),
            DeserializerConfig::Assembled(config) => {
                DeserializerFactory::Assembled(config.build(limits, envp)?)
            }
        })
    }

    /// Return an appropriate default framer for the given deserializer
    pub fn default_stream_framing(&self) -> FramingConfig {
        match self {
            DeserializerConfig::Avro { .. } => FramingConfig::Bytes(BytesDecoderConfig::new()),
            DeserializerConfig::Csv(_) => FramingConfig::Bytes(BytesDecoderConfig::new()),
            DeserializerConfig::Native => FramingConfig::LengthDelimited(Default::default()),
            DeserializerConfig::Bytes
            | DeserializerConfig::Json(_)
            | DeserializerConfig::JsonPaths(_)
            | DeserializerConfig::Influxdb(_)
            | DeserializerConfig::NativeJson(_) => {
                FramingConfig::NewlineDelimited(Default::default())
            }
            DeserializerConfig::Protobuf(_) => FramingConfig::Bytes(BytesDecoderConfig::new()),
            #[cfg(feature = "syslog")]
            DeserializerConfig::Syslog(_) => FramingConfig::NewlineDelimited(Default::default()),
            DeserializerConfig::Vrl(_) => FramingConfig::Bytes(BytesDecoderConfig::new()),
            DeserializerConfig::Gelf(_) => {
                FramingConfig::CharacterDelimited(CharacterDelimitedDecoderConfig::new(0))
            }
            DeserializerConfig::Strata(_) => FramingConfig::StrataSnappy(Default::default()),
            DeserializerConfig::Assembled(config) => config.deserializer.default_stream_framing(),
        }
    }

    /// Returns an appropriate default framing config for the given deserializer with message based inputs.
    pub fn default_message_based_framing(&self) -> FramingConfig {
        match self {
            DeserializerConfig::Gelf(_) => FramingConfig::ChunkedGelf(Default::default()),
            DeserializerConfig::Strata(_) => FramingConfig::Bytes(BytesDecoderConfig::new()),
            DeserializerConfig::Assembled(config) => config.deserializer.default_message_based_framing(),
            _ => FramingConfig::Bytes(BytesDecoderConfig::new()),
        }
    }

    /// Return the type of event build by this deserializer.
    pub fn output_type(&self) -> DataType {
        match self {
            DeserializerConfig::Avro { avro } => AvroDeserializerConfig {
                avro_options: avro.clone(),
            }
            .output_type(),
            DeserializerConfig::Bytes => BytesDeserializerConfig.output_type(),
            DeserializerConfig::Csv(config) => config.output_type(),
            DeserializerConfig::Json(config) => config.output_type(),
            DeserializerConfig::JsonPaths(config) => config.output_type(),
            DeserializerConfig::Protobuf(config) => config.output_type(),
            #[cfg(feature = "syslog")]
            DeserializerConfig::Syslog(config) => config.output_type(),
            DeserializerConfig::Native => NativeDeserializerConfig.output_type(),
            DeserializerConfig::NativeJson(config) => config.output_type(),
            DeserializerConfig::Gelf(config) => config.output_type(),
            DeserializerConfig::Vrl(config) => config.output_type(),
            DeserializerConfig::Influxdb(config) => config.output_type(),
            DeserializerConfig::Strata(config) => config.output_type(),
            DeserializerConfig::Assembled(config) => config.output_type(),
        }
    }

    /// The schema produced by the deserializer.
    pub fn schema_definition(&self, log_namespace: LogNamespace) -> schema::Definition {
        match self {
            DeserializerConfig::Avro { avro } => AvroDeserializerConfig {
                avro_options: avro.clone(),
            }
            .schema_definition(log_namespace),
            DeserializerConfig::Bytes => BytesDeserializerConfig.schema_definition(log_namespace),
            DeserializerConfig::Csv(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Json(config) => config.schema_definition(log_namespace),
            DeserializerConfig::JsonPaths(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Protobuf(config) => config.schema_definition(log_namespace),
            #[cfg(feature = "syslog")]
            DeserializerConfig::Syslog(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Native => NativeDeserializerConfig.schema_definition(log_namespace),
            DeserializerConfig::NativeJson(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Gelf(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Influxdb(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Vrl(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Strata(config) => config.schema_definition(log_namespace),
            DeserializerConfig::Assembled(config) => config.schema_definition(log_namespace),
        }
    }

    /// Get the HTTP content type.
    pub fn content_type(&self, framer: &FramingConfig) -> &'static str {
        match (&self, framer) {
            (DeserializerConfig::Assembled(config), framer) => config.deserializer.content_type(framer),
            (
                DeserializerConfig::Json(_) | DeserializerConfig::NativeJson(_),
                FramingConfig::NewlineDelimited(_),
            ) => "application/x-ndjson",
            (
                DeserializerConfig::Gelf(_)
                | DeserializerConfig::Json(_)
                | DeserializerConfig::NativeJson(_),
                FramingConfig::CharacterDelimited(CharacterDelimitedDecoderConfig {
                    character_delimited:
                        CharacterDelimitedDecoderOptions {
                            delimiter: b',',
                            max_length: Some(usize::MAX),
                        },
                }),
            ) => "application/json",
            (DeserializerConfig::Native, _) | (DeserializerConfig::Avro { .. }, _) => {
                "application/octet-stream"
            }
            (DeserializerConfig::Protobuf(_), _) => "application/octet-stream",
            (
                DeserializerConfig::Json(_)
                | DeserializerConfig::JsonPaths(_)
                | DeserializerConfig::NativeJson(_)
                | DeserializerConfig::Bytes
                | DeserializerConfig::Gelf(_)
                | DeserializerConfig::Influxdb(_)
                | DeserializerConfig::Vrl(_)
                | DeserializerConfig::Strata(_),
                _,
            ) => "text/plain",
            (DeserializerConfig::Csv(_), _) => "text/csv",
            #[cfg(feature = "syslog")]
            (DeserializerConfig::Syslog(_), _) => "text/plain",
        }
    }
}

/// Builds a `Deserializer` for each unit of input, holding the parts that are expensive to prepare
/// (a compiled VRL program, a loaded protobuf descriptor, a parsed Avro schema) once.
#[derive(Debug, Clone)]
pub enum DeserializerFactory {
    /// Builds an `AvroDeserializer`.
    Avro(AvroDeserializerFactory),
    /// Builds a `BytesDeserializer`.
    Bytes,
    /// Builds a `CsvDeserializer`.
    Csv(CsvDeserializerConfig),
    /// Builds a `JsonDeserializer`.
    Json(JsonDeserializerConfig),
    /// Builds a `JsonPathDeserializer`.
    JsonPaths(JsonPathDeserializerFactory),
    /// Builds a `ProtobufDeserializer`.
    Protobuf(ProtobufDeserializerFactory),
    /// Builds a `SyslogDeserializer`.
    #[cfg(feature = "syslog")]
    Syslog(SyslogDeserializerConfig),
    /// Builds a `NativeDeserializer`.
    Native,
    /// Builds a `NativeJsonDeserializer`.
    NativeJson(NativeJsonDeserializerConfig),
    /// Builds a `GelfDeserializer`.
    Gelf(GelfDeserializerConfig),
    /// Builds an `InfluxdbDeserializer`.
    Influxdb(InfluxdbDeserializerConfig),
    /// Builds a `VrlDeserializer`.
    Vrl(VrlDeserializerFactory),
    /// Builds a `StrataDeserializer`.
    Strata(StrataDeserializerConfig),
    /// Builds an `AssembledDeserializer`.
    Assembled(AssembledDeserializerFactory),
}

impl DeserializerFactory {
    /// Builds a `Deserializer` with no state from any other unit.
    pub fn build(&self) -> Deserializer {
        match self {
            DeserializerFactory::Avro(factory) => Deserializer::Avro(factory.build()),
            DeserializerFactory::Bytes => Deserializer::Bytes(BytesDeserializerConfig.build()),
            DeserializerFactory::Csv(config) => Deserializer::Csv(config.build()),
            DeserializerFactory::Json(config) => Deserializer::Json(config.build()),
            DeserializerFactory::JsonPaths(factory) => Deserializer::JsonPaths(factory.build()),
            DeserializerFactory::Protobuf(factory) => Deserializer::Protobuf(factory.build()),
            #[cfg(feature = "syslog")]
            DeserializerFactory::Syslog(config) => Deserializer::Syslog(config.build()),
            DeserializerFactory::Native => Deserializer::Native(NativeDeserializerConfig.build()),
            DeserializerFactory::NativeJson(config) => Deserializer::NativeJson(config.build()),
            DeserializerFactory::Gelf(config) => Deserializer::Gelf(config.build()),
            DeserializerFactory::Influxdb(config) => Deserializer::Influxdb(config.build()),
            DeserializerFactory::Vrl(factory) => Deserializer::Vrl(factory.build()),
            DeserializerFactory::Strata(config) => Deserializer::Strata(config.build()),
            DeserializerFactory::Assembled(factory) => Deserializer::Assembled(factory.build()),
        }
    }
}

/// Parse structured events from bytes.
pub enum Deserializer {
    /// Uses a `AvroDeserializer` for deserialization.
    Avro(AvroDeserializer),
    /// Uses a `BytesDeserializer` for deserialization.
    Bytes(BytesDeserializer),
    /// Uses a `CsvDeserializer` for deserialization.
    Csv(CsvDeserializer),
    /// Uses a `JsonDeserializer` for deserialization.
    Json(JsonDeserializer),
    /// Uses a `JsonPathDeserializer` for deserialization.
    JsonPaths(JsonPathDeserializer),
    /// Uses a `ProtobufDeserializer` for deserialization.
    Protobuf(ProtobufDeserializer),
    #[cfg(feature = "syslog")]
    /// Uses a `SyslogDeserializer` for deserialization.
    Syslog(SyslogDeserializer),
    /// Uses a `NativeDeserializer` for deserialization.
    Native(NativeDeserializer),
    /// Uses a `NativeDeserializer` for deserialization.
    NativeJson(NativeJsonDeserializer),
    /// Uses an opaque `Deserializer` implementation for deserialization.
    Boxed(BoxedDeserializer),
    /// Uses a `GelfDeserializer` for deserialization.
    Gelf(GelfDeserializer),
    /// Uses a `InfluxdbDeserializer` for deserialization.
    Influxdb(InfluxdbDeserializer),
    /// Uses a `VrlDeserializer` for deserialization.
    Vrl(VrlDeserializer),
    /// Uses a `StrataDeserializer` for deserialization.
    Strata(StrataDeserializer),
    /// Uses an `AssembledDeserializer` for deserialization.
    Assembled(AssembledDeserializer),
}

impl Deserializer {
    /// Parses a frame into structured events and the frame's byte length, emitting a
    /// `DecoderDeserializeError` if it fails.
    pub fn parse_frame(
        &mut self,
        frame: Bytes,
        log_namespace: LogNamespace,
    ) -> Result<(SmallVec<[Event; 1]>, usize), Error> {
        let byte_size = frame.len();
        format::Deserializer::parse(self, frame, log_namespace)
            .map(|events| (events, byte_size))
            .map_err(Self::parsing_error)
    }

    /// Ends the unit of input, returning any events the deserializer still held for it, and
    /// emitting a `DecoderDeserializeError` if that fails.
    pub fn flush_unit(
        &mut self,
        log_namespace: LogNamespace,
    ) -> Result<SmallVec<[Event; 1]>, Error> {
        format::Deserializer::flush(self, log_namespace).map_err(Self::parsing_error)
    }

    fn parsing_error(error: vector_common::Error) -> Error {
        emit!(DecoderDeserializeError { error: &error });
        if error.is::<NonResumable>() {
            Error::FatalParsingError(error)
        } else {
            Error::ParsingError(error)
        }
    }
}

impl format::Deserializer for Deserializer {
    fn parse(
        &mut self,
        bytes: Bytes,
        log_namespace: LogNamespace,
    ) -> vector_common::Result<SmallVec<[Event; 1]>> {
        match self {
            Deserializer::Avro(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Bytes(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Csv(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Json(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::JsonPaths(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Protobuf(deserializer) => deserializer.parse(bytes, log_namespace),
            #[cfg(feature = "syslog")]
            Deserializer::Syslog(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Native(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::NativeJson(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Boxed(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Gelf(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Influxdb(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Vrl(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Strata(deserializer) => deserializer.parse(bytes, log_namespace),
            Deserializer::Assembled(deserializer) => deserializer.parse(bytes, log_namespace),
        }
    }

    fn flush(
        &mut self,
        log_namespace: LogNamespace,
    ) -> vector_common::Result<SmallVec<[Event; 1]>> {
        match self {
            Deserializer::Assembled(deserializer) => deserializer.flush(log_namespace),
            Deserializer::Boxed(deserializer) => deserializer.flush(log_namespace),
            _ => Ok(SmallVec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gelf_stream_default_framing_is_null_delimited() {
        let deserializer_config = DeserializerConfig::from(GelfDeserializerConfig::default());
        let framing_config = deserializer_config.default_stream_framing();
        assert!(matches!(
            framing_config,
            FramingConfig::CharacterDelimited(CharacterDelimitedDecoderConfig {
                character_delimited: CharacterDelimitedDecoderOptions {
                    delimiter: 0,
                    max_length: None,
                }
            })
        ));
    }
}
