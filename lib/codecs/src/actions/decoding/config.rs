use crate::decoding::{DeserializerConfig, FramingConfig};
use serde::{Deserialize, Serialize};
use vector_common::limits::OperationalLimits;
use vector_core::config::{EnvNamePattern, LogNamespace};

use super::{DecoderFactory, Scope};

/// Config used to build a `Decoder`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DecodingConfig {
    /// The framing config.
    framing: FramingConfig,
    /// The decoding config.
    decoding: DeserializerConfig,
    /// The namespace used when decoding.
    log_namespace: LogNamespace,
    /// Limits applied by framers that decompress or buffer an incomplete frame.
    #[serde(default, skip)]
    operational_limits: OperationalLimits,
}

impl DecodingConfig {
    /// Creates a new `DecodingConfig`.
    ///
    /// `operational_limits` are the limits framers run under. Take them from the component's
    /// context (`cx.globals.ops_limits`) so the deployment controls the caps.
    pub fn new(
        framing: FramingConfig,
        decoding: DeserializerConfig,
        log_namespace: LogNamespace,
        operational_limits: OperationalLimits,
    ) -> Self {
        Self {
            framing,
            decoding,
            log_namespace,
            operational_limits,
        }
    }

    /// Get the decoding configuration.
    pub const fn config(&self) -> &DeserializerConfig {
        &self.decoding
    }

    /// Get the framing configuration.
    pub const fn framing(&self) -> &FramingConfig {
        &self.framing
    }

    /// Builds a `DecoderFactory` from the provided configuration.
    ///
    /// `envp` matches the environment variables a VRL decoder may read. It is not part of the
    /// config, so that only whoever starts the process can set it.
    pub fn build<S: Scope>(
        &self,
        envp: Option<&EnvNamePattern>,
    ) -> vector_common::Result<DecoderFactory<S>> {
        Ok(DecoderFactory::new(
            self.framing.build(self.operational_limits),
            self.decoding.build(self.operational_limits, envp)?,
            self.log_namespace,
        ))
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;
    use tokio_util::codec::Decoder as _;
    use vector_common::limits::{FramingLimits, OperationalLimits};
    use vector_core::config::LogNamespace;

    use super::DecodingConfig;
    use crate::decoding::{
        format::{VrlDeserializerConfig, VrlDeserializerOptions},
        DeserializerConfig, FramingConfig, NewlineDelimitedDecoderConfig,
    };

    fn newline_decoder_capped_at(max_frame_length_bytes: usize) -> super::super::Decoder {
        let limits = OperationalLimits {
            framing: FramingLimits::new(max_frame_length_bytes),
            ..Default::default()
        };
        DecodingConfig::new(
            FramingConfig::NewlineDelimited(NewlineDelimitedDecoderConfig::new()),
            DeserializerConfig::Bytes,
            LogNamespace::Legacy,
            limits,
        )
        .build::<super::super::Stream>(None)
        .unwrap()
        .build()
    }

    #[test]
    fn framer_rejects_frame_over_the_operational_limit() {
        let mut buf = BytesMut::from(&[b'a'; 5000][..]);
        assert!(newline_decoder_capped_at(4096).decode(&mut buf).is_err());
    }

    #[test]
    fn framer_decodes_frame_under_the_operational_limit() {
        let mut buf = BytesMut::from(format!("{}\n", "a".repeat(5000)).as_str());
        let (events, _) = newline_decoder_capped_at(8192)
            .decode(&mut buf)
            .unwrap()
            .expect("a complete frame under the cap must decode");
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].as_log().get_message().unwrap(),
            &vrl::value::Value::from("a".repeat(5000))
        );
    }

    #[test]
    fn vrl_decoder_reads_only_env_vars_the_pattern_given_to_build_allows() {
        let path = std::env::var("PATH").expect("PATH must be set for this test");
        let config = DecodingConfig::new(
            FramingConfig::NewlineDelimited(NewlineDelimitedDecoderConfig::new()),
            DeserializerConfig::Vrl(VrlDeserializerConfig {
                vrl: VrlDeserializerOptions {
                    source: r#". = { "env": get_env_var("PATH") ?? "default" }"#.to_string(),
                    timezone: None,
                },
            }),
            LogNamespace::Legacy,
            OperationalLimits::default(),
        );
        for (envp, expected) in [
            (None, "default"),
            (Some("FOO_.+"), "default"),
            (Some("PATH"), path.as_str()),
        ] {
            let envp = envp.map(|names| names.parse().unwrap());
            let (events, _) = config
                .build::<super::super::Stream>(envp.as_ref())
                .unwrap()
                .build()
                .decode(&mut BytesMut::from("foo\n"))
                .unwrap()
                .expect("a complete frame must decode");
            assert_eq!(
                events[0].as_log().get("env"),
                Some(&vrl::value::Value::from(expected)),
                "{envp:?}"
            );
        }
    }
}
