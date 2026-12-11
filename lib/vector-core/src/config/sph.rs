use std::{net::SocketAddr, num::NonZeroUsize, time::Duration};

use serde_with::serde_as;
use vector_config::configurable_component;

use crate::tls::TlsEnableableConfig;

const fn default_queue_capacity() -> NonZeroUsize {
    NonZeroUsize::new(1000).unwrap()
}

const fn default_reply_routers() -> NonZeroUsize {
    NonZeroUsize::new(2).unwrap()
}

const fn default_reply_timeout() -> Duration {
    Duration::from_secs(2)
}

/// Static protocol head (sph).
///
/// A gRPC endpoint through which peers push events into the sources that registered the bearer
/// token the peer presents, and receive the processed events back from `sph` sinks.
#[serde_as]
#[configurable_component]
#[derive(Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SphConfig {
    /// The socket address to listen for gRPC connections on.
    #[configurable(metadata(docs::examples = "0.0.0.0:6100"))]
    pub address: SocketAddr,

    #[configurable(derived)]
    #[serde(default)]
    pub tls: Option<TlsEnableableConfig>,

    /// Capacity of each registered source's event queue and of each connection's reply queue.
    #[serde(default = "default_queue_capacity")]
    pub queue_capacity: NonZeroUsize,

    /// Number of tasks that encode events coming back from `sph` sinks and route them to their
    /// peers' streams.
    #[serde(default = "default_reply_routers")]
    pub reply_routers: NonZeroUsize,

    /// How long a reply may wait for room in a peer's reply queue.
    ///
    /// A peer that reads none of its replies for this long has its stream failed with
    /// `CANCELLED` and its open batches abandoned, so it cannot stall replies to other peers.
    /// Stopping sph also waits up to this long for streams to end.
    #[serde_as(as = "serde_with::DurationSecondsWithFrac<f64>")]
    #[serde(default = "default_reply_timeout", alias = "reply_timeout_secs")]
    #[configurable(metadata(docs::human_name = "Reply Timeout"))]
    pub reply_timeout: Duration,
}
