//! Static protocol head (sph): a gRPC endpoint, configured in global options, through which a peer
//! pushes events into the source that registered the bearer token the peer presents, and receives
//! back the processed events that `sph` sinks hand over, followed by a per-batch `Close`.

#[allow(clippy::all, clippy::pedantic)]
pub mod proto {
    tonic::include_proto!("observo.sph.v1");
}

mod convert;
mod metrics;
mod registry;
mod server;

pub use opentelemetry_proto;
pub use registry::{
    RegistrationError, ReturnSender, SinkCounters, SourceClaim, SourceInterest, SphHandle,
    TopologyChange,
};
pub use server::{SphServer, StartError};
