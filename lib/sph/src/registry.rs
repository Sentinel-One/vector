use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
};

use metrics::Counter;
use sha2::{Digest, Sha256};
use snafu::Snafu;
use tokio::sync::mpsc;
use tonic::{metadata::MetadataMap, Status};
use vector_common::{
    finalization::{EventStatus, Finalizable},
    sensitive_string::SensitiveString,
};
use vector_core::{
    config::LogNamespace,
    event::{Event, EventArray},
};

/// Tokens are held as SHA-256 digests so the map lookup does not leak timing about the secret and
/// the plain token is not retained.
type TokenDigest = [u8; 32];

fn digest(token: &str) -> TokenDigest {
    Sha256::digest(token.as_bytes()).into()
}

#[derive(Debug, Snafu)]
pub enum RegistrationError {
    #[snafu(display("at least one token is required"))]
    NoTokens,
    #[snafu(display("tokens must not be empty"))]
    EmptyToken,
    #[snafu(display("a token is already used by source `{component}`"))]
    TokenInUse { component: String },
}

pub(crate) struct SourceSlot {
    registration: u64,
    pub(crate) component: String,
    pub(crate) events: mpsc::Sender<Event>,
    pub(crate) log_namespace: LogNamespace,
}

enum Holder {
    /// Built but not running yet; it never runs if the reload that built it fails.
    Claimed {
        registration: u64,
        component: String,
    },
    Live(Arc<SourceSlot>),
}

impl Holder {
    fn registration(&self) -> u64 {
        match self {
            Self::Claimed { registration, .. } => *registration,
            Self::Live(slot) => slot.registration,
        }
    }

    fn component(&self) -> &str {
        match self {
            Self::Claimed { component, .. } => component,
            Self::Live(slot) => &slot.component,
        }
    }
}

pub(crate) struct Registry {
    sources: Mutex<HashMap<TokenDigest, Holder>>,
    next_registration: AtomicU64,
    topology_changes: AtomicUsize,
    queue_capacity: usize,
    returns: mpsc::Sender<Returned>,
}

/// An array handed back by a sink, with the sink's counters.
pub(crate) type Returned = (EventArray, Arc<SinkCounters>);

/// A sink's sent-data counters. Sph sends what the sink hands back, so it counts for the sink: only
/// replies queued to the peer, never dropped events.
pub struct SinkCounters {
    /// The sink's `component_sent_bytes_total`, from `SinkContext::bytes_sent`.
    pub bytes_sent: Counter,
    /// The sink's `component_sent_events_total`.
    pub events_sent: Counter,
    /// The sink's `component_sent_event_bytes_total`: the estimated JSON size of the events.
    pub event_bytes_sent: Counter,
}

impl Registry {
    pub(crate) fn new(queue_capacity: usize, returns: mpsc::Sender<Returned>) -> Self {
        Self {
            sources: Mutex::default(),
            next_registration: AtomicU64::new(0),
            topology_changes: AtomicUsize::new(0),
            queue_capacity,
            returns,
        }
    }

    fn sources(&self) -> MutexGuard<'_, HashMap<TokenDigest, Holder>> {
        self.sources.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `UNAUTHENTICATED` when the header is absent or not a bearer token, `NOT_FOUND` when no
    /// source holds the token (pipeline deleted, paused, or token rotated on one side only).
    ///
    /// `NOT_FOUND` stops the peer from retrying, so while the topology changes, or the token's
    /// source is built but not running, the answer is a retriable `UNAVAILABLE`.
    #[allow(clippy::result_large_err)] // tonic handlers return `Status` unboxed.
    pub(crate) fn authenticate(&self, metadata: &MetadataMap) -> Result<Arc<SourceSlot>, Status> {
        let token = metadata
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(bearer_token)
            .ok_or_else(|| Status::unauthenticated("missing or malformed bearer token"))?;
        match self.sources().get(&digest(token)) {
            Some(Holder::Live(slot)) => Ok(Arc::clone(slot)),
            Some(Holder::Claimed { .. }) => {
                Err(Status::unavailable("the source for this token is starting"))
            }
            None if self.topology_changes.load(Ordering::Relaxed) > 0 => {
                Err(Status::unavailable("the pipeline is reloading"))
            }
            None => Err(Status::not_found("no source is registered for this token")),
        }
    }
}

fn bearer_token(header: &str) -> Option<&str> {
    header
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .filter(|token| !token.is_empty())
}

/// A sink's way back to sph.
pub struct ReturnSender {
    returns: mpsc::Sender<Returned>,
    counters: Arc<SinkCounters>,
}

impl ReturnSender {
    /// Gives the array back once sph has stopped.
    pub async fn send(&self, array: EventArray) -> Result<(), EventArray> {
        self.returns
            .send((array, Arc::clone(&self.counters)))
            .await
            .map_err(|error| error.0 .0)
    }
}

/// Handle through which sources and sinks register their interest with the running sph.
#[derive(Clone)]
pub struct SphHandle(pub(crate) Arc<Registry>);

impl SphHandle {
    /// A handle no server reads from, for building components without serving them (for example
    /// `vector validate`, which must not bind the sph port).
    pub fn detached(queue_capacity: usize) -> Self {
        let (returns, _) = mpsc::channel(1);
        Self(Arc::new(Registry::new(queue_capacity, returns)))
    }

    /// Reserves `tokens` for a source being built. Streams presenting them get `UNAVAILABLE` until
    /// the source runs and activates the claim; dropping the claim releases them.
    ///
    /// Do not let a source take over a token another source holds: if the reload that built it
    /// fails, the token would be orphaned while its first owner keeps running.
    pub fn claim_source(
        &self,
        component: &str,
        tokens: &[SensitiveString],
        log_namespace: LogNamespace,
    ) -> Result<SourceClaim, RegistrationError> {
        let digests = if tokens.is_empty() {
            Err(RegistrationError::NoTokens)
        } else if tokens.iter().any(|token| token.inner().is_empty()) {
            Err(RegistrationError::EmptyToken)
        } else {
            Ok(tokens
                .iter()
                .map(|token| digest(token.inner()))
                .collect::<Vec<_>>())
        }?;
        let mut sources = self.0.sources();
        let owner = digests
            .iter()
            .filter_map(|digest| sources.get(digest))
            .find(|holder| holder.component() != component)
            .map(|holder| holder.component().to_owned());
        match owner {
            Some(component) => Err(RegistrationError::TokenInUse { component }),
            None => {
                let registration = self.0.next_registration.fetch_add(1, Ordering::Relaxed);
                for digest in &digests {
                    sources.insert(
                        *digest,
                        Holder::Claimed {
                            registration,
                            component: component.to_owned(),
                        },
                    );
                }
                Ok(SourceClaim {
                    component: component.to_owned(),
                    log_namespace,
                    registration: Registration {
                        registry: Arc::clone(&self.0),
                        id: registration,
                        digests,
                    },
                })
            }
        }
    }

    /// Events sent here go back, as `Data`, to the stream of the first live batch they belong to.
    pub fn register_sink(&self, counters: SinkCounters) -> ReturnSender {
        ReturnSender {
            returns: self.0.returns.clone(),
            counters: Arc::new(counters),
        }
    }

    /// Unknown tokens get `UNAVAILABLE` instead of `NOT_FOUND` until the guard drops. Hold it
    /// while the topology starts, reloads or stops, when sources are briefly missing.
    pub fn topology_change(&self) -> TopologyChange {
        self.0.topology_changes.fetch_add(1, Ordering::Relaxed);
        TopologyChange(Arc::clone(&self.0))
    }
}

pub struct TopologyChange(Arc<Registry>);

impl Drop for TopologyChange {
    fn drop(&mut self) {
        self.0.topology_changes.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Tokens reserved by a built source. Activate it once the source runs.
pub struct SourceClaim {
    component: String,
    log_namespace: LogNamespace,
    registration: Registration,
}

impl SourceClaim {
    /// Routes every stream that presents one of the claimed tokens to the returned interest.
    pub fn activate(self) -> SourceInterest {
        let Self {
            component,
            log_namespace,
            registration,
        } = self;
        let (events, receiver) = mpsc::channel(registration.registry.queue_capacity);
        let slot = Arc::new(SourceSlot {
            registration: registration.id,
            component,
            events,
            log_namespace,
        });
        let mut sources = registration.registry.sources();
        for digest in &registration.digests {
            if let Some(holder) = sources
                .get_mut(digest)
                .filter(|holder| holder.registration() == registration.id)
            {
                *holder = Holder::Live(Arc::clone(&slot));
            }
        }
        drop(sources);
        SourceInterest {
            events: receiver,
            _registration: registration,
        }
    }
}

/// Events pushed by peers that presented one of the registered tokens. Dropping it fails the
/// events not yet received, then deregisters the tokens it still owns.
pub struct SourceInterest {
    events: mpsc::Receiver<Event>,
    _registration: Registration,
}

impl SourceInterest {
    pub async fn recv(&mut self) -> Option<Event> {
        self.events.recv().await
    }

    pub async fn recv_many(&mut self, buffer: &mut Vec<Event>, limit: usize) -> usize {
        self.events.recv_many(buffer, limit).await
    }
}

impl Drop for SourceInterest {
    /// A dropped event counts as delivered, which would close its batch as such.
    fn drop(&mut self) {
        self.events.close();
        while let Ok(mut event) = self.events.try_recv() {
            event.take_finalizers().update_status(EventStatus::Errored);
        }
    }
}

struct Registration {
    registry: Arc<Registry>,
    id: u64,
    digests: Vec<TokenDigest>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut sources = self.registry.sources();
        for digest in &self.digests {
            if sources
                .get(digest)
                .is_some_and(|holder| holder.registration() == self.id)
            {
                sources.remove(digest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_parses_case_insensitive_scheme_and_rejects_others() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer  abc "), Some("abc"));
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Bearer "), None);
        assert_eq!(bearer_token("abc"), None);
    }

    use tonic::Code;
    use vector_common::finalization::{BatchNotifier, BatchStatus};
    use vector_core::event::LogEvent;

    fn tokens(tokens: &[&str]) -> Vec<SensitiveString> {
        tokens
            .iter()
            .map(|token| (*token).to_owned().into())
            .collect()
    }

    fn claim(
        handle: &SphHandle,
        component: &str,
        list: &[&str],
    ) -> Result<SourceClaim, RegistrationError> {
        handle.claim_source(component, &tokens(list), LogNamespace::Legacy)
    }

    fn bearer(token: &str) -> MetadataMap {
        let mut metadata = MetadataMap::new();
        metadata.insert("authorization", format!("Bearer {token}").parse().unwrap());
        metadata
    }

    fn authenticate(handle: &SphHandle, token: &str) -> Result<String, Code> {
        handle
            .0
            .authenticate(&bearer(token))
            .map(|slot| slot.component.clone())
            .map_err(|status| status.code())
    }

    #[test]
    fn claiming_a_token_held_by_another_source_fails_naming_its_owner() {
        let handle = SphHandle::detached(4);
        let _first = claim(&handle, "first", &["a", "b"]).unwrap();
        let error = claim(&handle, "second", &["c", "b"]).err().unwrap();
        assert_eq!(
            error.to_string(),
            "a token is already used by source `first`"
        );
        assert_eq!(authenticate(&handle, "c"), Err(Code::NotFound));
    }

    #[test]
    fn claimed_token_is_unavailable_until_the_claim_is_activated() {
        let handle = SphHandle::detached(4);
        let claimed = claim(&handle, "source", &["a"]).unwrap();
        assert_eq!(authenticate(&handle, "a"), Err(Code::Unavailable));
        let _interest = claimed.activate();
        assert_eq!(authenticate(&handle, "a"), Ok("source".to_owned()));
    }

    #[test]
    fn dropped_claim_releases_its_tokens_for_another_source() {
        let handle = SphHandle::detached(4);
        drop(claim(&handle, "failed_reload", &["a"]).unwrap());
        assert_eq!(authenticate(&handle, "a"), Err(Code::NotFound));
        let _interest = claim(&handle, "other", &["a"]).unwrap().activate();
        assert_eq!(authenticate(&handle, "a"), Ok("other".to_owned()));
    }

    #[test]
    fn deregistered_token_is_unavailable_only_while_topology_changes() {
        let handle = SphHandle::detached(4);
        let interest = claim(&handle, "source", &["a"]).unwrap().activate();
        let change = handle.topology_change();
        drop(interest);
        assert_eq!(authenticate(&handle, "a"), Err(Code::Unavailable));
        drop(change);
        assert_eq!(authenticate(&handle, "a"), Err(Code::NotFound));
    }

    #[tokio::test]
    async fn dropping_interest_errors_the_batches_of_events_it_never_received() {
        let handle = SphHandle::detached(4);
        let interest = claim(&handle, "source", &["a"]).unwrap().activate();
        let slot = handle.0.authenticate(&bearer("a")).unwrap();
        let (notifier, status) = BatchNotifier::new_with_receiver();
        slot.events
            .send(Event::Log(LogEvent::from_str_legacy("pending")).with_batch_notifier(&notifier))
            .await
            .unwrap();
        drop(notifier);
        drop(interest);
        assert_eq!(status.await, BatchStatus::Errored);
    }
}
