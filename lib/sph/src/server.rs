use std::{
    collections::{hash_map::Entry, HashMap},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use futures::{
    future::{BoxFuture, OptionFuture},
    stream::FuturesUnordered,
    FutureExt, Stream, StreamExt, TryFutureExt, TryStreamExt,
};
use prost::Message as _;
use snafu::{ResultExt, Snafu};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tonic::{transport::Server, Code, Request, Response, Status, Streaming};
use tracing::{debug, info, warn};
use vector_common::finalization::{
    BatchNotifier, BatchStatus, BatchStatusReceiver, EventStatus, Finalizable,
};
use vector_core::{
    config::SphConfig,
    event::{Event, EventContainer},
    tls::{MaybeTlsConnectInfo, MaybeTlsSettings, TlsError},
    EstimatedJsonEncodedSizeOf,
};

use crate::{
    convert,
    metrics::{AuthFailure, DropReason, Metrics, ProtocolError},
    proto::{
        close,
        data::Payload,
        message::Msg,
        sph_server::{Sph, SphServer as SphService},
        Close, Data, Message,
    },
    registry::{Registry, Returned, SinkCounters, SourceSlot, SphHandle},
};

#[derive(Debug, Snafu)]
pub enum StartError {
    #[snafu(display("invalid sph TLS configuration: {source}"))]
    Tls { source: TlsError },
    #[snafu(display("could not bind sph to {address}: {source}"))]
    Bind {
        address: SocketAddr,
        source: TlsError,
    },
    #[snafu(display("could not read sph listen address: {source}"))]
    LocalAddr { source: std::io::Error },
}

/// The running sph endpoint. It outlives topology reloads; stop it after the topology.
pub struct SphServer {
    handle: SphHandle,
    local_addr: SocketAddr,
    shutdown: oneshot::Sender<()>,
    streams: CancellationToken,
    grace: Duration,
    server: JoinHandle<()>,
    routers: Vec<JoinHandle<()>>,
}

impl SphServer {
    pub async fn start(config: &SphConfig) -> Result<Self, StartError> {
        let tls = MaybeTlsSettings::from_config(config.tls.as_ref(), true).context(TlsSnafu)?;
        let listener = tls.bind(&config.address).await.context(BindSnafu {
            address: config.address,
        })?;
        let local_addr = listener.local_addr().context(LocalAddrSnafu)?;
        let metrics = Metrics::new();
        let capacity = config.queue_capacity.get();
        let max_message_size = config.max_message_size.get();
        let (returns, returned) = mpsc::channel(capacity);
        let registry = Arc::new(Registry::new(capacity, returns));
        // Routers share one queue, so one stuck on a slow peer holds up only the array in hand.
        let returned = Arc::new(tokio::sync::Mutex::new(returned));
        let routers = (0..config.reply_routers.get())
            .map(|_| tokio::spawn(route(Arc::clone(&returned), metrics.clone())))
            .collect();
        let streams = CancellationToken::new();
        let service = Service {
            registry: Arc::clone(&registry),
            metrics,
            reply_capacity: capacity,
            reply_timeout: config.reply_timeout,
            streams: streams.clone(),
        };
        let (shutdown, shutdown_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let served = Server::builder()
                .add_service(SphService::new(service).max_decoding_message_size(max_message_size))
                .serve_with_incoming_shutdown(listener.accept_stream(), shutdown_rx.map(|_| ()))
                .await;
            if let Err(error) = served {
                warn!(message = "Sph server failed.", %error);
            }
        });
        info!(message = "Sph listening.", address = %local_addr);
        Ok(Self {
            handle: SphHandle(registry),
            local_addr,
            shutdown,
            streams,
            grace: config.reply_timeout,
            server,
            routers,
        })
    }

    pub fn handle(&self) -> SphHandle {
        self.handle.clone()
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Ends every stream with `UNAVAILABLE`. A peer that is not reading never sees its stream end,
    /// so the server gets `reply_timeout` to finish before it is aborted.
    pub async fn stop(mut self) {
        self.streams.cancel();
        _ = self.shutdown.send(());
        if tokio::time::timeout(self.grace, &mut self.server)
            .await
            .is_err()
        {
            warn!(message = "Sph streams did not end in time; aborting the server.");
            self.server.abort();
        }
        for router in self.routers {
            router.abort();
        }
    }
}

#[derive(Clone)]
struct Service {
    registry: Arc<Registry>,
    metrics: Metrics,
    reply_capacity: usize,
    reply_timeout: Duration,
    streams: CancellationToken,
}

#[tonic::async_trait]
impl Sph for Service {
    type ProcessStream = Replies;

    async fn process(
        &self,
        request: Request<Streaming<Message>>,
    ) -> Result<Response<Self::ProcessStream>, Status> {
        let peer = request
            .extensions()
            .get::<MaybeTlsConnectInfo>()
            .map(|info| info.remote_addr);
        let source = self
            .registry
            .authenticate(request.metadata())
            .inspect_err(|status| self.rejected(status, peer))?;
        let (replies, messages) = mpsc::channel(self.reply_capacity);
        let conn = Arc::new(Conn {
            replies,
            peer,
            reply_timeout: self.reply_timeout,
            metrics: self.metrics.clone(),
            ended: self.streams.child_token(),
            ending: Mutex::default(),
        });
        let stream = Replies {
            messages,
            ended: Box::pin(conn.ended.clone().cancelled_owned()),
            conn: Arc::clone(&conn),
            done: false,
        };
        let connection = Connection {
            conn,
            source,
            metrics: self.metrics.clone(),
            batches: HashMap::new(),
            closing: FuturesUnordered::new(),
            forwarding: None,
        };
        tokio::spawn(connection.run(request.into_inner()));
        Ok(Response::new(stream))
    }
}

impl Service {
    /// `UNAVAILABLE` is not counted: the token may be valid while its source starts or reloads.
    fn rejected(&self, status: &Status, peer: Option<SocketAddr>) {
        let failure = match status.code() {
            Code::Unauthenticated => Some(AuthFailure::MissingToken),
            Code::NotFound => Some(AuthFailure::UnknownToken),
            _ => None,
        };
        if let Some(failure) = failure {
            self.metrics.auth_failed(failure);
            debug!(
                message = "Rejected sph stream.",
                reason = failure.label(),
                peer = ?peer,
                internal_log_rate_limit = true,
            );
        }
    }
}

enum Ending {
    Finished,
    Failed(Status),
}

struct Conn {
    replies: mpsc::Sender<Message>,
    peer: Option<SocketAddr>,
    reply_timeout: Duration,
    metrics: Metrics,
    ended: CancellationToken,
    ending: Mutex<Option<Ending>>,
}

impl Conn {
    /// The first ending wins. It never waits on the reply queue: the queue of a peer that stopped
    /// reading stays full, and its stream must still end.
    fn end(&self, ending: Ending) {
        let mut current = self.ending.lock().unwrap_or_else(PoisonError::into_inner);
        if current.is_none() {
            *current = Some(ending);
            self.ended.cancel();
        }
    }

    /// Once `ended` fired; with no ending recorded, it was sph stopping.
    fn failure(&self) -> Option<Status> {
        match &*self.ending.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(Ending::Failed(status)) => Some(status.clone()),
            Some(Ending::Finished) => None,
            None => Some(Status::unavailable("sph is stopping")),
        }
    }

    fn is_live(&self) -> bool {
        !self.ended.is_cancelled() && !self.replies.is_closed()
    }

    /// `false` when the reply cannot go out: the stream ended, the peer left, or the peer read
    /// nothing for `reply_timeout`, which fails its stream.
    ///
    /// The failure is `CANCELLED`, not `UNAVAILABLE`, so the peer can tell its own slow reading
    /// from sph reloading or stopping. It reaches the peer only once the peer reads again: a
    /// server cannot reset an HTTP/2 stream through tonic, and the status trails queued data.
    ///
    /// The time it takes is recorded whatever the outcome: waiting for room in the reply queue is
    /// waiting on the peer to read.
    async fn reply(&self, message: Message) -> bool {
        let started = Instant::now();
        let sent = tokio::select! {
            biased;
            () = self.ended.cancelled() => false,
            sent = tokio::time::timeout(self.reply_timeout, self.replies.send(message)) => {
                match sent {
                    Ok(sent) => sent.is_ok(),
                    Err(_) => {
                        warn!(
                            message = "Peer is not reading its replies; failing its stream.",
                            peer = ?self.peer,
                            timeout_ms = self.reply_timeout.as_millis(),
                        );
                        self.metrics.slow_read_timeouts.increment(1);
                        self.end(Ending::Failed(Status::cancelled(
                            "replies were not read in time",
                        )));
                        false
                    }
                }
            }
        };
        self.metrics.reply_write(started.elapsed());
        sent
    }
}

/// The response stream: what is queued, then the status the connection ended with.
pub struct Replies {
    messages: mpsc::Receiver<Message>,
    ended: Pin<Box<WaitForCancellationFutureOwned>>,
    conn: Arc<Conn>,
    done: bool,
}

impl Stream for Replies {
    type Item = Result<Message, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            Poll::Ready(None)
        } else {
            match this.messages.poll_recv(cx) {
                Poll::Ready(Some(message)) => Poll::Ready(Some(Ok(message))),
                Poll::Ready(None) => {
                    this.done = true;
                    Poll::Ready(None)
                }
                Poll::Pending => match this.ended.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        this.done = true;
                        Poll::Ready(this.conn.failure().map(Err))
                    }
                    Poll::Pending => Poll::Pending,
                },
            }
        }
    }
}

/// Attached to every event of a batch, so a sink-side event finds its way back to the stream.
struct BatchTag {
    batch_id: String,
    conn: Arc<Conn>,
    started: Instant,
    replied: AtomicBool,
}

struct Batch {
    started: Instant,
    events: usize,
    state: BatchState,
}

enum BatchState {
    Open {
        notifier: BatchNotifier,
        status: BatchStatusReceiver,
    },
    /// The peer closed it; waiting for the pipeline to finalize its events.
    Closing,
}

enum Step {
    Continue,
    End(End),
}

enum End {
    Done,
    /// The peer left, or the stream already ended.
    Gone,
    Fail(Status),
}

struct Connection {
    conn: Arc<Conn>,
    source: Arc<SourceSlot>,
    metrics: Metrics,
    batches: HashMap<String, Batch>,
    closing: FuturesUnordered<BoxFuture<'static, (String, BatchStatus)>>,
    /// Events of the last `Data` still going into a full source queue. The next message is read
    /// only after they are in, but the stream ending or the peer leaving is seen meanwhile.
    forwarding: Option<BoxFuture<'static, Result<(), ()>>>,
}

impl Connection {
    async fn run(mut self, mut inbound: Streaming<Message>) {
        let conn = Arc::clone(&self.conn);
        let mut inbound_open = true;
        let end = loop {
            let step = if !inbound_open && self.closing.is_empty() {
                Step::End(End::Done)
            } else {
                tokio::select! {
                    biased;
                    () = conn.replies.closed() => Step::End(End::Gone),
                    () = conn.ended.cancelled() => Step::End(End::Gone),
                    Some((batch_id, status)) = self.closing.next(), if !self.closing.is_empty() => {
                        self.finish(batch_id, status).await
                    }
                    Some(forwarded) = OptionFuture::from(self.forwarding.as_mut()), if self.forwarding.is_some() => {
                        self.forwarding = None;
                        match forwarded {
                            Ok(()) => Step::Continue,
                            Err(()) => Step::End(End::Fail(Status::unavailable(
                                "the source stopped while the stream was open",
                            ))),
                        }
                    }
                    message = inbound.next(), if inbound_open && self.forwarding.is_none() => match message {
                        Some(Ok(message)) => self.handle(message).await,
                        Some(Err(status)) => self.unreadable(status),
                        None => {
                            inbound_open = false;
                            self.close_open_batches();
                            Step::Continue
                        }
                    },
                }
            };
            if let Step::End(end) = step {
                break end;
            }
        };
        match end {
            End::Done => self.conn.end(Ending::Finished),
            End::Gone => self.abandon_all(),
            End::Fail(status) => {
                self.conn.end(Ending::Failed(status));
                self.abandon_all();
            }
        }
    }

    async fn handle(&mut self, Message { batch_id, msg }: Message) -> Step {
        match msg {
            None => self.protocol_error(ProtocolError::EmptyMessage),
            Some(Msg::Data(Data { payload: None })) => {
                self.protocol_error(ProtocolError::EmptyData)
            }
            Some(Msg::Data(Data {
                payload: Some(payload),
            })) => self.data(batch_id, payload),
            Some(Msg::Close(_)) => self.close(batch_id).await,
        }
    }

    /// A message tonic could not read. Only an oversized one is the peer's doing; the rest are
    /// transport failures, such as the peer resetting the stream.
    fn unreadable(&self, status: Status) -> Step {
        if status.code() == Code::OutOfRange {
            self.metrics.protocol_error(ProtocolError::MessageTooLarge);
            warn!(
                message = "Peer sent a message larger than max_message_size; failing its stream.",
                peer = ?self.conn.peer,
                source = %self.source.component,
                batches = self.batches.len(),
                %status,
                internal_log_rate_limit = true,
            );
        }
        Step::End(End::Fail(status))
    }

    fn protocol_error(&self, error: ProtocolError) -> Step {
        self.metrics.protocol_error(error);
        Step::End(End::Fail(Status::invalid_argument(error.description())))
    }

    fn data(&mut self, batch_id: String, payload: Payload) -> Step {
        let events = convert::into_events(payload, self.source.log_namespace);
        match self.batch_for(batch_id) {
            None => self.protocol_error(ProtocolError::DataAfterClose),
            Some((batch, notifier)) => {
                batch.events += events.len();
                self.metrics.events_in_flight.increment(events.len() as f64);
                let source = Arc::clone(&self.source);
                self.forwarding = Some(
                    async move {
                        futures::stream::iter(events)
                            .map(Ok)
                            .try_for_each(|event| {
                                source
                                    .events
                                    .send(event.with_batch_notifier(&notifier))
                                    .map_err(|_| ())
                            })
                            .await
                    }
                    .boxed(),
                );
                Step::Continue
            }
        }
    }

    /// The open batch and its notifier, opening the batch on first sight; `None` once it is closing.
    fn batch_for(&mut self, batch_id: String) -> Option<(&mut Batch, BatchNotifier)> {
        match self.batches.entry(batch_id) {
            Entry::Occupied(entry) => {
                let batch = entry.into_mut();
                let notifier = match &batch.state {
                    BatchState::Open { notifier, .. } => Some(notifier.clone()),
                    BatchState::Closing => None,
                };
                notifier.map(|notifier| (batch, notifier))
            }
            Entry::Vacant(entry) => {
                let started = Instant::now();
                let (notifier, status) = BatchNotifier::new_with_tag(Arc::new(BatchTag {
                    batch_id: entry.key().clone(),
                    conn: Arc::clone(&self.conn),
                    started,
                    replied: AtomicBool::new(false),
                }));
                self.metrics.batches_in_flight.increment(1.0);
                let batch = entry.insert(Batch {
                    started,
                    events: 0,
                    state: BatchState::Open {
                        notifier: notifier.clone(),
                        status,
                    },
                });
                Some((batch, notifier))
            }
        }
    }

    async fn close(&mut self, batch_id: String) -> Step {
        match self.batches.get_mut(&batch_id) {
            // A close for an unknown batch is the peer's health probe.
            None => self.reply_close(batch_id, BatchStatus::Delivered).await,
            Some(batch) => match std::mem::replace(&mut batch.state, BatchState::Closing) {
                BatchState::Closing => self.protocol_error(ProtocolError::CloseAfterClose),
                BatchState::Open { notifier, status } => {
                    drop(notifier);
                    self.closing
                        .push(status.map(move |status| (batch_id, status)).boxed());
                    Step::Continue
                }
            },
        }
    }

    /// A batch left open when the peer stops sending may be cut short, so it closes as errored
    /// for the peer to resend, whatever the pipeline made of the events that did arrive.
    fn close_open_batches(&mut self) {
        for (batch_id, batch) in &mut self.batches {
            if let BatchState::Open { notifier, status } =
                std::mem::replace(&mut batch.state, BatchState::Closing)
            {
                drop(notifier);
                self.metrics.protocol_error(ProtocolError::OpenAtHalfClose);
                let batch_id = batch_id.clone();
                self.closing.push(
                    status
                        .map(move |_| (batch_id, BatchStatus::Errored))
                        .boxed(),
                );
            }
        }
    }

    async fn finish(&mut self, batch_id: String, status: BatchStatus) -> Step {
        match self.batches.remove(&batch_id) {
            None => Step::Continue,
            Some(batch) => {
                self.settle(&batch);
                self.metrics.batch_duration(batch.started.elapsed());
                self.reply_close(batch_id, status).await
            }
        }
    }

    async fn reply_close(&mut self, batch_id: String, status: BatchStatus) -> Step {
        let status = match status {
            BatchStatus::Delivered => close::Status::Delivered,
            BatchStatus::Errored => close::Status::Errored,
            BatchStatus::Rejected => close::Status::Rejected,
        };
        let reply = Message {
            batch_id,
            msg: Some(Msg::Close(Close {
                status: status.into(),
            })),
        };
        if self.conn.reply(reply).await {
            Step::Continue
        } else {
            Step::End(End::Gone)
        }
    }

    fn settle(&self, batch: &Batch) {
        self.metrics.batches_in_flight.decrement(1.0);
        self.metrics.events_in_flight.decrement(batch.events as f64);
    }

    /// The pipeline still processes the events of abandoned batches; the router drops them on
    /// their way back.
    fn abandon_all(&mut self) {
        for (batch_id, batch) in std::mem::take(&mut self.batches) {
            self.settle(&batch);
            self.metrics.batches_abandoned.increment(1);
            warn!(
                message = "Abandoned batch.",
                batch_id = %batch_id,
                peer = ?self.conn.peer,
                source = %self.source.component,
                events = batch.events,
                elapsed_ms = batch.started.elapsed().as_millis(),
            );
        }
    }
}

type ReturnQueue = tokio::sync::Mutex<mpsc::Receiver<Returned>>;

async fn route(returned: Arc<ReturnQueue>, metrics: Metrics) {
    while let Some((array, counters)) = next_returned(&returned).await {
        for event in array.into_events() {
            route_event(event, &metrics, &counters).await;
        }
    }
}

/// Do not inline into `route`'s `while let`: the guard would live through the loop body and
/// serialize the routers.
async fn next_returned(returned: &ReturnQueue) -> Option<Returned> {
    returned.lock().await.recv().await
}

/// Merged events can belong to several batches; the first one whose stream is still alive gets it.
async fn route_event(mut event: Event, metrics: &Metrics, counters: &SinkCounters) {
    let finalizers = event.take_finalizers();
    let tags: Vec<&BatchTag> = finalizers
        .batch_tags()
        .filter_map(|tag| tag.downcast_ref::<BatchTag>())
        .collect();
    let status = match tags.iter().find(|tag| tag.conn.is_live()) {
        None => {
            let reason = match tags.len() {
                0 => DropReason::Untagged,
                1 => DropReason::BatchAbandoned,
                _ => DropReason::AllBatchesAbandoned,
            };
            metrics.dropped(reason);
            match reason {
                DropReason::Untagged => EventStatus::Rejected,
                _ => EventStatus::Delivered,
            }
        }
        Some(batch) => match (
            event.estimated_json_encoded_size_of(),
            convert::into_data(event),
        ) {
            (_, None) => {
                metrics.dropped(DropReason::UnsupportedType);
                EventStatus::Rejected
            }
            (event_bytes, Some(data)) => {
                let size = data.encoded_len();
                let reply = Message {
                    batch_id: batch.batch_id.clone(),
                    msg: Some(Msg::Data(data)),
                };
                if batch.conn.reply(reply).await {
                    counters.bytes_sent.increment(size as u64);
                    counters.events_sent.increment(1);
                    counters
                        .event_bytes_sent
                        .increment(event_bytes.get() as u64);
                    if !batch.replied.swap(true, Ordering::Relaxed) {
                        metrics.time_to_first_event(batch.started.elapsed());
                    }
                } else {
                    metrics.dropped(DropReason::BatchAbandoned);
                }
                EventStatus::Delivered
            }
        },
    };
    finalizers.update_status(status);
}
