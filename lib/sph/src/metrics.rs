use std::{sync::Arc, time::Duration};

use metrics::{counter, gauge, histogram, Counter, Gauge, Histogram};

#[derive(Clone, Copy, Debug)]
pub(crate) enum DropReason {
    BatchAbandoned,
    AllBatchesAbandoned,
    UnsupportedType,
    Untagged,
}

impl DropReason {
    const ALL: [Self; 4] = [
        Self::BatchAbandoned,
        Self::AllBatchesAbandoned,
        Self::UnsupportedType,
        Self::Untagged,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::BatchAbandoned => "batch_abandoned",
            Self::AllBatchesAbandoned => "all_batches_abandoned",
            Self::UnsupportedType => "unsupported_type",
            Self::Untagged => "untagged",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ProtocolError {
    DataAfterClose,
    CloseAfterClose,
    EmptyMessage,
    EmptyData,
    OpenAtHalfClose,
    MessageTooLarge,
}

impl ProtocolError {
    const ALL: [Self; 6] = [
        Self::DataAfterClose,
        Self::CloseAfterClose,
        Self::EmptyMessage,
        Self::EmptyData,
        Self::OpenAtHalfClose,
        Self::MessageTooLarge,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::DataAfterClose => "data_after_close",
            Self::CloseAfterClose => "close_after_close",
            Self::EmptyMessage => "empty_message",
            Self::EmptyData => "empty_data",
            Self::OpenAtHalfClose => "open_batch_at_half_close",
            Self::MessageTooLarge => "message_too_large",
        }
    }

    pub(crate) const fn description(self) -> &'static str {
        match self {
            Self::DataAfterClose => "data received for a batch that is already closed",
            Self::CloseAfterClose => "close received for a batch that is already closed",
            Self::EmptyMessage => "message carries neither data nor close",
            Self::EmptyData => "data carries no payload",
            Self::OpenAtHalfClose => "the peer stopped sending with the batch still open",
            Self::MessageTooLarge => "a message is larger than `max_message_size`",
        }
    }
}

/// Why a stream was refused before it reached a source.
#[derive(Clone, Copy, Debug)]
pub(crate) enum AuthFailure {
    MissingToken,
    UnknownToken,
}

impl AuthFailure {
    const ALL: [Self; 2] = [Self::MissingToken, Self::UnknownToken];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::MissingToken => "missing_token",
            Self::UnknownToken => "unknown_token",
        }
    }
}

#[derive(Clone)]
pub(crate) struct Metrics {
    pub(crate) events_in_flight: Gauge,
    pub(crate) batches_in_flight: Gauge,
    pub(crate) batches_abandoned: Counter,
    pub(crate) slow_read_timeouts: Counter,
    batch_duration_ns: Histogram,
    time_to_first_event_ns: Histogram,
    reply_write_duration_ns: Histogram,
    events_dropped: Arc<[Counter]>,
    protocol_errors: Arc<[Counter]>,
    auth_failures: Arc<[Counter]>,
}

impl Metrics {
    pub(crate) fn new() -> Self {
        Self {
            events_in_flight: gauge!("sph_events_in_flight"),
            batches_in_flight: gauge!("sph_batches_in_flight"),
            batches_abandoned: counter!("sph_batches_abandoned"),
            slow_read_timeouts: counter!("sph_slow_read_timeouts"),
            batch_duration_ns: histogram!("sph_batch_duration_ns"),
            time_to_first_event_ns: histogram!("sph_time_to_first_event_ns"),
            reply_write_duration_ns: histogram!("sph_reply_write_duration_ns"),
            events_dropped: DropReason::ALL
                .into_iter()
                .map(|reason| counter!("sph_events_dropped", "reason" => reason.label()))
                .collect(),
            protocol_errors: ProtocolError::ALL
                .into_iter()
                .map(|error| counter!("sph_protocol_errors", "reason" => error.label()))
                .collect(),
            auth_failures: AuthFailure::ALL
                .into_iter()
                .map(|failure| counter!("sph_auth_failures", "reason" => failure.label()))
                .collect(),
        }
    }

    pub(crate) fn dropped(&self, reason: DropReason) {
        self.events_dropped[reason as usize].increment(1);
    }

    pub(crate) fn protocol_error(&self, error: ProtocolError) {
        self.protocol_errors[error as usize].increment(1);
    }

    pub(crate) fn auth_failed(&self, failure: AuthFailure) {
        self.auth_failures[failure as usize].increment(1);
    }

    pub(crate) fn batch_duration(&self, elapsed: Duration) {
        self.batch_duration_ns.record(elapsed.as_nanos() as f64);
    }

    pub(crate) fn reply_write(&self, elapsed: Duration) {
        self.reply_write_duration_ns
            .record(elapsed.as_nanos() as f64);
    }

    pub(crate) fn time_to_first_event(&self, elapsed: Duration) {
        self.time_to_first_event_ns
            .record(elapsed.as_nanos() as f64);
    }
}
