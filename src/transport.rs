use std::{cell::Cell, fmt, task::Poll};

use futures_util::{future::poll_fn, task::AtomicWaker};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::protocol::ProtocolError;

/// Failures that terminate a tunnel with WebSocket close code 1011.
#[derive(Debug)]
pub(crate) enum TunnelError {
    Protocol(ProtocolError),
    Transport(String),
    DnsResponseTooLarge,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => error.fmt(formatter),
            Self::Transport(message) => formatter.write_str(message),
            Self::DnsResponseTooLarge => {
                formatter.write_str("DoH response exceeds the VLESS datagram size")
            }
        }
    }
}

impl std::error::Error for TunnelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::Transport(_) | Self::DnsResponseTooLarge => None,
        }
    }
}

impl From<ProtocolError> for TunnelError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<std::io::Error> for TunnelError {
    fn from(error: std::io::Error) -> Self {
        Self::Transport(error.to_string())
    }
}

/// An ordered, unbounded stream of client frames. A clean close ends the stream
/// after its queued frames; a transport error discards queued frames.
pub(crate) trait FrameInput {
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError>;
    fn is_closed(&self) -> bool;
    fn failure(&self) -> Option<TunnelError>;
    /// Resolves only if the input fails; a clean close never resolves it.
    async fn wait_for_failure(&self) -> TunnelError;
}

pub(crate) trait FrameSink {
    fn send(&mut self, frame: &[u8]) -> Result<(), TunnelError>;
}

/// Distinguishes a failed client from a failed destination so that only the
/// latter can trigger the single fallback connection.
#[derive(Debug)]
pub(crate) enum ConnectError {
    Client(TunnelError),
    Upstream(TunnelError),
}

pub(crate) trait Connector {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    /// Resolves once the connection is open. Cancels and closes the socket if
    /// the client fails while it is connecting.
    async fn connect<I: FrameInput + ?Sized>(
        &self,
        host: &str,
        port: u16,
        input: &I,
    ) -> Result<Self::Stream, ConnectError>;

    /// Releases both halves of a finished stream. Some runtimes need an
    /// explicit full close rather than a writable-half shutdown alone.
    async fn close(&self, stream: Self::Stream);
}

pub(crate) trait DnsResolver {
    async fn resolve(&self, query: &[u8]) -> Result<Vec<u8>, TunnelError>;
}

/// Resolves when the signal is set, including when it was set before waiting.
pub(crate) async fn wait_until_set(set: &Cell<bool>, waker: &AtomicWaker) {
    poll_fn(|context| {
        if set.get() {
            return Poll::Ready(());
        }
        waker.register(context.waker());
        Poll::Pending
    })
    .await;
}
