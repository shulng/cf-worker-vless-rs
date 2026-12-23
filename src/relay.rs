//! Tunnel contracts and the TCP/DNS relay state machines.

use std::{cell::Cell, collections::VecDeque, fmt, pin::pin, rc::Rc, task::Poll};

use futures_util::{
    future::{Either, poll_fn, select},
    task::AtomicWaker,
};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::protocol::{Destination, ProtocolError, dns_datagram, parse_header};

/// Failures that terminate a tunnel with WebSocket close code 1011.
#[derive(Debug)]
pub enum TunnelError {
    Protocol(ProtocolError),
    Transport(String),
    Io(std::io::Error),
    DnsResponseTooLarge,
}

impl TunnelError {
    pub fn transport(message: impl Into<String>) -> Self {
        Self::Transport(message.into())
    }
}

impl fmt::Display for TunnelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => error.fmt(formatter),
            Self::Transport(message) => formatter.write_str(message),
            Self::Io(error) => error.fmt(formatter),
            Self::DnsResponseTooLarge => {
                formatter.write_str("DoH response exceeds the datagram size")
            }
        }
    }
}

impl std::error::Error for TunnelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::Io(error) => Some(error),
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
        Self::Io(error)
    }
}

/// An ordered, unbounded stream of client frames. A clean close ends the stream
/// after its queued frames; a transport error discards queued frames.
pub trait FrameInput {
    /// Returns the next queued frame, or `None` after a clean close.
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError>;
    /// Reports whether the client ended the stream cleanly.
    fn is_closed(&self) -> bool;
    /// Returns the recorded transport error, if any.
    fn failure(&self) -> Option<TunnelError>;
    /// Resolves only if the input fails; a clean close never resolves it.
    async fn wait_for_failure(&self) -> TunnelError;
    /// Resolves only if the client closes cleanly; a transport error never
    /// resolves it.
    async fn wait_for_close(&self);
}

pub trait FrameSink {
    /// Emits one WebSocket frame to the client.
    fn send(&mut self, frame: &[u8]) -> Result<(), TunnelError>;
}

/// Distinguishes a failed client, a clean client close, and a failed
/// destination so that only the latter can trigger the single fallback.
#[derive(Debug)]
pub enum ConnectError {
    Client(TunnelError),
    ClientClosed,
    Upstream(TunnelError),
}

pub trait Connector {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    /// Resolves once the connection is open. Cancels and closes the socket if
    /// the client fails or closes cleanly while it is connecting.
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

pub trait DnsResolver {
    /// Resolves one raw DNS query and returns the raw DNS response.
    async fn resolve(&self, query: &[u8]) -> Result<Vec<u8>, TunnelError>;
}

/// Response framing and ownership of its output sink. Each payload is emitted
/// as one WebSocket message without splitting it. The two-byte response header
/// is emitted once; an optional two-byte prefix (the DNS datagram length)
/// belongs only to the current payload.
struct ResponseFrames<S> {
    header: Option<[u8; 2]>,
    sink: S,
}

impl<S: FrameSink> ResponseFrames<S> {
    const fn new(version: u8, sink: S) -> Self {
        Self {
            header: Some([version, 0]),
            sink,
        }
    }

    /// Sends one payload unchanged. The response header and optional DNS
    /// length prefix share its WebSocket message.
    fn send(&mut self, prefix: Option<[u8; 2]>, payload: &[u8]) -> Result<(), TunnelError> {
        let header = self.header.take();
        if header.is_none() && prefix.is_none() {
            return if payload.is_empty() {
                Ok(())
            } else {
                self.sink.send(payload)
            };
        }
        let mut frame = Vec::with_capacity(
            usize::from(header.is_some()) * 2 + usize::from(prefix.is_some()) * 2 + payload.len(),
        );
        for prefix in [header, prefix].into_iter().flatten() {
            frame.extend_from_slice(&prefix);
        }
        frame.extend_from_slice(payload);
        self.sink.send(&frame)
    }
}

/// Lets the download half wake an idle upload and stop retaining new frames.
/// Frames already accepted are still delivered; setting the signal never
/// discards unsent data. The writer commits each completed write so a
/// cancelled write is retried in full.
#[derive(Default)]
struct ReplySignal {
    replied: Cell<bool>,
    waker: AtomicWaker,
}

impl ReplySignal {
    fn mark_replied(&self) {
        // The first reply wakes the idle upload. Subsequent download chunks
        // must not keep waking a waker that is no longer waiting on us.
        if !self.replied.replace(true) {
            self.waker.wake();
        }
    }

    const fn is_replied(&self) -> bool {
        self.replied.get()
    }

    async fn wait(&self) {
        poll_fn(|context| {
            if self.is_replied() {
                return Poll::Ready(());
            }
            self.waker.register(context.waker());
            Poll::Pending
        })
        .await;
    }
}

/// Uplink frames retained for the one permitted fallback. Frames move in and
/// out without copying, and the queue has no size or frame-count limit.
struct Replay {
    frames: VecDeque<Vec<u8>>,
    written: usize,
    replied: Rc<ReplySignal>,
}

impl Replay {
    fn new(frames: Vec<Vec<u8>>) -> Self {
        Self {
            frames: frames.into(),
            written: 0,
            replied: Rc::new(ReplySignal::default()),
        }
    }

    /// The download half keeps this handle to notify an idle upload.
    fn signal(&self) -> Rc<ReplySignal> {
        Rc::clone(&self.replied)
    }

    fn is_replied(&self) -> bool {
        self.replied.is_replied()
    }

    /// Returns the next frame not yet written, including frames accepted before
    /// a reply. Once a reply was observed and every accepted frame is written,
    /// the queue is released.
    fn front(&mut self) -> Option<&[u8]> {
        if self.written < self.frames.len() {
            return self.frames.get(self.written).map(Vec::as_slice);
        }
        self.release_if_ready();
        None
    }

    /// Marks the front frame as written only after its entire payload was sent.
    /// Written frames remain available for fallback until the peer replies;
    /// after a reply, the queue is released once all accepted frames are written.
    fn commit(&mut self) {
        if self.written < self.frames.len() {
            self.written += 1;
        }
        self.release_if_ready();
    }

    fn release_if_ready(&mut self) {
        if self.is_replied() && self.written == self.frames.len() {
            self.frames.clear();
            self.written = 0;
        }
    }

    /// Retains a new frame before its first poll so a cancelled write can be
    /// retried in full. Once a reply is received, returns the frame to the
    /// caller to send directly. Empty frames carry no data and are ignored.
    fn retain(&mut self, frame: Vec<u8>) -> Result<(), Vec<u8>> {
        if self.is_replied() {
            return Err(frame);
        }
        if frame.is_empty() {
            return Ok(());
        }
        self.frames.push_back(frame);
        Ok(())
    }

    /// Returns all frames needed to reproduce the request on a fallback,
    /// including frames already written, or `None` if a reply released them.
    fn into_frames(self) -> Option<Vec<Vec<u8>>> {
        if self.is_replied() {
            None
        } else {
            Some(self.frames.into())
        }
    }
}

/// Identifies which side ended the TCP relay. Only an upstream failure may
/// trigger the one fallback connection; a client failure must never replay.
#[derive(Debug)]
enum TcpEnd {
    Client(TunnelError),
    ClientClosed,
    /// `None` is a clean upstream EOF; only an upstream end may trigger fallback.
    Upstream(Option<TunnelError>),
}

impl TcpEnd {
    fn into_result(self) -> Result<(), TunnelError> {
        match self {
            Self::Client(error) | Self::Upstream(Some(error)) => Err(error),
            Self::ClientClosed | Self::Upstream(None) => Ok(()),
        }
    }
}

#[derive(Clone, Copy)]
struct TcpTarget<'host> {
    host: &'host str,
    port: u16,
}

struct TcpAttempt {
    initial: Vec<Vec<u8>>,
    allow_fallback: bool,
}

/// Relays one TCP attempt. Returns the frames not yet written to the upstream.
/// When `allow_fallback` is set, the first attempt keeps those frames until the
/// peer replies; otherwise, frames are forwarded directly and nothing is retained.
async fn relay_tcp<I, S, C>(
    input: &I,
    replies: &mut ResponseFrames<S>,
    connector: &C,
    target: TcpTarget<'_>,
    attempt: TcpAttempt,
) -> (TcpEnd, Option<Vec<Vec<u8>>>)
where
    I: FrameInput + ?Sized,
    S: FrameSink,
    C: Connector,
{
    let TcpTarget { host, port } = target;
    let TcpAttempt {
        initial,
        allow_fallback,
    } = attempt;
    let socket = match connector.connect(host, port, input).await {
        Ok(socket) => socket,
        Err(ConnectError::Client(error)) => return (TcpEnd::Client(error), None),
        Err(ConnectError::ClientClosed) => return (TcpEnd::ClientClosed, None),
        Err(ConnectError::Upstream(error)) => {
            let frames = allow_fallback.then_some(initial);
            return (TcpEnd::Upstream(Some(error)), frames);
        }
    };
    let (initial, mut replay) = if allow_fallback {
        (Vec::new(), Some(Replay::new(initial)))
    } else {
        (initial, None)
    };
    let (mut reader, mut writer) = io::split(socket);
    let signal = replay.as_ref().map(Replay::signal);
    let result = {
        let upload = upload_tcp(&mut writer, input, initial, replay.as_mut());
        let download = async {
            let mut chunk = vec![0; 16 * 1024];
            loop {
                let count = match reader.read(&mut chunk).await {
                    Ok(0) => return TcpEnd::Upstream(None),
                    Ok(count) => count,
                    Err(error) => {
                        return TcpEnd::Upstream(Some(error.into()));
                    }
                };
                if let Some(signal) = &signal {
                    signal.mark_replied();
                }
                if let Err(error) = replies.send(None, &chunk[..count]) {
                    return TcpEnd::Client(error);
                }
            }
        };
        let transfer = async {
            match select(pin!(download), pin!(upload)).await {
                Either::Left((result, _)) | Either::Right((result, _)) => result,
            }
        };
        match select(pin!(input.wait_for_failure()), pin!(transfer)).await {
            Either::Left((error, _)) => TcpEnd::Client(error),
            Either::Right((result, _)) => result,
        }
    };
    // Both relay futures are gone, so a reply can release every retained
    // frame before waiting for the socket to close.
    let frames = replay.and_then(Replay::into_frames);
    // Close both halves. Shutting down only the writable half leaves the
    // socket open and can prevent the fallback from being accepted.
    connector.close(reader.unsplit(writer)).await;
    (result, frames)
}

async fn upload_tcp<I, S>(
    writer: &mut io::WriteHalf<S>,
    input: &I,
    initial: Vec<Vec<u8>>,
    mut replay: Option<&mut Replay>,
) -> TcpEnd
where
    I: FrameInput + ?Sized,
    S: tokio::io::AsyncWrite + Unpin,
{
    let mut queued = initial.into_iter();
    loop {
        if let Some(replay) = replay.as_deref_mut()
            && let Some(frame) = replay.front()
        {
            if let Err(error) = writer.write_all(frame).await {
                return TcpEnd::Upstream(Some(error.into()));
            }
            replay.commit();
            continue;
        }
        let frame = if let Some(frame) = queued.next() {
            frame
        } else {
            let next = match replay.as_deref() {
                Some(replay) if !replay.is_replied() => {
                    let signal = replay.signal();
                    let notified = pin!(signal.wait());
                    match select(pin!(input.next()), notified).await {
                        Either::Left((result, _)) => result,
                        Either::Right(((), _)) => continue,
                    }
                }
                _ => input.next().await,
            };
            match next {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    // WebSocket has no half-close: once the client closes, no
                    // further response can be delivered. Forward FIN best-effort
                    // and stop instead of waiting forever for upstream EOF.
                    let _ = writer.shutdown().await;
                    return TcpEnd::ClientClosed;
                }
                Err(error) => return TcpEnd::Client(error),
            }
        };
        if let Some(replay) = replay.as_deref_mut() {
            // Retain before the first poll: a partial write, or a pending write
            // cancelled by upstream EOF, must replay the whole frame.
            if let Err(frame) = replay.retain(frame)
                && let Err(error) = writer.write_all(&frame).await
            {
                return TcpEnd::Upstream(Some(error.into()));
            }
        } else if let Err(error) = writer.write_all(&frame).await {
            return TcpEnd::Upstream(Some(error.into()));
        }
    }
}

/// Forwards each length-prefixed DNS query as a `DoH` POST. A clean close drains
/// complete queries already buffered, then ends; an incomplete datagram is not sent.
async fn relay_dns<I, S, D>(
    replies: &mut ResponseFrames<S>,
    input: &I,
    resolver: &D,
    mut buffer: Vec<u8>,
) -> Result<(), TunnelError>
where
    I: FrameInput + ?Sized,
    S: FrameSink,
    D: DnsResolver,
{
    loop {
        let mut remaining = buffer.as_slice();
        while let Some((query, rest)) = dns_datagram(remaining) {
            let answer = resolver.resolve(query).await?;
            let length =
                u16::try_from(answer.len()).map_err(|_| TunnelError::DnsResponseTooLarge)?;
            replies.send(Some(length.to_be_bytes()), &answer)?;
            remaining = rest;
        }
        let consumed = buffer.len() - remaining.len();
        buffer.drain(..consumed);
        let Some(bytes) = input.next().await? else {
            return Ok(());
        };
        buffer.extend_from_slice(&bytes);
    }
}

async fn relay_tcp_with_fallback<I, S, C>(
    input: &I,
    replies: &mut ResponseFrames<S>,
    connector: &C,
    mut target: TcpTarget<'_>,
    fallback_host: Option<&str>,
    initial: Vec<Vec<u8>>,
) -> Result<(), TunnelError>
where
    I: FrameInput + ?Sized,
    S: FrameSink,
    C: Connector,
{
    let fallback = fallback_host.map(|spec| {
        let (host, port) = spec
            .rsplit_once(':')
            .and_then(|(host, port)| port.parse().ok().map(|port| (host, port)))
            .unwrap_or((spec, target.port));
        TcpTarget { host, port }
    });
    let mut initial = initial;
    let mut allow_fallback = true;
    loop {
        let (end, frames) = relay_tcp(
            input,
            replies,
            connector,
            target,
            TcpAttempt {
                initial,
                allow_fallback,
            },
        )
        .await;
        let TcpEnd::Upstream(error) = end else {
            return end.into_result();
        };
        if allow_fallback {
            if let Some(error) = input.failure() {
                return Err(error);
            }
            if !input.is_closed()
                && let Some(frames) = frames
            {
                target = fallback.unwrap_or(target);
                initial = frames;
                allow_fallback = false;
                continue;
            }
        }
        return error.map_or(Ok(()), Err);
    }
}

/// Resolves the first complete header before dispatching the destination.
/// WebSocket frames share the same byte stream until the header is complete.
pub async fn run<I, S, C, D>(
    input: &I,
    sink: S,
    connector: &C,
    resolver: &D,
    fallback_host: Option<&str>,
) -> Result<(), TunnelError>
where
    I: FrameInput + ?Sized,
    S: FrameSink,
    C: Connector,
    D: DnsResolver,
{
    let mut initial = Vec::new();
    let header = loop {
        if let Some(header) = parse_header(&initial)? {
            break header;
        }
        let Some(bytes) = input.next().await? else {
            return Ok(());
        };
        initial.extend_from_slice(&bytes);
    };
    let mut replies = ResponseFrames::new(header.version, sink);
    let payload_start = initial.len() - header.payload.len();
    let destination = header.destination;
    if payload_start > 0 {
        initial.drain(..payload_start);
    }
    match destination {
        Destination::Tcp { host, port } => {
            let target = TcpTarget { host: &host, port };
            relay_tcp_with_fallback(
                input,
                &mut replies,
                connector,
                target,
                fallback_host,
                vec![initial],
            )
            .await
        }
        Destination::Dns => {
            match select(
                pin!(input.wait_for_failure()),
                pin!(relay_dns(&mut replies, input, resolver, initial)),
            )
            .await
            {
                Either::Left((error, _)) => Err(error),
                Either::Right((result, _)) => result,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unused_async_trait_impl)]
#[path = "../test/relay.rs"]
mod tests;
