//! TCP and DNS relay state machines.

use std::pin::pin;

use futures_util::future::{Either, select};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};

use crate::replay::Replay;
use crate::response::ResponseFrames;
use crate::transport::{ConnectError, Connector, DnsResolver, FrameInput, FrameSink, TunnelError};

/// Identifies which side ended the TCP relay. Only an upstream failure may
/// trigger the one fallback connection; a client failure must never replay.
#[derive(Debug)]
pub(crate) enum TcpEnd {
    Client(TunnelError),
    ClientClosed,
    /// `None` is a clean upstream EOF; only an upstream end may trigger fallback.
    Upstream(Option<TunnelError>),
}

impl TcpEnd {
    pub(crate) fn into_result(self) -> Result<(), TunnelError> {
        match self {
            Self::Client(error) | Self::Upstream(Some(error)) => Err(error),
            Self::ClientClosed | Self::Upstream(None) => Ok(()),
        }
    }
}

/// Relays one TCP attempt. Returns the frames not yet written to the upstream.
/// With `allow_fallback`, the first attempt keeps those frames until the peer
/// replies; without it, frames are forwarded directly and nothing is retained.
pub(crate) async fn relay_tcp<I, S, C>(
    input: &I,
    replies: &mut ResponseFrames<S>,
    connector: &C,
    host: &str,
    port: u16,
    initial: Vec<Vec<u8>>,
    allow_fallback: bool,
) -> (TcpEnd, Option<Vec<Vec<u8>>>)
where
    I: FrameInput + ?Sized,
    S: FrameSink,
    C: Connector,
{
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
pub(crate) async fn relay_dns<I, S, D>(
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
        while let Some((query, rest)) = crate::protocol::dns_datagram(remaining) {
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
    host: &str,
    port: u16,
    initial: Vec<Vec<u8>>,
    fallback_host: Option<&str>,
) -> Result<(), TunnelError>
where
    I: FrameInput + ?Sized,
    S: FrameSink,
    C: Connector,
{
    let (end, frames) = relay_tcp(input, replies, connector, host, port, initial, true).await;
    let TcpEnd::Upstream(error) = end else {
        return end.into_result();
    };
    if let Some(error) = input.failure() {
        return Err(error);
    }
    if input.is_closed() {
        return error.map_or(Ok(()), Err);
    }
    let Some(frames) = frames else {
        return error.map_or(Ok(()), Err);
    };
    relay_tcp(
        input,
        replies,
        connector,
        fallback_host.unwrap_or(host),
        port,
        frames,
        false,
    )
    .await
    .0
    .into_result()
}

/// Resolves the first complete header before dispatching the destination.
/// Early data and subsequent WebSocket frames share the same byte stream.
pub(crate) async fn run<I, S, C, D>(
    input: &I,
    sink: S,
    connector: &C,
    resolver: &D,
    mut initial: Vec<u8>,
    fallback_host: Option<&str>,
) -> Result<(), TunnelError>
where
    I: FrameInput + ?Sized,
    S: FrameSink,
    C: Connector,
    D: DnsResolver,
{
    let header = loop {
        if let Some(header) = crate::protocol::parse_header(&initial)? {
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
        crate::protocol::Destination::Tcp { host, port } => {
            relay_tcp_with_fallback(
                input,
                &mut replies,
                connector,
                &host,
                port,
                vec![initial],
                fallback_host,
            )
            .await
        }
        crate::protocol::Destination::Dns => {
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
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
        future::{Future, pending},
        io,
        pin::Pin,
        rc::Rc,
        task::{Context, Poll, Waker},
    };

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;

    struct MockInput {
        frames: RefCell<VecDeque<Vec<u8>>>,
        closed: Cell<bool>,
    }

    impl MockInput {
        fn new(frames: Vec<Vec<u8>>, closed: bool) -> Rc<Self> {
            Rc::new(Self {
                frames: RefCell::new(frames.into()),
                closed: Cell::new(closed),
            })
        }
    }

    impl FrameInput for MockInput {
        async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
            if let Some(frame) = self.frames.borrow_mut().pop_front() {
                return Ok(Some(frame));
            }
            if self.closed.get() {
                return Ok(None);
            }
            pending().await
        }

        fn is_closed(&self) -> bool {
            self.closed.get()
        }

        fn failure(&self) -> Option<TunnelError> {
            None
        }

        async fn wait_for_failure(&self) -> TunnelError {
            pending().await
        }

        async fn wait_for_close(&self) {
            pending::<()>().await;
        }
    }

    struct MockStream {
        input: Rc<MockInput>,
        fail: bool,
        hang_read: bool,
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.hang_read {
                return Poll::Pending;
            }
            self.input.closed.set(true);
            if self.fail {
                Poll::Ready(Err(io::Error::other("upstream failed")))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct MockConnector {
        input: Rc<MockInput>,
        connects: Rc<Cell<usize>>,
        fail: bool,
        closed: bool,
        hang_read: bool,
    }

    impl Connector for MockConnector {
        type Stream = MockStream;

        async fn connect<I: FrameInput + ?Sized>(
            &self,
            _host: &str,
            _port: u16,
            _input: &I,
        ) -> Result<Self::Stream, ConnectError> {
            self.connects.set(self.connects.get() + 1);
            if self.closed {
                return Err(ConnectError::ClientClosed);
            }
            Ok(MockStream {
                input: Rc::clone(&self.input),
                fail: self.fail,
                hang_read: self.hang_read,
            })
        }

        async fn close(&self, _stream: Self::Stream) {}
    }

    struct RecordingSink;

    impl FrameSink for RecordingSink {
        fn send(&mut self, _frame: &[u8]) -> Result<(), TunnelError> {
            Ok(())
        }
    }

    struct UnusedDns;

    impl DnsResolver for UnusedDns {
        async fn resolve(&self, _query: &[u8]) -> Result<Vec<u8>, TunnelError> {
            Err(TunnelError::Transport("unexpected DNS query".into()))
        }
    }

    fn request() -> Vec<u8> {
        let mut request = vec![0; 17];
        request[0] = 1;
        request.push(0);
        request.push(1);
        request.extend_from_slice(&443u16.to_be_bytes());
        request.push(1);
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(b"payload");
        request
    }

    fn poll_once<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("relay future unexpectedly pending"),
        }
    }

    fn run_with(fail: bool) -> (Result<(), TunnelError>, usize) {
        let input = MockInput::new(Vec::new(), false);
        let connects = Rc::new(Cell::new(0));
        let connector = MockConnector {
            input: Rc::clone(&input),
            connects: Rc::clone(&connects),
            fail,
            closed: false,
            hang_read: false,
        };
        let result = poll_once(run(
            input.as_ref(),
            RecordingSink,
            &connector,
            &UnusedDns,
            request(),
            Some("fallback.example"),
        ));
        (result, connects.get())
    }

    #[test]
    fn clean_client_close_does_not_replay_upstream_eof() {
        let (result, connects) = run_with(false);
        assert!(result.is_ok());
        assert_eq!(connects, 1);
    }

    #[test]
    fn clean_client_close_does_not_replay_upstream_error() {
        let (result, connects) = run_with(true);
        assert!(matches!(result, Err(TunnelError::Io(_))));
        assert_eq!(connects, 1);
    }

    #[test]
    fn client_closed_while_connecting_ends_without_fallback() {
        let input = MockInput::new(Vec::new(), true);
        let connects = Rc::new(Cell::new(0));
        let connector = MockConnector {
            input: Rc::clone(&input),
            connects: Rc::clone(&connects),
            fail: false,
            closed: true,
            hang_read: false,
        };
        let result = poll_once(run(
            input.as_ref(),
            RecordingSink,
            &connector,
            &UnusedDns,
            request(),
            Some("fallback.example"),
        ));
        assert!(result.is_ok());
        assert_eq!(connects.get(), 1);
    }

    #[test]
    fn clean_client_close_ends_relay_without_waiting_for_upstream_eof() {
        let input = MockInput::new(Vec::new(), true);
        let connects = Rc::new(Cell::new(0));
        let connector = MockConnector {
            input: Rc::clone(&input),
            connects: Rc::clone(&connects),
            fail: false,
            closed: false,
            hang_read: true,
        };
        let result = poll_once(run(
            input.as_ref(),
            RecordingSink,
            &connector,
            &UnusedDns,
            request(),
            Some("fallback.example"),
        ));
        assert!(result.is_ok());
        assert_eq!(connects.get(), 1);
    }
}
