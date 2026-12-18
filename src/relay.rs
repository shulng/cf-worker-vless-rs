use std::{future::pending, pin::pin};

use futures_util::future::{select, Either};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};

use crate::replay::Replay;
use crate::response::ResponseFrames;
use crate::transport::{ConnectError, Connector, DnsResolver, FrameInput, FrameSink, TunnelError};

/// Identifies which side ended the TCP relay. Only an upstream failure may
/// trigger the one fallback connection; a client failure must never replay.
#[derive(Debug)]
pub(crate) enum TcpEnd {
    Client(TunnelError),
    /// `None` is a clean upstream EOF; only an upstream end may trigger fallback.
    Upstream(Option<TunnelError>),
}

impl TcpEnd {
    pub(crate) fn into_result(self) -> Result<(), TunnelError> {
        match self {
            Self::Client(error) | Self::Upstream(Some(error)) => Err(error),
            Self::Upstream(None) => Ok(()),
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
        if let Some(replay) = replay.as_deref_mut() {
            if let Some(frame) = replay.front() {
                if let Err(error) = writer.write_all(frame).await {
                    return TcpEnd::Upstream(Some(error.into()));
                }
                replay.commit();
                continue;
            }
        }
        let frame = if let Some(frame) = queued.next() {
            frame
        } else {
            let next = match replay.as_deref() {
                Some(replay) if !replay.is_replied() => {
                    let signal = replay.signal();
                    let reply = pin!(signal.wait());
                    match select(pin!(input.next()), reply).await {
                        Either::Left((result, _)) => result,
                        Either::Right(((), _)) => continue,
                    }
                }
                _ => input.next().await,
            };
            match next {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    // A clean close ends only the uplink. Forward FIN so a response
                    // after request EOF can arrive, then keep reading until upstream ends.
                    if let Err(error) = writer.shutdown().await {
                        return TcpEnd::Upstream(Some(error.into()));
                    }
                    return pending::<TcpEnd>().await;
                }
                Err(error) => return TcpEnd::Client(error),
            }
        };
        if let Some(replay) = replay.as_deref_mut() {
            // Retain before the first poll: a partial write, or a pending write
            // cancelled by upstream EOF, must replay the whole frame.
            if let Err(frame) = replay.retain(frame) {
                if let Err(error) = writer.write_all(&frame).await {
                    return TcpEnd::Upstream(Some(error.into()));
                }
            }
        } else if let Err(error) = writer.write_all(&frame).await {
            return TcpEnd::Upstream(Some(error.into()));
        }
    }
}

/// Forwards each length-prefixed DNS query as a DoH POST. A clean close drains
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

/// Resolves the first complete VLESS header before dispatching the destination.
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
            match relay_tcp(
                input,
                &mut replies,
                connector,
                &host,
                port,
                vec![initial],
                true,
            )
            .await
            {
                (TcpEnd::Client(error), _) => Err(error),
                (TcpEnd::Upstream(error), frames) => {
                    if let Some(error) = input.failure() {
                        return Err(error);
                    }
                    let Some(frames) = frames else {
                        return error.map_or(Ok(()), Err);
                    };
                    let host = fallback_host.unwrap_or(&host);
                    relay_tcp(input, &mut replies, connector, host, port, frames, false)
                        .await
                        .0
                        .into_result()
                }
            }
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
