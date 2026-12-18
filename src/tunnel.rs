use std::{cell::Cell, net::Ipv6Addr, pin::pin, rc::Rc, task::Poll};

use futures_util::{
    future::{pending, poll_fn, select, Either},
    task::AtomicWaker,
};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use worker::{
    js_sys::Uint8Array, Error, Fetch, Headers, Method, Request, RequestInit, Result, Socket,
    WebSocket,
};

use crate::protocol::{decode_early_data, dns_datagram, parse_header, Destination};
use crate::websocket::Input;

const DOH_URL: &str = "https://1.1.1.1/dns-query";
const MAX_RESPONSE_MESSAGE_BYTES: usize = 4 * 1024;

pub(crate) async fn run(
    ws: &WebSocket,
    early_data: Option<String>,
    fallback_host: Option<&str>,
) -> Result<()> {
    let input = Input::listen(ws)?;
    let mut initial = decode_early_data(early_data.as_deref().unwrap_or_default())
        .map_err(|error| Error::from(format!("invalid VLESS early data: {error}")))?;
    let header = loop {
        if let Some(header) = parse_header(&initial)? {
            break header;
        }
        let Some(bytes) = input.next().await? else {
            return Ok(());
        };
        initial.extend_from_slice(&bytes);
    };

    let mut replies = Replies {
        ws,
        input: &input,
        header: Some([header.version, 0]),
    };
    let payload_start = initial.len() - header.payload.len();
    let destination = header.destination;
    if payload_start > 0 {
        initial.drain(..payload_start);
    }
    match destination {
        Destination::Tcp { host, port } => {
            match relay_tcp(&mut replies, &input, &host, port, vec![initial], true).await {
                (TcpEnd::Client(result), _) => result,
                (TcpEnd::Upstream(result), frames) => {
                    if let Some(error) = input.failure() {
                        return Err(error);
                    }
                    let Some(frames) = frames else {
                        return result;
                    };
                    let host = fallback_host.unwrap_or(&host);
                    relay_tcp(&mut replies, &input, host, port, frames, false)
                        .await
                        .0
                        .result()
                }
            }
        }
        Destination::Dns => {
            match select(
                pin!(input.wait_for_failure()),
                pin!(relay_dns(&mut replies, &input, initial)),
            )
            .await
            {
                Either::Left((result, _)) | Either::Right((result, _)) => result,
            }
        }
    }
}

struct Replies<'a> {
    ws: &'a WebSocket,
    input: &'a Input<'a>,
    header: Option<[u8; 2]>,
}

impl Replies<'_> {
    fn send_frame(&self, frame: &[u8]) -> Result<()> {
        // A client-initiated close cannot receive more frames. The upstream
        // socket still has to be drained and closed gracefully in that case.
        if !self.input.is_closed() {
            self.ws.send_with_bytes(frame)?;
        }
        Ok(())
    }

    /// Send one VLESS payload. `prefix` belongs to this payload (for example
    /// a DNS length), whereas the VLESS response header is sent only once.
    /// Combining the prefix and payload in a reused stack buffer avoids an
    /// allocation for every upstream read.
    fn send(&mut self, prefix: &[u8], payload: &[u8]) -> Result<()> {
        let mut leading = [0u8; 4];
        let mut prefix_len = 0;
        if let Some(header) = self.header.take() {
            leading[..header.len()].copy_from_slice(&header);
            prefix_len = header.len();
        }
        leading[prefix_len..prefix_len + prefix.len()].copy_from_slice(prefix);
        prefix_len += prefix.len();
        if prefix_len == 0 {
            for chunk in payload.chunks(MAX_RESPONSE_MESSAGE_BYTES) {
                self.send_frame(chunk)?;
            }
            return Ok(());
        }
        let first_len = payload.len().min(MAX_RESPONSE_MESSAGE_BYTES - prefix_len);
        let mut first = [0u8; MAX_RESPONSE_MESSAGE_BYTES];
        first[..prefix_len].copy_from_slice(&leading[..prefix_len]);
        first[prefix_len..prefix_len + first_len].copy_from_slice(&payload[..first_len]);
        self.send_frame(&first[..prefix_len + first_len])?;
        for chunk in payload[first_len..].chunks(MAX_RESPONSE_MESSAGE_BYTES) {
            self.send_frame(chunk)?;
        }
        Ok(())
    }
}

enum TcpEnd {
    Client(Result<()>),
    Upstream(Result<()>),
}

impl TcpEnd {
    fn result(self) -> Result<()> {
        match self {
            Self::Client(result) | Self::Upstream(result) => result,
        }
    }
}

/// Lets the download half notify an idle upload that it can release replay.
struct ReplySignal {
    set: Cell<bool>,
    waker: AtomicWaker,
}

impl ReplySignal {
    fn new() -> Rc<Self> {
        Rc::new(Self {
            set: Cell::new(false),
            waker: AtomicWaker::new(),
        })
    }

    fn set(&self) {
        self.set.set(true);
        self.waker.wake();
    }

    fn is_set(&self) -> bool {
        self.set.get()
    }

    async fn wait(self: Rc<Self>) {
        poll_fn(|cx| {
            if self.is_set() {
                return Poll::Ready(());
            }
            self.waker.register(cx.waker());
            Poll::Pending
        })
        .await
    }
}

/// Uplink frames retained for the one permitted fallback. Each frame keeps
/// its own allocation, so retaining it does not copy the payload. The shared
/// signal lets the download half release the list when a reply arrives.
struct Replay {
    saved: Vec<Vec<u8>>,
    next: usize,
    replied: Rc<ReplySignal>,
}

impl Replay {
    fn new(saved: Vec<Vec<u8>>) -> Self {
        Self {
            saved,
            next: 0,
            replied: ReplySignal::new(),
        }
    }

    /// Returns true if a reply released the frames on this poll.
    fn discard_after_reply(&mut self) -> bool {
        if self.replied.is_set() {
            if self.saved.is_empty() {
                return false;
            }
            self.saved.clear();
            self.next = 0;
            return true;
        }
        false
    }

    fn into_frames(self) -> Option<Vec<Vec<u8>>> {
        if self.replied.is_set() {
            None
        } else {
            Some(self.saved)
        }
    }
}

async fn connect_tcp(
    input: &Input<'_>,
    host: &str,
    port: u16,
) -> std::result::Result<Socket, TcpEnd> {
    // Workers requires brackets around IPv6 literals in socket addresses.
    let hostname = match host.parse::<Ipv6Addr>() {
        Ok(address) => format!("[{address}]"),
        Err(_) => host.to_owned(),
    };
    let mut socket = Socket::builder()
        .connect(hostname, port)
        .map_err(|error| TcpEnd::Upstream(Err(error)))?;
    let end = match select(pin!(input.wait_for_failure()), pin!(socket.opened())).await {
        Either::Left((result, _)) => Some(TcpEnd::Client(result)),
        Either::Right((Err(error), _)) => Some(TcpEnd::Upstream(Err(error))),
        Either::Right((Ok(_), _)) => None,
    };
    if let Some(end) = end {
        let _ = socket.close().await;
        return Err(end);
    }
    Ok(socket)
}

async fn relay_tcp(
    replies: &mut Replies<'_>,
    input: &Input<'_>,
    host: &str,
    port: u16,
    initial: Vec<Vec<u8>>,
    allow_fallback: bool,
) -> (TcpEnd, Option<Vec<Vec<u8>>>) {
    let socket = match connect_tcp(input, host, port).await {
        Ok(socket) => socket,
        Err(end) => {
            let frames = if allow_fallback && matches!(end, TcpEnd::Upstream(_)) {
                Some(initial)
            } else {
                None
            };
            return (end, frames);
        }
    };
    let (initial, mut replay) = if allow_fallback {
        (Vec::new(), Some(Replay::new(initial)))
    } else {
        (initial, None)
    };
    let (mut reader, mut writer) = io::split(socket);
    let signal = replay.as_ref().map(|replay| Rc::clone(&replay.replied));
    let result = {
        let upload = upload_tcp(&mut writer, input, initial, replay.as_mut());
        let download = async {
            let mut chunk = vec![0; 16 * 1024];
            loop {
                let count = match reader.read(&mut chunk).await {
                    Ok(0) => return TcpEnd::Upstream(Ok(())),
                    Ok(count) => count,
                    Err(error) => return TcpEnd::Upstream(Err(error.into())),
                };
                if let Some(signal) = &signal {
                    signal.set();
                }
                if let Err(error) = replies.send(&[], &chunk[..count]) {
                    return TcpEnd::Client(Err(error));
                }
            }
        };
        let transfer = async {
            match select(pin!(download), pin!(upload)).await {
                Either::Left((result, _)) | Either::Right((result, _)) => result,
            }
        };
        match select(pin!(input.wait_for_failure()), pin!(transfer)).await {
            Either::Left((result, _)) => TcpEnd::Client(result),
            Either::Right((result, _)) => result,
        }
    };
    // Both relay futures are gone, so a reply can release every retained
    // frame before waiting for the socket to close.
    let frames = replay.and_then(Replay::into_frames);
    let _ = reader.unsplit(writer).close().await;
    (result, frames)
}

async fn upload_tcp(
    writer: &mut io::WriteHalf<Socket>,
    input: &Input<'_>,
    initial: Vec<Vec<u8>>,
    mut replay: Option<&mut Replay>,
) -> TcpEnd {
    let mut queued = initial.into_iter();
    loop {
        if let Some(replay) = replay.as_deref_mut() {
            replay.discard_after_reply();
            if let Some(frame) = replay.saved.get(replay.next) {
                if let Err(error) = writer.write_all(frame).await {
                    return TcpEnd::Upstream(Err(error.into()));
                }
                replay.next += 1;
                continue;
            }
        }
        let frame = if let Some(frame) = queued.next() {
            frame
        } else {
            let next = match replay.as_deref() {
                Some(replay) if !replay.replied.is_set() => {
                    let reply = pin!(replay.replied.clone().wait());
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
                        return TcpEnd::Upstream(Err(error.into()));
                    }
                    return pending::<TcpEnd>().await;
                }
                Err(error) => return TcpEnd::Client(Err(error)),
            }
        };
        // Retain the allocation before the first poll: a partial write, or a
        // pending write cancelled by upstream EOF, must replay the whole frame.
        if let Some(replay) = replay.as_deref_mut() {
            if !replay.replied.is_set() && !frame.is_empty() {
                replay.saved.push(frame);
                continue;
            }
        }
        if let Err(error) = writer.write_all(&frame).await {
            return TcpEnd::Upstream(Err(error.into()));
        }
    }
}

async fn relay_dns(
    replies: &mut Replies<'_>,
    input: &Input<'_>,
    mut buffer: Vec<u8>,
) -> Result<()> {
    loop {
        let mut remaining = buffer.as_slice();
        while let Some((query, rest)) = dns_datagram(remaining) {
            let answer = resolve_dns(query).await?;
            let length = u16::try_from(answer.len())
                .map_err(|_| Error::from("DoH response exceeds the VLESS datagram size"))?;
            replies.send(&length.to_be_bytes(), &answer)?;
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

async fn resolve_dns(query: &[u8]) -> Result<Vec<u8>> {
    let headers = Headers::new();
    headers.set("Content-Type", "application/dns-message")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(Uint8Array::from(query).into()));
    let mut response = Fetch::Request(Request::new_with_init(DOH_URL, &init)?)
        .send()
        .await?;
    // 与原版一致：不检查 HTTP 状态码，直接读取并转发响应正文。
    response.bytes().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_buffers_large_payloads_without_limit() {
        let payload = vec![7; 5 * 1024 * 1024];
        let address = payload.as_ptr();
        let frames = Replay::new(vec![payload]).into_frames().unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len(), 5 * 1024 * 1024);
        assert_eq!(frames[0].as_ptr(), address);
    }

    #[test]
    fn replay_keeps_frame_boundaries_and_drops_empty_frames() {
        let frames = Replay::new(vec![vec![1, 2], vec![3, 4, 5], vec![6]])
            .into_frames()
            .unwrap();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames, vec![vec![1, 2], vec![3, 4, 5], vec![6]]);
    }

    #[test]
    fn replay_does_not_copy_or_retain_after_a_reply() {
        let mut replay = Replay::new(vec![vec![1, 2, 3]]);
        replay.next = 1;
        replay.replied.set();
        replay.discard_after_reply();
        assert!(replay.saved.is_empty());
        assert_eq!(replay.next, 0);
        assert_eq!(replay.into_frames(), None);
    }
}
