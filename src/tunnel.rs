use std::{cell::RefCell, net::Ipv6Addr, pin::pin};

use futures_util::future::{pending, select, Either};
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
    initial.drain(..payload_start);
    match destination {
        Destination::Tcp { host, port } => {
            let replay = RefCell::new(Replay::Buffered(Vec::new()));
            match relay_tcp(&mut replies, &input, &host, port, initial, Some(&replay)).await {
                TcpEnd::Client(result) => result,
                TcpEnd::Upstream(result) => {
                    if let Some(error) = input.failure() {
                        return Err(error);
                    }
                    let bytes = match replay.into_inner() {
                        Replay::Buffered(bytes) => bytes,
                        Replay::Replied => return result,
                    };
                    let host = fallback_host.unwrap_or(&host);
                    relay_tcp(&mut replies, &input, host, port, bytes, None)
                        .await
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

    fn send(&mut self, mut payload: &[u8]) -> Result<()> {
        if let Some(header) = self.header.take() {
            let first_len = payload.len().min(MAX_RESPONSE_MESSAGE_BYTES - header.len());
            let (first, remaining) = payload.split_at(first_len);
            let mut frame = Vec::with_capacity(header.len() + first.len());
            frame.extend_from_slice(&header);
            frame.extend_from_slice(first);
            self.send_frame(&frame)?;
            payload = remaining;
        }
        for chunk in payload.chunks(MAX_RESPONSE_MESSAGE_BYTES) {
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

enum Replay {
    Buffered(Vec<u8>),
    Replied,
}

impl Replay {
    fn remember(&mut self, bytes: &[u8]) {
        if let Self::Buffered(saved) = self {
            saved.extend_from_slice(bytes);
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
    initial: Vec<u8>,
    replay: Option<&RefCell<Replay>>,
) -> TcpEnd {
    let socket = match connect_tcp(input, host, port).await {
        Ok(socket) => socket,
        Err(end) => {
            if let (TcpEnd::Upstream(_), Some(replay)) = (&end, replay) {
                replay.replace(Replay::Buffered(initial));
            }
            return end;
        }
    };
    if let Some(replay) = replay {
        replay.borrow_mut().remember(&initial);
    }
    let (mut reader, mut writer) = io::split(socket);
    let result = {
        let upload = upload_tcp(&mut writer, input, initial, replay);
        let download = async {
            let mut replay = replay;
            let mut chunk = vec![0; 16 * 1024];
            loop {
                let count = match reader.read(&mut chunk).await {
                    Ok(0) => return TcpEnd::Upstream(Ok(())),
                    Ok(count) => count,
                    Err(error) => return TcpEnd::Upstream(Err(error.into())),
                };
                if let Some(replay) = replay.take() {
                    replay.replace(Replay::Replied);
                }
                if let Err(error) = replies.send(&chunk[..count]) {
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
    let _ = reader.unsplit(writer).close().await;
    result
}

async fn upload_tcp(
    writer: &mut io::WriteHalf<Socket>,
    input: &Input<'_>,
    initial: Vec<u8>,
    replay: Option<&RefCell<Replay>>,
) -> TcpEnd {
    if let Err(error) = writer.write_all(&initial).await {
        return TcpEnd::Upstream(Err(error.into()));
    }
    drop(initial);
    loop {
        let bytes = match input.next().await {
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
        };
        // Record the whole frame before writing: a partial write may still
        // reach the first upstream, but the fallback needs the complete frame.
        if let Some(replay) = replay {
            replay.borrow_mut().remember(&bytes);
        }
        if let Err(error) = writer.write_all(&bytes).await {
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
            let mut frame = Vec::with_capacity(2 + answer.len());
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&answer);
            replies.send(&frame)?;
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
        let mut replay = Replay::Buffered(Vec::new());
        let payload = vec![7; 5 * 1024 * 1024];
        replay.remember(&payload);
        assert!(matches!(replay, Replay::Buffered(bytes) if bytes == payload));
    }
}
