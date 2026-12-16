use std::{net::Ipv6Addr, pin::pin};

use futures_util::{
    future::{select, Either},
    StreamExt,
};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use worker::{
    js_sys::Uint8Array, Error, EventStream, Fetch, Headers, Method, Request, RequestInit, Result,
    Socket, WebSocket, WebsocketEvent,
};

use crate::protocol::{decode_early_data, dns_datagram, parse_header, Destination};

const DOH_URL: &str = "https://1.1.1.1/dns-query";

pub(crate) async fn run(
    ws: &WebSocket,
    early_data: Option<String>,
    fallback_host: Option<&str>,
) -> Result<()> {
    let mut events = ws.events()?;
    let mut initial = decode_early_data(early_data.as_deref().unwrap_or_default())
        .map_err(|error| Error::from(format!("invalid VLESS early data: {error}")))?;
    let header = loop {
        if let Some(header) = parse_header(&initial)? {
            break header;
        }
        let Some(bytes) = next_binary(&mut events).await? else {
            return Ok(());
        };
        initial.extend_from_slice(&bytes);
    };

    let mut replies = Replies {
        ws,
        header: Some([header.version, 0]),
    };
    match header.destination {
        Destination::Tcp { host, port } => {
            let end = relay_tcp(&mut replies, &mut events, &host, port, header.payload).await?;
            if end == TcpEnd::NoReply {
                let host = fallback_host.unwrap_or(&host);
                relay_tcp(&mut replies, &mut events, host, port, header.payload).await?;
            }
            Ok(())
        }
        Destination::Dns => relay_dns(&mut replies, &mut events, header.payload).await,
    }
}

async fn next_binary(events: &mut EventStream<'_>) -> Result<Option<Vec<u8>>> {
    match events.next().await.transpose()? {
        Some(WebsocketEvent::Message(message)) => message
            .bytes()
            .map(Some)
            .ok_or_else(|| Error::from("expected a binary WebSocket frame")),
        Some(WebsocketEvent::Close(_)) | None => Ok(None),
    }
}

struct Replies<'a> {
    ws: &'a WebSocket,
    header: Option<[u8; 2]>,
}

impl Replies<'_> {
    fn send(&mut self, payload: &[u8]) -> Result<()> {
        if let Some(header) = self.header.take() {
            let mut frame = Vec::with_capacity(header.len() + payload.len());
            frame.extend_from_slice(&header);
            frame.extend_from_slice(payload);
            self.ws.send_with_bytes(frame)
        } else {
            self.ws.send_with_bytes(payload)
        }
    }
}

#[derive(PartialEq, Eq)]
enum TcpEnd {
    Finished,
    NoReply,
}

async fn relay_tcp(
    replies: &mut Replies<'_>,
    events: &mut EventStream<'_>,
    host: &str,
    port: u16,
    initial: &[u8],
) -> Result<TcpEnd> {
    // Workers requires brackets around IPv6 literals in socket addresses.
    let hostname = match host.parse::<Ipv6Addr>() {
        Ok(address) => format!("[{address}]"),
        Err(_) => host.to_owned(),
    };
    let socket = Socket::builder().connect(hostname, port)?;
    let (mut reader, mut writer) = io::split(socket);
    let result = {
        let upload = async {
            writer.write_all(initial).await?;
            while let Some(bytes) = next_binary(events).await? {
                writer.write_all(&bytes).await?;
            }
            Ok(TcpEnd::Finished)
        };
        let download = async {
            let mut chunk = vec![0; 16 * 1024];
            loop {
                let count = reader.read(&mut chunk).await?;
                if count == 0 {
                    return Ok(if replies.header.is_some() {
                        TcpEnd::NoReply
                    } else {
                        TcpEnd::Finished
                    });
                }
                replies.send(&chunk[..count])?;
            }
        };
        match select(pin!(upload), pin!(download)).await {
            Either::Left((result, _)) | Either::Right((result, _)) => result,
        }
    };
    let _ = reader.unsplit(writer).close().await;
    result
}

async fn relay_dns(
    replies: &mut Replies<'_>,
    events: &mut EventStream<'_>,
    initial: &[u8],
) -> Result<()> {
    let mut buffer = initial.to_vec();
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
        let Some(bytes) = next_binary(events).await? else {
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
    if !(200..300).contains(&response.status_code()) {
        return Err(Error::from(format!("DoH HTTP {}", response.status_code())));
    }
    response.bytes().await
}
