//! Workers runtime adapters. Network errors and JavaScript values stop here.

use std::net::Ipv6Addr;

use futures_util::future::{select, Either};
use worker::{js_sys::Uint8Array, Fetch, Headers, Method, Request, RequestInit, Socket, WebSocket};

use crate::protocol::decode_early_data;
use crate::relay;
use crate::transport::{ConnectError, Connector, DnsResolver, FrameInput, FrameSink, TunnelError};
use crate::websocket::Input;

const DOH_URL: &str = "https://1.1.1.1/dns-query";

fn transport_error(error: worker::Error) -> TunnelError {
    TunnelError::Transport(error.to_string())
}

pub(crate) struct WorkerInput<'a>(Input<'a>);

impl<'a> WorkerInput<'a> {
    pub(crate) fn listen(socket: &'a WebSocket) -> Result<Self, TunnelError> {
        Input::listen(socket).map(Self).map_err(transport_error)
    }
}

impl FrameInput for WorkerInput<'_> {
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
        self.0.next().await.map_err(transport_error)
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    fn failure(&self) -> Option<TunnelError> {
        self.0.failure().map(transport_error)
    }

    async fn wait_for_failure(&self) -> TunnelError {
        self.0
            .wait_for_failure()
            .await
            .err()
            .map(transport_error)
            .unwrap_or_else(|| {
                TunnelError::Transport("WebSocket input stopped unexpectedly".into())
            })
    }
}

struct WorkerSink<'a> {
    socket: &'a WebSocket,
    input: &'a WorkerInput<'a>,
}

impl FrameSink for WorkerSink<'_> {
    fn send(&mut self, frame: &[u8]) -> Result<(), TunnelError> {
        // A client-initiated close cannot receive more frames. The upstream
        // socket still has to be drained and closed gracefully in that case.
        if !self.input.is_closed() {
            self.socket
                .send_with_bytes(frame)
                .map_err(transport_error)?;
        }
        Ok(())
    }
}

struct Workers;

impl Connector for Workers {
    type Stream = Socket;

    async fn connect<I: FrameInput + ?Sized>(
        &self,
        host: &str,
        port: u16,
        input: &I,
    ) -> Result<Self::Stream, ConnectError> {
        // Workers requires brackets around IPv6 literals in socket addresses.
        let hostname = match host.parse::<Ipv6Addr>() {
            Ok(address) => format!("[{address}]"),
            Err(_) => host.to_owned(),
        };
        let mut socket = Socket::builder()
            .connect(hostname, port)
            .map_err(|error| ConnectError::Upstream(transport_error(error)))?;
        let end = match select(
            std::pin::pin!(input.wait_for_failure()),
            std::pin::pin!(socket.opened()),
        )
        .await
        {
            Either::Left((error, _)) => Some(ConnectError::Client(error)),
            Either::Right((Err(error), _)) => Some(ConnectError::Upstream(transport_error(error))),
            Either::Right((Ok(_), _)) => None,
        };
        if let Some(error) = end {
            let _ = socket.close().await;
            return Err(error);
        }
        Ok(socket)
    }

    async fn close(&self, mut socket: Self::Stream) {
        let _ = socket.close().await;
    }
}

impl DnsResolver for Workers {
    async fn resolve(&self, query: &[u8]) -> Result<Vec<u8>, TunnelError> {
        let headers = Headers::new();
        headers
            .set("Content-Type", "application/dns-message")
            .map_err(transport_error)?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(Uint8Array::from(query).into()));
        let request = Request::new_with_init(DOH_URL, &init).map_err(transport_error)?;
        let mut response = Fetch::Request(request)
            .send()
            .await
            .map_err(transport_error)?;
        // 与原版一致：不检查 HTTP 状态码，直接读取并转发响应正文。
        response.bytes().await.map_err(transport_error)
    }
}

/// Owns the Workers adapters for one accepted WebSocket. The returned future
/// only reports protocol or transport errors; closing the socket is the caller's job.
pub(crate) async fn serve(
    socket: &WebSocket,
    early_data: Option<String>,
    fallback_host: Option<&str>,
) -> Result<(), TunnelError> {
    let input = WorkerInput::listen(socket)?;
    let sink = WorkerSink {
        socket,
        input: &input,
    };
    let workers = Workers;
    let initial = decode_early_data(early_data.as_deref().unwrap_or_default())?;
    relay::run(&input, sink, &workers, &workers, initial, fallback_host).await
}
