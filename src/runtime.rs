//! Workers runtime adapters. Network errors and JavaScript values stop here.

use std::net::Ipv6Addr;

use futures_util::future::{Either, select};
use worker::{Fetch, Headers, Method, Request, RequestInit, Socket, WebSocket, js_sys::Uint8Array};

use crate::protocol::decode_early_data;
use crate::relay;
use crate::transport::{ConnectError, Connector, DnsResolver, FrameInput, FrameSink, TunnelError};
use crate::websocket::Input;

const DOH_URL: &str = "https://1.1.1.1/dns-query";

fn transport_error(error: &worker::Error) -> TunnelError {
    TunnelError::Transport(error.to_string())
}

pub(crate) struct WorkerInput<'sock>(Input<'sock>);

impl<'sock> WorkerInput<'sock> {
    pub(crate) fn listen(socket: &'sock WebSocket) -> Result<Self, TunnelError> {
        Input::listen(socket)
            .map(Self)
            .map_err(|error| transport_error(&error))
    }
}

impl FrameInput for WorkerInput<'_> {
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
        self.0.next().await.map_err(|error| transport_error(&error))
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    fn failure(&self) -> Option<TunnelError> {
        self.0.failure().map(|error| transport_error(&error))
    }

    async fn wait_for_failure(&self) -> TunnelError {
        self.0.wait_for_failure().await.err().map_or_else(
            || TunnelError::Transport("WebSocket input stopped unexpectedly".into()),
            |error| transport_error(&error),
        )
    }

    async fn wait_for_close(&self) {
        self.0.wait_for_close().await;
    }
}

struct WorkerSink<'sock> {
    socket: &'sock WebSocket,
    input: &'sock WorkerInput<'sock>,
}

impl FrameSink for WorkerSink<'_> {
    fn send(&mut self, frame: &[u8]) -> Result<(), TunnelError> {
        // A client-initiated close cannot receive more frames. The upstream
        // socket still has to be drained and closed gracefully in that case.
        if !self.input.is_closed() {
            self.socket
                .send_with_bytes(frame)
                .map_err(|error| transport_error(&error))?;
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
        if input.is_closed() {
            return Err(ConnectError::ClientClosed);
        }
        if let Some(error) = input.failure() {
            return Err(ConnectError::Client(error));
        }
        // Workers requires brackets around IPv6 literals in socket addresses.
        let hostname = match host.parse::<Ipv6Addr>() {
            Ok(address) => format!("[{address}]"),
            Err(_) => host.to_owned(),
        };
        let mut socket = Socket::builder()
            .connect(hostname, port)
            .map_err(|error| ConnectError::Upstream(transport_error(&error)))?;
        let end = match select(
            std::pin::pin!(wait_for_client_end(input)),
            std::pin::pin!(socket.opened()),
        )
        .await
        {
            Either::Left((error, _)) => Some(error),
            Either::Right((Err(error), _)) => Some(ConnectError::Upstream(transport_error(&error))),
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

/// Resolves when the client fails or closes cleanly while connecting.
async fn wait_for_client_end<I: FrameInput + ?Sized>(input: &I) -> ConnectError {
    match select(
        std::pin::pin!(input.wait_for_failure()),
        std::pin::pin!(input.wait_for_close()),
    )
    .await
    {
        Either::Left((error, _)) => ConnectError::Client(error),
        Either::Right(((), _)) => ConnectError::ClientClosed,
    }
}

impl DnsResolver for Workers {
    async fn resolve(&self, query: &[u8]) -> Result<Vec<u8>, TunnelError> {
        let headers = Headers::new();
        headers
            .set("Content-Type", "application/dns-message")
            .map_err(|error| transport_error(&error))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(Uint8Array::from(query).into()));
        let request =
            Request::new_with_init(DOH_URL, &init).map_err(|error| transport_error(&error))?;
        let mut response = Fetch::Request(request)
            .send()
            .await
            .map_err(|error| transport_error(&error))?;
        // Match the original worker: ignore the HTTP status and forward the
        // response body as-is.
        response
            .bytes()
            .await
            .map_err(|error| transport_error(&error))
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

#[cfg(test)]
#[allow(clippy::unused_async_trait_impl)]
mod tests {
    use std::{
        future::{Future, pending, poll_fn},
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use super::*;

    struct ClosedInput;

    impl FrameInput for ClosedInput {
        async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
            Ok(None)
        }

        fn is_closed(&self) -> bool {
            true
        }

        fn failure(&self) -> Option<TunnelError> {
            None
        }

        async fn wait_for_failure(&self) -> TunnelError {
            pending().await
        }

        async fn wait_for_close(&self) {
            poll_fn(|_| Poll::Ready(())).await;
        }
    }

    struct FailedInput;

    impl FrameInput for FailedInput {
        async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
            Ok(None)
        }

        fn is_closed(&self) -> bool {
            false
        }

        fn failure(&self) -> Option<TunnelError> {
            Some(TunnelError::Transport("client failed".into()))
        }

        async fn wait_for_failure(&self) -> TunnelError {
            TunnelError::Transport("client failed".into())
        }

        async fn wait_for_close(&self) {
            pending::<()>().await;
        }
    }

    fn poll_once<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("connect future unexpectedly pending"),
        }
    }

    #[test]
    fn wait_for_client_end_reports_clean_close() {
        match poll_once(wait_for_client_end(&ClosedInput)) {
            ConnectError::ClientClosed => {}
            other => panic!("unexpected connect error: {other:?}"),
        }
    }

    #[test]
    fn wait_for_client_end_reports_failure() {
        match poll_once(wait_for_client_end(&FailedInput)) {
            ConnectError::Client(TunnelError::Transport(message)) => {
                assert_eq!(message, "client failed");
            }
            other => panic!("unexpected connect error: {other:?}"),
        }
    }

    #[test]
    fn workers_connect_rejects_closed_input_before_opening_socket() {
        let result = poll_once(Workers.connect("example.com", 443, &ClosedInput));
        assert!(matches!(result, Err(ConnectError::ClientClosed)));
    }
}
