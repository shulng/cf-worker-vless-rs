//! Cloudflare Workers adapters and the WebSocket event bridge.

use std::{
    cell::{Ref, RefCell, RefMut},
    collections::VecDeque,
    net::Ipv6Addr,
    pin::pin,
    rc::Rc,
    task::Poll,
};

use futures_util::{
    future::{Either, poll_fn, select},
    task::AtomicWaker,
};
use web_sys::{Event, EventTarget, MessageEvent};
use worker::{
    Fetch, Headers, Method, Request, RequestInit, Socket, WebSocket,
    js_sys::{ArrayBuffer, Uint8Array},
    wasm_bindgen::{JsCast, closure::Closure},
};

use crate::{
    protocol::decode_early_data,
    tunnel::{self, ConnectError, Connector, DnsResolver, FrameInput, FrameSink, TunnelError},
};

const DOH_URL: &str = "https://1.1.1.1/dns-query";

fn transport_error(error: &worker::Error) -> TunnelError {
    TunnelError::transport(error.to_string())
}

#[derive(Clone, Copy)]
enum InputEnd {
    /// The peer closed the socket cleanly.
    Closed,
    /// The transport reported an error.
    Failed(&'static str),
}

impl InputEnd {
    fn result(self) -> Result<(), TunnelError> {
        match self {
            Self::Closed => Ok(()),
            Self::Failed(message) => Err(TunnelError::transport(message)),
        }
    }
}

#[derive(Default)]
struct State {
    queue: VecDeque<Vec<u8>>,
    end: Option<InputEnd>,
}

impl State {
    fn finish(&mut self, end: InputEnd) {
        if self.end.is_none() {
            self.end = Some(end);
            if matches!(end, InputEnd::Failed(_)) {
                self.queue.clear();
            }
        }
    }
}

#[derive(Default)]
struct Shared {
    state: RefCell<State>,
    ready: AtomicWaker,
}

impl Shared {
    fn state(&self) -> Ref<'_, State> {
        self.state
            .try_borrow()
            .expect("WebSocket state is never borrowed across callbacks")
    }

    fn state_mut(&self) -> RefMut<'_, State> {
        self.state
            .try_borrow_mut()
            .expect("WebSocket state is never borrowed across callbacks")
    }

    fn receive(&self, event: Event) {
        let mut state = self.state_mut();
        if state.end.is_some() {
            return;
        }
        let data = event.unchecked_into::<MessageEvent>().data();
        match data.dyn_into::<ArrayBuffer>() {
            Ok(bytes) => state.queue.push_back(Uint8Array::new(&bytes).to_vec()),
            Err(_) => state.finish(InputEnd::Failed("expected a binary WebSocket frame")),
        }
        drop(state);
        self.ready.wake();
    }

    fn finish(&self, end: InputEnd) {
        self.state_mut().finish(end);
        self.ready.wake();
    }
}

type EventListener = (&'static str, Closure<dyn FnMut(Event)>);

pub(crate) struct WebSocketInput<'sock> {
    target: &'sock EventTarget,
    shared: Rc<Shared>,
    listeners: Vec<EventListener>,
}

impl<'sock> WebSocketInput<'sock> {
    pub(crate) fn listen(socket: &'sock WebSocket) -> worker::Result<Self> {
        let mut input = Self {
            target: socket.as_ref().as_ref(),
            shared: Rc::new(Shared::default()),
            listeners: Vec::with_capacity(3),
        };
        input.add_listener("message", Shared::receive)?;
        input.add_listener("close", |shared, _| shared.finish(InputEnd::Closed))?;
        input.add_listener("error", |shared, _| {
            shared.finish(InputEnd::Failed("WebSocket receive error"));
        })?;
        Ok(input)
    }

    fn add_listener(
        &mut self,
        name: &'static str,
        listener: impl Fn(&Shared, Event) + 'static,
    ) -> worker::Result<()> {
        let shared = Rc::clone(&self.shared);
        let callback =
            Closure::<dyn FnMut(Event)>::wrap_assert_unwind_safe(Box::new(move |event| {
                listener(&shared, event);
            }));
        self.target
            .add_event_listener_with_callback(name, callback.as_ref().unchecked_ref())?;
        self.listeners.push((name, callback));
        Ok(())
    }

    fn terminal_state(&self) -> Option<InputEnd> {
        self.shared.state().end
    }

    async fn wait_for_matching_end(&self, matches: impl Fn(InputEnd) -> bool) -> InputEnd {
        poll_fn(|context| {
            if let Some(end) = self.terminal_state()
                && matches(end)
            {
                return Poll::Ready(end);
            }
            self.shared.ready.register(context.waker());
            Poll::Pending
        })
        .await
    }
}

impl FrameInput for WebSocketInput<'_> {
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
        poll_fn(|context| {
            let mut state = self.shared.state_mut();
            if let Some(frame) = state.queue.pop_front() {
                return Poll::Ready(Ok(Some(frame)));
            }
            if let Some(end) = state.end {
                let result = match end {
                    InputEnd::Closed => Ok(None),
                    InputEnd::Failed(message) => Err(TunnelError::transport(message)),
                };
                return Poll::Ready(result);
            }
            self.shared.ready.register(context.waker());
            Poll::Pending
        })
        .await
    }

    fn is_closed(&self) -> bool {
        matches!(self.terminal_state(), Some(InputEnd::Closed))
    }

    fn failure(&self) -> Option<TunnelError> {
        match self.terminal_state() {
            Some(InputEnd::Failed(message)) => Some(TunnelError::transport(message)),
            Some(InputEnd::Closed) | None => None,
        }
    }

    async fn wait_for_failure(&self) -> TunnelError {
        self.wait_for_matching_end(|end| matches!(end, InputEnd::Failed(_)))
            .await
            .result()
            .err()
            .unwrap_or_else(|| TunnelError::transport("WebSocket input stopped unexpectedly"))
    }

    async fn wait_for_close(&self) {
        self.wait_for_matching_end(|end| matches!(end, InputEnd::Closed))
            .await;
    }
}

impl Drop for WebSocketInput<'_> {
    fn drop(&mut self) {
        for (name, callback) in &self.listeners {
            let _ = self
                .target
                .remove_event_listener_with_callback(name, callback.as_ref().unchecked_ref());
        }
    }
}

struct WorkerSink<'sock> {
    socket: &'sock WebSocket,
    input: &'sock WebSocketInput<'sock>,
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

struct WorkerRuntime;

impl Connector for WorkerRuntime {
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
        let end = match select(pin!(wait_for_client_end(input)), pin!(socket.opened())).await {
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
    match select(pin!(input.wait_for_failure()), pin!(input.wait_for_close())).await {
        Either::Left((error, _)) => ConnectError::Client(error),
        Either::Right(((), _)) => ConnectError::ClientClosed,
    }
}

impl DnsResolver for WorkerRuntime {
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
    let input = WebSocketInput::listen(socket).map_err(|error| transport_error(&error))?;
    let sink = WorkerSink {
        socket,
        input: &input,
    };
    let runtime = WorkerRuntime;
    let initial = decode_early_data(early_data.as_deref().unwrap_or_default())?;
    tunnel::run(&input, sink, &runtime, &runtime, initial, fallback_host).await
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
            Some(TunnelError::transport("client failed"))
        }

        async fn wait_for_failure(&self) -> TunnelError {
            TunnelError::transport("client failed")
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
    fn worker_runtime_rejects_closed_input_before_opening_socket() {
        let result = poll_once(WorkerRuntime.connect("example.com", 443, &ClosedInput));
        assert!(matches!(result, Err(ConnectError::ClientClosed)));
    }
}
