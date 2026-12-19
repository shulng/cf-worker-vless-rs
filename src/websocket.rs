//! WebSocket event adapter that turns browser events into an async frame stream.

use std::{cell::RefCell, collections::VecDeque, rc::Rc, task::Poll};

use futures_util::{future::poll_fn, task::AtomicWaker};
use web_sys::{Event, EventTarget, MessageEvent};
use worker::{
    Error, Result, WebSocket,
    js_sys::{ArrayBuffer, Uint8Array},
    wasm_bindgen::{JsCast, closure::Closure},
};

#[derive(Clone, Copy)]
enum InputEnd {
    /// The peer closed the socket cleanly.
    Closed,
    /// The transport reported an error.
    Failed(&'static str),
}

impl InputEnd {
    fn result(self) -> Result<()> {
        match self {
            Self::Closed => Ok(()),
            Self::Failed(message) => Err(Error::from(message)),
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
    fn receive(&self, event: Event) {
        let mut state = self
            .state
            .try_borrow_mut()
            .expect("WebSocket state is never borrowed across callbacks");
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
        self.state
            .try_borrow_mut()
            .expect("WebSocket state is never borrowed across callbacks")
            .finish(end);
        self.ready.wake();
    }
}

type EventListener = (&'static str, Closure<dyn FnMut(Event)>);

pub(crate) struct Input<'sock> {
    target: &'sock EventTarget,
    shared: Rc<Shared>,
    listeners: Vec<EventListener>,
}

impl<'sock> Input<'sock> {
    pub(crate) fn listen(socket: &'sock WebSocket) -> Result<Self> {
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
    ) -> Result<()> {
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

    pub(crate) async fn next(&self) -> Result<Option<Vec<u8>>> {
        poll_fn(|cx| {
            let mut state = self
                .shared
                .state
                .try_borrow_mut()
                .expect("WebSocket state is never borrowed across callbacks");
            if let Some(frame) = state.queue.pop_front() {
                return Poll::Ready(Ok(Some(frame)));
            }
            if let Some(end) = state.end {
                return Poll::Ready(end.result().map(|()| None));
            }
            self.shared.ready.register(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Returns a transport error, if any. A clean close is not a failure:
    /// already queued messages and in-flight work must still be allowed to finish.
    pub(crate) fn is_closed(&self) -> bool {
        let state = self
            .shared
            .state
            .try_borrow()
            .expect("WebSocket state is never borrowed across callbacks");
        matches!(state.end, Some(InputEnd::Closed))
    }

    pub(crate) fn failure(&self) -> Option<Error> {
        let state = self
            .shared
            .state
            .try_borrow()
            .expect("WebSocket state is never borrowed across callbacks");
        match state.end {
            Some(InputEnd::Failed(message)) => Some(Error::from(message)),
            Some(InputEnd::Closed) | None => None,
        }
    }

    pub(crate) async fn wait_for_failure(&self) -> Result<()> {
        poll_fn(|cx| {
            let state = self
                .shared
                .state
                .try_borrow()
                .expect("WebSocket state is never borrowed across callbacks");
            if let Some(InputEnd::Failed(message)) = state.end {
                drop(state);
                return Poll::Ready(Err(Error::from(message)));
            }
            self.shared.ready.register(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Resolves when the peer closes the socket cleanly; a transport error
    /// never resolves it.
    pub(crate) async fn wait_for_close(&self) {
        poll_fn(|cx| {
            let state = self
                .shared
                .state
                .try_borrow()
                .expect("WebSocket state is never borrowed across callbacks");
            if matches!(state.end, Some(InputEnd::Closed)) {
                return Poll::Ready(());
            }
            self.shared.ready.register(cx.waker());
            Poll::Pending
        })
        .await;
    }
}

impl Drop for Input<'_> {
    fn drop(&mut self) {
        for (name, callback) in &self.listeners {
            let _ = self
                .target
                .remove_event_listener_with_callback(name, callback.as_ref().unchecked_ref());
        }
    }
}
