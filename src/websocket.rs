use std::{cell::RefCell, collections::VecDeque, rc::Rc, task::Poll};

use futures_util::{future::poll_fn, task::AtomicWaker};
use web_sys::{Event, EventTarget, MessageEvent};
use worker::{
    js_sys::{ArrayBuffer, Uint8Array},
    wasm_bindgen::{closure::Closure, JsCast},
    Error, Result, WebSocket,
};

#[derive(Clone, Copy)]
enum InputEnd {
    Closed,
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

struct Queue<T> {
    frames: VecDeque<T>,
}

impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self {
            frames: VecDeque::new(),
        }
    }
}

impl<T> Queue<T> {
    fn push(&mut self, frame: T) {
        self.frames.push_back(frame);
    }

    fn pop(&mut self) -> Option<T> {
        self.frames.pop_front()
    }
}

#[derive(Default)]
struct State {
    queue: Queue<Uint8Array>,
    end: Option<InputEnd>,
}

impl State {
    fn finish(&mut self, end: InputEnd) {
        if self.end.is_none() {
            self.end = Some(end);
            if matches!(end, InputEnd::Failed(_)) {
                self.queue = Queue::default();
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
        let mut state = self.state.borrow_mut();
        if state.end.is_some() {
            return;
        }
        let data = event.unchecked_into::<MessageEvent>().data();
        match data.dyn_into::<ArrayBuffer>() {
            Ok(bytes) => state.queue.push(Uint8Array::new(&bytes)),
            Err(_) => state.finish(InputEnd::Failed("expected a binary WebSocket frame")),
        }
        drop(state);
        self.ready.wake();
    }

    fn finish(&self, end: InputEnd) {
        self.state.borrow_mut().finish(end);
        self.ready.wake();
    }
}

type EventListener = (&'static str, Closure<dyn FnMut(Event)>);

pub(crate) struct Input<'a> {
    target: &'a EventTarget,
    shared: Rc<Shared>,
    listeners: Vec<EventListener>,
}

impl<'a> Input<'a> {
    pub(crate) fn listen(socket: &'a WebSocket) -> Result<Self> {
        let mut input = Self {
            target: socket.as_ref().as_ref(),
            shared: Rc::new(Shared::default()),
            listeners: Vec::with_capacity(3),
        };
        input.add_listener("message", |shared, event| shared.receive(event))?;
        input.add_listener("close", |shared, _| shared.finish(InputEnd::Closed))?;
        input.add_listener("error", |shared, _| {
            shared.finish(InputEnd::Failed("WebSocket receive error"))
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
            let mut state = self.shared.state.borrow_mut();
            if let Some(frame) = state.queue.pop() {
                return Poll::Ready(Ok(Some(frame.to_vec())));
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
        matches!(self.shared.state.borrow().end, Some(InputEnd::Closed))
    }

    pub(crate) fn failure(&self) -> Option<Error> {
        match self.shared.state.borrow().end {
            Some(InputEnd::Failed(message)) => Some(Error::from(message)),
            Some(InputEnd::Closed) | None => None,
        }
    }

    pub(crate) async fn wait_for_failure(&self) -> Result<()> {
        poll_fn(|cx| {
            if matches!(self.shared.state.borrow().end, Some(InputEnd::Failed(_))) {
                return Poll::Ready(Err(self.failure().expect("input failed")));
            }
            self.shared.ready.register(cx.waker());
            Poll::Pending
        })
        .await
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_order_for_many_pending_frames() {
        let mut queue = Queue::default();
        for frame in 0..1024 {
            queue.push(frame);
        }
        for frame in 0..1024 {
            assert_eq!(queue.pop(), Some(frame));
        }
        assert_eq!(queue.pop(), None);
    }
}
