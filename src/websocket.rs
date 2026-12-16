use std::{cell::RefCell, collections::VecDeque, rc::Rc, task::Poll};

use futures_util::{future::poll_fn, task::AtomicWaker};
use web_sys::{Event, EventTarget, MessageEvent};
use worker::{
    js_sys::{ArrayBuffer, Uint8Array},
    wasm_bindgen::{closure::Closure, JsCast},
    Error, Result, WebSocket,
};

const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
const MAX_PENDING_MESSAGES: usize = 256;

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
    frames: VecDeque<(T, usize)>,
    bytes: usize,
}

impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self {
            frames: VecDeque::new(),
            bytes: 0,
        }
    }
}

impl<T> Queue<T> {
    fn push(&mut self, frame: T, size: usize) -> bool {
        // Preserve the runtime's allowance for one large WebSocket message.
        if self.frames.len() >= MAX_PENDING_MESSAGES
            || (!self.frames.is_empty() && self.bytes + size > MAX_PENDING_BYTES)
        {
            return false;
        }
        self.frames.push_back((frame, size));
        self.bytes += size;
        true
    }

    fn pop(&mut self) -> Option<T> {
        let (frame, size) = self.frames.pop_front()?;
        self.bytes -= size;
        Some(frame)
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
            Ok(bytes) => {
                let size = bytes.byte_length() as usize;
                if !state.queue.push(Uint8Array::new(&bytes), size) {
                    state.finish(InputEnd::Failed("WebSocket receive queue limit exceeded"));
                }
            }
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

    pub(crate) fn end(&self) -> Option<Result<()>> {
        self.shared.state.borrow().end.map(InputEnd::result)
    }

    pub(crate) async fn wait_for_end(&self, include_clean_close: bool) -> Result<()> {
        poll_fn(|cx| {
            if let Some(end) = self.shared.state.borrow().end {
                if include_clean_close || matches!(end, InputEnd::Failed(_)) {
                    return Poll::Ready(end.result());
                }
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
    fn limits_pending_bytes_but_preserves_one_large_message() {
        let mut queue = Queue::default();
        assert!(queue.push(1, MAX_PENDING_BYTES));
        assert!(!queue.push(2, 1));
        assert_eq!(queue.pop(), Some(1));
        assert!(queue.push(3, MAX_PENDING_BYTES + 1));
        assert!(!queue.push(4, 0));
        assert_eq!(queue.pop(), Some(3));
        assert!(queue.push(5, 1));
        assert_eq!(queue.pop(), Some(5));
    }

    #[test]
    fn limits_even_empty_messages_and_preserves_order() {
        let mut queue = Queue::default();
        for frame in 0..MAX_PENDING_MESSAGES {
            assert!(queue.push(frame, 0));
        }
        assert!(!queue.push(MAX_PENDING_MESSAGES, 0));
        for frame in 0..MAX_PENDING_MESSAGES {
            assert_eq!(queue.pop(), Some(frame));
        }
        assert_eq!(queue.pop(), None);
    }
}
