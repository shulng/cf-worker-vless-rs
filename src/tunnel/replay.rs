//! Uplink replay buffer for the single fallback connection.

use std::{cell::Cell, collections::VecDeque, rc::Rc, task::Poll};

use futures_util::{future::poll_fn, task::AtomicWaker};

/// Lets the download half wake an idle upload and stop retaining new frames.
/// Frames already accepted are still delivered; setting the signal never
/// discards unsent data. The writer commits each completed write so a
/// cancelled write is retried in full.
#[derive(Default)]
pub(crate) struct ReplySignal {
    set: Cell<bool>,
    waker: AtomicWaker,
}

impl ReplySignal {
    pub(crate) fn mark_replied(&self) {
        self.set.set(true);
        self.waker.wake();
    }

    pub(crate) fn is_replied(&self) -> bool {
        self.set.get()
    }

    pub(crate) async fn wait(&self) {
        poll_fn(|context| {
            if self.set.get() {
                return Poll::Ready(());
            }
            self.waker.register(context.waker());
            Poll::Pending
        })
        .await;
    }
}

/// Uplink frames retained for the one permitted fallback. Frames move in and
/// out without copying, and the queue has no size or frame-count limit.
pub(crate) struct Replay {
    saved: VecDeque<Vec<u8>>,
    written: usize,
    replied: Rc<ReplySignal>,
}

impl Replay {
    pub(crate) fn new(saved: Vec<Vec<u8>>) -> Self {
        Self {
            saved: saved.into(),
            written: 0,
            replied: Rc::new(ReplySignal::default()),
        }
    }

    /// The download half keeps this handle to notify an idle upload.
    pub(crate) fn signal(&self) -> Rc<ReplySignal> {
        Rc::clone(&self.replied)
    }

    pub(crate) fn is_replied(&self) -> bool {
        self.replied.is_replied()
    }

    /// Returns the next frame not yet written, including frames accepted before
    /// a reply. Once a reply was observed and every accepted frame is written,
    /// the queue is released.
    pub(crate) fn front(&mut self) -> Option<&[u8]> {
        if self.written < self.saved.len() {
            return self.saved.get(self.written).map(Vec::as_slice);
        }
        if self.is_replied() {
            self.saved.clear();
            self.written = 0;
        }
        None
    }

    /// Marks the front frame as written only after its entire payload was sent.
    /// Written frames remain available for fallback until the peer replies;
    /// after a reply, the queue is released once all accepted frames are written.
    pub(crate) fn commit(&mut self) {
        if self.written < self.saved.len() {
            self.written += 1;
        }
        if self.is_replied() && self.written == self.saved.len() {
            self.saved.clear();
            self.written = 0;
        }
    }

    /// Retains a new frame before its first poll so a cancelled write can be
    /// retried in full. Once a reply is received, returns the frame to the
    /// caller to send directly. Empty frames carry no data and are ignored.
    pub(crate) fn retain(&mut self, frame: Vec<u8>) -> Result<(), Vec<u8>> {
        if self.is_replied() {
            return Err(frame);
        }
        if frame.is_empty() {
            return Ok(());
        }
        self.saved.push_back(frame);
        Ok(())
    }

    /// Returns all frames needed to reproduce the request on a fallback,
    /// including frames already written, or `None` if a reply released them.
    pub(crate) fn into_frames(self) -> Option<Vec<Vec<u8>>> {
        if self.is_replied() {
            None
        } else {
            Some(self.saved.into())
        }
    }
}

#[cfg(test)]
#[path = "../../test/replay.rs"]
mod tests;
