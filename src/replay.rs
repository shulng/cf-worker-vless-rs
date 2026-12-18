use std::{cell::Cell, collections::VecDeque, rc::Rc};

use futures_util::task::AtomicWaker;

use crate::transport::wait_until_set;

/// Lets the download half wake an idle upload and release the replay buffer.
/// Setting the signal never discards unsent data; the writer commits each
/// completed write so a cancelled write is retried in full.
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
        wait_until_set(&self.set, &self.waker).await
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

    /// Returns the next frame not yet written. A reply releases the entire queue.
    pub(crate) fn front(&mut self) -> Option<&[u8]> {
        if self.is_replied() {
            self.saved.clear();
            self.written = 0;
            return None;
        }
        self.saved.get(self.written).map(Vec::as_slice)
    }

    /// Marks the front frame as written only after its entire payload was sent.
    /// Written frames remain available for fallback until the peer replies.
    pub(crate) fn commit(&mut self) {
        if self.is_replied() {
            self.saved.clear();
            self.written = 0;
        } else {
            self.written += 1;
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
mod tests {
    use super::*;

    #[test]
    fn reply_releases_the_queue_while_written_frames_remain_replayable() {
        let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4], vec![5]]);
        assert_eq!(replay.front(), Some(&[1, 2][..]));
        replay.commit();
        assert_eq!(
            replay.into_frames(),
            Some(vec![vec![1, 2], vec![3, 4], vec![5]])
        );
        let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4], vec![5]]);
        replay.commit();
        assert_eq!(replay.front(), Some(&[3, 4][..]));
        assert_eq!(replay.saved.len(), 3);
        replay.commit();
        assert_eq!(replay.front(), Some(&[5][..]));
        replay.commit();
        assert_eq!(replay.front(), None);
        assert_eq!(replay.saved.len(), 3);
        let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4], vec![5]]);
        replay.commit();
        replay.signal().mark_replied();
        assert_eq!(replay.front(), None);
        assert!(replay.into_frames().is_none());
    }

    #[test]
    fn cancelled_write_stays_queued_and_written_frames_remain_replayable() {
        let mut replay = Replay::new(vec![]);
        assert!(replay.retain(vec![1, 2]).is_ok());
        assert_eq!(replay.front(), Some(&[1, 2][..]));
        assert_eq!(replay.front(), Some(&[1, 2][..]));
        replay.commit();
        assert_eq!(replay.front(), None);
        assert_eq!(replay.into_frames(), Some(vec![vec![1, 2]]));
    }

    #[test]
    fn new_frames_bypass_queue_after_reply_and_empty_frames_are_ignored() {
        let mut replay = Replay::new(vec![vec![7]]);
        assert!(replay.retain(vec![]).is_ok());
        assert_eq!(replay.front(), Some(&[7][..]));
        replay.commit();
        replay.signal().mark_replied();
        assert_eq!(replay.retain(vec![8]), Err(vec![8]));
        assert!(replay.into_frames().is_none());
    }

    #[test]
    fn large_frames_are_retained_in_place() {
        let mut replay = Replay::new(vec![]);
        let payload = vec![7; 5 * 1024 * 1024];
        let address = payload.as_ptr();
        assert!(replay.retain(payload).is_ok());
        assert_eq!(replay.front().unwrap().len(), 5 * 1024 * 1024);
        assert_eq!(replay.front().unwrap().as_ptr(), address);
        replay.commit();
        assert!(replay.front().is_none());
        assert_eq!(replay.saved.len(), 1);
    }

    #[test]
    fn backlog_accepts_more_than_256_frames_and_4_mib() {
        let mut replay = Replay::new(vec![]);
        for index in 0..257 {
            assert!(replay.retain(vec![index as u8; 20 * 1024]).is_ok());
        }
        assert_eq!(replay.saved.len(), 257);
        assert!(replay.saved.iter().map(Vec::len).sum::<usize>() > 4 * 1024 * 1024);
        assert_eq!(replay.front().unwrap().len(), 20 * 1024);
        replay.commit();
        assert_eq!(replay.saved.len(), 257);
        assert_eq!(replay.front().unwrap().len(), 20 * 1024);
    }
}
