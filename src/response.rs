//! VLESS response framing over WebSocket messages.

use crate::shared::{FrameSink, TunnelError};

/// Response framing and ownership of its output sink. Each payload is emitted
/// as one WebSocket message without splitting it. The two-byte response header
/// is emitted once; an optional two-byte prefix (the DNS datagram length)
/// belongs only to the current payload.
#[derive(Debug)]
pub struct ResponseFrames<S> {
    header: Option<[u8; 2]>,
    sink: S,
}

impl<S: FrameSink> ResponseFrames<S> {
    pub const fn new(version: u8, sink: S) -> Self {
        Self {
            header: Some([version, 0]),
            sink,
        }
    }

    /// Sends one payload unchanged. The response header and optional DNS
    /// length prefix share its WebSocket message.
    pub fn send(&mut self, prefix: Option<[u8; 2]>, payload: &[u8]) -> Result<(), TunnelError> {
        let header = self.header.take();
        if header.is_none() && prefix.is_none() {
            return if payload.is_empty() {
                Ok(())
            } else {
                self.sink.send(payload)
            };
        }
        let mut frame = Vec::with_capacity(
            usize::from(header.is_some()) * 2 + usize::from(prefix.is_some()) * 2 + payload.len(),
        );
        if let Some(header) = header {
            frame.extend_from_slice(&header);
        }
        if let Some(prefix) = prefix {
            frame.extend_from_slice(&prefix);
        }
        frame.extend_from_slice(payload);
        self.sink.send(&frame)
    }
}

#[cfg(test)]
#[path = "../test/response.rs"]
mod tests;
