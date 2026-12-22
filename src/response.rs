//! VLESS response framing over WebSocket messages.

use crate::shared::{FrameSink, TunnelError};

const MAX_RESPONSE_MESSAGE_BYTES: usize = 16 * 1024;

/// Response framing and ownership of its output sink. It preserves the
/// caller's payload boundaries and splits only to meet the 16 KiB limit.
/// The two-byte response header is emitted once; an optional two-byte prefix
/// (the DNS datagram length) belongs only to the current payload.
#[derive(Debug)]
pub(crate) struct ResponseFrames<S> {
    header: Option<[u8; 2]>,
    sink: S,
}

impl<S: FrameSink> ResponseFrames<S> {
    pub(crate) fn new(version: u8, sink: S) -> Self {
        Self {
            header: Some([version, 0]),
            sink,
        }
    }

    /// Sends one payload, with every frame at most 16 KiB. Header and
    /// prefix share a stack buffer with the first payload chunk, avoiding
    /// a heap allocation on the response hot path.
    pub(crate) fn send(
        &mut self,
        prefix: Option<[u8; 2]>,
        payload: &[u8],
    ) -> Result<(), TunnelError> {
        let mut emit = |frame| self.sink.send(frame);
        if self.header.is_none() && prefix.is_none() {
            for chunk in payload.chunks(MAX_RESPONSE_MESSAGE_BYTES) {
                emit(chunk)?;
            }
            return Ok(());
        }
        let mut first = [0u8; MAX_RESPONSE_MESSAGE_BYTES];
        let mut offset = 0;
        if let Some(header) = self.header.take() {
            first[..2].copy_from_slice(&header);
            offset = 2;
        }
        if let Some(prefix) = prefix {
            first[offset..offset + 2].copy_from_slice(&prefix);
            offset += 2;
        }
        let first_len = payload.len().min(MAX_RESPONSE_MESSAGE_BYTES - offset);
        first[offset..offset + first_len].copy_from_slice(&payload[..first_len]);
        emit(&first[..offset + first_len])?;
        for chunk in payload[first_len..].chunks(MAX_RESPONSE_MESSAGE_BYTES) {
            emit(chunk)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../test/response.rs"]
mod tests;
