//! VLESS response framing over WebSocket messages.

use crate::transport::{FrameSink, TunnelError};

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
mod tests {
    use super::*;

    #[derive(Default)]
    struct Capture(Vec<Vec<u8>>);

    impl FrameSink for Capture {
        fn send(&mut self, frame: &[u8]) -> Result<(), TunnelError> {
            self.0.push(frame.to_vec());
            Ok(())
        }
    }

    fn collect(
        frames: &mut ResponseFrames<Capture>,
        prefix: Option<[u8; 2]>,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        frames.send(prefix, payload).unwrap();
        std::mem::take(&mut frames.sink.0)
    }

    fn frames(version: u8) -> ResponseFrames<Capture> {
        ResponseFrames::new(version, Capture::default())
    }

    #[test]
    fn emits_the_response_header_once_and_preserves_payload() {
        let mut frames = frames(3);
        assert_eq!(
            collect(&mut frames, None, b"abc"),
            [b"\x03\x00abc".to_vec()]
        );
        let payload_len = MAX_RESPONSE_MESSAGE_BYTES + 5000;
        let payload: Vec<u8> = (0..payload_len)
            .map(|value| u8::try_from(value % 256).expect("value fits in u8"))
            .collect();
        let emitted = collect(&mut frames, None, &payload);
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].len(), MAX_RESPONSE_MESSAGE_BYTES);
        assert_eq!(emitted[1].len(), payload_len - MAX_RESPONSE_MESSAGE_BYTES);
        assert!(
            emitted
                .iter()
                .all(|frame| !frame.is_empty() && frame.len() <= MAX_RESPONSE_MESSAGE_BYTES)
        );
        assert_eq!(emitted.concat(), payload);
    }

    #[test]
    fn dns_length_prefix_applies_only_to_its_own_payload() {
        let mut frames = frames(5);
        let payload = vec![0xaa; MAX_RESPONSE_MESSAGE_BYTES + 5000];
        let first = collect(&mut frames, Some([0x13, 0x88]), &payload);
        assert_eq!(&first[0][..4], &[5, 0, 0x13, 0x88]);
        assert_eq!(first[0].len(), MAX_RESPONSE_MESSAGE_BYTES);
        assert_eq!(
            first[1].len(),
            payload.len() - (MAX_RESPONSE_MESSAGE_BYTES - 4)
        );
        assert_eq!(&first.concat()[4..], payload.as_slice());
        let second = collect(&mut frames, Some([0, 1]), b"x");
        assert_eq!(second, [vec![0, 1, b'x']]);
    }

    #[test]
    fn empty_payloads_still_emit_the_header_or_prefix() {
        let mut frames = frames(1);
        assert_eq!(collect(&mut frames, None, b""), [vec![1, 0]]);
        assert_eq!(collect(&mut frames, None, b""), Vec::<Vec<u8>>::new());
        assert_eq!(collect(&mut frames, Some([0, 0]), b""), [vec![0, 0]]);
    }

    #[test]
    fn emission_errors_stop_subsequent_frames() {
        struct RejectSecond(usize);
        impl FrameSink for RejectSecond {
            fn send(&mut self, _: &[u8]) -> Result<(), TunnelError> {
                self.0 += 1;
                if self.0 == 2 {
                    Err(TunnelError::Transport("closed".into()))
                } else {
                    Ok(())
                }
            }
        }
        let mut frames = ResponseFrames::new(1, RejectSecond(0));
        let payload = vec![0u8; MAX_RESPONSE_MESSAGE_BYTES + 5000];
        assert!(
            matches!(frames.send(None, &payload), Err(TunnelError::Transport(message)) if message == "closed")
        );
        assert_eq!(frames.sink.0, 2);
    }
}
