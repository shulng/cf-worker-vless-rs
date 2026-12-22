use std::ops::Not;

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
            .all(|frame| frame.is_empty().not() && frame.len() <= MAX_RESPONSE_MESSAGE_BYTES)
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
