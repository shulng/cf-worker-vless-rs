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
    let payload_len = 64 * 1024;
    let payload: Vec<u8> = (0..payload_len)
        .map(|value| u8::try_from(value % 256).expect("value fits in u8"))
        .collect();
    let emitted = collect(&mut frames, None, &payload);
    assert_eq!(emitted, [payload]);
}

#[test]
fn dns_length_prefix_applies_only_to_its_own_payload() {
    let mut frames = frames(5);
    let payload = vec![0xaa; 64 * 1024];
    let first = collect(&mut frames, Some([0x13, 0x88]), &payload);
    assert_eq!(first.len(), 1);
    assert_eq!(&first[0][..4], &[5, 0, 0x13, 0x88]);
    assert_eq!(&first[0][4..], payload);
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
fn emission_errors_are_returned() {
    struct Reject;
    impl FrameSink for Reject {
        fn send(&mut self, _: &[u8]) -> Result<(), TunnelError> {
            Err(TunnelError::Transport("closed".into()))
        }
    }
    let mut frames = ResponseFrames::new(1, Reject);
    let payload = vec![0u8; 64 * 1024];
    assert!(
        matches!(frames.send(None, &payload), Err(TunnelError::Transport(message)) if message == "closed")
    );
}
