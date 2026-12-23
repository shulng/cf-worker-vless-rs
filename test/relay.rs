use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::{Future, pending},
    io,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;

struct CloseTrigger {
    connects: Rc<Cell<usize>>,
    after_connect: usize,
}

struct MockInput {
    frames: RefCell<VecDeque<Vec<u8>>>,
    closed: Cell<bool>,
    close_after: Option<CloseTrigger>,
}

impl MockInput {
    fn new(frames: Vec<Vec<u8>>, closed: bool) -> Rc<Self> {
        Rc::new(Self {
            frames: RefCell::new(frames.into()),
            closed: Cell::new(closed),
            close_after: None,
        })
    }

    fn close_after_connect(connects: Rc<Cell<usize>>, after_connect: usize) -> Rc<Self> {
        Rc::new(Self {
            frames: RefCell::new(vec![request()].into()),
            closed: Cell::new(false),
            close_after: Some(CloseTrigger {
                connects,
                after_connect,
            }),
        })
    }
}

impl FrameInput for MockInput {
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
        if let Some(frame) = self.frames.borrow_mut().pop_front() {
            return Ok(Some(frame));
        }
        if self.closed.get() {
            return Ok(None);
        }
        if let Some(trigger) = &self.close_after
            && trigger.connects.get() >= trigger.after_connect
        {
            self.closed.set(true);
            return Ok(None);
        }
        pending().await
    }

    fn is_closed(&self) -> bool {
        self.closed.get()
    }

    fn failure(&self) -> Option<TunnelError> {
        None
    }

    async fn wait_for_failure(&self) -> TunnelError {
        pending().await
    }

    async fn wait_for_close(&self) {
        pending::<()>().await;
    }
}

#[derive(Clone, Copy)]
enum ReadMode {
    Eof,
    Error,
    Pending,
}

struct MockStream {
    input: Rc<MockInput>,
    read: ReadMode,
    close_input_on_read: bool,
    attempt: usize,
    writes: Rc<RecordedWrites>,
}

impl AsyncRead for MockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.close_input_on_read {
            self.input.closed.set(true);
        }
        match self.read {
            ReadMode::Eof => Poll::Ready(Ok(())),
            ReadMode::Error => Poll::Ready(Err(io::Error::other("upstream failed"))),
            ReadMode::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.record(self.attempt, buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct RecordedWrites(RefCell<Vec<(usize, Vec<u8>)>>);

impl RecordedWrites {
    fn record(&self, attempt: usize, bytes: &[u8]) {
        self.0.borrow_mut().push((attempt, bytes.to_vec()));
    }

    fn written_by(&self, attempt: usize) -> Vec<u8> {
        let mut written = Vec::new();
        for (write_attempt, bytes) in &*self.0.borrow() {
            if *write_attempt == attempt {
                written.extend_from_slice(bytes);
            }
        }
        written
    }
}

struct MockConnector {
    input: Rc<MockInput>,
    connects: Rc<Cell<usize>>,
    reads: Vec<ReadMode>,
    close_input_on_read: bool,
    reject_connection: bool,
    hosts: RefCell<Vec<(String, u16)>>,
    writes: Rc<RecordedWrites>,
}

impl MockConnector {
    fn new(input: &Rc<MockInput>, reads: impl IntoIterator<Item = ReadMode>) -> Self {
        Self::with_connects(input, Rc::new(Cell::new(0)), reads)
    }

    fn with_connects(
        input: &Rc<MockInput>,
        connects: Rc<Cell<usize>>,
        reads: impl IntoIterator<Item = ReadMode>,
    ) -> Self {
        Self {
            input: Rc::clone(input),
            connects,
            reads: reads.into_iter().collect(),
            close_input_on_read: false,
            reject_connection: false,
            hosts: RefCell::new(Vec::new()),
            writes: Rc::new(RecordedWrites::default()),
        }
    }

    fn close_input_on_read(mut self) -> Self {
        self.close_input_on_read = true;
        self
    }

    fn reject_connection(mut self) -> Self {
        self.reject_connection = true;
        self
    }

    fn connects(&self) -> usize {
        self.connects.get()
    }
}

impl Connector for MockConnector {
    type Stream = MockStream;

    async fn connect<I: FrameInput + ?Sized>(
        &self,
        host: &str,
        port: u16,
        _input: &I,
    ) -> Result<Self::Stream, ConnectError> {
        let attempt = self.connects.get();
        self.connects.set(attempt + 1);
        self.hosts.borrow_mut().push((host.to_owned(), port));
        if self.reject_connection {
            return Err(ConnectError::ClientClosed);
        }
        let read = self
            .reads
            .get(attempt)
            .or_else(|| self.reads.last())
            .copied()
            .unwrap_or(ReadMode::Pending);
        Ok(MockStream {
            input: Rc::clone(&self.input),
            read,
            close_input_on_read: self.close_input_on_read,
            attempt,
            writes: Rc::clone(&self.writes),
        })
    }

    async fn close(&self, _stream: Self::Stream) {}
}

struct RecordingSink;

impl FrameSink for RecordingSink {
    fn send(&mut self, _frame: &[u8]) -> Result<(), TunnelError> {
        Ok(())
    }
}

struct UnusedDns;

impl DnsResolver for UnusedDns {
    async fn resolve(&self, _query: &[u8]) -> Result<Vec<u8>, TunnelError> {
        Err(TunnelError::Transport("unexpected DNS query".into()))
    }
}

fn request() -> Vec<u8> {
    let mut request = vec![0; 17];
    request[0] = 1;
    request.push(0);
    request.push(1);
    request.extend_from_slice(&443u16.to_be_bytes());
    request.push(1);
    request.extend_from_slice(&[127, 0, 0, 1]);
    request.extend_from_slice(b"payload");
    request
}

fn poll_once<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("relay future unexpectedly pending"),
    }
}

fn run_with(fail: bool) -> (Result<(), TunnelError>, usize) {
    let input = MockInput::new(vec![request()], false);
    let read = if fail { ReadMode::Error } else { ReadMode::Eof };
    let connector = MockConnector::new(&input, [read]).close_input_on_read();
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        Some("fallback.example"),
    ));
    (result, connector.connects())
}

fn fallback_fixture(
    reads: impl IntoIterator<Item = ReadMode>,
    close_at_attempt: Option<usize>,
) -> (Rc<MockInput>, MockConnector) {
    let connects = Rc::new(Cell::new(0));
    let input = close_at_attempt.map_or_else(
        || MockInput::new(vec![request()], false),
        |attempt| MockInput::close_after_connect(Rc::clone(&connects), attempt),
    );
    let connector = MockConnector::with_connects(&input, Rc::clone(&connects), reads);
    (input, connector)
}

#[test]
fn reassembles_a_request_split_across_frames() {
    let chunks: Vec<Vec<u8>> = request().chunks(3).map(<[u8]>::to_vec).collect();
    let input = MockInput::new(chunks, true);
    let connector = MockConnector::new(&input, [ReadMode::Pending]);
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        Some("fallback.example"),
    ));
    assert!(result.is_ok());
    assert_eq!(connector.connects(), 1);
    assert_eq!(connector.writes.written_by(0), b"payload".to_vec());
}

#[test]
fn clean_client_close_does_not_replay_upstream_eof() {
    let (result, connects) = run_with(false);
    assert!(result.is_ok());
    assert_eq!(connects, 1);
}

#[test]
fn clean_client_close_does_not_replay_upstream_error() {
    let (result, connects) = run_with(true);
    assert!(matches!(result, Err(TunnelError::Io(_))));
    assert_eq!(connects, 1);
}

#[test]
fn client_closed_while_connecting_ends_without_fallback() {
    let input = MockInput::new(vec![request()], true);
    let connector = MockConnector::new(&input, [ReadMode::Eof]).reject_connection();
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        Some("fallback.example"),
    ));
    assert!(result.is_ok());
    assert_eq!(connector.connects(), 1);
}

#[test]
fn clean_client_close_ends_relay_without_waiting_for_upstream_eof() {
    let input = MockInput::new(vec![request()], true);
    let connector = MockConnector::new(&input, [ReadMode::Pending]);
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        Some("fallback.example"),
    ));
    assert!(result.is_ok());
    assert_eq!(connector.connects(), 1);
}

#[test]
fn fallback_uses_fallback_host_and_replays_initial_payload() {
    let (input, connector) = fallback_fixture([ReadMode::Error, ReadMode::Pending], Some(2));
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        Some("fallback.example"),
    ));

    assert!(result.is_ok());
    assert_eq!(
        connector.hosts.borrow().as_slice(),
        &[
            ("127.0.0.1".to_owned(), 443),
            ("fallback.example".to_owned(), 443),
        ]
    );
    assert_eq!(connector.writes.written_by(1), b"payload".to_vec());
}

#[test]
fn fallback_uses_fallback_host_and_port() {
    let (input, connector) = fallback_fixture([ReadMode::Error, ReadMode::Pending], Some(2));
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        Some("fallback.example:8443"),
    ));

    assert!(result.is_ok());
    assert_eq!(
        connector.hosts.borrow().as_slice(),
        &[
            ("127.0.0.1".to_owned(), 443),
            ("fallback.example".to_owned(), 8443),
        ]
    );
    assert_eq!(connector.writes.written_by(1), b"payload".to_vec());
}

#[test]
fn fallback_is_attempted_at_most_once() {
    let (input, connector) = fallback_fixture([ReadMode::Error], None);
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        Some("fallback.example"),
    ));

    assert!(matches!(result, Err(TunnelError::Io(_))));
    assert_eq!(connector.connects(), 2);
    assert_eq!(
        connector.hosts.borrow().as_slice(),
        &[
            ("127.0.0.1".to_owned(), 443),
            ("fallback.example".to_owned(), 443),
        ]
    );
}

struct CountingWake(Arc<AtomicUsize>);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn only_the_first_reply_wakes_the_upload() {
    let signal = ReplySignal::default();
    let wake_count = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(CountingWake(Arc::clone(&wake_count))));
    let mut context = Context::from_waker(&waker);
    let mut waiting = pin!(signal.wait());
    assert!(waiting.as_mut().poll(&mut context).is_pending());
    signal.mark_replied();
    assert!(waiting.as_mut().poll(&mut context).is_ready());
    assert_eq!(wake_count.load(Ordering::Relaxed), 1);
    signal.mark_replied();
    assert_eq!(wake_count.load(Ordering::Relaxed), 1);
}

#[test]
fn written_frames_remain_replayable_before_a_reply() {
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
    assert_eq!(replay.frames.len(), 3);
    replay.commit();
    assert_eq!(replay.front(), Some(&[5][..]));
    replay.commit();
    assert_eq!(replay.front(), None);
    assert_eq!(replay.frames.len(), 3);
    let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4], vec![5]]);
    replay.commit();
    replay.signal().mark_replied();
    assert_eq!(replay.front(), Some(&[3, 4][..]));
    assert_eq!(replay.frames.len(), 3);
    replay.commit();
    assert_eq!(replay.front(), Some(&[5][..]));
    replay.commit();
    assert_eq!(replay.front(), None);
    assert!(replay.frames.is_empty());
    assert!(replay.into_frames().is_none());
}

#[test]
fn reply_before_first_write_still_delivers_accepted_frames() {
    let mut replay = Replay::new(vec![vec![1, 2], vec![3, 4]]);
    replay.signal().mark_replied();
    assert_eq!(replay.front(), Some(&[1, 2][..]));
    replay.commit();
    assert_eq!(replay.front(), Some(&[3, 4][..]));
    replay.commit();
    assert_eq!(replay.front(), None);
    assert!(replay.frames.is_empty());
    assert_eq!(replay.retain(vec![9]), Err(vec![9]));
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
    assert_eq!(replay.frames.len(), 1);
}

#[test]
fn backlog_accepts_more_than_256_frames_and_4_mib() {
    let mut replay = Replay::new(vec![]);
    for index in 0..257u16 {
        let fill = u8::try_from(index % 256).expect("value fits in u8");
        assert!(replay.retain(vec![fill; 20 * 1024]).is_ok());
    }
    assert_eq!(replay.frames.len(), 257);
    assert!(replay.frames.iter().map(Vec::len).sum::<usize>() > 4 * 1024 * 1024);
    assert_eq!(replay.front().unwrap().len(), 20 * 1024);
    replay.commit();
    assert_eq!(replay.frames.len(), 257);
    assert_eq!(replay.front().unwrap().len(), 20 * 1024);
}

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
