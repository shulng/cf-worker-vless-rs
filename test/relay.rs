use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::{Future, pending},
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;

struct MockInput {
    frames: RefCell<VecDeque<Vec<u8>>>,
    closed: Cell<bool>,
}

impl MockInput {
    fn new(frames: Vec<Vec<u8>>, closed: bool) -> Rc<Self> {
        Rc::new(Self {
            frames: RefCell::new(frames.into()),
            closed: Cell::new(closed),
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

struct MockStream {
    input: Rc<MockInput>,
    fail: bool,
    hang_read: bool,
}

impl AsyncRead for MockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.hang_read {
            return Poll::Pending;
        }
        self.input.closed.set(true);
        if self.fail {
            Poll::Ready(Err(io::Error::other("upstream failed")))
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

impl AsyncWrite for MockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct MockConnector {
    input: Rc<MockInput>,
    connects: Rc<Cell<usize>>,
    fail: bool,
    closed: bool,
    hang_read: bool,
}

impl Connector for MockConnector {
    type Stream = MockStream;

    async fn connect<I: FrameInput + ?Sized>(
        &self,
        _host: &str,
        _port: u16,
        _input: &I,
    ) -> Result<Self::Stream, ConnectError> {
        self.connects.set(self.connects.get() + 1);
        if self.closed {
            return Err(ConnectError::ClientClosed);
        }
        Ok(MockStream {
            input: Rc::clone(&self.input),
            fail: self.fail,
            hang_read: self.hang_read,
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
    let input = MockInput::new(Vec::new(), false);
    let connects = Rc::new(Cell::new(0));
    let connector = MockConnector {
        input: Rc::clone(&input),
        connects: Rc::clone(&connects),
        fail,
        closed: false,
        hang_read: false,
    };
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        RelayRequest::new(request(), Some("fallback.example")),
    ));
    (result, connects.get())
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
    let input = MockInput::new(Vec::new(), true);
    let connects = Rc::new(Cell::new(0));
    let connector = MockConnector {
        input: Rc::clone(&input),
        connects: Rc::clone(&connects),
        fail: false,
        closed: true,
        hang_read: false,
    };
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        RelayRequest::new(request(), Some("fallback.example")),
    ));
    assert!(result.is_ok());
    assert_eq!(connects.get(), 1);
}

#[test]
fn clean_client_close_ends_relay_without_waiting_for_upstream_eof() {
    let input = MockInput::new(Vec::new(), true);
    let connects = Rc::new(Cell::new(0));
    let connector = MockConnector {
        input: Rc::clone(&input),
        connects: Rc::clone(&connects),
        fail: false,
        closed: false,
        hang_read: true,
    };
    let result = poll_once(run(
        input.as_ref(),
        RecordingSink,
        &connector,
        &UnusedDns,
        RelayRequest::new(request(), Some("fallback.example")),
    ));
    assert!(result.is_ok());
    assert_eq!(connects.get(), 1);
}
