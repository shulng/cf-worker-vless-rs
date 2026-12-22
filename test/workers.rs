use std::{
    future::{Future, pending, poll_fn},
    pin::pin,
    task::{Context, Poll, Waker},
};

use super::*;

struct ClosedInput;

impl FrameInput for ClosedInput {
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
        Ok(None)
    }

    fn is_closed(&self) -> bool {
        true
    }

    fn failure(&self) -> Option<TunnelError> {
        None
    }

    async fn wait_for_failure(&self) -> TunnelError {
        pending().await
    }

    async fn wait_for_close(&self) {
        poll_fn(|_| Poll::Ready(())).await;
    }
}

struct FailedInput;

impl FrameInput for FailedInput {
    async fn next(&self) -> Result<Option<Vec<u8>>, TunnelError> {
        Ok(None)
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn failure(&self) -> Option<TunnelError> {
        Some(TunnelError::transport("client failed"))
    }

    async fn wait_for_failure(&self) -> TunnelError {
        TunnelError::transport("client failed")
    }

    async fn wait_for_close(&self) {
        pending::<()>().await;
    }
}

fn poll_once<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("connect future unexpectedly pending"),
    }
}

#[test]
fn wait_for_client_end_reports_clean_close() {
    match poll_once(wait_for_client_end(&ClosedInput)) {
        ConnectError::ClientClosed => {}
        other => panic!("unexpected connect error: {other:?}"),
    }
}

#[test]
fn wait_for_client_end_reports_failure() {
    match poll_once(wait_for_client_end(&FailedInput)) {
        ConnectError::Client(TunnelError::Transport(message)) => {
            assert_eq!(message, "client failed");
        }
        other => panic!("unexpected connect error: {other:?}"),
    }
}

#[test]
fn worker_runtime_rejects_closed_input_before_opening_socket() {
    let result = poll_once(WorkerRuntime.connect("example.com", 443, &ClosedInput));
    assert!(matches!(result, Err(ConnectError::ClientClosed)));
}
