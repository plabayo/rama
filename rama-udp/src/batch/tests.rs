use std::assert_matches;
use std::{io, task::Waker};

use super::*;

#[derive(Debug)]
struct CountingSender {
    remaining: usize,
}

impl DatagramSender for CountingSender {
    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        _datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        if self.remaining == 0 {
            Poll::Pending
        } else {
            self.remaining -= 1;
            Poll::Ready(Ok(()))
        }
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[derive(Debug)]
struct FailingSender {
    remaining: usize,
}

impl DatagramSender for FailingSender {
    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        _datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        if self.remaining == 0 {
            Poll::Ready(Err(io::Error::other("send failed").into()))
        } else {
            self.remaining -= 1;
            Poll::Ready(Ok(()))
        }
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[test]
fn default_batch_returns_accepted_prefix() {
    let datagrams = [
        SendDatagram::new(([127, 0, 0, 1], 1), b"a"),
        SendDatagram::new(([127, 0, 0, 1], 1), b"b"),
        SendDatagram::new(([127, 0, 0, 1], 1), b"c"),
    ];
    let mut context = Context::from_waker(Waker::noop());

    let mut sender = CountingSender { remaining: 2 };
    assert_matches!(
        sender.poll_send_batch(&mut context, &datagrams),
        Poll::Ready(Ok(2)),
    );

    let mut sender = CountingSender { remaining: 0 };
    assert_matches!(
        sender.poll_send_batch(&mut context, &datagrams),
        Poll::Pending,
    );
    assert_matches!(
        sender.poll_send_batch(&mut context, &[]),
        Poll::Ready(Ok(0)),
    );

    let mut sender = FailingSender { remaining: 0 };
    assert_matches!(
        sender.poll_send_batch(&mut context, &datagrams),
        Poll::Ready(Err(DatagramError::Io(_))),
    );

    let mut sender = FailingSender { remaining: 1 };
    assert_matches!(
        sender.poll_send_batch(&mut context, &datagrams),
        Poll::Ready(Ok(1)),
    );
}
