use std::io::{self, Read, Write};

use crate::{
    Message, ProtocolError,
    protocol::{Role, WebSocket, frame::Frame},
};

/// Reads one masked client Close, then would block; written bytes reach the peer
/// only once flushed.
#[derive(Debug, Default)]
struct BufferingTransport {
    read: bool,
    buffered: Vec<u8>,
    flushed: Vec<u8>,
}

impl Read for BufferingTransport {
    fn read(&mut self, mut buf: &mut [u8]) -> io::Result<usize> {
        if self.read {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "nothing else"));
        }
        self.read = true;
        let mut close = Frame::close(None);
        close.set_random_mask();
        let len = close.len();
        close.format(&mut buf).expect("format failed");
        Ok(len)
    }
}

impl Write for BufferingTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffered.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushed.append(&mut self.buffered);
        Ok(())
    }
}

#[test]
fn server_flushes_its_close_reply_before_ending() {
    let mut ws = WebSocket::from_raw_socket(BufferingTransport::default(), Role::Server, None);
    assert!(matches!(ws.read(), Ok(Message::Close(None))));
    let err = loop {
        match ws.flush() {
            Err(ProtocolError::Io(err)) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => break err,
            Ok(()) => {}
        }
    };
    assert!(err.is_connection_error(), "{err}");
    assert_eq!(ws.get_ref().flushed, [0x88, 0x00]);
}
