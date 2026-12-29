use super::{Level, MAX_BYTES};
use std::os::unix::net::UnixDatagram;

pub(super) struct Sink {
    socket: Option<UnixDatagram>,
    message: String,
    prefix_len: usize,
}

impl Sink {
    pub(super) fn new(source: String) -> Self {
        let mut message = String::with_capacity(6 + source.len() + MAX_BYTES);
        message.push_str("<14>");
        message.push_str(&source);
        message.push_str(": ");
        Self {
            socket: None,
            prefix_len: message.len(),
            message,
        }
    }

    fn format(&mut self, level: Level, line: &str) {
        // LOG_USER plus severity. These prefixes have equal byte lengths.
        self.message.replace_range(
            ..4,
            match level {
                Level::ERROR => "<11>",
                Level::WARN => "<12>",
                Level::INFO => "<14>",
                _ => "<15>",
            },
        );
        self.message.truncate(self.prefix_len);
        self.message.push_str(line);
    }

    pub(super) fn emit(&mut self, level: Level, line: &str) -> bool {
        self.format(level, line);
        if self.socket.is_none() {
            self.socket = UnixDatagram::unbound()
                .and_then(|socket| {
                    socket.set_nonblocking(true)?;
                    Ok(socket)
                })
                .ok();
        }
        // Resolve the daemon's path on every send, including after a restart.
        self.socket.as_ref().is_some_and(|socket| {
            socket
                .send_to(self.message.as_bytes(), "/dev/log")
                .is_ok_and(|n| n == self.message.len())
        })
    }
}

#[test]
fn formats_in_place_without_stale_bytes() {
    let mut sink = Sink::new("test".into());
    let start = sink.message.as_ptr();
    sink.format(Level::WARN, &"x".repeat(MAX_BYTES));
    assert!(sink.message.starts_with("<12>test: "));
    sink.format(Level::ERROR, "short");
    assert_eq!(sink.message, "<11>test: short");
    assert_eq!(start, sink.message.as_ptr());
}
