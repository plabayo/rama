//! Best-effort native event delivery. Linux uses local syslog datagrams.
//! Windows uses the application event log. Use a dedicated dispatcher or
//! per-layer filter to restrict which events may leave the application.
//! Fields are omitted by default. No span data is collected.

use rama_core::telemetry::tracing::{
    Event, Level, Subscriber,
    field::{Field, Visit},
};
use std::{
    borrow::Cow,
    fmt::{self, Write as _},
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
};
use tracing_subscriber::{Layer, layer::Context};

const MAX_BYTES: usize = rama_utils::octets::kib(2);

#[derive(Default)]
struct Line(String);

impl fmt::Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            if c.len_utf8() > MAX_BYTES.saturating_sub(self.0.len()) {
                return Err(fmt::Error);
            }
            self.0.push(if c.is_control() { ' ' } else { c });
        }
        Ok(())
    }
}

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let _bounded = write!(self, " {}={value:?}", field.name());
    }
}

/// A bounded queue isolates application threads from slow OS log sinks.
/// Clones share a worker. The worker exits when all senders are dropped.
/// Pending events can be lost at process exit.
#[derive(Clone, Debug)]
pub struct NativeLogLayer {
    queue: SyncSender<(Level, Cow<'static, str>)>,
    dropped: Arc<AtomicU64>,
    fields: bool,
}

impl NativeLogLayer {
    /// Start a dedicated worker with room for 256 events. Use a short
    /// application identifier (letters, digits, dot, underscore or hyphen).
    /// On Windows provision the event source separately with event ID 1
    /// and insertion template `%1!S!` to display literal percent sequences.
    pub fn new(source: &str) -> io::Result<Self> {
        if source.is_empty()
            || source.len() > 64
            || !source
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid native log source",
            ));
        }
        let source = source.to_owned();
        let (queue, receiver) = mpsc::sync_channel::<(Level, Cow<'static, str>)>(256);
        let dropped = Arc::new(AtomicU64::default());
        let lost = dropped.clone();
        std::thread::Builder::new()
            .name("rama-native-log".into())
            .spawn(move || {
                let mut sink = Sink::new(source);
                for (level, line) in receiver {
                    if !sink.emit(level, &line) {
                        lost.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })?;
        Ok(Self {
            queue,
            dropped,
            fields: false,
        })
    }

    /// Opt in to formatting fields including the message. These are public
    /// to the system logger. Only use with events safe for that audience.
    #[must_use]
    pub fn with_fields(mut self, enabled: bool) -> Self {
        self.fields = enabled;
        self
    }

    /// Count events that could not be queued or submitted to the OS.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl<S: Subscriber> Layer<S> for NativeLogLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        // Avoid event names (they may include a source path). Normal static
        // targets can cross the queue without allocating or copying.
        let target = meta.target();
        let line =
            if !self.fields && target.len() <= MAX_BYTES && !target.chars().any(char::is_control) {
                Cow::Borrowed(target)
            } else {
                let mut line = Line::default();
                let _bounded = line.write_str(target);
                if self.fields {
                    event.record(&mut line);
                }
                Cow::Owned(line.0)
            };
        if self.queue.try_send((*meta.level(), line)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::Sink;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Sink;

#[cfg(all(test, not(any(target_os = "linux", windows))))]
struct Sink;

#[cfg(all(test, not(any(target_os = "linux", windows))))]
impl Sink {
    fn new(_: String) -> Self {
        Self
    }

    fn emit(&mut self, _: Level, _: &str) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn metadata_only_by_default_and_no_blocking_when_full() {
        NativeLogLayer::new("bad\nsource").unwrap_err();
        let (queue, receiver) = mpsc::sync_channel(1);
        let layer = NativeLogLayer {
            queue,
            dropped: Arc::default(),
            fields: false,
        };
        let subscriber = tracing_subscriber::registry().with(layer.clone());
        rama_core::telemetry::tracing::subscriber::with_default(subscriber, || {
            rama_core::telemetry::tracing::info!(target:"example", private = "secret");
            rama_core::telemetry::tracing::warn!("full");
        });
        let (level, message) = receiver.try_recv().unwrap();
        assert_eq!(level, Level::INFO);
        assert!(matches!(message, Cow::Borrowed("example")));
        assert!(!message.contains("secret"));
        assert_eq!(layer.dropped(), 1);
    }

    #[test]
    fn bounds_and_sanitizes_utf8() {
        let mut line = Line::default();
        let _bounded = write!(line, "a\n\0{}", "€".repeat(MAX_BYTES));
        assert!(line.0.starts_with("a  "));
        assert!(line.0.len() <= MAX_BYTES);
    }
}
