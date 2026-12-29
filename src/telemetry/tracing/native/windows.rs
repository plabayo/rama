use super::Level;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    RegisterEventSourceW, ReportEventW,
};

pub(super) struct Sink {
    source: Vec<u16>,
    message: Vec<u16>,
}

impl Sink {
    pub(super) fn new(source: String) -> Self {
        Self {
            source: source.encode_utf16().chain([0]).collect(),
            message: Vec::with_capacity(super::MAX_BYTES + 1),
        }
    }

    fn encode(&mut self, line: &str) {
        self.message.clear();
        self.message.extend(line.encode_utf16());
        self.message.push(0);
    }

    pub(super) fn emit(&mut self, level: Level, line: &str) -> bool {
        let kind = match level {
            Level::ERROR => EVENTLOG_ERROR_TYPE,
            Level::WARN => EVENTLOG_WARNING_TYPE,
            _ => EVENTLOG_INFORMATION_TYPE,
        };
        self.encode(line);
        let strings = [self.message.as_ptr()];
        // SAFETY: null selects the local machine. The terminated UTF-16 source
        // lives through the synchronous call. A non-null result is owned here.
        let handle = unsafe { RegisterEventSourceW(std::ptr::null(), self.source.as_ptr()) };
        if handle.is_null() {
            return false;
        }
        // SAFETY: the live event source has one insertion string. Both the
        // one-element pointer array and its terminated UTF-16 buffer (at most
        // MAX_BYTES code units plus NUL) remain readable for this synchronous
        // call. No SID or raw data is supplied and the data length is zero.
        let result = unsafe {
            ReportEventW(
                handle,
                kind,
                0,
                1,
                std::ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            )
        };
        // SAFETY: sole owner, no outstanding calls, release exactly once even
        // when writing failed. Neither pointer nor handle escapes.
        unsafe { DeregisterEventSource(handle) };
        result != 0
    }
}

#[test]
fn utf16_message_reuses_storage_and_terminates() {
    let mut sink = Sink::new("test".into());
    let start = sink.message.as_ptr();
    sink.encode(&"a".repeat(super::MAX_BYTES));
    sink.encode("🚀");
    assert_eq!(sink.message, [0xd83d, 0xde80, 0]);
    assert_eq!(sink.source.last(), Some(&0));
    assert_eq!(start, sink.message.as_ptr());
}
