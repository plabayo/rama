use std::io;

use rama_core::error::{BoxError, ErrorExt as _};

/// An owned copy of an io error that a failed handshake still borrows, so it
/// stays reachable as a cause: the same OS error when there is one, otherwise
/// its kind with the original message as context.
pub(crate) fn io_error_cause(error: &io::Error) -> BoxError {
    match error.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code).into_box_error(),
        None => io::Error::from(error.kind()).context_str_field("message", error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use rama_core::error::CauseExt as _;

    use super::*;

    #[test]
    fn os_errors_are_copied_exactly() {
        let original = io::Error::from_raw_os_error(1);
        let cause = io_error_cause(&original);
        let copy = cause.find_cause::<io::Error>().unwrap();
        assert_eq!(copy.raw_os_error(), original.raw_os_error());
        assert_eq!(copy.kind(), original.kind());
        assert_eq!(cause.to_string(), original.to_string());
    }

    #[test]
    fn other_errors_keep_their_kind_and_message() {
        let original = io::Error::new(io::ErrorKind::ConnectionAborted, "peer went away");
        let cause = io_error_cause(&original);
        assert_eq!(
            cause.find_cause::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::ConnectionAborted)
        );
        assert!(cause.to_string().contains("peer went away"), "{cause}");
    }
}
