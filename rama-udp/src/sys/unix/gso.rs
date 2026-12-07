use std::{io, os::fd::AsFd};

use super::cmsg;

pub(super) fn max_gso_segments(_socket: &impl AsFd) -> io::Result<usize> {
    Ok(1)
}

pub(super) fn set_segment_size(
    _encoder: &mut cmsg::Encoder<'_, libc::msghdr>,
    _segment_size: u16,
) -> io::Result<()> {
    Ok(())
}
