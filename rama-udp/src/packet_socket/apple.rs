use super::*;

impl UdpPacketSocket {
    pub(crate) fn with_ipv4(mut self, ipv4: Self) -> Self {
        self.ipv4 = Some(ipv4.primary);
        self
    }

    #[inline(always)]
    pub(crate) fn poll_recv_from_plain(
        &self,
        cx: &mut Context<'_>,
        payload: &mut [u8],
    ) -> Poll<Result<(usize, SocketAddr), DatagramError>> {
        let mut buffer = tokio::io::ReadBuf::new(payload);
        let peer = ready!(self.primary.io.poll_recv_from(cx, &mut buffer))?;
        Poll::Ready(Ok((buffer.filled().len(), peer)))
    }

    #[inline(always)]
    pub(crate) fn connected_sender(&self) -> WeakPacketSender {
        WeakPacketSender {
            io: Arc::downgrade(&self.primary.io),
            socket_is_ipv6: self.primary.socket_is_ipv6,
            bound_interface: self.primary.send_interface(),
        }
    }
}

/// A connected leg stops intercepting packets when its receive owner goes away.
pub(crate) struct WeakPacketSender {
    io: std::sync::Weak<sys::PairedSocket>,
    socket_is_ipv6: bool,
    bound_interface: u32,
}

impl WeakPacketSender {
    #[inline(always)]
    pub(crate) fn try_send(
        &self,
        datagram: &SendDatagram<'_>,
        destination: SocketAddr,
    ) -> Result<(), DatagramError> {
        let io = self.io.upgrade().ok_or(DatagramError::Closed)?;
        PacketSender::try_transmit(
            &io,
            self.socket_is_ipv6,
            self.bound_interface,
            datagram,
            destination.into(),
        )
    }
}

// A paired socket promises only features available on both underlying sockets. Keep this
// exhaustive so a new capability cannot accidentally be advertised for only one family.
pub(super) fn common_capabilities(
    a: DatagramCapabilities,
    b: DatagramCapabilities,
) -> DatagramCapabilities {
    DatagramCapabilities {
        max_payload_ipv4: b.max_payload_ipv4,
        max_payload_ipv6: a.max_payload_ipv6,
        max_receive_payload: match (a.max_receive_payload, b.max_receive_payload) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        },
        min_receive_buffer_size: a.min_receive_buffer_size.max(b.min_receive_buffer_size),
        max_receive_batch: a.max_receive_batch.min(b.max_receive_batch),
        max_send_batch: a.max_send_batch.min(b.max_send_batch),
        max_send_segments: a.max_send_segments.min(b.max_send_segments),
        max_receive_segments: a.max_receive_segments.min(b.max_receive_segments),
        may_fragment: a.may_fragment || b.may_fragment,
        send_ecn: a.send_ecn && b.send_ecn,
        receive_ecn: a.receive_ecn && b.receive_ecn,
        send_source_ip: a.send_source_ip && b.send_source_ip,
        send_source_port: a.send_source_port && b.send_source_port,
        receive_local_ip: a.receive_local_ip && b.receive_local_ip,
        receive_interface: a.receive_interface && b.receive_interface,
        receive_original_destination: a.receive_original_destination
            && b.receive_original_destination,
        receive_mark: a.receive_mark && b.receive_mark,
        send_mark: a.send_mark && b.send_mark,
        receive_timestamp: a.receive_timestamp && b.receive_timestamp,
        receive_truncation: a.receive_truncation && b.receive_truncation,
    }
}
