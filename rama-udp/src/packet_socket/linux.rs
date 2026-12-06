use super::*;

impl UdpPacketSender {
    #[inline(always)]
    pub(crate) fn try_send_batch_to(
        &self,
        datagrams: &[SendDatagram<'_>],
        destination: SocketAddr,
    ) -> Result<usize, DatagramError> {
        self.primary.try_send_batch(datagrams, |_| destination)
    }

    #[inline(always)]
    pub(super) fn poll_send_batch_linux(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        match datagrams {
            [] => Poll::Ready(Ok(0)),
            [datagram] => self.poll_send(cx, datagram).map_ok(|()| 1),
            _ => self.primary.poll_send_batch(cx, datagrams),
        }
    }
}

impl PacketSender {
    fn prepare_batch<'a>(
        datagrams: &[SendDatagram<'a>],
        destination: impl Fn(&SendDatagram<'a>) -> SocketAddr,
        socket_is_ipv6: bool,
        capabilities: &DatagramCapabilities,
        transmits: &mut [std::mem::MaybeUninit<sys::Transmit<'a>>; sys::BATCH_SIZE],
    ) -> Result<usize, DatagramError> {
        let mut count = 0;
        for (slot, datagram) in transmits.iter_mut().zip(datagrams) {
            match Self::prepare_transmit(
                datagram,
                destination(datagram),
                socket_is_ipv6,
                capabilities,
            ) {
                Ok(transmit) => {
                    slot.write(transmit);
                    count += 1;
                }
                Err(error) if count == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(count)
    }

    #[inline(always)]
    fn transmit_batch(
        io: &sys::PairedSocket,
        transmits: &[sys::Transmit<'_>],
    ) -> io::Result<usize> {
        match transmits {
            [] => Ok(0),
            [transmit] => io.try_send(transmit).map(|()| 1),
            _ => io.try_send_batch(transmits),
        }
    }

    fn try_send_batch(
        &self,
        datagrams: &[SendDatagram<'_>],
        destination: impl Fn(&SendDatagram<'_>) -> SocketAddr,
    ) -> Result<usize, DatagramError> {
        let mut slots = [const { std::mem::MaybeUninit::uninit() }; sys::BATCH_SIZE];
        let count = Self::prepare_batch(
            datagrams,
            destination,
            self.socket_is_ipv6,
            &self.capabilities(),
            &mut slots,
        )?;
        // SAFETY: prepare_batch initialized every slot in the returned prefix.
        let transmits = unsafe { std::slice::from_raw_parts(slots.as_ptr().cast(), count) };
        Self::transmit_batch(&self.io, transmits).map_err(|error| {
            Self::send_error(
                &self.io,
                datagrams
                    .first()
                    .is_some_and(|d| d.segment_size().is_some()),
                error,
            )
        })
    }

    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        let mut slots = [const { std::mem::MaybeUninit::uninit() }; sys::BATCH_SIZE];
        let count = Self::prepare_batch(
            datagrams,
            |d| d.destination().into(),
            self.socket_is_ipv6,
            &self.capabilities(),
            &mut slots,
        )?;
        // SAFETY: prepare_batch initialized every slot in the returned prefix.
        let transmits = unsafe { std::slice::from_raw_parts(slots.as_ptr().cast(), count) };
        let result = ready!(self.poll_transmit(cx, |io| Self::transmit_batch(io, transmits)));
        Poll::Ready(result.map_err(|error| {
            Self::send_error(&self.io, datagrams[0].segment_size().is_some(), error)
        }))
    }
}
