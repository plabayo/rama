use super::*;

impl UdpPacketSender {
    #[inline(always)]
    pub(crate) fn try_send_batch_to(
        &self,
        datagrams: &[SendDatagram<'_>],
        destination: SocketAddr,
    ) -> Result<usize, DatagramError> {
        let destination = destination.into();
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
    fn prepare_batch<'a, 'slots>(
        &self,
        datagrams: &[SendDatagram<'a>],
        destination: impl Fn(&SendDatagram<'a>) -> SocketAddress,
        capabilities: &DatagramCapabilities,
        transmits: &'slots mut [std::mem::MaybeUninit<sys::Transmit<'a>>; sys::BATCH_SIZE],
    ) -> Result<&'slots [sys::Transmit<'a>], DatagramError> {
        let mut count = 0;
        for (slot, datagram) in transmits.iter_mut().zip(datagrams) {
            match Self::prepare_transmit(
                datagram,
                destination(datagram),
                self.socket_is_ipv6,
                self.bound_interface,
                Some(&self.io),
                capabilities,
            ) {
                Ok((transmit, _)) => {
                    slot.write(transmit);
                    count += 1;
                }
                Err(error) if count == 0 => return Err(error),
                Err(_) => break,
            }
        }
        // SAFETY: count is bounded by the zipped slots, and each slot in the prefix
        // was written with a valid Transmit before incrementing count.
        Ok(unsafe { transmits[..count].assume_init_ref() })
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
        destination: impl Fn(&SendDatagram<'_>) -> SocketAddress,
    ) -> Result<usize, DatagramError> {
        let mut slots = [const { std::mem::MaybeUninit::uninit() }; sys::BATCH_SIZE];
        let transmits =
            self.prepare_batch(datagrams, destination, &self.capabilities(), &mut slots)?;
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
        let transmits = self.prepare_batch(
            datagrams,
            SendDatagram::destination,
            &self.capabilities(),
            &mut slots,
        )?;
        let result = ready!(self.poll_transmit(cx, |io| Self::transmit_batch(io, transmits)));
        Poll::Ready(result.map_err(|error| {
            Self::send_error(&self.io, datagrams[0].segment_size().is_some(), error)
        }))
    }
}
