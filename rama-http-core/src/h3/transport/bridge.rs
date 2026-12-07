use std::{sync::Weak, time::Duration};

use rama_core::io::QuicIo;
use rama_quic::{ReceivedDatagram, qlog::ConnectionQlogControl};
use rama_quic_proto::{ConnectionError, Dir, Side, VarInt};
use rama_utils::reactive::ChangeListener;

use super::{Connection, EarlyData, ReserveBiStreams};

impl<C: Connection> Connection for QuicIo<C> {
    type SendStream = C::SendStream;
    type RecvStream = C::RecvStream;
    type CloseLease = C::CloseLease;

    fn open_bi(
        &self,
    ) -> impl Future<Output = Result<(Self::SendStream, Self::RecvStream), ConnectionError>> + Send
    {
        (**self).open_bi()
    }

    fn open_uni(&self) -> impl Future<Output = Result<Self::SendStream, ConnectionError>> + Send {
        (**self).open_uni()
    }

    fn accept_bi(
        &self,
    ) -> impl Future<Output = Result<(Self::SendStream, Self::RecvStream), ConnectionError>> + Send
    {
        (**self).accept_bi()
    }

    fn accept_uni(&self) -> impl Future<Output = Result<Self::RecvStream, ConnectionError>> + Send {
        (**self).accept_uni()
    }

    fn side(&self) -> Side {
        (**self).side()
    }

    fn handshake_confirmed(&self) -> impl Future<Output = Result<(), ConnectionError>> + Send {
        (**self).handshake_confirmed()
    }

    fn is_handshake_confirmed(&self) -> bool {
        (**self).is_handshake_confirmed()
    }

    fn close(&self, error_code: VarInt, reason: &[u8]) {
        (**self).close(error_code, reason);
    }

    fn closed(&self) -> impl Future<Output = ConnectionError> + Send {
        (**self).closed()
    }

    fn close_reason(&self) -> Option<ConnectionError> {
        (**self).close_reason()
    }

    fn available_streams(&self, dir: Dir) -> u64 {
        (**self).available_streams(dir)
    }

    fn max_concurrent_streams(&self, dir: Dir) -> u64 {
        (**self).max_concurrent_streams(dir)
    }

    fn remote_stream_limit(&self, dir: Dir) -> u64 {
        (**self).remote_stream_limit(dir)
    }

    fn local_stream_limit(&self, dir: Dir) -> u64 {
        (**self).local_stream_limit(dir)
    }

    fn early_data(&self) -> EarlyData {
        (**self).early_data()
    }

    fn early_data_context_matches(&self, context: &[u8]) -> bool {
        (**self).early_data_context_matches(context)
    }

    fn qlog_control(&self) -> Option<ConnectionQlogControl> {
        (**self).qlog_control()
    }

    fn read_datagram(
        &self,
    ) -> impl Future<Output = Result<ReceivedDatagram, ConnectionError>> + Send {
        (**self).read_datagram()
    }

    fn max_datagram_size(&self) -> Option<usize> {
        (**self).max_datagram_size()
    }

    fn datagram_receive_enabled(&self) -> bool {
        (**self).datagram_receive_enabled()
    }

    fn received_datagrams(&self) -> usize {
        (**self).received_datagrams()
    }

    fn next_received_datagram_sequence(&self) -> Option<u64> {
        (**self).next_received_datagram_sequence()
    }

    fn datagram_send_ready(&self) -> impl Future<Output = ()> + Send + 'static + use<C> {
        (**self).datagram_send_ready()
    }

    fn close_lease(&self) -> Self::CloseLease {
        (**self).close_lease()
    }

    fn rtt(&self) -> Duration {
        (**self).rtt()
    }
}

impl<C: ReserveBiStreams> ReserveBiStreams for QuicIo<C> {
    type Reservation = C::Reservation;

    fn try_reserve_bi(&self) -> Result<Option<Self::Reservation>, ConnectionError> {
        (**self).try_reserve_bi()
    }

    fn subscribe_bi_stream_budget(&self, listener: Weak<dyn ChangeListener>) {
        (**self).subscribe_bi_stream_budget(listener);
    }
}
