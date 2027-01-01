use super::loss_delay;
use crate::proto::{
    Duration, Instant, MtuDiscoveryConfig, TIMER_GRANULARITY,
    connection::{
        mtud::MtuDiscovery,
        pacing::Pacer,
        paths::{PathData, RttEstimator},
        recovery::persistent_congestion_period,
        spaces::SentPacket,
    },
};
use rama_core::bytes::Bytes;
use rama_quic_proto::{
    frame::{self, EcnCounts},
    packet::SpaceId,
    range_set::ArrayRangeSet,
};
use std::ops::RangeInclusive;

impl super::Connection {
    /// Whether a transmit the pacer holds back with `in_flight` bytes outstanding leaves the
    /// connection limited by something other than its window.
    fn is_app_limited_when_paced_with(&mut self, now: Instant, in_flight: u64) -> bool {
        let rtt = Duration::from_millis(100);
        self.path.rtt = RttEstimator::new(rtt);
        self.path.in_flight.bytes = in_flight;
        let window = self.path.congestion.window();
        self.path.pacing = Pacer::new(rtt, window, self.path.current_mtu(), now);
        self.path.pacing.on_transmit(u16::MAX);
        let mut buf = Vec::new();
        assert!(
            self.poll_transmit(now, 10, &mut buf).is_none(),
            "the pacer holds the queued data back"
        );
        self.app_limited
    }

    pub(crate) fn assert_a_pacer_pause_uses_the_window_only_when_most_of_it_is_in_flight(
        &mut self,
        now: Instant,
    ) {
        assert!(self.streams.can_send_stream_data());
        let mtu = u64::from(self.path.current_mtu());
        let window = self.path.congestion.window();
        assert!(window > 20 * mtu);
        assert!(self.path.congestion.in_slow_start());
        // Slow start doubles the window while the paced flight follows behind it.
        assert!(!self.is_app_limited_when_paced_with(now, window / 4));

        self.path.congestion.on_congestion_event(now, now, false, 0);
        assert!(!self.path.congestion.in_slow_start());
        let window = self.path.congestion.window();
        assert!(window > 20 * mtu);
        assert!(self.is_app_limited_when_paced_with(now, window / 2 + mtu));
        assert!(!self.is_app_limited_when_paced_with(now, window - mtu));
    }
}

impl super::Connection {
    /// Records `count` full datagrams as sent at `sent` on the current path, and returns the
    /// number of the first.
    fn record_sent_for_test(&mut self, count: u64, sent: Instant) -> u64 {
        let first = self.spaces[SpaceId::Data].next_packet_number;
        for _ in 0..count {
            self.record_one_sent_for_test(sent, true);
        }
        first
    }

    /// Records one full datagram as sent at `sent` on the current path, counted in flight
    /// whether or not it is `ack_eliciting`, and returns its number.
    fn record_one_sent_for_test(&mut self, sent: Instant, ack_eliciting: bool) -> u64 {
        let space = SpaceId::Data;
        let packet = self.spaces[space].next_packet_number;
        let info = SentPacket {
            path_generation: self.path.generation(),
            time_sent: sent,
            size: 1200,
            ack_eliciting,
            is_0rtt: false,
            is_mtu_probe_packet: false,
            largest_acked: None,
            retransmits: Default::default(),
            stream_frames: Default::default(),
        };
        if ack_eliciting {
            self.in_flight_ack_eliciting += 1;
        }
        self.path.sent(packet, info, &mut self.spaces[space]);
        self.spaces[space].next_packet_number = packet + 1;
        packet
    }

    fn acknowledge_for_test(&mut self, now: Instant, packets: RangeInclusive<u64>) {
        let mut ranges = ArrayRangeSet::new();
        ranges.insert(*packets.start()..*packets.end() + 1);
        self.on_ack_received(
            now,
            SpaceId::Data,
            &frame::Ack::from_ranges(0, &ranges, None).unwrap(),
        )
        .unwrap();
    }

    pub(crate) fn assert_bbr_uses_current_ack_rtt(&mut self, now: Instant) {
        use crate::proto::congestion::{BbrConfig, ControllerFactory};
        use std::sync::Arc;

        self.skip_no_packet_number();
        self.path.congestion = Arc::new(BbrConfig::default()).build(now, self.path.current_mtu());
        self.app_limited = true; // Stay in Startup while measuring the initial pacing rate.
        let old_rtt = Duration::from_millis(10);
        self.path.rtt = RttEstimator::new(old_rtt);
        self.path.rtt.update(Duration::ZERO, old_rtt);

        let first = self.record_sent_for_test(1, now);
        self.path.congestion.on_sent(now, 1200, first);
        self.acknowledge_for_test(now + Duration::from_millis(40), first..=first);

        // The second ACK is the first with a measurable delivery rate. Its new RTT
        // sample must already be available when BBR calculates its initial pacing rate.
        let sent = now + Duration::from_millis(40);
        let second = self.record_sent_for_test(1, sent);
        self.path.congestion.on_sent(sent, 1200, second);
        self.acknowledge_for_test(sent + Duration::from_millis(30), second..=second);

        assert_eq!(self.path.rtt.min(), old_rtt);
        assert_eq!(
            self.path.congestion.metrics().pacing_rate,
            Some(8 * self.path.congestion.initial_window() * 1_000 / 30)
        );
    }

    fn is_awaiting_ack_for_test(&self, packet: u64) -> bool {
        self.spaces[SpaceId::Data]
            .sent_packets
            .contains_key(&packet)
    }

    /// Sends eight packets and has the last two acknowledged, which declares the first five
    /// lost. Returns the number of the first.
    fn lose_five_packets_for_test(&mut self, now: &mut Instant) -> u64 {
        let first = self.record_sent_for_test(8, *now);
        *now += Duration::from_millis(1);
        self.acknowledge_for_test(*now, first + 6..=first + 7);
        assert!(!self.is_awaiting_ack_for_test(first + 4));
        first
    }

    pub(crate) fn assert_only_a_reduction_for_late_packets_is_undone(&mut self, mut now: Instant) {
        // Acknowledgements leave the window alone, so it changes by reductions and their undoing.
        self.app_limited = true;
        let window = self.path.congestion.window();

        let first = self.lose_five_packets_for_test(&mut now);
        let reduced = self.path.congestion.window();
        assert!(reduced < window);
        // Acknowledged long after packets declared lost are given up on: they were lost.
        now += 3 * self.pto(SpaceId::Data);
        self.acknowledge_for_test(now, first..=first + 5);
        assert_eq!(self.path.congestion.window(), reduced);

        let first = self.lose_five_packets_for_test(&mut now);
        let reduced_again = self.path.congestion.window();
        assert!(reduced_again < reduced);
        now += Duration::from_millis(1);
        self.acknowledge_for_test(now, first..=first + 3);
        assert_eq!(
            self.path.congestion.window(),
            reduced_again,
            "a packet declared lost is still unacknowledged"
        );
        // Nothing else is newly acknowledged by the frame that settles the last of them.
        self.acknowledge_for_test(now, first + 4..=first + 5);
        assert_eq!(self.path.congestion.window(), reduced);
    }

    pub(crate) fn assert_a_reduction_for_a_lost_padded_ack_is_not_undone_by_late_packets(
        &mut self,
        mut now: Instant,
    ) {
        self.app_limited = true;
        let window = self.path.congestion.window();

        let padded_ack = self.record_one_sent_for_test(now, false);
        let first = self.record_sent_for_test(4, now);
        now += Duration::from_millis(1);
        self.acknowledge_for_test(now, first..=first + 3);
        assert!(!self.is_awaiting_ack_for_test(padded_ack));
        let reduced = self.path.congestion.window();
        assert!(reduced < window);

        now += Duration::from_millis(1);
        let first = self.lose_five_packets_for_test(&mut now);
        let reduced_again = self.path.congestion.window();
        assert!(reduced_again < reduced);
        // Every late packet arrives, the padded acknowledgement never does.
        self.acknowledge_for_test(now, first..=first + 5);
        assert_eq!(self.path.congestion.window(), reduced_again);
    }

    pub(crate) fn assert_a_reduction_on_the_previous_path_is_not_undone_after_rebinding(
        &mut self,
        mut now: Instant,
    ) {
        self.app_limited = true;
        let window = self.path.congestion.window();
        self.lose_five_packets_for_test(&mut now);
        let reduced = self.path.congestion.window();
        assert!(reduced < window);

        self.path_counter += 1;
        self.path = PathData::from_previous(
            self.path.remote,
            self.path.local,
            &self.path,
            self.path_counter,
            now,
        );
        assert_eq!(self.path.congestion.window(), reduced);

        now += Duration::from_millis(1);
        let first = self.lose_five_packets_for_test(&mut now);
        assert!(self.path.congestion.window() < reduced);
        // Only the reduction made on this path was for late packets.
        self.acknowledge_for_test(now, first..=first + 5);
        assert_eq!(self.path.congestion.window(), reduced);
    }

    pub(crate) fn assert_a_burst_of_more_losses_than_are_remembered_is_not_undone(
        &mut self,
        mut now: Instant,
    ) {
        self.app_limited = true;
        let first = self.record_sent_for_test(1000, now);
        now += Duration::from_millis(1);
        self.acknowledge_for_test(now, first + 999..=first + 999);
        assert!(!self.is_awaiting_ack_for_test(first + 900));
        let reduced = self.path.congestion.window();

        // Every packet still remembered is acknowledged, the forgotten ones with them.
        self.acknowledge_for_test(now, first..=first + 998);
        assert_eq!(self.path.congestion.window(), reduced);
    }

    pub(crate) fn assert_late_packets_make_loss_detection_wait_for_more(
        &mut self,
        mut now: Instant,
    ) {
        let first = self.lose_five_packets_for_test(&mut now);
        // The first packet arrives after seven sent later.
        self.acknowledge_for_test(now, first..=first + 5);

        let first = self.record_sent_for_test(9, now);
        now += Duration::from_millis(1);
        self.acknowledge_for_test(now, first + 7..=first + 7);
        assert!(
            self.is_awaiting_ack_for_test(first),
            "seven packets ahead is how late a packet was seen to arrive"
        );
        self.acknowledge_for_test(now, first + 8..=first + 8);
        assert!(!self.is_awaiting_ack_for_test(first));
        assert!(self.is_awaiting_ack_for_test(first + 1));
    }
}

#[test]
fn persistent_congestion_period_saturates() {
    assert_eq!(
        persistent_congestion_period(Duration::from_millis(500), 3),
        Duration::from_millis(1500)
    );
    assert_eq!(
        persistent_congestion_period(Duration::MAX, 0),
        Duration::ZERO
    );
    assert_eq!(
        persistent_congestion_period(Duration::MAX, 1),
        Duration::MAX
    );
    let pto = Duration::from_secs(u64::MAX / u64::from(u32::MAX) + 1);
    assert!(pto.checked_mul(u32::MAX).is_none());
    assert_eq!(persistent_congestion_period(pto, u32::MAX), Duration::MAX);
}

#[test]
fn loss_delay_respects_granularity_and_saturates_extreme_factors() {
    assert_eq!(
        loss_delay(Duration::from_millis(8), 1.125),
        Duration::from_millis(9)
    );
    for factor in [0.0, f32::MIN_POSITIVE, 0.01] {
        assert_eq!(
            loss_delay(Duration::from_millis(1), factor),
            TIMER_GRANULARITY
        );
    }
    assert_eq!(loss_delay(Duration::from_secs(1), f32::MAX), Duration::MAX);
    assert_eq!(loss_delay(Duration::MAX, f32::MAX), Duration::MAX);
}

impl super::Connection {
    pub(crate) fn assert_client_finished_recovery_limits(&mut self, now: Instant, late_ack: bool) {
        assert!(self.side.is_client() && self.state.is_established());
        assert!(!self.handshake_confirmed());
        let original = self.spaces[SpaceId::Handshake]
            .sent_packets
            .iter()
            .find(|(_, packet)| {
                packet
                    .retransmits
                    .get()
                    .is_some_and(|r| !r.crypto.is_empty())
            })
            .map(|(&number, _)| number)
            .unwrap();
        let consumed = self.spaces[SpaceId::Handshake].crypto_stream.bytes_read();
        assert!(consumed > 0);
        let duplicate = frame::Crypto {
            offset: consumed - 1,
            data: Bytes::from_static(b"x"), // An already-consumed byte never re-enters TLS.
        };
        let backoff = self.pto_count;
        for attempt in 0..5 {
            self.owe_acks(
                now,
                SpaceId::Handshake,
                [100 + attempt * 2, 101 + attempt * 2],
            );
            self.read_crypto(now, SpaceId::Handshake, &duplicate, 1)
                .unwrap();
            self.read_crypto(now, SpaceId::Handshake, &duplicate, 1)
                .unwrap();
            let should_recover = attempt < 3 && !(late_ack && attempt > 0);
            let before = self.stats.frame_tx.crypto;
            let mut buffer = Vec::new();
            if attempt == 0 {
                let in_flight = self.path.in_flight.bytes;
                self.path.in_flight.bytes = self.path.congestion.window();
                let _ack = self.poll_transmit(now, 1, &mut buffer);
                assert_eq!(
                    self.stats.frame_tx.crypto, before,
                    "no congestion exemption"
                );
                assert!(!self.spaces[SpaceId::Handshake].pending.crypto.is_empty());
                assert_eq!(self.path.in_flight.bytes, self.path.congestion.window());
                self.path.in_flight.bytes = in_flight;
                buffer.clear();
            }
            let _transmit = self.poll_transmit(now, 1, &mut buffer);
            assert_eq!(self.stats.frame_tx.crypto > before, should_recover);
            assert_eq!(
                self.pto_count, backoff,
                "early sends do not reset PTO backoff"
            );
            assert_eq!(self.loss_probe_budget, 0);
            assert!(self.loss_detection_timer().is_some());
            if late_ack && attempt == 0 {
                let mut ranges = ArrayRangeSet::new();
                ranges.insert_one(original);
                self.on_ack_received(
                    now,
                    SpaceId::Handshake,
                    &frame::Ack::from_ranges(0, &ranges, None).unwrap(),
                )
                .unwrap();
                assert!(
                    !self.handshake_confirmed(),
                    "a Handshake ACK alone is not confirmation"
                );
            }
        }
        assert_eq!(
            self.spaces[SpaceId::Handshake].early_crypto_retransmits,
            if late_ack { 1 } else { 3 },
        );
        assert!(self.spaces[SpaceId::Handshake].pending.crypto.is_empty());
    }

    pub(crate) fn fill_initial_window_with_lost_pings(&mut self, now: Instant) {
        assert_eq!(self.highest_space, SpaceId::Initial);
        let window = self.path.congestion.window();
        for _ in 0..32 {
            if self.path.in_flight.bytes + 1200 > window {
                break;
            }
            self.spaces[SpaceId::Initial].ping_pending = true;
            let mut buf = Vec::new();
            let tx = self
                .poll_transmit(now, 1, &mut buf)
                .expect("initial burst credit");
            assert_eq!(tx.size, 1200);
            // Deliberately lose the wire packet; keep its real recovery metadata.
        }
        assert_eq!(self.path.in_flight.bytes, window);
    }

    pub(crate) fn assert_padded_initial_ack_waits_for_pto(&mut self, now: Instant) {
        assert_eq!(self.path.in_flight.bytes, self.path.congestion.window());
        assert!(self.spaces[SpaceId::Initial].pending_acks.can_send());
        let before = self.stats.frame_tx.acks;
        let mut buf = Vec::new();
        assert!(self.poll_transmit(now, 10, &mut buf).is_none());
        assert_eq!(self.stats.frame_tx.acks, before);
        assert!(self.loss_detection_timer().is_some());
    }

    pub(crate) fn assert_acks_escape_full_window(&mut self, now: Instant) {
        self.spaces[SpaceId::Initial].maybe_queue_early_crypto();
        assert!(!self.spaces[SpaceId::Initial].pending.crypto.is_empty());
        assert!(self.streams.can_send_stream_data());
        self.owe_acks(now, SpaceId::Initial, [100, 101]);
        self.owe_acks(now, SpaceId::Handshake, [100, 101]);
        let crypto = self.spaces[SpaceId::Handshake]
            .sent_packets
            .values()
            .find_map(|packet| packet.retransmits.get().map(|r| r.crypto.clone()))
            .unwrap();
        self.spaces[SpaceId::Handshake]
            .pending
            .crypto
            .extend(crypto);
        self.path.validated = true;
        self.path.in_flight.bytes = self.path.congestion.window();
        let before = self.stats.frame_tx;
        let mut buf = Vec::new();
        let transmit = self
            .poll_transmit(now, 10, &mut buf)
            .expect("ACK must escape congestion");
        assert!(transmit.segment_size.is_none());
        let frames = self.sent_datagram_frames_for_test(&buf);
        assert_eq!(self.path.in_flight.bytes, self.path.congestion.window());
        assert!(frames.iter().any(|f| matches!(f, frame::Frame::Ack(_))));
        assert!(
            frames
                .iter()
                .all(|f| matches!(f, frame::Frame::Ack(_) | frame::Frame::Padding { .. }))
        );
        assert_eq!(self.stats.frame_tx.crypto, before.crypto);
        assert_eq!(self.stats.frame_tx.stream, before.stream);
        assert!(!self.spaces[SpaceId::Initial].pending.crypto.is_empty());
        assert_eq!(self.loss_probe_budget, 0);
    }

    pub(crate) fn assert_mtu_progress_with_a_full_window(
        &mut self,
        now: Instant,
        upper_first: bool,
    ) {
        assert!(self.handshake_confirmed());
        assert!(self.streams.can_send_stream_data());
        self.path.mtud = MtuDiscovery::new(
            1200,
            1200,
            Some(1452),
            MtuDiscoveryConfig::default().with_probe_upper_bound_first(upper_first),
        );
        let rounds = if upper_first { 1 } else { 4 };
        let rtt = Duration::from_millis(20);
        self.path.rtt = RttEstimator::new(rtt);
        let probes = self.stats.path.sent_plpmtud_probes;
        let streams = self.stats.frame_tx.stream;
        let mut buf = Vec::new();
        for step in 0..rounds {
            let sent_at = now + rtt * step;
            let window = self.path.congestion.window();
            self.path.in_flight.bytes = window;
            self.path.pacing = Pacer::new(rtt, window, self.path.current_mtu(), sent_at);
            self.path.pacing.on_transmit(u16::MAX);
            buf.clear();
            let tx = self
                .poll_transmit(sent_at, 10, &mut buf)
                .expect("PLPMTUD must progress while queued streams fill the window");
            assert!(tx.size > usize::from(self.path.current_mtu()) && tx.size <= 1452);
            assert!(tx.segment_size.is_none(), "probe is a separate datagram");
            assert_eq!(
                self.stats.path.sent_plpmtud_probes,
                probes + u64::from(step) + 1
            );
            assert_eq!(self.path.in_flight.bytes, window + tx.size as u64);
            assert_eq!(self.stats.frame_tx.stream, streams);
            assert!(!self.app_limited, "application data remains queued");
            let pn = self.path.mtud.in_flight_mtu_probe().unwrap();
            buf.clear();
            assert!(
                self.poll_transmit(sent_at + rtt / 2, 10, &mut buf)
                    .is_none()
            );
            assert_eq!(
                self.stats.path.sent_plpmtud_probes,
                probes + u64::from(step) + 1
            );
            let mut acked = ArrayRangeSet::new();
            acked.insert_one(pn);
            self.on_ack_received(
                sent_at + rtt,
                SpaceId::Data,
                &frame::Ack::from_ranges(0, &acked, None).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(
            self.path.current_mtu(),
            1452,
            "converges within {rounds} RTTs"
        );
        self.path.in_flight.bytes = 0;
        self.path.pacing =
            Pacer::starting(rtt, self.path.congestion.window(), 1452, now + rtt * rounds);
        buf.clear();
        assert!(
            self.poll_transmit(now + rtt * rounds, 10, &mut buf)
                .is_some()
        );
        assert!(
            self.stats.frame_tx.stream > streams,
            "application data resumes"
        );
    }

    pub(crate) fn assert_initial_probe_with_pending_stream(&mut self, now: Instant) {
        // The original CRYPTO was delivered, but other Initial packets occupy
        // the window. Application data is queued in a different number space.
        let mut acked = ArrayRangeSet::new();
        for packet in self.spaces[SpaceId::Initial].sent_packets.values() {
            if let Some(retransmits) = packet.retransmits.get() {
                for frame in &retransmits.crypto {
                    acked.insert(frame.offset..frame.offset + frame.data.len() as u64);
                }
            }
        }
        self.spaces[SpaceId::Initial].crypto_acked = acked;
        self.spaces[SpaceId::Initial].deduplicate_crypto();
        assert!(self.streams.can_send_stream_data());
        self.path.validated = true;
        self.path.in_flight.bytes = self.path.congestion.window();
        self.loss_probe_budget = 2;
        self.spaces[SpaceId::Initial].loss_probes = 2;
        let before = self.stats.frame_tx.ping;
        let mut buffer = Vec::new();
        let transmit = self
            .poll_transmit(now, 2, &mut buffer)
            .expect("Initial PTO must not be suppressed by a queued application stream");
        assert!(transmit.size <= 2400);
        assert!(self.stats.frame_tx.ping > before);
        let first_packet = self.sent_frames_for_test(&buffer);
        assert!(first_packet.iter().any(|f| matches!(f, frame::Frame::Ping)));
        assert!(
            first_packet
                .iter()
                .all(|f| !matches!(f, frame::Frame::Stream(_))),
            "STREAM may coalesce in 1-RTT, but never belongs in Initial"
        );
    }

    pub(crate) fn assert_challenge_retry_survives_packet_ack(&mut self, now: Instant) {
        let retry = self.path.challenge.unwrap().retry_at().unwrap();
        let mut ranges = ArrayRangeSet::new();
        for &number in self.spaces[SpaceId::Data].sent_packets.keys() {
            ranges.insert_one(number);
        }
        self.on_ack_received(
            now,
            SpaceId::Data,
            &frame::Ack::from_ranges(0, &ranges, None).unwrap(),
        )
        .unwrap();
        assert!(
            self.loss_detection_timer().is_none(),
            "the challenge packet was acknowledged"
        );
        let before = self.stats.frame_tx.path_challenge;
        let mut buffer = Vec::new();
        let _transmit = self.poll_transmit(now, 1, &mut buffer);
        assert_eq!(self.stats.frame_tx.path_challenge, before);
        self.handle_timeout(retry);
        buffer.clear();
        assert!(self.poll_transmit(retry, 1, &mut buffer).is_some());
        assert_eq!(self.stats.frame_tx.path_challenge, before + 1);
        assert_eq!(self.loss_probe_budget, 0, "validation has its own timer");
    }

    pub(crate) fn assert_early_crypto_obeys_send_limits(&mut self, now: Instant) {
        self.spaces[SpaceId::Initial].maybe_queue_early_crypto();
        assert!(!self.spaces[SpaceId::Initial].pending.crypto.is_empty());
        let before = self.stats.frame_tx.crypto;
        let in_flight = self.path.in_flight.bytes;
        self.path.validated = true;
        self.path.in_flight.bytes = self.path.congestion.window();
        let mut buffer = Vec::new();
        let _transmit = self.poll_transmit(now, 1, &mut buffer);
        assert_eq!(self.stats.frame_tx.crypto, before, "congestion admission");
        assert!(!self.spaces[SpaceId::Initial].pending.crypto.is_empty());

        self.path.in_flight.bytes = in_flight;
        self.path.validated = false;
        self.path.total_recvd = 0;
        self.path.total_sent = 0;
        buffer.clear();
        assert!(self.poll_transmit(now, 1, &mut buffer).is_none());
        assert_eq!(
            self.stats.frame_tx.crypto, before,
            "amplification admission"
        );
        assert!(!self.spaces[SpaceId::Initial].pending.crypto.is_empty());

        self.path.total_recvd = 1200;
        buffer.clear();
        let transmit = self.poll_transmit(now, 1, &mut buffer).unwrap();
        assert!(transmit.size <= 3600);
        assert!(self.stats.frame_tx.crypto > before);
        assert_eq!(self.loss_probe_budget, 0);
    }

    pub(crate) fn assert_handshake_probe_datagram_budget(
        &mut self,
        initial_size: usize,
        max_datagrams: usize,
    ) {
        // Isolate the sender's congestion exemption with CRYPTO spanning
        // different packet layouts, including a hybrid-sized ServerHello.
        // These synthetic bytes are never delivered to the TLS receiver.
        self.path.validated = true;
        self.path.in_flight.bytes = self.path.congestion.window();
        for (space, size) in [(SpaceId::Initial, initial_size), (SpaceId::Handshake, 2400)] {
            self.spaces[space].pending.crypto.clear();
            self.spaces[space].pending.crypto.push_back(frame::Crypto {
                offset: 0,
                data: Bytes::from(vec![0; size]),
            });
        }
        let now = self.loss_detection_timer().unwrap();
        self.on_loss_detection_timeout(now);
        let mut datagrams = 0;
        let mut bytes = 0;
        loop {
            let mut buffer = Vec::new();
            let Some(transmit) = self.poll_transmit(now, max_datagrams, &mut buffer) else {
                break;
            };
            datagrams += transmit
                .size
                .div_ceil(transmit.segment_size.map_or(transmit.size, usize::from));
            bytes += transmit.size;
            assert!(
                datagrams <= 2,
                "{initial_size}-byte Initial exceeded the PTO budget"
            );
        }
        assert_eq!(datagrams, 2);
        assert!(bytes <= 2 * usize::from(self.config.min_mtu));
        if initial_size == 2400 {
            let handshake_number = self.spaces[SpaceId::Handshake].next_packet_number;
            let now = self.loss_detection_timer().unwrap();
            self.on_loss_detection_timeout(now);
            let mut datagrams = 0;
            loop {
                let mut buffer = Vec::new();
                let Some(transmit) = self.poll_transmit(now, max_datagrams, &mut buffer) else {
                    break;
                };
                datagrams += transmit
                    .size
                    .div_ceil(transmit.segment_size.map_or(transmit.size, usize::from));
                assert!(datagrams <= 2);
            }
            assert!(
                self.spaces[SpaceId::Handshake].next_packet_number > handshake_number,
                "a fragmented Initial must not starve Handshake probes next round"
            );
        }
    }

    pub(crate) fn assert_pto_backoff(&self, space: SpaceId, expected_count: u32) {
        assert_eq!(self.pto_count, expected_count);
        let sent_at = self.spaces[space]
            .time_of_last_ack_eliciting_packet
            .expect("an outstanding probe or handshake flight");
        assert_eq!(
            self.loss_detection_timer(),
            Some(sent_at + self.pto(space) * 2u32.pow(expected_count))
        );
        if space == SpaceId::Handshake {
            assert!(self.spaces[SpaceId::Initial].crypto.is_none());
        }
    }

    /// The PTO period of `space` without backoff.
    pub(crate) fn pto_for_test(&self, space: SpaceId) -> Duration {
        self.pto(space)
    }

    /// How long after the latest ack-eliciting packet in `space` the armed PTO expires.
    pub(crate) fn pto_interval_for_test(&self, space: SpaceId) -> Option<Duration> {
        let sent = self.spaces[space].time_of_last_ack_eliciting_packet?;
        Some(self.loss_detection_timer()?.saturating_duration_since(sent))
    }

    pub(crate) fn acknowledge_handshake_for_pto_test(&mut self, now: crate::proto::Instant) {
        let Some((&largest, _)) = self.spaces[SpaceId::Handshake]
            .sent_packets
            .last_key_value()
        else {
            return;
        };
        let mut ranges = rama_quic_proto::range_set::ArrayRangeSet::new();
        ranges.insert(0..largest + 1);
        self.on_ack_received(
            now,
            SpaceId::Handshake,
            &frame::Ack::from_ranges(0, &ranges, None).unwrap(),
        )
        .unwrap();
    }

    /// Simulate the recovery-state replacement at completion of path validation while
    /// retaining connection-wide sent packets, just as migration does.
    pub(crate) fn replace_recovery_path_for_test(&mut self, now: crate::proto::Instant) {
        self.path_counter += 1;
        self.path = crate::proto::connection::paths::PathData::new(
            self.path.remote,
            self.path.local,
            false,
            None,
            self.path_counter,
            now,
            &self.config,
        );
        self.path.validated = true;
        self.path.mtu_validated = true;
        // A busy new path must not grow its congestion window from old-path ACKs.
        self.app_limited = false;
    }

    pub(crate) fn assert_rebinding_restarts_pending_mtu_probe(
        &mut self,
        now: crate::proto::Instant,
    ) {
        let mut mtud = crate::proto::connection::mtud::MtuDiscovery::new(
            1300,
            1200,
            Some(1400),
            crate::proto::MtuDiscoveryConfig::default(),
        );
        assert!(mtud.poll_transmit(now, 100).is_some());
        assert_eq!(mtud.in_flight_mtu_probe(), Some(100));
        self.path.mtud = mtud;
        let mut next = crate::proto::connection::paths::PathData::from_previous(
            self.path.remote,
            self.path.local,
            &self.path,
            self.path.generation() + 1,
            now,
        );
        assert_eq!(next.current_mtu(), 1300);
        assert_eq!(next.mtud.in_flight_mtu_probe(), None);
        let size = next.mtud.poll_transmit(now, 101).unwrap();
        assert!((1301..=1400).contains(&size));
        assert_eq!(next.mtud.in_flight_mtu_probe(), Some(101));
        assert_eq!(self.path.mtud.in_flight_mtu_probe(), Some(100));
    }
}

type RecordedLoss = (crate::proto::Instant, bool, u64);

#[derive(Clone, Default)]
struct LossRecorder(std::sync::Arc<parking_lot::Mutex<Vec<RecordedLoss>>>);

impl crate::proto::congestion::Controller for LossRecorder {
    fn on_congestion_event(
        &mut self,
        _: crate::proto::Instant,
        sent: crate::proto::Instant,
        persistent: bool,
        bytes: u64,
    ) {
        self.0.lock().push((sent, persistent, bytes));
    }

    fn on_spurious_congestion_event(&mut self) {}

    fn on_loss_confirmed(&mut self) {}

    fn on_mtu_update(&mut self, _: u16) {}

    fn window(&self) -> u64 {
        12000
    }

    fn in_slow_start(&self) -> bool {
        false
    }

    fn initial_window(&self) -> u64 {
        12000
    }

    fn clone_box(&self) -> Box<dyn crate::proto::congestion::Controller> {
        Box::new(self.clone())
    }
}

impl super::Connection {
    pub(crate) fn assert_mixed_path_loss_is_scoped(&mut self, now: crate::proto::Instant) {
        self.replace_recovery_path_for_test(now);
        let recorder = LossRecorder::default();
        self.path.congestion = Box::new(recorder.clone());
        let space = SpaceId::Data;
        let base = self.spaces[space].next_packet_number;
        let current_sent = now.checked_sub(Duration::from_millis(3)).unwrap();
        let old_sent = now.checked_sub(Duration::from_millis(1)).unwrap();
        let lost_probes = self.stats.path.lost_plpmtud_probes;
        for (offset, generation, sent, probe, size) in [
            (0, self.path.generation(), current_sent, false, 1200),
            (1, self.path.generation() - 1, old_sent, false, 1300),
            (2, self.path.generation() - 1, old_sent, true, 1400),
        ] {
            let info = SentPacket {
                path_generation: generation,
                time_sent: sent,
                size,
                ack_eliciting: true,
                is_0rtt: false,
                is_mtu_probe_packet: probe,
                largest_acked: None,
                retransmits: Default::default(),
                stream_frames: Default::default(),
            };
            self.in_flight_ack_eliciting += 1;
            if generation == self.path.generation() {
                self.path.sent(base + offset, info, &mut self.spaces[space]);
            } else {
                assert!(self.spaces[space].sent(base + offset, info).is_none());
            }
        }
        self.spaces[space].next_packet_number = base + 11;
        self.spaces[space].largest_acked_packet = Some(base + 10);
        self.detect_lost_packets(now, space, true);
        assert_eq!(*recorder.0.lock(), vec![(current_sent, false, 1200)]);
        assert_eq!(self.path.in_flight.bytes, 0);
        assert_eq!(self.stats.path.lost_plpmtud_probes, lost_probes + 1);
        for pn in base..base + 3 {
            assert!(!self.spaces[space].sent_packets.contains_key(&pn));
        }
    }
}

impl super::Connection {
    pub(crate) fn assert_old_path_ecn_only_advances_feedback(
        &mut self,
        now: crate::proto::Instant,
    ) {
        self.replace_recovery_path_for_test(now);
        let recorder = LossRecorder::default();
        self.path.congestion = Box::new(recorder.clone());
        let space = SpaceId::Data;
        let mut counts = self.spaces[space].ecn_feedback;

        // Two old-path packets were acknowledged, but only one retained its ECN
        // marking. Count verification fails; its monotonic CE observation must
        // still be consumed before a clean current-path ACK arrives.
        counts.ce += 1;
        self.process_ecn(now, space, 2, counts, None);
        assert!(self.path.sending_ecn);
        assert_eq!(self.spaces[space].ecn_feedback.ce, counts.ce);
        counts.ect0 += 1;
        self.process_ecn(now, space, 1, counts, Some(now));
        assert!(recorder.0.lock().is_empty());

        counts.ce += 1;
        self.process_ecn(now, space, 1, counts, None);
        assert!(recorder.0.lock().is_empty());
        assert!(self.path.sending_ecn);
        assert_eq!(self.spaces[space].ecn_feedback.ce, counts.ce);

        // Invalid old-path feedback must not disable ECN on the replacement path.
        self.process_ecn(now, space, 1, EcnCounts::ZERO, None);
        assert!(self.path.sending_ecn);
        assert_eq!(self.spaces[space].ecn_feedback.ce, counts.ce);

        // A subsequent clean current-path ACK does not rediscover the old CE mark.
        counts.ect0 += 1;
        self.process_ecn(now, space, 1, counts, Some(now));
        assert!(recorder.0.lock().is_empty());
        counts.ce += 1;
        self.process_ecn(now, space, 1, counts, Some(now));
        assert_eq!(*recorder.0.lock(), vec![(now, false, 0)]);
    }
}
impl super::Connection {
    pub(crate) fn assert_ack_delay_tracks_handshake_confirmation(
        &mut self,
        now: crate::proto::Instant,
    ) {
        self.skip_no_packet_number();
        self.path.rtt = RttEstimator::new(Duration::from_millis(50));
        self.path
            .rtt
            .update(Duration::ZERO, Duration::from_millis(50));
        self.ack_frequency.peer_max_ack_delay = Duration::from_millis(25);
        self.peer_params.ack_delay_exponent = rama_quic_proto::VarInt::from_u32(3);
        let packet = self.spaces[SpaceId::Data].get_tx_number();
        self.path.sent(
            packet,
            SentPacket {
                path_generation: self.path.generation(),
                time_sent: now.checked_sub(Duration::from_millis(150)).unwrap(),
                size: 1200,
                ack_eliciting: true,
                is_0rtt: false,
                is_mtu_probe_packet: false,
                largest_acked: None,
                retransmits: Default::default(),
                stream_frames: Default::default(),
            },
            &mut self.spaces[SpaceId::Data],
        );
        self.in_flight_ack_eliciting += 1;
        let mut ranges = rama_quic_proto::range_set::ArrayRangeSet::new();
        ranges.insert_one(packet);
        self.on_ack_received(
            now,
            SpaceId::Data,
            // 12_500 µs delay = 100 ms with exponent 3.
            &frame::Ack::from_ranges(12_500, &ranges, None).unwrap(),
        )
        .unwrap();
        let expected = if self.handshake_confirmed() {
            Duration::from_micros(59_375) // (7 * 50 + (150 - 25)) / 8
        } else {
            Duration::from_millis(50) // (7 * 50 + (150 - 100)) / 8
        };
        assert_eq!(self.path.rtt.get(), expected);
        assert_eq!(self.path.rtt.min(), Duration::from_millis(50));
    }
}

impl super::Connection {
    /// Exercise real ACK processing after the fixture handshake, with sent packet
    /// numbers chosen explicitly so random optimistic-ACK skips cannot mask the case.
    pub(crate) fn assert_ecn_feedback(
        &mut self,
        now: Instant,
        offsets: &[u64],
        counts: Option<EcnCounts>,
        expected_enabled: bool,
    ) {
        self.skip_no_packet_number();
        self.path.sending_ecn = true;
        self.spaces[SpaceId::Data].ecn_feedback = EcnCounts::ZERO;
        let first = self.spaces[SpaceId::Data].next_packet_number;
        let mut ranges = ArrayRangeSet::new();

        for &offset in offsets {
            // Gaps represent packets absent from this ACK, not additional packets
            // whose markings can justify its ECN counts.
            let number = first + offset;
            self.spaces[SpaceId::Data].next_packet_number = number + 1;
            self.path.sent(
                number,
                SentPacket {
                    path_generation: self.path.generation(),
                    time_sent: now,
                    size: 0,
                    ack_eliciting: false,
                    is_0rtt: false,
                    is_mtu_probe_packet: false,
                    largest_acked: None,
                    retransmits: Default::default(),
                    stream_frames: Default::default(),
                },
                &mut self.spaces[SpaceId::Data],
            );
            ranges.insert_one(number);
        }

        let ack = frame::Ack::from_ranges(0, &ranges, counts).unwrap();
        self.on_ack_received(now, SpaceId::Data, &ack).unwrap();
        assert_eq!(
            self.path.sending_ecn, expected_enabled,
            "offsets={offsets:?}, feedback={counts:?}"
        );

        // A duplicate ACK has no newly acknowledged packets. It must not require
        // another counter increase or disable otherwise valid ECN feedback.
        self.on_ack_received(now, SpaceId::Data, &ack).unwrap();
        assert_eq!(self.path.sending_ecn, expected_enabled);
    }
}

#[cfg(any(
    feature = "boring",
    all(feature = "rustls", any(feature = "aws-lc", feature = "ring"))
))]
mod ack_history {
    use crate::proto::{
        DEFAULT_SUPPORTED_VERSIONS, Duration, Instant,
        connection::{pacing::Pacer, paths::RttEstimator},
        tests::{Pair, util::client_config},
    };
    use rama_quic_proto::{
        Version, frame,
        packet::{FixedLengthConnectionIdParser, PartialDecode, SpaceId},
    };

    // Synthetic receive events isolate the ACK-only sender. Each packet below goes
    // through poll_transmit and authenticated decryption; no receive-path assertion
    // is inferred from these tests.
    fn prepare_ack_history(connection: &mut super::super::Connection, now: Instant) {
        // In-memory handshakes have zero RTT; use a fixed nonzero network sample
        // when testing round-trip spacing and pacing.
        connection.path.rtt = RttEstimator::new(Duration::from_millis(100));
        for space in [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data] {
            for (_, packet) in connection.spaces[space].take_sent_packets() {
                connection.remove_in_flight(&packet);
            }
        }
        assert_eq!(connection.in_flight_ack_eliciting, 0);
        let space = &mut connection.spaces[SpaceId::Data];
        space.time_of_last_ack_eliciting_packet = None;
        space.pending_acks.acks_sent();
        space.ping_pending = false;
        space.immediate_ack_pending = false;
        assert!(space.pending.is_empty(&connection.streams));

        for index in 0..32 {
            let sent = now + Duration::from_millis(index + 1);
            assert!(!emit_ack_history_packet(connection, sent, index));
        }
        assert_eq!(
            connection.spaces[SpaceId::Data]
                .non_ack_eliciting_sent
                .len(),
            32
        );
    }

    fn emit_ack_history_packet(
        connection: &mut super::super::Connection,
        now: Instant,
        received: u64,
    ) -> bool {
        let space = &mut connection.spaces[SpaceId::Data];
        space.pending_acks.insert_one(received, now);
        space.pending_acks.set_immediate_ack_required();
        let mut buffer = Vec::new();
        let transmit = connection.poll_transmit(now, 1, &mut buffer).unwrap();
        assert_eq!(transmit.size, buffer.len());

        let space = &connection.spaces[SpaceId::Data];
        let (&number, sent) = space.sent_packets.last_key_value().unwrap();
        let keys = &space.crypto.as_ref().unwrap().local;
        let (partial, rest) = PartialDecode::new(
            buffer.as_slice().into(),
            &FixedLengthConnectionIdParser::new(connection.rem_cids.active().len()),
            DEFAULT_SUPPORTED_VERSIONS,
            true, // The connected fixture negotiates QUIC-bit greasing.
        )
        .unwrap();
        assert!(rest.is_none());
        let mut packet = partial.finish_protected(&*keys.header).unwrap();
        keys.packet
            .decrypt(number, &packet.header_data, &mut packet.payload)
            .unwrap();
        let mut ping = false;
        let mut ack = false;
        for frame in frame::Iter::new(packet.payload.freeze()).unwrap() {
            match frame.unwrap() {
                frame::Frame::Ping => ping = true,
                frame::Frame::Ack(_) => ack = true,
                frame::Frame::Padding { .. } => {}
                other => panic!("unexpected ACK-history frame: {other:?}"),
            }
        }
        assert!(ack);
        assert_eq!(sent.ack_eliciting, ping);
        ping
    }

    #[test]
    fn ack_history_ping_is_occasional_on_both_sides_and_versions() {
        for version in [Version::V1, Version::V2] {
            for server in [false, true] {
                let mut pair = Pair::default();
                let mut config = client_config();
                config.set_version(version).unwrap();
                let (client, remote) = pair.connect_with(config);
                let start = pair.time + Duration::from_secs(1);
                let connection = if server {
                    pair.server_conn_mut(remote)
                } else {
                    pair.client_conn_mut(client)
                };
                prepare_ack_history(connection, start);

                let now = start + Duration::from_secs(1);
                assert!(emit_ack_history_packet(connection, now, 100));
                assert!(!emit_ack_history_packet(
                    connection,
                    now + Duration::from_secs(1),
                    101
                ));

                // Selectively acknowledge only the PING. Older ACK-only entries may
                // remain, but the remembered eliciting timestamp still limits probing.
                let ping_number = connection.spaces[SpaceId::Data]
                    .sent_packets
                    .iter()
                    .find_map(|(&number, sent)| sent.ack_eliciting.then_some(number))
                    .unwrap();
                let ping = connection.spaces[SpaceId::Data].take(ping_number).unwrap();
                connection.remove_in_flight(&ping);
                assert!(emit_ack_history_packet(
                    connection,
                    now + Duration::from_secs(2),
                    102
                ));
                let ping_number = *connection.spaces[SpaceId::Data]
                    .sent_packets
                    .last_key_value()
                    .unwrap()
                    .0;
                let ping = connection.spaces[SpaceId::Data].take(ping_number).unwrap();
                connection.remove_in_flight(&ping);
                assert!(!emit_ack_history_packet(
                    connection,
                    now + Duration::from_secs(3),
                    103
                ));
            }
        }
    }

    #[test]
    fn ack_history_ping_never_blocks_congestion_exempt_ack() {
        for pacing in [false, true] {
            let mut pair = Pair::default();
            let (client, _) = pair.connect();
            let start = pair.time + Duration::from_secs(1);
            let connection = pair.client_conn_mut(client);
            prepare_ack_history(connection, start);
            let now = start + Duration::from_secs(1);
            if pacing {
                let window = connection.path.congestion.window();
                let mtu = connection.path.current_mtu();
                connection.path.pacing = Pacer::new(connection.path.rtt.get(), window, mtu, now);
                connection.path.pacing.on_transmit(u16::MAX);
                assert!(
                    connection
                        .path
                        .pacing
                        .delay(connection.path.rtt.get(), u64::from(mtu), mtu, window, now)
                        .is_some()
                );
            } else {
                // Model a full congestion window independently of the feedback probe.
                connection.path.in_flight.bytes = connection.path.congestion.window();
            }
            assert!(!emit_ack_history_packet(connection, now, 100));
            assert!(!connection.spaces[SpaceId::Data].ping_pending);
        }
    }

    #[test]
    fn ack_history_ping_waits_a_round_trip_and_does_not_wake_idle_sender() {
        let mut pair = Pair::default();
        let (client, _) = pair.connect();
        let start = pair.time + Duration::from_secs(1);
        let connection = pair.client_conn_mut(client);
        prepare_ack_history(connection, start);
        let now = start + Duration::from_secs(1);
        let mut buffer = Vec::new();
        assert!(connection.poll_transmit(now, 1, &mut buffer).is_none());
        assert!(emit_ack_history_packet(connection, now, 100));
        let ping_number = *connection.spaces[SpaceId::Data]
            .sent_packets
            .last_key_value()
            .unwrap()
            .0;
        let ping = connection.spaces[SpaceId::Data].take(ping_number).unwrap();
        connection.remove_in_flight(&ping);
        assert!(!emit_ack_history_packet(
            connection,
            now + Duration::from_nanos(1),
            101
        ));
        assert!(!emit_ack_history_packet(
            connection,
            now + Duration::from_nanos(2),
            102
        ));
        assert!(emit_ack_history_packet(
            connection,
            now + Duration::from_secs(1),
            103
        ));
    }
}
