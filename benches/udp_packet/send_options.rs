use std::num::NonZeroUsize;

use divan::{Bencher, black_box};
use rama::udp::{EcnCodepoint, SendDatagram, SendDatagramOptions};

fn packet(kind: &str) -> SendDatagram<'static> {
    let packet = SendDatagram::new(([127, 0, 0, 1], 443), b"payload");
    match kind {
        "marked" => packet.with_mark(0),
        "ecn" => packet.with_ecn(EcnCodepoint::Ect0),
        "segmented" => packet.with_segment_size(NonZeroUsize::new(4).unwrap()),
        _ => packet,
    }
}

#[divan::bench(args = ["plain", "marked", "ecn", "segmented"])]
fn individual_fields(bencher: Bencher, kind: &str) {
    let packet = packet(kind);
    bencher.bench_local(|| {
        let packet = black_box(&packet);
        packet.segment_size().is_some()
            || packet.ecn().is_some()
            || packet.source_ip().is_some()
            || packet.source_port().is_some()
            || packet.source_interface().is_some()
    });
}

#[divan::bench(args = ["plain", "marked", "ecn", "segmented"])]
fn option_set(bencher: Bencher, kind: &str) {
    let packet = packet(kind);
    bencher.bench_local(|| {
        !black_box(&packet)
            .options()
            .without(SendDatagramOptions::MARK)
            .is_empty()
    });
}

#[divan::bench(args = ["plain", "marked", "ecn", "segmented"])]
fn control_message_fields(bencher: Bencher, kind: &str) {
    let packet = packet(kind);
    bencher.bench_local(|| {
        let packet = black_box(&packet);
        packet.ecn().is_some()
            || packet.mark().is_some()
            || packet.segment_size().is_some()
            || packet.source_ip().is_some()
    });
}

#[divan::bench(args = ["plain", "marked", "ecn", "segmented"])]
fn control_message_options(bencher: Bencher, kind: &str) {
    let packet = packet(kind);
    bencher.bench_local(|| {
        !black_box(&packet)
            .options()
            .without(SendDatagramOptions::SOURCE_PORT)
            .without(SendDatagramOptions::SOURCE_INTERFACE)
            .is_empty()
    });
}
