//! Run with cargo bench -p rama-udp --bench ip_fragments.
use rama_net::ip::io::memory::linked_pair;
use rama_udp::{
    DatagramSenderExt, DatagramSocket, DatagramSocketExt, SendDatagram,
    userspace::{Policy, Stack},
};
use std::{net::SocketAddr, time::Instant};

#[expect(clippy::print_stdout, reason = "benchmark results")]
fn report(label: &str, start: Instant, mut samples: Vec<u64>) {
    let rate = samples.len() as f64 / start.elapsed().as_secs_f64();
    samples.sort_unstable();

    println!(
        "{label}: {rate:.0} datagrams/s, p50 {} ns, p99 {} ns",
        samples[samples.len() / 2],
        samples[samples.len() * 99 / 100]
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    plain(false).await?;
    plain(true).await?;
    for v6 in [false, true] {
        fragments(v6, 8192)?;
        fragments(v6, 64000)?;
    }

    Ok(())
}

async fn plain(enabled: bool) -> Result<(), Box<dyn std::error::Error>> {
    let (a, b) = linked_pair(64.try_into()?, 1500.try_into()?);
    let (client, tx) = Stack::new(a, Policy::default())?;
    let (server, rx) = if enabled {
        Stack::with_ip_reassembly(b, Policy::default(), Default::default())?
    } else {
        Stack::new(b, Policy::default())?
    };
    let address: SocketAddr = "192.0.2.2:7000".parse()?;
    let mut listener = server.bind(address)?;
    let socket = client.bind("192.0.2.1:0".parse()?)?;

    let exchange = async {
        let mut buf = [0; 1500];
        let mut sender = socket.create_sender();
        let mut samples = Vec::with_capacity(100_000);
        let mut start = Instant::now();

        for i in 0..101_000 {
            if i == 1000 {
                start = Instant::now();
            }
            let t = Instant::now();
            sender.send(SendDatagram::new(address, &[42; 1200])).await?;
            assert_eq!(listener.recv(&mut buf).await?.len, 1200);
            if i >= 1000 {
                samples.push(t.elapsed().as_nanos() as u64);
            }
        }

        report(
            if enabled {
                "UDP/IPv4 1200 B, enabled"
            } else {
                "UDP/IPv4 1200 B, disabled"
            },
            start,
            samples,
        );
        Ok::<_, rama_udp::DatagramError>(())
    };

    tokio::select! {
        result = tx.run() => result?,
        result = rx.run() => result?,
        result = exchange => result?,
    }

    Ok(())
}

#[expect(clippy::print_stdout, reason = "benchmark results")]
fn fragments(v6: bool, size: usize) -> Result<(), Box<dyn std::error::Error>> {
    use rama_net::ip::{
        IpPacket, IpProtocol, Ipv4Header, Ipv6Header,
        dispatch::Dispatcher,
        fragment::{Fragmenter, Reassembler, Usage},
    };
    use std::{hint::black_box, time::Duration};

    let mut bytes = vec![0; size + 40];
    let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
    let n = if v6 {
        Ipv6Header::new(
            "2001:db8::1".parse()?,
            "2001:db8::2".parse()?,
            IpProtocol::UDP,
        )
        .encode(&data, &mut bytes)?
    } else {
        Ipv4Header::new(
            [192, 0, 2, 1].into(),
            [192, 0, 2, 2].into(),
            IpProtocol::UDP,
        )
        .encode(&[], &data, &mut bytes)?
    };

    let mut plan = Fragmenter::new(IpPacket::parse(&bytes[..n])?, 1500, 7)?;

    let mut packets = Vec::new();
    while plan.remaining() > 0 {
        let mut buf = vec![0; plan.next_len()];
        plan.write_next(&mut buf)?;
        packets.push(buf);
    }

    let family = if v6 { "IPv6" } else { "IPv4" };
    let mut cache = Reassembler::default();
    let mut dispatcher = Dispatcher::default();
    let iterations = if size == 8192 { 100_000 } else { 10_000 };

    for (mode, dispatch, scopes) in [
        ("owned", false, 1),
        ("dispatch", true, 1),
        ("interleaved", false, 16),
    ] {
        let mut samples = Vec::with_capacity(iterations);
        let mut start = Instant::now();

        for i in 0..iterations + 1000 {
            if i == 1000 {
                start = Instant::now();
            }

            let t = Instant::now();
            for (index, b) in packets.iter().enumerate().rev() {
                for scope in 0..scopes {
                    if dispatch {
                        let delivered = cache.dispatch(
                            scope,
                            Duration::ZERO,
                            &mut dispatcher,
                            black_box(b),
                            |_, input| {
                                black_box(input);
                                Some(())
                            },
                        )?;
                        assert_eq!(delivered.is_some(), index == 0);
                    } else {
                        let result =
                            cache.push(scope, Duration::ZERO, IpPacket::parse(black_box(b))?)?;
                        assert_eq!(result.is_some(), index == 0);

                        if let Some(packet) = result {
                            assert_eq!(packet.len(), n);
                            assert_eq!(packet[n - 1], data[size - 1]);
                            black_box(packet);
                        }
                    }
                }
            }

            if i >= 1000 {
                samples.push(t.elapsed().as_nanos() as u64);
            }
        }

        assert_eq!(cache.usage(), Usage::default());
        let label = format!("{family} {size} B reverse {mode}");

        if scopes == 1 {
            report(&label, start, samples);
        } else {
            let rate = samples.len() as f64 * scopes as f64 / start.elapsed().as_secs_f64();
            samples.sort_unstable();
            println!(
                "{label}: {rate:.0} datagrams/s, {scopes}-datagram batch p50 {} ns, p99 {} ns",
                samples[iterations / 2],
                samples[iterations * 99 / 100]
            );
        }
    }

    for scope in 0..1024 {
        if cache
            .push(scope, Duration::ZERO, IpPacket::parse(&packets[0])?)
            .is_err()
        {
            break;
        }
    }

    println!(
        "{} fragments/datagram, one source under pressure: {:?}",
        packets.len(),
        cache.usage()
    );

    Ok(())
}
