//! Run with `cargo run -p rama-tcp --example userspace_tcp`.
//! A one-packet memory link drops the first data segment in each direction.
#![expect(
    clippy::print_stdout,
    reason = "display the observed synthetic packets in this demo"
)]
use rama_net::ip::{
    IpPacket,
    io::{
        PacketCapabilities, PacketIoError, PacketMetadata, PacketReceiver, PacketSender,
        memory::{MemoryPacketEndpoint, MemoryPacketSender, linked_pair},
    },
};
use rama_tcp::userspace::{
    Handshake, Layout, Policy, Stack,
    wire::{Flags, Segment},
};
use std::{
    io::{IoSlice, IoSliceMut},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct Lossy {
    endpoint: MemoryPacketEndpoint,
}

#[derive(Debug)]
struct Sender {
    inner: MemoryPacketSender,
    drop_data: bool,
}

impl PacketReceiver for Lossy {
    type Sender = Sender;

    fn capabilities(&self) -> PacketCapabilities {
        self.endpoint.capabilities()
    }

    fn create_sender(&self) -> Result<Self::Sender, PacketIoError> {
        Ok(Sender {
            inner: self.endpoint.create_sender()?,
            drop_data: true,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [PacketMetadata],
    ) -> Poll<Result<usize, PacketIoError>> {
        self.endpoint.poll_recv(cx, buffers, meta)
    }
}

impl PacketSender for Sender {
    fn capabilities(&self) -> PacketCapabilities {
        self.inner.capabilities()
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), PacketIoError>> {
        self.inner.poll_close(cx)
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        packets: &[IoSlice<'_>],
    ) -> Poll<Result<usize, PacketIoError>> {
        if self.drop_data
            && let Some(bytes) = packets.first()
        {
            let ip = IpPacket::parse(bytes).map_err(|_err| PacketIoError::MalformedPacket)?;
            let s = Segment::parse(
                ip.source(),
                ip.destination(),
                ip.upper_layer_payload()
                    .ok_or(PacketIoError::MalformedPacket)?,
            )
            .map_err(|_err| PacketIoError::MalformedPacket)?;
            if !s.payload.is_empty() {
                println!("dropped {} bytes from {}", s.payload.len(), ip.source());
                self.drop_data = false;
                return Poll::Ready(Ok(1));
            }
        }
        self.inner.poll_send(cx, packets)
    }
}

async fn run(ipv6: bool, alternate: bool) -> Result<(), Box<dyn std::error::Error>> {
    let (a, b) = linked_pair(1.try_into()?, 1500.try_into()?);
    let setup = |endpoint| Stack::new(Lossy { endpoint }, Policy::default());
    let (client, cd) = setup(a)?;
    let (server, sd) = setup(b)?;
    let cd = tokio::spawn(cd.run());
    let sd = tokio::spawn(sd.run());
    let (src, dst) = if ipv6 {
        ("[2001:db8::1]:0", "[2001:db8::2]:443")
    } else {
        ("192.0.2.1:0", "192.0.2.2:443")
    };
    let dst = dst.parse()?;
    let mut listener = server.listen(dst, None)?;
    let mut variant = Policy {
        timestamp_offset: Some(0),
        ..Default::default()
    };
    if alternate {
        variant.syn.options = Layout::new(
            Flags::SYN,
            &[
                1, 3, 3, 2, 2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )?;
    }
    let (mut dial, mut accepted) = tokio::try_join!(
        client.connect(src.parse()?, dst, Some(variant)),
        listener.accept()
    )?;
    let evidence = Handshake::extract(&accepted).ok_or("missing peer SYN")?;
    println!("{} SYN options {:02x?}", dst, evidence.peer.options.bytes());
    assert_eq!(evidence.peer, {
        let mut emitted = Handshake::extract(&dial).ok_or("missing local SYN")?.local;
        emitted.role = evidence.peer.role;
        emitted.direction = evidence.peer.direction;
        emitted
    });
    dial.write_all(b"ping").await?;
    accepted.write_all(b"pong").await?;
    let mut x = [0; 4];
    let mut y = [0; 4];
    tokio::try_join!(dial.read_exact(&mut x), accepted.read_exact(&mut y))?;
    assert_eq!(&x, b"pong");
    assert_eq!(&y, b"ping");
    tokio::try_join!(dial.shutdown(), accepted.shutdown())?;
    let mut rest = Vec::new();
    dial.read_to_end(&mut rest).await?;
    accepted.read_to_end(&mut rest).await?;
    assert!(rest.is_empty());
    client.shutdown();
    server.shutdown();
    cd.await??;
    sd.await??;
    println!("bidirectional delivery and EOF verified");
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    for v6 in [false, true] {
        for variant in [false, true] {
            tokio::time::timeout(Duration::from_secs(8), run(v6, variant)).await??;
        }
    }
    Ok(())
}
