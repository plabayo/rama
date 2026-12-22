#![cfg(feature = "std")]
#![allow(
    unsafe_code,
    reason = "the allocation contract requires a process-global counting allocator"
)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    io::{IoSlice, IoSliceMut},
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};

use rama_core::io::BufSlot;
use rama_net::ip::io::{
    PacketMetadata, PacketReceiver, PacketReceiverOwned as _, PacketSender, PacketSenderOwned as _,
    memory::linked_pair,
};

struct CountingAllocator;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };

    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

/// Never panics: a destroyed thread-local is skipped, not unwrapped.
fn allocated() {
    if COUNTING.try_with(Cell::get) == Ok(true) {
        let _thread_exited = ALLOCATIONS.try_with(|n| n.set(n.get().saturating_add(1)));
    }
}

// SAFETY:
// Obligations (std `GlobalAlloc`, "Safety"): the methods must not unwind; a
// block returned for a layout must meet that layout and stay allocated until
// handed back; a block handed back must be one this allocator returned; and
// the methods must not rely on allocations actually happening.
// Evidence:
// - DEPENDENCY LEMMA (std): `System` meets the `GlobalAlloc` contract.
// - POSTCONDITION (the `# Safety` of `alloc` and `realloc` below): every
//   non-null block this allocator returns is a `System` block of the layout
//   it was returned for (`layout` for `alloc`; `new_size` with the original
//   alignment for `realloc`), so `dealloc` and `realloc` hand `System` back
//   its own blocks with their layouts.
// - LOCAL FACT: `allocated`, the only other code run, cannot unwind: it calls
//   `LocalKey::try_with`, which returns an error rather than panicking on a
//   destroyed thread-local, on const-initialized `Cell`s that need no
//   allocation or destructor, and `saturating_add`. It changes no argument.
// - LOCAL FACT: the methods count calls but never assume one took place.
unsafe impl GlobalAlloc for CountingAllocator {
    /// # Safety
    ///
    /// The caller must meet [`GlobalAlloc::alloc`]'s contract: `layout` has a
    /// non-zero size.
    ///
    /// If it does, the result is null or a block from `System` meeting
    /// `layout`, owned by the caller until handed back.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        allocated();
        // SAFETY:
        // Operation: `System.alloc(layout)`.
        // Contract (std `GlobalAlloc::alloc`): `layout` must have a non-zero size.
        // Evidence: PRECONDITION (this method's `# Safety`): `layout` has a
        // non-zero size; `allocated` above takes no argument and cannot change it.
        // Postcondition: null, or a `System` block meeting `layout`, which this
        // method returns unchanged: its documented postcondition.
        unsafe { System.alloc(layout) }
    }

    /// # Safety
    ///
    /// The caller must meet [`GlobalAlloc::dealloc`]'s contract: `pointer` is
    /// a block currently allocated by this allocator, and `layout` the layout
    /// it was allocated with.
    ///
    /// If it does, the block is returned to `System` and no longer owned.
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY:
        // Operation: `System.dealloc(pointer, layout)`.
        // Contract (std `GlobalAlloc::dealloc`): `pointer` must be a block
        // currently allocated by `System`, and `layout` the layout used for it.
        // Evidence:
        // - PRECONDITION (this method's `# Safety`): `pointer` is a live block
        //   of this allocator, allocated with `layout`.
        // - POSTCONDITION (the `# Safety` of `alloc` and `realloc`): every
        //   block of this allocator is a `System` block of the layout it was
        //   returned for, so `pointer` is a live `System` block of `layout`.
        // Postcondition: the block is freed; the caller no longer owns it.
        unsafe { System.dealloc(pointer, layout) }
    }

    /// # Safety
    ///
    /// The caller must meet [`GlobalAlloc::realloc`]'s contract: `pointer` is
    /// a block currently allocated by this allocator with `layout`; `new_size`
    /// is non-zero; and `new_size`, rounded up to `layout.align()`, does not
    /// exceed `isize::MAX`.
    ///
    /// If it does, a non-null result is a `System` block of size `new_size`
    /// and alignment `layout.align()`, that is of layout
    /// `Layout::from_size_align(new_size, layout.align())`, holding the old
    /// contents up to the smaller of the two sizes, and `pointer` is no longer
    /// owned. A null result leaves `pointer` allocated with `layout` and owned
    /// by the caller, its contents unchanged.
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        allocated();
        // SAFETY:
        // Operation: `System.realloc(pointer, layout, new_size)`.
        // Contract (std `GlobalAlloc::realloc`): `pointer` must be a block
        // currently allocated by `System` with `layout`; `new_size` must be
        // non-zero and, rounded up to `layout.align()`, at most `isize::MAX`.
        // Evidence:
        // - PRECONDITION (this method's `# Safety`): `pointer` is a live block
        //   of this allocator with `layout`, and `new_size` meets both bounds.
        // - POSTCONDITION (the `# Safety` of `alloc` and `realloc`): every
        //   block of this allocator is a `System` block of the layout it was
        //   returned for, so `pointer` is a live `System` block of `layout`.
        // - LOCAL FACT: `allocated` above changes no argument.
        // Postcondition (std `GlobalAlloc::realloc`): a non-null result is a
        // `System` block of size `new_size` and alignment `layout.align()`
        // holding the old contents up to the smaller size, and `pointer` is
        // freed; on null, `pointer` stays allocated with `layout`, unchanged.
        // This method returns that result unchanged: its documented
        // postcondition.
        unsafe { System.realloc(pointer, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn measured(operation: impl FnOnce()) -> usize {
    ALLOCATIONS.set(0);
    COUNTING.set(true);
    operation();
    COUNTING.set(false);
    ALLOCATIONS.get()
}

#[test]
fn linked_pair_traffic_and_backpressure_allocate_nothing_after_setup() {
    let (left, mut right) = linked_pair(
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(128).unwrap(),
    );
    let mut first = left.create_sender().unwrap();
    let mut second = left.create_sender().unwrap();
    let mut storage = [[0_u8; 128]; 4];
    let [a, b, c, d] = &mut storage;
    let mut buffers = [
        IoSliceMut::new(a),
        IoSliceMut::new(b),
        IoSliceMut::new(c),
        IoSliceMut::new(d),
    ];
    let mut metadata = [PacketMetadata::default(); 4];
    let packet = [0x45_u8; 100];
    let packets = [IoSlice::new(&packet); 6];
    let mut cx = Context::from_waker(Waker::noop());

    let allocations = measured(|| {
        for _ in 0..100 {
            // Fill the ring, block both senders, then drain so both are woken.
            assert!(matches!(
                first.poll_send(&mut cx, &packets),
                Poll::Ready(Ok(4))
            ));
            assert!(first.poll_send(&mut cx, &packets).is_pending());
            assert!(second.poll_send(&mut cx, &packets).is_pending());
            assert!(matches!(
                right.poll_recv(&mut cx, &mut buffers, &mut metadata),
                Poll::Ready(Ok(4))
            ));
        }
        assert!(
            right
                .poll_recv(&mut cx, &mut buffers, &mut metadata)
                .is_pending()
        );
    });

    assert_eq!(allocations, 0, "packet traffic allocated after setup");
}

#[test]
fn owned_buffers_round_trip_without_allocating_after_setup() {
    let (left, mut right) = linked_pair(
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(128).unwrap(),
    );
    let mut sender = left.create_sender_owned().unwrap();
    let mut outgoing = Some(vec![vec![0x45_u8; 100]; 4]);
    let mut incoming = Some(
        (0..4)
            .map(|_| Vec::with_capacity(128))
            .collect::<Vec<Vec<u8>>>(),
    );
    let mut metadata = [PacketMetadata::default(); 4];
    let mut cx = Context::from_waker(Waker::noop());

    let allocations = measured(|| {
        for _ in 0..100 {
            let mut slot = BufSlot::new(outgoing.take().unwrap());
            assert!(matches!(
                sender.poll_send_owned(&mut cx, &mut slot),
                Poll::Ready(Ok(4))
            ));
            outgoing = slot.take_ready();

            let mut slot = BufSlot::new(incoming.take().unwrap());
            assert!(matches!(
                right.poll_recv_owned(&mut cx, &mut slot, &mut metadata),
                Poll::Ready(Ok(4))
            ));
            incoming = slot.take_ready();
        }
    });

    assert_eq!(allocations, 0, "owned packet traffic allocated after setup");
    assert!(incoming.unwrap().iter().all(|packet| packet.len() == 100));
}

#[test]
fn ordinary_ip_reassembly_path_stays_borrowed() {
    use rama_net::ip::{IpProtocol, Ipv4Header, dispatch::Dispatcher, fragment::Reassembler};
    let mut cache = Reassembler::default();
    let mut dispatcher = Dispatcher::default();
    let mut bytes = [0; 28];
    Ipv4Header::new(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProtocol::UDP,
    )
    .encode(&[], &[0; 8], &mut bytes)
    .unwrap();
    let allocations = measured(|| {
        for _ in 0..1024 {
            assert_eq!(
                cache.dispatch(
                    0,
                    std::time::Duration::ZERO,
                    &mut dispatcher,
                    std::hint::black_box(&bytes),
                    |_, _| Some(())
                ),
                Ok(Some(()))
            );
        }
    });
    assert_eq!(allocations, 0);
}

#[test]
fn steady_fragment_dispatch_reuses_storage_and_push_only_allocates_the_result() {
    use rama_net::ip::{
        IpPacket, IpProtocol, Ipv4Header, Ipv6Header,
        dispatch::Dispatcher,
        fragment::{Fragmenter, Reassembler},
    };
    use std::{hint::black_box, time::Duration};

    for v6 in [false, true] {
        let mut wire = [0; 8232];
        let payload = [42; 8192];
        let n = if v6 {
            Ipv6Header::new(
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
                IpProtocol::UDP,
            )
            .encode(&payload, &mut wire)
            .unwrap()
        } else {
            Ipv4Header::new(
                [192, 0, 2, 1].into(),
                [192, 0, 2, 2].into(),
                IpProtocol::UDP,
            )
            .encode(&[], &payload, &mut wire)
            .unwrap()
        };

        let mut plan = Fragmenter::new(IpPacket::parse(&wire[..n]).unwrap(), 1500, 7).unwrap();
        let mut packets = Vec::new();
        while plan.remaining() > 0 {
            let mut buf = vec![0; plan.next_len()];
            plan.write_next(&mut buf).unwrap();
            packets.push(buf);
        }

        let mut cache = Reassembler::default();
        let mut dispatcher = Dispatcher::default();
        let mut dispatch = || {
            for (i, b) in packets.iter().enumerate().rev() {
                let result = cache
                    .dispatch(
                        0,
                        Duration::ZERO,
                        &mut dispatcher,
                        black_box(b),
                        |_, input| {
                            black_box(input);
                            Some(())
                        },
                    )
                    .unwrap();
                assert_eq!(result.is_some(), i == 0);
            }
        };

        dispatch();
        assert_eq!(
            measured(|| {
                for _ in 0..100 {
                    dispatch();
                }
            }),
            0
        );

        // The first push completion can take the previous dispatch buffer.
        let mut push = || {
            for (i, b) in packets.iter().enumerate() {
                let result = cache
                    .push(0, Duration::ZERO, IpPacket::parse(black_box(b)).unwrap())
                    .unwrap();
                assert_eq!(result.is_some(), i + 1 == packets.len());
                black_box(result);
            }
        };

        push();
        assert_eq!(
            measured(|| {
                for _ in 0..100 {
                    push();
                }
            }),
            100
        );
    }
}
