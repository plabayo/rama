#![allow(
    unsafe_code,
    reason = "the allocation contract requires a process-global counting allocator"
)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr},
    task::{Context, Poll, Waker},
};

use rama_core::io::BufSlot;
use rama_net::{address::SocketAddress, stream::Socket};
use rama_udp::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender,
    DatagramSenderOwned as _, DatagramSocket, DatagramSocketOwned as _, OwnedSendDatagram,
    SendDatagram,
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

const PEER: SocketAddress = SocketAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);

/// A socket that hands out one fixed datagram per buffer and accepts everything.
#[derive(Debug)]
struct Echo;

impl Socket for Echo {
    fn local_addr(&self) -> std::io::Result<SocketAddress> {
        Ok(PEER)
    }

    fn peer_addr(&self) -> std::io::Result<SocketAddress> {
        Ok(PEER)
    }
}

impl DatagramSocket for Echo {
    type Sender = Self;

    fn create_sender(&self) -> Self::Sender {
        Self
    }

    fn poll_recv(
        &mut self,
        _cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        for (buffer, meta) in buffers.iter_mut().zip(metadata.iter_mut()) {
            buffer[..3].copy_from_slice(b"abc");
            meta.len = 3;
            meta.original_len = 3;
        }
        Poll::Ready(Ok(buffers.len()))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

impl DatagramSender for Echo {
    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        _datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        Poll::Ready(Ok(()))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

#[test]
fn owned_datagrams_round_trip_without_allocating_after_setup() {
    let mut socket = Echo;
    let mut sender = socket.create_sender_owned();
    let mut outgoing = Some(
        (0..4)
            .map(|_| OwnedSendDatagram::new(PEER, vec![1_u8; 100]))
            .collect::<Vec<_>>(),
    );
    let mut incoming = Some(
        (0..4)
            .map(|_| Vec::with_capacity(64))
            .collect::<Vec<Vec<u8>>>(),
    );
    let mut metadata = [DatagramMetadata::empty(); 4];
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
                socket.poll_recv_owned(&mut cx, &mut slot, &mut metadata),
                Poll::Ready(Ok(4))
            ));
            incoming = slot.take_ready();
        }
    });

    assert_eq!(
        allocations, 0,
        "owned datagram traffic allocated after setup"
    );
    assert!(incoming.unwrap().iter().all(|datagram| datagram == b"abc"));
}
