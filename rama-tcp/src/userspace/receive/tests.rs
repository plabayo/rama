use super::*;

#[test]
fn appending_behind_a_hole_reuses_storage() {
    let mut rx = Receive::default();
    let mut growth = 0;
    let mut cap = 0;
    for i in 1..=4096 {
        rx.insert(i * 1024, &[1; 1024], false, 8 << 20);
        let new = rx.ranges[0].bytes.capacity();
        if new != cap {
            growth += 1;
            cap = new
        }
    }
    assert!(growth <= 14);
    assert_eq!(rx.ranges.len(), 1);
    assert_eq!(rx.ranges[0].bytes.len(), 4 << 20);
}

#[test]
fn sack_recent_first() {
    let mut rx = Receive::default();
    for n in [9000, 3000, 6000] {
        rx.insert(n, b"xx", false, 10000)
    }
    let mut blocks = [(0, 0); 4];
    assert_eq!(rx.sacks(&mut blocks), 3);
    assert_eq!(&blocks[..3], &[(6000, 6002), (3000, 3002), (9000, 9002)]);
}

#[test]
fn bridge_multiple_ranges_across_wrap_preserves_first_arrivals() {
    let base = u32::MAX - 4;
    let mut rx = Receive {
        next: base,
        ..Receive::default()
    };
    for (offset, data) in [(8, b"IJ"), (2, b"CD"), (5, b"FG")] {
        rx.insert(base.wrapping_add(offset), data, false, 16);
    }
    rx.insert(base.wrapping_add(1), b"bcdefghijk", false, 16);
    assert_eq!(rx.ranges.len(), 1);
    rx.insert(base, b"a", false, 16);
    assert_eq!(rx.ready, b"abCDeFGhIJk");
    assert_eq!(rx.next, base.wrapping_add(11));
    assert!(rx.ranges.is_empty());
    rx.insert(base, b"old", true, 5);
    assert!(!rx.eof);
}

#[test]
fn contiguous_fin_trims_buffered_bytes_and_ends_the_stream() {
    let mut rx = Receive::default();
    rx.insert(3, b"DEFG", false, 16);
    rx.insert(9, b"JK", false, 16);
    // An out-of-order FIN cannot displace already accepted later data.
    rx.insert(7, b"", true, 16);
    assert!(rx.fin.is_none());
    rx.insert(0, b"abcde", true, 16);
    rx.insert(6, b"late", false, 11);
    assert!(rx.eof);
    assert_eq!(rx.next, 6);
    assert_eq!(rx.ready, b"abcDE");
    assert!(rx.ranges.is_empty());
}

#[test]
fn range_budget_always_allows_filling_the_first_hole() {
    let mut rx = Receive::default();
    for i in 1..=MAX_RANGES + 1 {
        rx.insert((i * 3) as u32, b"x", false, 256);
    }
    assert_eq!(rx.ranges.len(), MAX_RANGES);
    rx.insert(0, b"a", false, 256);
    assert_eq!(rx.next, 1);
    rx.insert(1, b"bc", false, 255);
    assert_eq!(rx.ready, b"abcx");
    assert_eq!(rx.ranges.len(), MAX_RANGES - 1);
}
