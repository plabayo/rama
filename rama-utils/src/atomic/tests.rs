use super::*;

#[test]
fn bounded_addition_admits_the_limit_and_rejects_overflow() {
    let used = AtomicUsize::new(0);
    let add =
        |amount, limit| try_add_bounded(&used, amount, limit, Ordering::Relaxed, Ordering::Relaxed);
    assert!(!add(1, 0));
    assert!(add(0, 0));
    assert!(add(usize::MAX - 1, usize::MAX));
    assert!(!add(2, usize::MAX));
    assert!(add(1, usize::MAX));
    assert!(!add(1, usize::MAX));
    assert_eq!(used.load(Ordering::Relaxed), usize::MAX);
}
