//! Operations on atomic counters.

use core::sync::atomic::{AtomicUsize, Ordering};

/// Atomically add `amount` if the new value is at most `limit`.
///
/// Returns whether the addition took place. An amount larger than the limit
/// returns immediately without accessing the counter. Otherwise the orderings
/// are those of [`AtomicUsize::try_update`].
#[must_use]
#[inline(always)]
pub fn try_add_bounded(
    counter: &AtomicUsize,
    amount: usize,
    limit: usize,
    set_order: Ordering,
    fetch_order: Ordering,
) -> bool {
    let Some(max_used) = limit.checked_sub(amount) else {
        return false;
    };
    counter
        .try_update(set_order, fetch_order, |used| {
            (used <= max_used).then(|| used + amount)
        })
        .is_ok()
}

#[cfg(test)]
mod tests;
