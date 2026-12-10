//! Helpers for working with types known only at runtime.

use core::{any::TypeId, mem::ManuallyDrop};

/// Move `value` out as a `T` when it is one, else hand it back unchanged.
///
/// Lets generic code take a fast path for a known concrete type without boxing.
pub fn try_downcast<T, K>(value: K) -> Result<T, K>
where
    T: 'static,
    K: 'static,
{
    if TypeId::of::<T>() != TypeId::of::<K>() {
        return Err(value);
    }
    let value = ManuallyDrop::new(value);
    // SAFETY: `transmute_copy` needs a source valid for reads of a `T`: `K` is
    // `T` (equal `TypeId`s), so `value` is one. Its original is never dropped
    // (`ManuallyDrop`), so the copy owns it alone.
    Ok(unsafe { core::mem::transmute_copy::<K, T>(&value) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moves_out_only_the_matching_type() {
        assert_eq!(try_downcast::<i32, _>(5_u32), Err(5_u32));
        assert_eq!(try_downcast::<i32, _>(5_i32), Ok(5_i32));
    }
}
