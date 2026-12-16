//! Sequence-number arithmetic per RFC 793 / RFC 1987 (32-bit wrapping space).
//!
//! TCP sequence numbers live on a 32-bit ring; "a < b" is only meaningful as
//! "a is in the next 2^31 sequence numbers after b". All comparisons here are
//! expressed in that space, so an ISN near `u32::MAX` is handled identically
//! to any other ISN (W1 property matrix exercises this).

/// `a < b` in TCP sequence space (b is after a, less than 2^31 ahead).
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) > 0
}

/// `a <= b` in TCP sequence space.
#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

/// `a > b` in TCP sequence space.
#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}

/// Signed distance `b - a` in sequence space (negative when b is before a).
///
/// Meaningful only when the span is well below 2^31 (true for any real
/// reassembly window).
#[inline]
pub fn seq_distance(from: u32, to: u32) -> i64 {
    to.wrapping_sub(from) as i32 as i64
}

/// Normalized stream offset of absolute sequence number `seq` relative to a
/// base (ISN or the first observed sequence number).
///
/// The result is the forward distance in `[0, 2^31)`; callers only use it when
/// `seq` is ahead of `base`, so the u64 is a true byte offset.
#[inline]
pub fn offset_from(base: u32, seq: u32) -> u64 {
    seq.wrapping_sub(base) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_comparisons() {
        assert!(seq_lt(100, 200));
        assert!(seq_le(100, 100));
        assert!(seq_gt(200, 100));
        assert_eq!(seq_distance(100, 250), 150);
        assert_eq!(seq_distance(250, 100), -150);
    }

    #[test]
    fn wraparound_is_transparent() {
        // b sits 150 bytes past u32::MAX.
        let (a, b) = (u32::MAX - 49, 100);
        assert!(seq_lt(a, b));
        assert_eq!(seq_distance(a, b), 150);
        assert_eq!(offset_from(a, b), 150);
        // And the other direction.
        assert!(seq_gt(b, a));
        assert_eq!(seq_distance(b, a), -150);
    }

    #[test]
    fn exactly_half_space_is_not_ordered() {
        // 2^31 apart is ambiguous per RFC 793 and ordered with neither.
        let a = 0u32;
        let b = 0x8000_0000u32;
        assert!(!seq_lt(a, b));
        assert!(!seq_lt(b, a));
        assert!(!seq_gt(a, b));
    }
}
