//! Fixed, independently pinned transfer geometry; v2 remains opt-in.
//! The ticket's authenticated content identity must choose a layout explicitly.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum PieceLayout {
    #[default]
    #[serde(rename = "v1-4m")]
    Legacy4MiB,
    #[serde(rename = "v2-1m")]
    WeakLink1MiB,
}

pub(crate) const MAX_RESOURCE_BYTES: u64 = 1 << 40;
pub(crate) const MAX_TABLE_BYTES: u64 = 32 << 20;
const HASH_BYTES: u64 = 32;

impl PieceLayout {
    pub(crate) fn is_legacy(&self) -> bool {
        *self == Self::Legacy4MiB
    }

    pub(crate) const fn piece_bytes(self) -> u64 {
        match self {
            Self::Legacy4MiB => 4 << 20,
            Self::WeakLink1MiB => 1 << 20,
        }
    }

    /// Refuse invalid resource sizes and any geometry exceeding the existing
    /// transport hash-table limit before a table allocation or request.
    pub(crate) fn count(self, size: u64) -> Option<u32> {
        if !(24..=MAX_RESOURCE_BYTES).contains(&size) {
            return None;
        }
        let n = size.div_ceil(self.piece_bytes());
        if n.checked_mul(HASH_BYTES)? > MAX_TABLE_BYTES {
            return None;
        }
        u32::try_from(n).ok()
    }

    pub(crate) fn table_bytes(self, size: u64) -> Option<usize> {
        usize::try_from(u64::from(self.count(size)?).checked_mul(HASH_BYTES)?).ok()
    }

    /// Return exact byte geometry including the last short piece. This is
    /// deliberately independent of any untrusted peer's body length.
    pub(crate) fn span(self, size: u64, i: u32) -> Option<(u64, usize)> {
        if i >= self.count(size)? {
            return None;
        }
        let start = u64::from(i).checked_mul(self.piece_bytes())?;
        let len = size.checked_sub(start)?.min(self.piece_bytes());
        Some((start, usize::try_from(len).ok()?))
    }

    /// Experimental v2 is a distinct cache geometry; never reuse or truncate
    /// the legacy bitmap by interpreting its ordinals at the new piece size.
    pub(crate) const fn version_tag(self) -> &'static str {
        match self {
            Self::Legacy4MiB => "v1-4m",
            Self::WeakLink1MiB => "v2-1m",
        }
    }

    /// Minimum serial proof used by the 4 MiB scheduler: preserve both
    /// aggregate fully verified volume and requested goodput (not request
    /// count or a fixed 8-second deadline for smaller pieces).
    pub(crate) const fn recovery_pieces(self) -> u32 {
        ((12 << 20) / self.piece_bytes()) as u32
    }
    pub(crate) const fn recovery_piece_ms(self) -> u64 {
        self.piece_bytes() * 1000 / (512 << 10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MIB: u64 = 1 << 20;

    #[test]
    fn exact_tail_and_out_of_range() {
        for layout in [PieceLayout::Legacy4MiB, PieceLayout::WeakLink1MiB] {
            let unit = layout.piece_bytes();
            for size in [
                24,
                unit - 1,
                unit,
                unit + 1,
                unit * 2 - 1,
                MAX_RESOURCE_BYTES,
            ] {
                let n = layout.count(size).unwrap();
                let (start, len) = layout.span(size, n - 1).unwrap();
                assert!(len > 0 && (len as u64) <= unit);
                assert_eq!(start + len as u64, size);
                assert!(layout.span(size, n).is_none());
                assert!(layout.span(size, u32::MAX).is_none());
                assert_eq!(layout.table_bytes(size), Some(n as usize * 32));
            }
        }
    }

    #[test]
    fn table_bound_and_invalid_size() {
        let old = PieceLayout::Legacy4MiB;
        let small = PieceLayout::WeakLink1MiB;
        assert_eq!(old.table_bytes(MAX_RESOURCE_BYTES), Some(8 << 20));
        assert_eq!(small.table_bytes(MAX_RESOURCE_BYTES), Some(32 << 20));
        for layout in [old, small] {
            for size in [0, 23, MAX_RESOURCE_BYTES + 1, u64::MAX] {
                assert_eq!(layout.count(size), None);
                assert_eq!(layout.table_bytes(size), None);
                assert_eq!(layout.span(size, 0), None);
            }
        }
    }

    #[test]
    fn exact_current_model_and_recovery_equivalence() {
        let size = 2_497_280_256;
        let old = PieceLayout::Legacy4MiB;
        let small = PieceLayout::WeakLink1MiB;
        assert_eq!(old.count(size), Some(596));
        assert_eq!(small.count(size), Some(2382));
        assert_eq!(old.table_bytes(size), Some(19_072));
        assert_eq!(small.table_bytes(size), Some(76_224));
        assert_eq!(old.recovery_piece_ms(), 8_000);
        assert_eq!(small.recovery_piece_ms(), 2_000);
        for layout in [old, small] {
            assert_eq!(
                layout.recovery_pieces() as u64 * layout.piece_bytes(),
                12 * MIB
            );
        }
        assert_ne!(old.version_tag(), small.version_tag());
    }
}
