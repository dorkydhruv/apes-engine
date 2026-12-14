//! Fixed-width identifiers, scalar newtypes, and the canonical tie-break key.
//!
//! Identifier wrappers (`TxId`, `AppId`, `SenderId`, `MethodId`) intentionally do **not**
//! implement `Copy`: they are passed by reference in hot paths and cloned explicitly when
//! ownership is required. Ordering is lexicographic over the big-endian bytes, so values
//! built with `from_u64`/`from_u32` sort in the same order as their integers.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ApesError;

const HEX: &[u8; 16] = b"0123456789abcdef";

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    f.write_str("0x")?;
    for b in bytes {
        let hi = HEX[usize::from(b >> 4)];
        let lo = HEX[usize::from(b & 0x0f)];
        write!(f, "{}{}", char::from(hi), char::from(lo))?;
    }
    Ok(())
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parses an exact-width hex string, with or without a `0x` prefix.
fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N], ApesError> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
        .as_bytes();
    if digits.len() != N * 2 {
        return Err(ApesError::InvalidHex(format!(
            "expected {} hex digits, got {} in {s:?}",
            N * 2,
            digits.len()
        )));
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        match (hex_nibble(pair[0]), hex_nibble(pair[1])) {
            (Some(hi), Some(lo)) => *slot = (hi << 4) | lo,
            _ => return Err(ApesError::InvalidHex(format!("non-hex digit in {s:?}"))),
        }
    }
    Ok(out)
}

macro_rules! byte_id {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Width of the identifier in bytes.
            pub const LEN: usize = $len;

            /// The all-zero identifier.
            pub const ZERO: Self = Self([0u8; $len]);

            /// Builds an identifier from the raw bytes.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Borrows the raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                write_hex(f, &self.0)?;
                f.write_str(")")
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_hex(f, &self.0)
            }
        }

        impl FromStr for $name {
            type Err = ApesError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                parse_hex::<$len>(s).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct HexVisitor;

                impl Visitor<'_> for HexVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "a {}-byte hex string", $len)
                    }

                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        v.parse().map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(HexVisitor)
            }
        }
    };
}

byte_id!(
    /// 32-byte transaction hash.
    TxId,
    32
);
byte_id!(
    /// 20-byte address of an opinionated application.
    AppId,
    20
);
byte_id!(
    /// 20-byte address of a transaction sender.
    SenderId,
    20
);
byte_id!(
    /// 4-byte method selector.
    MethodId,
    4
);

macro_rules! from_int_be {
    ($name:ident, $int:ty, $fn:ident) => {
        impl $name {
            #[doc = concat!("Builds an identifier whose trailing bytes are the big-endian `", stringify!($int), "`.")]
            pub const fn $fn(value: $int) -> Self {
                const W: usize = std::mem::size_of::<$int>();
                let src = value.to_be_bytes();
                let mut out = [0u8; $name::LEN];
                let mut i = 0;
                while i < W {
                    out[$name::LEN - W + i] = src[i];
                    i += 1;
                }
                Self(out)
            }
        }
    };
}

from_int_be!(TxId, u64, from_u64);
from_int_be!(AppId, u64, from_u64);
from_int_be!(SenderId, u64, from_u64);
from_int_be!(MethodId, u32, from_u32);

/// Dense `0..N` arena index assigned to transactions within one sequencing batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DenseTxIndex(pub u32);

impl DenseTxIndex {
    /// Returns the index as a `usize` for slice access.
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

/// Priority fee per gas, in wei.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct PriorityFee(pub u128);

/// Unsigned integer parameter `v` declared alongside a method in an `interaction_list`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ScoreParam(pub u64);

/// Evaluated application score. Higher scores execute earlier.
///
/// Stored as `i128` so `a * v + b` with `a, b: i64` and `v: u64` can never overflow.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Score(pub i128);

/// Canonical total order used as the final tie-breaker everywhere in the engine.
///
/// Sorting ascending by this key yields execution order:
/// 1. higher `priority_fee` first,
/// 2. then lower `tx_index` (earlier arrival),
/// 3. then lower `tx_id` bytes.
///
/// The key borrows the `TxId` so sorting large batches never clones identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalTieBreakKey<'a> {
    pub priority_fee: PriorityFee,
    pub tx_index: u32,
    pub tx_id: &'a TxId,
}

impl Ord for CanonicalTieBreakKey<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .priority_fee
            .cmp(&self.priority_fee)
            .then_with(|| self.tx_index.cmp(&other.tx_index))
            .then_with(|| self.tx_id.cmp(other.tx_id))
    }
}

impl PartialOrd for CanonicalTieBreakKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_int_preserves_numeric_order() {
        assert!(TxId::from_u64(1) < TxId::from_u64(2));
        assert!(TxId::from_u64(255) < TxId::from_u64(256));
        assert!(AppId::from_u64(u64::MAX - 1) < AppId::from_u64(u64::MAX));
        assert!(MethodId::from_u32(0x00ff) < MethodId::from_u32(0x0100));
    }

    #[test]
    fn hex_display_and_parse_round_trip() -> Result<(), ApesError> {
        let m = MethodId::from_u32(0xa9059cbb);
        assert_eq!(m.to_string(), "0xa9059cbb");
        assert_eq!(format!("{m:?}"), "MethodId(0xa9059cbb)");
        assert_eq!("0xa9059cbb".parse::<MethodId>()?, m);
        assert_eq!("A9059CBB".parse::<MethodId>()?, m);

        let a = AppId::from_u64(0xdead_beef);
        assert_eq!(a.to_string().parse::<AppId>()?, a);
        Ok(())
    }

    #[test]
    fn parse_rejects_bad_hex() {
        assert!("0x1234".parse::<MethodId>().is_err());
        assert!("0xzz059cbb".parse::<MethodId>().is_err());
    }

    #[test]
    fn serde_uses_hex_strings() -> Result<(), serde_json::Error> {
        let t = TxId::from_u64(7);
        let json = serde_json::to_string(&t)?;
        assert_eq!(
            json,
            "\"0x0000000000000000000000000000000000000000000000000000000000000007\""
        );
        assert_eq!(serde_json::from_str::<TxId>(&json)?, t);
        Ok(())
    }

    #[test]
    fn canonical_key_orders_fee_desc_then_index_then_id() {
        fn key(fee: u128, idx: u32, id: &TxId) -> CanonicalTieBreakKey<'_> {
            CanonicalTieBreakKey {
                priority_fee: PriorityFee(fee),
                tx_index: idx,
                tx_id: id,
            }
        }
        let ids = [TxId::from_u64(1), TxId::from_u64(2), TxId::from_u64(3)];

        // Higher fee first.
        assert!(key(10, 5, &ids[0]) < key(9, 0, &ids[0]));
        // Equal fee: lower index first.
        assert!(key(10, 1, &ids[2]) < key(10, 2, &ids[0]));
        // Equal fee and index: lower id first.
        assert!(key(10, 1, &ids[0]) < key(10, 1, &ids[1]));

        let mut keys = [
            key(1, 0, &ids[0]),
            key(5, 3, &ids[1]),
            key(5, 2, &ids[2]),
            key(5, 2, &ids[1]),
        ];
        keys.sort();
        let order: Vec<_> = keys
            .iter()
            .map(|k| (k.priority_fee.0, k.tx_index, k.tx_id))
            .collect();
        assert_eq!(
            order,
            vec![
                (5, 2, &ids[1]),
                (5, 2, &ids[2]),
                (5, 3, &ids[1]),
                (1, 0, &ids[0]),
            ]
        );
    }
}
