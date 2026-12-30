//! Extra Padding TLV (Type 1) per RFC 8972 §4.1.
//!
//! The Value field carries opaque padding, typically pseudorandom bytes so
//! the TLV is non-compressible. SSID is **not** carried here: per
//! RFC 8972 §3 it lives in the base STAMP packet header (bytes 14-15 unauth /
//! 26-27 auth), not in any TLV payload.

use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::tlv::core::{TlvError, TlvFlags, TlvType};
use crate::tlv::traits::TypedTlv;

// Per RFC 8972 §4.1, the Extra Padding TLV Value SHOULD carry a pseudorandom
// sequence of numbers. A xorshift64 stream is sufficient here: the bytes are
// not keying material and do not need cryptographic quality. They only need
// to be non-compressible and distinct across packets.
thread_local! {
    static PRNG_STATE: Cell<u64> = Cell::new(seed_prng());
}

fn seed_prng() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mixed = nanos.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ nanos.rotate_left(32);
    if mixed == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        mixed
    }
}

fn append_pseudorandom(v: &mut Vec<u8>, mut n: usize) {
    PRNG_STATE.with(|cell| {
        let mut state = cell.get();
        while n > 0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            let take = n.min(8);
            v.extend_from_slice(&bytes[..take]);
            n -= take;
        }
        cell.set(state);
    });
}

/// Extra Padding TLV (Type 1) per RFC 8972 §4.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraPaddingTlv {
    /// Opaque padding bytes (pseudorandom for normal sender use).
    pub padding: Vec<u8>,
}

impl ExtraPaddingTlv {
    /// Creates an Extra Padding TLV with pseudorandom padding per RFC 8972 §4.1.
    #[must_use]
    pub fn new(padding_size: usize) -> Self {
        let mut padding = Vec::with_capacity(padding_size);
        append_pseudorandom(&mut padding, padding_size);
        Self { padding }
    }

    /// Append directly to a pre-sized probe, avoiding a temporary value buffer.
    pub(crate) fn write_random(out: &mut Vec<u8>, len: u16) {
        let [hi, lo] = len.to_be_bytes();
        out.extend_from_slice(&[
            TlvFlags::for_sender().to_byte(),
            Self::TYPE.to_byte(),
            hi,
            lo,
        ]);
        append_pseudorandom(out, usize::from(len));
    }

    /// Creates an Extra Padding TLV with zero-filled padding.
    ///
    /// Intended for deterministic construction (tests, fixtures). For normal
    /// sender use, prefer `new()` which fills with pseudorandom bytes as
    /// recommended by RFC 8972 §4.1.
    #[must_use]
    pub fn new_zeros(padding_size: usize) -> Self {
        Self {
            padding: vec![0u8; padding_size],
        }
    }
}

impl TypedTlv for ExtraPaddingTlv {
    const TYPE: TlvType = TlvType::ExtraPadding;

    fn decode_value(value: &[u8]) -> Result<Self, TlvError> {
        Ok(Self {
            padding: value.to_vec(),
        })
    }

    fn encode_value(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.padding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::RawTlv;

    #[test]
    fn test_extra_padding_tlv_new() {
        let tlv = ExtraPaddingTlv::new(10);
        assert_eq!(tlv.padding.len(), 10);
    }

    #[test]
    fn test_extra_padding_tlv_from_raw_round_trip() {
        let raw = RawTlv::new(TlvType::ExtraPadding, vec![0x00, 0x00, 0x11, 0x22]);
        let tlv = ExtraPaddingTlv::from_raw(&raw).unwrap();
        assert_eq!(tlv.padding, vec![0x00, 0x00, 0x11, 0x22]);
        assert_eq!(tlv.to_raw().value, raw.value);
    }

    #[test]
    fn test_extra_padding_tlv_to_raw() {
        let tlv = ExtraPaddingTlv::new_zeros(4);
        let raw = tlv.to_raw();
        assert_eq!(raw.tlv_type, TlvType::ExtraPadding);
        assert_eq!(raw.value, vec![0; 4]);
    }

    #[test]
    fn test_extra_padding_tlv_new_is_pseudorandom() {
        // Two consecutive calls must not produce identical padding, and the
        // padding must not be all-zero (pseudorandom fill, RFC 8972 §4.1).
        let a = ExtraPaddingTlv::new(32);
        let b = ExtraPaddingTlv::new(32);
        assert_ne!(a.padding, b.padding);
        assert!(a.padding.iter().any(|&x| x != 0));
        assert!(b.padding.iter().any(|&x| x != 0));
    }

    #[test]
    fn test_extra_padding_tlv_new_zeros() {
        let tlv = ExtraPaddingTlv::new_zeros(8);
        assert_eq!(tlv.padding, vec![0u8; 8]);
    }
}
