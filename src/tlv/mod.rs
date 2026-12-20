//! TLV (Type-Length-Value) extension support per RFC 8972 §4.
//!
//! Parses and serializes STAMP extensions for timestamps, telemetry, and HMAC.
//!
//! # TLV Wire Format (RFC 8972 §4)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |STAMP TLV Flags|    Type       |         Length                |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                            Value...                           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

mod core;
mod diagnostics;
mod framing;
mod list;
mod residual_ber;
mod traits;
mod typed;

pub(crate) use self::core::REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE;

// Public API. These re-exports are the module's only external surface.

pub use diagnostics::{TlvConformanceErrors, TlvConformanceReason};
pub use framing::{check_tlv_framing, TlvFrames, TlvFramingError, TlvFramingErrorKind};

// Trait
pub use traits::TypedTlv;

// Residual BER value codec and endpoint allocations.
pub use self::core::{RESIDUAL_BER_PATTERN_SUBTLV_TYPE, RESIDUAL_BER_TLV_TYPE};
pub use residual_ber::{
    ResidualBerError, ResidualBerSubTlv, ResidualBerValue, RESIDUAL_BER_DEFAULT_PATTERN,
    RESIDUAL_BER_FIXED_VALUE_SIZE, RESIDUAL_BER_MIN_PATTERN_SIZE,
};

// Core types and constants
pub use self::core::{
    RawTlv, TlvError, TlvFlags, TlvSpan, TlvType, ACCESS_REPORT_TLV_VALUE_SIZE, COS_TLV_VALUE_SIZE,
    DEST_NODE_ADDR_IPV4_SIZE, DEST_NODE_ADDR_IPV6_SIZE, DIRECT_MEASUREMENT_TLV_VALUE_SIZE,
    FOLLOW_UP_TELEMETRY_TLV_VALUE_SIZE, HMAC_TLV_VALUE_SIZE, LOCATION_TLV_MIN_VALUE_SIZE,
    MICRO_SESSION_ID_TLV_VALUE_SIZE, REFLECTED_CONTROL_SUBTLV_IPV6_EXT_HDR_CONTROL,
    REFLECTED_CONTROL_TLV_MIN_VALUE_SIZE, RETURN_PATH_CONTROL_CODE_SIZE,
    TIMESTAMP_INFO_TLV_VALUE_SIZE, TLV_HEADER_SIZE,
};

// Collection
pub use list::TlvList;

// Type 1: Extra Padding
pub use typed::ExtraPaddingTlv;

// Type 2: Location
pub use typed::{
    LocationDisclosure, LocationSubTlv, LocationSubType, LocationTlv, PacketAddressInfo,
};

// Type 3: Timestamp Information
pub use typed::{SyncSource, TimestampInfoTlv, TimestampMethod};

// Type 4: Class of Service
pub use typed::ClassOfServiceTlv;

// Type 5: Direct Measurement
pub use typed::DirectMeasurementTlv;

// Type 6: Access Report
pub use typed::AccessReportTlv;

// Type 7: Follow-Up Telemetry
pub use typed::FollowUpTelemetryTlv;

// Type 8: HMAC
pub use typed::HmacTlv;

// Type 9: Destination Node Address (RFC 9503)
pub use typed::DestinationNodeAddressTlv;

// Type 10: Return Path (RFC 9503)
pub use typed::{ReturnPathAction, ReturnPathSubType, ReturnPathTlv, SegmentList};

// Type 11: Micro-session ID (RFC 9534)
pub use typed::MicroSessionIdTlv;

// Type 12: Reflected Test Packet Control (RFC 10052)
pub use typed::ReflectedControlTlv;

// Type 13: Reflected IPv6 Extension Header Data (draft-ietf-ippm-stamp-ext-hdr)
pub use typed::{ReflectedIpv6ExtHdrTlv, DEFAULT_IPV6_EXT_HDR_REQUEST_CAPACITY};

// Type 14: Reflected Fixed Header Data (draft-ietf-ippm-stamp-ext-hdr)
pub use typed::{ReflectedFixedHdrTlv, IPV4_FIXED_HEADER_SIZE, IPV6_FIXED_HEADER_SIZE};
