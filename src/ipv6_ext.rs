//! IPv6 extension record boundaries shared by capture and Type 13 reflection.

pub(crate) const HOP_BY_HOP: u8 = 0;
pub(crate) const ROUTING: u8 = 43;
pub(crate) const FRAGMENT: u8 = 44;
pub(crate) const DESTINATION_OPTS: u8 = 60;

/// Hop-by-Hop, Destination Options and Routing use the same Hdr Ext Len.
/// These are the only records supplied by Linux UDP ancillary data.
pub(crate) fn take_options(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = (usize::from(*bytes.get(1)?) + 1) * 8;
    bytes.split_at_checked(len)
}

/// The preceding header identifies the record. Stop before real fragments,
/// unsupported protocols (including AH and ESP), and truncated records.
pub(crate) fn take_record(kind: u8, bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    match kind {
        HOP_BY_HOP | ROUTING | DESTINATION_OPTS => take_options(bytes),
        FRAGMENT => {
            // RFC 8200 §4.5. Byte 1 and bits 1–2 of byte 3 are reserved.
            // Only atomic fragments (zero offset and M flag) can be reflected.
            let (record, rest) = bytes.split_at_checked(8)?;
            (record[2] == 0 && record[3] & 0xf9 == 0).then_some((record, rest))
        }
        _ => None,
    }
}
