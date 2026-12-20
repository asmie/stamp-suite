//! IPv6 extension headers delivered with an admitted reply (ext-hdr-26 §4.3).
//! Keep IP observations separate from the reflector's control flags and Type 13.

use crate::ipv6_ext::{take_options, DESTINATION_OPTS, HOP_BY_HOP, ROUTING};

/// None means the socket or this datagram could not supply a complete capture.
/// An empty vector means capture succeeded with no visible extension headers.
pub(super) type Capture = Option<Vec<(u8, Vec<u8>)>>;

/// One header in kernel delivery order. Omit option data and route addresses.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ReplyIpv6Header {
    /// IPv6 protocol number (0, 43 or 60), obtained from the ancillary type.
    pub kind: u8,
    pub next_header: u8,
    pub length: usize,
    /// Non-padding option types in wire order, including repeated options.
    pub option_types: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_type: Option<u8>,
}

impl ReplyIpv6Header {
    fn decode(kind: u8, mut bytes: Vec<u8>) -> Option<Self> {
        let (_, []) = take_options(&bytes)? else {
            return None;
        };
        let length = bytes.len();
        let next_header = bytes[0];
        let routing_type = match kind {
            ROUTING => {
                let routing_type = bytes[2];
                bytes.clear();
                Some(routing_type)
            }
            HOP_BY_HOP | DESTINATION_OPTS => {
                // Compact in place in the owned cmsg buffer after admission.
                // The write cursor always trails the unread options.
                let mut offset = 2;
                let mut count = 0;
                while offset < length {
                    let option = bytes[offset];
                    if option == 0 {
                        // Pad1
                        offset += 1;
                        continue;
                    }
                    offset += 2 + usize::from(*bytes.get(offset + 1)?);
                    if offset > length {
                        return None;
                    }
                    // Skip PadN too.
                    if option != 1 {
                        bytes[count] = option;
                        count += 1;
                    }
                }
                bytes.truncate(count);
                None
            }
            _ => return None,
        };
        Some(Self {
            kind,
            next_header,
            length,
            option_types: bytes,
            routing_type,
        })
    }
}

/// Counts of admitted reply copies. Header counters count individual records.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ReplyIpv6HeadersSummary {
    pub with_headers: u64,
    pub empty: u64,
    pub unavailable: u64,
    pub hop_by_hop: u64,
    pub destination_options: u64,
    pub routing: u64,
    /// Latest admitted reply only. Unavailable capture clears the prior sample.
    pub last: Option<Vec<ReplyIpv6Header>>,
}

impl ReplyIpv6HeadersSummary {
    pub(super) fn record(&mut self, capture: Capture) {
        let mut sample = self.last.take().unwrap_or_default();
        sample.clear();
        let Some(records) = capture else {
            self.unavailable += 1;
            return;
        };
        for (kind, bytes) in records {
            let Some(header) = ReplyIpv6Header::decode(kind, bytes) else {
                // A partial chain would misrepresent the order or presence of headers.
                self.unavailable += 1;
                return;
            };
            sample.push(header);
        }
        if sample.is_empty() {
            self.empty += 1;
        } else {
            self.with_headers += 1;
        }
        for header in &sample {
            match header.kind {
                HOP_BY_HOP => self.hop_by_hop += 1,
                DESTINATION_OPTS => self.destination_options += 1,
                ROUTING => self.routing += 1,
                _ => unreachable!("only supported ancillary records are decoded"),
            }
        }
        self.last = Some(sample);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_ipv6_headers_preserve_order_and_omit_payloads() {
        let mut summary = ReplyIpv6HeadersSummary::default();
        summary.record(Some(vec![
            (HOP_BY_HOP, vec![60, 0, 0, 30, 1, 0xab, 30, 0]),
            (DESTINATION_OPTS, vec![43, 0, 1, 4, 0, 0, 0, 0]),
            (ROUTING, vec![60, 0, 4, 0, 0, 0, 0, 0]),
            (DESTINATION_OPTS, vec![17, 0, 62, 4, 1, 2, 3, 4]),
        ]));
        let sample = summary.last.as_ref().unwrap();
        assert_eq!(
            sample.iter().map(|h| h.kind).collect::<Vec<_>>(),
            [0, 60, 43, 60]
        );
        assert_eq!(sample[0].option_types, [30, 30]);
        assert!(sample[1].option_types.is_empty());
        assert_eq!(sample[2].routing_type, Some(4));
        assert!(sample[2].option_types.is_empty());
        assert_eq!(sample[3].option_types, [62]);
        assert_eq!(summary.destination_options, 2);
        assert_eq!(summary.routing, 1);
        assert_eq!(summary.hop_by_hop, 1);
        summary.record(Some(vec![]));
        assert_eq!(summary.last, Some(vec![]));
        assert_eq!(summary.empty, 1);
        summary.record(None);
        assert_eq!(summary.last, None);
        assert_eq!(summary.unavailable, 1);
        assert_eq!(summary.with_headers, 1);
    }

    #[test]
    fn invalid_reply_ipv6_headers_discard_the_whole_sample() {
        let good = (HOP_BY_HOP, vec![60, 0, 1, 4, 0, 0, 0, 0]);
        for bad in [
            vec![],
            vec![17, 1, 0, 0, 0, 0, 0, 0],
            vec![17, 0, 1, 4, 0, 0, 0, 0, 0],
            vec![17, 0, 0, 0, 0, 0, 0, 30],
            vec![17, 0, 30, 5, 0, 0, 0, 0],
        ] {
            let mut s = ReplyIpv6HeadersSummary::default();
            s.record(Some(vec![good.clone()]));
            s.record(Some(vec![good.clone(), (DESTINATION_OPTS, bad)]));
            assert_eq!(s.last, None);
            assert_eq!((s.with_headers, s.unavailable, s.hop_by_hop), (1, 1, 1));
        }
    }
}
