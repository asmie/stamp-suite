//! Linux reverse IPv6 header generation (ext-hdr-26 §5.1). Never replay
//! sender-supplied option data, routing information or raw header bytes.

use super::*;
use crate::{
    ipv6_ext::{take_options, DESTINATION_OPTS, HOP_BY_HOP, ROUTING},
    tlv::{
        TlvFrames, REFLECTED_CONTROL_SUBTLV_IPV6_EXT_HDR_CONTROL,
        REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE,
    },
};
use nix::libc;

#[derive(Clone, Copy, Debug)]
enum Padding {
    Pad1,
    PadN,
}

impl Padding {
    fn matching(record: &[u8]) -> Option<Self> {
        match &record[2..] {
            [0, 0, 0, 0, 0, 0] => Some(Self::Pad1),
            [1, len, data @ ..] if usize::from(*len) == data.len() => Some(Self::PadN),
            _ => None,
        }
    }

    fn local_header(self) -> [u8; 8] {
        // Linux supplies Next Header. A single PadN can change length.
        match self {
            Self::Pad1 => [0; 8],
            Self::PadN => [0, 0, 1, 4, 0, 0, 0, 0],
        }
    }
}

/// Fixed-size plan shared by every copy of a burst. The offset identifies
/// the child C flag in the untrimmed, assembled reply.
#[derive(Clone, Copy, Debug)]
pub(in crate::receiver) struct ReplyHeaders {
    hop: Option<Padding>,
    dest: Option<Padding>,
    pub(super) control: usize,
}

impl ReplyHeaders {
    fn matching(mut kind: u8, mut bytes: &[u8], control: usize) -> Option<Self> {
        let mut hop = None;
        let mut dest = None;
        let mut routing = false;
        while !bytes.is_empty() {
            let (record, rest) = take_options(bytes)?;
            match kind {
                HOP_BY_HOP if hop.is_none() && dest.is_none() && !routing => {
                    hop = Some(Padding::matching(record)?);
                }
                // Independent reverse routing is always selected by RFC 9503.
                ROUTING if !routing => routing = true,
                DESTINATION_OPTS if dest.is_none() => dest = Some(Padding::matching(record)?),
                _ => return None,
            }
            kind = record[0];
            bytes = rest;
        }
        (kind == libc::IPPROTO_UDP as u8 && (hop.is_some() || dest.is_some())).then_some(Self {
            hop,
            dest,
            control,
        })
    }

    pub(super) fn overhead(self) -> usize {
        8 * (usize::from(self.hop.is_some()) + usize::from(self.dest.is_some()))
    }

    pub(super) fn append(self, buffer: &mut crate::net_policy::ControlBuffer) {
        for (kind, padding) in [
            (libc::IPV6_HOPOPTS, self.hop),
            (libc::IPV6_DSTOPTS, self.dest),
        ] {
            if let Some(padding) = padding {
                buffer.append(libc::IPPROTO_IPV6, kind, &padding.local_header());
            }
        }
    }
}

/// Require a unique, completely framed control parent and child. Check the
/// original flags too, before interpreting a C bit as our own fallback.
fn control_offset(data: &[u8], base: usize, reply: bool) -> Option<usize> {
    let mut found = None;
    let mut parent_seen = false;
    for frame in TlvFrames::new(data, base) {
        let parent = frame.ok()?;
        if parent.tlv_type != TlvType::ReflectedControl {
            continue;
        }
        if parent_seen
            || parent.flags.malformed
            || parent.flags.integrity_failed
            || (reply && parent.flags.unrecognized)
        {
            return None;
        }
        parent_seen = true;
        let start = parent.value_start() + REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE;
        for sub in TlvFrames::new(&data[..parent.end()], start) {
            let child = sub.ok()?;
            if child.flags.malformed || child.flags.integrity_failed {
                return None;
            }
            if child.tlv_type.to_byte() == REFLECTED_CONTROL_SUBTLV_IPV6_EXT_HDR_CONTROL {
                if found.is_some()
                    || child.flags.unrecognized
                    || child.len != 0
                    || child.flags.conformant_reflected != reply
                {
                    return None;
                }
                found = Some(child.start);
            }
        }
    }
    found
}

impl Transmission {
    pub(in crate::receiver) fn with_reply_headers(
        mut self,
        request: &[u8],
        kind: u8,
        headers: &[u8],
    ) -> Self {
        // Type 12 admission has already excluded disabled, replayed and
        // integrity-failed requests. Never transfer authority to another
        // destination or override a sticky SRH with per-message options.
        if !self.response.tlv_processed
            || !self
                .response
                .reflected_control
                .is_some_and(|c| c.suppress_reply_ext_headers)
            || !matches!(
                self.response.return_path_action,
                ReturnPathAction::Normal | ReturnPathAction::SameLink(_)
            )
        {
            return self;
        }
        let base = if self.auth {
            AUTH_BASE_SIZE
        } else {
            UNAUTH_BASE_SIZE
        };
        if control_offset(request, base, false).is_none() {
            return self;
        }
        let Some(offset) = control_offset(&self.response.data, base, true) else {
            return self;
        };
        if let Some(headers) = ReplyHeaders::matching(kind, headers, offset) {
            let plan = self.plan.get_or_insert_with(|| {
                TransportPlan::new(&self.response, self.source, base, self.srv6)
            });
            plan.options.reply_headers = Some(headers);
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv6_ext::FRAGMENT;

    #[test]
    fn only_complete_padding_chains_are_regenerated_and_routing_is_excluded() {
        let pad1 = [17, 0, 0, 0, 0, 0, 0, 0];
        let hop = [ROUTING, 0, 1, 4, 0, 0, 0, 0];
        let routing = [DESTINATION_OPTS, 0, 4, 0, 0, 0, 0, 0];
        let plan = ReplyHeaders::matching(HOP_BY_HOP, &[hop, routing, pad1].concat(), 12).unwrap();
        assert_eq!(plan.overhead(), 16);
        assert!(matches!(plan.dest, Some(Padding::Pad1)));
        assert!(matches!(plan.hop, Some(Padding::PadN)));
        // PadN length and contents are chosen locally, never copied.
        let mut long = [0xaa; 16];
        long[..4].copy_from_slice(&[17, 1, 1, 12]);
        let plan = ReplyHeaders::matching(DESTINATION_OPTS, &long, 12).unwrap();
        assert_eq!(plan.dest.unwrap().local_header(), [0, 0, 1, 4, 0, 0, 0, 0]);
        for (kind, chain) in [
            (HOP_BY_HOP, vec![]),
            (HOP_BY_HOP, hop.to_vec()),
            (FRAGMENT, pad1.to_vec()),
            (ROUTING, pad1.to_vec()),
            (DESTINATION_OPTS, long[..8].to_vec()),
            (DESTINATION_OPTS, vec![17, 0, 1, 3, 0, 0, 0, 0]),
            (DESTINATION_OPTS, vec![17, 0, 30, 4, 0, 0, 0, 0]),
            (DESTINATION_OPTS, [[0; 8], pad1].concat()),
            (HOP_BY_HOP, [[0; 8], pad1].concat()),
            (DESTINATION_OPTS, [[60, 0, 0, 0, 0, 0, 0, 0], pad1].concat()),
        ] {
            assert!(ReplyHeaders::matching(kind, &chain, 12).is_none());
        }
    }

    #[test]
    fn only_clear_unique_well_framed_requests_can_replace_the_fallback() {
        let mut parent = [0x80, 12, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0];
        assert_eq!(control_offset(&parent, 0, false), Some(12));
        assert_eq!(control_offset(&[parent, parent].concat(), 0, false), None);
        assert_eq!(control_offset(&parent[..15], 0, false), None);
        for flags in [0x80, 0x40, 0x20, 0x10] {
            parent[12] = flags;
            assert_eq!(control_offset(&parent, 0, false), None);
        }
        parent[0] = 0;
        assert_eq!(control_offset(&parent, 0, true), Some(12));
    }
}
