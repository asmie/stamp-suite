//! Read a dedicated clsact egress chain once, after subscribing to TC changes.
//! Accept only exact fw handles with one mirred egress redirect per member.
use super::*;
use std::collections::HashSet;

// Linux UAPI pkt_sched.h and rtnetlink.h. tcm_info encodes the priority
// in the high half and a network-order Ethernet protocol in the low half.
const EGRESS: u32 = 0xffff_fff3;
const PREF_ALL: u32 = (1 << 16) | (libc::ETH_P_ALL as u16).to_be() as u32;
const TCA_CHAIN: u16 = 11;
const NLM_F_REQUEST_DUMP: u16 = 0x301;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLMSG_DONE: u16 = 3;

impl Links {
    pub(in crate::lag) fn redirects(&mut self) -> Result<HashMap<u32, u32>, String> {
        // nlmsghdr + tcmsg. Leave the chain unspecified so conflicting
        // classifiers cannot hide behind an apparently valid handle.
        let mut req = [0; 36];
        req[..4].copy_from_slice(&36u32.to_ne_bytes());
        req[4..6].copy_from_slice(&libc::RTM_GETTFILTER.to_ne_bytes());
        req[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        req[20..24].copy_from_slice(&self.bond.to_ne_bytes());
        req[28..32].copy_from_slice(&EGRESS.to_ne_bytes());
        socket::sendto(
            self.queries.as_raw_fd(),
            &req,
            &NetlinkAddr::new(0, 0),
            MsgFlags::empty(),
        )
        .map_err(|e| format!("query bond egress filters: {e}"))?;
        let mut by_index = HashMap::new();
        let mut marks = HashSet::new();
        for _ in 0..256 {
            let n = receive(&self.queries, &mut self.buf)
                .map_err(|e| format!("read bond filters: {e}"))?;
            let mut bytes = &self.buf[..n];
            while !bytes.is_empty() {
                let (msg, rest) = netlink_message(bytes)?;
                bytes = rest;
                if u32_at(msg, 8)? != 1 || u16_at(msg, 6)? & NLM_F_DUMP_INTR != 0 {
                    return Err("interrupted or unexpected bond filter dump".into());
                }
                match u16_at(msg, 4)? {
                    NLMSG_DONE if rest.is_empty() && u32_at(msg, 16)? == 0 => return Ok(by_index),
                    libc::RTM_NEWTFILTER => {
                        if let Some((index, mark)) = redirect(msg, self.bond)? {
                            if !marks.insert(mark) || by_index.insert(index, mark).is_some() {
                                return Err("ambiguous bond egress redirect".into());
                            }
                        }
                    }
                    _ => return Err("cannot verify clsact egress filters on the bond".into()),
                }
            }
        }
        Err("bond filter dump exceeds limit".into())
    }
}

fn redirect(msg: &[u8], bond: u32) -> Result<Option<(u32, u32)>, &'static str> {
    let attrs = msg.get(36..).ok_or("short filter record")?;
    if u32_at(msg, 20)? != bond
        || u32_at(msg, 28)? != EGRESS
        || u32_at(msg, 32)? != PREF_ALL
        || attr(attrs, libc::TCA_KIND)? != b"fw\0"
        || optional_attr(attrs, TCA_CHAIN)?.is_some_and(|v| v != 0u32.to_ne_bytes())
    {
        return Err("expected only chain 0 pref 1 protocol all fw on bond egress");
    }
    let mark = u32_at(msg, 24)?;
    if mark == 0 && optional_attr(attrs, libc::TCA_OPTIONS)?.is_none() {
        return Ok(None); // classifier header preceding the rules
    }
    let fw = attr(attrs, libc::TCA_OPTIONS)?;
    // pkt_cls.h: no class, police, input device or partial mark masks.
    if mark == 0
        || optional_attr(fw, 1)?.is_some()
        || optional_attr(fw, 2)?.is_some()
        || optional_attr(fw, 3)?.is_some()
        || optional_attr(fw, 5)?.is_some_and(|v| v != u32::MAX.to_ne_bytes())
    {
        return Err("expected an unconditional full-width nonzero fw mark");
    }
    let actions = attr(fw, 4)?; // TCA_FW_ACT
    let action = attr(actions, 1)?;
    if actions.len() != (4 + action.len()).next_multiple_of(4) || attr(action, 1)? != b"mirred\0" {
        return Err("expected one mirred action per mark");
    }
    // tc_mirred: tc_gen.action = TC_ACT_STOLEN, eaction = TCA_EGRESS_REDIR.
    let params = attr(attr(action, 2)?, 2)?;
    if u32_at(params, 8)? != 4 || u32_at(params, 20)? != 1 || u32_at(params, 24)? == 0 {
        return Err("expected mirred egress redirect to an interface");
    }
    Ok(Some((u32_at(params, 24)?, mark)))
}

#[cfg(test)]
mod tests {
    use super::super::tests::push;
    use super::*;

    fn rule(mask: u32, action: u32, direction: u32, index: u32, multiple: bool) -> Vec<u8> {
        let mut params = vec![0; 28];
        params[8..12].copy_from_slice(&action.to_ne_bytes());
        params[20..24].copy_from_slice(&direction.to_ne_bytes());
        params[24..28].copy_from_slice(&index.to_ne_bytes());
        let mut options = vec![];
        push(&mut options, 2, &params);
        let mut action = vec![];
        push(&mut action, 1, b"mirred\0");
        push(&mut action, 2, &options);
        let mut actions = vec![];
        push(&mut actions, 1, &action);
        if multiple {
            push(&mut actions, 2, &action);
        }
        let mut fw = vec![];
        push(&mut fw, 5, &mask.to_ne_bytes());
        push(&mut fw, 4, &actions);
        let mut msg = vec![0; 36];
        msg[20..24].copy_from_slice(&5u32.to_ne_bytes());
        msg[24..28].copy_from_slice(&101u32.to_ne_bytes());
        msg[28..32].copy_from_slice(&EGRESS.to_ne_bytes());
        msg[32..36].copy_from_slice(&PREF_ALL.to_ne_bytes());
        push(&mut msg, 1, b"fw\0");
        push(&mut msg, 2, &fw);
        msg
    }

    #[test]
    fn only_a_complete_unconditional_single_redirect_can_select_a_member() {
        let mut valid = rule(u32::MAX, 4, 1, 13, false);
        assert_eq!(redirect(&valid, 5), Ok(Some((13, 101))));
        assert!(redirect(&valid, 6).is_err());
        for len in 0..valid.len() {
            assert!(redirect(&valid[..len], 5).is_err());
        }
        push(&mut valid, TCA_CHAIN, &1u32.to_ne_bytes());
        for bad in [
            valid,
            rule(0xff, 4, 1, 13, false),
            rule(u32::MAX, 3, 1, 13, false),
            rule(u32::MAX, 4, 2, 13, false),
            rule(u32::MAX, 4, 1, 0, false),
            rule(u32::MAX, 4, 1, 13, true),
        ] {
            assert!(redirect(&bad, 5).is_err());
        }
    }
}
