//! Read dedicated clsact chains once, after subscribing to TC changes.
//! The bond redirects probes by mark. Each lower interface overwrites the
//! incoming mark independently, before the bond hides the receiving member.
use super::*;
use std::collections::HashSet;

// Linux UAPI pkt_sched.h and rtnetlink.h. tcm_info encodes the priority
// in the high half and a network-order Ethernet protocol in the low half.
const INGRESS: u32 = 0xffff_fff2;
const EGRESS: u32 = 0xffff_fff3;
const PREF_ALL: u32 = (1 << 16) | (libc::ETH_P_ALL as u16).to_be() as u32;
const TCA_CHAIN: u16 = 11;
const NLM_F_REQUEST_DUMP: u16 = 0x301;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLMSG_DONE: u16 = 3;

impl Links {
    pub(in crate::lag) fn redirects(&mut self) -> Result<HashMap<u32, u32>, String> {
        let bond = self.bond;
        let mut by_index = HashMap::new();
        let mut marks = HashSet::new();
        self.filters(bond, EGRESS, |msg| {
            if let Some((index, mark)) = redirect(msg, bond)? {
                if !marks.insert(mark) || by_index.insert(index, mark).is_some() {
                    return Err("ambiguous bond egress redirect");
                }
            }
            Ok(())
        })?;
        Ok(by_index)
    }

    // Every lower interface can deliver to the bound UDP socket. A session
    // using only one of them must still reject marks reused on the others.
    pub(in crate::lag) fn verify_ingress(
        &mut self,
        redirects: &HashMap<u32, u32>,
    ) -> Result<(), String> {
        let bond = self.bond;
        let mut members = Vec::new();
        // nlmsghdr + ifinfomsg. Inspect IFLA_MASTER independently of any
        // kernel-side filtering or the operator's inventory.
        self.dump([0; 32], libc::RTM_GETLINK, libc::RTM_NEWLINK, |msg| {
            let attrs = msg.get(32..).ok_or("short link record")?;
            if optional_attr(attrs, libc::IFLA_MASTER)? == Some(&bond.to_ne_bytes()[..]) {
                members.push(u32_at(msg, 20)?);
            }
            Ok(())
        })?;
        // A second classifier on the bond could overwrite the evidence.
        self.filters(bond, INGRESS, |_| Err("expected empty bond ingress chain"))?;
        let mut reserved: HashSet<_> = redirects.values().copied().collect();
        for index in members {
            let mark = self
                .read_ingress_mark(index)
                .map_err(|e| format!("member ifindex {index}: {e}"))?;
            if !reserved.insert(mark) || self.ingress.insert(index, mark).is_some() {
                return Err(format!(
                    "member ifindex {index}: conflicting ingress mark {mark}"
                ));
            }
        }
        self.refresh()
    }

    pub(in crate::lag) fn ingress_mark(&self, index: u32) -> Result<u32, String> {
        self.ingress
            .get(&index)
            .copied()
            .ok_or_else(|| format!("no verified ingress for member ifindex {index}"))
    }

    fn read_ingress_mark(&mut self, index: u32) -> Result<u32, String> {
        let mut found = None;
        self.filters(index, INGRESS, |msg| {
            if let Some(mark) = ingress(msg, index)? {
                if found.replace(mark).is_some() {
                    return Err("ambiguous ingress marks");
                }
            }
            Ok(())
        })?;
        found.ok_or_else(|| "missing matchall ingress mark".into())
    }

    fn filters(
        &mut self,
        index: u32,
        parent: u32,
        visit: impl FnMut(&[u8]) -> Result<(), &'static str>,
    ) -> Result<(), String> {
        // nlmsghdr + tcmsg. Leave the chain unspecified so conflicting
        // classifiers cannot hide behind an apparently valid handle.
        let mut req = [0; 36];
        req[20..24].copy_from_slice(&index.to_ne_bytes());
        req[28..32].copy_from_slice(&parent.to_ne_bytes());
        self.dump(req, libc::RTM_GETTFILTER, libc::RTM_NEWTFILTER, visit)
    }

    fn dump<const N: usize>(
        &mut self,
        mut req: [u8; N],
        request: u16,
        response: u16,
        mut visit: impl FnMut(&[u8]) -> Result<(), &'static str>,
    ) -> Result<(), String> {
        req[..4].copy_from_slice(&(N as u32).to_ne_bytes());
        req[4..6].copy_from_slice(&request.to_ne_bytes());
        req[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        socket::sendto(
            self.queries.as_raw_fd(),
            &req,
            &NetlinkAddr::new(0, 0),
            MsgFlags::empty(),
        )
        .map_err(|e| format!("request rtnetlink dump {request}: {e}"))?;
        for _ in 0..256 {
            let n = receive(&self.queries, &mut self.buf)
                .map_err(|e| format!("read rtnetlink dump {request}: {e}"))?;
            let mut bytes = &self.buf[..n];
            while !bytes.is_empty() {
                let (msg, rest) = netlink_message(bytes)?;
                bytes = rest;
                if u32_at(msg, 8)? != 1 || u16_at(msg, 6)? & NLM_F_DUMP_INTR != 0 {
                    return Err("interrupted or unexpected rtnetlink dump".into());
                }
                match u16_at(msg, 4)? {
                    NLMSG_DONE if rest.is_empty() && u32_at(msg, 16)? == 0 => return Ok(()),
                    kind if kind == response => visit(msg)?,
                    _ => return Err("unexpected rtnetlink dump record".into()),
                }
            }
        }
        Err("rtnetlink dump exceeds limit".into())
    }
}

fn filter<'a>(
    msg: &'a [u8],
    index: u32,
    parent: u32,
    kind: &[u8],
) -> Result<Option<(u32, &'a [u8])>, &'static str> {
    let attrs = msg.get(36..).ok_or("short filter record")?;
    if u32_at(msg, 20)? != index
        || u32_at(msg, 28)? != parent
        || u32_at(msg, 32)? != PREF_ALL
        || attr(attrs, libc::TCA_KIND)? != kind
        || optional_attr(attrs, TCA_CHAIN)?.is_some_and(|v| v != 0u32.to_ne_bytes())
    {
        return Err("expected dedicated chain 0 pref 1 protocol all with the required classifier");
    }
    let handle = u32_at(msg, 24)?;
    if handle == 0 && optional_attr(attrs, libc::TCA_OPTIONS)?.is_none() {
        return Ok(None); // classifier header preceding the rules
    }
    Ok(Some((handle, attr(attrs, libc::TCA_OPTIONS)?)))
}

fn single_action<'a>(actions: &'a [u8], kind: &[u8]) -> Result<&'a [u8], &'static str> {
    let action = attr(actions, 1)?;
    if actions.len() != (4 + action.len()).next_multiple_of(4) || attr(action, 1)? != kind {
        return Err("expected one dedicated action per filter");
    }
    attr(action, 2)
}

fn ingress(msg: &[u8], index: u32) -> Result<Option<u32>, &'static str> {
    let Some((handle, classifier)) = filter(msg, index, INGRESS, b"matchall\0")? else {
        return Ok(None);
    };
    // pkt_cls.h: require SKIP_HW, forbid SKIP_SW and a class assignment.
    let flags = u32_at(attr(classifier, 3)?, 0)?;
    if handle == 0 || flags & 3 != 1 || optional_attr(classifier, 1)?.is_some() {
        return Err("expected a software matchall ingress filter with skip_hw");
    }
    let edit = single_action(attr(classifier, 2)?, b"skbedit\0")?;
    // tc_skbedit.h: TC_ACT_PIPE, one full-width mark and no other edits.
    if u32_at(attr(edit, 2)?, 8)? != 3
        || optional_attr(edit, 8)?.is_some_and(|v| v != u32::MAX.to_ne_bytes())
    {
        return Err("expected unconditional full-width skbedit mark");
    }
    for kind in [3, 4, 7, 9, 10] {
        if optional_attr(edit, kind)?.is_some() {
            return Err("unexpected additional skbedit operation");
        }
    }
    let mark = u32::from_ne_bytes(
        attr(edit, 5)?
            .try_into()
            .map_err(|_| "invalid ingress mark")?,
    );
    if mark == 0 {
        return Err("zero ingress mark");
    }
    Ok(Some(mark))
}

fn redirect(msg: &[u8], bond: u32) -> Result<Option<(u32, u32)>, &'static str> {
    let Some((mark, fw)) = filter(msg, bond, EGRESS, b"fw\0")? else {
        return Ok(None);
    };
    // pkt_cls.h: no class, police, input device or partial mark masks.
    if mark == 0
        || optional_attr(fw, 1)?.is_some()
        || optional_attr(fw, 2)?.is_some()
        || optional_attr(fw, 3)?.is_some()
        || optional_attr(fw, 5)?.is_some_and(|v| v != u32::MAX.to_ne_bytes())
    {
        return Err("expected an unconditional full-width nonzero fw mark");
    }
    let options = single_action(attr(fw, 4)?, b"mirred\0")?;
    // tc_mirred: tc_gen.action = TC_ACT_STOLEN, eaction = TCA_EGRESS_REDIR.
    let params = attr(options, 2)?;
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
    fn ingress_requires_one_unconditional_software_mark() {
        let rule = |flags: u32, mark: u32, mask: u32, action: u32| {
            let mut params = vec![0; 20];
            params[8..12].copy_from_slice(&action.to_ne_bytes());
            let mut edit = vec![];
            push(&mut edit, 2, &params);
            push(&mut edit, 5, &mark.to_ne_bytes());
            push(&mut edit, 8, &mask.to_ne_bytes());
            let mut action = vec![];
            push(&mut action, 1, b"skbedit\0");
            push(&mut action, 2, &edit);
            let mut actions = vec![];
            push(&mut actions, 1, &action);
            let mut classifier = vec![];
            push(&mut classifier, 2, &actions);
            push(&mut classifier, 3, &flags.to_ne_bytes());
            let mut msg = vec![0; 36];
            msg[20..24].copy_from_slice(&5u32.to_ne_bytes());
            msg[24..28].copy_from_slice(&1u32.to_ne_bytes());
            msg[28..32].copy_from_slice(&INGRESS.to_ne_bytes());
            msg[32..36].copy_from_slice(&PREF_ALL.to_ne_bytes());
            push(&mut msg, 1, b"matchall\0");
            push(&mut msg, 2, &classifier);
            msg
        };
        let valid = rule(9, 201, u32::MAX, 3);
        assert_eq!(ingress(&valid, 5), Ok(Some(201)));
        assert!(ingress(&valid, 6).is_err());
        assert!(redirect(&valid, 5).is_err());
        for len in 0..valid.len() {
            assert!(ingress(&valid[..len], 5).is_err());
        }
        for bad in [
            rule(0, 201, u32::MAX, 3),
            rule(3, 201, u32::MAX, 3),
            rule(1, 0, u32::MAX, 3),
            rule(1, 201, 0xff, 3),
            rule(1, 201, u32::MAX, 2),
        ] {
            assert!(ingress(&bad, 5).is_err());
        }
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
