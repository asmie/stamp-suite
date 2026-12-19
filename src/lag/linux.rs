//! Linux link inventory. Subscribe before resolving names. Query the kernel
//! only at bind time and after relevant link changes. Deletion invalidates
//! the original binding even if both name and ifindex are reused.
mod steering;

use nix::{
    errno::Errno,
    libc,
    net::if_::if_nametoindex,
    sys::socket::{self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType},
};
use std::{
    collections::HashMap,
    io::IoSliceMut,
    os::fd::{AsRawFd, OwnedFd},
};

/// Evidence for one datagram. An ambiguous mark stays invalid even when
/// followed by another well-formed control message.
#[derive(Default)]
pub(crate) enum ReceiveMark {
    #[default]
    Missing,
    Single(u32),
    Invalid,
}

impl ReceiveMark {
    pub(crate) fn observe(&mut self, cmsg: &socket::ControlMessageOwned) {
        if let socket::ControlMessageOwned::Unknown(raw) = cmsg {
            let header = &raw.cmsg_header;
            if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SO_MARK {
                self.record(&raw.data_bytes);
            }
        }
    }

    fn record(&mut self, bytes: &[u8]) {
        *self = match (&*self, bytes.try_into()) {
            (Self::Missing, Ok(value)) => Self::Single(u32::from_ne_bytes(value)),
            _ => Self::Invalid,
        };
    }

    pub(crate) fn value(&self) -> Option<u32> {
        match self {
            Self::Single(mark) if *mark != 0 => Some(*mark),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Up,
    Down,
    Stale,
}

struct Link {
    name: String,
    state: State,
    dirty: bool,
}

pub(super) struct Links {
    events: OwnedFd,
    queries: OwnedFd,
    buf: Box<[u8]>,
    bond: u32,
    devices: HashMap<u32, Link>,
    // Includes lower interfaces outside the selected inventory session.
    // Empty for the inventory-only preflight.
    ingress: HashMap<u32, u32>,
    lost: bool,
}

fn socket(groups: u32) -> Result<OwnedFd, Errno> {
    let fd = socket::socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    socket::bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups))?;
    Ok(fd)
}

fn receive(fd: &OwnedFd, bytes: &mut [u8]) -> Result<usize, Errno> {
    let mut iov = [IoSliceMut::new(bytes)];
    let msg = socket::recvmsg::<NetlinkAddr>(fd.as_raw_fd(), &mut iov, None, MsgFlags::empty())?;
    if msg.address.map(|addr| addr.pid()) != Some(0)
        || msg.flags.contains(MsgFlags::MSG_TRUNC)
        || msg.bytes == 0
    {
        return Err(Errno::EBADMSG);
    }
    Ok(msg.bytes)
}

impl Links {
    pub(super) fn new(name: &str, watch_tc: bool) -> Result<Self, String> {
        let groups = libc::RTMGRP_LINK | if watch_tc { libc::RTMGRP_TC } else { 0 };
        let events =
            socket(groups as u32).map_err(|e| format!("subscribe to link changes: {e}"))?;
        let queries = socket(0).map_err(|e| e.to_string())?;
        let bond = index(name)?;
        let mut links = Self {
            events,
            queries,
            bond,
            buf: vec![0; 65536].into_boxed_slice(),
            devices: HashMap::new(),
            ingress: HashMap::new(),
            lost: false,
        };
        links.add(name, bond)?;
        Ok(links)
    }

    pub(super) fn bond_name(&self) -> &str {
        &self.devices[&self.bond].name
    }

    pub(super) fn register(&mut self, name: &str) -> Result<u32, String> {
        let idx = index(name)?;
        if self.devices.contains_key(&idx) {
            return Err(format!("ambiguous interface {name} at index {idx}"));
        }
        self.add(name, idx)?;
        Ok(idx)
    }

    fn add(&mut self, name: &str, idx: u32) -> Result<(), String> {
        let state = query(&self.queries, &mut self.buf, idx, self.bond, name)
            .map_err(|e| format!("cannot verify {name}: {e}"))?;
        self.devices.insert(
            idx,
            Link {
                name: name.into(),
                state,
                dirty: false,
            },
        );
        Ok(())
    }

    pub(super) fn ready(&self, index: u32) -> Result<&str, String> {
        for idx in [self.bond, index] {
            let link = &self.devices[&idx];
            match link.state {
                State::Up => (),
                State::Down => return Err(format!("link {} is down", link.name)),
                State::Stale => return Err(format!("stale binding for {}", link.name)),
            }
        }
        Ok(&self.devices[&index].name)
    }

    pub(super) fn refresh(&mut self) -> Result<(), String> {
        if self.lost {
            return Err("link monitor lost synchronization, rebind inventory".into());
        }
        // Never reuse cached identities after overflow, truncation or a malformed event.
        self.lost = true;
        let mut dirty = false;
        for _ in 0..256 {
            match receive(&self.events, &mut self.buf) {
                Err(Errno::EAGAIN) if !dirty => {
                    self.lost = false;
                    return Ok(());
                }
                Err(Errno::EAGAIN) => {
                    for (&idx, link) in &mut self.devices {
                        if std::mem::take(&mut link.dirty) && link.state != State::Stale {
                            link.state =
                                query(&self.queries, &mut self.buf, idx, self.bond, &link.name)
                                    .unwrap_or(State::Stale);
                        }
                    }
                    dirty = false;
                    // Recheck the event queue for changes during the queries.
                }
                Err(e) => return Err(format!("link monitor failed: {e}")),
                Ok(n) => {
                    let mut bytes = &self.buf[..n];
                    while !bytes.is_empty() {
                        let (msg, rest) = message(bytes)?;
                        bytes = rest;
                        let idx = u32_at(msg, 20)?;
                        let kind = u16_at(msg, 4)?;
                        if !matches!(kind, libc::RTM_NEWLINK | libc::RTM_DELLINK) {
                            // TC actions can be shared. A standalone action
                            // change may affect this bond without naming it.
                            if matches!(
                                kind,
                                libc::RTM_NEWTFILTER
                                    | libc::RTM_DELTFILTER
                                    | libc::RTM_NEWQDISC
                                    | libc::RTM_DELQDISC
                            ) && !self.devices.contains_key(&idx)
                                && !self.ingress.contains_key(&idx)
                                && idx != u32::MAX
                            {
                                continue;
                            }
                            return Err(format!(
                                "traffic control changed (event {kind}), rebind inventory"
                            ));
                        }
                        let attrs = &msg[32..];
                        if !self.ingress.is_empty() {
                            let member = kind == libc::RTM_NEWLINK
                                && optional_attr(attrs, libc::IFLA_MASTER)?
                                    == Some(&self.bond.to_ne_bytes()[..]);
                            if member != self.ingress.contains_key(&idx) {
                                return Err("bond membership changed, rebind inventory".into());
                            }
                        }
                        if let Some(link) = self.devices.get_mut(&idx) {
                            // Inspect each event, even when a later one restores
                            // the original name or master before the next query.
                            if kind == libc::RTM_DELLINK
                                || attr(attrs, libc::IFLA_IFNAME)?.strip_suffix(&[0])
                                    != Some(link.name.as_bytes())
                                || (idx != self.bond
                                    && attr(attrs, libc::IFLA_MASTER).ok()
                                        != Some(&self.bond.to_ne_bytes()[..]))
                            {
                                link.state = State::Stale;
                            } else {
                                link.dirty = true;
                                dirty = true;
                            }
                        }
                    }
                }
            }
        }
        Err("link changes did not settle, rebind inventory".into())
    }
}

fn index(name: &str) -> Result<u32, String> {
    if_nametoindex(name).map_err(|e| format!("cannot resolve interface {name}: {e}"))
}

// nlmsghdr (16 bytes), ifinfomsg (16 bytes), aligned rtattrs. All integers
// are native endian. Restrict each response to one matching link.
fn query(fd: &OwnedFd, buf: &mut [u8], idx: u32, bond: u32, name: &str) -> Result<State, String> {
    let mut request = [0u8; 32];
    request[..4].copy_from_slice(&32u32.to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_GETLINK.to_ne_bytes());
    request[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    request[8..12].copy_from_slice(&idx.to_ne_bytes()); // sequence
    request[20..24].copy_from_slice(&idx.to_ne_bytes());
    socket::sendto(
        fd.as_raw_fd(),
        &request,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )
    .map_err(|e| e.to_string())?;
    let n = receive(fd, buf).map_err(|e| e.to_string())?;
    let (msg, rest) = message(&buf[..n])?;
    if !rest.is_empty()
        || u16_at(msg, 4)? != libc::RTM_NEWLINK
        || u32_at(msg, 8)? != idx
        || u32_at(msg, 20)? != idx
    {
        return Err("unexpected RTM_GETLINK response".into());
    }
    state(msg, name, (idx != bond).then_some(bond)).map_err(String::from)
}

fn state(msg: &[u8], name: &str, master: Option<u32>) -> Result<State, &'static str> {
    let attrs = msg.get(32..).ok_or("short link record")?;
    if attr(attrs, libc::IFLA_IFNAME)?.strip_suffix(&[0]) != Some(name.as_bytes()) {
        return Err("interface name changed");
    }
    let info = attr(attrs, libc::IFLA_LINKINFO)?;
    let flags = u32_at(msg, 24)?;
    let required = (libc::IFF_UP | libc::IFF_LOWER_UP) as u32;
    let mut up = flags & required == required;
    if let Some(master) = master {
        if attr(attrs, libc::IFLA_MASTER)? != master.to_ne_bytes()
            || attr(info, libc::IFLA_INFO_SLAVE_KIND)? != b"bond\0"
        {
            return Err("interface is not a member of the requested bond");
        }
        let data = attr(info, libc::IFLA_INFO_SLAVE_DATA)?;
        // IFLA_BOND_SLAVE_STATE (active) and IFLA_BOND_SLAVE_MII_STATUS (up).
        up &= attr(data, 1)? == [0] && attr(data, 2)? == [0];
    } else {
        if attr(info, libc::IFLA_INFO_KIND)? != b"bond\0" {
            return Err("expected Linux bonding driver");
        }
        let data = attr(info, libc::IFLA_INFO_DATA)?;
        // IFLA_BOND_MODE = BOND_MODE_XOR, IFLA_BOND_XMIT_HASH_POLICY = LAYER34.
        if attr(data, 1)? != [2] || attr(data, 14)? != [1] {
            return Err("expected balance-xor with layer3+4 hashing");
        }
    }
    Ok(if up { State::Up } else { State::Down })
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, &'static str> {
    Ok(u16::from_ne_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or("short u16")?
            .try_into()
            .unwrap(),
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, &'static str> {
    Ok(u32::from_ne_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or("short u32")?
            .try_into()
            .unwrap(),
    ))
}

fn message(bytes: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let (msg, rest) = netlink_message(bytes)?;
    if msg.len() < 32 {
        return Err("short link message");
    }
    Ok((msg, rest))
}

fn netlink_message(bytes: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let len = u32_at(bytes, 0)? as usize;
    if len < 16 || len > bytes.len() {
        return Err("invalid netlink message length");
    }
    Ok((
        &bytes[..len],
        bytes
            .get(len.next_multiple_of(4)..)
            .ok_or("short message padding")?,
    ))
}

fn attr(bytes: &[u8], wanted: u16) -> Result<&[u8], &'static str> {
    optional_attr(bytes, wanted)?.ok_or("missing link attribute")
}

fn optional_attr(mut bytes: &[u8], wanted: u16) -> Result<Option<&[u8]>, &'static str> {
    let mut found = None;
    while !bytes.is_empty() {
        let len = usize::from(u16_at(bytes, 0)?);
        if len < 4 || len > bytes.len() {
            return Err("invalid link attribute length");
        }
        if u16_at(bytes, 2)? & 0x3fff == wanted && found.replace(&bytes[4..len]).is_some() {
            return Err("duplicate link attribute");
        }
        bytes = bytes
            .get(len.next_multiple_of(4)..)
            .ok_or("short attribute padding")?;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_nonzero_native_mark_identifies_ingress() {
        let bytes = 0x1234_5678u32.to_ne_bytes();
        let mut mark = ReceiveMark::default();
        assert_eq!(mark.value(), None);
        mark.record(&bytes);
        assert_eq!(mark.value(), Some(0x1234_5678));
        mark.record(&bytes);
        assert_eq!(mark.value(), None);
        for bad in [&bytes[..3], &[0; 4], &[1; 5]] {
            let mut mark = ReceiveMark::default();
            mark.record(bad);
            assert_eq!(mark.value(), None);
            mark.record(&bytes);
            assert_eq!(mark.value(), None);
        }
    }

    pub(super) fn push(bytes: &mut Vec<u8>, kind: u16, data: &[u8]) {
        bytes.extend(((data.len() + 4) as u16).to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(data);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }

    #[test]
    fn bond_driver_and_hash_are_checked_before_binding() {
        let bond = |kind: &[u8], mode, hash| {
            let mut data = vec![];
            push(&mut data, 1, &[mode]);
            push(&mut data, 14, &[hash]);
            let mut info = vec![];
            push(&mut info, libc::IFLA_INFO_KIND, kind);
            push(&mut info, libc::IFLA_INFO_DATA, &data);
            let mut msg = vec![0; 32];
            msg[24..28].copy_from_slice(&(libc::IFF_UP | libc::IFF_LOWER_UP).to_ne_bytes());
            push(&mut msg, libc::IFLA_IFNAME, b"bond0\0");
            push(&mut msg, libc::IFLA_LINKINFO | 0x8000, &info);
            let len = msg.len() as u32;
            msg[..4].copy_from_slice(&len.to_ne_bytes());
            msg
        };
        let mut valid = bond(b"bond\0", 2, 1);
        assert_eq!(state(&valid, "bond0", None), Ok(State::Up));
        assert!(state(&valid, "renamed", None).is_err());
        for len in 0..valid.len() {
            assert!(message(&valid[..len]).is_err());
            assert!(state(&valid[..len], "bond0", None).is_err());
        }
        for invalid in [
            bond(b"team\0", 2, 1),
            bond(b"bond\0", 4, 1),
            bond(b"bond\0", 2, 0),
        ] {
            assert!(state(&invalid, "bond0", None).is_err());
        }
        push(&mut valid, libc::IFLA_IFNAME, b"bond0\0");
        assert!(state(&valid, "bond0", None).is_err());
    }

    #[test]
    fn rejects_bad_lengths_and_padding_without_advancing_past_the_message() {
        for len in [0u16, 1, 2, 3, 5, u16::MAX] {
            let mut data = len.to_ne_bytes().to_vec();
            data.extend(42u16.to_ne_bytes());
            assert!(attr(&data, 42).is_err());
        }
        let mut unpadded = vec![];
        push(&mut unpadded, 42, &[0]);
        unpadded.pop();
        assert!(attr(&unpadded, 42).is_err());
    }
}
