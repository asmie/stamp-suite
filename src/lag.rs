//! RFC 9534 local identity provisioning. A session is the sender/reflector
//! endpoint pair and SSID, before a Sender Micro-session ID is attached.
//! Each endpoint owns its own mapping. Peer IDs never select a local link.
use crate::session_identity::SessionKey;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU16,
};

mod linux;
#[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
pub(crate) mod reflector;
mod sender;
use linux::Links;
pub(crate) use linux::ReceiveMark;
pub(crate) use sender::{Egress, Ingress};

/// SO_RCVMARK reports the locally assigned skb mark as an SO_MARK cmsg.
pub(crate) fn enable_receive_marks(socket: &impl std::os::fd::AsRawFd) -> std::io::Result<()> {
    use nix::libc;
    let enable: libc::c_int = 1;
    // SAFETY: the live socket and aligned integer outlive setsockopt.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVMARK,
            std::ptr::addr_of!(enable).cast(),
            size_of_val(&enable) as _,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    bond: String,
    session: Vec<Session>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    #[serde(deserialize_with = "parse_key")]
    key: SessionKey,
    members: Vec<Member>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    id: NonZeroU16,
    interface: String,
}

fn parse_key<'de, D: serde::Deserializer<'de>>(input: D) -> Result<SessionKey, D::Error> {
    String::deserialize(input)?
        .parse()
        .map_err(serde::de::Error::custom)
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() >= nix::libc::IFNAMSIZ
        || matches!(name, "." | "..")
        || name.contains(['/', ':', '\0'])
        || name.contains(char::is_whitespace)
    {
        return Err(format!("invalid interface name {name:?}"));
    }
    Ok(())
}

impl File {
    // Validate the entire input before opening sockets or resolving names.
    fn parse(text: &str) -> Result<Self, String> {
        let file: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        check_name(&file.bond)?;
        if file.session.is_empty() {
            return Err("at least one session is required".into());
        }
        let mut keys = HashSet::new();
        for session in &file.session {
            let key = session.key;
            if key.sender_micro_session_id.is_some() {
                return Err(format!(
                    "expected SSID,SENDER,REFLECTOR without a micro-session ID: {key}"
                ));
            }
            for addr in [key.client.ip(), key.local.ip()] {
                if addr != addr.to_canonical()
                    || addr.is_multicast()
                    || matches!(addr, std::net::IpAddr::V4(v) if v.is_broadcast())
                {
                    return Err(format!("expected native unicast session endpoints: {key}"));
                }
            }
            if !keys.insert(key) {
                return Err(format!("duplicate session {key}"));
            }
            if session.members.is_empty() {
                return Err(format!("no members for session {key}"));
            }
            let mut ids = HashSet::new();
            let mut names = HashSet::new();
            for member in &session.members {
                check_name(&member.interface)?;
                if member.interface == file.bond {
                    return Err(format!("bond {} cannot be its own member", file.bond));
                }
                if !ids.insert(member.id) {
                    return Err(format!(
                        "duplicate local ID {} for session {key}",
                        member.id
                    ));
                }
                if !names.insert(&member.interface) {
                    return Err(format!(
                        "duplicate member {} for session {key}",
                        member.interface
                    ));
                }
            }
        }
        Ok(file)
    }
}

#[derive(Default)]
struct Mapping {
    by_id: HashMap<NonZeroU16, u32>,
    by_index: HashMap<u32, NonZeroU16>,
}

/// Bound to the network namespace in which it was opened. Link notifications
/// are drained on lookup. A stale identity requires explicit reprovisioning.
pub struct Inventory {
    links: Links,
    sessions: HashMap<SessionKey, Mapping>,
}

fn base(mut key: SessionKey) -> SessionKey {
    key.sender_micro_session_id = None;
    key
}

impl Inventory {
    /// Resolve every distinct device once, sharing link state across sessions.
    pub fn bind(text: &str) -> Result<Self, String> {
        Self::open(text, false)
    }

    fn open(text: &str, watch_tc: bool) -> Result<Self, String> {
        let file = File::parse(text)?;
        let mut links = Links::new(&file.bond, watch_tc)?;
        let mut sessions = HashMap::with_capacity(file.session.len());
        let mut indexes = HashMap::new();
        for session in file.session {
            let key = session.key;
            let mut map = Mapping::default();
            for member in session.members {
                use std::collections::hash_map::Entry;
                let index = match indexes.entry(member.interface) {
                    Entry::Occupied(entry) => *entry.get(),
                    Entry::Vacant(entry) => {
                        let idx = links.register(entry.key())?;
                        *entry.insert(idx)
                    }
                };
                if map.by_index.insert(index, member.id).is_some() {
                    return Err(format!(
                        "ambiguous interface index {index} for session {key}"
                    ));
                }
                map.by_id.insert(member.id, index);
            }
            sessions.insert(key, map);
        }
        links.refresh()?;
        Ok(Self { links, sessions })
    }

    /// The local member must still be attached and operational.
    pub fn member_index(&mut self, key: SessionKey, id: u16) -> Result<u32, String> {
        let id = NonZeroU16::new(id).ok_or("zero is not a local member ID")?;
        let index = self
            .sessions
            .get(&base(key))
            .and_then(|m| m.by_id.get(&id))
            .copied()
            .ok_or_else(|| format!("unknown local member {id} for {}", base(key)))?;
        self.links.refresh()?;
        self.links.ready(index)?;
        Ok(index)
    }

    /// Reverse lookup from an observed local interface, independent of peer ID.
    pub fn local_id(&mut self, key: SessionKey, index: u32) -> Result<NonZeroU16, String> {
        let id = self
            .sessions
            .get(&base(key))
            .and_then(|m| m.by_index.get(&index))
            .copied()
            .ok_or_else(|| format!("unmapped interface {index} for {}", base(key)))?;
        self.links.refresh()?;
        self.links.ready(index)?;
        Ok(id)
    }

    /// Read-only CLI preflight. Never print a partial success if any member
    /// is down or has lost its binding.
    pub fn report(&mut self) -> Result<String, String> {
        self.links.refresh()?;
        let mut rows = Vec::new();
        for (key, map) in &self.sessions {
            for (&id, &index) in &map.by_id {
                let name = self.links.ready(index)?;
                rows.push(format!(
                    "{key} local_id={id} interface={name} ifindex={index}"
                ));
            }
        }
        rows.sort_unstable();
        Ok(rows.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
        bond = "bond0"
        [[session]]
        key = "7,192.0.2.1:49152,192.0.2.2:862"
        members = [{id = 1, interface = "eth0"}, {id = 65535, interface = "eth1"}]
    "#;

    #[test]
    fn local_ids_are_unique_within_each_endpoint_pair_and_ssid() {
        File::parse(VALID).unwrap();
        let another = |key| {
            format!(
                "{VALID}\n[[session]]\nkey = '{key}'\nmembers = [{{id = 1, interface = 'eth1'}}]"
            )
        };
        for key in [
            "8,192.0.2.1:49152,192.0.2.2:862",
            "7,192.0.2.1:49153,192.0.2.2:862",
            "7,[2001:db8::1]:49152,[2001:db8::2]:862",
        ] {
            File::parse(&another(key)).unwrap();
        }
        for key in [
            "07, 192.0.2.1:49152,192.0.2.2:862",
            "7,192.0.2.1:49152,192.0.2.2:862,1",
            "7,0.0.0.0:49152,192.0.2.2:862",
            "7,192.0.2.1:49152,239.0.0.1:862",
            "7,[::ffff:192.0.2.1]:49152,[::ffff:192.0.2.2]:862",
        ] {
            assert!(File::parse(&another(key)).is_err(), "{key}");
        }
    }

    #[test]
    fn rejects_zero_duplicate_and_ambiguous_local_members() {
        for (from, to) in [
            ("65535", "0"),
            ("65535", "65536"),
            ("65535", "1"),
            ("eth1", "eth0"),
            ("eth1", "bond0"),
            ("eth1", ""),
            ("eth1", "bad:name"),
            ("eth1", "1234567890123456"),
            ("eth1", "with space"),
            ("id = 1", "peer = 1"),
        ] {
            assert!(
                File::parse(&VALID.replace(from, to)).is_err(),
                "{from} -> {to}"
            );
        }
        assert!(File::parse("bond='bond0'\nsession=[]").is_err());
        let empty = format!("{}members = []", VALID.split_once("members").unwrap().0);
        assert!(File::parse(&empty).is_err());
    }
}
