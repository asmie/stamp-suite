//! One socket owner handles receive and every queued send. Resolve the
//! inventory once, without a lock or name lookup on the measurement path.
use super::{Inventory, Links, SessionKey};
use crate::{configuration::Configuration, StartupError};
use std::{collections::HashMap, net::SocketAddr, path::Path};

#[derive(Clone, Copy)]
pub(crate) struct Member {
    pub(crate) id: u16,
    pub(crate) mark: u32,
}

pub(crate) struct Reflector {
    links: Links,
    members: HashMap<(SessionKey, u32), Member>,
    by_tx: HashMap<u32, u32>,
}

impl Reflector {
    pub(crate) fn load(conf: &Configuration, path: &Path) -> Result<Self, StartupError> {
        conf.validate().map_err(StartupError::config)?;
        if !conf.is_reflector {
            return Err(StartupError::config(
                "LAG reflector requires --is-reflector",
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| StartupError::io(format!("Cannot read {}", path.display()), e))?;
        let reflector = Self::bind(&text, conf.local_socket_addr())
            .map_err(|e| StartupError::config(format!("{}: {e}", path.display())))?;
        if conf
            .interface
            .as_deref()
            .is_some_and(|name| name != reflector.bond())
        {
            return Err(StartupError::config(format!(
                "--interface must match inventory bond {}",
                reflector.bond()
            )));
        }
        Ok(reflector)
    }

    fn bind(text: &str, local: SocketAddr) -> Result<Self, String> {
        let Inventory {
            mut links,
            sessions,
        } = Inventory::open(text, true)?;
        let redirects = links.redirects()?;
        links.verify_ingress(&redirects)?;
        let mut members = HashMap::new();
        let mut by_tx = HashMap::new();
        for (key, map) in sessions {
            if key.local != local {
                continue;
            }
            for (index, id) in map.by_index {
                let name = links.ready(index)?;
                let mark = *redirects
                    .get(&index)
                    .ok_or_else(|| format!("missing fw egress redirect to {name}"))?;
                let rx = links.ingress_mark(index)?;
                members.insert((key, rx), Member { id: id.get(), mark });
                by_tx.insert(mark, index);
            }
        }
        if members.is_empty() {
            return Err(format!("no LAG session for reflector {local}"));
        }
        Ok(Self {
            links,
            members,
            by_tx,
        })
    }

    pub(crate) fn bond(&self) -> &str {
        self.links.bond_name()
    }

    /// The peer's two TLV fields never select an interface. The socket
    /// endpoint, SSID and local receive mark are the only lookup inputs.
    pub(crate) fn resolve(
        &mut self,
        key: SessionKey,
        mark: Option<u32>,
    ) -> Result<Option<Member>, String> {
        let Some(member) = mark.and_then(|m| self.members.get(&(key, m))).copied() else {
            return Ok(None);
        };
        Ok(self.ready(member.mark)?.then_some(member))
    }

    /// A carrier outage is transient. Lost netlink synchronization or
    /// changed steering rules require a new inventory before any more sends.
    pub(crate) fn ready(&mut self, mark: u32) -> Result<bool, String> {
        self.links.refresh()?;
        Ok(self
            .by_tx
            .get(&mark)
            .is_some_and(|&index| self.links.ready(index).is_ok()))
    }
}
