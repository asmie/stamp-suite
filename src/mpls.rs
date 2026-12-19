//! Operator-provisioned RFC 9503 return paths. A request can select an
//! existing route, but can never supply the packet mark or program the FIB.
use std::{collections::HashMap, net::IpAddr, num::NonZeroU32, sync::Arc};

/// Limit the number of labels the reflector will impose. Longer wire lists
/// remain syntactically valid and receive U.
pub const MAX_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MplsPath {
    pub(crate) mark: NonZeroU32,
    // Exact STAMP bytes, in forwarding order. Shared across burst copies.
    pub(crate) stack: Arc<[u8]>,
}

type Stacks = HashMap<Arc<[u8]>, NonZeroU32>;

#[derive(Debug, Default)]
pub struct MplsPolicy {
    routes: HashMap<IpAddr, Stacks>,
}

impl MplsPolicy {
    /// Compile destination and stack rules once for use by the reflector.
    pub fn parse(rules: &[String]) -> Result<Self, String> {
        let mut policy = Self::default();
        for rule in rules {
            let (ip, route) = rule
                .split_once('=')
                .ok_or("expected IP=MARK:LABEL[/LABEL...]")?;
            let ip: IpAddr = ip.parse().map_err(|_| "invalid destination IP")?;
            if ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_loopback()
                || ip != ip.to_canonical()
                || matches!(ip, IpAddr::V4(v) if v.is_broadcast())
                || matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local())
            {
                return Err(format!(
                    "expected a unicast destination without a zone, got {ip}"
                ));
            }
            let (mark, stack) = route
                .split_once(':')
                .ok_or("expected MARK:LABEL[/LABEL...]")?;
            let mark = mark
                .parse::<NonZeroU32>()
                .map_err(|_| "expected a nonzero 32-bit mark")?;
            let mut labels = Vec::new();
            for label in stack.split('/') {
                if labels.len() == MAX_DEPTH {
                    return Err(format!("at most {MAX_DEPTH} labels per route"));
                }
                let label = label
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (16..=0xfffff).contains(n))
                    .ok_or("expected an unreserved label in 16..=1048575")?;
                labels.push(label);
            }
            let wire = encode_stack(&labels);
            if policy
                .routes
                .entry(ip)
                .or_default()
                .insert(wire.into(), mark)
                .is_some()
            {
                return Err(format!("duplicate label stack for {ip}"));
            }
        }
        Ok(policy)
    }

    pub(crate) fn select(&self, destination: IpAddr, bytes: &[u8]) -> Option<MplsPath> {
        // Exact comparison checks TC, bottom-of-stack position and TTL too.
        // Bound the bytes hashed before touching an attacker-controlled list.
        if !cfg!(target_os = "linux") || bytes.len() > MAX_DEPTH * 4 {
            return None;
        }
        let (stack, &mark) = self.routes.get(&destination)?.get_key_value(bytes)?;
        Some(MplsPath {
            mark,
            stack: Arc::clone(stack),
        })
    }
}

/// RFC 3032 network order, TC zero, bottom bit only on the final entry.
pub(crate) fn encode_stack(labels: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(labels.len() * 4);
    for (i, label) in labels.iter().enumerate() {
        let bottom = u32::from(i + 1 == labels.len());
        bytes.extend(((label << 12) | (bottom << 8) | 255).to_be_bytes());
    }
    bytes
}
