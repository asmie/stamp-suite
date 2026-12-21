//! Offline provisioning for a set of concurrent STAMP flows. Declared rates
//! and bursts are upper bounds. Never infer a bound from an observed mean.

use crate::{packets::UNAUTH_BASE_SIZE, receiver::RateLimiter, sizing::UdpLayout};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr, num::NonZeroU32};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    #[serde(default)]
    complete: bool,
    #[serde(default)]
    receivers: BTreeMap<String, Capacity>,
    #[serde(default, rename = "flow")]
    flows: Vec<Flow>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Capacity {
    packets_per_second: Option<u64>,
    bytes_per_second: Option<u64>,
    burst_packets: Option<u64>,
    burst_bytes: Option<u64>,
    // Per-source reflector policy is independent of aggregate receive capacity.
    max_pps: Option<u32>,
    #[serde(default)]
    reflector_rate_burst: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    sender: String,
    reflector: String,
    source_ip: IpAddr,
    sessions: NonZeroU32,
    probes_per_second: NonZeroU32,
    burst_probes: NonZeroU32,
    request_bytes: NonZeroU32,
    replies_per_probe: u16,
    #[serde(default)]
    reply_bytes: u32,
}

#[derive(Default, Serialize)]
struct Demand {
    packets_per_second: u64,
    bytes_per_second: u64,
    burst_packets: u64,
    burst_bytes: u64,
}

#[derive(Default, Serialize)]
struct Tokens {
    tokens_per_second: u64,
    burst_tokens: u64,
}

#[derive(Default, Serialize)]
struct Receiver {
    capacity: Capacity,
    demand: Demand,
    per_source: BTreeMap<IpAddr, Tokens>,
}

#[derive(Serialize)]
struct Excess {
    receiver: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<IpAddr>,
    metric: &'static str,
    required: u64,
    limit: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Fits,
    Exceeded,
    Incomplete,
}

/// A known excess takes priority over missing data. Both lists are preserved.
#[derive(Serialize)]
pub struct Report {
    pub status: Status,
    receivers: BTreeMap<String, Receiver>,
    exceeded: Vec<Excess>,
    incomplete: Vec<String>,
}

impl Demand {
    fn add(&mut self, rate: u64, burst: u64, size: u32) -> Option<()> {
        let bytes = u64::from(size);
        self.packets_per_second = self.packets_per_second.checked_add(rate)?;
        self.bytes_per_second = self
            .bytes_per_second
            .checked_add(rate.checked_mul(bytes)?)?;
        self.burst_packets = self.burst_packets.checked_add(burst)?;
        self.burst_bytes = self.burst_bytes.checked_add(burst.checked_mul(bytes)?)?;
        Some(())
    }
}

impl Flow {
    fn validate(&self) -> Result<(), &'static str> {
        if self.sender.trim().is_empty() || self.reflector.trim().is_empty() {
            return Err("sender and reflector names must be nonempty");
        }
        let ip = self.source_ip.to_canonical();
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err("source_ip must identify a sender");
        }
        if (self.replies_per_probe == 0) != (self.reply_bytes == 0) {
            return Err("reply_bytes must be positive exactly when replies_per_probe is positive");
        }
        let minimum = UdpLayout::new(ip.is_ipv6(), 0)
            .and_then(|layout| layout.ip_len(UNAUTH_BASE_SIZE))
            .expect("an unextended STAMP base always fits");
        if (self.request_bytes.get() as usize) < minimum
            || (self.replies_per_probe > 0 && (self.reply_bytes as usize) < minimum)
        {
            return Err("packet size cannot hold the IP, UDP and STAMP headers");
        }
        Ok(())
    }

    /// One calculation per row regardless of session count. Any overflow
    /// invalidates the entire report, including partially accumulated rows.
    fn accumulate(&self, receivers: &mut BTreeMap<String, Receiver>) -> Option<()> {
        let sessions = u64::from(self.sessions.get());
        let rate = sessions * u64::from(self.probes_per_second.get());
        let burst = sessions * u64::from(self.burst_probes.get());
        let copies = u64::from(self.replies_per_probe);
        let reflector = receivers.entry(self.reflector.clone()).or_default();
        reflector
            .demand
            .add(rate, burst, self.request_bytes.get())?;

        // Ingest charges one token even for suppressed replies. The first
        // reply is covered by admission, each subsequent copy costs one.
        let tokens = reflector
            .per_source
            .entry(self.source_ip.to_canonical())
            .or_default();
        let charged_rate = rate.checked_mul(copies.max(1))?;
        let charged_burst = burst.checked_mul(copies.max(1))?;
        tokens.tokens_per_second = tokens.tokens_per_second.checked_add(charged_rate)?;
        tokens.burst_tokens = tokens.burst_tokens.checked_add(charged_burst)?;

        if copies > 0 {
            receivers
                .entry(self.sender.clone())
                .or_default()
                .demand
                .add(charged_rate, charged_burst, self.reply_bytes)?;
        }
        Some(())
    }
}

impl Receiver {
    fn compare(&self, name: &str, exceeded: &mut Vec<Excess>, incomplete: &mut Vec<String>) {
        let mut compare = |source_ip, metric, required, limit| {
            if required > limit {
                exceeded.push(Excess {
                    receiver: name.to_owned(),
                    source_ip,
                    metric,
                    required,
                    limit,
                });
            }
        };
        let cap = &self.capacity;
        let demand = &self.demand;
        for (metric, required, limit) in [
            (
                "packets_per_second",
                demand.packets_per_second,
                cap.packets_per_second,
            ),
            (
                "bytes_per_second",
                demand.bytes_per_second,
                cap.bytes_per_second,
            ),
            ("burst_packets", demand.burst_packets, cap.burst_packets),
            ("burst_bytes", demand.burst_bytes, cap.burst_bytes),
        ] {
            match limit {
                Some(limit) => compare(None, metric, required, limit),
                None => incomplete.push(format!("missing receivers.{name}.{metric}")),
            }
        }

        if self.per_source.is_empty() {
            return;
        }
        let Some(rate) = cap.max_pps else {
            incomplete.push(format!("missing receivers.{name}.max_pps"));
            return;
        };
        if rate == 0 {
            return;
        }
        if self.per_source.len() > RateLimiter::MAX_SOURCES {
            incomplete.push(format!(
                "{name} may share an overflow bucket across sources"
            ));
        }
        let burst = cap.reflector_rate_burst;
        for (&source, tokens) in &self.per_source {
            compare(
                Some(source),
                "max_pps",
                tokens.tokens_per_second,
                u64::from(rate),
            );
            compare(
                Some(source),
                "reflector_rate_burst",
                tokens.burst_tokens,
                u64::from(burst),
            );
        }
    }
}

/// Evaluate all provisioned receivers in stable name and IP order.
///
/// # Errors
/// Returns an error for malformed inventory or unrepresentable totals.
pub fn check(input: &str) -> Result<Report, String> {
    let inventory: Inventory = toml::from_str(input).map_err(|e| e.to_string())?;
    let mut incomplete = Vec::new();
    if !inventory.complete {
        incomplete.push("inventory completeness has not been confirmed".to_owned());
    }
    if inventory.flows.is_empty() {
        incomplete.push("no flows supplied".to_owned());
    }

    let mut receivers = BTreeMap::new();
    for (name, mut capacity) in inventory.receivers {
        if name.trim().is_empty() {
            return Err("receiver name must be nonempty".to_owned());
        }
        // Report the effective bucket depth, including the runtime default.
        if let Some(rate) = capacity.max_pps {
            capacity.reflector_rate_burst =
                RateLimiter::effective_burst(rate, capacity.reflector_rate_burst);
        }
        receivers.insert(
            name,
            Receiver {
                capacity,
                ..Receiver::default()
            },
        );
    }
    for (index, flow) in inventory.flows.iter().enumerate() {
        flow.validate()
            .map_err(|e| format!("flow {}: {e}", index + 1))?;
        flow.accumulate(&mut receivers)
            .ok_or_else(|| format!("flow {}: capacity calculation overflow", index + 1))?;
    }

    let mut exceeded = Vec::new();
    for (name, receiver) in &receivers {
        receiver.compare(name, &mut exceeded, &mut incomplete);
    }
    let status = if !exceeded.is_empty() {
        Status::Exceeded
    } else if !incomplete.is_empty() {
        Status::Incomplete
    } else {
        Status::Fits
    };
    Ok(Report {
        status,
        receivers,
        exceeded,
        incomplete,
    })
}

#[cfg(test)]
mod tests;
