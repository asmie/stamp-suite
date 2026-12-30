//! IMIX input and per-target size validation. Resolve once when the complete
//! packet layout is known, without allocating padding or expanding weights.

use crate::{
    packets::{AUTH_BASE_SIZE, UNAUTH_BASE_SIZE},
    sizing::{padding_value_len, stamp_len, UdpLayout},
    tlv::TLV_HEADER_SIZE,
};
use std::{fmt, num::NonZeroU32, str::FromStr, sync::Arc};

mod report;
mod selection;
pub use report::{ImixPayload, ImixSummary, ImixUnit};
pub(crate) use selection::Selector;

/// Ethernet frame sizes for a through j, RFC 6985 §4. Code z needs an MTU.
const FRAME_BYTES: [usize; 10] = [64, 128, 256, 512, 1024, 1280, 1518, 2112, 9000, 16000];

/// A nonempty ordered list, a table of relative weights, or a standard
/// Ethernet genome. All numeric input counts UDP payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imix(Input);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Input {
    // Target and member configurations share the immutable input.
    Ordered(Arc<[u16]>),
    Weighted(Arc<[(u16, NonZeroU32)]>),
    Genome(Arc<str>),
}

fn decimal<T: FromStr>(s: &str, position: usize, field: &str) -> Result<T, String> {
    let s = s.trim();
    if s.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(value) = s.parse() {
            return Ok(value);
        }
    }
    Err(format!("IMIX entry {position} has invalid {field} '{s}'"))
}

impl FromStr for Imix {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("IMIX requires at least one size".into());
        }
        if let Some(rest) = text.strip_prefix("IMIX") {
            let codes = rest
                .trim_start()
                .strip_prefix('-')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Expected IMIX- followed by RFC 6985 genome codes")?;
            for (index, code) in codes.chars().enumerate() {
                if !matches!(code, 'a'..='j' | 'z') {
                    return Err(format!(
                        "IMIX entry {} has unknown genome code '{code}'",
                        index + 1
                    ));
                }
            }
            return Ok(Self(Input::Genome(codes.into())));
        }

        let entries = text.split(',').enumerate().map(|(i, s)| (i + 1, s));
        if text.contains(':') {
            let mut weights = Vec::new();
            for (position, entry) in entries {
                let (size, weight) = entry
                    .split_once(':')
                    .ok_or_else(|| format!("IMIX entry {position} needs a weight like 512:3"))?;
                weights.push((
                    decimal(size, position, "UDP payload size")?,
                    decimal(weight, position, "weight (expected 1..=4294967295)")?,
                ));
            }
            Ok(Self(Input::Weighted(weights.into())))
        } else {
            let sizes = entries
                .map(|(i, s)| decimal(s, i, "UDP payload size"))
                .collect::<Result<_, _>>()?;
            Ok(Self(Input::Ordered(sizes)))
        }
    }
}

impl<'de> serde::Deserialize<'de> for Imix {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for Imix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Input::Genome(codes) => write!(f, "IMIX-{codes}"),
            Input::Ordered(sizes) => {
                for (i, size) in sizes.iter().enumerate() {
                    if i != 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{size}")?;
                }
                Ok(())
            }
            Input::Weighted(weights) => {
                for (i, (size, weight)) in weights.iter().enumerate() {
                    if i != 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{size}:{weight}")?;
                }
                Ok(())
            }
        }
    }
}

impl serde::Serialize for Imix {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Inputs for one target and one set of mandatory probe fields.
#[derive(Clone, Copy, Debug, Default)]
pub struct Layout {
    pub ipv6: bool,
    /// IPv4 options or IPv6 extension headers in bytes.
    pub ip_options: usize,
    /// Inner IP MTU, excluding link framing.
    pub ip_mtu: Option<usize>,
    /// Four bytes per tag in the requested Ethernet frame length.
    pub vlan_tags: u8,
    pub authenticated: bool,
    /// Encoded TLVs including their headers, excluding padding and TLV HMAC.
    pub tlv_bytes: usize,
    /// Originating a TLV HMAC only adds space when extensions are present.
    pub sign_tlvs: bool,
}

/// One resolved size. An absent padding TLV differs from a zero-length value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Step {
    pub requested_bytes: usize,
    pub payload_bytes: u16,
    pub padding_bytes: Option<u16>,
    pub weight: NonZeroU32,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Plan {
    pub steps: Box<[Step]>,
    /// Present exactly for weighted input. Zero is a valid seed.
    pub seed: Option<u64>,
}

// Keep the fixed work per layout, even for long sequences. All bounds
// are in UDP payload bytes. Only the diagnostics go back to input units.
struct Budget {
    overhead: usize,
    minimum: usize,
    before_padding: usize,
    maximum: usize,
}

impl Layout {
    fn mtu_frame(self) -> Result<usize, String> {
        self.ip_mtu
            .ok_or("IMIX code z requires a known IP MTU")?
            .checked_add(self.link_bytes())
            .ok_or_else(|| "IMIX frame length overflow".into())
    }

    fn link_bytes(self) -> usize {
        14 + 4 * usize::from(self.vlan_tags) + 4
    }

    fn budget(self, genome: bool) -> Result<Budget, String> {
        let udp = UdpLayout::new(self.ipv6, self.ip_options)
            .ok_or("IMIX IP headers exceed the protocol limit")?;
        let overhead = if genome {
            self.link_bytes() + udp.ip_and_udp
        } else {
            0
        };
        let maximum = self
            .ip_mtu
            .map_or(udp.payload_limit, |mtu| udp.payload_cap(mtu));
        let base = if self.authenticated {
            AUTH_BASE_SIZE
        } else {
            UNAUTH_BASE_SIZE
        };
        let before_padding = stamp_len(base, self.tlv_bytes, self.sign_tlvs)
            .filter(|&n| n <= udp.payload_limit || self.tlv_bytes == 0)
            .ok_or("IMIX mandatory fields exceed the UDP payload limit")?;
        // A base-only packet carries no extension HMAC. Padding introduces
        // the first TLV and therefore also the signature in keyed profiles.
        let minimum = if self.tlv_bytes == 0 {
            base
        } else {
            before_padding
        };
        Ok(Budget {
            overhead,
            minimum,
            before_padding,
            maximum,
        })
    }
}

impl Budget {
    fn step(&self, index: usize, requested: usize, weight: NonZeroU32) -> Result<Step, String> {
        let minimum = self.minimum + self.overhead;
        let maximum = self.maximum + self.overhead;
        let invalid = |reason: String| {
            let unit = if self.overhead == 0 {
                "UDP payload"
            } else {
                "Ethernet frame"
            };
            format!(
                "IMIX entry {} requests a {requested}-byte {unit}, {reason}",
                index + 1
            )
        };
        if minimum > maximum {
            return Err(invalid(format!(
                "minimum is {minimum} bytes but this route allows only {maximum}"
            )));
        }
        if requested < minimum {
            return Err(invalid(format!("minimum is {minimum} bytes")));
        }
        if requested > maximum {
            return Err(invalid(format!(
                "maximum is {maximum} bytes for this route and IP version"
            )));
        }
        let payload = requested - self.overhead;
        let padding_bytes = if payload == self.minimum {
            None
        } else {
            let value = payload
                .checked_sub(self.before_padding)
                .and_then(padding_value_len)
                .ok_or_else(|| {
                    let padded = self.before_padding + TLV_HEADER_SIZE + self.overhead;
                    if padded > maximum {
                        invalid(format!("only a size of {minimum} bytes fits this route"))
                    } else {
                        invalid(format!(
                            "use {minimum} bytes without padding or at least {padded} with padding"
                        ))
                    }
                })?;
            Some(value)
        };
        Ok(Step {
            requested_bytes: requested,
            // The route cap never exceeds the IP version's UDP payload limit.
            payload_bytes: payload as u16,
            padding_bytes,
            weight,
        })
    }
}

impl Imix {
    pub(crate) fn validate_options(&self, seed: Option<u64>, vlan_tags: u8) -> Result<(), String> {
        match (&self.0, seed) {
            (Input::Weighted(_), None) => {
                return Err("Weighted IMIX requires an explicit seed".into())
            }
            (Input::Weighted(_), Some(_)) | (_, None) => {}
            (_, Some(_)) => return Err("An IMIX seed requires weighted sizes".into()),
        }
        if vlan_tags != 0 && !matches!(self.0, Input::Genome(_)) {
            return Err("IMIX VLAN tags apply only to Ethernet genomes".into());
        }
        Ok(())
    }

    /// Validate every entry before sending. Frame sizes include the Ethernet
    /// header, any tags and FCS. They exclude the preamble and interframe gap.
    pub fn resolve(&self, layout: Layout, seed: Option<u64>) -> Result<Plan, String> {
        self.validate_options(seed, layout.vlan_tags)?;
        let budget = layout.budget(matches!(self.0, Input::Genome(_)))?;
        let steps = match &self.0 {
            Input::Ordered(sizes) => sizes
                .iter()
                .enumerate()
                .map(|(i, &size)| budget.step(i, usize::from(size), NonZeroU32::MIN))
                .collect::<Result<_, _>>()?,
            Input::Weighted(weights) => weights
                .iter()
                .enumerate()
                .map(|(i, &(size, weight))| budget.step(i, usize::from(size), weight))
                .collect::<Result<_, _>>()?,
            Input::Genome(codes) => codes
                .bytes()
                .enumerate()
                .map(|(i, code)| {
                    let size = if code == b'z' {
                        layout.mtu_frame()?
                    } else {
                        FRAME_BYTES[usize::from(code - b'a')]
                    };
                    budget.step(i, size, NonZeroU32::MIN)
                })
                .collect::<Result<_, _>>()?,
        };
        Ok(Plan { steps, seed })
    }

    /// Also used for refused attempts. Fixed requests remain known when a
    /// route disappears, whereas z must never reuse a stale frame length.
    pub(crate) fn request_bytes(
        &self,
        layout: Layout,
        index: usize,
        step: Step,
    ) -> Result<usize, String> {
        match &self.0 {
            Input::Genome(codes) if codes.as_bytes()[index] == b'z' => layout.mtu_frame(),
            _ => Ok(step.requested_bytes),
        }
    }

    /// Only z changes its requested size after startup. Recheck just the
    /// selected entry so a smaller route can still carry smaller probes.
    pub(crate) fn at_mtu(
        &self,
        mut layout: Layout,
        index: usize,
        step: Step,
        mtu: usize,
    ) -> Result<Step, String> {
        if layout.ip_mtu == Some(mtu) {
            return Ok(step);
        }
        layout.ip_mtu = Some(mtu);
        let requested = self.request_bytes(layout, index, step)?;
        layout
            .budget(matches!(self.0, Input::Genome(_)))?
            .step(index, requested, step.weight)
    }
}

#[cfg(test)]
mod tests;
