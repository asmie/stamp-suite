//! Select by successful send ordinal so previews, retries and scheduling
//! never advance the distribution. No per-probe allocation or shared RNG.
use super::Plan;
use std::net::SocketAddr;

pub(crate) enum Selector {
    Ordered(u64),
    Weighted {
        stream: u64,
        cumulative: Box<[u64]>,
        total: u64,
        threshold: u64,
    },
}

// SplitMix64's finalizer. Use explicit wrapping arithmetic so replay is
// independent of host integer width, byte order and Rust's default hasher.
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn stream(seed: u64, target: SocketAddr, ssid: u16, member: u16) -> u64 {
    // Omit the ephemeral source port and learned peer ID. Neither is
    // stable across starts of the same configured measurement.
    let address = match target.ip().to_canonical() {
        std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        std::net::IpAddr::V6(ip) => ip,
    };
    let scope = match target {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    let bits = u128::from(address);
    let id = (u64::from(target.port()) << 32) | (u64::from(ssid) << 16) | u64::from(member);
    [(bits >> 64) as u64, bits as u64, u64::from(scope), id]
        .into_iter()
        .fold(seed, |state, field| mix(state ^ field))
}

impl Selector {
    pub(crate) fn new(
        plan: &Plan,
        target: SocketAddr,
        ssid: u16,
        member: u16,
    ) -> Result<Self, String> {
        let Some(seed) = plan.seed else {
            return Ok(Self::Ordered(plan.steps.len() as u64));
        };
        let mut total = 0u64;
        let mut cumulative = Vec::with_capacity(plan.steps.len());
        for step in &plan.steps {
            total = total
                .checked_add(u64::from(step.weight.get()))
                .ok_or("IMIX weight sum overflow")?;
            cumulative.push(total);
        }
        Ok(Self::Weighted {
            stream: stream(seed, target, ssid, member),
            cumulative: cumulative.into_boxed_slice(),
            total,
            threshold: total.wrapping_neg() % total,
        })
    }

    pub(crate) fn index(&self, ordinal: u64) -> usize {
        match self {
            Self::Ordered(len) => (ordinal % len) as usize,
            Self::Weighted {
                stream,
                cumulative,
                total,
                threshold,
            } => {
                // Multiply-high range reduction with rejection. The low
                // product discards the incomplete bucket without modulo bias.
                let mut counter = mix(ordinal) ^ stream;
                loop {
                    counter = counter.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let product = u128::from(mix(counter)) * u128::from(*total);
                    if product as u64 >= *threshold {
                        let draw = (product >> 64) as u64;
                        return cumulative.partition_point(|&end| end <= draw);
                    }
                }
            }
        }
    }
}
