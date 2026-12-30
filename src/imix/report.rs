//! Cumulative IMIX histograms. Requested sizes count attempts in the input
//! units. Actual sizes count complete datagrams in UDP payload bytes.
use super::{Imix, Input};
use serde::Serialize;
use std::{collections::BTreeMap, num::NonZeroU16};

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImixUnit {
    UdpPayload,
    EthernetFrame,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ImixPayload {
    pub sent: u64,
    /// First accepted replies to pending probes, regardless of reply size.
    pub received: u64,
    pub lost: u64,
    /// Still eligible for a first reply. Always zero in a final report.
    pub pending: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImixSummary {
    pub requested_unit: ImixUnit,
    pub requested: BTreeMap<usize, u64>,
    /// An MTU-dependent request whose frame length could not be determined.
    pub unresolved_requests: u64,
    pub mtu_refusals: u64,
    pub send_failures: u64,
    pub payloads: BTreeMap<u16, ImixPayload>,
}

impl ImixSummary {
    pub(crate) fn new(input: &Imix) -> Self {
        Self {
            requested_unit: match input.0 {
                Input::Genome(_) => ImixUnit::EthernetFrame,
                _ => ImixUnit::UdpPayload,
            },
            requested: BTreeMap::new(),
            unresolved_requests: 0,
            mtu_refusals: 0,
            send_failures: 0,
            payloads: BTreeMap::new(),
        }
    }

    pub(crate) fn request(&mut self, bytes: Option<usize>) {
        if let Some(bytes) = bytes {
            *self.requested.entry(bytes).or_default() += 1;
        } else {
            self.unresolved_requests += 1;
        }
    }

    pub(crate) fn sent(&mut self, bytes: NonZeroU16, expects_reply: bool) {
        let row = self.payloads.entry(bytes.get()).or_default();
        row.sent += 1;
        row.pending += u64::from(expects_reply);
    }

    fn complete(&mut self, bytes: NonZeroU16) -> &mut ImixPayload {
        let row = self
            .payloads
            .get_mut(&bytes.get())
            .expect("pending probe was sent");
        row.pending -= 1;
        row
    }

    pub(crate) fn answered(&mut self, bytes: NonZeroU16) {
        self.complete(bytes).received += 1;
    }

    pub(crate) fn lost(&mut self, bytes: NonZeroU16) {
        self.complete(bytes).lost += 1;
    }

    pub(crate) fn finish(&mut self) {
        for row in self.payloads.values_mut() {
            row.lost += std::mem::take(&mut row.pending);
        }
    }
}
