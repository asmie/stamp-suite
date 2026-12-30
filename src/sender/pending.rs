//! Probes awaiting a reply, with the indexes that age and retire them.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    time::{Duration, Instant},
};

use super::PendingPacket;

/// What inserting a probe displaced. Each displaced probe counts as lost.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Displaced {
    /// An unanswered probe with the same sequence number (after wrap).
    pub sequence_reused: bool,
    /// The oldest probe, to keep a bounded table within its limit.
    pub limit_reached: bool,
    /// Removing a reused sequence frees its slot, so at most one probe
    /// can be displaced by a single insertion.
    pub imix_payload: Option<std::num::NonZeroU16>,
}

/// One sweep makes one congestion decision. If the newest expired probe
/// was already covered by a backoff, every older one was covered too.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Expired {
    pub count: u32,
    pub newest_sent: Instant,
}

/// Unanswered probes by sequence number.
///
/// With a limit (`--max-pending-probes`), probes are aged by the ordinal of
/// their successful send, which keeps the order right across timestamp ties
/// and sequence wrap, and the oldest is retired when the table is full.
/// Without one, a send-ordered deadline queue expires probes after the reply
/// timeout; answered probes are skipped lazily. Removing a probe through this
/// type keeps every index in step with the probes.
pub(super) struct PendingTable {
    probes: HashMap<u32, PendingPacket>,
    /// Zero for unlimited.
    limit: usize,
    /// Bounded mode: send ordinal to `(send time, sequence)`.
    order: BTreeMap<u64, (Instant, u32)>,
    /// Bounded mode: sequence to its send ordinal.
    ordinals: HashMap<u32, u64>,
    /// Unbounded mode with a timeout: `(deadline, sequence)` in send order.
    deadlines: VecDeque<(Instant, u32)>,
    high_watermark: usize,
}

impl PendingTable {
    pub(super) fn new(limit: u32) -> Self {
        Self {
            probes: HashMap::new(),
            limit: limit as usize,
            order: BTreeMap::new(),
            ordinals: HashMap::new(),
            deadlines: VecDeque::new(),
            high_watermark: 0,
        }
    }

    fn bounded(&self) -> bool {
        self.limit != 0
    }

    /// Records a probe sent with send ordinal `ordinal` under reply timeout
    /// `timeout` (zero for none) and reports which older probes it displaced.
    pub(super) fn insert(
        &mut self,
        seq: u32,
        probe: PendingPacket,
        ordinal: u64,
        timeout: Duration,
    ) -> Displaced {
        // A reused sequence cannot represent both generations; the older
        // probe is retired rather than silently dropped from loss accounting.
        let reused = self.remove(&seq);
        let mut displaced = Displaced {
            sequence_reused: reused.is_some(),
            imix_payload: reused.and_then(|probe| probe.imix_payload),
            limit_reached: false,
        };
        if self.bounded() {
            if self.probes.len() >= self.limit {
                let (_, (oldest_time, oldest_seq)) =
                    self.order.pop_first().expect("indexed pending probe");
                let oldest = self
                    .probes
                    .remove(&oldest_seq)
                    .expect("indexed pending probe");
                debug_assert_eq!(oldest.send_time, oldest_time);
                self.ordinals.remove(&oldest_seq);
                displaced.limit_reached = true;
                displaced.imix_payload = oldest.imix_payload;
            }
            self.order.insert(ordinal, (probe.send_time, seq));
            self.ordinals.insert(seq, ordinal);
        } else if !timeout.is_zero() {
            self.deadlines.push_back((probe.send_time + timeout, seq));
        }
        self.probes.insert(seq, probe);
        self.high_watermark = self.high_watermark.max(self.probes.len());
        displaced
    }

    /// Removes an answered or retired probe.
    pub(super) fn remove(&mut self, seq: &u32) -> Option<PendingPacket> {
        let probe = self.probes.remove(seq)?;
        if let Some(ordinal) = self.ordinals.remove(seq) {
            self.order.remove(&ordinal).expect("indexed pending probe");
        }
        Some(probe)
    }

    /// Both indexes are in send order. Stop at the first unexpired probe.
    pub(super) fn expire(
        &mut self,
        now: Instant,
        timeout: Duration,
        mut on_expire: impl FnMut(&PendingPacket),
    ) -> Option<Expired> {
        if timeout.is_zero() {
            return None;
        }
        let mut count = 0;
        let mut newest = None;
        if self.bounded() {
            while let Some((_, &(sent, seq))) = self.order.first_key_value() {
                if sent + timeout > now {
                    break;
                }
                let probe = self.remove(&seq).expect("indexed pending probe");
                on_expire(&probe);
                count += 1;
                newest = Some(sent);
            }
        } else {
            while let Some(&(deadline, seq)) = self.deadlines.front() {
                if deadline > now {
                    break;
                }
                self.deadlines.pop_front();
                // Skip answered probes and older generations of a reused sequence.
                if let Some(probe) = self
                    .probes
                    .get(&seq)
                    .filter(|p| p.send_time + timeout == deadline)
                {
                    newest = Some(probe.send_time);
                    on_expire(probe);
                    self.probes.remove(&seq);
                    count += 1;
                }
            }
        }
        newest.map(|newest_sent| Expired { count, newest_sent })
    }

    pub(super) fn get(&self, seq: &u32) -> Option<&PendingPacket> {
        self.probes.get(seq)
    }

    /// For kernel TX timestamps, which correct a probe's T1 after the send.
    #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
    pub(super) fn get_mut(&mut self, seq: &u32) -> Option<&mut PendingPacket> {
        self.probes.get_mut(seq)
    }

    pub(super) fn contains_key(&self, seq: &u32) -> bool {
        self.probes.contains_key(seq)
    }

    pub(super) fn len(&self) -> usize {
        self.probes.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.probes.is_empty()
    }

    /// The most probes held at once during the run.
    pub(super) fn high_watermark(&self) -> usize {
        self.high_watermark
    }
}

#[cfg(test)]
impl PendingTable {
    /// An unlimited table without expiry holding `probes`.
    pub(super) fn from_probes(probes: impl IntoIterator<Item = (u32, PendingPacket)>) -> Self {
        let mut table = Self::new(0);
        for (seq, probe) in probes {
            table.insert_probe(seq, probe);
        }
        table
    }

    /// Inserts into an unlimited table, where the send ordinal is unused.
    pub(super) fn insert_probe(&mut self, seq: u32, probe: PendingPacket) {
        self.insert(seq, probe, 0, Duration::ZERO);
    }

    /// Bounded-mode index sizes, which must always equal `len()`.
    pub(super) fn index_lens(&self) -> (usize, usize) {
        (self.order.len(), self.ordinals.len())
    }

    pub(super) fn deadline_len(&self) -> usize {
        self.deadlines.len()
    }

    /// Sequence number of the oldest probe in bounded mode.
    pub(super) fn oldest_seq(&self) -> Option<u32> {
        self.order.first_key_value().map(|(_, &(_, seq))| seq)
    }

    /// Send ordinal of the newest probe in bounded mode.
    pub(super) fn newest_ordinal(&self) -> Option<u64> {
        self.order.last_key_value().map(|(&ordinal, _)| ordinal)
    }
}

#[cfg(test)]
impl std::ops::Index<&u32> for PendingTable {
    type Output = PendingPacket;

    fn index(&self, seq: &u32) -> &PendingPacket {
        &self.probes[seq]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn probe(send_time: Instant) -> PendingPacket {
        PendingPacket {
            send_time,
            send_timestamp: 0,
            wire_timestamp: 0,
            reply_key: None,
            requested: 1,
            ber_padding: None,
            imix_payload: None,
        }
    }

    #[test]
    fn bounded_table_retires_oldest_and_keeps_indexes_in_step() {
        let start = Instant::now();
        let mut table = PendingTable::new(2);
        assert_eq!(
            table.insert(1, probe(start), 1, SECOND),
            Displaced::default()
        );
        assert_eq!(
            table.insert(2, probe(start), 2, SECOND),
            Displaced::default()
        );
        let displaced = table.insert(3, probe(start), 3, SECOND);
        assert!(displaced.limit_reached && !displaced.sequence_reused);
        assert!(!table.contains_key(&1));
        assert_eq!(table.oldest_seq(), Some(2));
        assert!(table.remove(&2).is_some());
        assert_eq!(table.index_lens(), (table.len(), table.len()));
        // Reusing a live sequence retires its older generation.
        let displaced = table.insert(3, probe(start), 4, SECOND);
        assert!(displaced.sequence_reused && !displaced.limit_reached);
        assert_eq!(table.newest_ordinal(), Some(4));
        assert_eq!(table.index_lens(), (1, 1));
        assert_eq!(table.high_watermark(), 2);
        assert_eq!(
            table.expire(start + SECOND, SECOND, |_| {}),
            Some(Expired {
                count: 1,
                newest_sent: start
            })
        );
        assert!(table.is_empty());
        assert_eq!(table.index_lens(), (0, 0));
    }

    #[test]
    fn unbounded_table_expires_in_send_order_and_skips_answered_probes() {
        let start = Instant::now();
        let mut table = PendingTable::new(0);
        for seq in 0..3 {
            table.insert(
                seq,
                probe(start + Duration::from_millis(u64::from(seq))),
                0,
                SECOND,
            );
        }
        assert!(table.remove(&0).is_some());
        assert_eq!(table.index_lens(), (0, 0));
        assert_eq!(table.deadline_len(), 3);
        assert_eq!(table.expire(start + SECOND, SECOND, |_| {}), None);
        for ms in 1..=2 {
            let sent = start + Duration::from_millis(ms);
            assert_eq!(
                table.expire(sent + SECOND, SECOND, |_| {}),
                Some(Expired {
                    count: 1,
                    newest_sent: sent
                })
            );
        }
        assert!(table.is_empty() && table.deadline_len() == 0);

        // Without a timeout nothing is queued or expired.
        let mut forever = PendingTable::new(0);
        forever.insert(1, probe(start), 0, Duration::ZERO);
        assert_eq!(forever.deadline_len(), 0);
        assert_eq!(
            forever.expire(start + Duration::from_secs(3600), Duration::ZERO, |_| {}),
            None
        );
        assert_eq!(forever.len(), 1);
    }
}
