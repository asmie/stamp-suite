use crate::ber::Pattern;
pub use crate::session_identity::{SessionAdmission, SessionKey};
use crate::tlv::TimestampMethod;

#[cfg(feature = "control")]
mod inventory;
#[cfg(feature = "control")]
pub use inventory::{SessionPage, SessionPageError, MAX_SESSION_PAGE_SIZE};

use std::{
    collections::{hash_map::Entry, HashMap, HashSet},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Arc, RwLock, TryLockError,
    },
    time::{Duration, Instant},
};

/// Sequence-number classification for replay detection
/// (RFC 10052 §5). A valid HMAC does not rule out replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// Ahead of every sequence number seen so far (the normal case), or the
    /// first packet of the session.
    New,
    /// Behind the high-water mark but not seen before: a late or reordered
    /// packet, which is ordinary on a real network and not an attack signal.
    Reordered,
    /// Already seen: a duplicate or a replay.
    Replay,
    /// So far behind the high-water mark that the window no longer remembers
    /// whether it was seen. Reported separately rather than guessed at.
    OutOfWindow,
}

impl ReplayVerdict {
    pub(crate) fn is_stale(self) -> bool {
        matches!(self, Self::Replay | Self::OutOfWindow)
    }
}

/// Number of sequence numbers below the high-water mark the replay window
/// remembers. 31 rather than 32 so the window bitmap and an "initialized"
/// marker share one `u64` with the high-water mark, keeping the whole check a
/// single compare-and-swap.
pub(crate) const REPLAY_WINDOW: u32 = 31;

/// Bit 31 of the packed low half: set once the session has seen any packet.
/// Without it, the all-zero state would be ambiguous between "nothing seen
/// yet" and "sequence number 0 seen".
const REPLAY_INITIALIZED: u32 = 1 << 31;

/// Mask of the window bitmap proper (bits 0..=30 → offsets 1..=31).
const REPLAY_BITMAP_MASK: u32 = REPLAY_INITIALIZED - 1;

/// Represents a STAMP measurement session.
///
/// A session tracks the session identifier, maintains an atomic counter
/// for generating unique sequence numbers, and tracks packet counters
/// for Direct Measurement and Follow-Up Telemetry TLV support.
pub struct Session {
    /// Unique identifier for this session.
    sess_id: u32,
    /// Immutable across all queued copies and route retries.
    pub(crate) ber_pattern: Pattern,
    /// Atomic counter for generating sequential packet numbers.
    curr_seq: AtomicU32,
    /// Total packets received in this session (for Direct Measurement TLV).
    packets_received: AtomicU32,
    /// Total packets transmitted in this session (for Direct Measurement TLV).
    packets_transmitted: AtomicU32,
    /// Coherent sequence/timestamp/provenance record for Follow-Up Telemetry.
    last_reflection: RwLock<(u32, u64, TimestampMethod)>,
    /// Replay-detection window for *received* sequence numbers
    /// (RFC 10052 §5). Distinct from `curr_seq`,
    /// which is this reflector's own outgoing generator.
    ///
    /// Packed so the whole update is one compare-and-swap:
    /// bits 63..32 hold the highest sequence number seen, bit 31 marks the
    /// session as initialized, and bits 30..0 are a bitmap where bit `n` means
    /// "sequence number `high - (n + 1)` has been seen".
    replay_state: AtomicU64,
    /// Once set, no new acquisitions or sends may use this session.
    retiring: AtomicBool,
    /// Keeps the identity reserved until every in-flight send has finished.
    transmission: RwLock<()>,
}

impl Session {
    /// Creates a new session with the given identifier.
    ///
    /// The sequence number counter is initialized to 0.
    pub fn new(id: u32) -> Session {
        Session {
            sess_id: id,
            ber_pattern: Pattern::Default,
            curr_seq: AtomicU32::new(0),
            packets_received: AtomicU32::new(0),
            packets_transmitted: AtomicU32::new(0),
            last_reflection: RwLock::new((0, 0, TimestampMethod::SwLocal)),
            replay_state: AtomicU64::new(0),
            retiring: AtomicBool::new(false),
            transmission: RwLock::new(()),
        }
    }

    /// Keeps the identity reserved through this send, or returns `None` once
    /// retirement starts. An already guarded send may finish before removal.
    /// Hold it through the send and its counter/telemetry updates.
    pub(crate) fn transmission_guard(&self) -> Option<std::sync::RwLockReadGuard<'_, ()>> {
        if !self.is_active() {
            return None;
        }
        let guard = self.transmission.read().unwrap_or_else(|e| e.into_inner());
        if self.is_active() {
            Some(guard)
        } else {
            None
        }
    }

    fn is_active(&self) -> bool {
        !self.retiring.load(Ordering::Acquire)
    }

    /// Called with the table write lock held; this commitment is irreversible.
    fn begin_retirement(&self) {
        self.retiring.store(true, Ordering::Release);
    }

    /// Wait outside the table lock. New sends already reject this session.
    fn finish_retirement(&self) {
        drop(self.transmission.write().unwrap_or_else(|e| e.into_inner()));
    }

    fn try_finish_retirement(&self) -> bool {
        match self.transmission.try_write() {
            Ok(guard) => {
                drop(guard);
                true
            }
            Err(TryLockError::Poisoned(error)) => {
                drop(error.into_inner());
                true
            }
            Err(TryLockError::WouldBlock) => false,
        }
    }

    /// Classifies and records `seq` (RFC 10052 §5).
    /// The caller decides whether to drop it; reordering and sender restarts can
    /// also produce non-New verdicts.
    ///
    /// Wrapping differences below 2^31 count as ahead; larger differences count
    /// as behind. Compare-and-swap retries prevent lost concurrent updates.
    pub(crate) fn check_replay(&self, seq: u32) -> ReplayVerdict {
        loop {
            let packed = self.replay_state.load(Ordering::Relaxed);
            let (verdict, next) = Self::replay_step(packed, seq);
            let Some(next) = next else {
                return verdict;
            };
            if self
                .replay_state
                .compare_exchange_weak(packed, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return verdict;
            }
        }
    }

    /// Classifies `seq` without advancing the replay window.
    /// The default pipeline classifies verified packets before response assembly
    /// and commits them afterward.
    pub fn classify_replay(&self, seq: u32) -> ReplayVerdict {
        Self::replay_step(self.replay_state.load(Ordering::Relaxed), seq).0
    }

    /// Record a verified packet after reply assembly on the default path.
    pub fn commit_replay(&self, seq: u32) {
        self.check_replay(seq);
    }

    /// One classification step against a packed window state: the verdict for
    /// `seq`, and the successor state when recording it would change anything
    /// (`None` for replays and out-of-window packets, which never update).
    fn replay_step(packed: u64, seq: u32) -> (ReplayVerdict, Option<u64>) {
        let low = packed as u32;

        if low & REPLAY_INITIALIZED == 0 {
            // First packet on this session.
            return (
                ReplayVerdict::New,
                Some(((seq as u64) << 32) | u64::from(REPLAY_INITIALIZED)),
            );
        }

        let high = (packed >> 32) as u32;
        let bitmap = low & REPLAY_BITMAP_MASK;

        if seq == high {
            // The high-water mark itself, seen a second time.
            return (ReplayVerdict::Replay, None);
        }

        let ahead = seq.wrapping_sub(high);
        if ahead < 1 << 31 {
            // Advancing: every remembered offset moves further back by
            // `ahead`, and the old high-water mark becomes offset
            // `ahead` (bit `ahead - 1`) if the window still reaches it.
            let shifted = if ahead >= 32 {
                0
            } else {
                (bitmap << ahead) & REPLAY_BITMAP_MASK
            };
            let old_high_bit = if ahead <= REPLAY_WINDOW {
                1u32 << (ahead - 1)
            } else {
                0
            };
            let next_low = REPLAY_INITIALIZED | shifted | old_high_bit;
            (
                ReplayVerdict::New,
                Some(((seq as u64) << 32) | u64::from(next_low)),
            )
        } else {
            let behind = high.wrapping_sub(seq);
            if behind > REPLAY_WINDOW {
                return (ReplayVerdict::OutOfWindow, None);
            }
            let bit = 1u32 << (behind - 1);
            if bitmap & bit != 0 {
                return (ReplayVerdict::Replay, None);
            }
            let next_low = REPLAY_INITIALIZED | bitmap | bit;
            (
                ReplayVerdict::Reordered,
                Some(((high as u64) << 32) | u64::from(next_low)),
            )
        }
    }

    /// Returns the session identifier.
    pub fn get_id(&self) -> u32 {
        self.sess_id
    }

    /// Generates and returns the next sequence number for this session.
    ///
    /// This method is thread-safe and atomically increments the counter.
    pub fn generate_sequence_number(&self) -> u32 {
        self.curr_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns the next sequence number without consuming it. A stateful
    /// reflector consumes it only after a successful send, so failed sends
    /// leave no gap (RFC 8762 §4.3.1 counts transmitted packets). Callers
    /// must be the session's only sender.
    pub fn peek_sequence_number(&self) -> u32 {
        self.curr_seq.load(Ordering::Relaxed)
    }

    /// Records a received packet for this session.
    pub fn record_received(&self) {
        self.packets_received.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a transmitted packet for this session.
    pub fn record_transmitted(&self) {
        self.packets_transmitted.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the total count of received packets.
    pub fn get_received_count(&self) -> u32 {
        self.packets_received.load(Ordering::Relaxed)
    }

    /// Returns the total count of transmitted packets.
    pub fn get_transmitted_count(&self) -> u32 {
        self.packets_transmitted.load(Ordering::Relaxed)
    }

    /// Records a software-generated transmit timestamp for the new reflection.
    pub fn record_reflection(&self, seq: u32, timestamp: u64) {
        *self
            .last_reflection
            .write()
            .unwrap_or_else(|e| e.into_inner()) = (seq, timestamp, TimestampMethod::SwLocal);
    }

    /// Returns a consistent sequence/timestamp snapshot.
    pub fn get_last_reflection(&self) -> (u32, u64) {
        let (seq, timestamp, _) = self.get_last_reflection_with_method();
        (seq, timestamp)
    }

    /// Returns the timestamp and the method that actually produced it together.
    pub fn get_last_reflection_with_method(&self) -> (u32, u64, TimestampMethod) {
        *self
            .last_reflection
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    /// Applies a software timestamp correction (compatibility helper).
    pub fn correct_reflection_timestamp(&self, seq: u32, timestamp: u64) -> bool {
        self.correct_reflection_timestamp_with_method(seq, timestamp, TimestampMethod::SwLocal)
    }

    /// Corrects only the matching reflection, atomically updating its timestamp
    /// and provenance. A later software report cannot downgrade a hardware one.
    pub fn correct_reflection_timestamp_with_method(
        &self,
        seq: u32,
        timestamp: u64,
        method: TimestampMethod,
    ) -> bool {
        let mut record = self
            .last_reflection
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if record.0 != seq
            || (record.2 == TimestampMethod::HwAssist && method != TimestampMethod::HwAssist)
        {
            return false;
        }
        *record = (seq, timestamp, method);
        true
    }
}

/// Entry in the session manager tracking a session and its activity.
struct SessionEntry {
    /// The session for this client.
    session: Arc<Session>,
    /// Last use, in nanoseconds since the manager's `epoch`. Atomic so the
    /// per-packet refresh needs only the table's read lock.
    last_active: AtomicU64,
    #[cfg(feature = "control")]
    inventory_id: u64,
}

impl SessionEntry {
    /// Concurrent table readers can complete timestamp writes out of order.
    /// Keep the latest sample so a delayed refresh cannot cause early expiry.
    fn refresh_activity(&self, now_ns: u64) {
        self.last_active.fetch_max(now_ns, Ordering::Relaxed);
    }

    /// Commit under exclusive table access, serializing with activity refresh.
    fn begin_retirement(&mut self) -> Arc<Session> {
        self.session.begin_retirement();
        Arc::clone(&self.session)
    }
}

/// Maintains independent state for each complete STAMP session identity.
pub struct SessionManager {
    #[cfg(test)]
    pub(crate) admission_checks: AtomicUsize,
    #[cfg(test)]
    pub(crate) acquisitions: AtomicUsize,
    /// Map from complete identity to runtime state.
    sessions: RwLock<HashMap<SessionKey, SessionEntry>>,
    // Enabled once, before the control server accepts requests. Known-session
    // refreshes never touch this index. Lock order: sessions, then inventory.
    #[cfg(feature = "control")]
    inventory: RwLock<Option<inventory::InventoryIndex>>,
    #[cfg(feature = "control")]
    inventory_enabled: AtomicBool,
    admission: SessionAdmission,
    provisioned: Provisioning,
    /// Counter for generating unique session IDs.
    next_session_id: AtomicU32,
    /// Optional timeout after which inactive sessions may be cleaned up.
    session_timeout: Option<Duration>,
    /// Maximum number of sessions to prevent unbounded growth; 0 means
    /// unlimited. Runtime-adjustable via the control plane.
    max_sessions: AtomicUsize,
    /// When true, new identities are rejected; existing sessions continue.
    /// Changes are serialized with session creation by the table write lock.
    draining: AtomicBool,
    /// Suppresses repeated capacity warnings while the table is full.
    /// Cleared by `cleanup_stale_sessions` when capacity becomes available.
    saturated: AtomicBool,
    /// Reference point for `SessionEntry::last_active`.
    epoch: Instant,
}

/// Static session policy survives runtime session expiry. A permissive
/// reflector uses the fallback for every dynamically learned identity.
#[derive(Default)]
pub(crate) struct Provisioning {
    pub(crate) sessions: HashMap<SessionKey, Pattern>,
    pub(crate) fallback: Pattern,
}

impl Provisioning {
    fn pattern(&self, key: &SessionKey) -> &Pattern {
        self.sessions.get(key).unwrap_or(&self.fallback)
    }
}

/// One immutable provisioning decision, bound to its manager and full identity.
/// Consuming it still checks the current cap/drain state under the table lock.
/// It neither allocates nor pins a runtime session and is not an authentication
/// credential: the receiver must validate the packet before calling `acquire`.
pub(crate) struct SessionAdmissionPermit<'a> {
    manager: &'a SessionManager,
    key: SessionKey,
}

impl<'a> SessionAdmissionPermit<'a> {
    pub(crate) fn ber_pattern(&self) -> &'a Pattern {
        self.manager.provisioned.pattern(&self.key)
    }

    pub(crate) fn acquire(self) -> Option<Arc<Session>> {
        self.manager
            .get_or_create_admitted(self.key, None)
            .map(|(session, _)| session)
    }

    /// Claim a validated sequence under the table lock. A stale request can
    /// still require a Type 12 ordering reply, but cannot extend the session.
    pub(crate) fn acquire_with_replay(self, seq: u32) -> Option<(Arc<Session>, ReplayVerdict)> {
        self.manager.get_or_create_admitted(self.key, Some(seq))
    }
}

impl SessionManager {
    /// Creates a new session manager with an optional timeout and session limit.
    ///
    /// If `session_timeout` is `Some`, sessions that have been inactive
    /// for longer than the timeout may be cleaned up via `cleanup_stale_sessions()`.
    /// If `max_sessions` is `Some`, new sessions will be rejected once the limit is reached.
    pub fn new(session_timeout: Option<Duration>, max_sessions: Option<usize>) -> Self {
        Self::with_admission(
            session_timeout,
            max_sessions,
            SessionAdmission::Permissive,
            HashSet::new(),
        )
    }

    pub fn with_admission(
        session_timeout: Option<Duration>,
        max_sessions: Option<usize>,
        admission: SessionAdmission,
        provisioned: HashSet<SessionKey>,
    ) -> Self {
        let sessions = provisioned
            .into_iter()
            .map(|key| (key, Pattern::Default))
            .collect();
        Self::with_provisioning(
            session_timeout,
            max_sessions,
            admission,
            Provisioning {
                sessions,
                ..Default::default()
            },
        )
    }

    pub(crate) fn with_provisioning(
        session_timeout: Option<Duration>,
        max_sessions: Option<usize>,
        admission: SessionAdmission,
        provisioned: Provisioning,
    ) -> Self {
        SessionManager {
            #[cfg(test)]
            admission_checks: AtomicUsize::new(0),
            #[cfg(test)]
            acquisitions: AtomicUsize::new(0),
            admission,
            provisioned,
            sessions: RwLock::new(HashMap::new()),
            #[cfg(feature = "control")]
            inventory: RwLock::new(None),
            #[cfg(feature = "control")]
            inventory_enabled: AtomicBool::new(false),
            next_session_id: AtomicU32::new(0),
            session_timeout,
            max_sessions: AtomicUsize::new(max_sessions.unwrap_or(0)),
            draining: AtomicBool::new(false),
            saturated: AtomicBool::new(false),
            epoch: Instant::now(),
        }
    }

    /// Admission is independent of runtime state: expiry never removes provisioning.
    pub fn admits(&self, key: &SessionKey) -> bool {
        #[cfg(test)]
        self.admission_checks.fetch_add(1, Ordering::Relaxed);
        self.admission == SessionAdmission::Permissive
            || self.provisioned.sessions.contains_key(key)
    }

    /// Check immutable provisioning once without touching the runtime table.
    /// The permit cannot be transferred to another manager or session key.
    pub(crate) fn admit(&self, key: SessionKey) -> Option<SessionAdmissionPermit<'_>> {
        self.admits(&key)
            .then_some(SessionAdmissionPermit { manager: self, key })
    }

    pub fn admission(&self) -> SessionAdmission {
        self.admission
    }

    pub fn provisioned_count(&self) -> usize {
        self.provisioned.sessions.len()
    }

    /// Expire exactly one matching runtime entry, refusing an ambiguous client.
    /// The optional internal session ID is the ID returned by the control API.
    pub fn expire_matching(
        &self,
        client: SocketAddr,
        session_id: Option<u32>,
    ) -> Result<bool, &'static str> {
        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let mut matches = sessions.iter().filter(|(key, entry)| {
            key.client == client && session_id.is_none_or(|id| entry.session.get_id() == id)
        });
        let key = matches.next().map(|(key, _)| *key);
        if matches.next().is_some() {
            return Err("multiple sessions for client; specify session_id");
        }
        let Some(key) = key else {
            return Ok(false);
        };
        let session = sessions.get_mut(&key).unwrap().begin_retirement();
        drop(sessions);
        // The session is retiring from here on. If the cleanup worker removes
        // it first, it is still gone, so report the expiry either way.
        self.finish_removal(key, session);
        Ok(true)
    }

    fn finish_removal(&self, key: SessionKey, expected: Arc<Session>) -> bool {
        expected.finish_retirement();
        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let removed = match sessions.entry(key) {
            Entry::Occupied(entry) if Arc::ptr_eq(&entry.get().session, &expected) => {
                #[cfg(feature = "control")]
                self.remove_inventory_entry(entry.get().inventory_id);
                entry.remove();
                true
            }
            _ => false,
        };
        if removed {
            self.note_table_shrunk(sessions.len());
        }
        drop(sessions);
        removed
    }

    /// Returns true when a new entry must not be stored: the table is at
    /// its cap (logs the one-shot saturation warning) or the reflector is
    /// draining.
    fn reject_new_entry(&self, current_len: usize, client: SocketAddr) -> bool {
        let cap = self.max_sessions.load(Ordering::Relaxed);
        if cap != 0 && current_len >= cap {
            self.note_saturated(cap, client);
            return true;
        }
        self.draining.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    /// Removes the session for `client`. Returns true if it existed.
    pub fn expire_session(&self, client: impl Into<SessionKey>) -> bool {
        let client = client.into();
        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = sessions.get_mut(&client) else {
            return false;
        };
        let session = entry.begin_retirement();
        drop(sessions);
        self.finish_removal(client, session)
    }

    /// Enables or disables drain mode (see `draining`).
    pub fn set_draining(&self, draining: bool) {
        let _sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        self.draining.store(draining, Ordering::Relaxed);
    }

    /// True while drain mode is active.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    /// Sets the session-table cap; 0 means unlimited. Existing entries are
    /// never evicted by a smaller cap; only new admission is restricted.
    pub fn set_max_sessions(&self, cap: usize) {
        let _sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        self.max_sessions.store(cap, Ordering::Relaxed);
        self.saturated.store(false, Ordering::Relaxed);
    }

    fn note_table_shrunk(&self, len: usize) {
        let cap = self.max_sessions.load(Ordering::Relaxed);
        if cap == 0 || len < cap {
            self.saturated.store(false, Ordering::Relaxed);
        }
        #[cfg(feature = "metrics")]
        crate::metrics::reflector_metrics::set_active_sessions(len);
    }

    /// Current session-table cap; 0 means unlimited.
    #[must_use]
    pub fn max_sessions(&self) -> usize {
        self.max_sessions.load(Ordering::Relaxed)
    }

    /// Logs the "session table at cap" warning at most once per saturation
    /// episode. Per-client rejections are logged at debug to avoid a
    /// flood-driven log-amplification DoS.
    fn note_saturated(&self, max: usize, client: SocketAddr) {
        if !self.saturated.swap(true, Ordering::Relaxed) {
            log::warn!(
                "Session table reached its cap ({max}); new sessions are rejected \
                 until entries expire or the cap increases. Existing sessions continue."
            );
        }
        log::debug!("Session limit reached, rejecting new client {client}");
    }

    #[cfg(test)]
    /// Generates and returns the next sequence number for a client's session.
    ///
    /// Creates a new session if one doesn't exist for the client, and
    /// refreshes the session's last-active time.
    pub fn generate_sequence_number(&self, client: impl Into<SessionKey>) -> Option<u32> {
        self.get_session_and_seq(client).map(|(seq, _session)| seq)
    }

    /// Look up or create a session without advancing its sequence.
    /// Provisioning, capacity, drain or pending retirement returns None without creating
    /// state or consuming an internal session ID.
    pub fn get_or_create_session(&self, client: impl Into<SessionKey>) -> Option<Arc<Session>> {
        self.admit(client.into())?.acquire()
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn last_active(&self, entry: &SessionEntry) -> Instant {
        self.epoch + Duration::from_nanos(entry.last_active.load(Ordering::Relaxed))
    }

    fn get_or_create_admitted(
        &self,
        client: SessionKey,
        sequence: Option<u32>,
    ) -> Option<(Arc<Session>, ReplayVerdict)> {
        #[cfg(test)]
        self.acquisitions.fetch_add(1, Ordering::Relaxed);
        let existing = |entry: &SessionEntry| {
            if !entry.session.is_active() {
                return None;
            }
            let verdict =
                sequence.map_or(ReplayVerdict::New, |seq| entry.session.check_replay(seq));
            if !verdict.is_stale() {
                entry.refresh_activity(self.now_ns());
            }
            Some((Arc::clone(&entry.session), verdict))
        };
        // Known sessions need only the read lock.
        {
            let sessions = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = sessions.get(&client) {
                return existing(entry);
            }
        }
        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let count = sessions.len();
        match sessions.entry(client) {
            // Created by another thread between the two locks.
            Entry::Occupied(occupied) => existing(occupied.get()),
            Entry::Vacant(vacant) => {
                if self.reject_new_entry(count, client.client) {
                    return None;
                }
                #[cfg(feature = "control")]
                let inventory_id = self.insert_inventory_entry(client)?;
                let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
                let session = Arc::new(Session {
                    ber_pattern: self.provisioned.pattern(&client).clone(),
                    ..Session::new(session_id)
                });
                // Initialize before publishing so concurrent first packets
                // cannot both claim the same sequence.
                if let Some(seq) = sequence {
                    session.check_replay(seq);
                }
                vacant.insert(SessionEntry {
                    session: Arc::clone(&session),
                    last_active: AtomicU64::new(self.now_ns()),
                    #[cfg(feature = "control")]
                    inventory_id,
                });
                log::debug!("Created new session {} for client {}", session_id, client);

                #[cfg(feature = "metrics")]
                {
                    crate::metrics::reflector_metrics::record_session_created();
                    crate::metrics::reflector_metrics::set_active_sessions(count + 1);
                }

                Some((session, ReplayVerdict::New))
            }
        }
    }

    /// Returns the session for a client only if it already exists, without
    /// creating one or refreshing its activity time. Retiring entries return
    /// `None` while their identities remain reserved in the table.
    pub fn get_session(&self, client: impl Into<SessionKey>) -> Option<Arc<Session>> {
        let client = client.into();
        let sessions = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        sessions
            .get(&client)
            .filter(|entry| entry.session.is_active())
            .map(|e| Arc::clone(&e.session))
    }

    #[cfg(test)]
    /// Gets the session for a client and generates the next sequence number.
    ///
    /// Returns both the sequence number and an Arc to the session, allowing the
    /// caller to access session state (e.g., packet counters for Direct Measurement TLV).
    /// Creates a new session if one doesn't exist for the client.
    /// Returns `None` if new-session admission is denied or concurrent expiry
    /// retires the acquired session before sequence allocation.
    pub fn get_session_and_seq(
        &self,
        client: impl Into<SessionKey>,
    ) -> Option<(u32, Arc<Session>)> {
        let session = self.get_or_create_session(client)?;
        let active = session.transmission_guard()?;
        let seq = session.generate_sequence_number();
        drop(active);
        Some((seq, session))
    }

    /// Removes sessions that have been inactive longer than the timeout.
    ///
    /// Returns the number of entries this call removed. Retiring identities
    /// remain reserved until in-flight sends finish; those identities reject
    /// new acquisitions, while unrelated table operations may proceed.
    /// Does nothing if no timeout was configured.
    pub fn cleanup_stale_sessions(&self) -> usize {
        let timeout = match self.session_timeout {
            Some(t) => t,
            None => return 0,
        };

        // Most periodic scans find only live entries. Let known identities
        // continue refreshing activity during that scan instead of excluding
        // every reader. A positive result is only a hint: activity may change
        // before the exclusive pass, which must recheck every entry.
        {
            let sessions = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if !sessions
                .values()
                .any(|entry| now.saturating_duration_since(self.last_active(entry)) >= timeout)
            {
                return 0;
            }
        }

        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let before_count = sessions.len();
        let mut retired = Vec::new();
        let mut pending = Vec::new();
        #[cfg(feature = "control")]
        let mut retired_inventory_ids = Vec::new();
        #[cfg(feature = "control")]
        let mut inventory = self
            .inventory_enabled
            .load(Ordering::Acquire)
            .then(|| self.inventory.write().unwrap_or_else(|e| e.into_inner()));
        // Keep ordinary sparse expiry on the direct-removal path. Limit the
        // work already paid if this scan turns out to require a bulk rebuild.
        #[cfg(feature = "control")]
        let inline_inventory_removals = (before_count / 64).max(1);
        sessions.retain(|addr, entry| {
            if now.saturating_duration_since(self.last_active(entry)) < timeout {
                return true;
            }
            let session = entry.begin_retirement();
            if session.try_finish_retirement() {
                #[cfg(feature = "control")]
                if let Some(index) = inventory.as_mut().and_then(|guard| guard.as_mut()) {
                    if retired.len() < inline_inventory_removals {
                        index.entries.remove(&entry.inventory_id);
                    } else {
                        retired_inventory_ids.push(entry.inventory_id);
                    }
                }
                retired.push(session);
                log::debug!("Removing stale session for client {}", addr);
                false
            } else {
                // Keep the key and capacity reserved, but let unrelated table
                // operations proceed while its active send finishes.
                pending.push((*addr, session));
                true
            }
        });
        let mut removed = before_count - sessions.len();
        #[cfg(feature = "control")]
        let retired_inventory = match inventory.as_mut().and_then(|guard| guard.as_mut()) {
            Some(index) if !retired_inventory_ids.is_empty() => {
                index.remove_expired(&retired_inventory_ids, removed, &sessions)
            }
            _ => None,
        };
        if removed > 0 {
            self.note_table_shrunk(sessions.len());
        }
        #[cfg(feature = "control")]
        drop(inventory);
        drop(sessions);
        #[cfg(feature = "control")]
        {
            drop(retired_inventory);
            drop(retired_inventory_ids);
        }
        for (key, session) in pending {
            removed += usize::from(self.finish_removal(key, session));
        }
        drop(retired);
        if removed > 0 {
            log::info!("Cleaned up {} stale sessions", removed);
        }
        removed
    }

    /// Returns the number of table entries, including retiring identities whose
    /// capacity remains reserved until in-flight sends finish.
    pub fn session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn session_summaries_by_key(&self) -> Vec<(SessionKey, u32, u32)> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(key, entry)| {
                (
                    *key,
                    entry.session.get_received_count(),
                    entry.session.get_transmitted_count(),
                )
            })
            .collect()
    }

    /// Returns an extended summary of all sessions for SNMP reporting.
    pub fn session_summaries_extended(&self) -> Vec<SessionSummary> {
        let sessions = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        sessions
            .iter()
            .map(|(addr, entry)| self.summarize(*addr, entry))
            .collect()
    }

    fn summarize(&self, key: SessionKey, entry: &SessionEntry) -> SessionSummary {
        SessionSummary {
            key,
            client_addr: key.client,
            session_id: entry.session.get_id(),
            packets_received: entry.session.get_received_count(),
            packets_transmitted: entry.session.get_transmitted_count(),
            last_reflected_seq: entry.session.get_last_reflection().0,
            last_active: self.last_active(entry),
        }
    }
}

/// Extended session summary for SNMP reporting.
pub struct SessionSummary {
    pub key: SessionKey,
    /// Client address (IP:port).
    pub client_addr: SocketAddr,
    /// Session identifier.
    pub session_id: u32,
    /// Total packets received.
    pub packets_received: u32,
    /// Total packets transmitted.
    pub packets_transmitted: u32,
    /// Last reflected sequence number.
    pub last_reflected_seq: u32,
    /// Timestamp of last activity.
    pub last_active: Instant,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod benchmarks;
