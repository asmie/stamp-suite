//! Immutable HMAC key snapshots. Writers serialize read-modify-publish
//! operations, while a packet borrows one generation without locking.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use arc_swap::{ArcSwapOption, Guard};
use hmac::Mac;
use zeroize::Zeroizing;

use super::{constant_time_compare, HmacKey, HmacKeySet, KeyLoadError};

#[derive(Clone)]
pub(super) struct PreviousKey {
    key: HmacKey,
    expires_at: Instant,
}

/// The only keys eligible for one SSID at the time of lookup.
#[derive(Clone, Copy)]
pub struct KeyCandidates<'a> {
    pub active: &'a HmacKey,
    pub previous: Option<&'a HmacKey>,
}

impl<'a> From<&'a HmacKey> for KeyCandidates<'a> {
    fn from(active: &'a HmacKey) -> Self {
        Self {
            active,
            previous: None,
        }
    }
}

impl<'a> KeyCandidates<'a> {
    /// Try the active key first. Only a miss can cost a second verification.
    pub(crate) fn matching(self, mut verify: impl FnMut(&HmacKey) -> bool) -> Option<&'a HmacKey> {
        if verify(self.active) {
            Some(self.active)
        } else {
            self.previous.filter(|key| verify(key))
        }
    }
}

impl HmacKey {
    // Reloading the same file creates a fresh Arc. Compare the effective
    // keyed states without retaining raw keys or a persistent fingerprint.
    fn same_key(&self, other: &Self) -> bool {
        const LABEL: &[u8] = b"stamp-suite/key-rotation/v1";
        if Arc::ptr_eq(&self.0, &other.0) {
            return true;
        }
        let tag = |key: &Self| {
            let mut mac = key.0.keyed.clone();
            mac.update(LABEL);
            Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()))
        };
        let left = tag(self);
        let right = tag(other);
        constant_time_compare(&*left, &*right)
    }
}

impl HmacKeySet {
    pub(super) fn exact(&self, scope: Option<u16>) -> Option<&HmacKey> {
        match scope {
            Some(ssid) => self.per_ssid.get(&ssid),
            None => self.default.as_ref(),
        }
    }

    /// Resolve scope once. A dedicated key excludes both default generations.
    /// The common single-key path needs no clock read or key clone.
    #[must_use]
    pub fn candidates(&self, ssid: u16) -> Option<KeyCandidates<'_>> {
        self.candidates_with_clock(ssid, Instant::now)
    }

    fn candidates_with_clock(
        &self,
        ssid: u16,
        now: impl FnOnce() -> Instant,
    ) -> Option<KeyCandidates<'_>> {
        let (scope, active) = match self.per_ssid.get(&ssid) {
            Some(key) => (Some(ssid), key),
            None => (None, self.default.as_ref()?),
        };
        if self.previous.is_empty() {
            return Some(KeyCandidates {
                active,
                previous: None,
            });
        }
        let previous = self
            .previous
            .get(&scope)
            .filter(|old| now() < old.expires_at)
            .map(|old| &old.key);
        Some(KeyCandidates { active, previous })
    }

    fn predecessor(
        &self,
        scope: Option<u16>,
        next: &HmacKey,
        now: Instant,
        expires_at: Instant,
    ) -> Option<PreviousKey> {
        let active = self.exact(scope)?;
        if active.same_key(next) {
            // A no-op reload cannot restart the overlap timer.
            return self
                .previous
                .get(&scope)
                .filter(|old| now < old.expires_at)
                .cloned();
        }
        Some(PreviousKey {
            key: active.clone(),
            expires_at,
        })
    }
}

/// A missing keyset means unconfigured. Deleting the last key publishes
/// an empty set so authenticated packets still fail closed.
#[derive(Default)]
pub struct HmacKeyStore {
    current: ArcSwapOption<HmacKeySet>,
    writer: Mutex<()>,
}

impl HmacKeyStore {
    #[must_use]
    pub fn new(keys: Option<HmacKeySet>) -> Self {
        Self {
            current: ArcSwapOption::from(keys.map(Arc::new)),
            writer: Mutex::new(()),
        }
    }

    /// Borrow one coherent snapshot for a synchronous packet or control read.
    #[must_use]
    pub fn snapshot(&self) -> Guard<Option<Arc<HmacKeySet>>> {
        self.current.load()
    }

    /// Publish an entire validated source. Missing scopes are revoked
    /// immediately. Only the current snapshot may supply previous keys.
    ///
    /// # Errors
    /// Leaves the snapshot untouched if the overlap deadline overflows.
    pub fn replace(&self, mut next: HmacKeySet, overlap: Duration) -> Result<(), KeyLoadError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        next.previous.clear();
        if !overlap.is_zero() {
            let now = Instant::now();
            let expires_at = now
                .checked_add(overlap)
                .ok_or(KeyLoadError::OverlapOverflow)?;
            if let Some(current) = self.snapshot().as_deref() {
                let scopes = next
                    .default
                    .iter()
                    .map(|key| (None, key))
                    .chain(next.per_ssid.iter().map(|(&ssid, key)| (Some(ssid), key)));
                for (scope, key) in scopes {
                    if let Some(old) = current.predecessor(scope, key, now, expires_at) {
                        next.previous.insert(scope, old);
                    }
                }
            }
        }
        self.current.store(Some(Arc::new(next)));
        Ok(())
    }

    /// Replace a single dedicated key (`Some(ssid)`) or the default (`None`).
    /// Zero overlap immediately revokes the previous generation.
    ///
    /// # Errors
    /// Leaves the snapshot untouched if the overlap deadline overflows.
    pub fn set(
        &self,
        scope: Option<u16>,
        key: HmacKey,
        overlap: Duration,
    ) -> Result<(), KeyLoadError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = self.snapshot().as_deref().cloned().unwrap_or_default();
        let now = Instant::now();
        next.previous.retain(|_, old| now < old.expires_at);
        let previous = if overlap.is_zero() {
            None
        } else {
            let expires_at = now
                .checked_add(overlap)
                .ok_or(KeyLoadError::OverlapOverflow)?;
            next.predecessor(scope, &key, now, expires_at)
        };
        match scope {
            Some(ssid) => next.insert(ssid, key),
            None => next.set_default(key),
        }
        if let Some(old) = previous {
            next.previous.insert(scope, old);
        }
        self.current.store(Some(Arc::new(next)));
        Ok(())
    }

    /// Revoke both generations of one scope without affecting other scopes.
    pub fn remove(&self, scope: Option<u16>) -> bool {
        self.edit_if(
            |keys| keys.exact(scope).is_some(),
            |next| {
                match scope {
                    Some(ssid) => next.remove_ssid(ssid),
                    None => next.clear_default(),
                };
            },
        )
    }

    /// End one overlap early without requiring the active key again.
    pub fn revoke_previous(&self, scope: Option<u16>) -> bool {
        self.edit_if(
            |keys| keys.previous.contains_key(&scope),
            |next| {
                next.previous.remove(&scope);
            },
        )
    }

    /// Release expired key handles. Lookup enforces deadlines independently
    /// of maintenance, even for snapshots borrowed before the expiry.
    pub fn prune_expired(&self) {
        self.prune_at(Instant::now());
    }

    fn prune_at(&self, now: Instant) {
        self.edit_if(
            |keys| keys.previous.values().any(|old| now >= old.expires_at),
            |next| next.previous.retain(|_, old| now < old.expires_at),
        );
    }

    // Avoid copying the active SSID table for absent keys and idle cleanup.
    fn edit_if(
        &self,
        needed: impl FnOnce(&HmacKeySet) -> bool,
        edit: impl FnOnce(&mut HmacKeySet),
    ) -> bool {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        let Some(keys) = current.as_deref().filter(|keys| needed(keys)) else {
            return false;
        };
        let mut next = keys.clone();
        edit(&mut next);
        self.current.store(Some(Arc::new(next)));
        true
    }
}

#[cfg(test)]
mod tests;
