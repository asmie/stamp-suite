//! Per-packet HMAC key selection.

use super::*;

/// Resolves a single scope from `ctx.hmac_key_set`, including its default.
/// Uses `ctx.hmac_key` only when no keyset is configured.
pub(super) fn resolve_hmac_keys<'a>(
    ctx: &ProcessingContext<'a>,
    ssid: u16,
) -> Option<KeyCandidates<'a>> {
    if let Some(set) = ctx.hmac_key_set {
        return set.candidates(ssid);
    }
    ctx.hmac_key.map(KeyCandidates::from)
}
