//! HMAC cryptographic operations for STAMP packet authentication.
//!
//! HMAC-SHA256 computation and verification for
//! authenticated STAMP packets as defined in RFC 8762.

use std::{collections::HashMap, fs, path::Path};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

mod rotation;
pub use rotation::{HmacKeyStore, KeyCandidates};

type HmacSha256 = Hmac<Sha256>;

/// Minimum key length in bytes for HMAC operations.
pub(crate) const MIN_KEY_LENGTH: usize = 16;

/// HMAC output length (truncated to 16 bytes per RFC 8762).
pub(crate) const HMAC_OUTPUT_LENGTH: usize = 16;

/// Errors that can occur during HMAC operations.
#[derive(Error, Debug)]
pub enum HmacError {
    /// The provided key is too short.
    #[error("Key length {0} is less than minimum required {MIN_KEY_LENGTH} bytes")]
    KeyTooShort(usize),

    /// Invalid hexadecimal string.
    #[error("Invalid hex string: {0}")]
    InvalidHex(#[from] hex::FromHexError),

    /// A key file, token file or key directory could not be read.
    #[error("{0}")]
    Io(#[from] std::io::Error),

    /// Key file or directory has insecure (group/other-accessible) permissions.
    #[error(
        "Key path {path} has insecure permissions (mode {mode:04o}): {detail}. \
         Refusing to use it — restrict it to the owner (key files: chmod 0400; \
         key directory: chmod 0700, or 0750 if group read is required)"
    )]
    InsecurePermissions {
        /// The offending path.
        path: String,
        /// The file mode (low 9 bits).
        mode: u32,
        /// Human-readable description of what is wrong.
        detail: &'static str,
    },
}

/// Opens a secret file and rejects group/other access on Unix.
///
/// Checks the opened descriptor to avoid a check/read race. Symlinks are allowed
/// when their targets have owner-only permissions, supporting secret mounts.
fn open_owner_only_file(path: &Path, detail: &'static str) -> Result<fs::File, HmacError> {
    let file = fs::File::open(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = file.metadata()?;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(HmacError::InsecurePermissions {
                path: path.display().to_string(),
                mode: mode & 0o777,
                detail,
            });
        }
    }

    #[cfg(not(unix))]
    let _ = detail;

    Ok(file)
}

/// The configured HMAC key sources: `--hmac-key` (or `STAMP_HMAC_KEY`),
/// `--hmac-key-file` and the reflector-only `--hmac-key-dir`.
#[derive(Clone, Copy, Default)]
pub struct KeySource<'a> {
    pub hex: Option<&'a str>,
    pub file: Option<&'a Path>,
    pub dir: Option<&'a Path>,
}

impl std::fmt::Debug for KeySource<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySource")
            .field("hex", &self.hex.map(|_| "<redacted>"))
            .field("file", &self.file)
            .field("dir", &self.dir)
            .finish()
    }
}

/// A configured key source that could not be loaded.
#[derive(Error, Debug)]
pub enum KeyLoadError {
    #[error("--hmac-key: {0}")]
    Inline(#[source] HmacError),
    #[error("--hmac-key-file {}: {source}", path.display())]
    File {
        path: std::path::PathBuf,
        #[source]
        source: HmacError,
    },
    #[error("--hmac-key-dir {}: {source}", path.display())]
    Dir {
        path: std::path::PathBuf,
        #[source]
        source: HmacError,
    },
    #[error("--hmac-key-dir {} contains no usable keys", path.display())]
    EmptyDir { path: std::path::PathBuf },
    #[error("HMAC key overlap exceeds the monotonic clock range")]
    OverlapOverflow,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoadMode {
    Startup,
    Reload,
}

impl KeySource<'_> {
    /// Whether any source, including a key directory, is configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.hex.is_some() || self.file.is_some() || self.dir.is_some()
    }

    /// Loads the single key from `--hmac-key` or `--hmac-key-file`, in that
    /// order. A key directory is ignored here.
    ///
    /// # Errors
    /// Fails when the configured source cannot be read or parsed.
    pub fn load_key(&self) -> Result<Option<HmacKey>, KeyLoadError> {
        if let Some(hex) = self.hex {
            return HmacKey::from_hex(hex)
                .map(Some)
                .map_err(KeyLoadError::Inline);
        }
        if let Some(path) = self.file {
            return HmacKey::from_file(path)
                .map(Some)
                .map_err(|source| KeyLoadError::File {
                    path: path.to_path_buf(),
                    source,
                });
        }
        Ok(None)
    }

    /// Loads a keyset: per-SSID keys from the directory when one is
    /// configured, otherwise the single key as the default.
    ///
    /// # Errors
    /// Fails when the configured source cannot be read or parsed, or when
    /// the directory holds no usable keys.
    pub fn load_key_set(&self) -> Result<Option<HmacKeySet>, KeyLoadError> {
        self.load_set(LoadMode::Startup)
    }

    pub(crate) fn reload_key_set(&self) -> Result<Option<HmacKeySet>, KeyLoadError> {
        self.load_set(LoadMode::Reload)
    }

    fn load_set(&self, mode: LoadMode) -> Result<Option<HmacKeySet>, KeyLoadError> {
        let Some(dir) = self.dir else {
            return Ok(self.load_key()?.map(HmacKeySet::with_default));
        };
        let set = HmacKeySet::read_dir(dir, mode).map_err(|source| KeyLoadError::Dir {
            path: dir.to_path_buf(),
            source,
        })?;
        if set.is_empty() {
            return Err(KeyLoadError::EmptyDir {
                path: dir.to_path_buf(),
            });
        }
        Ok(Some(set))
    }
}

/// Reads a bearer-token file with the same descriptor-based permission checks
/// as [`HmacKey::from_file`] (see "Security and failures" in
/// `doc/control-plane.md`). Returns the token without surrounding whitespace.
/// An empty or whitespace-only file is an error: no client could send that
/// token, so the API would refuse every request without saying why.
pub fn read_token_file(path: &Path) -> Result<String, HmacError> {
    use std::io::Read;

    let mut file = open_owner_only_file(path, "token file is accessible by group or other")?;
    let mut token = String::new();
    file.read_to_string(&mut token)?;
    let token = token.trim();
    if token.is_empty() {
        return Err(HmacError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "token file is empty",
        )));
    }
    Ok(token.to_string())
}

/// HMAC key for STAMP authentication.
///
/// Holds the keyed HMAC-SHA256 state rather than the key bytes: the inner
/// and outer key pads are absorbed once, and each message clones that state
/// instead of recomputing them. Cloning an `HmacKey` shares the state; the
/// last owner wipes it.
#[derive(Clone)]
pub struct HmacKey(std::sync::Arc<KeyState>);

struct KeyState {
    keyed: HmacSha256,
    len: usize,
}

impl Drop for KeyState {
    fn drop(&mut self) {
        // hmac 0.13 does not wipe its state, so overwrite it in place.
        let size = std::mem::size_of::<HmacSha256>();
        let state = std::ptr::addr_of_mut!(self.keyed).cast::<u8>();
        for offset in 0..size {
            // SAFETY: `state` points to `size` bytes owned by `self.keyed`.
            // HMAC-SHA256 state is plain integers and byte arrays, for which
            // all-zero is a valid value, and it owns no heap memory, so the
            // field's own drop after this is sound.
            unsafe { std::ptr::write_volatile(state.add(offset), 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Incremental STAMP HMAC without a concatenated input allocation.
pub(crate) struct HmacSigner(HmacSha256);
impl HmacSigner {
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    pub(crate) fn finish(self) -> [u8; HMAC_OUTPUT_LENGTH] {
        let full = self.0.finalize().into_bytes();
        let mut truncated = [0; HMAC_OUTPUT_LENGTH];
        truncated.copy_from_slice(&full[..HMAC_OUTPUT_LENGTH]);
        truncated
    }
}

impl HmacKey {
    /// Creates a key from raw bytes. The bytes are wiped once the keyed
    /// state is built, or on rejection.
    ///
    /// # Errors
    /// Returns `HmacError::KeyTooShort` for fewer than 16 bytes.
    pub fn new(key: Vec<u8>) -> Result<Self, HmacError> {
        let mut key = zeroize::Zeroizing::new(key);
        if key.len() < MIN_KEY_LENGTH {
            return Err(HmacError::KeyTooShort(key.len()));
        }
        let keyed = HmacSha256::new_from_slice(&key).expect("HMAC takes a key of any length");
        let len = key.len();
        key.zeroize();
        Ok(Self(std::sync::Arc::new(KeyState { keyed, len })))
    }

    /// Decodes a hexadecimal key.
    ///
    /// # Errors
    /// Returns `HmacError::InvalidHex` for invalid hex or `HmacError::KeyTooShort`
    /// for fewer than 16 decoded bytes.
    pub fn from_hex(hex_str: &str) -> Result<Self, HmacError> {
        let key = hex::decode(hex_str)?;
        Self::new(key)
    }

    /// Reads a key as hex text if decoding succeeds, otherwise as raw bytes.
    ///
    /// On Unix, checks the opened descriptor and rejects any group/other access
    /// bits (`0o077`). Symlinks are allowed; the target's permissions are checked.
    ///
    /// # Errors
    /// Returns `HmacError::Io` on read failure,
    /// `HmacError::InsecurePermissions` for group/other access (Unix), or
    /// `HmacError::KeyTooShort` for fewer than 16 key bytes.
    pub fn from_file(path: &Path) -> Result<Self, HmacError> {
        use std::io::Read;

        let mut file = open_owner_only_file(path, "key file is accessible by group or other")?;

        // Size the buffer up front so read_to_end does not reallocate and
        // leave unwiped copies of the key in freed memory.
        let capacity = file
            .metadata()
            .map_or(0, |m| usize::try_from(m.len()).unwrap_or(0))
            .saturating_add(1);
        let mut raw_bytes = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
        file.read_to_end(&mut raw_bytes)?;

        if let Ok(content) = std::str::from_utf8(&raw_bytes) {
            if let Ok(key) = Self::from_hex(content.trim()) {
                return Ok(key);
            }
        }
        Self::new(std::mem::take(&mut *raw_bytes))
    }

    /// Computes HMAC-SHA256 over `data`, truncated to 16 bytes.
    #[must_use]
    pub fn compute(&self, data: &[u8]) -> [u8; HMAC_OUTPUT_LENGTH] {
        self.compute_parts([data])
    }

    pub(crate) fn signer(&self) -> HmacSigner {
        HmacSigner(self.0.keyed.clone())
    }

    pub(crate) fn compute_parts<'a>(
        &self,
        parts: impl IntoIterator<Item = &'a [u8]>,
    ) -> [u8; HMAC_OUTPUT_LENGTH] {
        let mut signer = self.signer();
        for part in parts {
            signer.update(part);
        }
        signer.finish()
    }

    pub(crate) fn verify_parts<'a>(
        &self,
        parts: impl IntoIterator<Item = &'a [u8]>,
        expected: &[u8; HMAC_OUTPUT_LENGTH],
    ) -> bool {
        constant_time_compare(&self.compute_parts(parts), expected)
    }

    /// Checks `data` against `expected` using a constant-time HMAC comparison.
    #[must_use]
    pub fn verify(&self, data: &[u8], expected: &[u8; HMAC_OUTPUT_LENGTH]) -> bool {
        let computed = self.compute(data);
        // Constant-time comparison to prevent timing attacks
        constant_time_compare(&computed, expected)
    }

    /// Returns the key length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len
    }

    /// Returns true if the key is empty (should never happen after construction).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }
}

/// Per-SSID HMAC keys (SSID as in RFC 8972 §3) with an optional default.
///
/// `for_ssid` checks the per-SSID entry, then the default, then returns `None`.
/// Single-key configurations populate only the default, serving every SSID.
#[derive(Clone, Default)]
pub struct HmacKeySet {
    default: Option<HmacKey>,
    per_ssid: HashMap<u16, HmacKey>,
    // Only rotating scopes need additional storage. None is the default.
    previous: HashMap<Option<u16>, rotation::PreviousKey>,
}

impl HmacKeySet {
    /// Creates an empty key set (no keys at all). Callers should add a
    /// default and/or per-SSID entries before use.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps a single key as the default. Used when the operator passes
    /// `--hmac-key` / `--hmac-key-file` and no `--hmac-key-dir`.
    #[must_use]
    pub fn with_default(key: HmacKey) -> Self {
        Self {
            default: Some(key),
            ..Self::default()
        }
    }

    /// Inserts (or replaces) the per-SSID key for `ssid`.
    pub fn insert(&mut self, ssid: u16, key: HmacKey) {
        self.previous.remove(&Some(ssid));
        self.per_ssid.insert(ssid, key);
    }

    /// Sets the fallback key used when no per-SSID entry matches.
    pub fn set_default(&mut self, key: HmacKey) {
        self.previous.remove(&None);
        self.default = Some(key);
    }

    /// Removes the per-SSID key. Returns true if a key was present.
    /// Both generations are wiped when their last owners drop them.
    pub fn remove_ssid(&mut self, ssid: u16) -> bool {
        self.previous.remove(&Some(ssid));
        self.per_ssid.remove(&ssid).is_some()
    }

    /// Removes the default (fallback) key. Returns true if one was set.
    pub fn clear_default(&mut self) -> bool {
        self.previous.remove(&None);
        self.default.take().is_some()
    }

    /// Returns true if a default (fallback) key is configured.
    #[must_use]
    pub fn has_default(&self) -> bool {
        self.default.is_some()
    }

    /// Lists the SSIDs with dedicated keys (order unspecified).
    /// Key bytes are deliberately not exposed.
    #[must_use]
    pub fn ssids(&self) -> Vec<u16> {
        self.per_ssid.keys().copied().collect()
    }

    pub(crate) fn ssid_count(&self) -> usize {
        self.per_ssid.len()
    }

    /// Returns true when no keys are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.default.is_none() && self.per_ssid.is_empty()
    }

    /// Returns the key to use for the given SSID, falling back to the
    /// default if no per-SSID entry exists.
    #[must_use]
    pub fn for_ssid(&self, ssid: u16) -> Option<&HmacKey> {
        self.per_ssid.get(&ssid).or(self.default.as_ref())
    }

    /// Loads per-SSID keys from regular files in `dir`.
    /// File stems are hexadecimal SSIDs after stripping `.key` or `.bin`;
    /// `default.key` supplies the fallback. Contents follow [`HmacKey::from_file`].
    /// Invalid key files are logged and skipped.
    ///
    /// # Errors
    /// Returns `HmacError::Io` if the directory cannot be listed, or
    /// `HmacError::InsecurePermissions` if group/other can write it (Unix).
    pub fn from_dir(dir: &Path) -> Result<Self, HmacError> {
        Self::read_dir(dir, LoadMode::Startup)
    }

    fn read_dir(dir: &Path, mode: LoadMode) -> Result<Self, HmacError> {
        // The directory may be group-readable (the recommended layout is
        // `0750 root:stamp`), but it must not be group/other *writable*, or an
        // attacker could drop in or replace per-SSID key files.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(dir)?;
            let mode = metadata.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(HmacError::InsecurePermissions {
                    path: dir.display().to_string(),
                    mode: mode & 0o777,
                    detail: "key directory is writable by group or other",
                });
            }
        }

        let entries = fs::read_dir(dir)?;
        let mut set = HmacKeySet::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let scope = if stem.eq_ignore_ascii_case("default") {
                None
            } else if let Ok(ssid) = u16::from_str_radix(stem, 16) {
                Some(ssid)
            } else {
                log::warn!(
                    "Skipping unrecognized HMAC key filename {:?}",
                    path.display()
                );
                continue;
            };
            // A broken symlink or invalid replacement must not silently
            // remove an SSID and enable fallback to the default on reload.
            if mode == LoadMode::Reload {
                if !path.metadata()?.is_file() || set.exact(scope).is_some() {
                    return Err(HmacError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("duplicate or non-regular HMAC key file {}", path.display()),
                    )));
                }
            } else if !path.is_file() {
                continue;
            }
            let key = match HmacKey::from_file(&path) {
                Ok(k) => k,
                Err(e) if mode == LoadMode::Reload => return Err(e),
                Err(e) => {
                    log::warn!("Skipping HMAC key file {:?}: {}", path.display(), e);
                    continue;
                }
            };
            match scope {
                Some(ssid) => set.insert(ssid, key),
                None => set.set_default(key),
            }
        }
        Ok(set)
    }
}

/// Compare byte slices in constant time using subtle.
fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Extracts the authenticated portion of a packet (data before the HMAC field).
#[inline]
fn authenticated_data(packet_bytes: &[u8], hmac_offset: usize) -> &[u8] {
    if hmac_offset <= packet_bytes.len() {
        &packet_bytes[..hmac_offset]
    } else {
        packet_bytes
    }
}

/// Computes a 16-byte HMAC over bytes before `hmac_offset`, capped at the buffer length.
#[must_use]
pub fn compute_packet_hmac(
    key: &HmacKey,
    packet_bytes: &[u8],
    hmac_offset: usize,
) -> [u8; HMAC_OUTPUT_LENGTH] {
    key.compute(authenticated_data(packet_bytes, hmac_offset))
}

#[cfg(test)]
thread_local! {
    pub(crate) static PACKET_HMAC_VERIFICATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Verifies `expected` over bytes before `hmac_offset`, capped at the buffer length.
#[must_use]
pub(crate) fn verify_packet_hmac(
    key: &HmacKey,
    packet_bytes: &[u8],
    hmac_offset: usize,
    expected: &[u8; HMAC_OUTPUT_LENGTH],
) -> bool {
    #[cfg(test)]
    PACKET_HMAC_VERIFICATIONS.with(|count| count.set(count.get() + 1));
    key.verify(authenticated_data(packet_bytes, hmac_offset), expected)
}

#[cfg(test)]
mod tests {
    proptest::proptest! {
        #[test]
        fn incremental_hmac_matches_contiguous_input(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096),
            chunk in 1usize..128,
        ) {
            let key = HmacKey::new(vec![0xAB; 32]).unwrap();
            let expected = key.compute(&bytes);
            proptest::prop_assert_eq!(key.compute_parts(bytes.chunks(chunk)), expected);
            proptest::prop_assert!(key.verify_parts(bytes.chunks(chunk), &expected));
            let mut bad = expected;
            bad[0] ^= 1;
            proptest::prop_assert!(!key.verify_parts(bytes.chunks(chunk), &bad));
        }
    }

    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_case_1_truncated_to_128_bits() {
        // RFC 4231 §4.2, independent known answer (also used by the
        // Python wire oracle). Exercise the production signer and verifier.
        let key = HmacKey::new(vec![0x0b; 20]).unwrap();
        let expected: [u8; 16] = hex::decode("b0344c61d8db38535ca8afceaf0bf12b")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(key.compute(b"Hi There"), expected);
        assert!(key.verify(b"Hi There", &expected));
    }

    #[test]
    fn test_keyset_remove_and_introspect() {
        let mut set = HmacKeySet::new();
        assert!(!set.has_default());
        assert!(set.ssids().is_empty());

        set.insert(42, HmacKey::new(vec![0xAA; 32]).unwrap());
        set.insert(7, HmacKey::new(vec![0xBB; 32]).unwrap());
        set.set_default(HmacKey::new(vec![0xCC; 32]).unwrap());

        let mut ssids = set.ssids();
        ssids.sort_unstable();
        assert_eq!(ssids, vec![7, 42]);
        assert!(set.has_default());

        assert!(set.remove_ssid(42));
        assert!(!set.remove_ssid(42), "second remove returns false");
        assert!(set.for_ssid(42).is_some(), "falls back to default key");
        assert!(set.clear_default());
        assert!(set.for_ssid(42).is_none(), "no default, no per-SSID key");
    }

    #[test]
    fn test_hmac_deterministic() {
        let key = HmacKey::new(vec![0u8; 32]).unwrap();
        let data = b"test data";

        let hmac1 = key.compute(data);
        let hmac2 = key.compute(data);

        assert_eq!(hmac1, hmac2);
    }

    #[test]
    fn test_verify_correct_key() {
        let key = HmacKey::new(vec![0xab; 32]).unwrap();
        let data = b"important message";

        let hmac = key.compute(data);
        assert!(key.verify(data, &hmac));
    }

    #[test]
    fn test_verify_wrong_key() {
        let key1 = HmacKey::new(vec![0xab; 32]).unwrap();
        let key2 = HmacKey::new(vec![0xcd; 32]).unwrap();
        let data = b"important message";

        let hmac = key1.compute(data);
        assert!(!key2.verify(data, &hmac));
    }

    #[test]
    fn test_verify_wrong_data() {
        let key = HmacKey::new(vec![0xab; 32]).unwrap();
        let data1 = b"message one";
        let data2 = b"message two";

        let hmac = key.compute(data1);
        assert!(!key.verify(data2, &hmac));
    }

    #[test]
    fn test_key_from_hex() {
        let hex_key = "0123456789abcdef0123456789abcdef";
        let key = HmacKey::from_hex(hex_key).unwrap();

        assert_eq!(key.len(), 16);
    }

    #[test]
    fn test_key_from_hex_uppercase() {
        let hex_key = "0123456789ABCDEF0123456789ABCDEF";
        let key = HmacKey::from_hex(hex_key).unwrap();

        assert_eq!(key.len(), 16);
    }

    #[test]
    fn test_key_from_hex_invalid() {
        let invalid_hex = "not_valid_hex!";
        let result = HmacKey::from_hex(invalid_hex);

        assert!(matches!(result, Err(HmacError::InvalidHex(_))));
    }

    #[test]
    fn test_key_minimum_length() {
        // 15 bytes should fail
        let result = HmacKey::new(vec![0u8; 15]);
        assert!(matches!(result, Err(HmacError::KeyTooShort(15))));

        // 16 bytes should succeed
        let result = HmacKey::new(vec![0u8; 16]);
        assert!(result.is_ok());

        // Hex key too short (14 hex chars = 7 bytes)
        let result = HmacKey::from_hex("0123456789abcd");
        assert!(matches!(result, Err(HmacError::KeyTooShort(7))));
    }

    #[test]
    fn test_verify_packet_hmac() {
        let key = HmacKey::new(vec![0xab; 32]).unwrap();
        let packet = vec![0u8; 112];

        let hmac = compute_packet_hmac(&key, &packet, 96);
        assert!(verify_packet_hmac(&key, &packet, 96, &hmac));
    }

    #[test]
    fn test_constant_time_compare() {
        // Checks results, not timing resistance; that needs separate analysis.
        let a = [1, 2, 3, 4];
        let b = [1, 2, 3, 4];
        let c = [1, 2, 3, 5]; // Different at last byte
        let d = [1, 2, 3]; // Different length
        let e = [5, 2, 3, 4]; // Different at first byte

        assert!(constant_time_compare(&a, &b));
        assert!(!constant_time_compare(&a, &c));
        assert!(!constant_time_compare(&a, &d));
        assert!(!constant_time_compare(&a, &e));
        assert!(!constant_time_compare(&[], &[1]));
        assert!(constant_time_compare(&[], &[]));
    }

    #[test]
    fn test_different_inputs_different_hmacs() {
        let key = HmacKey::new(vec![0xab; 32]).unwrap();

        let hmac1 = key.compute(b"data1");
        let hmac2 = key.compute(b"data2");

        assert_ne!(hmac1, hmac2);
    }

    #[test]
    fn test_key_len() {
        let key = HmacKey::new(vec![0u8; 32]).unwrap();
        assert_eq!(key.len(), 32);
        assert!(!key.is_empty());
    }

    // -----------------------------------------------------------------------
    // HmacKeySet: per-SSID HMAC keys.

    #[test]
    fn test_keyset_empty_returns_none() {
        let set = HmacKeySet::new();
        assert!(set.is_empty());
        assert!(set.for_ssid(0).is_none());
        assert!(set.for_ssid(1234).is_none());
    }

    #[test]
    fn test_keyset_default_only_returns_default_for_all_ssids() {
        let set = HmacKeySet::with_default(HmacKey::new(vec![0xAA; 16]).unwrap());
        assert!(!set.is_empty());
        let k1 = set.for_ssid(0).expect("default returned for SSID 0");
        let k2 = set
            .for_ssid(0xFFFF)
            .expect("default returned for SSID 0xFFFF");
        // Same bytes, same key.
        assert_eq!(k1.compute(b"x"), k2.compute(b"x"));
    }

    #[test]
    fn test_keyset_per_ssid_overrides_default() {
        let mut set = HmacKeySet::with_default(HmacKey::new(vec![0xAA; 16]).unwrap());
        set.insert(42, HmacKey::new(vec![0xBB; 16]).unwrap());

        // SSID 42 → BB key; SSID 0 → AA default.
        let k_default = set.for_ssid(0).unwrap().compute(b"x");
        let k_42 = set.for_ssid(42).unwrap().compute(b"x");
        let k_99 = set.for_ssid(99).unwrap().compute(b"x");
        assert_ne!(k_default, k_42, "per-SSID key must differ from default");
        assert_eq!(k_default, k_99, "fallback to default for unknown SSID");
    }

    #[test]
    fn test_keyset_unknown_ssid_falls_back_to_default() {
        let mut set = HmacKeySet::new();
        set.insert(7, HmacKey::new(vec![0xCC; 16]).unwrap());

        // No default → unknown SSIDs return None.
        assert!(set.for_ssid(0).is_none());
        assert!(set.for_ssid(99).is_none());
        assert!(set.for_ssid(7).is_some());

        // Add default → unknown SSIDs now resolve.
        set.set_default(HmacKey::new(vec![0xDD; 16]).unwrap());
        assert!(set.for_ssid(0).is_some());
        assert!(set.for_ssid(99).is_some());
    }

    /// Test helper: write `content` to `dir/name` with owner-only (0600)
    /// permissions on Unix so `HmacKey::from_file`'s permission check accepts it.
    fn write_key_file(dir: &Path, name: &str, content: &str) -> std::path::PathBuf {
        use std::io::Write;
        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn test_keyset_from_dir_round_trip() {
        let dir = tempfile::tempdir().expect("create tempdir");

        // Write three keys: one default + two per-SSID (owner-only perms).
        write_key_file(
            dir.path(),
            "default.key",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        write_key_file(dir.path(), "002a.key", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); // SSID 42
        write_key_file(dir.path(), "ffff.key", "cccccccccccccccccccccccccccccccc"); // SSID 65535
                                                                                    // Unparseable file: must be skipped, not fatal.
        write_key_file(dir.path(), "notes.txt", "this is a comment file");

        let set = HmacKeySet::from_dir(dir.path()).expect("load");
        assert!(set.for_ssid(42).is_some());
        assert!(set.for_ssid(0xFFFF).is_some());
        assert!(set.for_ssid(0).is_some(), "default key resolves SSID 0");
        // Per-SSID and default must differ.
        let default_digest = set.for_ssid(0).unwrap().compute(b"x");
        let ssid42_digest = set.for_ssid(42).unwrap().compute(b"x");
        assert_ne!(default_digest, ssid42_digest);
    }

    #[cfg(unix)]
    #[test]
    fn test_from_file_accepts_owner_only_key() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let path = write_key_file(dir.path(), "k.key", "00112233445566778899aabbccddeeff");
        assert!(HmacKey::from_file(&path).is_ok(), "0600 key must load");
    }

    #[cfg(unix)]
    #[test]
    fn test_from_file_rejects_group_or_other_accessible_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("create tempdir");
        let path = write_key_file(dir.path(), "k.key", "00112233445566778899aabbccddeeff");

        // Group-readable (0640) must be rejected, not merely warned.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            matches!(
                HmacKey::from_file(&path),
                Err(HmacError::InsecurePermissions { .. })
            ),
            "group-readable key file must be rejected"
        );

        // World-readable (0604) likewise.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o604)).unwrap();
        assert!(matches!(
            HmacKey::from_file(&path),
            Err(HmacError::InsecurePermissions { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_read_token_file_accepts_owner_only_token() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let path = write_key_file(dir.path(), "token", "s3cret-bearer-token\n");
        let token = read_token_file(&path).expect("0600 token must load");
        assert_eq!(token, "s3cret-bearer-token");
    }

    #[cfg(unix)]
    #[test]
    fn test_read_token_file_rejects_an_empty_token() {
        let dir = tempfile::tempdir().expect("create tempdir");
        for contents in ["", "\n", "  \t\r\n"] {
            let path = write_key_file(dir.path(), "token", contents);
            let error = read_token_file(&path).expect_err("empty token must be refused");
            assert!(error.to_string().contains("empty"), "{contents:?}: {error}");
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_read_token_file_rejects_group_or_other_accessible_token() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("create tempdir");
        let path = write_key_file(dir.path(), "token", "s3cret-bearer-token");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            matches!(
                read_token_file(&path),
                Err(HmacError::InsecurePermissions { .. })
            ),
            "group-readable token file must be rejected"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o604)).unwrap();
        assert!(matches!(
            read_token_file(&path),
            Err(HmacError::InsecurePermissions { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_from_dir_rejects_group_or_other_writable_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("create tempdir");
        write_key_file(
            dir.path(),
            "default.key",
            "00112233445566778899aabbccddeeff",
        );

        // Group-writable directory → key injection risk → rejected.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let result = HmacKeySet::from_dir(dir.path());
        // Restore a sane mode so the tempdir can be cleaned up.
        let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700));
        assert!(
            matches!(result, Err(HmacError::InsecurePermissions { .. })),
            "group/other-writable key dir must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_from_dir_allows_group_readable_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("create tempdir");
        write_key_file(
            dir.path(),
            "default.key",
            "00112233445566778899aabbccddeeff",
        );

        // Group-readable but not writable (0750, the recommended layout) is OK.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let result = HmacKeySet::from_dir(dir.path());
        let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700));
        assert!(result.is_ok(), "0750 key dir must be accepted");
    }
}
