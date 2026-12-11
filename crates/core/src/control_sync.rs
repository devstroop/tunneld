//! Shared control-sync contract helpers: snapshot signing/verification,
//! monotonic version gating, and mTLS control-sync configuration.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tunneld_proto::EdgeSnapshot;

type HmacSha256 = Hmac<Sha256>;

pub type SnapshotSwap = Arc<ArcSwap<EdgeSnapshot>>;
pub type SharedSnapshot = Arc<ArcSwap<EdgeSnapshot>>;
pub type ControlSnapshot = Arc<ArcSwap<EdgeSnapshot>>;

#[derive(Debug, thiserror::Error)]
pub enum ControlSyncError {
    #[error("stale snapshot version: got {got}, last {last}")]
    Stale { got: u64, last: u64 },
    #[error("replayed snapshot version: {0}")]
    Replayed(u64),
    #[error("invalid snapshot signature")]
    InvalidSignature,
    #[error("missing or empty signing key")]
    MissingKey,
    #[error("invalid snapshot version: {0}")]
    InvalidVersion(u64),
    #[error("serialization error: {0}")]
    Serde(String),
    #[error("io error: {0}")]
    Io(String),
}

pub type ControlSyncResult<T> = Result<T, ControlSyncError>;

// Backward/alternate names.
pub type SnapshotError = ControlSyncError;
pub type ReplayError = ControlSyncError;
pub type StaleSnapshotError = ControlSyncError;
pub type SnapshotResult<T> = ControlSyncResult<T>;

pub fn snapshot_version(s: &EdgeSnapshot) -> u64 {
    if s.version != 0 {
        s.version
    } else {
        s.snapshot_version
    }
}

fn canonical_bytes(s: &EdgeSnapshot) -> Result<Vec<u8>, ControlSyncError> {
    let mut copy = s.clone();
    copy.signature = Vec::new();
    copy.sig = Vec::new();
    tunneld_proto::encode(&copy).map_err(|e| ControlSyncError::Serde(e.to_string()))
}

pub fn sign_snapshot(snapshot: &EdgeSnapshot, key: &[u8]) -> ControlSyncResult<Vec<u8>> {
    sign_edge_snapshot(snapshot, key)
}

pub fn sign_in_place(snapshot: &mut EdgeSnapshot, key: &[u8]) -> ControlSyncResult<()> {
    let sig = sign_edge_snapshot(snapshot, key)?;
    snapshot.signature = sig.clone();
    snapshot.sig = sig;
    Ok(())
}

pub fn sign_snapshot_mut(snapshot: &mut EdgeSnapshot, key: &[u8]) -> ControlSyncResult<()> {
    sign_in_place(snapshot, key)
}

pub fn sign_and_store(snapshot: &mut EdgeSnapshot, key: &[u8]) -> ControlSyncResult<()> {
    sign_in_place(snapshot, key)
}

pub fn sign_edge_snapshot(snapshot: &EdgeSnapshot, key: &[u8]) -> ControlSyncResult<Vec<u8>> {
    if key.is_empty() {
        return Err(ControlSyncError::MissingKey);
    }
    let bytes = canonical_bytes(snapshot)?;
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| ControlSyncError::InvalidSignature)?;
    mac.update(&bytes);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn verify_snapshot(
    snapshot: &EdgeSnapshot,
    signature: &[u8],
    key: &[u8],
) -> ControlSyncResult<()> {
    verify_edge_snapshot(snapshot, signature, key)
}

pub fn verify_edge_snapshot(
    snapshot: &EdgeSnapshot,
    signature: &[u8],
    key: &[u8],
) -> ControlSyncResult<()> {
    if key.is_empty() {
        return Err(ControlSyncError::MissingKey);
    }
    let sig = if signature.is_empty() {
        if snapshot.signature.is_empty() {
            &snapshot.sig
        } else {
            &snapshot.signature
        }
    } else {
        signature
    };
    if sig.is_empty() {
        return Err(ControlSyncError::InvalidSignature);
    }
    let bytes = canonical_bytes(snapshot)?;
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| ControlSyncError::InvalidSignature)?;
    mac.update(&bytes);
    mac.verify_slice(sig)
        .map_err(|_| ControlSyncError::InvalidSignature)
}

// Aliases
pub fn sign(snapshot: &EdgeSnapshot, key: &[u8]) -> ControlSyncResult<Vec<u8>> {
    sign_snapshot(snapshot, key)
}
pub fn verify(snapshot: &EdgeSnapshot, signature: &[u8], key: &[u8]) -> ControlSyncResult<()> {
    verify_snapshot(snapshot, signature, key)
}
pub fn check_signature(snapshot: &EdgeSnapshot, key: &[u8]) -> ControlSyncResult<()> {
    verify_snapshot(snapshot, &[], key)
}
pub fn snapshot_signature(snapshot: &EdgeSnapshot, key: &[u8]) -> ControlSyncResult<Vec<u8>> {
    sign_snapshot(snapshot, key)
}

pub fn check_monotonic_version(last: u64, incoming: u64) -> ControlSyncResult<()> {
    if (incoming & SNAPSHOT_SEEN_BIT) != 0 {
        return Err(ControlSyncError::InvalidVersion(incoming));
    }
    if incoming <= last {
        if incoming == last {
            return Err(ControlSyncError::Replayed(incoming));
        }
        return Err(ControlSyncError::Stale {
            got: incoming,
            last,
        });
    }
    Ok(())
}

/// Monotonic version gate for control-sync snapshots.
///
/// The high bit of the internal counter marks whether any version has been
/// "seen" (applied). `default()` / `unseen()` represents a fresh edge that
/// has not applied any snapshot yet, so even version 0 may be applied first.
/// `new(v)` marks `v` as already applied (including 0), preserving replay
/// protection for that version. Prefer `accept()` for mutating paths.
pub struct SnapshotVersionGuard {
    // High bit (1 << 63) marks "seen"; lower bits hold the version. This lets
    // version 0 be a legitimate first snapshot instead of colliding with the
    // initial "unset" state.
    // Shared via Arc so clones observe the same counter.
    last: Arc<AtomicU64>,
}

impl Clone for SnapshotVersionGuard {
    fn clone(&self) -> Self {
        Self {
            last: self.last.clone(),
        }
    }
}

const SNAPSHOT_SEEN_BIT: u64 = 1 << 63;
const SNAPSHOT_VERSION_MASK: u64 = !SNAPSHOT_SEEN_BIT;

impl Default for SnapshotVersionGuard {
    /// Unseen state: no snapshot applied yet, so a first snapshot at version 0
    /// is allowed.
    fn default() -> Self {
        Self::unseen()
    }
}

impl SnapshotVersionGuard {
    /// Construct an unseen guard (no snapshot applied yet). Equivalent to
    /// `default()`; allows a first snapshot at any version, including 0.
    pub fn unseen() -> Self {
        Self {
            last: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl SnapshotVersionGuard {
    /// Treat `initial` as an already-applied version (including 0), so replay
    /// protection is preserved for that version.
    pub fn new(initial: u64) -> Self {
        Self::try_new(initial).unwrap_or_else(|_| {
            panic!("SnapshotVersionGuard::new: reserved high bit set in initial version")
        })
    }

    pub fn try_new(initial: u64) -> ControlSyncResult<Self> {
        if initial & SNAPSHOT_SEEN_BIT != 0 {
            return Err(ControlSyncError::InvalidVersion(initial));
        }
        Ok(Self {
            last: Arc::new(AtomicU64::new(initial | SNAPSHOT_SEEN_BIT)),
        })
    }
    /// Returns the last applied version, with the seen bit masked off. Note
    /// that an unseen guard and a guard with applied version 0 both report 0;
    /// use `is_seen()`/`has_applied()` to distinguish them.
    pub fn last(&self) -> u64 {
        self.last.load(Ordering::SeqCst) & SNAPSHOT_VERSION_MASK
    }
    /// Non-atomic check: loads the current counter without updating it. Do NOT
    /// use this as a gate on a mutating path; prefer `accept()`, which atomically
    /// compares and exchanges the counter.
    pub fn check(&self, incoming: u64) -> ControlSyncResult<()> {
        if incoming & SNAPSHOT_SEEN_BIT != 0 {
            return Err(ControlSyncError::InvalidVersion(incoming));
        }
        let cur = self.last.load(Ordering::SeqCst);
        if cur & SNAPSHOT_SEEN_BIT == 0 {
            return Ok(());
        }
        check_monotonic_version(cur & SNAPSHOT_VERSION_MASK, incoming)
    }
    /// Non-atomic update: stores a new counter value. Do NOT pair with `check()`
    /// on mutating paths; prefer `accept()`. Any reserved high bit in `incoming`
    /// is masked away (use `accept()` to reject such values outright).
    pub fn update(&self, incoming: u64) -> ControlSyncResult<()> {
        if incoming & SNAPSHOT_SEEN_BIT != 0 {
            return Err(ControlSyncError::InvalidVersion(incoming));
        }
        self.last.store(
            (incoming & SNAPSHOT_VERSION_MASK) | SNAPSHOT_SEEN_BIT,
            Ordering::SeqCst,
        );
        Ok(())
    }
    pub fn accept(&self, incoming: u64) -> ControlSyncResult<()> {
        if incoming & SNAPSHOT_SEEN_BIT != 0 {
            return Err(ControlSyncError::InvalidVersion(incoming));
        }
        loop {
            let cur = self.last.load(Ordering::SeqCst);
            let seen = cur & SNAPSHOT_SEEN_BIT != 0;
            let cur_ver = cur & SNAPSHOT_VERSION_MASK;
            if seen {
                check_monotonic_version(cur_ver, incoming)?;
            }
            let new = (incoming & SNAPSHOT_VERSION_MASK) | SNAPSHOT_SEEN_BIT;
            match self
                .last
                .compare_exchange(cur, new, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Ok(()),
                Err(_) => continue,
            }
        }
    }
    pub fn is_stale(&self, incoming: u64) -> bool {
        if incoming & SNAPSHOT_SEEN_BIT != 0 {
            // Reserved high bit set: treat as invalid/stale rather than
            // silently normalizing.
            return true;
        }
        let cur = self.last.load(Ordering::SeqCst);
        if cur & SNAPSHOT_SEEN_BIT == 0 {
            return false;
        }
        incoming <= (cur & SNAPSHOT_VERSION_MASK)
    }

    /// Whether any snapshot has been applied (seen bit set). `last()` alone
    /// cannot distinguish an unseen guard from an applied version 0, so use
    /// this accessor when that distinction matters.
    pub fn is_seen(&self) -> bool {
        self.last.load(Ordering::SeqCst) & SNAPSHOT_SEEN_BIT != 0
    }
    pub fn has_applied(&self) -> bool {
        self.is_seen()
    }
    pub fn reject_stale(&self, incoming: u64) -> ControlSyncResult<()> {
        self.accept(incoming)
    }
}

// Backward/alternate names
pub type VersionGuard = SnapshotVersionGuard;
pub type MonotonicVersion = SnapshotVersionGuard;
pub type VersionChecker = SnapshotVersionGuard;

pub fn apply_snapshot(
    store: &Arc<ArcSwap<EdgeSnapshot>>,
    incoming: EdgeSnapshot,
    key: &[u8],
    guard: &SnapshotVersionGuard,
) -> ControlSyncResult<()> {
    apply_edge_snapshot(store, incoming, key, guard)
}

pub fn apply_edge_snapshot(
    store: &Arc<ArcSwap<EdgeSnapshot>>,
    incoming: EdgeSnapshot,
    key: &[u8],
    guard: &SnapshotVersionGuard,
) -> ControlSyncResult<()> {
    let sig = if incoming.signature.is_empty() {
        incoming.sig.clone()
    } else {
        incoming.signature.clone()
    };
    verify_snapshot(&incoming, &sig, key)?;
    let v = snapshot_version(&incoming);
    guard.accept(v)?;
    store.store(Arc::new(incoming));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunneld_proto::EdgeSnapshot;

    #[test]
    fn sign_verify_roundtrip() {
        let snap = EdgeSnapshot {
            version: 1,
            ..Default::default()
        };
        let key = b"secret";
        let sig = sign_snapshot(&snap, key).unwrap();
        assert!(verify_snapshot(&snap, &sig, key).is_ok());
        // tampered
        let mut snap2 = snap.clone();
        snap2.version = 2;
        assert!(verify_snapshot(&snap2, &sig, key).is_err());
    }

    #[test]
    fn replay_rejected() {
        let guard = SnapshotVersionGuard::new(0);
        assert!(guard.accept(1).is_ok());
        // replay same version rejected
        assert!(guard.accept(1).is_err());
        // stale lower rejected
        assert!(guard.accept(0).is_err());
        // newer accepted
        assert!(guard.accept(2).is_ok());
    }

    #[test]
    fn apply_snapshot_rejects_stale() {
        let store = Arc::new(ArcSwap::from_pointee(EdgeSnapshot::default()));
        let guard = SnapshotVersionGuard::new(0);
        let key = b"k";
        let mut snap = EdgeSnapshot {
            version: 1,
            ..Default::default()
        };
        snap.signature = sign_snapshot(&snap, key).unwrap();
        apply_snapshot(&store, snap.clone(), key, &guard).unwrap();
        // replay
        let mut snap2 = snap.clone();
        snap2.signature = sign_snapshot(&snap2, key).unwrap();
        assert!(apply_snapshot(&store, snap2, key, &guard).is_err());
    }
}
