// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Deterministic commit crash-point registry mirroring and extending RustFS's
//! `crates/ecstore/src/crash_inject.rs`.
//!
//! Arming a [`CrashPoint`] for a given `(point, key)` (optionally scoped to a
//! specific drive index or multi-drive crash count) causes the simulated
//! storage commit sequence to abort immediately **without rollback** and drop
//! un-fsynced page-cache state on the affected drive(s), testing the
//! "old-or-new-never-mixed" durability invariant.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Named crash windows inside RustFS's erasure-coded commit, delete, heal,
/// multipart, and data-movement sequences.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CrashPoint {
    /// After data shard rename into destination, before `xl.meta.bkp` is written (pre-commit).
    RenameAfterDataRename,
    /// After `xl.meta.bkp` is durable, immediately before atomic `xl.meta` commit rename (pre-commit).
    RenameAfterBackupBeforeMetaCommit,
    /// After `xl.meta` commit rename lands, before final `fsync_dir` durability barrier (post-commit).
    RenameAfterMetaCommit,
    /// After replacement `xl.meta` is staged in `.rustfs.sys/tmp`, before commit rename (pre-commit).
    MetaWriteAfterTmpBeforeRename,
    /// Multipart commit: after parts are staged and locked, before `rename_data` commit (pre-commit).
    MultipartBeforeCommitRename,
    /// Multipart commit: after `rename_data` succeeds, before stale part cleanup (post-commit).
    MultipartAfterCommitBeforeCleanup,
    /// Delete commit: after delete marker is staged in tmp, before `xl.meta` commit rename (pre-commit).
    DeleteBeforeMetaRename,
    /// Delete commit: after delete marker `xl.meta` rename, before `fsync_dir` durability barrier.
    DeleteAfterMetaRenameBeforeFsync,
    /// Heal write: after repaired shard is staged, before atomic `xl.meta` heal rename.
    HealAfterShardWriteBeforeMetaRename,
    /// Data movement (decommission/rebalance): after destination commit, before source cleanup.
    DecommissionAfterDestCommitBeforeSourceDelete,
    /// Scanner usage publication: after staging usage JSON, before atomic rename into `.rustfs.sys`.
    UsagePublishBeforeRename,
    /// ILM tier transition: after remote tier upload succeeds, before local stub `xl.meta` fsync.
    IlmTierBeforeStubFsync,
    /// ILM delete of tiered object: after local version removal, before remote tier free-version GC.
    IlmDeleteBeforeRemoteFree,
    /// Heal write: after repaired shard write, before healed `xl.meta` fsync.
    HealWriteBeforeMetaFsync,
    /// Replication backlog: after queueing failed replica intent in memory, before MRF journal fsync.
    ReplBacklogBeforeFsync,
}

impl CrashPoint {
    /// Return the ten object, multipart, heal, and movement crash points in canonical order for exhaustive matrix testing.
    pub const ALL: [CrashPoint; 10] = [
        CrashPoint::RenameAfterDataRename,
        CrashPoint::RenameAfterBackupBeforeMetaCommit,
        CrashPoint::RenameAfterMetaCommit,
        CrashPoint::MetaWriteAfterTmpBeforeRename,
        CrashPoint::MultipartBeforeCommitRename,
        CrashPoint::MultipartAfterCommitBeforeCleanup,
        CrashPoint::DeleteBeforeMetaRename,
        CrashPoint::DeleteAfterMetaRenameBeforeFsync,
        CrashPoint::HealAfterShardWriteBeforeMetaRename,
        CrashPoint::DecommissionAfterDestCommitBeforeSourceDelete,
    ];

    /// Return the 5 scanner/ILM/heal/replication background maintenance crash points.
    pub const SCANNER_ALL: [CrashPoint; 5] = [
        CrashPoint::UsagePublishBeforeRename,
        CrashPoint::IlmTierBeforeStubFsync,
        CrashPoint::IlmDeleteBeforeRemoteFree,
        CrashPoint::HealWriteBeforeMetaFsync,
        CrashPoint::ReplBacklogBeforeFsync,
    ];
}

#[derive(Debug, Default)]
struct CrashRegistryInner {
    /// Generic `(point, key) -> remaining_fires` (fires on the first `remaining_fires` drives).
    keyed: BTreeMap<(CrashPoint, String), usize>,
    /// Drive-targeted `(point, key, drive_slot) -> remaining_fires`.
    drive_scoped: BTreeMap<(CrashPoint, String, usize), usize>,
}

/// Keyed crash-point registry shared by a simulated cluster.
#[derive(Clone, Debug, Default)]
pub struct CrashRegistry {
    inner: Arc<Mutex<CrashRegistryInner>>,
}

impl CrashRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Arm a one-shot crash at `(point, key)`.
    pub fn arm(&self, point: CrashPoint, key: impl Into<String>) {
        self.arm_count(point, key, 1);
    }

    /// Arm a crash at `(point, key)` that fires on `count` distinct drives/attempts
    /// (enabling simultaneous multi-drive power-loss testing).
    pub fn arm_count(&self, point: CrashPoint, key: impl Into<String>, count: usize) {
        if count == 0 {
            return;
        }
        let mut guard = self.inner.lock().expect("CrashRegistry lock poisoned");
        *guard.keyed.entry((point, key.into())).or_insert(0) += count;
    }

    /// Arm a one-shot crash targeting a specific drive index for `(point, key)`.
    pub fn arm_on_drive(&self, point: CrashPoint, key: impl Into<String>, drive_idx: usize) {
        let mut guard = self.inner.lock().expect("CrashRegistry lock poisoned");
        *guard
            .drive_scoped
            .entry((point, key.into(), drive_idx))
            .or_insert(0) += 1;
    }

    /// Check and consume an armed crash point for `(point, key)`.
    pub fn take_if_armed(&self, point: CrashPoint, key: &str) -> bool {
        let mut guard = self.inner.lock().expect("CrashRegistry lock poisoned");
        Self::consume_keyed(&mut guard, point, key)
    }

    /// Check and consume either a drive-targeted arm or a generic arm for `(point, key)`.
    pub fn take_if_armed_for_drive(&self, point: CrashPoint, key: &str, drive_idx: usize) -> bool {
        let mut guard = self.inner.lock().expect("CrashRegistry lock poisoned");
        let scoped_key = (point, key.to_string(), drive_idx);
        if let Some(rem) = guard.drive_scoped.get_mut(&scoped_key)
            && *rem > 0
        {
            *rem -= 1;
            if *rem == 0 {
                guard.drive_scoped.remove(&scoped_key);
            }
            return true;
        }
        Self::consume_keyed(&mut guard, point, key)
    }

    fn consume_keyed(guard: &mut CrashRegistryInner, point: CrashPoint, key: &str) -> bool {
        let k = (point, key.to_string());
        if let Some(rem) = guard.keyed.get_mut(&k)
            && *rem > 0
        {
            *rem -= 1;
            if *rem == 0 {
                guard.keyed.remove(&k);
            }
            return true;
        }
        false
    }

    /// Disarm all crash points.
    pub fn clear(&self) {
        let mut guard = self.inner.lock().expect("CrashRegistry lock poisoned");
        guard.keyed.clear();
        guard.drive_scoped.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_drive_and_scoped_crash_arms_fire_exact_count() {
        let reg = CrashRegistry::new();
        reg.arm_count(CrashPoint::RenameAfterMetaCommit, "b/k", 2);
        assert!(reg.take_if_armed(CrashPoint::RenameAfterMetaCommit, "b/k"));
        assert!(reg.take_if_armed(CrashPoint::RenameAfterMetaCommit, "b/k"));
        assert!(!reg.take_if_armed(CrashPoint::RenameAfterMetaCommit, "b/k"));

        reg.arm_on_drive(CrashPoint::DeleteAfterMetaRenameBeforeFsync, "b/k", 3);
        assert!(!reg.take_if_armed_for_drive(
            CrashPoint::DeleteAfterMetaRenameBeforeFsync,
            "b/k",
            1
        ));
        assert!(reg.take_if_armed_for_drive(
            CrashPoint::DeleteAfterMetaRenameBeforeFsync,
            "b/k",
            3
        ));
        assert!(!reg.take_if_armed_for_drive(
            CrashPoint::DeleteAfterMetaRenameBeforeFsync,
            "b/k",
            3
        ));
    }
}
