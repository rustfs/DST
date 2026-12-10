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

//! Model coverage for rustfs/rustfs#10197. SimDiskIo provides the crash and
//! persistence semantics. The JSON fixture records do not represent the real
//! on-disk format or exercise RustFS LocalDisk, ext4, or erasure quorum recovery.

use bytes::Bytes;
use rustfs_dst_runtime::{
    disk::{CrashSemantics, DiskError, DiskIo, SimDiskIo},
    rng::SimRng,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const LOG: &str = "log";
const FIRST: &str = "log/0001";
const SECOND: &str = "log/0002";
const OBJECTS: &str = "objects";
const LEGACY: &str = "legacy";
const CONTROL: &str = "objects/control";
const CONTROL_BYTES: &[u8] = b"unrelated object";
const SEED: u64 = 10_197;
// A separate fixture file models the durable extent in the segment header.
const INSPECTION_EXTENT: &str = "inspection-extent";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Delete {
    // DeleteObjects can share a transaction across keys.
    transaction: u64,
    key: u8,
}

impl Delete {
    fn object_dir(self) -> String {
        format!("{OBJECTS}/{}", self.key)
    }

    fn object(self) -> String {
        format!("{}/xl.meta", self.object_dir())
    }

    fn proof(self, state: &str) -> String {
        format!("{LEGACY}/{}-{}-{state}", self.transaction, self.key)
    }
}

#[derive(Debug, Deserialize, Serialize)]
enum Record {
    Intent(Delete, Vec<u8>),
    Commit(Delete),
    Done(Delete),
    Handover(Delete),
}

#[derive(Debug)]
enum State {
    Prepared(Vec<u8>),
    Committed,
    Done,
    HandedOver,
}

async fn fixture(seed: u64) -> SimDiskIo {
    let disk = SimDiskIo::new("delete-log", SimRng::from_seed(seed));
    disk.set_crash_semantics(CrashSemantics::CleanUnfsyncedDrop);
    for dir in [LOG, OBJECTS, LEGACY] {
        disk.create_dir_all(dir).await.unwrap();
    }
    disk.fsync_dir("").await.unwrap();
    let control = Bytes::from_static(CONTROL_BYTES);
    disk.write_file(CONTROL, control).await.unwrap();
    disk.fsync_file(CONTROL).await.unwrap();
    disk.fsync_dir(OBJECTS).await.unwrap();
    disk
}

async fn seed(disk: &SimDiskIo, delete: Delete, original: &[u8]) {
    let object = delete.object();
    let dir = delete.object_dir();
    disk.create_dir_all(&dir).await.unwrap();
    disk.write_file(&object, Bytes::copy_from_slice(original))
        .await
        .unwrap();
    disk.fsync_file(&object).await.unwrap();
    disk.fsync_dir(&dir).await.unwrap();
    disk.fsync_dir(OBJECTS).await.unwrap();
}

async fn open_segment(disk: &SimDiskIo, segment: &str) {
    disk.write_file(segment, Bytes::new()).await.unwrap();
    disk.fsync_file(segment).await.unwrap();
    disk.fsync_dir(LOG).await.unwrap();
}

// Write one closed batch. The caller chooses when the file sync succeeds,
// which records it can acknowledge, and where to cut power.
async fn write_batch(disk: &SimDiskIo, segment: &str, batch: &[Record]) {
    let mut bytes = disk.read_file(segment).await.unwrap().to_vec();
    for record in batch {
        serde_json::to_writer(&mut bytes, record).unwrap();
        bytes.push(b'\n');
    }
    disk.write_file(segment, Bytes::from(bytes)).await.unwrap();
}

async fn remove_object(disk: &SimDiskIo, delete: Delete) {
    match disk.remove_file(&delete.object()).await {
        Ok(()) | Err(DiskError::NotFound(_)) => {}
        Err(err) => panic!("remove {delete:?}: {err}"),
    }
}

async fn prepare_deletes(disk: &SimDiskIo, objects: &[(Delete, &[u8])]) {
    let mut intents = Vec::with_capacity(objects.len());
    for &(delete, original) in objects {
        seed(disk, delete, original).await;
        intents.push(Record::Intent(delete, original.to_vec()));
    }
    open_segment(disk, FIRST).await;
    write_batch(disk, FIRST, &intents).await;
    disk.fsync_file(FIRST).await.unwrap();
    for &(delete, _) in objects {
        remove_object(disk, delete).await;
    }
}

async fn persist_legacy_proof(disk: &SimDiskIo, path: &str, bytes: Bytes) {
    disk.write_file(path, bytes).await.unwrap();
    disk.fsync_file(path).await.unwrap();
    disk.fsync_dir(LEGACY).await.unwrap();
}

fn records(bytes: &[u8]) -> impl Iterator<Item = Record> + '_ {
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
}

fn apply_records(deletes: &mut BTreeMap<Delete, State>, bytes: &[u8]) {
    for record in records(bytes) {
        match record {
            Record::Intent(delete, original) => {
                assert!(deletes.insert(delete, State::Prepared(original)).is_none());
            }
            Record::Commit(delete) => {
                // A durable prefix retirement can leave the terminal
                // records in a younger segment without their INTENT.
                if let Some(state) = deletes.get_mut(&delete) {
                    assert!(matches!(state, State::Prepared(_)));
                    *state = State::Committed;
                }
            }
            Record::Done(delete) => {
                if let Some(state) = deletes.get_mut(&delete) {
                    assert!(matches!(state, State::Committed));
                    *state = State::Done;
                }
            }
            Record::Handover(delete) => {
                if let Some(state) = deletes.get_mut(&delete) {
                    assert!(matches!(state, State::Committed));
                    *state = State::HandedOver;
                }
            }
        }
    }
}

fn durable_inspection_end(disk: &SimDiskIo) -> Option<usize> {
    disk.read_durable_file_sync(INSPECTION_EXTENT)
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

async fn replay(disk: &SimDiskIo) {
    let mut segments = disk.list_dir(LOG).await.unwrap();
    segments.sort_unstable();
    let mut deletes = BTreeMap::new();
    for segment in segments {
        let path = format!("{LOG}/{segment}");
        let bytes = disk.read_file(&path).await.unwrap();
        let end = if path == FIRST {
            durable_inspection_end(disk).unwrap_or(bytes.len())
        } else {
            bytes.len()
        };
        apply_records(&mut deletes, &bytes[..end]);
    }
    for (delete, state) in deletes {
        match state {
            State::Prepared(original) => {
                persist_legacy_proof(disk, &delete.proof("prepared"), original.into()).await;
            }
            State::Committed => {
                remove_object(disk, delete).await;
                disk.fsync_dir(&delete.object_dir()).await.unwrap();
                persist_legacy_proof(
                    disk,
                    &delete.proof("committed"),
                    Bytes::from_static(b"receipt"),
                )
                .await;
            }
            State::Done => {
                remove_object(disk, delete).await;
                disk.fsync_dir(&delete.object_dir()).await.unwrap();
            }
            State::HandedOver => {}
        }
    }
}

async fn assert_contents(disk: &SimDiskIo, path: &str, expected: &[u8]) {
    assert_eq!(
        disk.read_file(path).await.unwrap().as_ref(),
        expected,
        "unexpected contents at {path}"
    );
}

async fn assert_absent(disk: &SimDiskIo, path: &str) {
    assert!(
        matches!(disk.read_file(path).await, Err(DiskError::NotFound(_))),
        "expected {path} to be absent"
    );
}

#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Absent,
    Prepared,
    Committed,
    Deferred,
}

async fn inspect_receipt(disk: &SimDiskIo, requested: Delete) -> Observation {
    let durable_end = durable_inspection_end(disk).unwrap();
    let log = disk.read_file(FIRST).await.unwrap();
    let (durable, pending) = log.split_at(durable_end);

    // A pending record for this key also invalidates clean absence for a
    // different transaction requested by the coordinator.
    if records(pending).any(|record| {
        matches!(record, Record::Intent(entry, _) | Record::Commit(entry) if entry.key == requested.key)
    }) {
        return Observation::Deferred;
    }

    let mut deletes = BTreeMap::new();
    apply_records(&mut deletes, durable);
    let state = deletes.get(&requested);
    let has_commit = matches!(
        state,
        Some(State::Committed | State::Done | State::HandedOver)
    );
    match disk.read_file(&requested.proof("committed")).await {
        Ok(_) if has_commit => Observation::Committed,
        Ok(_) => Observation::Deferred,
        Err(DiskError::NotFound(_)) => {
            if matches!(state, Some(State::Prepared(_))) {
                Observation::Prepared
            } else if has_commit
                || deletes.iter().any(|(entry, state)| {
                    entry.key == requested.key && matches!(state, State::Prepared(_))
                })
            {
                Observation::Deferred
            } else {
                Observation::Absent
            }
        }
        Err(error) => panic!("inspect receipt: {error}"),
    }
}

#[tokio::test]
async fn heal_inspection_accepts_only_receipts_covered_by_the_synced_extent() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Cut {
        ReceiptOnly,
        ExtentSyncFailure,
        AfterExtentSync,
    }

    let delete = Delete {
        transaction: 5,
        key: 1,
    };
    let older = Delete {
        transaction: 4,
        ..delete
    };
    let other = Delete { key: 2, ..delete };
    let unrelated = Delete { key: 3, ..delete };
    for cut in [
        Cut::ReceiptOnly,
        Cut::ExtentSyncFailure,
        Cut::AfterExtentSync,
    ] {
        let disk = fixture(SEED).await;
        // Both keys share a batch UUID. A COMMIT for one key cannot certify
        // the other key's visible receipt.
        prepare_deletes(&disk, &[(delete, b"old"), (other, b"other")]).await;
        write_batch(&disk, FIRST, &[Record::Commit(other)]).await;
        disk.fsync_file(FIRST).await.unwrap();
        let prepared_end = disk.read_file(FIRST).await.unwrap().len();
        disk.write_file(
            INSPECTION_EXTENT,
            Bytes::from(serde_json::to_vec(&prepared_end).unwrap()),
        )
        .await
        .unwrap();
        disk.fsync_file(INSPECTION_EXTENT).await.unwrap();
        disk.fsync_dir("").await.unwrap();
        assert_eq!(inspect_receipt(&disk, delete).await, Observation::Prepared);
        assert_eq!(inspect_receipt(&disk, older).await, Observation::Deferred);

        let receipt = delete.proof("committed");
        disk.write_file(&receipt, Bytes::from_static(b"receipt"))
            .await
            .unwrap();
        if cut != Cut::ReceiptOnly {
            write_batch(&disk, FIRST, &[Record::Commit(delete)]).await;
            // COMMIT bytes reach disk first. Only the extent sync makes
            // that batch authoritative for inspection.
            disk.fsync_file(FIRST).await.unwrap();
            let end = disk.read_file(FIRST).await.unwrap().len();
            disk.write_file(
                INSPECTION_EXTENT,
                Bytes::from(serde_json::to_vec(&end).unwrap()),
            )
            .await
            .unwrap();
            if cut == Cut::ExtentSyncFailure {
                disk.set_offline(true);
                assert_eq!(
                    disk.fsync_file(INSPECTION_EXTENT).await,
                    Err(DiskError::Offline)
                );
                disk.set_offline(false);
            } else {
                disk.fsync_file(INSPECTION_EXTENT).await.unwrap();
            }
        }

        let durable_before = disk.durable_state_hash();
        let log_before = disk.read_file(FIRST).await.unwrap();
        let expected = if cut == Cut::AfterExtentSync {
            Observation::Committed
        } else {
            Observation::Deferred
        };
        assert_eq!(inspect_receipt(&disk, delete).await, expected, "{cut:?}");
        let expected_older = if cut == Cut::AfterExtentSync {
            Observation::Absent
        } else {
            Observation::Deferred
        };
        assert_eq!(
            inspect_receipt(&disk, older).await,
            expected_older,
            "{cut:?}"
        );
        assert_eq!(disk.durable_state_hash(), durable_before, "{cut:?}");
        assert_contents(&disk, FIRST, &log_before).await;
        assert_contents(&disk, &receipt, b"receipt").await;

        disk.crash_and_reboot();
        assert_absent(&disk, &receipt).await;
        assert_contents(&disk, FIRST, &log_before).await;
        let expected_end = if cut == Cut::AfterExtentSync {
            log_before.len()
        } else {
            prepared_end
        };
        assert_eq!(durable_inspection_end(&disk), Some(expected_end), "{cut:?}");
        assert_contents(&disk, &delete.object(), b"old").await;
        assert_eq!(
            inspect_receipt(&disk, delete).await,
            if cut == Cut::ReceiptOnly {
                Observation::Prepared
            } else {
                Observation::Deferred
            },
            "{cut:?}"
        );
        assert_eq!(
            inspect_receipt(&disk, older).await,
            expected_older,
            "{cut:?}"
        );

        replay(&disk).await;
        if cut == Cut::AfterExtentSync {
            assert_contents(&disk, &receipt, b"receipt").await;
            assert_absent(&disk, &delete.proof("prepared")).await;
            assert_absent(&disk, &delete.object()).await;
            assert_eq!(inspect_receipt(&disk, delete).await, Observation::Committed);
        } else {
            assert_contents(&disk, &delete.proof("prepared"), b"old").await;
            assert_absent(&disk, &receipt).await;
            assert_contents(&disk, &delete.object(), b"old").await;
        }
        assert_contents(&disk, &other.proof("committed"), b"receipt").await;
        assert_absent(&disk, &other.object()).await;
        assert_eq!(inspect_receipt(&disk, other).await, Observation::Committed);
        assert_eq!(inspect_receipt(&disk, unrelated).await, Observation::Absent);
        assert_contents(&disk, CONTROL, CONTROL_BYTES).await;
    }
}

#[tokio::test]
async fn only_the_synced_commit_batch_survives_crash() {
    let disk = fixture(SEED).await;
    let committed = Delete {
        transaction: 1,
        key: 1,
    };
    let uncommitted = Delete {
        transaction: 1,
        key: 2,
    };
    prepare_deletes(
        &disk,
        &[
            (committed, b"committed-original"),
            (uncommitted, b"prepared-original"),
        ],
    )
    .await;

    write_batch(&disk, FIRST, &[Record::Commit(committed)]).await;
    disk.fsync_file(FIRST).await.unwrap();
    write_batch(&disk, FIRST, &[Record::Commit(uncommitted)]).await;
    disk.set_offline(true);
    assert_eq!(disk.fsync_file(FIRST).await, Err(DiskError::Offline));
    disk.crash_and_reboot();
    disk.set_offline(false);

    for _ in 0..2 {
        replay(&disk).await;
        assert_absent(&disk, &committed.object()).await;
        assert_contents(&disk, &committed.proof("committed"), b"receipt").await;
        assert_contents(&disk, &uncommitted.object(), b"prepared-original").await;
        assert_contents(&disk, &uncommitted.proof("prepared"), b"prepared-original").await;
        assert_absent(&disk, &uncommitted.proof("committed")).await;
        assert_contents(&disk, CONTROL, CONTROL_BYTES).await;
        disk.crash_and_reboot();
    }
}

#[tokio::test]
async fn handover_across_rotation_preserves_replacement_of_one_batch_key() {
    let disk = fixture(SEED).await;
    let replaced = Delete {
        transaction: 2,
        key: 1,
    };
    let deleted = Delete {
        transaction: 2,
        key: 2,
    };
    prepare_deletes(&disk, &[(replaced, b"old"), (deleted, b"other-old")]).await;
    open_segment(&disk, SECOND).await;
    write_batch(
        &disk,
        SECOND,
        &[Record::Commit(replaced), Record::Commit(deleted)],
    )
    .await;
    disk.fsync_file(SECOND).await.unwrap();

    // Handover first leaves independently durable legacy metadata, then
    // retires just this key's replay authority before permitting another PUT.
    disk.fsync_dir(&replaced.object_dir()).await.unwrap();
    persist_legacy_proof(
        &disk,
        &replaced.proof("committed"),
        Bytes::from_static(b"receipt"),
    )
    .await;
    write_batch(&disk, SECOND, &[Record::Handover(replaced)]).await;
    disk.fsync_file(SECOND).await.unwrap();
    seed(&disk, replaced, b"replacement").await;

    disk.crash_and_reboot();
    assert_contents(&disk, &deleted.object(), b"other-old").await;
    for _ in 0..2 {
        replay(&disk).await;
        assert_contents(&disk, &replaced.object(), b"replacement").await;
        assert_absent(&disk, &deleted.object()).await;
        assert_contents(&disk, CONTROL, CONTROL_BYTES).await;
        disk.crash_and_reboot();
    }
}

#[tokio::test]
async fn checkpoint_retires_done_only_after_namespace_sync() {
    for retire in [false, true] {
        let disk = fixture(SEED).await;
        let delete = Delete {
            transaction: 3,
            key: 1,
        };
        prepare_deletes(&disk, &[(delete, b"old")]).await;
        open_segment(&disk, SECOND).await;
        write_batch(
            &disk,
            SECOND,
            &[Record::Commit(delete), Record::Done(delete)],
        )
        .await;
        disk.fsync_file(SECOND).await.unwrap();
        if retire {
            // Model the portion of syncfs that persists this namespace.
            disk.fsync_dir(&delete.object_dir()).await.unwrap();
            disk.remove_file(FIRST).await.unwrap();
            disk.remove_file(SECOND).await.unwrap();
            disk.fsync_dir(LOG).await.unwrap();
        }

        disk.crash_and_reboot();
        if retire {
            assert!(disk.list_dir(LOG).await.unwrap().is_empty());
            assert_absent(&disk, &delete.object()).await;
        } else {
            // A durable DONE is insufficient to reclaim its log segments.
            assert_contents(&disk, &delete.object(), b"old").await;
        }
        replay(&disk).await;
        assert_absent(&disk, &delete.object()).await;
        assert_contents(&disk, CONTROL, CONTROL_BYTES).await;
    }
}

#[tokio::test]
async fn checkpoint_crash_can_leave_markers_but_never_a_stranded_intent() {
    let delete = Delete {
        transaction: 4,
        key: 1,
    };
    for seed in SEED..SEED + 32 {
        for unlink_second in [false, true] {
            let disk = fixture(seed).await;
            prepare_deletes(&disk, &[(delete, b"old")]).await;
            open_segment(&disk, SECOND).await;
            write_batch(
                &disk,
                SECOND,
                &[Record::Commit(delete), Record::Done(delete)],
            )
            .await;
            disk.fsync_file(SECOND).await.unwrap();
            disk.fsync_dir(&delete.object_dir()).await.unwrap();

            disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
            disk.remove_file(FIRST).await.unwrap();
            // Persist the older unlink before even issuing the younger one.
            disk.fsync_dir(LOG).await.unwrap();
            if unlink_second {
                disk.remove_file(SECOND).await.unwrap();
            }
            disk.crash_and_reboot();

            replay(&disk).await;
            assert_absent(&disk, &delete.proof("prepared")).await;
            assert_absent(&disk, &delete.object()).await;
            assert_contents(&disk, CONTROL, CONTROL_BYTES).await;
        }
    }
}
