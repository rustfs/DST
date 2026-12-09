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

async fn replay(disk: &SimDiskIo) {
    let mut segments = disk.list_dir(LOG).await.unwrap();
    segments.sort_unstable();
    let mut deletes = BTreeMap::new();
    for segment in segments {
        let bytes = disk.read_file(&format!("{LOG}/{segment}")).await.unwrap();
        for frame in bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            match serde_json::from_slice::<Record>(frame).unwrap() {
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
