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

//! Encrypted transition of the current object version across two independent
//! simulated disks. Each read opens the durable placement and key envelope anew.

use crate::encrypted_objects::{EncryptedBundle, EncryptionError, SimKms};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde_json::json;

const OBJECT: &str = "ilm/archive/object";
const HOT: &[u8] = b"hot";
const COLD: &[u8] = b"cold";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    ColdWritten,
    ColdFileSynced,
    ColdDirectorySynced,
    PointerRenamed,
    PointerDirectorySynced,
    HotUnlinked,
    Complete,
}

const CUTS: [Cut; 6] = [
    Cut::ColdWritten,
    Cut::ColdFileSynced,
    Cut::ColdDirectorySynced,
    Cut::PointerRenamed,
    Cut::PointerDirectorySynced,
    Cut::HotUnlinked,
];

#[derive(Debug, PartialEq, Eq)]
enum Transition {
    Interrupted,
    Superseded,
    Complete,
}

#[derive(Debug)]
enum ReadError {
    Disk(DiskError),
    Crypto(EncryptionError),
}

struct Tiers {
    hot: SimDiskIo,
    cold: SimDiskIo,
}

fn body(version: u64) -> String {
    format!("body-{version}")
}

fn pointer(version: u64) -> String {
    format!("placement-{version}")
}

async fn durable(disk: &SimDiskIo, name: &str, value: Bytes) -> Result<(), DiskError> {
    disk.write_file(name, value).await?;
    disk.fsync_file(name).await?;
    disk.fsync_dir("").await
}

impl Tiers {
    fn new(rng: &SimRng) -> Self {
        Self {
            hot: SimDiskIo::new("local", rng.fork("local")),
            cold: SimDiskIo::new("archive", rng.fork("archive")),
        }
    }

    fn restart(&self) {
        self.cold.crash_and_reboot();
        self.hot.crash_and_reboot();
    }

    async fn put(&mut self, kms: &mut SimKms, version: u64, input: &[u8]) -> Bytes {
        let envelope = EncryptedBundle::seal(kms, OBJECT, version, input)
            .expect("available KMS seals the input");
        let bytes = Bytes::from(envelope.to_bytes());
        durable(&self.hot, &body(version), bytes.clone())
            .await
            .unwrap();
        durable(&self.hot, &pointer(version), Bytes::from_static(HOT))
            .await
            .unwrap();
        durable(
            &self.hot,
            "current",
            Bytes::copy_from_slice(&version.to_le_bytes()),
        )
        .await
        .unwrap();
        bytes
    }

    async fn current(&self) -> Result<u64, DiskError> {
        let bytes = self.hot.read_file("current").await?;
        let version = bytes
            .as_ref()
            .try_into()
            .map_err(|_| DiskError::Io("invalid current version".into()))?;
        Ok(u64::from_le_bytes(version))
    }

    async fn fresh_read(&self, kms: &SimKms, version: u64) -> Result<(Bytes, Vec<u8>), ReadError> {
        let route = self
            .hot
            .read_file(&pointer(version))
            .await
            .map_err(ReadError::Disk)?;
        let disk = match route.as_ref() {
            HOT => &self.hot,
            COLD => &self.cold,
            _ => return Err(ReadError::Disk(DiskError::Io("invalid placement".into()))),
        };
        let raw = disk
            .read_file(&body(version))
            .await
            .map_err(ReadError::Disk)?;
        let bundle = EncryptedBundle::from_bytes(&raw).map_err(ReadError::Crypto)?;
        let plain = bundle
            .open(kms, OBJECT, version)
            .map_err(ReadError::Crypto)?;
        Ok((route, plain))
    }

    async fn reads_from(&self, kms: &SimKms, version: u64, route: &[u8], expected: &[u8]) -> bool {
        self.fresh_read(kms, version)
            .await
            .is_ok_and(|(actual_route, actual)| {
                actual_route.as_ref() == route && actual == expected
            })
    }

    /// Copy the opaque envelope, including the original wrapping-key generation.
    async fn migrate(&mut self, version: u64, cut: Cut) -> Result<Transition, DiskError> {
        let name = body(version);
        if self.hot.read_file(&pointer(version)).await?.as_ref() == HOT {
            let source = self.hot.read_file(&name).await?;
            self.cold.write_file(&name, source).await?;
            if cut == Cut::ColdWritten {
                return Ok(Transition::Interrupted);
            }
            self.cold.fsync_file(&name).await?;
            if cut == Cut::ColdFileSynced {
                return Ok(Transition::Interrupted);
            }
            self.cold.fsync_dir("").await?;
            if cut == Cut::ColdDirectorySynced {
                return Ok(Transition::Interrupted);
            }
        }
        self.publish(version, cut).await
    }

    /// One scheduled publication by the current-version mover. Readers of older
    /// versions use their own durable pointer even after the head has moved on.
    async fn publish(&mut self, version: u64, cut: Cut) -> Result<Transition, DiskError> {
        if self.current().await? != version {
            return Ok(Transition::Superseded);
        }
        let name = body(version);
        let archived = self.cold.read_file(&name).await?;
        let placement = pointer(version);
        let already_cold = self.hot.read_file(&placement).await?.as_ref() == COLD;
        match self.hot.read_file(&name).await {
            Ok(source) if source != archived => {
                return Err(DiskError::Io("cold envelope mismatch".into()));
            }
            Ok(_) => {}
            Err(DiskError::NotFound(_)) if already_cold => return Ok(Transition::Complete),
            Err(err) => return Err(err),
        }
        if !already_cold {
            let temp = format!("{placement}.tmp");
            self.hot.write_file(&temp, Bytes::from_static(COLD)).await?;
            self.hot.fsync_file(&temp).await?;
            self.hot.rename(&temp, &placement).await?;
            if cut == Cut::PointerRenamed {
                return Ok(Transition::Interrupted);
            }
            self.hot.fsync_dir("").await?;
        }
        if cut == Cut::PointerDirectorySynced {
            return Ok(Transition::Interrupted);
        }
        self.hot.remove_file(&name).await?;
        if cut == Cut::HotUnlinked {
            return Ok(Transition::Interrupted);
        }
        self.hot.fsync_dir("").await?;
        Ok(Transition::Complete)
    }
}

pub(crate) async fn run(seed: u64, probes: &ProbeRegistry, trace: &mut Vec<String>) -> u64 {
    let rng = SimRng::from_seed(seed).fork("encrypted-lifecycle");
    let mut original = vec![0; 4097 + rng.gen_range_usize(512)];
    let mut replacement = vec![0; 3073 + rng.gen_range_usize(512)];
    rng.fill_bytes(&mut original);
    rng.fill_bytes(&mut replacement);
    let mut ops = 0;
    for cut in CUTS {
        let mut tiers = Tiers::new(&rng);
        let mut kms = SimKms::new(seed);
        let source = tiers.put(&mut kms, 1, &original).await;
        let mid_move = cut == Cut::PointerRenamed;
        let copied_before_rotation = if mid_move {
            tiers.migrate(1, Cut::ColdDirectorySynced).await == Ok(Transition::Interrupted)
                && tiers.cold.read_file(&body(1)).await.as_ref() == Ok(&source)
        } else {
            false
        };
        let active_key = kms.rotate();
        let interrupted = if mid_move {
            tiers.publish(1, cut).await
        } else {
            tiers.migrate(1, cut).await
        };
        tiers.restart();
        // This reader starts after pointer rename lost power and consults a KMS
        // which is now unavailable. Inspect routing and the envelope independently
        // of the failed decrypt, then retry the same version after KMS recovery.
        let retained_during_outage = if mid_move {
            kms.set_available(false);
            let denied = matches!(
                tiers.fresh_read(&kms, 1).await,
                Err(ReadError::Crypto(EncryptionError::KmsUnavailable))
            );
            let route = tiers.hot.read_file(&pointer(1)).await;
            let stored = tiers.hot.read_file(&body(1)).await;
            let old_key = stored
                .as_ref()
                .ok()
                .and_then(|bytes| EncryptedBundle::from_bytes(bytes).ok())
                .is_some_and(|bundle| {
                    bundle.key_generation() == 1 && bundle.key_generation() != active_key
                });
            kms.set_available(true);
            ops += 2; // archival staging before rotation and a denied cold-start GET
            denied
                && tiers.current().await == Ok(1)
                && route.as_deref() == Ok(HOT)
                && stored.as_ref() == Ok(&source)
                && old_key
        } else {
            false
        };
        let expected_route = match cut {
            Cut::PointerDirectorySynced | Cut::HotUnlinked => COLD,
            _ => HOT,
        };
        let after_crash = matches!(interrupted, Ok(Transition::Interrupted))
            && tiers.reads_from(&kms, 1, expected_route, &original).await;
        probes.always(
            "encrypted_ilm.crash_preserves_readable_version",
            after_crash,
            json!({"cut": format!("{cut:?}")}),
        );
        let retry = tiers.migrate(1, Cut::Complete).await;
        tiers.restart();
        let envelope_matches = tiers
            .cold
            .read_file(&body(1))
            .await
            .is_ok_and(|bytes| bytes == source);
        let hot_removed = matches!(
            tiers.hot.read_file(&body(1)).await,
            Err(DiskError::NotFound(_))
        );
        let complete = matches!(retry, Ok(Transition::Complete))
            && envelope_matches
            && hot_removed
            && tiers.reads_from(&kms, 1, COLD, &original).await;
        probes.always("encrypted_ilm.cold_copy_matches_envelope", complete, json!({"cut": format!("{cut:?}"), "envelope_matches": envelope_matches, "hot_removed": hot_removed}));
        if mid_move {
            let rotation_recovered =
                copied_before_rotation && retained_during_outage && after_crash && complete;
            probes.always("encrypted_ilm.rotation_during_transition_recovers", rotation_recovered,
                json!({"staged_before_rotation": copied_before_rotation, "retained_during_outage": retained_during_outage,
                       "active_key_generation": active_key, "version": 1}));
            trace.push(format!("rotation={active_key} staged={copied_before_rotation} retained={retained_during_outage}"));
        }
        trace.push(format!(
            "cut={cut:?} recovered={after_crash} retry={complete} bytes={}",
            source.len()
        ));
        ops += 5; // PUT, interrupted move, GET, retry, GET
    }

    let mut tiers = Tiers::new(&rng);
    let mut kms = SimKms::new(seed);
    tiers.put(&mut kms, 1, &original).await;
    tiers.cold.set_offline(true);
    let archive_down = matches!(
        tiers.migrate(1, Cut::Complete).await,
        Err(DiskError::Offline)
    ) && tiers.reads_from(&kms, 1, HOT, &original).await;
    probes.always(
        "encrypted_ilm.failed_archive_keeps_hot",
        archive_down,
        json!({}),
    );
    tiers.cold.set_offline(false);
    let staged = tiers.migrate(1, Cut::ColdDirectorySynced).await;
    kms.rotate();
    tiers.put(&mut kms, 2, &replacement).await;
    let stale = tiers.publish(1, Cut::Complete).await;
    tiers.restart();
    let fenced = matches!(staged, Ok(Transition::Interrupted))
        && matches!(stale, Ok(Transition::Superseded))
        && tiers.current().await == Ok(2)
        && tiers.reads_from(&kms, 1, HOT, &original).await
        && tiers.reads_from(&kms, 2, HOT, &replacement).await;
    probes.always(
        "encrypted_ilm.stale_transition_preserves_current",
        fenced,
        json!({}),
    );

    let archived = tiers.migrate(2, Cut::Complete).await;
    tiers.restart();
    tiers.cold.set_offline(true);
    let cold_offline = matches!(
        tiers.fresh_read(&kms, 2).await,
        Err(ReadError::Disk(DiskError::Offline))
    );
    tiers.cold.set_offline(false);
    kms.set_available(false);
    let denied = matches!(
        tiers.fresh_read(&kms, 2).await,
        Err(ReadError::Crypto(EncryptionError::KmsUnavailable))
    );
    kms.set_available(true);
    let recovered = matches!(archived, Ok(Transition::Complete))
        && cold_offline
        && denied
        && tiers.reads_from(&kms, 2, COLD, &replacement).await
        && tiers.reads_from(&kms, 1, HOT, &original).await;
    probes.always(
        "encrypted_ilm.kms_outage_and_recovery",
        recovered,
        json!({"denied":denied,"cold_offline":cold_offline}),
    );
    kms.disable_generation(1);
    let scoped = matches!(
        tiers.fresh_read(&kms, 1).await,
        Err(ReadError::Crypto(EncryptionError::KeyDisabled))
    ) && tiers.reads_from(&kms, 2, COLD, &replacement).await;
    probes.always(
        "encrypted_ilm.versioned_reads_after_rotation",
        scoped,
        json!({}),
    );
    trace.push(format!("archive_down={archive_down} stale={fenced} kms_recovered={recovered} old_key_disabled={scoped}"));
    ops + 15
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publishing_before_cold_data_is_durable_loses_the_readable_copy() {
        let mut tiers = Tiers::new(&SimRng::from_seed(14));
        let mut kms = SimKms::new(14);
        let payload = b"known source";
        tiers.put(&mut kms, 1, payload).await;
        assert_eq!(
            tiers.migrate(1, Cut::ColdWritten).await.unwrap(),
            Transition::Interrupted
        );
        // Negative control: the copy is visible but has not reached durable storage.
        assert_eq!(
            tiers.publish(1, Cut::Complete).await.unwrap(),
            Transition::Complete
        );
        tiers.restart();
        assert!(!tiers.reads_from(&kms, 1, COLD, payload).await);
        assert!(matches!(
            tiers.fresh_read(&kms, 1).await,
            Err(ReadError::Disk(DiskError::NotFound(_)))
        ));
        assert!(matches!(
            tiers.hot.read_file(&body(1)).await,
            Err(DiskError::NotFound(_))
        ));
    }
}
