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

//! G16 models publication of an encrypted version and the cold reads that follow a crash.
//! The deterministic envelope is a fixture format. It is independent of the RustFS wire format.

use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::ops::Range;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum EncryptionError {
    #[error("KMS is unavailable")]
    KmsUnavailable,
    #[error("wrapping key generation is unavailable")]
    KeyDisabled,
    #[error("envelope validation failed")]
    Integrity,
}

/// One logical wrapping key with retained generations. Each open consults the key service.
/// Fixture keys, DEKs and nonces are reproducible for a given simulation history.
pub(crate) struct SimKms {
    available: bool,
    active: u64,
    keys: BTreeMap<u64, [u8; 32]>,
    rng: SimRng,
    next_sequence: u64,
}

impl SimKms {
    pub(crate) fn new(seed: u64) -> Self {
        let mut kms = Self {
            available: true,
            active: 0,
            keys: BTreeMap::new(),
            rng: SimRng::from_seed(seed).fork("encrypted-object-kms"),
            next_sequence: 0,
        };
        kms.rotate();
        kms
    }

    pub(crate) fn rotate(&mut self) -> u64 {
        self.active += 1;
        let mut key = [0; 32];
        self.rng.fill_bytes(&mut key);
        self.keys.insert(self.active, key);
        self.active
    }

    pub(crate) fn disable_generation(&mut self, generation: u64) {
        self.keys.remove(&generation);
    }

    pub(crate) fn set_available(&mut self, available: bool) {
        self.available = available;
    }

    fn key(&self, generation: u64) -> Result<&[u8; 32], EncryptionError> {
        if !self.available {
            return Err(EncryptionError::KmsUnavailable);
        }
        self.keys
            .get(&generation)
            .ok_or(EncryptionError::KeyDisabled)
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct EncryptedBundle {
    key_generation: u64,
    sequence: u64,
    wrapped_dek: Vec<u8>,
    #[serde(skip)]
    ciphertext: Vec<u8>,
}

impl EncryptedBundle {
    pub(crate) fn key_generation(&self) -> u64 {
        self.key_generation
    }

    fn ciphertext_record(&self) -> Vec<u8> {
        let mut record = Vec::with_capacity(8 + self.ciphertext.len());
        record.extend_from_slice(&(self.ciphertext.len() as u64).to_be_bytes());
        record.extend_from_slice(&self.ciphertext);
        record
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut record = self.ciphertext_record();
        serde_json::to_writer(&mut record, self).expect("serialize wrapping metadata");
        record
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, EncryptionError> {
        let (length, rest) = bytes
            .split_at_checked(8)
            .ok_or(EncryptionError::Integrity)?;
        let length = u64::from_be_bytes(length.try_into().expect("eight byte length"));
        let length = usize::try_from(length).map_err(|_| EncryptionError::Integrity)?;
        let (ciphertext, metadata) = rest
            .split_at_checked(length)
            .ok_or(EncryptionError::Integrity)?;
        let mut bundle: Self =
            serde_json::from_slice(metadata).map_err(|_| EncryptionError::Integrity)?;
        bundle.ciphertext = ciphertext.to_vec();
        Ok(bundle)
    }

    pub(crate) fn seal(
        kms: &mut SimKms,
        object: &str,
        version: u64,
        plaintext: &[u8],
    ) -> Result<Self, EncryptionError> {
        let key_generation = kms.active;
        let wrapping = Aes256Gcm::new(kms.key(key_generation)?.into());
        let sequence = kms.next_sequence;
        kms.next_sequence = sequence
            .checked_add(1)
            .expect("fixture nonce sequence exhausted");
        let mut dek = [0u8; 32];
        kms.rng.fill_bytes(&mut dek);
        let context = aad(object, version, key_generation);
        let wrapped_dek = wrapping
            .encrypt(
                &nonce(b"wrap", sequence).into(),
                Payload {
                    msg: &dek,
                    aad: &context,
                },
            )
            .map_err(|_| EncryptionError::Integrity)?;
        let ciphertext = Aes256Gcm::new((&dek).into())
            .encrypt(
                &nonce(b"data", sequence).into(),
                Payload {
                    msg: plaintext,
                    aad: &context,
                },
            )
            .map_err(|_| EncryptionError::Integrity)?;
        Ok(Self {
            key_generation,
            sequence,
            wrapped_dek,
            ciphertext,
        })
    }

    pub(crate) fn open(
        &self,
        kms: &SimKms,
        object: &str,
        version: u64,
    ) -> Result<Vec<u8>, EncryptionError> {
        let context = aad(object, version, self.key_generation);
        let dek = Aes256Gcm::new(kms.key(self.key_generation)?.into())
            .decrypt(
                &nonce(b"wrap", self.sequence).into(),
                Payload {
                    msg: &self.wrapped_dek,
                    aad: &context,
                },
            )
            .map_err(|_| EncryptionError::Integrity)?;
        Aes256Gcm::new_from_slice(&dek)
            .map_err(|_| EncryptionError::Integrity)?
            .decrypt(
                &nonce(b"data", self.sequence).into(),
                Payload {
                    msg: &self.ciphertext,
                    aad: &context,
                },
            )
            .map_err(|_| EncryptionError::Integrity)
    }
}

fn aad(object: &str, version: u64, generation: u64) -> Vec<u8> {
    serde_json::to_vec(&("dst-envelope-v1", object, version, generation))
        .expect("serialize context")
}

fn nonce(domain: &[u8; 4], sequence: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(domain);
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

// The index is the publication point for both latest and versioned GETs. A durable but
// unpublished envelope must not become readable by guessing its version number.
const INDEX: &str = "versions/index";
const INDEX_TMP: &str = "versions/index.tmp";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    BodyBeforeEnvelope,
    BundleWritten,
    BundleDurable,
    IndexRenamed,
    ReplyLost,
    Acknowledged,
}

#[derive(Debug, Error)]
enum ReadError {
    #[error("version already published")]
    AlreadyPublished,
    #[error("version not published")]
    Unpublished,
    #[error("invalid range")]
    InvalidRange,
    #[error(transparent)]
    Storage(#[from] DiskError),
    #[error(transparent)]
    Encryption(#[from] EncryptionError),
}

async fn index(disk: &SimDiskIo) -> Result<Vec<u64>, ReadError> {
    match disk.read_file(INDEX).await {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| EncryptionError::Integrity.into()),
        Err(DiskError::NotFound(_)) => Ok(Vec::new()),
        Err(err) => Err(err.into()),
    }
}

async fn publish(
    disk: &SimDiskIo,
    version: u64,
    bundle: &EncryptedBundle,
    cut: Cut,
) -> Result<bool, ReadError> {
    let mut versions = index(disk).await?;
    if versions.contains(&version) {
        return Err(ReadError::AlreadyPublished);
    }
    let path = format!("versions/{version}");
    // The body may reach stable storage before the wrapped DEK and generation arrive.
    // Both operations write the same file prefix; only the full record includes the trailer.
    disk.write_file(&path, Bytes::from(bundle.ciphertext_record()))
        .await?;
    disk.fsync_file(&path).await?;
    disk.fsync_dir("versions").await?;
    if cut == Cut::BodyBeforeEnvelope {
        return Ok(false);
    }
    disk.write_file(&path, Bytes::from(bundle.to_bytes()))
        .await?;
    if cut == Cut::BundleWritten {
        return Ok(false);
    }
    disk.fsync_file(&path).await?;
    disk.fsync_dir("versions").await?;
    if cut == Cut::BundleDurable {
        return Ok(false);
    }
    versions.push(version);
    disk.write_file(
        INDEX_TMP,
        Bytes::from(serde_json::to_vec(&versions).expect("serialize version IDs")),
    )
    .await?;
    disk.fsync_file(INDEX_TMP).await?;
    disk.rename(INDEX_TMP, INDEX).await?;
    if cut == Cut::IndexRenamed {
        return Ok(false);
    }
    disk.fsync_dir("versions").await?;
    Ok(cut == Cut::Acknowledged)
}

async fn read(
    disk: &SimDiskIo,
    kms: &SimKms,
    object: &str,
    version: Option<u64>,
    range: Option<Range<usize>>,
) -> Result<(u64, Vec<u8>), ReadError> {
    let versions = index(disk).await?;
    let selected = match version {
        Some(v) => versions.contains(&v).then_some(v),
        None => versions.last().copied(),
    }
    .ok_or(ReadError::Unpublished)?;
    let raw = disk.read_file(&format!("versions/{selected}")).await?;
    let plaintext = EncryptedBundle::from_bytes(&raw)?.open(kms, object, selected)?;
    let body = match range {
        Some(range) => plaintext
            .get(range)
            .ok_or(ReadError::InvalidRange)?
            .to_vec(),
        None => plaintext,
    };
    Ok((selected, body))
}

fn record(
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    id: &str,
    object: &str,
    cut: Cut,
    holds: bool,
    details: serde_json::Value,
) {
    probes.always(
        id,
        holds,
        json!({"object":object, "cut":format!("{cut:?}"), "observation":details}),
    );
    if !holds {
        oracle.record_violation(id, object, format!("{cut:?}: {details}"));
    }
}

/// Exercise each durability boundary independently, beginning with a published version.
/// Each cut models one object's disk and index; it does not model an EC quorum.
pub async fn run_encrypted_object_commit_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("encrypted-commit");
    let mut previous = vec![0; 311];
    let mut next = vec![0; 509];
    rng.fill_bytes(&mut previous);
    rng.fill_bytes(&mut next);
    let start = rng.next_u64() as usize % 100;
    let range = start..start + 137;
    let mut operations = 0;

    for cut in [
        Cut::BodyBeforeEnvelope,
        Cut::BundleWritten,
        Cut::BundleDurable,
        Cut::IndexRenamed,
        Cut::ReplyLost,
        Cut::Acknowledged,
    ] {
        let object = format!("encrypted/{cut:?}");
        let fixture_rng = rng.fork(&object);
        let disk = SimDiskIo::new(topology.name, fixture_rng.fork("disk"));
        let mut kms = SimKms::new(fixture_rng.fork("keys").seed());
        let first =
            EncryptedBundle::seal(&mut kms, &object, 1, &previous).expect("seal first version");
        let old_digest = oracle.record_submitted_payload(&object, &previous);
        let first_ack = publish(&disk, 1, &first, Cut::Acknowledged)
            .await
            .expect("publish first version");
        if first_ack {
            oracle.record_acked_put(&object, 1, "1".into(), old_digest);
        }
        kms.rotate();
        let second =
            EncryptedBundle::seal(&mut kms, &object, 2, &next).expect("seal second version");
        let new_digest = oracle.record_submitted_payload(&object, &next);
        let second_ack = publish(&disk, 2, &second, cut)
            .await
            .expect("publish at selected cut");
        if second_ack {
            oracle.record_acked_put(&object, 2, "2".into(), new_digest);
        } else {
            oracle.record_indeterminate_put(&object, 2, "2".into(), new_digest);
        }
        operations += 2;
        disk.crash_and_reboot();

        let current = read(&disk, &kms, &object, None, None).await;
        let visible = current.as_ref().ok().map(|(v, _)| *v);
        if let Ok((version, body)) = &current {
            oracle.check_read_present(&object, *version, body);
        }
        let new_published = matches!(cut, Cut::ReplyLost | Cut::Acknowledged);
        let (expected_version, expected_body) = if new_published {
            (2, &next)
        } else {
            (1, &previous)
        };
        let current_matches = current.as_ref().is_ok_and(|(version, body)| {
            *version == expected_version && sha256_hex(body) == sha256_hex(expected_body)
        });
        operations += 1;
        record(
            &probes,
            oracle,
            "encrypted.commit_crash_is_old_or_new",
            &object,
            cut,
            first_ack && second_ack == (cut == Cut::Acknowledged) && current_matches,
            json!({"visible":visible,"acknowledged":second_ack}),
        );
        if cut == Cut::Acknowledged {
            record(
                &probes,
                oracle,
                "encrypted.ack_survives_reboot",
                &object,
                cut,
                second_ack && current_matches,
                json!({"visible":visible}),
            );
        }

        let mut versions_match = true;
        for (version, expected) in [(1, &previous), (2, &next)] {
            let full = read(&disk, &kms, &object, Some(version), None).await;
            let partial = read(&disk, &kms, &object, Some(version), Some(range.clone())).await;
            versions_match &= if version == 2 && !new_published {
                matches!(full, Err(ReadError::Unpublished))
                    && matches!(partial, Err(ReadError::Unpublished))
            } else {
                full.is_ok_and(|(v, bytes)| {
                    v == version && sha256_hex(&bytes) == sha256_hex(expected)
                }) && partial
                    .is_ok_and(|(v, bytes)| v == version && bytes == expected[range.clone()])
            };
            operations += 2;
        }
        record(
            &probes,
            oracle,
            "encrypted.version_and_range_match_plaintext",
            &object,
            cut,
            versions_match,
            json!({"latest":visible,"start":range.start,"end":range.end}),
        );

        if cut == Cut::BodyBeforeEnvelope {
            let staged = disk.read_file("versions/2").await;
            let only_body = staged.as_ref().is_ok_and(|bytes| {
                bytes.as_ref() == second.ciphertext_record()
                    && matches!(
                        EncryptedBundle::from_bytes(bytes),
                        Err(EncryptionError::Integrity)
                    )
            });
            record(
                &probes,
                oracle,
                "encrypted.body_without_envelope_stays_hidden",
                &object,
                cut,
                only_body && current_matches && versions_match,
                json!({"ciphertext_durable":only_body,"visible":visible}),
            );
        }
        kms.set_available(false);
        let offline = read(&disk, &kms, &object, None, None).await;
        let offline_range = read(&disk, &kms, &object, None, Some(range.clone())).await;
        let offline_seal = EncryptedBundle::seal(&mut kms, &object, 3, b"KMS offline");
        kms.set_available(true);
        let restored = read(&disk, &kms, &object, None, None).await;
        operations += 4;
        let outage_ok = matches!(
            offline,
            Err(ReadError::Encryption(EncryptionError::KmsUnavailable))
        ) && matches!(
            offline_range,
            Err(ReadError::Encryption(EncryptionError::KmsUnavailable))
        ) && matches!(offline_seal, Err(EncryptionError::KmsUnavailable))
            && restored.is_ok_and(|(v, bytes)| v == expected_version && bytes == *expected_body);
        kms.disable_generation(first.key_generation());
        let revoked = read(&disk, &kms, &object, Some(1), None).await;
        let old_disabled = matches!(
            revoked,
            Err(ReadError::Encryption(EncryptionError::KeyDisabled))
        );
        let other_generation_ok = if new_published {
            operations += 1;
            read(&disk, &kms, &object, Some(2), None)
                .await
                .is_ok_and(|(v, bytes)| v == 2 && bytes == next)
        } else {
            true
        };
        operations += 1;
        record(
            &probes,
            oracle,
            "encrypted.cold_kms_failure_returns_no_plaintext",
            &object,
            cut,
            outage_ok && old_disabled && other_generation_ok,
            json!({"outage_and_recovery":outage_ok,"disabled_old_generation":old_disabled,"version_2_published":new_published}),
        );
        trace.push(format!(
            "encrypted:{}:{cut:?}:ack={second_ack}:visible={visible:?}:disk={:02x?}",
            topology.name,
            disk.durable_state_hash()
        ));
    }
    operations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publishing_a_body_without_its_key_envelope_is_detected() {
        let disk = SimDiskIo::new("partial-envelope", SimRng::from_seed(8));
        let mut kms = SimKms::new(8);
        let first = EncryptedBundle::seal(&mut kms, "b/k", 1, b"old").unwrap();
        let second = EncryptedBundle::seal(&mut kms, "b/k", 2, b"new").unwrap();
        assert!(publish(&disk, 1, &first, Cut::Acknowledged).await.unwrap());
        assert!(
            !publish(&disk, 2, &second, Cut::BodyBeforeEnvelope)
                .await
                .unwrap()
        );
        disk.crash_and_reboot();
        let staged = disk.read_file("versions/2").await.unwrap();
        assert!(second.to_bytes().starts_with(&staged));
        assert_eq!(staged.as_ref(), second.ciphertext_record());
        assert_eq!(
            read(&disk, &kms, "b/k", None, None).await.unwrap(),
            (1, b"old".to_vec())
        );
        assert!(matches!(
            read(&disk, &kms, "b/k", Some(2), None).await,
            Err(ReadError::Unpublished)
        ));

        // Counterexample: publish version 2 while its on-disk record still has no trailer.
        disk.write_file(INDEX, Bytes::from_static(b"[1,2]"))
            .await
            .unwrap();
        disk.fsync_file(INDEX).await.unwrap();
        disk.crash_and_reboot();
        for selection in [None, Some(2)] {
            assert!(matches!(
                read(&disk, &kms, "b/k", selection, Some(0..1)).await,
                Err(ReadError::Encryption(EncryptionError::Integrity))
            ));
        }
    }

    #[test]
    fn envelope_binds_the_requested_object_version_and_both_ciphertexts() {
        let mut kms = SimKms::new(9);
        let original = EncryptedBundle::seal(&mut kms, "b/k", 1, b"old").unwrap();
        let other = EncryptedBundle::seal(&mut kms, "b/k", 1, b"old").unwrap();
        assert_ne!(original.sequence, other.sequence);
        assert_ne!(original.ciphertext, other.ciphertext);
        assert_eq!(original.open(&kms, "b/k", 1), Ok(b"old".to_vec()));
        assert_eq!(
            original.open(&kms, "b/other", 1),
            Err(EncryptionError::Integrity)
        );
        assert_eq!(
            original.open(&kms, "b/k", 2),
            Err(EncryptionError::Integrity)
        );
        let mut tampered = EncryptedBundle::from_bytes(&original.to_bytes()).unwrap();
        tampered.wrapped_dek = other.wrapped_dek;
        assert_eq!(
            tampered.open(&kms, "b/k", 1),
            Err(EncryptionError::Integrity)
        );
        let mut tampered = original;
        tampered.ciphertext[0] ^= 1;
        assert_eq!(
            tampered.open(&kms, "b/k", 1),
            Err(EncryptionError::Integrity)
        );
    }

    #[tokio::test]
    async fn durable_staging_is_hidden_and_transplanted_published_versions_fail_closed() {
        let disk = SimDiskIo::new("test", SimRng::from_seed(5));
        let mut kms = SimKms::new(5);
        let first = EncryptedBundle::seal(&mut kms, "b/k", 1, b"first").unwrap();
        let second = EncryptedBundle::seal(&mut kms, "b/k", 2, b"second").unwrap();
        assert!(publish(&disk, 1, &first, Cut::Acknowledged).await.unwrap());
        assert!(
            !publish(&disk, 2, &second, Cut::BundleDurable)
                .await
                .unwrap()
        );
        disk.crash_and_reboot();
        assert!(disk.stat("versions/2").await.is_ok());
        assert!(matches!(
            read(&disk, &kms, "b/k", Some(2), None).await,
            Err(ReadError::Unpublished)
        ));
        assert_eq!(
            read(&disk, &kms, "b/k", None, None).await.unwrap(),
            (1, b"first".to_vec())
        );
        assert!(publish(&disk, 2, &second, Cut::Acknowledged).await.unwrap());
        disk.write_file("versions/2", Bytes::from(first.to_bytes()))
            .await
            .unwrap();
        disk.fsync_file("versions/2").await.unwrap();
        disk.crash_and_reboot();
        assert!(matches!(
            read(&disk, &kms, "b/k", Some(2), Some(0..1)).await,
            Err(ReadError::Encryption(EncryptionError::Integrity))
        ));
    }
}
