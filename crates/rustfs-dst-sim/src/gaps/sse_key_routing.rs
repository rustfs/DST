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

//! Models the durable choice of wrapping key, using synthetic receipts in place of encryption.

use crate::oracle::ConsistencyOracle;
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Serialize, Deserialize)]
enum WrappingKey {
    LocalSseS3,
    Kms(String),
}

impl WrappingKey {
    async fn receipt(&self, local: &SimDiskIo, kms: &SimDiskIo) -> Option<Bytes> {
        match self {
            Self::LocalSseS3 => local.read_file("sse-key").await.ok(),
            Self::Kms(id) => kms.read_file(id).await.ok(),
        }
    }
}

async fn commit(disk: &SimDiskIo, path: &str, data: Bytes) {
    disk.write_file(path, data).await.expect("write receipt");
    disk.fsync_file(path).await.expect("fsync receipt");
    disk.fsync_dir(".").await.expect("fsync receipt directory");
}

async fn read(disk: &SimDiskIo, path: &str) -> WrappingKey {
    let data = disk.read_file(path).await.expect("read committed envelope");
    serde_json::from_slice(&data).expect("decode model envelope")
}

async fn write_sse_s3(
    version: &str,
    service_default: Option<&str>,
    objects: &SimDiskIo,
    local: &SimDiskIo,
    kms: &SimDiskIo,
) -> Option<Bytes> {
    let wrapping_key = service_default.map_or(WrappingKey::LocalSseS3, |id| {
        WrappingKey::Kms(id.to_owned())
    });
    let receipt = wrapping_key.receipt(local, kms).await?;
    let metadata = serde_json::to_vec(&wrapping_key).expect("encode model envelope");
    commit(objects, version, Bytes::from(metadata)).await;
    Some(receipt)
}

pub(crate) async fn run_sse_key_routing_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("sse-key-routing");
    let objects = SimDiskIo::new("object-versions", rng.fork("object-versions"));
    let kms = SimDiskIo::new("kms-key-store", rng.fork("kms-key-store"));
    let local = SimDiskIo::new("local-sse-key-store", rng.fork("local-sse-key-store"));
    let old_key = format!("legacy-{}", rng.gen_uuid_v4());
    let old_receipt = Bytes::from(rng.gen_uuid_v4().to_string());
    let new_receipt = Bytes::from(rng.gen_uuid_v4().to_string());
    commit(&kms, &old_key, old_receipt.clone()).await;
    commit(&local, "sse-key", new_receipt.clone()).await;

    let old_write = write_sse_s3("old", Some(&old_key), &objects, &local, &kms).await;
    let rejected = write_sse_s3("refused", Some("missing-key"), &objects, &local, &kms)
        .await
        .is_none()
        && objects.read_file("refused").await.is_err();

    let restart_before_new = rng.gen_bool(0.5);
    if restart_before_new {
        objects.crash_and_reboot();
        local.crash_and_reboot();
    }

    // KMS still serves the former default key. Only the default setting was removed.
    let new_write = write_sse_s3("new", None, &objects, &local, &kms).await;
    let routes_ok =
        old_write.as_ref() == Some(&old_receipt) && new_write.as_ref() == Some(&new_receipt);
    kms.set_offline(true);
    objects.crash_and_reboot();
    local.crash_and_reboot();
    let old = read(&objects, "old").await;
    let new = read(&objects, "new").await;
    let missing_legacy = old.receipt(&local, &kms).await.is_none();
    let new_during_outage = new.receipt(&local, &kms).await == Some(new_receipt.clone());
    kms.set_offline(false);
    let recovered_legacy = old.receipt(&local, &kms).await == Some(old_receipt);
    let new_after_recovery = new.receipt(&local, &kms).await == Some(new_receipt);
    let ok = routes_ok
        && rejected
        && missing_legacy
        && new_during_outage
        && recovered_legacy
        && new_after_recovery;
    probes.always(
        "sse.persisted_wrapping_key_survives_restart",
        ok,
        json!({"seed": seed}),
    );
    if !ok {
        oracle.record_violation(
            "sse_wrap_route",
            "version history",
            "write, restart, or outage used the wrong wrapping key",
        );
    }
    trace.push(format!("sse-key-routing:restart_before_new={restart_before_new}:missing_configured_key_refused={rejected}:routes_ok={routes_ok}:legacy_blocked={missing_legacy}:local_outage={new_during_outage}:legacy_recovered={recovered_legacy}:local_recovered={new_after_recovery}"));
    7
}
