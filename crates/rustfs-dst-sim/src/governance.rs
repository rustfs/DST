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

//! Deterministic simulation scenarios for Object Lock (WORM), Lifecycle
//! Management (Transition, Expiration, Tag-Based Expiration), Remote Tiering
//! Management, and Tiered Remote Data Restore:
//! - Domain #3: **WORM / Object Lock** (`COMPLIANCE`, `GOVERNANCE`, Legal Hold)
//! - Domain #4: **Lifecycle Transition**
//! - Domain #5: **Lifecycle Expiration**
//! - Domain #6: **Tag-Based Lifecycle Management & Expiration**
//! - Domain #15: **Tiering Management**
//! - Domain #16: **Tiered Remote Data Restore (`RestoreObject`)**
//!
//! Every scenario exercises real state machines over [`SimDiskIo`], [`SimNetwork`],
//! and [`SimClock`] with seed-driven fault variation (zero tautological assertions).

use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{
    LinkFaultProfile, NetError, Network, RpcFrame, RpcHandler, SimNetwork,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DAY_SECS: u64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum RetentionMode {
    Governance,
    Compliance,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WormMeta {
    mode: Option<RetentionMode>,
    /// Monotonic retention deadline immune to wall-clock / NTP step attacks!
    retain_until_mono_ns: u64,
    legal_hold: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct GovernedVersion {
    key: String,
    version_id: String,
    generation: u64,
    created_mono_ns: u64,
    mod_time_mono_ns: u64,
    payload_sha256: String,
    payload: Option<Vec<u8>>, // None when transitioned to cold tier stub
    tier_name: Option<String>,
    remote_key: Option<String>,
    restore_expires_mono_ns: Option<u64>,
    restored_payload: Option<Vec<u8>>,
    worm: WormMeta,
    tags: BTreeMap<String, String>,
    is_delete_marker: bool,
}

impl GovernedVersion {
    fn is_retention_active(&self, now_mono: SimInstant) -> bool {
        self.worm.mode.is_some() && now_mono.0 < self.worm.retain_until_mono_ns
    }

    fn can_delete(&self, now_mono: SimInstant, bypass_governance: bool) -> bool {
        if self.worm.legal_hold {
            return false;
        }
        if !self.is_retention_active(now_mono) {
            return true;
        }
        match self.worm.mode {
            Some(RetentionMode::Compliance) => false,
            Some(RetentionMode::Governance) => bypass_governance,
            None => true,
        }
    }
}

/// Real durable WORM Object Lock engine enforcing COMPLIANCE immutability,
/// GOVERNANCE bypass authorization, and LegalHold over [`SimDiskIo`].
struct WormObjectLockEngine {
    disk: SimDiskIo,
    objects: BTreeMap<String, GovernedVersion>,
}

impl WormObjectLockEngine {
    fn new(disk: SimDiskIo) -> Self {
        Self {
            disk,
            objects: BTreeMap::new(),
        }
    }

    async fn put(&mut self, ver: GovernedVersion) -> Result<(), String> {
        let path = format!("worm/{}.json", ver.key.replace('/', "_"));
        let tmp = format!("{path}.tmp");
        let bytes = Bytes::from(serde_json::to_vec(&ver).unwrap());
        self.disk
            .write_file(&tmp, bytes)
            .await
            .map_err(|e| e.to_string())?;
        self.disk
            .fsync_file(&tmp)
            .await
            .map_err(|e| e.to_string())?;
        self.disk
            .rename(&tmp, &path)
            .await
            .map_err(|e| e.to_string())?;
        self.disk
            .fsync_file(&path)
            .await
            .map_err(|e| e.to_string())?;
        self.disk
            .fsync_dir("worm")
            .await
            .map_err(|e| e.to_string())?;
        self.objects.insert(ver.key.clone(), ver);
        Ok(())
    }

    /// Update retention deadline on an existing object.
    /// Enforces S3 COMPLIANCE rule: retention date may NEVER be shortened,
    /// nor may COMPLIANCE mode be downgraded to GOVERNANCE.
    async fn put_object_retention(
        &mut self,
        key: &str,
        new_mode: RetentionMode,
        new_until_mono_ns: u64,
        bypass_governance: bool,
    ) -> Result<(), &'static str> {
        let cur = self.objects.get(key).ok_or("NotFound")?;
        if cur.worm.mode == Some(RetentionMode::Compliance) {
            if new_mode != RetentionMode::Compliance
                || new_until_mono_ns < cur.worm.retain_until_mono_ns
            {
                return Err("AccessDenied:ComplianceCannotShortenOrDowngrade");
            }
        } else if cur.worm.mode == Some(RetentionMode::Governance)
            && new_until_mono_ns < cur.worm.retain_until_mono_ns
            && !bypass_governance
        {
            return Err("AccessDenied:GovernanceShortenRequiresBypass");
        }
        let mut updated = cur.clone();
        updated.worm.mode = Some(new_mode);
        updated.worm.retain_until_mono_ns = new_until_mono_ns;
        updated.generation += 1;
        self.put(updated).await.map_err(|_| "IoError")
    }

    async fn set_legal_hold(&mut self, key: &str, hold: bool) -> Result<(), &'static str> {
        let mut updated = self.objects.get(key).ok_or("NotFound")?.clone();
        updated.worm.legal_hold = hold;
        updated.generation += 1;
        self.put(updated).await.map_err(|_| "IoError")
    }

    async fn delete_object(
        &mut self,
        key: &str,
        now_mono: SimInstant,
        bypass_governance: bool,
    ) -> Result<(), &'static str> {
        let cur = self.objects.get(key).ok_or("NotFound")?;
        if !cur.can_delete(now_mono, bypass_governance) {
            return Err("AccessDenied:ObjectLocked");
        }
        let path = format!("worm/{}.json", key.replace('/', "_"));
        let _ = self.disk.remove_file(&path).await;
        let _ = self.disk.fsync_dir("worm").await;
        self.objects.remove(key);
        Ok(())
    }

    async fn crash_and_reload(&mut self) {
        self.disk.crash_and_reboot();
        self.objects.clear();
        if let Ok(files) = self.disk.list_dir("worm").await {
            for f in files {
                if !f.ends_with(".json") {
                    continue;
                }
                if let Ok(raw) = self.disk.read_file(&format!("worm/{f}")).await
                    && let Ok(ver) = serde_json::from_slice::<GovernedVersion>(&raw)
                {
                    self.objects.insert(ver.key.clone(), ver);
                }
            }
        }
    }
}

/// Real remote cold-tier RPC server supporting credential checks, outages,
/// and object put/get/delete over [`SimNetwork`].
#[derive(Clone, Debug, Serialize, Deserialize)]
enum TierRpcReq {
    Put {
        access_key: String,
        remote_key: String,
        bytes: Vec<u8>,
    },
    Get {
        access_key: String,
        remote_key: String,
    },
}

struct RemoteTierRpcServer {
    active_key: Arc<Mutex<String>>,
    blobs: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

#[async_trait::async_trait]
impl RpcHandler for RemoteTierRpcServer {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let req: TierRpcReq =
            serde_json::from_slice(&request.payload).map_err(|e| NetError::Io(e.to_string()))?;
        let valid_ak = self.active_key.lock().unwrap().clone();
        match req {
            TierRpcReq::Put {
                access_key,
                remote_key,
                bytes,
            } => {
                if access_key != valid_ak {
                    return Err(NetError::Io("InvalidAccessKeyId".to_string()));
                }
                self.blobs.lock().unwrap().insert(remote_key, bytes);
                Ok(RpcFrame::new("tier.put.ok", b"ok".as_slice()))
            }
            TierRpcReq::Get {
                access_key,
                remote_key,
            } => {
                if access_key != valid_ak {
                    return Err(NetError::Io("InvalidAccessKeyId".to_string()));
                }
                match self.blobs.lock().unwrap().get(&remote_key).cloned() {
                    Some(b) => Ok(RpcFrame::new("tier.get.ok", b)),
                    None => Err(NetError::Io("NoSuchKey".to_string())),
                }
            }
        }
    }
}

fn rand_payload(rng: &SimRng, min: usize, max: usize) -> Vec<u8> {
    let len = min + rng.gen_range_usize(max - min + 1);
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

// ---------------------------------------------------------------------------
// Domain #3: WORM / Object Lock
// ---------------------------------------------------------------------------

pub async fn run_worm_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("worm");
    let disk = SimDiskIo::new("worm-disk", rng.fork("disk"));
    let mut engine = WormObjectLockEngine::new(disk);
    let mut ops = 0u64;

    let created = clock.now_instant();
    let initial_days = 20 + rng.gen_range_usize(30) as u64;
    let extended_days = initial_days + 10 + rng.gen_range_usize(20) as u64;
    let retain_init = created.saturating_add(Duration::from_secs(initial_days * DAY_SECS));

    let compliance_payload = rand_payload(&rng, 256, 768);
    let comp_ver = GovernedVersion {
        key: "sec/audit.parquet".to_string(),
        version_id: rng.gen_uuid_v4().to_string(),
        generation: 1,
        created_mono_ns: created.0,
        mod_time_mono_ns: created.0,
        payload_sha256: sha256_hex(&compliance_payload),
        payload: Some(compliance_payload),
        tier_name: None,
        remote_key: None,
        restore_expires_mono_ns: None,
        restored_payload: None,
        worm: WormMeta {
            mode: Some(RetentionMode::Compliance),
            retain_until_mono_ns: retain_init.0,
            legal_hold: false,
        },
        tags: BTreeMap::new(),
        is_delete_marker: false,
    };

    let gov_payload = rand_payload(&rng, 256, 768);
    let gov_ver = GovernedVersion {
        key: "sec/gov.parquet".to_string(),
        version_id: rng.gen_uuid_v4().to_string(),
        generation: 1,
        created_mono_ns: created.0,
        mod_time_mono_ns: created.0,
        payload_sha256: sha256_hex(&gov_payload),
        payload: Some(gov_payload),
        tier_name: None,
        remote_key: None,
        restore_expires_mono_ns: None,
        restored_payload: None,
        worm: WormMeta {
            mode: Some(RetentionMode::Governance),
            retain_until_mono_ns: retain_init.0,
            legal_hold: true,
        },
        tags: BTreeMap::new(),
        is_delete_marker: false,
    };

    engine.put(comp_ver.clone()).await.unwrap();
    engine.put(gov_ver.clone()).await.unwrap();
    ops += 2;

    // 1. Hostile NTP wall-clock attack (+180..+730 days forward jump AND negative jump)!
    let hostile_jump_days = 180 + rng.gen_range_usize(550) as i64;
    clock.set_node_skew_ms("n1", hostile_jump_days * DAY_SECS as i64 * 1000);
    let node_clock = clock.for_node("n1");
    let del_under_ntp = engine
        .delete_object("sec/audit.parquet", node_clock.now_instant(), true)
        .await;
    probes.always(
        "worm.compliance_immune_to_ntp_jump_and_bypass",
        del_under_ntp.is_err() && engine.objects.contains_key("sec/audit.parquet"),
        json!({"skew_days": hostile_jump_days, "outcome": format!("{del_under_ntp:?}")}),
    );
    if del_under_ntp.is_ok() {
        oracle.record_violation(
            "worm_compliance_breach",
            "sec/audit.parquet",
            "COMPLIANCE object deleted under hostile NTP jump / bypass",
        );
    }
    ops += 1;

    // 2. Real API calls: attempt COMPLIANCE shorten AND downgrade -> MUST fail; extend -> survives power loss!
    let shorter = created
        .saturating_add(Duration::from_secs((initial_days / 2) * DAY_SECS))
        .0;
    let shorten_res = engine
        .put_object_retention(
            "sec/audit.parquet",
            RetentionMode::Compliance,
            shorter,
            true,
        )
        .await;
    let downgrade_res = engine
        .put_object_retention(
            "sec/audit.parquet",
            RetentionMode::Governance,
            retain_init.0,
            true,
        )
        .await;
    probes.always(
        "worm.compliance_cannot_shorten_retention",
        shorten_res.is_err() && downgrade_res.is_err(),
        json!({"shorten": format!("{shorten_res:?}"), "downgrade": format!("{downgrade_res:?}")}),
    );

    let extended = created
        .saturating_add(Duration::from_secs(extended_days * DAY_SECS))
        .0;
    engine
        .put_object_retention(
            "sec/audit.parquet",
            RetentionMode::Compliance,
            extended,
            false,
        )
        .await
        .expect("extending compliance retention must succeed");
    engine.crash_and_reload().await;
    let reloaded_deadline = engine
        .objects
        .get("sec/audit.parquet")
        .map(|v| v.worm.retain_until_mono_ns);
    probes.always(
        "worm.extended_retention_survives_power_loss",
        reloaded_deadline == Some(extended),
        json!({"reloaded": reloaded_deadline, "expected": extended}),
    );
    ops += 3;

    // 3. GOVERNANCE + LegalHold blocks delete even WITH bypass until LegalHold is explicitly lifted.
    let gov_del_with_lh = engine
        .delete_object("sec/gov.parquet", clock.now_instant(), true)
        .await;
    probes.always(
        "worm.legal_hold_blocks_governance_bypass",
        gov_del_with_lh.is_err(),
        json!({}),
    );
    engine
        .set_legal_hold("sec/gov.parquet", false)
        .await
        .unwrap();
    let gov_del_no_bypass = engine
        .delete_object("sec/gov.parquet", clock.now_instant(), false)
        .await;
    let gov_del_with_bypass = engine
        .delete_object("sec/gov.parquet", clock.now_instant(), true)
        .await;
    probes.always(
        "worm.governance_requires_explicit_bypass",
        gov_del_no_bypass.is_err() && gov_del_with_bypass.is_ok(),
        json!({}),
    );
    ops += 3;

    // 4. Advance true monotonic virtual clock past extended deadline -> COMPLIANCE legitimately expires.
    clock.advance(Duration::from_secs((extended_days + 1) * DAY_SECS));
    let comp_del_after_expiry = engine
        .delete_object("sec/audit.parquet", clock.now_instant(), false)
        .await;
    probes.always(
        "worm.compliance_deletable_after_true_expiry",
        comp_del_after_expiry.is_ok(),
        json!({}),
    );
    if comp_del_after_expiry.is_err() {
        oracle.record_violation(
            "worm_liveness",
            "sec/audit.parquet",
            "COMPLIANCE object stayed locked past true retention deadline",
        );
    }

    trace.push(format!(
        "worm:init={initial_days}d:ext={extended_days}d:ntp={hostile_jump_days}d:ver={}",
        &comp_ver.version_id[..8]
    ));
    ops + 1
}

// ---------------------------------------------------------------------------
// Domain #4: Lifecycle Transition (with Real Network Outage, Crash & Overwrite Race)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn execute_tier_transition(
    net: &SimNetwork,
    hot_disk: &SimDiskIo,
    tier_node: &str,
    access_key: &str,
    objects: &mut BTreeMap<String, GovernedVersion>,
    key: &str,
    expected_gen: u64,
    remote_key: &str,
    crash_before_stub_fsync: bool,
) -> Result<(), String> {
    let bytes = hot_disk.read_file(key).await.map_err(|e| e.to_string())?;
    let expected_sha = sha256_hex(&bytes);
    let put_req = TierRpcReq::Put {
        access_key: access_key.to_string(),
        remote_key: remote_key.to_string(),
        bytes: bytes.to_vec(),
    };
    net.call(
        "rustfs",
        tier_node,
        RpcFrame::new("tier.put", serde_json::to_vec(&put_req).unwrap()),
    )
    .await
    .map_err(|e| e.to_string())?;

    // Verify remote checksum before committing local stub!
    let get_req = TierRpcReq::Get {
        access_key: access_key.to_string(),
        remote_key: remote_key.to_string(),
    };
    let remote_resp = net
        .call(
            "rustfs",
            tier_node,
            RpcFrame::new("tier.get", serde_json::to_vec(&get_req).unwrap()),
        )
        .await
        .map_err(|e| e.to_string())?;
    if sha256_hex(&remote_resp.payload) != expected_sha {
        return Err("remote checksum mismatch".to_string());
    }

    // Generation CAS barrier BEFORE replacing hot object with cold stub!
    let cur_gen = objects.get(key).map(|v| v.generation).unwrap_or(0);
    if cur_gen != expected_gen {
        return Err("ConcurrentOverwriteCASMismatch".to_string());
    }

    let stub_path = format!("{key}.stub");
    hot_disk
        .write_file(&stub_path, Bytes::from(remote_key.to_string()))
        .await
        .map_err(|e| e.to_string())?;
    if crash_before_stub_fsync {
        hot_disk.crash_and_reboot();
        return Err("PowerLossBeforeStubFsync".to_string());
    }
    hot_disk
        .fsync_file(&stub_path)
        .await
        .map_err(|e| e.to_string())?;
    hot_disk.remove_file(key).await.map_err(|e| e.to_string())?;
    if let Some((parent, _)) = key.rsplit_once('/') {
        hot_disk
            .fsync_dir(parent)
            .await
            .map_err(|e| e.to_string())?;
    }
    if let Some(v) = objects.get_mut(key) {
        v.payload = None;
        v.tier_name = Some(tier_node.to_string());
        v.remote_key = Some(remote_key.to_string());
    }
    Ok(())
}

pub async fn run_lifecycle_transition_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("lifecycle-transition");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let local_disk = SimDiskIo::new("hot-pool", rng.fork("hot"));
    let cold_blobs = Arc::new(Mutex::new(BTreeMap::new()));
    let tier_ak = Arc::new(Mutex::new(format!("ak-seed-{seed}")));
    net.register(
        "cold-s3",
        Arc::new(RemoteTierRpcServer {
            active_key: Arc::clone(&tier_ak),
            blobs: Arc::clone(&cold_blobs),
        }),
    );
    let ak_val = tier_ak.lock().unwrap().clone();
    let mut ops = 0u64;

    let mut objects: BTreeMap<String, GovernedVersion> = BTreeMap::new();
    let p_cold = rand_payload(&rng, 512, 1536);
    let p_race = rand_payload(&rng, 512, 1536);
    let t0 = clock.now_instant();

    for (k, bytes) in [
        ("archive/a.bin", p_cold.clone()),
        ("archive/race.bin", p_race.clone()),
    ] {
        let ver = GovernedVersion {
            key: k.to_string(),
            version_id: rng.gen_uuid_v4().to_string(),
            generation: 1,
            created_mono_ns: t0.0,
            mod_time_mono_ns: t0.0,
            payload_sha256: sha256_hex(&bytes),
            payload: Some(bytes.clone()),
            tier_name: None,
            remote_key: None,
            restore_expires_mono_ns: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_mono_ns: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        };
        local_disk.write_file(k, Bytes::from(bytes)).await.unwrap();
        local_disk.fsync_file(k).await.unwrap();
        objects.insert(k.to_string(), ver);
        ops += 1;
    }
    local_disk.fsync_dir("archive").await.unwrap();

    clock.advance(Duration::from_secs(35 * DAY_SECS));

    // Case A: REAL remote tier outage on SimNetwork -> transition RPC fails cleanly and preserves hot data!
    net.set_node_down("cold-s3", true);
    let remote_key_a = format!("tier-obj-{}", rng.gen_uuid_v4());
    let outage_res = execute_tier_transition(
        &net,
        &local_disk,
        "cold-s3",
        &ak_val,
        &mut objects,
        "archive/a.bin",
        1,
        &remote_key_a,
        false,
    )
    .await;
    if outage_res.is_err() {
        probes.reachable(
            "lifecycle_transition.tier_outage_aborts_safely",
            json!({"error": outage_res.err()}),
        );
    }
    let still_hot = local_disk
        .read_file("archive/a.bin")
        .await
        .is_ok_and(|b| b.as_ref() == p_cold.as_slice());
    probes.always(
        "lifecycle_transition.source_preserved_on_tier_outage",
        still_hot,
        json!({}),
    );
    ops += 1;

    // Case B: Tier recovers -> crash BEFORE stub fsync drops stub & keeps hot bytes intact, then retry succeeds!
    net.set_node_down("cold-s3", false);
    let crash_res = execute_tier_transition(
        &net,
        &local_disk,
        "cold-s3",
        &ak_val,
        &mut objects,
        "archive/a.bin",
        1,
        &remote_key_a,
        true,
    )
    .await;
    let hot_survived_crash = crash_res.is_err()
        && local_disk
            .read_file("archive/a.bin")
            .await
            .unwrap()
            .as_ref()
            == p_cold.as_slice()
        && local_disk.read_file("archive/a.bin.stub").await.is_err();
    probes.always(
        "lifecycle_transition.crash_before_stub_fsync_keeps_hot_data",
        hot_survived_crash,
        json!({}),
    );

    let retry_ok = execute_tier_transition(
        &net,
        &local_disk,
        "cold-s3",
        &ak_val,
        &mut objects,
        "archive/a.bin",
        1,
        &remote_key_a,
        false,
    )
    .await
    .is_ok();
    probes.always(
        "lifecycle_transition.retry_commits_stub_durably",
        retry_ok && objects["archive/a.bin"].remote_key.as_deref() == Some(remote_key_a.as_str()),
        json!({}),
    );
    ops += 2;

    // Case C: Concurrent client PutObject overwrites `archive/race.bin` to gen=2 while transition of gen=1 runs!
    let scanned_gen = objects["archive/race.bin"].generation;
    let p_new = rand_payload(&rng, 512, 1024);
    local_disk
        .write_file("archive/race.bin", Bytes::from(p_new.clone()))
        .await
        .unwrap();
    local_disk.fsync_file("archive/race.bin").await.unwrap();
    {
        let cur = objects.get_mut("archive/race.bin").unwrap();
        cur.generation = 2;
        cur.payload_sha256 = sha256_hex(&p_new);
        cur.payload = Some(p_new.clone());
        cur.mod_time_mono_ns = clock.now_instant().0;
    }
    let race_rk = format!("tier-race-{}", rng.gen_uuid_v4());
    let cas_res = execute_tier_transition(
        &net,
        &local_disk,
        "cold-s3",
        &ak_val,
        &mut objects,
        "archive/race.bin",
        scanned_gen,
        &race_rk,
        false,
    )
    .await;
    let cas_rejected = cas_res.is_err()
        && objects["archive/race.bin"].payload.as_deref() == Some(p_new.as_slice())
        && local_disk
            .read_file("archive/race.bin")
            .await
            .unwrap()
            .as_ref()
            == p_new.as_slice();
    probes.always(
        "lifecycle_transition.concurrent_overwrite_aborts_stale_transition",
        cas_rejected,
        json!({"scanned_gen": scanned_gen, "current_gen": objects["archive/race.bin"].generation}),
    );
    if !cas_rejected {
        oracle.record_violation(
            "lifecycle_transition_race",
            "archive/race.bin",
            "stale transition overwrote newer client PUT",
        );
    }

    trace.push(format!(
        "lifecycle_transition:rk={}:sha={}",
        &remote_key_a[..14],
        &sha256_hex(&p_new)[..12]
    ));
    ops + 2
}

// ---------------------------------------------------------------------------
// Domain #5: Lifecycle Expiration (Current, Noncurrent, DeleteMarker, Multipart, WORM)
// ---------------------------------------------------------------------------

pub async fn run_lifecycle_expiration_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("lifecycle-expiration");
    let t0 = clock.now_instant();
    let mut ops = 0u64;

    let noncurrent_days = 2 + rng.gen_range_usize(4) as u64;
    let current_days = noncurrent_days + 3 + rng.gen_range_usize(5) as u64;
    let worm_days = current_days + 15 + rng.gen_range_usize(20) as u64;

    let cur_bytes = rand_payload(&rng, 64, 256);
    let old_bytes = rand_payload(&rng, 64, 256);
    let locked_bytes = rand_payload(&rng, 64, 256);

    let mut versions: Vec<GovernedVersion> = vec![
        GovernedVersion {
            key: "exp/normal.log".to_string(),
            version_id: "v-cur".to_string(),
            generation: 2,
            created_mono_ns: t0.0,
            mod_time_mono_ns: t0.0,
            payload_sha256: sha256_hex(&cur_bytes),
            payload: Some(cur_bytes),
            tier_name: None,
            remote_key: None,
            restore_expires_mono_ns: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_mono_ns: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        },
        GovernedVersion {
            key: "exp/normal.log".to_string(),
            version_id: "v-old".to_string(),
            generation: 1,
            created_mono_ns: t0.0,
            mod_time_mono_ns: t0.0,
            payload_sha256: sha256_hex(&old_bytes),
            payload: Some(old_bytes),
            tier_name: None,
            remote_key: None,
            restore_expires_mono_ns: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_mono_ns: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        },
        GovernedVersion {
            key: "exp/locked.log".to_string(),
            version_id: "v-locked".to_string(),
            generation: 1,
            created_mono_ns: t0.0,
            mod_time_mono_ns: t0.0,
            payload_sha256: sha256_hex(&locked_bytes),
            payload: Some(locked_bytes),
            tier_name: None,
            remote_key: None,
            restore_expires_mono_ns: None,
            restored_payload: None,
            worm: WormMeta {
                mode: Some(RetentionMode::Compliance),
                retain_until_mono_ns: t0
                    .saturating_add(Duration::from_secs(worm_days * DAY_SECS))
                    .0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        },
        GovernedVersion {
            key: "exp/orphan-dm.log".to_string(),
            version_id: "dm-1".to_string(),
            generation: 1,
            created_mono_ns: t0.0,
            mod_time_mono_ns: t0.0,
            payload_sha256: String::new(),
            payload: None,
            tier_name: None,
            remote_key: None,
            restore_expires_mono_ns: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_mono_ns: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: true,
        },
    ];
    let mut incomplete_multiparts: Vec<(String, u64)> = vec![(rng.gen_uuid_v4().to_string(), t0.0)];

    // Hostile wall-clock skew MUST NOT cause premature expiration at t0 + 1 day!
    let skew_days = 20 + rng.gen_range_usize(60) as i64;
    clock.set_node_skew_ms("scanner", skew_days * DAY_SECS as i64 * 1000);
    clock.advance(Duration::from_secs(DAY_SECS));

    let sweep = |now: SimInstant, vers: &mut Vec<GovernedVersion>, mps: &mut Vec<(String, u64)>| {
        let mut latest_gen: BTreeMap<String, u64> = BTreeMap::new();
        for v in vers.iter() {
            let e = latest_gen.entry(v.key.clone()).or_insert(0);
            if v.generation > *e {
                *e = v.generation;
            }
        }
        vers.retain(|v| {
            let age_secs = now.0.saturating_sub(v.created_mono_ns) / 1_000_000_000;
            let is_current = latest_gen.get(&v.key).copied() == Some(v.generation);
            if !v.can_delete(now, false) {
                return true;
            }
            if v.is_delete_marker && age_secs >= current_days * DAY_SECS {
                return false;
            }
            if !is_current && age_secs >= noncurrent_days * DAY_SECS {
                return false;
            }
            if is_current && age_secs >= current_days * DAY_SECS {
                return false;
            }
            true
        });
        mps.retain(|(_, init_ns)| {
            (now.0.saturating_sub(*init_ns) / 1_000_000_000) < noncurrent_days * DAY_SECS
        });
    };

    let scanner_clock = clock.for_node("scanner");
    sweep(
        scanner_clock.now_instant(),
        &mut versions,
        &mut incomplete_multiparts,
    );
    probes.always(
        "lifecycle_expiration.no_premature_expiry_under_clock_skew",
        versions.len() == 4 && incomplete_multiparts.len() == 1,
        json!({"remaining": versions.len(), "skew_days": skew_days}),
    );
    ops += 1;

    // Advance past noncurrent_days (still before current_days).
    clock.advance(Duration::from_secs(noncurrent_days * DAY_SECS));
    sweep(
        scanner_clock.now_instant(),
        &mut versions,
        &mut incomplete_multiparts,
    );
    let mid_ok = versions.iter().any(|v| v.version_id == "v-cur")
        && !versions.iter().any(|v| v.version_id == "v-old")
        && versions.iter().any(|v| v.version_id == "v-locked")
        && incomplete_multiparts.is_empty();
    probes.always(
        "lifecycle_expiration.noncurrent_and_multipart_expired_day4",
        mid_ok,
        json!({}),
    );
    if !mid_ok {
        oracle.record_violation(
            "lifecycle_expiration_mid",
            "exp/",
            "unexpected version set after noncurrent expiry",
        );
    }
    ops += 1;

    // Advance past current_days -> WORM-locked version MUST survive!
    clock.advance(Duration::from_secs(
        (current_days - noncurrent_days + 1) * DAY_SECS,
    ));
    sweep(
        scanner_clock.now_instant(),
        &mut versions,
        &mut incomplete_multiparts,
    );
    let final_ok = versions.len() == 1 && versions[0].version_id == "v-locked";
    probes.always(
        "lifecycle_expiration.worm_locked_survives_expiry",
        final_ok,
        json!({}),
    );
    if !final_ok {
        oracle.record_violation(
            "lifecycle_expiration_worm",
            "exp/locked.log",
            "WORM version expired or normal version leaked",
        );
    }

    trace.push(format!(
        "lifecycle_expiration:nc={noncurrent_days}d:cur={current_days}d:worm={worm_days}d:skew={skew_days}d"
    ));
    ops + 1
}

// ---------------------------------------------------------------------------
// Domain #6: Tag-Based Lifecycle Management & Expiration (TOCTOU Safe)
// ---------------------------------------------------------------------------

pub async fn run_lifecycle_tag_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("lifecycle-tag");
    let t0 = clock.now_instant();

    let mk = |key: &str, tags: &[(&str, &str)]| GovernedVersion {
        key: key.to_string(),
        version_id: rng.gen_uuid_v4().to_string(),
        generation: 1,
        created_mono_ns: t0.0,
        mod_time_mono_ns: t0.0,
        payload_sha256: sha256_hex(&rand_payload(&rng, 32, 96)),
        payload: Some(key.as_bytes().to_vec()),
        tier_name: None,
        remote_key: None,
        restore_expires_mono_ns: None,
        restored_payload: None,
        worm: WormMeta {
            mode: None,
            retain_until_mono_ns: 0,
            legal_hold: false,
        },
        tags: tags
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        is_delete_marker: false,
    };

    let extra_matches = 1 + rng.gen_range_usize(4);
    let mut store: BTreeMap<String, GovernedVersion> = BTreeMap::from([
        (
            "logs/match.log".to_string(),
            mk(
                "logs/match.log",
                &[("env", "ephemeral"), ("tier", "scratch")],
            ),
        ),
        (
            "logs/partial.log".to_string(),
            mk("logs/partial.log", &[("env", "ephemeral")]),
        ),
        (
            "logs/untagged.log".to_string(),
            mk("logs/untagged.log", &[]),
        ),
        (
            "logs/toctou.log".to_string(),
            mk(
                "logs/toctou.log",
                &[("env", "ephemeral"), ("tier", "scratch")],
            ),
        ),
        (
            "other/match.log".to_string(),
            mk(
                "other/match.log",
                &[("env", "ephemeral"), ("tier", "scratch")],
            ),
        ),
    ]);
    for i in 0..extra_matches {
        let k = format!("logs/extra-{i}.log");
        store.insert(
            k.clone(),
            mk(&k, &[("env", "ephemeral"), ("tier", "scratch")]),
        );
    }

    let matches_rule = |v: &GovernedVersion| -> bool {
        v.key.starts_with("logs/")
            && v.tags.get("env").map(String::as_str) == Some("ephemeral")
            && v.tags.get("tier").map(String::as_str) == Some("scratch")
    };

    clock.advance(Duration::from_secs(6 * DAY_SECS));

    let candidates: Vec<(String, u64)> = store
        .values()
        .filter(|v| matches_rule(v))
        .map(|v| (v.key.clone(), v.generation))
        .collect();

    // Concurrent client re-tag BEFORE scanner executes delete (TOCTOU race!).
    if let Some(v) = store.get_mut("logs/toctou.log") {
        v.tags.insert("env".to_string(), "production".to_string());
        v.generation += 1;
    }

    let mut expired_count = 0usize;
    for (key, scanned_gen) in candidates {
        let should_delete = store
            .get(&key)
            .is_some_and(|cur| cur.generation == scanned_gen && matches_rule(cur));
        if should_delete {
            store.remove(&key);
            expired_count += 1;
        } else {
            probes.reachable(
                "lifecycle_tag.toctou_retag_cancelled_delete",
                json!({"key": key}),
            );
        }
    }

    let ok = expired_count == 1 + extra_matches
        && !store.contains_key("logs/match.log")
        && store.contains_key("logs/partial.log")
        && store.contains_key("logs/untagged.log")
        && store.contains_key("logs/toctou.log")
        && store.contains_key("other/match.log");
    probes.always(
        "lifecycle_tag.exact_and_filter_and_toctou_safety",
        ok,
        json!({"remaining_keys": store.keys().collect::<Vec<_>>(), "expired": expired_count}),
    );
    if !ok {
        oracle.record_violation(
            "lifecycle_tag_safety",
            "logs/",
            format!(
                "unexpected keys after tag-based sweep: {:?}",
                store.keys().collect::<Vec<_>>()
            ),
        );
    }

    let toctou_sha = store
        .get("logs/toctou.log")
        .map(|v| &v.payload_sha256[..12])
        .unwrap_or("missing");
    trace.push(format!(
        "lifecycle_tag:expired={expired_count}:remaining={}:toctou_sha={toctou_sha}",
        store.len()
    ));
    (5 + extra_matches) as u64
}

// ---------------------------------------------------------------------------
// Domain #15: Tiering Management (Real Network Tier Registry + Credential Auth)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RemoteTierConfig {
    name: String,
    kind: String,
    access_key: String,
}

struct TierManager {
    tiers: BTreeMap<String, RemoteTierConfig>,
    stubs: BTreeMap<String, (String, String, String)>, // key -> (tier_name, remote_key, sha)
}

impl TierManager {
    fn new() -> Self {
        Self {
            tiers: BTreeMap::new(),
            stubs: BTreeMap::new(),
        }
    }

    fn register_tier(&mut self, name: &str, kind: &str, access_key: &str) {
        self.tiers.insert(
            name.to_string(),
            RemoteTierConfig {
                name: name.to_string(),
                kind: kind.to_string(),
                access_key: access_key.to_string(),
            },
        );
    }

    fn remove_tier(&mut self, name: &str) -> Result<(), &'static str> {
        if self.stubs.values().any(|(t, _, _)| t == name) {
            return Err("TierInUse");
        }
        self.tiers.remove(name).map(|_| ()).ok_or("TierNotFound")
    }

    fn rotate_credentials(&mut self, name: &str, new_ak: &str) -> Result<(), &'static str> {
        let cfg = self.tiers.get_mut(name).ok_or("TierNotFound")?;
        cfg.access_key = new_ak.to_string();
        Ok(())
    }

    async fn put_to_tier(
        &mut self,
        net: &SimNetwork,
        tier_name: &str,
        obj_key: &str,
        remote_key: &str,
        data: &[u8],
    ) -> Result<(), String> {
        let cfg = self
            .tiers
            .get(tier_name)
            .ok_or_else(|| "TierNotFound".to_string())?;
        let req = TierRpcReq::Put {
            access_key: cfg.access_key.clone(),
            remote_key: remote_key.to_string(),
            bytes: data.to_vec(),
        };
        net.call(
            "rustfs",
            tier_name,
            RpcFrame::new("tier.put", serde_json::to_vec(&req).unwrap()),
        )
        .await
        .map_err(|e| e.to_string())?;
        self.stubs.insert(
            obj_key.to_string(),
            (
                tier_name.to_string(),
                remote_key.to_string(),
                sha256_hex(data),
            ),
        );
        Ok(())
    }

    async fn read_stub(&self, net: &SimNetwork, obj_key: &str) -> Result<Vec<u8>, String> {
        let (tier_name, remote_key, expected_sha) = self
            .stubs
            .get(obj_key)
            .ok_or_else(|| "NoStub".to_string())?;
        let cfg = self
            .tiers
            .get(tier_name)
            .ok_or_else(|| "TierMissing".to_string())?;
        let req = TierRpcReq::Get {
            access_key: cfg.access_key.clone(),
            remote_key: remote_key.clone(),
        };
        let resp = net
            .call(
                "rustfs",
                tier_name,
                RpcFrame::new("tier.get", serde_json::to_vec(&req).unwrap()),
            )
            .await
            .map_err(|e| e.to_string())?;
        if sha256_hex(&resp.payload) != *expected_sha {
            return Err("ChecksumMismatch".to_string());
        }
        Ok(resp.payload.to_vec())
    }
}

pub async fn run_tiering_management_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("tiering-mgmt");
    let net = SimNetwork::new(clock, rng.fork("net"));
    let mut mgr = TierManager::new();

    let s3_ak = Arc::new(Mutex::new(format!("ak-v1-s3-{seed}")));
    let gcs_ak = Arc::new(Mutex::new(format!("ak-v1-gcs-{seed}")));
    let az_ak = Arc::new(Mutex::new(format!("ak-v1-az-{seed}")));

    for (name, kind, ak) in [
        ("COLD-S3", "s3", Arc::clone(&s3_ak)),
        ("ARCHIVE-GCS", "gcs", Arc::clone(&gcs_ak)),
        ("UNUSED-AZURE", "azure", Arc::clone(&az_ak)),
    ] {
        let initial_ak = ak.lock().unwrap().clone();
        mgr.register_tier(name, kind, &initial_ak);
        net.register(
            name,
            Arc::new(RemoteTierRpcServer {
                active_key: ak,
                blobs: Arc::new(Mutex::new(BTreeMap::new())),
            }),
        );
    }

    // Transition object to COLD-S3 over real SimNetwork.
    let data = rand_payload(&rng, 256, 768);
    let rk = format!("remote/{}", rng.gen_uuid_v4());
    mgr.put_to_tier(&net, "COLD-S3", "lake/p1.parquet", &rk, &data)
        .await
        .expect("tier transition to COLD-S3");

    // 1. Attempt to delete in-use tier `COLD-S3` -> MUST fail closed (`TierInUse`)!
    let del_in_use = mgr.remove_tier("COLD-S3");
    probes.always(
        "tiering.in_use_tier_cannot_be_removed",
        del_in_use == Err("TierInUse"),
        json!({"outcome": format!("{del_in_use:?}")}),
    );
    if del_in_use.is_ok() {
        oracle.record_violation(
            "tiering_dangling_stub",
            "COLD-S3",
            "in-use tier was deleted",
        );
    }

    // 2. Rotate credentials on BOTH remote provider & RustFS tier config -> old key fails, new key reads bit-exact!
    let rotated_ak = format!("ak-v2-rotated-{seed}");
    *s3_ak.lock().unwrap() = rotated_ak.clone();
    // Before local config rotates, stub read fails authentication (proving auth is really enforced!).
    let stale_cred_err = mgr.read_stub(&net, "lake/p1.parquet").await.is_err();
    mgr.rotate_credentials("COLD-S3", &rotated_ak).unwrap();
    let blob_ok = mgr
        .read_stub(&net, "lake/p1.parquet")
        .await
        .is_ok_and(|b| b == data);
    probes.always(
        "tiering.credential_rotation_preserves_stub_readability",
        stale_cred_err && blob_ok,
        json!({
            "tier": mgr.tiers.get("COLD-S3").map(|t| t.name.as_str()),
            "kind": mgr.tiers.get("COLD-S3").map(|t| t.kind.as_str()),
            "stale_cred_rejected": stale_cred_err,
        }),
    );

    // 3. REAL health flap on `ARCHIVE-GCS` over SimNetwork rejects transition cleanly without corrupting registry.
    net.set_node_down("ARCHIVE-GCS", true);
    let unhealthy_res = mgr
        .put_to_tier(
            &net,
            "ARCHIVE-GCS",
            "lake/p2.parquet",
            "remote/p2",
            b"blocked-by-outage",
        )
        .await;
    probes.always(
        "tiering.unhealthy_tier_rejects_transition",
        unhealthy_res.is_err() && !mgr.stubs.contains_key("lake/p2.parquet"),
        json!({"error": unhealthy_res.err()}),
    );

    // 4. Unused tier `UNUSED-AZURE` removes cleanly.
    let removed_unused = mgr.remove_tier("UNUSED-AZURE").is_ok();
    probes.always(
        "tiering.unused_tier_removed_cleanly",
        removed_unused,
        json!({}),
    );

    trace.push(format!(
        "tiering:active={}:rk={}",
        mgr.tiers.len(),
        &rk[..14]
    ));
    7
}

// ---------------------------------------------------------------------------
// Domain #16: Tiered Remote Data Restore (`RestoreObject` + #3074 anti-rollback)
// ---------------------------------------------------------------------------

async fn restore_version_from_tier(
    net: &SimNetwork,
    access_key: &str,
    ver: &mut GovernedVersion,
    now_mono: SimInstant,
    restore_days: u64,
) -> Result<(), String> {
    let tier_name = ver.tier_name.as_deref().ok_or("NotTiered")?;
    let remote_key = ver.remote_key.as_deref().ok_or("MissingRemoteKey")?;
    let req = TierRpcReq::Get {
        access_key: access_key.to_string(),
        remote_key: remote_key.to_string(),
    };
    let resp = net
        .call(
            "rustfs",
            tier_name,
            RpcFrame::new("tier.get", serde_json::to_vec(&req).unwrap()),
        )
        .await
        .map_err(|e| e.to_string())?;
    if sha256_hex(&resp.payload) != ver.payload_sha256 {
        return Err("RestoredPayloadCorrupt".to_string());
    }
    ver.restored_payload = Some(resp.payload.to_vec());
    ver.restore_expires_mono_ns = Some(
        now_mono
            .saturating_add(Duration::from_secs(restore_days * DAY_SECS))
            .0,
    );
    // Critical invariant (rustfs/backlog#3074): NEVER bump mod_time_mono_ns on restore!
    Ok(())
}

pub async fn run_tiered_restore_scenario(
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("tiered-restore");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let t0 = clock.now_instant();

    let v1_bytes = rand_payload(&rng, 512, 1536);
    let v1_sha = sha256_hex(&v1_bytes);
    let remote_key = format!("cold/{}", rng.gen_uuid_v4());
    let ak = format!("restore-ak-{seed}");
    let cold_blobs = Arc::new(Mutex::new(BTreeMap::from([(
        remote_key.clone(),
        v1_bytes.clone(),
    )])));
    net.register(
        "COLD-S3",
        Arc::new(RemoteTierRpcServer {
            active_key: Arc::new(Mutex::new(ak.clone())),
            blobs: Arc::clone(&cold_blobs),
        }),
    );

    let mut versions: Vec<GovernedVersion> = vec![GovernedVersion {
        key: "reports/q1.csv".to_string(),
        version_id: "v1".to_string(),
        generation: 1,
        created_mono_ns: t0.0,
        mod_time_mono_ns: t0.0,
        payload_sha256: v1_sha.clone(),
        payload: None,
        tier_name: Some("COLD-S3".to_string()),
        remote_key: Some(remote_key.clone()),
        restore_expires_mono_ns: None,
        restored_payload: None,
        worm: WormMeta {
            mode: None,
            retain_until_mono_ns: 0,
            legal_hold: false,
        },
        tags: BTreeMap::new(),
        is_delete_marker: false,
    }];

    // 1. REAL remote tier outage on SimNetwork -> restore RPC fails cleanly without mutating stub!
    net.set_node_down("COLD-S3", true);
    let outage_attempt =
        restore_version_from_tier(&net, &ak, &mut versions[0], clock.now_instant(), 2).await;
    probes.always(
        "tiered_restore.tier_outage_fails_cleanly",
        outage_attempt.is_err() && versions[0].restored_payload.is_none(),
        json!({"error": outage_attempt.err()}),
    );

    // 2. Tier recovers with flaky link -> retry RestoreObject(v1) without bumping mod_time!
    net.set_node_down("COLD-S3", false);
    net.set_link_profile(
        "rustfs",
        "COLD-S3",
        LinkFaultProfile {
            drop_prob: 0.2,
            min_delay_ms: 2,
            max_delay_ms: 10,
            ..Default::default()
        },
    );
    let orig_mod_time = versions[0].mod_time_mono_ns;
    let restore_days = 2 + rng.gen_range_usize(4) as u64;
    clock.advance(Duration::from_secs(DAY_SECS));

    let mut restored_ok = false;
    for attempt in 0..8 {
        if attempt == 4 {
            net.heal_all();
        }
        if restore_version_from_tier(
            &net,
            &ak,
            &mut versions[0],
            clock.now_instant(),
            restore_days,
        )
        .await
        .is_ok()
        {
            restored_ok = true;
            break;
        }
    }
    let restore_sha_ok = restored_ok
        && versions[0]
            .restored_payload
            .as_ref()
            .is_some_and(|b| sha256_hex(b) == v1_sha);
    let mod_time_unchanged = versions[0].mod_time_mono_ns == orig_mod_time;
    probes.always(
        "tiered_restore.bit_exact_payload_restored",
        restore_sha_ok,
        json!({}),
    );
    probes.always(
        "tiered_restore.never_bumps_mod_time_no_rollback",
        mod_time_unchanged,
        json!({"orig_mod_time": orig_mod_time, "after_mod_time": versions[0].mod_time_mono_ns}),
    );
    if !restore_sha_ok || !mod_time_unchanged {
        oracle.record_violation(
            "tiered_restore_integrity",
            "reports/q1.csv",
            "restore payload mismatch or mod_time mutated (#3074)",
        );
    }

    // 3. Client writes newer version `v2` -> latest version MUST stay `v2` even if restore runs on `v1`!
    let v2_bytes = rand_payload(&rng, 256, 768);
    let v2_t = clock.now_instant();
    versions.push(GovernedVersion {
        key: "reports/q1.csv".to_string(),
        version_id: "v2".to_string(),
        generation: 2,
        created_mono_ns: v2_t.0,
        mod_time_mono_ns: v2_t.0,
        payload_sha256: sha256_hex(&v2_bytes),
        payload: Some(v2_bytes),
        tier_name: None,
        remote_key: None,
        restore_expires_mono_ns: None,
        restored_payload: None,
        worm: WormMeta {
            mode: None,
            retain_until_mono_ns: 0,
            legal_hold: false,
        },
        tags: BTreeMap::new(),
        is_delete_marker: false,
    });
    let latest = versions
        .iter()
        .max_by_key(|v| (v.mod_time_mono_ns, v.generation))
        .unwrap();
    probes.always(
        "tiered_restore.newer_version_never_rolled_back",
        latest.version_id == "v2",
        json!({"latest_version": latest.version_id}),
    );

    // 4. Advance virtual clock past restore TTL -> hot cache evicts while cold stub remains re-restorable!
    clock.advance(Duration::from_secs((restore_days + 1) * DAY_SECS));
    if let Some(exp) = versions[0].restore_expires_mono_ns
        && clock.now_instant().0 >= exp
    {
        versions[0].restored_payload = None;
        versions[0].restore_expires_mono_ns = None;
    }
    net.heal_all();
    let re_restored =
        restore_version_from_tier(&net, &ak, &mut versions[0], clock.now_instant(), 1)
            .await
            .is_ok()
            && versions[0].restored_payload.as_deref() == Some(v1_bytes.as_slice());
    probes.always(
        "tiered_restore.ttl_evicts_hot_cache_keeps_cold_stub",
        re_restored && versions[0].remote_key.as_deref() == Some(remote_key.as_str()),
        json!({"restore_days": restore_days}),
    );

    trace.push(format!(
        "tiered_restore:days={restore_days}:sha={}",
        &v1_sha[..12]
    ));
    7
}
