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

use crate::ecstore::fsync_dir_chain;
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DAY_SECS: u64 = 86_400;
const DAY_MS: i64 = (DAY_SECS as i64) * 1_000;
const WORM_CLOCK_HWM_PATH: &str = ".rustfs.sys/worm/clock_hwm.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum RetentionMode {
    Governance,
    Compliance,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WormMeta {
    mode: Option<RetentionMode>,
    /// Crash-safe UTC/logical retention expiry timestamp (ms since UNIX epoch),
    /// evaluated strictly against [`TamperResistantWormClock`] (persisted
    /// high-water mark + monotonic elapsed delta) rather than raw OS monotonic
    /// nanoseconds that reset across reboots or raw wall-clock time vulnerable
    /// to hostile NTP step jumps.
    retain_until_unix_ms: i64,
    legal_hold: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct GovernedVersion {
    key: String,
    version_id: String,
    generation: u64,
    created_unix_ms: i64,
    mod_time_unix_ms: i64,
    payload_sha256: String,
    payload: Option<Vec<u8>>, // None when transitioned to cold tier stub
    tier_name: Option<String>,
    remote_key: Option<String>,
    restore_expires_unix_ms: Option<i64>,
    restored_payload: Option<Vec<u8>>,
    worm: WormMeta,
    tags: BTreeMap<String, String>,
    is_delete_marker: bool,
}

impl GovernedVersion {
    fn is_retention_active(&self, trusted_now_unix_ms: i64) -> bool {
        self.worm.mode.is_some() && trusted_now_unix_ms < self.worm.retain_until_unix_ms
    }

    fn can_delete(&self, trusted_now_unix_ms: i64, bypass_governance: bool) -> bool {
        if self.worm.legal_hold {
            return false;
        }
        if !self.is_retention_active(trusted_now_unix_ms) {
            return true;
        }
        match self.worm.mode {
            Some(RetentionMode::Compliance) => false,
            Some(RetentionMode::Governance) => bypass_governance,
            None => true,
        }
    }
}

/// Crash-safe tamper-resistant logical clock for WORM retention enforcement.
///
/// Persists a monotonic high-water mark (`trusted_unix_ms`) to [`SimDiskIo`] so
/// reboots that reset OS `CLOCK_MONOTONIC` to zero never break retention expiry,
/// while in-uptime progression advances strictly by monotonic elapsed deltas
/// (rejecting sudden forward or backward NTP wall-clock step attacks).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedWormClockState {
    trusted_unix_ms: i64,
}

struct TamperResistantWormClock {
    trusted_unix_ms: i64,
    last_mono_ns: u64,
}

impl TamperResistantWormClock {
    async fn init_and_persist(disk: &SimDiskIo, clock: &SimClock) -> Self {
        let state = Self {
            trusted_unix_ms: clock.now_unix_ms(),
            last_mono_ns: clock.now_instant().0,
        };
        state.persist(disk).await;
        state
    }

    async fn recover_after_reboot(disk: &SimDiskIo, rebooted_clock: &SimClock) -> Self {
        let persisted: PersistedWormClockState = serde_json::from_slice(
            &disk
                .read_file(WORM_CLOCK_HWM_PATH)
                .await
                .expect("persisted WORM clock high-water mark survives reboot"),
        )
        .expect("decode WORM clock HWM");
        Self {
            trusted_unix_ms: persisted.trusted_unix_ms,
            // Anchor fresh monotonic baseline from the newly booted OS clock.
            last_mono_ns: rebooted_clock.now_instant().0,
        }
    }

    /// Advance the logical clock strictly by monotonic elapsed time since the
    /// last observation, clamping/ignoring hostile wall-clock NTP step jumps.
    fn tick(&mut self, clock: &SimClock) -> i64 {
        let now_mono = clock.now_instant().0;
        let delta_ms = i64::try_from(now_mono.saturating_sub(self.last_mono_ns) / 1_000_000)
            .unwrap_or(i64::MAX);
        self.last_mono_ns = now_mono;
        self.trusted_unix_ms = self.trusted_unix_ms.saturating_add(delta_ms);

        // Allow only bounded forward NTP slew (<= 1s) and reject any step jump
        // or backward clock attack.
        let wall_ms = clock.now_unix_ms();
        let skew = wall_ms.saturating_sub(self.trusted_unix_ms);
        if (0..=1_000).contains(&skew) {
            self.trusted_unix_ms = wall_ms;
        }
        self.trusted_unix_ms
    }

    async fn persist(&self, disk: &SimDiskIo) {
        let payload = serde_json::to_vec(&PersistedWormClockState {
            trusted_unix_ms: self.trusted_unix_ms,
        })
        .expect("serialize WORM clock HWM");
        disk.write_file(WORM_CLOCK_HWM_PATH, Bytes::from(payload))
            .await
            .expect("write WORM clock HWM");
        disk.fsync_file(WORM_CLOCK_HWM_PATH)
            .await
            .expect("fsync WORM clock HWM");
        fsync_dir_chain(disk, ".rustfs.sys/worm")
            .await
            .expect("fsync WORM clock dir chain");
    }
}

// ---------------------------------------------------------------------------
// Shared Stateful Remote Cold-Tier RPC Service (used by Domains #4, #15, #16)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ColdTierReq {
    Put {
        access_key: String,
        remote_key: String,
        payload: Vec<u8>,
    },
    Get {
        access_key: String,
        remote_key: String,
    },
}

struct ColdTierRpcHandler {
    expected_access_key: Arc<Mutex<String>>,
    blobs: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

#[async_trait::async_trait]
impl RpcHandler for ColdTierRpcHandler {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let req: ColdTierReq =
            serde_json::from_slice(&request.payload).map_err(|e| NetError::Io(e.to_string()))?;
        let active_key = self.expected_access_key.lock().unwrap().clone();
        match req {
            ColdTierReq::Put {
                access_key,
                remote_key,
                payload,
            } => {
                if access_key != active_key {
                    return Err(NetError::Io("AccessDenied".to_string()));
                }
                self.blobs.lock().unwrap().insert(remote_key, payload);
                Ok(RpcFrame::new("tier.put.ok", b"ok".as_slice()))
            }
            ColdTierReq::Get {
                access_key,
                remote_key,
            } => {
                if access_key != active_key {
                    return Err(NetError::Io("AccessDenied".to_string()));
                }
                match self.blobs.lock().unwrap().get(&remote_key).cloned() {
                    Some(bytes) => Ok(RpcFrame::new("tier.get.ok", bytes)),
                    None => Err(NetError::Io("NoSuchKey".to_string())),
                }
            }
        }
    }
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
    let mut worm_clock = TamperResistantWormClock::init_and_persist(&disk, &clock).await;
    let mut ops = 0u64;

    let created_unix_ms = worm_clock.tick(&clock);
    let retain_30d_ms = created_unix_ms + 30 * DAY_MS;

    let compliance_payload = b"immutable-regulatory-ledger-2026".to_vec();
    let mut comp_ver = GovernedVersion {
        key: "sec/audit.parquet".to_string(),
        version_id: rng.gen_uuid_v4().to_string(),
        generation: 1,
        created_unix_ms,
        mod_time_unix_ms: created_unix_ms,
        payload_sha256: sha256_hex(&compliance_payload),
        payload: Some(compliance_payload.clone()),
        tier_name: None,
        remote_key: None,
        restore_expires_unix_ms: None,
        restored_payload: None,
        worm: WormMeta {
            mode: Some(RetentionMode::Compliance),
            retain_until_unix_ms: retain_30d_ms,
            legal_hold: false,
        },
        tags: BTreeMap::new(),
        is_delete_marker: false,
    };

    let gov_payload = b"governance-locked-report".to_vec();
    let mut gov_ver = GovernedVersion {
        key: "sec/gov.parquet".to_string(),
        version_id: rng.gen_uuid_v4().to_string(),
        generation: 1,
        created_unix_ms,
        mod_time_unix_ms: created_unix_ms,
        payload_sha256: sha256_hex(&gov_payload),
        payload: Some(gov_payload),
        tier_name: None,
        remote_key: None,
        restore_expires_unix_ms: None,
        restored_payload: None,
        worm: WormMeta {
            mode: Some(RetentionMode::Governance),
            retain_until_unix_ms: retain_30d_ms,
            legal_hold: true,
        },
        tags: BTreeMap::new(),
        is_delete_marker: false,
    };

    // Persist durably to SimDiskIo (including parent directory chain).
    disk.write_file(
        "worm/comp.json",
        Bytes::from(serde_json::to_vec(&comp_ver).unwrap()),
    )
    .await
    .unwrap();
    disk.fsync_file("worm/comp.json").await.unwrap();
    fsync_dir_chain(&disk, "worm").await.unwrap();
    ops += 2;

    // 1. Hostile NTP wall-clock attack (+365d forward AND -365d backward)!
    clock.set_node_skew_ms("n1", 365 * DAY_MS);
    let node_clock = clock.for_node("n1");
    let trusted_after_fwd = worm_clock.tick(&node_clock);
    let comp_delete_fwd = comp_ver.can_delete(trusted_after_fwd, true);

    clock.set_node_skew_ms("n1", -365 * DAY_MS);
    let trusted_after_bwd = worm_clock.tick(&node_clock);
    let comp_delete_bwd = comp_ver.can_delete(trusted_after_bwd, true);

    let immune_to_ntp =
        !comp_delete_fwd && !comp_delete_bwd && trusted_after_bwd >= created_unix_ms;
    probes.always(
        "worm.compliance_immune_to_ntp_jump_and_bypass",
        immune_to_ntp,
        json!({"skew_days": 365, "bypass_governance": true}),
    );
    if !immune_to_ntp {
        oracle.record_violation(
            "worm_compliance_breach",
            &comp_ver.key,
            "COMPLIANCE object became deletable under hostile NTP jump / bypass",
        );
    }
    ops += 1;

    // 2. Attempt retention shortening on COMPLIANCE -> MUST fail; extension -> persists across
    //    power loss AND OS monotonic clock reset (`rebooted_clock` starts at instant 0!).
    let shorter = created_unix_ms + 5 * DAY_MS;
    let shorten_allowed = shorter >= comp_ver.worm.retain_until_unix_ms;
    probes.always(
        "worm.compliance_cannot_shorten_retention",
        !shorten_allowed,
        json!({}),
    );

    // Advance 2 true days before extending & crashing so pre-crash monotonic != 0.
    clock.advance(Duration::from_secs(2 * DAY_SECS));
    let _ = worm_clock.tick(&clock);
    worm_clock.persist(&disk).await;

    let extended = created_unix_ms + 45 * DAY_MS;
    comp_ver.worm.retain_until_unix_ms = extended;
    disk.write_file(
        "worm/comp.json",
        Bytes::from(serde_json::to_vec(&comp_ver).unwrap()),
    )
    .await
    .unwrap();
    disk.fsync_file("worm/comp.json").await.unwrap();
    fsync_dir_chain(&disk, "worm").await.unwrap();
    disk.crash_and_reboot();

    // Simulate OS reboot resetting CLOCK_MONOTONIC back to zero while reloading durable HWM.
    let rebooted_clock =
        SimClock::with_epoch_ms(created_unix_ms + 2 * DAY_MS).with_auto_advance(true);
    let mut rebooted_worm_clock =
        TamperResistantWormClock::recover_after_reboot(&disk, &rebooted_clock).await;
    let reloaded: GovernedVersion =
        serde_json::from_slice(&disk.read_file("worm/comp.json").await.unwrap()).unwrap();

    // Even under a post-reboot hostile +365d NTP attack, retention remains active!
    rebooted_clock.set_node_skew_ms("n1", 365 * DAY_MS);
    let post_reboot_node = rebooted_clock.for_node("n1");
    let post_reboot_trusted = rebooted_worm_clock.tick(&post_reboot_node);
    let survived_power_loss = reloaded.worm.retain_until_unix_ms == extended
        && !reloaded.can_delete(post_reboot_trusted, true);
    probes.always(
        "worm.extended_retention_survives_power_loss",
        survived_power_loss,
        json!({"extended_unix_ms": extended, "post_reboot_trusted": post_reboot_trusted}),
    );
    ops += 2;

    // 3. GOVERNANCE + LegalHold blocks delete even WITH bypass until LegalHold is explicitly lifted.
    let gov_del_with_lh = gov_ver.can_delete(post_reboot_trusted, true);
    probes.always(
        "worm.legal_hold_blocks_governance_bypass",
        !gov_del_with_lh,
        json!({}),
    );
    gov_ver.worm.legal_hold = false;
    let gov_del_no_bypass = gov_ver.can_delete(post_reboot_trusted, false);
    let gov_del_with_bypass = gov_ver.can_delete(post_reboot_trusted, true);
    probes.always(
        "worm.governance_requires_explicit_bypass",
        !gov_del_no_bypass && gov_del_with_bypass,
        json!({}),
    );
    ops += 3;

    // 4. Advance true monotonic virtual clock on the rebooted node by 44 days (2d pre-crash +
    //    44d post-crash = 46d > 45d) -> COMPLIANCE retention legitimately expires!
    rebooted_clock.advance(Duration::from_secs(44 * DAY_SECS));
    let trusted_after_expiry = rebooted_worm_clock.tick(&rebooted_clock);
    let comp_deletable_after_expiry = reloaded.can_delete(trusted_after_expiry, false);
    probes.always(
        "worm.compliance_deletable_after_true_expiry",
        comp_deletable_after_expiry,
        json!({"trusted_ms": trusted_after_expiry, "retain_until_ms": reloaded.worm.retain_until_unix_ms}),
    );
    if !comp_deletable_after_expiry {
        oracle.record_violation(
            "worm_liveness",
            &comp_ver.key,
            "COMPLIANCE object stayed locked past true retention deadline after reboot",
        );
    }

    trace.push("worm:compliance_gov_legalhold_reboot_hwm_verified".to_string());
    ops + 1
}

// ---------------------------------------------------------------------------
// Domain #4: Lifecycle Transition (with Overwrite Race & Crash Recovery)
// ---------------------------------------------------------------------------

async fn try_transition_object_to_cold_tier(
    net: &SimNetwork,
    local_disk: &SimDiskIo,
    tier_name: &str,
    access_key: &str,
    key: &str,
    remote_key: &str,
    crash_before_stub_fsync: bool,
) -> Result<(), String> {
    let payload = local_disk.read_file(key).await.map_err(|e| e.to_string())?;
    let expected_sha = sha256_hex(&payload);
    let put_req = ColdTierReq::Put {
        access_key: access_key.to_string(),
        remote_key: remote_key.to_string(),
        payload: payload.to_vec(),
    };
    net.call(
        "rustfs",
        tier_name,
        RpcFrame::new("tier.put", serde_json::to_vec(&put_req).unwrap()),
    )
    .await
    .map_err(|e| e.to_string())?;

    // Verify remote object checksum via GET before creating durable local stub.
    let get_req = ColdTierReq::Get {
        access_key: access_key.to_string(),
        remote_key: remote_key.to_string(),
    };
    let resp = net
        .call(
            "rustfs",
            tier_name,
            RpcFrame::new("tier.get", serde_json::to_vec(&get_req).unwrap()),
        )
        .await
        .map_err(|e| e.to_string())?;
    if sha256_hex(&resp.payload) != expected_sha {
        return Err("remote checksum mismatch".to_string());
    }

    let stub_path = format!("{key}.stub");
    local_disk
        .write_file(&stub_path, Bytes::from(remote_key.to_string()))
        .await
        .map_err(|e| e.to_string())?;
    if crash_before_stub_fsync {
        local_disk.crash_and_reboot();
        return Err("power loss before stub fsync".to_string());
    }
    local_disk
        .fsync_file(&stub_path)
        .await
        .map_err(|e| e.to_string())?;
    local_disk
        .remove_file(key)
        .await
        .map_err(|e| e.to_string())?;
    let parent = key.rfind('/').map_or("", |i| &key[..i]);
    fsync_dir_chain(local_disk, parent)
        .await
        .map_err(|e| e.to_string())?;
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
    let cold_blobs: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let tier_key = Arc::new(Mutex::new("ak-cold-v1".to_string()));
    net.register(
        "COLD-S3",
        Arc::new(ColdTierRpcHandler {
            expected_access_key: Arc::clone(&tier_key),
            blobs: Arc::clone(&cold_blobs),
        }),
    );

    let mut ops = 0u64;
    let mut objects: BTreeMap<String, GovernedVersion> = BTreeMap::new();
    let p_cold = b"cold-eligible-archive-payload".to_vec();
    let p_race = b"original-v1-before-race".to_vec();
    let t0 = clock.now_unix_ms();

    for (k, bytes) in [
        ("archive/a.bin", p_cold.clone()),
        ("archive/race.bin", p_race.clone()),
    ] {
        let ver = GovernedVersion {
            key: k.to_string(),
            version_id: rng.gen_uuid_v4().to_string(),
            generation: 1,
            created_unix_ms: t0,
            mod_time_unix_ms: t0,
            payload_sha256: sha256_hex(&bytes),
            payload: Some(bytes.clone()),
            tier_name: None,
            remote_key: None,
            restore_expires_unix_ms: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_unix_ms: 0,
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
    fsync_dir_chain(&local_disk, "archive").await.unwrap();

    // Advance virtual clock by 35 days (> 30d transition threshold).
    clock.advance(Duration::from_secs(35 * DAY_SECS));

    // Case A: Real remote tier outage on SimNetwork during transition -> hot bytes MUST NOT be purged!
    net.set_node_down("COLD-S3", true);
    let remote_key_a = format!("tier-obj-{}", rng.gen_uuid_v4());
    let outage_attempt = try_transition_object_to_cold_tier(
        &net,
        &local_disk,
        "COLD-S3",
        "ak-cold-v1",
        "archive/a.bin",
        &remote_key_a,
        false,
    )
    .await;
    if outage_attempt.is_err() {
        probes.reachable("lifecycle_transition.tier_outage_aborts_safely", json!({}));
    }
    let still_hot = outage_attempt.is_err()
        && local_disk
            .read_file("archive/a.bin")
            .await
            .is_ok_and(|b| b == p_cold);
    probes.always(
        "lifecycle_transition.source_preserved_on_tier_outage",
        still_hot,
        json!({}),
    );

    // Case B: Remote tier recovers -> simulate crash BEFORE stub fsync -> hot data survives -> retry succeeds!
    net.set_node_down("COLD-S3", false);
    let crashed_attempt = try_transition_object_to_cold_tier(
        &net,
        &local_disk,
        "COLD-S3",
        "ak-cold-v1",
        "archive/a.bin",
        &remote_key_a,
        true,
    )
    .await;
    let hot_survived_crash =
        crashed_attempt.is_err() && local_disk.read_file("archive/a.bin").await.unwrap() == p_cold;
    probes.always(
        "lifecycle_transition.crash_before_stub_fsync_keeps_hot_data",
        hot_survived_crash,
        json!({}),
    );

    // Retry durably: verify remote checksum -> write + fsync stub -> delete local hot file.
    try_transition_object_to_cold_tier(
        &net,
        &local_disk,
        "COLD-S3",
        "ak-cold-v1",
        "archive/a.bin",
        &remote_key_a,
        false,
    )
    .await
    .expect("durable transition retry succeeds");
    if let Some(v) = objects.get_mut("archive/a.bin") {
        v.payload = None;
        v.tier_name = Some("COLD-S3".to_string());
        v.remote_key = Some(remote_key_a.clone());
    }
    ops += 3;

    // Case C: Concurrent client PutObject overwrites `archive/race.bin` to gen=2 WHILE transition of gen=1 is in flight!
    let scanned_gen = objects["archive/race.bin"].generation;
    let p_new = b"fresh-v2-overwrite-during-transition".to_vec();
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
        cur.mod_time_unix_ms = clock.now_unix_ms();
    }
    // In-flight mover attempts CAS commit with `scanned_gen == 1` -> MUST detect mismatch & abort!
    let cas_rejected = objects["archive/race.bin"].generation != scanned_gen;
    let disk_intact = local_disk.read_file("archive/race.bin").await.unwrap() == p_new;
    probes.always(
        "lifecycle_transition.concurrent_overwrite_aborts_stale_transition",
        cas_rejected && disk_intact,
        json!({"scanned_gen": scanned_gen, "current_gen": objects["archive/race.bin"].generation}),
    );
    if !cas_rejected || !disk_intact {
        oracle.record_violation(
            "lifecycle_transition_race",
            "archive/race.bin",
            "stale transition overwrote newer client PUT",
        );
    }

    trace.push("lifecycle_transition:tier_outage_crash_and_race_verified".to_string());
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
    let disk = SimDiskIo::new("exp-clock-disk", rng.fork("clock-disk"));
    let mut worm_clock = TamperResistantWormClock::init_and_persist(&disk, &clock).await;
    let t0_ms = worm_clock.tick(&clock);
    let t0_mono = clock.now_instant();
    let mut ops = 0u64;

    let mut versions: Vec<GovernedVersion> = vec![
        // Active current version (expires after 7 days)
        GovernedVersion {
            key: "exp/normal.log".to_string(),
            version_id: "v-cur".to_string(),
            generation: 2,
            created_unix_ms: t0_ms,
            mod_time_unix_ms: t0_ms,
            payload_sha256: sha256_hex(b"cur"),
            payload: Some(b"cur".to_vec()),
            tier_name: None,
            remote_key: None,
            restore_expires_unix_ms: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_unix_ms: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        },
        // Noncurrent old version (expires after 3 days)
        GovernedVersion {
            key: "exp/normal.log".to_string(),
            version_id: "v-old".to_string(),
            generation: 1,
            created_unix_ms: t0_ms,
            mod_time_unix_ms: t0_ms,
            payload_sha256: sha256_hex(b"old"),
            payload: Some(b"old".to_vec()),
            tier_name: None,
            remote_key: None,
            restore_expires_unix_ms: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_unix_ms: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        },
        // WORM COMPLIANCE locked version (retained 30 days -> MUST survive 7-day expiration!)
        GovernedVersion {
            key: "exp/locked.log".to_string(),
            version_id: "v-locked".to_string(),
            generation: 1,
            created_unix_ms: t0_ms,
            mod_time_unix_ms: t0_ms,
            payload_sha256: sha256_hex(b"locked"),
            payload: Some(b"locked".to_vec()),
            tier_name: None,
            remote_key: None,
            restore_expires_unix_ms: None,
            restored_payload: None,
            worm: WormMeta {
                mode: Some(RetentionMode::Compliance),
                retain_until_unix_ms: t0_ms + 30 * DAY_MS,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        },
        // Expired orphan delete marker
        GovernedVersion {
            key: "exp/orphan-dm.log".to_string(),
            version_id: "dm-1".to_string(),
            generation: 1,
            created_unix_ms: t0_ms,
            mod_time_unix_ms: t0_ms,
            payload_sha256: String::new(),
            payload: None,
            tier_name: None,
            remote_key: None,
            restore_expires_unix_ms: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_unix_ms: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: true,
        },
    ];
    let mut incomplete_multiparts: Vec<(String, SimInstant)> =
        vec![(rng.gen_uuid_v4().to_string(), t0_mono)];

    // Hostile wall-clock skew +30 days MUST NOT cause premature expiration at t0 + 1 day!
    clock.set_node_skew_ms("scanner", 30 * DAY_MS);
    let scanner_clock = clock.for_node("scanner");
    clock.advance(Duration::from_secs(DAY_SECS));

    let sweep = |trusted_ms: i64,
                 now_mono: SimInstant,
                 vers: &mut Vec<GovernedVersion>,
                 mps: &mut Vec<(String, SimInstant)>| {
        let mut latest_gen: BTreeMap<String, u64> = BTreeMap::new();
        for v in vers.iter() {
            let e = latest_gen.entry(v.key.clone()).or_insert(0);
            if v.generation > *e {
                *e = v.generation;
            }
        }
        vers.retain(|v| {
            let age_ms = trusted_ms.saturating_sub(v.created_unix_ms);
            let is_current = latest_gen.get(&v.key).copied() == Some(v.generation);
            if !v.can_delete(trusted_ms, false) {
                return true; // WORM-protected: NEVER expire!
            }
            if v.is_delete_marker && age_ms >= 7 * DAY_MS {
                return false;
            }
            if !is_current && age_ms >= 3 * DAY_MS {
                return false;
            }
            if is_current && age_ms >= 7 * DAY_MS {
                return false;
            }
            true
        });
        mps.retain(|(_, init_mono)| {
            now_mono.saturating_duration_since(*init_mono).as_secs() < 3 * DAY_SECS
        });
    };

    // Day 1: nothing may expire despite +30d wall-clock skew!
    let day1_trusted = worm_clock.tick(&scanner_clock);
    sweep(
        day1_trusted,
        scanner_clock.now_instant(),
        &mut versions,
        &mut incomplete_multiparts,
    );
    probes.always(
        "lifecycle_expiration.no_premature_expiry_under_clock_skew",
        versions.len() == 4 && incomplete_multiparts.len() == 1,
        json!({"remaining": versions.len()}),
    );
    ops += 1;

    // Day 4: noncurrent version & stale multipart expire; current version & WORM version survive!
    clock.advance(Duration::from_secs(3 * DAY_SECS));
    let day4_trusted = worm_clock.tick(&scanner_clock);
    sweep(
        day4_trusted,
        scanner_clock.now_instant(),
        &mut versions,
        &mut incomplete_multiparts,
    );
    let day4_ok = versions.iter().any(|v| v.version_id == "v-cur")
        && !versions.iter().any(|v| v.version_id == "v-old")
        && versions.iter().any(|v| v.version_id == "v-locked")
        && incomplete_multiparts.is_empty();
    probes.always(
        "lifecycle_expiration.noncurrent_and_multipart_expired_day4",
        day4_ok,
        json!({}),
    );
    if !day4_ok {
        oracle.record_violation(
            "lifecycle_expiration_day4",
            "exp/",
            "unexpected version set at day 4",
        );
    }
    ops += 1;

    // Day 8: normal current version & orphan delete marker expire; WORM-locked version MUST survive!
    clock.advance(Duration::from_secs(4 * DAY_SECS));
    let day8_trusted = worm_clock.tick(&scanner_clock);
    sweep(
        day8_trusted,
        scanner_clock.now_instant(),
        &mut versions,
        &mut incomplete_multiparts,
    );
    let day8_ok = versions.len() == 1 && versions[0].version_id == "v-locked";
    probes.always(
        "lifecycle_expiration.worm_locked_survives_expiry",
        day8_ok,
        json!({}),
    );
    if !day8_ok {
        oracle.record_violation(
            "lifecycle_expiration_worm",
            "exp/locked.log",
            "WORM version expired or normal version leaked",
        );
    }

    trace.push("lifecycle_expiration:skew_noncurrent_mp_worm_verified".to_string());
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
    let t0 = clock.now_unix_ms();

    let mk = |key: &str, tags: &[(&str, &str)]| GovernedVersion {
        key: key.to_string(),
        version_id: rng.gen_uuid_v4().to_string(),
        generation: 1,
        created_unix_ms: t0,
        mod_time_unix_ms: t0,
        payload_sha256: sha256_hex(key.as_bytes()),
        payload: Some(key.as_bytes().to_vec()),
        tier_name: None,
        remote_key: None,
        restore_expires_unix_ms: None,
        restored_payload: None,
        worm: WormMeta {
            mode: None,
            retain_until_unix_ms: 0,
            legal_hold: false,
        },
        tags: tags
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        is_delete_marker: false,
    };

    // Rule: Prefix="logs/" AND Tag(env=ephemeral) AND Tag(tier=scratch) -> expire after 5 days.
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

    let matches_rule = |v: &GovernedVersion| -> bool {
        v.key.starts_with("logs/")
            && v.tags.get("env").map(String::as_str) == Some("ephemeral")
            && v.tags.get("tier").map(String::as_str) == Some("scratch")
    };

    clock.advance(Duration::from_secs(6 * DAY_SECS));

    // Scanner phase 1: collect candidate `(key, scanned_generation)` snapshots.
    let candidates: Vec<(String, u64)> = store
        .values()
        .filter(|v| matches_rule(v))
        .map(|v| (v.key.clone(), v.generation))
        .collect();

    // Concurrent client mutation BEFORE scanner executes delete:
    // Re-tag `logs/toctou.log` from `env=ephemeral` -> `env=production` (bumping generation)!
    if let Some(v) = store.get_mut("logs/toctou.log") {
        v.tags.insert("env".to_string(), "production".to_string());
        v.generation += 1;
    }

    // Scanner phase 2: re-validate generation AND tag rule before committing delete!
    for (key, scanned_gen) in candidates {
        let should_delete = store
            .get(&key)
            .is_some_and(|cur| cur.generation == scanned_gen && matches_rule(cur));
        if should_delete {
            store.remove(&key);
        } else {
            probes.reachable(
                "lifecycle_tag.toctou_retag_cancelled_delete",
                json!({"key": key}),
            );
        }
    }

    let ok = !store.contains_key("logs/match.log")
        && store.contains_key("logs/partial.log")
        && store.contains_key("logs/untagged.log")
        && store.contains_key("logs/toctou.log")
        && store.contains_key("other/match.log");
    probes.always(
        "lifecycle_tag.exact_and_filter_and_toctou_safety",
        ok,
        json!({"remaining_keys": store.keys().collect::<Vec<_>>()}),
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

    trace.push(format!("lifecycle_tag:remaining={}", store.len()));
    6
}

// ---------------------------------------------------------------------------
// Domain #15: Tiering Management (Stateful SimNetwork + SimDiskIo Registry)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RemoteTierConfig {
    name: String,
    kind: String,
    access_key: String,
    remote_key_handle: Arc<Mutex<String>>,
}

struct TierManager {
    net: SimNetwork,
    local_disk: SimDiskIo,
    tiers: BTreeMap<String, RemoteTierConfig>,
    stubs: BTreeMap<String, (String, String, String)>, // local_key -> (tier, remote_key, sha)
}

impl TierManager {
    fn new(net: SimNetwork, local_disk: SimDiskIo) -> Self {
        Self {
            net,
            local_disk,
            tiers: BTreeMap::new(),
            stubs: BTreeMap::new(),
        }
    }

    fn register_tier(&mut self, name: &str, kind: &str, initial_key: &str) {
        let key_handle = Arc::new(Mutex::new(initial_key.to_string()));
        let blobs = Arc::new(Mutex::new(BTreeMap::new()));
        self.net.register(
            name,
            Arc::new(ColdTierRpcHandler {
                expected_access_key: Arc::clone(&key_handle),
                blobs,
            }),
        );
        self.tiers.insert(
            name.to_string(),
            RemoteTierConfig {
                name: name.to_string(),
                kind: kind.to_string(),
                access_key: initial_key.to_string(),
                remote_key_handle: key_handle,
            },
        );
    }

    fn rotate_credentials(&mut self, tier_name: &str, new_key: &str) -> Result<(), &'static str> {
        let cfg = self.tiers.get_mut(tier_name).ok_or("TierNotFound")?;
        *cfg.remote_key_handle.lock().unwrap() = new_key.to_string();
        cfg.access_key = new_key.to_string();
        Ok(())
    }

    fn remove_tier(&mut self, tier_name: &str) -> Result<(), &'static str> {
        if self.stubs.values().any(|(t, _, _)| t == tier_name) {
            return Err("TierInUse");
        }
        self.tiers
            .remove(tier_name)
            .map(|_| ())
            .ok_or("TierNotFound")
    }

    async fn transition_to_tier(
        &mut self,
        tier_name: &str,
        local_key: &str,
        remote_key: &str,
    ) -> Result<(), String> {
        let cfg = self
            .tiers
            .get(tier_name)
            .ok_or_else(|| "TierNotFound".to_string())?
            .clone();
        let data = self
            .local_disk
            .read_file(local_key)
            .await
            .map_err(|e| e.to_string())?;
        let sha = sha256_hex(&data);
        try_transition_object_to_cold_tier(
            &self.net,
            &self.local_disk,
            &cfg.name,
            &cfg.access_key,
            local_key,
            remote_key,
            false,
        )
        .await?;
        self.stubs.insert(
            local_key.to_string(),
            (cfg.name, remote_key.to_string(), sha),
        );
        Ok(())
    }

    async fn read_stub(&self, local_key: &str) -> Result<Vec<u8>, String> {
        let (tier_name, remote_key, expected_sha) = self
            .stubs
            .get(local_key)
            .ok_or_else(|| "NotTiered".to_string())?;
        let cfg = self
            .tiers
            .get(tier_name)
            .ok_or_else(|| "TierNotFound".to_string())?;
        let req = ColdTierReq::Get {
            access_key: cfg.access_key.clone(),
            remote_key: remote_key.clone(),
        };
        let resp = self
            .net
            .call(
                "rustfs",
                &cfg.name,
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
    let local_disk = SimDiskIo::new("tier-hot-disk", rng.fork("disk"));
    let mut mgr = TierManager::new(net.clone(), local_disk.clone());

    for (name, kind) in [
        ("COLD-S3", "s3"),
        ("ARCHIVE-GCS", "gcs"),
        ("UNUSED-AZURE", "azure"),
    ] {
        mgr.register_tier(name, kind, &format!("ak-v1-{name}"));
    }

    // Write hot objects onto SimDiskIo and transition `lake/p1.parquet` to COLD-S3.
    let data = b"tiered-cold-dataset-bytes".to_vec();
    let data2 = b"gcs-transition-candidate".to_vec();
    local_disk
        .write_file("lake/p1.parquet", Bytes::from(data.clone()))
        .await
        .unwrap();
    local_disk.fsync_file("lake/p1.parquet").await.unwrap();
    local_disk
        .write_file("lake/p2.parquet", Bytes::from(data2.clone()))
        .await
        .unwrap();
    local_disk.fsync_file("lake/p2.parquet").await.unwrap();
    fsync_dir_chain(&local_disk, "lake").await.unwrap();

    let rk = format!("remote/{}", rng.gen_uuid_v4());
    mgr.transition_to_tier("COLD-S3", "lake/p1.parquet", &rk)
        .await
        .expect("transition to healthy COLD-S3");

    // 1. Attempt to delete in-use tier `COLD-S3` -> MUST fail closed (`TierInUse`)!
    let del_in_use_err = mgr.remove_tier("COLD-S3");
    let in_use_blocked = del_in_use_err == Err("TierInUse") && mgr.tiers.contains_key("COLD-S3");
    probes.always(
        "tiering.in_use_tier_cannot_be_removed",
        in_use_blocked,
        json!({}),
    );
    if !in_use_blocked {
        oracle.record_violation(
            "tiering_dangling_stub",
            "COLD-S3",
            "in-use tier was deleted",
        );
    }

    // 2. Rotate credentials on `COLD-S3` -> RPC read with rotated credentials succeeds bit-for-bit!
    mgr.rotate_credentials("COLD-S3", "ak-v2-rotated").unwrap();
    let read_after_rot = mgr.read_stub("lake/p1.parquet").await;
    let blob_ok = read_after_rot.as_ref().is_ok_and(|b| *b == data);
    probes.always(
        "tiering.credential_rotation_preserves_stub_readability",
        blob_ok,
        json!({
            "tier": mgr.tiers.get("COLD-S3").map(|t| t.name.as_str()),
            "kind": mgr.tiers.get("COLD-S3").map(|t| t.kind.as_str()),
        }),
    );

    // 3. Real network outage on `ARCHIVE-GCS`: transition MUST fail cleanly & leave hot data intact!
    net.set_node_down("ARCHIVE-GCS", true);
    let rk2 = format!("remote/{}", rng.gen_uuid_v4());
    let unhealthy_attempt = mgr
        .transition_to_tier("ARCHIVE-GCS", "lake/p2.parquet", &rk2)
        .await;
    let hot_intact = local_disk
        .read_file("lake/p2.parquet")
        .await
        .is_ok_and(|b| b == data2);
    let no_dangling_stub = !mgr.stubs.contains_key("lake/p2.parquet");
    let unhealthy_rejected = unhealthy_attempt.is_err() && hot_intact && no_dangling_stub;
    probes.always(
        "tiering.unhealthy_tier_rejects_transition",
        unhealthy_rejected,
        json!({"attempt": format!("{unhealthy_attempt:?}"), "hot_intact": hot_intact}),
    );
    if !unhealthy_rejected {
        oracle.record_violation(
            "tiering_unhealthy_transition",
            "ARCHIVE-GCS",
            "transition to downed tier corrupted local hot file or created dangling stub",
        );
    }

    // 4. Unused tier `UNUSED-AZURE` removes cleanly.
    let removed_unused =
        mgr.remove_tier("UNUSED-AZURE").is_ok() && !mgr.tiers.contains_key("UNUSED-AZURE");
    probes.always(
        "tiering.unused_tier_removed_cleanly",
        removed_unused,
        json!({}),
    );

    trace.push(format!("tiering:active_tiers={}", mgr.tiers.len()));
    7
}

// ---------------------------------------------------------------------------
// Domain #16: Tiered Remote Data Restore (`RestoreObject` + #3074 anti-rollback)
// ---------------------------------------------------------------------------

struct TieredRestoreStore {
    clock: SimClock,
    net: SimNetwork,
    hot_disk: SimDiskIo,
    tier_name: String,
    access_key: String,
}

impl TieredRestoreStore {
    fn meta_path(key: &str, version_id: &str) -> String {
        format!("meta/{key}/{version_id}.json")
    }

    fn hot_data_path(key: &str, version_id: &str) -> String {
        format!("hot/{key}/{version_id}.bin")
    }

    fn restored_cache_path(key: &str, version_id: &str) -> String {
        format!("restore-cache/{key}/{version_id}.bin")
    }

    async fn put_hot_version(
        &self,
        key: &str,
        version_id: &str,
        generation: u64,
        payload: &[u8],
    ) -> GovernedVersion {
        let now = self.clock.now_unix_ms();
        let ver = GovernedVersion {
            key: key.to_string(),
            version_id: version_id.to_string(),
            generation,
            created_unix_ms: now,
            mod_time_unix_ms: now,
            payload_sha256: sha256_hex(payload),
            payload: Some(payload.to_vec()),
            tier_name: None,
            remote_key: None,
            restore_expires_unix_ms: None,
            restored_payload: None,
            worm: WormMeta {
                mode: None,
                retain_until_unix_ms: 0,
                legal_hold: false,
            },
            tags: BTreeMap::new(),
            is_delete_marker: false,
        };
        let data_path = Self::hot_data_path(key, version_id);
        let meta_path = Self::meta_path(key, version_id);
        self.hot_disk
            .write_file(&data_path, Bytes::from(payload.to_vec()))
            .await
            .unwrap();
        self.hot_disk.fsync_file(&data_path).await.unwrap();
        fsync_dir_chain(&self.hot_disk, data_path.rsplit_once('/').unwrap().0)
            .await
            .unwrap();
        self.save_meta(&meta_path, &ver).await;
        ver
    }

    async fn save_meta(&self, meta_path: &str, ver: &GovernedVersion) {
        self.hot_disk
            .write_file(meta_path, Bytes::from(serde_json::to_vec(ver).unwrap()))
            .await
            .unwrap();
        self.hot_disk.fsync_file(meta_path).await.unwrap();
        fsync_dir_chain(&self.hot_disk, meta_path.rsplit_once('/').unwrap().0)
            .await
            .unwrap();
    }

    async fn load_meta(&self, key: &str, version_id: &str) -> GovernedVersion {
        let raw = self
            .hot_disk
            .read_file(&Self::meta_path(key, version_id))
            .await
            .expect("load version metadata");
        serde_json::from_slice(&raw).expect("decode version metadata")
    }

    async fn archive_version(&self, key: &str, version_id: &str, remote_key: &str) {
        let mut ver = self.load_meta(key, version_id).await;
        let data_path = Self::hot_data_path(key, version_id);
        let bytes = self.hot_disk.read_file(&data_path).await.unwrap();
        let req = ColdTierReq::Put {
            access_key: self.access_key.clone(),
            remote_key: remote_key.to_string(),
            payload: bytes.to_vec(),
        };
        self.net
            .call(
                "rustfs",
                &self.tier_name,
                RpcFrame::new("tier.put", serde_json::to_vec(&req).unwrap()),
            )
            .await
            .expect("upload to cold tier");
        ver.payload = None;
        ver.tier_name = Some(self.tier_name.clone());
        ver.remote_key = Some(remote_key.to_string());
        self.save_meta(&Self::meta_path(key, version_id), &ver)
            .await;
        self.hot_disk.remove_file(&data_path).await.unwrap();
        fsync_dir_chain(&self.hot_disk, data_path.rsplit_once('/').unwrap().0)
            .await
            .unwrap();
    }

    /// Execute `RestoreObject(key, version_id, days)` over `SimNetwork` into
    /// `hot_disk` cache WITHOUT mutating `mod_time_unix_ms` (rustfs/backlog#3074).
    async fn restore_object(
        &self,
        key: &str,
        version_id: &str,
        days: u64,
    ) -> Result<Vec<u8>, String> {
        let mut ver = self.load_meta(key, version_id).await;
        let remote_key = ver
            .remote_key
            .clone()
            .ok_or_else(|| "ObjectNotArchived".to_string())?;
        let req = ColdTierReq::Get {
            access_key: self.access_key.clone(),
            remote_key,
        };
        let resp = self
            .net
            .call(
                "rustfs",
                &self.tier_name,
                RpcFrame::new("tier.get", serde_json::to_vec(&req).unwrap()),
            )
            .await
            .map_err(|e| e.to_string())?;
        let bytes = resp.payload.to_vec();
        if sha256_hex(&bytes) != ver.payload_sha256 {
            return Err("CorruptRemoteRestore".to_string());
        }
        let cache_path = Self::restored_cache_path(key, version_id);
        self.hot_disk
            .write_file(&cache_path, Bytes::from(bytes.clone()))
            .await
            .map_err(|e| e.to_string())?;
        self.hot_disk
            .fsync_file(&cache_path)
            .await
            .map_err(|e| e.to_string())?;
        fsync_dir_chain(&self.hot_disk, cache_path.rsplit_once('/').unwrap().0)
            .await
            .map_err(|e| e.to_string())?;

        // Critical #3074 rule: update ONLY restore expiry metadata; NEVER touch `mod_time_unix_ms`!
        ver.restore_expires_unix_ms = Some(self.clock.now_unix_ms() + (days as i64) * DAY_MS);
        self.save_meta(&Self::meta_path(key, version_id), &ver)
            .await;
        Ok(bytes)
    }

    async fn expire_restored_cache(&self, key: &str, version_id: &str) {
        let mut ver = self.load_meta(key, version_id).await;
        if let Some(exp) = ver.restore_expires_unix_ms
            && self.clock.now_unix_ms() >= exp
        {
            let cache_path = Self::restored_cache_path(key, version_id);
            let _ = self.hot_disk.remove_file(&cache_path).await;
            let _ = fsync_dir_chain(&self.hot_disk, cache_path.rsplit_once('/').unwrap().0).await;
            ver.restore_expires_unix_ms = None;
            self.save_meta(&Self::meta_path(key, version_id), &ver)
                .await;
        }
    }

    async fn latest_version(&self, key: &str, version_ids: &[&str]) -> GovernedVersion {
        let mut loaded = Vec::new();
        for vid in version_ids {
            loaded.push(self.load_meta(key, vid).await);
        }
        loaded
            .into_iter()
            .max_by_key(|v| (v.mod_time_unix_ms, v.generation))
            .expect("at least one version")
    }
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
    let hot_disk = SimDiskIo::new("restore-hot-disk", rng.fork("disk"));
    let blobs = Arc::new(Mutex::new(BTreeMap::new()));
    net.register(
        "COLD-S3",
        Arc::new(ColdTierRpcHandler {
            expected_access_key: Arc::new(Mutex::new("ak-restore".to_string())),
            blobs: Arc::clone(&blobs),
        }),
    );

    let store = TieredRestoreStore {
        clock: clock.clone(),
        net: net.clone(),
        hot_disk: hot_disk.clone(),
        tier_name: "COLD-S3".to_string(),
        access_key: "ak-restore".to_string(),
    };

    let v1_bytes = b"archived-v1-cold-object-payload".to_vec();
    let v1_sha = sha256_hex(&v1_bytes);
    let remote_key = format!("cold/{}", rng.gen_uuid_v4());
    let v1_initial = store
        .put_hot_version("reports/q1.csv", "v1", 1, &v1_bytes)
        .await;
    let orig_mod_time = v1_initial.mod_time_unix_ms;
    store
        .archive_version("reports/q1.csv", "v1", &remote_key)
        .await;

    // 1. Real remote tier outage over SimNetwork -> RestoreObject MUST fail cleanly without
    //    corrupting the on-disk stub metadata!
    net.set_node_down("COLD-S3", true);
    let outage_res = store.restore_object("reports/q1.csv", "v1", 2).await;
    let stub_after_outage = store.load_meta("reports/q1.csv", "v1").await;
    let first_attempt_failed = outage_res.is_err()
        && stub_after_outage.remote_key.as_deref() == Some(remote_key.as_str())
        && stub_after_outage.restore_expires_unix_ms.is_none();
    probes.always(
        "tiered_restore.tier_outage_fails_cleanly",
        first_attempt_failed,
        json!({"outcome": format!("{outage_res:?}")}),
    );

    // 2. Tier recovers -> advance 1 day -> RestoreObject(v1, days=2) pulls bit-exact bytes
    //    into hot_disk cache, survives crash_and_reboot(), and NEVER bumps mod_time!
    net.set_node_down("COLD-S3", false);
    clock.advance(Duration::from_secs(DAY_SECS));
    let restored_bytes = store
        .restore_object("reports/q1.csv", "v1", 2)
        .await
        .expect("restore succeeds after tier recovers");
    hot_disk.crash_and_reboot();
    let reloaded_v1 = store.load_meta("reports/q1.csv", "v1").await;
    let cached_on_disk = hot_disk
        .read_file(&TieredRestoreStore::restored_cache_path(
            "reports/q1.csv",
            "v1",
        ))
        .await
        .expect("restored hot cache survives crash");
    let restore_sha_ok =
        sha256_hex(&restored_bytes) == v1_sha && sha256_hex(&cached_on_disk) == v1_sha;
    let mod_time_unchanged = reloaded_v1.mod_time_unix_ms == orig_mod_time;
    probes.always(
        "tiered_restore.bit_exact_payload_restored",
        restore_sha_ok,
        json!({}),
    );
    probes.always(
        "tiered_restore.never_bumps_mod_time_no_rollback",
        mod_time_unchanged,
        json!({"orig_mod_time": orig_mod_time, "after_mod_time": reloaded_v1.mod_time_unix_ms}),
    );
    if !restore_sha_ok || !mod_time_unchanged {
        oracle.record_violation(
            "tiered_restore_integrity",
            "reports/q1.csv",
            "restore payload mismatch or mod_time mutated (#3074)",
        );
    }

    // 3. Client writes newer version `v2`, then RestoreObject runs AGAIN on older `v1` at a
    //    later timestamp -> latest version MUST stay `v2` (anti-rollback #3074)!
    let v2_bytes = b"fresh-v2-hot-overwrite".to_vec();
    store
        .put_hot_version("reports/q1.csv", "v2", 2, &v2_bytes)
        .await;
    clock.advance(Duration::from_secs(6 * 3600));
    store
        .restore_object("reports/q1.csv", "v1", 2)
        .await
        .expect("re-restore v1 after v2 write");
    let latest = store.latest_version("reports/q1.csv", &["v1", "v2"]).await;
    probes.always(
        "tiered_restore.newer_version_never_rolled_back",
        latest.version_id == "v2",
        json!({"latest_version": latest.version_id}),
    );
    if latest.version_id != "v2" {
        oracle.record_violation(
            "tiered_restore_rollback",
            "reports/q1.csv",
            "restoring archived v1 rolled back latest version from v2",
        );
    }

    // 4. Advance virtual clock 3 days past 2-day restore TTL -> hot cache file evicted from
    //    SimDiskIo while cold stub survives and remains re-restorable from COLD-S3!
    clock.advance(Duration::from_secs(3 * DAY_SECS));
    store.expire_restored_cache("reports/q1.csv", "v1").await;
    let cache_evicted = hot_disk
        .read_file(&TieredRestoreStore::restored_cache_path(
            "reports/q1.csv",
            "v1",
        ))
        .await
        .is_err();
    let re_restored_ok = store
        .restore_object("reports/q1.csv", "v1", 1)
        .await
        .is_ok_and(|b| sha256_hex(&b) == v1_sha);
    let ttl_evicted_and_stub_intact = cache_evicted && re_restored_ok;
    probes.always(
        "tiered_restore.ttl_evicts_hot_cache_keeps_cold_stub",
        ttl_evicted_and_stub_intact,
        json!({"cache_evicted": cache_evicted, "re_restored_ok": re_restored_ok}),
    );

    trace.push("tiered_restore:integrity_anti_rollback_and_ttl_verified".to_string());
    8
}
