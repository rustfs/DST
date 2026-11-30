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

//! Real Tokio [`turmoil`] virtual-TCP multi-node erasure-coded quorum simulation.
//!
//! Exercises virtual TCP framing, concurrent RPC fan-out (`JoinSet`), seeded
//! link latency/jitter, `turmoil::partition`, `turmoil::hold`/`release`, and
//! `turmoil::bounce` (calling [`SimDiskIo::crash_and_reboot`] on the bounced
//! host's durable disk!) over GF(2^8) Reed-Solomon shards with `ProbeRegistry`
//! telemetry and bit-exact SHA-256 verification.

use crate::erasure::{encode, reconstruct, sha256_hex};
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::probe::{ProbeRegistry, ProbeStats};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::RpcFrame;
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use rustfs_dst_runtime::turmoil_net::{
    TurmoilConfig, build_turmoil_sim, read_frame, turmoil_rpc_call, write_frame,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const RPC_PORT: u16 = 9000;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TurmoilShardMeta {
    key: String,
    generation: u64,
    orig_len: usize,
    payload_sha256: String,
    shard_index: usize,
    shard_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ShardPutReq {
    meta: TurmoilShardMeta,
    shard_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ShardRollbackReq {
    key: String,
    generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ShardGetReq {
    key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ShardGetResp {
    meta: TurmoilShardMeta,
    shard_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurmoilClusterReport {
    pub seed: u64,
    pub committed_writes: u64,
    pub rejected_partition_writes: u64,
    pub verified_reads: u64,
    pub trace_sha256: String,
    pub probes: BTreeMap<String, ProbeStats>,
}

/// Run a deterministic virtual-TCP erasure-coded simulation inside Tokio `turmoil`
/// for any supported [`TopologySpec`] (including single-node `1x1` SNSD, single-node
/// multi-disk `1x4` SNMD, and multi-node `4x4`/`3x2`/`4x2`).
pub fn run_turmoil_tcp_quorum_sim_for_topology(
    topology: TopologySpec,
    seed: u64,
) -> Result<TurmoilClusterReport, String> {
    if topology.nodes == 1 {
        return run_turmoil_single_node_sim(topology, seed);
    }
    run_turmoil_tcp_quorum_sim(topology.nodes, seed)
}

fn run_turmoil_single_node_sim(
    topology: TopologySpec,
    seed: u64,
) -> Result<TurmoilClusterReport, String> {
    let rng = SimRng::from_seed(seed).fork("turmoil-single-node");
    let probes = ProbeRegistry::new();
    probes.register_catalog(
        &[
            "turmoil.single_node_tcp_write_read_ok",
            "turmoil.single_node_quorum_or_offline_rejected",
            "turmoil.held_link_timeout_verified",
            "turmoil.host_bounce_crash_survived",
        ],
        &[],
    );

    let min_lat_ms = 1 + rng.gen_range_usize(4) as u64;
    let max_lat_ms = min_lat_ms + 6 + rng.gen_range_usize(12) as u64;
    let cfg = TurmoilConfig {
        seed,
        simulation_duration: Duration::from_secs(45),
        min_message_latency: Duration::from_millis(min_lat_ms),
        max_message_latency: Duration::from_millis(max_lat_ms),
        fail_rate: 0.005 * (1 + rng.gen_range_usize(3)) as f64,
        repair_rate: 0.8,
    };
    let mut sim = build_turmoil_sim(&cfg);

    let drive_count = topology.drives_per_node.max(1);
    let disks: Vec<Arc<SimDiskIo>> = (0..drive_count)
        .map(|i| {
            Arc::new(SimDiskIo::new(
                format!("turmoil-n1-d{i}"),
                rng.fork(&format!("n1-d{i}")),
            ))
        })
        .collect();
    let disks_for_host = disks.clone();
    let disks_for_client = disks.clone();

    sim.host("n1", move || {
        let disks = disks_for_host.clone();
        async move {
            let listener = turmoil::net::TcpListener::bind(("0.0.0.0", RPC_PORT)).await?;
            loop {
                let (mut stream, _peer) = listener.accept().await?;
                let disks = disks.clone();
                tokio::spawn(async move {
                    if let Ok(req) = read_frame(&mut stream).await {
                        let resp = handle_turmoil_single_node_rpc(&disks, req).await;
                        let _ = write_frame(&mut stream, &resp).await;
                    }
                });
            }
        }
    });

    let report_slot = Arc::new(Mutex::new(None::<TurmoilClusterReport>));
    let report_out = Arc::clone(&report_slot);
    let bounce_phase = Arc::new(AtomicU8::new(0));
    let bounce_phase_client = Arc::clone(&bounce_phase);
    let client_rng = rng.fork("client");
    let client_probes = probes.clone();

    sim.client("client", async move {
        let addr = format!("n1:{RPC_PORT}");
        let k = topology.data_shards;
        let m = topology.parity_shards;
        let w = topology.write_quorum;
        let r = topology.read_quorum;
        let timeout = Duration::from_millis(350);
        let mut trace = vec![format!(
            "single_node:topo={}:drives={drive_count}:k={k}:m={m}:W={w}:R={r}:seed={seed}",
            topology.name
        )];
        let mut committed = 0u64;
        let mut rejected = 0u64;
        let mut reads = 0u64;

        let make_payload = |tag: &str| -> Vec<u8> {
            let len = 256 + client_rng.gen_range_usize(512);
            let mut buf = vec![0u8; len];
            client_rng.fill_bytes(&mut buf);
            buf.extend_from_slice(tag.as_bytes());
            buf
        };

        #[allow(clippy::too_many_arguments)]
        async fn node_put(
            addr: &str,
            drive_count: usize,
            k: usize,
            m: usize,
            w: usize,
            timeout: Duration,
            key: &str,
            generation: u64,
            payload: &[u8],
        ) -> bool {
            let shards = encode(payload, k, m).expect("rs encode");
            let payload_sha256 = sha256_hex(payload);
            let req = SingleNodePutReq {
                key: key.to_string(),
                generation,
                orig_len: payload.len(),
                payload_sha256,
                write_quorum: w,
                shards: (0..drive_count)
                    .map(|idx| {
                        (
                            idx,
                            shards[idx].sha256_hex.clone(),
                            shards[idx].bytes.clone(),
                        )
                    })
                    .collect(),
            };
            let body = serde_json::to_vec(&req).unwrap();
            for _ in 0..16 {
                if let Ok(resp) =
                    turmoil_rpc_call(addr, RpcFrame::new("sn_put", body.clone()), timeout).await
                {
                    return resp.method == "ok";
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            false
        }

        async fn node_get(
            addr: &str,
            k: usize,
            m: usize,
            r: usize,
            timeout: Duration,
            key: &str,
        ) -> Option<(u64, Vec<u8>)> {
            let body = serde_json::to_vec(&ShardGetReq {
                key: key.to_string(),
            })
            .unwrap();
            for _ in 0..16 {
                if let Ok(resp) =
                    turmoil_rpc_call(addr, RpcFrame::new("sn_get", body.clone()), timeout).await
                {
                    if resp.method != "found" {
                        return None;
                    }
                    let parsed: Vec<ShardGetResp> = serde_json::from_slice(&resp.payload).ok()?;
                    let mut by_gen: BTreeMap<u64, Vec<(TurmoilShardMeta, Vec<u8>)>> =
                        BTreeMap::new();
                    for item in parsed {
                        if sha256_hex(&item.shard_bytes) == item.meta.shard_sha256 {
                            by_gen
                                .entry(item.meta.generation)
                                .or_default()
                                .push((item.meta, item.shard_bytes));
                        }
                    }
                    for (generation, entries) in by_gen.into_iter().rev() {
                        if entries.len() >= r && entries.len() >= k {
                            let meta = &entries[0].0;
                            let shards: Vec<(usize, Vec<u8>)> = entries
                                .iter()
                                .map(|(mm, b)| (mm.shard_index, b.clone()))
                                .collect();
                            if let Ok(payload) = reconstruct(&shards, k, m, meta.orig_len)
                                && sha256_hex(&payload) == meta.payload_sha256
                            {
                                return Some((generation, payload));
                            }
                        }
                    }
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            None
        }

        let key = format!("sn-obj-s{seed}");
        let v1 = make_payload("v1");
        let v2 = make_payload("v2");
        let v3_bad = make_payload("v3-offline-reject");
        let v4 = make_payload("v4-post-bounce");

        // Phase 1: Healthy single-node virtual-TCP PUT & GET.
        let p1 = node_put(&addr, drive_count, k, m, w, timeout, &key, 1, &v1).await;
        client_probes.always("turmoil.healthy_rs_put", p1, json!({"topo": topology.name}));
        assert!(p1, "healthy single-node put");
        committed += 1;
        let r1 = node_get(&addr, k, m, r, timeout, &key)
            .await
            .expect("read v1");
        client_probes.always(
            "turmoil.bit_exact_read",
            r1 == (1, v1.clone()),
            json!({"gen": 1}),
        );
        assert_eq!(r1, (1, v1));
        reads += 1;
        client_probes.reachable(
            "turmoil.single_node_tcp_write_read_ok",
            json!({"topo": topology.name}),
        );
        trace.push(format!("put:{key}:1:healthy"));

        // Phase 2: Drive-fault tolerance & sub-quorum fail-closed rejection.
        if drive_count >= 4 {
            // SNMD 1x4: 1 drive offline -> degraded write (3 >= W=3) & read MUST succeed!
            let d_off = client_rng.gen_range_usize(drive_count);
            disks_for_client[d_off].set_offline(true);
            let p2 = node_put(&addr, drive_count, k, m, w, timeout, &key, 2, &v2).await;
            client_probes.always(
                "turmoil.degraded_rs_put",
                p2,
                json!({"offline_drive": d_off}),
            );
            assert!(p2, "SNMD 1x4 degraded put with 1 offline drive");
            committed += 1;
            let r2 = node_get(&addr, k, m, r, timeout, &key)
                .await
                .expect("SNMD degraded read v2");
            assert_eq!(r2, (2, v2.clone()));
            reads += 1;

            // 2 drives offline -> write MUST fail closed (2 < W=3), read STILL succeeds (2 >= R=2)!
            let d_off2 = (d_off + 1) % drive_count;
            disks_for_client[d_off2].set_offline(true);
            let w3 = node_put(&addr, drive_count, k, m, w, timeout, &key, 3, &v3_bad).await;
            client_probes.always("turmoil.minority_fails_closed", !w3, json!({}));
            assert!(!w3, "SNMD 1x4 write with 2 offline drives must fail closed");
            rejected += 1;
            let r2_still = node_get(&addr, k, m, r, timeout, &key)
                .await
                .expect("SNMD read still works with 2 offline drives (R=2)");
            assert_eq!(r2_still, (2, v2.clone()));
            reads += 1;
            disks_for_client[d_off].set_offline(false);
            disks_for_client[d_off2].set_offline(false);
            trace.push(format!("snmd_offline:{d_off},{d_off2}:ok"));
        } else {
            // SNSD 1x1: sole drive offline -> write & read MUST fail closed (0 < W=1, 0 < R=1)!
            disks_for_client[0].set_offline(true);
            let w_off = node_put(&addr, drive_count, k, m, w, timeout, &key, 2, &v3_bad).await;
            let r_off = node_get(&addr, k, m, r, timeout, &key).await;
            client_probes.always(
                "turmoil.minority_fails_closed",
                !w_off && r_off.is_none(),
                json!({}),
            );
            assert!(
                !w_off && r_off.is_none(),
                "SNSD 1x1 offline drive must fail closed"
            );
            rejected += 1;
            disks_for_client[0].set_offline(false);
            let p2 = node_put(&addr, drive_count, k, m, w, timeout, &key, 2, &v2).await;
            assert!(p2, "SNSD put after drive online");
            committed += 1;
            trace.push("snsd_offline_fail_closed:ok".to_string());
        }
        client_probes.reachable("turmoil.single_node_quorum_or_offline_rejected", json!({}));

        // Phase 3: Hold TCP link -> timeout, then release & read intact v2.
        turmoil::hold("client", "n1");
        let held = turmoil_rpc_call(
            &addr,
            RpcFrame::new(
                "sn_get",
                serde_json::to_vec(&ShardGetReq { key: key.clone() }).unwrap(),
            ),
            timeout,
        )
        .await;
        client_probes.always("turmoil.held_links_timeout", held.is_err(), json!({}));
        assert!(held.is_err());
        client_probes.reachable("turmoil.held_link_timeout_verified", json!({}));
        turmoil::release("client", "n1");
        let after_release = node_get(&addr, k, m, r, timeout, &key)
            .await
            .expect("read after release");
        assert_eq!(after_release, (2, v2.clone()));
        reads += 1;

        // Phase 4: Bounce n1 + crash_and_reboot() all SimDiskIo drives -> fsynced v2 MUST survive!
        bounce_phase_client.store(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let after_bounce = node_get(&addr, k, m, r, timeout, &key)
            .await
            .expect("fsynced state must survive host bounce");
        client_probes.always(
            "turmoil.bounce_preserves_fsynced_state",
            after_bounce == (2, v2.clone()),
            json!({}),
        );
        assert_eq!(after_bounce, (2, v2));
        client_probes.reachable("turmoil.host_bounce_crash_survived", json!({"host": "n1"}));
        reads += 1;

        let p4 = node_put(&addr, drive_count, k, m, w, timeout, &key, 4, &v4).await;
        assert!(p4, "put v4 after bounce");
        committed += 1;
        let r4 = node_get(&addr, k, m, r, timeout, &key)
            .await
            .expect("read v4");
        assert_eq!(r4, (4, v4));
        reads += 1;
        trace.push(format!("bounce:n1:v4_ok:sha={}", &sha256_hex(&r4.1)[..12]));

        let mut hasher = Sha256::new();
        for line in &trace {
            hasher.update(line.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        *report_out.lock().unwrap() = Some(TurmoilClusterReport {
            seed,
            committed_writes: committed,
            rejected_partition_writes: rejected,
            verified_reads: reads,
            trace_sha256: hex,
            probes: client_probes.snapshot(),
        });
        Ok(())
    });

    loop {
        if bounce_phase.load(Ordering::SeqCst) == 1 {
            for disk in &disks {
                disk.crash_and_reboot();
            }
            sim.bounce("n1");
            bounce_phase.store(2, Ordering::SeqCst);
        }
        let finished = sim
            .step()
            .map_err(|err| format!("turmoil single-node sim failed: {err}"))?;
        if finished {
            break;
        }
    }

    report_slot
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| "turmoil single-node client did not produce report".to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SingleNodePutReq {
    key: String,
    generation: u64,
    orig_len: usize,
    payload_sha256: String,
    write_quorum: usize,
    shards: Vec<(usize, String, Vec<u8>)>,
}

async fn handle_turmoil_single_node_rpc(disks: &[Arc<SimDiskIo>], req: RpcFrame) -> RpcFrame {
    match req.method.as_str() {
        "sn_put" => {
            let Ok(p) = serde_json::from_slice::<SingleNodePutReq>(&req.payload) else {
                return RpcFrame::new("err", Vec::new());
            };
            // Phase 1: Stage across online drives; fail closed if < write_quorum!
            let mut staged = Vec::new();
            for (idx, shard_sha, shard_bytes) in &p.shards {
                let Some(disk) = disks.get(*idx) else {
                    continue;
                };
                let dir = format!("obj/{}", p.key);
                let tmp_meta = format!("{dir}/g{}.xl.meta.tmp", p.generation);
                let shard_path = format!("{dir}/g{}.part", p.generation);
                let meta = TurmoilShardMeta {
                    key: p.key.clone(),
                    generation: p.generation,
                    orig_len: p.orig_len,
                    payload_sha256: p.payload_sha256.clone(),
                    shard_index: *idx,
                    shard_sha256: shard_sha.clone(),
                };
                if disk.create_dir_all(&dir).await.is_ok()
                    && disk
                        .write_file(&shard_path, Bytes::from(shard_bytes.clone()))
                        .await
                        .is_ok()
                    && disk.fsync_file(&shard_path).await.is_ok()
                    && disk
                        .write_file(&tmp_meta, Bytes::from(serde_json::to_vec(&meta).unwrap()))
                        .await
                        .is_ok()
                    && disk.fsync_file(&tmp_meta).await.is_ok()
                    && disk.fsync_dir(&dir).await.is_ok()
                {
                    staged.push(*idx);
                }
            }
            if staged.len() < p.write_quorum {
                return RpcFrame::new("err", Vec::new());
            }
            // Phase 2: Commit staged `xl.meta` across staged drives.
            let mut committed = 0usize;
            for idx in staged {
                let disk = &disks[idx];
                let dir = format!("obj/{}", p.key);
                let tmp_meta = format!("{dir}/g{}.xl.meta.tmp", p.generation);
                let meta_path = format!("{dir}/xl.meta");
                if disk.rename(&tmp_meta, &meta_path).await.is_ok()
                    && disk.fsync_file(&meta_path).await.is_ok()
                    && disk.fsync_dir(&dir).await.is_ok()
                {
                    committed += 1;
                }
            }
            if committed >= p.write_quorum {
                RpcFrame::new("ok", b"ok".as_slice())
            } else {
                RpcFrame::new("err", Vec::new())
            }
        }
        "sn_get" => {
            let Ok(g) = serde_json::from_slice::<ShardGetReq>(&req.payload) else {
                return RpcFrame::new("err", Vec::new());
            };
            let mut found = Vec::new();
            for disk in disks {
                let dir = format!("obj/{}", g.key);
                let meta_path = format!("{dir}/xl.meta");
                if let Ok(meta_bytes) = disk.read_file(&meta_path).await
                    && let Ok(meta) = serde_json::from_slice::<TurmoilShardMeta>(&meta_bytes)
                    && let Ok(shard_bytes) = disk
                        .read_file(&format!("{dir}/g{}.part", meta.generation))
                        .await
                {
                    found.push(ShardGetResp {
                        meta,
                        shard_bytes: shard_bytes.to_vec(),
                    });
                }
            }
            if found.is_empty() {
                RpcFrame::new("not_found", Vec::new())
            } else {
                RpcFrame::new("found", serde_json::to_vec(&found).unwrap())
            }
        }
        _ => RpcFrame::new("err", Vec::new()),
    }
}

/// Run a deterministic virtual-TCP erasure-coded quorum cluster inside Tokio `turmoil`.
///
/// `nodes` is the storage-node count (`3` for `3x2`, `4` for `4x4` and `4x2`).
/// Uses `data_shards = nodes - 1`, `parity_shards = 1`, and write quorum
/// `nodes / 2 + 1` (strict majority), backed by per-host crash-consistent
/// [`SimDiskIo`] drives whose un-fsynced page cache is dropped on `sim.bounce`.
pub fn run_turmoil_tcp_quorum_sim(nodes: usize, seed: u64) -> Result<TurmoilClusterReport, String> {
    if !(3..=8).contains(&nodes) {
        return Err(format!("turmoil node count {nodes} is outside 3..=8"));
    }
    let rng = SimRng::from_seed(seed).fork("turmoil-cluster");
    let probes = ProbeRegistry::new();
    probes.register_catalog(
        &[
            "turmoil.degraded_rs_put_ok",
            "turmoil.minority_write_rejected",
            "turmoil.held_link_timeout_verified",
            "turmoil.host_bounce_crash_survived",
        ],
        &[],
    );

    let min_lat_ms = 1 + rng.gen_range_usize(4) as u64;
    let max_lat_ms = min_lat_ms + 6 + rng.gen_range_usize(12) as u64;
    let cfg = TurmoilConfig {
        seed,
        simulation_duration: Duration::from_secs(45),
        min_message_latency: Duration::from_millis(min_lat_ms),
        max_message_latency: Duration::from_millis(max_lat_ms),
        // Inject deterministic background packet loss during virtual TCP simulation.
        fail_rate: 0.005 * (1 + rng.gen_range_usize(3)) as f64,
        repair_rate: 0.8,
    };
    let mut sim = build_turmoil_sim(&cfg);

    let node_names: Vec<String> = (1..=nodes).map(|idx| format!("n{idx}")).collect();
    // Crash-consistent per-node SimDiskIo surviving `turmoil::bounce` ONLY via fsync!
    let disks: Vec<Arc<SimDiskIo>> = node_names
        .iter()
        .map(|name| Arc::new(SimDiskIo::new(format!("turmoil-{name}"), rng.fork(name))))
        .collect();

    for (idx, name) in node_names.iter().enumerate() {
        let disk = Arc::clone(&disks[idx]);
        let host_name = name.clone();
        sim.host(host_name, move || {
            let disk = Arc::clone(&disk);
            async move {
                let listener = turmoil::net::TcpListener::bind(("0.0.0.0", RPC_PORT)).await?;
                loop {
                    let (mut stream, _peer) = listener.accept().await?;
                    let disk = Arc::clone(&disk);
                    tokio::spawn(async move {
                        if let Ok(req) = read_frame(&mut stream).await {
                            let resp = handle_turmoil_rpc(&disk, req).await;
                            let _ = write_frame(&mut stream, &resp).await;
                        }
                    });
                }
            }
        });
    }

    let report_slot = Arc::new(Mutex::new(None::<TurmoilClusterReport>));
    let report_out = Arc::clone(&report_slot);
    let names_for_client = node_names.clone();
    let bounce_phase = Arc::new(AtomicU8::new(0));
    let bounce_phase_client = Arc::clone(&bounce_phase);
    let bounce_idx = rng.gen_range_usize(nodes);
    let bounce_name = node_names[bounce_idx].clone();
    let bounce_disk = Arc::clone(&disks[bounce_idx]);
    let client_rng = rng.fork("client");
    let client_probes = probes.clone();

    sim.client("client", async move {
        let peers: Vec<String> = names_for_client
            .iter()
            .map(|name| format!("{name}:{RPC_PORT}"))
            .collect();
        let data_shards = nodes - 1;
        let parity_shards = 1usize;
        let write_quorum = (nodes / 2 + 1).max(data_shards);
        let read_quorum = data_shards;
        let timeout = Duration::from_millis(350);
        let mut trace = Vec::<String>::new();
        trace.push(format!(
            "nodes:{nodes}:k:{data_shards}:m:{parity_shards}:W:{write_quorum}:seed:{seed}"
        ));
        let mut committed = 0u64;
        let mut rejected = 0u64;
        let mut reads = 0u64;

        let make_payload = |tag: &str| -> Vec<u8> {
            let len = 256 + client_rng.gen_range_usize(512);
            let mut buf = vec![0u8; len];
            client_rng.fill_bytes(&mut buf);
            buf.extend_from_slice(tag.as_bytes());
            buf
        };

        #[allow(clippy::too_many_arguments)]
        async fn rs_quorum_put(
            peers: &[String],
            data_shards: usize,
            parity_shards: usize,
            quorum: usize,
            timeout: Duration,
            key: &str,
            generation: u64,
            payload: &[u8],
        ) -> bool {
            let shards = encode(payload, data_shards, parity_shards).expect("rs encode");
            let payload_sha256 = sha256_hex(payload);

            // Phase 1: Stage shards concurrently across all storage hosts without touching live `xl.meta`.
            let mut stage_set = tokio::task::JoinSet::new();
            let mut per_peer_bodies = Vec::with_capacity(peers.len());
            for (idx, addr) in peers.iter().cloned().enumerate() {
                let s = &shards[idx];
                let req = ShardPutReq {
                    meta: TurmoilShardMeta {
                        key: key.to_string(),
                        generation,
                        orig_len: payload.len(),
                        payload_sha256: payload_sha256.clone(),
                        shard_index: idx,
                        shard_sha256: s.sha256_hex.clone(),
                    },
                    shard_bytes: s.bytes.clone(),
                };
                let body = serde_json::to_vec(&req).unwrap();
                per_peer_bodies.push((addr.clone(), body.clone()));
                stage_set.spawn(async move {
                    let res = turmoil_rpc_call(&addr, RpcFrame::new("stage", body), timeout).await;
                    (idx, addr, res)
                });
            }

            let mut staged = Vec::new();
            for (idx, addr, res) in stage_set.join_all().await {
                if let Ok(resp) = res
                    && resp.method == "ok"
                {
                    staged.push((idx, addr));
                }
            }
            if staged.len() < quorum {
                // Minority partition aborts cleanly BEFORE renaming `xl.meta` on any host!
                return false;
            }

            // Phase 2: Commit staged `xl.meta` concurrently across staged hosts.
            let mut commit_set = tokio::task::JoinSet::new();
            for (idx, addr) in &staged {
                let addr_c = addr.clone();
                let body = per_peer_bodies[*idx].1.clone();
                commit_set.spawn(async move {
                    let res =
                        turmoil_rpc_call(&addr_c, RpcFrame::new("commit", body), timeout).await;
                    (addr_c, res)
                });
            }

            let mut applied = Vec::new();
            for (addr, res) in commit_set.join_all().await {
                if let Ok(resp) = res
                    && resp.method == "ok"
                {
                    applied.push(addr);
                }
            }
            if applied.len() >= quorum {
                // Phase 3 (post-quorum finalize): safe to remove rollback backups now.
                let fin_body = serde_json::to_vec(&ShardRollbackReq {
                    key: key.to_string(),
                    generation,
                })
                .unwrap();
                for addr in applied {
                    for _ in 0..2 {
                        if turmoil_rpc_call(
                            &addr,
                            RpcFrame::new("finalize", fin_body.clone()),
                            timeout,
                        )
                        .await
                        .is_ok()
                        {
                            break;
                        }
                    }
                }
                return true;
            }
            // Roll back across ALL peers (idempotent by generation) in case a reply dropped after apply.
            let rb_body = serde_json::to_vec(&ShardRollbackReq {
                key: key.to_string(),
                generation,
            })
            .unwrap();
            for addr in peers {
                for _ in 0..3 {
                    if turmoil_rpc_call(addr, RpcFrame::new("rollback", rb_body.clone()), timeout)
                        .await
                        .is_ok()
                    {
                        break;
                    }
                }
            }
            false
        }

        async fn rs_quorum_get(
            peers: &[String],
            data_shards: usize,
            parity_shards: usize,
            quorum: usize,
            timeout: Duration,
            key: &str,
        ) -> Option<(u64, Vec<u8>)> {
            let body = serde_json::to_vec(&ShardGetReq {
                key: key.to_string(),
            })
            .unwrap();
            let mut join_set = tokio::task::JoinSet::new();
            for peer in peers {
                let addr = peer.clone();
                let frame = RpcFrame::new("get", body.clone());
                join_set.spawn(async move { turmoil_rpc_call(&addr, frame, timeout).await });
            }
            let mut by_gen: BTreeMap<u64, Vec<(TurmoilShardMeta, Vec<u8>)>> = BTreeMap::new();
            let mut responded = 0usize;
            for resp in join_set.join_all().await.into_iter().flatten() {
                responded += 1;
                if resp.method == "found"
                    && let Ok(parsed) = serde_json::from_slice::<ShardGetResp>(&resp.payload)
                    && sha256_hex(&parsed.shard_bytes) == parsed.meta.shard_sha256
                {
                    by_gen
                        .entry(parsed.meta.generation)
                        .or_default()
                        .push((parsed.meta, parsed.shard_bytes));
                }
            }
            if responded < quorum {
                return None;
            }
            for (generation, entries) in by_gen.into_iter().rev() {
                if entries.len() >= data_shards {
                    let meta = &entries[0].0;
                    let shards: Vec<(usize, Vec<u8>)> = entries
                        .iter()
                        .map(|(m, b)| (m.shard_index, b.clone()))
                        .collect();
                    if let Ok(payload) =
                        reconstruct(&shards, data_shards, parity_shards, meta.orig_len)
                        && sha256_hex(&payload) == meta.payload_sha256
                    {
                        return Some((generation, payload));
                    }
                }
            }
            None
        }

        // Helper retrying transient packet drops when cluster is healthy.
        #[allow(clippy::too_many_arguments)]
        async fn retry_put(
            peers: &[String],
            k: usize,
            m: usize,
            w: usize,
            timeout: Duration,
            key: &str,
            generation: u64,
            payload: &[u8],
        ) -> bool {
            for _ in 0..16 {
                if rs_quorum_put(peers, k, m, w, timeout, key, generation, payload).await {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            false
        }

        async fn retry_get(
            peers: &[String],
            k: usize,
            m: usize,
            r: usize,
            timeout: Duration,
            key: &str,
        ) -> Option<(u64, Vec<u8>)> {
            for _ in 0..16 {
                if let Some(v) = rs_quorum_get(peers, k, m, r, timeout, key).await {
                    return Some(v);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            None
        }

        let key = format!("obj-s{seed}");
        let v1 = make_payload("v1");
        let v2 = make_payload("v2");
        let v3_bad = make_payload("v3-split");
        let v4 = make_payload("v4");

        // Phase 1: Healthy cluster RS write & read over virtual TCP.
        let p1 = retry_put(
            &peers,
            data_shards,
            parity_shards,
            write_quorum,
            timeout,
            &key,
            1,
            &v1,
        )
        .await;
        client_probes.always("turmoil.healthy_rs_put", p1, json!({"key": key}));
        assert!(p1, "healthy quorum RS put");
        committed += 1;
        trace.push(format!("put:{key}:1:{}", &sha256_hex(&v1)[..12]));

        let r1 = retry_get(
            &peers,
            data_shards,
            parity_shards,
            read_quorum,
            timeout,
            &key,
        )
        .await
        .expect("quorum read v1");
        client_probes.always(
            "turmoil.bit_exact_read",
            r1 == (1, v1.clone()),
            json!({"gen": 1}),
        );
        assert_eq!(r1, (1, v1));
        reads += 1;

        // Phase 2: Isolate one seed-chosen node -> remaining nodes equal data_shards (degraded RS quorum).
        let iso_idx = client_rng.gen_range_usize(nodes);
        let isolated = names_for_client[iso_idx].clone();
        turmoil::partition("client", isolated.clone());
        let p2 = retry_put(
            &peers,
            data_shards,
            parity_shards,
            write_quorum,
            timeout,
            &key,
            2,
            &v2,
        )
        .await;
        client_probes.always("turmoil.degraded_rs_put", p2, json!({"isolated": isolated}));
        assert!(p2, "degraded RS put with 1 isolated node");
        client_probes.reachable("turmoil.degraded_rs_put_ok", json!({"isolated": isolated}));
        committed += 1;
        trace.push(format!("put:{key}:2:degraded:iso:{isolated}"));

        let r2 = retry_get(
            &peers,
            data_shards,
            parity_shards,
            read_quorum,
            timeout,
            &key,
        )
        .await
        .expect("degraded RS read v2");
        client_probes.always(
            "turmoil.bit_exact_read",
            r2 == (2, v2.clone()),
            json!({"gen": 2}),
        );
        assert_eq!(r2, (2, v2.clone()));
        reads += 1;

        // Phase 3: Isolate a second node -> below write_quorum! Must fail closed & roll back.
        let second_idx = (iso_idx + 1) % nodes;
        let second = names_for_client[second_idx].clone();
        turmoil::partition("client", second.clone());
        let w3 = rs_quorum_put(
            &peers,
            data_shards,
            parity_shards,
            write_quorum,
            timeout,
            &key,
            3,
            &v3_bad,
        )
        .await;
        client_probes.always(
            "turmoil.minority_fails_closed",
            !w3,
            json!({"second": second}),
        );
        assert!(!w3, "minority write must fail closed");
        client_probes.reachable("turmoil.minority_write_rejected", json!({"second": second}));
        rejected += 1;
        trace.push(format!("put:{key}:3:rejected:iso:{second}"));

        turmoil::repair("client", isolated);
        turmoil::repair("client", second);
        let after_reject = retry_get(
            &peers,
            data_shards,
            parity_shards,
            read_quorum,
            timeout,
            &key,
        )
        .await
        .expect("read after rejected write");
        client_probes.always(
            "turmoil.rejected_write_not_visible",
            after_reject == (2, v2.clone()),
            json!({}),
        );
        assert_eq!(after_reject, (2, v2.clone()));
        reads += 1;

        // Phase 4: Hold all links to trigger real TCP timeout, then release.
        for name in &names_for_client {
            turmoil::hold("client", name.clone());
        }
        let held = rs_quorum_get(
            &peers,
            data_shards,
            parity_shards,
            read_quorum,
            timeout,
            &key,
        )
        .await;
        client_probes.always("turmoil.held_links_timeout", held.is_none(), json!({}));
        assert!(held.is_none());
        client_probes.reachable("turmoil.held_link_timeout_verified", json!({}));
        for name in &names_for_client {
            turmoil::release("client", name.clone());
        }
        let after_release = retry_get(
            &peers,
            data_shards,
            parity_shards,
            read_quorum,
            timeout,
            &key,
        )
        .await
        .expect("read after release");
        assert_eq!(after_release, (2, v2.clone()));
        reads += 1;

        // Phase 5: Bounce a seed-chosen host (dropping un-fsynced page cache via SimDiskIo::crash_and_reboot!).
        bounce_phase_client.store(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let after_bounce = retry_get(
            &peers,
            data_shards,
            parity_shards,
            read_quorum,
            timeout,
            &key,
        )
        .await
        .expect("read after host bounce + power-loss crash");
        client_probes.always(
            "turmoil.bounce_preserves_fsynced_state",
            after_bounce == (2, v2.clone()),
            json!({"bounced": names_for_client[bounce_idx]}),
        );
        assert_eq!(after_bounce, (2, v2));
        client_probes.reachable(
            "turmoil.host_bounce_crash_survived",
            json!({"bounced": names_for_client[bounce_idx]}),
        );
        reads += 1;
        trace.push(format!("bounce:{}", names_for_client[bounce_idx]));

        // Phase 6: Final healed RS write & read.
        let p4 = retry_put(
            &peers,
            data_shards,
            parity_shards,
            write_quorum,
            timeout,
            &key,
            4,
            &v4,
        )
        .await;
        assert!(p4, "post-heal RS put");
        committed += 1;
        let r4 = retry_get(
            &peers,
            data_shards,
            parity_shards,
            read_quorum,
            timeout,
            &key,
        )
        .await
        .expect("post-heal RS read");
        assert_eq!(r4, (4, v4.clone()));
        reads += 1;
        trace.push(format!("put:{key}:4:{}", &sha256_hex(&v4)[..12]));

        let mut hasher = Sha256::new();
        for entry in &trace {
            hasher.update(entry.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{byte:02x}");
        }

        *report_out.lock().unwrap() = Some(TurmoilClusterReport {
            seed,
            committed_writes: committed,
            rejected_partition_writes: rejected,
            verified_reads: reads,
            trace_sha256: hex,
            probes: client_probes.snapshot(),
        });
        Ok(())
    });

    loop {
        if bounce_phase.load(Ordering::SeqCst) == 1 {
            // Simulate hard power-loss crash on the bounced host's SimDiskIo!
            bounce_disk.crash_and_reboot();
            sim.bounce(bounce_name.clone());
            bounce_phase.store(2, Ordering::SeqCst);
        }
        let finished = sim
            .step()
            .map_err(|err| format!("turmoil sim failed: {err}"))?;
        if finished {
            break;
        }
    }

    report_slot
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| "turmoil client did not produce report".to_string())
}

async fn handle_turmoil_rpc(disk: &SimDiskIo, req: RpcFrame) -> RpcFrame {
    match req.method.as_str() {
        "stage" => {
            let Ok(p) = serde_json::from_slice::<ShardPutReq>(&req.payload) else {
                return RpcFrame::new("err", Vec::new());
            };
            let dir = format!("obj/{}", p.meta.key);
            let meta_path = format!("{dir}/xl.meta");
            let tmp_meta = format!("{dir}/g{}.xl.meta.tmp", p.meta.generation);
            let shard_path = format!("{dir}/g{}.part", p.meta.generation);

            if let Ok(existing_bytes) = disk.read_file(&meta_path).await
                && let Ok(existing) = serde_json::from_slice::<TurmoilShardMeta>(&existing_bytes)
                && existing.generation > p.meta.generation
            {
                return RpcFrame::new("err", Vec::new());
            }
            if disk.create_dir_all(&dir).await.is_err() {
                return RpcFrame::new("err", Vec::new());
            }
            if disk
                .write_file(&shard_path, Bytes::from(p.shard_bytes))
                .await
                .is_err()
                || disk.fsync_file(&shard_path).await.is_err()
            {
                return RpcFrame::new("err", Vec::new());
            }
            let meta_bytes = Bytes::from(serde_json::to_vec(&p.meta).unwrap());
            if disk.write_file(&tmp_meta, meta_bytes).await.is_err()
                || disk.fsync_file(&tmp_meta).await.is_err()
                || disk.fsync_dir(&dir).await.is_err()
            {
                return RpcFrame::new("err", Vec::new());
            }
            RpcFrame::new("ok", b"ok".as_slice())
        }
        "commit" => {
            let Ok(p) = serde_json::from_slice::<ShardPutReq>(&req.payload) else {
                return RpcFrame::new("err", Vec::new());
            };
            let dir = format!("obj/{}", p.meta.key);
            let meta_path = format!("{dir}/xl.meta");
            let bkp_path = format!("{dir}/xl.meta.bkp");
            let tmp_meta = format!("{dir}/g{}.xl.meta.tmp", p.meta.generation);

            if let Ok(existing_bytes) = disk.read_file(&meta_path).await
                && let Ok(existing) = serde_json::from_slice::<TurmoilShardMeta>(&existing_bytes)
            {
                if existing.generation >= p.meta.generation {
                    let _ = disk.remove_file(&tmp_meta).await;
                    return RpcFrame::new("ok", b"ok".as_slice());
                }
                let _ = disk.write_file(&bkp_path, existing_bytes).await;
                let _ = disk.fsync_file(&bkp_path).await;
            }
            if disk.rename(&tmp_meta, &meta_path).await.is_err()
                || disk.fsync_file(&meta_path).await.is_err()
                || disk.fsync_dir(&dir).await.is_err()
            {
                return RpcFrame::new("err", Vec::new());
            }
            // Keep `xl.meta.bkp` until coordinator confirms quorum via `"finalize"`.
            RpcFrame::new("ok", b"ok".as_slice())
        }
        "finalize" => {
            let Ok(p) = serde_json::from_slice::<ShardRollbackReq>(&req.payload) else {
                return RpcFrame::new("err", Vec::new());
            };
            let dir = format!("obj/{}", p.key);
            let meta_path = format!("{dir}/xl.meta");
            let bkp_path = format!("{dir}/xl.meta.bkp");
            if let Ok(cur_bytes) = disk.read_file(&meta_path).await
                && let Ok(cur) = serde_json::from_slice::<TurmoilShardMeta>(&cur_bytes)
                && cur.generation == p.generation
                && disk.stat(&bkp_path).await.is_ok()
            {
                let _ = disk.remove_file(&bkp_path).await;
                let _ = disk.fsync_dir(&dir).await;
            }
            RpcFrame::new("ok", b"ok".as_slice())
        }
        "rollback" => {
            let Ok(p) = serde_json::from_slice::<ShardRollbackReq>(&req.payload) else {
                return RpcFrame::new("err", Vec::new());
            };
            let dir = format!("obj/{}", p.key);
            let meta_path = format!("{dir}/xl.meta");
            let bkp_path = format!("{dir}/xl.meta.bkp");
            if let Ok(cur_bytes) = disk.read_file(&meta_path).await
                && let Ok(cur) = serde_json::from_slice::<TurmoilShardMeta>(&cur_bytes)
                && cur.generation == p.generation
            {
                if disk.stat(&bkp_path).await.is_ok() {
                    let _ = disk.rename(&bkp_path, &meta_path).await;
                    let _ = disk.fsync_file(&meta_path).await;
                } else {
                    let _ = disk.remove_file(&meta_path).await;
                }
                let _ = disk
                    .remove_file(&format!("{dir}/g{}.part", p.generation))
                    .await;
                let _ = disk.fsync_dir(&dir).await;
            }
            RpcFrame::new("ok", b"ok".as_slice())
        }
        "get" => {
            let Ok(g) = serde_json::from_slice::<ShardGetReq>(&req.payload) else {
                return RpcFrame::new("err", Vec::new());
            };
            let dir = format!("obj/{}", g.key);
            let meta_path = format!("{dir}/xl.meta");
            if let Ok(meta_bytes) = disk.read_file(&meta_path).await
                && let Ok(meta) = serde_json::from_slice::<TurmoilShardMeta>(&meta_bytes)
                && let Ok(shard_bytes) = disk
                    .read_file(&format!("{dir}/g{}.part", meta.generation))
                    .await
            {
                let body = serde_json::to_vec(&ShardGetResp {
                    meta,
                    shard_bytes: shard_bytes.to_vec(),
                })
                .unwrap();
                return RpcFrame::new("found", body);
            }
            RpcFrame::new("not_found", Vec::new())
        }
        _ => RpcFrame::new("err", Vec::new()),
    }
}
