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

//! Models an interrupted, paged namespace scan and restart after status
//! publication. The native bridge exercises the RustFS dispatch and codec.

use bytes::Bytes;
use rustfs_dst_runtime::{
    disk::{CrashSemantics, DiskIo, SimDiskIo},
    rng::SimRng,
};
use serde::{Deserialize, Serialize};

const STATUS_FILE: &str = "resync-status";

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RunStatus {
    failed: bool,
    replicated_count: usize,
    failed_count: usize,
    error: Option<String>,
}

async fn run_resync(
    pages: &[SimDiskIo],
    target: &SimDiskIo,
    status_disk: &SimDiskIo,
    refused_version: Option<&str>,
) {
    let mut status = RunStatus {
        failed: false,
        replicated_count: 0,
        failed_count: 0,
        error: None,
    };
    for page in pages {
        let Ok(versions) = page.list_dir("").await else {
            status.error = Some("Bucket resync scan incomplete".into());
            break;
        };
        for version in versions {
            if refused_version == Some(version.as_str()) {
                status.failed_count += 1;
                status.error = Some("AccessDenied".into());
                continue;
            }
            let bytes = page.read_file(&version).await.unwrap();
            target.write_file(&version, bytes).await.unwrap();
            status.replicated_count += 1;
        }
    }
    status.failed = status.error.is_some();
    let encoded = Bytes::from(serde_json::to_vec(&status).unwrap());
    status_disk.write_file(STATUS_FILE, encoded).await.unwrap();
    status_disk.fsync_file(STATUS_FILE).await.unwrap();
    status_disk.fsync_dir("").await.unwrap();
}

async fn restart_and_read(status_disk: &SimDiskIo) -> RunStatus {
    status_disk.crash_and_reboot();
    let bytes = status_disk.read_file(STATUS_FILE).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn interrupted_scan_is_distinguishable_from_refusal_after_restart() {
    let rng = SimRng::from_seed(10_283);
    let pages = [
        SimDiskIo::new("first-page", rng.fork("first-page")),
        SimDiskIo::new("next-page", rng.fork("next-page")),
    ];
    let target = SimDiskIo::new("target", rng.fork("target"));
    let status_disk = SimDiskIo::new("status", rng.fork("status"));
    status_disk.set_crash_semantics(CrashSemantics::CleanUnfsyncedDrop);

    let accepted = Bytes::from_static(b"accepted version");
    let refused = Bytes::from_static(b"refused version");
    let later = Bytes::from_static(b"version recorded after the second page");
    pages[0]
        .write_file("accepted-v1", accepted.clone())
        .await
        .unwrap();
    pages[0]
        .write_file("refused-v1", refused.clone())
        .await
        .unwrap();
    pages[1]
        .write_file("later-v1", later.clone())
        .await
        .unwrap();

    pages[1].set_offline(true);
    run_resync(&pages, &target, &status_disk, Some("refused-v1")).await;
    assert_eq!(
        restart_and_read(&status_disk).await,
        RunStatus {
            failed: true,
            replicated_count: 1,
            failed_count: 1,
            error: Some("Bucket resync scan incomplete".into()),
        }
    );
    assert_eq!(target.list_dir("").await.unwrap(), ["accepted-v1"]);
    assert_eq!(target.read_file("accepted-v1").await.unwrap(), accepted);

    pages[1].set_offline(false);
    run_resync(&pages, &target, &status_disk, Some("refused-v1")).await;
    assert_eq!(
        restart_and_read(&status_disk).await,
        RunStatus {
            failed: true,
            replicated_count: 2,
            failed_count: 1,
            error: Some("AccessDenied".into()),
        }
    );
    assert_eq!(
        target.list_dir("").await.unwrap(),
        ["accepted-v1", "later-v1"]
    );
    assert_eq!(target.read_file("later-v1").await.unwrap(), later);

    run_resync(&pages, &target, &status_disk, None).await;
    assert_eq!(
        restart_and_read(&status_disk).await,
        RunStatus {
            failed: false,
            replicated_count: 3,
            failed_count: 0,
            error: None,
        }
    );
    assert_eq!(target.read_file("refused-v1").await.unwrap(), refused);
}
