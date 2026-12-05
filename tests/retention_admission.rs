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

use bytes::Bytes;
use rustfs_concurrency::adaptive::AdaptiveAdmission;
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use std::num::NonZeroU16;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut persisted = 0;
    let mut lost = 0;
    let mut rejected = 0;
    for seed in 2026..3050 {
        let rng = SimRng::from_seed(seed);
        let admission = AdaptiveAdmission::new(NonZeroU16::MIN, 1);
        let request = admission.try_acquire().unwrap();
        let mut jobs = (0..(2 + rng.gen_range_usize(7)))
            .map(|i| {
                (
                    SimDiskIo::new(format!("disk-{i}"), rng.fork(&format!("disk-{i}"))),
                    request.clone(),
                )
            })
            .collect::<Vec<_>>();

        drop(request);
        while !jobs.is_empty() {
            assert!(
                admission.try_acquire().is_none(),
                "early admission, seed {seed}"
            );
            rejected += 1;
            let (disk, native) = jobs.swap_remove(rng.gen_range_usize(jobs.len()));
            let mode = rng.gen_bool(0.5);
            let path = "version.meta";
            let value = Bytes::from_static(b"retention metadata");
            disk.write_file(path, value.clone()).await.unwrap();
            if mode {
                disk.fsync_file(path).await.unwrap();
                disk.fsync_dir(".").await.unwrap();
            }
            disk.crash_and_reboot();
            match disk.read_file(path).await {
                Ok(read) if mode => {
                    assert_eq!(read, value);
                    persisted += 1;
                }
                Err(DiskError::NotFound(_)) if !mode => lost += 1,
                result => panic!("seed {seed}, fsync={mode}: {result:?}"),
            }
            drop(native);
        }
        let retry = admission
            .try_acquire()
            .expect("last disk job released the slot");
        drop(retry);
        assert_eq!(admission.snapshot().active, 0);
    }
    assert!(persisted > 0 && lost > 0);
    println!(
        "1024 seeds: {rejected} rejected while native work held the permit, {persisted} persisted, {lost} lost before fsync, 1024 retries admitted"
    );
}
