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

//! Official RustFS distributed erasure-coding topologies and quorum formulas.
//!
//! Matches `rustfs/rustfs` `crates/ecstore` `default_parity_count` and
//! `default_write_quorum`:
//! - `1x1` (SNSD): 1 node × 1 drive = 1 drive, parity = 0, data = 1, R = 1, W = 1
//! - `1x2` (SNMD EC:1): 1 node × 2 drives = 2 drives, parity = 1, data = 1, R = 1, W = 2
//! - `1x4` (SNMD): 1 node × 4 drives = 4 drives, parity = 2, data = 2, R = 2, W = 3
//! - `3x1` (EC:1): 3 nodes × 1 drive = 3 drives, parity = 1, data = 2, R = 2, W = 2
//! - `4x1` (EC:2): 4 nodes × 1 drive = 4 drives, parity = 2, data = 2, R = 2, W = 3
//! - `4x4`: 4 nodes × 4 drives = 16 drives, parity = 4, data = 12, R = 12, W = 12
//! - `3x2`: 3 nodes × 2 drives = 6 drives, parity = 3, data = 3, R = 3, W = 4
//! - `4x2`: 4 nodes × 2 drives = 8 drives, parity = 4, data = 4, R = 4, W = 5
//!
//! Historical scenarios are campaign-tested on `4x4` / `3x2` / `4x2`. Gap
//! scenarios additionally exercise `1x1`, `1x2`, `1x4`, `3x1`, and `4x1`.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Standard RustFS cluster topology presets for DST.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TopologyKind {
    /// Single-Node Single-Disk (SNSD): 1 node × 1 drive (EC:0, data=1, R=1, W=1).
    OneByOne,
    /// Single-Node Dual-Disk (EC:1): 1 node × 2 drives (EC:1, data=1, parity=1, R=1, W=2).
    OneByTwo,
    /// Single-Node Multi-Disk (SNMD): 1 node × 4 drives (EC:2, data=2, R=2, W=3).
    OneByFour,
    /// 3 nodes × 1 drive (EC:1, data=2, read quorum=2, write quorum=2).
    ThreeByOne,
    /// 4 nodes × 1 drive (EC:2, data=2, parity=2, read quorum=2, write quorum=3).
    FourByOne,
    /// 4 nodes × 4 drives = 16 drives (EC:4, data=12, read quorum=12, write quorum=12).
    FourByFour,
    /// 3 nodes × 2 drives = 6 drives (EC:3, data=3, read quorum=3, write quorum=4).
    ThreeByTwo,
    /// 4 nodes × 2 drives = 8 drives (EC:4, data=4, read quorum=4, write quorum=5).
    FourByTwo,
}

impl TopologyKind {
    pub fn spec(self) -> TopologySpec {
        match self {
            Self::OneByOne => TopologySpec::new("1x1", 1, 1),
            Self::OneByTwo => TopologySpec::new("1x2", 1, 2),
            Self::OneByFour => TopologySpec::new("1x4", 1, 4),
            Self::ThreeByOne => TopologySpec::new("3x1", 3, 1),
            Self::FourByOne => TopologySpec::new("4x1", 4, 1),
            Self::FourByFour => TopologySpec::new("4x4", 4, 4),
            Self::ThreeByTwo => TopologySpec::new("3x2", 3, 2),
            Self::FourByTwo => TopologySpec::new("4x2", 4, 2),
        }
    }
}

impl fmt::Display for TopologyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spec().name)
    }
}

impl FromStr for TopologyKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "1x1" | "snsd" => Ok(Self::OneByOne),
            "1x2" => Ok(Self::OneByTwo),
            "1x4" | "snmd" => Ok(Self::OneByFour),
            "3x1" | "ec1" => Ok(Self::ThreeByOne),
            "4x1" => Ok(Self::FourByOne),
            "4x4" => Ok(Self::FourByFour),
            "3x2" => Ok(Self::ThreeByTwo),
            "4x2" => Ok(Self::FourByTwo),
            other => Err(format!(
                "unknown topology '{other}' (expected one of: 1x1, 1x2, 1x4, 3x1, 4x1, 4x4, 3x2, 4x2)"
            )),
        }
    }
}

/// Concrete RustFS erasure-set geometry and quorum parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologySpec {
    pub name: &'static str,
    pub nodes: usize,
    pub drives_per_node: usize,
    pub total_drives: usize,
    pub parity_shards: usize,
    pub data_shards: usize,
    pub read_quorum: usize,
    pub write_quorum: usize,
}

impl TopologySpec {
    pub fn new(name: &'static str, nodes: usize, drives_per_node: usize) -> Self {
        let total_drives = nodes * drives_per_node;
        let parity_shards = default_parity_count(total_drives);
        let data_shards = total_drives - parity_shards;
        let read_quorum = data_shards;
        // RustFS rule (`default_write_quorum`): when data_shards == parity_shards,
        // write_quorum = data_shards + 1 to prevent split-brain writes on 50/50 partitions.
        let write_quorum = if data_shards == parity_shards {
            data_shards + 1
        } else {
            data_shards
        };
        Self {
            name,
            nodes,
            drives_per_node,
            total_drives,
            parity_shards,
            data_shards,
            read_quorum,
            write_quorum,
        }
    }

    /// Erasure geometry with an explicit parity count.
    ///
    /// `parity_shards == 0` is multi-disk EC:0: every drive holds a data shard and
    /// a missing shard cannot be rebuilt. `TopologySpec::new` cannot express that
    /// for more than one drive because `default_parity_count(n > 1)` is at least 1.
    pub fn with_parity(
        name: &'static str,
        nodes: usize,
        drives_per_node: usize,
        parity_shards: usize,
    ) -> Self {
        let total_drives = nodes * drives_per_node;
        assert!(
            total_drives > 0 && parity_shards < total_drives,
            "parity must be smaller than the erasure set"
        );
        let data_shards = total_drives - parity_shards;
        let read_quorum = data_shards;
        let write_quorum = if data_shards == parity_shards {
            data_shards + 1
        } else {
            data_shards
        };
        Self {
            name,
            nodes,
            drives_per_node,
            total_drives,
            parity_shards,
            data_shards,
            read_quorum,
            write_quorum,
        }
    }

    /// Generate canonical node identifiers (`["n1", "n2", ...]`).
    pub fn node_ids(&self) -> Vec<String> {
        (1..=self.nodes).map(|i| format!("n{i}")).collect()
    }

    /// Strict majority of cluster nodes required for distributed lock quorum.
    pub fn lock_quorum(&self) -> usize {
        self.nodes / 2 + 1
    }
}

/// Exact RustFS default parity calculation (`default_parity_count`).
pub const fn default_parity_count(set_drive_count: usize) -> usize {
    match set_drive_count {
        0 | 1 => 0,
        2 | 3 => 1,
        4 | 5 => 2,
        6 | 7 => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topology_quorums_match_rustfs_1_0_7() {
        let t1x1 = TopologyKind::OneByOne.spec();
        assert_eq!(t1x1.total_drives, 1);
        assert_eq!(t1x1.parity_shards, 0);
        assert_eq!(t1x1.data_shards, 1);
        assert_eq!(t1x1.read_quorum, 1);
        assert_eq!(t1x1.write_quorum, 1);
        assert_eq!(t1x1.lock_quorum(), 1);

        let t1x2 = TopologyKind::OneByTwo.spec();
        assert_eq!(t1x2.total_drives, 2);
        assert_eq!(t1x2.parity_shards, 1);
        assert_eq!(t1x2.data_shards, 1);
        assert_eq!(t1x2.read_quorum, 1);
        assert_eq!(t1x2.write_quorum, 2);
        assert_eq!(t1x2.lock_quorum(), 1);

        let t1x4 = TopologyKind::OneByFour.spec();
        assert_eq!(t1x4.total_drives, 4);
        assert_eq!(t1x4.parity_shards, 2);
        assert_eq!(t1x4.data_shards, 2);
        assert_eq!(t1x4.read_quorum, 2);
        assert_eq!(t1x4.write_quorum, 3);

        let t3x1 = TopologyKind::ThreeByOne.spec();
        assert_eq!(t3x1.total_drives, 3);
        assert_eq!(t3x1.parity_shards, 1);
        assert_eq!(t3x1.data_shards, 2);
        assert_eq!(t3x1.read_quorum, 2);
        assert_eq!(t3x1.write_quorum, 2);

        let t4x1 = TopologyKind::FourByOne.spec();
        assert_eq!(t4x1.total_drives, 4);
        assert_eq!(t4x1.parity_shards, 2);
        assert_eq!(t4x1.data_shards, 2);
        assert_eq!(t4x1.read_quorum, 2);
        assert_eq!(t4x1.write_quorum, 3);
        assert_eq!(t4x1.lock_quorum(), 3);

        for kind in [
            TopologyKind::OneByOne,
            TopologyKind::OneByTwo,
            TopologyKind::OneByFour,
            TopologyKind::ThreeByOne,
            TopologyKind::FourByOne,
            TopologyKind::FourByFour,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
        ] {
            let rendered = kind.to_string();
            assert_eq!(rendered.parse::<TopologyKind>().unwrap(), kind);
        }

        let ec0 = TopologySpec::with_parity("ec0-4", 4, 1, 0);
        assert_eq!(ec0.data_shards, 4);
        assert_eq!(ec0.parity_shards, 0);
        assert_eq!(ec0.read_quorum, 4);
        assert_eq!(ec0.write_quorum, 4);

        let t4x4 = TopologyKind::FourByFour.spec();
        assert_eq!(t4x4.total_drives, 16);
        assert_eq!(t4x4.parity_shards, 4);
        assert_eq!(t4x4.data_shards, 12);
        assert_eq!(t4x4.read_quorum, 12);
        assert_eq!(t4x4.write_quorum, 12);

        let t3x2 = TopologyKind::ThreeByTwo.spec();
        assert_eq!(t3x2.total_drives, 6);
        assert_eq!(t3x2.parity_shards, 3);
        assert_eq!(t3x2.data_shards, 3);
        assert_eq!(t3x2.read_quorum, 3);
        assert_eq!(t3x2.write_quorum, 4);

        let t4x2 = TopologyKind::FourByTwo.spec();
        assert_eq!(t4x2.total_drives, 8);
        assert_eq!(t4x2.parity_shards, 4);
        assert_eq!(t4x2.data_shards, 4);
        assert_eq!(t4x2.read_quorum, 4);
        assert_eq!(t4x2.write_quorum, 5);
    }
}
