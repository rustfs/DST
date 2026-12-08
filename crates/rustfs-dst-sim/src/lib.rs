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

//! Simulated RustFS distributed storage engine and DST scenario library.

pub mod backlog_regressions;
pub mod bulk_delete;
pub mod cancel_safety;
pub mod ecstore;
pub mod enterprise_data;
pub mod ephyra_harness;
pub mod erasure;
mod expansion;
pub mod gaps;
pub mod governance;
pub mod lock;
pub mod oracle;
pub mod overwrite_recovery;
pub mod pools;
pub mod refinement_oracle;
pub mod replication;
pub mod scanner;
pub mod scanner_engine;
pub mod scanner_perf;
pub mod scenarios;
pub mod security_obs;
pub mod topology;
pub mod turmoil_cluster;
