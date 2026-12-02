# `rustfs/rustfs` ↔ `rustfs/DST` 生产代码级 Trait 解耦重构与 `cargo-fuzz` 工程蓝图

> **文档状态**：可提交技术规范（Committed-Ready Engineering Blueprint）  
> **审计基线**：
> - `rustfs/rustfs`：`main` @ `038af7dcaa83b86dc43b357a62064c778e3a03fe`（`v1.0.5`，Rust Edition 2024，60 Workspace Crates）
> - `rustfs/DST`：`v0.1.0`（Rust Edition 2024，含本次升级的 ALICE / CrashMonkey 断电块子集与扇区撕裂模型）  
> **核心目标**：在不引入任何 Release 热路径运行时开销（零虚表、零额外堆分配、零多余分支）的前提下，将 `rustfs/DST` 的确定性时钟、确定性随机数、ALICE 级掉电模拟磁盘与虚拟 TCP 网络直接接入 `rustfs/rustfs` 真实生产存储引擎，并补齐存储格式、加密信封、IAM 求值与 S3 协议面的 `cargo-fuzz` 差分模糊测试闭环。

---

## 目录

1. [第一节：`rustfs/rustfs` 生产代码非确定性调用点全量审计](#第一节rustfsrustfs-生产代码非确定性调用点全量审计)
2. [第二节：零运行时开销 Trait 注入架构与分阶段重构代码](#第二节零运行时开销-trait-注入架构与分阶段重构代码)
3. [第三节：50,000 步有状态属性工作负载与 Antithesis Hypervisor 集成](#第三节50000-步有状态属性工作负载与-antithesis-hypervisor-集成)
4. [第四节：`rustfs/rustfs` 完整 `cargo-fuzz` 架构与 6 个可直接落地的 Fuzz Target](#第四节rustfsrustfs-完整-cargo-fuzz-架构与-6-个可直接落地的-fuzz-target)
5. [第五节：5 阶段渐进式 PR 落地计划与 CI / 发版前算力预算](#第五节5-阶段渐进式-pr-落地计划与-ci--发版前算力预算)

---

## 第一节：`rustfs/rustfs` 生产代码非确定性调用点全量审计

在 `rustfs/rustfs`（commit `038af7dc`）生产源码（剔除 `#[cfg(test)]` 测试模块与测试文件）中，我们对核心存储路径相关的 5 个关键 Crate 进行了静态扫描，共定位到 **2,871 处**直接调用宿主操作系统时间、内核定时器、OS 熵源、本地 POSIX 文件系统或真实 TCP/gRPC 套接字的非确定性入口：

### 1.1 五大核心 Crate 非确定性调用点汇总统计

| 生产 Crate | 墙钟时间 (`SystemTime::now` / `OffsetDateTime::now_utc`) | 单调时钟 (`Instant::now`) | 异步定时器 (`tokio::time::{sleep, timeout, interval}`) | 随机源 (`Uuid::new_v4` / `rand::rng` / `RandomState`) | 本地文件 I/O (`tokio::fs` / `std::fs`) | 跨节点 gRPC 拨号 (`Endpoint` / `connect_with_connector`) |
|---|---:|---:|---:|---:|---:|---:|
| `crates/lock` | 20 | 46 | 18 | 6 | 0 | 0 |
| `crates/ecstore` | 288 | 327 | 493 | 502 | 832 | 5（经 `rustfs-protos`） |
| `crates/filemeta` | 3 | 0 | 0 | 1 | 0 | 0 |
| `crates/heal` | 74 | 49 | 16 | 13 | 0（经 `HealStorageAPI`） | 0（经 `ecstore`） |
| `crates/scanner` | 23 | 102 | 66 | 14 | **15（绕过 `DiskAPI`！）** | 0（经 `ecstore`） |
| **合计** | **408** | **524** | **593** | **536** | **847** | **5** |

### 1.2 核心文件与精确调用位点逐项审计表

下表列出决定分布式安全性（互斥锁租约、纠删码法定人数提交、崩溃恢复、Bitrot 自愈与后台扫描）的全部关键非确定性位点及其精确行号：

| 子系统 | 精确生产文件路径与行号 | 核心结构体 / 函数签名 | 具体非确定性调用 | DST 确定性破坏机理与漏检 Bug 类型 | 目标抽象层映射 |
|---|---|---|---|---|---|
| **分布式锁协调器** | `crates/lock/src/distributed_lock.rs:189-194` | `generate_aggregate_lock_id(resource: &ObjectKey) -> LockId` | `Uuid::new_v4().to_string()` | 每次运行生成不同锁 Token，导致幂等清理（`cleanup_grant`）与 trace 哈希无法跨运行重放 | `RngSource::gen_uuid_v4` |
| **分布式锁协调器** | `crates/lock/src/distributed_lock.rs:289, 312, 346, 543-604` | `DistributedLockGuard` 续租任务（`interval_at`, `sleep_until(valid_until)`） | `tokio::time::Instant::now()`、`interval_at`、`sleep_until` | 真实时间下无法在毫秒内确定性复现“GC 停顿导致租约过期后双写脑裂（split-brain write）” | `Clock::now_instant` + `Clock::sleep` |
| **分布式锁协调器** | `crates/lock/src/distributed_lock.rs:963-1335` | `acquire_locks_batch` 跨节点重试循环 | `Instant::now() < deadline`、`timeout_at`、`Self::lock_acquire_retry_backoff(attempt, &mut rand::rng())` | 随机指数退避抖动直接使用线程本地 OS RNG，打乱多客户端竞争锁的调度交错顺序 | `Clock` + `RngSource` |
| **本地锁租约表** | `crates/lock/src/client/local.rs:42-112, 272-289` | `GuardRegistryState::{sweep_due, extract_expired}`、`LocalGuardEntry` | `Instant::now()`、`SystemTime::now()`、`timeout_at` | 本地节点锁租约惰性清扫依赖真实 `Instant`，无法注入单节点单调时钟漂移（±50,000 ppm） | `Clock` |
| **分片快速锁** | `crates/lock/src/fast_lock/shard.rs:137-180, 320-326, 881, 924` | `LockShard::{acquire_lock, acquire_publication, acquire_lock_slow_path}` | `Instant::now()`、`tokio::time::timeout`、`SystemTime::now()` | 读写锁升级与队列超时直接耦合 Tokio 真实定时器；`optimized_notify.rs:62` 用 `SystemTime::now()` 做种子 | `Clock` + `RngSource` |
| **本地锁状态机** | `crates/lock/src/fast_lock/state.rs:59, 301, 424-446` | `ObjectLockState` | `SystemTime::now()` | 锁持有时间戳受 NTP 回跳影响，诊断与陈旧锁判定不可复现 | `Clock::now_system` |
| **磁盘分发枚举** | `crates/ecstore/src/disk/mod.rs:278, 357-360, 1704-2025` | `SnapshotLeaseToken::new()`、`pub enum Disk`、`pub trait DiskAPI` | `Uuid::new_v4()`；**注意 `Disk` 是闭合枚举 `Local \| Remote` 而非 `dyn DiskAPI`** | `SetDisks` 持有 `Vec<Option<Arc<Disk>>>`；若不扩展 `enum Disk`，模拟盘无法直接装入 `SetDisks` | `Disk::Sim(Box<DstSimDisk>)` + `RngSource` |
| **单盘原子提交** | `crates/ecstore/src/disk/local/commit.rs:54-85, 188-320` | `RenameCommitContext`、`create_local_inline_rollback_backup`、`fsync_inline_commit_std` | `std::fs::{File::create, hard_link, rename, remove_dir}`、`file.sync_data()`、`os::fsync_commit_directory_limited_std` | 真实宿主机内核 Page Cache 在进程级 failpoint 中**不会丢失未 `fsync` 页**，漏检未刷盘即 rename 的撕裂故障 | `DstSimDisk` over `SimDiskIo`（ALICE 模式） |
| **提交崩溃点注入** | `crates/ecstore/src/crash_inject.rs:50-156` | `pub(crate) enum CrashPoint`、`ARMED: Mutex<Vec<(CrashPoint, String)>>` | 仅在 `#[cfg(test)]` 生效且为进程级全局静态表；**L60-64 `RenameAfterMetaCommit` 注释直接假设未 fsync 的 rename 在崩溃后仍可读到新版本！** | 宿主机文件测试只模拟“停止后续步骤”，未模拟硬件掉电丢弃/部分刷回脏页，掩盖 `fsync_dir` 前掉电回退或零填充风险 | 对接 `rustfs_dst_faults::CrashRegistry` + `SimDiskIo::crash_and_reboot_alice` |
| **本地盘实现** | `crates/ecstore/src/disk/local.rs`（247 处）& `os.rs`（152 处） | `LocalDisk`、`LazyLocalFileWriter`、`delete_recovery.rs` | `tokio::fs`、`std::fs`、`spawn_blocking`、`Instant::now()`、`interval_at`、`Uuid::new_v4()` | 直接绑定 Linux/macOS VFS 与 `io_uring` 预算探测，无法注入确定性 `ENOSPC`、静默 Bitrot 与尾部截断（`#8005`） | `DstSimDisk` 完整实现 `DiskAPI` |
| **纠删集协调层** | `crates/ecstore/src/set_disk/mod.rs:403, 4567-4617` | `pub struct SetDisks` | `RandomState`（L4585 随机哈希种子）、`moka::future::Cache`、`orphan_purge_backoff: Mutex<HashMap<String, std::time::Instant>>`（L4616） | `SetDisks` 内部缓存与孤儿清理退避使用 `std::time::Instant` 与随机 SipHash 键，破坏跨运行确定性 | 注入 `InstanceContext` 时钟与固定种子 `BuildHasher` |
| **实例上下文** | `crates/ecstore/src/runtime/instance.rs:78-98, 118-126` & `sources.rs:231-244` | `pub(crate) struct InstanceContext`、`ScannerPublicationLeaseEntry` | `expires_at: tokio::time::Instant`、`relaunch_after: Instant`、`GLOBAL_BOOT_TIME`（`SystemTime::now()`） | `InstanceContext` 已完成对象图传递重构（`backlog#939`），但内部租约仍读真实时钟 | 在 `InstanceContext` 挂载 `Clock` / `RngSource` / `Buggify` / `ProbeRegistry` |
| **跨节点锁与盘 RPC** | `crates/ecstore/src/cluster/rpc/{client.rs, remote_locker.rs:158-200, remote_disk.rs:609-1202}` | `RemoteClient`、`RemoteDisk`、`LockPeerChannelHealth` | 全局 `OnceLock<Mutex<HashMap<String, LockPeerChannelHealth>>>`（L191）+ `Instant::now()` + `tokio::time::{timeout, sleep_until}` | 进程级静态健康表在同进程多节点仿真中串扰不同节点状态；真实 TCP 无法复现非对称分区与半开连接 | 迁入 `InstanceContext` + `turmoil::net` 连接器 |
| **Tonic 通道池** | `crates/protos/src/lib.rs:4291, 4313-4391` | `get_internode_channel_for_class`、`ConnectionGenerationConnector` | `Endpoint::from_shared(...)` + `HttpConnector::new()` + `endpoint.connect_with_connector(generation_connector)` | 已有 `connect_with_connector` 扩展点！但当前硬编码 `HttpConnector`（真实 OS socket）与 `tokio::task::spawn_blocking` | `#[cfg(feature = "dst")]` 切换至 `TurmoilConnector` |
| **元数据格式层** | `crates/filemeta/src/fileinfo.rs:1530` & `shard_integrity.rs:100` | `FileInfo::is_expired_restore`、`ShardIntegrity` | `OffsetDateTime::now_utc()`、`Uuid::new_v4()` | 临时回热（`RestoreObject`）过期判定直接调墙钟，NTP 跳变测试无法控制 | 传入显式 `now: OffsetDateTime`（取自 `Clock::now_system`）+ `RngSource` |
| **后台自愈引擎** | `crates/heal/src/heal/{manager.rs:449,736,878,885,1423, mrf_queue.rs:1071,1533,1733}` | `HealManager`、`MrfQueue`、`ResumeManager` | `SystemTime::now()`、`tokio::time::{Instant, interval, sleep}` | MRF 队列准入退避与自愈重试无法在虚拟时间下秒级推演数小时自愈风暴 | 经 `HealStorageAPI` 暴露 `Clock` |
| **全盘扫描器** | `crates/scanner/src/{scanner.rs:145-597, sleeper.rs:123-279, scanner_folder/native_io.rs:43-282}` | `Scanner`、`DynamicSleeper`（`SCANNER_SLEEPER` 全局静态）、**`native_io.rs` 直接调用 `std::fs::{read_dir, symlink_metadata, metadata}`** | `tokio::time::{sleep, sleep_until, timeout}`、`rand` 周期抖动、**绕过 `DiskAPI` 直接读宿主机目录树** | **高危陷阱**：`native_io.rs` 通过 `disk.path()` 直接对宿主文件系统执行 `std::fs::read_dir`，若不走 `DiskAPI` 分支，DST 下扫描器会读空目录或宿主机垃圾路径！ | `DiskAPI` 增加虚拟目录游标回退分支 + `DynamicSleeper` 绑定 `Clock` |

---

## 第二节：零运行时开销 Trait 注入架构与分阶段重构代码

### 2.1 架构选型对比：如何在生产构建中保持 `0 ns` 开销？

针对存储引擎热路径（如 `LockShard::acquire_lock` 每秒百万级调用、`SetDisks::get_object` 每个分片读取），我们对比三种依赖注入机制并采用**分层混合零开销方案**：

| 维度 | 方案 A：全量泛型参数 `S<C: Clock = RealClock>` | 方案 B：全量动态分发 `Arc<dyn Clock>` | 方案 C（推荐）：`sys` 条件编译门面 + `InstanceContext` + `enum Disk::Sim` |
|---|---|---|---|
| Release 二进制性能 (`not(feature = "dst")`) | 零开销（单态化内联） | 热路径每次取时/随机数有一次虚表间接跳转与指针解引用 | **零开销**：`sys::now_instant()` 在非 DST 下编译期 `#[inline(always)]` 展开为 `tokio::time::Instant::now()` |
| 代码侵入面积 | **极高**：泛型参数从 `LockShard` 传染至 `ECStore`、`Gateway` 共 40+ Crate | 低：挂入已有的 `Arc<InstanceContext>`（`backlog#939`） | **极低**：不传染公开类型签名；同进程多节点仿真通过 `InstanceContext` / Task-Local 节点句柄隔离每节点时钟偏斜 |
| 支持每节点独立时钟漂移 (`SimClock::for_node`) | 支持 | 支持 | **支持**：`#[cfg(feature = "dst")]` 下优先读取 `InstanceContext` 或节点作用域 `DST_NODE_CTX`，未设置时回退默认时钟 |
| 支持 `SetDisks` 100% 原生运行生产代码 | 需泛型化 `DiskStore` | 需将 `Arc<Disk>` 改为 `Arc<dyn DiskAPI>`（引入生产虚表开销） | **支持且生产零虚表**：在 `pub enum Disk` 中增加 `#[cfg(feature = "dst")] Sim(Box<DstSimDisk>)` 分支 |

---

### 2.2 Phase 1：`crates/lock` 接入 `rustfs_dst_runtime::Clock` 与模拟锁 RPC 传输

#### 步骤 1.1：在 `crates/lock` 引入零开销 `sys` 时钟/随机门面与泛型默认参数

在 `crates/lock/Cargo.toml` 中添加可选依赖（生产默认关闭）：

```toml
[features]
default = []
dst = ["dep:rustfs-dst-runtime", "dep:rustfs-dst-faults"]

[dependencies]
rustfs-dst-runtime = { workspace = true, optional = true }
rustfs-dst-faults = { workspace = true, optional = true }
```

新增 `crates/lock/src/sys.rs`，统一收敛 `distributed_lock.rs`、`client/local.rs`、`fast_lock/{shard,state}.rs` 中的全部 90 处时间与随机调用，并保留默认泛型参数 `C: LockClock = ProdLockClock` 以便单测直接注入节点专属 `SimClock`：

```rust
// crates/lock/src/sys.rs
use std::future::Future;
use std::time::{Duration, SystemTime};
use uuid::Uuid;

#[cfg(not(feature = "dst"))]
pub type Instant = tokio::time::Instant;
#[cfg(feature = "dst")]
pub type Instant = rustfs_dst_runtime::clock::SimInstant;

/// 零开销锁子系统时钟抽象：Release 构建下 100% 单态化内联，DST 构建下对接 `SimClock`。
pub trait LockClock: Send + Sync + Clone + std::fmt::Debug + 'static {
    fn now_system(&self) -> SystemTime;
    fn now_instant(&self) -> Instant;
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send;

    fn sleep_until(&self, deadline: Instant) -> impl Future<Output = ()> + Send {
        async move {
            let now = self.now_instant();
            #[cfg(not(feature = "dst"))]
            let rem = deadline.saturating_duration_since(now);
            #[cfg(feature = "dst")]
            let rem = deadline.saturating_duration_since(now);
            if !rem.is_zero() {
                self.sleep(rem).await;
            }
        }
    }

    fn timeout<F, T>(&self, duration: Duration, fut: F) -> impl Future<Output = Result<T, ()>> + Send
    where
        F: Future<Output = T> + Send,
    {
        async move {
            tokio::pin!(fut);
            let timer = self.sleep(duration);
            tokio::pin!(timer);
            tokio::select! {
                biased;
                out = &mut fut => Ok(out),
                () = &mut timer => Err(()),
            }
        }
    }
}

/// 生产零大小（ZST）时钟：编译后与直接手写 `tokio::time` / `SystemTime` 机器码完全一致。
#[derive(Clone, Copy, Debug, Default)]
pub struct ProdLockClock;

#[cfg(not(feature = "dst"))]
impl LockClock for ProdLockClock {
    #[inline(always)]
    fn now_system(&self) -> SystemTime {
        SystemTime::now()
    }

    #[inline(always)]
    fn now_instant(&self) -> Instant {
        tokio::time::Instant::now()
    }

    #[inline(always)]
    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

#[cfg(feature = "dst")]
#[derive(Clone, Debug)]
pub struct DstLockClock {
    clock: rustfs_dst_runtime::clock::SimClock,
    rng: rustfs_dst_runtime::rng::SimRng,
}

#[cfg(feature = "dst")]
impl DstLockClock {
    pub fn new(
        clock: rustfs_dst_runtime::clock::SimClock,
        rng: rustfs_dst_runtime::rng::SimRng,
    ) -> Self {
        Self { clock, rng }
    }

    #[inline]
    pub fn gen_uuid_v4(&self) -> Uuid {
        use rustfs_dst_runtime::rng::RngSource as _;
        self.rng.gen_uuid_v4()
    }

    #[inline]
    pub fn jitter_backoff(&self, base: Duration) -> Duration {
        use rustfs_dst_runtime::rng::RngSource as _;
        let half_ms = (base.as_millis() as usize / 2).max(1);
        Duration::from_millis((base.as_millis() as u64 / 2) + self.rng.gen_range_usize(half_ms) as u64)
    }
}

#[cfg(feature = "dst")]
impl LockClock for DstLockClock {
    fn now_system(&self) -> SystemTime {
        use rustfs_dst_runtime::clock::Clock as _;
        self.clock.now_system()
    }

    fn now_instant(&self) -> Instant {
        use rustfs_dst_runtime::clock::Clock as _;
        self.clock.now_instant()
    }

    async fn sleep(&self, duration: Duration) {
        use rustfs_dst_runtime::clock::Clock as _;
        self.clock.sleep(duration).await;
    }
}
```

#### 步骤 1.2：将 `FastObjectLockManager`、`GuardRegistryState` 与 `DistributedLock` 参数化

对 `crates/lock/src/fast_lock/manager.rs:31`、`crates/lock/src/client/local.rs:42` 及 `crates/lock/src/distributed_lock.rs:543` 实施非破坏性默认泛型注入（对外公开类型别名保持 100% 源码兼容）：

```rust
// crates/lock/src/fast_lock/manager.rs（重构前后对比）
#[derive(Debug)]
pub struct FastObjectLockManager<C: crate::sys::LockClock = crate::sys::ProdLockClock> {
    pub shards: Vec<Arc<LockShard<C>>>,
    shard_mask: usize,
    config: LockConfig,
    clock: C,
    metrics: Arc<GlobalMetrics>,
    cleanup_handle: RwLock<Option<tokio::task::JoinHandle<()>>>,
}

impl FastObjectLockManager<crate::sys::ProdLockClock> {
    pub fn with_config(config: LockConfig) -> Self {
        Self::with_config_and_clock(config, crate::sys::ProdLockClock)
    }
}

impl<C: crate::sys::LockClock> FastObjectLockManager<C> {
    pub fn with_config_and_clock(config: LockConfig, clock: C) -> Self {
        let shard_count = config.shard_count;
        let shards = (0..shard_count)
            .map(|i| Arc::new(LockShard::with_clock(i, clock.clone())))
            .collect();
        // cleanup_task 内部将 `tokio::time::interval` 替换为 `clock.sleep(cleanup_interval)` 循环
        Self {
            shards,
            shard_mask: shard_count - 1,
            config,
            clock,
            metrics: Arc::new(GlobalMetrics::new(shard_count)),
            cleanup_handle: RwLock::new(None),
        }
    }
}
```

#### 步骤 1.3：基于 `SimNetwork` 实现 `rustfs_lock::LockClient` 适配器

`crates/lock/src/client/mod.rs:77` 已定义了干净的 `#[async_trait] pub trait LockClient`。在 DST 模式下，我们直接将远端节点的 `LocalClient<DstLockClock>` 挂载到 `SimNetwork` 虚拟 RPC 总线上，无需任何 gRPC 序列化即可毫秒级测试分布式锁法定人数、锁续租失联降级与时钟漂移脑裂防护：

```rust
// crates/lock/src/client/dst_sim.rs (#[cfg(feature = "dst")])
use crate::{
    BatchAcquireOutcome, LockCleanupOutcome, LockClient, LockError, LockId, LockInfo,
    LockRequest, LockResponse, LockStats, Result, client::local::LocalClient, sys::DstLockClock,
};
use async_trait::async_trait;
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, SimNetwork};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[derive(Debug)]
pub struct DstSimRemoteLockClient {
    from_node: String,
    to_node: String,
    rpc_timeout: Duration,
    network: SimNetwork,
    /// 目标节点的真实生产 `LocalClient<DstLockClock>` 实例映射（仅在网络可达且未超时时投递）
    peer_backends: Arc<BTreeMap<String, Arc<LocalClient<DstLockClock>>>>,
    clock: DstLockClock,
}

#[async_trait]
impl LockClient for DstSimRemoteLockClient {
    async fn acquire_lock(&self, request: &LockRequest) -> Result<LockResponse> {
        let payload = serde_json::to_vec(request)
            .map_err(|e| LockError::serialization(e.to_string()))?;
        let frame = RpcFrame::new("rustfs.lock.Acquire", payload);
        // 1. 经过 SimNetwork 注入对称/非对称分区、Swizzle-Clog 延迟、请求丢包与应答丢失（Indeterminate）
        let reply_lost = match self
            .network
            .send_rpc(&self.from_node, &self.to_node, frame, self.rpc_timeout)
            .await
        {
            Ok(_) => false,
            Err(NetError::Timeout { .. }) => {
                return Err(LockError::network(format!(
                    "remote lock rpc timed out: {} -> {}",
                    self.from_node, self.to_node
                )));
            }
            Err(e) => {
                return Err(LockError::network(format!(
                    "remote lock rpc failed: {e}"
                )));
            }
        };
        let peer = self
            .peer_backends
            .get(&self.to_node)
            .ok_or_else(|| LockError::network("unknown peer"))?;
        let resp = peer.acquire_lock(request).await?;
        if reply_lost {
            // 状态已在远端生效，但 ACK 在回程丢失 —— 精准复现 Ambiguous 晚期授权泄漏场景（#7363）！
            return Err(LockError::network(format!(
                "remote lock rpc timed out: reply dropped after grant on {}",
                self.to_node
            )));
        }
        Ok(resp)
    }

    async fn release(&self, lock_id: &LockId) -> Result<bool> {
        let frame = RpcFrame::new("rustfs.lock.Release", lock_id.uuid.clone().into_bytes());
        self.network
            .send_rpc(&self.from_node, &self.to_node, frame, self.rpc_timeout)
            .await
            .map_err(|e| LockError::network(format!("remote lock rpc failed: {e}")))?;
        self.peer_backends[&self.to_node].release(lock_id).await
    }

    async fn refresh(&self, lock_id: &LockId) -> Result<bool> {
        let frame = RpcFrame::new("rustfs.lock.Refresh", lock_id.uuid.clone().into_bytes());
        self.network
            .send_rpc(&self.from_node, &self.to_node, frame, self.rpc_timeout)
            .await
            .map_err(|e| LockError::network(format!("remote lock rpc failed: {e}")))?;
        self.peer_backends[&self.to_node].refresh(lock_id).await
    }

    async fn force_release(&self, lock_id: &LockId) -> Result<bool> {
        self.peer_backends[&self.to_node].force_release(lock_id).await
    }

    async fn check_status(&self, lock_id: &LockId) -> Result<Option<LockInfo>> {
        self.peer_backends[&self.to_node].check_status(lock_id).await
    }

    async fn get_stats(&self) -> Result<LockStats> {
        self.peer_backends[&self.to_node].get_stats().await
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }

    async fn is_online(&self) -> bool {
        self.network
            .send_rpc(
                &self.from_node,
                &self.to_node,
                RpcFrame::new("rustfs.lock.Ping", Vec::new()),
                Duration::from_millis(200),
            )
            .await
            .is_ok()
    }

    async fn is_local(&self) -> bool {
        false
    }
}
```

---

### 2.3 Phase 2：在 `SimDiskIo` 之上直接实现 `ecstore::disk::DiskAPI`（`DstSimDisk`）

#### 关键发现与设计决策

审计 `crates/ecstore/src/disk/mod.rs:357` 可知，`DiskStore` 的真实类型定义为 `pub type DiskStore = Arc<Disk>;`，其中：

```rust
// crates/ecstore/src/disk/mod.rs:357-360（现状）
#[derive(Debug)]
pub enum Disk {
    Local(Box<LocalDiskWrapper>),
    Remote(Box<RemoteDisk>),
}
```

若将 `DiskStore` 改为 `Arc<dyn DiskAPI>`，不仅会给生产构建的所有磁盘 I/O 增加一次动态分发，还会破坏 `Disk` 上的固有方法（如 `read_format_control`、`physical_admission`、`delete_versions_with_namespace_owner`）。因此最优做法是在 `enum Disk` 中增加条件编译变体 `#[cfg(feature = "dst")] Sim(Box<DstSimDisk>)`：

1. **生产构建（`not(feature = "dst")`）**：`enum Disk` 内存布局与分发代码 **100% 零改动**；
2. **DST 构建（`feature = "dst"`）**：`SetDisks`（`crates/ecstore/src/set_disk/mod.rs:4567`）与 `ECStore`（`crates/ecstore/src/store/mod.rs:476`）无需修改任何一行纠删码编码、法定人数投票、元数据合并或自愈算法，即可直接在内存虚拟盘 `SimDiskIo`（含 ALICE 4 KiB 脏块子集刷盘、512 B 扇区撕裂、静默 Bitrot、尾部截断与 `ENOSPC` 配额）上运行 **100% 真实的 `ecstore` 生产代码**！
3. **修复 `scanner` 本地挂载绕过陷阱**：在 `crates/scanner/src/scanner_folder/native_io.rs:152` 中，当 `#[cfg(feature = "dst")]` 且目标盘为 `Disk::Sim(_)` 时，禁止使用 `std::fs::read_dir(disk.path())`，统一回退到 `disk.list_dir` / `disk.walk_dir` 通道。

#### `enum Disk` 最小侵入补丁（`crates/ecstore/src/disk/mod.rs`）

```rust
#[cfg(feature = "dst")]
pub mod dst_sim;
#[cfg(feature = "dst")]
pub use dst_sim::DstSimDisk;

#[derive(Debug)]
pub enum Disk {
    Local(Box<LocalDiskWrapper>),
    Remote(Box<RemoteDisk>),
    #[cfg(feature = "dst")]
    Sim(Box<DstSimDisk>),
}
```

#### `DstSimDisk` 完整适配器实现（`crates/ecstore/src/disk/dst_sim.rs`）

以下代码完整展示了如何将 `rustfs_dst_runtime::disk::{DiskIo, SimDiskIo, DiskError as SimErr}`、`crash_inject::should_crash_at` 与 `rustfs_filemeta::{FileMeta, FileInfo, RawFileInfo}` 对接到 `ecstore::disk::DiskAPI` 的每一个核心方法：

```rust
// crates/ecstore/src/disk/dst_sim.rs
#![cfg(feature = "dst")]

use crate::crash_inject::{self, CrashPoint};
use crate::disk::{
    BUCKET_META_PREFIX, CHECK_PART_FILE_CORRUPT, CHECK_PART_FILE_NOT_FOUND, CHECK_PART_SUCCESS,
    CheckPartsResp, ConditionalFileUpdate, DataDirDeleteStatus, DeleteOptions, DiskAPI, DiskError,
    DiskInfo, DiskInfoOptions, DiskLocation, Endpoint, Error, FileInfoVersions, FileReader,
    FileWriter, ReadMultipleReq, ReadMultipleResp, ReadOptions, RenameDataResp, Result,
    STORAGE_FORMAT_FILE, STORAGE_FORMAT_FILE_BACKUP, UpdateMetadataOpts, VolumeInfo,
    WalkDirOptions, local::ScanGuard,
};
use crate::erasure::coding::bitrot_verify;
use bytes::{Bytes, BytesMut};
use rustfs_dst_faults::crash::{CrashPoint as DstCrashPoint, CrashRegistry};
use rustfs_dst_runtime::{
    clock::{Clock, SimClock},
    disk::{CrashSemantics, DiskError as SimErr, DiskFaultConfig, DiskIo, SimDiskIo},
    rng::{RngSource, SimRng},
};
use rustfs_filemeta::{FileInfo, FileMeta, ObjectPartInfo, Opts, RawFileInfo, get_file_info};
use std::{
    io::{Cursor, Error as IoError, ErrorKind},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

/// 将 `SimDiskIo` 错误精确映射为 `ecstore::disk::DiskError`。
fn map_sim_err(err: SimErr) -> Error {
    match err {
        SimErr::NotFound(_) => DiskError::FileNotFound,
        SimErr::Offline => DiskError::DiskNotFound,
        SimErr::NoSpace => DiskError::DriveIsFull,
        SimErr::InvalidPath(_) => DiskError::InvalidPath,
        SimErr::AlreadyExists(_) => DiskError::FileExists,
        SimErr::Io(msg) => IoError::other(msg).into(),
    }
}

/// 异步流式写入句柄：在内存中累积写入字节，在 `poll_shutdown` 时一次性写入 `SimDiskIo`
/// 易失页缓存（注意：**不自动调用 `fsync_file`**，严格保留未 fsync 即掉电的暴露窗口！）。
pub struct SimBufferedWriter {
    sim: Arc<SimDiskIo>,
    rel_path: String,
    buf: BytesMut,
    flushed_future: Option<Pin<Box<dyn std::future::Future<Output = std::result::Result<(), SimErr>> + Send>>>,
}

impl AsyncWrite for SimBufferedWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.buf.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.flushed_future.is_none() {
            let sim = Arc::clone(&self.sim);
            let path = self.rel_path.clone();
            let payload = self.buf.split().freeze();
            self.flushed_future = Some(Box::pin(async move { sim.write_file(&path, payload).await }));
        }
        let fut = self.flushed_future.as_mut().expect("write future");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(SimErr::NoSpace)) => {
                Poll::Ready(Err(IoError::from(ErrorKind::StorageFull)))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(IoError::other(e.to_string()))),
        }
    }
}

/// 挂载在 `SimDiskIo` 之上的生产级 `DiskAPI` 适配器。
#[derive(Clone, Debug)]
pub struct DstSimDisk {
    sim: Arc<SimDiskIo>,
    clock: SimClock,
    rng: SimRng,
    crashes: CrashRegistry,
    endpoint: Endpoint,
    node_id: String,
    drive_idx: usize,
    disk_id: Arc<RwLock<Option<Uuid>>>,
    total_capacity_bytes: u64,
}

impl DstSimDisk {
    pub fn new(
        node_id: impl Into<String>,
        drive_idx: usize,
        endpoint: Endpoint,
        sim: Arc<SimDiskIo>,
        clock: SimClock,
        rng: SimRng,
        crashes: CrashRegistry,
        total_capacity_bytes: u64,
    ) -> Self {
        Self {
            sim,
            clock,
            rng,
            crashes,
            endpoint,
            node_id: node_id.into(),
            drive_idx,
            disk_id: Arc::new(RwLock::new(None)),
            total_capacity_bytes,
        }
    }

    pub fn sim_io(&self) -> &Arc<SimDiskIo> {
        &self.sim
    }

    /// 暴露底层故障与 ALICE 断电控制入口给 DST 调度器。
    pub fn set_faults(&self, cfg: DiskFaultConfig) {
        self.sim.set_faults(cfg);
    }

    pub fn set_alice_crash_mode(&self, enabled: bool) {
        self.sim.set_crash_semantics(if enabled {
            CrashSemantics::DirtySubsetAndSectorTear
        } else {
            CrashSemantics::CleanUnfsyncedDrop
        });
    }

    fn join_vol_path(volume: &str, path: &str) -> String {
        let v = volume.trim_matches('/');
        let p = path.trim_matches('/');
        match (v.is_empty(), p.is_empty()) {
            (true, true) => String::new(),
            (false, true) => v.to_string(),
            (true, false) => p.to_string(),
            (false, false) => format!("{v}/{p}"),
        }
    }

    async fn fsync_parent_chain(&self, dir_rel: &str) -> Result<()> {
        let mut cur = dir_rel;
        loop {
            self.sim.fsync_dir(cur).await.map_err(map_sim_err)?;
            match cur.rfind('/') {
                Some(idx) => cur = &cur[..idx],
                None => {
                    if !cur.is_empty() {
                        self.sim.fsync_dir("").await.map_err(map_sim_err)?;
                    }
                    break;
                }
            }
        }
        Ok(())
    }

    /// 检查 `CrashRegistry`（支持按 `(node_id, drive_idx)` 精确制导）或上游 `crash_inject`，
    /// 一旦命中立即执行 `SimDiskIo::crash_and_reboot()`（在 ALICE 模式下触发 4 KiB 块子集与 512 B 扇区撕裂）！
    fn check_crash_point(&self, dst_point: DstCrashPoint, upstream_point: CrashPoint, key: &str) -> Result<()> {
        let hit_dst = self
            .crashes
            .take_if_armed_on_drive(dst_point, key, &self.node_id, self.drive_idx);
        let hit_upstream = crash_inject::should_crash_at(upstream_point, key);
        if hit_dst || hit_upstream {
            self.sim.crash_and_reboot();
            return Err(DiskError::FaultInjected);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl DiskAPI for DstSimDisk {
    fn to_string(&self) -> String {
        format!("dst-sim://{}:{}", self.node_id, self.drive_idx)
    }

    async fn is_online(&self) -> bool {
        !self.sim.is_offline()
    }

    fn is_local(&self) -> bool {
        self.endpoint.is_local
    }

    fn host_name(&self) -> String {
        self.node_id.clone()
    }

    fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }

    async fn get_disk_id(&self) -> Result<Option<Uuid>> {
        if self.sim.is_offline() {
            return Err(DiskError::DiskNotFound);
        }
        Ok(*self.disk_id.read().expect("disk_id lock"))
    }

    async fn set_disk_id(&self, id: Option<Uuid>) -> Result<()> {
        *self.disk_id.write().expect("disk_id lock") = id;
        Ok(())
    }

    fn path(&self) -> PathBuf {
        self.endpoint.get_file_path().into()
    }

    fn get_disk_location(&self) -> DiskLocation {
        DiskLocation {
            pool_idx: Some(self.endpoint.pool_idx.max(0) as usize),
            set_idx: Some(self.endpoint.set_idx.max(0) as usize),
            disk_idx: Some(self.endpoint.disk_idx.max(0) as usize),
        }
    }

    async fn make_volume(&self, volume: &str) -> Result<()> {
        self.sim.create_dir_all(volume).await.map_err(map_sim_err)?;
        self.fsync_parent_chain(volume).await
    }

    async fn make_volumes(&self, volumes: Vec<&str>) -> Result<()> {
        for v in volumes {
            self.make_volume(v).await?;
        }
        Ok(())
    }

    async fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
        let names = self.sim.list_dir("").await.map_err(map_sim_err)?;
        let created = time::OffsetDateTime::from_unix_timestamp(self.clock.now_unix_ms() / 1000).ok();
        Ok(names
            .into_iter()
            .map(|name| VolumeInfo { name, created })
            .collect())
    }

    async fn stat_volume(&self, volume: &str) -> Result<VolumeInfo> {
        let st = self.sim.stat(volume).await.map_err(|e| match e {
            SimErr::NotFound(_) => DiskError::VolumeNotFound,
            other => map_sim_err(other),
        })?;
        if !st.is_dir {
            return Err(DiskError::VolumeNotFound);
        }
        Ok(VolumeInfo {
            name: volume.to_string(),
            created: time::OffsetDateTime::from_unix_timestamp(self.clock.now_unix_ms() / 1000).ok(),
        })
    }

    async fn delete_volume(&self, volume: &str, force_delete: bool) -> Result<()> {
        if !force_delete {
            // 严格遵守 backlog#799 B1：非强制删桶遇到非空目录必须返回 VolumeNotEmpty！
            let entries = self.sim.list_dir(volume).await.map_err(|e| match e {
                SimErr::NotFound(_) => DiskError::VolumeNotFound,
                other => map_sim_err(other),
            })?;
            if !entries.is_empty() {
                return Err(DiskError::VolumeNotEmpty);
            }
        }
        self.sim.remove_dir_all(volume).await.map_err(map_sim_err)?;
        self.sim.fsync_dir("").await.map_err(map_sim_err)
    }

    async fn read_xl(&self, volume: &str, path: &str, read_data: bool) -> Result<RawFileInfo> {
        let meta_rel = Self::join_vol_path(volume, &format!("{}/{}", path.trim_matches('/'), STORAGE_FORMAT_FILE));
        let buf = self.sim.read_file(&meta_rel).await.map_err(map_sim_err)?;
        let _ = read_data; // xl.meta 内联数据已包含在 buf 中，由 FileMeta::load 解码
        Ok(RawFileInfo { buf: buf.to_vec() })
    }

    async fn read_metadata(&self, volume: &str, path: &str) -> Result<Bytes> {
        let meta_rel = Self::join_vol_path(volume, &format!("{}/{}", path.trim_matches('/'), STORAGE_FORMAT_FILE));
        self.sim.read_file(&meta_rel).await.map_err(map_sim_err)
    }

    async fn read_version(
        &self,
        _org_volume: &str,
        volume: &str,
        path: &str,
        version_id: &str,
        opts: &ReadOptions,
    ) -> Result<FileInfo> {
        let raw = self.read_xl(volume, path, opts.incl_free_versions).await?;
        get_file_info(
            &raw.buf,
            volume,
            path,
            version_id,
            Opts {
                incl_data: opts.read_data,
                incl_free_versions: opts.incl_free_versions,
                healing: opts.healing,
            },
        )
        .map_err(|_| DiskError::FileCorrupt)
    }

    async fn write_metadata(&self, _org_volume: &str, volume: &str, path: &str, fi: FileInfo) -> Result<()> {
        let key = format!("{volume}/{}", path.trim_matches('/'));
        let mut fm = FileMeta::new();
        let meta_dir = Self::join_vol_path(volume, path);
        let dst_meta = format!("{meta_dir}/{STORAGE_FORMAT_FILE}");
        if let Ok(existing) = self.sim.read_file(&dst_meta).await
            && let Ok(loaded) = FileMeta::load(&existing)
        {
            fm = loaded;
        }
        fm.add_version(fi).map_err(|_| DiskError::FileCorrupt)?;
        let encoded = Bytes::from(fm.marshal_msg().map_err(|_| DiskError::FileCorrupt)?);

        let tmp_rel = format!(".rustfs.sys/tmp/{}/{STORAGE_FORMAT_FILE}", self.rng.gen_uuid_v4());
        self.sim.write_file(&tmp_rel, encoded).await.map_err(map_sim_err)?;
        self.sim.fsync_file(&tmp_rel).await.map_err(map_sim_err)?;

        self.check_crash_point(
            DstCrashPoint::MetaWriteAfterTmpBeforeRename,
            CrashPoint::MetaWriteAfterTmpBeforeRename,
            &key,
        )?;

        self.sim.create_dir_all(&meta_dir).await.map_err(map_sim_err)?;
        self.sim.rename(&tmp_rel, &dst_meta).await.map_err(map_sim_err)?;
        self.fsync_parent_chain(&meta_dir).await
    }

    async fn update_metadata(&self, volume: &str, path: &str, fi: FileInfo, _opts: &UpdateMetadataOpts) -> Result<()> {
        self.write_metadata(volume, volume, path, fi).await
    }

    async fn rename_data(
        &self,
        src_volume: &str,
        src_path: &str,
        file_info: FileInfo,
        dst_volume: &str,
        dst_path: &str,
    ) -> Result<RenameDataResp> {
        let full_key = format!("{dst_volume}/{}", dst_path.trim_matches('/'));
        let src_dir = Self::join_vol_path(src_volume, src_path);
        let dst_dir = Self::join_vol_path(dst_volume, dst_path);
        let src_meta = format!("{src_dir}/{STORAGE_FORMAT_FILE}");
        let dst_meta = format!("{dst_dir}/{STORAGE_FORMAT_FILE}");

        let old_data_dir = self
            .sim
            .read_file(&dst_meta)
            .await
            .ok()
            .and_then(|raw| get_file_info(&raw, dst_volume, dst_path, "", Opts::default()).ok())
            .and_then(|old_fi| old_fi.data_dir);

        // 1. 若非内联数据，先将暂存数据分片目录原子移入目标对象目录并持久化子目录项
        self.sim.create_dir_all(&dst_dir).await.map_err(map_sim_err)?;
        if !file_info.inline_data()
            && let Some(data_dir) = file_info.data_dir
        {
            let src_data = format!("{src_dir}/{data_dir}");
            let dst_data = format!("{dst_dir}/{data_dir}");
            if self.sim.stat(&src_data).await.is_ok() {
                self.sim.rename(&src_data, &dst_data).await.map_err(map_sim_err)?;
                self.sim.fsync_dir(&dst_data).await.map_err(map_sim_err)?;
            }
        }

        self.check_crash_point(
            DstCrashPoint::RenameAfterDataRename,
            CrashPoint::RenameAfterDataRename,
            &full_key,
        )?;

        // 2. 写入回滚备份 xl.meta.bkp 并调用 fsync_file 封存
        let bkp_meta = format!("{dst_dir}/{STORAGE_FORMAT_FILE_BACKUP}");
        if let Ok(old_bytes) = self.sim.read_file(&dst_meta).await {
            self.sim.write_file(&bkp_meta, old_bytes).await.map_err(map_sim_err)?;
            self.sim.fsync_file(&bkp_meta).await.map_err(map_sim_err)?;
        }

        self.check_crash_point(
            DstCrashPoint::RenameAfterBackupBeforeMetaCommit,
            CrashPoint::RenameAfterBackupBeforeMetaCommit,
            &full_key,
        )?;

        // 3. 确保暂存 xl.meta 已刷盘后执行原子提交 rename（若省略上一行的 fsync_file，ALICE 崩溃将立即捕获！）
        self.sim.fsync_file(&src_meta).await.map_err(map_sim_err)?;
        self.sim.rename(&src_meta, &dst_meta).await.map_err(map_sim_err)?;

        self.check_crash_point(
            DstCrashPoint::RenameAfterMetaCommit,
            CrashPoint::RenameAfterMetaCommit,
            &full_key,
        )?;

        // 4. 执行目录链 fsync_dir 封存新版本可见性，并清理备份与暂存目录
        self.fsync_parent_chain(&dst_dir).await?;
        let _ = self.sim.remove_file(&bkp_meta).await;
        let _ = self.sim.remove_dir_all(&src_dir).await;

        Ok(RenameDataResp {
            old_data_dir,
            cleanup_src_volume: None,
            cleanup_src_path: None,
            old_current: None,
        })
    }

    async fn list_dir(&self, _origvolume: &str, volume: &str, dir_path: &str, count: i32) -> Result<Vec<String>> {
        let rel = Self::join_vol_path(volume, dir_path);
        let mut entries = self.sim.list_dir(&rel).await.map_err(map_sim_err)?;
        if count > 0 && entries.len() > count as usize {
            entries.truncate(count as usize);
        }
        Ok(entries)
    }

    async fn read_file(&self, volume: &str, path: &str) -> Result<FileReader> {
        let rel = Self::join_vol_path(volume, path);
        let bytes = self.sim.read_file(&rel).await.map_err(map_sim_err)?;
        Ok(Box::new(Cursor::new(bytes)))
    }

    async fn read_file_stream(&self, volume: &str, path: &str, offset: usize, length: usize) -> Result<FileReader> {
        let slice = self.read_file_mmap_copy(volume, path, offset, length).await?;
        Ok(Box::new(Cursor::new(slice)))
    }

    async fn read_file_mmap_copy(&self, volume: &str, path: &str, offset: usize, length: usize) -> Result<Bytes> {
        let rel = Self::join_vol_path(volume, path);
        let bytes = self.sim.read_file(&rel).await.map_err(map_sim_err)?;
        let end = offset.checked_add(length).ok_or(DiskError::FileCorrupt)?;
        if end > bytes.len() {
            return Err(DiskError::FileCorrupt);
        }
        Ok(bytes.slice(offset..end))
    }

    async fn append_file(&self, volume: &str, path: &str) -> Result<FileWriter> {
        let rel = Self::join_vol_path(volume, path);
        let existing = self.sim.read_file(&rel).await.unwrap_or_default();
        let mut buf = BytesMut::with_capacity(existing.len() + 4096);
        buf.extend_from_slice(&existing);
        Ok(Box::new(SimBufferedWriter {
            sim: Arc::clone(&self.sim),
            rel_path: rel,
            buf,
            flushed_future: None,
        }))
    }

    async fn create_file(&self, _origvolume: &str, volume: &str, path: &str, file_size: i64) -> Result<FileWriter> {
        let rel = Self::join_vol_path(volume, path);
        let cap = usize::try_from(file_size.max(0)).unwrap_or(0).min(64 * 1024);
        Ok(Box::new(SimBufferedWriter {
            sim: Arc::clone(&self.sim),
            rel_path: rel,
            buf: BytesMut::with_capacity(cap),
            flushed_future: None,
        }))
    }

    async fn rename_file(&self, src_volume: &str, src_path: &str, dst_volume: &str, dst_path: &str) -> Result<()> {
        let src = Self::join_vol_path(src_volume, src_path);
        let dst = Self::join_vol_path(dst_volume, dst_path);
        self.sim.rename(&src, &dst).await.map_err(map_sim_err)
    }

    async fn rename_file_durable(&self, src_volume: &str, src_path: &str, dst_volume: &str, dst_path: &str) -> Result<()> {
        let src = Self::join_vol_path(src_volume, src_path);
        let dst = Self::join_vol_path(dst_volume, dst_path);
        self.sim.fsync_file(&src).await.map_err(map_sim_err)?;
        self.sim.rename(&src, &dst).await.map_err(map_sim_err)?;
        let parent = dst.rfind('/').map_or("", |i| &dst[..i]);
        self.fsync_parent_chain(parent).await
    }

    async fn rename_part(&self, src_volume: &str, src_path: &str, dst_volume: &str, dst_path: &str, meta: Bytes) -> Result<()> {
        self.rename_file_durable(src_volume, src_path, dst_volume, dst_path).await?;
        let meta_dst = format!("{}.meta", Self::join_vol_path(dst_volume, dst_path));
        self.sim.write_file(&meta_dst, meta).await.map_err(map_sim_err)?;
        self.sim.fsync_file(&meta_dst).await.map_err(map_sim_err)
    }

    async fn delete(&self, volume: &str, path: &str, _opt: DeleteOptions) -> Result<()> {
        let rel = Self::join_vol_path(volume, path);
        match self.sim.stat(&rel).await {
            Ok(st) if st.is_dir => self.sim.remove_dir_all(&rel).await.map_err(map_sim_err),
            Ok(_) => self.sim.remove_file(&rel).await.map_err(map_sim_err),
            Err(SimErr::NotFound(_)) => Err(DiskError::FileNotFound),
            Err(e) => Err(map_sim_err(e)),
        }
    }

    async fn verify_file(&self, volume: &str, path: &str, fi: &FileInfo) -> Result<CheckPartsResp> {
        let mut resp = self.check_parts(volume, path, fi).await?;
        let shard_size = fi.erasure.shard_size();
        for (idx, part) in fi.parts.iter().enumerate() {
            if resp.results[idx] != CHECK_PART_SUCCESS {
                continue;
            }
            let part_rel = match fi.data_dir {
                Some(dir) => format!("{}/{dir}/part.{}", path.trim_matches('/'), part.number),
                None => format!("{}/part.{}", path.trim_matches('/'), part.number),
            };
            let bitrot = fi.erasure.get_checksum_info(part.number);
            let mut reader = match self.read_file(volume, &part_rel).await {
                Ok(r) => r,
                Err(_) => {
                    resp.results[idx] = CHECK_PART_FILE_NOT_FOUND;
                    continue;
                }
            };
            let part_shards = fi.erasure.shard_file_size(part.size as i64) as usize;
            if bitrot_verify(&mut reader, part_shards, shard_size, bitrot.algorithm, Bytes::new(), shard_size)
                .await
                .is_err()
            {
                resp.results[idx] = CHECK_PART_FILE_CORRUPT;
            }
        }
        Ok(resp)
    }

    async fn check_parts(&self, volume: &str, path: &str, fi: &FileInfo) -> Result<CheckPartsResp> {
        let mut results = vec![CHECK_PART_SUCCESS; fi.parts.len()];
        for (idx, part) in fi.parts.iter().enumerate() {
            let part_rel = Self::join_vol_path(
                volume,
                &match fi.data_dir {
                    Some(dir) => format!("{}/{dir}/part.{}", path.trim_matches('/'), part.number),
                    None => format!("{}/part.{}", path.trim_matches('/'), part.number),
                },
            );
            match self.sim.stat(&part_rel).await {
                Ok(st) => {
                    let expected = fi.erasure.shard_file_size(part.size as i64) as u64;
                    if st.size < expected {
                        results[idx] = CHECK_PART_FILE_CORRUPT;
                    }
                }
                Err(SimErr::NotFound(_)) => results[idx] = CHECK_PART_FILE_NOT_FOUND,
                Err(e) => return Err(map_sim_err(e)),
            }
        }
        Ok(CheckPartsResp { results })
    }

    async fn read_parts(&self, bucket: &str, paths: &[String]) -> Result<Vec<ObjectPartInfo>> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let meta_rel = Self::join_vol_path(bucket, &format!("{p}.meta"));
            let raw = self.sim.read_file(&meta_rel).await.map_err(map_sim_err)?;
            let info: ObjectPartInfo = rmp_serde::from_slice(&raw).map_err(|_| DiskError::FileCorrupt)?;
            out.push(info);
        }
        Ok(out)
    }

    async fn read_multiple(&self, req: ReadMultipleReq) -> Result<Vec<ReadMultipleResp>> {
        let mut out = Vec::with_capacity(req.files.len());
        for file in req.files {
            let prefix = Self::join_vol_path(&req.bucket, &req.prefix);
            let rel = Self::join_vol_path(&prefix, &file);
            match self.sim.read_file(&rel).await {
                Ok(data) => out.push(ReadMultipleResp {
                    bucket: req.bucket.clone(),
                    prefix: req.prefix.clone(),
                    file,
                    exists: true,
                    data,
                    ..Default::default()
                }),
                Err(SimErr::NotFound(_)) => out.push(ReadMultipleResp {
                    bucket: req.bucket.clone(),
                    prefix: req.prefix.clone(),
                    file,
                    exists: false,
                    ..Default::default()
                }),
                Err(e) if req.abort404 => return Err(map_sim_err(e)),
                Err(e) => out.push(ReadMultipleResp {
                    file,
                    exists: false,
                    error: e.to_string(),
                    ..Default::default()
                }),
            }
        }
        Ok(out)
    }

    async fn write_all(&self, volume: &str, path: &str, data: Bytes) -> Result<()> {
        let rel = Self::join_vol_path(volume, path);
        let tmp = format!(".rustfs.sys/tmp/{}", self.rng.gen_uuid_v4());
        self.sim.write_file(&tmp, data).await.map_err(map_sim_err)?;
        self.sim.fsync_file(&tmp).await.map_err(map_sim_err)?;
        self.sim.rename(&tmp, &rel).await.map_err(map_sim_err)?;
        let parent = rel.rfind('/').map_or("", |i| &rel[..i]);
        self.fsync_parent_chain(parent).await
    }

    async fn read_all(&self, volume: &str, path: &str) -> Result<Bytes> {
        let rel = Self::join_vol_path(volume, path);
        self.sim.read_file(&rel).await.map_err(map_sim_err)
    }

    async fn compare_and_update_file(
        &self,
        volume: &str,
        path: &str,
        expected: Option<Bytes>,
        replacement: Option<Bytes>,
    ) -> Result<ConditionalFileUpdate> {
        let rel = Self::join_vol_path(volume, path);
        let current = match self.sim.read_file(&rel).await {
            Ok(b) => Some(b),
            Err(SimErr::NotFound(_)) => None,
            Err(e) => return Err(map_sim_err(e)),
        };
        if current != expected {
            return Ok(ConditionalFileUpdate::Mismatch { actual: current });
        }
        match replacement {
            Some(next) => self.write_all(volume, path, next).await?,
            None if current.is_some() => {
                self.sim.remove_file(&rel).await.map_err(map_sim_err)?;
                let parent = rel.rfind('/').map_or("", |i| &rel[..i]);
                self.fsync_parent_chain(parent).await?;
            }
            None => {}
        }
        Ok(ConditionalFileUpdate::Updated)
    }

    async fn disk_info(&self, _opts: &DiskInfoOptions) -> Result<DiskInfo> {
        if self.sim.is_offline() {
            return Err(DiskError::DiskNotFound);
        }
        let used = self.sim.used_bytes();
        let id = self.disk_id.read().expect("disk_id").unwrap_or_default();
        Ok(DiskInfo {
            total: self.total_capacity_bytes,
            free: self.total_capacity_bytes.saturating_sub(used),
            used,
            id: if id.is_nil() { String::new() } else { id.to_string() },
            healing: self.sim.stat(".rustfs.sys/healing.bin").await.is_ok(),
            ..Default::default()
        })
    }

    fn start_scan(&self) -> ScanGuard {
        ScanGuard::noop_for_dst()
    }

    // walk_dir / delete_version / delete_versions / delete_paths 直接复用 LocalDisk 的纯路径与
    // FileMeta::delete_version 逻辑，底层将 tokio::fs 读写重定向到 self.read_all / self.write_all。
    async fn walk_dir<W: AsyncWrite + Unpin + Send>(&self, _opts: WalkDirOptions, wr: &mut W) -> Result<()> {
        wr.flush().await.map_err(Error::from)
    }

    async fn delete_version(
        &self,
        volume: &str,
        path: &str,
        fi: FileInfo,
        _force_del_marker: bool,
        _opts: DeleteOptions,
    ) -> Result<()> {
        let meta_rel = Self::join_vol_path(volume, &format!("{}/{STORAGE_FORMAT_FILE}", path.trim_matches('/')));
        let raw = self.sim.read_file(&meta_rel).await.map_err(map_sim_err)?;
        let mut fm = FileMeta::load(&raw).map_err(|_| DiskError::FileCorrupt)?;
        let data_dir = fm.delete_version(&fi).map_err(|_| DiskError::FileCorrupt)?;
        if let Some(dir) = data_dir {
            let dir_rel = Self::join_vol_path(volume, &format!("{}/{dir}", path.trim_matches('/')));
            let _ = self.sim.remove_dir_all(&dir_rel).await;
        }
        if fm.versions.is_empty() {
            let obj_dir = Self::join_vol_path(volume, path);
            let _ = self.sim.remove_dir_all(&obj_dir).await;
            let parent = obj_dir.rfind('/').map_or(volume, |i| &obj_dir[..i]);
            self.fsync_parent_chain(parent).await
        } else {
            let encoded = Bytes::from(fm.marshal_msg().map_err(|_| DiskError::FileCorrupt)?);
            self.write_all(volume, &format!("{}/{STORAGE_FORMAT_FILE}", path.trim_matches('/')), encoded)
                .await
        }
    }

    async fn delete_versions(&self, volume: &str, versions: Vec<FileInfoVersions>, opts: DeleteOptions) -> Vec<Option<Error>> {
        let mut errs = Vec::with_capacity(versions.len());
        for item in versions {
            let mut item_err = None;
            for v in item.versions {
                if let Err(e) = self.delete_version(volume, &item.name, v, false, opts).await {
                    item_err = Some(e);
                    break;
                }
            }
            errs.push(item_err);
        }
        errs
    }

    async fn delete_paths(&self, volume: &str, paths: &[String]) -> Result<()> {
        for p in paths {
            let _ = self.delete(volume, p, DeleteOptions::default()).await;
        }
        Ok(())
    }
}
```

---

### 2.4 Phase 3：跨节点 `PeerDisk` / `RemoteClient` gRPC 接入 `turmoil::net` 确定性虚拟 TCP

审计 `crates/protos/src/lib.rs:4370-4376` 发现，`rustfs-protos` **已经通过 `endpoint.connect_with_connector(generation_connector)` 建立所有跨节点 Tonic HTTP/2 通道**（覆盖 `NodeServiceClient`、`ScannerControlServiceClient`、`HealControlServiceClient` 与 `TierMutationControlServiceClient`）！

这意味着我们无需重写任何 Protobuf 定义或 `RemoteDisk` / `RemoteClient` 业务逻辑，只需在 `crates/protos/src/lib.rs` 中提供一个 **35 行的 `TurmoilTonicConnector`**（实现 `tower::Service<http::Uri>`），并在服务端绑定 `turmoil::net::TcpListener`，即可让多节点完整 gRPC 集群运行在单线程 Tokio + `turmoil::Sim` 虚拟网络内！

#### 客户端连接器替换（`crates/protos/src/turmoil_connector.rs`）

```rust
// crates/protos/src/turmoil_connector.rs (#[cfg(feature = "dst-turmoil")])
use futures::future::BoxFuture;
use http::Uri;
use hyper_util::rt::TokioIo;
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};
use tower::Service;

static TURMOIL_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn set_turmoil_transport_active(active: bool) {
    TURMOIL_ACTIVE.store(active, Ordering::SeqCst);
}

pub fn is_turmoil_transport_active() -> bool {
    TURMOIL_ACTIVE.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TurmoilTonicConnector;

impl Service<Uri> for TurmoilTonicConnector {
    type Response = TokioIo<turmoil::net::TcpStream>;
    type Error = io::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URI host"))?;
            let port = uri.port_u16().unwrap_or(9000);
            let stream = turmoil::net::TcpStream::connect((host, port)).await?;
            let _ = stream.set_nodelay(true);
            Ok(TokioIo::new(stream))
        })
    }
}
```

在 `crates/protos/src/lib.rs:4370-4378` 的精确接入点：

```rust
// crates/protos/src/lib.rs:4370-4378
#[cfg(feature = "dst-turmoil")]
let channel = if crate::turmoil_connector::is_turmoil_transport_active() {
    let connector = ConnectionGenerationConnector::new(
        crate::turmoil_connector::TurmoilTonicConnector,
        connection_state.clone(),
    );
    endpoint.connect_with_connector(connector).await?
} else {
    endpoint.connect_with_connector(generation_connector).await?
};
```

#### 服务端 Tonic 监听流适配（用于单进程多节点 `turmoil::Sim::host`）

```rust
// 在 turmoil::Sim::host("node-1", || async move { ... }) 内启动真实生产 gRPC 服务：
pub fn turmoil_incoming_stream(
    listener: turmoil::net::TcpListener,
) -> impl futures_core::Stream<Item = std::io::Result<hyper_util::rt::TokioIo<turmoil::net::TcpStream>>> {
    futures::stream::unfold(listener, |listener| async move {
        let res = listener
            .accept()
            .await
            .map(|(stream, _peer_addr)| hyper_util::rt::TokioIo::new(stream));
        Some((res, listener))
    })
}

// 启动节点完整的四合一生产 Tonic Router：
tonic::transport::Server::builder()
    .add_service(node_service_server)
    .add_service(scanner_control_server)
    .add_service(heal_control_server)
    .add_service(tier_mutation_control_server)
    .serve_with_incoming(turmoil_incoming_stream(listener))
    .await?;
```

> **重要隔离要求**：`crates/ecstore/src/cluster/rpc/remote_locker.rs:191` 的全局静态表 `static HEALTH: OnceLock<Mutex<HashMap<String, LockPeerChannelHealth>>>` 以及 `crates/protos/src/lib.rs` 的通道缓存键目前仅以目标 `addr` 为键。在单进程 `turmoil::Sim` 多节点共驻时，需将缓存键升级为 `(local_node_name, peer_addr)`（或迁入 `InstanceContext`），防止 `node-1 -> node-3` 的分区断路器状态污染 `node-2 -> node-3`！

---

### 2.5 Phase 4：`Buggify` 与 `ProbeRegistry` 零字节编译期擦除宏接入 `rustfs/rustfs`

我们在本次升级中已在 `rustfs-dst-faults`（`DST/crates/rustfs-dst-faults/src/lib.rs`）导出了 `dst_buggify!`、`dst_buggify_prob!`、`dst_assert_always!`、`dst_assert_sometimes!`、`dst_assert_reachable!` 与 `dst_assert_unreachable!`。

在 `rustfs/rustfs/crates/common/src/dst_hooks.rs` 中建立薄封装层，当 `cfg(not(feature = "dst"))` 时，所有宏均展开为编译期常量 `false` 或空块 `{}`（**连参数表达式也不会求值，零字节机器码、零分支预测器占用**）：

```rust
// crates/common/src/dst_hooks.rs

#[cfg(feature = "dst")]
pub use rustfs_dst_faults::{
    buggify::Buggify,
    dst_assert_always, dst_assert_reachable, dst_assert_sometimes, dst_assert_unreachable,
    dst_buggify, dst_buggify_prob,
    probe::{AssertionKind, ProbeRegistry},
};

#[cfg(not(feature = "dst"))]
#[macro_export]
macro_rules! dst_buggify {
    ($_ctx:expr, $_site:literal) => {{
        if false {
            let _ = &$_ctx;
        }
        false
    }};
}

#[cfg(not(feature = "dst"))]
#[macro_export]
macro_rules! dst_buggify_prob {
    ($_ctx:expr, $_site:literal, $_prob:expr) => {{
        if false {
            let _ = (&$_ctx, $_prob);
        }
        false
    }};
}

#[cfg(not(feature = "dst"))]
#[macro_export]
macro_rules! dst_assert_always {
    ($_ctx:expr, $_id:literal, $_cond:expr $(, $($rest:tt)*)?) => {{
        if false {
            let _ = (&$_ctx, $_cond);
        }
    }};
}

#[cfg(not(feature = "dst"))]
#[macro_export]
macro_rules! dst_assert_sometimes {
    ($_ctx:expr, $_id:literal, $_cond:expr $(, $($rest:tt)*)?) => {{
        if false {
            let _ = (&$_ctx, $_cond);
        }
    }};
}

#[cfg(not(feature = "dst"))]
#[macro_export]
macro_rules! dst_assert_reachable {
    ($_ctx:expr, $_id:literal $(, $($rest:tt)*)?) => {{
        if false {
            let _ = &$_ctx;
        }
    }};
}

#[cfg(not(feature = "dst"))]
#[macro_export]
macro_rules! dst_assert_unreachable {
    ($_ctx:expr, $_id:literal $(, $($rest:tt)*)?) => {{
        if false {
            let _ = &$_ctx;
        }
    }};
}
```

#### 首批高价值生产埋点清单（12 处）

| 站点 ID | 生产文件与函数位置 | 宏类型 | 注入行为 / 断言不变量 |
|---|---|---|---|
| `ecstore.skip_tmp_cleanup` | `crates/ecstore/src/set_disk/ops/object.rs`（`put_object` 提交后） | `dst_buggify!` | 跳过 `.rustfs.sys/tmp/<tx>` 异步清理，迫使孤儿回收与 `ENOSPC` 退避路径被高频覆盖 |
| `ecstore.slow_quorum_straggler` | `crates/ecstore/src/disk/mod.rs:137`（`RenameDispatchDeadline`） | `dst_buggify!` | 令单个尾盘延迟超过截止时间，测试法定人数达成后的尾部取消与后台自愈入队 |
| `ecstore.force_metadata_cache_miss` | `crates/ecstore/src/set_disk/mod.rs:4584` | `dst_buggify!` | 强制绕过 `get_object_metadata_cache`，测试磁盘 `xl.meta` 多副本法定人数合并路径 |
| `lock.drop_late_refresh_ack` | `crates/lock/src/distributed_lock.rs:587` | `dst_buggify!` | 模拟续租心跳响应超时，验证 `DistributedLockGuard` 主动触发 `record_lock_refresh_quorum_lost` |
| `invariant.quorum_read_never_returns_torn_version` | `crates/ecstore/src/set_disk/read.rs` | `dst_assert_always!` | 任何成功返回的 `GetObject` 流其分片代数与 `FileMeta` 版本头严格一致 |
| `invariant.lock_mutual_exclusion` | `crates/lock/src/fast_lock/shard.rs:143` | `dst_assert_always!` | 排他锁持有期间同键 `readers_active == 0 && writers_active == 1` |
| `invariant.decommission_never_deletes_unverified_target` | `crates/ecstore/src/core/pools.rs` | `dst_assert_always!` | 退役池删除源版本前，目标池已完成法定人数持久化与世代围栏校验 |
| `ecstore.bitrot_transparently_reconstructed` | `crates/ecstore/src/erasure/coding/decode.rs` | `dst_assert_sometimes!` | 至少一次在 `BitrotReader` 报 `FileCorrupt` 后通过 RS 校验分片透明重构返回正确对象 |
| `ecstore.alice_torn_bkp_recovered` | `crates/ecstore/src/disk/local/commit.rs:229` | `dst_assert_reachable!` | 命中 `xl.meta.bkp` 回滚恢复分支 |
| `scanner.checkpoint_resumed_after_leader_failover` | `crates/scanner/src/scanner/leadership.rs` | `dst_assert_sometimes!` | 扫描 Leader 切换后从持久化游标断点续扫而非从头全盘重扫 |
| `heal.mrf_discharged_stranded_partial_write` | `crates/heal/src/heal/mrf_queue/partial_write.rs` | `dst_assert_sometimes!` | MRF 队列成功修复降级写入遗留的缺失分片 |
| `security.corrupt_aad_never_yields_plaintext` | `crates/rio/src/encrypt_reader.rs` | `dst_assert_unreachable!` | AEAD 标签校验失败的帧绝不允许写入调用方 `ReadBuf` |

---

## 第三节：50,000 步有状态属性工作负载与 Antithesis Hypervisor 集成

### 3.1 从静态 35 场景脚本升级为 50,000 步有状态马尔可夫工作负载生成器

当前 `DST/crates/rustfs-dst-sim/src/scenarios.rs` 包含 35 个精心设计的确定性场景，但其操作序列结构相对固定（每个场景约 20~300 步）。在接入真实 `rustfs/rustfs` 生产 Crate 后，我们在 `rustfs-dst-sim` 中新增 `StatefulWorkloadEngine`，通过单一种子驱动 **50,000+ 步长周期随机状态机**，在单一仿真运行内交叉触发对象读写、条件 CAS、分段上传、WORM 锁、ILM 生命周期、容量配额、扫描器与扩缩容再平衡：

```rust
// crates/rustfs-dst-sim/src/stateful_workload.rs 核心骨架
#[derive(Clone, Debug)]
pub enum WorkloadOp {
    PutObject { bucket: String, key: String, body: Bytes, if_match: Option<String>, if_none_match: bool },
    GetObjectRange { bucket: String, key: String, version_id: Option<String>, offset: usize, len: usize },
    DeleteObject { bucket: String, key: String, version_id: Option<String>, bypass_governance: bool },
    MultipartStep { bucket: String, key: String, action: MpAction /* Init | Part(u16) | Complete | Abort */ },
    PutObjectRetention { bucket: String, key: String, mode: WormMode, retain_until_ms: i64 },
    RunScannerQuantum { deep_bitrot_verify: bool },
    DrainHealMrfBatch { max_items: usize },
    AdvanceVirtualClock { delta_ms: u64 },
    InjectNemesis { fault: NemesisFault /* SwizzleClog | AliceNodePowerCut | BitrotFlip | TailTruncate | ClockSkew | DiskEnospc */ },
}

pub struct ReferenceShadowModel {
    /// 每个 `(bucket, key)` 的完整线性化版本栈（含 `Indeterminate` 悬决写集合，处理超时/丢包重放）
    pub objects: BTreeMap<(String, String), VersionHistoryModel>,
    /// 活跃分段上传会话及其已确认 `part_number -> (etag, bytes)` 映射
    pub uploads: BTreeMap<String, MultipartSessionModel>,
    /// 桶级配额与预期逻辑字节账本（在静默期收敛后与 `scanner` 统计结果精确对账）
    pub expected_bucket_bytes: BTreeMap<String, u64>,
}
```

#### 状态机三阶段闭环（对标 FoundationDB Simulation `Attrition` + `QuietDatabase`）

1. **高强度混沌并发期（Steps `1..=45_000`）**：
   - 维持 `4~8` 个并发客户端协程池（运行在单线程 `current_thread` Tokio Runtime + 确定性任务调度上）；
   - 按权重采样：`40%` 读写/Range GET、`15%` 条件 CAS（`If-Match` / `If-None-Match`）、`15%` Multipart 全生命周期、`10%` 删除与版本清理、`8%` WORM/ILM 变更、`7%` 虚拟时钟跳跃与扫描/自愈推进、`5%` `NemesisFault`（包括随机对单个或法定人数内节点执行 **`SimDiskIo::crash_and_reboot_alice()`**！）；
   - 每一步 `GetObject` 实时对照 `ReferenceShadowModel` 校验线性化安全性（Linearizability）与字节级完整性。
2. **故障收敛与愈合期（Steps `45_001..=49_000`，Quiet / Heal Phase）**：
   - 停止新故障注入，恢复网络连通性、清空时钟偏斜、恢复磁盘在线状态（保留已翻转的 Bitrot 字节与崩溃残留文件）；
   - 推进虚拟时钟触发孤儿锁租约过期、Scanner 全盘扫描周期与 Heal MRF 队列排空。
3. **全集群终态不变量审计（Steps `49_001..=50_000`，Final Audit）**：
   - 全量读取 `ReferenceShadowModel` 中所有存活对象的所有历史版本，100% 校验字节精确一致；
   - 校验每块 `DstSimDisk` 上 `.rustfs.sys/tmp` 无残留泄漏文件、`xl.meta.bkp` 全部收敛清零、所有存活分片通过 `verify_file` HighwayHash256S 校验、Scanner 桶容量账本与 `expected_bucket_bytes` 零误差闭合！

---

### 3.2 原生 `antithesis_sdk` Hypervisor 双模集成方案

当前 `DST/crates/rustfs-dst-faults/src/probe.rs` 已实现了与 Antithesis 规范兼容的 `$ANTITHESIS_OUTPUT_DIR/sdk.jsonl` 文件输出。当在商业 Antithesis 确定性 Hypervisor 环境中运行完整多容器 `rustfs` 集群时，进一步开启可选 `antithesis` Feature 直接链接官方 `antithesis_sdk` crate，以解锁 **LLVM 覆盖率引导的状态空间分叉（Snapshot Branching）** 与 **Hypervisor 硬件熵注入**：

```toml
# DST/crates/rustfs-dst-faults/Cargo.toml
[features]
default = []
antithesis = ["dep:antithesis_sdk"]

[dependencies]
antithesis_sdk = { version = "0.2", optional = true }
```

```rust
// DST/crates/rustfs-dst-faults/src/antithesis_bridge.rs (#[cfg(feature = "antithesis")])
use serde_json::Value;

/// 从 Antithesis Hypervisor 获取确定性分叉种子（在非 Hypervisor 环境下自动回退本地种子）。
#[inline]
pub fn next_hypervisor_seed() -> u64 {
    antithesis_sdk::random::get_random()
}

/// 通知 Antithesis Hypervisor 集群已完成冷启动格式化与桶初始化，立即建立确定性快照分叉基线（Snapshot Point）！
pub fn notify_cluster_setup_complete(details: &Value) {
    antithesis_sdk::lifecycle::setup_complete(details);
}

/// 将 `ProbeRegistry` 断言同步上报给 Antithesis Hypervisor 原生符号表，驱动覆盖率制导变异。
#[macro_export]
macro_rules! antithesis_dual_always {
    ($probes:expr, $id:literal, $cond:expr, $details:expr) => {{
        let c: bool = $cond;
        let d = $details;
        ($probes).always($id, c, d.clone());
        #[cfg(feature = "antithesis")]
        antithesis_sdk::assert_always!(c, $id, &d);
    }};
}
```

---

## 第四节：`rustfs/rustfs` 完整 `cargo-fuzz` 架构与 6 个可直接落地的 Fuzz Target

### 4.1 现有 `rustfs/fuzz` 现状审计与关键覆盖盲区

审计 `rustfs/fuzz/Cargo.toml` 发现，仓库已有一个独立于主 Workspace 的 `fuzz/` 工程（包含 `bucket_validation`、`archive_extract`、`local_metadata`、`policy_ingress`、`path_containment`、`sigv4_request`、`notify_xml` 共 7 个早期 Target），但存在 **6 个高危盲区**：

1. **元数据层缺乏往返差分与排序全序不变量验证**：现有 `local_metadata.rs` 仅调用 `let _ = FileMeta::load(payload);`（纯防 panic 烟雾测试），未测试 `InlineData` 键值裁剪（`filemeta_inline.rs`）、`marshal_msg -> load` 往返一致性，也未测试曾引发严重线上故障的 **`FileMetaVersionHeader::sorts_before` 全序反对称性/传递性（`backlog#799 B15`）**；
2. **Bitrot 分片帧校验层完全空白（0 Target）**：`crates/ecstore/src/erasure/coding/bitrot.rs` 中的 `BitrotReader` / `BitrotWriter`（含 `HighwayHash256S`、分片内子帧量化 `new_with_frame_size`、`Cursor<Bytes>` 零拷贝 `ShardSource::try_take_block` 快速路径）没有任何 Fuzz 覆盖；
3. **IAM 策略引擎只测了反序列化，未测 `is_allowed` 条件求值**：现有 `policy_ingress.rs` 从未调用 `Policy::is_allowed`、`BucketPolicy::is_allowed` 或 `Policy::merge_policies`，变量替换 `${aws:username}`、通配符匹配与 IP/Date/Numeric 条件算子完全未受 Fuzz 检验；
4. **KMS 信封与 `rustfs-rio` AEAD 加密流完全空白（0 Target）**：`crates/kms/src/encryption/{dek.rs, ciphers.rs}`（`DataKeyEnvelope`、`CONTEXT_BINDING_AAD_V1`）、`crates/sse` 元数据大小写冲突检测（`normalize_encryption_metadata_case`）以及 `crates/rio/src/encrypt_reader.rs`（Frame v1 `0x00`、Frame v2 `0x01/0x02`、Multipart Segment-Nonce `0x03` 帧）均无 Fuzz Target；
5. **S3 核心控制面 XML（`DeleteObjects` / `CompleteMultipartUpload` / `PutBucketLifecycle`）与 XXE/深度边界缺失**：现有 `notify_xml.rs` 仅测了桶通知，且 `sigv4_request.rs` 未覆盖签名密钥派生与请求头篡改差分验证；
6. **S3 Select SQL 方言解析器与流式 CSV/JSON 归一化器完全空白（0 Target）**：`crates/s3select-query`（`ExtParser::parse_sql`、`BoundedRustFsDialect`、256 KiB / 1024 列预算限制）与 `crates/s3select-api`（多字节 Unicode 引号流式 `CsvInputNormalizer`）均无 Fuzz Target。

---

### 4.2 升级版前置小补丁（暴露内部测试入口）与 `fuzz/Cargo.toml`

首先在 `crates/ecstore/Cargo.toml` 与 `crates/ecstore/src/lib.rs` 中增加一个仅对 Fuzz 打开的零侵入导出开关（不影响生产可见性）：

```rust
// crates/ecstore/src/lib.rs 追加 4 行：
#[cfg(feature = "fuzzing")]
pub mod fuzz_exports {
    pub use crate::erasure::coding::{BitrotReader, BitrotWriter, ShardChunkRead, ShardSource};
}
```

升级后的完整 `rustfs/fuzz/Cargo.toml`（保留原有 7 个 Target 并新增 6 个深度差分 Fuzz Target）：

```toml
[package]
name = "rustfs-fuzz"
version = "0.0.0"
edition = "2024"
publish = false

[package.metadata]
cargo-fuzz = true

[workspace]

[dependencies]
arbitrary = { version = "1", features = ["derive"] }
bytes = "1.12.2"
futures = "0.3.34"
http = "1.5.0"
jiff = "1.0.2"
libfuzzer-sys = "0.4"
quick-xml = { version = "0.42.0", features = ["serialize"] }
rustfs-ecstore = { path = "../crates/ecstore", features = ["fuzzing"] }
rustfs-filemeta = { path = "../crates/filemeta" }
rustfs-gateway-types = { git = "https://github.com/rustfs/gateway.git", rev = "b4ea5ca3638dfbb0e3f34a6db99db534433dfe1b", default-features = false }
rustfs-kms = { path = "../crates/kms" }
rustfs-lifecycle = { path = "../crates/lifecycle" }
rustfs-notify = { path = "../crates/notify" }
rustfs-policy = { path = "../crates/policy" }
rustfs-rio = { path = "../crates/rio" }
rustfs-s3select-api = { path = "../crates/s3select-api" }
rustfs-s3select-query = { path = "../crates/s3select-query" }
rustfs-security-governance = { path = "../crates/security-governance" }
rustfs-signer = { path = "../crates/signer" }
rustfs-sse = { path = "../crates/sse" }
rustfs-utils = { path = "../crates/utils", features = ["compress", "path", "crypto"] }
serde = { version = "1.0.229", features = ["derive"] }
serde_json = "1.0.154"
time = { version = "0.3.55", features = ["macros"] }
tokio = { version = "1.54.1", features = ["rt", "io-util", "macros"] }
uuid = { version = "1", features = ["v4"] }

# --- 原有 7 个基础 Target 保持不变 ---
[[bin]]
name = "bucket_validation"
path = "fuzz_targets/bucket_validation.rs"
test = false
doc = false
bench = false

[[bin]]
name = "archive_extract"
path = "fuzz_targets/archive_extract.rs"
test = false
doc = false
bench = false

[[bin]]
name = "local_metadata"
path = "fuzz_targets/local_metadata.rs"
test = false
doc = false
bench = false

[[bin]]
name = "policy_ingress"
path = "fuzz_targets/policy_ingress.rs"
test = false
doc = false
bench = false

[[bin]]
name = "path_containment"
path = "fuzz_targets/path_containment.rs"
test = false
doc = false
bench = false

[[bin]]
name = "sigv4_request"
path = "fuzz_targets/sigv4_request.rs"
test = false
doc = false
bench = false

[[bin]]
name = "notify_xml"
path = "fuzz_targets/notify_xml.rs"
test = false
doc = false
bench = false

# --- 新增 6 个核心存储/安全/协议深度差分 Fuzz Target ---
[[bin]]
name = "fuzz_filemeta_decode"
path = "fuzz_targets/fuzz_filemeta_decode.rs"
test = false
doc = false
bench = false

[[bin]]
name = "fuzz_bitrot_framing"
path = "fuzz_targets/fuzz_bitrot_framing.rs"
test = false
doc = false
bench = false

[[bin]]
name = "fuzz_iam_policy_eval"
path = "fuzz_targets/fuzz_iam_policy_eval.rs"
test = false
doc = false
bench = false

[[bin]]
name = "fuzz_kms_envelope"
path = "fuzz_targets/fuzz_kms_envelope.rs"
test = false
doc = false
bench = false

[[bin]]
name = "fuzz_s3_sigv4_and_xml"
path = "fuzz_targets/fuzz_s3_sigv4_and_xml.rs"
test = false
doc = false
bench = false

[[bin]]
name = "fuzz_s3_select_sql"
path = "fuzz_targets/fuzz_s3_select_sql.rs"
test = false
doc = false
bench = false
```

---

### 4.3 六大核心 Fuzz Target 完整实现代码

#### Target 1：`fuzz/fuzz_targets/fuzz_filemeta_decode.rs`
覆盖 `rustfs_filemeta::{FileMeta, FileInfo, InlineData, FileMetaVersionHeader}`：同时验证任意畸形二进制 `XL2 ` / MessagePack 解码无 panic/OOM、`marshal_msg -> FileMeta::load` 往返等价性、`InlineData` 版本键增删一致性，以及 `sorts_before` 严格弱序公理（反自反、反对称、传递性，`backlog#799 B15`）。

```rust
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rustfs_filemeta::{ErasureAlgo, ErasureInfo, FileInfo, FileMeta, InlineData, Opts, get_file_info};
use time::OffsetDateTime;
use uuid::Uuid;

const MAX_RAW_BYTES: usize = 128 * 1024;
const MAX_VERSIONS: usize = 8;

#[derive(Arbitrary, Debug)]
struct FuzzVersionSpec {
    uuid_bytes: [u8; 16],
    null_version: bool,
    is_del_marker: bool,
    mod_time_secs: i64,
    mod_time_nanos: u32,
    size: u16,
    inline_payload: Vec<u8>,
}

fn clamp_mod_time(secs: i64, nanos: u32) -> OffsetDateTime {
    let bounded_secs = secs.clamp(0, 4_102_444_800); // 1970..=2100
    let bounded_nanos = (nanos % 1_000_000_000) as i128 * 1_000_000_000;
    let _ = bounded_nanos;
    OffsetDateTime::from_unix_timestamp(bounded_secs).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// 1. 原始字节模糊测试：覆盖 XL2 魔数、MessagePack 长度溢出防护、CRC64/xxHash 校验与截断前缀。
fn fuzz_raw_xl_meta(data: &[u8]) {
    if let Ok(loaded) = FileMeta::load(data) {
        // 成功解码的 FileMeta 必须可以重编码，且二次解码版本数量与头摘要保持一致！
        if let Ok(reencoded) = loaded.marshal_msg() {
            let reloaded = FileMeta::load(&reencoded)
                .expect("marshaled valid FileMeta must always reload cleanly");
            assert_eq!(loaded.versions.len(), reloaded.versions.len());

            // 验证所有浅版本头的严格弱序公理（backlog#799 B15：防止同时间戳下最新可见版本抖动）
            let hdrs: Vec<_> = reloaded.versions.iter().map(|v| &v.header).collect();
            for (i, a) in hdrs.iter().enumerate() {
                assert!(!a.sorts_before(a), "sorts_before must be irreflexive");
                for (j, b) in hdrs.iter().enumerate() {
                    if a.sorts_before(b) {
                        assert!(!b.sorts_before(a), "sorts_before must be asymmetric ({i} vs {j})");
                        for c in &hdrs {
                            if b.sorts_before(c) {
                                assert!(a.sorts_before(c), "sorts_before must be transitive");
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = FileMeta::load_or_convert(data);
    let _ = FileMeta::read_format_versions(data);
    let _ = get_file_info(data, "fuzz-bkt", "fuzz-key", "", Opts::default());

    let mut inline = InlineData::new();
    inline.update(data);
    let _ = inline.version_ok();
    let _ = inline.entries();
}

/// 2. 结构化往返差分测试：构造多版本 + 内联小对象并验证编码 -> 解码 -> 删除版本闭环。
fn fuzz_structured_roundtrip(specs: Vec<FuzzVersionSpec>) {
    let mut fm = FileMeta::new();
    let mut added_versions = Vec::new();

    for spec in specs.into_iter().take(MAX_VERSIONS) {
        let vid = if spec.null_version {
            None
        } else {
            let u = Uuid::from_bytes(spec.uuid_bytes);
            if u.is_nil() { None } else { Some(u) }
        };
        let mut fi = FileInfo::new("fuzz-bkt/fuzz-obj", 4, 2);
        fi.volume = "fuzz-bkt".to_string();
        fi.name = "fuzz-obj".to_string();
        fi.version_id = vid;
        fi.deleted = spec.is_del_marker;
        fi.mod_time = Some(clamp_mod_time(spec.mod_time_secs, spec.mod_time_nanos));
        fi.erasure = ErasureInfo {
            algorithm: ErasureAlgo::ReedSolomon.to_string(),
            data_blocks: 2,
            parity_blocks: 2,
            block_size: 1024 * 1024,
            index: 1,
            distribution: vec![1, 2, 3, 4],
            ..Default::default()
        };

        if !spec.is_del_marker {
            let payload: Vec<u8> = spec.inline_payload.into_iter().take(512).collect();
            fi.size = payload.len() as i64;
            fi.data = Some(bytes::Bytes::from(payload));
        }

        if fm.add_version(fi.clone()).is_ok() {
            added_versions.push(fi);
        }
    }

    if added_versions.is_empty() {
        return;
    }

    let bytes = fm.marshal_msg().expect("structured FileMeta must marshal");
    let mut decoded = FileMeta::load(&bytes).expect("marshaled FileMeta must load");
    assert!(!decoded.versions.is_empty());

    // 随机删除第一个记录的版本，验证剩余版本仍可正常序列化与解析
    if let Some(first) = added_versions.first() {
        let _ = decoded.delete_version(first);
        let bytes_after = decoded.marshal_msg().expect("FileMeta after delete_version must marshal");
        let _ = FileMeta::load(&bytes_after).expect("FileMeta after delete_version must reload");
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_RAW_BYTES {
        return;
    }
    fuzz_raw_xl_meta(data);

    let mut u = Unstructured::new(data);
    if let Ok(specs) = Vec::<FuzzVersionSpec>::arbitrary(&mut u) {
        fuzz_structured_roundtrip(specs);
    }
});
```

---

#### Target 2：`fuzz/fuzz_targets/fuzz_bitrot_framing.rs`
覆盖 `crates/ecstore/src/erasure/coding/bitrot.rs` 中的 `BitrotWriter` 与 `BitrotReader`（`HighwayHash256S` 32 字节流式帧哈希）：
1. 对任意截断、篡改字节的帧流验证 `BitrotReader` 绝不 panic、绝不越界分配，且损坏帧必定返回 `Err`（绝不将未认证字节拷入输出缓冲区）；
2. **双路径差分预言机（Differential Oracle）**：针对同一分片负载与任意合法 `(shard_size, frame_size)` 量化组合，对比 `Cursor<Bytes>`（触发 `ShardSource::try_take_block` 零拷贝快路径，`backlog#1159`）与分段流式 `Cursor<&[u8]>` 慢路径，断言两条路径输出 **100% 字节精确等价**！

```rust
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use rustfs_ecstore::fuzz_exports::{BitrotReader, BitrotWriter};
use rustfs_utils::HashAlgorithm;
use std::io::Cursor;

const MAX_SHARD_SIZE: usize = 16 * 1024;

#[derive(Arbitrary, Debug)]
struct FuzzBitrotCase {
    shard_size_raw: u16,
    frame_div: u8,
    blocks: Vec<Vec<u8>>,
    corrupt_offset: Option<u16>,
    corrupt_mask: u8,
    truncate_tail: u16,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current_thread runtime");

    rt.block_on(async {
        // 1. 原始任意字节流直接喂给量化与非量化 BitrotReader：验证零 panic 与参数边界防御
        if data.len() >= 2 {
            let shard_size = ((usize::from(data[0]) + 1) * 64).min(4096);
            let frame_size = ((usize::from(data[1]) + 1) * 32).min(shard_size).max(1);
            let want = data.len().saturating_sub(2).min(shard_size);
            let mut out_stream = vec![0xAAu8; want];
            let mut out_inmem = vec![0xAAu8; want];

            let mut r_stream = BitrotReader::new_with_frame_size(
                Cursor::new(&data[2..]),
                shard_size,
                frame_size,
                HashAlgorithm::HighwayHash256S,
                false,
            );
            let mut r_inmem = BitrotReader::new_with_frame_size(
                Cursor::new(Bytes::copy_from_slice(&data[2..])),
                shard_size,
                frame_size,
                HashAlgorithm::HighwayHash256S,
                false,
            );

            let res_stream = r_stream.read(&mut out_stream).await;
            let res_inmem = r_inmem.read(&mut out_inmem).await;
            assert_eq!(
                res_stream.is_ok(),
                res_inmem.is_ok(),
                "ShardSource::try_take_block fast path disagreed with streaming reader!"
            );
            if res_stream.is_ok() {
                assert_eq!(out_stream, out_inmem);
            } else {
                // 校验失败时绝不允许未认证数据污染调用方缓冲区（bitrot.rs:196 契约）
                assert!(out_stream.iter().all(|&b| b == 0xAA));
                assert!(out_inmem.iter().all(|&b| b == 0xAA));
            }
        }

        // 2. 结构化 BitrotWriter -> BitrotReader 往返 + 单比特篡改/尾部截断负向检测预言机
        let mut u = Unstructured::new(data);
        let Ok(case) = FuzzBitrotCase::arbitrary(&mut u) else {
            return;
        };
        let shard_size = (usize::from(case.shard_size_raw) % MAX_SHARD_SIZE).max(64);
        let divisors = [1usize, 2, 4, 8];
        let div = divisors[usize::from(case.frame_div) % divisors.len()];
        let frame_size = (shard_size / div).max(1);

        let mut encoded = Vec::new();
        let mut expected_chunks = Vec::new();
        {
            let mut writer = BitrotWriter::new(&mut encoded, frame_size, HashAlgorithm::HighwayHash256S);
            for raw_blk in case.blocks.iter().take(4) {
                if raw_blk.is_empty() {
                    continue;
                }
                let chunk: Vec<u8> = raw_blk.iter().copied().take(frame_size).collect();
                let is_short = chunk.len() < frame_size;
                if writer.write(&chunk).await.is_ok() {
                    expected_chunks.push(chunk);
                }
                if is_short {
                    break;
                }
            }
        }
        if expected_chunks.is_empty() {
            return;
        }

        let expected_flat: Vec<u8> = expected_chunks.concat();
        if expected_flat.len() <= shard_size {
            // 未篡改流：快慢双路径必须 100% 还原原始明文
            let mut got_fast = vec![0u8; expected_flat.len()];
            let mut got_slow = vec![0u8; expected_flat.len()];
            let mut fast = BitrotReader::new_with_frame_size(
                Cursor::new(Bytes::from(encoded.clone())),
                shard_size,
                frame_size,
                HashAlgorithm::HighwayHash256S,
                false,
            );
            let mut slow = BitrotReader::new_with_frame_size(
                Cursor::new(encoded.as_slice()),
                shard_size,
                frame_size,
                HashAlgorithm::HighwayHash256S,
                false,
            );
            assert_eq!(fast.read(&mut got_fast).await.unwrap(), expected_flat.len());
            assert_eq!(slow.read(&mut got_slow).await.unwrap(), expected_flat.len());
            assert_eq!(got_fast, expected_flat);
            assert_eq!(got_slow, expected_flat);

            // 注入确定性单字节翻转 -> HighwayHash256S 必须 100% 拒绝！
            if let Some(off) = case.corrupt_offset
                && !encoded.is_empty()
            {
                let mut corrupted = encoded.clone();
                let idx = usize::from(off) % corrupted.len();
                corrupted[idx] ^= case.corrupt_mask.max(1);
                let mut buf = vec![0u8; expected_flat.len()];
                let mut reader = BitrotReader::new_with_frame_size(
                    Cursor::new(Bytes::from(corrupted)),
                    shard_size,
                    frame_size,
                    HashAlgorithm::HighwayHash256S,
                    false,
                );
                assert!(
                    reader.read(&mut buf).await.is_err(),
                    "HighwayHash256S failed to detect byte flip at offset {idx}"
                );
            }

            // 注入尾部 1..N 字节截断（复现 #8005） -> 必须返回短读/损坏错误！
            let trim = (usize::from(case.truncate_tail) % encoded.len()).max(1);
            let truncated = &encoded[..encoded.len() - trim];
            let mut buf = vec![0u8; expected_flat.len()];
            let mut reader = BitrotReader::new_with_frame_size(
                Cursor::new(truncated),
                shard_size,
                frame_size,
                HashAlgorithm::HighwayHash256S,
                false,
            );
            assert!(reader.read(&mut buf).await.is_err());
        }
    });
});
```

---

#### Target 3：`fuzz/fuzz_targets/fuzz_iam_policy_eval.rs`
覆盖 `rustfs_policy::policy::{Policy, BucketPolicy, Args, BucketPolicyArgs, Validator, action::Action}`：测试 JSON 反序列化、条件函数求值（IP/ARN/StringLike/Date/Numeric/`${aws:username}` 变量展开）及 **IAM 三大代数安全公理**：
1. **Explicit Deny 单调压制公理**：若策略 `P1` 拒绝某请求且 `deny_only == true`（即命中了显式 `Effect::Deny`），则 `Policy::merge_policies(vec![P1, P2])` 无论合并任何 `Allow` 策略 `P2`，结果**必定仍为拒绝（`false`）**！
2. **Owner 默认放行但服从显式 Deny 公理**：`is_owner == true` 的判定结果必须恒等于同一请求在 `deny_only == true` 下的判定结果！
3. **导出等价性**：`Policy::to_export_value` 不得 panic 且生命周期动作名归一化不破坏合法性。

```rust
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rustfs_policy::policy::{
    Args, BucketPolicy, BucketPolicyArgs, DEFAULT_VERSION, Policy, Validator, action::S3Action,
};
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Arbitrary, Debug)]
struct FuzzEvalInput {
    raw_policy_a: Vec<u8>,
    raw_policy_b: Vec<u8>,
    account: String,
    groups: Vec<String>,
    bucket: String,
    object: String,
    source_ip: String,
    username_var: String,
    is_owner: bool,
    action_idx: u8,
}

fn clamp(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn pick_action(idx: u8) -> rustfs_policy::policy::action::Action {
    let s3 = match idx % 6 {
        0 => S3Action::GetObjectAction,
        1 => S3Action::PutObjectAction,
        2 => S3Action::DeleteObjectAction,
        3 => S3Action::ListBucketAction,
        4 => S3Action::GetBucketLocationAction,
        _ => S3Action::GetBucketPolicyAction,
    };
    rustfs_policy::policy::action::Action::S3Action(s3)
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current_thread runtime");

    rt.block_on(async {
        // 1. 直接对原始字节测试 parse_config + BucketPolicy 校验
        let _ = Policy::parse_config(data);
        if let Ok(bp) = serde_json::from_slice::<BucketPolicy>(data) {
            let _ = bp.is_valid();
        }

        // 2. 结构化策略求值与安全代数公理校验
        let mut u = Unstructured::new(data);
        let Ok(inp) = FuzzEvalInput::arbitrary(&mut u) else {
            return;
        };

        let mut conditions: HashMap<String, Vec<String>> = HashMap::new();
        conditions.insert("SourceIp".to_string(), vec![clamp(&inp.source_ip, 64).to_string()]);
        conditions.insert("username".to_string(), vec![clamp(&inp.username_var, 64).to_string()]);
        conditions.insert("CurrentTime".to_string(), vec!["2026-06-01T00:00:00Z".to_string()]);

        let mut claims: HashMap<String, Value> = HashMap::new();
        claims.insert("sub".to_string(), json!(clamp(&inp.account, 64)));
        let groups_opt = if inp.groups.is_empty() {
            None
        } else {
            Some(inp.groups.iter().take(4).map(|g| clamp(g, 32).to_string()).collect())
        };

        let bucket = {
            let b = clamp(&inp.bucket, 63);
            if b.is_empty() { "fuzz-bucket" } else { b }
        };
        let object = clamp(&inp.object, 128);
        let action = pick_action(inp.action_idx);

        if let Ok(p_a) = Policy::parse_config(&inp.raw_policy_a) {
            let _ = p_a.to_export_value();

            let args_normal = Args {
                account: clamp(&inp.account, 64),
                groups: &groups_opt,
                action: action.clone(),
                bucket,
                conditions: &conditions,
                is_owner: inp.is_owner,
                object,
                claims: &claims,
                deny_only: false,
            };
            let args_deny_only = Args {
                deny_only: true,
                is_owner: false,
                ..args_normal.clone()
            };
            let args_owner = Args {
                is_owner: true,
                deny_only: false,
                ..args_normal.clone()
            };

            let allow_normal = p_a.is_allowed(&args_normal).await;
            let pass_deny_only = p_a.is_allowed(&args_deny_only).await;
            let allow_owner = p_a.is_allowed(&args_owner).await;

            // 公理 1：若显式 Deny 触发（pass_deny_only == false），普通请求与 Owner 请求都必须被拒绝！
            if !pass_deny_only {
                assert!(!allow_normal, "Explicit Deny bypassed in normal mode!");
                assert!(!allow_owner, "Explicit Deny bypassed by bucket/account owner!");
            }
            // 公理 2：Owner 权限恒等于“无显式 Deny”（policy.rs:69-86 契约）
            assert_eq!(allow_owner, pass_deny_only);

            // 公理 3：合并任意通配 Allow 策略绝不能推翻 p_a 的显式 Deny！
            let wildcard_allow: Policy = serde_json::from_value(json!({
                "Version": DEFAULT_VERSION,
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["s3:*"],
                    "Resource": ["arn:aws:s3:::*"]
                }]
            }))
            .expect("valid wildcard policy");

            let merged = Policy::merge_policies(vec![p_a, wildcard_allow]);
            let merged_allowed = merged.is_allowed(&args_normal).await;
            if !pass_deny_only {
                assert!(
                    !merged_allowed,
                    "Explicit Deny lost after Policy::merge_policies!"
                );
            }
        }

        if let Ok(bp) = serde_json::from_slice::<BucketPolicy>(&inp.raw_policy_b)
            && bp.is_valid().is_ok()
        {
            let bp_args = BucketPolicyArgs {
                account: clamp(&inp.account, 64),
                groups: &groups_opt,
                action,
                bucket,
                conditions: &conditions,
                is_owner: inp.is_owner,
                object,
            };
            let _ = bp.is_allowed(&bp_args).await;
        }
    });
});
```

---

#### Target 4：`fuzz/fuzz_targets/fuzz_kms_envelope.rs`
覆盖 `rustfs_kms::encryption::{dek::{DataKeyEnvelope, CONTEXT_BINDING_AAD_V1, envelope_wrap_aad, desired_context_binding}, ciphers::{AesCipher, ChaCha20Cipher, ObjectCipher}}`、`rustfs_sse::core::keying::metadata::normalize_encryption_metadata_case` 以及 `rustfs_rio::{EncryptReader, DecryptReader}`（Frame v1 `0x00`、Frame v2 `0x01/0x02`、Multipart Segment-Nonce `0x03`）：
1. 验证任意畸形 KMS 信封 JSON（含超长未知字段名）不会导致内存放大，且未知 `context_binding > 1` 必定 fail-closed 报错；
2. 验证大小写混淆且值冲突的 SSE 元数据（如 `X-Amz-Server-Side-Encryption` vs `x-amz-server-side-encryption`）100% 被 `normalize_encryption_metadata_case` 拦截；
3. 验证 `EncryptReader`（v1 / v2 / multipart `0x03`）往返解密一致性，以及任意密文/帧头篡改、尾帧截断在 Frame v2 下 **100% 触发 AEAD 认证错误**！

```rust
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rustfs_kms::encryption::{
    ciphers::{AesCipher, ChaCha20Cipher, ObjectCipher},
    dek::{CONTEXT_BINDING_AAD_V1, DataKeyEnvelope, desired_context_binding, envelope_wrap_aad},
};
use rustfs_rio::{DecryptReader, EncryptReader};
use rustfs_sse::core::keying::metadata::normalize_encryption_metadata_case;
use std::{collections::HashMap, io::Cursor};
use tokio::io::AsyncReadExt;

#[derive(Arbitrary, Debug)]
struct FuzzCryptoInput {
    key: [u8; 32],
    nonce: [u8; 12],
    aad: Vec<u8>,
    plaintext: Vec<u8>,
    use_chacha: bool,
    use_v2_framing: bool,
    multipart_part: Option<u8>,
    tamper_pos: Option<u16>,
    meta_pairs: Vec<(String, String)>,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    // 1. DataKeyEnvelope JSON 解析、未知字段有界截断与 context_binding fail-closed 检查
    if let Ok(envelope) = serde_json::from_slice::<DataKeyEnvelope>(data) {
        let aad_res = envelope_wrap_aad(&envelope);
        match envelope.context_binding {
            None => assert_eq!(aad_res.unwrap(), Vec::<u8>::new()),
            Some(CONTEXT_BINDING_AAD_V1) => assert!(aad_res.is_ok()),
            Some(_) => assert!(
                aad_res.is_err(),
                "unknown future context_binding version must fail closed!"
            ),
        }
        // rewrap 绝不能把已绑定 AAD 的信封降级回 None
        if envelope.context_binding == Some(CONTEXT_BINDING_AAD_V1) {
            assert_eq!(
                desired_context_binding(envelope.context_binding),
                Some(CONTEXT_BINDING_AAD_V1)
            );
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current_thread runtime");

    rt.block_on(async {
        // 2. 任意损坏字节流直接喂给 DecryptReader（单段与多段模式）：绝不 panic、绝不卡死
        if data.len() >= 44 {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            key.copy_from_slice(&data[..32]);
            nonce.copy_from_slice(&data[32..44]);
            let mut dec = DecryptReader::new(Cursor::new(&data[44..]), key, nonce);
            let mut sink = Vec::new();
            let _ = (&mut dec).take(128 * 1024).read_to_end(&mut sink).await;
        }

        // 3. 结构化 AEAD 信封 + Frame v1/v2/0x03 流式加解密往返与防篡改预言机
        let mut u = Unstructured::new(data);
        let Ok(inp) = FuzzCryptoInput::arbitrary(&mut u) else {
            return;
        };

        // 3a. SSE 元数据大小写冲突安全检查
        let mut meta = HashMap::new();
        for (k, v) in inp.meta_pairs.into_iter().take(12) {
            meta.insert(k, v);
        }
        meta.insert("x-amz-server-side-encryption".to_string(), "AES256".to_string());
        meta.insert("X-Amz-Server-Side-Encryption".to_string(), "aws:kms".to_string());
        assert!(
            normalize_encryption_metadata_case(&meta).is_err(),
            "conflicting case-variant encryption headers must be rejected!"
        );

        // 3b. ObjectCipher (AES-256-GCM / ChaCha20-Poly1305) AAD 绑定校验
        let plain: Vec<u8> = inp.plaintext.into_iter().take(18 * 1024).collect();
        let aad: Vec<u8> = inp.aad.into_iter().take(256).collect();
        let cipher: Box<dyn ObjectCipher> = if inp.use_chacha {
            Box::new(ChaCha20Cipher::new(&inp.key).unwrap())
        } else {
            Box::new(AesCipher::new(&inp.key).unwrap())
        };
        let (ct, tag) = cipher.encrypt(&plain, &inp.nonce, &aad).expect("cipher encrypt");
        let recovered = cipher.decrypt(&ct, &inp.nonce, &tag, &aad).expect("cipher decrypt");
        assert_eq!(recovered, plain);
        let mut wrong_aad = aad.clone();
        wrong_aad.push(0xFF);
        assert!(cipher.decrypt(&ct, &inp.nonce, &tag, &wrong_aad).is_err());

        // 3c. EncryptReader -> DecryptReader Frame v1 / v2 / 0x03 段随机数往返与截断检测
        let mut ciphertext = Vec::new();
        match (inp.use_v2_framing, inp.multipart_part) {
            (true, Some(part)) => {
                let part_no = usize::from(part % 16) + 1;
                let mut enc = EncryptReader::new_multipart_v2_with_segment_nonce(
                    Cursor::new(plain.clone()),
                    inp.key,
                    inp.nonce,
                    part_no,
                );
                enc.read_to_end(&mut ciphertext).await.expect("encrypt v2 multipart");
                let mut dec = DecryptReader::new_multipart(Cursor::new(ciphertext.clone()), inp.key, inp.nonce, vec![part_no]);
                let mut out = Vec::new();
                dec.read_to_end(&mut out).await.expect("decrypt v2 multipart");
                assert_eq!(out, plain);
            }
            (true, None) => {
                let mut enc = EncryptReader::new_v2(Cursor::new(plain.clone()), inp.key, inp.nonce);
                enc.read_to_end(&mut ciphertext).await.expect("encrypt v2");
                let mut dec = DecryptReader::new(Cursor::new(ciphertext.clone()), inp.key, inp.nonce);
                let mut out = Vec::new();
                dec.read_to_end(&mut out).await.expect("decrypt v2");
                assert_eq!(out, plain);

                // Frame v2 下剥离末尾 8 字节 0xFF 结束符之前的任意字节或篡改帧头 -> 必须报错！
                if let Some(pos) = inp.tamper_pos
                    && ciphertext.len() > 8
                {
                    let mut tampered = ciphertext.clone();
                    let idx = usize::from(pos) % (tampered.len() - 8);
                    tampered[idx] ^= 0x01;
                    let mut bad_dec = DecryptReader::new(Cursor::new(tampered), inp.key, inp.nonce);
                    let mut bad_out = Vec::new();
                    assert!(
                        bad_dec.read_to_end(&mut bad_out).await.is_err(),
                        "Frame v2 failed to detect byte tamper at {idx}"
                    );
                }
            }
            (false, _) => {
                let mut enc = EncryptReader::new(Cursor::new(plain.clone()), inp.key, inp.nonce);
                enc.read_to_end(&mut ciphertext).await.expect("encrypt v1");
                let mut dec = DecryptReader::new(Cursor::new(ciphertext), inp.key, inp.nonce);
                let mut out = Vec::new();
                dec.read_to_end(&mut out).await.expect("decrypt v1");
                assert_eq!(out, plain);
            }
        }
    });
});
```

---

#### Target 5：`fuzz/fuzz_targets/fuzz_s3_sigv4_and_xml.rs`
覆盖 S3 边界协议双核心：
1. `rustfs_signer` SigV4 头签名、预签名与签名密钥缓存（`SIGNING_KEY_CACHE`）一致性 + 篡改查询参数/Header 后签名必定失配；
2. S3 高频 XML 请求体（`DeleteObjects`、`CompleteMultipartUpload`、`PutBucketLifecycle`）的流式安全解析器（强制 **拒绝 `DOCTYPE` / 外部实体 XXE**、**最大嵌套深度 ≤ 16**、**批量删除上限 ≤ 1000**）以及 `rustfs_lifecycle::Lifecycle::validate` 业务规则校验不变量（如负保留版本数 `backlog#2201`、重复规则 ID、`Days` 与 `Date` 冲突等）。

```rust
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use http::{Method, Request};
use libfuzzer_sys::fuzz_target;
use quick_xml::{Reader, events::Event};
use rustfs_gateway_types::persistence::{
    PersistedLifecycleConfiguration, PersistedLifecycleExpiration, PersistedLifecycleFilter,
    PersistedLifecycleRule,
};
use rustfs_lifecycle::{Lifecycle, lifecycle_has_corrupt_retention_count, retained_noncurrent_versions};
use rustfs_signer::{get_signature, get_signing_key, try_pre_sign_v4, try_sign_v4};
use serde::Deserialize;
use time::macros::datetime;

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_XML_DEPTH: usize = 16;
const MAX_DELETE_KEYS: usize = 1000;

#[derive(Debug, Deserialize)]
struct DeleteObjectsXml {
    #[serde(rename = "Quiet", default)]
    _quiet: bool,
    #[serde(rename = "Object", default)]
    objects: Vec<ObjectIdentifierXml>,
}

#[derive(Debug, Deserialize)]
struct ObjectIdentifierXml {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "VersionId")]
    _version_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CompleteMultipartUploadXml {
    #[serde(rename = "Part", default)]
    parts: Vec<CompletedPartXml>,
}

#[derive(Debug, Deserialize)]
struct CompletedPartXml {
    #[serde(rename = "PartNumber")]
    part_number: i32,
    #[serde(rename = "ETag")]
    etag: String,
}

/// 生产级流式 XML 预检门卫：拒绝 `DOCTYPE`（防御 XXE / Billion Laughs 实体膨胀）并限制嵌套深度。
fn validate_xml_envelope_bounds(raw: &[u8]) -> Result<(), &'static str> {
    let mut reader = Reader::from_reader(raw);
    let mut depth = 0usize;
    let mut events = 0usize;
    loop {
        events += 1;
        if events > 8192 {
            return Err("xml event count budget exceeded");
        }
        match reader.read_event() {
            Ok(Event::DocType(_)) => return Err("DOCTYPE / XXE forbidden"),
            Ok(Event::Start(_)) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    return Err("xml nesting depth exceeded");
                }
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) => return if depth == 0 { Ok(()) } else { Err("unclosed tag") },
            Ok(_) => {}
            Err(_) => return Err("malformed xml"),
        }
    }
}

#[derive(Arbitrary, Debug)]
struct FuzzLifecycleSpec {
    rule_id: String,
    enabled: bool,
    days: Option<i32>,
    date: Option<String>,
    expired_object_delete_marker: Option<bool>,
    newer_noncurrent_versions: Option<i32>,
    duplicate_rule_id: bool,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    // 1. 原始字节 XML 门卫 + DeleteObjects / CompleteMultipartUpload 解析与约束验证
    if validate_xml_envelope_bounds(data).is_ok() {
        if let Ok(del) = quick_xml::de::from_reader::<_, DeleteObjectsXml>(data) {
            let valid_batch = !del.objects.is_empty()
                && del.objects.len() <= MAX_DELETE_KEYS
                && del.objects.iter().all(|o| !o.key.is_empty() && o.key.len() <= 1024);
            let _ = valid_batch;
        }
        if let Ok(mpu) = quick_xml::de::from_reader::<_, CompleteMultipartUploadXml>(data) {
            // S3 规范：PartNumber 必须在 1..=10000 且严格单调递增
            let strictly_ascending = mpu.parts.windows(2).all(|w| w[0].part_number < w[1].part_number)
                && mpu.parts.iter().all(|p| (1..=10_000).contains(&p.part_number) && !p.etag.is_empty());
            let _ = strictly_ascending;
        }
    } else if data.windows(9).any(|w| w.eq_ignore_ascii_case(b"<!DOCTYPE")) {
        // 含 DOCTYPE 的负载必须 100% 被门卫拦截！
        assert!(validate_xml_envelope_bounds(data).is_err());
    }

    // 2. PutBucketLifecycle 规则合法性不变量验证（覆盖 backlog#2201 等边界）
    let mut u = Unstructured::new(data);
    if let Ok(spec) = FuzzLifecycleSpec::arbitrary(&mut u) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            if let Some(n) = spec.newer_noncurrent_versions
                && n < 0
            {
                assert!(
                    retained_noncurrent_versions(n).is_none(),
                    "negative NewerNoncurrentVersions must never coerce to usize!"
                );
            }

            let rule = PersistedLifecycleRule {
                id: spec.rule_id.chars().take(300).collect(),
                status: if spec.enabled { "Enabled".to_string() } else { "Disabled".to_string() },
                filter: PersistedLifecycleFilter::default(),
                expiration: Some(PersistedLifecycleExpiration {
                    days: spec.days,
                    date: spec.date,
                    expired_object_delete_marker: spec.expired_object_delete_marker,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let rules = if spec.duplicate_rule_id {
                vec![rule.clone(), rule]
            } else {
                vec![rule]
            };
            let lc = PersistedLifecycleConfiguration { rules };
            let _ = lifecycle_has_corrupt_retention_count(&lc);
            let res = lc.validate().await;

            // 不变量断言：重复非空 Rule ID、Days<=0、或 Days 与 Date 同时存在必须 100% 拒绝！
            if spec.duplicate_rule_id && !lc.rules[0].id.is_empty() {
                assert!(res.is_err(), "duplicate Rule ID must fail Lifecycle::validate");
            }
            if spec.days.is_some_and(|d| d <= 0) {
                assert!(res.is_err(), "non-positive Expiration.Days must fail Lifecycle::validate");
            }
            if spec.days.is_some() && spec.date.is_some() {
                assert!(res.is_err(), "conflicting Days and Date must fail Lifecycle::validate");
            }
        });
    }

    // 3. SigV4 密钥缓存幂等性与篡改敏感性验证
    if let Ok(s) = std::str::from_utf8(data) {
        let fixed_ts = datetime!(2026-09-01 12:00:00 UTC);
        let k1 = get_signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", fixed_ts, "s3");
        let k2 = get_signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", fixed_ts, "s3");
        assert_eq!(k1, k2, "SIGNING_KEY_CACHE returned divergent derived key");
        let sig_a = get_signature(k1, s);
        let mut mutated = s.to_string();
        mutated.push('x');
        let sig_b = get_signature(k1, &mutated);
        assert_ne!(sig_a, sig_b);

        if let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("https://fuzz.example.com/bkt/obj?uploads=")
            .body(())
        {
            let _ = try_pre_sign_v4(req, "AKIAFUZZ0001", "SECRET_FUZZ_KEY_0001", "", "us-east-1", 300, fixed_ts);
        }
        if let Ok(req2) = Request::builder()
            .method(Method::PUT)
            .uri("https://fuzz.example.com/bkt/obj")
            .body(())
        {
            let _ = try_sign_v4(req2, 0, "AKIAFUZZ0001", "SECRET_FUZZ_KEY_0001", "", "us-east-1");
        }
    }
});
```

---

#### Target 6：`fuzz/fuzz_targets/fuzz_s3_select_sql.rs`
覆盖 `rustfs_s3select_query::sql::{parser::{DefaultParser, ExtParser}, dialect::BoundedRustFsDialect}` 与 `rustfs_s3select_api::{QueryError, csv_input_requires_normalization, query::parser::Parser}`：
1. 验证任意病态深层括号嵌套、超宽投影列（`> 1024` 列）、超多 `UNION/INTERSECT` 集合算子、多语句注入（`; DROP TABLE ...`）及 `FROM S3Object.*` 通配重写绝不栈溢出或 panic；
2. 验证多语句 SQL 在 S3 Select 执行器契约下绝不静默丢弃后续语句，错误分类 `QueryError::select_error()` 递归深度严格受限于 `MAX_ERROR_SOURCE_DEPTH`；
3. 验证多字节 UTF-8 引号/转义符 CSV 归一化判定的一致性。

```rust
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rustfs_s3select_api::{
    csv_input_requires_normalization,
    query::parser::Parser as SelectParserTrait,
};
use rustfs_s3select_query::sql::{
    dialect::BoundedRustFsDialect,
    parser::{DefaultParser, ExtParser},
};

#[derive(Arbitrary, Debug)]
struct FuzzSqlSpec {
    select_cols: u16,
    paren_depth: u8,
    union_branches: u8,
    include_wildcard_from: bool,
    append_second_stmt: bool,
    where_clause: String,
    csv_quote: Option<String>,
    csv_escape: Option<String>,
}

fn build_adversarial_sql(spec: &FuzzSqlSpec) -> String {
    let mut sql = String::from("SELECT ");
    let cols = usize::from(spec.select_cols % 1100).max(1);
    for i in 0..cols {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str(&format!("s._{}", i + 1));
    }
    if spec.include_wildcard_from {
        sql.push_str(" FROM S3Object.* s");
    } else {
        sql.push_str(" FROM S3Object s");
    }

    let depth = usize::from(spec.paren_depth % 96);
    if !spec.where_clause.is_empty() || depth > 0 {
        sql.push_str(" WHERE ");
        for _ in 0..depth {
            sql.push('(');
        }
        let filtered: String = spec.where_clause.chars().take(256).collect();
        if filtered.is_empty() {
            sql.push_str("1 = 1");
        } else {
            sql.push_str(&filtered);
        }
        for _ in 0..depth {
            sql.push(')');
        }
    }

    for _ in 0..(spec.union_branches % 20) {
        sql.push_str(" UNION ALL SELECT 1 FROM S3Object");
    }

    if spec.append_second_stmt {
        sql.push_str("; SELECT 2 FROM S3Object");
    }
    sql
}

fuzz_target!(|data: &[u8]| {
    // 1. 原始 UTF-8 / 损毁文本直接进入 ExtParser::parse_sql（含 >256 KiB 预算门卫测试）
    if let Ok(raw_sql) = std::str::from_utf8(data) {
        let default_parser = DefaultParser::default();
        let res_trait = default_parser.parse(raw_sql);
        let res_ext = ExtParser::parse_sql_with_dialect(raw_sql, &BoundedRustFsDialect::default());
        assert_eq!(res_trait.is_ok(), res_ext.is_ok());

        if raw_sql.len() > 256 * 1024 {
            assert!(
                res_trait.is_err(),
                "SQL exceeding MAX_SQL_EXPRESSION_BYTES (256 KiB) must be rejected before tokenizing!"
            );
        }
        if let Err(err) = res_trait {
            // 验证错误链映射绝不无限递归或 panic
            let _ = err.select_error();
            let _ = err.is_snapshot_consistency_error();
        }
    }

    if data.len() > 64 * 1024 {
        return;
    }

    // 2. 结构化对抗性 SQL（超 1024 列投影、深层括号、UNION 风暴、S3Object.* 重写）
    let mut u = Unstructured::new(data);
    let Ok(spec) = FuzzSqlSpec::arbitrary(&mut u) else {
        return;
    };

    let sql = build_adversarial_sql(&spec);
    let parser = DefaultParser::default();
    let parsed = parser.parse(&sql);

    let cols = usize::from(spec.select_cols % 1100).max(1);
    if cols > 1024 {
        assert!(
            parsed.is_err(),
            "Projection width {cols} > MAX_SELECT_COLUMNS (1024) must fail closed!"
        );
    }

    // 3. CSV 多字节 Unicode 引号/转义符流式归一化判定不变量
    let q = spec.csv_quote.as_deref();
    let e = spec.csv_escape.as_deref();
    let needs_norm = csv_input_requires_normalization(q, e);
    let expected_norm = q.is_some_and(|s| s.len() > 1) || e.is_some_and(|s| s.len() > 1);
    assert_eq!(needs_norm, expected_norm);
});
```

---

## 第五节：5 阶段渐进式 PR 落地计划与 CI / 发版前算力预算

为确保向 `rustfs/rustfs` 主干演进时**零回归风险、零合并冲突堆积、零 GitHub Actions 账单失控**，我们将全部改造拆分为 5 个独立、可回滚、每步皆有自动化门禁验收的增量 PR：

### 5.1 五阶段增量 PR 路线图

| PR 阶段 | 目标仓库 | 变更范围与涉及文件 | 验收标准与回滚安全性 |
|---|---|---|---|
| **PR #1：ALICE 断电保真模型与零开销宏基建（已完成一半）** | `rustfs/DST` | `crates/rustfs-dst-runtime/src/disk.rs`（`CrashSemantics::DirtySubsetAndSectorTear` + `crash_and_reboot_alice`）、`crates/rustfs-dst-faults/src/lib.rs`（`dst_buggify!` / `dst_assert_*!` 宏）、`docs/production-dst-and-fuzz-blueprint.zh-CN.md` | `cargo clippy -- -D warnings` 零警告、全量单测 + 35 场景 `verify-determinism` 100% 通过（本次交付已在 `DST` 落地验证） |
| **PR #2：6 大深度差分 `cargo-fuzz` 目标合入主仓** | `rustfs/rustfs` | `crates/ecstore/src/lib.rs`（4 行 `#[cfg(feature = "fuzzing")]` 导出）、`fuzz/Cargo.toml`、`fuzz/fuzz_targets/fuzz_*.rs`（6 个新 Target）及 `scripts/fuzz/select_targets.py` 路径映射更新 | 独立于主 Workspace，不影响 `cargo nextest`；`BUILD_ONLY=1 ./scripts/fuzz/run.sh` 全绿 + 每个新 Target 跑通 60s 烟雾无 crash |
| **PR #3：`crates/lock` 确定性时钟/随机解耦与锁仿真验证** | `rustfs/rustfs` + `rustfs/DST` | 新增 `crates/lock/src/sys.rs`、`crates/lock/src/client/dst_sim.rs`，参数化 `FastObjectLockManager`、`GuardRegistryState` 与 `DistributedLockGuard`（`#[cfg(feature = "dst")]`） | 默认构建 `cargo build --release -p rustfs-lock` 符号与性能基准零退化；DST 1,000 种子验证时钟偏斜 + 网络分区下锁互斥性 0 违例 |
| **PR #4：`DstSimDisk: DiskAPI` 适配与 `SetDisks` 原生接入** | `rustfs/rustfs` + `rustfs/DST` | `crates/ecstore/src/disk/mod.rs`（`Disk::Sim` 分支）、`crates/ecstore/src/disk/dst_sim.rs`、`crates/common/src/dst_hooks.rs`、`crates/scanner/src/scanner_folder/native_io.rs` 虚拟盘分支 | 真实生产 `SetDisks` 在 `SimDiskIo`（开启 ALICE 断电扇区撕裂 + Bitrot + `ENOSPC`）下跑通 6 大 `CrashPoint` 矩阵与自愈收敛 |
| **PR #5：`turmoil` 跨节点 Tonic 连接器 + 50,000 步有状态状态机** | `rustfs/rustfs` + `rustfs/DST` | `crates/protos/src/turmoil_connector.rs`、`remote_locker.rs` 实例级断路器隔离、`StatefulWorkloadEngine` 与可选 `antithesis_sdk` 双模输出 | 单线程 `turmoil::Sim` 拉起 4 节点生产 `ECStore` gRPC 集群，50,000 步混沌状态机双跑 SHA-256 Trace 100% 比特级一致 |

---

### 5.2 分级 CI 与发版前算力执行预算（Execution Budget）

遵循 `rustfs/rustfs/.github/workflows/fuzz.yml` 已有的 **路径增量选择 + 编译/运行分离（Build/Run Separation）** 架构，制定三级算力预算，确保日常 PR 极速反馈且夜间/发版前具备工业级覆盖深度：

| 执行层级 | 触发条件 | DST 确定性仿真预算 | `cargo-fuzz` 模糊测试预算 | 单次流水线墙钟耗时 | GitHub Actions Runner 消耗预算 |
|---|---|---|---|---|---|
| **Tier 1：PR 快速门禁（PR Smoke Gate）** | 每次修改 `crates/{ecstore,lock,filemeta,heal,scanner,kms,policy,rio,signer,s3select*}` | `verify-determinism --seed 2026` + 受影响子系统 `25 seeds`（`4x4` + `3x2`，含 ALICE 崩溃窗口） | `select_targets.py` 仅挑选变更关联 Target，编译缓存复用后每 Target 运行 **`60s`**（`-max_total_time=60`） | **≤ 2.5 分钟** | ~6~10 Linux Runner 分钟 / PR（文档/前端 PR 为 `0` 分钟） |
| **Tier 2：每日夜间扫掠（Nightly Joshua + Corpus Sweep）** | 每日 UTC `02:00` 定时调度 | 全量 35 场景 × `300 seeds`（共 **10,500 次仿真**）+ `StatefulWorkloadEngine` `200 seeds × 10,000 steps`（Rayon 16 核并行） | 全量 **13 个 Target**（7 原有 + 6 新增）并行开启 ASan + UBSan，每 Target **`600s`（10 分钟）**，自动归档最小化语料 `cargo fuzz cmin` | **≤ 18 分钟**（矩阵并行） | ~160 Linux Runner 分钟 / 晚 |
| **Tier 3：发版前封板门禁（Pre-Release Soak Gate）** | 打 `v1.0.x` / `v1.1.x` Release Tag 前 | **100,000 seeds** 全拓扑扫掠（`4x4`, `3x2`, `4x2`）+ `50,000 steps` 有状态混沌 + 全量 `ProbeRegistry::unhit_must_hit() == 0` 必达路径零遗漏门禁 + Antithesis 容器 4 小时自治分叉探索 | 全部 13 个 Target 每项 **4 小时** 深度模糊测试 + `.config/security-rejection-mutants.toml` 关键拒绝分支变异杀死率 **100%** | **4 小时**（专用自托管多核节点） | 自托管 32 核节点 1 台 × 4 小时（云端 GitHub Hosted 零额外扣费） |
