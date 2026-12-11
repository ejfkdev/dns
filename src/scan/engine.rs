//! Share-Nothing 多核高速 DNS 扫描主引擎（支持长时运行动态重配置与双维度无锁限速）。
//!
//! 核心性能与动态控制架构：
//! 1. **Share-Nothing 每核独立工作线程**：每个线程独占 `WorkerIo`（多持久未连接 UDP 套接字）、
//!    预分配连续槽位数组 `Box<[InflightSlot]>`、侵入式 O(1) 环形时间轮与本地解析器健康表，热路径 **0 锁竞争、0 堆分配**；
//! 2. **O(1) TXID 直接槽位寻址**：将 `slot_idx` 与代数标签混淆编码进 16-bit DNS `TXID`，
//!    收到响应后 1 条位运算指令直接定位数组槽位，彻底消除传统扫描器的字符串 HashMap 查找与节点 `malloc`/`free`；
//! 3. **双维度无锁热更新限速器（`DualRateLimiter`）**：
//!    同时限制**每秒发包次数（PPS）**与**含以太网+IP+UDP 头部的真实上行线速流量（bps / B/s）**，取更严格上限；
//! 4. **零开销运行时热加载**：工作线程每 250ms 检查一次 `LiveRuntime` 版本号，自动热加载动态追加的
//!    DNS 服务器列表、记录类型、并发窗口与暂停/恢复信号，数据包热路径完全无锁；
//! 5. **异步后处理池隔离**：`TC=1` TCP 回退与多级泛解析/可信复核在独立线程池执行，绝不阻塞 UDP 收发主循环。

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use crossbeam_channel::{Receiver, Sender, bounded, unbounded};

use crate::scan::control::{
    IPV4_WIRE_OVERHEAD, IPV6_WIRE_OVERHEAD, LiveRuntime, SharedMetrics, format_bandwidth_bps,
    run_dynamic_feeder, spawn_control_server,
};
use crate::scan::governor::{GovernorConfig, spawn_auto_rate_governor};
use crate::scan::input::{DomainItem, TargetGenConfig, stream_targets_into_channel};
use crate::scan::io::{IO_BATCH_SIZE, IoMode, TxPacket, WorkerIo, tune_system_resources};
use crate::scan::output::{ScanHit, ScanOutputConfig, run_streaming_writer};
use crate::scan::wildcard::{TrustedDnsClient, WildcardFilter, query_over_tcp};
use crate::scan::wire::{
    RCODE_FORMERR, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_CNAME, encode_query, inspect_response,
    parse_records, qtype_prefers_edns0,
};

const WHEEL_BUCKETS: usize = 4096;
const WHEEL_MASK: usize = WHEEL_BUCKETS - 1;
const NONE_IDX: u32 = u32::MAX;

/// 扫描引擎完整运行配置。
#[derive(Debug, Clone)]
pub struct ScanEngineConfig {
    pub qtypes: Vec<u16>,
    pub resolvers: Vec<SocketAddr>,
    pub trusted_resolvers: Vec<SocketAddr>,
    pub initial_resolver_files: Vec<String>,
    pub use_ipv6: bool,
    pub io_mode: IoMode,
    /// 工作线程数（0 = 自动按 CPU 核数分配）
    pub threads: usize,
    /// 每线程持久未连接 UDP Socket 数（默认 4）
    pub sockets_per_thread: usize,
    /// 全局最大并发在途查询窗口（默认 8192）
    pub concurrency: usize,
    /// 全局最大发包速率 PPS（0 = 不设硬上限）
    pub max_pps: u64,
    /// 全局最大上行线速流量（Bytes/sec，含以太网+IP+UDP 帧头开销；0 = 不设硬上限）
    pub max_up_bps: u64,
    /// 本地 HTTP 动态控制监听规格（如 `Some("127.0.0.1:9530")` 或 `Some("auto")`）
    pub control_bind: Option<String>,
    /// 当前队列跑空后是否保持常驻待机等待动态追加任务
    pub keep_alive: bool,
    /// 是否实时监听初始 `-d`/`-w`/`-r` 文件尾部追加
    pub watch_files: bool,
    /// 闭环自适应拥塞控制开关（默认开启）
    pub adaptive: bool,
    /// 单次尝试超时毫秒数（默认 1200ms）
    pub timeout_ms: u64,
    /// 最大重试次数（默认 3，每次重试自动轮换不同解析器）
    pub retries: u8,
    /// 是否启用 0x20 大小写随机混淆增强防投毒熵
    pub bit0x20: bool,
    /// 是否强制所有查询类型都附加 11B EDNS0 OPT 记录（默认按类型智能按需启用以节省 ~13% 上行带宽）
    pub force_edns0: bool,
    /// 是否启用全局智能自适应速率调节（`--rate`/`-b` 退化为硬上限，实际速率由调节器控制）
    pub auto_rate: bool,
    /// 是否严格校验回包源 IP 必须在解析器池内
    pub verify_ip: bool,
    /// 查询 A/AAAA 时是否将 CNAME 记录一并输出
    pub include_cname: bool,
    /// 是否启用多级泛解析检测与过滤
    pub wildcard_filter: bool,
    /// 泛解析每个疑似父域随机探测次数（默认 3）
    pub wildcard_tests: usize,
    /// 是否使用可信 DNS 对最终命中结果做二次防污染确认
    pub verify_trusted: bool,
    /// 是否静默 stderr 进度与统计信息
    pub quiet: bool,
    pub verbose: bool,
}

/// 扫描运行汇总统计。
#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub io_backend: String,
    pub control_addr: Option<String>,
    pub privileged: bool,
    /// 全部解析器是否均为回环地址（此时吞吐数字仅代表本机 CPU/系统调用上限，与真实网络无关）
    pub all_resolvers_loopback: bool,
    pub total_domains: u64,
    pub total_queries: u64,
    pub wire_tx_packets: u64,
    pub wire_tx_bytes: u64,
    pub wire_rx_packets: u64,
    /// 实测平均往返时延（微秒），仅统计成功应答
    pub avg_rtt_us: u64,
    pub noerror_count: u64,
    pub nxdomain_count: u64,
    pub retries_count: u64,
    pub failed_count: u64,
    pub tcp_fallbacks: u64,
    pub wildcard_dropped: u64,
    pub hits_emitted: u64,
    pub lines_written: u64,
    /// 自适应调节器最终状态快照
    pub governor: Option<crate::scan::governor::GovernorSnapshot>,
    pub elapsed: Duration,
}

// ───────────────────── 线程本地解析器池（P2C + Purgatory 冷宫 + 动态扩容） ─────────────────────

#[derive(Clone)]
struct ResolverEntry {
    addr: SocketAddr,
    inflight: u16,
    ewma_rtt_us: u32,
    rttvar_us: u32,
    ok_samples: u16,
    consecutive_errors: u16,
    strikes: u8,
    benched_until_ms: u64,
    edns0_ok: bool,
}

impl ResolverEntry {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            inflight: 0,
            ewma_rtt_us: 25_000,
            rttvar_us: 12_000,
            ok_samples: 0,
            consecutive_errors: 0,
            strikes: 0,
            benched_until_ms: 0,
            edns0_ok: true,
        }
    }

    /// RFC 6298 自适应单次尝试超时（`SRTT + 4 * RTTVAR`）：
    /// 样本充足后将健康快节点的首次丢包重试等待从固定 1200ms 缩短至 ~180ms，实网弱网吞吐提升 2~4 倍。
    #[inline]
    fn adaptive_rto_ms(&self, attempt: u8, max_timeout_ms: u64) -> u64 {
        if self.ok_samples < 4 {
            return max_timeout_ms;
        }
        let base_ms = ((self.ewma_rtt_us as u64) + 4 * (self.rttvar_us as u64)) / 1000;
        let scaled = base_ms.saturating_mul(1u64 << attempt.min(3));
        let floor = if attempt == 0 { 180 } else { 320 };
        scaled.clamp(floor.min(max_timeout_ms), max_timeout_ms)
    }
}

struct LocalResolverPool {
    entries: Vec<ResolverEntry>,
    addr_set: rustc_hash::FxHashSet<SocketAddr>,
    rng_state: u64,
    cursor: usize,
}

impl LocalResolverPool {
    fn new(resolvers: &[SocketAddr], seed: u64) -> Self {
        let mut addr_set = rustc_hash::FxHashSet::default();
        let entries = resolvers
            .iter()
            .map(|&addr| {
                addr_set.insert(addr);
                ResolverEntry::new(addr)
            })
            .collect();

        Self {
            entries,
            addr_set,
            rng_state: seed | 1,
            cursor: (seed as usize) % resolvers.len().max(1),
        }
    }

    /// 运行时热合并新增的 DNS 服务器地址（保留已有解析器的 RTT 与冷宫统计不丢失）。
    fn merge_new(&mut self, latest: &[SocketAddr]) {
        for &addr in latest {
            if self.addr_set.insert(addr) {
                self.entries.push(ResolverEntry::new(addr));
            }
        }
    }

    #[inline]
    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }

    #[inline]
    fn contains_addr(&self, addr: &SocketAddr) -> bool {
        self.addr_set.contains(addr)
    }

    /// Power-of-Two Random Choices 选路：避开 `avoid_idx` 与冷宫节点，优先选择 `(inflight+1) * ewma_rtt` 最低者。
    #[inline]
    fn select(&mut self, now_ms: u64, avoid_idx: Option<u32>) -> usize {
        let len = self.entries.len();
        if len == 1 {
            self.entries[0].inflight = self.entries[0].inflight.saturating_add(1);
            return 0;
        }

        let mut best_idx: Option<usize> = None;
        let mut best_score = u64::MAX;

        let samples = if len <= 4 { len } else { 3 };
        for _ in 0..samples {
            let idx = (self.next_rand() as usize) % len;
            if Some(idx as u32) == avoid_idx && len > 1 {
                continue;
            }
            let e = &self.entries[idx];
            if e.benched_until_ms > now_ms {
                continue;
            }
            let score = (e.inflight as u64 + 1).saturating_mul(e.ewma_rtt_us as u64);
            if score < best_score {
                best_score = score;
                best_idx = Some(idx);
            }
        }

        let chosen = best_idx.unwrap_or_else(|| {
            self.cursor = (self.cursor + 1) % len;
            if Some(self.cursor as u32) == avoid_idx {
                self.cursor = (self.cursor + 1) % len;
            }
            self.cursor
        });

        self.entries[chosen].inflight = self.entries[chosen].inflight.saturating_add(1);
        chosen
    }

    #[inline]
    fn record_success(&mut self, idx: usize, rtt_us: u32) {
        let e = &mut self.entries[idx];
        e.inflight = e.inflight.saturating_sub(1);
        e.consecutive_errors = e.consecutive_errors.saturating_sub(1);
        let clamped = rtt_us.clamp(200, 5_000_000);
        if e.ok_samples == 0 {
            e.ewma_rtt_us = clamped;
            e.rttvar_us = (clamped / 2).max(1_000);
        } else {
            let diff = clamped.abs_diff(e.ewma_rtt_us);
            e.rttvar_us = (((e.rttvar_us as u64) * 3 + (diff as u64)) >> 2) as u32;
            e.ewma_rtt_us = (((e.ewma_rtt_us as u64) * 7 + (clamped as u64)) >> 3) as u32;
        }
        e.ok_samples = e.ok_samples.saturating_add(1);
    }

    #[inline]
    fn record_failure(&mut self, idx: usize, now_ms: u64) {
        let total_resolvers = self.entries.len();
        let e = &mut self.entries[idx];
        e.inflight = e.inflight.saturating_sub(1);
        e.consecutive_errors = e.consecutive_errors.saturating_add(1);
        e.ewma_rtt_us = (e.ewma_rtt_us.saturating_mul(5) / 4).min(5_000_000);

        if total_resolvers > 2 && e.consecutive_errors >= 10 {
            e.consecutive_errors = 0;
            let penalty_ms = 1000u64 << e.strikes.min(4);
            e.strikes = e.strikes.saturating_add(1);
            e.benched_until_ms = now_ms + penalty_ms;
        }
    }
}

// ───────────────────── BBR 风格延迟膨胀感知 + 丢包基线自适应控制器 ─────────────────────

struct AdaptiveController {
    enabled: bool,
    max_window: usize,
    min_window: usize,
    current_window: usize,
    baseline_loss: f64,
    prev_loss: f64,
    prev_backed_off: bool,
    stall_ticks: u8,
    bloat_ticks: u8,
    /// 观测到的无拥塞最小传播 RTT（微秒），用于检测光猫/路由器上行队列堆积（Bufferbloat）
    min_rtt_us: u64,
    /// 当前评估窗口内观测到的最小 RTT
    window_min_rtt_us: u64,
    /// 上次重置 `min_rtt_us` 的时刻（周期性重新学习，避免 min 永久锁死在偶发极小值上）
    min_rtt_reset_ms: u64,
    window_tx: u64,
    window_rx_ok: u64,
    window_rtt_sum_us: u64,
    window_timeouts: u64,
    window_congested: u64,
    last_eval_ms: u64,
}

impl AdaptiveController {
    fn new(enabled: bool, max_window: usize) -> Self {
        // 窗口下限必须是「有意义的 BDP 地板」而非个位数：
        // 在高 RTT / 高抖动真实链路上，过低的窗口下限会把吞吐锁死在 min_window / RTT。
        let min_w = (max_window / 8).max(64).min(max_window.max(1));
        // 温和慢启动：避免开局瞬间向有限上行带宽倾泻数千包导致光猫/路由器队列爆满
        let init_w = if enabled {
            (max_window / 4).max(min_w).min(max_window)
        } else {
            max_window
        };
        Self {
            enabled,
            max_window,
            min_window: min_w,
            current_window: init_w,
            baseline_loss: 0.01,
            prev_loss: 0.0,
            prev_backed_off: false,
            stall_ticks: 0,
            bloat_ticks: 0,
            min_rtt_us: u64::MAX,
            window_min_rtt_us: u64::MAX,
            min_rtt_reset_ms: 0,
            window_tx: 0,
            window_rx_ok: 0,
            window_rtt_sum_us: 0,
            window_timeouts: 0,
            window_congested: 0,
            last_eval_ms: 0,
        }
    }

    #[inline]
    fn observe_rtt(&mut self, rtt_us: u32) {
        let r = rtt_us as u64;
        if r < self.min_rtt_us {
            self.min_rtt_us = r;
        }
        if r < self.window_min_rtt_us {
            self.window_min_rtt_us = r;
        }
        self.window_rx_ok += 1;
        self.window_rtt_sum_us += r;
    }

    #[inline]
    fn set_max_window(&mut self, new_max: usize) {
        let clamped_max = new_max.max(1);
        self.max_window = clamped_max;
        self.min_window = (clamped_max / 8).max(64).min(clamped_max);
        if !self.enabled || self.current_window > clamped_max {
            self.current_window = clamped_max;
        }
    }

    #[inline]
    fn effective_window(&self) -> usize {
        self.current_window
    }

    fn tick(&mut self, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.last_eval_ms) < 125 {
            return false;
        }
        self.last_eval_ms = now_ms;

        if !self.enabled || self.window_tx < 24 {
            return true;
        }

        let loss = (self.window_timeouts as f64) / (self.window_tx as f64);
        let kernel_congested = self.window_congested > 0;

        // 检测真实广域网（min_rtt >= 2ms）上的上行队列排队膨胀（Bufferbloat）：
        // 要求「持续 3 个评估周期」且「平均 RTT > 3×最小 RTT + 50ms」才认定为排队，
        // 避免高抖动链路上的正常 RTT 波动把并发窗口一路压到地板。
        let bloat_now = if self.window_rx_ok >= 16
            && self.min_rtt_us != u64::MAX
            && self.min_rtt_us >= 2_000
        {
            let avg_rtt = self.window_rtt_sum_us / self.window_rx_ok;
            avg_rtt > (self.min_rtt_us * 3) + 50_000
        } else {
            false
        };
        self.bloat_ticks = if bloat_now {
            self.bloat_ticks.saturating_add(1)
        } else {
            0
        };
        let queue_bloated = self.bloat_ticks >= 3;

        // 仅当丢包显著高于「学习到的基线」且绝对值可观时才退避，
        // 绝不因为几个坏域名/坏解析器的零星超时就把全局窗口压死。
        let loss_threshold = (self.baseline_loss + 0.08).max(0.15);

        if kernel_congested {
            self.current_window =
                ((self.current_window as f64 * 0.80) as usize).max(self.min_window);
            self.prev_backed_off = true;
        } else if loss > loss_threshold {
            if self.prev_backed_off && loss >= self.prev_loss * 0.96 {
                self.stall_ticks += 1;
                if self.stall_ticks >= 2 {
                    self.baseline_loss = loss.min(0.50);
                    self.current_window = (self.current_window * 5 / 4).min(self.max_window);
                    self.prev_backed_off = false;
                    self.stall_ticks = 0;
                }
            } else {
                self.current_window =
                    ((self.current_window as f64 * 0.85) as usize).max(self.min_window);
                self.prev_backed_off = true;
            }
        } else if queue_bloated {
            // 上行链路持续饱和但尚未大量丢包：温和回调 10%，巡航在真实最大上行带宽拐点
            self.current_window =
                ((self.current_window as f64 * 0.90) as usize).max(self.min_window);
            self.prev_backed_off = false;
        } else {
            self.baseline_loss = (self.baseline_loss * 0.92).max(0.01);
            // 慢启动阶段快速探测（+50%），接近高位后平滑探测
            let step = if self.current_window < self.max_window / 4 {
                (self.current_window / 2).max(16)
            } else {
                (self.current_window / 5).max(12)
            };
            self.current_window = (self.current_window + step).min(self.max_window);
            self.prev_backed_off = false;
            self.stall_ticks = 0;
        }

        // 每 30 秒重新学习一次最小 RTT（而非对旧值做指数增长漂移，
        // 否则 min_rtt 会无界膨胀使 Bufferbloat 检测器在长时运行中彻底失效）。
        if now_ms.saturating_sub(self.min_rtt_reset_ms) >= 30_000 {
            self.min_rtt_reset_ms = now_ms;
            self.min_rtt_us = self.window_min_rtt_us;
        }

        self.prev_loss = loss;
        self.window_tx = 0;
        self.window_rx_ok = 0;
        self.window_rtt_sum_us = 0;
        self.window_min_rtt_us = u64::MAX;
        self.window_timeouts = 0;
        self.window_congested = 0;
        true
    }
}

// ───────────────────── O(1) 在途槽位与侵入式环形时间轮 ─────────────────────

struct InflightSlot {
    active: bool,
    gen_tag: u16,
    sock_idx: u16,
    qtype: u16,
    attempt: u8,
    edns0: bool,
    is_apex: bool,
    resolver_idx: u32,
    sent_us: u64,
    qname_hash: u64,
    domain: String,
    base_zone: Option<Arc<str>>,
    wheel_bucket: u16,
    wheel_prev: u32,
    wheel_next: u32,
}

impl Default for InflightSlot {
    fn default() -> Self {
        Self {
            active: false,
            gen_tag: 0,
            sock_idx: 0,
            qtype: 1,
            attempt: 0,
            edns0: true,
            is_apex: false,
            resolver_idx: 0,
            sent_us: 0,
            qname_hash: 0,
            domain: String::new(),
            base_zone: None,
            wheel_bucket: 0,
            wheel_prev: NONE_IDX,
            wheel_next: NONE_IDX,
        }
    }
}

enum PostProcessTask {
    TcpFallback {
        domain: String,
        base_zone: Option<Arc<str>>,
        is_apex: bool,
        qtype: u16,
        resolver: SocketAddr,
    },
    FilterAndVerify {
        domain: String,
        base_zone: Option<Arc<str>>,
        is_apex: bool,
        qtype: u16,
        resolver: SocketAddr,
        packet: Box<crate::scan::wire::ParsedPacket>,
    },
}

struct PendingQuery {
    domain: String,
    base_zone: Option<Arc<str>>,
    is_apex: bool,
    qtype: u16,
    attempt: u8,
    avoid_resolver: Option<u32>,
    force_no_edns0: bool,
}

struct ScanWorker {
    worker_id: usize,
    worker_count: usize,
    socket_count: usize,
    has_post_verify: bool,
    cfg: Arc<ScanEngineConfig>,
    runtime: Arc<LiveRuntime>,
    local_cfg_version: u64,
    local_qtypes: Vec<u16>,
    resolvers: LocalResolverPool,
    controller: AdaptiveController,
    task_rx: Receiver<Vec<DomainItem>>,
    post_tx: Option<Sender<PostProcessTask>>,
    out_tx: Sender<ScanHit>,

    slots: Box<[InflightSlot]>,
    slot_mask: u16,
    slot_bits: u32,
    gen_mask: u16,
    txid_salt: u16,
    free_slots: Vec<u32>,
    inflight_count: usize,

    wheel_heads: Box<[u32; WHEEL_BUCKETS]>,
    tick_ms: u64,
    timeout_ticks: usize,
    last_wheel_tick: u64,
    start_instant: Instant,

    pending_local: std::collections::VecDeque<PendingQuery>,
    input_exhausted: bool,
    sock_cursor: usize,
}

impl ScanWorker {
    #[allow(clippy::too_many_arguments)]
    fn new(
        worker_id: usize,
        worker_count: usize,
        socket_count: usize,
        per_worker_cap: usize,
        dynamic_mode: bool,
        has_post_verify: bool,
        cfg: Arc<ScanEngineConfig>,
        runtime: Arc<LiveRuntime>,
        task_rx: Receiver<Vec<DomainItem>>,
        post_tx: Option<Sender<PostProcessTask>>,
        out_tx: Sender<ScanHit>,
    ) -> Self {
        // 动态控制模式下预分配至少 4096 槽位（仅 ~300KB），支持运行时热调高并发窗口无需重分配
        let alloc_target = if dynamic_mode {
            per_worker_cap.max(4096)
        } else {
            per_worker_cap
        };
        let pow2_cap = alloc_target.next_power_of_two().clamp(32, 16384);
        let slot_bits = pow2_cap.trailing_zeros();
        let slot_mask = (pow2_cap - 1) as u16;
        let gen_bits = 16u32.saturating_sub(slot_bits);
        let gen_mask = if gen_bits == 0 {
            0
        } else {
            ((1u32 << gen_bits) - 1) as u16
        };

        let mut slots_vec = Vec::with_capacity(pow2_cap);
        slots_vec.resize_with(pow2_cap, InflightSlot::default);
        let mut free_slots = Vec::with_capacity(pow2_cap);
        for idx in (0..pow2_cap as u32).rev() {
            free_slots.push(idx);
        }

        let seed = 0x9E3779B97F4A7C15u64.wrapping_mul((worker_id as u64) + 1)
            ^ (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x42));
        let txid_salt = ((seed >> 16) as u16) | 1;

        let tick_ms = (cfg.timeout_ms / 2048).max(2);
        let timeout_ticks = ((cfg.timeout_ms / tick_ms) as usize).clamp(1, WHEEL_BUCKETS - 64);
        let effective_max_win = per_worker_cap.min(pow2_cap);

        let local_qtypes = runtime.qtypes.read().clone();
        let local_cfg_version = runtime.config_version.load(Ordering::Acquire);

        Self {
            worker_id,
            worker_count: worker_count.max(1),
            socket_count: socket_count.max(1),
            has_post_verify,
            resolvers: LocalResolverPool::new(&cfg.resolvers, seed),
            controller: AdaptiveController::new(cfg.adaptive, effective_max_win),
            cfg,
            runtime,
            local_cfg_version,
            local_qtypes,
            task_rx,
            post_tx,
            out_tx,
            slots: slots_vec.into_boxed_slice(),
            slot_mask,
            slot_bits,
            gen_mask,
            txid_salt,
            free_slots,
            inflight_count: 0,
            wheel_heads: Box::new([NONE_IDX; WHEEL_BUCKETS]),
            tick_ms,
            timeout_ticks,
            last_wheel_tick: 0,
            start_instant: Instant::now(),
            pending_local: std::collections::VecDeque::with_capacity(512),
            input_exhausted: false,
            sock_cursor: 0,
        }
    }

    #[inline]
    fn now_us(&self) -> u64 {
        self.start_instant.elapsed().as_micros() as u64
    }

    #[inline]
    fn encode_txid(&self, slot_idx: u32, gen_tag: u16) -> u16 {
        let raw =
            ((gen_tag & self.gen_mask) << self.slot_bits) | ((slot_idx as u16) & self.slot_mask);
        raw ^ self.txid_salt
    }

    #[inline]
    fn decode_txid(&self, txid: u16) -> (usize, u16) {
        let raw = txid ^ self.txid_salt;
        let slot_idx = (raw & self.slot_mask) as usize;
        let gen_tag = (raw >> self.slot_bits) & self.gen_mask;
        (slot_idx, gen_tag)
    }

    #[inline]
    fn wheel_insert(&mut self, slot_idx: u32, bucket: usize) {
        let head = self.wheel_heads[bucket];
        let slot = &mut self.slots[slot_idx as usize];
        slot.wheel_bucket = bucket as u16;
        slot.wheel_prev = NONE_IDX;
        slot.wheel_next = head;
        if head != NONE_IDX {
            self.slots[head as usize].wheel_prev = slot_idx;
        }
        self.wheel_heads[bucket] = slot_idx;
    }

    #[inline]
    fn wheel_remove(&mut self, slot_idx: u32) {
        let (bucket, prev, next) = {
            let s = &self.slots[slot_idx as usize];
            (s.wheel_bucket as usize, s.wheel_prev, s.wheel_next)
        };
        if prev != NONE_IDX {
            self.slots[prev as usize].wheel_next = next;
        } else if self.wheel_heads[bucket] == slot_idx {
            self.wheel_heads[bucket] = next;
        }
        if next != NONE_IDX {
            self.slots[next as usize].wheel_prev = prev;
        }
        let s = &mut self.slots[slot_idx as usize];
        s.wheel_prev = NONE_IDX;
        s.wheel_next = NONE_IDX;
    }

    fn release_slot(&mut self, slot_idx: u32) -> InflightSlot {
        self.wheel_remove(slot_idx);
        let slot = &mut self.slots[slot_idx as usize];
        slot.active = false;
        let next_gen = slot.gen_tag.wrapping_add(1) & self.gen_mask;
        let taken = core::mem::take(slot);
        slot.gen_tag = next_gen;
        self.free_slots.push(slot_idx);
        self.inflight_count = self.inflight_count.saturating_sub(1);
        taken
    }

    /// 同步共享动态配置（每 250ms 执行一次，零热路径开销）。
    fn sync_dynamic_config(&mut self) {
        let global_conc = self.runtime.target_concurrency.load(Ordering::Relaxed);
        let per_w = (global_conc / self.worker_count)
            .max(4)
            .min(self.slots.len());
        self.controller.set_max_window(per_w);

        let cur_ver = self.runtime.config_version.load(Ordering::Acquire);
        if cur_ver != self.local_cfg_version {
            let latest_res = self.runtime.resolvers.read();
            self.resolvers.merge_new(&latest_res);
            drop(latest_res);

            self.local_qtypes = self.runtime.qtypes.read().clone();
            self.local_cfg_version = cur_ver;
        }
    }

    fn refill_pending(&mut self) {
        while self.pending_local.len() < IO_BATCH_SIZE * 2 && !self.input_exhausted {
            match self.task_rx.try_recv() {
                Ok(batch) => {
                    for item in batch {
                        let qtypes_slice: &[u16] = match &item.override_qtypes {
                            Some(ov) => ov.as_slice(),
                            None => self.local_qtypes.as_slice(),
                        };
                        for (i, &qt) in qtypes_slice.iter().enumerate() {
                            if i + 1 == qtypes_slice.len() {
                                self.pending_local.push_back(PendingQuery {
                                    domain: item.domain,
                                    base_zone: item.base_zone,
                                    is_apex: item.is_apex,
                                    qtype: qt,
                                    attempt: 0,
                                    avoid_resolver: None,
                                    force_no_edns0: false,
                                });
                                break;
                            } else {
                                self.pending_local.push_back(PendingQuery {
                                    domain: item.domain.clone(),
                                    base_zone: item.base_zone.clone(),
                                    is_apex: item.is_apex,
                                    qtype: qt,
                                    attempt: 0,
                                    avoid_resolver: None,
                                    force_no_edns0: false,
                                });
                            }
                        }
                    }
                }
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    self.input_exhausted = true;
                    break;
                }
            }
        }
    }

    fn run(&mut self, io: &mut WorkerIo) {
        let mut wire_bufs = Box::new([[0u8; 512]; IO_BATCH_SIZE]);
        let mut wire_lens = [0usize; IO_BATCH_SIZE];
        let mut wire_dsts = [SocketAddr::from(([0, 0, 0, 0], 53)); IO_BATCH_SIZE];
        let mut staged_slots = [0u32; IO_BATCH_SIZE];
        let wire_hdr_overhead = if self.cfg.use_ipv6 {
            IPV6_WIRE_OVERHEAD
        } else {
            IPV4_WIRE_OVERHEAD
        };
        let _ = self.worker_id;

        while !self.runtime.stop_flag.load(Ordering::Relaxed) {
            let now_us = self.now_us();
            let now_ms = now_us / 1000;

            // 1. 推进 O(1) 环形时间轮处理超时重试
            self.process_timeouts(now_ms);

            // 2. 更新闭环自适应窗口并按需同步动态配置
            if self.controller.tick(now_ms) {
                self.sync_dynamic_config();
            }

            let is_paused = self.runtime.paused.load(Ordering::Relaxed);
            if !is_paused {
                self.refill_pending();
            }

            let eff_win = self.controller.effective_window();
            let avail_window = eff_win.saturating_sub(self.inflight_count);
            let batch_cap = self.runtime.limiter.suggested_batch_cap(IO_BATCH_SIZE);
            let can_stage = if is_paused {
                0
            } else {
                avail_window
                    .min(self.free_slots.len())
                    .min(self.pending_local.len())
                    .min(batch_cap)
            };

            let mut poll_wait = if is_paused || (self.pending_local.is_empty() && self.inflight_count == 0) {
                // 空闲或暂停态让出 5ms 等待时间，保持 0% CPU 占用
                Duration::from_millis(5)
            } else {
                Duration::from_millis(1)
            };

            if can_stage > 0 {
                let limiter_wait = self.runtime.limiter.check_wait();
                if !limiter_wait.is_zero() {
                    // 双维度限速等待期间持续排空内核接收队列，绝不死睡丢包
                    poll_wait = limiter_wait.min(Duration::from_millis(4));
                } else {
                    let sock_idx = self.sock_cursor % self.socket_count;
                    self.sock_cursor = self.sock_cursor.wrapping_add(1);
                    let mut batch_count = 0usize;

                    while batch_count < can_stage {
                        let Some(pq) = self.pending_local.pop_front() else {
                            break;
                        };
                        let Some(slot_idx) = self.free_slots.pop() else {
                            self.pending_local.push_front(pq);
                            break;
                        };

                        let r_idx = self.resolvers.select(now_ms, pq.avoid_resolver);
                        let r_entry = &self.resolvers.entries[r_idx];
                        let resolver_addr = r_entry.addr;
                        let use_edns0 = !pq.force_no_edns0
                            && r_entry.edns0_ok
                            && (self.cfg.force_edns0 || qtype_prefers_edns0(pq.qtype));
                        let rto_ms = r_entry.adaptive_rto_ms(pq.attempt, self.cfg.timeout_ms);
                        let rto_ticks = ((rto_ms / self.tick_ms) as usize)
                            .clamp(1, self.timeout_ticks.max(1));
                        let gen_tag = self.slots[slot_idx as usize].gen_tag;
                        let txid = self.encode_txid(slot_idx, gen_tag);
                        let seed_0x20 = self
                            .cfg
                            .bit0x20
                            .then_some((now_us ^ ((slot_idx as u64) << 17)) | 1);

                        match encode_query(
                            &mut wire_bufs[batch_count],
                            txid,
                            &pq.domain,
                            pq.qtype,
                            use_edns0,
                            seed_0x20,
                        ) {
                            Ok((pkt_len, qhash)) => {
                                let cur_tick = (now_ms / self.tick_ms) as usize;
                                let target_bucket = (cur_tick + rto_ticks) & WHEEL_MASK;

                                {
                                    let slot = &mut self.slots[slot_idx as usize];
                                    slot.active = true;
                                    slot.sock_idx = sock_idx as u16;
                                    slot.qtype = pq.qtype;
                                    slot.attempt = pq.attempt;
                                    slot.edns0 = use_edns0;
                                    slot.is_apex = pq.is_apex;
                                    slot.resolver_idx = r_idx as u32;
                                    slot.sent_us = now_us;
                                    slot.qname_hash = qhash;
                                    slot.domain = pq.domain;
                                    slot.base_zone = pq.base_zone;
                                }
                                self.wheel_insert(slot_idx, target_bucket);
                                self.inflight_count += 1;

                                wire_lens[batch_count] = pkt_len;
                                wire_dsts[batch_count] = resolver_addr;
                                staged_slots[batch_count] = slot_idx;
                                batch_count += 1;
                            }
                            Err(_) => {
                                self.resolvers.entries[r_idx].inflight =
                                    self.resolvers.entries[r_idx].inflight.saturating_sub(1);
                                self.free_slots.push(slot_idx);
                                self.runtime.metrics.failed.fetch_add(1, Ordering::Relaxed);
                                self.runtime
                                    .metrics
                                    .queries_completed
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    if batch_count > 0 {
                        let mut tx_pkts: [TxPacket<'_>; IO_BATCH_SIZE] = [TxPacket {
                            data: &[],
                            dst: SocketAddr::from(([0, 0, 0, 0], 53)),
                        }; IO_BATCH_SIZE];
                        for i in 0..batch_count {
                            tx_pkts[i] = TxPacket {
                                data: &wire_bufs[i][..wire_lens[i]],
                                dst: wire_dsts[i],
                            };
                        }

                        let outcome = io.send_batch(sock_idx, &tx_pkts[..batch_count]);

                        // 统计真实发出的物理帧总字节数（DNS 载荷 + 以太网14B + IP20/40B + UDP8B）并扣减双限速配额
                        let mut sent_wire_bytes = 0u64;
                        for &plen in &wire_lens[..outcome.sent] {
                            sent_wire_bytes += (plen + wire_hdr_overhead) as u64;
                        }
                        self.runtime
                            .limiter
                            .commit_sent(outcome.sent as u64, sent_wire_bytes);

                        self.runtime
                            .metrics
                            .wire_tx_pkts
                            .fetch_add(outcome.sent as u64, Ordering::Relaxed);
                        self.runtime
                            .metrics
                            .wire_tx_bytes
                            .fetch_add(sent_wire_bytes, Ordering::Relaxed);
                        self.controller.window_tx += outcome.sent as u64;
                        if outcome.congested {
                            self.controller.window_congested += 1;
                            self.runtime
                                .metrics
                                .send_congested
                                .fetch_add(1, Ordering::Relaxed);
                        }

                        if outcome.sent < batch_count {
                            for &un_slot in staged_slots[outcome.sent..batch_count].iter().rev() {
                                let r_idx = self.slots[un_slot as usize].resolver_idx as usize;
                                self.resolvers.entries[r_idx].inflight =
                                    self.resolvers.entries[r_idx].inflight.saturating_sub(1);
                                let old = self.release_slot(un_slot);
                                self.pending_local.push_front(PendingQuery {
                                    domain: old.domain,
                                    base_zone: old.base_zone,
                                    is_apex: old.is_apex,
                                    qtype: old.qtype,
                                    attempt: old.attempt,
                                    avoid_resolver: None,
                                    force_no_edns0: !old.edns0,
                                });
                            }
                            poll_wait = Duration::from_micros(250);
                        } else if !self.pending_local.is_empty() && self.inflight_count < eff_win {
                            let next_wait = self.runtime.limiter.check_wait();
                            poll_wait = next_wait.min(Duration::from_millis(2));
                        }
                    }
                }
            } else if self.input_exhausted
                && self.pending_local.is_empty()
                && self.inflight_count == 0
                && self.task_rx.is_empty()
            {
                break;
            }

            // 4. 零拷贝批量收包并原地完成 O(1) 槽位核销
            let mut rx_batch_cnt = 0u64;
            io.poll_and_recv(poll_wait, |s_idx, bytes, src| {
                rx_batch_cnt += 1;
                let rx_now_us = self.start_instant.elapsed().as_micros() as u64;
                self.handle_packet(s_idx, src, bytes, rx_now_us);
            });

            if rx_batch_cnt > 0 {
                self.runtime
                    .metrics
                    .wire_rx_pkts
                    .fetch_add(rx_batch_cnt, Ordering::Relaxed);
            }
        }
    }

    fn handle_packet(&mut self, sock_idx: usize, src: SocketAddr, pkt: &[u8], now_us: u64) {
        if self.cfg.verify_ip && !self.resolvers.contains_addr(&src) {
            return;
        }
        let Ok(hdr) = inspect_response(pkt) else {
            return;
        };

        let (slot_idx, gen_tag) = self.decode_txid(hdr.txid);
        if slot_idx >= self.slots.len() {
            return;
        }
        {
            let s = &self.slots[slot_idx];
            if !s.active
                || s.sock_idx != sock_idx as u16
                || s.gen_tag != gen_tag
                || (hdr.qname_hash != 0 && hdr.qname_hash != s.qname_hash)
            {
                return;
            }
        }

        let completed_slot = self.release_slot(slot_idx as u32);
        let r_idx = completed_slot.resolver_idx as usize;
        let rtt_us = now_us.saturating_sub(completed_slot.sent_us).max(100) as u32;
        let now_ms = now_us / 1000;

        if hdr.tc {
            self.resolvers.record_success(r_idx, rtt_us);
            self.runtime
                .metrics
                .tcp_fallbacks
                .fetch_add(1, Ordering::Relaxed);
            if let Some(tx) = &self.post_tx {
                let _ = tx.send(PostProcessTask::TcpFallback {
                    domain: completed_slot.domain,
                    base_zone: completed_slot.base_zone,
                    is_apex: completed_slot.is_apex,
                    qtype: completed_slot.qtype,
                    resolver: self.resolvers.entries[r_idx].addr,
                });
                return;
            }
        }

        if hdr.rcode == RCODE_FORMERR && completed_slot.edns0 {
            self.resolvers.entries[r_idx].edns0_ok = false;
            self.resolvers.entries[r_idx].inflight =
                self.resolvers.entries[r_idx].inflight.saturating_sub(1);
            self.pending_local.push_front(PendingQuery {
                domain: completed_slot.domain,
                base_zone: completed_slot.base_zone,
                is_apex: completed_slot.is_apex,
                qtype: completed_slot.qtype,
                attempt: completed_slot.attempt,
                avoid_resolver: None,
                force_no_edns0: true,
            });
            return;
        }

        if hdr.rcode == RCODE_NOERROR || hdr.rcode == RCODE_NXDOMAIN {
            self.resolvers.record_success(r_idx, rtt_us);
            self.controller.observe_rtt(rtt_us);
            self.runtime
                .metrics
                .rtt_sum_us
                .fetch_add(rtt_us as u64, Ordering::Relaxed);
            self.runtime
                .metrics
                .rtt_samples
                .fetch_add(1, Ordering::Relaxed);
            self.runtime
                .metrics
                .queries_completed
                .fetch_add(1, Ordering::Relaxed);

            if hdr.rcode == RCODE_NOERROR {
                self.runtime.metrics.noerror.fetch_add(1, Ordering::Relaxed);
            } else {
                self.runtime
                    .metrics
                    .nxdomain
                    .fetch_add(1, Ordering::Relaxed);
            }

            let has_relevant_rr = hdr.ancount > 0
                || (completed_slot.qtype == crate::scan::wire::TYPE_NS && hdr.nscount > 0);
            if !has_relevant_rr {
                return;
            }

            let Ok(parsed) =
                parse_records(pkt, &hdr, completed_slot.qtype, self.cfg.include_cname)
            else {
                return;
            };

            if parsed.records.is_empty() {
                let _ = TYPE_CNAME;
                return;
            }

            let resolver_addr = self.resolvers.entries[r_idx].addr;
            if self.has_post_verify
                && let Some(tx) = &self.post_tx
            {
                let _ = tx.send(PostProcessTask::FilterAndVerify {
                    domain: completed_slot.domain,
                    base_zone: completed_slot.base_zone,
                    is_apex: completed_slot.is_apex,
                    qtype: completed_slot.qtype,
                    resolver: resolver_addr,
                    packet: Box::new(parsed),
                });
                return;
            }
            self.runtime
                .metrics
                .hits_emitted
                .fetch_add(1, Ordering::Relaxed);
            let _ = self.out_tx.send(ScanHit {
                domain: completed_slot.domain,
                qtype: completed_slot.qtype,
                resolver: resolver_addr,
                packet: parsed,
            });
            return;
        }

        // SERVFAIL / REFUSED / NOTIMP / FORMERR 等非终态错误：
        // 明确信号「解析器正在限流你」，计入 rate_limited 供自适应调节器退避
        self.runtime
            .metrics
            .rate_limited_responses
            .fetch_add(1, Ordering::Relaxed);
        self.resolvers.record_failure(r_idx, now_ms);
        if completed_slot.attempt < self.cfg.retries {
            self.runtime.metrics.retries.fetch_add(1, Ordering::Relaxed);
            self.pending_local.push_front(PendingQuery {
                domain: completed_slot.domain,
                base_zone: completed_slot.base_zone,
                is_apex: completed_slot.is_apex,
                qtype: completed_slot.qtype,
                attempt: completed_slot.attempt + 1,
                avoid_resolver: Some(r_idx as u32),
                force_no_edns0: false,
            });
        } else {
            self.runtime.metrics.failed.fetch_add(1, Ordering::Relaxed);
            self.runtime
                .metrics
                .queries_completed
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn process_timeouts(&mut self, now_ms: u64) {
        let now_tick = now_ms / self.tick_ms;
        if now_tick <= self.last_wheel_tick {
            return;
        }
        let steps = (now_tick - self.last_wheel_tick).min(WHEEL_BUCKETS as u64);
        for step in 1..=steps {
            let bucket = ((self.last_wheel_tick + step) as usize) & WHEEL_MASK;
            let mut cur = self.wheel_heads[bucket];
            self.wheel_heads[bucket] = NONE_IDX;

            while cur != NONE_IDX {
                let next = self.slots[cur as usize].wheel_next;
                self.slots[cur as usize].wheel_prev = NONE_IDX;
                self.slots[cur as usize].wheel_next = NONE_IDX;

                let expired = self.release_slot(cur);
                let r_idx = expired.resolver_idx as usize;
                self.resolvers.record_failure(r_idx, now_ms);
                self.controller.window_timeouts += 1;
                self.runtime.metrics.timeouts.fetch_add(1, Ordering::Relaxed);

                if expired.attempt < self.cfg.retries {
                    self.runtime.metrics.retries.fetch_add(1, Ordering::Relaxed);
                    self.pending_local.push_front(PendingQuery {
                        domain: expired.domain,
                        base_zone: expired.base_zone,
                        is_apex: expired.is_apex,
                        qtype: expired.qtype,
                        attempt: expired.attempt + 1,
                        avoid_resolver: Some(r_idx as u32),
                        force_no_edns0: !expired.edns0,
                    });
                } else {
                    self.runtime.metrics.failed.fetch_add(1, Ordering::Relaxed);
                    self.runtime
                        .metrics
                        .queries_completed
                        .fetch_add(1, Ordering::Relaxed);
                }

                cur = next;
            }
        }
        self.last_wheel_tick = now_tick;
    }
}

/// 启动并运行完整的端到端流式 DNS 扫描流水线（含可选本地 HTTP 控制服务与文件尾部热监听）。
pub fn execute_scan(
    engine_cfg: ScanEngineConfig,
    target_cfg: TargetGenConfig,
    output_cfg: ScanOutputConfig,
    stop_flag: Arc<AtomicBool>,
) -> Result<ScanSummary> {
    let start_time = Instant::now();

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let worker_count = if engine_cfg.threads == 0 {
        cpu_cores.clamp(1, 16)
    } else {
        engine_cfg.threads.max(1)
    };

    let needed_fds = (worker_count * engine_cfg.sockets_per_thread + 512) as u64;
    let tune_report = tune_system_resources(needed_fds);

    let metrics = Arc::new(SharedMetrics::default());
    let runtime = LiveRuntime::new(
        engine_cfg.max_pps,
        engine_cfg.max_up_bps,
        engine_cfg.concurrency,
        engine_cfg.keep_alive,
        engine_cfg.resolvers.clone(),
        engine_cfg.qtypes.clone(),
        engine_cfg.use_ipv6,
        Arc::clone(&stop_flag),
        Arc::clone(&metrics),
    );

    let dynamic_mode =
        engine_cfg.control_bind.is_some() || engine_cfg.keep_alive || engine_cfg.watch_files;

    // 启动可选本地 HTTP 控制端口
    let (control_addr_opt, cmd_rx) = if let Some(bind_spec) = &engine_cfg.control_bind {
        let (addr, rx) = spawn_control_server(bind_spec, Arc::clone(&runtime))?;
        if !engine_cfg.quiet {
            eprintln!(
                "\x1b[36m[*]\x1b[0m 动态控制端口已启动: \x1b[1mhttp://{addr}\x1b[0m （可用 `dns scan ctl status / rate / add-targets / add-words` 实时调控）"
            );
        }
        (Some(addr.to_string()), rx)
    } else {
        let (_tx, rx) = unbounded();
        (None, rx)
    };

    if engine_cfg.verbose && !engine_cfg.quiet {
        eprintln!(
            "[*] 系统调优: privileged={}, force_sockbuf={}, nofile={:?}, workers={}, sockets/worker={}, resolvers={}, rate={} pps, up_rate={}",
            tune_report.privileged,
            tune_report.force_sockbuf,
            tune_report.nofile_limit,
            worker_count,
            engine_cfg.sockets_per_thread,
            engine_cfg.resolvers.len(),
            engine_cfg.max_pps,
            format_bandwidth_bps(engine_cfg.max_up_bps),
        );
    }

    let cfg = Arc::new(engine_cfg);

    // 0. 启动全局智能自适应速率调节器：
    //    用户 `--rate` / `-b` 退化为硬上限，实际速率由调节器根据丢包/限流/队列膨胀自动巡航在其下方
    let governor_shared = spawn_auto_rate_governor(
        Arc::clone(&runtime),
        GovernorConfig {
            enabled: cfg.auto_rate,
            ceiling_pps: cfg.max_pps,
            ceiling_up_bps: cfg.max_up_bps,
            ..GovernorConfig::default()
        },
    );
    *runtime.governor.write() = Some(Arc::clone(&governor_shared));

    // 1. 启动独立流式写出线程
    let (out_tx, out_rx) = bounded::<ScanHit>(16_384);
    let out_handle = std::thread::Builder::new()
        .name("dns-scan-writer".into())
        .spawn(move || run_streaming_writer(out_rx, output_cfg))?;

    // 2. 启动异步后处理线程池（TC=1 TCP 回退 + 多级泛解析过滤 + 可信防污染复核）
    let wildcard_engine = if cfg.wildcard_filter || cfg.verify_trusted {
        let trusted_client = Arc::new(TrustedDnsClient::new(
            cfg.trusted_resolvers.clone(),
            Duration::from_millis(cfg.timeout_ms.max(800)),
            2,
        ));
        if trusted_client.is_empty() {
            None
        } else {
            Some(Arc::new(WildcardFilter::new(
                trusted_client,
                cfg.wildcard_tests,
                cfg.verify_trusted,
            )))
        }
    } else {
        None
    };

    let (post_tx, post_handles) = {
        let post_threads = if wildcard_engine.is_some() {
            (cpu_cores * 2).clamp(4, 32)
        } else {
            2
        };
        let (ptx, prx) = bounded::<PostProcessTask>(16_384);
        let mut handles = Vec::with_capacity(post_threads);
        for i in 0..post_threads {
            let prx = prx.clone();
            let out_tx = out_tx.clone();
            let wc = wildcard_engine.clone();
            let cfg_clone = Arc::clone(&cfg);
            let metrics_clone = Arc::clone(&metrics);
            handles.push(
                std::thread::Builder::new()
                    .name(format!("dns-scan-post-{i}"))
                    .spawn(move || {
                        while let Ok(task) = prx.recv() {
                            match task {
                                PostProcessTask::TcpFallback {
                                    domain,
                                    base_zone,
                                    is_apex,
                                    qtype,
                                    resolver,
                                } => {
                                    let mut qbuf = [0u8; 512];
                                    let txid = 0x7F3Au16;
                                    if let Ok((qlen, qhash)) =
                                        encode_query(&mut qbuf, txid, &domain, qtype, true, None)
                                    {
                                        if let Some(pkt) = query_over_tcp(
                                            resolver,
                                            &qbuf[..qlen],
                                            txid,
                                            qhash,
                                            qtype,
                                            cfg_clone.include_cname,
                                            Duration::from_millis(cfg_clone.timeout_ms.max(1500)),
                                        ) {
                                            metrics_clone
                                                .queries_completed
                                                .fetch_add(1, Ordering::Relaxed);
                                            if !pkt.records.is_empty() {
                                                if let Some(w) = &wc {
                                                    match w.check_and_verify(
                                                        &domain,
                                                        base_zone.as_deref(),
                                                        is_apex,
                                                        qtype,
                                                        cfg_clone.include_cname,
                                                        pkt,
                                                    ) {
                                                        Some(clean_pkt) => {
                                                            metrics_clone
                                                                .hits_emitted
                                                                .fetch_add(1, Ordering::Relaxed);
                                                            let _ = out_tx.send(ScanHit {
                                                                domain,
                                                                qtype,
                                                                resolver,
                                                                packet: clean_pkt,
                                                            });
                                                        }
                                                        None => {
                                                            metrics_clone
                                                                .wildcard_dropped
                                                                .fetch_add(1, Ordering::Relaxed);
                                                        }
                                                    }
                                                } else {
                                                    metrics_clone
                                                        .hits_emitted
                                                        .fetch_add(1, Ordering::Relaxed);
                                                    let _ = out_tx.send(ScanHit {
                                                        domain,
                                                        qtype,
                                                        resolver,
                                                        packet: pkt,
                                                    });
                                                }
                                            }
                                        } else {
                                            metrics_clone.failed.fetch_add(1, Ordering::Relaxed);
                                            metrics_clone
                                                .queries_completed
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                                PostProcessTask::FilterAndVerify {
                                    domain,
                                    base_zone,
                                    is_apex,
                                    qtype,
                                    resolver,
                                    packet,
                                } => {
                                    let packet = *packet;
                                    if let Some(w) = &wc {
                                        match w.check_and_verify(
                                            &domain,
                                            base_zone.as_deref(),
                                            is_apex,
                                            qtype,
                                            cfg_clone.include_cname,
                                            packet,
                                        ) {
                                            Some(clean_pkt) => {
                                                metrics_clone
                                                    .hits_emitted
                                                    .fetch_add(1, Ordering::Relaxed);
                                                let _ = out_tx.send(ScanHit {
                                                    domain,
                                                    qtype,
                                                    resolver,
                                                    packet: clean_pkt,
                                                });
                                            }
                                            None => {
                                                metrics_clone
                                                    .wildcard_dropped
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    } else {
                                        metrics_clone.hits_emitted.fetch_add(1, Ordering::Relaxed);
                                        let _ = out_tx.send(ScanHit {
                                            domain,
                                            qtype,
                                            resolver,
                                            packet,
                                        });
                                    }
                                }
                            }
                        }
                    })?,
            );
        }
        (Some(ptx), handles)
    };

    // 3. 启动流式目标生成线程（单次极速 O(1) 流式路径 vs 长时动态正交协调路径）
    let (task_tx, task_rx) = bounded::<Vec<DomainItem>>(worker_count * 8);
    let gen_handle = if dynamic_mode {
        let rt_for_gen = Arc::clone(&runtime);
        let watch_files = cfg.watch_files;
        let init_res_files = cfg.initial_resolver_files.clone();
        std::thread::Builder::new()
            .name("dns-scan-dynamic-feeder".into())
            .spawn(move || {
                run_dynamic_feeder(
                    target_cfg,
                    watch_files,
                    init_res_files,
                    rt_for_gen,
                    cmd_rx,
                    task_tx,
                )
            })?
    } else {
        drop(cmd_rx);
        let stop_for_gen = Arc::clone(&stop_flag);
        std::thread::Builder::new()
            .name("dns-scan-feeder".into())
            .spawn(move || stream_targets_into_channel(target_cfg, task_tx, stop_for_gen))?
    };

    // 4. 启动 Share-Nothing 批量 UDP 工作线程组
    let per_worker_cap = (cfg.concurrency / worker_count).max(16);
    let mut worker_handles = Vec::with_capacity(worker_count);
    let mut backend_label = String::new();
    let has_post_verify = wildcard_engine.is_some();

    for w_id in 0..worker_count {
        let mut io = WorkerIo::new(
            cfg.sockets_per_thread,
            cfg.use_ipv6,
            cfg.io_mode,
            tune_report.privileged,
        )?;
        if w_id == 0 {
            backend_label = io.backend_name().to_string();
        }
        let mut worker = ScanWorker::new(
            w_id,
            worker_count,
            io.socket_count(),
            per_worker_cap,
            dynamic_mode,
            has_post_verify,
            Arc::clone(&cfg),
            Arc::clone(&runtime),
            task_rx.clone(),
            post_tx.clone(),
            out_tx.clone(),
        );
        worker_handles.push(
            std::thread::Builder::new()
                .name(format!("dns-scan-io-{w_id}"))
                .spawn(move || worker.run(&mut io))?,
        );
    }
    drop(task_rx);

    // 5. TTY 实时进度条（展示实时 QPS + 实时上行带宽 Mbps + 暂停/待机状态）
    let progress_done = Arc::new(AtomicBool::new(false));
    let prog_handle = if !cfg.quiet && std::io::stderr().is_terminal() {
        let rt_prog = Arc::clone(&runtime);
        let done = Arc::clone(&progress_done);
        let backend_copy = backend_label.clone();
        Some(
            std::thread::Builder::new()
                .name("dns-scan-progress".into())
                .spawn(move || {
                    let t0 = Instant::now();
                    let mut prev_rx = 0u64;
                    let mut prev_tx_bytes = 0u64;
                    let mut prev_t = Instant::now();
                    while !done.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(500));
                        if done.load(Ordering::Relaxed) {
                            break;
                        }
                        let dt = prev_t.elapsed().as_secs_f64().max(0.001);
                        let m = &rt_prog.metrics;
                        let cur_rx = m.wire_rx_pkts.load(Ordering::Relaxed);
                        let cur_tx_b = m.wire_tx_bytes.load(Ordering::Relaxed);
                        let cur_done = m.queries_completed.load(Ordering::Relaxed);
                        let hits = m.hits_emitted.load(Ordering::Relaxed);
                        let wc = m.wildcard_dropped.load(Ordering::Relaxed);

                        let pps = ((cur_rx.saturating_sub(prev_rx)) as f64 / dt) as u64;
                        let up_mbps =
                            ((cur_tx_b.saturating_sub(prev_tx_b_or_zero(prev_tx_bytes, cur_tx_b)))
                                as f64
                                * 8.0)
                                / dt
                                / 1_000_000.0;
                        prev_rx = cur_rx;
                        prev_tx_bytes = cur_tx_b;
                        prev_t = Instant::now();

                        let state_tag = if rt_prog.paused.load(Ordering::Relaxed) {
                            "\x1b[33m[PAUSED]\x1b[0m"
                        } else {
                            "\x1b[36m[scan]\x1b[0m"
                        };

                        eprint!(
                            "\r\x1b[2K{state_tag} {:.1}s | 完成: {} | 命中: \x1b[32m{}\x1b[0m | 泛解析: {} | 速率: \x1b[33m{}/s\x1b[0m | 上行: \x1b[35m{:.2} Mbps\x1b[0m ({})",
                            t0.elapsed().as_secs_f64(),
                            cur_done,
                            hits,
                            wc,
                            pps,
                            up_mbps,
                            backend_copy,
                        );
                    }
                    eprint!("\r\x1b[2K");
                })?,
        )
    } else {
        None
    };

    let total_domains = gen_handle
        .join()
        .map_err(|_| anyhow::anyhow!("目标生成线程异常退出"))??;

    for h in worker_handles {
        let _ = h.join();
    }
    drop(post_tx);
    for h in post_handles {
        let _ = h.join();
    }
    drop(out_tx);

    let lines_written = out_handle
        .join()
        .map_err(|_| anyhow::anyhow!("结果输出线程异常退出"))??;

    // 通知控制服务端线程安全退出并清理缓存地址
    stop_flag.store(true, Ordering::Relaxed);
    if control_addr_opt.is_some() {
        let _ = std::fs::remove_file(crate::scan::control::default_control_addr_file());
    }

    progress_done.store(true, Ordering::Relaxed);
    if let Some(ph) = prog_handle {
        let _ = ph.join();
    }

    let elapsed = start_time.elapsed();
    let summary = ScanSummary {
        io_backend: backend_label,
        control_addr: control_addr_opt,
        privileged: tune_report.privileged,
        all_resolvers_loopback: cfg.resolvers.iter().all(|a| a.ip().is_loopback()),
        total_domains,
        total_queries: metrics.queries_completed.load(Ordering::Relaxed),
        wire_tx_packets: metrics.wire_tx_pkts.load(Ordering::Relaxed),
        wire_tx_bytes: metrics.wire_tx_bytes.load(Ordering::Relaxed),
        wire_rx_packets: metrics.wire_rx_pkts.load(Ordering::Relaxed),
        avg_rtt_us: metrics
            .rtt_sum_us
            .load(Ordering::Relaxed)
            .checked_div(metrics.rtt_samples.load(Ordering::Relaxed))
            .unwrap_or(0),
        noerror_count: metrics.noerror.load(Ordering::Relaxed),
        nxdomain_count: metrics.nxdomain.load(Ordering::Relaxed),
        retries_count: metrics.retries.load(Ordering::Relaxed),
        failed_count: metrics.failed.load(Ordering::Relaxed),
        tcp_fallbacks: metrics.tcp_fallbacks.load(Ordering::Relaxed),
        wildcard_dropped: metrics.wildcard_dropped.load(Ordering::Relaxed),
        hits_emitted: metrics.hits_emitted.load(Ordering::Relaxed),
        lines_written,
        governor: Some(governor_shared.snapshot(&runtime, cfg.auto_rate)),
        elapsed,
    };

    if !cfg.quiet && (cfg.verbose || std::io::stderr().is_terminal()) {
        let secs = summary.elapsed.as_secs_f64().max(0.001);
        let avg_qps = (summary.total_queries as f64 / secs) as u64;
        let avg_mbps = (summary.wire_tx_bytes as f64 * 8.0) / secs / 1_000_000.0;
        let avg_pkt_bytes = summary
            .wire_tx_bytes
            .checked_div(summary.wire_tx_packets)
            .unwrap_or(0);
        eprintln!(
            "\x1b[32m[✓]\x1b[0m 扫描完成: 目标={} | 查询={} | 命中={} (写出={}行) | 泛解析剔除={} | 耗时={:.2}s | 均速={} qps ({:.2} Mbps) | 后端={}",
            summary.total_domains,
            summary.total_queries,
            summary.hits_emitted,
            summary.lines_written,
            summary.wildcard_dropped,
            secs,
            avg_qps,
            avg_mbps,
            summary.io_backend,
        );
        if let Some(g) = &summary.governor {
            if g.enabled {
                eprintln!(
                    "\x1b[36m[自适应调速]\x1b[0m 最终状态={:?} | 动态上限={} pps / {} | 丢包={}‰ (固有基线={}‰) 限流={}‰ 有效吞吐={} qps | 累计退避={} 次",
                    g.state,
                    g.dyn_pps,
                    g.dyn_up_human,
                    g.loss_permille,
                    g.baseline_loss_permille,
                    g.rate_limited_permille,
                    g.goodput_qps,
                    g.backoff_count
                );
                if cfg.max_pps > 0 || cfg.max_up_bps > 0 {
                    eprintln!(
                        "    用户上限: --rate {} pps{}（调节器只会把实际速率压在此上限之下）",
                        cfg.max_pps,
                        if cfg.max_up_bps > 0 {
                            format!(" / -b {}", format_bandwidth_bps(cfg.max_up_bps))
                        } else {
                            String::new()
                        }
                    );
                }
            } else {
                eprintln!("\x1b[33m[自适应调速]\x1b[0m 已通过 --no-auto-rate 关闭，速率仅受用户 --rate / -b 固定约束");
            }
        }
        if summary.all_resolvers_loopback {
            eprintln!(
                "\x1b[33m[!] 注意: 全部 DNS 服务器均为回环地址 (127.0.0.1/::1)，上述 {} qps / {:.2} Mbps 仅代表本机 CPU 与系统调用上限，\x1b[0m",
                avg_qps, avg_mbps
            );
            eprintln!(
                "\x1b[33m    数据包从未经过网卡与运营商链路，不反映任何真实网络的上行速率！\x1b[0m"
            );
        }
        if cfg.verbose {
            eprintln!(
                "    明细: privileged={} | control={:?} | TX={} pkt ({} B, 平均 {} B/包 含帧头) | RX={} pkt | 平均RTT={:.2}ms | NOERROR={} | NXDOMAIN={} | 重试={} | 失败={} | TCP回退={}",
                summary.privileged,
                summary.control_addr,
                summary.wire_tx_packets,
                summary.wire_tx_bytes,
                avg_pkt_bytes,
                summary.wire_rx_packets,
                summary.avg_rtt_us as f64 / 1000.0,
                summary.noerror_count,
                summary.nxdomain_count,
                summary.retries_count,
                summary.failed_count,
                summary.tcp_fallbacks,
            );
        }
    }

    Ok(summary)
}

#[inline]
fn prev_tx_b_or_zero(prev: u64, cur: u64) -> u64 {
    prev.min(cur)
}
