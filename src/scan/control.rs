//! 长时运行动态控制器、双维度限速器（每秒次数 PPS + 真实网卡上行流量带宽）、
//! 增量正交补扫调度器（`(Targets × Words × Types)`）、文件尾部热监听（`--watch-files`）
//! 以及跨平台本地 HTTP 控制接口与 `dns scan ctl` 客户端。

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use crossbeam_channel::{Receiver, Sender, unbounded};
use parking_lot::RwLock;
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::scan::input::{
    CompactWordlist, DomainItem, TASK_BATCH_SIZE, TargetGenConfig, TargetPattern,
    guess_registrable_zone, load_resolvers, maybe_ip_to_arpa, parse_resolver_addr,
};
use crate::scan::wildcard::scrub_public_resolvers;
use crate::scan::wire::qtype_to_str;

/// 以太网帧头(14B) + IPv4头(20B) + UDP头(8B) = 42 字节物理/网络层开销。
pub const IPV4_WIRE_OVERHEAD: usize = 42;
/// 以太网帧头(14B) + IPv6头(40B) + UDP头(8B) = 62 字节物理/网络层开销。
pub const IPV6_WIRE_OVERHEAD: usize = 62;

// ───────────────────── 带宽单位解析与格式化 ─────────────────────

/// 解析上行流量限制字符串，返回**每秒字节数（Bytes/sec）**，`0` 表示不限制。
///
/// 支持大小写与比特/字节语义自动区分：
/// - 比特率（bits/sec，除以 8 转字节）：`10Mbps`、`500kbps`、`1Gbps`、`10mbit`、以及简写 `10m`、`500k`、`1g`
/// - 字节率（Bytes/sec）：`2MB/s`、`2MBps`、`500KB/s`、`2MiB/s`、`512KiB/s`、`100KB`、`100000B/s`
pub fn parse_bandwidth_bytes_per_sec(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("0")
        || trimmed.eq_ignore_ascii_case("unlimited")
        || trimmed.eq_ignore_ascii_case("auto")
    {
        return Ok(0);
    }

    // 分离数值前缀与单位后缀（保留单位原始大小写以区分 `MBps` 与 `Mbps`）
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '_')
        .unwrap_or(trimmed.len());
    let num_str = trimmed[..split_idx].replace('_', "");
    let unit_raw = trimmed[split_idx..].trim();

    let val: f64 = num_str.parse().with_context(|| {
        format!("无效的上行带宽数值: `{raw}`（示例: 20Mbps, 2MB/s, 500kbps, 512KB/s）")
    })?;
    if val < 0.0 {
        bail!("带宽限制不能为负数: `{raw}`");
    }
    if val == 0.0 {
        return Ok(0);
    }

    let unit_lower = unit_raw.to_ascii_lowercase();
    let bytes_per_sec = match unit_raw {
        // 无单位默认按 Bytes/s
        "" | "B" | "B/s" | "Bps" | "byte" | "bytes" => val,
        // 明确大写 B（Bytes/sec）：KB/s, MB/s, GB/s, KBps, MBps, GBps, KB, MB, GB
        "KB" | "KB/s" | "KBps" | "kB" | "kB/s" | "kBps" => val * 1_000.0,
        "MB" | "MB/s" | "MBps" => val * 1_000_000.0,
        "GB" | "GB/s" | "GBps" => val * 1_000_000_000.0,
        "KiB" | "KiB/s" | "KiBps" => val * 1_024.0,
        "MiB" | "MiB/s" | "MiBps" => val * 1_048_576.0,
        "GiB" | "GiB/s" | "GiBps" => val * 1_073_741_824.0,
        _ => match unit_lower.as_str() {
            "b/s" | "bps" | "bit" | "bits" | "bit/s" => val / 8.0,
            "k" | "kb" | "kbps" | "kbit" | "kbits" | "kbit/s" => val * 1_000.0 / 8.0,
            "m" | "mb" | "mbps" | "mbit" | "mbits" | "mbit/s" => val * 1_000_000.0 / 8.0,
            "g" | "gb" | "gbps" | "gbit" | "gbits" | "gbit/s" => val * 1_000_000_000.0 / 8.0,
            "kib/s" | "kib" => val * 1_024.0,
            "mib/s" | "mib" => val * 1_048_576.0,
            "gib/s" | "gib" => val * 1_073_741_824.0,
            _ => bail!(
                "无法识别的带宽单位 `{unit_raw}`（支持示例: `10Mbps`, `500kbps`, `2MB/s`, `512KiB/s`）"
            ),
        },
    };

    Ok((bytes_per_sec.round() as u64).max(1))
}

/// 人类可读带宽格式化（同时展示 Mbps 与 MB/s）。
pub fn format_bandwidth_bps(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        return "unlimited".to_string();
    }
    let mbps = (bytes_per_sec as f64 * 8.0) / 1_000_000.0;
    if bytes_per_sec >= 1_000_000 {
        format!("{:.2} Mbps ({:.2} MB/s)", mbps, bytes_per_sec as f64 / 1_000_000.0)
    } else {
        format!(
            "{:.1} kbps ({:.1} KB/s)",
            (bytes_per_sec as f64 * 8.0) / 1_000.0,
            bytes_per_sec as f64 / 1_000.0
        )
    }
}

// ───────────────────── 双维度无锁热更新限速器（PPS + 上行线速带宽） ─────────────────────

/// 同时支持**每秒发包数（PPS）**与**上行物理线速字节（Bytes/s）**的无锁平滑限速器。
///
/// 采用 Q48.16 定点数精度计算每字节纳秒耗时，支持从 1 KB/s 到 100 Gbps 零截断误差，
/// 且支持运行期间通过原子存储实现 **0 锁、毫秒级即时热更新**。
pub struct DualRateLimiter {
    start: Instant,
    max_pps: AtomicU64,
    pps_interval_ns: AtomicU64,
    pps_next_ns: AtomicU64,

    max_up_bps: AtomicU64,
    /// `(1_000_000_000 << 16) / bytes_per_sec`（Q48.16 定点纳秒/字节）
    bw_ns_per_byte_fp16: AtomicU64,
    bw_next_ns: AtomicU64,

    /// 自适应调节器给出的动态每秒包数上限（`0` = 不限制）
    dyn_pps: AtomicU64,
    dyn_pps_interval_ns: AtomicU64,
    /// 自适应调节器给出的动态上行带宽上限 Bytes/sec（`0` = 不限制）
    dyn_up_bps: AtomicU64,
    dyn_bw_ns_per_byte_fp16: AtomicU64,
}

impl DualRateLimiter {
    pub fn new(max_pps: u64, max_up_bytes_per_sec: u64) -> Self {
        let limiter = Self {
            start: Instant::now(),
            max_pps: AtomicU64::new(0),
            pps_interval_ns: AtomicU64::new(0),
            pps_next_ns: AtomicU64::new(0),
            max_up_bps: AtomicU64::new(0),
            bw_ns_per_byte_fp16: AtomicU64::new(0),
            bw_next_ns: AtomicU64::new(0),
            dyn_pps: AtomicU64::new(0),
            dyn_pps_interval_ns: AtomicU64::new(0),
            dyn_up_bps: AtomicU64::new(0),
            dyn_bw_ns_per_byte_fp16: AtomicU64::new(0),
        };
        limiter.set_max_pps(max_pps);
        limiter.set_max_up_bps(max_up_bytes_per_sec);
        limiter
    }

    #[inline]
    pub fn max_pps(&self) -> u64 {
        self.max_pps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn max_up_bps(&self) -> u64 {
        self.max_up_bps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn dyn_pps(&self) -> u64 {
        self.dyn_pps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn dyn_up_bps(&self) -> u64 {
        self.dyn_up_bps.load(Ordering::Relaxed)
    }

    /// 当前**实际生效**的每秒包数上限 = min(用户 `--rate` 上限, 自适应调节器给出的动态上限)。
    /// 两者任一为 `0` 表示该维度不设上限。
    #[inline]
    pub fn effective_pps(&self) -> u64 {
        let user = self.max_pps.load(Ordering::Relaxed);
        let dynv = self.dyn_pps.load(Ordering::Relaxed);
        match (user, dynv) {
            (0, 0) => 0,
            (0, d) => d,
            (u, 0) => u,
            (u, d) => u.min(d),
        }
    }

    /// 当前**实际生效**的上行带宽上限（Bytes/sec）= min(用户 `-b` 上限, 自适应调节器动态上限)。
    #[inline]
    pub fn effective_up_bps(&self) -> u64 {
        let user = self.max_up_bps.load(Ordering::Relaxed);
        let dynv = self.dyn_up_bps.load(Ordering::Relaxed);
        match (user, dynv) {
            (0, 0) => 0,
            (0, d) => d,
            (u, 0) => u,
            (u, d) => u.min(d),
        }
    }

    /// 取更严格的包间隔纳秒数（`0` = 无限制）。
    #[inline]
    fn effective_pps_interval_ns(&self) -> u64 {
        let user = self.pps_interval_ns.load(Ordering::Relaxed);
        let dynv = self.dyn_pps_interval_ns.load(Ordering::Relaxed);
        match (user, dynv) {
            (0, 0) => 0,
            (0, d) => d,
            (u, 0) => u,
            (u, d) => u.max(d),
        }
    }

    /// 取更严格的每字节纳秒数 Q48.16（`0` = 无限制）。
    #[inline]
    fn effective_bw_fp16(&self) -> u64 {
        let user = self.bw_ns_per_byte_fp16.load(Ordering::Relaxed);
        let dynv = self.dyn_bw_ns_per_byte_fp16.load(Ordering::Relaxed);
        match (user, dynv) {
            (0, 0) => 0,
            (0, d) => d,
            (u, 0) => u,
            (u, d) => u.max(d),
        }
    }

    /// 运行时动态调整每秒最大包数（`0` = 不限速），立即生效。
    pub fn set_max_pps(&self, pps: u64) {
        self.max_pps.store(pps, Ordering::Relaxed);
        let interval = 1_000_000_000u64
            .checked_div(pps)
            .map(|v| v.max(1))
            .unwrap_or(0);
        self.pps_interval_ns.store(interval, Ordering::Relaxed);
        let now_ns = self.start.elapsed().as_nanos() as u64;
        self.pps_next_ns.store(now_ns, Ordering::Relaxed);
    }

    /// 运行时动态调整上行最大带宽字节/秒（`0` = 不限速），立即生效。
    pub fn set_max_up_bps(&self, bytes_per_sec: u64) {
        self.max_up_bps.store(bytes_per_sec, Ordering::Relaxed);
        let fp16 = ((1_000_000_000u128) << 16)
            .checked_div(bytes_per_sec as u128)
            .map(|v| (v as u64).max(1))
            .unwrap_or(0);
        self.bw_ns_per_byte_fp16.store(fp16, Ordering::Relaxed);
        let now_ns = self.start.elapsed().as_nanos() as u64;
        self.bw_next_ns.store(now_ns, Ordering::Relaxed);
    }

    /// 由自适应调节器设置**动态上限**（始终只能把实际速率压到用户 `--rate`/`-b` 上限之下）。
    /// `pps` / `bytes_per_sec` 传 `0` 表示撤销该维度的动态限制。
    pub fn set_dynamic_limits(&self, pps: u64, bytes_per_sec: u64) {
        self.dyn_pps.store(pps, Ordering::Relaxed);
        let interval = 1_000_000_000u64
            .checked_div(pps)
            .map(|v| v.max(1))
            .unwrap_or(0);
        self.dyn_pps_interval_ns.store(interval, Ordering::Relaxed);

        self.dyn_up_bps.store(bytes_per_sec, Ordering::Relaxed);
        let fp16 = ((1_000_000_000u128) << 16)
            .checked_div(bytes_per_sec as u128)
            .map(|v| (v as u64).max(1))
            .unwrap_or(0);
        self.dyn_bw_ns_per_byte_fp16.store(fp16, Ordering::Relaxed);

        // 重置发包游标：避免上一档位累积的「未来债务」在调节器升档后造成长时间停顿，
        // 使速率调整立即生效。
        let now_ns = self.start.elapsed().as_nanos() as u64;
        self.pps_next_ns.store(now_ns, Ordering::Relaxed);
        self.bw_next_ns.store(now_ns, Ordering::Relaxed);
    }

    /// 根据当前**实际生效**的双限速档位，自适应建议每次批量取包的上限
    /// （低速时平滑单包发送，高速时跑满 64 包批量系统调用）。
    #[inline]
    pub fn suggested_batch_cap(&self, hard_cap: usize) -> usize {
        let mut cap = hard_cap;
        let pps = self.effective_pps();
        if pps > 0 {
            // 控制单批时间跨度在 ~10ms 以内，杜绝低速下首帧突发 64 包
            let pps_cap = ((pps / 100) as usize).clamp(1, hard_cap);
            cap = cap.min(pps_cap);
        }
        let bps = self.effective_up_bps();
        if bps > 0 {
            // 假设单包平均 ~90B 线速帧长，限制 10ms 突发字节
            let bw_cap = ((bps / 9_000) as usize).clamp(1, hard_cap);
            cap = cap.min(bw_cap);
        }
        cap.max(1)
    }

    /// 发包前检查是否需要等待（同时比对 PPS 游标与上行带宽游标，取更严格者；小于 1ms 自动合并跳过睡眠）。
    #[inline]
    pub fn check_wait(&self) -> Duration {
        let pps_iv = self.effective_pps_interval_ns();
        let bw_fp = self.effective_bw_fp16();
        if pps_iv == 0 && bw_fp == 0 {
            return Duration::ZERO;
        }

        let now_ns = self.start.elapsed().as_nanos() as u64;
        let pps_wait = if pps_iv > 0 {
            self.pps_next_ns
                .load(Ordering::Relaxed)
                .saturating_sub(now_ns)
        } else {
            0
        };
        let bw_wait = if bw_fp > 0 {
            self.bw_next_ns
                .load(Ordering::Relaxed)
                .saturating_sub(now_ns)
        } else {
            0
        };

        let wait_ns = pps_wait.max(bw_wait);
        if wait_ns < 1_000_000 {
            Duration::ZERO
        } else {
            Duration::from_nanos(wait_ns)
        }
    }

    /// 按实际成功发出的包数与物理线速字节数扣减双限速配额。
    #[inline]
    pub fn commit_sent(&self, sent_pkts: u64, sent_wire_bytes: u64) {
        if sent_pkts == 0 {
            return;
        }
        let now_ns = self.start.elapsed().as_nanos() as u64;

        let pps_iv = self.effective_pps_interval_ns();
        if pps_iv > 0 {
            let cost_ns = pps_iv.saturating_mul(sent_pkts);
            let mut cur = self.pps_next_ns.load(Ordering::Relaxed);
            loop {
                // 允许最多 5ms 的平滑窗口下界，防止长时间空闲后突然积攒巨额突发配额
                let floor = now_ns.saturating_sub(5_000_000);
                let base = cur.max(floor);
                let next = base.saturating_add(cost_ns);
                match self.pps_next_ns.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }

        let bw_fp = self.effective_bw_fp16();
        if bw_fp > 0 && sent_wire_bytes > 0 {
            let cost_ns = (((sent_wire_bytes as u128) * (bw_fp as u128)) >> 16) as u64;
            let mut cur = self.bw_next_ns.load(Ordering::Relaxed);
            loop {
                let floor = now_ns.saturating_sub(5_000_000);
                let base = cur.max(floor);
                let next = base.saturating_add(cost_ns);
                match self.bw_next_ns.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }
}

// ───────────────────── 运行时共享动态控制句柄 ─────────────────────

/// 全局原子监控指标（供进度条与 `/status` 控制接口读取）。
#[derive(Default)]
pub struct SharedMetrics {
    pub queries_completed: AtomicU64,
    pub wire_tx_pkts: AtomicU64,
    pub wire_tx_bytes: AtomicU64,
    pub wire_rx_pkts: AtomicU64,
    pub rtt_sum_us: AtomicU64,
    pub rtt_samples: AtomicU64,
    /// 纯网络超时次数（仅统计等待超时，不含解析器 SERVFAIL/REFUSED 触发的重试）
    pub timeouts: AtomicU64,
    /// 解析器侧限流/拒绝信号：收到 SERVFAIL / REFUSED / NOTIMP 等非终态错误响应的次数
    pub rate_limited_responses: AtomicU64,
    /// 内核发送队列满（ENOBUFS / EAGAIN / WouldBlock）的次数
    pub send_congested: AtomicU64,
    pub noerror: AtomicU64,
    pub nxdomain: AtomicU64,
    pub retries: AtomicU64,
    pub failed: AtomicU64,
    pub tcp_fallbacks: AtomicU64,
    pub wildcard_dropped: AtomicU64,
    pub hits_emitted: AtomicU64,
    pub total_domains_scheduled: AtomicU64,
    pub total_queries_scheduled: AtomicU64,
    pub known_targets: AtomicUsize,
    pub known_words: AtomicUsize,
}

/// 跨线程共享的运行时控制状态。
pub struct LiveRuntime {
    pub start_time: Instant,
    pub limiter: DualRateLimiter,
    pub paused: AtomicBool,
    pub keep_alive: AtomicBool,
    pub stop_flag: Arc<AtomicBool>,
    pub target_concurrency: AtomicUsize,
    /// 每当 `resolvers` 或 `qtypes` 动态变更时递增版本号，工作线程每 250ms 零锁检查一次
    pub config_version: AtomicU64,
    pub resolvers: RwLock<Vec<SocketAddr>>,
    pub qtypes: RwLock<Vec<u16>>,
    pub use_ipv6: bool,
    /// 自适应调节器实时状态（由调节线程写入，`/status` 零锁读取；`None` 表示已关闭智能调节）
    pub governor: RwLock<Option<Arc<crate::scan::governor::GovernorShared>>>,
    pub metrics: Arc<SharedMetrics>,
}

impl LiveRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_pps: u64,
        max_up_bps: u64,
        concurrency: usize,
        keep_alive: bool,
        resolvers: Vec<SocketAddr>,
        qtypes: Vec<u16>,
        use_ipv6: bool,
        stop_flag: Arc<AtomicBool>,
        metrics: Arc<SharedMetrics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            start_time: Instant::now(),
            limiter: DualRateLimiter::new(max_pps, max_up_bps),
            paused: AtomicBool::new(false),
            keep_alive: AtomicBool::new(keep_alive),
            stop_flag,
            target_concurrency: AtomicUsize::new(concurrency.max(16)),
            config_version: AtomicU64::new(1),
            resolvers: RwLock::new(resolvers),
            qtypes: RwLock::new(qtypes),
            use_ipv6,
            governor: RwLock::new(None),
            metrics,
        })
    }
}

// ───────────────────── 动态控制指令与 HTTP API 协议结构 ─────────────────────

#[derive(Debug)]
pub enum ControlCommand {
    AddTargets {
        items: Vec<String>,
        files: Vec<String>,
        reply: Sender<Result<MutationAck, String>>,
    },
    AddWords {
        items: Vec<String>,
        files: Vec<String>,
        backfill: bool,
        reply: Sender<Result<MutationAck, String>>,
    },
    AddResolvers {
        items: Vec<String>,
        files: Vec<String>,
        scrub: bool,
        reply: Sender<Result<MutationAck, String>>,
    },
    AddTypes {
        types: Vec<String>,
        backfill: bool,
        reply: Sender<Result<MutationAck, String>>,
    },
    WatchFile {
        path: String,
        role: WatchRole,
        reply: Sender<Result<MutationAck, String>>,
    },
    ShutdownFeeder,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WatchRole {
    #[default]
    Targets,
    Words,
    Resolvers,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AddItemsReq {
    #[serde(default)]
    pub items: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default = "default_true")]
    pub backfill: bool,
    #[serde(default = "default_true")]
    pub scrub: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AddTypesReq {
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default = "default_true")]
    pub backfill: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatchFileReq {
    pub path: String,
    pub role: WatchRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TuneReq {
    /// 支持字符串（如 `"50k"`）或数字字符串，None 表示保持不变
    pub rate: Option<String>,
    /// 支持字符串（如 `"20Mbps"`、`"2MB/s"`），None 表示保持不变
    pub up_rate: Option<String>,
    pub concurrency: Option<usize>,
    pub keep_alive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationAck {
    pub ok: bool,
    pub added: usize,
    pub scheduled_domains: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStatusResp {
    pub control_addr: String,
    pub paused: bool,
    pub keep_alive: bool,
    pub elapsed_secs: f64,
    pub max_pps: u64,
    pub max_up_bps: u64,
    pub max_up_human: String,
    pub concurrency: usize,
    pub active_qtypes: Vec<String>,
    pub resolver_count: usize,
    pub known_targets: usize,
    pub known_words: usize,
    pub scheduled_domains: u64,
    pub queries_completed: u64,
    pub hits_emitted: u64,
    pub wildcard_dropped: u64,
    pub wire_tx_pkts: u64,
    pub wire_tx_bytes: u64,
    pub wire_rx_pkts: u64,
    pub avg_qps: u64,
    pub avg_up_mbps: f64,
    pub avg_rtt_ms: f64,
    pub all_resolvers_loopback: bool,
    /// 用户 `--rate` 上限（0 = 未设）
    pub ceiling_pps: u64,
    /// 用户 `-b` 上限 Bytes/sec（0 = 未设）
    pub ceiling_up_bps: u64,
    /// 当前实际生效的速率上限 = min(用户上限, 自适应调节器动态上限)
    pub effective_pps: u64,
    pub effective_up_bps: u64,
    pub effective_up_human: String,
    /// 自适应调节器实时状态
    pub governor: Option<crate::scan::governor::GovernorSnapshot>,
}

fn default_true() -> bool {
    true
}

// ───────────────────── 增量正交调度器 + 文件尾部热监听器 ─────────────────────

struct WatchedFile {
    path: PathBuf,
    role: WatchRole,
    offset: u64,
}

/// 长时动态目标/字典协调器：
/// - 负责加载初始目标与字典；
/// - 实时接收 `ControlCommand` 并计算正交增量（`ΔTargets × AllWords`、`AllTargets × ΔWords`、`AllDomains × ΔTypes`）；
/// - 周期轮询 `--watch-files` 监听的文件尾部追加行（严格按完整 `\n` 行截断，杜绝读到半行域名）。
pub fn run_dynamic_feeder(
    init_cfg: TargetGenConfig,
    watch_initial_files: bool,
    initial_resolver_files: Vec<String>,
    runtime: Arc<LiveRuntime>,
    cmd_rx: Receiver<ControlCommand>,
    task_tx: Sender<Vec<DomainItem>>,
) -> Result<u64> {
    let mut known_targets: Vec<TargetPattern> = Vec::new();
    let mut seen_targets: FxHashSet<String> = FxHashSet::default();
    let mut words = CompactWordlist::default();
    let mut seen_words: FxHashSet<String> = FxHashSet::default();
    let mut watched_files: Vec<WatchedFile> = Vec::new();

    let mut out_batch: Vec<DomainItem> = Vec::with_capacity(TASK_BATCH_SIZE);
    let mut total_emitted = 0u64;

    // 闭包：向工作线程推送单条 DomainItem
    let push_domain = |mut item: DomainItem,
                       batch: &mut Vec<DomainItem>,
                       emitted: &mut u64|
     -> bool {
        if runtime.stop_flag.load(Ordering::Relaxed) {
            return false;
        }
        if init_cfg.only_ptr {
            item.domain = maybe_ip_to_arpa(&item.domain, true);
        }
        let item_qcount = item
            .override_qtypes
            .as_ref()
            .map(|v| v.len())
            .unwrap_or_else(|| runtime.qtypes.read().len().max(1)) as u64;
        batch.push(item);
        *emitted += 1;
        runtime
            .metrics
            .total_domains_scheduled
            .store(*emitted, Ordering::Relaxed);
        runtime
            .metrics
            .total_queries_scheduled
            .fetch_add(item_qcount, Ordering::Relaxed);
        if batch.len() >= TASK_BATCH_SIZE {
            let full = core::mem::replace(batch, Vec::with_capacity(TASK_BATCH_SIZE));
            if task_tx.send(full).is_err() {
                return false;
            }
        }
        true
    };

    let flush_batch = |batch: &mut Vec<DomainItem>| {
        if !batch.is_empty() {
            let rem = core::mem::replace(batch, Vec::with_capacity(TASK_BATCH_SIZE));
            let _ = task_tx.send(rem);
        }
    };

    // 1. 加载初始字典（去重）
    if init_cfg.use_builtin_wordlist {
        for &w in crate::scan::input::BUILTIN_SUBDOMAIN_WORDS {
            if let Some(norm) = CompactWordlist::normalize_word(w)
                && seen_words.insert(norm.clone())
            {
                words.push_word_str(&norm);
            }
        }
    }
    for w in &init_cfg.inline_words {
        if let Some(norm) = CompactWordlist::normalize_word(w)
            && seen_words.insert(norm.clone())
        {
            words.push_word_str(&norm);
        }
    }
    for wpath in &init_cfg.wordlist_files {
        if wpath == "-" {
            let reader = BufReader::with_capacity(256 * 1024, std::io::stdin());
            for line in reader.lines() {
                let line = line?;
                if let Some(norm) = CompactWordlist::normalize_word(&line)
                    && seen_words.insert(norm.clone())
                {
                    words.push_word_str(&norm);
                }
            }
        } else {
            let mut f =
                File::open(wpath).with_context(|| format!("读取字典文件失败: `{wpath}`"))?;
            let mut reader = BufReader::with_capacity(512 * 1024, &mut f);
            let mut line = String::new();
            let mut offset = 0u64;
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    break;
                }
                offset += n as u64;
                if let Some(norm) = CompactWordlist::normalize_word(&line)
                    && seen_words.insert(norm.clone())
                {
                    words.push_word_str(&norm);
                }
            }
            if watch_initial_files {
                watched_files.push(WatchedFile {
                    path: PathBuf::from(wpath),
                    role: WatchRole::Words,
                    offset,
                });
            }
        }
    }
    runtime
        .metrics
        .known_words
        .store(words.len(), Ordering::Relaxed);

    // 注册初始 DNS 解析器文件的尾部热监听
    if watch_initial_files {
        for rpath in &initial_resolver_files {
            if rpath != "-" {
                let off = std::fs::metadata(rpath).map(|m| m.len()).unwrap_or(0);
                watched_files.push(WatchedFile {
                    path: PathBuf::from(rpath),
                    role: WatchRole::Resolvers,
                    offset: off,
                });
            }
        }
    }

    // 辅助函数：投递一批新增目标模板 `delta_targets`
    let emit_for_new_targets = |delta: &[TargetPattern],
                                words_ref: &CompactWordlist,
                                override_qt: Option<&SmallVec<[u16; 2]>>,
                                batch: &mut Vec<DomainItem>,
                                emitted: &mut u64|
     -> bool {
        if !words_ref.is_empty() {
            for pat in delta {
                if init_cfg.include_apex
                    && let Some(mut apex) = pat.apex_item()
                {
                    apex.override_qtypes = override_qt.cloned();
                    if !push_domain(apex, batch, emitted) {
                        return false;
                    }
                }
                for w in words_ref.iter() {
                    if let Some(mut item) = pat.expand_word(w) {
                        if init_cfg.include_apex && item.is_apex {
                            continue;
                        }
                        item.override_qtypes = override_qt.cloned();
                        if !push_domain(item, batch, emitted) {
                            return false;
                        }
                    }
                }
            }
        } else {
            for pat in delta {
                if pat.is_placeholder() {
                    // 尚无字典但推入了占位符模板：先保存在 known_targets，等后续 add-words 时自动展开！
                    continue;
                }
                if let Some(mut item) = pat.apex_item() {
                    item.is_apex = false;
                    if !init_cfg.tag_zone_for_plain_list {
                        item.base_zone = None;
                    } else {
                        item.base_zone =
                            Some(Arc::from(guess_registrable_zone(&item.domain)));
                    }
                    item.override_qtypes = override_qt.cloned();
                    if !push_domain(item, batch, emitted) {
                        return false;
                    }
                }
            }
        }
        true
    };

    // 2. 加载并投递初始目标（内联 + 文件 + stdin）
    let mut init_delta = Vec::new();
    for raw in &init_cfg.inline_targets {
        if let Some(pat) = TargetPattern::parse(raw)
            && seen_targets.insert(pat.canonical_key())
        {
            known_targets.push(pat.clone());
            init_delta.push(pat);
        }
    }
    if !emit_for_new_targets(&init_delta, &words, None, &mut out_batch, &mut total_emitted) {
        return Ok(total_emitted);
    }

    let mut target_sources = init_cfg.domain_files.clone();
    if init_cfg.read_stdin_targets && !target_sources.iter().any(|s| s == "-") {
        target_sources.push("-".to_string());
    }

    for src in &target_sources {
        if src == "-" {
            let reader = BufReader::with_capacity(512 * 1024, std::io::stdin());
            let mut chunk = Vec::with_capacity(256);
            for line in reader.lines() {
                let line = line?;
                if let Some(pat) = TargetPattern::parse(&line)
                    && seen_targets.insert(pat.canonical_key())
                {
                    known_targets.push(pat.clone());
                    chunk.push(pat);
                    if chunk.len() >= 256 {
                        if !emit_for_new_targets(
                            &chunk,
                            &words,
                            None,
                            &mut out_batch,
                            &mut total_emitted,
                        ) {
                            return Ok(total_emitted);
                        }
                        chunk.clear();
                    }
                }
            }
            if !chunk.is_empty()
                && !emit_for_new_targets(&chunk, &words, None, &mut out_batch, &mut total_emitted)
            {
                return Ok(total_emitted);
            }
        } else {
            let mut f =
                File::open(src).with_context(|| format!("读取目标列表文件失败: `{src}`"))?;
            let mut reader = BufReader::with_capacity(512 * 1024, &mut f);
            let mut line = String::new();
            let mut offset = 0u64;
            let mut chunk = Vec::with_capacity(256);
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    break;
                }
                offset += n as u64;
                if let Some(pat) = TargetPattern::parse(&line)
                    && seen_targets.insert(pat.canonical_key())
                {
                    known_targets.push(pat.clone());
                    chunk.push(pat);
                    if chunk.len() >= 256 {
                        if !emit_for_new_targets(
                            &chunk,
                            &words,
                            None,
                            &mut out_batch,
                            &mut total_emitted,
                        ) {
                            return Ok(total_emitted);
                        }
                        chunk.clear();
                    }
                }
            }
            if !chunk.is_empty()
                && !emit_for_new_targets(&chunk, &words, None, &mut out_batch, &mut total_emitted)
            {
                return Ok(total_emitted);
            }
            if watch_initial_files {
                watched_files.push(WatchedFile {
                    path: PathBuf::from(src),
                    role: WatchRole::Targets,
                    offset,
                });
            }
        }
    }

    runtime
        .metrics
        .known_targets
        .store(known_targets.len(), Ordering::Relaxed);
    flush_batch(&mut out_batch);

    // 3. 动态事件循环：当开启了 keep_alive、文件监听，或扫描尚未全部跑完时，持续响应动态指令！
    let mut last_watch_poll = Instant::now();
    loop {
        if runtime.stop_flag.load(Ordering::Relaxed) {
            break;
        }

        // 处理所有待办动态控制指令
        let cmd_opt = if runtime.keep_alive.load(Ordering::Relaxed) || !watched_files.is_empty() {
            cmd_rx.recv_timeout(Duration::from_millis(200)).ok()
        } else {
            // 未开启常驻待机时：若所有已排期查询都已经跑完，且控制通道无新指令，则自然关闭 feeder
            let expected_queries = runtime
                .metrics
                .total_queries_scheduled
                .load(Ordering::Relaxed);
            let done_queries = runtime.metrics.queries_completed.load(Ordering::Relaxed);
            if done_queries >= expected_queries && cmd_rx.is_empty() {
                break;
            }
            cmd_rx.recv_timeout(Duration::from_millis(100)).ok()
        };

        if let Some(cmd) = cmd_opt {
            match cmd {
                ControlCommand::ShutdownFeeder => break,

                ControlCommand::AddTargets {
                    items,
                    files,
                    reply,
                } => {
                    let before_emitted = total_emitted;
                    let mut raw_lines = items;
                    let mut file_err = None;
                    for fp in &files {
                        match std::fs::read_to_string(fp) {
                            Ok(txt) => {
                                raw_lines.extend(txt.lines().map(|s| s.to_string()));
                            }
                            Err(e) => {
                                file_err = Some(format!("读取目标文件 `{fp}` 失败: {e}"));
                                break;
                            }
                        }
                    }
                    if let Some(err) = file_err {
                        let _ = reply.send(Err(err));
                        continue;
                    }

                    let mut delta = Vec::new();
                    for raw in &raw_lines {
                        if let Some(pat) = TargetPattern::parse(raw)
                            && seen_targets.insert(pat.canonical_key())
                        {
                            known_targets.push(pat.clone());
                            delta.push(pat);
                        }
                    }
                    runtime
                        .metrics
                        .known_targets
                        .store(known_targets.len(), Ordering::Relaxed);

                    let added = delta.len();
                    let _ = emit_for_new_targets(
                        &delta,
                        &words,
                        None,
                        &mut out_batch,
                        &mut total_emitted,
                    );
                    flush_batch(&mut out_batch);
                    let newly_scheduled = total_emitted - before_emitted;
                    let _ = reply.send(Ok(MutationAck {
                        ok: true,
                        added,
                        scheduled_domains: newly_scheduled,
                        message: format!(
                            "已动态新增 {added} 个目标（生成 {newly_scheduled} 条待扫域名）"
                        ),
                    }));
                }

                ControlCommand::AddWords {
                    items,
                    files,
                    backfill,
                    reply,
                } => {
                    let before_emitted = total_emitted;
                    let was_empty = words.is_empty();
                    let start_word_idx = words.len();

                    let mut raw_words = items;
                    let mut file_err = None;
                    for fp in &files {
                        match std::fs::read_to_string(fp) {
                            Ok(txt) => raw_words.extend(txt.lines().map(|s| s.to_string())),
                            Err(e) => {
                                file_err = Some(format!("读取字典文件 `{fp}` 失败: {e}"));
                                break;
                            }
                        }
                    }
                    if let Some(err) = file_err {
                        let _ = reply.send(Err(err));
                        continue;
                    }

                    let mut added = 0usize;
                    for raw in &raw_words {
                        if let Some(norm) = CompactWordlist::normalize_word(raw)
                            && seen_words.insert(norm.clone())
                        {
                            words.push_word_str(&norm);
                            added += 1;
                        }
                    }
                    runtime
                        .metrics
                        .known_words
                        .store(words.len(), Ordering::Relaxed);

                    // 正交增量补扫：对全部已知目标补扫新增词条 `known_targets × ΔWords`！
                    if added > 0 && backfill && !known_targets.is_empty() {
                        for pat in &known_targets {
                            // 若此前无字典且该目标是占位符模板且开启了 include_apex，顺带补发一次 apex
                            if was_empty
                                && pat.is_placeholder()
                                && init_cfg.include_apex
                                && let Some(apex) = pat.apex_item()
                            {
                                let _ = push_domain(apex, &mut out_batch, &mut total_emitted);
                            }
                            for w in words.iter_from(start_word_idx) {
                                if let Some(item) = pat.expand_word(w) {
                                    if init_cfg.include_apex && item.is_apex && !was_empty {
                                        continue;
                                    }
                                    if !push_domain(item, &mut out_batch, &mut total_emitted) {
                                        break;
                                    }
                                }
                            }
                        }
                        flush_batch(&mut out_batch);
                    }

                    let newly_scheduled = total_emitted - before_emitted;
                    let _ = reply.send(Ok(MutationAck {
                        ok: true,
                        added,
                        scheduled_domains: newly_scheduled,
                        message: format!(
                            "已动态新增 {added} 个字典词条（正交补扫 {newly_scheduled} 条子域名）"
                        ),
                    }));
                }

                ControlCommand::AddResolvers {
                    items,
                    files,
                    scrub,
                    reply,
                } => {
                    match load_resolvers(
                        &files,
                        &items,
                        None,
                        !runtime.use_ipv6,
                        runtime.use_ipv6,
                    ) {
                        Ok((mut cands, _)) => {
                            if scrub && cands.len() > 8 {
                                cands = scrub_public_resolvers(
                                    &cands,
                                    runtime.use_ipv6,
                                    Duration::from_millis(1000),
                                );
                            }
                            let mut guard = runtime.resolvers.write();
                            let existing: FxHashSet<SocketAddr> =
                                guard.iter().copied().collect();
                            let mut added = 0usize;
                            for sa in cands {
                                if !existing.contains(&sa) {
                                    guard.push(sa);
                                    added += 1;
                                }
                            }
                            let total_now = guard.len();
                            drop(guard);
                            if added > 0 {
                                runtime.config_version.fetch_add(1, Ordering::Release);
                            }
                            let _ = reply.send(Ok(MutationAck {
                                ok: true,
                                added,
                                scheduled_domains: 0,
                                message: format!(
                                    "已动态新增 {added} 个 DNS 服务器（当前池总计 {total_now} 个）"
                                ),
                            }));
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e.to_string()));
                        }
                    }
                }

                ControlCommand::AddTypes {
                    types,
                    backfill,
                    reply,
                } => {
                    match crate::scan::parse_qtypes(&types, &[]) {
                        Ok(parsed_types) => {
                            let mut delta_qt: SmallVec<[u16; 2]> = SmallVec::new();
                            {
                                let mut guard = runtime.qtypes.write();
                                for qt in parsed_types {
                                    if !guard.contains(&qt) {
                                        guard.push(qt);
                                        delta_qt.push(qt);
                                    }
                                }
                            }
                            let added = delta_qt.len();
                            let before_emitted = total_emitted;
                            if added > 0 {
                                runtime.config_version.fetch_add(1, Ordering::Release);
                                if backfill && !known_targets.is_empty() {
                                    let _ = emit_for_new_targets(
                                        &known_targets,
                                        &words,
                                        Some(&delta_qt),
                                        &mut out_batch,
                                        &mut total_emitted,
                                    );
                                    flush_batch(&mut out_batch);
                                }
                            }
                            let newly_scheduled = total_emitted - before_emitted;
                            let _ = reply.send(Ok(MutationAck {
                                ok: true,
                                added,
                                scheduled_domains: newly_scheduled,
                                message: format!(
                                    "已动态新增 {added} 种记录类型（补扫 {newly_scheduled} 条域名）"
                                ),
                            }));
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e.to_string()));
                        }
                    }
                }

                ControlCommand::WatchFile { path, role, reply } => {
                    let pb = PathBuf::from(&path);
                    if !pb.exists() {
                        let _ = reply.send(Err(format!("文件不存在: `{path}`")));
                        continue;
                    }
                    // 从文件头开始读取，自动对新条目增量加载并持续监听后续追加
                    watched_files.push(WatchedFile {
                        path: pb,
                        role,
                        offset: 0,
                    });
                    let _ = reply.send(Ok(MutationAck {
                        ok: true,
                        added: 1,
                        scheduled_domains: 0,
                        message: format!("已加入实时尾部监听: `{path}` ({role:?})"),
                    }));
                }
            }
        }

        // 周期轮询被监听的文件尾部追加（每 400ms 检查一次）
        if !watched_files.is_empty() && last_watch_poll.elapsed() >= Duration::from_millis(400) {
            last_watch_poll = Instant::now();
            for wf in &mut watched_files {
                let Ok(meta) = std::fs::metadata(&wf.path) else {
                    continue;
                };
                let cur_len = meta.len();
                if cur_len < wf.offset {
                    // 文件被重写/截断 → 从头增量去重读取
                    wf.offset = 0;
                }
                if cur_len == wf.offset {
                    continue;
                }

                let Ok(mut f) = File::open(&wf.path) else {
                    continue;
                };
                if f.seek(SeekFrom::Start(wf.offset)).is_err() {
                    continue;
                }
                let mut raw_bytes = Vec::with_capacity((cur_len - wf.offset).min(4 * 1024 * 1024) as usize);
                if f.read_to_end(&mut raw_bytes).is_err() || raw_bytes.is_empty() {
                    continue;
                }

                // 只消费到最后一个完整换行符 `\n` 为止，防止外部进程正在写半截行时被误读！
                let Some(last_nl) = raw_bytes.iter().rposition(|&b| b == b'\n') else {
                    // 如果文件末尾还没有换行符且距上次超过较久也不强读半行，等写方落盘 `\n`
                    continue;
                };
                let complete_slice = &raw_bytes[..=last_nl];
                wf.offset += complete_slice.len() as u64;
                let text = String::from_utf8_lossy(complete_slice);

                match wf.role {
                    WatchRole::Targets => {
                        let mut delta = Vec::new();
                        for line in text.lines() {
                            if let Some(pat) = TargetPattern::parse(line)
                                && seen_targets.insert(pat.canonical_key())
                            {
                                known_targets.push(pat.clone());
                                delta.push(pat);
                            }
                        }
                        if !delta.is_empty() {
                            runtime
                                .metrics
                                .known_targets
                                .store(known_targets.len(), Ordering::Relaxed);
                            let _ = emit_for_new_targets(
                                &delta,
                                &words,
                                None,
                                &mut out_batch,
                                &mut total_emitted,
                            );
                            flush_batch(&mut out_batch);
                        }
                    }
                    WatchRole::Words => {
                        let was_empty = words.is_empty();
                        let start_idx = words.len();
                        let mut added = 0usize;
                        for line in text.lines() {
                            if let Some(norm) = CompactWordlist::normalize_word(line)
                                && seen_words.insert(norm.clone())
                            {
                                words.push_word_str(&norm);
                                added += 1;
                            }
                        }
                        if added > 0 {
                            runtime
                                .metrics
                                .known_words
                                .store(words.len(), Ordering::Relaxed);
                            for pat in &known_targets {
                                if was_empty
                                    && pat.is_placeholder()
                                    && init_cfg.include_apex
                                    && let Some(apex) = pat.apex_item()
                                {
                                    let _ = push_domain(apex, &mut out_batch, &mut total_emitted);
                                }
                                for w in words.iter_from(start_idx) {
                                    if let Some(item) = pat.expand_word(w) {
                                        if init_cfg.include_apex && item.is_apex && !was_empty {
                                            continue;
                                        }
                                        if !push_domain(item, &mut out_batch, &mut total_emitted) {
                                            break;
                                        }
                                    }
                                }
                            }
                            flush_batch(&mut out_batch);
                        }
                    }
                    WatchRole::Resolvers => {
                        let mut guard = runtime.resolvers.write();
                        let existing: FxHashSet<SocketAddr> = guard.iter().copied().collect();
                        let mut added = 0usize;
                        for line in text.lines() {
                            if let Some(sa) = parse_resolver_addr(line, false)
                                && sa.is_ipv6() == runtime.use_ipv6
                                && !existing.contains(&sa)
                            {
                                guard.push(sa);
                                added += 1;
                            }
                        }
                        drop(guard);
                        if added > 0 {
                            runtime.config_version.fetch_add(1, Ordering::Release);
                        }
                    }
                }
            }
        }
    }

    flush_batch(&mut out_batch);
    Ok(total_emitted)
}

// ───────────────────── 跨平台轻量 HTTP 控制服务端 ─────────────────────

/// 默认控制地址缓存文件（便于另开终端免输 `--addr` 直接运行 `dns scan ctl ...`）。
pub fn default_control_addr_file() -> PathBuf {
    std::env::temp_dir().join("dns-scan-control.addr")
}

/// 启动后台本地 HTTP JSON 控制服务端，返回实际监听地址与命令通道接收端。
pub fn spawn_control_server(
    bind_spec: &str,
    runtime: Arc<LiveRuntime>,
) -> Result<(SocketAddr, Receiver<ControlCommand>)> {
    let listener = if bind_spec.is_empty() || bind_spec.eq_ignore_ascii_case("auto") {
        TcpListener::bind("127.0.0.1:9530")
            .or_else(|_| TcpListener::bind("127.0.0.1:0"))
            .context("无法绑定本地控制端口")?
    } else {
        let addr_str = if bind_spec.contains(':') {
            bind_spec.to_string()
        } else {
            format!("127.0.0.1:{bind_spec}")
        };
        TcpListener::bind(&addr_str)
            .with_context(|| format!("无法绑定控制地址 `{addr_str}`"))?
    };

    let bound_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    // 记录当前活跃控制端口到临时文件
    let _ = std::fs::write(default_control_addr_file(), bound_addr.to_string());

    let (cmd_tx, cmd_rx) = unbounded::<ControlCommand>();
    let addr_string = bound_addr.to_string();

    std::thread::Builder::new()
        .name("dns-scan-ctl-http".into())
        .spawn(move || {
            while !runtime.stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        handle_http_conn(&mut stream, &addr_string, &runtime, &cmd_tx);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })?;

    Ok((bound_addr, cmd_rx))
}

fn handle_http_conn(
    stream: &mut TcpStream,
    control_addr: &str,
    runtime: &Arc<LiveRuntime>,
    cmd_tx: &Sender<ControlCommand>,
) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1];

    let mut content_len = 0usize;
    loop {
        let mut hdr = String::new();
        if reader.read_line(&mut hdr).is_err() || hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
            break;
        }
        if let Some((k, v)) = hdr.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }

    let mut body = vec![0u8; content_len.min(32 * 1024 * 1024)];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": "incomplete body"}));
        return;
    }

    match (method, path) {
        ("GET", "/status") | ("GET", "/") => {
            let elapsed = runtime.start_time.elapsed().as_secs_f64().max(0.001);
            let done = runtime.metrics.queries_completed.load(Ordering::Relaxed);
            let tx_bytes = runtime.metrics.wire_tx_bytes.load(Ordering::Relaxed);
            let active_qtypes: Vec<String> = runtime
                .qtypes
                .read()
                .iter()
                .map(|&qt| qtype_to_str(qt))
                .collect();
            let max_up_bps = runtime.limiter.max_up_bps();
            let rtt_samples = runtime.metrics.rtt_samples.load(Ordering::Relaxed);
            let avg_rtt_ms = if rtt_samples == 0 {
                0.0
            } else {
                (runtime.metrics.rtt_sum_us.load(Ordering::Relaxed) as f64
                    / rtt_samples as f64)
                    / 1000.0
            };
            let resp = LiveStatusResp {
                control_addr: control_addr.to_string(),
                paused: runtime.paused.load(Ordering::Relaxed),
                keep_alive: runtime.keep_alive.load(Ordering::Relaxed),
                elapsed_secs: elapsed,
                max_pps: runtime.limiter.max_pps(),
                max_up_bps,
                max_up_human: format_bandwidth_bps(max_up_bps),
                concurrency: runtime.target_concurrency.load(Ordering::Relaxed),
                active_qtypes,
                resolver_count: runtime.resolvers.read().len(),
                known_targets: runtime.metrics.known_targets.load(Ordering::Relaxed),
                known_words: runtime.metrics.known_words.load(Ordering::Relaxed),
                scheduled_domains: runtime
                    .metrics
                    .total_domains_scheduled
                    .load(Ordering::Relaxed),
                queries_completed: done,
                hits_emitted: runtime.metrics.hits_emitted.load(Ordering::Relaxed),
                wildcard_dropped: runtime.metrics.wildcard_dropped.load(Ordering::Relaxed),
                wire_tx_pkts: runtime.metrics.wire_tx_pkts.load(Ordering::Relaxed),
                wire_tx_bytes: tx_bytes,
                wire_rx_pkts: runtime.metrics.wire_rx_pkts.load(Ordering::Relaxed),
                avg_qps: (done as f64 / elapsed) as u64,
                avg_up_mbps: (tx_bytes as f64 * 8.0) / elapsed / 1_000_000.0,
                avg_rtt_ms,
                all_resolvers_loopback: runtime
                    .resolvers
                    .read()
                    .iter()
                    .all(|a| a.ip().is_loopback()),
                ceiling_pps: runtime.limiter.max_pps(),
                ceiling_up_bps: runtime.limiter.max_up_bps(),
                effective_pps: runtime.limiter.effective_pps(),
                effective_up_bps: runtime.limiter.effective_up_bps(),
                effective_up_human: format_bandwidth_bps(runtime.limiter.effective_up_bps()),
                governor: runtime
                    .governor
                    .read()
                    .as_ref()
                    .map(|g| g.snapshot(runtime, true)),
            };
            write_json_resp(stream, 200, &resp);
        }

        ("POST", "/tune") => {
            let req: TuneReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                    return;
                }
            };
            let mut changes = Vec::new();
            if let Some(r_str) = &req.rate {
                match crate::scan::parse_rate_pps(r_str) {
                    Ok(pps) => {
                        runtime.limiter.set_max_pps(pps);
                        changes.push(format!("rate={pps} pps"));
                    }
                    Err(e) => {
                        write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                        return;
                    }
                }
            }
            if let Some(bw_str) = &req.up_rate {
                match parse_bandwidth_bytes_per_sec(bw_str) {
                    Ok(bps) => {
                        runtime.limiter.set_max_up_bps(bps);
                        changes.push(format!("up_rate={}", format_bandwidth_bps(bps)));
                    }
                    Err(e) => {
                        write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                        return;
                    }
                }
            }
            if let Some(conc) = req.concurrency {
                let clamped = conc.max(16);
                runtime.target_concurrency.store(clamped, Ordering::Relaxed);
                changes.push(format!("concurrency={clamped}"));
            }
            if let Some(ka) = req.keep_alive {
                runtime.keep_alive.store(ka, Ordering::Relaxed);
                changes.push(format!("keep_alive={ka}"));
            }
            write_json_resp(
                stream,
                200,
                &MutationAck {
                    ok: true,
                    added: changes.len(),
                    scheduled_domains: 0,
                    message: format!("动态参数已生效: {}", changes.join(", ")),
                },
            );
        }

        ("POST", "/pause") => {
            runtime.paused.store(true, Ordering::Relaxed);
            write_json_resp(
                stream,
                200,
                &MutationAck {
                    ok: true,
                    added: 0,
                    scheduled_domains: 0,
                    message: "扫描发包已暂停（在途响应仍正常接收）".into(),
                },
            );
        }

        ("POST", "/resume") => {
            runtime.paused.store(false, Ordering::Relaxed);
            write_json_resp(
                stream,
                200,
                &MutationAck {
                    ok: true,
                    added: 0,
                    scheduled_domains: 0,
                    message: "扫描已恢复全速运行".into(),
                },
            );
        }

        ("POST", "/stop") => {
            runtime.keep_alive.store(false, Ordering::Relaxed);
            runtime.paused.store(false, Ordering::Relaxed);
            let _ = cmd_tx.send(ControlCommand::ShutdownFeeder);
            write_json_resp(
                stream,
                200,
                &MutationAck {
                    ok: true,
                    added: 0,
                    scheduled_domains: 0,
                    message: "已通知排空在途队列并优雅退出".into(),
                },
            );
        }

        ("POST", "/add-targets") => {
            let req: AddItemsReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                    return;
                }
            };
            let (rtx, rrx) = unbounded();
            if cmd_tx
                .send(ControlCommand::AddTargets {
                    items: req.items,
                    files: req.files,
                    reply: rtx,
                })
                .is_err()
            {
                write_json_resp(stream, 409, &serde_json::json!({"ok": false, "error": "scanner feeder already finished (use --keep-alive to keep accepting tasks)"}));
                return;
            }
            forward_cmd_reply(stream, rrx);
        }

        ("POST", "/add-words") => {
            let req: AddItemsReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                    return;
                }
            };
            let (rtx, rrx) = unbounded();
            if cmd_tx
                .send(ControlCommand::AddWords {
                    items: req.items,
                    files: req.files,
                    backfill: req.backfill,
                    reply: rtx,
                })
                .is_err()
            {
                write_json_resp(stream, 409, &serde_json::json!({"ok": false, "error": "scanner feeder already finished (use --keep-alive to keep accepting tasks)"}));
                return;
            }
            forward_cmd_reply(stream, rrx);
        }

        ("POST", "/add-resolvers") => {
            let req: AddItemsReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                    return;
                }
            };
            let (rtx, rrx) = unbounded();
            if cmd_tx
                .send(ControlCommand::AddResolvers {
                    items: req.items,
                    files: req.files,
                    scrub: req.scrub,
                    reply: rtx,
                })
                .is_err()
            {
                write_json_resp(stream, 409, &serde_json::json!({"ok": false, "error": "scanner feeder already finished"}));
                return;
            }
            forward_cmd_reply(stream, rrx);
        }

        ("POST", "/add-types") => {
            let req: AddTypesReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                    return;
                }
            };
            let (rtx, rrx) = unbounded();
            if cmd_tx
                .send(ControlCommand::AddTypes {
                    types: req.types,
                    backfill: req.backfill,
                    reply: rtx,
                })
                .is_err()
            {
                write_json_resp(stream, 409, &serde_json::json!({"ok": false, "error": "scanner feeder already finished"}));
                return;
            }
            forward_cmd_reply(stream, rrx);
        }

        ("POST", "/watch-file") => {
            let req: WatchFileReq = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": e.to_string()}));
                    return;
                }
            };
            let (rtx, rrx) = unbounded();
            if cmd_tx
                .send(ControlCommand::WatchFile {
                    path: req.path,
                    role: req.role,
                    reply: rtx,
                })
                .is_err()
            {
                write_json_resp(stream, 409, &serde_json::json!({"ok": false, "error": "scanner feeder already finished"}));
                return;
            }
            forward_cmd_reply(stream, rrx);
        }

        _ => {
            write_json_resp(stream, 404, &serde_json::json!({"ok": false, "error": "unknown endpoint"}));
        }
    }
}

fn forward_cmd_reply(stream: &mut TcpStream, rrx: Receiver<Result<MutationAck, String>>) {
    match rrx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(ack)) => write_json_resp(stream, 200, &ack),
        Ok(Err(err)) => write_json_resp(stream, 400, &serde_json::json!({"ok": false, "error": err})),
        Err(_) => write_json_resp(stream, 504, &serde_json::json!({"ok": false, "error": "command timeout"})),
    }
}

fn write_json_resp<T: Serialize>(stream: &mut TcpStream, status: u16, payload: &T) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

// ───────────────────── `dns scan ctl` 命令行控制客户端 ─────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "dns scan ctl",
    about = "向运行中的 `dns scan` 任务实时追加目标/字典/DNS，或动态调整速率/带宽/并发"
)]
pub struct ScanCtlCli {
    /// 控制服务地址（省略时自动读取最近启动的实例地址或 127.0.0.1:9530）
    #[arg(short = 'a', long = "addr", global = true)]
    pub addr: Option<String>,

    #[command(subcommand)]
    pub action: ScanCtlAction,
}

#[derive(Subcommand, Debug)]
pub enum ScanCtlAction {
    /// 查看当前扫描进度、实时 QPS、上行带宽与队列状态
    Status,

    /// 动态追加扫描目标或 `{}`/`FUZZ` 模板（自动与现有全量字典交叉展开）
    AddTargets {
        /// 直接传入的目标域名或占位符模板
        targets: Vec<String>,
        /// 从文件批量读取新增目标（可多次指定）
        #[arg(short = 'f', long = "file")]
        files: Vec<String>,
    },

    /// 动态追加子域名字典词条（默认自动对已扫过的历史目标也正交补扫）
    AddWords {
        /// 直接传入的新字典前缀词条
        words: Vec<String>,
        /// 从文件批量读取新词条（可多次指定）
        #[arg(short = 'f', long = "file")]
        files: Vec<String>,
        /// 仅对后续新增目标生效，不回头补扫历史目标
        #[arg(long = "no-backfill")]
        no_backfill: bool,
    },

    /// 动态追加 DNS 解析器服务器（大列表默认自动执行无劫持洗池）
    AddResolvers {
        /// 直接传入的 DNS IP 或 IP:port
        servers: Vec<String>,
        /// 从文件批量读取 DNS 列表
        #[arg(short = 'f', long = "file")]
        files: Vec<String>,
        /// 跳过新增解析器的洗池探测
        #[arg(long = "no-scrub")]
        no_scrub: bool,
    },

    /// 动态追加查询记录类型（如 AAAA、TXT、NS）
    AddTypes {
        /// 记录类型列表（如 AAAA TXT）
        types: Vec<String>,
        /// 不对历史目标补查该新增类型
        #[arg(long = "no-backfill")]
        no_backfill: bool,
    },

    /// 动态热调整速率上限（每秒次数 PPS / 上行带宽 / 并发窗口）
    Rate {
        /// 每秒最大发包/查询次数（如 `50k`、`100000`、`0` 不限）
        #[arg(long = "rate", visible_alias = "pps")]
        rate: Option<String>,
        /// 最大上行流量带宽（如 `20Mbps`、`2MB/s`、`500kbps`、`0` 不限）
        #[arg(long = "up-rate", visible_aliases = ["bandwidth", "up", "max-tx"])]
        up_rate: Option<String>,
        /// 动态调整最大全局并发在途窗口
        #[arg(short = 'c', long = "concurrency")]
        concurrency: Option<usize>,
    },

    /// 动态注册一个文件进入实时尾部监听（外部 `>>` 追加即自动开扫）
    Watch {
        /// 文件角色：`targets`、`words` 或 `resolvers`
        #[arg(value_enum)]
        role: CtlWatchRoleArg,
        /// 文件路径
        path: String,
    },

    /// 暂停发送新查询（在途回包仍继续接收）
    Pause,

    /// 恢复扫描发包
    Resume,

    /// 结束常驻待机并在排空在途队列后优雅退出
    Stop,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub enum CtlWatchRoleArg {
    Targets,
    Words,
    Resolvers,
}

/// 解析目标控制地址并执行一次 HTTP RPC 请求。
pub fn send_ctl_http(addr_opt: Option<&str>, method: &str, path: &str, body_json: Option<&[u8]>) -> Result<(u16, String)> {
    let addr_str = if let Some(a) = addr_opt {
        if a.contains(':') {
            a.to_string()
        } else {
            format!("127.0.0.1:{a}")
        }
    } else if let Ok(saved) = std::fs::read_to_string(default_control_addr_file()) {
        let s = saved.trim();
        if s.is_empty() {
            "127.0.0.1:9530".to_string()
        } else {
            s.to_string()
        }
    } else {
        "127.0.0.1:9530".to_string()
    };

    let sa: SocketAddr = addr_str
        .parse()
        .with_context(|| format!("无效的控制端地址: `{addr_str}`"))?;
    let mut stream = TcpStream::connect_timeout(&sa, Duration::from_secs(3)).with_context(|| {
        format!(
            "无法连接到运行中的 `dns scan` 控制端口 `{sa}`（请确认启动扫描时携带了 `--control`）"
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let payload = body_json.unwrap_or(b"");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {sa}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes)?;
    let resp_text = String::from_utf8_lossy(&resp_bytes);
    let (hdr_part, body_part) = resp_text
        .split_once("\r\n\r\n")
        .unwrap_or((&resp_text, ""));
    let status = hdr_part
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);

    Ok((status, body_part.to_string()))
}

pub fn run_ctl_cli(sub_args: &[String]) -> Result<()> {
    let mut argv = Vec::with_capacity(sub_args.len() + 1);
    argv.push("dns scan ctl".to_string());
    argv.extend(sub_args.iter().cloned());

    let cli = ScanCtlCli::try_parse_from(argv).map_err(|e| anyhow::anyhow!("{e}"))?;
    let addr_ref = cli.addr.as_deref();

    let (status, resp_body) = match cli.action {
        ScanCtlAction::Status => send_ctl_http(addr_ref, "GET", "/status", None)?,

        ScanCtlAction::AddTargets { targets, files } => {
            let files_abs = canonicalize_paths(&files)?;
            let body = serde_json::to_vec(&AddItemsReq {
                items: targets,
                files: files_abs,
                backfill: true,
                scrub: true,
            })?;
            send_ctl_http(addr_ref, "POST", "/add-targets", Some(&body))?
        }

        ScanCtlAction::AddWords {
            words,
            files,
            no_backfill,
        } => {
            let files_abs = canonicalize_paths(&files)?;
            let body = serde_json::to_vec(&AddItemsReq {
                items: words,
                files: files_abs,
                backfill: !no_backfill,
                scrub: false,
            })?;
            send_ctl_http(addr_ref, "POST", "/add-words", Some(&body))?
        }

        ScanCtlAction::AddResolvers {
            servers,
            files,
            no_scrub,
        } => {
            let files_abs = canonicalize_paths(&files)?;
            let body = serde_json::to_vec(&AddItemsReq {
                items: servers,
                files: files_abs,
                backfill: false,
                scrub: !no_scrub,
            })?;
            send_ctl_http(addr_ref, "POST", "/add-resolvers", Some(&body))?
        }

        ScanCtlAction::AddTypes { types, no_backfill } => {
            let body = serde_json::to_vec(&AddTypesReq {
                types,
                backfill: !no_backfill,
            })?;
            send_ctl_http(addr_ref, "POST", "/add-types", Some(&body))?
        }

        ScanCtlAction::Rate {
            rate,
            up_rate,
            concurrency,
        } => {
            if rate.is_none() && up_rate.is_none() && concurrency.is_none() {
                bail!("请至少指定 `--rate <PPS>`、`--up-rate <BW>` 或 `--concurrency <N>` 之一");
            }
            let body = serde_json::to_vec(&TuneReq {
                rate,
                up_rate,
                concurrency,
                keep_alive: None,
            })?;
            send_ctl_http(addr_ref, "POST", "/tune", Some(&body))?
        }

        ScanCtlAction::Watch { role, path } => {
            let abs = std::fs::canonicalize(&path)
                .with_context(|| format!("找不到文件: `{path}`"))?
                .to_string_lossy()
                .to_string();
            let r = match role {
                CtlWatchRoleArg::Targets => WatchRole::Targets,
                CtlWatchRoleArg::Words => WatchRole::Words,
                CtlWatchRoleArg::Resolvers => WatchRole::Resolvers,
            };
            let body = serde_json::to_vec(&WatchFileReq { path: abs, role: r })?;
            send_ctl_http(addr_ref, "POST", "/watch-file", Some(&body))?
        }

        ScanCtlAction::Pause => send_ctl_http(addr_ref, "POST", "/pause", None)?,
        ScanCtlAction::Resume => send_ctl_http(addr_ref, "POST", "/resume", None)?,
        ScanCtlAction::Stop => send_ctl_http(addr_ref, "POST", "/stop", None)?,
    };

    if let Ok(pretty) = serde_json::from_str::<serde_json::Value>(&resp_body) {
        println!("{}", serde_json::to_string_pretty(&pretty)?);
    } else {
        println!("{resp_body}");
    }

    if status >= 400 {
        bail!("控制指令返回错误状态码 HTTP {status}");
    }
    Ok(())
}

/// 将控制客户端传入的相对文件路径转为绝对路径，确保扫描主进程在不同工作目录下也能读取。
fn canonicalize_paths(paths: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let abs = std::fs::canonicalize(p)
            .with_context(|| format!("找不到文件: `{p}`"))?
            .to_string_lossy()
            .to_string();
        out.push(abs);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bandwidth_bits_vs_bytes() {
        // 10 Mbps = 1,250,000 Bytes/s
        assert_eq!(parse_bandwidth_bytes_per_sec("10Mbps").unwrap(), 1_250_000);
        assert_eq!(parse_bandwidth_bytes_per_sec("10m").unwrap(), 1_250_000);
        assert_eq!(parse_bandwidth_bytes_per_sec("800kbps").unwrap(), 100_000);

        // 2 MB/s = 2,000,000 Bytes/s
        assert_eq!(parse_bandwidth_bytes_per_sec("2MB/s").unwrap(), 2_000_000);
        assert_eq!(parse_bandwidth_bytes_per_sec("2MBps").unwrap(), 2_000_000);
        assert_eq!(parse_bandwidth_bytes_per_sec("1MiB/s").unwrap(), 1_048_576);
        assert_eq!(parse_bandwidth_bytes_per_sec("0").unwrap(), 0);
        assert_eq!(parse_bandwidth_bytes_per_sec("unlimited").unwrap(), 0);
    }

    #[test]
    fn test_dual_rate_limiter_pps_and_bandwidth_hot_reload() {
        // 设定 200 pps -> 发送 10 包需消耗 50ms，因此发送 10 包后 check_wait 应 > 30ms
        let lim = DualRateLimiter::new(200, 0);
        assert_eq!(lim.suggested_batch_cap(64), 2);
        lim.commit_sent(10, 10 * 90);
        let w1 = lim.check_wait();
        assert!(w1 >= Duration::from_millis(30), "w1={w1:?}");

        // 热更新为 unlimited PPS，但设定上行带宽 10 KB/s (10,000 B/s)
        lim.set_max_pps(0);
        lim.set_max_up_bps(10_000);
        assert_eq!(lim.check_wait(), Duration::ZERO);

        // 发送 500 字节线速帧 -> 需耗时 50ms
        lim.commit_sent(5, 500);
        let w2 = lim.check_wait();
        assert!(w2 >= Duration::from_millis(30), "w2={w2:?}");
    }
}
