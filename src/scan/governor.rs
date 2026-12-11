//! 全局智能自适应速率调节器（Auto-Rate Governor）。
//!
//! 设计目标：把用户手工设置的 `--rate`（每秒次数）与 `-b/--up-rate`（上行流量）降级为
//! **硬性上限**，由调节器根据真实网络瓶颈信号自动把实际发送速率控制在上限之下，
//! 在「尽可能快」与「不丢包、不被解析器限流」之间自动巡航。
//!
//! 观测信号（全部来自工作线程无锁原子计数器，每 100ms 采样一次增量）：
//! 1. **丢包率**：超时重传 + 最终失败 占已发包数的比例；
//! 2. **解析器侧限流**：`SERVFAIL` / `REFUSED` / `NOTIMP` 等非终态错误响应占比
//!    （公共 DNS 明确在告诉你「发太快了」）；
//! 3. **内核发送队列满**：`ENOBUFS` / `EAGAIN`（本机网卡或光猫缓冲已爆）；
//! 4. **排队膨胀（Bufferbloat）**：平均 RTT 显著高于观测到的最小传播 RTT；
//! 5. **有效吞吐（Goodput）**：每秒真正拿到终态答案（NOERROR/NXDOMAIN）的数量。
//!
//! 控制律（BBR 风格三态 AIMD）：
//! - `Probing`：健康时慢启动式探测（远低于上限时 ×1.25，接近上限后 ×1.08）；
//! - `Cruise`：已触达用户上限且网络健康，保持在上限；
//! - `Backoff`：出现严重丢包/限流时乘性退避（严重 ×0.70，轻度 ×0.90），
//!   并持续重新探测，绝不永久锁死在地板速率。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::scan::control::{LiveRuntime, format_bandwidth_bps};

/// 单次决策所需的最小样本数（已发包数）。
///
/// 低于该样本量时丢包率/限流率的比率噪声极大（例如 3 个包里 2 个超时 = 667‰），
/// 会误触发硬退避并把速率压到地板，因此必须攒够样本再判断。
pub const MIN_DECISION_SAMPLES: u64 = 64;

/// 决策窗口最长时长：即使样本不足，也至少每这么久做一次评估（避免低速时长时间不调整）。
pub const MAX_DECISION_WINDOW: Duration = Duration::from_millis(1_500);

/// EWMA 平滑系数（越大越敏感）。
///
/// 取 0.25 使得「单个评估窗口 100% 丢包」平滑后恰为 0.25（不越过 25% 硬退避阈值，
/// 仅触发温和退避），连续两个窗口才升级为硬退避 —— 兼顾响应速度与抗单窗口尖峰。
pub const LOSS_EWMA_ALPHA: f64 = 0.25;

/// 调节器运行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GovernorState {
    /// 启动中，尚未积累足够样本
    Warming,
    /// 网络健康，正在向上探测更高速率
    Probing,
    /// 已触达用户上限且网络健康
    Cruise,
    /// 检测到丢包/限流/队列膨胀，正在退避
    Backoff,
}

/// 调节器配置。
#[derive(Debug, Clone)]
pub struct GovernorConfig {
    /// 是否启用智能调节（`--no-auto-rate` 可关闭）
    pub enabled: bool,
    /// 用户 `--rate` 上限（`0` = 用户未设上限）
    pub ceiling_pps: u64,
    /// 用户 `-b/--up-rate` 上限 Bytes/sec（`0` = 用户未设上限）
    pub ceiling_up_bps: u64,
    /// 评估周期
    pub tick: Duration,
    /// 速率地板：无论如何退避都不会低于此值（避免彻底停摆）
    pub floor_pps: u64,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ceiling_pps: 0,
            ceiling_up_bps: 0,
            tick: Duration::from_millis(100),
            floor_pps: 50,
        }
    }
}

/// 调节器实时快照（供 `/status` 控制接口与最终汇总展示）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernorSnapshot {
    pub enabled: bool,
    pub state: GovernorState,
    /// 当前动态每秒包数上限（调节器实际允许的速率）
    pub dyn_pps: u64,
    /// 当前动态上行带宽上限 Bytes/sec
    pub dyn_up_bps: u64,
    pub dyn_up_human: String,
    /// 最近一个周期观测到的丢包率（千分比）
    pub loss_permille: u64,
    /// 最近一个周期观测到的解析器限流响应占比（千分比）
    pub rate_limited_permille: u64,
    /// 最近一个周期实测有效吞吐（每秒拿到终态答案数）
    pub goodput_qps: u64,
    /// 最近一个周期平均 RTT（微秒）
    pub avg_rtt_us: u64,
    /// 累计退避次数
    pub backoff_count: u64,
    /// 已学习到的「与速率无关的固有丢包」基线（千分比）
    pub baseline_loss_permille: u64,
}

/// 调节器与外部共享的实时状态（原子存储，供控制接口零锁读取）。
#[derive(Default)]
pub struct GovernorShared {
    pub state: AtomicU64,
    pub loss_permille: AtomicU64,
    pub rate_limited_permille: AtomicU64,
    pub goodput_qps: AtomicU64,
    pub avg_rtt_us: AtomicU64,
    pub backoff_count: AtomicU64,
    /// 已学习到的「与速率无关的固有丢包」基线（千分比）
    pub baseline_loss_permille: AtomicU64,
}

impl GovernorShared {
    pub fn snapshot(&self, runtime: &LiveRuntime, enabled: bool) -> GovernorSnapshot {
        let dyn_pps = runtime.limiter.dyn_pps();
        let dyn_up_bps = runtime.limiter.dyn_up_bps();
        GovernorSnapshot {
            enabled,
            state: match self.state.load(Ordering::Relaxed) {
                0 => GovernorState::Warming,
                1 => GovernorState::Probing,
                2 => GovernorState::Cruise,
                _ => GovernorState::Backoff,
            },
            dyn_pps,
            dyn_up_bps,
            dyn_up_human: format_bandwidth_bps(dyn_up_bps),
            loss_permille: self.loss_permille.load(Ordering::Relaxed),
            rate_limited_permille: self.rate_limited_permille.load(Ordering::Relaxed),
            goodput_qps: self.goodput_qps.load(Ordering::Relaxed),
            avg_rtt_us: self.avg_rtt_us.load(Ordering::Relaxed),
            backoff_count: self.backoff_count.load(Ordering::Relaxed),
            baseline_loss_permille: self.baseline_loss_permille.load(Ordering::Relaxed),
        }
    }
}

/// 单次采样的计数器快照。
#[derive(Clone, Copy, Default)]
pub struct Counters {
    tx_pkts: u64,
    tx_bytes: u64,
    ok: u64,
    /// 纯网络超时次数（不含解析器 SERVFAIL/REFUSED 触发的重试）
    timeouts: u64,
    failed: u64,
    rate_limited: u64,
    congested: u64,
    rtt_sum_us: u64,
    rtt_samples: u64,
}

fn sample(runtime: &LiveRuntime) -> Counters {
    let m = &runtime.metrics;
    Counters {
        tx_pkts: m.wire_tx_pkts.load(Ordering::Relaxed),
        tx_bytes: m.wire_tx_bytes.load(Ordering::Relaxed),
        ok: m.noerror.load(Ordering::Relaxed) + m.nxdomain.load(Ordering::Relaxed),
        timeouts: m.timeouts.load(Ordering::Relaxed),
        failed: m.failed.load(Ordering::Relaxed),
        rate_limited: m.rate_limited_responses.load(Ordering::Relaxed),
        congested: m.send_congested.load(Ordering::Relaxed),
        rtt_sum_us: m.rtt_sum_us.load(Ordering::Relaxed),
        rtt_samples: m.rtt_samples.load(Ordering::Relaxed),
    }
}

/// 一轮评估的输入信号（从两个采样快照的差分得到，纯函数便于单元测试）。
#[derive(Debug, Clone, Copy, Default)]
pub struct Signals {
    pub tx: u64,
    pub ok: u64,
    /// **纯网络超时**占已发包数的比例（不含解析器限流导致的重试，避免重复计数）
    pub loss_rate: f64,
    /// 解析器侧限流（SERVFAIL/REFUSED/NOTIMP）响应占比
    pub rate_limited_rate: f64,
    pub kernel_congested: bool,
    pub avg_rtt_us: u64,
    pub avg_pkt_bytes: u64,
}

/// 由采样差分计算观测信号。
pub fn compute_signals(prev: &Counters, cur: &Counters) -> Signals {
    let tx = cur.tx_pkts.saturating_sub(prev.tx_pkts);
    let tx_bytes = cur.tx_bytes.saturating_sub(prev.tx_bytes);
    let timeouts = cur.timeouts.saturating_sub(prev.timeouts);
    let failed = cur.failed.saturating_sub(prev.failed);
    let rate_limited = cur.rate_limited.saturating_sub(prev.rate_limited);
    let rtt_sum = cur.rtt_sum_us.saturating_sub(prev.rtt_sum_us);
    let rtt_samples = cur.rtt_samples.saturating_sub(prev.rtt_samples);

    let denom = tx.max(1) as f64;
    Signals {
        tx,
        ok: cur.ok.saturating_sub(prev.ok),
        // 丢包只看「等不到回包的超时」+「重试耗尽后的最终失败」，
        // 解析器主动拒绝（SERVFAIL/REFUSED）由 rate_limited_rate 单独刻画，不重复计为网络丢包。
        loss_rate: (((timeouts + failed) as f64) / denom).min(1.0),
        rate_limited_rate: ((rate_limited as f64) / denom).min(1.0),
        kernel_congested: cur.congested > prev.congested,
        avg_rtt_us: rtt_sum.checked_div(rtt_samples).unwrap_or(0),
        avg_pkt_bytes: tx_bytes.checked_div(tx).unwrap_or(89).max(1),
    }
}

/// 单轮控制决策结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// 样本不足，本轮不调整
    Hold,
    /// 严重拥塞/限流：乘性大幅退避
    BackoffHard,
    /// 轻度丢包/限流/队列膨胀：温和退避
    BackoffSoft,
    /// 健康：慢启动式向上探测
    ProbeFast,
    /// 健康：接近上限后平滑探测
    ProbeSlow,
}

/// 纯函数控制律：输入信号 + 是否检测到排队膨胀 + 已学习到的固有丢包基线 → 决策。
///
/// 关键点：阈值是**相对于基线**的。基线代表「与速率无关的固有丢包」
/// （坏解析器、高 RTT 抖动导致的 RTO 超时等），这类丢包靠降速无法改善，
/// 因此绝不能因为它而退避，否则吞吐会被白白砍掉。
pub fn decide(sig: &Signals, queue_bloated: bool, baseline_loss: f64) -> Decision {
    if sig.tx < MIN_DECISION_SAMPLES {
        return Decision::Hold;
    }

    // 硬/软退避阈值均建立在「固有丢包基线」之上
    let hard_loss = (baseline_loss + 0.20).max(0.30);
    let soft_loss = (baseline_loss + 0.08).max(0.12);
    // 健康判定同样相对于基线
    let healthy_loss = (baseline_loss + 0.02).max(0.03);

    if sig.kernel_congested || sig.loss_rate > hard_loss || sig.rate_limited_rate > 0.15 {
        return Decision::BackoffHard;
    }
    if sig.loss_rate > soft_loss || sig.rate_limited_rate > 0.05 || queue_bloated {
        return Decision::BackoffSoft;
    }
    if sig.loss_rate < healthy_loss && sig.rate_limited_rate < 0.01 {
        return Decision::ProbeFast;
    }
    Decision::ProbeSlow
}

/// 指数滑动平均（EWMA）平滑，避免单个评估窗口的尖峰误触发退避。
#[inline]
pub fn ewma(prev: f64, sample: f64, alpha: f64) -> f64 {
    prev * (1.0 - alpha) + sample * alpha
}

/// 地板速率：配置地板与「实测有效吞吐的一半」取大者（且不超过用户上限）。
#[inline]
fn anchored_floor_now(cfg: &GovernorConfig, goodput_ewma: f64, ceiling_pps: u64) -> u64 {
    cfg.floor_pps
        .max((goodput_ewma * 0.5) as u64)
        .min(ceiling_pps.max(1))
}

/// 退避有效性探针：记录退避前的丢包/吞吐/RTT/速率，
/// 在下一个决策窗口检验「退避是否真的改善了网络」。
#[derive(Debug, Clone, Copy, Default)]
pub struct BackoffProbe {
    pub active: bool,
    pub loss_before: f64,
    pub goodput_before: f64,
    pub rtt_before_us: u64,
}

/// 检验上一次退避是否有效。
///
/// 返回 `true` 表示「退避无效」——即丢包没降、吞吐没涨、RTT 也没降，
/// 说明这是**与速率无关的固有丢包**，应学习为新基线。
pub fn backoff_was_useless(probe: &BackoffProbe, loss: f64, goodput: f64, rtt_us: u64) -> bool {
    if !probe.active {
        return false;
    }
    // 丢包已到危险水平时，无论是否「改善」都不允许判定为无效（防止在链路已崩时继续加压）
    if loss > DANGER_LOSS {
        return false;
    }
    let loss_improved = loss < probe.loss_before * 0.90;
    let goodput_improved = goodput > probe.goodput_before * 1.05;
    let rtt_improved = rtt_us > 0
        && probe.rtt_before_us > 0
        && rtt_us < (probe.rtt_before_us as f64 * 0.90) as u64;
    !(loss_improved || goodput_improved || rtt_improved)
}

/// 丢包率危险水位：超过它时禁止任何「撤销退避/加速」动作。
pub const DANGER_LOSS: f64 = 0.40;

/// 探测天花板：**直接等于用户上限**（不做吞吐锚定）。
///
/// 调节器定位为纯安全网：平时完全不干预（等价于 `--no-auto-rate`），
/// 只在检测到明确拥塞（内核队列满 / 丢包显著高于固有基线 / 解析器限流）时降速，
/// 恢复后重新探测回用户上限。
#[inline]
fn probe_ceiling_now(ceiling_pps: u64) -> u64 {
    ceiling_pps.max(1)
}

/// 应用决策，返回新的动态速率（已钳制在 `[floor, ceiling]` 内）与新的状态。
///
/// `Hold`（样本不足）时保持速率**与上一状态**不变，避免扫描收尾阶段
/// 因最后一个窗口样本不足而把状态误报成 `Warming`。
pub fn apply_decision(
    decision: Decision,
    cur_pps: f64,
    floor_pps: u64,
    ceiling_pps: u64,
    prev_state: GovernorState,
) -> (u64, GovernorState) {
    let ceiling = ceiling_pps.max(1);
    let floor = floor_pps.min(ceiling);
    let (next, state) = match decision {
        Decision::Hold => return (cur_pps.clamp(floor as f64, ceiling as f64) as u64, prev_state),
        Decision::BackoffHard => (cur_pps * 0.70, GovernorState::Backoff),
        Decision::BackoffSoft => (cur_pps * 0.90, GovernorState::Backoff),
        Decision::ProbeFast => {
            if cur_pps < (ceiling as f64) / 4.0 {
                (cur_pps * 1.25, GovernorState::Probing)
            } else {
                (cur_pps * 1.08, GovernorState::Probing)
            }
        }
        Decision::ProbeSlow => (cur_pps * 1.04, GovernorState::Probing),
    };

    let clamped = next.clamp(floor as f64, ceiling as f64) as u64;
    let final_state = if clamped >= ceiling {
        match state {
            GovernorState::Backoff => GovernorState::Backoff,
            _ => GovernorState::Cruise,
        }
    } else {
        state
    };
    (clamped, final_state)
}

/// 启动全局自适应速率调节线程。返回共享状态句柄（供 `/status` 读取）。
pub fn spawn_auto_rate_governor(
    runtime: Arc<LiveRuntime>,
    cfg: GovernorConfig,
) -> Arc<GovernorShared> {
    let shared = Arc::new(GovernorShared::default());

    if !cfg.enabled {
        // 关闭智能调节：撤销动态上限，仅保留用户 `--rate`/`-b` 硬上限
        runtime.limiter.set_dynamic_limits(0, 0);
        return shared;
    }

    // 用户未设上限时仍给一个合理的天花板，避免调节器失控
    let ceiling_pps = if cfg.ceiling_pps == 0 {
        2_000_000
    } else {
        cfg.ceiling_pps
    };
    // 起始速率直接取用户上限（不设上限时即为「不限速」）：
    // 调节器是纯安全网 —— 平时完全不干预，只在明确拥塞时才降速。
    // 早期版本从 500 pps 慢启动，实测把健康链路压到 210 QPS（对照组 743 QPS），已废弃。
    let start_pps = ceiling_pps;

    let shared_for_thread = Arc::clone(&shared);
    std::thread::Builder::new()
        .name("dns-scan-governor".into())
        .spawn(move || {
            let mut eff_pps = start_pps as f64;
            let mut cur_state = GovernorState::Warming;
            // 已学习到的「与速率无关的固有丢包」基线（退避无法改善的丢包）
            let mut baseline_loss = 0.0f64;
            let mut probe = BackoffProbe::default();
            let mut min_rtt_us = u64::MAX;
            let mut window_min_rtt_us = u64::MAX;
            let mut min_rtt_reset = Instant::now();
            let mut prev = sample(&runtime);
            let mut last_decision = Instant::now();
            // 平滑后的丢包率 / 限流率 / 有效吞吐，避免单窗口尖峰误触发退避
            let mut loss_ewma = 0.0f64;
            let mut rl_ewma = 0.0f64;
            let mut goodput_ewma = 0.0f64;

            // 初始即施加动态上限（从保守速率开始慢启动探测，而非直接跑满用户上限）
            runtime.limiter.set_dynamic_limits(
                start_pps,
                if cfg.ceiling_up_bps > 0 {
                    (start_pps as u128 * 89).min(cfg.ceiling_up_bps as u128) as u64
                } else {
                    start_pps * 89
                },
            );

            while !runtime.stop_flag.load(Ordering::Relaxed) {
                std::thread::sleep(cfg.tick);
                if runtime.stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                if runtime.paused.load(Ordering::Relaxed) {
                    prev = sample(&runtime);
                    last_decision = Instant::now();
                    continue;
                }

                let cur = sample(&runtime);
                let sig = compute_signals(&prev, &cur);

                // 样本不足时**不推进 prev**，让增量跨多个周期累积：
                // - 低速率下必须攒够 MIN_DECISION_SAMPLES 才能得到有意义的比率；
                // - 同时设 MAX_DECISION_WINDOW 上限，避免极低速时长时间不调整；
                // - 也避免退避到地板后因每周期样本太少而永远无法再向上探测。
                let waited = last_decision.elapsed();
                if sig.tx < MIN_DECISION_SAMPLES && waited < MAX_DECISION_WINDOW {
                    continue;
                }
                let dt = waited.as_secs_f64().max(1e-3);
                last_decision = Instant::now();
                prev = cur;

                if sig.tx == 0 {
                    // 完全空闲：不调整，但保留当前速率
                    continue;
                }

                // EWMA 平滑信号
                loss_ewma = ewma(loss_ewma, sig.loss_rate, LOSS_EWMA_ALPHA);
                rl_ewma = ewma(rl_ewma, sig.rate_limited_rate, LOSS_EWMA_ALPHA);
                let window_goodput = sig.ok as f64 / dt;
                goodput_ewma = ewma(goodput_ewma, window_goodput, LOSS_EWMA_ALPHA);

                let smoothed = Signals {
                    tx: sig.tx,
                    ok: sig.ok,
                    loss_rate: loss_ewma,
                    rate_limited_rate: rl_ewma,
                    kernel_congested: sig.kernel_congested,
                    avg_rtt_us: sig.avg_rtt_us,
                    avg_pkt_bytes: sig.avg_pkt_bytes,
                };

                // 维护最小传播 RTT（每 30 秒重新学习，避免锁死在偶发极小值）
                if sig.avg_rtt_us > 0 {
                    if sig.avg_rtt_us < window_min_rtt_us {
                        window_min_rtt_us = sig.avg_rtt_us;
                    }
                    if sig.avg_rtt_us < min_rtt_us {
                        min_rtt_us = sig.avg_rtt_us;
                    }
                }
                if min_rtt_reset.elapsed() >= Duration::from_secs(30) {
                    min_rtt_reset = Instant::now();
                    min_rtt_us = window_min_rtt_us;
                    window_min_rtt_us = u64::MAX;
                }

                // **不使用排队膨胀（Bufferbloat）作为调节器降速信号**：
                // 实测该网络 RTT 在 67~644 ms 间剧烈抖动且与发送速率无关，
                // 「平均 RTT > 3×最小 RTT + 50ms」几乎恒成立，导致调节器持续误判拥塞
                // （实测 `--rate 400` 场景 35 次退避、吞吐被压到 92 QPS，对照组 327 QPS）。
                // 拥塞判断只信任三类**明确**信号：内核发送队列满、解析器限流、丢包显著高于固有基线。
                let decision = decide(&smoothed, false, baseline_loss);

                // ── 退避有效性探针（LossJudge 核心思想）──
                // 若上一轮刚退避，先检验退避是否真的改善了网络；
                // 若丢包没降、吞吐没涨、RTT 也没降，说明这是「与速率无关的固有丢包」，
                // 降速毫无意义 → **只把它学习为新基线**（避免以后重复做无谓退避），
                // 但**绝不把速率恢复到退避前**（那会形成「退避→撤销→打爆链路」的正反馈振荡）。
                if backoff_was_useless(&probe, loss_ewma, goodput_ewma, sig.avg_rtt_us) {
                    // 退避无效 → 学习为固有丢包基线；本轮不再调整速率（避免继续压低），
                    // 后续速率由「相对于新基线」的健康探测缓慢回升。
                    baseline_loss = loss_ewma.min(0.35);
                    cur_state = GovernorState::Probing;
                    // 探针已完成使命，关闭以免下一轮重复判定
                    probe.active = false;
                } else {
                    // 为「本轮若发生退避」记录探针，供下一轮检验退避是否有效
                    if matches!(decision, Decision::BackoffHard | Decision::BackoffSoft) {
                        probe = BackoffProbe {
                            active: true,
                            loss_before: loss_ewma,
                            goodput_before: goodput_ewma,
                            rtt_before_us: sig.avg_rtt_us,
                        };
                    } else {
                        probe.active = false;
                        // 网络健康时**极缓慢**衰减基线（每轮 -2%），让调节器隔较长时间
                        // 才重新对真实拥塞做出反应，避免在「学习→衰减→再退避」之间高频振荡。
                        baseline_loss = (baseline_loss * 0.98).max(0.0);
                    }

                    // 地板锚定「实测有效吞吐的一半」；探测天花板锚定「实测吞吐 × 1.5」，
                    // 杜绝把速率探测到远超链路已证明能交付的水平。
                    let anchored_floor = anchored_floor_now(&cfg, goodput_ewma, ceiling_pps);
                    let probe_ceiling = probe_ceiling_now(ceiling_pps);
                    let (next_pps, state) = apply_decision(
                        decision,
                        eff_pps,
                        anchored_floor,
                        probe_ceiling,
                        cur_state,
                    );
                    eff_pps = next_pps as f64;
                    cur_state = state;
                }

                // 动态带宽上限由动态 PPS × 实测平均物理帧长推导，并受用户 `-b` 硬上限约束
                let mut dyn_bps = (eff_pps as u64).saturating_mul(sig.avg_pkt_bytes.max(1));
                if cfg.ceiling_up_bps > 0 {
                    dyn_bps = dyn_bps.min(cfg.ceiling_up_bps);
                }
                runtime
                    .limiter
                    .set_dynamic_limits(eff_pps as u64, dyn_bps.max(1));

                shared_for_thread
                    .state
                    .store(cur_state as u64, Ordering::Relaxed);
                shared_for_thread
                    .loss_permille
                    .store((smoothed.loss_rate * 1000.0) as u64, Ordering::Relaxed);
                shared_for_thread
                    .rate_limited_permille
                    .store((smoothed.rate_limited_rate * 1000.0) as u64, Ordering::Relaxed);
                shared_for_thread
                    .goodput_qps
                    .store(goodput_ewma as u64, Ordering::Relaxed);
                shared_for_thread
                    .avg_rtt_us
                    .store(sig.avg_rtt_us, Ordering::Relaxed);
                shared_for_thread
                    .baseline_loss_permille
                    .store((baseline_loss * 1000.0) as u64, Ordering::Relaxed);
                if matches!(decision, Decision::BackoffHard | Decision::BackoffSoft) {
                    shared_for_thread
                        .backoff_count
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        })
        .ok();

    shared
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(tx: u64, loss: f64, rl: f64, congested: bool) -> Signals {
        Signals {
            tx,
            ok: tx,
            loss_rate: loss,
            rate_limited_rate: rl,
            kernel_congested: congested,
            avg_rtt_us: 50_000,
            avg_pkt_bytes: 89,
        }
    }

    #[test]
    fn test_decide_backoff_on_loss_and_rate_limiting() {
        // 样本不足（低于 MIN_DECISION_SAMPLES）一律不动作，杜绝低速率下的比率噪声误触发退避
        assert_eq!(decide(&sig(2, 0.9, 0.9, true), true, 0.0), Decision::Hold);
        assert_eq!(
            decide(&sig(MIN_DECISION_SAMPLES - 1, 1.0, 1.0, true), true, 0.0),
            Decision::Hold
        );

        let n = MIN_DECISION_SAMPLES + 36;
        // 内核队列满 → 硬退避（与基线无关）
        assert_eq!(decide(&sig(n, 0.0, 0.0, true), false, 0.0), Decision::BackoffHard);
        // 丢包 45% → 硬退避
        assert_eq!(decide(&sig(n, 0.45, 0.0, false), false, 0.0), Decision::BackoffHard);
        // 解析器 REFUSED 占 20% → 硬退避
        assert_eq!(decide(&sig(n, 0.0, 0.20, false), false, 0.0), Decision::BackoffHard);
        // 丢包 18% → 温和退避
        assert_eq!(decide(&sig(n, 0.18, 0.0, false), false, 0.0), Decision::BackoffSoft);
        // 限流 8% → 温和退避
        assert_eq!(decide(&sig(n, 0.0, 0.08, false), false, 0.0), Decision::BackoffSoft);
        // 队列膨胀 → 温和退避
        assert_eq!(decide(&sig(n, 0.0, 0.0, false), true, 0.0), Decision::BackoffSoft);
        // 健康 → 快速探测
        assert_eq!(decide(&sig(n, 0.01, 0.0, false), false, 0.0), Decision::ProbeFast);
        // 基本健康 → 慢速探测
        assert_eq!(decide(&sig(n, 0.06, 0.0, false), false, 0.0), Decision::ProbeSlow);
    }

    #[test]
    fn test_rate_independent_loss_baseline_prevents_pointless_backoff() {
        let n = MIN_DECISION_SAMPLES + 36;
        // 未学习基线时，15% 丢包会触发温和退避
        assert_eq!(decide(&sig(n, 0.15, 0.0, false), false, 0.0), Decision::BackoffSoft);

        // 一旦学习到「该链路固有丢包就是 15%」，同样的丢包不再触发退避，
        // 而是视为健康并继续向上探测 —— 这正是修复负优化的关键。
        assert_eq!(
            decide(&sig(n, 0.15, 0.0, false), false, 0.15),
            Decision::ProbeFast
        );

        // 只有当丢包显著高于基线（15% + 8% = 23% 以上）才重新退避
        assert_eq!(
            decide(&sig(n, 0.26, 0.0, false), false, 0.15),
            Decision::BackoffSoft
        );
    }

    #[test]
    fn test_backoff_probe_detects_useless_backoff() {
        let probe = BackoffProbe {
            active: true,
            loss_before: 0.12,
            goodput_before: 300.0,
            rtt_before_us: 200_000,
        };

        // 退避后丢包没降、吞吐没涨、RTT 也没降 → 判定为与速率无关的固有丢包
        assert!(backoff_was_useless(&probe, 0.118, 305.0, 199_000));
        // 丢包明显下降 → 退避有效
        assert!(!backoff_was_useless(&probe, 0.08, 300.0, 200_000));
        // 吞吐明显上升 → 退避有效
        assert!(!backoff_was_useless(&probe, 0.12, 400.0, 200_000));
        // RTT 明显下降 → 退避有效
        assert!(!backoff_was_useless(&probe, 0.12, 300.0, 150_000));
        // 探针未激活时永不判定为无效
        let inactive = BackoffProbe::default();
        assert!(!backoff_was_useless(&inactive, 1.0, 0.0, 0));
    }

    #[test]
    fn test_ewma_smoothing_damps_single_window_spike() {
        // 单窗口 100% 丢包尖峰经 EWMA 平滑后不应越过 25% 硬退避阈值（仅触发温和退避）
        let mut e = ewma(0.0, 1.0, LOSS_EWMA_ALPHA);
        assert!(e <= 0.25, "单窗口尖峰后 ewma={e} 不应触发硬退避");
        // 连续两个窗口 100% 丢包 → 升级为硬退避
        e = ewma(e, 1.0, LOSS_EWMA_ALPHA);
        assert!(e > 0.25, "连续两个窗口尖峰后 ewma={e} 应触发硬退避");
        // 持续高丢包则会逐步逼近真实值
        for _ in 0..10 {
            e = ewma(e, 1.0, LOSS_EWMA_ALPHA);
        }
        assert!(e > 0.90, "持续丢包后 ewma={e}");
    }

    #[test]
    fn test_apply_decision_respects_user_ceiling_and_floor() {
        let floor = 50u64;
        let ceiling = 10_000u64;
        let warm = GovernorState::Warming;

        // 慢启动可从地板快速爬升
        let (p1, s1) = apply_decision(Decision::ProbeFast, 100.0, floor, ceiling, warm);
        assert_eq!(p1, 125);
        assert_eq!(s1, GovernorState::Probing);

        // 硬退避乘性下降
        let (p2, s2) = apply_decision(Decision::BackoffHard, 10_000.0, floor, ceiling, warm);
        assert_eq!(p2, 7_000);
        assert_eq!(s2, GovernorState::Backoff);

        // 永不跌破地板
        let (p3, s3) = apply_decision(Decision::BackoffHard, 10.0, floor, ceiling, warm);
        assert_eq!(p3, floor);
        assert_eq!(s3, GovernorState::Backoff);

        // 永不突破用户上限，且触顶后进入 Cruise
        let (p4, s4) = apply_decision(Decision::ProbeFast, 9_900.0, floor, ceiling, warm);
        assert_eq!(p4, ceiling);
        assert_eq!(s4, GovernorState::Cruise);

        // Hold 不改变速率，且保留上一状态（不误报为 Warming）
        let (p5, s5) =
            apply_decision(Decision::Hold, 1_234.0, floor, ceiling, GovernorState::Cruise);
        assert_eq!(p5, 1_234);
        assert_eq!(s5, GovernorState::Cruise);
    }

    #[test]
    fn test_compute_signals_deltas() {
        let prev = Counters {
            tx_pkts: 1_000,
            tx_bytes: 89_000,
            ok: 900,
            timeouts: 50,
            failed: 10,
            rate_limited: 20,
            congested: 3,
            rtt_sum_us: 50_000_000,
            rtt_samples: 1_000,
        };
        let cur = Counters {
            tx_pkts: 2_000,
            tx_bytes: 178_000,
            ok: 1_800,
            timeouts: 150,
            failed: 30,
            rate_limited: 120,
            congested: 5,
            rtt_sum_us: 120_000_000,
            rtt_samples: 2_000,
        };
        let s = compute_signals(&prev, &cur);
        assert_eq!(s.tx, 1_000);
        assert_eq!(s.ok, 900);
        // (100 超时 + 20 最终失败) / 1000 tx = 12%
        assert!((s.loss_rate - 0.12).abs() < 1e-9);
        // 100 rate-limited / 1000 tx = 10%
        assert!((s.rate_limited_rate - 0.10).abs() < 1e-9);
        assert!(s.kernel_congested);
        assert_eq!(s.avg_rtt_us, 70_000);
        assert_eq!(s.avg_pkt_bytes, 89);
    }

    #[test]
    fn test_resolver_rate_limiting_not_double_counted_as_network_loss() {
        // 解析器对每个查询都返回 REFUSED：限流率应为 100%，但网络丢包率必须为 0
        let prev = Counters {
            tx_pkts: 100,
            ok: 0,
            timeouts: 0,
            failed: 0,
            rate_limited: 0,
            ..Default::default()
        };
        let cur = Counters {
            tx_pkts: 200,
            ok: 0,
            timeouts: 0,
            failed: 0,
            rate_limited: 100,
            ..Default::default()
        };
        let s = compute_signals(&prev, &cur);
        assert_eq!(s.loss_rate, 0.0, "解析器限流不得计入网络丢包");
        assert!((s.rate_limited_rate - 1.0).abs() < 1e-9);
    }

    #[test]
    fn test_probe_lifecycle_learns_baseline_across_iterations() {
        // 模拟调节器主循环若干轮：丢包恒定 15%（与速率无关），调节器应最终学到基线
        // 并停止无谓退避。**本测试专门用于捕获「探针被立刻关闭导致基线永远学不到」的 bug。**
        let mut probe = BackoffProbe::default();
        let mut baseline_loss = 0.0f64;
        let mut eff_pps = 500.0f64;
        let mut cur_state = GovernorState::Warming;
        let loss = 0.15f64;
        let goodput = 300.0f64;
        let rtt = 200_000u64;
        let mut backoffs = 0u32;

        for _ in 0..12 {
            let sig = Signals {
                tx: 200,
                ok: 170,
                loss_rate: loss,
                rate_limited_rate: 0.0,
                kernel_congested: false,
                avg_rtt_us: rtt,
                avg_pkt_bytes: 89,
            };
            let decision = decide(&sig, false, baseline_loss);
            if backoff_was_useless(&probe, loss, goodput, rtt) {
                baseline_loss = loss.min(0.35);
                cur_state = GovernorState::Probing;
                probe.active = false;
            } else {
                if matches!(decision, Decision::BackoffHard | Decision::BackoffSoft) {
                    probe = BackoffProbe {
                        active: true,
                        loss_before: loss,
                        goodput_before: goodput,
                        rtt_before_us: rtt,
                    };
                    backoffs += 1;
                } else {
                    probe.active = false;
                    baseline_loss = (baseline_loss * 0.98).max(0.0);
                }
                let (p, s) = apply_decision(decision, eff_pps, 50, 500, cur_state);
                eff_pps = p as f64;
                cur_state = s;
            }
        }

        assert!(
            baseline_loss > 0.08,
            "固有丢包基线应被学习到，实际 baseline={baseline_loss}"
        );
        assert!(
            backoffs <= 4,
            "基线学习后应抑制无谓退避，实际退避 {backoffs} 次（12 轮）"
        );
    }
}
