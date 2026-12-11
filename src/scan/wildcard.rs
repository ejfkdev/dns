//! 多级泛解析过滤器、可信解析器防污染复核、TCP 截断回退与解析器池健康清洗。
//!
//! 融合并改进了 `puredns` 与 `dnsx` 的核心算法，修复了开源实现中的四大缺陷：
//! 1. **后缀作用域隔离（修复 `shuffledns` 共享 CDN IP 连坐误杀）**：
//!    泛解析指纹绑定在发现它的 `WildcardRoot` 后缀下，同 IP 下其他主域或平级非泛解析域绝不误杀；
//! 2. **全记录并集匹配（修复 `puredns` `answercache.go:70` 首条记录提前返回漏检 Bug）**：
//!    遍历候选域名的全部记录与 CNAME 链做泛解析根匹配；
//! 3. **SingleFlight 并发去重（修复 `puredns` 多线程同时撞上新父域时百倍重复探测）**：
//!    同一 `(parent, qtype)` 同一时刻仅发起一次随机子域探测；
//! 4. **全平台原生 TCP 回退（修复 `massdns` 在 macOS / Windows 下的 `TC=1` 25 秒黑洞 Bug）**。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::scan::wire::{
    self, ParsedPacket, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_CNAME, encode_query,
    hash_qname_case_insensitive, inspect_response, parse_records,
};

/// 泛解析指纹键：`(记录类型, 小写值哈希)`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AnswerFingerprint {
    pub rtype: u16,
    pub value_hash: u64,
}

impl AnswerFingerprint {
    #[inline]
    pub fn new(rtype: u16, value: &str) -> Self {
        Self {
            rtype,
            value_hash: hash_qname_case_insensitive(value),
        }
    }
}

/// 轻量级跨平台可信 DNS 客户端（支持 UDP 多服务器轮询重试 + RFC 1035 TCP 2字节长度前缀查询）。
pub struct TrustedDnsClient {
    resolvers: Vec<SocketAddr>,
    timeout: Duration,
    retries: usize,
    cursor: AtomicUsize,
    ipv6: bool,
}

impl TrustedDnsClient {
    pub fn new(resolvers: Vec<SocketAddr>, timeout: Duration, retries: usize) -> Self {
        let ipv6 = resolvers.first().is_some_and(|a| a.is_ipv6());
        Self {
            resolvers,
            timeout: timeout.max(Duration::from_millis(300)),
            retries: retries.max(1),
            cursor: AtomicUsize::new(0),
            ipv6,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.resolvers.is_empty()
    }

    fn pick_resolver(&self) -> Option<SocketAddr> {
        if self.resolvers.is_empty() {
            return None;
        }
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % self.resolvers.len();
        Some(self.resolvers[idx])
    }

    /// 通过可信解析器执行一次可靠查询（UDP 遇到 `TC=1` 自动升级 TCP）。
    pub fn query(&self, domain: &str, qtype: u16, include_cname: bool) -> Option<ParsedPacket> {
        if self.resolvers.is_empty() {
            return None;
        }
        let bind_addr = if self.ipv6 {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
        } else {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        };

        let sock = UdpSocket::bind(bind_addr).ok()?;
        let _ = sock.set_read_timeout(Some(self.timeout));
        let _ = sock.set_write_timeout(Some(self.timeout));

        let mut tx_buf = [0u8; 512];
        let mut rx_buf = [0u8; 2048];

        for attempt in 0..=self.retries {
            let server = self.pick_resolver()?;
            let txid = ((attempt as u16).wrapping_mul(0x9E37)) ^ 0x5A3C;
            let (qlen, qhash) =
                encode_query(&mut tx_buf, txid, domain, qtype, true, None).ok()?;

            if sock.send_to(&tx_buf[..qlen], server).is_err() {
                continue;
            }

            let deadline = Instant::now() + self.timeout;
            while Instant::now() < deadline {
                let Ok((n, _src)) = sock.recv_from(&mut rx_buf) else {
                    break;
                };
                let Ok(hdr) = inspect_response(&rx_buf[..n]) else {
                    continue;
                };
                if hdr.txid != txid || (hdr.qname_hash != 0 && hdr.qname_hash != qhash) {
                    continue;
                }
                if hdr.tc {
                    // UDP 截断 → 全平台原生 TCP 回退
                    if let Some(tcp_pkt) =
                        query_over_tcp(server, &tx_buf[..qlen], txid, qhash, qtype, include_cname, self.timeout)
                    {
                        return Some(tcp_pkt);
                    }
                }
                if hdr.rcode == RCODE_NOERROR || hdr.rcode == RCODE_NXDOMAIN {
                    return parse_records(&rx_buf[..n], &hdr, qtype, include_cname).ok();
                }
                // SERVFAIL / REFUSED 等切换下一个可信服务器重试
                break;
            }
        }
        None
    }
}

/// 跨平台 RFC 1035 TCP DNS 查询（2 字节大端长度头 + 报文体，Windows / Linux / macOS 完全一致）。
pub fn query_over_tcp(
    server: SocketAddr,
    wire_query: &[u8],
    expected_txid: u16,
    expected_qhash: u64,
    qtype: u16,
    include_cname: bool,
    timeout: Duration,
) -> Option<ParsedPacket> {
    let mut stream = TcpStream::connect_timeout(&server, timeout).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let len_prefix = (wire_query.len() as u16).to_be_bytes();
    stream.write_all(&len_prefix).ok()?;
    stream.write_all(wire_query).ok()?;
    stream.flush().ok()?;

    let mut resp_len_buf = [0u8; 2];
    stream.read_exact(&mut resp_len_buf).ok()?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if !(12..=65535).contains(&resp_len) {
        return None;
    }

    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf).ok()?;

    let hdr = inspect_response(&resp_buf).ok()?;
    if hdr.txid != expected_txid || (hdr.qname_hash != 0 && hdr.qname_hash != expected_qhash) {
        return None;
    }
    parse_records(&resp_buf, &hdr, qtype, include_cname).ok()
}

// ───────────────────── SingleFlight 并发门闩 ─────────────────────

#[derive(Default)]
struct SingleFlight<K: Eq + std::hash::Hash + Clone> {
    inflight: Mutex<FxHashSet<K>>,
    cvar: Condvar,
}

impl<K: Eq + std::hash::Hash + Clone> SingleFlight<K> {
    /// 若 `key` 未在执行则立即获得执行权返回 `true`；否则阻塞等待先行线程完成后返回 `false`。
    fn acquire_or_wait(&self, key: &K) -> bool {
        let mut set = self.inflight.lock();
        if !set.contains(key) {
            set.insert(key.clone());
            return true;
        }
        while set.contains(key) {
            self.cvar.wait(&mut set);
        }
        false
    }

    fn release(&self, key: &K) {
        let mut set = self.inflight.lock();
        set.remove(key);
        self.cvar.notify_all();
    }
}

// ───────────────────── 多级流式泛解析检测与过滤器 ─────────────────────

/// 父域探测缓存条目。
#[derive(Clone)]
struct LevelProbeEntry {
    is_wildcard: bool,
    fingerprints: SmallVec<[AnswerFingerprint; 4]>,
}

/// 线程安全的多级泛解析过滤与防污染复核器。
pub struct WildcardFilter {
    trusted: Arc<TrustedDnsClient>,
    /// 每个疑似父域发送的随机标签探测次数（用于收集轮询负载均衡泛解析 IP 池，默认 3）
    probe_count: usize,
    /// 是否强制对通过泛解析检查的候选域名再用可信 DNS 复核一次（防公共 DNS 投毒）
    verify_survivors: bool,
    /// 已知泛解析指纹 -> 生效的泛解析根域名集合（例如 `example.com`、`dev.example.com`）
    wildcard_roots: Mutex<FxHashMap<AnswerFingerprint, FxHashSet<String>>>,
    /// 已探测过的 `(parent_domain, qtype)` 结果缓存（含正向与负向缓存）
    level_cache: Mutex<FxHashMap<(String, u16), LevelProbeEntry>>,
    /// 防止多线程同时对同一 `(parent_domain, qtype)` 发起重复探测
    flight: SingleFlight<(String, u16)>,
    /// 确定性随机探测前缀（同一父域复用相同前缀以便缓存命中）
    probe_labels: Vec<String>,
}

impl WildcardFilter {
    pub fn new(
        trusted: Arc<TrustedDnsClient>,
        probe_count: usize,
        verify_survivors: bool,
    ) -> Self {
        let count = probe_count.clamp(1, 16);
        let mut probe_labels = Vec::with_capacity(count);
        let mut state = 0x853c49e6748fea9bu64
            ^ (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1));
        for idx in 0..count {
            let mut label = String::with_capacity(14);
            label.push_str("zw");
            for _ in 0..11 {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let v = (state.wrapping_mul(0x2545F4914F6CDD1D) % 36) as u8;
                let ch = if v < 10 { b'0' + v } else { b'a' + (v - 10) };
                label.push(ch as char);
            }
            label.push(char::from_digit((idx % 10) as u32, 10).unwrap_or('0'));
            probe_labels.push(label);
        }

        Self {
            trusted,
            probe_count: count,
            verify_survivors,
            wildcard_roots: Mutex::new(FxHashMap::default()),
            level_cache: Mutex::new(FxHashMap::default()),
            flight: SingleFlight::default(),
            probe_labels,
        }
    }

    /// 检查单条命中结果：
    /// - 若属于泛解析噪声或公共 DNS 伪造污染，返回 `None`（丢弃）；
    /// - 若为真实存在的域名（包括泛解析域下的显式独立主机覆盖、主域名 Apex、非泛解析悬空 CNAME），
    ///   返回最终确认后的 `ParsedPacket`！
    pub fn check_and_verify(
        &self,
        domain: &str,
        base_zone: Option<&str>,
        is_apex: bool,
        qtype: u16,
        include_cname: bool,
        candidate: ParsedPacket,
    ) -> Option<ParsedPacket> {
        let norm_domain = domain.trim_end_matches('.').to_ascii_lowercase();

        // 主域名自身（Apex）永远不是子域泛解析产物；仅在开启可信复核时做防污染校验
        if is_apex {
            if self.verify_survivors {
                let verified = self.trusted.query(&norm_domain, qtype, include_cname)?;
                if verified.records.is_empty() {
                    return None;
                }
                return Some(verified);
            }
            return Some(candidate);
        }

        let candidate_fps = collect_fingerprints(&candidate);
        if candidate_fps.is_empty() {
            return None;
        }

        // 1. Pre-cache O(1) 快速剪枝（修复 puredns 首条记录提前返回 Bug：遍历全部指纹求并集）
        if self.matches_known_wildcard_root(&norm_domain, &candidate_fps) {
            return None;
        }

        // 2. 自底向上探测父域是否存在泛解析（如果有 base_zone 则以其为上界）
        if let Some(zone) = base_zone {
            if let Some((_, parent)) = norm_domain.split_once('.')
                && is_sub_or_equal(parent, zone)
            {
                self.ensure_hierarchy_probed(parent, zone, qtype, include_cname);
            }
            // 父域探测完成后再次进行 O(1) 指纹匹配
            if self.matches_known_wildcard_root(&norm_domain, &candidate_fps) {
                return None;
            }
        }

        // 3. 可信解析器复核（防止劣质公共 DNS 返回污染 IP 绕过泛解析指纹，同时学习污染 IP）
        if self.verify_survivors
            || base_zone.is_some_and(|_| self.parent_has_any_wildcard(&norm_domain, qtype))
        {
            let verified = self.trusted.query(&norm_domain, qtype, include_cname)?;
            if verified.records.is_empty() {
                return None;
            }
            let verified_fps = collect_fingerprints(&verified);
            if self.matches_known_wildcard_root(&norm_domain, &verified_fps) {
                // 仿照 puredns：将该公共 DNS 返回的污染指纹也记入同一泛解析根，加速后续剪枝
                if let Some(zone) = base_zone {
                    self.register_wildcard_fingerprints(zone, &candidate_fps);
                }
                return None;
            }
            return Some(verified);
        }

        Some(candidate)
    }

    /// 判断 `domain` 的任一指纹是否命中已缓存的泛解析根后缀。
    fn matches_known_wildcard_root(&self, domain: &str, fps: &[AnswerFingerprint]) -> bool {
        let guard = self.wildcard_roots.lock();
        for fp in fps {
            if let Some(roots) = guard.get(fp) {
                for root in roots {
                    if is_strict_subdomain(domain, root) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn parent_has_any_wildcard(&self, domain: &str, qtype: u16) -> bool {
        let Some((_, parent)) = domain.split_once('.') else {
            return false;
        };
        let guard = self.level_cache.lock();
        guard
            .get(&(parent.to_string(), qtype))
            .is_some_and(|e| e.is_wildcard)
    }

    fn register_wildcard_fingerprints(&self, root: &str, fps: &[AnswerFingerprint]) {
        let mut guard = self.wildcard_roots.lock();
        for &fp in fps {
            guard
                .entry(fp)
                .or_default()
                .insert(root.to_ascii_lowercase());
        }
    }

    /// 自底向上探测 `start_parent` 直至 `zone`，精准定位泛解析根（如 `*.api.example.com` vs `*.example.com`）。
    fn ensure_hierarchy_probed(
        &self,
        start_parent: &str,
        zone: &str,
        qtype: u16,
        include_cname: bool,
    ) {
        let first = self.probe_single_level(start_parent, qtype, include_cname);
        if !first.is_wildcard {
            return;
        }

        // 若直接父级存在泛解析，继续向更高层祖先递归确认最顶层泛解析根
        let mut deepest_root = start_parent.to_string();
        let mut accumulated_fps = first.fingerprints;
        let mut cur = start_parent;

        while cur != zone {
            let Some((_, next_parent)) = cur.split_once('.') else {
                break;
            };
            if !is_sub_or_equal(next_parent, zone) {
                break;
            }
            let upper = self.probe_single_level(next_parent, qtype, include_cname);
            if upper.is_wildcard {
                deepest_root = next_parent.to_string();
                for fp in upper.fingerprints {
                    if !accumulated_fps.contains(&fp) {
                        accumulated_fps.push(fp);
                    }
                }
                cur = next_parent;
            } else {
                break;
            }
        }

        self.register_wildcard_fingerprints(&deepest_root, &accumulated_fps);
    }

    /// 带 SingleFlight 保护的单层级泛解析随机探测。
    fn probe_single_level(
        &self,
        parent: &str,
        qtype: u16,
        include_cname: bool,
    ) -> LevelProbeEntry {
        let key = (parent.to_string(), qtype);
        if let Some(cached) = self.level_cache.lock().get(&key).cloned() {
            return cached;
        }

        if !self.flight.acquire_or_wait(&key)
            && let Some(cached) = self.level_cache.lock().get(&key).cloned()
        {
            return cached;
        }

        // 执行第 1 个随机子域探测；若无记录说明该层无泛解析，直接负向缓存（仅耗费 1 个查询！）
        let mut fps: SmallVec<[AnswerFingerprint; 4]> = SmallVec::new();
        let first_sub = format!("{}.{parent}", self.probe_labels[0]);
        if let Some(pkt) = self.trusted.query(&first_sub, qtype, include_cname) {
            for fp in collect_fingerprints(&pkt) {
                if !fps.contains(&fp) {
                    fps.push(fp);
                }
            }
        }

        // 若第 1 个随机子域命中泛解析，再继续发剩余 N-1 个探测收集轮询负载均衡池里的其他泛解析 IP
        if !fps.is_empty() {
            for label in &self.probe_labels[1..self.probe_count] {
                let sub = format!("{label}.{parent}");
                if let Some(pkt) = self.trusted.query(&sub, qtype, include_cname) {
                    for fp in collect_fingerprints(&pkt) {
                        if !fps.contains(&fp) {
                            fps.push(fp);
                        }
                    }
                }
            }
        }

        let entry = LevelProbeEntry {
            is_wildcard: !fps.is_empty(),
            fingerprints: fps.clone(),
        };
        if entry.is_wildcard {
            self.register_wildcard_fingerprints(parent, &fps);
        }
        self.level_cache.lock().insert(key.clone(), entry.clone());
        self.flight.release(&key);
        entry
    }
}

/// 提取报文中用于泛解析比对的全部指纹（含记录值与中间 CNAME 链目标，从而天然支持悬空 CNAME 泛解析过滤）。
fn collect_fingerprints(pkt: &ParsedPacket) -> SmallVec<[AnswerFingerprint; 4]> {
    let mut out = SmallVec::new();
    for cname in &pkt.cname_chain {
        let fp = AnswerFingerprint::new(TYPE_CNAME, cname);
        if !out.contains(&fp) {
            out.push(fp);
        }
    }
    for rec in &pkt.records {
        let fp = AnswerFingerprint::new(rec.rtype, &rec.value);
        if !out.contains(&fp) {
            out.push(fp);
        }
    }
    out
}

#[inline]
fn is_strict_subdomain(domain: &str, root: &str) -> bool {
    domain.len() > root.len()
        && domain.ends_with(root)
        && domain.as_bytes()[domain.len() - root.len() - 1] == b'.'
}

#[inline]
fn is_sub_or_equal(domain: &str, root: &str) -> bool {
    domain == root || is_strict_subdomain(domain, root)
}

// ───────────────────── Stage 0: 公共 DNS 列表快速洗池（剔除超时与 NXDOMAIN 劫持节点） ─────────────────────

/// 在开扫前高速并发探测候选公共 DNS 服务器池：
/// 发送随机不存在域名 `<rand>.com` 查询，仅保留在 `timeout` 内正确返回 `NXDOMAIN` 的干净解析器！
/// （若池规模 <= 16 且用户未传大文件，通常无需洗池；大列表数千公共 DNS 在 ~1.2 秒内洗完）
pub fn scrub_public_resolvers(
    candidates: &[SocketAddr],
    ipv6: bool,
    timeout: Duration,
) -> Vec<SocketAddr> {
    if candidates.is_empty() {
        return Vec::new();
    }

    let bind_addr = if ipv6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return candidates.to_vec();
    };
    let _ = sock.set_nonblocking(true);

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x12345678);
    let nx_domain = format!("nxcheck-{nonce:016x}.com");

    let mut tx_buf = [0u8; 512];
    let mut rx_buf = [0u8; 1536];
    let mut alive_healthy = vec![false; candidates.len()];
    let mut addr_to_idx: FxHashMap<SocketAddr, usize> = FxHashMap::default();
    for (i, &sa) in candidates.iter().enumerate() {
        addr_to_idx.insert(sa, i);
    }

    let mut qhash_expected = 0u64;
    let start = Instant::now();
    let deadline = start + timeout;
    let mut send_idx = 0usize;

    while Instant::now() < deadline {
        // 每轮平滑突发发送 256 个探测包，避免瞬间撑爆本地缓冲
        let batch_end = (send_idx + 256).min(candidates.len());
        while send_idx < batch_end {
            let txid = ((send_idx as u16) ^ 0xA55A).wrapping_add(1);
            if let Ok((qlen, qh)) =
                encode_query(&mut tx_buf, txid, &nx_domain, wire::TYPE_A, true, None)
            {
                qhash_expected = qh;
                let _ = sock.send_to(&tx_buf[..qlen], candidates[send_idx]);
            }
            send_idx += 1;
        }

        // 非阻塞批量收割响应
        for _ in 0..512 {
            match sock.recv_from(&mut rx_buf) {
                Ok((n, src)) => {
                    if let Some(&idx) = addr_to_idx.get(&src)
                        && let Ok(hdr) = inspect_response(&rx_buf[..n])
                    {
                        let expected_txid = ((idx as u16) ^ 0xA55A).wrapping_add(1);
                        if hdr.txid == expected_txid
                            && hdr.qname_hash == qhash_expected
                            && hdr.rcode == RCODE_NXDOMAIN
                            && hdr.ancount == 0
                        {
                            alive_healthy[idx] = true;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        if send_idx >= candidates.len() && alive_healthy.iter().all(|&ok| ok) {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let clean: Vec<SocketAddr> = candidates
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(i, sa)| alive_healthy[i].then_some(sa))
        .collect();

    // 若网络离线或防火墙拦截全部探测，保底返回原列表避免误清空
    if clean.is_empty() {
        candidates.to_vec()
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strict_subdomain_boundary_prevents_shared_cdn_deletion() {
        // 验证：*.dev.example.com 的泛解析指纹只会拦截 xxx.dev.example.com，
        // 绝不会像 shuffledns 那样误删共享同一 Cloudflare IP 的 docs.example.com 或 other.com！
        assert!(is_strict_subdomain("a.dev.example.com", "dev.example.com"));
        assert!(!is_strict_subdomain("dev.example.com", "dev.example.com"));
        assert!(!is_strict_subdomain("docs.example.com", "dev.example.com"));
        assert!(!is_strict_subdomain("mydev.example.com", "dev.example.com"));
        assert!(!is_strict_subdomain("app.other.com", "dev.example.com"));
    }
}
