//! 流式输入加载器：DNS 服务器列表、目标域名流、字典流、`{}`/`FUZZ` 占位符展开、主域名探测。
//!
//! 专为千万级（10M+）域名与超大字典设计：
//! - 直接批量查询模式（无字典）：1MB `BufReader` 纯流式逐行读取，内存占用恒定 O(1)（< 4MB）；
//! - 字典 × 目标笛卡尔积模式：支持 `{}` 与 `FUZZ` 任意位置占位符（如 `a.{}.b.com`、`{}-api.b.com`），
//!   支持 `--include-apex` 同时探测主域名本身，自适应流式迭代杜绝磁盘预落盘（规避 dnsx HybridMap 写爆磁盘问题）；
//! - 按 `TASK_CHUNK_SIZE`（256 条/批）打包投递给工作线程，将跨线程通道同步开销降低 256 倍。

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use crossbeam_channel::Sender;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::servers::{self, Region};

/// 跨线程通道每批打包的任务数（大幅降低千万级域名下的 channel 竞争）。
pub const TASK_BATCH_SIZE: usize = 256;

/// 内置精简高频子域名字典（当用户使用 `--builtin-words` 时启用）。
pub const BUILTIN_SUBDOMAIN_WORDS: &[&str] = &[
    "www", "mail", "api", "dev", "test", "staging", "stage", "prod", "admin", "portal", "vpn",
    "m", "mobile", "app", "apps", "cdn", "static", "assets", "img", "images", "media", "docs",
    "blog", "shop", "store", "auth", "sso", "login", "id", "oauth", "git", "gitlab", "github",
    "jenkins", "ci", "cd", "grafana", "prometheus", "monitor", "status", "k8s", "kube", "docker",
    "registry", "harbor", "nexus", "sonar", "jira", "confluence", "wiki", "oa", "erp", "crm",
    "hr", "pay", "billing", "ws", "wss", "gateway", "gw", "edge", "proxy", "ns1", "ns2", "ns3",
    "ns4", "mx", "mx1", "mx2", "smtp", "pop", "imap", "webmail", "autodiscover", "autoconfig",
    "ftp", "sftp", "ssh", "jump", "bastion", "db", "mysql", "postgres", "redis", "mongo", "es",
    "search", "kafka", "mq", "oss", "s3", "cos", "obs", "backup", "bak", "old", "new", "beta",
    "alpha", "preview", "demo", "sandbox", "uat", "qa", "internal", "intra", "corp", "office",
    " console", "dashboard", "panel", "manage", "mgr", "cms", "support", "help", "download", "dl",
    "update", "upgrade", "files", "upload", "video", "live", "stream", "push", "notify", "msg",
    "chat", "ai", "llm", "mcp", "rpc", "grpc", "graphql", "v1", "v2", "v3", "api-dev", "api-test",
    "api-prod", "dev-api", "test-api",
];

/// 单条待探测域名任务（同一域名可一次携带多个待查记录类型，或由引擎逐类型展开）。
#[derive(Debug, Clone)]
pub struct DomainItem {
    /// 实际发起查询的域名（ASCII / Punycode 规范化前或规范化后均可，wire 层支持非 ASCII）
    pub domain: String,
    /// 若来自子域名爆破或启用泛解析检测，标记其所属基础主域名（用于泛解析根边界判定）
    pub base_zone: Option<Arc<str>>,
    /// 是否为主域名本身（Apex），主域名自身永不被泛解析过滤器误删
    pub is_apex: bool,
    /// 可选覆盖记录类型（用于运行时动态 `add-types` 仅补扫新增记录类型，None 表示使用当前全局类型集）
    pub override_qtypes: Option<SmallVec<[u16; 2]>>,
}

/// 目标模板类型（预解析占位符结构，避免热路径重复字符串搜索）。
#[derive(Debug, Clone)]
pub(crate) enum TargetPattern {
    /// 普通主域名（如 `example.com`），字典模式下拼接 `{word}.{domain}`
    Plain {
        domain: String,
        zone: Arc<str>,
    },
    /// 含 `{}` 或 `FUZZ` 占位符的模板（如 `a.{}.b.com` 或 `{}-api.{}.b.com`）
    Placeholder {
        /// 被占位符切分后的固定片段，长度为 `placeholders + 1`
        segments: Vec<String>,
        /// 从固定末尾片段推导出的基础域名边界（供泛解析过滤使用）
        zone: Arc<str>,
        /// 去掉占位符后对应的主域名（供 `--include-apex` 使用，若可推导）
        apex_candidate: Option<String>,
    },
}

impl TargetPattern {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let cleaned = clean_target_line(raw)?;
        if cleaned.contains("{}") || cleaned.contains("FUZZ") {
            // 统一将 FUZZ 视作 {} 切分
            let normalized = cleaned.replace("FUZZ", "{}");
            let segments: Vec<String> = normalized.split("{}").map(|s| s.to_string()).collect();
            let zone = infer_zone_from_segments(&segments);
            let apex_candidate = derive_apex_from_segments(&segments);
            Some(Self::Placeholder {
                segments,
                zone: Arc::from(zone),
                apex_candidate,
            })
        } else {
            let zone: Arc<str> = Arc::from(cleaned.as_str());
            Some(Self::Plain {
                domain: cleaned,
                zone,
            })
        }
    }

    pub(crate) fn canonical_key(&self) -> String {
        match self {
            Self::Plain { domain, .. } => domain.clone(),
            Self::Placeholder { segments, .. } => segments.join("{}"),
        }
    }

    pub(crate) fn is_placeholder(&self) -> bool {
        matches!(self, Self::Placeholder { .. })
    }

    #[inline]
    pub(crate) fn expand_word(&self, word: &str) -> Option<DomainItem> {
        let w = word.trim().trim_matches('.');
        if w.is_empty() {
            return None;
        }
        match self {
            Self::Plain { domain, zone } => {
                if w == "@" {
                    return Some(DomainItem {
                        domain: domain.clone(),
                        base_zone: Some(Arc::clone(zone)),
                        is_apex: true,
                        override_qtypes: None,
                    });
                }
                let mut full = String::with_capacity(w.len() + 1 + domain.len());
                full.push_str(w);
                full.push('.');
                full.push_str(domain);
                Some(DomainItem {
                    domain: full,
                    base_zone: Some(Arc::clone(zone)),
                    is_apex: false,
                    override_qtypes: None,
                })
            }
            Self::Placeholder { segments, zone, .. } => {
                if w == "@" {
                    return self.apex_item();
                }
                let extra_len: usize = segments.iter().map(|s| s.len()).sum::<usize>()
                    + w.len() * segments.len().saturating_sub(1);
                let mut full = String::with_capacity(extra_len);
                for (i, seg) in segments.iter().enumerate() {
                    if i > 0 {
                        full.push_str(w);
                    }
                    full.push_str(seg);
                }
                let trimmed = full.trim_matches('.');
                if trimmed.is_empty() || trimmed.contains("..") {
                    return None;
                }
                let final_domain = if trimmed.len() == full.len() {
                    full
                } else {
                    trimmed.to_string()
                };
                Some(DomainItem {
                    domain: final_domain,
                    base_zone: Some(Arc::clone(zone)),
                    is_apex: false,
                    override_qtypes: None,
                })
            }
        }
    }

    #[inline]
    pub(crate) fn apex_item(&self) -> Option<DomainItem> {
        match self {
            Self::Plain { domain, zone } => Some(DomainItem {
                domain: domain.clone(),
                base_zone: Some(Arc::clone(zone)),
                is_apex: true,
                override_qtypes: None,
            }),
            Self::Placeholder {
                zone,
                apex_candidate: Some(apex),
                ..
            } => Some(DomainItem {
                domain: apex.clone(),
                base_zone: Some(Arc::clone(zone)),
                is_apex: true,
                override_qtypes: None,
            }),
            Self::Placeholder {
                apex_candidate: None,
                ..
            } => None,
        }
    }
}

/// 从占位符右侧最后一个静态片段提取基础域名（如 `a.{}.b.example.com` -> `b.example.com`）。
fn infer_zone_from_segments(segments: &[String]) -> String {
    if let Some(last) = segments.last() {
        let trimmed = last.trim_start_matches('.').trim_end_matches('.');
        if trimmed.contains('.') {
            return trimmed.to_ascii_lowercase();
        }
    }
    "root".to_string()
}

/// 推导占位符模板对应的主域名（如 `{}.example.com` -> `example.com`，`a.{}.b.com` -> `a.b.com`）。
fn derive_apex_from_segments(segments: &[String]) -> Option<String> {
    let mut joined = String::new();
    for seg in segments {
        joined.push_str(seg);
    }
    while joined.contains("..") {
        joined = joined.replace("..", ".");
    }
    let clean = joined.trim_matches('.').to_string();
    if clean.contains('.') && !clean.is_empty() {
        Some(clean)
    } else {
        None
    }
}

/// 快速清洗输入行：去注释、去首尾空白、从 URL/邮箱中提取主机名（同时完整保留 `{}` 和 `FUZZ`）。
pub fn clean_target_line(line: &str) -> Option<String> {
    let mut s = line.trim();
    if s.is_empty() || s.starts_with('#') || s.starts_with("//") || s.starts_with(';') {
        return None;
    }
    // 行内注释剥离（如 `example.com # main site`）
    if let Some((before, _)) = s.split_once('#') {
        s = before.trim();
    }
    if s.is_empty() {
        return None;
    }

    // 快速剥离常见 URL 协议前缀与路径/端口（不破坏 `{}` 占位符）
    if let Some((_scheme, rest)) = s.split_once("://") {
        s = rest;
    }
    if let Some((host_part, _path)) = s.split_once('/') {
        s = host_part;
    }
    if let Some((host_part, _query)) = s.split_once('?') {
        s = host_part;
    }
    if let Some((_user, host_part)) = s.rsplit_once('@')
        && !host_part.is_empty()
    {
        s = host_part;
    }
    // 剥离非 IPv6 的 `:port`（单次定位冒号，避免多次遍历字节切片）
    if !s.starts_with('[')
        && let Some((h, rest)) = s.split_once(':')
        && !rest.contains(':')
    {
        s = h;
    }

    let trimmed = s.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }

    // 保留 FUZZ 大写关键字以便识别，其余 ASCII 统一转小写
    if trimmed.contains("FUZZ") {
        let parts: Vec<String> = trimmed
            .split("FUZZ")
            .map(|p| p.to_ascii_lowercase())
            .collect();
        Some(parts.join("FUZZ"))
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

/// 若查询纯 PTR 且输入是裸 IPv4/IPv6 地址，自动转为 `.in-addr.arpa` / `.ip6.arpa`。
pub fn maybe_ip_to_arpa(domain: &str, only_ptr: bool) -> String {
    if !only_ptr {
        return domain.to_string();
    }
    match domain.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(v6)) => {
            let mut out = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                let lo = byte & 0x0F;
                let hi = byte >> 4;
                out.push(char::from_digit(lo as u32, 16).unwrap_or('0'));
                out.push('.');
                out.push(char::from_digit(hi as u32, 16).unwrap_or('0'));
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
        Err(_) => domain.to_string(),
    }
}

/// 从常见公开域名推导二/三级可注册根域（供纯子域名列表启用 `--wildcard` 时定位根边界）。
pub fn guess_registrable_zone(domain: &str) -> String {
    let labels: Vec<&str> = domain.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return domain.to_string();
    }
    let last = labels[labels.len() - 1];
    let second = labels[labels.len() - 2];
    // 常见双后缀二级顶级域（如 .com.cn, .co.uk, .org.cn, .gov.cn, .net.cn, .com.au, .co.jp）
    let is_compound_tld = last.len() == 2
        && matches!(
            second,
            "com" | "net" | "org" | "gov" | "edu" | "co" | "ac" | "ne" | "or"
        );
    let keep = if is_compound_tld && labels.len() >= 3 {
        3
    } else {
        2
    };
    labels[labels.len() - keep..].join(".")
}

// ───────────────────── DNS 服务器列表加载 ─────────────────────

/// 解析单条 DNS 服务器地址字符串（支持 `8.8.8.8`、`8.8.8.8:5353`、`[2001:4860:4860::8888]:53` 或域名）。
pub fn parse_resolver_addr(raw: &str, resolve_hostnames: bool) -> Option<SocketAddr> {
    let mut s = raw.trim();
    if s.is_empty() || s.starts_with('#') || s.starts_with(';') || s.starts_with("//") {
        return None;
    }
    if let Some((before, _)) = s.split_once('#') {
        s = before.trim();
    }
    // 兼容空白分隔后带描述的公共列表（如 `8.8.8.8 Google`）
    if let Some((first_tok, _)) = s.split_once(char::is_whitespace) {
        s = first_tok.trim();
    }
    s = s.strip_prefix('@').unwrap_or(s);
    s = s.strip_prefix("udp://").unwrap_or(s);
    if s.is_empty()
        || s.starts_with("https://")
        || s.starts_with("http://")
        || s.starts_with("tls://")
        || s.starts_with("quic://")
    {
        return None;
    }

    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    if resolve_hostnames {
        let with_port = if s.contains(':') {
            s.to_string()
        } else {
            format!("{s}:53")
        };
        if let Ok(mut iter) = with_port.to_socket_addrs() {
            return iter.next();
        }
    }
    None
}

/// 加载扫描器使用的 UDP 解析器池（去重保序，支持文件、命令行、内置列表与 IPv4/IPv6 过滤）。
pub fn load_resolvers(
    resolver_files: &[String],
    cli_servers: &[String],
    region: Option<Region>,
    ipv4_only: bool,
    ipv6_only: bool,
) -> Result<(Vec<SocketAddr>, bool)> {
    let mut seen = FxHashSet::default();
    let mut out = Vec::new();

    for path in resolver_files {
        let reader: Box<dyn BufRead> = if path == "-" {
            Box::new(BufReader::with_capacity(256 * 1024, io::stdin()))
        } else {
            let f =
                File::open(path).with_context(|| format!("读取 DNS 列表文件失败: `{path}`"))?;
            Box::new(BufReader::with_capacity(512 * 1024, f))
        };
        for line in reader.lines() {
            let line = line?;
            // 大型 resolvers.txt 中仅解析纯 IP/IP:port，避免对脏行阻塞 DNS 解析
            if let Some(sa) = parse_resolver_addr(&line, false)
                && seen.insert(sa)
            {
                out.push(sa);
            }
        }
    }

    for srv in cli_servers {
        for part in srv.split(',') {
            if let Some(sa) = parse_resolver_addr(part, true)
                && seen.insert(sa)
            {
                out.push(sa);
            }
        }
    }

    // 未指定任何自定义服务器时：加载内置 Global/CN 服务器 + 系统 DNS
    if out.is_empty() {
        for s in servers::servers_by_region(region) {
            let sa = SocketAddr::new(s.ip, 53);
            if seen.insert(sa) {
                out.push(sa);
            }
        }
        if region.is_none()
            && let Ok((cfg, _)) = hickory_resolver::system_conf::read_system_conf()
        {
            for ns in cfg.name_servers() {
                let sa = SocketAddr::new(ns.ip, 53);
                if seen.insert(sa) {
                    out.push(sa);
                }
            }
        }
    }

    // 按协议族过滤，确保同一个未连接 UDP Socket 地址族一致
    let v4_list: Vec<SocketAddr> = out.iter().copied().filter(|a| a.is_ipv4()).collect();
    let v6_list: Vec<SocketAddr> = out.iter().copied().filter(|a| a.is_ipv6()).collect();

    let (selected, use_ipv6) = if ipv6_only {
        (v6_list, true)
    } else if ipv4_only || !v4_list.is_empty() {
        (v4_list, false)
    } else {
        (v6_list, true)
    };

    if selected.is_empty() {
        bail!("未找到任何可用的 DNS 服务器地址（请检查 --resolvers / --server 或 -4/-6 选项）");
    }

    Ok((selected, use_ipv6))
}

/// 加载可信解析器池（供泛解析根探测与污染复核使用）。
pub fn load_trusted_resolvers(
    trusted_files: &[String],
    trusted_cli: &[String],
    use_ipv6: bool,
) -> Result<Vec<SocketAddr>> {
    if !trusted_files.is_empty() || !trusted_cli.is_empty() {
        let (list, _) = load_resolvers(
            trusted_files,
            trusted_cli,
            None,
            !use_ipv6,
            use_ipv6,
        )?;
        return Ok(list);
    }

    // 默认内置高信誉无劫持全球 + 国内公共 DNS
    let mut out = Vec::new();
    for s in servers::BUILTIN_SERVERS {
        // 排除偶发存在运营商缓存劫持的节点，保留旗舰级可信递归
        if matches!(
            s.name,
            "cloudflare" | "cloudflare-2" | "google" | "google-2" | "quad9" | "alidns" | "tencent"
        ) {
            let sa = SocketAddr::new(s.ip, 53);
            if sa.is_ipv6() == use_ipv6 {
                out.push(sa);
            }
        }
    }
    Ok(out)
}

// ───────────────────── 流式目标与字典生成器 ─────────────────────

/// 目标生成配置。
#[derive(Debug, Clone)]
pub struct TargetGenConfig {
    /// 命令行直接传入的目标或模板（如 `example.com`、`a.{}.b.com`）
    pub inline_targets: Vec<String>,
    /// 目标域名列表文件（`-` 表示 stdin）
    pub domain_files: Vec<String>,
    /// 是否自动从管道 stdin 读取目标域名
    pub read_stdin_targets: bool,
    /// 子域名字典文件列表（`-` 表示 stdin）
    pub wordlist_files: Vec<String>,
    /// 行内字面量字典词条（`-W/--words`，已按分隔符切分、trim、小写去重）
    pub inline_words: Vec<String>,
    /// 是否启用内置高频子域名字典
    pub use_builtin_wordlist: bool,
    /// 子域名扫描时是否同时探测主域名本身（Apex）
    pub include_apex: bool,
    /// 是否为纯列表模式填充根域以进行泛解析过滤
    pub tag_zone_for_plain_list: bool,
    /// 是否仅查 PTR（启用裸 IP 自动转 `.in-addr.arpa`）
    pub only_ptr: bool,
}

/// 紧凑内存词表（仅当需要对超大目标文件重复遍历词表或动态热更新时按需驻留）。
#[derive(Default)]
pub(crate) struct CompactWordlist {
    buf: String,
    spans: Vec<(u32, u16)>,
}

/// 把单次 `-W/--words` 传入的行内字面量切分为多个字典词条。
///
/// 分隔符支持：英文逗号 `,`、分号 `;`、竖线 `|`、空格、Tab、换行、回车，
/// 以及字面量转义序列 `\n` / `\r` / `\t`（便于 shell 单引号内书写）。
/// 每项前后自动 trim，空项丢弃，统一小写并去重（保序）。
pub fn split_inline_words(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = raw.chars().peekable();

    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if let Some(norm) = CompactWordlist::normalize_word(cur)
            && !out.contains(&norm)
        {
            out.push(norm);
        }
        cur.clear();
    };

    while let Some(ch) = chars.next() {
        let is_delim = match ch {
            ',' | ';' | '|' | ' ' | '\t' | '\n' | '\r' => true,
            '\\' => match chars.peek().copied() {
                Some('n') | Some('r') | Some('t') => {
                    chars.next();
                    true
                }
                _ => false,
            },
            _ => false,
        };
        if is_delim {
            flush(&mut cur, &mut out);
        } else {
            cur.push(ch);
        }
    }
    flush(&mut cur, &mut out);
    out
}

/// 汇总多个 `-W/--words` 参数（每个参数内部再按分隔符切分），全局去重保序。
pub fn parse_inline_words(raws: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in raws {
        for word in split_inline_words(raw) {
            if !out.contains(&word) {
                out.push(word);
            }
        }
    }
    out
}

impl CompactWordlist {
    pub(crate) fn load(
        files: &[String],
        inline_words: &[String],
        use_builtin: bool,
    ) -> Result<Self> {
        let mut wl = Self::default();
        if use_builtin {
            for &w in BUILTIN_SUBDOMAIN_WORDS {
                wl.push_word_str(w);
            }
        }
        for w in inline_words {
            wl.push_word_str(w);
        }
        for path in files {
            let mut reader: Box<dyn BufRead> = if path == "-" {
                Box::new(BufReader::with_capacity(256 * 1024, io::stdin()))
            } else {
                let f = File::open(path).with_context(|| format!("读取字典文件失败: `{path}`"))?;
                Box::new(BufReader::with_capacity(1024 * 1024, f))
            };
            // 复用单行缓冲，消除超大字典每行 1 次 String 堆分配
            let mut line_buf = String::with_capacity(256);
            loop {
                line_buf.clear();
                let n = reader.read_line(&mut line_buf)?;
                if n == 0 {
                    break;
                }
                wl.push_word_str(&line_buf);
            }
        }
        Ok(wl)
    }

    #[inline]
    pub(crate) fn normalize_word(raw: &str) -> Option<String> {
        let mut w = raw.trim();
        if w.is_empty() || w.starts_with('#') {
            return None;
        }
        if let Some((before, _)) = w.split_once('#') {
            w = before.trim();
        }
        let w = w.trim_matches('.');
        if w.is_empty() || w.len() > 250 {
            return None;
        }
        Some(w.to_ascii_lowercase())
    }

    #[inline]
    pub(crate) fn push_word_str(&mut self, raw: &str) -> Option<&str> {
        let norm = Self::normalize_word(raw)?;
        if self.buf.len() + norm.len() > u32::MAX as usize {
            return None;
        }
        let start = self.buf.len() as u32;
        let len = norm.len() as u16;
        self.buf.push_str(&norm);
        self.spans.push((start, len));
        Some(&self.buf[start as usize..start as usize + len as usize])
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.spans.len()
    }

    #[inline]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.spans.iter().map(|&(off, len)| {
            let s = off as usize;
            let e = s + len as usize;
            &self.buf[s..e]
        })
    }

    #[inline]
    pub(crate) fn iter_from(&self, start_idx: usize) -> impl Iterator<Item = &str> {
        self.spans[start_idx.min(self.spans.len())..]
            .iter()
            .map(|&(off, len)| {
                let s = off as usize;
                let e = s + len as usize;
                &self.buf[s..e]
            })
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }
}

/// 在独立后台流线程中生成域名批次并推入有界通道 `tx`。
///
/// 返回总计投递的唯一/展开后域名任务数。
pub fn stream_targets_into_channel(
    cfg: TargetGenConfig,
    tx: Sender<Vec<DomainItem>>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
) -> Result<u64> {
    let has_wordlist = !cfg.wordlist_files.is_empty()
        || !cfg.inline_words.is_empty()
        || cfg.use_builtin_wordlist;
    let mut batch = Vec::with_capacity(TASK_BATCH_SIZE);
    let mut total_emitted = 0u64;

    let mut push_item = |mut item: DomainItem| -> bool {
        if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            return false;
        }
        if cfg.only_ptr {
            item.domain = maybe_ip_to_arpa(&item.domain, true);
        }
        batch.push(item);
        total_emitted += 1;
        if batch.len() >= TASK_BATCH_SIZE {
            let full = core::mem::replace(&mut batch, Vec::with_capacity(TASK_BATCH_SIZE));
            if tx.send(full).is_err() {
                return false;
            }
        }
        true
    };

    if !has_wordlist {
        // ── 路径 1：无字典（但检查是否有内联模板无字典错误）→ 纯 O(1) 内存流式直读千万级域名 ──
        for raw in &cfg.inline_targets {
            if let Some(d) = clean_target_line(raw) {
                if d.contains("{}") || d.contains("FUZZ") {
                    bail!(
                        "目标 `{d}` 包含占位符 `{{}}`/`FUZZ`，请通过 `-w/--wordlist <FILE>`、`-W/--words <LIST>` 或 `--builtin-words` 指定字典"
                    );
                }
                let base_zone = if cfg.tag_zone_for_plain_list {
                    Some(Arc::<str>::from(guess_registrable_zone(&d)))
                } else {
                    None
                };
                if !push_item(DomainItem {
                    domain: d,
                    base_zone,
                    is_apex: false,
                    override_qtypes: None,
                }) {
                    return Ok(total_emitted);
                }
            }
        }

        let mut sources: Vec<String> = cfg.domain_files.clone();
        if cfg.read_stdin_targets && !sources.iter().any(|s| s == "-") {
            sources.push("-".to_string());
        }

        // 千万级域名热路径优化：
        // 1. 复用单行缓冲（read_line）替代 `lines()`，消除每行 1 次 String 堆分配；
        // 2. 可注册根域 `Arc<str>` 缓存，将每行 2 次分配（guess + Arc::from）压缩为整场仅数千次。
        let mut zone_cache: FxHashMap<String, Arc<str>> = FxHashMap::default();
        let mut line_buf = String::with_capacity(512);

        for src in &sources {
            let mut reader: Box<dyn BufRead> = if src == "-" {
                Box::new(BufReader::with_capacity(1024 * 1024, io::stdin()))
            } else {
                let f =
                    File::open(src).with_context(|| format!("读取目标列表文件失败: `{src}`"))?;
                Box::new(BufReader::with_capacity(1024 * 1024, f))
            };

            loop {
                line_buf.clear();
                let n = reader.read_line(&mut line_buf)?;
                if n == 0 {
                    break;
                }
                let Some(d) = clean_target_line(&line_buf) else {
                    continue;
                };
                let base_zone = if cfg.tag_zone_for_plain_list {
                    let zone = guess_registrable_zone(&d);
                    Some(
                        zone_cache
                            .entry(zone.clone())
                            .or_insert_with(|| Arc::from(zone))
                            .clone(),
                    )
                } else {
                    None
                };
                if !push_item(DomainItem {
                    domain: d,
                    base_zone,
                    is_apex: false,
                    override_qtypes: None,
                }) {
                    return Ok(total_emitted);
                }
            }
        }
    } else {
        // ── 路径 2：字典展开模式（子域名爆破 / `{}` / `FUZZ` 占位符替换） ──
        // 自适应策略：先尝试收集最多 32,768 个目标模板；
        // - 若目标数 <= 32,768 且字典非 stdin，则将目标驻留内存并纯流式读取超大字典（支持百 GB 字典零内存膨胀）；
        // - 若目标文件本身也是千万级或字典来自 stdin，则使用 CompactWordlist 驻留词表并流式遍历目标文件。
        const INLINE_TARGET_CAP: usize = 32_768;
        let wordlist_uses_stdin = cfg.wordlist_files.iter().any(|p| p == "-");

        let mut buffered_patterns: Vec<TargetPattern> = Vec::new();
        for raw in &cfg.inline_targets {
            if let Some(pat) = TargetPattern::parse(raw) {
                buffered_patterns.push(pat);
            }
        }

        let mut target_sources: Vec<String> = cfg.domain_files.clone();
        if cfg.read_stdin_targets && !wordlist_uses_stdin && !target_sources.iter().any(|s| s == "-")
        {
            target_sources.push("-".to_string());
        }

        // 若目标来源只有小文件/内存且不含海量数据，检查是否能全部装入 buffered_patterns
        let can_preload_all_targets = !wordlist_uses_stdin
            && target_sources.iter().all(|s| s != "-")
            && {
                let mut ok = true;
                for src in &target_sources {
                    let meta = std::fs::metadata(src)
                        .with_context(|| format!("读取目标列表文件失败: `{src}`"))?;
                    // 文件大于 2MB 时视为大目标列表，改走流式目标路径
                    if meta.len() > 2 * 1024 * 1024 {
                        ok = false;
                        break;
                    }
                }
                ok
            };

        if can_preload_all_targets {
            for src in &target_sources {
                let f =
                    File::open(src).with_context(|| format!("读取目标列表文件失败: `{src}`"))?;
                let reader = BufReader::with_capacity(256 * 1024, f);
                for line in reader.lines() {
                    let line = line?;
                    if let Some(pat) = TargetPattern::parse(&line) {
                        buffered_patterns.push(pat);
                    }
                }
            }
            if buffered_patterns.is_empty() {
                bail!("未找到有效的扫描目标域名");
            }
            if buffered_patterns.len() <= INLINE_TARGET_CAP {
                // 先按需投递主域名本身（Apex）
                if cfg.include_apex {
                    for pat in &buffered_patterns {
                        if let Some(apex) = pat.apex_item()
                            && !push_item(apex)
                        {
                            return Ok(total_emitted);
                        }
                    }
                }
                // 纯流式遍历字典文件 × 目标模板（支持无限大字典文件！）
                if cfg.use_builtin_wordlist {
                    for &w in BUILTIN_SUBDOMAIN_WORDS {
                        for pat in &buffered_patterns {
                            if let Some(item) = pat.expand_word(w)
                                && !(cfg.include_apex && item.is_apex)
                                && !push_item(item)
                            {
                                return Ok(total_emitted);
                            }
                        }
                    }
                }
                // 行内字面量词条（`-W/--words`）
                for w in &cfg.inline_words {
                    for pat in &buffered_patterns {
                        if let Some(item) = pat.expand_word(w)
                            && !(cfg.include_apex && item.is_apex)
                            && !push_item(item)
                        {
                            return Ok(total_emitted);
                        }
                    }
                }
                for wpath in &cfg.wordlist_files {
                    let f = File::open(wpath)
                        .with_context(|| format!("读取字典文件失败: `{wpath}`"))?;
                    let reader = BufReader::with_capacity(1024 * 1024, f);
                    for line in reader.lines() {
                        let word = line?;
                        let w = word.trim();
                        if w.is_empty() || w.starts_with('#') {
                            continue;
                        }
                        for pat in &buffered_patterns {
                            if let Some(item) = pat.expand_word(w)
                                && !(cfg.include_apex && item.is_apex)
                                && !push_item(item)
                            {
                                return Ok(total_emitted);
                            }
                        }
                    }
                }
                if !batch.is_empty() {
                    let _ = tx.send(batch);
                }
                return Ok(total_emitted);
            }
        }

        // 大规模目标流（或 stdin 字典）路径：加载紧凑词表，流式扫描千万级目标
        let words =
            CompactWordlist::load(&cfg.wordlist_files, &cfg.inline_words, cfg.use_builtin_wordlist)?;
        if words.is_empty() {
            bail!("字典为空，无法展开子域名或占位符");
        }

        let mut expand_one_pattern = |pat: &TargetPattern| -> bool {
            if cfg.include_apex
                && let Some(apex) = pat.apex_item()
                && !push_item(apex)
            {
                return false;
            }
            for w in words.iter() {
                if let Some(item) = pat.expand_word(w) {
                    if cfg.include_apex && item.is_apex {
                        continue;
                    }
                    if !push_item(item) {
                        return false;
                    }
                }
            }
            true
        };

        for pat in &buffered_patterns {
            if !expand_one_pattern(pat) {
                return Ok(total_emitted);
            }
        }

        for src in &target_sources {
            let reader: Box<dyn BufRead> = if src == "-" {
                Box::new(BufReader::with_capacity(512 * 1024, io::stdin()))
            } else {
                let f =
                    File::open(src).with_context(|| format!("读取目标列表文件失败: `{src}`"))?;
                Box::new(BufReader::with_capacity(1024 * 1024, f))
            };
            for line in reader.lines() {
                let line = line?;
                if let Some(pat) = TargetPattern::parse(&line)
                    && !expand_one_pattern(&pat)
                {
                    return Ok(total_emitted);
                }
            }
        }
    }

    if !batch.is_empty() {
        let _ = tx.send(batch);
    }
    Ok(total_emitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_placeholder_and_fuzz_expansion() {
        let p1 = TargetPattern::parse("a.{}.b.com").unwrap();
        let item = p1.expand_word("dev").unwrap();
        assert_eq!(item.domain, "a.dev.b.com");
        assert_eq!(item.base_zone.as_deref(), Some("b.com"));
        assert!(!item.is_apex);

        let apex = p1.apex_item().unwrap();
        assert_eq!(apex.domain, "a.b.com");
        assert!(apex.is_apex);

        let p2 = TargetPattern::parse("https://api-FUZZ.svc.Example.com/v1#comment").unwrap();
        let item2 = p2.expand_word("prod").unwrap();
        assert_eq!(item2.domain, "api-prod.svc.example.com");
        assert_eq!(item2.base_zone.as_deref(), Some("svc.example.com"));
    }

    #[test]
    fn test_plain_subdomain_and_at_apex() {
        let p = TargetPattern::parse("Example.COM.").unwrap();
        assert_eq!(p.expand_word("www").unwrap().domain, "www.example.com");
        let at = p.expand_word("@").unwrap();
        assert_eq!(at.domain, "example.com");
        assert!(at.is_apex);
    }
    #[test]
    fn test_split_inline_words_delimiters_and_trim() {
        // 字面量 \n 转义序列 + 逗号/空格/竖线/分号
        assert_eq!(
            split_inline_words(" a\\nb,c d.app|e;f "),
            vec!["a", "b", "c", "d.app", "e", "f"]
        );
        // 真实换行 / Tab / 回车 以及大小写去重
        assert_eq!(
            split_inline_words("www, WWW;api\n dev\tmail\rfoo|bar"),
            vec!["www", "api", "dev", "mail", "foo", "bar"]
        );
        // 多个 -W 参数之间也去重保序
        let raws = vec!["a,b".to_string(), "b,c".to_string()];
        assert_eq!(parse_inline_words(&raws), vec!["a", "b", "c"]);
        // 纯分隔符 / 空串不产生词条
        assert!(split_inline_words(" , ; | \t \n ").is_empty());
    }

    #[test]
    fn test_stream_targets_with_inline_words() {
        let (tx, rx) = crossbeam_channel::bounded(8);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cfg = TargetGenConfig {
            inline_targets: vec!["example.com".to_string()],
            domain_files: vec![],
            read_stdin_targets: false,
            wordlist_files: vec![],
            inline_words: parse_inline_words(&["api,www;dev|Mail".to_string()]),
            use_builtin_wordlist: false,
            include_apex: true,
            tag_zone_for_plain_list: false,
            only_ptr: false,
        };
        let total = stream_targets_into_channel(cfg, tx, stop).unwrap();
        let mut got = Vec::new();
        while let Ok(batch) = rx.try_recv() {
            for item in batch {
                got.push(item.domain);
            }
        }
        assert_eq!(total, 5);
        assert_eq!(got.len(), 5);
        for expect in [
            "example.com",
            "api.example.com",
            "www.example.com",
            "dev.example.com",
            "mail.example.com",
        ] {
            assert!(got.contains(&expect.to_string()), "missing {expect} in {got:?}");
        }
    }
}
