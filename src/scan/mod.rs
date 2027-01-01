//! `dns scan` 高性能跨平台流式 DNS 扫描与子域名枚举子系统。
//!
//! 模块划分：
//! - [`wire`]：零堆分配热路径 DNS 编解码器（RFC 1035 安全指针解压 + 全记录类型支持）
//! - [`io`]：三端原生批量 UDP 引擎（Linux `sendmmsg`/`recvmmsg`、macOS `sendmsg_x`/`recvmsg_x`、
//!   Windows `RIO`）+ 特权调优 + 免特权通用 `mio` 无感自动降级
//! - [`input`]：千万级流式目标/字典读取、`{}` 与 `FUZZ` 占位符展开、主域名（Apex）探测
//! - [`wildcard`]：Stage 0 公共解析器洗池、SingleFlight 自底向上多级泛解析过滤、可信复核与跨平台 TCP 回退
//! - [`output`]：零延迟自适应刷盘流式输出器（`plain` / `jsonl` / `csv`，支持“域名+结果”或“纯结果”、
//!   支持“同行逗号分隔”或“一行一个结果”）
//! - [`engine`]：Share-Nothing 多核 O(1) 槽位寻址 + 2ms 环形时间轮 + P2C/Purgatory + 闭环自适应拥塞控制

pub mod control;
pub mod engine;
pub mod governor;
pub mod input;
pub mod io;
pub mod output;
pub mod wildcard;
pub mod wire;

use std::io::IsTerminal;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser};
use hickory_proto::rr::RecordType;

use crate::record_types;
use crate::servers;

use self::engine::{ScanEngineConfig, ScanSummary, execute_scan};
use self::input::{TargetGenConfig, load_resolvers, load_trusted_resolvers, parse_inline_words};
use self::io::IoMode;
use self::output::{ContentMode, OutputField, RowMode, ScanFormat, ScanOutputConfig};
use self::wildcard::scrub_public_resolvers;

/// `dns scan` 命令行参数。
#[derive(Parser, Debug)]
#[command(
    name = "dns scan",
    version,
    about = "高性能跨平台流式 DNS 批量扫描与子域名枚举引擎",
    override_usage = "dns scan [TYPE|DOMAIN|PATTERN|@SERVER] ... [OPTIONS]"
)]
pub struct ScanCliArgs {
    /// 位置参数：记录类型（如 NS/A/AAAA/TXT）、目标域名、含 `{}`/`FUZZ` 模板或 `@server`
    pub args: Vec<String>,

    /// 目标域名/模板列表文件（每行一个，支持千万级文件流式读取，`-` 读 stdin，可多次指定）
    #[arg(short = 'd', long = "domains", visible_aliases = ["file", "list"], short_alias = 'l', value_name = "FILE")]
    pub domains: Vec<String>,

    /// 字典文件（用于子域名爆破或替换 `{}` / `FUZZ` 占位符，`-` 读 stdin，可多次指定）
    #[arg(short = 'w', long = "wordlist", value_name = "FILE")]
    pub wordlist: Vec<String>,

    /// 行内字面量字典词条（可多次传入）。支持英文逗号 `,`、分号 `;`、竖线 `|`、空格、Tab、
    /// 换行、回车以及字面量 `\n`/`\r`/`\t` 作为分隔符，自动 trim 并去重。
    /// 例：`-W 'api,www;dev|mail test.example.com'`
    #[arg(
        short = 'W',
        long = "words",
        visible_alias = "inline-words",
        value_name = "WORDS"
    )]
    pub words: Vec<String>,

    /// 使用内置高频子域名字典
    #[arg(long = "builtin-words")]
    pub builtin_words: bool,

    /// 子域名或占位符扫描时，同时探测主域名本身（Apex）
    #[arg(long = "include-apex", visible_alias = "apex")]
    pub include_apex: bool,

    /// DNS 解析器列表文件（每行一个 IP 或 IP:port，可多次指定）
    #[arg(short = 'r', long = "resolvers", value_name = "FILE")]
    pub resolvers: Vec<String>,

    /// 指定单个或多个 DNS 服务器（支持逗号分隔或重复传入）
    #[arg(long = "server", value_name = "ADDR")]
    pub server: Vec<String>,

    /// 筛选内置服务器区域：global / cn
    #[arg(long = "region", value_name = "REGION")]
    pub region: Option<String>,

    /// 可信 DNS 解析器文件（用于泛解析探测与防污染终审，默认使用内置高信誉 DNS）
    #[arg(long = "trusted-resolvers", value_name = "FILE")]
    pub trusted_resolvers: Vec<String>,

    /// 指定可信 DNS 服务器地址（可多次传入）
    #[arg(long = "trusted", value_name = "ADDR")]
    pub trusted: Vec<String>,

    /// 查询记录类型（支持逗号分隔或重复指定，如 `-t NS` 或 `-t A,AAAA`；也可直接写在位置参数）
    #[arg(short = 't', long = "type", value_name = "TYPES")]
    pub rtypes: Vec<String>,

    /// 流式输出文件路径（可根据 `.jsonl` / `.csv` 后缀自动识别格式）
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<String>,

    /// 指定 `-o` 输出文件时，同时流式打印到标准输出 stdout
    #[arg(long = "tee")]
    pub tee: bool,

    /// 输出格式：plain / jsonl / csv
    #[arg(long = "format", value_name = "FMT")]
    pub format: Option<String>,

    /// JSONL 流式输出（等价于 `--format jsonl`）
    #[arg(long = "jsonl", visible_alias = "json")]
    pub jsonl: bool,

    /// CSV 流式输出（等价于 `--format csv`）
    #[arg(long = "csv")]
    pub csv: bool,

    /// 只输出纯结果值（不保存查询域名，例如仅输出 IP 或 NS 主机名）
    #[arg(short = 's', long = "values-only", visible_aliases = ["short", "pure"])]
    pub values_only: bool,

    /// 只输出纯存活域名（不输出记录值）
    #[arg(long = "domains-only")]
    pub domains_only: bool,

    /// 一行一个结果（默认将同一域名的多个结果用逗号合并在同一行）
    #[arg(short = '1', long = "one-per-line")]
    pub one_per_line: bool,

    /// 同一域名多结果合并模式（默认启用，与 `-1` 互斥）
    #[arg(long = "grouped")]
    pub grouped: bool,

    /// 同行合并模式下多个结果之间的分隔符（默认 `,`）
    #[arg(long = "sep", default_value = ",")]
    pub sep: String,

    /// Plain 文本模式下域名与结果列之间的分隔符（默认 `\t`）
    #[arg(long = "field-sep", default_value = "\t")]
    pub field_sep: String,

    /// Plain 模式下显式输出记录类型列（查多类型时自动开启）
    #[arg(long = "show-type")]
    pub show_type: bool,

    /// Plain 模式下输出 TTL 列
    #[arg(long = "ttl")]
    pub ttl: bool,

    /// CSV 模式下不输出首行表头
    #[arg(long = "no-csv-header")]
    pub no_csv_header: bool,

    /// 流式输出行去重（常用于 `--values-only -1 --unique` 提取全网唯一 NS/IP）
    #[arg(short = 'u', long = "unique")]
    pub unique: bool,

    /// 不对输出结果数组排序（默认按 ASCII 升序排序，如 `ns1` 在 `ns2` 前、IP 按字典序）
    #[arg(long = "no-sort")]
    pub no_sort: bool,

    /// 自定义输出字段（逗号分隔，顺序即输出顺序）。
    /// 可用字段: domain, type, value, values, ttl, cname, rcode, resolver, count
    /// （运行 `dns scan --list-fields` 查看说明）。指定后忽略 --values-only/--domains-only/--show-type/--ttl。
    #[arg(short = 'F', long = "fields", visible_alias = "output-fields", value_name = "LIST")]
    pub fields: Option<String>,

    /// 列出所有可用的输出字段及说明后退出
    #[arg(long = "list-fields")]
    pub list_fields: bool,

    /// 查 A/AAAA 时一并保留中间 CNAME 记录
    #[arg(long = "include-cname")]
    pub include_cname: bool,

    /// 强制开启多级泛解析过滤（使用 `-w` 或占位符时默认自动开启）
    #[arg(long = "wildcard")]
    pub wildcard: bool,

    /// 强制关闭泛解析过滤
    #[arg(long = "no-wildcard")]
    pub no_wildcard: bool,

    /// 每个疑似泛解析父域的随机探测次数（默认 3，用于识别轮询负载均衡泛解析池）
    #[arg(long = "wildcard-tests", default_value_t = 3)]
    pub wildcard_tests: usize,

    /// 强制使用可信 DNS 对命中结果做二次复核（使用外部 `-r` 列表做子域名扫描时默认自动开启）
    #[arg(long = "verify-trusted")]
    pub verify_trusted: bool,

    /// 关闭可信 DNS 二次复核
    #[arg(long = "no-verify-trusted")]
    pub no_verify_trusted: bool,

    /// 跳过开扫前对大型公共 DNS 列表的存活与劫持清洗探测
    #[arg(long = "no-scrub")]
    pub no_scrub: bool,

    /// 严格校验 UDP 响应源 IP 必须位于解析器池中
    #[arg(long = "verify-ip")]
    pub verify_ip: bool,

    /// 关闭 DNS 0x20 大小写混淆熵增强
    #[arg(long = "no-0x20")]
    pub no_0x20: bool,

    /// 强制为所有查询类型附加 11B EDNS0 OPT 记录（默认仅对 TXT/ANY/HTTPS 等大记录按需开启以节省 ~13% 上行带宽）
    #[arg(long = "edns0")]
    pub edns0: bool,

    /// 最大全局并发在途查询窗口（默认 8192）
    #[arg(short = 'c', long = "concurrency", default_value_t = 8192)]
    pub concurrency: usize,

    /// 最大发包速率上限（每秒次数 PPS，支持如 `50000`、`50k`、`1m`；默认 `0` 不限）
    #[arg(long = "rate", visible_alias = "pps", default_value = "0")]
    pub rate: String,

    /// 最大上行流量带宽上限（按真实网卡帧长计量，区分比特如 `20Mbps`/`10m` 与字节如 `2MB/s`/`500KB/s`；默认 `0` 不限）
    #[arg(
        short = 'b',
        long = "up-rate",
        visible_aliases = ["bandwidth", "max-tx"],
        default_value = "0"
    )]
    pub up_rate: String,

    /// 开启本地动态控制端口（如 `--control` 自动绑定 127.0.0.1:9530，或 `--control 127.0.0.1:9900`）
    #[arg(
        long = "control",
        value_name = "ADDR",
        num_args = 0..=1,
        default_missing_value = "auto"
    )]
    pub control: Option<String>,

    /// 队列跑空后保持 0% CPU 常驻待机，随时等待 `dns scan ctl` 或文件追加投喂新任务（直至 `ctl stop` 或 Ctrl+C）
    #[arg(long = "keep-alive")]
    pub keep_alive: bool,

    /// 实时热监听 `-d`/`-w`/`-r` 文件尾部追加（外部 `echo >>` 追加新目标/新词条时自动增量扫描）
    #[arg(long = "watch-files", visible_alias = "watch")]
    pub watch_files: bool,

    /// 工作线程数（默认 `0` 自动按 CPU 核数分配）
    #[arg(short = 'T', long = "threads", default_value_t = 0)]
    pub threads: usize,

    /// 每个工作线程绑定的持久未连接 UDP 套接字数（默认 4）
    #[arg(long = "sockets-per-thread", default_value_t = 4)]
    pub sockets_per_thread: usize,

    /// 单次查询尝试超时毫秒数（默认 1200）
    #[arg(long = "timeout-ms", default_value_t = 1200)]
    pub timeout_ms: u64,

    /// 超时或 SERVFAIL/REFUSED 时的最大换服重试次数（默认 3）
    #[arg(long = "retries", default_value_t = 3)]
    pub retries: u8,

    /// 关闭闭环自适应拥塞控制（固定使用 `--concurrency` 全窗口）
    #[arg(long = "no-adaptive")]
    pub no_adaptive: bool,

    /// 关闭全局智能自适应速率调节（`--rate` / `-b` 将作为固定目标速率而非上限）
    #[arg(long = "no-auto-rate", visible_alias = "no-autorate")]
    pub no_auto_rate: bool,

    /// I/O 内核引擎模式：`auto`（优先特权/原生批量系统调用，受限自动降级）或 `portable`（强制免特权通用多路复用）
    #[arg(long = "io-mode", default_value = "auto")]
    pub io_mode: String,

    /// 强制使用 IPv4 解析器传输
    #[arg(short = '4')]
    pub ipv4: bool,

    /// 强制使用 IPv6 解析器传输
    #[arg(short = '6')]
    pub ipv6: bool,

    /// 静默模式（不向 stderr 输出进度与统计汇总）
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// 详细诊断日志
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,
}

/// 拦截 `dns scan ...`（或别名 `dns brute ...`）入口。
pub fn try_scan_dispatch(raw_args: &[String]) -> Result<bool> {
    if raw_args.len() < 2 {
        return Ok(false);
    }
    let sub = raw_args[1].as_str();
    if sub != "scan" && sub != "brute" {
        return Ok(false);
    }

    let sub_args = &raw_args[2..];

    // `--agent-help`：机器可读 JSON（供 AI Agent 自主发现与调用）。
    // 必须先于 `ctl` 子命令分派判断，否则 `dns scan ctl --agent-help` 会被 clap 拒绝。
    if sub_args.iter().any(|a| a == "--agent-help" || a == "--help-json") {
        let is_ctl = sub_args
            .first()
            .is_some_and(|s| s == "ctl" || s == "control");
        let json = if is_ctl {
            ctl_agent_help_json()
        } else {
            scan_agent_help_json()
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".into())
        );
        return Ok(true);
    }

    // 子命令：`dns scan ctl ...` 动态远程控制客户端
    if sub_args.first().is_some_and(|s| s == "ctl" || s == "control") {
        let ctl_args = &sub_args[1..];
        // `-h/--help` 交给 clap 直接渲染（避免被包装成 `Error:` 前缀）
        if ctl_args.iter().any(|a| a == "-h" || a == "--help") {
            use clap::CommandFactory;
            let mut cmd = control::ScanCtlCli::command();
            cmd.set_bin_name("dns scan ctl");
            cmd.print_help().ok();
            return Ok(true);
        }
        control::run_ctl_cli(ctl_args)?;
        return Ok(true);
    }


    if sub_args.iter().any(|a| a == "-h" || a == "--help")
        || (sub_args.is_empty() && std::io::stdin().is_terminal())
    {
        if crate::help::is_chinese() {
            print_scan_help_zh();
        } else {
            print_scan_help_en();
        }
        return Ok(true);
    }

    let mut argv = Vec::with_capacity(sub_args.len() + 1);
    argv.push("dns scan".to_string());
    argv.extend(sub_args.iter().cloned());

    // `--list-fields` 属于扫描子命令自己的帮助信息，优先于 clap 解析
    if sub_args.iter().any(|a| a == "--list-fields") {
        if crate::help::is_chinese() {
            print_fields_zh();
        } else {
            print_fields_en();
        }
        return Ok(true);
    }

    let cli = ScanCliArgs::try_parse_from(argv).map_err(|e| anyhow::anyhow!("{e}"))?;
    run_scan_cli(cli)?;
    Ok(true)
}

/// 列出全部可用输出字段（中文）。
pub fn print_fields_zh() {
    println!("\x1b[1mdns scan --fields\x1b[0m 可用输出字段（逗号分隔，顺序即输出顺序）：\n");
    let max = OutputField::ALL
        .iter()
        .map(|f| f.cli_name().len())
        .max()
        .unwrap_or(0);
    for f in OutputField::ALL {
        let pad = max - f.cli_name().len();
        println!("  \x1b[36m{}\x1b[0m{}  {}", f.cli_name(), " ".repeat(pad), f.desc());
    }
    println!();
    println!("\x1b[1m示例\x1b[0m:");
    println!("  dns scan NS -d domains.txt --fields domain,values");
    println!("  dns scan NS -d domains.txt --fields values            # 只输出结果，不含域名");
    println!("  dns scan NS -d domains.txt --fields domain            # 只输出域名");
    println!("  dns scan NS -d domains.txt --fields value -1          # 一行一个结果（value 自动展开）");
    println!("  dns scan NS -d domains.txt --fields domain,type,ttl,values,resolver");
    println!("  dns scan A -d domains.txt --jsonl --fields domain,values,ttl,rcode");
    println!("  dns scan NS -d domains.txt --csv --fields domain,values --sep ';'");
    println!();
    println!("说明：");
    println!("  - 字段 `value`（单数）会自动切换为「一行一个结果」；`values`（复数）保持同行聚合");
    println!("  - 未指定 --fields 时，按 --values-only / --domains-only / --show-type / --ttl 推导（与旧版一致）");
    println!("  - plain 用 --field-sep 分隔字段，csv 自动转义，jsonl 以字段名为键（values 的键名为 records）");
}

/// 列出全部可用输出字段（英文）。
pub fn print_fields_en() {
    println!("\x1b[1mdns scan --fields\x1b[0m available output fields (comma-separated, order = output order):\n");
    let max = OutputField::ALL
        .iter()
        .map(|f| f.cli_name().len())
        .max()
        .unwrap_or(0);
    for f in OutputField::ALL {
        let pad = max - f.cli_name().len();
        println!("  \x1b[36m{}\x1b[0m{}  {}", f.cli_name(), " ".repeat(pad), f.desc_en());
    }
    println!();
    println!("\x1b[1mEXAMPLES\x1b[0m:");
    println!("  dns scan NS -d domains.txt --fields domain,values");
    println!("  dns scan NS -d domains.txt --fields values            # values only, no domain");
    println!("  dns scan NS -d domains.txt --fields domain            # domain only");
    println!("  dns scan NS -d domains.txt --fields value -1          # one record per line");
    println!("  dns scan NS -d domains.txt --fields domain,type,ttl,values,resolver");
    println!("  dns scan A -d domains.txt --jsonl --fields domain,values,ttl,rcode");
    println!("  dns scan NS -d domains.txt --csv --fields domain,values --sep ';'");
    println!();
    println!("NOTES:");
    println!("  - `value` (singular) auto-switches to one-record-per-line; `values` keeps grouping");
    println!("  - Without --fields, the legacy --values-only / --domains-only / --show-type / --ttl flags apply");
    println!("  - plain joins fields with --field-sep, csv escapes automatically, jsonl keys by field name (values -> `records`)");
}

/// 解析速率字符串（如 `"0"`、`"50000"`、`"100k"`、`"1.5m"`）。
pub fn parse_rate_pps(s: &str) -> Result<u64> {
    let raw = s.trim().to_ascii_lowercase();
    if raw.is_empty() || raw == "0" || raw == "unlimited" || raw == "auto" {
        return Ok(0);
    }
    let (num_part, mult) = if let Some(n) = raw.strip_suffix("kpps").or_else(|| raw.strip_suffix('k'))
    {
        (n.trim(), 1_000.0)
    } else if let Some(n) = raw.strip_suffix("mpps").or_else(|| raw.strip_suffix('m')) {
        (n.trim(), 1_000_000.0)
    } else if let Some(n) = raw.strip_suffix("pps") {
        (n.trim(), 1.0)
    } else {
        (raw.as_str(), 1.0)
    };
    let val: f64 = num_part
        .parse()
        .with_context(|| format!("无效的速率参数: `{s}`（示例: 50000, 100k, 1m）"))?;
    if val < 0.0 {
        bail!("速率不能为负数: `{s}`");
    }
    Ok((val * mult) as u64)
}

/// 解析记录类型列表（兼容位置参数与 `-t` 选项）。
pub fn parse_qtypes(flag_types: &[String], positional_types: &[String]) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    for src in flag_types.iter().chain(positional_types.iter()) {
        for tok in src.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let upper = t.to_ascii_uppercase();
            if upper == "ANY" || upper == "*" {
                out.push(255u16);
                continue;
            }
            let rt = RecordType::from_str(&upper)
                .map_err(|_| anyhow::anyhow!("未知的 DNS 记录类型: `{t}`"))?;
            let code = u16::from(rt);
            if !out.contains(&code) {
                out.push(code);
            }
        }
    }
    if out.is_empty() {
        out.push(wire::TYPE_A);
    }
    Ok(out)
}

/// 执行 CLI 扫描任务。
pub fn run_scan_cli(cli: ScanCliArgs) -> Result<ScanSummary> {
    let mut server_list = cli.server.clone();
    let mut pos_types = Vec::new();
    let mut inline_targets = Vec::new();

    // 区分位置参数中的 `@server`、记录类型关键字与目标域名/模板
    let mut still_leading_types = true;
    for arg in &cli.args {
        if let Some(srv) = arg.strip_prefix('@') {
            if !srv.is_empty() {
                server_list.push(srv.to_string());
            }
            continue;
        }
        if still_leading_types
            && !arg.contains('.')
            && !arg.contains('{')
            && record_types::is_type_keyword(arg)
        {
            pos_types.push(arg.clone());
        } else {
            still_leading_types = false;
            inline_targets.push(arg.clone());
        }
    }

    let qtypes = parse_qtypes(&cli.rtypes, &pos_types)?;
    let inline_words = parse_inline_words(&cli.words);
    let max_pps = parse_rate_pps(&cli.rate)?;
    let max_up_bps = control::parse_bandwidth_bytes_per_sec(&cli.up_rate)?;

    let io_mode = match cli.io_mode.to_ascii_lowercase().as_str() {
        "auto" | "native" | "fast" => IoMode::Auto,
        "portable" | "fallback" | "mio" => IoMode::Portable,
        other => bail!("无效的 --io-mode `{other}`（可选: auto / portable）"),
    };

    let region = match &cli.region {
        Some(r) => Some(
            servers::parse_region(r)
                .with_context(|| format!("无效的 region: `{r}`（可选 global / cn）"))?,
        ),
        None => None,
    };

    let stdin_is_piped = !std::io::stdin().is_terminal();
    let explicit_stdin_used = cli.domains.iter().any(|f| f == "-")
        || cli.wordlist.iter().any(|f| f == "-")
        || cli.resolvers.iter().any(|f| f == "-");
    let read_stdin_targets =
        stdin_is_piped && !explicit_stdin_used && inline_targets.is_empty() && cli.domains.is_empty();

    if inline_targets.is_empty()
        && cli.domains.is_empty()
        && !read_stdin_targets
        && !cli.keep_alive
    {
        bail!(
            "缺少扫描目标！请直接传入域名/模板（如 `dns scan example.com` 或 `dns scan \"a.{{}}.b.com\" -w dict.txt`），使用 `-d <FILE>` / 管道输入，或开启 `--control --keep-alive` 待机投喂模式"
        );
    }

    // 1. 加载并按需清洗解析器池
    let (mut resolvers, use_ipv6) = load_resolvers(
        &cli.resolvers,
        &server_list,
        region,
        cli.ipv4,
        cli.ipv6,
    )?;

    if !cli.no_scrub && !cli.resolvers.is_empty() && resolvers.len() > 16 {
        let before = resolvers.len();
        resolvers = scrub_public_resolvers(&resolvers, use_ipv6, Duration::from_millis(1200));
        if !cli.quiet && (cli.verbose || std::io::stderr().is_terminal()) {
            eprintln!(
                "\x1b[36m[*]\x1b[0m 公共 DNS 洗池完成: {}/{} 个可用无劫持节点",
                resolvers.len(),
                before
            );
        }
    }

    let trusted_resolvers =
        load_trusted_resolvers(&cli.trusted_resolvers, &cli.trusted, use_ipv6)?;

    // 2. 智能判定泛解析过滤与可信复核默认策略
    let has_subdomain_expansion = !cli.wordlist.is_empty()
        || !inline_words.is_empty()
        || cli.builtin_words
        || inline_targets
            .iter()
            .any(|t| t.contains("{}") || t.contains("FUZZ"));

    let wildcard_filter = if cli.no_wildcard {
        false
    } else if cli.wildcard {
        true
    } else {
        has_subdomain_expansion
    };

    let verify_trusted = if cli.no_verify_trusted {
        false
    } else if cli.verify_trusted {
        true
    } else {
        // 使用外部不可信公共 DNS 列表做子域名枚举时，默认开启可信 DNS 终审以彻底杜绝污染误报
        has_subdomain_expansion && !cli.resolvers.is_empty()
    };

    // 3. 组装流式输出配置
    let format = if cli.jsonl {
        ScanFormat::Jsonl
    } else if cli.csv {
        ScanFormat::Csv
    } else if let Some(fmt) = &cli.format {
        match fmt.to_ascii_lowercase().as_str() {
            "plain" | "text" | "txt" | "line" => ScanFormat::Plain,
            "jsonl" | "ndjson" | "json" => ScanFormat::Jsonl,
            "csv" => ScanFormat::Csv,
            other => bail!("未知的输出格式 `{other}`（可选: plain / jsonl / csv）"),
        }
    } else if let Some(path) = &cli.output {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
            ScanFormat::Jsonl
        } else if lower.ends_with(".csv") {
            ScanFormat::Csv
        } else {
            ScanFormat::Plain
        }
    } else {
        ScanFormat::Plain
    };

    let content_mode = if cli.values_only {
        ContentMode::ValuesOnly
    } else if cli.domains_only {
        ContentMode::DomainsOnly
    } else {
        ContentMode::DomainAndValues
    };

    let row_mode = if cli.one_per_line && !cli.grouped {
        RowMode::OnePerLine
    } else {
        RowMode::Grouped
    };

    let only_ptr = qtypes.len() == 1 && qtypes[0] == wire::TYPE_PTR;
    let show_type = cli.show_type || qtypes.len() > 1;

    let output_cfg = ScanOutputConfig {
        output_file: cli.output,
        tee_stdout: cli.tee,
        format,
        content_mode,
        row_mode,
        fields: match &cli.fields {
            Some(raw) => Some(OutputField::parse_list(raw)?),
            None => None,
        },
        value_sep: cli.sep,
        field_sep: cli.field_sep,
        show_type,
        show_ttl: cli.ttl,
        csv_header: !cli.no_csv_header,
        unique_lines: cli.unique,
        sort_values: !cli.no_sort,
    };

    let initial_resolver_files = cli.resolvers.clone();
    let target_cfg = TargetGenConfig {
        inline_targets,
        domain_files: cli.domains,
        read_stdin_targets,
        wordlist_files: cli.wordlist,
        inline_words,
        use_builtin_wordlist: cli.builtin_words,
        include_apex: cli.include_apex,
        tag_zone_for_plain_list: wildcard_filter && !has_subdomain_expansion,
        only_ptr,
    };

    let engine_cfg = ScanEngineConfig {
        qtypes,
        resolvers,
        trusted_resolvers,
        initial_resolver_files,
        use_ipv6,
        io_mode,
        threads: cli.threads,
        sockets_per_thread: cli.sockets_per_thread.max(1),
        concurrency: cli.concurrency.max(16),
        max_pps,
        max_up_bps,
        control_bind: cli.control,
        keep_alive: cli.keep_alive,
        watch_files: cli.watch_files,
        adaptive: !cli.no_adaptive,
        timeout_ms: cli.timeout_ms.max(100),
        retries: cli.retries,
        bit0x20: !cli.no_0x20,
        force_edns0: cli.edns0,
        auto_rate: !cli.no_auto_rate,
        verify_ip: cli.verify_ip,
        include_cname: cli.include_cname,
        wildcard_filter,
        wildcard_tests: cli.wildcard_tests,
        verify_trusted,
        quiet: cli.quiet,
        verbose: cli.verbose,
    };

    // 注册 Ctrl+C 信号优雅停机：立即停止发新包并刷盘已产出的全部流式结果
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_for_sig = Arc::clone(&stop_flag);
    let _ = ctrlc::set_handler(move || {
        stop_for_sig.store(true, Ordering::Relaxed);
    });

    execute_scan(engine_cfg, target_cfg, output_cfg, stop_flag)
}

/// 中文版 `dns scan -h` 帮助。
pub fn print_scan_help_zh() {
    println!(
        "\x1b[1mdns scan\x1b[0m v{} — 高性能跨平台流式 DNS 扫描器（Linux/macOS/Windows 原生批量内核加速）",
        env!("CARGO_PKG_VERSION")
    );
    println!();
    println!("\x1b[1m用法\x1b[0m:  dns scan [类型|域名|占位符模板|@服务器] ... [选项]");
    println!();
    println!("\x1b[1m典型场景示例\x1b[0m:");
    let examples = [
        (
            "dns scan NS -d 10m_domains.txt -r resolvers.txt -o ns.jsonl",
            "千万级域名流式查询 NS 记录并实时写入 JSONL",
        ),
        (
            "dns scan -w dict.txt example.com --include-apex",
            "子域名爆破 + 同时探测主域名本身（自动开启多级泛解析过滤）",
        ),
        (
            "dns scan -w dict.txt \"a.{}.b.com\" -o hits.csv",
            "使用 `{}`（或 `FUZZ`）占位符扫描中间层级子域并输出 CSV",
        ),
        (
            "dns scan A AAAA -d targets.txt -o ips.txt --values-only -1 -u",
            "只保存纯 IP 结果，一行一个并自动去重",
        ),
        (
            "dns scan NS -d targets.txt -o ns.txt",
            "保存域名与结果，同一域名的多个 NS 默认以逗号合并在一行",
        ),
        (
            "dns scan NS -d targets.txt -1 -o ns_lines.txt",
            "保存域名与结果，一行一条记录",
        ),
        (
            "dns scan --builtin-words example.com @223.5.5.5",
            "使用内置高频子域名字典快速枚举",
        ),
        (
            "dns scan -W 'api,www;dev|mail' example.com --include-apex",
            "行内字面量字典（逗号/分号/竖线/空格/Tab/换行分隔，自动 trim 去重）",
        ),
        (
            "dns scan NS -d targets.txt --no-sort",
            "关闭结果排序，保留原始顺序（默认按 ASCII 升序，如 ns1 在 ns2 前）",
        ),
        (
            "dns scan -d roots.txt -w dict.txt --rate 50k -b 20Mbps --control --keep-alive -o live.jsonl",
            "限制 50k PPS + 20Mbps 上行带宽，开启常驻控制端口随时热加目标/字典",
        ),
        (
            "dns scan ctl add-words k8s-admin -f extra_dict.txt",
            "向运行中的扫描器动态追加字典（自动对已扫目标做正交补扫）",
        ),
        (
            "dns scan ctl add-targets new.com \"a.{}.b.com\" && dns scan ctl rate --pps 80k --up 5MB/s",
            "运行中动态追加扫描目标并实时热调整发包次数与上行带宽上限",
        ),
    ];
    let max_w = examples.iter().map(|(c, _)| c.chars().count()).max().unwrap_or(0);
    for (cmd, desc) in &examples {
        let pad = max_w - cmd.chars().count();
        println!("  \x1b[36m{cmd}\x1b[0m{}  {desc}", " ".repeat(pad));
    }
    println!();
    println!("\x1b[1m输入与目标选项\x1b[0m:");
    println!("  -d, --domains <FILE>          目标域名或模板列表文件（支持 10M+ 行流式读取，`-` 读 stdin）");
    println!("  -w, --wordlist <FILE>         子域名字典文件（自动替换 `{{}}` / `FUZZ` 或拼接前缀）");
    println!("  -W, --words <WORDS>           行内字面量字典词条（可多次传入；支持 `,` `;` `|` 空格 Tab 换行回车及字面量 `\\n`/`\\r`/`\\t` 分隔，自动 trim 去重）");
    println!("                               例: `-W 'api,www;dev|mail'` 或 `-W ' a\\nb,c d.app|e;f'`");
    println!("      --builtin-words           使用内置精简高频子域名字典");
    println!("      --include-apex            子域名扫描时一并探测主域名本身（Apex）");
    println!("  -r, --resolvers <FILE>        DNS 服务器列表文件（大列表自动执行无劫持洗池）");
    println!("      --server <ADDR>           指定 DNS 服务器（或用 `@8.8.8.8` 语法）");
    println!("      --trusted-resolvers <F>   指定可信 DNS 列表文件（用于泛解析探测与防污染复核）");
    println!("  -t, --type <TYPES>            查询记录类型（如 `A`、`NS`、`A,AAAA,TXT`，默认 `A`）");
    println!();
    println!("\x1b[1m流式输出与格式选项\x1b[0m:");
    println!("  -o, --output <FILE>           流式写入文件（支持 `.jsonl` / `.csv` 自动识别）");
    println!("      --tee                     写文件的同时输出到 stdout");
    println!("      --jsonl / --csv           指定 JSONL 或 CSV 格式（默认 plain 文本）");
    println!("  -F, --fields <LIST>           自定义输出字段（逗号分隔，顺序即输出顺序）");
    println!("                               可用: domain, type, value, values, ttl, cname, rcode, resolver, count");
    println!("                               例: `--fields domain,values` / `--fields values` / `--fields domain`");
    println!("      --list-fields             列出全部可用输出字段及说明后退出");
    println!("  -s, --values-only             [旧版简写] 只保存纯结果（等价 `--fields values`）");
    println!("      --domains-only            [旧版简写] 只保存存活域名（等价 `--fields domain`）");
    println!("      --grouped                 同一域名的多个结果合并为一行，逗号分隔（默认）");
    println!("  -1, --one-per-line            一行一个结果（字段含 `value` 时自动启用）");
    println!("      --sep <STR>               同行多结果分隔符（默认 `,`）");
    println!("      --field-sep <STR>         Plain 模式下各字段之间的分隔符（默认 `\\t`）");
    println!("  -u, --unique                  对输出行做流式去重");
    println!("      --no-sort                 不排序结果数组（默认按 ASCII 升序排序，如 ns1 在 ns2 前、多 IP 按字典序）");
    println!();
    println!("\x1b[1m泛解析、双维限速与长时动态调控选项\x1b[0m:");
    println!("      --wildcard / --no-wildcard       强制开启/关闭多级泛解析过滤（子域扫描默认自动开启）");
    println!("      --wildcard-tests <N>             每个父域随机探测次数（默认 3）");
    println!("      --verify-trusted                 使用可信 DNS 二次复核命中结果");
    println!("      --edns0                         强制所有类型附加 11B EDNS0 OPT（默认仅 TXT/ANY/HTTPS 等大记录按需开启，\n                                       省去后每包上行物理帧 -13%，同等上行带宽下有效查询量 +15%）");
    println!("  -c, --concurrency <N>                全局最大并发在途窗口（默认 8192）");
    println!("      --rate <PPS>                     每秒发包次数**上限**（如 `50k`、`1m`，默认 `0` 不限）；\n                                       智能调节器只会把实际速率压在此上限之下，不代表会跑满");
    println!("  -b, --up-rate <BW>                   上行流量带宽**上限**（含物理帧头计量，如 `20Mbps`、`2MB/s`、`500kbps`）");
    println!("      --no-auto-rate                   关闭智能自适应调速（此时 --rate / -b 作为固定目标速率）");
    println!("      --control [ADDR]                 启动本地 HTTP 控制服务（默认 `127.0.0.1:9530`，配合 `dns scan ctl` 使用）");
    println!("      --keep-alive                     队列跑空后保持 0% CPU 常驻待机，等待动态追加新目标/新字典");
    println!("      --watch-files                    实时监听 `-d`/`-w`/`-r` 文件尾部追加（`echo >>` 即自动增量扫描）");
    println!("  -T, --threads <N>                    工作线程数（默认按 CPU 核数）");
    println!("      --timeout-ms <MS>                单次超时毫秒数（默认 1200）");
    println!("      --retries <N>                    失败切换解析器重试次数（默认 3）");
    println!("      --io-mode <auto|portable>        `auto` 优先特权/原生内核批量调用并自动降级；`portable` 强制免特权通用模式");
    println!("  -q, --quiet / -v, --verbose          静默进度条 / 输出详细调优信息");
    println!();
    println!("\x1b[1m运行时动态控制子命令 (`dns scan ctl -h`)\x1b[0m:");
    println!("  dns scan ctl status                                  查看实时进度、QPS、上行带宽与队列状态");
    println!("  dns scan ctl add-targets a.com -f more_targets.txt   动态追加目标/占位符模板（自动×现有全量字典）");
    println!("  dns scan ctl add-words dev2 -f more_words.txt        动态追加字典词条（默认自动对历史目标正交补扫）");
    println!("  dns scan ctl add-resolvers 9.9.9.9 -f dns.txt        动态追加 DNS 服务器并自动热并入工作池");
    println!("  dns scan ctl add-types AAAA TXT                      动态追加查询记录类型并按需补扫");
    println!("  dns scan ctl rate --rate 50k --up-rate 20Mbps -c 4k  动态热修改每秒次数、上行流量上限与并发数");
    println!("  dns scan ctl watch words /path/to/new_words.txt      动态挂载文件进入尾部追加监听");
    println!("  dns scan ctl pause | resume | stop                   实时暂停发包 / 恢复运行 / 排空并优雅退出");
}

/// 英文版 `dns scan -h` 帮助。
pub fn print_scan_help_en() {
    println!(
        "\x1b[1mdns scan\x1b[0m v{} — High-speed cross-platform streaming DNS scanner (Linux/macOS/Windows native batch I/O)",
        env!("CARGO_PKG_VERSION")
    );
    println!();
    println!("\x1b[1mUSAGE\x1b[0m:  dns scan [TYPE|DOMAIN|PATTERN|@SERVER] ... [OPTIONS]");
    println!();
    println!("\x1b[1mEXAMPLES\x1b[0m:");
    let examples = [
        (
            "dns scan NS -d 10m_domains.txt -r resolvers.txt -o ns.jsonl",
            "Stream 10M+ domains querying NS records into JSONL",
        ),
        (
            "dns scan -w dict.txt example.com --include-apex",
            "Subdomain brute-force + apex domain with multi-level wildcard filtering",
        ),
        (
            "dns scan -w dict.txt \"a.{}.b.com\" -o hits.csv",
            "Expand `{}` (or `FUZZ`) placeholder and stream to CSV",
        ),
        (
            "dns scan A AAAA -d targets.txt -o ips.txt --values-only -1 -u",
            "Save pure record values only, one per line, deduplicated",
        ),
        (
            "dns scan NS -d targets.txt -o ns.txt",
            "Save domain + comma-joined values on one line per domain",
        ),
        (
            "dns scan NS -d targets.txt -1 -o ns_lines.txt",
            "Save domain + value with one record per line",
        ),
        (
            "dns scan NS -d domains.txt --fields domain,values",
            "Custom output fields: domain + values (order = output order)",
        ),
        (
            "dns scan NS -d domains.txt --fields values -o ns.txt",
            "Values only (same as --values-only)",
        ),
        (
            "dns scan NS -d domains.txt --fields domain,type,ttl,values,resolver",
            "Emit domain/type/ttl/values/resolver, plain joins with --field-sep",
        ),
        (
            "dns scan A -d domains.txt --jsonl --fields domain,values,ttl,rcode",
            "JSONL keeps only the selected fields (key = field name)",
        ),
        (
            "dns scan --list-fields",
            "List all available output fields with descriptions",
        ),
        (
            "dns scan -W 'api,www;dev|mail' example.com --include-apex",
            "Inline literal words (comma/semicolon/pipe/space/Tab/newline separated, trimmed & deduped)",
        ),
        (
            "dns scan NS -d targets.txt --no-sort",
            "Disable result sorting (default: ASCII ascending, e.g. ns1 before ns2)",
        ),
    ];
    let max_w = examples.iter().map(|(c, _)| c.chars().count()).max().unwrap_or(0);
    for (cmd, desc) in &examples {
        let pad = max_w - cmd.chars().count();
        println!("  \x1b[36m{cmd}\x1b[0m{}  {desc}", " ".repeat(pad));
    }
    println!();
    println!("\x1b[1mINPUT OPTIONS\x1b[0m:");
    println!("  -d, --domains <FILE>          Target domain/pattern list (streaming O(1) RAM, `-` for stdin)");
    println!("  -w, --wordlist <FILE>         Wordlist for subdomain brute-forcing or `{{}}` / `FUZZ` expansion");
    println!("  -W, --words <WORDS>           Inline literal words (repeatable; split by `,` `;` `|` space Tab LF CR and literal `\\n`/`\\r`/`\\t`, trimmed & deduped)");
    println!("                               e.g. `-W 'api,www;dev|mail'` or `-W ' a\\nb,c d.app|e;f'`");
    println!("      --builtin-words           Use built-in top subdomain wordlist");
    println!("      --include-apex            Also probe the main/apex domain itself");
    println!("  -r, --resolvers <FILE>        DNS resolver list file (auto-scrubs poisoned/dead servers)");
    println!("      --server <ADDR>           Specify DNS server(s) (or `@8.8.8.8`)");
    println!("      --trusted-resolvers <F>   Trusted resolvers file for wildcard & anti-poison verification");
    println!("  -t, --type <TYPES>            Record types (e.g. `A`, `NS`, `A,AAAA,TXT`; default `A`)");
    println!();
    println!("\x1b[1mSTREAMING OUTPUT OPTIONS\x1b[0m:");
    println!("  -o, --output <FILE>           Stream output to file (auto-detects `.jsonl` / `.csv`)");
    println!("      --tee                     Write to both file and stdout");
    println!("      --jsonl / --csv           Output format (default: plain)");
    println!("  -F, --fields <LIST>           Custom output fields (comma-separated, order = output order)");
    println!("                               Available: domain, type, value, values, ttl, cname, rcode, resolver, count");
    println!("                               e.g. `--fields domain,values` / `--fields values` / `--fields domain`");
    println!("      --list-fields             List all available output fields and exit");
    println!("  -s, --values-only             [legacy shorthand] values only (same as `--fields values`)");
    println!("      --domains-only            [legacy shorthand] domains only (same as `--fields domain`)");
    println!("      --grouped                 Group same-domain records on one line separated by `--sep` (default)");
    println!("  -1, --one-per-line            Emit one record per line (auto-enabled when `value` field is used)");
    println!("      --sep <STR>               Multi-record delimiter in grouped mode (default `,`)");
    println!("      --field-sep <STR>         Column separator between fields in plain mode (default `\\t`)");
    println!("  -u, --unique                  Deduplicate emitted lines on the fly");
    println!("      --no-sort                 Disable result sorting (default: ASCII ascending, e.g. ns1 before ns2, IPs lexicographic)");
    println!();
    println!("\x1b[1mWILDCARD, RATE-LIMIT & LIVE CONTROL OPTIONS\x1b[0m:");
    println!("      --wildcard / --no-wildcard       Enable/disable multi-level wildcard filtering");
    println!("      --wildcard-tests <N>             Random probes per parent zone (default 3)");
    println!("      --verify-trusted                 Re-verify hits against trusted resolvers");
    println!("      --edns0                         Force 11B EDNS0 OPT on all types (default: only for large\n                                       records like TXT/ANY/HTTPS; skipping it cuts ~13% wire bytes/packet)");
    println!("  -c, --concurrency <N>                Max global in-flight queries (default 8192)");
    println!("      --rate <PPS>                     Packet rate **ceiling** per second (e.g. `50k`, `1m`; default `0` = none).\n                                       The auto governor only ever runs *below* this ceiling, never at it.");
    println!("  -b, --up-rate <BW>                   Upstream wire bandwidth **ceiling** (e.g. `20Mbps`, `2MB/s`, `500kbps`)");
    println!("      --no-auto-rate                   Disable the auto governor (then --rate / -b act as fixed targets)");
    println!("      --control [ADDR]                 Start local HTTP control server (default `127.0.0.1:9530`)");
    println!("      --keep-alive                     Stay running at 0% CPU after queue drains to accept new live tasks");
    println!("      --watch-files                    Live-tail `-d`/`-w`/`-r` files for newly appended lines");
    println!("  -T, --threads <N>                    Worker threads (default: CPU cores)");
    println!("      --timeout-ms <MS>                Per-attempt timeout in ms (default 1200)");
    println!("      --retries <N>                    Max retries across different resolvers (default 3)");
    println!("      --io-mode <auto|portable>        `auto` uses native batch syscalls w/ fallback; `portable` forces unprivileged mio");
    println!("  -q, --quiet / -v, --verbose          Quiet progress / verbose diagnostics");
    println!();
    println!("\x1b[1mLIVE CONTROL SUBCOMMANDS (`dns scan ctl -h`)\x1b[0m:");
    println!("  dns scan ctl status                                  Show live QPS, upstream Mbps, and queue stats");
    println!("  dns scan ctl add-targets a.com -f more_targets.txt   Live-add targets/patterns (expands x all words)");
    println!("  dns scan ctl add-words dev2 -f more_words.txt        Live-add words (orthogonal backfill x all targets)");
    println!("  dns scan ctl add-resolvers 9.9.9.9 -f dns.txt        Live-add DNS resolvers into worker pools");
    println!("  dns scan ctl add-types AAAA TXT                      Live-add record types");
    println!("  dns scan ctl rate --rate 50k --up-rate 20Mbps -c 4k  Hot-update PPS, upstream bandwidth & concurrency");
    println!("  dns scan ctl pause | resume | stop                   Pause TX / resume / drain & exit");
}


// ───────────────────── 机器可读帮助（AI Agent 自主发现与调用） ─────────────────────

/// `dns scan --agent-help`：完整选项（clap 自省）+ 输出字段 + 示例 + 语义说明。
pub fn scan_agent_help_json() -> serde_json::Value {
    let mut v = crate::help::clap_command_to_json(&ScanCliArgs::command());
    let obj = v.as_object_mut().expect("clap json must be object");

    obj.insert("command".into(), "dns scan".into());
    obj.insert("aliases".into(), serde_json::json!(["brute"]));
    obj.insert("human_help".into(), "dns scan -h".into());

    obj.insert(
        "positional_args".into(),
        serde_json::json!({
            "description": "Leading record-type keywords are treated as query types; everything else is a target domain or a {} / FUZZ pattern. `@ADDR` anywhere adds a DNS server.",
            "examples": [
                "dns scan NS -d domains.txt",
                "dns scan A AAAA MX example.com",
                "dns scan -w dict.txt \"a.{}.b.com\"",
                "dns scan -w dict.txt example.com --include-apex",
                "dns scan -W 'api,www;dev|mail' example.com --include-apex",
                "dns scan example.com @223.5.5.5"
            ]
        }),
    );

    obj.insert(
        "output_fields".into(),
        serde_json::json!({
            "flag": "--fields",
            "description": "Comma-separated, order = output order. Applies to plain / csv / jsonl alike. Overrides --values-only / --domains-only / --show-type / --ttl.",
            "fields": OutputField::ALL
                .iter()
                .map(|f| serde_json::json!({
                    "name": f.cli_name(),
                    "json_key": f.name(),
                    "csv_header": f.header_name(false),
                    "description": f.desc_en(),
                }))
                .collect::<Vec<_>>(),
            "notes": [
                "field `value` (singular) auto-switches to one-record-per-line; `values` keeps same-line grouping",
                "plain joins fields with --field-sep (default TAB); csv escapes per RFC 4180; jsonl keys by field name",
                "without --fields the legacy --values-only / --domains-only / --show-type / --ttl flags decide",
                "run `dns scan --list-fields` for the human-readable table"
            ]
        }),
    );

    obj.insert(
        "sorting".into(),
        serde_json::json!({
            "default": "Result arrays are sorted ASCII ascending by default (e.g. `ns1` before `ns2`, multiple IPs lexicographic, CNAME chain sorted). Applies to plain grouped, plain one-per-line, csv and jsonl.",
            "disable_flag": "--no-sort",
        }),
    );

    obj.insert(
        "rate_and_bandwidth".into(),
        serde_json::json!({
            "semantics": "--rate (PPS) and -b/--up-rate (wire bandwidth) are HARD CEILINGS, never targets. A global auto governor only ever runs BELOW them, cutting on kernel send-queue saturation, resolver rate limiting (SERVFAIL/REFUSED/NOTIMP), or loss significantly above the learned rate-independent baseline.",
            "disable_governor": "--no-auto-rate (then --rate / -b act as fixed targets)",
            "observe_live": "dns scan ctl status  (reports ceiling_pps, effective_pps, governor state, loss/baseline/limit ratios)"
        }),
    );

    obj.insert(
        "examples".into(),
        serde_json::json!([
            { "cmd": "dns scan NS -d 10m_domains.txt -r resolvers.txt -o ns.jsonl", "why": "stream 10M+ domains querying NS into JSONL" },
            { "cmd": "dns scan -w dict.txt example.com --include-apex -o subs.jsonl", "why": "subdomain brute-force + apex probe, wildcard filtering auto-enabled" },
            { "cmd": "dns scan -w dict.txt \"a.{}.b.com\" -o hits.csv", "why": "expand {} / FUZZ placeholder, stream to CSV" },
            { "cmd": "dns scan A AAAA -d targets.txt -o ips.txt --values-only -1 -u", "why": "pure values, one per line, deduplicated" },
            { "cmd": "dns scan NS -d domains.txt --fields domain,values", "why": "custom output fields" },
            { "cmd": "dns scan NS -d domains.txt --fields values -o ns.txt", "why": "values only, no domain column" },
            { "cmd": "dns scan NS -d domains.txt --fields domain,type,ttl,values,resolver", "why": "multi-column plain output" },
            { "cmd": "dns scan A -d domains.txt --jsonl --fields domain,values,ttl,rcode", "why": "JSONL with selected fields only" },
            { "cmd": "dns scan -d roots.txt -w dict.txt --rate 50k -b 20Mbps --control --keep-alive -o live.jsonl", "why": "rate ceilings + live control port + keep-alive idle" },
            { "cmd": "dns scan -w dict.txt example.com --io-mode portable", "why": "force unprivileged portable I/O backend" },
            { "cmd": "dns scan -W 'api,www;dev|mail' example.com --include-apex", "why": "inline literal words (comma/semicolon/pipe/space/Tab/newline separated)" },
            { "cmd": "dns scan NS -d domains.txt --no-sort", "why": "keep server order instead of default ASCII ascending sort" }
        ]),
    );

    obj.insert(
        "related_subcommands".into(),
        serde_json::json!([
            { "name": "dns scan ctl", "machine_help": "dns scan ctl --agent-help", "human_help": "dns scan ctl -h" },
            { "name": "dns --agent-help", "machine_help": "dns --agent-help", "human_help": "dns -h" }
        ]),
    );

    v
}

/// `dns scan ctl --agent-help`：`ctl` 全部子命令与选项（clap 自省）。
pub fn ctl_agent_help_json() -> serde_json::Value {
    let mut v = crate::help::clap_command_to_json(&control::ScanCtlCli::command());
    let obj = v.as_object_mut().expect("clap json must be object");
    obj.insert("command".into(), "dns scan ctl".into());
    obj.insert("human_help".into(), "dns scan ctl -h".into());
    obj.insert(
        "requires".into(),
        "the running `dns scan` must have been started with --control".into(),
    );
    obj.insert(
        "address_discovery".into(),
        "Without -a/--addr, ctl reads the most recently started instance's address from a temp file, falling back to 127.0.0.1:9530.".into(),
    );
    obj.insert(
        "orthogonal_backfill".into(),
        "add-words re-scans ALL known targets with the new words (and add-targets expands against ALL known words), so (targets x words) stays complete without duplicates. Pass --no-backfill to skip historical targets.".into(),
    );
    obj.insert(
        "examples".into(),
        serde_json::json!([
            { "cmd": "dns scan ctl status", "why": "live progress, QPS, upstream Mbps, governor state" },
            { "cmd": "dns scan ctl add-targets newcorp.com \"a.{}.svc.corp.com\" -f more_targets.txt", "why": "live-add targets / patterns" },
            { "cmd": "dns scan ctl add-words k8s-dashboard -f newly_found_words.txt", "why": "live-add words with orthogonal backfill" },
            { "cmd": "dns scan ctl add-resolvers 9.9.9.9 -f fresh_resolvers.txt", "why": "live-add DNS servers (auto-scrubbed)" },
            { "cmd": "dns scan ctl add-types AAAA TXT", "why": "live-add record types" },
            { "cmd": "dns scan ctl rate --rate 10k --up-rate 5Mbps -c 4096", "why": "hot-tune rate / bandwidth / concurrency" },
            { "cmd": "dns scan ctl watch words /path/to/new_words.txt", "why": "tail a file for appended lines" },
            { "cmd": "dns scan ctl pause", "why": "stop sending new queries (in-flight replies still received)" },
            { "cmd": "dns scan ctl resume", "why": "resume sending" },
            { "cmd": "dns scan ctl stop", "why": "drain in-flight queue and exit gracefully" }
        ]),
    );
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, UdpSocket};

    /// 启动本地模拟权威/递归 DNS 服务器（同时支持 UDP 与 TCP `TC=1` 回退）：
    /// - `example.com` (Apex) -> A `93.184.216.34`, NS `ns1.example.com`, `ns2.example.com`
    /// - `api.example.com` -> A `10.0.0.1`, `10.0.0.2`
    /// - `a.prod.example.com` -> A `10.0.1.8`（用于测试 `a.{}.example.com` 占位符）
    /// - `big.example.com` -> UDP 返回 `TC=1`，TCP 返回 `10.99.99.99`（测试跨平台 TCP 截断回退）
    /// - `*.wild.example.com` -> 泛解析返回 `198.51.100.77`，但 `real.wild.example.com` 显式覆盖为 `10.0.2.9`！
    /// - `cdn.other.com` -> 也指向共享 CDN IP `198.51.100.77`（验证绝不像 shuffledns 误杀共享 IP！）
    fn spawn_mock_dns_server() -> (SocketAddr, Arc<AtomicBool>) {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(20))).unwrap();

        let tcp = TcpListener::bind(addr).unwrap();
        tcp.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_udp = Arc::clone(&stop);
        let stop_tcp = Arc::clone(&stop);

        let build_reply = |req: &[u8], is_tcp: bool| -> Option<Vec<u8>> {
            if req.len() < 12 {
                return None;
            }
            let txid = [req[0], req[1]];
            let (qend, qname) = wire::read_domain_name(req, 12).ok()?;
            if qend + 4 > req.len() {
                return None;
            }
            let qtype = u16::from_be_bytes([req[qend], req[qend + 1]]);
            let question_slice = &req[12..qend + 4];
            let name = qname.to_ascii_lowercase();

            // 测试 UDP TC=1 截断回退到 TCP
            if name == "big.example.com" && qtype == wire::TYPE_A && !is_tcp {
                let mut pkt = Vec::with_capacity(64);
                pkt.extend_from_slice(&txid);
                pkt.extend_from_slice(&[0x83, 0x80]); // QR=1, TC=1, RD=1, RA=1
                pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                pkt.extend_from_slice(question_slice);
                return Some(pkt);
            }

            let mut a_ips: Vec<[u8; 4]> = Vec::new();
            let mut ns_hosts: Vec<&str> = Vec::new();

            match (name.as_str(), qtype) {
                ("example.com", wire::TYPE_A) => a_ips.push([93, 184, 216, 34]),
                ("example.com", wire::TYPE_NS) => {
                    ns_hosts.extend_from_slice(&["ns1.example.com", "ns2.example.com"]);
                }
                ("api.example.com", wire::TYPE_A) => {
                    a_ips.push([10, 0, 0, 1]);
                    a_ips.push([10, 0, 0, 2]);
                }
                ("a.prod.example.com", wire::TYPE_A) => a_ips.push([10, 0, 1, 8]),
                ("big.example.com", wire::TYPE_A) => a_ips.push([10, 99, 99, 99]),
                ("real.wild.example.com", wire::TYPE_A) => a_ips.push([10, 0, 2, 9]),
                ("cdn.other.com", wire::TYPE_A) => a_ips.push([198, 51, 100, 77]),
                (n, wire::TYPE_A) if n.ends_with(".wild.example.com") => {
                    a_ips.push([198, 51, 100, 77]);
                }
                _ => {}
            }

            let ancount = (a_ips.len() + ns_hosts.len()) as u16;
            let rcode = if ancount > 0 { 0u8 } else { 3u8 }; // NOERROR or NXDOMAIN
            let mut pkt = Vec::with_capacity(128);
            pkt.extend_from_slice(&txid);
            pkt.push(0x81);
            pkt.push(0x80 | rcode);
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&ancount.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(question_slice);

            for ip in a_ips {
                pkt.extend_from_slice(&[0xC0, 0x0C]); // Name ptr -> offset 12
                pkt.extend_from_slice(&wire::TYPE_A.to_be_bytes());
                pkt.extend_from_slice(&1u16.to_be_bytes());
                pkt.extend_from_slice(&120u32.to_be_bytes());
                pkt.extend_from_slice(&4u16.to_be_bytes());
                pkt.extend_from_slice(&ip);
            }
            for ns in ns_hosts {
                pkt.extend_from_slice(&[0xC0, 0x0C]);
                pkt.extend_from_slice(&wire::TYPE_NS.to_be_bytes());
                pkt.extend_from_slice(&1u16.to_be_bytes());
                pkt.extend_from_slice(&300u32.to_be_bytes());
                let mut rdata = Vec::new();
                for lbl in ns.split('.') {
                    rdata.push(lbl.len() as u8);
                    rdata.extend_from_slice(lbl.as_bytes());
                }
                rdata.push(0);
                pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                pkt.extend_from_slice(&rdata);
            }
            Some(pkt)
        };

        let build_tcp = build_reply;
        std::thread::spawn(move || {
            let mut buf = [0u8; 1536];
            while !stop_udp.load(Ordering::Relaxed) {
                if let Ok((n, src)) = udp.recv_from(&mut buf)
                    && let Some(resp) = build_reply(&buf[..n], false)
                {
                    let _ = udp.send_to(&resp, src);
                }
            }
        });

        std::thread::spawn(move || {
            while !stop_tcp.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = tcp.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut len_b = [0u8; 2];
                    if stream.read_exact(&mut len_b).is_ok() {
                        let qlen = u16::from_be_bytes(len_b) as usize;
                        let mut qbuf = vec![0u8; qlen];
                        if stream.read_exact(&mut qbuf).is_ok()
                            && let Some(resp) = build_tcp(&qbuf, true)
                        {
                            let _ = stream.write_all(&(resp.len() as u16).to_be_bytes());
                            let _ = stream.write_all(&resp);
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        (addr, stop)
    }

    #[test]
    fn test_end_to_end_scan_wildcard_placeholder_apex_tcp_and_modes() {
        let (mock_addr, stop_server) = spawn_mock_dns_server();
        let tmp_dir = std::env::temp_dir().join(format!("dns_scan_e2e_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let words_file = tmp_dir.join("words.txt");
        std::fs::write(
            &words_file,
            "api\nbig\ndead1\ndead2\nfake1.wild\nfake2.wild\nreal.wild\nprod\n",
        )
        .unwrap();

        let targets_file = tmp_dir.join("targets.txt");
        std::fs::write(
            &targets_file,
            "example.com\na.{}.example.com\ncdn.other.com\n",
        )
        .unwrap();

        // 测试 Auto (macOS sendmsg_x / Linux sendmmsg / Win RIO) 与 Portable 两种后端
        for mode_str in ["auto", "portable"] {
            let out_jsonl = tmp_dir.join(format!("out_{mode_str}.jsonl"));
            let cli = ScanCliArgs::try_parse_from([
                "dns scan",
                "-d",
                targets_file.to_str().unwrap(),
                "-w",
                words_file.to_str().unwrap(),
                "--include-apex",
                "--server",
                &mock_addr.to_string(),
                "--trusted",
                &mock_addr.to_string(),
                "--io-mode",
                mode_str,
                "-c",
                "128",
                "-T",
                "2",
                "-q",
                "-o",
                out_jsonl.to_str().unwrap(),
            ])
            .unwrap();

            let summary = run_scan_cli(cli).unwrap();
            assert!(summary.wildcard_dropped >= 2, "泛解析噪声应被自动剔除");
            assert_eq!(summary.tcp_fallbacks, 1, "big.example.com TC=1 应自动走 TCP 回退");

            let content = std::fs::read_to_string(&out_jsonl).unwrap();
            assert!(content.contains("\"domain\":\"example.com\""), "应包含 Apex 主域名本身");
            assert!(content.contains("\"domain\":\"api.example.com\""), "应包含正常子域名");
            assert!(content.contains("\"10.0.0.1\"") && content.contains("\"10.0.0.2\""));
            assert!(
                content.contains("\"domain\":\"a.prod.example.com\""),
                "应支持 a.{{}}.example.com 占位符展开"
            );
            assert!(
                content.contains("\"domain\":\"big.example.com\"")
                    && content.contains("\"10.99.99.99\""),
                "应包含 TCP 回退解析结果"
            );
            assert!(
                content.contains("\"domain\":\"real.wild.example.com\""),
                "泛解析子域下的显式独立主机覆盖必须保留！"
            );
            assert!(
                content.contains("\"domain\":\"cdn.other.com\""),
                "共享同一 IP 的其他正常域名绝不能被误杀！"
            );
            assert!(
                !content.contains("fake1.wild.example.com")
                    && !content.contains("fake2.wild.example.com"),
                "泛解析噪声记录绝不能混入结果！"
            );
        }

        // 测试 NS 类型批量查询 + 纯结果模式 + 一行一个结果去重
        let ns_out = tmp_dir.join("ns_pure.txt");
        let cli_ns = ScanCliArgs::try_parse_from([
            "dns scan",
            "NS",
            "example.com",
            "--server",
            &mock_addr.to_string(),
            "--values-only",
            "-1",
            "-u",
            "-q",
            "-o",
            ns_out.to_str().unwrap(),
        ])
        .unwrap();
        run_scan_cli(cli_ns).unwrap();
        let ns_lines: Vec<String> = std::fs::read_to_string(&ns_out)
            .unwrap()
            .lines()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(ns_lines, vec!["ns1.example.com", "ns2.example.com"]);

        stop_server.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_bulk_10k_domains_ns_and_csv_grouped_vs_single() {
        let (mock_addr, stop_server) = spawn_mock_dns_server();
        let tmp_dir = std::env::temp_dir().join(format!("dns_scan_bulk_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        // 生成 2,000 个域名测试大批量流式查询与 CSV 聚合输出
        let bulk_file = tmp_dir.join("bulk.txt");
        let mut content = String::with_capacity(2000 * 24);
        content.push_str("example.com\n");
        for i in 0..1999 {
            content.push_str(&format!("nx-{i}.invalid\n"));
        }
        std::fs::write(&bulk_file, content).unwrap();

        let csv_grouped = tmp_dir.join("ns_grouped.csv");
        let cli = ScanCliArgs::try_parse_from([
            "dns scan",
            "NS",
            "-d",
            bulk_file.to_str().unwrap(),
            "--server",
            &mock_addr.to_string(),
            "--csv",
            "-c",
            "512",
            "-q",
            "-o",
            csv_grouped.to_str().unwrap(),
        ])
        .unwrap();

        let summary = run_scan_cli(cli).unwrap();
        assert_eq!(summary.total_domains, 2000);
        assert_eq!(summary.total_queries, 2000);
        assert_eq!(summary.hits_emitted, 1);

        let csv_text = std::fs::read_to_string(&csv_grouped).unwrap();
        let lines: Vec<&str> = csv_text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "domain,type,values,ttl");
        assert_eq!(
            lines[1],
            "example.com,NS,\"ns1.example.com,ns2.example.com\",300"
        );

        stop_server.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_live_dynamic_control_orthogonal_add_and_bandwidth_limit() {
        let (mock_addr, stop_server) = spawn_mock_dns_server();
        let tmp_dir =
            std::env::temp_dir().join(format!("dns_scan_live_ctl_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        // 1. 验证上行带宽限制（120 个域名 ≈ 10KB 线速帧，限制 40KB/s 时耗时应 >= 180ms）
        let bw_domains = tmp_dir.join("bw_domains.txt");
        let mut s = String::new();
        for i in 0..120 {
            s.push_str(&format!("bw-{i}.invalid\n"));
        }
        std::fs::write(&bw_domains, s).unwrap();

        let t0 = std::time::Instant::now();
        let cli_bw = ScanCliArgs::try_parse_from([
            "dns scan",
            "-d",
            bw_domains.to_str().unwrap(),
            "--server",
            &mock_addr.to_string(),
            "-b",
            "40KB/s",
            "-T",
            "2",
            "-q",
        ])
        .unwrap();
        let bw_sum = run_scan_cli(cli_bw).unwrap();
        assert_eq!(bw_sum.total_queries, 120);
        assert!(
            bw_sum.wire_tx_bytes >= 120 * 70,
            "应累计包含以太网+IP+UDP开销的真实物理帧字节数"
        );
        assert!(
            t0.elapsed() >= Duration::from_millis(160),
            "40KB/s 上行带宽限制应生效，实际耗时 {:?}",
            t0.elapsed()
        );

        // 2. 验证长时运行动态控制端口（动态加字典正交补扫 + 动态加占位符目标 + 动态加类型 + 动态调速 + 暂停/恢复/停止）
        let ctl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        drop(ctl_listener);
        let ctl_addr = format!("127.0.0.1:{ctl_port}");

        let out_live = tmp_dir.join("live_hits.jsonl");
        let init_words = tmp_dir.join("init_words.txt");
        std::fs::write(&init_words, "nonexistent1\n").unwrap();

        let out_live_str = out_live.to_str().unwrap().to_string();
        let init_words_str = init_words.to_str().unwrap().to_string();
        let mock_str = mock_addr.to_string();
        let ctl_addr_clone = ctl_addr.clone();

        let scanner_thread = std::thread::spawn(move || {
            let cli = ScanCliArgs::try_parse_from([
                "dns scan",
                "example.com",
                "-w",
                &init_words_str,
                "--server",
                &mock_str,
                "--no-wildcard",
                "--control",
                &ctl_addr_clone,
                "--keep-alive",
                "-T",
                "2",
                "-q",
                "-o",
                &out_live_str,
            ])
            .unwrap();
            run_scan_cli(cli).unwrap()
        });

        // 等待控制端口就绪
        let mut ready = false;
        for _ in 0..40 {
            if control::send_ctl_http(Some(&ctl_addr), "GET", "/status", None).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(ready, "动态控制端口应启动就绪");

        // 测试暂停 -> 动态调速（PPS + 上行带宽） -> 恢复
        let (code_p, _) = control::send_ctl_http(Some(&ctl_addr), "POST", "/pause", None).unwrap();
        assert_eq!(code_p, 200);
        let tune_body = br#"{"rate":"50k","up_rate":"25Mbps","concurrency":2048}"#;
        let (code_t, _) =
            control::send_ctl_http(Some(&ctl_addr), "POST", "/tune", Some(tune_body)).unwrap();
        assert_eq!(code_t, 200);
        let (code_r, _) = control::send_ctl_http(Some(&ctl_addr), "POST", "/resume", None).unwrap();
        assert_eq!(code_r, 200);

        // 动态追加新字典词条 `api` → 必须自动对历史目标 `example.com` 正交补扫出 `api.example.com`！
        let add_w1 = br#"{"items":["api"],"backfill":true}"#;
        let (code_w1, ack_w1) =
            control::send_ctl_http(Some(&ctl_addr), "POST", "/add-words", Some(add_w1)).unwrap();
        assert_eq!(code_w1, 200, "{ack_w1}");

        // 动态追加新占位符目标 `a.{}.example.com` 和普通目标 + 再动态追加词条 `prod`
        let add_t1 = br#"{"items":["a.{}.example.com"]}"#;
        let (code_t1, _) =
            control::send_ctl_http(Some(&ctl_addr), "POST", "/add-targets", Some(add_t1)).unwrap();
        assert_eq!(code_t1, 200);

        let add_w2 = br#"{"items":["prod"],"backfill":true}"#;
        let (code_w2, _) =
            control::send_ctl_http(Some(&ctl_addr), "POST", "/add-words", Some(add_w2)).unwrap();
        assert_eq!(code_w2, 200);

        // 等待所有排期任务跑完后发送 /stop 优雅停机
        for _ in 0..40 {
            let (_, st_json) =
                control::send_ctl_http(Some(&ctl_addr), "GET", "/status", None).unwrap();
            if let Ok(st) = serde_json::from_str::<control::LiveStatusResp>(&st_json)
                && st.queries_completed >= st.scheduled_domains
                && st.hits_emitted >= 2
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let (code_stop, _) =
            control::send_ctl_http(Some(&ctl_addr), "POST", "/stop", None).unwrap();
        assert_eq!(code_stop, 200);

        let live_summary = scanner_thread.join().unwrap();
        assert!(live_summary.hits_emitted >= 2);

        let live_output = std::fs::read_to_string(&out_live).unwrap();
        assert!(
            live_output.contains("\"domain\":\"api.example.com\""),
            "动态追加字典 api 应对已有目标 example.com 正交补扫命中，实际: {live_output}"
        );
        assert!(
            live_output.contains("\"domain\":\"a.prod.example.com\""),
            "动态追加目标 a.{{}}.example.com 与动态追加字典 prod 应正交命中，实际: {live_output}"
        );

        stop_server.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_live_watch_files_tail_append() {
        use std::io::Write;
        let (mock_addr, stop_server) = spawn_mock_dns_server();
        let tmp_dir =
            std::env::temp_dir().join(format!("dns_scan_watch_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let targets_path = tmp_dir.join("watch_targets.txt");
        let words_path = tmp_dir.join("watch_words.txt");
        let out_path = tmp_dir.join("watch_out.jsonl");
        std::fs::write(&targets_path, "example.com\n").unwrap();
        std::fs::write(&words_path, "notfound1\n").unwrap();

        let ctl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ctl_port = ctl_listener.local_addr().unwrap().port();
        drop(ctl_listener);
        let ctl_addr = format!("127.0.0.1:{ctl_port}");

        let t_str = targets_path.to_str().unwrap().to_string();
        let w_str = words_path.to_str().unwrap().to_string();
        let o_str = out_path.to_str().unwrap().to_string();
        let m_str = mock_addr.to_string();
        let c_str = ctl_addr.clone();

        let handle = std::thread::spawn(move || {
            let cli = ScanCliArgs::try_parse_from([
                "dns scan",
                "-d",
                &t_str,
                "-w",
                &w_str,
                "--server",
                &m_str,
                "--no-wildcard",
                "--watch-files",
                "--control",
                &c_str,
                "-T",
                "1",
                "-q",
                "-o",
                &o_str,
            ])
            .unwrap();
            run_scan_cli(cli).unwrap()
        });

        for _ in 0..40 {
            if control::send_ctl_http(Some(&ctl_addr), "GET", "/status", None).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        // 向正在监听的字典文件和目标文件尾部追加新行（模拟 echo xxx >> dict.txt）
        {
            let mut wf = std::fs::OpenOptions::new()
                .append(true)
                .open(&words_path)
                .unwrap();
            writeln!(wf, "api").unwrap();
            wf.flush().unwrap();
        }
        {
            let mut tf = std::fs::OpenOptions::new()
                .append(true)
                .open(&targets_path)
                .unwrap();
            writeln!(tf, "a.{{}}.example.com").unwrap();
            tf.flush().unwrap();
        }
        {
            let mut wf = std::fs::OpenOptions::new()
                .append(true)
                .open(&words_path)
                .unwrap();
            writeln!(wf, "prod").unwrap();
            wf.flush().unwrap();
        }

        // 等待文件轮询器（400ms 周期）读取并完成扫描
        for _ in 0..30 {
            if let Ok(txt) = std::fs::read_to_string(&out_path)
                && txt.contains("api.example.com")
                && txt.contains("a.prod.example.com")
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        let _ = control::send_ctl_http(Some(&ctl_addr), "POST", "/stop", None);
        let _ = handle.join().unwrap();

        let final_txt = std::fs::read_to_string(&out_path).unwrap();
        assert!(
            final_txt.contains("api.example.com") && final_txt.contains("a.prod.example.com"),
            "文件尾部追加监听应自动增量扫描新词条与新目标，实际: {final_txt}"
        );

        stop_server.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_auto_rate_governor_respects_user_ceiling() {
        let (mock_addr, stop_server) = spawn_mock_dns_server();
        let tmp_dir =
            std::env::temp_dir().join(format!("dns_scan_gov_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let dom_file = tmp_dir.join("gov_domains.txt");
        let mut s = String::new();
        for i in 0..600 {
            s.push_str(&format!("gov-{i}.invalid\n"));
        }
        std::fs::write(&dom_file, s).unwrap();

        // 1. 智能调节开启 + 用户上限 200 pps：实际速率必须 <= 上限，且调节器动态上限也 <= 用户上限
        let t0 = std::time::Instant::now();
        let cli = ScanCliArgs::try_parse_from([
            "dns scan",
            "A",
            "-d",
            dom_file.to_str().unwrap(),
            "--server",
            &mock_addr.to_string(),
            "--rate",
            "200",
            "-T",
            "2",
            "-q",
        ])
        .unwrap();
        let summary = run_scan_cli(cli).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(summary.total_queries, 600);

        let gov = summary.governor.expect("应存在调节器快照");
        assert!(gov.enabled, "默认应启用智能自适应调速");
        assert!(
            gov.dyn_pps <= 200,
            "调节器动态上限 {} 绝不能超过用户 --rate 200",
            gov.dyn_pps
        );
        // 600 次查询在 200 pps 上限下至少需要 3 秒（考虑启动与收尾留出余量）
        assert!(
            elapsed >= Duration::from_millis(2_400),
            "200 pps 上限应生效，实际耗时 {:?}",
            elapsed
        );

        // 2. --no-auto-rate：调节器必须被关闭
        let cli2 = ScanCliArgs::try_parse_from([
            "dns scan",
            "A",
            "-d",
            dom_file.to_str().unwrap(),
            "--server",
            &mock_addr.to_string(),
            "--no-auto-rate",
            "-T",
            "2",
            "-q",
        ])
        .unwrap();
        let summary2 = run_scan_cli(cli2).unwrap();
        let gov2 = summary2.governor.expect("应存在调节器快照");
        assert!(!gov2.enabled, "--no-auto-rate 应关闭智能调节");

        stop_server.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

