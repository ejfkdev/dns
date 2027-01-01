//! 流式多格式结果输出器（Streaming Multi-Mode Output Writer）。
//!
//! 支持全部输出维度自由组合：
//! - **目标介质**：标准输出 `stdout`、文件流 `-o <FILE>`（支持 `.jsonl`/`.csv` 后缀自动推断格式）、或 `--tee` 双写；
//! - **数据格式**：`plain`（纯文本）、`jsonl`（JSON Lines）、`csv`（RFC 4180 标准转义 CSV）；
//! - **字段选择**：`--fields` 任意组合 [`OutputField`]（`domain` / `type` / `value` / `values` /
//!   `ttl` / `cname` / `rcode` / `resolver` / `count`），三种格式全部按该字段列表渲染；
//!   不指定时按 `--values-only` / `--domains-only` / `--show-type` / `--ttl` 等旧开关推导，行为与旧版完全一致；
//! - **分行模式**：
//!   - `Grouped`（默认）：同一域名的多个结果保存在同一行（默认用 `,` 分隔，可通过 `--sep` 自定义）；
//!   - `OnePerLine`（`-1` / `--one-per-line`，或字段列表里出现 `value` 时自动启用）：一行一个结果；
//! - **自适应零延迟流式刷盘**：大吞吐突发时走 64KB 块缓冲减少系统调用，队列排空或每满 50ms 立即自动 `flush()`，
//!   既能支撑每秒数十万行写入，又能实时兼容 `tail -f` 与管道流下游消费。

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use crossbeam_channel::Receiver;
use rustc_hash::FxHashSet;

use crate::scan::wire::{ParsedPacket, ParsedRecord, qtype_to_str, rcode_str};

/// 输出文件格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanFormat {
    Plain,
    Jsonl,
    Csv,
}

/// 输出内容字段模式（`--fields` 未指定时的旧版兼容开关）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentMode {
    /// 同时保存域名与对应结果（默认）
    DomainAndValues,
    /// 只保存纯结果（不含查询域名）
    ValuesOnly,
    /// 只保存纯存活域名（不含记录值）
    DomainsOnly,
}

/// 同一域名多条记录的行组织模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowMode {
    /// 同一域名的结果合并在同一行（默认逗号 `,` 分隔）
    Grouped,
    /// 一行一个结果（多条记录展开为多行）
    OnePerLine,
}

/// 可自定义选择的输出字段（`--fields`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputField {
    /// 被查询的域名
    Domain,
    /// 记录类型（同行聚合时为查询类型；一行一条时为该记录的实际类型）
    Type,
    /// 单条结果值（出现即自动切换为「一行一个结果」）
    Value,
    /// 全部结果值，用 `--sep` 连接（同行聚合）
    Values,
    /// TTL
    Ttl,
    /// CNAME 链，用 `--sep` 连接
    Cname,
    /// DNS 响应码（NOERROR / NXDOMAIN / ...）
    Rcode,
    /// 给出应答的解析器地址
    Resolver,
    /// 记录条数
    Count,
}

impl OutputField {
    /// 全部可用字段（用于 `--list-fields` 展示）。
    pub const ALL: &'static [OutputField] = &[
        OutputField::Domain,
        OutputField::Type,
        OutputField::Value,
        OutputField::Values,
        OutputField::Ttl,
        OutputField::Cname,
        OutputField::Rcode,
        OutputField::Resolver,
        OutputField::Count,
    ];

    /// 规范字段名（同时用作 CSV 表头与 JSONL 键名）。
    #[inline]
    pub fn name(self) -> &'static str {
        match self {
            OutputField::Domain => "domain",
            OutputField::Type => "type",
            OutputField::Value => "value",
            // JSONL/CSV 沿用旧版键名 `records`，保证向后兼容
            OutputField::Values => "records",
            OutputField::Ttl => "ttl",
            OutputField::Cname => "cname",
            OutputField::Rcode => "rcode",
            OutputField::Resolver => "resolver",
            OutputField::Count => "count",
        }
    }

    /// 用户在 `--fields` 中应书写的规范名（`values` 的 JSONL 键名是 `records`，但命令行写 `values`）。
    #[inline]
    pub fn cli_name(self) -> &'static str {
        match self {
            OutputField::Values => "values",
            other => other.name(),
        }
    }

    /// CSV 表头名（与旧版保持一致：`values` 同行聚合时为 `values`，一行一条时为 `value`）。
    #[inline]
    pub fn header_name(self, per_record: bool) -> &'static str {
        match self {
            OutputField::Values => {
                if per_record {
                    "value"
                } else {
                    "values"
                }
            }
            other => other.name(),
        }
    }

    /// 字段说明（用于 `--list-fields`）。
    #[inline]
    pub fn desc(self) -> &'static str {
        match self {
            OutputField::Domain => "被查询的域名",
            OutputField::Type => "记录类型",
            OutputField::Value => "单条结果值（自动切换为一行一个结果）",
            OutputField::Values => "全部结果值，用 --sep 连接（同行聚合）",
            OutputField::Ttl => "TTL",
            OutputField::Cname => "CNAME 链，用 --sep 连接",
            OutputField::Rcode => "DNS 响应码",
            OutputField::Resolver => "给出应答的解析器地址",
            OutputField::Count => "记录条数",
        }
    }

    /// 字段说明（英文）。
    #[inline]
    pub fn desc_en(self) -> &'static str {
        match self {
            OutputField::Domain => "queried domain name",
            OutputField::Type => "record type",
            OutputField::Value => "single record value (auto one-per-line)",
            OutputField::Values => "all record values joined by --sep (grouped)",
            OutputField::Ttl => "TTL",
            OutputField::Cname => "CNAME chain joined by --sep",
            OutputField::Rcode => "DNS response code",
            OutputField::Resolver => "resolver that answered",
            OutputField::Count => "number of records",
        }
    }

    /// 解析单个字段名（大小写不敏感，支持常见别名）。
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim().to_ascii_lowercase();
        Ok(match s.as_str() {
            "domain" | "host" | "hostname" | "name" | "qname" => OutputField::Domain,
            "type" | "rtype" | "qtype" | "record_type" => OutputField::Type,
            "value" | "val" | "result" => OutputField::Value,
            "values" | "vals" | "records" | "results" | "answers" => OutputField::Values,
            "ttl" => OutputField::Ttl,
            "cname" | "cnames" => OutputField::Cname,
            "rcode" | "code" | "status" => OutputField::Rcode,
            "resolver" | "server" | "ns" => OutputField::Resolver,
            "count" | "n" | "num" => OutputField::Count,
            _ => bail!(
                "未知的输出字段 `{raw}`。可用字段: {}（运行 `dns scan --list-fields` 查看说明）",
                OutputField::ALL
                    .iter()
                    .map(|f| f.cli_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })
    }

    /// 解析逗号分隔的字段列表（去重保序）。
    pub fn parse_list(raw: &str) -> Result<Vec<Self>> {
        let mut out: Vec<Self> = Vec::new();
        for tok in raw.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let f = Self::parse(t)?;
            if !out.contains(&f) {
                out.push(f);
            }
        }
        if out.is_empty() {
            bail!("--fields 不能为空");
        }
        Ok(out)
    }
}

/// 流式输出配置。
#[derive(Debug, Clone)]
pub struct ScanOutputConfig {
    pub output_file: Option<String>,
    /// 指定 `-o` 文件时是否同时向 stdout 输出
    pub tee_stdout: bool,
    pub format: ScanFormat,
    pub content_mode: ContentMode,
    pub row_mode: RowMode,
    /// 显式字段列表（`--fields`）。`None` 时按旧版开关推导，保证向后兼容。
    pub fields: Option<Vec<OutputField>>,
    /// 同一行内多个结果的分隔符（默认 `","`）
    pub value_sep: String,
    /// Plain 模式下各字段之间的分隔符（默认 `"\t"`）
    pub field_sep: String,
    /// Plain 模式下是否显式包含记录类型列（多类型扫描自动开启）
    pub show_type: bool,
    /// Plain 模式下是否显示 TTL
    pub show_ttl: bool,
    /// CSV 模式下是否输出首行表头（默认开启）
    pub csv_header: bool,
    /// 是否对纯结果行做全局流式去重（`--unique`）
    pub unique_lines: bool,
    /// 是否按 ASCII 升序对结果数组排序（默认开启，`--no-sort` 关闭）
    pub sort_values: bool,
}

/// 单条扫描命中事件。
#[derive(Debug, Clone)]
pub struct ScanHit {
    pub domain: String,
    pub qtype: u16,
    pub resolver: SocketAddr,
    pub packet: ParsedPacket,
}

/// 解析出最终生效的字段列表与是否「一行一个结果」。
///
/// `cfg.fields` 显式指定时完全以它为准；否则按旧版开关推导，行为与旧版逐字节一致。
pub fn resolve_fields(cfg: &ScanOutputConfig) -> (Vec<OutputField>, bool) {
    let per_record = cfg.row_mode == RowMode::OnePerLine;

    if let Some(fields) = &cfg.fields {
        // 出现单值字段 `value` 即强制一行一个结果
        let wants_single = fields.contains(&OutputField::Value);
        return (fields.clone(), per_record || wants_single);
    }

    let fields = match cfg.format {
        ScanFormat::Plain => match cfg.content_mode {
            ContentMode::DomainsOnly => vec![OutputField::Domain],
            ContentMode::ValuesOnly => vec![OutputField::Values],
            ContentMode::DomainAndValues => {
                let mut v = vec![OutputField::Domain];
                if cfg.show_type {
                    v.push(OutputField::Type);
                }
                if cfg.show_ttl {
                    v.push(OutputField::Ttl);
                }
                v.push(OutputField::Values);
                v
            }
        },
        ScanFormat::Csv => match cfg.content_mode {
            ContentMode::DomainsOnly => vec![OutputField::Domain],
            ContentMode::ValuesOnly => vec![OutputField::Values],
            ContentMode::DomainAndValues => vec![
                OutputField::Domain,
                OutputField::Type,
                OutputField::Values,
                OutputField::Ttl,
            ],
        },
        ScanFormat::Jsonl => match cfg.content_mode {
            ContentMode::DomainsOnly => vec![OutputField::Domain],
            ContentMode::ValuesOnly => vec![OutputField::Values],
            ContentMode::DomainAndValues => {
                if per_record {
                    vec![
                        OutputField::Domain,
                        OutputField::Type,
                        OutputField::Values,
                        OutputField::Ttl,
                        OutputField::Rcode,
                        OutputField::Resolver,
                    ]
                } else {
                    vec![
                        OutputField::Domain,
                        OutputField::Type,
                        OutputField::Values,
                        OutputField::Cname,
                        OutputField::Ttl,
                        OutputField::Rcode,
                        OutputField::Resolver,
                    ]
                }
            }
        },
    };

    (fields, per_record)
}

/// 流式输出汇（自动管理单文件、stdout 或双写缓冲）。
struct Sink {
    file_writer: Option<BufWriter<File>>,
    stdout_writer: Option<BufWriter<io::Stdout>>,
}

impl Sink {
    fn open(cfg: &ScanOutputConfig) -> Result<Self> {
        let file_writer = if let Some(path) = &cfg.output_file {
            let f = File::create(path)
                .with_context(|| format!("无法创建输出文件: `{path}`"))?;
            Some(BufWriter::with_capacity(64 * 1024, f))
        } else {
            None
        };

        let use_stdout = cfg.output_file.is_none() || cfg.tee_stdout;
        let stdout_writer = if use_stdout {
            Some(BufWriter::with_capacity(64 * 1024, io::stdout()))
        } else {
            None
        };

        Ok(Self {
            file_writer,
            stdout_writer,
        })
    }

    #[inline]
    fn write_line(&mut self, line: &str) -> io::Result<()> {
        if let Some(fw) = &mut self.file_writer {
            fw.write_all(line.as_bytes())?;
            fw.write_all(b"\n")?;
        }
        if let Some(sw) = &mut self.stdout_writer {
            sw.write_all(line.as_bytes())?;
            sw.write_all(b"\n")?;
        }
        Ok(())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        if let Some(fw) = &mut self.file_writer {
            fw.flush()?;
        }
        if let Some(sw) = &mut self.stdout_writer {
            sw.flush()?;
        }
        Ok(())
    }
}

/// 独立流式写线程主循环：返回累计写出的记录/行数。
pub fn run_streaming_writer(rx: Receiver<ScanHit>, cfg: ScanOutputConfig) -> Result<u64> {
    let mut sink = Sink::open(&cfg)?;
    let mut line_buf = String::with_capacity(256);
    let mut scratch = String::with_capacity(128);
    let mut seen_hashes: Option<FxHashSet<u64>> = cfg.unique_lines.then(FxHashSet::default);
    let mut written_items = 0u64;

    let (fields, per_record) = resolve_fields(&cfg);

    // CSV 首行表头
    if cfg.format == ScanFormat::Csv && cfg.csv_header {
        let mut header = String::new();
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                header.push(',');
            }
            header.push_str(f.header_name(per_record));
        }
        sink.write_line(&header)?;
        sink.flush()?;
    }

    let mut last_flush = Instant::now();
    let flush_interval = Duration::from_millis(50);

    loop {
        let hit = match rx.recv_timeout(flush_interval) {
            Ok(h) => h,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                sink.flush()?;
                last_flush = Instant::now();
                continue;
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        };

        written_items += format_and_emit_hit(
            &hit,
            &cfg,
            &mut sink,
            &mut line_buf,
            &mut scratch,
            seen_hashes.as_mut(),
        )?;

        // 队列暂时排空或距上次刷盘已满 50ms → 立即刷盘，实现零延迟流式输出
        if rx.is_empty() || last_flush.elapsed() >= flush_interval {
            sink.flush()?;
            last_flush = Instant::now();
        }
    }

    sink.flush()?;
    Ok(written_items)
}

/// 把单个字段按纯文本写入 `out`（Plain 模式使用）。
#[allow(clippy::too_many_arguments)]
#[inline]
fn write_field_text(
    out: &mut String,
    f: OutputField,
    hit: &ScanHit,
    rec: Option<&ParsedRecord>,
    records: &[&ParsedRecord],
    cnames: &[&str],
    value_sep: &str,
) {
    match f {
        OutputField::Domain => out.push_str(&hit.domain),
        OutputField::Type => {
            out.push_str(&qtype_to_str(rec.map_or(hit.qtype, |r| r.rtype)));
        }
        // 一行一条时 `value`/`values` 都只输出该条记录的值
        OutputField::Value | OutputField::Values => match rec {
            Some(r) => out.push_str(&r.value),
            None => {
                for (i, r) in records.iter().enumerate() {
                    if i > 0 {
                        out.push_str(value_sep);
                    }
                    out.push_str(&r.value);
                }
            }
        },
        OutputField::Ttl => {
            let ttl = rec.map_or(records[0].ttl, |r| r.ttl);
            let _ = write!(out, "{ttl}");
        }
        OutputField::Cname => {
            for (i, c) in cnames.iter().enumerate() {
                if i > 0 {
                    out.push_str(value_sep);
                }
                out.push_str(c);
            }
        }
        OutputField::Rcode => out.push_str(rcode_str(hit.packet.rcode)),
        OutputField::Resolver => {
            let _ = write!(out, "{}", hit.resolver);
        }
        OutputField::Count => {
            let _ = write!(out, "{}", records.len());
        }
    }
}

/// 把 JSON 字符串字面量（含转义）追加到 `out`。
#[inline]
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// 把单个字段按 JSON 键值对追加到 `out`（JSONL 模式使用）。
#[allow(clippy::too_many_arguments)]
#[inline]
fn write_field_json(
    out: &mut String,
    f: OutputField,
    hit: &ScanHit,
    rec: Option<&ParsedRecord>,
    records: &[&ParsedRecord],
    cnames: &[&str],
    value_sep: &str,
    first: &mut bool,
) {
    // 空 CNAME 链不输出该键（与旧版行为一致）
    if f == OutputField::Cname && cnames.is_empty() {
        return;
    }

    if !*first {
        out.push(',');
    }
    *first = false;

    // 一行一条时 `values` 字段沿用旧版键名 `value` 并输出单个字符串
    let (key, is_single_value) = match (f, rec) {
        (OutputField::Values, Some(_)) => ("value", true),
        _ => (f.name(), false),
    };
    push_json_string(out, key);
    out.push(':');

    match f {
        OutputField::Domain => push_json_string(out, &hit.domain),
        OutputField::Type => {
            push_json_string(out, &qtype_to_str(rec.map_or(hit.qtype, |r| r.rtype)));
        }
        OutputField::Value => match rec {
            Some(r) => push_json_string(out, &r.value),
            None => push_json_string(out, &records[0].value),
        },
        OutputField::Values => {
            if is_single_value {
                if let Some(r) = rec {
                    push_json_string(out, &r.value);
                }
            } else {
                out.push('[');
                for (i, r) in records.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    push_json_string(out, &r.value);
                }
                out.push(']');
            }
        }
        OutputField::Ttl => {
            let ttl = rec.map_or(records[0].ttl, |r| r.ttl);
            let _ = write!(out, "{ttl}");
        }
        OutputField::Cname => {
            let _ = value_sep; // JSON 数组不使用分隔符
            out.push('[');
            for (i, c) in cnames.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_string(out, c);
            }
            out.push(']');
        }
        OutputField::Rcode => push_json_string(out, rcode_str(hit.packet.rcode)),
        OutputField::Resolver => {
            let mut tmp = String::with_capacity(24);
            let _ = write!(tmp, "{}", hit.resolver);
            push_json_string(out, &tmp);
        }
        OutputField::Count => {
            let _ = write!(out, "{}", records.len());
        }
    }
}

/// 将单次命中按配置的格式、字段列表与行模式写入 `Sink`。
pub fn format_and_emit_hit(
    hit: &ScanHit,
    cfg: &ScanOutputConfig,
    sink: &mut impl LineSink,
    buf: &mut String,
    scratch: &mut String,
    mut dedup: Option<&mut FxHashSet<u64>>,
) -> io::Result<u64> {
    if hit.packet.records.is_empty() {
        return Ok(0);
    }

    let (fields, per_record) = resolve_fields(cfg);
    let mut count = 0u64;

    // 按 ASCII 升序排序结果数组（默认开启；`--no-sort` 保持原始顺序）
    let mut records: Vec<&ParsedRecord> = hit.packet.records.iter().collect();
    let mut cnames: Vec<&str> = hit.packet.cname_chain.iter().map(|s| s.as_str()).collect();
    if cfg.sort_values {
        records.sort_by(|a, b| {
            a.value
                .cmp(&b.value)
                .then_with(|| a.rtype.cmp(&b.rtype))
        });
        cnames.sort_unstable();
    }

    // 一行一条时按记录展开，否则整包输出一行
    let rows: Vec<Option<&ParsedRecord>> = if per_record {
        records.iter().map(|r| Some(*r)).collect()
    } else {
        vec![None]
    };

    for rec in rows {
        buf.clear();
        match cfg.format {
            ScanFormat::Plain => {
                for (i, f) in fields.iter().enumerate() {
                    if i > 0 {
                        buf.push_str(&cfg.field_sep);
                    }
                    write_field_text(buf, *f, hit, rec, &records, &cnames, &cfg.value_sep);
                }
            }
            ScanFormat::Csv => {
                for (i, f) in fields.iter().enumerate() {
                    if i > 0 {
                        buf.push(',');
                    }
                    scratch.clear();
                    write_field_text(scratch, *f, hit, rec, &records, &cnames, &cfg.value_sep);
                    push_csv_field(buf, scratch);
                }
            }
            ScanFormat::Jsonl => {
                buf.push('{');
                let mut first = true;
                for f in &fields {
                    write_field_json(
                        buf,
                        *f,
                        hit,
                        rec,
                        &records,
                        &cnames,
                        &cfg.value_sep,
                        &mut first,
                    );
                }
                buf.push('}');
            }
        }

        if let Some(set) = dedup.as_deref_mut() {
            let h = hash_line_bytes(buf.as_bytes());
            if !set.insert(h) {
                continue;
            }
        }
        sink.emit_line(buf)?;
        count += 1;
    }

    Ok(count)
}

/// 抽象行接收器（便于单元测试与双写 Sink 复用）。
pub trait LineSink {
    fn emit_line(&mut self, line: &str) -> io::Result<()>;
}

impl LineSink for Sink {
    #[inline]
    fn emit_line(&mut self, line: &str) -> io::Result<()> {
        self.write_line(line)
    }
}

impl LineSink for Vec<String> {
    fn emit_line(&mut self, line: &str) -> io::Result<()> {
        self.push(line.to_string());
        Ok(())
    }
}

/// RFC 4180 CSV 字段转义。
#[inline]
fn push_csv_field(out: &mut String, val: &str) {
    if val.contains(',') || val.contains('"') || val.contains('\n') || val.contains('\r') {
        out.push('"');
        for ch in val.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(val);
    }
}

#[inline]
fn hash_line_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^ (h >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::wire::{ParsedRecord, RCODE_NOERROR, TYPE_NS};
    use smallvec::smallvec;

    fn sample_hit() -> ScanHit {
        ScanHit {
            domain: "example.com".to_string(),
            qtype: TYPE_NS,
            resolver: "8.8.8.8:53".parse().unwrap(),
            packet: ParsedPacket {
                rcode: RCODE_NOERROR,
                aa: false,
                records: smallvec![
                    ParsedRecord {
                        rtype: TYPE_NS,
                        ttl: 3600,
                        value: "a.iana-servers.net".to_string(),
                    },
                    ParsedRecord {
                        rtype: TYPE_NS,
                        ttl: 3600,
                        value: "b.iana-servers.net".to_string(),
                    },
                ],
                cname_chain: smallvec![],
            },
        }
    }

    fn base_cfg() -> ScanOutputConfig {
        ScanOutputConfig {
            output_file: None,
            tee_stdout: false,
            format: ScanFormat::Plain,
            content_mode: ContentMode::DomainAndValues,
            row_mode: RowMode::Grouped,
            fields: None,
            value_sep: ",".to_string(),
            field_sep: "\t".to_string(),
            show_type: false,
            show_ttl: false,
            csv_header: true,
            unique_lines: false,
            sort_values: true,
        }
    }

    fn emit(hit: &ScanHit, cfg: &ScanOutputConfig) -> Vec<String> {
        let mut out = Vec::new();
        let mut buf = String::new();
        let mut scratch = String::new();
        format_and_emit_hit(hit, cfg, &mut out, &mut buf, &mut scratch, None).unwrap();
        out
    }

    #[test]
    fn test_legacy_behaviour_unchanged_without_fields() {
        let hit = sample_hit();

        // 1. 域名 + 同行逗号分隔结果
        let cfg1 = base_cfg();
        assert_eq!(
            emit(&hit, &cfg1),
            vec!["example.com\ta.iana-servers.net,b.iana-servers.net"]
        );

        // 2. 域名 + 一行一个结果
        let mut cfg2 = base_cfg();
        cfg2.row_mode = RowMode::OnePerLine;
        assert_eq!(
            emit(&hit, &cfg2),
            vec![
                "example.com\ta.iana-servers.net",
                "example.com\tb.iana-servers.net"
            ]
        );

        // 3. 纯结果 + 同行逗号分隔
        let mut cfg3 = base_cfg();
        cfg3.content_mode = ContentMode::ValuesOnly;
        assert_eq!(emit(&hit, &cfg3), vec!["a.iana-servers.net,b.iana-servers.net"]);

        // 4. 纯结果 + 一行一个结果
        let mut cfg4 = base_cfg();
        cfg4.content_mode = ContentMode::ValuesOnly;
        cfg4.row_mode = RowMode::OnePerLine;
        assert_eq!(
            emit(&hit, &cfg4),
            vec!["a.iana-servers.net", "b.iana-servers.net"]
        );

        // 5. 纯域名
        let mut cfg5 = base_cfg();
        cfg5.content_mode = ContentMode::DomainsOnly;
        assert_eq!(emit(&hit, &cfg5), vec!["example.com"]);
    }

    #[test]
    fn test_legacy_csv_and_jsonl_unchanged() {
        let hit = sample_hit();

        // CSV 同行逗号分隔会自动用双引号包裹含逗号的聚合字段
        let mut csv_cfg = base_cfg();
        csv_cfg.format = ScanFormat::Csv;
        assert_eq!(
            emit(&hit, &csv_cfg),
            vec!["example.com,NS,\"a.iana-servers.net,b.iana-servers.net\",3600"]
        );

        // JSONL 一行一个结果
        let mut json_cfg = base_cfg();
        json_cfg.format = ScanFormat::Jsonl;
        json_cfg.row_mode = RowMode::OnePerLine;
        let json_out = emit(&hit, &json_cfg);
        assert_eq!(json_out.len(), 2);
        assert!(json_out[0].contains("\"domain\":\"example.com\""));
        assert!(json_out[0].contains("\"value\":\"a.iana-servers.net\""));
    }

    #[test]
    fn test_field_parsing_and_aliases() {
        assert_eq!(OutputField::parse("domain").unwrap(), OutputField::Domain);
        assert_eq!(OutputField::parse("HOST").unwrap(), OutputField::Domain);
        assert_eq!(OutputField::parse(" qtype ").unwrap(), OutputField::Type);
        assert_eq!(OutputField::parse("records").unwrap(), OutputField::Values);
        assert_eq!(OutputField::parse("results").unwrap(), OutputField::Values);
        assert_eq!(OutputField::parse("server").unwrap(), OutputField::Resolver);
        assert!(OutputField::parse("nope").is_err());

        // 去重保序
        let list = OutputField::parse_list("domain, type ,domain,ttl").unwrap();
        assert_eq!(
            list,
            vec![OutputField::Domain, OutputField::Type, OutputField::Ttl]
        );
        assert!(OutputField::parse_list(" , ").is_err());
    }

    #[test]
    fn test_custom_fields_plain() {
        let hit = sample_hit();

        // 只输出结果（等价于 --values-only）
        let mut cfg = base_cfg();
        cfg.fields = Some(vec![OutputField::Values]);
        assert_eq!(emit(&hit, &cfg), vec!["a.iana-servers.net,b.iana-servers.net"]);

        // 只输出域名（等价于 --domains-only）
        let mut cfg = base_cfg();
        cfg.fields = Some(vec![OutputField::Domain]);
        assert_eq!(emit(&hit, &cfg), vec!["example.com"]);

        // 自定义组合：域名 + 类型 + TTL + 结果
        let mut cfg = base_cfg();
        cfg.fields = Some(vec![
            OutputField::Domain,
            OutputField::Type,
            OutputField::Ttl,
            OutputField::Values,
        ]);
        assert_eq!(
            emit(&hit, &cfg),
            vec!["example.com\tNS\t3600\ta.iana-servers.net,b.iana-servers.net"]
        );

        // 单值字段 value 自动切换为一行一个结果
        let mut cfg = base_cfg();
        cfg.fields = Some(vec![OutputField::Domain, OutputField::Value]);
        assert_eq!(
            emit(&hit, &cfg),
            vec![
                "example.com\ta.iana-servers.net",
                "example.com\tb.iana-servers.net"
            ]
        );

        // 结果在前、域名在后（顺序完全按 --fields 给定）
        let mut cfg = base_cfg();
        cfg.fields = Some(vec![OutputField::Values, OutputField::Domain]);
        assert_eq!(
            emit(&hit, &cfg),
            vec!["a.iana-servers.net,b.iana-servers.net\texample.com"]
        );

        // 附加字段：响应码 / 解析器 / 条数
        let mut cfg = base_cfg();
        cfg.fields = Some(vec![
            OutputField::Domain,
            OutputField::Rcode,
            OutputField::Resolver,
            OutputField::Count,
        ]);
        assert_eq!(
            emit(&hit, &cfg),
            vec!["example.com\tNOERROR\t8.8.8.8:53\t2"]
        );
    }

    #[test]
    fn test_custom_fields_csv_and_jsonl() {
        let hit = sample_hit();

        // CSV：只选域名 + 结果
        let mut cfg = base_cfg();
        cfg.format = ScanFormat::Csv;
        cfg.fields = Some(vec![OutputField::Domain, OutputField::Values]);
        assert_eq!(
            emit(&hit, &cfg),
            vec!["example.com,\"a.iana-servers.net,b.iana-servers.net\""]
        );

        // JSONL：只选域名 + 结果 → 键名沿用 records
        let mut cfg = base_cfg();
        cfg.format = ScanFormat::Jsonl;
        cfg.fields = Some(vec![OutputField::Domain, OutputField::Values]);
        assert_eq!(
            emit(&hit, &cfg),
            vec!["{\"domain\":\"example.com\",\"records\":[\"a.iana-servers.net\",\"b.iana-servers.net\"]}"]
        );

        // JSONL：单值字段 + TTL 数值类型
        let mut cfg = base_cfg();
        cfg.format = ScanFormat::Jsonl;
        cfg.fields = Some(vec![OutputField::Value, OutputField::Ttl]);
        let out = emit(&hit, &cfg);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], "{\"value\":\"a.iana-servers.net\",\"ttl\":3600}");

        // JSONL：空 CNAME 链不输出该键
        let mut cfg = base_cfg();
        cfg.format = ScanFormat::Jsonl;
        cfg.fields = Some(vec![OutputField::Domain, OutputField::Cname]);
        assert_eq!(emit(&hit, &cfg), vec!["{\"domain\":\"example.com\"}"]);
    }

    #[test]
    fn test_resolve_fields_auto_per_record_on_value() {
        let mut cfg = base_cfg();
        cfg.fields = Some(vec![OutputField::Domain, OutputField::Value]);
        let (fields, per_record) = resolve_fields(&cfg);
        assert_eq!(fields, vec![OutputField::Domain, OutputField::Value]);
        assert!(per_record, "出现 value 字段应自动切换为一行一个结果");

        let mut cfg2 = base_cfg();
        cfg2.fields = Some(vec![OutputField::Domain, OutputField::Values]);
        let (_, per_record2) = resolve_fields(&cfg2);
        assert!(!per_record2, "values 字段应保持同行聚合");
    }
    fn unsorted_hit() -> ScanHit {
        ScanHit {
            domain: "13rh-68.website".to_string(),
            qtype: TYPE_NS,
            resolver: "8.8.8.8:53".parse().unwrap(),
            packet: ParsedPacket {
                rcode: RCODE_NOERROR,
                aa: false,
                records: smallvec![
                    ParsedRecord {
                        rtype: TYPE_NS,
                        ttl: 3600,
                        value: "ns2.myhostadmin.net".to_string(),
                    },
                    ParsedRecord {
                        rtype: TYPE_NS,
                        ttl: 3600,
                        value: "ns1.myhostadmin.net".to_string(),
                    },
                ],
                cname_chain: smallvec!["z.example.com".to_string(), "a.example.com".to_string()],
            },
        }
    }

    #[test]
    fn test_results_sorted_by_ascii_by_default() {
        let hit = unsorted_hit();

        // Plain 同行逗号分隔 → ns1 在 ns2 前
        assert_eq!(
            emit(&hit, &base_cfg()),
            vec!["13rh-68.website\tns1.myhostadmin.net,ns2.myhostadmin.net"]
        );

        // Plain 一行一个结果 → 行顺序也按排序后展开
        let mut cfg = base_cfg();
        cfg.row_mode = RowMode::OnePerLine;
        assert_eq!(
            emit(&hit, &cfg),
            vec![
                "13rh-68.website\tns1.myhostadmin.net",
                "13rh-68.website\tns2.myhostadmin.net"
            ]
        );

        // 只输出结果
        let mut cfg = base_cfg();
        cfg.content_mode = ContentMode::ValuesOnly;
        assert_eq!(
            emit(&hit, &cfg),
            vec!["ns1.myhostadmin.net,ns2.myhostadmin.net"]
        );

        // CSV 聚合字段
        let mut cfg = base_cfg();
        cfg.format = ScanFormat::Csv;
        assert_eq!(
            emit(&hit, &cfg),
            vec!["13rh-68.website,NS,\"ns1.myhostadmin.net,ns2.myhostadmin.net\",3600"]
        );

        // JSONL 数组与 cname 数组
        let mut cfg = base_cfg();
        cfg.format = ScanFormat::Jsonl;
        cfg.fields = Some(vec![OutputField::Domain, OutputField::Values, OutputField::Cname]);
        assert_eq!(
            emit(&hit, &cfg),
            vec!["{\"domain\":\"13rh-68.website\",\"records\":[\"ns1.myhostadmin.net\",\"ns2.myhostadmin.net\"],\"cname\":[\"a.example.com\",\"z.example.com\"]}"]
        );

        // --no-sort 保留原始顺序
        let mut cfg = base_cfg();
        cfg.sort_values = false;
        assert_eq!(
            emit(&hit, &cfg),
            vec!["13rh-68.website\tns2.myhostadmin.net,ns1.myhostadmin.net"]
        );
    }
}
