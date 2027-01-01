# dns

English | [中文](README.md)

v0.5.0 — A command-line DNS tool that queries all record types from multiple servers concurrently, plus a high-speed cross-platform streaming DNS scanner, written in Rust.

Repo: https://github.com/ejfkdev/dns

![dns screenshot](https://raw.githubusercontent.com/ejfkdev/dns/main/dns.jpg)

Unlike `dig` or `dog`, `dns` **queries all built-in DNS servers + local DNS concurrently for all record types by default**, deduplicates and displays results — making it easy to spot differences across servers (DNS splitting, geo-routing, pollution, etc.).

## Examples

<details>
<summary><code>dns example.com</code> — Default query (multi-server, TTY colored)</summary>

```text
$ dns example.com

A
  172.66.147.243
  104.20.23.154

AAAA
  2606:4700:10::ac42:93f3
  2606:4700:10::6814:179a

MX
  0 .

NS
  elliott.ns.cloudflare.com.
  hera.ns.cloudflare.com.

TXT
  "v=spf1 -all"
  "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"

SOA
  elliott.ns.cloudflare.com. dns.cloudflare.com. 2410849323 10000 2400 604800 1800

DNSKEY
  257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==
  256 3 13 oJMRESz5E4gYzS/q6XDrvU1qMPYIjCWzJaOau8XNEZeqCYKD5ar0IRd8KqXXFJkqmVfRvMGPmM1x8fGAa2XhSA==

HTTPS
  1 . alpn=h2, ipv4hint=104.20.23.154,172.66.147.243, ipv6hint=2606:4700:10::6814:179a,2606:4700:10::ac42:93f3,

19 records, 10 types, 14 DNS servers
```

</details>

<details>
<summary><code>dns example.com -v</code> — Verbose mode (TTL, flags, message size)</summary>

```text
$ dns example.com --server 8.8.8.8 -v

Query: example.com  Server: udp:8.8.8.8:53 (single)  Elapsed: 416ms
A
  172.66.147.243 (ttl=300)
  104.20.23.154 (ttl=300)
  udp:8.8.8.8:53 flags=RD,RA size=72B

AAAA
  2606:4700:10::ac42:93f3 (ttl=300)
  2606:4700:10::6814:179a (ttl=300)
  udp:8.8.8.8:53 flags=RD,RA size=96B

MX
  0 . (ttl=280)
  udp:8.8.8.8:53 flags=RD,RA size=55B

NS
  hera.ns.cloudflare.com. (ttl=21600)
  elliott.ns.cloudflare.com. (ttl=21600)
  udp:8.8.8.8:53 flags=RD,RA size=95B

TXT
  "v=spf1 -all" (ttl=300)
  "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9" (ttl=300)
  udp:8.8.8.8:53 flags=RD,RA size=109B

SOA
  elliott.ns.cloudflare.com. dns.cloudflare.com. 2410849323 10000 2400 604800 1800 (ttl=1224)
  udp:8.8.8.8:53 flags=RD,RA size=102B
```

</details>

<details>
<summary><code>dns example.com github.com --merge</code> — Multi-domain merge</summary>

```text
$ dns example.com github.com --server 8.8.8.8 --merge

A
  104.20.23.154
  172.66.147.243
  20.205.243.166

AAAA
  2606:4700:10::ac42:93f3
  2606:4700:10::6814:179a

CAA
  0 issue "digicert.com"
  0 issue "letsencrypt.org"

MX
  0 .

NS
  elliott.ns.cloudflare.com.
  hera.ns.cloudflare.com.
```

</details>

<details>
<summary><code>cat domains.txt | dns A --merge</code> — Read domains from pipe</summary>

```text
$ cat domains.txt
example.com
github.com

$ cat domains.txt | dns A --merge

A
  172.66.147.243
  104.20.23.154
  20.205.243.166
```

</details>

## Install

### Homebrew (macOS)

```sh
brew install ejfkdev/tap/dns
```

### Cargo install

```sh
cargo install --git https://github.com/ejfkdev/dns.git
# or build from source
git clone https://github.com/ejfkdev/dns.git
cd dns
cargo build --release
cp target/release/dns ~/.local/bin/
```

### Download pre-built binary

Download from [Releases](https://github.com/ejfkdev/dns/releases) for your platform and add to PATH.

| Platform | File |
|----------|------|
| Linux x86_64 | `dns-{version}-x86_64-unknown-linux-gnu` |
| Linux arm64 | `dns-{version}-aarch64-unknown-linux-gnu` |
| macOS x86_64 | `dns-{version}-x86_64-apple-darwin` |
| macOS arm64 (Apple Silicon) | `dns-{version}-aarch64-apple-darwin` |
| Windows x86_64 | `dns-{version}-x86_64-pc-windows-msvc.exe` |

For example, v0.5.0 assets are named `dns-0.5.0-x86_64-unknown-linux-gnu` (the version in filenames has no `v` prefix).

Binaries are stripped + UPX compressed for minimal size.

## Common Commands

```sh
dns example.com                    # Query all record types from all built-in servers
dns any example.com                # Query all RFC types, show everything (incl. empty/errors)
dns mx example.com                 # Query only MX records
dns A CNAME example.com            # Query multiple record types
dns A AAAA example.com github.com  # Multiple types + multiple domains
dns example.com github.com         # Batch query multiple domains
dns A AAAA a.com b.com @8.8.8.8 @1.1.1.1  # Multi-type + multi-domain + multi-server
dns @8.8.8.8 example.com           # Specify DNS server (@ syntax)
dns 8.8.8.8                        # Reverse lookup (PTR)
dns 中文.com                        # IDN Punycode auto-conversion
dns axfr example.com               # AXFR zone transfer (auto-resolves authoritative NS)
dns example.com --region cn        # Use only Chinese DNS servers
dns example.com -v                 # Verbose: timing, consensus, status codes, flags
dns example.com --ttl              # Show TTL
dns example.com --json             # JSON output (for | jq)
dns example.com --short            # Short output (for | xargs)
dns a.com b.com --merge            # Merge multiple domains' results
cat domains.txt | dns A --merge    # Read domains from pipe + merge
cat domains.txt | dns --csv        # Read domains from pipe + CSV output
cat domains.txt | dns --json       # Read domains from pipe + JSON output
```

## High-Speed Scanner Subcommand `dns scan`

`dns scan` is a built-in **high-performance cross-platform streaming DNS scanner / subdomain enumerator** (native batch kernel I/O on Linux / macOS / Windows — no Npcap, no root/Admin required).

```sh
# Stream 10M+ domains querying NS (O(1) memory) into JSONL in real time
dns scan NS -d 10m_domains.txt -r resolvers.txt -o ns.jsonl

# Subdomain brute-force + apex probe (multi-level wildcard filtering auto-enabled)
dns scan -w dict.txt example.com --include-apex -o subs.jsonl

# Inline literal words (-W/--words: comma/semicolon/pipe/space/Tab/newline/CR separated, trimmed & deduped)
dns scan -W 'api,www;dev|mail' example.com --include-apex
dns scan -W ' a\nb,c d.app|e;f' example.com

# {} and FUZZ placeholders (any position, multiple allowed)
dns scan -w dict.txt "a.{}.b.com" -o hits.csv
dns scan -w dict.txt "api-FUZZ.prod.b.com" --include-apex

# One record per line / values only / streaming dedup
dns scan A AAAA -d targets.txt -o ips.txt --values-only -1 -u
```

### Custom Output Fields `--fields`

All three formats (plain / csv / jsonl) render exactly the field list you give, **order = output order**:

```sh
dns scan --list-fields                                  # show all available fields
dns scan NS -d domains.txt --fields domain,values       # domain + values
dns scan NS -d domains.txt --fields values              # values only, no domain
dns scan NS -d domains.txt --fields domain              # domain only
dns scan NS -d domains.txt --fields domain,type,ttl,values,resolver
dns scan A  -d domains.txt --jsonl --fields domain,values,ttl,rcode
dns scan NS -d domains.txt --csv --fields domain,values --sep ';'
```

Available fields: `domain` `type` `value` `values` `ttl` `cname` `rcode` `resolver` `count`
(`value` singular auto-switches to one-record-per-line; `values` plural keeps same-line grouping).
Without `--fields`, behaviour is identical to the legacy `--values-only` / `--domains-only` / `--show-type` / `--ttl` flags.

### Result Sorting (enabled by default)

Result arrays in all output formats (plain / csv / jsonl) are sorted **ASCII ascending** by default — multiple NS, multiple IPs, CNAME chains are all sorted (e.g. `ns1.myhostadmin.net` comes before `ns2.myhostadmin.net`); one-record-per-line (`-1`) expands in sorted order too. Use `--no-sort` to keep the resolver's original order.

### Smart Rate Limiting: `--rate` / `-b` Are Ceilings Only

```sh
dns scan -d roots.txt -w dict.txt --rate 50k -b 20Mbps -o live.jsonl
```

`--rate` (packets/sec) and `-b/--up-rate` (upstream bandwidth, measured on real wire frames including Ethernet+IP+UDP headers) are **hard ceilings, never targets**.
A global auto governor only ever runs *below* them, cutting only on clear congestion: kernel send-queue saturation, resolver rate limiting (`SERVFAIL`/`REFUSED`/`NOTIMP`), or loss significantly above the learned rate-independent baseline.
`--no-auto-rate` disables the governor (the two flags then act as fixed rates).

### Live Control `dns scan ctl`

```sh
dns scan -d roots.txt -w dict.txt --control --keep-alive -o live.jsonl   # terminal 1

dns scan ctl status                                  # terminal 2: live progress / QPS / upstream Mbps / governor state
dns scan ctl add-targets newcorp.com -f more.txt    # live-add targets (expanded x all known words)
dns scan ctl add-words k8s-admin -f words.txt       # live-add words (orthogonal backfill over all known targets)
dns scan ctl add-resolvers 9.9.9.9 -f dns.txt       # live-add DNS servers (auto-scrubbed)
dns scan ctl add-types AAAA TXT                     # live-add record types
dns scan ctl rate --rate 10k --up-rate 5Mbps -c 4096  # hot-tune rate / bandwidth / concurrency
dns scan ctl pause | resume | stop                  # pause / resume / drain and exit
```

Or use `--watch-files` and simply append to the original files (`echo xxx >> targets.txt` triggers incremental scanning).

### AI Agent / Automation

```sh
dns --agent-help            # machine-readable JSON: subcommand index + how to fetch each detailed help
dns scan --agent-help       # full options / output fields / examples for scan (options auto-introspected from clap)
dns scan ctl --agent-help   # all ctl subcommands and options
```

### Cross-Platform I/O Backends (3-tier automatic fallback)

| Tier | Condition | Implementation |
| :--- | :--- | :--- |
| Privileged boost | root / `CAP_NET_ADMIN` / Windows admin | raise `RLIMIT_NOFILE`, Linux `SO_RCVBUFFORCE` 16 MB socket buffers |
| Native batch (default) | no privileges needed | Linux `sendmmsg`/`recvmmsg`, macOS `sendmsg_x`/`recvmsg_x`, Windows Winsock RIO |
| Portable fallback | `--io-mode portable` or syscalls restricted | `mio` non-blocking drain loop (seamless auto-downgrade on `ENOSYS`/`EPERM`) |

### `dns scan` Option Cheat Sheet

Full list: `dns scan -h`; machine-readable: `dns scan --agent-help`.

| Category | Options |
| :--- | :--- |
| Input | `-d/--domains <FILE>`, `-w/--wordlist <FILE>`, `-W/--words <LIST>` (inline words), `--builtin-words`, `--include-apex` |
| Resolvers | `-r/--resolvers <FILE>`, `--server <ADDR>` (or `@8.8.8.8`), `--region global\|cn`, `--trusted-resolvers` |
| Query | `-t/--type <TYPES>` (e.g. `A,AAAA,MX` / `NS`), `--edns0` (force EDNS0 on all types) |
| Output | `-o/--output <FILE>`, `--jsonl`/`--csv`, `-F/--fields <LIST>`, `--list-fields`, `-1/--one-per-line`, `-s/--values-only`, `--domains-only`, `--no-sort`, `--sep <STR>`, `--field-sep <STR>`, `-u/--unique`, `--tee` |
| Wildcard | Auto-enabled for subdomain scans; `--wildcard` / `--no-wildcard`, `--wildcard-tests <N>`, `--verify-trusted` / `--no-verify-trusted` |
| Rate/perf | `--rate <PPS>`, `-b/--up-rate <BW>`, `--no-auto-rate`, `-c/--concurrency <N>`, `-T/--threads <N>`, `--timeout-ms <MS>`, `--retries <N>`, `--io-mode auto\|portable` |
| Live control | `--control [ADDR]`, `--keep-alive`, `--watch-files`, `dns scan ctl ...` |

### Subcommands

| Subcommand | Description | Detailed help |
| :--- | :--- | :--- |
| `scan` (alias `brute`) | High-speed streaming DNS scan / subdomain enumeration | `dns scan -h` |
| `scan ctl` | Live-control a running scan task | `dns scan ctl -h` |
| `serve` | HTTP REST API + OpenAPI | `dns serve --help` |
| `mcp` | MCP tool server (for AI clients) | `dns mcp --help` |

### Special Keywords (distinct from RFC record types)

| Keyword | Description |
|---------|-------------|
| `any` | Query all RFC record types (show everything, incl. empty/errors) |
| `axfr` | AXFR zone transfer (auto-resolves authoritative NS, needs auth) |

### RFC Record Types

Can be combined freely, e.g. `dns A AAAA MX example.com`:

```
A AAAA CNAME MX NS TXT SOA SRV CAA PTR HINFO
DNSKEY DS RRSIG NSEC TLSA SVCB HTTPS ... all RFC types
```

## Built-in DNS Servers

By default, queries all servers below + local DNS concurrently. Use `--region global` or `--region cn` to filter.

| Region | Name | IP | Description |
|--------|------|-----|-------------|
| global | google | 8.8.8.8 / 8.8.4.4 | Google Public DNS |
| global | cloudflare | 1.1.1.1 / 1.0.0.1 | Cloudflare DNS |
| global | quad9 | 9.9.9.9 | Quad9 (privacy+security) |
| global | opendns | 208.67.222.222 | OpenDNS (Cisco) |
| global | verisign | 64.6.64.6 | Verisign |
| cn | alidns | 223.5.5.5 / 223.6.6.6 | Alibaba AliDNS |
| cn | tencent | 119.29.29.29 / 119.28.28.28 | Tencent DNSPod |
| cn | baidu | 180.76.76.76 | BaiduDNS |
| cn | 114dns | 114.114.114.114 | 114DNS |

`dns --list-servers` to view the full list.

## `--server` Protocol Formats

`--server` and `@server` support multiple servers via protocol prefix:

| Format | Protocol | Description |
|--------|----------|-------------|
| `8.8.8.8` | UDP | Standard DNS, default port 53 |
| `8.8.8.8:5353` | UDP | Custom port |
| `a.gtld-servers.net` | UDP | Domain name (auto-resolved to IP) |
| `tls://1.1.1.1` | DoT | DNS-over-TLS, default 853 |
| `tls://1.1.1.1?sn=cloudflare-dns.com` | DoT | With SNI |
| `quic://1.1.1.1?sn=cloudflare-dns.com` | DoQ | DNS-over-QUIC, default 853 |
| `https://doh.pub/dns-query` | DoH | Standard DoH (RFC 8444) |
| `http://119.29.29.29/d` | HTTPDNS | Tencent private format (auto-detected) |
| `doh://8.8.8.8` | DoH | Alias for https:// |
| `dot://1.1.1.1` | DoT | Alias for tls:// |

```sh
dns example.com --server tls://1.1.1.1?sn=cloudflare-dns.com   # Cloudflare DoT
dns example.com @quic://1.1.1.1                                 # Cloudflare DoQ
dns example.com --server https://doh.pub/dns-query              # Tencent DoH
dns example.com --server http://119.29.29.29/d                  # Tencent HTTPDNS
```

Omit `--server` to use built-in servers. Use `--tcp` to force TCP (default UDP).

### HTTPDNS Smart Compatibility

`http://` or `https://` URLs auto-try multiple formats:

1. **Standard DoH JSON** (RFC 8444) — Cloudflare, Google, Tencent doh.pub, Alibaba dns.alidns.com
2. **Tencent private HTTPDNS** — 119.29.29.29 etc. (only A/AAAA)

Auto-fallback on failure — just write the vendor's access URL.

## Output Formats

Auto-switches based on stdout TTY:

- **Interactive terminal (TTY)**: Colored groups, IP green, domains yellow, diffs in magenta
- **Pipe / redirect (non-TTY)**: Plain text, `TYPE: value` one per line, grep-friendly
- **`--json`**: Full multi-server details with status codes and flags
- **`--yaml`**: YAML format
- **`--csv`**: CSV format (`domain,type,value,ttl`)
- **`--short`**: Minimal output, only values

### Verbose Mode (-v)

Shows: query timing, consensus count `(N/M)`, response status codes (RFC standard: NOERROR/NXDOMAIN/SERVFAIL etc.),
DNS flags (RD/RA/AA/AD/TC), response message size, DNSSEC validation result (AD flag),
Authority/Additional sections.

```sh
$ dns example.com -v --server 8.8.8.8
# example.com @ udp:8.8.8.8:53 (single) (273ms)
A: 172.66.147.243 (ttl=300)
A: 104.20.23.154 (ttl=300)
A: flags=RD,RA size=72B
...
```

### Multi-domain Merge (--merge)

```sh
$ dns example.com github.com --merge
A 172.66.147.243
A 104.20.23.154
A 20.205.243.166
AAAA 2606:4700:10::6814:179a
```

### Read Domains from File or Pipe

```sh
dns --file domains.txt               # From file (one per line, # comments skipped)
dns --file -                         # From stdin
cat domains.txt | dns A --merge      # Auto-detect stdin pipe
echo example.com | dns MX            # Single domain via pipe
```

## Configuration File

Path (system standard):
- Linux: `~/.config/ejfkdev/dns/config.toml`
- macOS: `~/Library/Application Support/ejfkdev/dns/config.toml`
- Windows: `%APPDATA%\ejfkdev\dns\config.toml`

```toml
# Default DNS server (single)
server = "8.8.8.8"

# Or multiple servers (array)
servers = [
  "8.8.8.8",
  "1.1.1.1",
  "tls://1.1.1.1?sn=cloudflare-dns.com",  # DoT/DoH/DoQ supported
  "https://doh.pub/dns-query",
]

# server and servers can both be used; they are merged

region = "cn"       # Filter built-in servers: global / cn (default: all)
timeout = 3          # Query timeout in seconds (default: 2)
color = "auto"        # Color: auto / always / never (default: auto)
ttl = true            # Show TTL (default: false)
verbose = false       # Verbose output (default: false)
```

CLI args override config file. Unset options fall back to config, then to defaults.

## Help Language

Auto-detects system language (Chinese/English). `dns -h` or running `dns` with no args shows the matching language.

## Download Pre-built Binaries

From [Releases](https://github.com/ejfkdev/dns/releases):

| Platform | File |
|----------|------|
| Linux x86_64 | `dns-{version}-x86_64-unknown-linux-gnu` |
| Linux arm64 | `dns-{version}-aarch64-unknown-linux-gnu` |
| macOS x86_64 | `dns-{version}-x86_64-apple-darwin` |
| macOS arm64 (Apple Silicon) | `dns-{version}-aarch64-apple-darwin` |
| Windows x86_64 | `dns-{version}-x86_64-pc-windows-msvc.exe` |

For example, v0.5.0 assets are named `dns-0.5.0-x86_64-unknown-linux-gnu` (the version in filenames has no `v` prefix).

Binaries are stripped + UPX compressed for minimal size.

Tagging (e.g. `v0.5.0`) triggers CI build and Release publish.

## Build from Source

```sh
git clone https://github.com/ejfkdev/dns.git
cd dns
cargo build --release
cp target/release/dns ~/.local/bin/
```

Release profile configured with LTO + strip + `opt-level=2` (balanced hot-path throughput and size).

## Dependencies

- [hickory-resolver](https://crates.io/crates/hickory-resolver) — DNS (UDP/TCP/DoT/DoH/DoQ)
- [clap](https://crates.io/crates/clap) — CLI args
- [colored](https://crates.io/crates/colored) — Terminal colors
- [tokio](https://crates.io/crates/tokio) — Async runtime
- [reqwest](https://crates.io/crates/reqwest) — HTTPDNS client
- [idna](https://crates.io/crates/idna) — Punycode conversion
- [dirs](https://crates.io/crates/dirs) — System standard paths
- [toml](https://crates.io/crates/toml) — Config file parsing
- Scanner subsystem also uses: [mio](https://crates.io/crates/mio), [socket2](https://crates.io/crates/socket2), [libc](https://crates.io/crates/libc), [crossbeam-channel](https://crates.io/crates/crossbeam-channel), [parking_lot](https://crates.io/crates/parking_lot), [rustc-hash](https://crates.io/crates/rustc-hash), [smallvec](https://crates.io/crates/smallvec), [windows-sys](https://crates.io/crates/windows-sys) (Windows)

## License

MIT
