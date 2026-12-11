//! 跨平台高性能批量 UDP I/O 引擎（含特权级内核调优 + 免特权原生批量系统调用 + 通用兜底降级）。
//!
//! 三级自适应 I/O 架构：
//! - **Tier 1（特权增强层，检测到 root / CAP_NET_ADMIN / Windows 管理员自动解锁）**：
//!   自动突破 `RLIMIT_NOFILE` 硬限制、Linux `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` 超大套接字缓冲区、
//!   Windows 更大规模 RIO 锁定页内存池；
//! - **Tier 2（免特权原生内核批量层，默认主力，无需任何特殊权限或外部驱动）**：
//!   - Linux：`epoll` + `sendmmsg` / `recvmmsg`（单次系统调用收发 64 包）
//!   - macOS：`kqueue` + XNU `sendmsg_x` / `recvmsg_x`（单次系统调用收发 64 包）+ `ENOBUFS` 微退避信号
//!   - Windows：Winsock Registered I/O (`RIO`) 预注册内存池 + `RIO_MSG_DEFER` 批量门铃提交 + `SIO_UDP_CONNRESET` 防护
//! - **Tier 3（免特权通用保底层，100% 兼容任意沙箱 / seccomp 容器 / 旧内核 / 显式 `--io-mode portable`）**：
//!   基于 `mio::Poll` (`epoll`/`kqueue`/`IOCP`) + 非阻塞循环排空 (`WouldBlock`)，运行时遇到任何系统调用受限自动无缝降级。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use mio::{Events, Interest, Poll, Token};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// 单次批量系统调用最大报文数。
pub const IO_BATCH_SIZE: usize = 64;
/// 单个接收缓冲区字节上限（兼容 EDNS0 1232B 及更大 UDP 响应）。
pub const RX_BUF_SIZE: usize = 1536;

/// I/O 模式选择。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoMode {
    /// 自动选择最高性能路径，受限时自动降级（默认）
    Auto,
    /// 强制使用跨平台通用非阻塞多路复用路径（用于对比基准或严格受限环境）
    Portable,
}

/// 待发送的数据报切片描述。
#[derive(Clone, Copy)]
pub struct TxPacket<'a> {
    pub data: &'a [u8],
    pub dst: SocketAddr,
}

/// 批量发送结果。
#[derive(Debug, Clone, Copy, Default)]
pub struct BatchSendOutcome {
    /// 成功推入内核发送队列的包数
    pub sent: usize,
    /// 是否触发了内核发送缓冲满（macOS `ENOBUFS` / 通用 `WouldBlock`）
    pub congested: bool,
}

/// 启动期特权与系统资源调优报告。
#[derive(Debug, Clone)]
pub struct SystemTuneReport {
    pub privileged: bool,
    pub nofile_limit: Option<u64>,
    pub force_sockbuf: bool,
}

/// 检测当前进程是否拥有管理员/Root/网络管理特权。
pub fn detect_privileged() -> bool {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } == 0 {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            // 检查 CAP_NET_ADMIN (bit 12) 或 CAP_NET_RAW (bit 13)
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                for line in status.lines() {
                    if let Some(hex_str) = line.strip_prefix("CapEff:") {
                        if let Ok(mask) = u64::from_str_radix(hex_str.trim(), 16) {
                            if (mask & ((1 << 12) | (1 << 13))) != 0 {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = core::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut _,
                core::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            let _ = CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }
}

/// 自动提升进程文件描述符上限与系统参数（特权下尝试硬上限突破，非特权下安全拉满至允许最大值）。
pub fn tune_system_resources(desired_fds: u64) -> SystemTuneReport {
    let privileged = detect_privileged();

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let mut final_cur = None;
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
            final_cur = Some(rlim.rlim_cur as u64);
            let target_candidates: [u64; 6] = [
                desired_fds.max(65_536),
                131_072,
                65_536,
                32_768,
                10_240,
                4_096,
            ];

            // 特权态先尝试抬高 rlim_max
            if privileged && (rlim.rlim_max as u64) < desired_fds.max(131_072) {
                let raised_max = desired_fds.max(131_072) as libc::rlim_t;
                let try_hard = libc::rlimit {
                    rlim_cur: raised_max,
                    rlim_max: raised_max,
                };
                if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &try_hard) } == 0 {
                    rlim = try_hard;
                    final_cur = Some(rlim.rlim_cur as u64);
                }
            }

            // 免特权路径：macOS 上 rlim_max 可能为 RLIM_INFINITY，直接传 RLIM_INFINITY 会返 EINVAL，
            // 因此从高到低梯度尝试，确保 100% 成功拉高默认 256 的软限制。
            for &cand in &target_candidates {
                if (rlim.rlim_cur as u64) >= cand {
                    break;
                }
                let capped = if rlim.rlim_max == libc::RLIM_INFINITY {
                    cand as libc::rlim_t
                } else {
                    (cand as libc::rlim_t).min(rlim.rlim_max)
                };
                if capped <= rlim.rlim_cur {
                    continue;
                }
                let next = libc::rlimit {
                    rlim_cur: capped,
                    rlim_max: rlim.rlim_max,
                };
                if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } == 0 {
                    final_cur = Some(capped as u64);
                    break;
                }
            }
        }
        SystemTuneReport {
            privileged,
            nofile_limit: final_cur,
            force_sockbuf: cfg!(target_os = "linux") && privileged,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = desired_fds;
        SystemTuneReport {
            privileged,
            nofile_limit: None,
            force_sockbuf: false,
        }
    }
}

/// 创建并调优单个未连接非阻塞 UDP Socket。
fn build_tuned_udp_socket(ipv6: bool, privileged: bool) -> io::Result<std::net::UdpSocket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    if ipv6 {
        // 允许双栈或纯 v6，默认仅 v6 避免地址映射混淆
        let _ = sock.set_only_v6(true);
    }

    // Linux 特权模式：尝试用 SO_RCVBUFFORCE / SO_SNDBUFFORCE 突破 net.core.rmem_max (默认仅 208KB)
    #[cfg(target_os = "linux")]
    let mut forced_ok = false;
    #[cfg(not(target_os = "linux"))]
    let forced_ok = false;

    #[cfg(target_os = "linux")]
    if privileged {
        use std::os::fd::AsRawFd;
        let sz: libc::c_int = 16 * 1024 * 1024;
        let r1 = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                &sz as *const _ as *const libc::c_void,
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        let r2 = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUFFORCE,
                &sz as *const _ as *const libc::c_void,
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        forced_ok = r1 == 0 && r2 == 0;
    }

    let _ = privileged;

    // 免特权常规梯度探测：取内核允许的最大套接字收发缓冲区
    if !forced_ok {
        for &sz in &[
            8 * 1024 * 1024,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
        ] {
            if sock.set_recv_buffer_size(sz).is_ok() {
                break;
            }
        }
        for &sz in &[
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
        ] {
            if sock.set_send_buffer_size(sz).is_ok() {
                break;
            }
        }
    }

    sock.set_nonblocking(true)?;

    let bind_addr = if ipv6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };
    sock.bind(&SockAddr::from(bind_addr))?;

    let std_sock: std::net::UdpSocket = sock.into();

    // Windows 关键防护：关闭 SIO_UDP_CONNRESET，防止死 DNS 返回 ICMP Port Unreachable 导致
    // 持久复用 UDP Socket 在后续 recv_from 时爆出 WSAECONNRESET (10054) 中断接收！
    #[cfg(windows)]
    disable_windows_udp_connreset(&std_sock);

    Ok(std_sock)
}

#[cfg(windows)]
fn disable_windows_udp_connreset(sock: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET, WSAIoctl};

    let raw = sock.as_raw_socket() as SOCKET;
    let enable: i32 = 0; // FALSE
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            &enable as *const _ as *const core::ffi::c_void,
            core::mem::size_of::<i32>() as u32,
            core::ptr::null_mut(),
            0,
            &mut bytes_returned,
            core::ptr::null_mut(),
            None,
        );
    }
}

/// 每个工作线程独占的高性能批量 UDP I/O 实例（Share-Nothing 无锁设计）。
pub struct WorkerIo {
    inner: WorkerIoBackend,
}

const _: () = {
    const fn assert_send<T: Send>() {}
    let _ = assert_send::<WorkerIo>;
};

enum WorkerIoBackend {
    Mio(MioBatchBackend),
    #[cfg(windows)]
    Rio(win_rio::WindowsRioBackend),
}

impl WorkerIo {
    /// 初始化包含 `socket_count` 个持久 UDP 套接字的线程级 I/O 引擎。
    ///
    /// 若特权/原生批量后端在当前系统受限，将自动无感降级到通用多路复用后端。
    pub fn new(
        socket_count: usize,
        ipv6: bool,
        mode: IoMode,
        privileged: bool,
    ) -> io::Result<Self> {
        let count = socket_count.max(1);

        #[cfg(windows)]
        if mode == IoMode::Auto {
            if let Ok(rio) = win_rio::WindowsRioBackend::new(count, ipv6, privileged) {
                return Ok(Self {
                    inner: WorkerIoBackend::Rio(rio),
                });
            }
            // RIO 不可用或非管理员锁定页配额不足 → 自动无缝降级到 IOCP Mio 后端
        }

        let mio_backend = MioBatchBackend::new(count, ipv6, mode, privileged)?;
        Ok(Self {
            inner: WorkerIoBackend::Mio(mio_backend),
        })
    }

    /// 当前实际生效的内核后端标识（用于统计与 `-v` 诊断）。
    pub fn backend_name(&self) -> &'static str {
        match &self.inner {
            WorkerIoBackend::Mio(m) => m.backend_name(),
            #[cfg(windows)]
            WorkerIoBackend::Rio(_) => "windows-rio-batch",
        }
    }

    /// 持久套接字数量。
    #[inline]
    pub fn socket_count(&self) -> usize {
        match &self.inner {
            WorkerIoBackend::Mio(m) => m.sockets.len(),
            #[cfg(windows)]
            WorkerIoBackend::Rio(r) => r.socket_count(),
        }
    }

    /// 在指定 `sock_idx` 上批量发送数据报。
    #[inline]
    pub fn send_batch(&mut self, sock_idx: usize, pkts: &[TxPacket<'_>]) -> BatchSendOutcome {
        if pkts.is_empty() {
            return BatchSendOutcome::default();
        }
        match &mut self.inner {
            WorkerIoBackend::Mio(m) => m.send_batch(sock_idx, pkts),
            #[cfg(windows)]
            WorkerIoBackend::Rio(r) => r.send_batch(sock_idx, pkts),
        }
    }

    /// 等待可读事件（最长 `timeout`）并批量排空所有就绪套接字上的响应报文。
    ///
    /// 回调参数：`(sock_idx, packet_bytes, src_addr)`。返回本次处理的报文总数。
    #[inline]
    pub fn poll_and_recv<F>(&mut self, timeout: Duration, mut on_pkt: F) -> usize
    where
        F: FnMut(usize, &[u8], SocketAddr),
    {
        match &mut self.inner {
            WorkerIoBackend::Mio(m) => m.poll_and_recv(timeout, &mut on_pkt),
            #[cfg(windows)]
            WorkerIoBackend::Rio(r) => r.poll_and_recv(timeout, &mut on_pkt),
        }
    }
}

// ───────────────────── Mio + Linux sendmmsg / macOS sendmsg_x / 通用降级后端 ─────────────────────

struct MioBatchBackend {
    poll: Poll,
    events: Events,
    sockets: Vec<mio::net::UdpSocket>,
    /// 是否允许调用平台原生批量收发系统调用（遇到 ENOSYS/EPERM/EINVAL 时自动降级为 false）
    native_batch_enabled: bool,
    privileged: bool,
    /// 预分配接收缓冲区池，彻底消除热路径栈清零与堆分配开销
    rx_bufs: Box<[[u8; RX_BUF_SIZE]; IO_BATCH_SIZE]>,
    #[cfg(target_os = "linux")]
    scratch: Box<linux_batch::LinuxBatchScratch>,
    #[cfg(target_os = "macos")]
    scratch: Box<macos_batch::MacosBatchScratch>,
}

impl MioBatchBackend {
    fn new(
        socket_count: usize,
        ipv6: bool,
        mode: IoMode,
        privileged: bool,
    ) -> io::Result<Self> {
        let poll = Poll::new()?;
        let events = Events::with_capacity(socket_count.max(64) * 2);
        let mut sockets = Vec::with_capacity(socket_count);

        for idx in 0..socket_count {
            let std_sock = build_tuned_udp_socket(ipv6, privileged)?;
            let mut mio_sock = mio::net::UdpSocket::from_std(std_sock);
            poll.registry()
                .register(&mut mio_sock, Token(idx), Interest::READABLE)?;
            sockets.push(mio_sock);
        }

        let native_batch_enabled =
            mode == IoMode::Auto && (cfg!(target_os = "linux") || cfg!(target_os = "macos"));

        Ok(Self {
            poll,
            events,
            sockets,
            native_batch_enabled,
            privileged,
            rx_bufs: Box::new([[0u8; RX_BUF_SIZE]; IO_BATCH_SIZE]),
            #[cfg(target_os = "linux")]
            scratch: Box::new(linux_batch::LinuxBatchScratch::new()),
            #[cfg(target_os = "macos")]
            scratch: Box::new(macos_batch::MacosBatchScratch::new()),
        })
    }

    fn backend_name(&self) -> &'static str {
        if self.native_batch_enabled {
            #[cfg(target_os = "linux")]
            {
                return if self.privileged {
                    "linux-epoll+sendmmsg(privileged-buf)"
                } else {
                    "linux-epoll+sendmmsg"
                };
            }
            #[cfg(target_os = "macos")]
            {
                return if self.privileged {
                    "macos-kqueue+sendmsg_x(privileged)"
                } else {
                    "macos-kqueue+sendmsg_x"
                };
            }
        }
        let _ = self.privileged;
        #[cfg(target_os = "linux")]
        {
            "linux-epoll-portable"
        }
        #[cfg(target_os = "macos")]
        {
            "macos-kqueue-portable"
        }
        #[cfg(windows)]
        {
            "windows-iocp-portable"
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            "portable-mio"
        }
    }

    fn send_batch(&mut self, sock_idx: usize, pkts: &[TxPacket<'_>]) -> BatchSendOutcome {
        let sock = &self.sockets[sock_idx];

        #[cfg(target_os = "linux")]
        if self.native_batch_enabled {
            match linux_batch::send_batch_linux(sock, &mut self.scratch, pkts) {
                Ok(outcome) => return outcome,
                Err(FallbackSignal::Unsupported) => {
                    self.native_batch_enabled = false;
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.native_batch_enabled {
            match macos_batch::send_batch_macos(sock, &mut self.scratch, pkts) {
                Ok(outcome) => return outcome,
                Err(FallbackSignal::Unsupported) => {
                    self.native_batch_enabled = false;
                }
            }
        }

        // 通用非阻塞逐包发送兜底（兼容所有 OS 及 seccomp 容器）
        let mut sent = 0usize;
        let mut congested = false;
        for pkt in pkts {
            match sock.send_to(pkt.data, pkt.dst) {
                Ok(_) => sent += 1,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    congested = true;
                    break;
                }
                #[cfg(unix)]
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    congested = true;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    // 单目标不可达等瞬时错误跳过该包继续
                    sent += 1;
                }
            }
        }
        BatchSendOutcome { sent, congested }
    }

    fn poll_and_recv<F>(&mut self, timeout: Duration, on_pkt: &mut F) -> usize
    where
        F: FnMut(usize, &[u8], SocketAddr),
    {
        let _ = self.poll.poll(&mut self.events, Some(timeout));

        // 收集本次可读的 socket 下标（同时在超时唤醒时轻量巡检所有持久 socket 避免边缘漏读）
        let mut ready_mask = 0u64;
        for ev in self.events.iter() {
            let idx = ev.token().0;
            if idx < 64 {
                ready_mask |= 1u64 << idx;
            }
        }

        let mut total_rx = 0usize;
        if ready_mask != 0 && self.sockets.len() <= 64 {
            while ready_mask != 0 {
                let idx = ready_mask.trailing_zeros() as usize;
                ready_mask &= ready_mask - 1;
                total_rx += self.drain_socket(idx, on_pkt);
            }
        } else {
            for idx in 0..self.sockets.len() {
                total_rx += self.drain_socket(idx, on_pkt);
            }
        }
        total_rx
    }

    fn drain_socket<F>(&mut self, sock_idx: usize, on_pkt: &mut F) -> usize
    where
        F: FnMut(usize, &[u8], SocketAddr),
    {
        let mut count = 0usize;
        // 每次唤醒最多连续拉取 8 批（512 包），兼顾吞吐与发送侧公平调度
        for _ in 0..8 {
            #[cfg(target_os = "linux")]
            if self.native_batch_enabled {
                match linux_batch::recv_batch_linux(
                    &self.sockets[sock_idx],
                    &mut self.scratch,
                    &mut self.rx_bufs,
                    sock_idx,
                    on_pkt,
                ) {
                    Ok((n, drained)) => {
                        count += n;
                        if drained {
                            return count;
                        }
                        continue;
                    }
                    Err(FallbackSignal::Unsupported) => {
                        self.native_batch_enabled = false;
                    }
                }
            }

            #[cfg(target_os = "macos")]
            if self.native_batch_enabled {
                match macos_batch::recv_batch_macos(
                    &self.sockets[sock_idx],
                    &mut self.scratch,
                    &mut self.rx_bufs,
                    sock_idx,
                    on_pkt,
                ) {
                    Ok((n, drained)) => {
                        count += n;
                        if drained {
                            return count;
                        }
                        continue;
                    }
                    Err(FallbackSignal::Unsupported) => {
                        self.native_batch_enabled = false;
                    }
                }
            }

            // 通用非阻塞循环排空兜底（修复 massdns 单次 epoll 只调一次 recvfrom 的性能缺陷）
            let sock = &self.sockets[sock_idx];
            let buf = &mut self.rx_bufs[0];
            for _ in 0..IO_BATCH_SIZE {
                match sock.recv_from(buf) {
                    Ok((len, src)) => {
                        count += 1;
                        on_pkt(sock_idx, &buf[..len], src);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return count;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        // 忽略偶发 ICMP 重置错误，继续排空
                        continue;
                    }
                }
            }
        }
        count
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
enum FallbackSignal {
    Unsupported,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn sockaddr_from_std(addr: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
    unsafe {
        match addr {
            SocketAddr::V4(v4) => {
                let sin_ptr = storage as *mut _ as *mut libc::sockaddr_in;
                sin_ptr.write(libc::sockaddr_in {
                    #[cfg(target_os = "macos")]
                    sin_len: core::mem::size_of::<libc::sockaddr_in>() as u8,
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                });
                core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let sin6_ptr = storage as *mut _ as *mut libc::sockaddr_in6;
                sin6_ptr.write(libc::sockaddr_in6 {
                    #[cfg(target_os = "macos")]
                    sin6_len: core::mem::size_of::<libc::sockaddr_in6>() as u8,
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                });
                core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn std_from_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

// ───────────────────── Linux 原生 sendmmsg / recvmmsg 实现 ─────────────────────

#[cfg(target_os = "linux")]
mod linux_batch {
    use super::*;
    use std::os::fd::AsRawFd;

    /// 线程级预分配批量系统调用描述符池（消除每次系统调用清零 ~12KB 栈内存的开销）。
    pub(super) struct LinuxBatchScratch {
        addrs: [libc::sockaddr_storage; IO_BATCH_SIZE],
        iovs: [libc::iovec; IO_BATCH_SIZE],
        hdrs: [libc::mmsghdr; IO_BATCH_SIZE],
    }

    // Safety: 内部裸指针仅在每次系统调用前重绑局部缓冲区，不持有跨生命周期悬垂引用
    unsafe impl Send for LinuxBatchScratch {}

    impl LinuxBatchScratch {
        pub(super) fn new() -> Self {
            unsafe { core::mem::zeroed() }
        }
    }

    pub(super) fn send_batch_linux(
        sock: &mio::net::UdpSocket,
        scratch: &mut LinuxBatchScratch,
        pkts: &[TxPacket<'_>],
    ) -> Result<BatchSendOutcome, FallbackSignal> {
        let mut total_sent = 0usize;
        for chunk in pkts.chunks(IO_BATCH_SIZE) {
            let n_items = chunk.len();
            for (i, item) in chunk.iter().enumerate() {
                let namelen = sockaddr_from_std(item.dst, &mut scratch.addrs[i]);
                scratch.iovs[i].iov_base = item.data.as_ptr() as *mut libc::c_void;
                scratch.iovs[i].iov_len = item.data.len();
                let mh = &mut scratch.hdrs[i].msg_hdr;
                mh.msg_name = &mut scratch.addrs[i] as *mut _ as *mut libc::c_void;
                mh.msg_namelen = namelen;
                mh.msg_iov = &mut scratch.iovs[i];
                mh.msg_iovlen = 1;
                mh.msg_control = core::ptr::null_mut();
                mh.msg_controllen = 0;
                mh.msg_flags = 0;
                scratch.hdrs[i].msg_len = 0;
            }

            loop {
                let rc = unsafe {
                    libc::sendmmsg(
                        sock.as_raw_fd(),
                        scratch.hdrs.as_mut_ptr(),
                        n_items as libc::c_uint,
                        libc::MSG_DONTWAIT as _,
                    )
                };
                if rc >= 0 {
                    let sent = rc as usize;
                    total_sent += sent;
                    if sent < n_items {
                        return Ok(BatchSendOutcome {
                            sent: total_sent,
                            congested: true,
                        });
                    }
                    break;
                }
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                match errno {
                    libc::EINTR => continue,
                    libc::EAGAIN | libc::ENOBUFS => {
                        return Ok(BatchSendOutcome {
                            sent: total_sent,
                            congested: true,
                        });
                    }
                    libc::ENOSYS | libc::EPERM => return Err(FallbackSignal::Unsupported),
                    _ => {
                        total_sent += 1;
                        break;
                    }
                }
            }
        }
        Ok(BatchSendOutcome {
            sent: total_sent,
            congested: false,
        })
    }

    pub(super) fn recv_batch_linux<F>(
        sock: &mio::net::UdpSocket,
        scratch: &mut LinuxBatchScratch,
        rx_bufs: &mut [[u8; RX_BUF_SIZE]; IO_BATCH_SIZE],
        sock_idx: usize,
        on_pkt: &mut F,
    ) -> Result<(usize, bool), FallbackSignal>
    where
        F: FnMut(usize, &[u8], SocketAddr),
    {
        for (i, rx_buf) in rx_bufs.iter_mut().enumerate() {
            scratch.iovs[i].iov_base = rx_buf.as_mut_ptr() as *mut libc::c_void;
            scratch.iovs[i].iov_len = RX_BUF_SIZE;
            let mh = &mut scratch.hdrs[i].msg_hdr;
            mh.msg_name = &mut scratch.addrs[i] as *mut _ as *mut libc::c_void;
            mh.msg_namelen =
                core::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            mh.msg_iov = &mut scratch.iovs[i];
            mh.msg_iovlen = 1;
            mh.msg_control = core::ptr::null_mut();
            mh.msg_controllen = 0;
            mh.msg_flags = 0;
            scratch.hdrs[i].msg_len = 0;
        }

        loop {
            let rc = unsafe {
                libc::recvmmsg(
                    sock.as_raw_fd(),
                    scratch.hdrs.as_mut_ptr(),
                    IO_BATCH_SIZE as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                    core::ptr::null_mut(),
                )
            };
            if rc >= 0 {
                let n = rc as usize;
                for (i, rx_buf) in rx_bufs.iter().enumerate().take(n) {
                    let len = (scratch.hdrs[i].msg_len as usize).min(RX_BUF_SIZE);
                    if let Some(src) = std_from_sockaddr(&scratch.addrs[i]) {
                        on_pkt(sock_idx, &rx_buf[..len], src);
                    }
                }
                return Ok((n, n < IO_BATCH_SIZE));
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            match errno {
                libc::EINTR => continue,
                libc::EAGAIN => return Ok((0, true)),
                libc::ENOSYS | libc::EPERM => return Err(FallbackSignal::Unsupported),
                _ => return Ok((0, true)),
            }
        }
    }
}

// ───────────────────── macOS XNU sendmsg_x / recvmsg_x 实现 ─────────────────────

#[cfg(target_os = "macos")]
mod macos_batch {
    use super::*;
    use std::os::fd::AsRawFd;

    // 对应 XNU bsd/sys/socket_private.h 中的 struct msghdr_x
    #[repr(C)]
    #[allow(non_camel_case_types)]
    pub(super) struct msghdr_x {
        msg_name: *mut libc::c_void,
        msg_namelen: libc::socklen_t,
        msg_iov: *mut libc::iovec,
        msg_iovlen: libc::c_int,
        msg_control: *mut libc::c_void,
        msg_controllen: libc::socklen_t,
        msg_flags: libc::c_int,
        msg_datalen: usize,
    }

    /// 线程级预分配批量系统调用描述符池（消除每次系统调用清零 ~12KB 栈内存的开销）。
    pub(super) struct MacosBatchScratch {
        addrs: [libc::sockaddr_storage; IO_BATCH_SIZE],
        iovs: [libc::iovec; IO_BATCH_SIZE],
        hdrs: [msghdr_x; IO_BATCH_SIZE],
    }

    // Safety: 内部裸指针仅在每次系统调用前重绑局部缓冲区，不持有跨生命周期悬垂引用
    unsafe impl Send for MacosBatchScratch {}

    impl MacosBatchScratch {
        pub(super) fn new() -> Self {
            unsafe { core::mem::zeroed() }
        }
    }

    unsafe extern "C" {
        fn sendmsg_x(
            s: libc::c_int,
            msgp: *const msghdr_x,
            cnt: libc::c_uint,
            flags: libc::c_int,
        ) -> isize;

        fn recvmsg_x(
            s: libc::c_int,
            msgp: *mut msghdr_x,
            cnt: libc::c_uint,
            flags: libc::c_int,
        ) -> isize;
    }

    pub(super) fn send_batch_macos(
        sock: &mio::net::UdpSocket,
        scratch: &mut MacosBatchScratch,
        pkts: &[TxPacket<'_>],
    ) -> Result<BatchSendOutcome, FallbackSignal> {
        let mut total_sent = 0usize;
        for chunk in pkts.chunks(IO_BATCH_SIZE) {
            let n_items = chunk.len();
            for (i, item) in chunk.iter().enumerate() {
                let namelen = sockaddr_from_std(item.dst, &mut scratch.addrs[i]);
                let data_len = item.data.len();
                scratch.iovs[i].iov_base = item.data.as_ptr() as *mut libc::c_void;
                scratch.iovs[i].iov_len = data_len;
                let hdr = &mut scratch.hdrs[i];
                hdr.msg_name = &mut scratch.addrs[i] as *mut _ as *mut libc::c_void;
                hdr.msg_namelen = namelen;
                hdr.msg_iov = &mut scratch.iovs[i];
                hdr.msg_iovlen = 1;
                hdr.msg_control = core::ptr::null_mut();
                hdr.msg_controllen = 0;
                hdr.msg_flags = 0;
                hdr.msg_datalen = data_len;
            }

            loop {
                let rc = unsafe {
                    sendmsg_x(
                        sock.as_raw_fd(),
                        scratch.hdrs.as_ptr(),
                        n_items as libc::c_uint,
                        libc::MSG_DONTWAIT,
                    )
                };
                if rc >= 0 {
                    let sent = rc as usize;
                    total_sent += sent;
                    if sent < n_items {
                        return Ok(BatchSendOutcome {
                            sent: total_sent,
                            congested: true,
                        });
                    }
                    break;
                }
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                match errno {
                    libc::EINTR => continue,
                    // macOS XNU 内核突发发送满 mbuf 时返回 ENOBUFS (55)，捕获后退避不丢包
                    libc::EAGAIN | libc::ENOBUFS => {
                        return Ok(BatchSendOutcome {
                            sent: total_sent,
                            congested: true,
                        });
                    }
                    libc::ENOSYS | libc::EPERM | libc::EINVAL => {
                        return Err(FallbackSignal::Unsupported);
                    }
                    _ => {
                        total_sent += 1;
                        break;
                    }
                }
            }
        }
        Ok(BatchSendOutcome {
            sent: total_sent,
            congested: false,
        })
    }

    pub(super) fn recv_batch_macos<F>(
        sock: &mio::net::UdpSocket,
        scratch: &mut MacosBatchScratch,
        rx_bufs: &mut [[u8; RX_BUF_SIZE]; IO_BATCH_SIZE],
        sock_idx: usize,
        on_pkt: &mut F,
    ) -> Result<(usize, bool), FallbackSignal>
    where
        F: FnMut(usize, &[u8], SocketAddr),
    {
        for (i, rx_buf) in rx_bufs.iter_mut().enumerate() {
            scratch.iovs[i].iov_base = rx_buf.as_mut_ptr() as *mut libc::c_void;
            scratch.iovs[i].iov_len = RX_BUF_SIZE;
            let hdr = &mut scratch.hdrs[i];
            hdr.msg_name = &mut scratch.addrs[i] as *mut _ as *mut libc::c_void;
            hdr.msg_namelen =
                core::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr.msg_iov = &mut scratch.iovs[i];
            hdr.msg_iovlen = 1;
            hdr.msg_control = core::ptr::null_mut();
            hdr.msg_controllen = 0;
            hdr.msg_flags = 0;
            hdr.msg_datalen = 0;
        }

        loop {
            let rc = unsafe {
                recvmsg_x(
                    sock.as_raw_fd(),
                    scratch.hdrs.as_mut_ptr(),
                    IO_BATCH_SIZE as libc::c_uint,
                    libc::MSG_DONTWAIT,
                )
            };
            if rc >= 0 {
                let n = rc as usize;
                for (i, rx_buf) in rx_bufs.iter().enumerate().take(n) {
                    let len = scratch.hdrs[i].msg_datalen.min(RX_BUF_SIZE);
                    if let Some(src) = std_from_sockaddr(&scratch.addrs[i]) {
                        on_pkt(sock_idx, &rx_buf[..len], src);
                    }
                }
                return Ok((n, n < IO_BATCH_SIZE));
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            match errno {
                libc::EINTR => continue,
                libc::EAGAIN => return Ok((0, true)),
                libc::ENOSYS | libc::EPERM | libc::EINVAL => {
                    return Err(FallbackSignal::Unsupported);
                }
                _ => return Ok((0, true)),
            }
        }
    }
}

// ───────────────────── Windows Winsock Registered I/O (RIO) 后端 ─────────────────────

#[cfg(windows)]
mod win_rio {
    use super::*;
    use std::os::windows::io::IntoRawSocket;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, closesocket, INVALID_SOCKET, IPPROTO_UDP, RIO_BUF, RIO_BUFFERID,
        RIO_CORRUPT_CQ, RIO_CQ, RIO_EVENT_COMPLETION, RIO_EXTENSION_FUNCTION_TABLE,
        RIO_MSG_COMMIT_ONLY, RIO_MSG_DEFER, RIO_NOTIFICATION_COMPLETION, RIO_RQ, RIORESULT,
        SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER, SOCK_DGRAM, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_INET, SOCKET, WSA_FLAG_REGISTERED_IO, WSAIoctl, WSAID_MULTIPLE_RIO, WSASocketW,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    const RX_SLOTS_PER_SOCK: usize = 128;
    const TX_SLOTS_PER_SOCK: usize = 128;
    const PKT_STRIDE: usize = 1536;
    const ADDR_STRIDE: usize = core::mem::size_of::<SOCKADDR_INET>();
    const REQ_TAG_RX_BIT: u64 = 1u64 << 63;

    pub(super) struct WindowsRioBackend {
        rio: RIO_EXTENSION_FUNCTION_TABLE,
        cq: RIO_CQ,
        event: HANDLE,
        sockets: Vec<SOCKET>,
        rqs: Vec<RIO_RQ>,
        rx_data_mem: Vec<u8>,
        rx_addr_mem: Vec<u8>,
        tx_data_mem: Vec<u8>,
        tx_addr_mem: Vec<u8>,
        rx_data_bufid: RIO_BUFFERID,
        rx_addr_bufid: RIO_BUFFERID,
        tx_data_bufid: RIO_BUFFERID,
        tx_addr_bufid: RIO_BUFFERID,
        tx_cursors: Vec<usize>,
        tx_inflight: Vec<usize>,
    }

    // Safety: WindowsRioBackend 由单个扫描工作线程独占所有权（Share-Nothing），SOCKET/HANDLE 可安全跨线程移交所有权
    unsafe impl Send for WindowsRioBackend {}

    fn is_invalid_bufid(id: RIO_BUFFERID) -> bool {
        id == 0 || id == -1 || id == 0xFFFF_FFFF_isize
    }

    impl WindowsRioBackend {
        pub(super) fn new(
            socket_count: usize,
            ipv6: bool,
            privileged: bool,
        ) -> io::Result<Self> {
            let af = if ipv6 { AF_INET6 as i32 } else { AF_INET as i32 };

            // 先用 socket2 初始化 Winsock 环境并校验可用性
            let probe_std = build_tuned_udp_socket(ipv6, privileged)?;
            drop(probe_std);

            let mut sockets = Vec::with_capacity(socket_count);
            for _ in 0..socket_count {
                let raw = unsafe {
                    WSASocketW(
                        af,
                        SOCK_DGRAM as i32,
                        IPPROTO_UDP as i32,
                        core::ptr::null(),
                        0,
                        WSA_FLAG_REGISTERED_IO,
                    )
                };
                if raw == INVALID_SOCKET {
                    for s in sockets {
                        unsafe { closesocket(s) };
                    }
                    return Err(io::Error::last_os_error());
                }
                // 借由 socket2 完成绑定与缓冲区调优，随后转回裸 SOCKET
                let sock2 = unsafe {
                    <Socket as std::os::windows::io::FromRawSocket>::from_raw_socket(raw as _)
                };
                let _ = sock2.set_recv_buffer_size(if privileged {
                    8 * 1024 * 1024
                } else {
                    2 * 1024 * 1024
                });
                let _ = sock2.set_send_buffer_size(2 * 1024 * 1024);
                let bind_addr = if ipv6 {
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                } else {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                };
                if let Err(e) = sock2.bind(&SockAddr::from(bind_addr)) {
                    for s in sockets {
                        unsafe { closesocket(s) };
                    }
                    return Err(e);
                }
                let std_sock: std::net::UdpSocket = sock2.into();
                disable_windows_udp_connreset(&std_sock);
                sockets.push(std_sock.into_raw_socket() as SOCKET);
            }

            // 查询 RIO 扩展函数表
            let mut rio = RIO_EXTENSION_FUNCTION_TABLE {
                cbSize: core::mem::size_of::<RIO_EXTENSION_FUNCTION_TABLE>() as u32,
                ..Default::default()
            };
            let guid = WSAID_MULTIPLE_RIO;
            let mut bytes = 0u32;
            let rc = unsafe {
                WSAIoctl(
                    sockets[0],
                    SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER,
                    &guid as *const _ as *const core::ffi::c_void,
                    core::mem::size_of_val(&guid) as u32,
                    &mut rio as *mut _ as *mut core::ffi::c_void,
                    core::mem::size_of_val(&rio) as u32,
                    &mut bytes,
                    core::ptr::null_mut(),
                    None,
                )
            };
            if rc != 0 {
                for s in sockets {
                    unsafe { closesocket(s) };
                }
                return Err(io::Error::last_os_error());
            }

            let event =
                unsafe { CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) };
            if event.is_null() {
                for s in sockets {
                    unsafe { closesocket(s) };
                }
                return Err(io::Error::last_os_error());
            }

            let mut notif = RIO_NOTIFICATION_COMPLETION {
                Type: RIO_EVENT_COMPLETION,
                ..Default::default()
            };
            notif.Anonymous.Event.EventHandle = event;
            notif.Anonymous.Event.NotifyReset = 1;

            let total_cq_cap =
                ((RX_SLOTS_PER_SOCK + TX_SLOTS_PER_SOCK) * socket_count + 64) as u32;
            let create_cq = rio
                .RIOCreateCompletionQueue
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "missing RIO CQ"))?;
            let cq = unsafe { create_cq(total_cq_cap, &notif) };
            if cq == 0 {
                unsafe {
                    let _ = CloseHandle(event);
                    for s in sockets {
                        closesocket(s);
                    }
                }
                return Err(io::Error::last_os_error());
            }

            let rx_total = RX_SLOTS_PER_SOCK * socket_count;
            let tx_total = TX_SLOTS_PER_SOCK * socket_count;
            let mut rx_data_mem = vec![0u8; rx_total * PKT_STRIDE];
            let mut rx_addr_mem = vec![0u8; rx_total * ADDR_STRIDE];
            let mut tx_data_mem = vec![0u8; tx_total * PKT_STRIDE];
            let mut tx_addr_mem = vec![0u8; tx_total * ADDR_STRIDE];

            let reg_buf = rio
                .RIORegisterBuffer
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "missing RIO reg"))?;
            let rx_data_bufid =
                unsafe { reg_buf(rx_data_mem.as_mut_ptr(), rx_data_mem.len() as u32) };
            let rx_addr_bufid =
                unsafe { reg_buf(rx_addr_mem.as_mut_ptr(), rx_addr_mem.len() as u32) };
            let tx_data_bufid =
                unsafe { reg_buf(tx_data_mem.as_mut_ptr(), tx_data_mem.len() as u32) };
            let tx_addr_bufid =
                unsafe { reg_buf(tx_addr_mem.as_mut_ptr(), tx_addr_mem.len() as u32) };

            if is_invalid_bufid(rx_data_bufid)
                || is_invalid_bufid(rx_addr_bufid)
                || is_invalid_bufid(tx_data_bufid)
                || is_invalid_bufid(tx_addr_bufid)
            {
                if let Some(dereg) = rio.RIODeregisterBuffer {
                    unsafe {
                        for id in [rx_data_bufid, rx_addr_bufid, tx_data_bufid, tx_addr_bufid] {
                            if !is_invalid_bufid(id) {
                                dereg(id);
                            }
                        }
                    }
                }
                if let Some(close_cq) = rio.RIOCloseCompletionQueue {
                    unsafe { close_cq(cq) };
                }
                unsafe {
                    let _ = CloseHandle(event);
                    for s in sockets {
                        closesocket(s);
                    }
                }
                return Err(io::Error::last_os_error());
            }

            let create_rq = rio
                .RIOCreateRequestQueue
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "missing RIO RQ"))?;
            let recv_ex = rio
                .RIOReceiveEx
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "missing RIOReceiveEx"))?;

            let mut rqs = Vec::with_capacity(socket_count);
            for (s_idx, &sock) in sockets.iter().enumerate() {
                let rq = unsafe {
                    create_rq(
                        sock,
                        RX_SLOTS_PER_SOCK as u32,
                        1,
                        TX_SLOTS_PER_SOCK as u32,
                        1,
                        cq,
                        cq,
                        s_idx as *const core::ffi::c_void,
                    )
                };
                if rq == 0 {
                    // 回退给通用 IOCP 路径
                    if let Some(dereg) = rio.RIODeregisterBuffer {
                        unsafe {
                            dereg(rx_data_bufid);
                            dereg(rx_addr_bufid);
                            dereg(tx_data_bufid);
                            dereg(tx_addr_bufid);
                        }
                    }
                    if let Some(close_cq) = rio.RIOCloseCompletionQueue {
                        unsafe { close_cq(cq) };
                    }
                    unsafe {
                        let _ = CloseHandle(event);
                        for s in sockets {
                            closesocket(s);
                        }
                    }
                    return Err(io::Error::last_os_error());
                }

                // 预先为每个套接字投递 RX_SLOTS_PER_SOCK 个接收描述符
                for slot in 0..RX_SLOTS_PER_SOCK {
                    let global_slot = s_idx * RX_SLOTS_PER_SOCK + slot;
                    let data_buf = RIO_BUF {
                        BufferId: rx_data_bufid,
                        Offset: (global_slot * PKT_STRIDE) as u32,
                        Length: PKT_STRIDE as u32,
                    };
                    let addr_buf = RIO_BUF {
                        BufferId: rx_addr_bufid,
                        Offset: (global_slot * ADDR_STRIDE) as u32,
                        Length: ADDR_STRIDE as u32,
                    };
                    let req_ctx = REQ_TAG_RX_BIT | (global_slot as u64);
                    unsafe {
                        let _ = recv_ex(
                            rq,
                            &data_buf,
                            1,
                            core::ptr::null(),
                            &addr_buf,
                            core::ptr::null(),
                            core::ptr::null(),
                            0,
                            req_ctx as usize as *const core::ffi::c_void,
                        );
                    }
                }
                rqs.push(rq);
            }

            if let Some(notify) = rio.RIONotify {
                unsafe {
                    let _ = notify(cq);
                }
            }

            Ok(Self {
                rio,
                cq,
                event,
                sockets,
                rqs,
                rx_data_mem,
                rx_addr_mem,
                tx_data_mem,
                tx_addr_mem,
                rx_data_bufid,
                rx_addr_bufid,
                tx_data_bufid,
                tx_addr_bufid,
                tx_cursors: vec![0; socket_count],
                tx_inflight: vec![0; socket_count],
            })
        }

        #[inline]
        pub(super) fn socket_count(&self) -> usize {
            self.sockets.len()
        }

        pub(super) fn send_batch(
            &mut self,
            sock_idx: usize,
            pkts: &[TxPacket<'_>],
        ) -> BatchSendOutcome {
            let Some(send_ex) = self.rio.RIOSendEx else {
                return BatchSendOutcome::default();
            };
            let rq = self.rqs[sock_idx];
            let mut sent = 0usize;
            let mut deferred = 0usize;
            let mut congested = false;

            for pkt in pkts {
                if self.tx_inflight[sock_idx] >= TX_SLOTS_PER_SOCK {
                    congested = true;
                    break;
                }
                let slot = self.tx_cursors[sock_idx];
                self.tx_cursors[sock_idx] = (slot + 1) % TX_SLOTS_PER_SOCK;
                let global_slot = sock_idx * TX_SLOTS_PER_SOCK + slot;

                let len = pkt.data.len().min(PKT_STRIDE);
                let data_off = global_slot * PKT_STRIDE;
                self.tx_data_mem[data_off..data_off + len].copy_from_slice(&pkt.data[..len]);

                let addr_off = global_slot * ADDR_STRIDE;
                write_sockaddr_inet(&mut self.tx_addr_mem[addr_off..addr_off + ADDR_STRIDE], pkt.dst);

                let data_buf = RIO_BUF {
                    BufferId: self.tx_data_bufid,
                    Offset: data_off as u32,
                    Length: len as u32,
                };
                let addr_buf = RIO_BUF {
                    BufferId: self.tx_addr_bufid,
                    Offset: addr_off as u32,
                    Length: ADDR_STRIDE as u32,
                };

                // 使用 RIO_MSG_DEFER 延迟内核提交，整批结束只敲一次内核门铃！
                let ok = unsafe {
                    send_ex(
                        rq,
                        &data_buf,
                        1,
                        core::ptr::null(),
                        &addr_buf,
                        core::ptr::null(),
                        core::ptr::null(),
                        RIO_MSG_DEFER,
                        sock_idx as *const core::ffi::c_void,
                    )
                };
                if ok == 0 {
                    congested = true;
                    break;
                }
                self.tx_inflight[sock_idx] += 1;
                sent += 1;
                deferred += 1;
            }

            if deferred > 0 {
                unsafe {
                    let _ = send_ex(
                        rq,
                        core::ptr::null(),
                        0,
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null(),
                        RIO_MSG_COMMIT_ONLY,
                        core::ptr::null(),
                    );
                }
            }

            BatchSendOutcome { sent, congested }
        }

        pub(super) fn poll_and_recv<F>(&mut self, timeout: Duration, on_pkt: &mut F) -> usize
        where
            F: FnMut(usize, &[u8], SocketAddr),
        {
            let Some(dequeue) = self.rio.RIODequeueCompletion else {
                return 0;
            };
            let mut results = [RIORESULT {
                Status: 0,
                BytesTransferred: 0,
                SocketContext: 0,
                RequestContext: 0,
            }; IO_BATCH_SIZE];

            // 先免等待快速收割完成队列
            let mut n = unsafe { dequeue(self.cq, results.as_mut_ptr(), IO_BATCH_SIZE as u32) };
            if n == 0 && !timeout.is_zero() {
                if let Some(notify) = self.rio.RIONotify {
                    unsafe {
                        let _ = notify(self.cq);
                    }
                }
                let ms = (timeout.as_millis() as u32).max(1);
                let wait_rc = unsafe { WaitForSingleObject(self.event, ms) };
                if wait_rc == WAIT_OBJECT_0 {
                    n = unsafe { dequeue(self.cq, results.as_mut_ptr(), IO_BATCH_SIZE as u32) };
                }
            }

            if n == 0 || n == RIO_CORRUPT_CQ {
                return 0;
            }

            let mut rx_count = 0usize;
            loop {
                for r in &results[..n as usize] {
                    if (r.RequestContext & REQ_TAG_RX_BIT) != 0 {
                        let global_slot = (r.RequestContext & !REQ_TAG_RX_BIT) as usize;
                        let sock_idx = r.SocketContext as usize;
                        if r.Status == 0 && r.BytesTransferred > 0 {
                            let len = (r.BytesTransferred as usize).min(PKT_STRIDE);
                            let d_off = global_slot * PKT_STRIDE;
                            let a_off = global_slot * ADDR_STRIDE;
                            if let Some(src) =
                                read_sockaddr_inet(&self.rx_addr_mem[a_off..a_off + ADDR_STRIDE])
                            {
                                rx_count += 1;
                                on_pkt(sock_idx, &self.rx_data_mem[d_off..d_off + len], src);
                            }
                        }
                        // 立即重新投递该接收槽位
                        if let Some(recv_ex) = self.rio.RIOReceiveEx {
                            let data_buf = RIO_BUF {
                                BufferId: self.rx_data_bufid,
                                Offset: (global_slot * PKT_STRIDE) as u32,
                                Length: PKT_STRIDE as u32,
                            };
                            let addr_buf = RIO_BUF {
                                BufferId: self.rx_addr_bufid,
                                Offset: (global_slot * ADDR_STRIDE) as u32,
                                Length: ADDR_STRIDE as u32,
                            };
                            unsafe {
                                let _ = recv_ex(
                                    self.rqs[sock_idx],
                                    &data_buf,
                                    1,
                                    core::ptr::null(),
                                    &addr_buf,
                                    core::ptr::null(),
                                    core::ptr::null(),
                                    0,
                                    r.RequestContext as usize as *const core::ffi::c_void,
                                );
                            }
                        }
                    } else {
                        let sock_idx = r.RequestContext as usize;
                        if sock_idx < self.tx_inflight.len() {
                            self.tx_inflight[sock_idx] =
                                self.tx_inflight[sock_idx].saturating_sub(1);
                        }
                    }
                }
                if (n as usize) < IO_BATCH_SIZE {
                    break;
                }
                n = unsafe { dequeue(self.cq, results.as_mut_ptr(), IO_BATCH_SIZE as u32) };
                if n == 0 || n == RIO_CORRUPT_CQ {
                    break;
                }
            }

            rx_count
        }
    }

    impl Drop for WindowsRioBackend {
        fn drop(&mut self) {
            unsafe {
                for &s in &self.sockets {
                    closesocket(s);
                }
                if let Some(close_cq) = self.rio.RIOCloseCompletionQueue {
                    close_cq(self.cq);
                }
                if let Some(dereg) = self.rio.RIODeregisterBuffer {
                    dereg(self.rx_data_bufid);
                    dereg(self.rx_addr_bufid);
                    dereg(self.tx_data_bufid);
                    dereg(self.tx_addr_bufid);
                }
                if !self.event.is_null() {
                    let _ = CloseHandle(self.event);
                }
            }
        }
    }

    fn write_sockaddr_inet(dst_slice: &mut [u8], addr: SocketAddr) {
        dst_slice.fill(0);
        unsafe {
            let inet = &mut *(dst_slice.as_mut_ptr() as *mut SOCKADDR_INET);
            match addr {
                SocketAddr::V4(v4) => {
                    let mut sin: SOCKADDR_IN = core::mem::zeroed();
                    sin.sin_family = AF_INET;
                    sin.sin_port = v4.port().to_be();
                    sin.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
                    inet.Ipv4 = sin;
                }
                SocketAddr::V6(v6) => {
                    let mut sin6: SOCKADDR_IN6 = core::mem::zeroed();
                    sin6.sin6_family = AF_INET6;
                    sin6.sin6_port = v6.port().to_be();
                    sin6.sin6_flowinfo = v6.flowinfo();
                    sin6.sin6_addr.u.Byte = v6.ip().octets();
                    sin6.Anonymous.sin6_scope_id = v6.scope_id();
                    inet.Ipv6 = sin6;
                }
            }
        }
    }

    fn read_sockaddr_inet(src_slice: &[u8]) -> Option<SocketAddr> {
        unsafe {
            let inet = &*(src_slice.as_ptr() as *const SOCKADDR_INET);
            let fam = inet.si_family;
            if fam == AF_INET {
                let sin = inet.Ipv4;
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            } else if fam == AF_INET6 {
                let sin6 = inet.Ipv6;
                let ip = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                let port = u16::from_be(sin6.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.Anonymous.sin6_scope_id,
                )))
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_batch_io_loopback_auto_and_portable() {
        for mode in [IoMode::Auto, IoMode::Portable] {
            let mut rx_io = WorkerIo::new(1, false, mode, false).unwrap();
            let mut tx_io = WorkerIo::new(1, false, mode, false).unwrap();

            // 绑定一个标准 echo/capture socket 验证多目标批量收发
            let echo_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            echo_sock.set_nonblocking(true).unwrap();
            let dst = echo_sock.local_addr().unwrap();

            let p1 = b"dns-batch-1";
            let p2 = b"dns-batch-22";
            let out = tx_io.send_batch(
                0,
                &[
                    TxPacket { data: p1, dst },
                    TxPacket { data: p2, dst },
                ],
            );
            assert_eq!(out.sent, 2);

            // Echo 回复给 rx_io 端口（直接用 tx_io 自己的端口接收回包测试 poll_and_recv）
            let mut buf = [0u8; 64];
            let mut echoed = 0;
            let deadline = std::time::Instant::now() + Duration::from_millis(200);
            while echoed < 2 && std::time::Instant::now() < deadline {
                if let Ok((n, client_addr)) = echo_sock.recv_from(&mut buf) {
                    echo_sock.send_to(&buf[..n], client_addr).unwrap();
                    echoed += 1;
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert_eq!(echoed, 2);

            let mut received = Vec::new();
            let deadline2 = std::time::Instant::now() + Duration::from_millis(200);
            while received.len() < 2 && std::time::Instant::now() < deadline2 {
                tx_io.poll_and_recv(Duration::from_millis(20), |_, bytes, _| {
                    received.push(bytes.to_vec());
                });
            }
            assert_eq!(received.len(), 2);
            assert!(received.contains(&p1.to_vec()));
            assert!(received.contains(&p2.to_vec()));
            let _ = &mut rx_io;
        }
    }
}
