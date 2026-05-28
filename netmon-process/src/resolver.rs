use sysinfo::System;

#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::net::IpAddr;
#[cfg(windows)]
use std::time::Instant;

use netmon_core::{FlowKey, Protocol};

/// 进程解析器 trait
pub trait ProcessResolver: Send {
    /// 根据流信息解析进程 ID
    fn resolve_pid(&self, flow: &FlowKey) -> Option<u32>;

    /// 根据 PID 获取进程名称
    fn pid_to_name(&self, pid: u32) -> Option<String>;
}

/// 平台相关的进程解析器
pub struct PlatformResolver {
    system: System,
    #[cfg(windows)]
    cache: WinCache,
}

/// Windows 多级连接缓存
///
/// 设计目标：在 Win11 上把 TCP/UDP × IPv4/IPv6 × 入/出向 全部覆盖
///
/// Level 1: 完整五元组 → PID。每条 TCP 同时插入正向 + 反向两个键，
///          抓包看到的不管是哪个方向都能命中。
/// Level 2: (local_ip, local_port, proto) → PID。UDP 主要用这级
///          （UDP 表本身没有 remote）；TCP 短连接也能借此命中。
/// Level 3: (port, proto) → PID。最弱兜底，多接口同端口时只能返回首个。
#[cfg(windows)]
#[derive(Default)]
struct WinCache {
    by_5tuple: HashMap<(IpAddr, u16, IpAddr, u16, Protocol), u32>,
    by_local: HashMap<(IpAddr, u16, Protocol), u32>,
    by_port: HashMap<(u16, Protocol), u32>,
    #[allow(dead_code)]
    last_refresh: Option<Instant>,
}

impl PlatformResolver {
    pub fn new() -> Self {
        let mut system = System::new_all();
        system.refresh_processes();

        #[allow(unused_mut)]
        let mut s = Self {
            system,
            #[cfg(windows)]
            cache: WinCache::default(),
        };

        // 开机即刷一次，避免冷启动期间所有 PID 都查不到
        #[cfg(windows)]
        s.refresh_win_cache();

        s
    }

    /// 刷新进程信息 + 系统连接表
    pub fn refresh(&mut self) {
        // 只刷新进程信息，避免 refresh_all 的 IO/网络扫描开销
        self.system.refresh_processes();
        #[cfg(windows)]
        self.refresh_win_cache();
    }
}

impl ProcessResolver for PlatformResolver {
    fn resolve_pid(&self, flow: &FlowKey) -> Option<u32> {
        #[cfg(windows)]
        {
            return self.lookup_windows(flow);
        }
        #[cfg(target_os = "linux")]
        {
            return resolve_pid_linux(flow);
        }
        #[allow(unreachable_code)]
        None
    }

    fn pid_to_name(&self, pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        self.system
            .process(sysinfo::Pid::from_u32(pid))
            .map(|p| p.name().to_string())
    }
}

// =================== Windows 实现 ===================

#[cfg(windows)]
impl PlatformResolver {
    fn lookup_windows(&self, flow: &FlowKey) -> Option<u32> {
        // 只有 TCP/UDP 才查得到 PID
        if !matches!(flow.protocol, Protocol::TCP | Protocol::UDP) {
            return None;
        }
        let sp = flow.src_port?;
        let dp = flow.dst_port?;

        // L1: 完整五元组（缓存已经存了正反两个方向）
        if let Some(pid) = self
            .cache
            .by_5tuple
            .get(&(flow.src_ip, sp, flow.dst_ip, dp, flow.protocol))
            .copied()
            .filter(|p| *p != 0)
        {
            return Some(pid);
        }

        // L2: 不知道哪边是本地，两边都试一次 (ip, port, proto)
        if let Some(pid) = self
            .cache
            .by_local
            .get(&(flow.src_ip, sp, flow.protocol))
            .copied()
            .filter(|p| *p != 0)
        {
            return Some(pid);
        }
        if let Some(pid) = self
            .cache
            .by_local
            .get(&(flow.dst_ip, dp, flow.protocol))
            .copied()
            .filter(|p| *p != 0)
        {
            return Some(pid);
        }

        // L3: 仅端口
        if let Some(pid) = self
            .cache
            .by_port
            .get(&(sp, flow.protocol))
            .copied()
            .filter(|p| *p != 0)
        {
            return Some(pid);
        }
        if let Some(pid) = self
            .cache
            .by_port
            .get(&(dp, flow.protocol))
            .copied()
            .filter(|p| *p != 0)
        {
            return Some(pid);
        }

        None
    }

    fn refresh_win_cache(&mut self) {
        self.cache.by_5tuple.clear();
        self.cache.by_local.clear();
        self.cache.by_port.clear();

        unsafe {
            fill_tcp_v4(&mut self.cache);
            fill_tcp_v6(&mut self.cache);
            fill_udp_v4(&mut self.cache);
            fill_udp_v6(&mut self.cache);
        }
        self.cache.last_refresh = Some(Instant::now());

        log::debug!(
            "Win cache refreshed: by_5tuple={} by_local={} by_port={}",
            self.cache.by_5tuple.len(),
            self.cache.by_local.len(),
            self.cache.by_port.len(),
        );
    }
}

/// 把 (local, remote) → PID 同时以正向和反向键写入；pid=0 直接丢弃
#[cfg(windows)]
fn insert_both_dirs(
    cache: &mut WinCache,
    local: IpAddr,
    lport: u16,
    remote: IpAddr,
    rport: u16,
    proto: Protocol,
    pid: u32,
) {
    if pid == 0 {
        return;
    }
    cache.by_5tuple.insert((local, lport, remote, rport, proto), pid);
    cache.by_5tuple.insert((remote, rport, local, lport, proto), pid);
}

/// 把 (local_ip, port, proto) 和 (port, proto) 加入 fallback 表
#[cfg(windows)]
fn insert_local_fallbacks(
    cache: &mut WinCache,
    local: IpAddr,
    lport: u16,
    proto: Protocol,
    pid: u32,
) {
    if pid == 0 {
        return;
    }
    // 已存在的不覆盖，保持第一个绑定者
    cache.by_local.entry((local, lport, proto)).or_insert(pid);
    cache.by_port.entry((lport, proto)).or_insert(pid);
}

#[cfg(windows)]
unsafe fn fill_tcp_v4(cache: &mut WinCache) {
    use std::net::Ipv4Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    // TCP_TABLE_OWNER_PID_ALL = 5（含 LISTEN / ESTABLISHED / TIME_WAIT / ... 全部状态）
    const TCP_TABLE_OWNER_PID_ALL: TCP_TABLE_CLASS = TCP_TABLE_CLASS(5);

    let mut size = 0u32;
    let _ = GetExtendedTcpTable(
        None,
        &mut size,
        false,
        AF_INET.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    );
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    if GetExtendedTcpTable(
        Some(buf.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_TCPROW_OWNER_PID;
    for i in 0..n {
        let row = &*rows.offset(i as isize);
        let local = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_be()));
        let remote = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_be()));
        let lport = (row.dwLocalPort as u16).to_be();
        let rport = (row.dwRemotePort as u16).to_be();
        let pid = row.dwOwningPid;

        insert_both_dirs(cache, local, lport, remote, rport, Protocol::TCP, pid);
        insert_local_fallbacks(cache, local, lport, Protocol::TCP, pid);
    }
}

#[cfg(windows)]
unsafe fn fill_tcp_v6(cache: &mut WinCache) {
    use std::net::Ipv6Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, TCP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    const TCP_TABLE_OWNER_PID_ALL: TCP_TABLE_CLASS = TCP_TABLE_CLASS(5);

    let mut size = 0u32;
    let _ = GetExtendedTcpTable(
        None,
        &mut size,
        false,
        AF_INET6.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    );
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    if GetExtendedTcpTable(
        Some(buf.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET6.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_TCP6ROW_OWNER_PID;
    for i in 0..n {
        let row = &*rows.offset(i as isize);
        // IPv6 字节数组本身就是大端，直接 from
        let local = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
        let remote = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
        let lport = (row.dwLocalPort as u16).to_be();
        let rport = (row.dwRemotePort as u16).to_be();
        let pid = row.dwOwningPid;

        insert_both_dirs(cache, local, lport, remote, rport, Protocol::TCP, pid);
        insert_local_fallbacks(cache, local, lport, Protocol::TCP, pid);
    }
}

#[cfg(windows)]
unsafe fn fill_udp_v4(cache: &mut WinCache) {
    use std::net::Ipv4Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    // UDP_TABLE_OWNER_PID = 1
    const UDP_TABLE_OWNER_PID: UDP_TABLE_CLASS = UDP_TABLE_CLASS(1);

    let mut size = 0u32;
    let _ = GetExtendedUdpTable(
        None,
        &mut size,
        false,
        AF_INET.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    );
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    if GetExtendedUdpTable(
        Some(buf.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_UDPROW_OWNER_PID;
    for i in 0..n {
        let row = &*rows.offset(i as isize);
        let local = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_be()));
        let lport = (row.dwLocalPort as u16).to_be();
        let pid = row.dwOwningPid;

        // UDP 无 remote，只填 fallback 表
        insert_local_fallbacks(cache, local, lport, Protocol::UDP, pid);
    }
}

#[cfg(windows)]
unsafe fn fill_udp_v6(cache: &mut WinCache) {
    use std::net::Ipv6Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, UDP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    const UDP_TABLE_OWNER_PID: UDP_TABLE_CLASS = UDP_TABLE_CLASS(1);

    let mut size = 0u32;
    let _ = GetExtendedUdpTable(
        None,
        &mut size,
        false,
        AF_INET6.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    );
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    if GetExtendedUdpTable(
        Some(buf.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET6.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_UDP6ROW_OWNER_PID;
    for i in 0..n {
        let row = &*rows.offset(i as isize);
        let local = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
        let lport = (row.dwLocalPort as u16).to_be();
        let pid = row.dwOwningPid;

        insert_local_fallbacks(cache, local, lport, Protocol::UDP, pid);
    }
}

// =================== Linux 实现（占位，保持原样） ===================

#[cfg(target_os = "linux")]
fn resolve_pid_linux(flow: &FlowKey) -> Option<u32> {
    use std::fs;

    if let (Some(src_port), Some(dst_port)) = (flow.src_port, flow.dst_port) {
        let protocol_file = match flow.protocol {
            Protocol::TCP => "/proc/net/tcp",
            Protocol::UDP => "/proc/net/udp",
            _ => return None,
        };

        if let Ok(content) = fs::read_to_string(protocol_file) {
            for line in content.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 10 {
                    let local_parts: Vec<&str> = parts[1].split(':').collect();
                    let remote_parts: Vec<&str> = parts[2].split(':').collect();

                    if local_parts.len() == 2 && remote_parts.len() == 2 {
                        if let (Ok(local_port), Ok(remote_port)) = (
                            u16::from_str_radix(local_parts[1], 16),
                            u16::from_str_radix(remote_parts[1], 16),
                        ) {
                            if local_port == src_port && remote_port == dst_port {
                                if let Ok(inode) = parts[9].parse::<u64>() {
                                    return find_pid_by_inode(inode);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

#[cfg(target_os = "linux")]
fn find_pid_by_inode(_target_inode: u64) -> Option<u32> {
    // TODO: 遍历 /proc/<pid>/fd 查找 socket inode
    None
}
