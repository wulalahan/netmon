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

    /// 根据 PID 获取进程名称（来自 sysinfo）
    fn pid_to_name(&self, pid: u32) -> Option<String>;

    /// 进一步：返回 (pid, 服务模块名)。
    ///
    /// 对 svchost.exe 这类宿主进程，模块名是它托管的服务名
    /// （如 "Dnscache" / "NlaSvc"），而不是 "svchost.exe"。
    /// 对其它进程，模块名通常就是进程文件名本身。
    /// 模块名拿不到时返回 None，调用方应该回落到 `pid_to_name`。
    fn resolve_process(&self, flow: &FlowKey) -> Option<(u32, Option<String>)>;
}

/// 平台相关的进程解析器
pub struct PlatformResolver {
    system: System,
    #[cfg(windows)]
    cache: WinCache,
}

/// Windows 多级连接缓存。值现在是 (pid, 可选的服务模块名)。
///
/// 缓存层级：
/// - L1: 完整五元组 → (pid, module)。同时插入正向 + 反向
/// - L2: (local_ip, local_port, proto) → (pid, module)。UDP 主用；TCP 短连接 fallback
/// - L3: (port, proto) → (pid, module)。最弱兜底
#[cfg(windows)]
#[derive(Default)]
struct WinCache {
    by_5tuple: HashMap<(IpAddr, u16, IpAddr, u16, Protocol), (u32, Option<String>)>,
    by_local: HashMap<(IpAddr, u16, Protocol), (u32, Option<String>)>,
    by_port: HashMap<(u16, Protocol), (u32, Option<String>)>,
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
        self.system.refresh_processes();
        #[cfg(windows)]
        self.refresh_win_cache();
    }
}

impl ProcessResolver for PlatformResolver {
    fn resolve_pid(&self, flow: &FlowKey) -> Option<u32> {
        self.resolve_process(flow).map(|(pid, _)| pid)
    }

    fn pid_to_name(&self, pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        self.system
            .process(sysinfo::Pid::from_u32(pid))
            .map(|p| p.name().to_string())
    }

    fn resolve_process(&self, flow: &FlowKey) -> Option<(u32, Option<String>)> {
        #[cfg(windows)]
        {
            return self.lookup_windows(flow);
        }
        #[cfg(target_os = "linux")]
        {
            // Linux 暂未实现 OWNER_MODULE 类等价信息（/proc/net 不直接给）
            // 由调用方回落到 pid_to_name
            return resolve_pid_linux(flow).map(|pid| (pid, None));
        }
        #[allow(unreachable_code)]
        None
    }
}

// =================== Windows 实现 ===================

#[cfg(windows)]
impl PlatformResolver {
    fn lookup_windows(&self, flow: &FlowKey) -> Option<(u32, Option<String>)> {
        if !matches!(flow.protocol, Protocol::TCP | Protocol::UDP) {
            return None;
        }
        let sp = flow.src_port?;
        let dp = flow.dst_port?;

        let try_value = |v: Option<&(u32, Option<String>)>| -> Option<(u32, Option<String>)> {
            v.filter(|(p, _)| *p != 0).cloned()
        };

        // L1: 完整五元组（缓存已经存了正反两个方向）
        if let Some(v) = try_value(
            self.cache.by_5tuple.get(&(flow.src_ip, sp, flow.dst_ip, dp, flow.protocol)),
        ) {
            return Some(v);
        }

        // L2: 两边都试当本地
        if let Some(v) = try_value(self.cache.by_local.get(&(flow.src_ip, sp, flow.protocol))) {
            return Some(v);
        }
        if let Some(v) = try_value(self.cache.by_local.get(&(flow.dst_ip, dp, flow.protocol))) {
            return Some(v);
        }

        // L3: 仅端口
        if let Some(v) = try_value(self.cache.by_port.get(&(sp, flow.protocol))) {
            return Some(v);
        }
        if let Some(v) = try_value(self.cache.by_port.get(&(dp, flow.protocol))) {
            return Some(v);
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

/// 把 (local, remote) → (pid, module) 同时以正向和反向键写入；pid=0 直接丢弃
#[cfg(windows)]
fn insert_both_dirs(
    cache: &mut WinCache,
    local: IpAddr,
    lport: u16,
    remote: IpAddr,
    rport: u16,
    proto: Protocol,
    pid: u32,
    module: Option<String>,
) {
    if pid == 0 {
        return;
    }
    cache
        .by_5tuple
        .insert((local, lport, remote, rport, proto), (pid, module.clone()));
    cache
        .by_5tuple
        .insert((remote, rport, local, lport, proto), (pid, module));
}

/// 把 (local_ip, port, proto) 和 (port, proto) 加入 fallback 表
#[cfg(windows)]
fn insert_local_fallbacks(
    cache: &mut WinCache,
    local: IpAddr,
    lport: u16,
    proto: Protocol,
    pid: u32,
    module: Option<String>,
) {
    if pid == 0 {
        return;
    }
    cache
        .by_local
        .entry((local, lport, proto))
        .or_insert_with(|| (pid, module.clone()));
    cache
        .by_port
        .entry((lport, proto))
        .or_insert_with(|| (pid, module));
}

/// 从 PWSTR (\0 结尾的宽字符串) 中读取 String。NULL 指针返回 None。
#[cfg(windows)]
unsafe fn read_pwstr(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
        if len > 4096 {
            // 安全上限：避免畸形数据导致越界扫描
            return None;
        }
    }
    if len == 0 {
        return None;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    Some(String::from_utf16_lossy(slice))
}

/// 调用 GetOwnerModuleFromTcpEntry 取得行的模块名（svchost 子服务名）
#[cfg(windows)]
unsafe fn module_name_for_tcp_row(
    row: *const windows::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_MODULE,
) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetOwnerModuleFromTcpEntry, TCPIP_OWNER_MODULE_BASIC_INFO, TCPIP_OWNER_MODULE_INFO_CLASS,
    };

    // TCPIP_OWNER_MODULE_INFO_BASIC = 0
    let class: TCPIP_OWNER_MODULE_INFO_CLASS = TCPIP_OWNER_MODULE_INFO_CLASS(0);

    let mut size = 0u32;
    let _ = GetOwnerModuleFromTcpEntry(row, class, std::ptr::null_mut(), &mut size);
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret =
        GetOwnerModuleFromTcpEntry(row, class, buf.as_mut_ptr() as *mut _, &mut size);
    if ret != 0 {
        return None;
    }
    let info = &*(buf.as_ptr() as *const TCPIP_OWNER_MODULE_BASIC_INFO);
    read_pwstr(info.pModuleName.0)
}

#[cfg(windows)]
unsafe fn module_name_for_tcp6_row(
    row: *const windows::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW_OWNER_MODULE,
) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetOwnerModuleFromTcp6Entry, TCPIP_OWNER_MODULE_BASIC_INFO, TCPIP_OWNER_MODULE_INFO_CLASS,
    };

    let class: TCPIP_OWNER_MODULE_INFO_CLASS = TCPIP_OWNER_MODULE_INFO_CLASS(0);

    let mut size = 0u32;
    let _ = GetOwnerModuleFromTcp6Entry(row, class, std::ptr::null_mut(), &mut size);
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret =
        GetOwnerModuleFromTcp6Entry(row, class, buf.as_mut_ptr() as *mut _, &mut size);
    if ret != 0 {
        return None;
    }
    let info = &*(buf.as_ptr() as *const TCPIP_OWNER_MODULE_BASIC_INFO);
    read_pwstr(info.pModuleName.0)
}

#[cfg(windows)]
unsafe fn module_name_for_udp_row(
    row: *const windows::Win32::NetworkManagement::IpHelper::MIB_UDPROW_OWNER_MODULE,
) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetOwnerModuleFromUdpEntry, TCPIP_OWNER_MODULE_BASIC_INFO, TCPIP_OWNER_MODULE_INFO_CLASS,
    };

    let class: TCPIP_OWNER_MODULE_INFO_CLASS = TCPIP_OWNER_MODULE_INFO_CLASS(0);

    let mut size = 0u32;
    let _ = GetOwnerModuleFromUdpEntry(row, class, std::ptr::null_mut(), &mut size);
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret =
        GetOwnerModuleFromUdpEntry(row, class, buf.as_mut_ptr() as *mut _, &mut size);
    if ret != 0 {
        return None;
    }
    let info = &*(buf.as_ptr() as *const TCPIP_OWNER_MODULE_BASIC_INFO);
    read_pwstr(info.pModuleName.0)
}

#[cfg(windows)]
unsafe fn module_name_for_udp6_row(
    row: *const windows::Win32::NetworkManagement::IpHelper::MIB_UDP6ROW_OWNER_MODULE,
) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetOwnerModuleFromUdp6Entry, TCPIP_OWNER_MODULE_BASIC_INFO, TCPIP_OWNER_MODULE_INFO_CLASS,
    };

    let class: TCPIP_OWNER_MODULE_INFO_CLASS = TCPIP_OWNER_MODULE_INFO_CLASS(0);

    let mut size = 0u32;
    let _ = GetOwnerModuleFromUdp6Entry(row, class, std::ptr::null_mut(), &mut size);
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret =
        GetOwnerModuleFromUdp6Entry(row, class, buf.as_mut_ptr() as *mut _, &mut size);
    if ret != 0 {
        return None;
    }
    let info = &*(buf.as_ptr() as *const TCPIP_OWNER_MODULE_BASIC_INFO);
    read_pwstr(info.pModuleName.0)
}

#[cfg(windows)]
unsafe fn fill_tcp_v4(cache: &mut WinCache) {
    use std::net::Ipv4Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_MODULE, MIB_TCPTABLE_OWNER_MODULE, TCP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    // TCP_TABLE_OWNER_MODULE_ALL = 8
    const TCP_TABLE_OWNER_MODULE_ALL: TCP_TABLE_CLASS = TCP_TABLE_CLASS(8);

    let mut size = 0u32;
    let _ = GetExtendedTcpTable(
        None,
        &mut size,
        false,
        AF_INET.0 as u32,
        TCP_TABLE_OWNER_MODULE_ALL,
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
        TCP_TABLE_OWNER_MODULE_ALL,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_MODULE;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_TCPROW_OWNER_MODULE;
    for i in 0..n {
        let row_ptr = rows.offset(i as isize) as *mut MIB_TCPROW_OWNER_MODULE;
        let row = &*row_ptr;
        let local = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_be()));
        let remote = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_be()));
        let lport = (row.dwLocalPort as u16).to_be();
        let rport = (row.dwRemotePort as u16).to_be();
        let pid = row.dwOwningPid;
        let module = module_name_for_tcp_row(row_ptr);

        insert_both_dirs(cache, local, lport, remote, rport, Protocol::TCP, pid, module.clone());
        insert_local_fallbacks(cache, local, lport, Protocol::TCP, pid, module);
    }
}

#[cfg(windows)]
unsafe fn fill_tcp_v6(cache: &mut WinCache) {
    use std::net::Ipv6Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_MODULE, MIB_TCP6TABLE_OWNER_MODULE, TCP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    const TCP_TABLE_OWNER_MODULE_ALL: TCP_TABLE_CLASS = TCP_TABLE_CLASS(8);

    let mut size = 0u32;
    let _ = GetExtendedTcpTable(
        None,
        &mut size,
        false,
        AF_INET6.0 as u32,
        TCP_TABLE_OWNER_MODULE_ALL,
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
        TCP_TABLE_OWNER_MODULE_ALL,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_MODULE;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_TCP6ROW_OWNER_MODULE;
    for i in 0..n {
        let row_ptr = rows.offset(i as isize) as *mut MIB_TCP6ROW_OWNER_MODULE;
        let row = &*row_ptr;
        let local = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
        let remote = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
        let lport = (row.dwLocalPort as u16).to_be();
        let rport = (row.dwRemotePort as u16).to_be();
        let pid = row.dwOwningPid;
        let module = module_name_for_tcp6_row(row_ptr);

        insert_both_dirs(cache, local, lport, remote, rport, Protocol::TCP, pid, module.clone());
        insert_local_fallbacks(cache, local, lport, Protocol::TCP, pid, module);
    }
}

#[cfg(windows)]
unsafe fn fill_udp_v4(cache: &mut WinCache) {
    use std::net::Ipv4Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_MODULE, MIB_UDPTABLE_OWNER_MODULE, UDP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    // UDP_TABLE_OWNER_MODULE = 2
    const UDP_TABLE_OWNER_MODULE: UDP_TABLE_CLASS = UDP_TABLE_CLASS(2);

    let mut size = 0u32;
    let _ = GetExtendedUdpTable(
        None,
        &mut size,
        false,
        AF_INET.0 as u32,
        UDP_TABLE_OWNER_MODULE,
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
        UDP_TABLE_OWNER_MODULE,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_MODULE;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_UDPROW_OWNER_MODULE;
    for i in 0..n {
        let row_ptr = rows.offset(i as isize) as *mut MIB_UDPROW_OWNER_MODULE;
        let row = &*row_ptr;
        let local = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_be()));
        let lport = (row.dwLocalPort as u16).to_be();
        let pid = row.dwOwningPid;
        let module = module_name_for_udp_row(row_ptr);

        insert_local_fallbacks(cache, local, lport, Protocol::UDP, pid, module);
    }
}

#[cfg(windows)]
unsafe fn fill_udp_v6(cache: &mut WinCache) {
    use std::net::Ipv6Addr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_MODULE, MIB_UDP6TABLE_OWNER_MODULE, UDP_TABLE_CLASS,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    const UDP_TABLE_OWNER_MODULE: UDP_TABLE_CLASS = UDP_TABLE_CLASS(2);

    let mut size = 0u32;
    let _ = GetExtendedUdpTable(
        None,
        &mut size,
        false,
        AF_INET6.0 as u32,
        UDP_TABLE_OWNER_MODULE,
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
        UDP_TABLE_OWNER_MODULE,
        0,
    ) != 0
    {
        return;
    }

    let table = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_MODULE;
    let n = (*table).dwNumEntries;
    let rows = &(*table).table as *const MIB_UDP6ROW_OWNER_MODULE;
    for i in 0..n {
        let row_ptr = rows.offset(i as isize) as *mut MIB_UDP6ROW_OWNER_MODULE;
        let row = &*row_ptr;
        let local = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
        let lport = (row.dwLocalPort as u16).to_be();
        let pid = row.dwOwningPid;
        let module = module_name_for_udp6_row(row_ptr);

        insert_local_fallbacks(cache, local, lport, Protocol::UDP, pid, module);
    }
}

// =================== Linux 实现（占位） ===================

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
