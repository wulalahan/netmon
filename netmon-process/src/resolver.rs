use sysinfo::System;

use netmon_core::{FlowKey, Protocol};

/// 进程解析器trait
pub trait ProcessResolver: Send {
    /// 根据流信息解析进程ID
    fn resolve_pid(&self, flow: &FlowKey) -> Option<u32>;
    
    /// 根据PID获取进程名称
    fn pid_to_name(&self, pid: u32) -> Option<String>;
}

/// 平台相关的进程解析器
pub struct PlatformResolver {
    system: System,
    #[cfg(windows)]
    connection_cache: std::collections::HashMap<(String, u16, String, u16, Protocol), u32>,
}

impl PlatformResolver {
    pub fn new() -> Self {
        let mut system = System::new_all();
        system.refresh_all();
        
        Self {
            system,
            #[cfg(windows)]
            connection_cache: std::collections::HashMap::new(),
        }
    }

    /// 刷新系统信息
    pub fn refresh(&mut self) {
        self.system.refresh_all();
        #[cfg(windows)]
        self.refresh_connection_cache();
    }

    #[cfg(windows)]
    fn refresh_connection_cache(&mut self) {
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable,
            MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            TCP_TABLE_CLASS,
        };
        use windows::Win32::Networking::WinSock::AF_INET;
        use std::net::Ipv4Addr;

        self.connection_cache.clear();

        // 获取TCP IPv4连接
        unsafe {
            let mut table_size = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut table_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_CLASS(5), // TCP_TABLE_OWNER_PID_CONNECTIONS
                0,
            );

            if table_size > 0 {
                let mut buffer = vec![0u8; table_size as usize];
                if GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut table_size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_CLASS(5),
                    0,
                ) == 0 {
                    let table = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                    let num_entries = (*table).dwNumEntries;
                    let rows = &(*table).table as *const MIB_TCPROW_OWNER_PID;
                    
                    for i in 0..num_entries {
                        let row = &*rows.offset(i as isize);
                        let src_ip = Ipv4Addr::from(row.dwLocalAddr.to_be()).to_string();
                        let src_port = (row.dwLocalPort as u16).to_be();
                        let dst_ip = Ipv4Addr::from(row.dwRemoteAddr.to_be()).to_string();
                        let dst_port = (row.dwRemotePort as u16).to_be();
                        let pid = row.dwOwningPid;

                        self.connection_cache.insert(
                            (src_ip, src_port, dst_ip, dst_port, Protocol::TCP),
                            pid,
                        );
                    }
                }
            }
        }
    }
}

impl ProcessResolver for PlatformResolver {
    fn resolve_pid(&self, flow: &FlowKey) -> Option<u32> {
        #[cfg(windows)]
        {
            if let (Some(src_port), Some(dst_port)) = (flow.src_port, flow.dst_port) {
                return self.connection_cache.get(&(
                    flow.src_ip.to_string(),
                    src_port,
                    flow.dst_ip.to_string(),
                    dst_port,
                    flow.protocol,
                )).copied();
            }
        }

        #[cfg(target_os = "linux")]
        {
            // Linux实现：读取/proc/net/tcp和/proc/net/udp
            return resolve_pid_linux(flow);
        }

        None
    }

    fn pid_to_name(&self, pid: u32) -> Option<String> {
        self.system
            .process(sysinfo::Pid::from_u32(pid))
            .map(|p| p.name().to_string())
    }
}

#[cfg(target_os = "linux")]
fn resolve_pid_linux(flow: &FlowKey) -> Option<u32> {
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddrV4};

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
                        if let (Ok(local_port), Ok(remote_port)) = 
                            (u16::from_str_radix(local_parts[1], 16), 
                             u16::from_str_radix(remote_parts[1], 16)) {
                            
                            if local_port == src_port && remote_port == dst_port {
                                if let Ok(inode) = parts[9].parse::<u64>() {
                                    // 查找拥有此inode的进程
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
    // 简化实现：遍历/proc/<pid>/fd查找socket inode
    // 完整实现需要更多代码，这里返回None作为占位
    None
}
