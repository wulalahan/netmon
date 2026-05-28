use std::net::IpAddr;
use std::fmt;
use std::time::Instant;

/// 应用层协议类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplicationProtocol {
    HTTP,      // HTTP (端口80)
    HTTPS,     // HTTPS (端口443)
    DNS,       // DNS (端口53)
    DHCP,      // DHCP (端口67/68)
    MDNS,      // mDNS (端口5353)
    SSH,       // SSH (端口22)
    FTP,       // FTP (端口21)
    SMTP,      // SMTP (端口25)
    IMAP,      // IMAP (端口143)
    POP3,      // POP3 (端口110)
    TELNET,    // Telnet (端口23)
    RDP,       // RDP (端口3389)
    OTHER,     // 其他
}

impl fmt::Display for ApplicationProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplicationProtocol::HTTP => write!(f, "HTTP"),
            ApplicationProtocol::HTTPS => write!(f, "HTTPS"),
            ApplicationProtocol::DNS => write!(f, "DNS"),
            ApplicationProtocol::DHCP => write!(f, "DHCP"),
            ApplicationProtocol::MDNS => write!(f, "mDNS"),
            ApplicationProtocol::SSH => write!(f, "SSH"),
            ApplicationProtocol::FTP => write!(f, "FTP"),
            ApplicationProtocol::SMTP => write!(f, "SMTP"),
            ApplicationProtocol::IMAP => write!(f, "IMAP"),
            ApplicationProtocol::POP3 => write!(f, "POP3"),
            ApplicationProtocol::TELNET => write!(f, "Telnet"),
            ApplicationProtocol::RDP => write!(f, "RDP"),
            ApplicationProtocol::OTHER => write!(f, "Other"),
        }
    }
}

/// 链路层/网络层协议类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    ARP,       // ARP
    TCP,
    UDP,
    ICMP,
    ICMPv6,
    IGMP,
    Other(u8),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::ARP => write!(f, "ARP"),
            Protocol::TCP => write!(f, "TCP"),
            Protocol::UDP => write!(f, "UDP"),
            Protocol::ICMP => write!(f, "ICMP"),
            Protocol::ICMPv6 => write!(f, "ICMPv6"),
            Protocol::IGMP => write!(f, "IGMP"),
            Protocol::Other(code) => write!(f, "Other({})", code),
        }
    }
}

/// 网络流的关键标识
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub app_protocol: ApplicationProtocol,
    pub interface: String,
}

/// 统计键（用于聚合）- 双向会话使用规范化的键
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StatsKey {
    pub interface: String,
    // 规范化的IP对（小的在前）
    pub ip1: IpAddr,
    pub ip2: IpAddr,
    // 规范化的端口对
    pub port1: Option<u16>,
    pub port2: Option<u16>,
    pub protocol: Protocol,
    pub app_protocol: ApplicationProtocol,
    pub app_name: Option<String>,
    pub pid: Option<u32>,
}

impl StatsKey {
    /// 创建规范化的统计键（双向流量合并）
    pub fn new_normalized(
        interface: String,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        protocol: Protocol,
        app_protocol: ApplicationProtocol,
        app_name: Option<String>,
        pid: Option<u32>,
    ) -> Self {
        // 规范化：确保IP对的顺序一致
        let (ip1, ip2, port1, port2) = if src_ip <= dst_ip {
            (src_ip, dst_ip, src_port, dst_port)
        } else {
            (dst_ip, src_ip, dst_port, src_port)
        };

        Self {
            interface,
            ip1,
            ip2,
            port1,
            port2,
            protocol,
            app_protocol,
            app_name,
            pid,
        }
    }
}

/// 流量统计数据
#[derive(Debug, Clone)]
pub struct TrafficStats {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub last_activity: Instant,  // 最后活跃时间
}

impl Default for TrafficStats {
    fn default() -> Self {
        Self {
            bytes_sent: 0,
            bytes_received: 0,
            packets_sent: 0,
            packets_received: 0,
            last_activity: Instant::now(),
        }
    }
}

impl TrafficStats {
    pub fn new() -> Self {
        Self {
            last_activity: Instant::now(),
            ..Default::default()
        }
    }

    pub fn add_packet(&mut self, size: usize, is_incoming: bool) {
        if is_incoming {
            self.bytes_received += size as u64;
            self.packets_received += 1;
        } else {
            self.bytes_sent += size as u64;
            self.packets_sent += 1;
        }
        // 更新最后活跃时间
        self.last_activity = Instant::now();
    }

    /// 获取最后活跃时间距离现在的秒数
    pub fn last_activity_seconds_ago(&self) -> f64 {
        self.last_activity.elapsed().as_secs_f64()
    }
}

/// 解析后的数据包信息
#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub flow_key: FlowKey,
    pub size: usize,
    pub is_incoming: bool,
    pub timestamp: std::time::Instant,
}
