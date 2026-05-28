use std::net::IpAddr;
use std::fmt;
use std::time::Instant;

/// 应用层协议类型
///
/// 枚举值有意保留下划线 + 大写命名（如 NETBIOS_NS / WS_DISCOVERY），
/// 与协议标准名一致；这里关闭 non_camel_case_types lint。
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplicationProtocol {
    HTTP,      // TCP 80
    HTTPS,     // TCP 443
    QUIC,      // UDP 443 (HTTP/3 / GQUIC)
    DNS,       // UDP/TCP 53
    DHCP,      // UDP 67/68
    MDNS,      // UDP 5353
    LLMNR,     // UDP 5355 (Win 本地名字解析)
    SSDP,      // UDP 1900 (UPnP 发现)
    NTP,       // UDP 123
    SSH,       // TCP 22
    FTP,       // TCP 21
    SMTP,      // TCP 25
    SMTPS,     // TCP 465
    SUBMISSION,// TCP 587
    IMAP,      // TCP 143
    IMAPS,     // TCP 993
    POP3,      // TCP 110
    POP3S,     // TCP 995
    TELNET,    // TCP 23
    RDP,       // TCP 3389
    SMB,       // TCP 445
    NETBIOS_NS,// UDP 137
    NETBIOS_DGM,// UDP 138
    NETBIOS_SSN,// TCP 139
    KERBEROS,  // TCP/UDP 88
    LDAP,      // TCP 389
    LDAPS,     // TCP 636
    SNMP,      // UDP 161/162
    MQTT,      // TCP 1883
    MQTTS,     // TCP 8883
    STUN,      // UDP 3478 (端口) 或任意端口的 STUN (内容指纹)
    DTLS,      // 任意端口的 DTLS (内容指纹, WebRTC 中很常见)
    WS_DISCOVERY, // UDP 3702
    MYSQL,     // TCP 3306
    POSTGRES,  // TCP 5432
    REDIS,     // TCP 6379
    OTHER,     // 未识别（UI 上 fallback 显示端口号）
}

impl fmt::Display for ApplicationProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ApplicationProtocol::HTTP => "HTTP",
            ApplicationProtocol::HTTPS => "HTTPS",
            ApplicationProtocol::QUIC => "QUIC",
            ApplicationProtocol::DNS => "DNS",
            ApplicationProtocol::DHCP => "DHCP",
            ApplicationProtocol::MDNS => "mDNS",
            ApplicationProtocol::LLMNR => "LLMNR",
            ApplicationProtocol::SSDP => "SSDP",
            ApplicationProtocol::NTP => "NTP",
            ApplicationProtocol::SSH => "SSH",
            ApplicationProtocol::FTP => "FTP",
            ApplicationProtocol::SMTP => "SMTP",
            ApplicationProtocol::SMTPS => "SMTPS",
            ApplicationProtocol::SUBMISSION => "Submission",
            ApplicationProtocol::IMAP => "IMAP",
            ApplicationProtocol::IMAPS => "IMAPS",
            ApplicationProtocol::POP3 => "POP3",
            ApplicationProtocol::POP3S => "POP3S",
            ApplicationProtocol::TELNET => "Telnet",
            ApplicationProtocol::RDP => "RDP",
            ApplicationProtocol::SMB => "SMB",
            ApplicationProtocol::NETBIOS_NS => "NetBIOS-NS",
            ApplicationProtocol::NETBIOS_DGM => "NetBIOS-DGM",
            ApplicationProtocol::NETBIOS_SSN => "NetBIOS-SSN",
            ApplicationProtocol::KERBEROS => "Kerberos",
            ApplicationProtocol::LDAP => "LDAP",
            ApplicationProtocol::LDAPS => "LDAPS",
            ApplicationProtocol::SNMP => "SNMP",
            ApplicationProtocol::MQTT => "MQTT",
            ApplicationProtocol::MQTTS => "MQTTS",
            ApplicationProtocol::STUN => "STUN",
            ApplicationProtocol::DTLS => "DTLS",
            ApplicationProtocol::WS_DISCOVERY => "WS-Discovery",
            ApplicationProtocol::MYSQL => "MySQL",
            ApplicationProtocol::POSTGRES => "PostgreSQL",
            ApplicationProtocol::REDIS => "Redis",
            ApplicationProtocol::OTHER => "Other",
        };
        write!(f, "{}", s)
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
///
/// 修复 B1：之前 `pid` / `app_name` 也在 key 里，导致同一流在 PID 解析前后
/// 被拆成两条统计（"未识别" 和 "正确进程"），进程总包数被低估。现在 key
/// 只承载真正稳定的五元组身份；PID/进程名作为"软属性"存在
/// `StatsCollector::process_info` 旁路 map 中。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StatsKey {
    pub interface: String,
    // 规范化的 IP 对（小的在前）
    pub ip1: IpAddr,
    pub ip2: IpAddr,
    // 规范化的端口对
    pub port1: Option<u16>,
    pub port2: Option<u16>,
    pub protocol: Protocol,
    pub app_protocol: ApplicationProtocol,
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
    ) -> Self {
        // 规范化：确保 IP 对的顺序一致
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
        }
    }
}

/// 单条流对应的进程信息（PID + 进程名）
#[derive(Debug, Clone, Default)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub name: Option<String>,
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
    /// 如果是 DNS 响应包（UDP/TCP 53），这里携带解出的 A/AAAA 记录。
    /// 普通包是空 Vec（不分配）。
    pub dns_records: Vec<crate::dns::DnsRecord>,
    /// 如果是 TLS ClientHello（任意 TCP 端口都试），这里携带 SNI 主机名 + 对端 IP。
    /// 沿用 DnsRecord 结构 (name = SNI hostname, ip = 目的端 IP = 服务器)。
    pub sni_hostnames: Vec<crate::dns::DnsRecord>,
    /// 如果是 STUN 报文且含 SOFTWARE (0x8022) 属性，这里携带 SDK 名 + 发送端 IP。
    /// (典型场景: WebRTC 媒体流；name 可能是 "WeChat/8.0" / "Google ICE Lite" 等)
    pub stun_observations: Vec<crate::dns::DnsRecord>,
}
