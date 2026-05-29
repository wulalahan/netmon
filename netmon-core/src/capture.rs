use pnet::datalink::{self, Channel::Ethernet, NetworkInterface};
use pnet::packet::{
    arp::ArpPacket,
    ethernet::{EtherTypes, EthernetPacket},
    ip::IpNextHeaderProtocols,
    ipv4::Ipv4Packet,
    ipv6::Ipv6Packet,
    tcp::TcpPacket,
    udp::UdpPacket,
    icmp::IcmpPacket,
    icmpv6::Icmpv6Packet,
    Packet,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::models::*;
use crate::tls_reassembly::TlsReassembler;

/// 数据包捕获器
pub struct PacketCapturer {
    interfaces: Vec<NetworkInterface>,
    running: Arc<AtomicBool>,
    /// TLS ClientHello 跨段重组器，所有抓包线程共享
    tls_reasm: Arc<TlsReassembler>,
}

impl PacketCapturer {
    pub fn new() -> Result<Self, String> {
        let interfaces = datalink::interfaces();
        if interfaces.is_empty() {
            return Err("No network interfaces found".to_string());
        }

        Ok(Self {
            interfaces,
            running: Arc::new(AtomicBool::new(false)),
            tls_reasm: Arc::new(TlsReassembler::new()),
        })
    }

    /// 获取所有网络接口
    pub fn get_interfaces(&self) -> &[NetworkInterface] {
        &self.interfaces
    }

    /// 重新扫描系统网卡列表（用户点 "刷新网卡" 时调用）。
    /// 注意：刷新只更新内部 `interfaces`；正在跑的抓包线程不受影响，
    /// 但下一次 `start_capture_all` 会用新的列表。
    pub fn refresh_interfaces(&mut self) {
        self.interfaces = datalink::interfaces();
        log::info!("Interfaces refreshed: {:#?}", self.interfaces);
    }

    /// 开始捕获数据包
    pub fn start_capture<F>(
        &mut self,
        interface_name: &str,
        mut callback: F,
    ) -> Result<(), String>
    where
        F: FnMut(PacketInfo) + Send + 'static,
    {
        let interface = self
            .interfaces
            .iter()
            .find(|i| i.name == interface_name)
            .ok_or_else(|| format!("Interface '{}' not found", interface_name))?;

        let config = datalink::Config {
            read_timeout: Some(Duration::from_secs(1)),
            write_timeout: None,
            ..Default::default()
        };

        let channel_result = datalink::channel(interface, config);
        
        let (mut _tx, mut rx) = match channel_result {
            Ok(Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => return Err("Unhandled channel type".to_string()),
            Err(e) => {
                log::error!("Failed to create channel for {}: {}. Make sure you have Npcap/WinPcap installed on Windows.", interface_name, e);
                return Err(format!("Unable to create channel: {}", e));
            }
        };

        let interface_name = interface.name.clone();
        let interface_ips = interface.ips.clone();

        self.running.store(true, Ordering::SeqCst);
        let running = self.running.clone();
        let tls_reasm = self.tls_reasm.clone();

        thread::spawn(move || {
            while running.load(Ordering::SeqCst) {
                match rx.next() {
                    Ok(packet) => {
                        // 创建一个临时的NetworkInterface用于解析
                        let temp_interface = NetworkInterface {
                            name: interface_name.clone(),
                            description: String::new(),
                            ips: interface_ips.clone(),
                            mac: None,
                            index: 0,
                            flags: 0,
                        };

                        if let Some(packet_info) =
                            parse_packet(packet, &temp_interface, &tls_reasm)
                        {
                            callback(packet_info);
                        }
                    }
                    Err(e) => {
                        log::warn!("Packet receive error: {}", e);
                        continue;
                    }
                }
            }
        });

        Ok(())
    }

    /// 同时在所有"可用"网卡（含 IP 的接口）上抓包。
    /// 每张网卡一个独立线程，共享一个 `Arc` 包装的回调。
    /// 返回每张网卡的 (名字, 启动结果)，便于上层报告失败的接口。
    pub fn start_capture_all<F>(&mut self, callback: F) -> Vec<(String, Result<(), String>)>
    where
        F: Fn(PacketInfo) + Send + Sync + 'static,
    {
        let callback: Arc<dyn Fn(PacketInfo) + Send + Sync> = Arc::new(callback);
        self.running.store(true, Ordering::SeqCst);

        let candidates: Vec<NetworkInterface> = self
            .interfaces
            .iter()
            .filter(|i| !i.ips.is_empty())
            .cloned()
            .collect();

        let mut results = Vec::with_capacity(candidates.len());
        for iface in candidates {
            let name = iface.name.clone();
            let res = Self::spawn_capture_thread(
                iface,
                self.running.clone(),
                callback.clone(),
                self.tls_reasm.clone(),
            );
            if let Err(e) = &res {
                log::warn!("跳过网卡 {}: {}", name, e);
            }
            results.push((name, res));
        }

        results
    }

    /// 内部：为单张网卡打开 channel 并启动抓包线程
    fn spawn_capture_thread(
        interface: NetworkInterface,
        running: Arc<AtomicBool>,
        callback: Arc<dyn Fn(PacketInfo) + Send + Sync>,
        tls_reasm: Arc<TlsReassembler>,
    ) -> Result<(), String> {
        let config = datalink::Config {
            read_timeout: Some(Duration::from_secs(1)),
            write_timeout: None,
            ..Default::default()
        };

        let (mut _tx, mut rx) = match datalink::channel(&interface, config) {
            Ok(Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => return Err("不支持的 channel 类型".to_string()),
            Err(e) => return Err(format!("打开抓包通道失败: {}", e)),
        };

        let interface_name = interface.name.clone();
        let interface_ips = interface.ips.clone();

        thread::spawn(move || {
            // 为该网卡构造一次性的 NetworkInterface（避免每个包重建）
            let cached_iface = NetworkInterface {
                name: interface_name.clone(),
                description: String::new(),
                ips: interface_ips.clone(),
                mac: None,
                index: 0,
                flags: 0,
            };

            while running.load(Ordering::SeqCst) {
                match rx.next() {
                    Ok(packet) => {
                        if let Some(packet_info) =
                            parse_packet(packet, &cached_iface, &tls_reasm)
                        {
                            callback(packet_info);
                        }
                    }
                    Err(_) => continue,
                }
            }
        });

        Ok(())
    }

    /// 停止捕获
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

/// 解析数据包
fn parse_packet(
    packet: &[u8],
    interface: &NetworkInterface,
    tls_reasm: &TlsReassembler,
) -> Option<PacketInfo> {
    let ethernet_packet = EthernetPacket::new(packet)?;

    match ethernet_packet.get_ethertype() {
        EtherTypes::Arp => parse_arp(ethernet_packet.payload(), interface),
        EtherTypes::Ipv4 => parse_ipv4(ethernet_packet.payload(), interface, tls_reasm),
        EtherTypes::Ipv6 => parse_ipv6(ethernet_packet.payload(), interface, tls_reasm),
        _ => None,
    }
}

/// 解析ARP数据包
fn parse_arp(packet: &[u8], interface: &NetworkInterface) -> Option<PacketInfo> {
    let _arp_packet = ArpPacket::new(packet)?;
    
    // ARP没有IP地址，使用广播地址或零地址表示
    let flow_key = FlowKey {
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
        src_port: None,
        dst_port: None,
        protocol: Protocol::ARP,
        app_protocol: ApplicationProtocol::OTHER,
        interface: interface.name.clone(),
    };

    Some(PacketInfo {
        flow_key,
        size: packet.len(),
        is_incoming: false, // ARP通常是本地发出的
        timestamp: std::time::Instant::now(),
        dns_records: Vec::new(),
        sni_hostnames: Vec::new(),
        stun_observations: Vec::new(),
    })
}

/// 将单个端口 + L4 协议映射为应用层协议
///
/// 注意区分 TCP/UDP：例如 443/TCP = HTTPS，443/UDP = QUIC；
/// 53 在 TCP/UDP 上都是 DNS；88 在 TCP/UDP 上都是 Kerberos。
fn port_to_app_protocol(port: u16, l4: Protocol) -> ApplicationProtocol {
    use ApplicationProtocol::*;
    match (l4, port) {
        // HTTP 家族
        (Protocol::TCP, 80) => HTTP,
        (Protocol::TCP, 443) => HTTPS,
        (Protocol::UDP, 443) => QUIC, // HTTP/3 / GQUIC

        // DNS / 名字解析
        (Protocol::UDP, 53) | (Protocol::TCP, 53) => DNS,
        (Protocol::UDP, 5353) => MDNS,
        (Protocol::UDP, 5355) => LLMNR,
        (Protocol::UDP, 1900) => SSDP,
        (Protocol::UDP, 3702) => WS_DISCOVERY,

        // 时间 / DHCP
        (Protocol::UDP, 123) => NTP,
        (Protocol::UDP, 67) | (Protocol::UDP, 68) => DHCP,

        // 远程登录 / 文件
        (Protocol::TCP, 22) => SSH,
        (Protocol::TCP, 21) => FTP,
        (Protocol::TCP, 23) => TELNET,
        (Protocol::TCP, 3389) => RDP,
        (Protocol::TCP, 445) => SMB,

        // NetBIOS
        (Protocol::UDP, 137) => NETBIOS_NS,
        (Protocol::UDP, 138) => NETBIOS_DGM,
        (Protocol::TCP, 139) => NETBIOS_SSN,

        // 邮件
        (Protocol::TCP, 25) => SMTP,
        (Protocol::TCP, 465) => SMTPS,
        (Protocol::TCP, 587) => SUBMISSION,
        (Protocol::TCP, 143) => IMAP,
        (Protocol::TCP, 993) => IMAPS,
        (Protocol::TCP, 110) => POP3,
        (Protocol::TCP, 995) => POP3S,

        // AD / 目录
        (Protocol::TCP, 88) | (Protocol::UDP, 88) => KERBEROS,
        (Protocol::TCP, 389) => LDAP,
        (Protocol::TCP, 636) => LDAPS,

        // 监控 / 物联网
        (Protocol::UDP, 161) | (Protocol::UDP, 162) => SNMP,
        (Protocol::TCP, 1883) => MQTT,
        (Protocol::TCP, 8883) => MQTTS,

        // 实时通信
        (Protocol::UDP, 3478) => STUN,

        // 数据库
        (Protocol::TCP, 3306) => MYSQL,
        (Protocol::TCP, 5432) => POSTGRES,
        (Protocol::TCP, 6379) => REDIS,

        _ => OTHER,
    }
}

/// 根据端口号识别应用层协议
///
/// 修复：之前仅取一个端口比对会在反方向把同一会话误判成 OTHER。
/// 现在同时检查双向两个端口，任一匹配到已知服务即返回该应用协议。
fn identify_application_protocol(
    src_port: Option<u16>,
    dst_port: Option<u16>,
    protocol: Protocol,
) -> ApplicationProtocol {
    if protocol != Protocol::TCP && protocol != Protocol::UDP {
        return ApplicationProtocol::OTHER;
    }

    for port_opt in [src_port, dst_port].iter() {
        if let Some(port) = port_opt {
            let proto = port_to_app_protocol(*port, protocol);
            if proto != ApplicationProtocol::OTHER {
                return proto;
            }
        }
    }
    ApplicationProtocol::OTHER
}

/// 解析IPv4数据包
fn parse_ipv4(
    packet: &[u8],
    interface: &NetworkInterface,
    tls_reasm: &TlsReassembler,
) -> Option<PacketInfo> {
    let ipv4_packet = Ipv4Packet::new(packet)?;
    let src_ip = ipv4_packet.get_source();
    let dst_ip = ipv4_packet.get_destination();
    let protocol = ipv4_packet.get_next_level_protocol();

    let mut dns_records: Vec<crate::dns::DnsRecord> = Vec::new();
    let mut sni_hostnames: Vec<crate::dns::DnsRecord> = Vec::new();
    let mut stun_observations: Vec<crate::dns::DnsRecord> = Vec::new();
    // UDP 分支用内容指纹识别出 STUN / DTLS 时，覆盖端口推断结果
    let mut content_app_override: Option<ApplicationProtocol> = None;

    let (src_port, dst_port, proto_type) = match protocol {
        IpNextHeaderProtocols::Tcp => {
            let tcp_packet = TcpPacket::new(ipv4_packet.payload())?;
            let sp = tcp_packet.get_source();
            let dp = tcp_packet.get_destination();
            let tcp_payload = tcp_packet.payload();
            if sp == 53 || dp == 53 {
                dns_records = crate::dns::parse_tcp_stream(tcp_payload);
            }
            let key = (
                std::net::IpAddr::V4(src_ip),
                sp,
                std::net::IpAddr::V4(dst_ip),
                dp,
            );
            if let Some(host) = tls_reasm.feed(key, tcp_payload) {
                sni_hostnames.push(crate::dns::DnsRecord {
                    name: host,
                    ip: std::net::IpAddr::V4(dst_ip),
                });
            }
            (Some(sp), Some(dp), Protocol::TCP)
        }
        IpNextHeaderProtocols::Udp => {
            let udp_packet = UdpPacket::new(ipv4_packet.payload())?;
            let sp = udp_packet.get_source();
            let dp = udp_packet.get_destination();
            let udp_payload = udp_packet.payload();

            if sp == 53 || dp == 53 {
                dns_records = crate::dns::parse_response(udp_payload);
            }

            // 方案 A：按内容指纹识别 STUN / DTLS (WebRTC 常用，端口随机)
            if crate::stun::is_stun(udp_payload) {
                content_app_override = Some(ApplicationProtocol::STUN);
                // 方案 B：抽取 SOFTWARE 属性，标到 SDK/应用名上
                // SOFTWARE 描述发送方 → src_ip 是要被标记的 endpoint
                if let Some(sw) = crate::stun::parse_stun_software(udp_payload) {
                    stun_observations.push(crate::dns::DnsRecord {
                        name: sw,
                        ip: std::net::IpAddr::V4(src_ip),
                    });
                }
            } else if crate::stun::is_dtls(udp_payload) {
                content_app_override = Some(ApplicationProtocol::DTLS);
            }

            (Some(sp), Some(dp), Protocol::UDP)
        }
        IpNextHeaderProtocols::Icmp => {
            let _icmp_packet = IcmpPacket::new(ipv4_packet.payload())?;
            (None, None, Protocol::ICMP)
        }
        _ => (None, None, Protocol::Other(protocol.0)),
    };

    // 应用协议判断：先按端口，OTHER 时再用 UDP 内容指纹兜底
    let mut app_protocol = identify_application_protocol(src_port, dst_port, proto_type);
    if app_protocol == ApplicationProtocol::OTHER {
        if let Some(p) = content_app_override {
            app_protocol = p;
        }
    }

    let flow_key = FlowKey {
        src_ip: src_ip.into(),
        dst_ip: dst_ip.into(),
        src_port,
        dst_port,
        protocol: proto_type,
        app_protocol,
        interface: interface.name.clone(),
    };

    let is_incoming = !interface.ips.iter().any(|ip| ip.ip() == src_ip);

    Some(PacketInfo {
        flow_key,
        size: packet.len(),
        is_incoming,
        timestamp: std::time::Instant::now(),
        dns_records,
        sni_hostnames,
        stun_observations,
    })
}

/// 解析IPv6数据包
fn parse_ipv6(
    packet: &[u8],
    interface: &NetworkInterface,
    tls_reasm: &TlsReassembler,
) -> Option<PacketInfo> {
    let ipv6_packet = Ipv6Packet::new(packet)?;
    let src_ip = ipv6_packet.get_source();
    let dst_ip = ipv6_packet.get_destination();
    let next_header = ipv6_packet.get_next_header();

    let mut dns_records: Vec<crate::dns::DnsRecord> = Vec::new();
    let mut sni_hostnames: Vec<crate::dns::DnsRecord> = Vec::new();
    let mut stun_observations: Vec<crate::dns::DnsRecord> = Vec::new();
    let mut content_app_override: Option<ApplicationProtocol> = None;

    let (src_port, dst_port, proto_type) = match next_header {
        IpNextHeaderProtocols::Tcp => {
            let tcp_packet = TcpPacket::new(ipv6_packet.payload())?;
            let sp = tcp_packet.get_source();
            let dp = tcp_packet.get_destination();
            let tcp_payload = tcp_packet.payload();
            if sp == 53 || dp == 53 {
                dns_records = crate::dns::parse_tcp_stream(tcp_payload);
            }
            let key = (
                std::net::IpAddr::V6(src_ip),
                sp,
                std::net::IpAddr::V6(dst_ip),
                dp,
            );
            if let Some(host) = tls_reasm.feed(key, tcp_payload) {
                sni_hostnames.push(crate::dns::DnsRecord {
                    name: host,
                    ip: std::net::IpAddr::V6(dst_ip),
                });
            }
            (Some(sp), Some(dp), Protocol::TCP)
        }
        IpNextHeaderProtocols::Udp => {
            let udp_packet = UdpPacket::new(ipv6_packet.payload())?;
            let sp = udp_packet.get_source();
            let dp = udp_packet.get_destination();
            let udp_payload = udp_packet.payload();
            if sp == 53 || dp == 53 {
                dns_records = crate::dns::parse_response(udp_payload);
            }
            // STUN / DTLS 内容指纹（同 IPv4 分支）
            if crate::stun::is_stun(udp_payload) {
                content_app_override = Some(ApplicationProtocol::STUN);
                if let Some(sw) = crate::stun::parse_stun_software(udp_payload) {
                    stun_observations.push(crate::dns::DnsRecord {
                        name: sw,
                        ip: std::net::IpAddr::V6(src_ip),
                    });
                }
            } else if crate::stun::is_dtls(udp_payload) {
                content_app_override = Some(ApplicationProtocol::DTLS);
            }
            (Some(sp), Some(dp), Protocol::UDP)
        }
        IpNextHeaderProtocols::Icmpv6 => {
            let _icmpv6_packet = Icmpv6Packet::new(ipv6_packet.payload())?;
            (None, None, Protocol::ICMPv6)
        }
        _ => (None, None, Protocol::Other(next_header.0)),
    };

    let mut app_protocol = identify_application_protocol(src_port, dst_port, proto_type);
    if app_protocol == ApplicationProtocol::OTHER {
        if let Some(p) = content_app_override {
            app_protocol = p;
        }
    }

    let flow_key = FlowKey {
        src_ip: src_ip.into(),
        dst_ip: dst_ip.into(),
        src_port,
        dst_port,
        protocol: proto_type,
        app_protocol,
        interface: interface.name.clone(),
    };

    let is_incoming = !interface.ips.iter().any(|ip| match ip.ip() {
        std::net::IpAddr::V4(_) => false,
        std::net::IpAddr::V6(local_ip) => local_ip == src_ip,
    });

    Some(PacketInfo {
        flow_key,
        size: packet.len(),
        is_incoming,
        timestamp: std::time::Instant::now(),
        dns_records,
        sni_hostnames,
        stun_observations,
    })
}
