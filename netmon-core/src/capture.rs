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

/// 数据包捕获器
pub struct PacketCapturer {
    interfaces: Vec<NetworkInterface>,
    running: Arc<AtomicBool>,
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
                        
                        if let Some(packet_info) = parse_packet(packet, &temp_interface) {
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
            let res = Self::spawn_capture_thread(iface, self.running.clone(), callback.clone());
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
                        if let Some(packet_info) = parse_packet(packet, &cached_iface) {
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
fn parse_packet(packet: &[u8], interface: &NetworkInterface) -> Option<PacketInfo> {
    let ethernet_packet = EthernetPacket::new(packet)?;
    
    match ethernet_packet.get_ethertype() {
        EtherTypes::Arp => {
            parse_arp(ethernet_packet.payload(), interface)
        }
        EtherTypes::Ipv4 => {
            parse_ipv4(ethernet_packet.payload(), interface)
        }
        EtherTypes::Ipv6 => {
            parse_ipv6(ethernet_packet.payload(), interface)
        }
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
    })
}

/// 将单个端口映射为应用层协议
fn port_to_app_protocol(port: u16) -> ApplicationProtocol {
    match port {
        80 => ApplicationProtocol::HTTP,
        443 => ApplicationProtocol::HTTPS,
        53 => ApplicationProtocol::DNS,
        67 | 68 => ApplicationProtocol::DHCP,
        5353 => ApplicationProtocol::MDNS,
        22 => ApplicationProtocol::SSH,
        21 => ApplicationProtocol::FTP,
        25 => ApplicationProtocol::SMTP,
        143 => ApplicationProtocol::IMAP,
        110 => ApplicationProtocol::POP3,
        23 => ApplicationProtocol::TELNET,
        3389 => ApplicationProtocol::RDP,
        _ => ApplicationProtocol::OTHER,
    }
}

/// 根据端口号识别应用层协议
///
/// 修复：之前仅取 src_port（or dst_port）一个端口比对，
/// 在 "客户端 -> 服务器" 方向上服务端口位于 dst_port，
/// 在 "服务器 -> 客户端" 方向上服务端口位于 src_port，
/// 因而会出现一个方向被识别成 OTHER 的误判，导致同一会话被拆成多条统计。
/// 现在同时检查双向两个端口，任一匹配到已知服务即返回该应用协议。
fn identify_application_protocol(src_port: Option<u16>, dst_port: Option<u16>, protocol: Protocol) -> ApplicationProtocol {
    if protocol != Protocol::TCP && protocol != Protocol::UDP {
        return ApplicationProtocol::OTHER;
    }

    // 同时考虑两个端口；优先返回已识别的协议
    let candidates = [src_port, dst_port];
    for port_opt in candidates.iter() {
        if let Some(port) = port_opt {
            let proto = port_to_app_protocol(*port);
            if proto != ApplicationProtocol::OTHER {
                return proto;
            }
        }
    }
    ApplicationProtocol::OTHER
}

/// 解析IPv4数据包
fn parse_ipv4(packet: &[u8], interface: &NetworkInterface) -> Option<PacketInfo> {
    let ipv4_packet = Ipv4Packet::new(packet)?;
    let src_ip = ipv4_packet.get_source();
    let dst_ip = ipv4_packet.get_destination();
    let protocol = ipv4_packet.get_next_level_protocol();

    let (src_port, dst_port, proto_type) = match protocol {
        IpNextHeaderProtocols::Tcp => {
            // 修复 B2：之前 TcpPacket::new 被调用两次并对每个包打两行 info 日志
            let tcp_packet = TcpPacket::new(ipv4_packet.payload())?;
            (
                Some(tcp_packet.get_source()),
                Some(tcp_packet.get_destination()),
                Protocol::TCP,
            )
        }
        IpNextHeaderProtocols::Udp => {
            let udp_packet = UdpPacket::new(ipv4_packet.payload())?;
            (
                Some(udp_packet.get_source()),
                Some(udp_packet.get_destination()),
                Protocol::UDP,
            )
        }
        IpNextHeaderProtocols::Icmp => {
            // 修复 B3：所有 ICMP 类型都归为 Protocol::ICMP，
            // 之前只有 EchoReply 才识别为 ICMP，EchoRequest 被错判为 Other(1)
            let _icmp_packet = IcmpPacket::new(ipv4_packet.payload())?;
            (None, None, Protocol::ICMP)
        }
        _ => (None, None, Protocol::Other(protocol.0)),
    };

    let app_protocol = identify_application_protocol(src_port, dst_port, proto_type);

    let flow_key = FlowKey {
        src_ip: src_ip.into(),
        dst_ip: dst_ip.into(),
        src_port,
        dst_port,
        protocol: proto_type,
        app_protocol,
        interface: interface.name.clone(),
    };

    // 判断是入站还是出站
    let is_incoming = !interface.ips.iter().any(|ip| ip.ip() == src_ip);

    Some(PacketInfo {
        flow_key,
        size: packet.len(),
        is_incoming,
        timestamp: std::time::Instant::now(),
    })
}

/// 解析IPv6数据包
fn parse_ipv6(packet: &[u8], interface: &NetworkInterface) -> Option<PacketInfo> {
    let ipv6_packet = Ipv6Packet::new(packet)?;
    let src_ip = ipv6_packet.get_source();
    let dst_ip = ipv6_packet.get_destination();
    let next_header = ipv6_packet.get_next_header();
    
    let (src_port, dst_port, proto_type) = match next_header {
        IpNextHeaderProtocols::Tcp => {
            let tcp_packet = TcpPacket::new(ipv6_packet.payload())?;
            (
                Some(tcp_packet.get_source()),
                Some(tcp_packet.get_destination()),
                Protocol::TCP,
            )
        }
        IpNextHeaderProtocols::Udp => {
            let udp_packet = UdpPacket::new(ipv6_packet.payload())?;
            (
                Some(udp_packet.get_source()),
                Some(udp_packet.get_destination()),
                Protocol::UDP,
            )
        }
        IpNextHeaderProtocols::Icmpv6 => {
            // 修复 B3：所有 ICMPv6 类型都归为 Protocol::ICMPv6
            let _icmpv6_packet = Icmpv6Packet::new(ipv6_packet.payload())?;
            (None, None, Protocol::ICMPv6)
        }
        _ => {
            (None, None, Protocol::Other(next_header.0))
        }
    };

    let app_protocol = identify_application_protocol(src_port, dst_port, proto_type);

    let flow_key = FlowKey {
        src_ip: src_ip.into(),
        dst_ip: dst_ip.into(),
        src_port,
        dst_port,
        protocol: proto_type,
        app_protocol,
        interface: interface.name.clone(),
    };

    // 简化判断：如果源IP不是本地接口IP，则为入站
    let is_incoming = !interface.ips.iter().any(|ip| {
        match ip.ip() {
            std::net::IpAddr::V4(_) => false, // IPv4不会出现在IPv6包中
            std::net::IpAddr::V6(local_ip) => local_ip == src_ip,
        }
    });

    Some(PacketInfo {
        flow_key,
        size: packet.len(),
        is_incoming,
        timestamp: std::time::Instant::now(),
    })
}
