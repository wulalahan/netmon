//! 数据包解析 —— 后端无关。
//!
//! 输入：一帧以太网（pnet 后端）或一个 IP 包（未来的 WinDivert 后端）。
//! 输出：`PacketInfo` 流水线下游统计/UI 共用的归一化模型。
//!
//! 为什么放在独立模块：
//!   - pnet 给的是 L2 以太网帧 → 进 `parse_eth_frame`
//!   - WinDivert 给的是 L3 IP 包 → 直接进 `parse_ipv4 / parse_ipv6`
//!   两条路共享 IP 层及以上的解析与协议识别。

use pnet::datalink::NetworkInterface;
use pnet::packet::{
    arp::ArpPacket,
    ethernet::{EtherTypes, EthernetPacket},
    icmp::IcmpPacket,
    icmpv6::Icmpv6Packet,
    ip::IpNextHeaderProtocols,
    ipv4::Ipv4Packet,
    ipv6::Ipv6Packet,
    tcp::TcpPacket,
    udp::UdpPacket,
    Packet,
};

use crate::models::*;
use crate::tls_reassembly::TlsReassembler;

/// pnet 后端入口：拿一帧以太网，吐 PacketInfo
pub(super) fn parse_eth_frame(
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

fn parse_arp(packet: &[u8], interface: &NetworkInterface) -> Option<PacketInfo> {
    let _arp_packet = ArpPacket::new(packet)?;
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
        is_incoming: false,
        timestamp: std::time::Instant::now(),
        dns_records: Vec::new(),
        sni_hostnames: Vec::new(),
        stun_observations: Vec::new(),
    })
}

/// 把单个端口 + L4 协议映射为应用层协议。
///
/// 注意区分 TCP/UDP：例如 443/TCP=HTTPS，443/UDP=QUIC；
/// 53 在 TCP/UDP 都是 DNS；88 在 TCP/UDP 都是 Kerberos。
fn port_to_app_protocol(port: u16, l4: Protocol) -> ApplicationProtocol {
    use ApplicationProtocol::*;
    match (l4, port) {
        // HTTP 家族
        (Protocol::TCP, 80) => HTTP,
        (Protocol::TCP, 443) => HTTPS,
        (Protocol::UDP, 443) => QUIC,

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

/// 同时检查双向两个端口；任一命中即返回。
/// 修复：之前仅取一个端口会在反方向把同一会话误判成 OTHER。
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

/// L3 入口：IPv4。WinDivert 后端未来会直接调这个，跳过以太网层。
pub(super) fn parse_ipv4(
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

            // 按内容指纹识别 STUN / DTLS (WebRTC 常用，端口随机)
            if crate::stun::is_stun(udp_payload) {
                content_app_override = Some(ApplicationProtocol::STUN);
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

/// L3 入口：IPv6
pub(super) fn parse_ipv6(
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
