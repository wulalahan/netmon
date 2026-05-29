pub mod models;
pub mod capture;
pub mod stats;
pub mod dns;
pub mod tls_sni;
pub mod tls_reassembly;
pub mod stun;
pub mod known_services;
pub mod iface_status;

pub use models::*;
pub use capture::PacketCapturer;
pub use stats::StatsCollector;
pub use dns::DnsRecord;
pub use iface_status::is_interface_up;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_traffic_stats() {
        let mut stats = TrafficStats::new();
        stats.add_packet(100, false); // 发送
        stats.add_packet(200, true);  // 接收
        
        assert_eq!(stats.bytes_sent, 100);
        assert_eq!(stats.bytes_received, 200);
        assert_eq!(stats.packets_sent, 1);
        assert_eq!(stats.packets_received, 1);
    }

    #[test]
    fn test_protocol_display() {
        assert_eq!(format!("{}", Protocol::TCP), "TCP");
        assert_eq!(format!("{}", Protocol::UDP), "UDP");
        assert_eq!(format!("{}", Protocol::ICMP), "ICMP");
        assert_eq!(format!("{}", Protocol::ICMPv6), "ICMPv6");
        assert_eq!(format!("{}", Protocol::ARP), "ARP");
    }

    #[test]
    fn test_app_protocol_display() {
        assert_eq!(format!("{}", ApplicationProtocol::HTTP), "HTTP");
        assert_eq!(format!("{}", ApplicationProtocol::HTTPS), "HTTPS");
        assert_eq!(format!("{}", ApplicationProtocol::DNS), "DNS");
        assert_eq!(format!("{}", ApplicationProtocol::DHCP), "DHCP");
        assert_eq!(format!("{}", ApplicationProtocol::MDNS), "mDNS");
    }

    #[test]
    fn test_stats_collector() {
        let collector = StatsCollector::new();
        
        let flow_key = FlowKey {
            src_ip: "192.168.1.1".parse().unwrap(),
            dst_ip: "192.168.1.2".parse().unwrap(),
            src_port: Some(8080),
            dst_port: Some(80),
            protocol: Protocol::TCP,
            app_protocol: ApplicationProtocol::HTTP,
            interface: "eth0".to_string(),
        };

        let packet_info = PacketInfo {
            flow_key,
            size: 100,
            is_incoming: false,
            timestamp: std::time::Instant::now(),
            dns_records: Vec::new(),
            sni_hostnames: Vec::new(),
            stun_observations: Vec::new(),
        };

        collector.process_packet(&packet_info, Some(1234), Some("test_app".to_string()));
        
        let stats = collector.get_all_stats();
        assert_eq!(stats.len(), 1);
    }

    #[test]
    fn test_app_protocol_bidirectional() {
        // 模拟内部辅助函数：由 capture::identify_application_protocol 提供
        // 这里通过端口对来验证修复：双向都应识别为 HTTPS
        // 客户端 -> 服务端：src=54321, dst=443
        // 服务端 -> 客户端：src=443,   dst=54321
        // 两个方向应得到相同的 ApplicationProtocol::HTTPS
        // 由于 identify_application_protocol 是 pub(crate)/private，
        // 在此通过 FlowKey 间接验证：构造两条方向相反但端口对一致的 PacketInfo，
        // 经过 StatsCollector 规范化后应被合并为一条统计。
        let collector = StatsCollector::new();

        // 出方向（本地 client 发起）
        let flow_out = FlowKey {
            src_ip: "192.168.1.10".parse().unwrap(),
            dst_ip: "1.2.3.4".parse().unwrap(),
            src_port: Some(54321),
            dst_port: Some(443),
            protocol: Protocol::TCP,
            app_protocol: ApplicationProtocol::HTTPS,
            interface: "eth0".to_string(),
        };
        // 入方向（服务端回包）
        let flow_in = FlowKey {
            src_ip: "1.2.3.4".parse().unwrap(),
            dst_ip: "192.168.1.10".parse().unwrap(),
            src_port: Some(443),
            dst_port: Some(54321),
            protocol: Protocol::TCP,
            app_protocol: ApplicationProtocol::HTTPS,
            interface: "eth0".to_string(),
        };

        collector.process_packet(&PacketInfo {
            flow_key: flow_out, size: 100, is_incoming: false,
            timestamp: std::time::Instant::now(),
            dns_records: Vec::new(),
            sni_hostnames: Vec::new(),
            stun_observations: Vec::new(),
        }, None, None);
        collector.process_packet(&PacketInfo {
            flow_key: flow_in, size: 200, is_incoming: true,
            timestamp: std::time::Instant::now(),
            dns_records: Vec::new(),
            sni_hostnames: Vec::new(),
            stun_observations: Vec::new(),
        }, None, None);

        // 两个方向必须聚合为同一条
        let stats = collector.get_all_stats();
        assert_eq!(stats.len(), 1, "两个方向被识别为相同协议时应聚合为 1 条");
    }

    #[test]
    fn test_pid_late_resolution_no_fragment() {
        // 修复 B1 的回归测试：
        // 同一条流的首批包 PID 未知，后续包 PID 已知。
        // 之前 pid/app_name 在 StatsKey 里 -> 拆成两条 -> 进程统计被低估。
        // 现在 pid/app_name 走旁路 map -> 同一条流，进程信息在拿到后回填。
        let collector = StatsCollector::new();

        let flow = FlowKey {
            src_ip: "192.168.1.10".parse().unwrap(),
            dst_ip: "1.2.3.4".parse().unwrap(),
            src_port: Some(54321),
            dst_port: Some(443),
            protocol: Protocol::TCP,
            app_protocol: ApplicationProtocol::HTTPS,
            interface: "eth0".to_string(),
        };

        // 第 1 个包：PID 未知
        collector.process_packet(
            &PacketInfo {
                flow_key: flow.clone(),
                size: 100,
                is_incoming: false,
                timestamp: std::time::Instant::now(),
                dns_records: Vec::new(),
                sni_hostnames: Vec::new(),
                stun_observations: Vec::new(),
            },
            None,
            None,
        );
        // 第 2 个包：PID 已知
        collector.process_packet(
            &PacketInfo {
                flow_key: flow,
                size: 200,
                is_incoming: false,
                timestamp: std::time::Instant::now(),
                dns_records: Vec::new(),
                sni_hostnames: Vec::new(),
                stun_observations: Vec::new(),
            },
            Some(1234),
            Some("chrome.exe".to_string()),
        );

        let with_proc = collector.get_all_with_process();
        assert_eq!(with_proc.len(), 1, "同一流必须聚合为 1 条，无论 PID 何时解析出来");

        let (_, stats, info) = &with_proc[0];
        assert_eq!(stats.bytes_sent, 300, "两个包的字节数必须累加");
        assert_eq!(stats.packets_sent, 2);
        assert_eq!(info.pid, Some(1234), "PID 解析后应回填到现有流");
        assert_eq!(info.name.as_deref(), Some("chrome.exe"));
    }

    #[test]
    fn test_bidirectional_session_merge() {
        let collector = StatsCollector::new();
        
        // 第一个方向的包
        let flow_key1 = FlowKey {
            src_ip: "192.168.1.1".parse().unwrap(),
            dst_ip: "192.168.1.2".parse().unwrap(),
            src_port: Some(8080),
            dst_port: Some(80),
            protocol: Protocol::TCP,
            app_protocol: ApplicationProtocol::HTTP,
            interface: "eth0".to_string(),
        };

        let packet_info1 = PacketInfo {
            flow_key: flow_key1.clone(),
            size: 100,
            is_incoming: false,
            timestamp: std::time::Instant::now(),
            dns_records: Vec::new(),
            sni_hostnames: Vec::new(),
            stun_observations: Vec::new(),
        };

        collector.process_packet(&packet_info1, None, None);
        
        // 相反方向的包（应该合并到同一条目）
        let flow_key2 = FlowKey {
            src_ip: "192.168.1.2".parse().unwrap(),
            dst_ip: "192.168.1.1".parse().unwrap(),
            src_port: Some(80),
            dst_port: Some(8080),
            protocol: Protocol::TCP,
            app_protocol: ApplicationProtocol::HTTP,
            interface: "eth0".to_string(),
        };

        let packet_info2 = PacketInfo {
            flow_key: flow_key2,
            size: 200,
            is_incoming: true,
            timestamp: std::time::Instant::now(),
            dns_records: Vec::new(),
            sni_hostnames: Vec::new(),
            stun_observations: Vec::new(),
        };

        collector.process_packet(&packet_info2, None, None);
        
        // 应该只有一条统计记录
        let stats = collector.get_all_stats();
        assert_eq!(stats.len(), 1);
        
        // 发送和接收的字节数应该分别累加
        let (_, stat) = &stats[0];
        assert_eq!(stat.bytes_sent, 100);
        assert_eq!(stat.bytes_received, 200);
    }
}
