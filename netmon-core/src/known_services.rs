//! 已知服务 IP/CIDR → 业务名称映射（方案 B 的"推断"数据源之一）。
//!
//! 这是一份手工挑选的"业务级"覆盖表，专门给 WebRTC / 实时通信流量做兜底
//! 标签：当 DNS / SNI / STUN-SOFTWARE 都给不出主机名时，按对端 IP 落在哪个
//! 已知厂商的 CIDR 段里来推断"这条流大概是什么业务"。
//!
//! 表故意保持简短：覆盖最常见的几家会议 / 通信服务，避免引入过时数据。
//! 上层用法应在显示时附加 "*(推断)" 后缀，让用户知道这是推断不是直接观察。
//!
//! 数据来源（截至 2025 年）：各厂商官网公布的网络白名单。覆盖不全是正常的。

use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::OnceLock;

/// 已知服务条目：(cidr_string, 业务名)
/// 字符串形式存储，启动时一次性 parse 到 Vec<(IpNet, &'static str)> 缓存。
const RAW_TABLE: &[(&str, &str)] = &[
    // Zoom（参考 Zoom Network Firewall settings; ranges may evolve）
    ("3.7.35.0/25", "Zoom"),
    ("3.21.137.128/25", "Zoom"),
    ("3.22.11.0/24", "Zoom"),
    ("3.23.93.0/24", "Zoom"),
    ("3.25.41.128/25", "Zoom"),
    ("3.80.20.128/25", "Zoom"),
    ("3.96.19.0/24", "Zoom"),
    ("3.101.32.128/25", "Zoom"),
    ("3.104.34.128/25", "Zoom"),
    ("3.120.121.0/25", "Zoom"),
    ("3.127.194.128/25", "Zoom"),
    ("3.208.72.0/25", "Zoom"),
    ("3.211.241.0/25", "Zoom"),
    ("3.235.69.0/25", "Zoom"),
    ("3.235.71.128/25", "Zoom"),
    ("4.34.125.128/25", "Zoom"),
    ("4.35.64.128/25", "Zoom"),
    ("18.254.23.128/25", "Zoom"),
    ("103.122.166.0/23", "Zoom"),
    ("130.211.0.0/22", "Zoom"),
    ("149.137.0.0/17", "Zoom"),
    ("170.114.0.0/16", "Zoom"),
    ("173.231.80.0/20", "Zoom"),
    ("206.247.0.0/16", "Zoom"),
    ("209.9.211.0/24", "Zoom"),
    ("213.19.144.0/24", "Zoom"),
    ("213.244.140.0/24", "Zoom"),

    // Microsoft Teams / Skype
    ("13.107.64.0/18", "Microsoft Teams"),
    ("52.112.0.0/14", "Microsoft Teams"),
    ("52.122.0.0/15", "Microsoft Teams"),

    // Cisco Webex
    ("23.89.0.0/16", "Cisco Webex"),
    ("62.109.192.0/19", "Cisco Webex"),
    ("64.68.96.0/19", "Cisco Webex"),
    ("66.114.160.0/20", "Cisco Webex"),
    ("66.163.32.0/19", "Cisco Webex"),
    ("114.29.192.0/19", "Cisco Webex"),
    ("150.253.128.0/17", "Cisco Webex"),
    ("170.72.0.0/16", "Cisco Webex"),
    ("170.133.128.0/18", "Cisco Webex"),
    ("173.39.224.0/19", "Cisco Webex"),
    ("173.243.0.0/20", "Cisco Webex"),
    ("207.182.160.0/19", "Cisco Webex"),
    ("210.4.192.0/20", "Cisco Webex"),

    // 腾讯（微信、QQ 通话、腾讯会议）粗段；可能与其它腾讯业务混杂
    ("58.247.0.0/16", "腾讯系"),
    ("103.7.28.0/22", "腾讯系"),
    ("119.28.0.0/16", "腾讯系"),
    ("119.29.0.0/16", "腾讯系"),
    ("121.51.0.0/16", "腾讯系"),
    ("162.62.0.0/16", "腾讯系"),
    ("203.205.128.0/17", "腾讯系"),

    // 阿里云通信（钉钉等）
    ("47.74.0.0/16", "阿里云系"),
    ("47.246.0.0/16", "阿里云系"),
    ("106.11.0.0/16", "阿里云系"),
    ("140.205.0.0/16", "阿里云系"),

    // Discord (mostly via Cloudflare; partial)
    ("162.159.128.0/18", "Discord/CloudflareEdge"),

    // Google Meet 媒体（部分；与 Google 其它服务共用）
    ("74.125.250.0/24", "Google Meet"),
    ("142.250.82.0/24", "Google Meet"),
    ("172.217.0.0/16", "Google Meet"),
];

struct Table(Vec<(IpNet, &'static str)>);

fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| {
        let v: Vec<(IpNet, &'static str)> = RAW_TABLE
            .iter()
            .filter_map(|(s, name)| s.parse::<IpNet>().ok().map(|n| (n, *name)))
            .collect();
        Table(v)
    })
}

/// 查询 IP 所属的已知服务名；未匹配返回 None。
/// O(N) 线性扫描；N ~ 80 条，每次查询 < 1µs，无需优化为 trie。
pub fn lookup_service(ip: IpAddr) -> Option<&'static str> {
    for (net, name) in &table().0 {
        if net.contains(&ip) {
            return Some(*name);
        }
    }
    None
}

/// 给调试 UI 用：返回所有已加载的条目数
pub fn entry_count() -> usize {
    table().0.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn loads_table() {
        // 至少加载到大部分条目（容许个别 CIDR 字符串解析失败）
        assert!(entry_count() > RAW_TABLE.len() * 9 / 10);
    }

    #[test]
    fn matches_zoom_range() {
        // 170.114.0.0/16 是 Zoom 段
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(170, 114, 18, 216));
        assert_eq!(lookup_service(ip), Some("Zoom"));
    }

    #[test]
    fn no_match_for_unknown_ip() {
        // 不在任何已知段
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(lookup_service(ip).is_none());
    }

    #[test]
    fn matches_teams() {
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(52, 113, 1, 1));
        assert_eq!(lookup_service(ip), Some("Microsoft Teams"));
    }
}
