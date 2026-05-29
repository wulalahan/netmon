//! 网卡诊断：分别从 **pnet** 和 **Win32 IP Helper** 两个角度列出全部接口。
//!
//! 典型用法：在 A 机能看到的 USB 网卡 B 机看不到时，把两边输出对比一下，
//! 能快速判断是 OS / 驱动问题，还是 pnet 的过滤逻辑过滤了。
//!
//! pnet 默认调 `GetAdaptersAddresses`，**不**传 `GAA_FLAG_INCLUDE_ALL_INTERFACES`，
//! 所以 OperStatus 异常 / IPv4+IPv6 都未绑 的接口会被它跳过。本模块在 Win32
//! 路径上**强制** `GAA_FLAG_INCLUDE_ALL_INTERFACES`，把"看得到但 pnet 用不了"
//! 的接口也列出来。

use std::fmt::Write as _;

/// 生成完整诊断报告（含 pnet 和 Win32 两路；非 Windows 仅 pnet）
pub fn full_diagnostic_text() -> String {
    let mut s = String::new();
    let _ = writeln!(s, "=== NetMon 网卡诊断报告 ===");
    let _ = writeln!(s, "OS: {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    let _ = writeln!(s);

    let _ = writeln!(s, "▶ pnet::datalink::interfaces()");
    let _ = writeln!(
        s,
        "  (这是 NetMon 实际使用的列表；只有这里出现的接口才能 \"开始抓包\")"
    );
    s.push_str(&pnet_interfaces_text());

    #[cfg(windows)]
    {
        s.push('\n');
        let _ = writeln!(s, "▶ Win32 GetAdaptersAddresses (强制 GAA_FLAG_INCLUDE_ALL_INTERFACES)");
        let _ = writeln!(
            s,
            "  (这里出现但上面 pnet 没出现 = pnet 把它过滤掉了；常见原因：OperStatus 不是 Up、未绑 IP)"
        );
        s.push_str(&win32_adapters_text());
    }

    #[cfg(not(windows))]
    {
        let _ = writeln!(s, "\n(非 Windows 平台，跳过 Win32 IP Helper 对照)");
    }

    s.push('\n');
    let _ = writeln!(s, "▶ 怎么读这份报告");
    let _ = writeln!(
        s,
        "  1) 在 A B 两台机器上分别点 🔧 诊断网卡 → 📋 复制全部 → 贴到一起对比；"
    );
    let _ = writeln!(
        s,
        "  2) 找到 B 机缺失的接口，看 Win32 段里那张接口的 OperStatus / IfType；"
    );
    let _ = writeln!(
        s,
        "  3) OperStatus=Down/NotPresent → 驱动/启用状态问题；OperStatus=Up 但 ips 是空 → 协议绑定问题；"
    );
    let _ = writeln!(s, "  4) Win32 段也没有 → OS 根本不认这张卡，去设备管理器看黄叹号。");

    s
}

fn pnet_interfaces_text() -> String {
    let mut s = String::new();
    let ifaces = pnet::datalink::interfaces();
    let _ = writeln!(s, "  总计 {} 张", ifaces.len());
    for (i, iface) in ifaces.iter().enumerate() {
        let _ = writeln!(s, "  ---- [{}] ----", i);
        let _ = writeln!(s, "    name        = {:?}", iface.name);
        let _ = writeln!(s, "    description = {:?}", iface.description);
        let _ = writeln!(
            s,
            "    index = {}    flags = 0x{:08x}",
            iface.index, iface.flags
        );
        let _ = writeln!(s, "    mac         = {:?}", iface.mac);
        let _ = writeln!(s, "    ips ({})    = {:?}", iface.ips.len(), iface.ips);
        let _ = writeln!(
            s,
            "    is_up={} loopback={} broadcast={} multicast={}",
            iface.is_up(),
            iface.is_loopback(),
            iface.is_broadcast(),
            iface.is_multicast()
        );
    }
    s
}

// ============================================================================
//                          Windows 路径
// ============================================================================

#[cfg(windows)]
fn win32_adapters_text() -> String {
    // 全部 unsafe 集中在一个函数里
    unsafe { win32_adapters_text_unsafe() }
}

#[cfg(windows)]
unsafe fn win32_adapters_text_unsafe() -> String {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

    let mut s = String::new();

    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES | GAA_FLAG_INCLUDE_PREFIX;

    // 第一次：拿 buffer 大小
    let mut size: u32 = 0;
    let _ = GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, None, &mut size);
    if size == 0 {
        let _ = writeln!(s, "  (GetAdaptersAddresses 返回 size=0)");
        return s;
    }

    // 第二次：拿数据
    let mut buf: Vec<u8> = vec![0; size as usize];
    let head_ptr = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
    let ret = GetAdaptersAddresses(
        AF_UNSPEC.0 as u32,
        flags,
        None,
        Some(head_ptr),
        &mut size,
    );
    if ret != 0 {
        let _ = writeln!(s, "  GetAdaptersAddresses 失败 (Win32 error = {})", ret);
        return s;
    }

    let mut count = 0usize;
    let mut cur = head_ptr;
    while !cur.is_null() {
        let a = &*cur;

        let name = read_pcstr(a.AdapterName.0 as *const u8);
        let desc = read_pwstr(a.Description.0);
        let friendly = read_pwstr(a.FriendlyName.0);
        let mac = mac_string(&a.PhysicalAddress, a.PhysicalAddressLength as usize);

        let _ = writeln!(s, "  ---- [{}] ----", count);
        let _ = writeln!(s, "    adapter_name  = {:?}", name);
        let _ = writeln!(s, "    description   = {:?}", desc);
        let _ = writeln!(s, "    friendly_name = {:?}", friendly);
        // IfIndex 在匿名 union 里 (与 Length 共用 union 索引位置)
        let if_index = a.Anonymous1.Anonymous.IfIndex;
        let _ = writeln!(
            s,
            "    if_index = {}    ipv6_if_index = {}",
            if_index, a.Ipv6IfIndex
        );
        let _ = writeln!(
            s,
            "    if_type      = {} ({})",
            a.IfType,
            if_type_name(a.IfType)
        );
        // OperStatus 是 i32 (IF_OPER_STATUS = enum 包装)
        let oper = a.OperStatus.0;
        let _ = writeln!(
            s,
            "    oper_status  = {} ({})",
            oper,
            oper_status_name(oper)
        );
        let _ = writeln!(s, "    mtu          = {}", a.Mtu);
        let _ = writeln!(s, "    mac          = {}", mac);

        // 遍历 unicast 地址链表
        let mut ips: Vec<String> = Vec::new();
        let mut uc = a.FirstUnicastAddress;
        while !uc.is_null() {
            let ua = &*uc;
            let sa_ptr = ua.Address.lpSockaddr;
            if !sa_ptr.is_null() {
                let family = (*sa_ptr).sa_family;
                if family == AF_INET {
                    let v4 = &*(sa_ptr as *const SOCKADDR_IN);
                    // S_addr 是网络序的 u32
                    let raw = u32::from_be(v4.sin_addr.S_un.S_addr);
                    ips.push(Ipv4Addr::from(raw).to_string());
                } else if family == AF_INET6 {
                    let v6 = &*(sa_ptr as *const SOCKADDR_IN6);
                    let bytes: [u8; 16] = v6.sin6_addr.u.Byte;
                    ips.push(Ipv6Addr::from(bytes).to_string());
                }
            }
            uc = ua.Next;
        }
        let _ = writeln!(s, "    ips ({})      = {:?}", ips.len(), ips);

        count += 1;
        cur = a.Next;
    }

    let _ = writeln!(s, "  共 {} 张", count);
    s
}

/// 读 ASCII NUL 结尾字符串
#[cfg(windows)]
unsafe fn read_pcstr(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
        if len > 1024 {
            break;
        }
    }
    let slice = std::slice::from_raw_parts(p, len);
    String::from_utf8_lossy(slice).to_string()
}

/// 读 UTF-16 NUL 结尾宽字符串
#[cfg(windows)]
unsafe fn read_pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
        if len > 1024 {
            break;
        }
    }
    let slice = std::slice::from_raw_parts(p, len);
    String::from_utf16_lossy(slice)
}

/// MAC 数组 → "AA:BB:CC:DD:EE:FF"
#[cfg(windows)]
fn mac_string(bytes: &[u8; 8], len: usize) -> String {
    let n = len.min(bytes.len());
    if n == 0 {
        return "(no mac)".to_string();
    }
    let parts: Vec<String> = (0..n).map(|i| format!("{:02X}", bytes[i])).collect();
    parts.join(":")
}

/// IF_TYPE 数值 → 人类可读名（常见值）
#[cfg(windows)]
fn if_type_name(t: u32) -> &'static str {
    // 来源: MS docs ipifcons.h
    match t {
        1 => "Other",
        6 => "Ethernet",
        9 => "Token Ring",
        23 => "PPP",
        24 => "Loopback",
        37 => "ATM",
        71 => "Wi-Fi (IEEE 802.11)",
        131 => "Tunnel",
        144 => "FireWire (IEEE 1394)",
        237 => "Cellular WWAN",
        243 => "Wi-Fi Direct",
        259 => "IEEE 802.15.4",
        _ => "(其它)",
    }
}

/// IF_OPER_STATUS 数值 → 人类可读名（windows-rs 把它包成 i32）
#[cfg(windows)]
fn oper_status_name(s: i32) -> &'static str {
    match s {
        1 => "Up",
        2 => "Down",
        3 => "Testing",
        4 => "Unknown",
        5 => "Dormant",
        6 => "NotPresent",
        7 => "LowerLayerDown",
        _ => "(其它)",
    }
}
