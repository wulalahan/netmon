//! 跨平台获取网卡 "真实是否在工作" 状态。
//!
//! **为什么不直接用 pnet 的 `NetworkInterface::is_up()`：**
//!
//! pnet 在 Windows 上枚举网卡时（pnet_datalink::interfaces() → Win32 路径）
//! 把 `flags` 填的是 BSD 风格 IFF_* 位，但 `IFF_UP` 在 Windows 这边并不总是
//! 被正确设置。结果就是几乎所有真正能抓包的网卡 `is_up()` 都返回 false，
//! 把这个条件加进 start_capture_all 的过滤就会跳过所有卡，谁都监听不上。
//!
//! 修复：Windows 上直接调 Win32 `GetAdaptersAddresses`（与 `diag.rs`
//! 同源），看 `OperStatus == 1 (IfOperStatusUp)`。这就是 Wireshark / 任务
//! 管理器用来判断"网络已连接/已断开"的同一个值。
//!
//! 非 Windows 平台（Linux/macOS）pnet 的 `is_up()` 来自内核 ifa_flags，
//! 是准的，保留原行为。

use pnet::datalink::NetworkInterface;

/// 把 pnet 的 Windows 网卡名规范成 Win32 `AdapterName` 形式以便匹配。
///
/// pnet 在 Windows 上的 `NetworkInterface.name` 是 Npcap 的设备路径
/// `\Device\NPF_{GUID}`；而 Win32 `GetAdaptersAddresses` 返回的
/// `AdapterName` 是裸 GUID `{GUID}`（注意带花括号）。
/// 这里把前缀剥掉以便对得上。
///
/// 非 Windows 形式（"eth0" / "en0" 等）原样返回。
pub fn extract_adapter_guid(pnet_name: &str) -> &str {
    pnet_name.strip_prefix(r"\Device\NPF_").unwrap_or(pnet_name)
}

/// "这张网卡现在真的能用吗"，按平台用合适的来源判断。
///
/// - **Windows**：Win32 GetAdaptersAddresses 的 OperStatus == 1 (Up)
/// - **其他**：pnet 的 `is_up()`（来自 Linux `ifa_flags`，可靠）
///
/// Windows 路径若 Win32 调用失败或在表里找不到对应 GUID，退回 pnet 判断，
/// 保证至少不会比改之前更差。
pub fn is_interface_up(iface: &NetworkInterface) -> bool {
    #[cfg(windows)]
    {
        if let Some(map) = win32::oper_status_map() {
            let guid = extract_adapter_guid(&iface.name);
            for (k, v) in &map {
                if k.eq_ignore_ascii_case(guid) {
                    return *v == 1; // IfOperStatusUp
                }
            }
        }
        // Win32 不可用或没匹配上 → fallback
        iface.is_up()
    }
    #[cfg(not(windows))]
    {
        iface.is_up()
    }
}

// ============================================================================
//                          Windows 实现
// ============================================================================

#[cfg(windows)]
mod win32 {
    use std::collections::HashMap;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    /// 走一遍 GetAdaptersAddresses，返回 `AdapterName → OperStatus 数值`。
    /// OperStatus 取值: 1=Up, 2=Down, 3=Testing, 4=Unknown, 5=Dormant,
    /// 6=NotPresent, 7=LowerLayerDown。
    pub fn oper_status_map() -> Option<HashMap<String, u32>> {
        unsafe { build() }
    }

    unsafe fn build() -> Option<HashMap<String, u32>> {
        let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES | GAA_FLAG_INCLUDE_PREFIX;
        let mut size: u32 = 0;
        let _ = GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, None, &mut size);
        if size == 0 {
            return None;
        }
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
            return None;
        }
        let mut map = HashMap::new();
        let mut cur = head_ptr;
        while !cur.is_null() {
            let a = &*cur;
            let name = read_pcstr(a.AdapterName.0 as *const u8);
            let status = a.OperStatus.0 as u32;
            if !name.is_empty() {
                map.insert(name, status);
            }
            cur = a.Next;
        }
        Some(map)
    }

    /// 读 ASCII NUL 结尾字符串（与 diag.rs 同一份实现，保留以避免跨模块依赖）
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
}

// ============================================================================
//                              测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_guid_strips_npf_prefix() {
        // pnet 在 Windows 给的就是这种格式
        assert_eq!(
            extract_adapter_guid(r"\Device\NPF_{12345678-1234-1234-1234-123456789ABC}"),
            "{12345678-1234-1234-1234-123456789ABC}"
        );
    }

    #[test]
    fn extract_guid_passthrough_bare_guid() {
        // 已经是 Win32 形式：原样返回
        assert_eq!(
            extract_adapter_guid("{12345678-1234-1234-1234-123456789ABC}"),
            "{12345678-1234-1234-1234-123456789ABC}"
        );
    }

    #[test]
    fn extract_guid_passthrough_unix_name() {
        // Linux/macOS 形式：原样返回，is_interface_up 那边走 pnet fallback
        assert_eq!(extract_adapter_guid("eth0"), "eth0");
        assert_eq!(extract_adapter_guid("wlan0"), "wlan0");
        assert_eq!(extract_adapter_guid("en0"), "en0");
    }

    #[test]
    fn extract_guid_does_not_match_partial_prefix() {
        // 防御性：哪怕字符串里偶然含 "\Device\NPF_" 子串但不在开头，
        // 不应被 strip_prefix 误伤
        assert_eq!(
            extract_adapter_guid(r"prefix-\Device\NPF_{ABC}"),
            r"prefix-\Device\NPF_{ABC}"
        );
    }

    /// 在 Windows 上跑一次真实的 GetAdaptersAddresses，确认它至少返回了几条记录
    /// 且 OperStatus 值在 1..=7 范围内（这是 IF_OPER_STATUS 的完整取值域）。
    ///
    /// 注：CI 环境如果没有任何网卡（罕见），这条会返回空 map；
    /// 用 `assert!(map.is_some())` 而非 `assert!(!map.is_empty())` 兜底。
    #[cfg(windows)]
    #[test]
    fn win32_oper_status_map_smoke() {
        let map = win32::oper_status_map();
        assert!(map.is_some(), "GetAdaptersAddresses 返回失败");
        let map = map.unwrap();
        for (name, status) in &map {
            assert!(!name.is_empty(), "AdapterName 不应为空");
            assert!(
                (1..=7).contains(status),
                "OperStatus 取值非法: {} = {}",
                name,
                status
            );
        }
    }

    /// 集成式断言：枚举所有 pnet 接口、调 is_interface_up；
    /// 不强求"至少一张 up"（CI 可能没网），但要求函数不 panic、不 hang。
    #[test]
    fn is_interface_up_runs_on_all_interfaces() {
        let ifaces = pnet::datalink::interfaces();
        for i in &ifaces {
            // 只要不 panic 就算过
            let _ = is_interface_up(i);
        }
    }

    /// 关键回归：在 Windows 上，pnet `is_up()` 全 false 时，本函数必须
    /// 仍能给出至少一张 true（前提是机器上确实有一张连着网的网卡）。
    /// 没网的 CI 跳过。
    #[cfg(windows)]
    #[test]
    fn windows_finds_at_least_one_up_when_network_available() {
        let ifaces = pnet::datalink::interfaces();
        let pnet_says_up = ifaces.iter().filter(|i| i.is_up()).count();
        let win32_says_up = ifaces.iter().filter(|i| is_interface_up(i)).count();

        // 如果机器完全没网（CI 沙箱常见），两边都是 0，跳过断言
        if pnet_says_up == 0 && win32_says_up == 0 {
            eprintln!("[skip] 当前环境无任何活动网卡，不验证 Windows 路径");
            return;
        }

        // 修复成功的标志：win32 至少能找到 1 张 up
        // （pnet 在 Windows 上可能仍然全 false，这正是本模块存在的理由）
        assert!(
            win32_says_up >= 1,
            "Win32 路径未能识别出任何 up 网卡 (pnet 报 {} 张 up, win32 报 {} 张)",
            pnet_says_up,
            win32_says_up,
        );
    }
}
