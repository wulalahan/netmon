// Release 构建下隐藏 Windows 的控制台窗口；debug 下保留以便看 log
// (这是 Task 2 的修复：之前没有声明 windows_subsystem，cargo 默认按 console 子系统
//  链接，在 Win 下双击启动时会弹一个黑色 cmd 窗口在 GUI 旁边)
#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod hostname;
mod recent_hosts;
mod diag;

use eframe::egui;
use hostname::HostnameResolver;
use recent_hosts::{HostSource, RecentHostsByPid};
use netmon_core::{
    PacketCapturer, PacketInfo, ProcessInfo, StatsCollector, StatsKey, TrafficStats,
};
use netmon_process::{PlatformResolver, ProcessResolver};
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// 一行原始数据：归一化的 StatsKey + 流量计数 + 进程信息
type Row = (StatsKey, TrafficStats, ProcessInfo);

/// 网卡条目（友好显示）
#[derive(Debug, Clone)]
struct InterfaceInfo {
    /// 用于底层 capture 的真实名（Windows 下是 \Device\NPF_{...}）
    name: String,
    /// 给用户看的标签：友好名 + IP
    label: String,
    /// 该网卡的所有本机 IP（IPv4 + IPv6）
    ips: Vec<IpAddr>,
    /// pnet 报告的 OperStatus 是否 Up（关掉的 Wi-Fi / 没插网线 / 禁用了的卡 = false）
    /// 抓包侧会跳过 is_up=false 的网卡，UI 也会在列表里标注。
    is_up: bool,
}

/// 流量传输类别：单播 / 组播 / 广播
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CastType {
    Unicast,
    Multicast,
    Broadcast,
}

impl CastType {
    fn label(self) -> &'static str {
        match self {
            CastType::Unicast => "单播",
            CastType::Multicast => "组播",
            CastType::Broadcast => "广播",
        }
    }
}

/// 顶层模式：按 IP / 按进程 / DNS 缓存
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopMode {
    ByIp,
    ByProcess,
    DnsCache,
}

impl TopMode {
    fn label(self) -> &'static str {
        match self {
            TopMode::ByIp => "按 IP",
            TopMode::ByProcess => "按进程",
            TopMode::DnsCache => "主机名缓存",
        }
    }
}

/// 当前查看的视图层级
#[derive(Debug, Clone, PartialEq, Eq)]
enum View {
    /// 按 IP 模式 · 第一级：按远端 IP 聚合的列表
    IpList,
    /// 按 IP 模式 · 第二级：某一远端 IP 的协议/端口明细 + 饼图
    IpDetail { remote: IpAddr },
    /// 按进程模式 · 第一级：所有进程列表
    ProcessList,
    /// 按进程模式 · 第二级：某进程的所有会话明细
    ProcessDetail { pid: Option<u32>, name: Option<String> },
    /// DNS 嗅探缓存
    DnsCache,
}

/// 单个远端 IP 的聚合数据
#[derive(Debug, Clone, Default)]
struct RemoteAggregate {
    bytes_sent: u64,
    bytes_received: u64,
    packets_sent: u64,
    packets_received: u64,
    /// 该远端 IP 下原始（未聚合的）记录数
    flow_count: usize,
    /// 最近一次活跃距今的秒数
    last_activity_seconds_ago: f64,
    /// 与该远端 IP 通讯过的所有本地进程 PID（用于业务推断 fallback）
    pids: std::collections::HashSet<u32>,
    /// 该远端 IP 出现过的全部网卡（raw 名）—— 用于 UI "网卡" 列显示
    interfaces: std::collections::BTreeSet<String>,
}

/// 单个进程的聚合数据
#[derive(Debug, Clone, Default)]
struct ProcessAggregate {
    pid: Option<u32>,
    name: Option<String>,
    bytes_sent: u64,
    bytes_received: u64,
    packets_sent: u64,
    packets_received: u64,
    flow_count: usize,
    last_activity_seconds_ago: f64,
    /// 该进程出现过的全部网卡（raw 名）—— 用于 UI "网卡" 列显示
    interfaces: std::collections::BTreeSet<String>,
}

/// 应用程序状态
struct AppState {
    capturer: Option<PacketCapturer>,
    stats_collector: Arc<StatsCollector>,
    /// 解析器用 RwLock：抓包线程读并发，后台刷新线程写独占
    resolver: Arc<RwLock<PlatformResolver>>,
    /// 与 resolver 后台线程共享的"是否在抓包"标志（用于 CPU 节流）
    capturing_flag: Arc<AtomicBool>,
    /// 主机名（反向 DNS）后台解析器
    hostname_resolver: HostnameResolver,
    /// PID → 近期主机名（推断 WebRTC 业务标签用）
    recent_hosts: Arc<RecentHostsByPid>,
    /// 所有可监控网卡（含友好标签）—— 启动后会全部并行抓包
    interfaces_info: Vec<InterfaceInfo>,
    /// 每个网卡的抓包启动结果（成功 / 失败原因）
    capture_results: Vec<(String, Result<(), String>)>,
    is_capturing: bool,
    /// 顶层模式：按 IP / 按进程
    top_mode: TopMode,
    /// 当前 UI 视图
    view: View,
    /// 当前选中的传输类别 tab
    cast_filter: CastType,
    /// IP 列表的排序列
    sort_col: SortColumn,
    /// IP 列表的排序方向
    sort_dir: SortDir,
    /// 详情页 "会话明细" 表的排序列
    detail_sort_col: DetailSortColumn,
    /// 详情页 "会话明细" 表的排序方向
    detail_sort_dir: SortDir,
    /// 进程列表的排序列
    proc_sort_col: ProcSortColumn,
    /// 进程列表的排序方向
    proc_sort_dir: SortDir,
    /// 搜索关键字（匹配 IP / PID / 进程名 / 主机名）
    search: String,
    /// DNS 缓存表的排序列
    dns_sort_col: DnsSortColumn,
    /// DNS 缓存表的排序方向
    dns_sort_dir: SortDir,
    /// 主机列宽度（像素），用户可调
    host_col_width: f32,
    /// 网卡诊断弹窗是否打开
    diag_open: bool,
    /// 网卡诊断报告文本（点按钮时生成）
    diag_text: String,
    /// 上一次拉取的统计列表（Arc 包装，60Hz 重绘下只增减引用计数）+ 拉取时间。
    /// 避免每帧都从 DashMap 整库 clone（大流量场景这是 UI 侧主要 CPU 开销）。
    cached_stats: Option<(Arc<Vec<Row>>, Instant)>,
}

/// IP 列表可排序的列
///
/// `Activity` 不是真正的列，是 "🔥 按活跃度" 按钮专用的合成排序键
/// （详见 sort_remote_list 里的实现）；它故意不出现在表头上。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Host,
    RemoteIp,
    Flows,
    BytesSent,
    BytesReceived,
    PacketsSent,
    PacketsReceived,
    LastActivity,
    /// 综合活跃度：1 秒桶（升） + 100 包桶（降）+ IP（升）
    Activity,
}

/// DNS 缓存表可排序的列
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsSortColumn {
    Ip,
    Hostname,
}

/// 进程列表可排序的列
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcSortColumn {
    Pid,
    Name,
    Flows,
    BytesSent,
    BytesReceived,
    PacketsSent,
    PacketsReceived,
    LastActivity,
}

/// 详情页 "会话明细" 表可排序的列
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailSortColumn {
    Protocol,
    AppProtocol,
    RemotePort,
    Process,
    BytesSent,
    BytesReceived,
    PacketsSent,
    PacketsReceived,
    LastActivity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortDir {
    Asc,
    Desc,
}

impl SortDir {
    fn toggle(self) -> Self {
        match self {
            SortDir::Asc => SortDir::Desc,
            SortDir::Desc => SortDir::Asc,
        }
    }
}

impl AppState {
    fn new() -> Self {
        let capturer = PacketCapturer::new().expect("Failed to create packet capturer");
        let interfaces_info: Vec<InterfaceInfo> = capturer
            .get_interfaces()
            .iter()
            .map(|i| {
                let ips: Vec<IpAddr> = i.ips.iter().map(|ipn| ipn.ip()).collect();
                InterfaceInfo {
                    name: i.name.clone(),
                    label: pretty_interface_label(&i.name, &i.description, &ips),
                    ips,
                    // 走 netmon-core::iface_status：Windows 上用 Win32 OperStatus，
                    // 因为 pnet 在 Windows 上 is_up() 几乎一直返回 false（flag 填不全）
                    is_up: netmon_core::is_interface_up(i),
                }
            })
            .collect();

        let resolver = Arc::new(RwLock::new(PlatformResolver::new()));

        // 共享的"抓包中"标志，让 resolver 刷新线程在停止抓包时停转 ——
        // 否则 refresh_processes() + 4 张 IpHelper 表查询每 250ms 跑一次
        // 占用 idle 时段大量 CPU
        let capturing_flag = Arc::new(AtomicBool::new(false));

        // resolver 刷新线程：
        // - 抓包中：每 250ms 刷新一次，让 PID 缓存跟上短连接
        // - 未抓包：每 5s 醒来检查一次；并且即便醒了也跳过 refresh
        //   这样 CPU 占用从 ~10% 掉到接近 0
        {
            let resolver = resolver.clone();
            let cap_flag = capturing_flag.clone();
            std::thread::spawn(move || loop {
                let active = cap_flag.load(Ordering::Relaxed);
                let interval = if active {
                    Duration::from_millis(250)
                } else {
                    Duration::from_secs(5)
                };
                std::thread::sleep(interval);
                // 再次检查：在睡眠期间状态可能变化
                if !cap_flag.load(Ordering::Relaxed) {
                    continue;
                }
                if let Ok(mut r) = resolver.write() {
                    r.refresh();
                }
            });
        }

        Self {
            capturer: Some(capturer),
            stats_collector: Arc::new(StatsCollector::new()),
            resolver,
            capturing_flag,
            hostname_resolver: HostnameResolver::new(),
            recent_hosts: Arc::new(RecentHostsByPid::new()),
            interfaces_info,
            capture_results: Vec::new(),
            is_capturing: false,
            top_mode: TopMode::ByIp,
            view: View::IpList,
            cast_filter: CastType::Unicast,
            // 默认按远端 IP 升序：稳定排序，不会因为流量变化而每帧重排
            sort_col: SortColumn::RemoteIp,
            sort_dir: SortDir::Asc,
            // 详情页默认按协议升序
            detail_sort_col: DetailSortColumn::Protocol,
            detail_sort_dir: SortDir::Asc,
            // 进程列表默认按进程名升序（稳定）
            proc_sort_col: ProcSortColumn::Name,
            proc_sort_dir: SortDir::Asc,
            search: String::new(),
            dns_sort_col: DnsSortColumn::Hostname,
            dns_sort_dir: SortDir::Asc,
            host_col_width: 220.0,
            diag_open: false,
            diag_text: String::new(),
            cached_stats: None,
        }
    }

    /// 所有"有 IP 的"网卡的本机 IP 之和（用于挑选远端 IP）
    fn current_local_ips(&self) -> Vec<IpAddr> {
        self.interfaces_info
            .iter()
            .filter(|i| !i.ips.is_empty())
            .flat_map(|i| i.ips.iter().copied())
            .collect()
    }

    /// 重新扫描网卡（点 "刷新网卡" 按钮触发）。
    /// 用户拔插网线、连接 Wi-Fi、启动 VPN/Hyper-V 虚拟网卡后调这个能看到新接口。
    fn refresh_interfaces(&mut self) {
        if let Some(capturer) = &mut self.capturer {
            capturer.refresh_interfaces();
            self.interfaces_info = capturer
                .get_interfaces()
                .iter()
                .map(|i| {
                    let ips: Vec<IpAddr> = i.ips.iter().map(|ipn| ipn.ip()).collect();
                    InterfaceInfo {
                        name: i.name.clone(),
                        label: pretty_interface_label(&i.name, &i.description, &ips),
                        ips,
                        // 走 netmon-core::iface_status：Windows 上用 Win32 OperStatus，
                    // 因为 pnet 在 Windows 上 is_up() 几乎一直返回 false（flag 填不全）
                    is_up: netmon_core::is_interface_up(i),
                    }
                })
                .collect();
            log::info!(
                "刷新网卡：共 {} 张接口，{} 张有 IP",
                self.interfaces_info.len(),
                self.interfaces_info.iter().filter(|i| !i.ips.is_empty()).count()
            );
        }
    }

    fn start_capture(&mut self) {
        if self.is_capturing {
            return;
        }

        let stats = self.stats_collector.clone();
        let resolver = self.resolver.clone();
        // Task 1：HostnameResolver 也要被抓包闭包持有，
        // 这样 DNS 响应解出来的 A/AAAA 记录可以直接 push 进去
        let host_resolver_arc = self.hostname_resolver.shareable();
        // 方案 A：同步往 PID→近期主机名 缓冲灌数据
        let recent_hosts_arc = self.recent_hosts.clone();

        if let Some(capturer) = &mut self.capturer {
            // 同时在所有有 IP 的网卡上启动抓包
            let results = capturer.start_capture_all(move |packet_info: PacketInfo| {
                // 这个闭包会被多张网卡的多个线程并发调用；
                // RwLock::read() 让所有抓包线程能并行查询 resolver，互不串行化
                let (pid, app_name) = if let Ok(resolver_guard) = resolver.read() {
                    if let Some((pid, module)) = resolver_guard.resolve_process(&packet_info.flow_key) {
                        let name = module.or_else(|| resolver_guard.pid_to_name(pid));
                        (Some(pid), name)
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };

                // 主机名两路来源都写入 host_resolver_arc.set_authoritative：
                //   - DNS 响应 A/AAAA 记录
                //   - TLS ClientHello SNI 扩展
                // 每条都打印一行 info 日志，方便从终端 / cargo run 时直接看到。
                // UI 上的 "主机名缓存" tab 是常见观察渠道（release 子系统隐藏控制台）。
                // 注意：DNS / SNI / STUN 日志统一是 **debug** 级，
                // 因为在繁忙网络下每包都打 info 会让 stderr 写满 + 占用 ~几 % CPU。
                // 想看可以 `RUST_LOG=netmon=debug` 启动；UI 的"主机名缓存"页一直可见。
                if !packet_info.dns_records.is_empty() {
                    for rec in &packet_info.dns_records {
                        log::debug!("[DNS] {} -> {}", rec.name, rec.ip);
                        host_resolver_arc.set_authoritative(rec.ip, rec.name.clone());
                        if let Some(p) = pid {
                            recent_hosts_arc.record(p, rec.name.clone(), HostSource::Dns);
                        }
                    }
                }
                if !packet_info.sni_hostnames.is_empty() {
                    for rec in &packet_info.sni_hostnames {
                        log::debug!("[TLS SNI] {} -> {}", rec.name, rec.ip);
                        host_resolver_arc.set_authoritative(rec.ip, rec.name.clone());
                        if let Some(p) = pid {
                            recent_hosts_arc.record(p, rec.name.clone(), HostSource::Sni);
                        }
                    }
                }
                if !packet_info.stun_observations.is_empty() {
                    for rec in &packet_info.stun_observations {
                        log::debug!("[STUN SOFTWARE] {} -> {}", rec.name, rec.ip);
                        host_resolver_arc.set_authoritative(rec.ip, rec.name.clone());
                        if let Some(p) = pid {
                            recent_hosts_arc.record(
                                p,
                                rec.name.clone(),
                                HostSource::StunSoftware,
                            );
                        }
                    }
                }

                stats.process_packet(&packet_info, pid, app_name);
            });

            let ok = results.iter().filter(|(_, r)| r.is_ok()).count();
            log::info!("启动抓包：{} / {} 张网卡成功", ok, results.len());
            self.capture_results = results;
            if ok > 0 {
                self.is_capturing = true;
                // 通知后台 resolver 线程：现在开始 250ms 高频刷新
                self.capturing_flag.store(true, Ordering::Relaxed);
            }
        }
    }

    fn stop_capture(&mut self) {
        if let Some(capturer) = &mut self.capturer {
            capturer.stop();
            self.is_capturing = false;
            // 通知后台 resolver 线程：可以休眠了，省 CPU
            self.capturing_flag.store(false, Ordering::Relaxed);
            log::info!("Stopped capturing");
        }
    }
}

/// 给表格里用的"网卡短名"：取 InterfaceInfo.label 里 " [" 之前的部分
/// （即剥掉 IP 段，只留友好名/描述）；找不到映射则返回原始名。
fn iface_short_label(state: &AppState, raw_name: &str) -> String {
    for i in &state.interfaces_info {
        if i.name == raw_name {
            if let Some(idx) = i.label.find(" [") {
                return i.label[..idx].to_string();
            }
            return i.label.clone();
        }
    }
    raw_name.to_string()
}

/// 把网卡 raw 名集合拼成短显示串：
///   1 个 → 该网卡短名
///   2+ 个 → "第一个短名 +N"
/// 鼠标 hover 时上层会把全部友好名列出来，所以这里只追求紧凑。
fn iface_set_label(state: &AppState, set: &std::collections::BTreeSet<String>) -> String {
    let mut it = set.iter();
    let first = match it.next() {
        Some(s) => iface_short_label(state, s),
        None => return "-".to_string(),
    };
    let rest = set.len() - 1;
    if rest == 0 { first } else { format!("{} +{}", first, rest) }
}

/// 鼠标 hover 提示用：把网卡集合里的每张卡用换行隔开，给出完整 label（含 IP）
fn iface_set_tooltip(state: &AppState, set: &std::collections::BTreeSet<String>) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(set.len());
    for raw in set {
        let mut full = raw.clone();
        for i in &state.interfaces_info {
            if i.name == *raw {
                full = i.label.clone();
                break;
            }
        }
        parts.push(full);
    }
    parts.join("\n")
}

/// 生成网卡的友好显示标签：友好名 + IP 列表
fn pretty_interface_label(name: &str, description: &str, ips: &[IpAddr]) -> String {
    let base = if !description.is_empty() && description != name {
        description.to_string()
    } else {
        name.to_string()
    };

    // 只展示 IPv4 + 链路本地以外的 IPv6（避免堆一堆 fe80::）
    let mut display_ips: Vec<String> = Vec::new();
    for ip in ips {
        match ip {
            IpAddr::V4(v4) => display_ips.push(v4.to_string()),
            IpAddr::V6(v6) => {
                if !is_ipv6_link_local(v6) {
                    display_ips.push(v6.to_string());
                }
            }
        }
    }
    if display_ips.is_empty() {
        display_ips = ips.iter().map(|ip| ip.to_string()).collect();
    }

    if display_ips.is_empty() {
        base
    } else {
        format!("{} [{}]", base, display_ips.join(", "))
    }
}

fn is_ipv6_link_local(v6: &std::net::Ipv6Addr) -> bool {
    let s = v6.segments();
    (s[0] & 0xffc0) == 0xfe80
}

/// 将 IP 分类为单播 / 组播 / 广播
fn classify_ip(ip: IpAddr) -> CastType {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_broadcast() {
                CastType::Broadcast
            } else if v4.is_multicast() {
                CastType::Multicast
            } else if v4.octets() == [0, 0, 0, 0] {
                // ARP / DHCP 等使用 0.0.0.0，把它视为广播段（与 255.255.255.255 配对）
                CastType::Broadcast
            } else {
                CastType::Unicast
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_multicast() {
                CastType::Multicast
            } else {
                CastType::Unicast
            }
        }
    }
}

/// 给定双向归一化的 (ip1, ip2)，判断该会话的传输类别
fn classify_pair(ip1: IpAddr, ip2: IpAddr) -> CastType {
    let c1 = classify_ip(ip1);
    let c2 = classify_ip(ip2);
    match (c1, c2) {
        (CastType::Broadcast, _) | (_, CastType::Broadcast) => CastType::Broadcast,
        (CastType::Multicast, _) | (_, CastType::Multicast) => CastType::Multicast,
        _ => CastType::Unicast,
    }
}

/// 从 ip1/ip2 中挑选 "远端 IP"
/// - 本机网卡 IP 视为本端
/// - 其他视为远端；若 ip1/ip2 都是本端（极少见），取 ip2
/// - 若都不是本端（如 ARP 中的 0.0.0.0 ↔ 255.255.255.255），优先返回非本端的、非全零的那一个
fn pick_remote(ip1: IpAddr, ip2: IpAddr, local_ips: &[IpAddr]) -> IpAddr {
    let l1 = local_ips.contains(&ip1);
    let l2 = local_ips.contains(&ip2);
    match (l1, l2) {
        (true, false) => ip2,
        (false, true) => ip1,
        (true, true) => ip2,
        (false, false) => {
            // 都不是本机 IP：尽量挑选有信息的那一个
            let is_unspec = |ip: IpAddr| match ip {
                IpAddr::V4(v) => v.is_unspecified(),
                IpAddr::V6(v) => v.is_unspecified(),
            };
            if is_unspec(ip1) && !is_unspec(ip2) {
                ip2
            } else if !is_unspec(ip1) && is_unspec(ip2) {
                ip1
            } else {
                ip1
            }
        }
    }
}

/// 主应用程序
pub struct NetMonApp {
    state: AppState,
}

impl NetMonApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // info 级看启动/停止抓包等状态事件；
        // DNS/SNI/STUN 是 debug 级（每包一条会拖性能），需要看时 RUST_LOG=netmon=debug
        env_logger::Builder::from_env(
            env_logger::Env::default().default_filter_or("info"),
        )
        .init();
        configure_chinese_font(&cc.egui_ctx);
        Self { state: AppState::new() }
    }
}

/// 配置中文字体支持
fn configure_chinese_font(ctx: &egui::Context) {
    use egui::{FontData, FontDefinitions};
    let mut fonts = FontDefinitions::default();

    #[cfg(target_os = "windows")]
    {
        if let Ok(font_data) = std::fs::read("C:/Windows/Fonts/msyh.ttc") {
            fonts.font_data.insert("chinese".to_owned(), FontData::from_owned(font_data));
        } else if let Ok(font_data) = std::fs::read("C:/Windows/Fonts/simhei.ttf") {
            fonts.font_data.insert("chinese".to_owned(), FontData::from_owned(font_data));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(font_data) = std::fs::read("/System/Library/Fonts/PingFang.ttc") {
            fonts.font_data.insert("chinese".to_owned(), FontData::from_owned(font_data));
        }
    }
    #[cfg(target_os = "linux")]
    {
        let font_paths = [
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/adobe-source-han-sans-cn/SourceHanSansCN-Regular.otf",
        ];
        for path in &font_paths {
            if let Ok(font_data) = std::fs::read(path) {
                fonts.font_data.insert("chinese".to_owned(), FontData::from_owned(font_data));
                break;
            }
        }
    }

    for (_family, font_list) in fonts.families.iter_mut() {
        if fonts.font_data.contains_key("chinese") {
            font_list.insert(0, "chinese".to_owned());
        }
    }

    ctx.set_fonts(fonts);
}

/// 应用协议显示：识别出协议时显示协议名；未识别 (OTHER) 时
/// fallback 显示 "端口/L4"（如 "5223/TCP"），方便查漏补缺
fn app_proto_label(key: &StatsKey, remote_port: Option<u16>) -> String {
    use netmon_core::ApplicationProtocol;
    if key.app_protocol != ApplicationProtocol::OTHER {
        return format!("{}", key.app_protocol);
    }
    // OTHER 时显示远端端口（更有信息量）
    if let Some(p) = remote_port {
        return format!("?{}/{}", p, key.protocol);
    }
    // 没端口（ARP/ICMP）就显示 L4
    format!("?{}", key.protocol)
}

/// 三级回退主机名展示：
///   1. hostname_resolver 直接命中（DNS / SNI / STUN SOFTWARE） → 原样返回
///   2. known_services CIDR 命中 → "Zoom *(推断)"
///   3. recent_hosts 按 PID 推断 → "zoom.us *(推断)"
///   都没命中 → None
fn resolve_host_display(
    ip: IpAddr,
    pids: &std::collections::HashSet<u32>,
    hostname_resolver: &HostnameResolver,
    recent: &RecentHostsByPid,
) -> Option<String> {
    if let Some(n) = hostname_resolver.get(ip) {
        return Some(n);
    }
    if let Some(svc) = netmon_core::known_services::lookup_service(ip) {
        return Some(format!("{} *(推断)", svc));
    }
    for &pid in pids {
        if let Some(inferred) = recent.infer_business(pid) {
            return Some(format!("{} *(推断)", inferred));
        }
    }
    None
}

/// 把字符串从左侧截断，保留右侧 max_chars 个字符，并加首字 …
/// 比如 "very.long.subdomain.zoom.us" 在 max_chars=15 时 → "…ain.zoom.us *(推断)"
/// 中文按 1 字符算（不完美但够用）
fn fit_text_keep_right(s: &str, max_chars: usize) -> String {
    let n = s.chars().count();
    if n <= max_chars || max_chars == 0 {
        return s.to_string();
    }
    let skip = n - max_chars + 1; // +1 给前导 …
    let tail: String = s.chars().skip(skip).collect();
    format!("…{}", tail)
}

/// 字节数 -> 人类可读
fn format_bytes(bytes: u64) -> String {
    const K: f64 = 1024.0;
    let b = bytes as f64;
    if b < K {
        format!("{} B", bytes)
    } else if b < K * K {
        format!("{:.2} KB", b / K)
    } else if b < K * K * K {
        format!("{:.2} MB", b / (K * K))
    } else {
        format!("{:.2} GB", b / (K * K * K))
    }
}

/// 活跃连接判定阈值：last_activity 在此秒数内视为"活跃"
const ACTIVE_FLOW_THRESHOLD_SECS: f64 = 5.0;

/// 数活跃连接条数（last_activity < ACTIVE_FLOW_THRESHOLD_SECS）
/// 直接遍历缓存的 Arc<Vec<Row>>，零分配；rows 已被节流缓存，调用代价低。
fn count_active_flows(rows: &[Row]) -> usize {
    rows.iter()
        .filter(|(_, s, _)| s.last_activity_seconds_ago() < ACTIVE_FLOW_THRESHOLD_SECS)
        .count()
}

/// 按远端 IP 聚合（先按 cast 过滤）。返回未排序的结果，由调用方决定排序方式。
fn aggregate_by_remote(
    rows: &[Row],
    local_ips: &[IpAddr],
    cast_filter: CastType,
) -> Vec<(IpAddr, RemoteAggregate)> {
    let mut map: HashMap<IpAddr, RemoteAggregate> = HashMap::new();

    for (key, st, info) in rows {
        if classify_pair(key.ip1, key.ip2) != cast_filter {
            continue;
        }
        let remote = pick_remote(key.ip1, key.ip2, local_ips);
        let entry = map.entry(remote).or_default();
        entry.bytes_sent += st.bytes_sent;
        entry.bytes_received += st.bytes_received;
        entry.packets_sent += st.packets_sent;
        entry.packets_received += st.packets_received;
        entry.flow_count += 1;
        if let Some(p) = info.pid {
            entry.pids.insert(p);
        }
        entry.interfaces.insert(key.interface.clone());

        let secs = st.last_activity_seconds_ago();
        if entry.flow_count == 1 || secs < entry.last_activity_seconds_ago {
            entry.last_activity_seconds_ago = secs;
        }
    }

    map.into_iter().collect()
}

/// 对聚合结果按用户选择的列 / 方向排序。
///
/// 关键点：除了主排序键，**总是**附加 "远端 IP 字符串" 作为稳定 tiebreaker；
/// 这样即使主键数值相等，行的相对顺序也固定，UI 不会因为
/// HashMap 迭代顺序的随机性而每帧上下闪动。
/// 携带主机名的远端 IP 行：(remote_ip, 主机名(可能未解析), 聚合)
type IpRow = (IpAddr, Option<String>, RemoteAggregate);

fn sort_remote_list(list: &mut Vec<IpRow>, col: SortColumn, dir: SortDir) {
    use std::cmp::Ordering;

    list.sort_by(|a, b| {
        // 主键比较（始终按升序计算，最后用 dir 反转）
        let primary: Ordering = match col {
            SortColumn::Host => {
                // 未解析的主机名排到末尾；已解析的按字典序
                let an = a.1.as_deref().unwrap_or("\u{FFFF}"); // 大字符兜底排到后面
                let bn = b.1.as_deref().unwrap_or("\u{FFFF}");
                an.cmp(bn)
            }
            SortColumn::RemoteIp => cmp_ip(&a.0, &b.0),
            SortColumn::Flows => a.2.flow_count.cmp(&b.2.flow_count),
            SortColumn::BytesSent => a.2.bytes_sent.cmp(&b.2.bytes_sent),
            SortColumn::BytesReceived => a.2.bytes_received.cmp(&b.2.bytes_received),
            SortColumn::PacketsSent => a.2.packets_sent.cmp(&b.2.packets_sent),
            SortColumn::PacketsReceived => a.2.packets_received.cmp(&b.2.packets_received),
            SortColumn::LastActivity => a
                .2
                .last_activity_seconds_ago
                .partial_cmp(&b.2.last_activity_seconds_ago)
                .unwrap_or(Ordering::Equal),

            // 🔥 活跃度综合排序
            //
            // 为什么不直接用 LastActivity 升序：last_activity_seconds_ago 每帧
            // 都在涨/变，60Hz 刷新下任何包到达都让一行跳到第 1，肉眼上是疯狂闪动。
            //
            // 综合公式（两级量化桶 + 稳定 tiebreaker）：
            //   1. act_bucket = floor(secs_ago)  —— 1 秒一桶, 升序 (新→旧)
            //   2. pkt_bucket = packets_received / 100 —— 100 包一桶, 降序
            //      (同桶内"越忙"越靠前；100 包以下抖动被吸收)
            //   3. 最后兜底 cmp_ip (统一在 sort_by 末尾 then_with 加)
            //
            // 视觉效果：同一秒桶内的行除非真有 100+ 包的量变，否则相对位置不动；
            // 跨秒边界才有"挪一格"的变化 —— 至多每秒一次，不再 60Hz 抖。
            SortColumn::Activity => {
                let act_a = a.2.last_activity_seconds_ago.floor() as i64;
                let act_b = b.2.last_activity_seconds_ago.floor() as i64;
                let pkt_a = (a.2.packets_received / 100) as i64;
                let pkt_b = (b.2.packets_received / 100) as i64;
                // 新桶在前；同桶内大包桶在前
                act_a.cmp(&act_b).then_with(|| pkt_b.cmp(&pkt_a))
            }
        };

        let primary = match dir {
            SortDir::Asc => primary,
            SortDir::Desc => primary.reverse(),
        };

        // 稳定 tiebreaker：始终按远端 IP 升序
        primary.then_with(|| cmp_ip(&a.0, &b.0))
    });
}

/// IpAddr 的排序：先按版本（IPv4 < IPv6），再按字节序
fn cmp_ip(a: &IpAddr, b: &IpAddr) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    }
}

/// 调色板
const PALETTE: &[egui::Color32] = &[
    egui::Color32::from_rgb(0x4E, 0x79, 0xA7),
    egui::Color32::from_rgb(0xF2, 0x8E, 0x2B),
    egui::Color32::from_rgb(0xE1, 0x57, 0x59),
    egui::Color32::from_rgb(0x76, 0xB7, 0xB2),
    egui::Color32::from_rgb(0x59, 0xA1, 0x4F),
    egui::Color32::from_rgb(0xED, 0xC9, 0x48),
    egui::Color32::from_rgb(0xB0, 0x7A, 0xA1),
    egui::Color32::from_rgb(0xFF, 0x9D, 0xA7),
    egui::Color32::from_rgb(0x9C, 0x75, 0x5F),
    egui::Color32::from_rgb(0xBA, 0xB0, 0xAC),
];

/// 用标签字符串的稳定哈希挑选颜色
/// （之前用 enumerate 索引来选色，HashMap 迭代顺序每帧不同 => 颜色闪烁）
fn color_for_label(label: &str) -> egui::Color32 {
    let mut h = DefaultHasher::new();
    label.hash(&mut h);
    let idx = (h.finish() as usize) % PALETTE.len();
    PALETTE[idx]
}

/// 绘制饼图
fn draw_pie_chart(ui: &mut egui::Ui, size: f32, values: &[(String, u64, egui::Color32)]) {
    use egui::epaint::{PathShape, PathStroke};

    let total: u64 = values.iter().map(|(_, v, _)| *v).sum();
    let (rect, _resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());

    if total == 0 {
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "无数据",
            egui::FontId::proportional(14.0),
            ui.visuals().text_color(),
        );
        return;
    }

    let center = rect.center();
    let radius = size * 0.45;
    let painter = ui.painter_at(rect);

    // 100% 单一分片的特例：直接画一个填充圆 + 描边
    // —— 不走 closed-polygon 路径，避免起止点重合时
    // tessellator 把闭合边（最后一点 → center）当成跨过圆心的"辐条"，
    // 导致填充色越过圆边界向外溢出。
    let nonzero = values.iter().filter(|(_, v, _)| *v > 0).count();
    if nonzero <= 1 {
        if let Some((_label, value, color)) = values.iter().find(|(_, v, _)| *v > 0) {
            painter.circle_filled(center, radius, *color);
            painter.circle_stroke(
                center,
                radius,
                egui::Stroke::new(1.0, egui::Color32::from_gray(40)),
            );
            let frac = *value as f32 / total as f32;
            painter.text(
                center,
                egui::Align2::CENTER_CENTER,
                format!("{:.1}%", frac * 100.0),
                egui::FontId::proportional(12.0),
                egui::Color32::WHITE,
            );
        }
        return;
    }

    let mut start_angle = -std::f32::consts::FRAC_PI_2;
    let segments_per_slice = 64;

    for (_label, value, color) in values {
        if *value == 0 {
            continue;
        }
        let frac = *value as f32 / total as f32;
        let sweep = frac * std::f32::consts::TAU;
        let end_angle = start_angle + sweep;

        let mut points = Vec::with_capacity(segments_per_slice + 2);
        points.push(center);
        for i in 0..=segments_per_slice {
            let t = i as f32 / segments_per_slice as f32;
            let angle = start_angle + sweep * t;
            points.push(center + egui::vec2(angle.cos(), angle.sin()) * radius);
        }

        painter.add(PathShape {
            points,
            closed: true,
            fill: *color,
            stroke: PathStroke::new(1.0, egui::Color32::from_gray(40)),
        });

        if frac >= 0.06 {
            let mid_angle = start_angle + sweep / 2.0;
            let label_pos = center + egui::vec2(mid_angle.cos(), mid_angle.sin()) * (radius * 0.6);
            painter.text(
                label_pos,
                egui::Align2::CENTER_CENTER,
                format!("{:.1}%", frac * 100.0),
                egui::FontId::proportional(12.0),
                egui::Color32::WHITE,
            );
        }

        start_angle = end_angle;
    }
}

/// 把"标签 -> 数值"列表压缩成 top-N + "其它"
/// (用于进程详情这种动辄上百个远端 IP 的场景，避免饼图与图例把会话表挤下去)
///
/// 修复闪烁：之前只在 len > n 时才排序，且排序无 tiebreaker。
/// values 来自 HashMap.into_iter()，每帧顺序都不同；
/// 不排序就直接拿来画饼图 -> 每帧扇区顺序变化 -> 视觉上疯狂闪烁。
/// 现在 **总是** 先按 (值降序, 标签升序) 稳定排序，再按需截断。
fn cap_top_n(
    mut values: Vec<(String, u64, egui::Color32)>,
    n: usize,
) -> Vec<(String, u64, egui::Color32)> {
    // 始终稳定排序：值降序为主，相等时按标签字母序兜底
    values.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if values.len() <= n {
        return values;
    }
    let mut head: Vec<_> = values.drain(..n).collect();
    let rest_total: u64 = values.iter().map(|(_, v, _)| *v).sum();
    if rest_total > 0 {
        head.push((
            format!("其它 ({} 项)", values.len()),
            rest_total,
            egui::Color32::from_gray(150),
        ));
    }
    head
}

fn draw_pie_legend(ui: &mut egui::Ui, values: &[(String, u64, egui::Color32)]) {
    let total: u64 = values.iter().map(|(_, v, _)| *v).sum();
    ui.vertical(|ui| {
        for (label, value, color) in values {
            ui.horizontal(|ui| {
                let (rect, _resp) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                ui.painter().rect_filled(rect, 2.0, *color);

                let percent = if total > 0 {
                    *value as f32 * 100.0 / total as f32
                } else { 0.0 };
                ui.label(format!("{}  {} ({:.1}%)", label, format_bytes(*value), percent));
            });
        }
    });
}

impl eframe::App for NetMonApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // resolver 刷新由独立后台线程负责（见 AppState::new）；
        // 这里只需要让 UI 周期性重绘以反映新流量
        // (M3 修复：去掉了曾经基于 last_update/refresh_interval 的冗余 repaint 触发，
        //  下方的 request_repaint_after 已经统一处理重绘节奏)

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("NetMon - 网络流量监控");
            ui.separator();

            // 控制栏 —— 不再选择单网卡，所有可用网卡并行抓包
            ui.horizontal(|ui| {
                let monitored = self
                    .state
                    .interfaces_info
                    .iter()
                    .filter(|i| !i.ips.is_empty() && i.is_up)
                    .count();
                ui.label(format!("可监控网卡: {} 张", monitored));

                if !self.state.is_capturing {
                    if ui.button("开始抓包 (全部网卡)").clicked() {
                        self.state.start_capture();
                    }
                } else {
                    if ui.button("停止抓包").clicked() {
                        self.state.stop_capture();
                    }
                }

                // Task 4：刷新网卡按钮。
                // 只在未抓包时启用：抓包中刷新网卡列表也无法影响已经启动的抓包线程，
                // 容易让用户误以为新插入的网卡也在被监控。
                let refresh_btn = egui::Button::new("🔄 刷新网卡");
                let refresh_resp = ui.add_enabled(!self.state.is_capturing, refresh_btn);
                if refresh_resp.clicked() {
                    self.state.refresh_interfaces();
                }
                if self.state.is_capturing {
                    refresh_resp.on_hover_text("先停止抓包再刷新网卡");
                }

                // 网卡诊断按钮：随时可点（不影响抓包）
                if ui.button("🔧 诊断网卡").clicked() {
                    self.state.diag_text = diag::full_diagnostic_text();
                    self.state.diag_open = true;
                }

                if ui.button("清空统计").clicked() {
                    self.state.stats_collector.clear();
                    self.state.view = match self.state.top_mode {
                        TopMode::ByIp => View::IpList,
                        TopMode::ByProcess => View::ProcessList,
                        TopMode::DnsCache => View::DnsCache,
                    };
                }

                let ok = self.state.capture_results.iter().filter(|(_, r)| r.is_ok()).count();
                let total = self.state.capture_results.len();
                let status = if self.state.is_capturing {
                    format!("捕获中 ({}/{})", ok, total)
                } else {
                    "已停止".to_string()
                };
                ui.label(format!("状态: {}", status));

                // 活跃连接数：依据 cached_stats 算（缓存节流 400ms），
                // 这里只是 O(N) 数一遍，不会成为热点
                if let Some((rows, _)) = self.state.cached_stats.as_ref() {
                    let active = count_active_flows(rows);
                    let total_flows = rows.len();
                    ui.colored_label(
                        if active > 0 {
                            egui::Color32::from_rgb(120, 200, 120)
                        } else {
                            egui::Color32::from_gray(150)
                        },
                        format!(
                            "活跃连接: {} / 总 {} (近 {}s)",
                            active,
                            total_flows,
                            ACTIVE_FLOW_THRESHOLD_SECS as u32,
                        ),
                    );
                }
            });

            // 失败接口提示（使用网卡的友好标签，更可读）
            let failed_labels: Vec<String> = self
                .state
                .capture_results
                .iter()
                .filter(|(_, r)| r.is_err())
                .map(|(n, _)| {
                    self.state
                        .interfaces_info
                        .iter()
                        .find(|i| &i.name == n)
                        .map(|i| i.label.clone())
                        .unwrap_or_else(|| n.clone())
                })
                .collect();
            if !failed_labels.is_empty() {
                ui.colored_label(
                    egui::Color32::from_rgb(180, 140, 40),
                    format!(
                        "⚠ 以下网卡未能启动 (常见原因: 需 Npcap / 接口不支持): {}",
                        failed_labels.join("; ")
                    ),
                );
            }

            // 可展开的"监控的网卡"列表（友好名 + IP + 抓包计数）
            // 同时把因 is_up=false 被跳过的网卡也列出来，避免用户误以为它在工作。
            let has_any = self
                .state
                .interfaces_info
                .iter()
                .any(|i| !i.ips.is_empty());
            if has_any {
                egui::CollapsingHeader::new("监控的网卡明细")
                    .id_salt("monitored_ifaces")
                    .default_open(false)
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(
                                "下方数字是 \"用户态实际收到的包数\"。\
                                 跟 Wireshark 同时间窗口对比可推断 Npcap 内核环是否还在丢包。\
                                 注: pnet 不暴露 pcap_t 句柄，拿不到驱动级 dropped/if_dropped 计数。",
                            )
                            .small()
                            .weak(),
                        );
                        ui.add_space(2.0);

                        // 收集快照：先复制出来，避免在循环里持有 capturer 借用
                        let snapshots: Vec<(String, String, bool, Option<netmon_core::capture::IfaceStatsSnapshot>)> =
                            self
                                .state
                                .interfaces_info
                                .iter()
                                .filter(|i| !i.ips.is_empty())
                                .map(|i| {
                                    let snap = self
                                        .state
                                        .capturer
                                        .as_ref()
                                        .and_then(|c| c.iface_stats(&i.name));
                                    (i.name.clone(), i.label.clone(), i.is_up, snap)
                                })
                                .collect();

                        for (_raw, label, is_up, snap) in &snapshots {
                            ui.horizontal(|ui| {
                                ui.label(format!("• {}", label));
                                if !is_up {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(160, 130, 50),
                                        "(已禁用 / OperStatus≠Up — 已跳过抓包)",
                                    );
                                } else if let Some(s) = snap {
                                    let pps = s.pps();
                                    ui.colored_label(
                                        egui::Color32::from_gray(180),
                                        format!(
                                            "收包 {} (解析 {}) · {:.0} pps · 已抓 {:.1}s",
                                            s.received,
                                            s.parsed_ok,
                                            pps,
                                            s.elapsed.as_secs_f64(),
                                        ),
                                    );
                                } else {
                                    ui.colored_label(
                                        egui::Color32::from_gray(140),
                                        "(尚未启动抓包)",
                                    );
                                }
                            });
                        }
                    });
            }

            ui.separator();

            // 顶层模式 tab + 搜索框
            ui.horizontal(|ui| {
                for mode in [TopMode::ByIp, TopMode::ByProcess, TopMode::DnsCache] {
                    if ui
                        .selectable_label(self.state.top_mode == mode, mode.label())
                        .clicked()
                    {
                        self.state.top_mode = mode;
                        self.state.view = match mode {
                            TopMode::ByIp => View::IpList,
                            TopMode::ByProcess => View::ProcessList,
                            TopMode::DnsCache => View::DnsCache,
                        };
                    }
                }

                ui.add_space(20.0);
                ui.label("🔍 搜索:");
                let edit = egui::TextEdit::singleline(&mut self.state.search)
                    .hint_text("IP / PID / 进程名 / 主机名")
                    .desired_width(280.0);
                ui.add(edit);
                if !self.state.search.is_empty() && ui.button("✕").clicked() {
                    self.state.search.clear();
                }

                ui.add_space(20.0);
                ui.label("主机列宽:");
                ui.add(
                    egui::DragValue::new(&mut self.state.host_col_width)
                        .range(80.0..=480.0)
                        .speed(2.0)
                        .suffix(" px"),
                );
            });

            ui.separator();

            // 统一取统计列表。节流 400ms：60Hz 重绘下避免每帧从 DashMap 整库
            // clone（大流量时是 UI 主要 CPU 开销）。用 Arc 让"复用上次结果"
            // 只是一次原子引用计数 +1，几乎零开销
            const STATS_CACHE_MS: u128 = 400;
            let rows_arc: Arc<Vec<Row>> = {
                let need_refresh = self
                    .state
                    .cached_stats
                    .as_ref()
                    .map_or(true, |(_, t)| t.elapsed().as_millis() > STATS_CACHE_MS);
                if need_refresh {
                    let arc = Arc::new(self.state.stats_collector.get_all_with_process());
                    self.state.cached_stats = Some((arc.clone(), Instant::now()));
                    arc
                } else {
                    self.state.cached_stats.as_ref().unwrap().0.clone()
                }
            };

            match self.state.view.clone() {
                View::IpList => self.render_ip_list(ui, &rows_arc),
                View::IpDetail { remote } => self.render_detail(ui, &rows_arc, remote),
                View::ProcessList => self.render_process_list(ui, &rows_arc),
                View::ProcessDetail { pid, name } => {
                    self.render_process_detail(ui, &rows_arc, pid, name.as_deref())
                }
                View::DnsCache => self.render_dns_cache(ui),
            }
        });

        // 网卡诊断弹窗 —— 独立浮动窗口，可拖动 / 关闭
        self.render_diag_window(ctx);

        // 自适应 repaint 节奏：
        // - 抓包中：500ms（与统计聚合节流 400ms 接近，UI 不掉帧）
        // - 未抓包：1500ms（用户基本只在查看历史，少跑 ~3 倍）
        // 用户交互（鼠标 / 键盘）会立刻触发 repaint，不受此节奏影响
        let repaint_after = if self.state.is_capturing {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(1500)
        };
        ctx.request_repaint_after(repaint_after);
    }
}

impl NetMonApp {
    /// 渲染网卡诊断弹窗（独立浮动 egui::Window）
    fn render_diag_window(&mut self, ctx: &egui::Context) {
        if !self.state.diag_open {
            return;
        }
        let mut open = self.state.diag_open;
        egui::Window::new("🔧 网卡诊断")
            .open(&mut open)
            .default_width(760.0)
            .default_height(540.0)
            .resizable(true)
            .vscroll(false)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("📋 复制全部").clicked() {
                        ctx.copy_text(self.state.diag_text.clone());
                    }
                    if ui.button("🔄 重新诊断").clicked() {
                        self.state.diag_text = diag::full_diagnostic_text();
                    }
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            ui.label(format!(
                                "字符数 {}",
                                self.state.diag_text.chars().count()
                            ));
                        },
                    );
                });
                ui.separator();
                ui.label(
                    "若 A 机能看到、B 机看不到某张网卡：\
                     在两边都点 📋 复制全部，贴进文本对比工具，\
                     找出 B 机缺失的接口名/索引，再看上下两段说明。",
                );
                ui.separator();
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&self.state.diag_text).monospace(),
                            )
                            .selectable(true),
                        );
                    });
            });
        self.state.diag_open = open;
    }
}

impl NetMonApp {
    /// 顶层 tab 栏：单播 / 组播 / 广播
    fn render_cast_tabs(&mut self, ui: &mut egui::Ui, rows: &[Row]) {
        // 统计各类别的会话数
        let mut counts: HashMap<CastType, usize> = HashMap::new();
        for (k, _, _) in rows {
            *counts.entry(classify_pair(k.ip1, k.ip2)).or_insert(0) += 1;
        }

        ui.horizontal(|ui| {
            for cast in [CastType::Unicast, CastType::Multicast, CastType::Broadcast] {
                let n = counts.get(&cast).copied().unwrap_or(0);
                let label = format!("{} ({})", cast.label(), n);
                let selected = self.state.cast_filter == cast;
                if ui.selectable_label(selected, label).clicked() {
                    self.state.cast_filter = cast;
                    self.state.view = View::IpList;
                }
            }
        });
    }

    /// 第一级：按远端 IP 显示
    fn render_ip_list(&mut self, ui: &mut egui::Ui, all_stats: &[Row]) {
        // 单播/组播/广播 tab
        self.render_cast_tabs(ui, all_stats);
        ui.separator();

        ui.heading(format!(
            "实时流量统计 · {} · 远端 IP",
            self.state.cast_filter.label()
        ));
        ui.horizontal(|ui| {
            // 🔥 综合活跃度排序按钮：先把它放在最显眼的位置
            //
            // 与普通列头排序互斥：点这个 → sort_col = Activity；
            // 反过来点任意列头 → sort_col 切到那一列 → Activity 自动退出。
            let active_sort_on = self.state.sort_col == SortColumn::Activity;
            let resp = ui.selectable_label(
                active_sort_on,
                egui::RichText::new("🔥 按活跃度").strong(),
            );
            if resp.clicked() {
                self.state.sort_col = SortColumn::Activity;
                self.state.sort_dir = SortDir::Asc; // 升序 = 新→旧
            }
            resp.on_hover_text(
                "综合 \"最近活动时间\" 与 \"接收包数\" 排序，避免纯按时间排序时\
                 行频繁上下闪动。同秒桶内按 100 包桶降序，每秒最多重排一次。",
            );

            ui.separator();
            ui.label("点击列表头切换其它排序；再次点击同一列切换升/降序。");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let arrow = if self.state.sort_col == SortColumn::Activity {
                    "🔥" // 活跃度模式不显示方向箭头（语义上没有"反向")
                } else {
                    match self.state.sort_dir {
                        SortDir::Asc => "▲",
                        SortDir::Desc => "▼",
                    }
                };
                ui.label(format!(
                    "当前排序：{} {}",
                    sort_column_label(self.state.sort_col),
                    arrow,
                ));
            });
        });
        ui.add_space(4.0);

        let local_ips = self.state.current_local_ips();
        let aggregated = aggregate_by_remote(all_stats, &local_ips, self.state.cast_filter);

        // 搜索：先建立 remote_ip → searchable-blob 索引（含远端 IP、关联进程名/PID）
        // 然后过滤聚合后的列表。主机名在下面拿到后再拼进去。
        let mut search_index: HashMap<IpAddr, Vec<String>> = HashMap::new();
        let query = self.state.search.trim().to_lowercase();
        if !query.is_empty() {
            for (k, _, info) in all_stats {
                if classify_pair(k.ip1, k.ip2) != self.state.cast_filter {
                    continue;
                }
                let remote = pick_remote(k.ip1, k.ip2, &local_ips);
                let bucket = search_index.entry(remote).or_default();
                bucket.push(remote.to_string());
                if let Some(p) = info.pid {
                    bucket.push(p.to_string());
                }
                if let Some(n) = &info.name {
                    bucket.push(n.to_lowercase());
                }
            }
        }

        if aggregated.is_empty() {
            ui.label("暂无数据。");
            return;
        }

        // 给每行附加主机名（三级回退：DNS/SNI/STUN 直接 > known_services CIDR > PID 推断）
        let mut with_host: Vec<IpRow> = aggregated
            .into_iter()
            .map(|(ip, agg)| {
                let host = resolve_host_display(
                    ip,
                    &agg.pids,
                    &self.state.hostname_resolver,
                    &self.state.recent_hosts,
                );
                (ip, host, agg)
            })
            .collect();

        // 应用搜索过滤：主机名 + 已收集的 search_index
        if !query.is_empty() {
            with_host.retain(|(ip, host, _)| {
                if let Some(h) = host {
                    if h.to_lowercase().contains(&query) {
                        return true;
                    }
                }
                if let Some(blob) = search_index.get(ip) {
                    for s in blob {
                        if s.contains(&query) {
                            return true;
                        }
                    }
                }
                false
            });
            if with_host.is_empty() {
                ui.label(format!("没有匹配 \"{}\" 的条目。", self.state.search));
                return;
            }
        }

        // 按 IP 版本拆分
        let (mut v4, mut v6): (Vec<IpRow>, Vec<IpRow>) = with_host
            .into_iter()
            .partition(|(ip, _, _)| matches!(ip, IpAddr::V4(_)));

        // 用户选择的列 + 稳定 tiebreaker 排序
        sort_remote_list(&mut v4, self.state.sort_col, self.state.sort_dir);
        sort_remote_list(&mut v6, self.state.sort_col, self.state.sort_dir);

        egui::ScrollArea::vertical().show(ui, |ui| {
            self.render_ip_section(ui, "IPv4", &v4, "ip_list_v4");
            ui.add_space(8.0);
            self.render_ip_section(ui, "IPv6", &v6, "ip_list_v6");
        });
    }

    /// 渲染单个 IP 段（IPv4 或 IPv6）
    fn render_ip_section(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        rows: &[IpRow],
        grid_id: &str,
    ) {
        let header = format!("{} ({} 条)", label, rows.len());
        egui::CollapsingHeader::new(header)
            .id_salt(grid_id)
            .default_open(true)
            .show(ui, |ui| {
                if rows.is_empty() {
                    ui.label("（无数据）");
                    return;
                }

                egui::Grid::new(grid_id)
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .min_col_width(80.0)
                    .show(ui, |ui| {
                        // 主机列（首列） —— 表头自身用同样的固定宽度，
                        // 这样 Grid 不会按"最长主机名"自动撑开。
                        let host_w = self.state.host_col_width;
                        ui.scope(|ui| {
                            ui.set_min_width(host_w);
                            ui.set_max_width(host_w);
                            sort_header(ui, "主机", SortColumn::Host,
                                &mut self.state.sort_col, &mut self.state.sort_dir);
                        });
                        sort_header(ui, "远端 IP", SortColumn::RemoteIp,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
                        ui.strong("网卡");
                        sort_header(ui, "会话数", SortColumn::Flows,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
                        sort_header(ui, "发送", SortColumn::BytesSent,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
                        sort_header(ui, "接收", SortColumn::BytesReceived,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
                        sort_header(ui, "发送包", SortColumn::PacketsSent,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
                        sort_header(ui, "接收包", SortColumn::PacketsReceived,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
                        sort_header(ui, "最近活动", SortColumn::LastActivity,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
                        ui.strong("操作");
                        ui.end_row();

                        let host_w = self.state.host_col_width;
                        // 字号 ~12px，半角字符 ~7px。给个保守估计避免裁过头。
                        let max_chars = ((host_w / 7.0) as usize).max(8);
                        for (remote, host, agg) in rows {
                            // 主机：固定宽度 + 右对齐 + 长字串左截断 (保留右侧域名核心)
                            let text = host.as_deref().unwrap_or("…");
                            let display = fit_text_keep_right(text, max_chars);
                            ui.scope(|ui| {
                                ui.set_min_width(host_w);
                                ui.set_max_width(host_w);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.add(egui::Label::new(display).truncate());
                                    },
                                );
                            });
                            ui.label(format!("{}", remote));
                            let iface_text = iface_set_label(&self.state, &agg.interfaces);
                            let iface_tip = iface_set_tooltip(&self.state, &agg.interfaces);
                            ui.label(iface_text).on_hover_text(iface_tip);
                            ui.label(format!("{}", agg.flow_count));
                            ui.label(format_bytes(agg.bytes_sent));
                            ui.label(format_bytes(agg.bytes_received));
                            ui.label(format!("{}", agg.packets_sent));
                            ui.label(format!("{}", agg.packets_received));
                            ui.label(format!("{:.1}s 前", agg.last_activity_seconds_ago));

                            if ui.button("查看详情").clicked() {
                                self.state.view = View::IpDetail { remote: *remote };
                            }
                            ui.end_row();
                        }
                    });
            });
    }

    /// 第二级：某远端 IP 的协议/端口明细 + 饼图
    fn render_detail(
        &mut self,
        ui: &mut egui::Ui,
        all_stats: &[Row],
        remote: IpAddr,
    ) {
        ui.horizontal(|ui| {
            if ui.button("← 返回").clicked() {
                self.state.view = View::IpList;
            }
            ui.heading(format!("详情 · 远端 {} · {}", remote, self.state.cast_filter.label()));
        });
        ui.add_space(4.0);

        let local_ips = self.state.current_local_ips();
        let cast_filter = self.state.cast_filter;

        // 过滤出涉及该远端 IP、且类别匹配的所有条目
        let entries: Vec<Row> = all_stats
            .iter()
            .filter(|(k, _, _)| {
                if classify_pair(k.ip1, k.ip2) != cast_filter {
                    return false;
                }
                pick_remote(k.ip1, k.ip2, &local_ips) == remote
            })
            .cloned()
            .collect();

        if entries.is_empty() {
            ui.label("该远端 IP 暂无数据（可能已被清空）。");
            return;
        }

        // 构建饼图数据
        let mut by_app: HashMap<String, u64> = HashMap::new();
        let mut by_port: HashMap<String, u64> = HashMap::new();

        for (k, s, _) in &entries {
            let total = s.bytes_sent + s.bytes_received;
            *by_app.entry(format!("{}", k.app_protocol)).or_insert(0) += total;

            let remote_port = remote_port_of(k, &local_ips, remote);
            let port_label = match remote_port {
                Some(p) => format!("{} :{}", k.protocol, p),
                None => format!("{}", k.protocol),
            };
            *by_port.entry(port_label).or_insert(0) += total;
        }

        // 颜色由标签哈希决定（稳定，不再每帧变化）
        let app_values_raw: Vec<(String, u64, egui::Color32)> = by_app
            .into_iter()
            .map(|(label, v)| {
                let c = color_for_label(&label);
                (label, v, c)
            })
            .collect();

        let port_values_raw: Vec<(String, u64, egui::Color32)> = by_port
            .into_iter()
            .map(|(label, v)| {
                let c = color_for_label(&label);
                (label, v, c)
            })
            .collect();

        // Task 2：top-N 聚合 + 固定高度滚动区，避免饼图区把会话表挤出屏幕
        let app_values = cap_top_n(app_values_raw, 8);
        let port_values = cap_top_n(port_values_raw, 8);

        egui::ScrollArea::vertical()
            .id_salt("ip_detail_charts")
            .max_height(300.0)
            .show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.strong("按应用协议");
                        draw_pie_chart(ui, 220.0, &app_values);
                        ui.add_space(4.0);
                        draw_pie_legend(ui, &app_values);
                    });

                    ui.add_space(24.0);

                    ui.vertical(|ui| {
                        ui.strong("按协议 + 远端端口 (top 8)");
                        draw_pie_chart(ui, 220.0, &port_values);
                        ui.add_space(4.0);
                        draw_pie_legend(ui, &port_values);
                    });
                });
            });

        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("会话明细");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(format!(
                    "当前排序：{} {}",
                    detail_sort_column_label(self.state.detail_sort_col),
                    match self.state.detail_sort_dir {
                        SortDir::Asc => "▲",
                        SortDir::Desc => "▼",
                    }
                ));
            });
        });

        // (key, stats, remote_port, proc_info) —— 包含进程信息以便显示和按进程排序
        let mut detail_rows: Vec<(StatsKey, TrafficStats, Option<u16>, ProcessInfo)> = entries
            .iter()
            .map(|(k, s, p)| {
                (
                    k.clone(),
                    s.clone(),
                    remote_port_of(k, &local_ips, remote),
                    p.clone(),
                )
            })
            .collect();

        sort_detail_list(
            &mut detail_rows,
            self.state.detail_sort_col,
            self.state.detail_sort_dir,
        );

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("detail_table")
                .striped(true)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    ui.strong("网卡");
                    detail_sort_header(ui, "协议", DetailSortColumn::Protocol,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "应用协议", DetailSortColumn::AppProtocol,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "远端端口", DetailSortColumn::RemotePort,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "进程", DetailSortColumn::Process,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "发送", DetailSortColumn::BytesSent,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "接收", DetailSortColumn::BytesReceived,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "发送包", DetailSortColumn::PacketsSent,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "接收包", DetailSortColumn::PacketsReceived,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "最后活跃", DetailSortColumn::LastActivity,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    ui.end_row();

                    for (key, s, port, proc_info) in &detail_rows {
                        let iface_short = iface_short_label(&self.state, &key.interface);
                        ui.label(iface_short).on_hover_text(&key.interface);
                        ui.label(format!("{}", key.protocol));
                        // OTHER 时展示 "?端口/L4"，方便后续查漏补缺
                        ui.label(app_proto_label(key, *port));
                        ui.label(match port {
                            Some(p) => format!("{}", p),
                            None => "-".to_string(),
                        });
                        ui.label(proc_info.name.clone().unwrap_or_else(|| "未知".to_string()));
                        ui.label(format_bytes(s.bytes_sent));
                        ui.label(format_bytes(s.bytes_received));
                        ui.label(format!("{}", s.packets_sent));
                        ui.label(format!("{}", s.packets_received));
                        ui.label(format!("{:.2}s", s.last_activity_seconds_ago()));
                        ui.end_row();
                    }
                });
        });
    }

    /// 按进程模式 · 第一级：所有进程聚合列表
    fn render_process_list(&mut self, ui: &mut egui::Ui, all_stats: &[Row]) {
        ui.heading("实时流量统计 · 按进程");
        ui.horizontal(|ui| {
            ui.label("点击行查看该进程所有会话明细；点击列头切换排序。");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(format!(
                    "当前排序：{} {}",
                    proc_sort_column_label(self.state.proc_sort_col),
                    match self.state.proc_sort_dir {
                        SortDir::Asc => "▲",
                        SortDir::Desc => "▼",
                    }
                ));
            });
        });
        ui.add_space(4.0);

        let mut rows = aggregate_by_process(all_stats);
        if rows.is_empty() {
            ui.label("暂无数据。");
            return;
        }

        // 搜索过滤：匹配 PID / 进程名 / 该进程关联的远端 IP / 主机名
        let query = self.state.search.trim().to_lowercase();
        if !query.is_empty() {
            // 预先按 pid 收集所属的远端 IP 与主机名
            let local_ips = self.state.current_local_ips();
            let mut proc_index: HashMap<Option<u32>, Vec<String>> = HashMap::new();
            for (k, _, info) in all_stats {
                let remote = pick_remote(k.ip1, k.ip2, &local_ips);
                let bucket = proc_index.entry(info.pid).or_default();
                bucket.push(remote.to_string());
                if let Some(host) = self.state.hostname_resolver.get(remote) {
                    bucket.push(host.to_lowercase());
                }
            }

            rows.retain(|p| {
                if let Some(pid) = p.pid {
                    if pid.to_string().contains(&query) {
                        return true;
                    }
                }
                if let Some(n) = &p.name {
                    if n.to_lowercase().contains(&query) {
                        return true;
                    }
                }
                if let Some(blob) = proc_index.get(&p.pid) {
                    for s in blob {
                        if s.contains(&query) {
                            return true;
                        }
                    }
                }
                false
            });

            if rows.is_empty() {
                ui.label(format!("没有匹配 \"{}\" 的进程。", self.state.search));
                return;
            }
        }

        sort_process_list(&mut rows, self.state.proc_sort_col, self.state.proc_sort_dir);

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("proc_table")
                .striped(true)
                .spacing([12.0, 6.0])
                .min_col_width(70.0)
                .show(ui, |ui| {
                    proc_sort_header(ui, "PID", ProcSortColumn::Pid,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    proc_sort_header(ui, "进程名", ProcSortColumn::Name,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    ui.strong("网卡");
                    proc_sort_header(ui, "会话数", ProcSortColumn::Flows,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    proc_sort_header(ui, "发送", ProcSortColumn::BytesSent,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    proc_sort_header(ui, "接收", ProcSortColumn::BytesReceived,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    proc_sort_header(ui, "发送包", ProcSortColumn::PacketsSent,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    proc_sort_header(ui, "接收包", ProcSortColumn::PacketsReceived,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    proc_sort_header(ui, "最近活动", ProcSortColumn::LastActivity,
                        &mut self.state.proc_sort_col, &mut self.state.proc_sort_dir);
                    ui.strong("操作");
                    ui.end_row();

                    for row in &rows {
                        ui.label(match row.pid {
                            Some(p) => format!("{}", p),
                            None => "-".to_string(),
                        });
                        ui.label(row.name.clone().unwrap_or_else(|| "未识别".to_string()));
                        let iface_text = iface_set_label(&self.state, &row.interfaces);
                        let iface_tip = iface_set_tooltip(&self.state, &row.interfaces);
                        ui.label(iface_text).on_hover_text(iface_tip);
                        ui.label(format!("{}", row.flow_count));
                        ui.label(format_bytes(row.bytes_sent));
                        ui.label(format_bytes(row.bytes_received));
                        ui.label(format!("{}", row.packets_sent));
                        ui.label(format!("{}", row.packets_received));
                        ui.label(format!("{:.1}s 前", row.last_activity_seconds_ago));

                        if ui.button("查看会话").clicked() {
                            self.state.view = View::ProcessDetail {
                                pid: row.pid,
                                name: row.name.clone(),
                            };
                        }
                        ui.end_row();
                    }
                });
        });
    }

    /// 按进程模式 · 第二级：单个进程的所有会话明细 + 饼图
    fn render_process_detail(
        &mut self,
        ui: &mut egui::Ui,
        all_stats: &[Row],
        pid: Option<u32>,
        name: Option<&str>,
    ) {
        ui.horizontal(|ui| {
            if ui.button("← 返回").clicked() {
                self.state.view = View::ProcessList;
            }
            let title = match (pid, name) {
                (Some(p), Some(n)) => format!("详情 · 进程 {} (PID {})", n, p),
                (Some(p), None) => format!("详情 · PID {}", p),
                (None, _) => "详情 · 未识别进程".to_string(),
            };
            ui.heading(title);
        });
        ui.add_space(4.0);

        let local_ips = self.state.current_local_ips();

        // 过滤出此进程的所有会话（PID 现在在旁路的 ProcessInfo 里）
        let entries: Vec<Row> = all_stats
            .iter()
            .filter(|(_, _, p)| p.pid == pid)
            .cloned()
            .collect();

        if entries.is_empty() {
            ui.label("该进程暂无数据（可能已被清空或进程已退出）。");
            return;
        }

        // 饼图数据：按应用协议 + 按远端 IP
        let mut by_app: HashMap<String, u64> = HashMap::new();
        let mut by_remote: HashMap<String, u64> = HashMap::new();
        for (k, s, _) in &entries {
            let total = s.bytes_sent + s.bytes_received;
            *by_app.entry(format!("{}", k.app_protocol)).or_insert(0) += total;
            let remote = pick_remote(k.ip1, k.ip2, &local_ips);
            *by_remote.entry(format!("{}", remote)).or_insert(0) += total;
        }

        let app_values_raw: Vec<(String, u64, egui::Color32)> = by_app
            .into_iter()
            .map(|(label, v)| {
                let c = color_for_label(&label);
                (label, v, c)
            })
            .collect();

        let remote_values_raw: Vec<(String, u64, egui::Color32)> = by_remote
            .into_iter()
            .map(|(label, v)| {
                let c = color_for_label(&label);
                (label, v, c)
            })
            .collect();

        // Task 2 修复：远端 IP 在某些进程下可能上百个，
        // 直接把所有图例堆下来会把"会话明细"挤出屏幕。
        // 解决：(a) 用 top-N 聚合，余下并入"其它"；(b) 整个饼图区固定高度可滚动
        let app_values = cap_top_n(app_values_raw, 8);
        let remote_values = cap_top_n(remote_values_raw, 8);

        egui::ScrollArea::vertical()
            .id_salt("proc_detail_charts")
            .max_height(300.0)
            .show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.strong("按应用协议");
                        draw_pie_chart(ui, 220.0, &app_values);
                        ui.add_space(4.0);
                        draw_pie_legend(ui, &app_values);
                    });
                    ui.add_space(24.0);
                    ui.vertical(|ui| {
                        ui.strong("按远端 IP (top 8)");
                        draw_pie_chart(ui, 220.0, &remote_values);
                        ui.add_space(4.0);
                        draw_pie_legend(ui, &remote_values);
                    });
                });
            });

        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("会话明细");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(format!(
                    "当前排序：{} {}",
                    detail_sort_column_label(self.state.detail_sort_col),
                    match self.state.detail_sort_dir {
                        SortDir::Asc => "▲",
                        SortDir::Desc => "▼",
                    }
                ));
            });
        });

        let mut detail_rows: Vec<(StatsKey, TrafficStats, Option<u16>, ProcessInfo)> = entries
            .iter()
            .map(|(k, s, p)| {
                let remote = pick_remote(k.ip1, k.ip2, &local_ips);
                (
                    k.clone(),
                    s.clone(),
                    remote_port_of(k, &local_ips, remote),
                    p.clone(),
                )
            })
            .collect();

        sort_detail_list(
            &mut detail_rows,
            self.state.detail_sort_col,
            self.state.detail_sort_dir,
        );

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("proc_detail_table")
                .striped(true)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    ui.strong("网卡");
                    detail_sort_header(ui, "协议", DetailSortColumn::Protocol,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "应用协议", DetailSortColumn::AppProtocol,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "远端端口", DetailSortColumn::RemotePort,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    ui.strong("远端 IP");
                    detail_sort_header(ui, "发送", DetailSortColumn::BytesSent,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "接收", DetailSortColumn::BytesReceived,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "发送包", DetailSortColumn::PacketsSent,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "接收包", DetailSortColumn::PacketsReceived,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    detail_sort_header(ui, "最后活跃", DetailSortColumn::LastActivity,
                        &mut self.state.detail_sort_col, &mut self.state.detail_sort_dir);
                    ui.end_row();

                    for (key, s, port, _proc) in &detail_rows {
                        let iface_short = iface_short_label(&self.state, &key.interface);
                        ui.label(iface_short).on_hover_text(&key.interface);
                        ui.label(format!("{}", key.protocol));
                        ui.label(app_proto_label(key, *port));
                        ui.label(match port {
                            Some(p) => format!("{}", p),
                            None => "-".to_string(),
                        });
                        let remote = pick_remote(key.ip1, key.ip2, &local_ips);
                        ui.label(format!("{}", remote));
                        ui.label(format_bytes(s.bytes_sent));
                        ui.label(format_bytes(s.bytes_received));
                        ui.label(format!("{}", s.packets_sent));
                        ui.label(format!("{}", s.packets_received));
                        ui.label(format!("{:.2}s", s.last_activity_seconds_ago()));
                        ui.end_row();
                    }
                });
        });
    }

    /// 主机名缓存页：列出所有嗅探得到的 (ip → 主机名) 映射
    /// 数据源：DNS 响应 (A/AAAA) + TLS ClientHello 的 SNI 扩展
    fn render_dns_cache(&mut self, ui: &mut egui::Ui) {
        let mut entries = self.state.hostname_resolver.authoritative_entries();
        let total = entries.len();

        ui.horizontal(|ui| {
            ui.heading(format!("主机名缓存 · {} 条", total));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(format!(
                    "当前排序：{} {}",
                    match self.state.dns_sort_col {
                        DnsSortColumn::Ip => "IP",
                        DnsSortColumn::Hostname => "主机名",
                    },
                    match self.state.dns_sort_dir {
                        SortDir::Asc => "▲",
                        SortDir::Desc => "▼",
                    }
                ));
            });
        });
        ui.label(
            "数据源：① DNS 响应中的 A/AAAA 记录  \
             ② TLS ClientHello 的 SNI 扩展（支持 TCP 分片重组）  \
             ③ STUN SOFTWARE 属性（WebRTC 实时通信场景下的 SDK/应用名兜底）。",
        );
        ui.add_space(4.0);

        // 搜索过滤
        let query = self.state.search.trim().to_lowercase();
        if !query.is_empty() {
            entries.retain(|(ip, name)| {
                ip.to_string().to_lowercase().contains(&query)
                    || name.to_lowercase().contains(&query)
            });
        }

        // 排序（始终附加 IP 字节序作为稳定 tiebreaker，避免 HashMap 顺序导致每帧抖动）
        let dir = self.state.dns_sort_dir;
        let col = self.state.dns_sort_col;
        entries.sort_by(|a, b| {
            let primary = match col {
                DnsSortColumn::Ip => cmp_ip(&a.0, &b.0),
                DnsSortColumn::Hostname => a.1.cmp(&b.1),
            };
            let primary = match dir {
                SortDir::Asc => primary,
                SortDir::Desc => primary.reverse(),
            };
            primary.then_with(|| cmp_ip(&a.0, &b.0))
        });

        if entries.is_empty() {
            if total == 0 {
                ui.label("暂无数据。开始抓包后，每次系统/应用发起 DNS 查询并收到响应时，对应的域名都会出现在这里。");
            } else {
                ui.label(format!("没有匹配 \"{}\" 的条目。", self.state.search));
            }
            return;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("dns_cache_table")
                .striped(true)
                .spacing([14.0, 6.0])
                .min_col_width(80.0)
                .show(ui, |ui| {
                    dns_sort_header(ui, "IP", DnsSortColumn::Ip,
                        &mut self.state.dns_sort_col, &mut self.state.dns_sort_dir);
                    dns_sort_header(ui, "主机名", DnsSortColumn::Hostname,
                        &mut self.state.dns_sort_col, &mut self.state.dns_sort_dir);
                    ui.end_row();

                    for (ip, name) in &entries {
                        ui.label(ip.to_string());
                        ui.label(name);
                        ui.end_row();
                    }
                });
        });
    }
}

/// DNS 表的可点击排序表头
fn dns_sort_header(
    ui: &mut egui::Ui,
    label: &str,
    col: DnsSortColumn,
    cur_col: &mut DnsSortColumn,
    cur_dir: &mut SortDir,
) {
    let arrow = if *cur_col == col {
        match *cur_dir {
            SortDir::Asc => " ▲",
            SortDir::Desc => " ▼",
        }
    } else {
        ""
    };
    let text = format!("{}{}", label, arrow);
    let selected = *cur_col == col;
    if ui.selectable_label(selected, egui::RichText::new(text).strong()).clicked() {
        if *cur_col == col {
            *cur_dir = cur_dir.toggle();
        } else {
            *cur_col = col;
            *cur_dir = SortDir::Asc;
        }
    }
}

/// 详情排序列的中文标签
fn detail_sort_column_label(col: DetailSortColumn) -> &'static str {
    match col {
        DetailSortColumn::Protocol => "协议",
        DetailSortColumn::AppProtocol => "应用协议",
        DetailSortColumn::RemotePort => "远端端口",
        DetailSortColumn::Process => "进程",
        DetailSortColumn::BytesSent => "发送字节",
        DetailSortColumn::BytesReceived => "接收字节",
        DetailSortColumn::PacketsSent => "发送包",
        DetailSortColumn::PacketsReceived => "接收包",
        DetailSortColumn::LastActivity => "最后活跃",
    }
}

/// 详情页可点击表头
fn detail_sort_header(
    ui: &mut egui::Ui,
    label: &str,
    col: DetailSortColumn,
    cur_col: &mut DetailSortColumn,
    cur_dir: &mut SortDir,
) {
    let arrow = if *cur_col == col {
        match *cur_dir {
            SortDir::Asc => " ▲",
            SortDir::Desc => " ▼",
        }
    } else {
        ""
    };
    let text = format!("{}{}", label, arrow);
    let selected = *cur_col == col;
    if ui.selectable_label(selected, egui::RichText::new(text).strong()).clicked() {
        if *cur_col == col {
            *cur_dir = cur_dir.toggle();
        } else {
            *cur_col = col;
            *cur_dir = match col {
                DetailSortColumn::Protocol
                | DetailSortColumn::AppProtocol
                | DetailSortColumn::RemotePort
                | DetailSortColumn::Process
                | DetailSortColumn::LastActivity => SortDir::Asc,
                _ => SortDir::Desc, // 数值列默认降序
            };
        }
    }
}

/// 对详情条目排序
/// 关键：附加稳定 tiebreaker（协议名 + 远端端口），避免 HashMap 顺序或相等值导致每帧抖动
fn sort_detail_list(
    list: &mut Vec<(StatsKey, TrafficStats, Option<u16>, ProcessInfo)>,
    col: DetailSortColumn,
    dir: SortDir,
) {
    use std::cmp::Ordering;

    list.sort_by(|a, b| {
        let primary: Ordering = match col {
            DetailSortColumn::Protocol => format!("{}", a.0.protocol).cmp(&format!("{}", b.0.protocol)),
            DetailSortColumn::AppProtocol => {
                format!("{}", a.0.app_protocol).cmp(&format!("{}", b.0.app_protocol))
            }
            DetailSortColumn::RemotePort => a.2.unwrap_or(0).cmp(&b.2.unwrap_or(0)),
            DetailSortColumn::Process => {
                // 从旁路的 ProcessInfo 取名字（之前是 StatsKey.app_name —— 已重构）
                let an = a.3.name.as_deref().unwrap_or("");
                let bn = b.3.name.as_deref().unwrap_or("");
                an.cmp(bn)
            }
            DetailSortColumn::BytesSent => a.1.bytes_sent.cmp(&b.1.bytes_sent),
            DetailSortColumn::BytesReceived => a.1.bytes_received.cmp(&b.1.bytes_received),
            DetailSortColumn::PacketsSent => a.1.packets_sent.cmp(&b.1.packets_sent),
            DetailSortColumn::PacketsReceived => a.1.packets_received.cmp(&b.1.packets_received),
            DetailSortColumn::LastActivity => a
                .1
                .last_activity_seconds_ago()
                .partial_cmp(&b.1.last_activity_seconds_ago())
                .unwrap_or(Ordering::Equal),
        };

        let primary = match dir {
            SortDir::Asc => primary,
            SortDir::Desc => primary.reverse(),
        };

        primary
            .then_with(|| format!("{}", a.0.protocol).cmp(&format!("{}", b.0.protocol)))
            .then_with(|| a.2.unwrap_or(0).cmp(&b.2.unwrap_or(0)))
    });
}

/// 排序列的中文标签
fn sort_column_label(col: SortColumn) -> &'static str {
    match col {
        SortColumn::Host => "主机",
        SortColumn::RemoteIp => "远端 IP",
        SortColumn::Flows => "会话数",
        SortColumn::BytesSent => "发送字节",
        SortColumn::BytesReceived => "接收字节",
        SortColumn::PacketsSent => "发送包",
        SortColumn::PacketsReceived => "接收包",
        SortColumn::LastActivity => "最近活动",
        SortColumn::Activity => "活跃度(综合)",
    }
}

/// 可点击的表头：点击切换排序列；再次点击同一列切换升/降序
fn sort_header(
    ui: &mut egui::Ui,
    label: &str,
    col: SortColumn,
    cur_col: &mut SortColumn,
    cur_dir: &mut SortDir,
) {
    let arrow = if *cur_col == col {
        match *cur_dir {
            SortDir::Asc => " ▲",
            SortDir::Desc => " ▼",
        }
    } else {
        ""
    };
    let text = format!("{}{}", label, arrow);
    let selected = *cur_col == col;
    if ui.selectable_label(selected, egui::RichText::new(text).strong()).clicked() {
        if *cur_col == col {
            *cur_dir = cur_dir.toggle();
        } else {
            *cur_col = col;
            // 切换到新列时，数值列默认降序更有用，IP/活动时间默认升序
            *cur_dir = match col {
                SortColumn::Host | SortColumn::RemoteIp | SortColumn::LastActivity => {
                    SortDir::Asc
                }
                _ => SortDir::Desc,
            };
        }
    }
}

/// 取 StatsKey 中 "远端那一侧" 的端口
fn remote_port_of(key: &StatsKey, local_ips: &[IpAddr], remote: IpAddr) -> Option<u16> {
    // 归一化的 StatsKey 中 (ip1, port1) 和 (ip2, port2) 是配对的
    if key.ip1 == remote {
        key.port1
    } else if key.ip2 == remote {
        key.port2
    } else {
        // 兜底：从本机视角推断
        if local_ips.contains(&key.ip1) {
            key.port2
        } else if local_ips.contains(&key.ip2) {
            key.port1
        } else {
            key.port1
        }
    }
}

// =================== 进程聚合 / 排序 ===================

/// 把所有 Row 按 ProcessInfo.pid 聚合
fn aggregate_by_process(rows: &[Row]) -> Vec<ProcessAggregate> {
    let mut map: HashMap<Option<u32>, ProcessAggregate> = HashMap::new();

    for (key, st, proc_info) in rows {
        let entry = map.entry(proc_info.pid).or_default();
        entry.pid = proc_info.pid;
        // 名字以"任一带名字的条目"为准（同一 PID 名字应一致）
        if entry.name.is_none() && proc_info.name.is_some() {
            entry.name = proc_info.name.clone();
        }
        entry.bytes_sent += st.bytes_sent;
        entry.bytes_received += st.bytes_received;
        entry.packets_sent += st.packets_sent;
        entry.packets_received += st.packets_received;
        entry.flow_count += 1;
        entry.interfaces.insert(key.interface.clone());

        let secs = st.last_activity_seconds_ago();
        if entry.flow_count == 1 || secs < entry.last_activity_seconds_ago {
            entry.last_activity_seconds_ago = secs;
        }
    }

    map.into_values().collect()
}

/// 进程列表排序（始终附加 PID + 名字作为稳定 tiebreaker，避免抖动）
fn sort_process_list(list: &mut Vec<ProcessAggregate>, col: ProcSortColumn, dir: SortDir) {
    use std::cmp::Ordering;

    list.sort_by(|a, b| {
        let primary: Ordering = match col {
            ProcSortColumn::Pid => a.pid.unwrap_or(u32::MAX).cmp(&b.pid.unwrap_or(u32::MAX)),
            ProcSortColumn::Name => {
                let an = a.name.as_deref().unwrap_or("");
                let bn = b.name.as_deref().unwrap_or("");
                an.cmp(bn)
            }
            ProcSortColumn::Flows => a.flow_count.cmp(&b.flow_count),
            ProcSortColumn::BytesSent => a.bytes_sent.cmp(&b.bytes_sent),
            ProcSortColumn::BytesReceived => a.bytes_received.cmp(&b.bytes_received),
            ProcSortColumn::PacketsSent => a.packets_sent.cmp(&b.packets_sent),
            ProcSortColumn::PacketsReceived => a.packets_received.cmp(&b.packets_received),
            ProcSortColumn::LastActivity => a
                .last_activity_seconds_ago
                .partial_cmp(&b.last_activity_seconds_ago)
                .unwrap_or(Ordering::Equal),
        };
        let primary = match dir {
            SortDir::Asc => primary,
            SortDir::Desc => primary.reverse(),
        };
        primary
            .then_with(|| a.pid.unwrap_or(u32::MAX).cmp(&b.pid.unwrap_or(u32::MAX)))
            .then_with(|| {
                a.name.as_deref().unwrap_or("").cmp(b.name.as_deref().unwrap_or(""))
            })
    });
}

fn proc_sort_column_label(col: ProcSortColumn) -> &'static str {
    match col {
        ProcSortColumn::Pid => "PID",
        ProcSortColumn::Name => "进程名",
        ProcSortColumn::Flows => "会话数",
        ProcSortColumn::BytesSent => "发送字节",
        ProcSortColumn::BytesReceived => "接收字节",
        ProcSortColumn::PacketsSent => "发送包",
        ProcSortColumn::PacketsReceived => "接收包",
        ProcSortColumn::LastActivity => "最近活动",
    }
}

fn proc_sort_header(
    ui: &mut egui::Ui,
    label: &str,
    col: ProcSortColumn,
    cur_col: &mut ProcSortColumn,
    cur_dir: &mut SortDir,
) {
    let arrow = if *cur_col == col {
        match *cur_dir {
            SortDir::Asc => " ▲",
            SortDir::Desc => " ▼",
        }
    } else {
        ""
    };
    let text = format!("{}{}", label, arrow);
    let selected = *cur_col == col;
    if ui.selectable_label(selected, egui::RichText::new(text).strong()).clicked() {
        if *cur_col == col {
            *cur_dir = cur_dir.toggle();
        } else {
            *cur_col = col;
            *cur_dir = match col {
                ProcSortColumn::Pid
                | ProcSortColumn::Name
                | ProcSortColumn::LastActivity => SortDir::Asc,
                _ => SortDir::Desc,
            };
        }
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1200.0, 800.0])
            .with_min_inner_size([800.0, 600.0]),
        ..Default::default()
    };

    eframe::run_native(
        "NetMon - Network Monitor",
        options,
        Box::new(|cc| Ok(Box::new(NetMonApp::new(cc)))),
    )
}

// ===========================================================================
//                            单元测试
// ===========================================================================
#[cfg(test)]
mod sort_tests {
    use super::*;
    use netmon_core::{ApplicationProtocol, Protocol};
    use std::collections::BTreeSet;

    /// 构造一个最小可用的 IpRow，方便表驱动测试
    fn mk(ip: &str, secs_ago: f64, pkts_rx: u64) -> IpRow {
        let agg = RemoteAggregate {
            bytes_sent: 0,
            bytes_received: 0,
            packets_sent: 0,
            packets_received: pkts_rx,
            flow_count: 1,
            last_activity_seconds_ago: secs_ago,
            pids: Default::default(),
            interfaces: BTreeSet::new(),
        };
        (ip.parse().unwrap(), None, agg)
    }

    fn ips_in_order(list: &[IpRow]) -> Vec<String> {
        list.iter().map(|r| r.0.to_string()).collect()
    }

    /// Activity 排序：更新的桶（secs_ago 更小）必须排在更旧的之前。
    #[test]
    fn activity_newer_bucket_above_older() {
        let mut rows = vec![
            mk("10.0.0.1", 5.5, 1000), // 桶 5，包多
            mk("10.0.0.2", 0.3, 10),   // 桶 0，包少
            mk("10.0.0.3", 2.1, 500),  // 桶 2
        ];
        sort_remote_list(&mut rows, SortColumn::Activity, SortDir::Asc);
        assert_eq!(ips_in_order(&rows), vec!["10.0.0.2", "10.0.0.3", "10.0.0.1"]);
    }

    /// Activity 排序：同一秒桶里，packets_received 多的（同 100 包桶）在前。
    #[test]
    fn activity_same_bucket_busier_above() {
        let mut rows = vec![
            mk("10.0.0.1", 0.2, 50),    // 桶 0 / 包桶 0
            mk("10.0.0.2", 0.5, 1500),  // 桶 0 / 包桶 15
            mk("10.0.0.3", 0.8, 800),   // 桶 0 / 包桶 8
        ];
        sort_remote_list(&mut rows, SortColumn::Activity, SortDir::Asc);
        // 同 act 桶 → 按 pkt 桶降序
        assert_eq!(ips_in_order(&rows), vec!["10.0.0.2", "10.0.0.3", "10.0.0.1"]);
    }

    /// 关键反闪动测试：100 包桶内的微小抖动不应改变相对顺序。
    /// 模拟连续两帧：A 收到 5 个新包但和 B 仍在同一 100 包桶 → 顺序不变。
    #[test]
    fn activity_same_pkt_bucket_no_flicker() {
        // 帧 1：A 比 B 包多但同在 100 桶里 (1450 / 100 = 14, 1490 / 100 = 14)
        let mut frame1 = vec![
            mk("10.0.0.1", 0.5, 1450),
            mk("10.0.0.2", 0.5, 1490),
        ];
        sort_remote_list(&mut frame1, SortColumn::Activity, SortDir::Asc);
        let order1 = ips_in_order(&frame1);

        // 帧 2：A 多收了 30 个包（1480 vs 1490），仍在桶 14；
        // 如果顺序变了 = 出现了闪动
        let mut frame2 = vec![
            mk("10.0.0.1", 0.5, 1480),
            mk("10.0.0.2", 0.5, 1490),
        ];
        sort_remote_list(&mut frame2, SortColumn::Activity, SortDir::Asc);
        let order2 = ips_in_order(&frame2);

        assert_eq!(order1, order2, "同一 100 包桶内的微小抖动不应改变顺序");
    }

    /// 跨 100 包桶时应出现一次重排（这是预期的、肉眼一次性的变化，不是闪动）
    #[test]
    fn activity_crossing_pkt_bucket_does_reorder() {
        // 帧 1：A = 99 (桶 0), B = 50 (桶 0) → 同桶, IP tiebreaker
        let mut frame1 = vec![
            mk("10.0.0.1", 0.5, 99),
            mk("10.0.0.2", 0.5, 50),
        ];
        sort_remote_list(&mut frame1, SortColumn::Activity, SortDir::Asc);

        // 帧 2：A = 105 (桶 1), B = 50 (桶 0) → A 跨桶上去了
        let mut frame2 = vec![
            mk("10.0.0.1", 0.5, 105),
            mk("10.0.0.2", 0.5, 50),
        ];
        sort_remote_list(&mut frame2, SortColumn::Activity, SortDir::Asc);

        // 帧 2 中 A 应在前（桶 1 > 桶 0，包桶降序排在前）
        assert_eq!(ips_in_order(&frame2), vec!["10.0.0.1", "10.0.0.2"]);
    }

    /// IP tiebreaker：完全相同的 (act_bucket, pkt_bucket) 必须用 IP 升序兜底
    #[test]
    fn activity_ip_tiebreaker_when_all_equal() {
        let mut rows = vec![
            mk("10.0.0.5", 0.2, 50),
            mk("10.0.0.1", 0.4, 80),
            mk("10.0.0.3", 0.9, 30),
        ];
        sort_remote_list(&mut rows, SortColumn::Activity, SortDir::Asc);
        // 全在桶 0/包桶 0 → 按 IP 升序
        assert_eq!(ips_in_order(&rows), vec!["10.0.0.1", "10.0.0.3", "10.0.0.5"]);
    }

    /// count_active_flows: 阈值之内的算活跃
    #[test]
    fn count_active_flows_basic() {
        use std::time::Instant;
        let now = Instant::now();
        let mk_stats = |secs_ago: f64| -> TrafficStats {
            TrafficStats {
                bytes_sent: 0,
                bytes_received: 0,
                packets_sent: 0,
                packets_received: 0,
                last_activity: now - std::time::Duration::from_secs_f64(secs_ago),
            }
        };
        let mk_key = |ip2: &str| StatsKey {
            interface: "eth0".into(),
            ip1: "10.0.0.1".parse().unwrap(),
            ip2: ip2.parse().unwrap(),
            port1: None,
            port2: None,
            protocol: Protocol::TCP,
            app_protocol: ApplicationProtocol::HTTPS,
        };

        let rows: Vec<Row> = vec![
            (mk_key("10.0.0.2"), mk_stats(0.5), ProcessInfo::default()),  // 活跃
            (mk_key("10.0.0.3"), mk_stats(4.9), ProcessInfo::default()),  // 活跃（边界内）
            (mk_key("10.0.0.4"), mk_stats(5.1), ProcessInfo::default()),  // 不活跃
            (mk_key("10.0.0.5"), mk_stats(30.0), ProcessInfo::default()), // 不活跃
        ];
        assert_eq!(count_active_flows(&rows), 2);
    }
}
