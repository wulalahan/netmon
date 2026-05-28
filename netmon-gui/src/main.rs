use eframe::egui;
use netmon_core::{PacketCapturer, StatsCollector, PacketInfo, StatsKey, TrafficStats};
use netmon_process::{PlatformResolver, ProcessResolver};
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 网卡条目（友好显示）
#[derive(Debug, Clone)]
struct InterfaceInfo {
    /// 用于底层 capture 的真实名（Windows 下是 \Device\NPF_{...}）
    name: String,
    /// 给用户看的标签：友好名 + IP
    label: String,
    /// 该网卡的所有本机 IP（IPv4 + IPv6）
    ips: Vec<IpAddr>,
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

/// 当前查看的视图层级
#[derive(Debug, Clone, PartialEq, Eq)]
enum View {
    /// 第一级：按远端 IP 聚合的列表
    IpList,
    /// 第二级：某一远端 IP 的协议/端口明细 + 饼图
    Detail { remote: IpAddr },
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
}

/// 应用程序状态
struct AppState {
    capturer: Option<PacketCapturer>,
    stats_collector: Arc<StatsCollector>,
    resolver: Arc<Mutex<PlatformResolver>>,
    /// 所有可选网卡（含友好标签）
    interfaces_info: Vec<InterfaceInfo>,
    selected_interface: String,
    is_capturing: bool,
    last_update: Instant,
    refresh_interval: f32,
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
}

/// IP 列表可排序的列
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    RemoteIp,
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
                }
            })
            .collect();

        // 默认优选第一张有 IP 的网卡；找不到则取第一张
        let default = interfaces_info
            .iter()
            .find(|i| !i.ips.is_empty())
            .or_else(|| interfaces_info.first());
        let selected_interface = default.map(|i| i.name.clone()).unwrap_or_default();

        Self {
            capturer: Some(capturer),
            stats_collector: Arc::new(StatsCollector::new()),
            resolver: Arc::new(Mutex::new(PlatformResolver::new())),
            interfaces_info,
            selected_interface,
            is_capturing: false,
            last_update: Instant::now(),
            refresh_interval: 1.0,
            view: View::IpList,
            cast_filter: CastType::Unicast,
            // 默认按远端 IP 升序：稳定排序，不会因为流量变化而每帧重排
            sort_col: SortColumn::RemoteIp,
            sort_dir: SortDir::Asc,
            // 详情页默认按协议升序，同样是稳定排序
            detail_sort_col: DetailSortColumn::Protocol,
            detail_sort_dir: SortDir::Asc,
        }
    }

    fn current_local_ips(&self) -> Vec<IpAddr> {
        self.interfaces_info
            .iter()
            .find(|i| i.name == self.selected_interface)
            .map(|i| i.ips.clone())
            .unwrap_or_default()
    }

    fn current_interface_label(&self) -> String {
        self.interfaces_info
            .iter()
            .find(|i| i.name == self.selected_interface)
            .map(|i| i.label.clone())
            .unwrap_or_else(|| self.selected_interface.clone())
    }

    fn start_capture(&mut self) {
        if self.is_capturing {
            return;
        }

        let interface_name = self.selected_interface.clone();
        let stats = self.stats_collector.clone();
        let resolver = self.resolver.clone();

        if let Some(capturer) = &mut self.capturer {
            match capturer.start_capture(&interface_name, move |packet_info: PacketInfo| {
                let resolver_guard = resolver.lock().unwrap();

                let (pid, app_name) = if let Some(pid) = resolver_guard.resolve_pid(&packet_info.flow_key) {
                    let name = resolver_guard.pid_to_name(pid);
                    (Some(pid), name)
                } else {
                    (None, None)
                };

                stats.process_packet(&packet_info, pid, app_name);
            }) {
                Ok(()) => {
                    self.is_capturing = true;
                    log::info!("Started capturing on interface: {}", interface_name);
                }
                Err(e) => {
                    log::error!("Failed to start capture: {}", e);
                }
            }
        }
    }

    fn stop_capture(&mut self) {
        if let Some(capturer) = &mut self.capturer {
            capturer.stop();
            self.is_capturing = false;
            log::info!("Stopped capturing");
        }
    }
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
        env_logger::init();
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

/// 按远端 IP 聚合（先按 cast 过滤）。返回未排序的结果，由调用方决定排序方式。
fn aggregate_by_remote(
    stats: &[(StatsKey, TrafficStats)],
    local_ips: &[IpAddr],
    cast_filter: CastType,
) -> Vec<(IpAddr, RemoteAggregate)> {
    let mut map: HashMap<IpAddr, RemoteAggregate> = HashMap::new();

    for (key, st) in stats {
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
fn sort_remote_list(list: &mut Vec<(IpAddr, RemoteAggregate)>, col: SortColumn, dir: SortDir) {
    use std::cmp::Ordering;

    list.sort_by(|a, b| {
        // 主键比较（始终按升序计算，最后用 dir 反转）
        let primary: Ordering = match col {
            SortColumn::RemoteIp => cmp_ip(&a.0, &b.0),
            SortColumn::Flows => a.1.flow_count.cmp(&b.1.flow_count),
            SortColumn::BytesSent => a.1.bytes_sent.cmp(&b.1.bytes_sent),
            SortColumn::BytesReceived => a.1.bytes_received.cmp(&b.1.bytes_received),
            SortColumn::PacketsSent => a.1.packets_sent.cmp(&b.1.packets_sent),
            SortColumn::PacketsReceived => a.1.packets_received.cmp(&b.1.packets_received),
            SortColumn::LastActivity => a
                .1
                .last_activity_seconds_ago
                .partial_cmp(&b.1.last_activity_seconds_ago)
                .unwrap_or(Ordering::Equal),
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
        if self.state.last_update.elapsed() >= Duration::from_secs_f32(self.state.refresh_interval) {
            if let Ok(mut resolver) = self.state.resolver.lock() {
                resolver.refresh();
            }
            self.state.last_update = Instant::now();
            ctx.request_repaint();
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("NetMon - 网络流量监控");
            ui.separator();

            // 控制栏
            ui.horizontal(|ui| {
                ui.label("选择网卡:");

                // 改动 1：ComboBox 显示 友好名 + IP
                let current_label = self.state.current_interface_label();
                let interfaces_info = self.state.interfaces_info.clone();
                egui::ComboBox::from_id_salt("interface")
                    .width(420.0)
                    .selected_text(current_label)
                    .show_ui(ui, |ui| {
                        for info in &interfaces_info {
                            ui.selectable_value(
                                &mut self.state.selected_interface,
                                info.name.clone(),
                                &info.label,
                            );
                        }
                    });

                if !self.state.is_capturing {
                    if ui.button("开始捕获").clicked() {
                        self.state.start_capture();
                    }
                } else {
                    if ui.button("停止捕获").clicked() {
                        self.state.stop_capture();
                    }
                }

                if ui.button("清空统计").clicked() {
                    self.state.stats_collector.clear();
                    self.state.view = View::IpList;
                }

                ui.label(format!(
                    "状态: {}",
                    if self.state.is_capturing { "捕获中" } else { "已停止" }
                ));
            });

            ui.separator();

            let all_stats = self.state.stats_collector.get_all_stats();

            match self.state.view.clone() {
                View::IpList => self.render_ip_list(ui, &all_stats),
                View::Detail { remote } => self.render_detail(ui, &all_stats, remote),
            }
        });

        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl NetMonApp {
    /// 顶层 tab 栏：单播 / 组播 / 广播
    fn render_cast_tabs(&mut self, ui: &mut egui::Ui, stats: &[(StatsKey, TrafficStats)]) {
        // 统计各类别的会话数
        let mut counts: HashMap<CastType, usize> = HashMap::new();
        for (k, _) in stats {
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
    fn render_ip_list(&mut self, ui: &mut egui::Ui, all_stats: &[(StatsKey, TrafficStats)]) {
        // 单播/组播/广播 tab
        self.render_cast_tabs(ui, all_stats);
        ui.separator();

        ui.heading(format!(
            "实时流量统计 · {} · 远端 IP",
            self.state.cast_filter.label()
        ));
        ui.horizontal(|ui| {
            ui.label("点击列表头切换排序；再次点击同一列切换升/降序。");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(format!(
                    "当前排序：{} {}",
                    sort_column_label(self.state.sort_col),
                    match self.state.sort_dir {
                        SortDir::Asc => "▲",
                        SortDir::Desc => "▼",
                    }
                ));
            });
        });
        ui.add_space(4.0);

        let local_ips = self.state.current_local_ips();
        let aggregated = aggregate_by_remote(all_stats, &local_ips, self.state.cast_filter);

        if aggregated.is_empty() {
            ui.label("暂无数据。");
            return;
        }

        // 改动 3：按 IP 版本拆分
        let (mut v4, mut v6): (Vec<_>, Vec<_>) = aggregated
            .into_iter()
            .partition(|(ip, _)| matches!(ip, IpAddr::V4(_)));

        // 改动 1 + 2：用户选择的列 + 稳定 tiebreaker 排序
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
        rows: &[(IpAddr, RemoteAggregate)],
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
                        // 可点击表头
                        sort_header(ui, "远端 IP", SortColumn::RemoteIp,
                            &mut self.state.sort_col, &mut self.state.sort_dir);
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

                        for (remote, agg) in rows {
                            ui.label(format!("{}", remote));
                            ui.label(format!("{}", agg.flow_count));
                            ui.label(format_bytes(agg.bytes_sent));
                            ui.label(format_bytes(agg.bytes_received));
                            ui.label(format!("{}", agg.packets_sent));
                            ui.label(format!("{}", agg.packets_received));
                            ui.label(format!("{:.1}s 前", agg.last_activity_seconds_ago));

                            if ui.button("查看详情").clicked() {
                                self.state.view = View::Detail { remote: *remote };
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
        all_stats: &[(StatsKey, TrafficStats)],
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
        let entries: Vec<(StatsKey, TrafficStats)> = all_stats
            .iter()
            .filter(|(k, _)| {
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

        for (k, s) in &entries {
            let total = s.bytes_sent + s.bytes_received;
            *by_app.entry(format!("{}", k.app_protocol)).or_insert(0) += total;

            // 改动 2：端口标签只展示 "协议 + 远端端口"，不再显示本机端口
            let remote_port = remote_port_of(k, &local_ips, remote);
            let port_label = match remote_port {
                Some(p) => format!("{} :{}", k.protocol, p),
                None => format!("{}", k.protocol),
            };
            *by_port.entry(port_label).or_insert(0) += total;
        }

        // 改动 4：颜色由标签哈希决定（稳定，不再每帧变化）
        let mut app_values: Vec<(String, u64, egui::Color32)> = by_app
            .into_iter()
            .map(|(label, v)| {
                let c = color_for_label(&label);
                (label, v, c)
            })
            .collect();
        // 排序仅为了显示顺序，不影响颜色（颜色已绑定到标签）
        app_values.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut port_values: Vec<(String, u64, egui::Color32)> = by_port
            .into_iter()
            .map(|(label, v)| {
                let c = color_for_label(&label);
                (label, v, c)
            })
            .collect();
        port_values.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.strong("按应用协议");
                draw_pie_chart(ui, 220.0, &app_values);
                ui.add_space(4.0);
                draw_pie_legend(ui, &app_values);
            });

            ui.add_space(24.0);

            ui.vertical(|ui| {
                ui.strong("按协议 + 远端端口");
                draw_pie_chart(ui, 220.0, &port_values);
                ui.add_space(4.0);
                draw_pie_legend(ui, &port_values);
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

        // 预先把 (key, stats, remote_port) 打包成可排序的元组列表
        let mut detail_rows: Vec<(StatsKey, TrafficStats, Option<u16>)> = entries
            .iter()
            .map(|(k, s)| (k.clone(), s.clone(), remote_port_of(k, &local_ips, remote)))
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

                    for (key, s, port) in &detail_rows {
                        ui.label(format!("{}", key.protocol));
                        ui.label(format!("{}", key.app_protocol));
                        ui.label(match port {
                            Some(p) => format!("{}", p),
                            None => "-".to_string(),
                        });
                        ui.label(key.app_name.clone().unwrap_or_else(|| "未知".to_string()));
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
    list: &mut Vec<(StatsKey, TrafficStats, Option<u16>)>,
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
                let an = a.0.app_name.as_deref().unwrap_or("");
                let bn = b.0.app_name.as_deref().unwrap_or("");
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

        // 稳定 tiebreaker：协议字符串 -> 远端端口
        primary
            .then_with(|| format!("{}", a.0.protocol).cmp(&format!("{}", b.0.protocol)))
            .then_with(|| a.2.unwrap_or(0).cmp(&b.2.unwrap_or(0)))
    });
}

/// 排序列的中文标签
fn sort_column_label(col: SortColumn) -> &'static str {
    match col {
        SortColumn::RemoteIp => "远端 IP",
        SortColumn::Flows => "会话数",
        SortColumn::BytesSent => "发送字节",
        SortColumn::BytesReceived => "接收字节",
        SortColumn::PacketsSent => "发送包",
        SortColumn::PacketsReceived => "接收包",
        SortColumn::LastActivity => "最近活动",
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
                SortColumn::RemoteIp | SortColumn::LastActivity => SortDir::Asc,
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
