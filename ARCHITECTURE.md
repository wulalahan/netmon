# NetMon 架构与代码导读

> 给 **Rust 初学者** 看的项目地图：每个 crate 干什么、每个模块解决什么问题、
> 用到了哪些 Rust 语法 / 标准库 / 常用 crate。看完应该能定位到任何一行代码
> 在做什么、为什么这么写。

---

## 0. 一句话总览

**NetMon = 跨平台桌面端流量监控**：从网卡抓包 → 解析协议 → 关联进程/主机名
→ egui 实时表格 + 饼图 展示。代码组织成 3 个 crate 的 Cargo workspace：

```
┌──────────────────────────────────────────────────────────────┐
│  netmon-gui  (egui 界面、用户交互、聚合显示)                 │
└──────────────────┬───────────────────────────────────────────┘
                   │ 依赖
       ┌───────────┴────────────┐
       ▼                        ▼
┌─────────────────┐    ┌──────────────────────┐
│  netmon-core    │    │  netmon-process      │
│  抓包/解析/统计 │    │  PID 解析 (平台相关) │
└─────────────────┘    └──────────────────────┘
```

跨 crate 边界的 **唯一数据中枢** 是 `netmon-core::models::PacketInfo` 与
`StatsKey`，后面会详细看。

---

## 1. 项目结构

```
netmon/
├── Cargo.toml           # workspace 根
├── README.md            # 用户向说明
├── ARCHITECTURE.md      # ← 本文档
├── BUILD.md / USAGE.md  # 构建运行说明
├── netmon-core/         # 核心库 (无 UI 依赖)
├── netmon-process/      # 进程关联 (Win32/Linux 各自实现)
└── netmon-gui/          # GUI 二进制
```

### Rust 知识点：Workspace

根 `Cargo.toml` 里 `[workspace] members = [...]` 列出所有子 crate，
Cargo 用 **统一的 `target/` 目录** 编译；子 crate 之间互相引用时写
`netmon-core = { path = "../netmon-core" }`，**编译时直接源码依赖、无需发布**。

---

## 2. netmon-core —— 核心抓包/解析/统计

### 2.1 模块全景

| 文件 | 行数 | 职责 |
|---|---:|---|
| `lib.rs` | 248 | 模块声明 + 单元测试 |
| `models.rs` | 254 | 数据模型：`PacketInfo` / `FlowKey` / `StatsKey` / `Protocol` / `ApplicationProtocol` |
| `capture.rs` | 553 | pnet 抓包主循环、以太网/IPv4/IPv6/TCP/UDP/ICMP 解析、L7 嗅探 hook |
| `stats.rs` | 90 | 线程安全的流量聚合（DashMap） |
| `dns.rs` | 314 | DNS 应答包解析（UDP + TCP）, 抽 A/AAAA 记录 |
| `tls_sni.rs` | 229 | TLS ClientHello SNI 扩展解析 |
| `tls_reassembly.rs` | 306 | TCP 跨段重组 ClientHello（处理大 ClientHello 被切两/三段的情况） |
| `stun.rs` | 195 | STUN/DTLS 指纹检测 + STUN SOFTWARE 属性提取 |
| `known_services.rs` | 151 | 硬编码 CIDR → 业务名映射（Zoom / Teams / 腾讯系...） |

### 2.2 数据流：从一个网卡帧到一行 UI

```
pnet rx       parse_packet            ┌→ DNS 解析 (UDP/53)
  ↓               ↓                   │
帧字节 → 以太网 → IPv4 → TCP/UDP ─────┼→ TLS SNI 重组 (TCP)
                  ↓                    │
              flow_key 五元组          ├→ STUN/DTLS 指纹 (UDP)
                  ↓                    │
              PacketInfo ──────────────┘
                  ↓
              GUI 回调
              ↓ resolver.resolve_process
              + (pid, 进程名)
              ↓ stats.process_packet
              StatsCollector (DashMap)
              ↓ UI 每 500ms 拉一次
              egui Grid 渲染
```

### 2.3 关键数据模型 (`models.rs`)

```rust
pub enum Protocol { ARP, TCP, UDP, ICMP, ICMPv6, IGMP, Other(u8) }

#[allow(non_camel_case_types)]
pub enum ApplicationProtocol {
    HTTP, HTTPS, QUIC, DNS, DHCP, MDNS, ...,  // 30+ 种
    STUN, DTLS,                                // 内容指纹识别得到
    OTHER,                                     // UI 显示为 "?port/L4"
}

pub struct FlowKey {   // 原始五元组（方向敏感）
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub app_protocol: ApplicationProtocol,
    pub interface: String,
}

pub struct StatsKey {  // 用于聚合的"规范化"五元组（双向合并）
    pub ip1: IpAddr,    // 总是 <= ip2
    pub ip2: IpAddr,
    pub port1: Option<u16>,
    pub port2: Option<u16>,
    pub protocol: Protocol,
    pub app_protocol: ApplicationProtocol,
    pub interface: String,
}

pub struct PacketInfo {
    pub flow_key: FlowKey,
    pub size: usize,
    pub is_incoming: bool,
    pub timestamp: Instant,
    // 协议嗅探的副产物，普通包是空 Vec (零分配)
    pub dns_records: Vec<DnsRecord>,
    pub sni_hostnames: Vec<DnsRecord>,
    pub stun_observations: Vec<DnsRecord>,
}

pub struct ProcessInfo {  // 软属性，与 StatsKey 解耦防止"PID 拆流"
    pub pid: Option<u32>,
    pub name: Option<String>,
}
```

**为什么 StatsKey 不带方向？** 一条 TCP 会话双向都会被抓到（出向和入向），
如果用 FlowKey 当聚合 key 会拆成两条；规范化（IP/端口对的小者放前面）后
两个方向自然合并为一条。

**为什么 PID 不在 StatsKey 里？** 包到达时 resolver 可能还没刷新到这条
连接，PID = None；下一秒 PID 就有了。如果 PID 进了 key，两次会变成两条
统计 → 进程视图会显示一份 "未识别" + 一份 "chrome.exe"。改成旁路 map
解决：`StatsCollector` 内有第二个 `DashMap<StatsKey, ProcessInfo>` 专门
存 PID/进程名，后到的覆盖前面的（只要不变成 `None`）。

### 2.4 抓包主循环 (`capture.rs`)

```rust
pub struct PacketCapturer {
    interfaces: Vec<NetworkInterface>,
    running: Arc<AtomicBool>,             // 跨线程 stop flag
    tls_reasm: Arc<TlsReassembler>,       // 跨线程共享的 TLS 分片缓存
}

pub fn start_capture_all<F>(&mut self, callback: F) -> Vec<(String, Result<()>)>
where F: Fn(PacketInfo) + Send + Sync + 'static
{
    let callback: Arc<dyn Fn(...)> = Arc::new(callback);
    for iface in candidates {
        Self::spawn_capture_thread(iface, self.running.clone(),
                                    callback.clone(), self.tls_reasm.clone());
    }
}
```

每张网卡一个独立线程，共享同一个回调（用 `Arc<dyn Fn>` 实现）。
线程内是经典 `while running.load() { match rx.next() ... }`。

**Rust 知识点**：
- `Arc<T>`：**原子引用计数**指针。线程间共享数据用它。
- `Arc<dyn Trait>`：动态分派 trait 对象，必须放 `Arc` / `Box` / `&dyn` 才能用，
  因为 trait 对象大小未知。
- `AtomicBool` + `Ordering::SeqCst`：无锁布尔信号，比 `Mutex<bool>` 轻得多。
- 闭包的 `move` 把外部捕获的 `Arc` 等所有权迁入线程。

### 2.5 L7 嗅探的钩子点 (`capture.rs::parse_ipv4` / `parse_ipv6`)

```rust
// TCP 分支
let tcp_payload = tcp_packet.payload();
if sp == 53 || dp == 53 {
    dns_records = crate::dns::parse_tcp_stream(tcp_payload);
}
let key = (IpAddr::V4(src_ip), sp, IpAddr::V4(dst_ip), dp);
if let Some(host) = tls_reasm.feed(key, tcp_payload) {
    sni_hostnames.push(DnsRecord { name: host, ip: IpAddr::V4(dst_ip) });
}

// UDP 分支
if sp == 53 || dp == 53 {
    dns_records = crate::dns::parse_response(udp_payload);
}
if crate::stun::is_stun(udp_payload) {
    content_app_override = Some(ApplicationProtocol::STUN);
    if let Some(sw) = crate::stun::parse_stun_software(udp_payload) {
        stun_observations.push(DnsRecord { name: sw, ip: IpAddr::V4(src_ip) });
    }
}
```

把所有 L7 解析结果放进 `PacketInfo` 的几个 `Vec` 字段，让 GUI 那一层
"知道这个包带的额外语义"。

### 2.6 `dns.rs`：极简 DNS 解析器

只解析 A/AAAA 记录，处理 DNS **名字压缩指针**（这是 DNS 报文的难点）：

```rust
pub fn parse_response(payload: &[u8]) -> Vec<DnsRecord> { ... }
pub fn parse_tcp_stream(payload: &[u8]) -> Vec<DnsRecord> {
    // TCP DNS 比 UDP 多一个 2 字节大端长度前缀，可能背靠背多条消息
    loop {
        读 2 字节 len
        if len 不够 → break
        out.extend(parse_response(&payload[..len]));
        前进 len 字节
    }
}
```

防御性极强：任何畸形/截断都返回空 Vec，**永远不 panic**。这是写网络解析器
的纪律 —— 抓包线程不能被毒包搞挂。

### 2.7 `tls_sni.rs` + `tls_reassembly.rs`：HTTPS 的"真实域名"

TLS ClientHello 在握手时携带 SNI（Server Name Indication），明文，
对 CDN 后端尤其有用：反向 DNS 只能拿到 `cdn.cloudflare.net`，SNI 给出
真实的 `claude.ai`。

**问题**：现代浏览器 ClientHello（含 PQ key share）经常超过 MSS 被切成
2~3 段。**`TlsReassembler`** 用 `DashMap<五元组, BufState>` 按 TCP 流缓存
字节，每收到一段就追加并重试解析。

```rust
pub struct TlsReassembler {
    state: DashMap<FiveTuple, BufState>,  // (src_ip,sp,dst_ip,dp) → 缓冲
    feed_counter: AtomicUsize,            // 摊销 GC 计数
}

pub fn feed(&self, key: FiveTuple, tcp_payload: &[u8]) -> Option<String> {
    if !self.state.contains_key(&key) {
        // 快速拒绝：非 TLS 流量不入表
        if tcp_payload[0] != 0x16 { return None; }   // 0x16 = TLS Handshake
        if tcp_payload[5] != 0x01 { return None; }   // 0x01 = ClientHello
    }
    let mut entry = self.state.entry(key).or_insert_with(...);
    let st = entry.value_mut();
    if st.done { return None; }                       // 已经命中过
    st.bytes.extend_from_slice(tcp_payload);
    if let Some(host) = parse_client_hello_sni(&st.bytes) {
        st.done = true;
        st.bytes.clear();
        return Some(host);
    }
    None
}
```

**资源约束**：
- 单连接 buffer 16 KB 上限
- 全局 entry 数 8192 上限
- 30 秒 TTL
- 摊销 GC：每 1024 次 feed 触发一次扫描

### 2.8 `stun.rs`：WebRTC 流量识别 + SDK 名提取

WebRTC 媒体走 UDP + 随机端口 + DTLS-SRTP 加密，**没有** DNS / SNI。
但 STUN 报文是明文的，靠两个手段拿信息：

1. **指纹识别**：STUN 报文偏移 4~7 处有 `0x21 0x12 0xA4 0x42` magic
   cookie；DTLS Record 头有特征字节。靠这俩在任意端口上识别协议类型。
2. **SOFTWARE 属性**：STUN 允许携带 `SOFTWARE` (type=0x8022) 字符串，
   通常是 `"WeChat/8.0"` / `"libnice"` / `"cricket"`。

### 2.9 `stats.rs`：并发安全的流量聚合

```rust
pub struct StatsCollector {
    stats: Arc<DashMap<StatsKey, TrafficStats>>,
    process_info: Arc<DashMap<StatsKey, ProcessInfo>>,  // 旁路 PID
}

pub fn process_packet(&self, info: &PacketInfo, pid: Option<u32>, name: Option<String>) {
    let key = StatsKey::new_normalized(...);
    let mut entry = self.stats.entry(key.clone()).or_insert_with(TrafficStats::new);
    entry.add_packet(info.size, info.is_incoming);
    if pid.is_some() {
        self.process_info.insert(key, ProcessInfo { pid, name });
    }
}
```

**Rust 知识点**：`DashMap` 是分片 RwLock 的高性能并发 HashMap，
多个抓包线程同时写入 → 锁竞争被分散到 64 个分片，**远好于
`Mutex<HashMap>`**。

### 2.10 `known_services.rs`：业务推断的静态表

```rust
const RAW_TABLE: &[(&str, &str)] = &[
    ("170.114.0.0/16", "Zoom"),
    ("13.107.64.0/18", "Microsoft Teams"),
    ...
];

fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| { /* 一次性 parse */ })
}

pub fn lookup_service(ip: IpAddr) -> Option<&'static str> { ... }
```

**Rust 知识点**：
- `OnceLock<T>`：**线程安全的"只初始化一次"** 容器，比 lazy_static 简单，
  Rust 1.70+ 标准库直接提供。
- `static` lifetime 字符串切片 `&'static str`：常量字符串、永久生效。
- `IpNet::contains()`：来自 `ipnet` crate，IP 是否落在 CIDR 内。

---

## 3. netmon-process —— 平台相关的 PID 解析

只有 `resolver.rs` 一个文件，~593 行，几乎全是 Windows IpHelper API 操作。

### 3.1 trait + 平台分发

```rust
pub trait ProcessResolver: Send {
    fn resolve_pid(&self, flow: &FlowKey) -> Option<u32>;
    fn pid_to_name(&self, pid: u32) -> Option<String>;
    fn resolve_process(&self, flow: &FlowKey) -> Option<(u32, Option<String>)>;
}

pub struct PlatformResolver {
    system: sysinfo::System,
    #[cfg(windows)] cache: WinCache,
}
```

`#[cfg(windows)]` / `#[cfg(target_os = "linux")]` 控制条件编译；
同一份代码在不同平台编出不同实现。

### 3.2 Windows: IpHelper + OwnerModule

```rust
#[cfg(windows)]
struct WinCache {
    by_5tuple: HashMap<(IpAddr,u16,IpAddr,u16,Protocol), (u32, Option<String>)>,
    by_local:  HashMap<(IpAddr,u16,Protocol), (u32, Option<String>)>,
    by_port:   HashMap<(u16,Protocol), (u32, Option<String>)>,
}
```

**三级缓存** 解决 Win11 上 PID 命中率低的核心问题：

1. **完整五元组**（含正反两个方向）—— 命中已建立的 TCP/UDP 连接
2. **(本地 IP, 本地端口, L4)** —— UDP 主用、TCP 短连接 fallback
3. **(端口, L4)** —— 最弱兜底

调用的 Win32 API：
- `GetExtendedTcpTable(... TCP_TABLE_OWNER_MODULE_ALL=8 ...)`
- `GetExtendedUdpTable(... UDP_TABLE_OWNER_MODULE=2 ...)`
- `GetOwnerModuleFromTcpEntry(...)` —— 把 `svchost.exe` 展开成
  托管服务名（"Dnscache" / "NlaSvc" / ...）

**Rust 知识点**：
- `unsafe fn`：调用 FFI 必须；包成安全函数对外暴露。
- `*const T` / `*mut T`：裸指针，对应 C 的 `T*`。
- `std::ptr::null_mut()`：传 NULL。
- 大小端：Windows 字段是大端，`u32::to_be()` / `u16::to_be()` 转换。

### 3.3 后台刷新线程

由 GUI 启动一个独立线程，每 **250 ms** 调用一次 `resolver.refresh()`
重建缓存。用 `Arc<RwLock<PlatformResolver>>` 包装：抓包线程拿读锁
（并发查询）、刷新线程拿写锁（独占重建）。

---

## 4. netmon-gui —— UI + 协调中心

最大的一个 crate，~2076 行 `main.rs` + 4 个辅助模块。

### 4.1 模块

| 文件 | 行数 | 职责 |
|---|---:|---|
| `main.rs` | 2076 | egui 渲染、所有视图、AppState、抓包闭包 |
| `hostname.rs` | 170 | 反向 DNS 异步解析 + 主机名缓存 (Authoritative > Resolved) |
| `recent_hosts.rs` | 283 | 方案 A：按 PID 维护近期主机名环形缓冲 + 业务推断 |

### 4.2 AppState 总览

```rust
struct AppState {
    capturer: Option<PacketCapturer>,
    stats_collector: Arc<StatsCollector>,
    resolver: Arc<RwLock<PlatformResolver>>,
    hostname_resolver: HostnameResolver,
    recent_hosts: Arc<RecentHostsByPid>,
    interfaces_info: Vec<InterfaceInfo>,
    is_capturing: bool,
    // 视图状态
    top_mode: TopMode,                  // 按 IP / 按进程 / DNS 缓存
    view: View,
    cast_filter: CastType,              // 单播 / 组播 / 广播
    // 排序状态 (×3 张表)
    sort_col / sort_dir: ...,
    detail_sort_col / detail_sort_dir: ...,
    proc_sort_col / proc_sort_dir: ...,
    dns_sort_col / dns_sort_dir: ...,
    // 搜索 / 主机列宽
    search: String,
    host_col_width: f32,
}
```

### 4.3 视图层级

```
顶层 tab: 按 IP / 按进程 / 主机名缓存
   ↓
按 IP 模式:
   单播/组播/广播 子 tab
      ↓
      View::IpList        (IPv4 段 + IPv6 段，每段一张 Grid)
         点击行 ↓
      View::IpDetail      (饼图 × 2 + 会话明细表)

按进程模式:
      View::ProcessList   (按 PID 聚合)
         点击行 ↓
      View::ProcessDetail (饼图 × 2 + 会话明细表)

主机名缓存:
      View::DnsCache      (IP → 主机名 映射表)
```

### 4.4 主机名解析的三级回退（方案 A + B）

```rust
fn resolve_host_display(
    ip: IpAddr,
    pids: &HashSet<u32>,
    hostname_resolver: &HostnameResolver,
    recent: &RecentHostsByPid,
) -> Option<String> {
    // 1. 直接观察 (DNS / SNI / STUN SOFTWARE) → 不加标记
    if let Some(n) = hostname_resolver.get(ip) { return Some(n); }
    // 2. 已知服务 CIDR → 加 "*(推断)"
    if let Some(svc) = known_services::lookup_service(ip) {
        return Some(format!("{} *(推断)", svc));
    }
    // 3. PID 时序关联 → 加 "*(推断)"
    for &pid in pids {
        if let Some(inferred) = recent.infer_business(pid) {
            return Some(format!("{} *(推断)", inferred));
        }
    }
    None
}
```

### 4.5 主机列的 UI 技巧（固定宽度 + 右对齐 + 左截断）

egui 的 `Grid` 默认按内容自动算列宽，所以"最长那个主机名"会撑爆列。
解决方法：**强制 set_min_width = set_max_width = host_col_width**，并用
**right_to_left 布局**让文字靠右贴，加 `truncate()`让超长字串被裁。

```rust
ui.scope(|ui| {
    ui.set_min_width(host_w);
    ui.set_max_width(host_w);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.add(egui::Label::new(display).truncate());
    });
});
```

字符串自己也预先从左截断（保留右端的核心域名）：

```rust
fn fit_text_keep_right(s: &str, max_chars: usize) -> String {
    let n = s.chars().count();
    if n <= max_chars { return s.to_string(); }
    let skip = n - max_chars + 1;
    let tail: String = s.chars().skip(skip).collect();
    format!("…{}", tail)
}
```

这样 `very.long.subdomain.zoom.us` 在 220px 宽下显示为
`…subdomain.zoom.us`，重要的右端 `zoom.us` 永远可见。

### 4.6 RecentHostsByPid：方案 A 的实现细节

```rust
pub struct RecentHostsByPid {
    map: DashMap<u32, Mutex<VecDeque<HostEvent>>>,
    write_counter: AtomicUsize,
}
```

**为什么 DashMap 套 Mutex<VecDeque>？** 因为：
- 不同 PID 的写入完全独立 → DashMap 分片可以并发
- 同一 PID 的环形缓冲是非原子操作（pop_front + push_back）→ 需要 Mutex 保护

**业务评分**：先打表把 zoom/teams/webex 等已知 SLD 直接给高分，
再用关键字（meet/conf/voice/...）加分；**仅当关键字命中后** 才用
子域名层级数（点的数量）做小幅奖励。这样 `random.example.com` 不会
被错判为业务名。

### 4.7 主机名缓存 (`hostname.rs`)

```rust
pub struct HostnameResolver {
    inner: Arc<HostnameResolverInner>,
}

pub struct HostnameResolverInner {
    cache: DashMap<IpAddr, HostState>,
    tx: Sender<IpAddr>,                 // 后台反向 DNS 查询队列
}

enum HostState {
    Pending,
    Resolved(String),         // 反向 DNS 来的
    Authoritative(String),    // DNS 嗅探 / TLS SNI / STUN SOFTWARE，优先级最高
    NoName,
}
```

**异步反向 DNS**：UI 同步调 `get(ip)`，缓存未命中就插入 `Pending` 并
推到 channel；后台线程 `recv()` 阻塞拉 IP，调用 `dns_lookup::lookup_addr`，
结果写回缓存。下一次 UI 重绘（500ms 后）就看到结果。

**优先级**：直接从 DNS/SNI/STUN 包里嗅到的 `Authoritative` 永远盖过反向
DNS 的 `Resolved`。

---

## 5. 关键 Rust 语法/库速查

按出现频率排序，对初学者最重要：

| 概念 | 出现位置 | 一句话解释 |
|---|---|---|
| `Arc<T>` | 几乎全部跨线程共享 | 原子引用计数，多线程共享所有权 |
| `Arc<Mutex<T>>` / `Arc<RwLock<T>>` | resolver, AppState | 共享 + 可变；Mutex 互斥、RwLock 一写多读 |
| `Arc<dyn Trait + Send + Sync>` | capture.rs callback | 类型擦除的可共享 trait 对象 |
| `DashMap<K, V>` | stats, hostname, recent_hosts | 分片锁的并发 HashMap |
| `Option<T>` + `?` 操作符 | 全部 | 安全空值 + 早返 |
| `Result<T, E>` + `?` | 全部 | 错误传播 |
| `#[derive(Debug, Clone, ...)]` | 模型层 | 自动生成 trait impl |
| `#[cfg(windows)]` | netmon-process | 条件编译 |
| `move` 闭包 | thread::spawn | 把外部变量所有权迁入 |
| `impl Trait for Type` | StatsCollector, Resolver | 给类型实现 trait |
| `match` + 守卫 | 协议判断 | 模式匹配 + 条件 |
| `if let Some(x) = ...` | 全部 | 解构 Option 的便捷写法 |
| `Vec<T>::extend_from_slice` | 解析器 | 把 `&[T]` 追加进 Vec |
| `u16::from_be_bytes([a, b])` | 协议解析 | 网络字节序（大端）→ 主机字节序 |
| `std::str::from_utf8` | 域名/SNI 解析 | 字节切片 → &str（失败返 Err） |
| `OnceLock<T>` | known_services | "用时再初始化、永不再变"的全局 |
| `AtomicBool` / `AtomicUsize` | stop flag, 计数器 | 无锁原子整数 |
| `mpsc::channel` | hostname.rs | 多生产者-单消费者队列 |
| `thread::spawn(move \|\| {...})` | 后台线程 | 起一条 OS 线程 |
| `Instant` + `Duration` | 全部时间戳 | 单调时钟（不会回退） |

### 5.1 错误处理风格

整个项目**几乎不用 panic**（除了 `unwrap` 显式声明"不可能失败"的场景）。
解析器统一用 `Option<T>`：

```rust
fn parse_ipv4(packet: &[u8], ...) -> Option<PacketInfo> {
    let ipv4_packet = Ipv4Packet::new(packet)?;   // 失败 → 返回 None
    ...
}
```

`?` 自动把 `None` / `Err` 早返到调用者。这是 Rust 标准的"快乐路径"写法。

### 5.2 生命周期 elision（隐式）

很多函数没显式写生命周期，但隐式带着。例如：
```rust
fn parse_response(payload: &[u8]) -> Vec<DnsRecord>
```
这里返回的 `Vec<DnsRecord>` 拥有自己的数据（`String` / `IpAddr`），
**不借用** payload。编译器为我们省去标注。

### 5.3 不可变引用 vs 可变引用

```rust
fn render_ip_section(&mut self, ui: &mut egui::Ui, rows: &[IpRow], ...)
```
`self` 借可变（要修改 view），`rows` 借不可变。Rust 借用规则保证
**同一时刻只能有一个可变借用 或 多个不可变借用**，编译器静态防止数据竞争。

---

## 6. 常见问题

### Q: 为什么不用 async？

抓包是 OS 阻塞 syscall，async 的优势是同时挂起大量 IO，对单一抓包流没
意义。GUI 用 egui 立即模式渲染，本身不需要异步。后台任务都是固定数量
的 OS 线程，简单高效。

### Q: 为什么把 PID/进程名拆成旁路 map 而不进 StatsKey？

参见 §2.3 的"为什么 PID 不在 StatsKey 里"。简言之，PID 是软属性
（可能延迟解析、可能突然有/没有），放进 key 会导致同一流被拆成多条。

### Q: 怎么加一个新的 L7 协议？

1. `models.rs::ApplicationProtocol` 加变体，更新 `Display`。
2. `capture.rs::port_to_app_protocol` 加端口映射；如果不止靠端口，
   学 STUN 那样在 `capture.rs` 加内容指纹检查并用 `content_app_override`。
3. UI 那边不用改，新协议会自动出现在饼图分组里。

### Q: 怎么加一个新的"业务"做推断？

1. **CIDR 段已知**：往 `known_services.rs::RAW_TABLE` 加一行。
2. **域名特征**：在 `recent_hosts.rs::score_business` 的 `HIGH_VALUE`
   数组里加 `("yourservice.com", 100)`。

### Q: cargo build 失败因 netmon.exe 在跑？

Windows 不允许覆盖正在运行的 exe。先 kill 它再 build，或用
`cargo check` 只做语法/类型检查不出产物。

---

## 7. 二次开发地图

| 想做什么 | 改哪 | 难度 |
|---|---|---|
| 新增 L7 协议识别 | `capture.rs` + `models.rs` | ⭐ |
| 加业务推断关键字 | `recent_hosts.rs::score_business` | ⭐ |
| 加 CIDR 业务段 | `known_services.rs::RAW_TABLE` | ⭐ |
| 新增 UI 一列 | `main.rs::render_ip_section` (Grid 内) | ⭐⭐ |
| 新增整个 tab | `TopMode` / `View` + 新 `render_*` 方法 | ⭐⭐ |
| 跨段 QUIC 解析（HTTP/3 SNI） | 学 `tls_reassembly.rs`，QUIC 包结构更复杂 | ⭐⭐⭐⭐ |
| Linux PID 解析（目前是 TODO） | `netmon-process/resolver.rs` Linux 分支 | ⭐⭐⭐ |
| 接 BPF/eBPF 抓包替代 pnet | 整个 `capture.rs` 改造 | ⭐⭐⭐⭐⭐ |

---

## 8. 测试

跑全部测试（共 43 个）：
```bash
cargo test --release
```

主要测试覆盖：
- `netmon-core`：DNS 解析 / TLS SNI / TLS 重组 / STUN / DTLS / 已知服务
  CIDR / StatsCollector 双向合并 / 应用协议双端口识别
- `netmon-gui`：RecentHostsByPid 评分、环形缓冲驱逐

Windows IpHelper 相关 (`netmon-process`) 没有单测：靠手动验证。

---

## 9. 推荐阅读顺序（给新人）

1. **`netmon-core/src/models.rs`** —— 数据模型，是全项目的"语言"。
2. **`netmon-core/src/capture.rs::parse_ipv4`** —— 一条包怎么变成 PacketInfo。
3. **`netmon-core/src/stats.rs`** —— 聚合逻辑，最简单。
4. **`netmon-gui/src/main.rs::update`** —— UI 渲染入口。
5. **`netmon-process/src/resolver.rs::PlatformResolver`** —— Windows 系统编程示例。
6. 再细看任何一个 `dns.rs` / `tls_sni.rs` / `stun.rs` —— 都是独立可单读的解析器。

读完应该具备 ① 复制一个 dns.rs 写自己的协议解析器 ② 在 UI 加一列展示新字段
的能力。

---

*Last updated: 2026-05*
