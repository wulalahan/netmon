# NetMon - 跨平台网络流量监控

NetMon 是一个基于 Rust 构建的跨平台网络流量监控工具，支持按网卡、IP、应用进程、协议（IPv4/IPv6/TCP/UDP/ICMP）等维度实时统计流量，并提供图形化界面展示。

## 功能特性

- **多维度统计**  
  支持按 网卡接口、源/目的 IP、传输层协议、关联应用进程 组合展示流量字节数和包数。

- **协议覆盖全面**  
  解析 IPv4、IPv6、TCP、UDP、ICMP(v4/v6) 等常见协议。

- **进程级关联**  
  自动将网络流映射到发起进程，支持 Windows（通过 IP Helper API）和 Linux（通过 procfs）。

- **跨平台支持**  
  核心逻辑完全跨平台，进程关联模块通过条件编译为不同操作系统提供统一接口。

- **实时 UI 展示**  
  使用 `egui` 构建轻量级即时模式 GUI，每秒刷新统计数据。

- **模块化设计**  
  抽离核心、进程解析、GUI 三个子 crate，便于扩展和维护。

## 技术架构

整体流程为：**数据包捕获 → 协议解析 → 进程关联 → 统计聚合 → GUI 展示**。

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ pnet 抓包   │────▶│ 协议解析    │────▶│ Process     │
│ (netmon-    │     │ (netmon-    │     │ Resolver    │
│ core)       │     │ core)       │     │ (netmon-    │
└─────────────┘     └─────────────┘     │ process)    │
                                        └──────┬──────┘
                                               │
                                        ┌──────▼──────┐
                                        │ Stats       │
                                        │ Collector   │
                                        │ (netmon-    │
                                        │ core)       │
                                        └──────┬──────┘
                                               │
                                        ┌──────▼──────┐
                                        │ egui UI     │
                                        │ (netmon-gui)│
                                        └─────────────┘
```

### 技术方案说明

相比初始设计，我们做了以下优化：

1. **使用 pnet 替代 pcap**：pnet 提供更底层的包处理能力和更好的跨平台支持，无需依赖外部库
2. **使用 sysinfo 简化进程管理**：避免编写复杂的平台特定进程查询代码
3. **使用 dashmap 提升并发性能**：相比标准 Mutex，DashMap 在高并发场景下性能更优
4. **保留 eframe + egui**：成熟的 Rust GUI 解决方案，开发效率高

## 项目结构

项目采用 Cargo workspace 管理，包含三个独立 crate：

```
netmon/
├── Cargo.toml              # workspace 根配置
├── README.md               # 项目说明文档
├── netmon-core/            # 核心库：抓包、协议解析、统计
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs          # 公共 API 导出
│       ├── models.rs       # 数据模型定义
│       ├── capture.rs      # 基于 pnet 的抓包和协议解析
│       └── stats.rs        # 线程安全的多维度统计聚合
├── netmon-process/         # 平台相关进程关联实现
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs          # 条件导出 PlatformResolver
│       └── resolver.rs     # ProcessResolver trait 及平台实现
└── netmon-gui/             # 图形界面
    ├── Cargo.toml
    └── src/
        └── main.rs         # egui 界面，整合抓包与统计展示
```

## 跨平台抽象策略

进程关联是唯一深度依赖操作系统的模块，通过 **平台 trait + 条件编译** 实现透明抽象。

### 1. 定义统一接口

在 `netmon-process/src/resolver.rs` 中声明 `ProcessResolver` trait：

```rust
pub trait ProcessResolver: Send {
    fn resolve_pid(&self, flow: &FlowKey) -> Option<u32>;
    fn pid_to_name(&self, pid: u32) -> Option<String>;
}
```

### 2. 平台具体实现

**Windows**：使用 `GetExtendedTcpTable` / `GetExtendedUdpTable` 扫描连接表，缓存 (源IP,源端口,目的IP,目的端口,协议) → PID 映射。

**Linux**：解析 `/proc/net/tcp`、`/proc/net/udp` 并结合 inode 查找进程。

### 3. 统一导出

`lib.rs` 通过 `#[cfg(...)]` 自动选择对应平台的实现并包装为 `PlatformResolver`，上层调用完全无需关心系统差异。

## 模块依赖关系

### netmon-core 依赖：

- **pnet**：跨平台抓包和协议解析
- **dashmap**：高性能并发 HashMap
- **thiserror**：错误处理
- **log**：日志记录

### netmon-process 依赖：

- **sysinfo**：跨平台进程信息查询
- **windows** (仅 Windows)：Windows API 绑定
- **独立模块**：不依赖其他子 crate

### netmon-gui 依赖：

- **netmon-core**：获取抓包线程和统计数据结构
- **netmon-process**：进程名查询
- **eframe + egui**：UI 框架
- **tokio**：异步运行时（预留扩展）
- **env_logger**：日志输出

这种分层使核心功能可脱离 GUI 以命令行方式运行，也便于将来换用其他 UI 框架（如 tauri、iced）。

## 编译和运行

详细的构建说明请参考 [BUILD.md](BUILD.md)。

### 快速开始

**前置要求**：
- Rust 工具链（最新稳定版）
- Windows: 需要安装 [Npcap](https://npcap.com/)（选择 WinPcap 兼容模式），并确保 `lib/` 目录包含 Packet.lib 和 wpcap.lib
- Linux: 需要 `libpcap-dev` 和 root 权限
- macOS: 通常无需额外依赖

**编译**：
```bash
cargo build --release
```

**运行**（需要管理员权限）：

Windows:
```powershell
# 方法1: 使用启动脚本（推荐）
.\run.ps1

# 方法2: 直接运行（需管理员权限）
cargo run --release -p netmon-gui
```

Linux/macOS:
```bash
sudo cargo run --release -p netmon-gui
```