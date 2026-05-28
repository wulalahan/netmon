# NetMon 使用指南

## 🚀 快速开始

### 1. 前置准备

确保您已经完成以下步骤：

- ✅ 安装 Rust 工具链
- ✅ 安装 Npcap（Windows，选择 WinPcap 兼容模式）
- ✅ 确认 `lib/` 目录包含 Packet.lib 和 wpcap.lib

### 2. 编译项目

```bash
# 编译发布版本（推荐）
cargo build --release

# 或者编译调试版本（用于开发）
cargo build
```

编译完成后，可执行文件位于：
- Windows: `target\release\netmon.exe`
- Linux/macOS: `target/release/netmon`

### 3. 运行程序

**重要：需要管理员权限！**

#### Windows 用户

**方法 1：使用启动脚本（推荐）**
```powershell
# 右键点击 run.ps1，选择"以管理员身份运行"
# 或在 PowerShell 中运行：
Start-Process .\run.ps1 -Verb RunAs
```

**方法 2：直接运行**
```powershell
# 以管理员身份打开 PowerShell
cargo run --release -p netmon-gui
```

#### Linux 用户

```bash
# 方法 1：使用 sudo
sudo cargo run --release -p netmon-gui

# 方法 2：设置能力位（推荐）
sudo setcap cap_net_raw,cap_net_admin=eip target/release/netmon
./target/release/netmon
```

#### macOS 用户

```bash
# 首次运行时授予网络访问权限
sudo cargo run --release -p netmon-gui
```

## 📖 使用说明

### 界面操作

1. **选择网络接口**
   - 从下拉列表中选择要监控的网卡
   - 常见接口名称：
     - Windows: `Ethernet`, `Wi-Fi`, `本地连接`
     - Linux: `eth0`, `wlan0`, `enp0s3`
     - macOS: `en0`, `en1`

2. **开始捕获**
   - 点击"开始捕获"按钮
   - 程序开始实时监控网络流量

3. **查看统计**
   - 表格显示各维度的流量数据：
     - 接口名称
     - 源 IP / 目的 IP
     - 协议类型（TCP/UDP/ICMP）
     - 关联进程名称
     - 发送/接收字节数
     - 发送/接收包数

4. **停止捕获**
   - 点击"停止捕获"按钮

5. **清空统计**
   - 点击"清空统计"按钮重置所有数据

### 数据解读

**流量统计字段说明：**

- **接口**: 网络接口名称
- **源IP**: 数据包的来源 IP 地址
- **目的IP**: 数据包的目标 IP 地址
- **协议**: 传输层协议（TCP/UDP/ICMP/ICMPv6）
- **进程**: 发起网络连接的应用程序名称
- **发送字节**: 出站流量的总字节数
- **接收字节**: 入站流量的总字节数
- **发送包数**: 出站数据包的总数
- **接收包数**: 入站数据包的总数

## 🔧 常见问题

### Q1: 提示"需要管理员权限"

**原因**: 捕获网络数据包需要特权

**解决**: 
- Windows: 右键 → "以管理员身份运行"
- Linux: 使用 `sudo` 或设置能力位

### Q2: 无法看到进程名称

**可能原因**:
1. 某些系统调用被安全软件阻止
2. 加密连接难以准确关联进程
3. 权限不足

**解决**:
- 确保以管理员/root 身份运行
- 检查防火墙/杀毒软件设置
- Windows: 确认 Npcap 服务正在运行

### Q3: 编译错误 "cannot open input file 'Packet.lib'"

**原因**: 缺少 WinPcap/Npcap 的导入库

**解决**:
1. 下载 Npcap SDK: https://npcap.com/dist/npcap-sdk-1.13.zip
2. 解压后将 `Lib/x64/Packet.lib` 和 `Lib/x64/wpcap.lib` 复制到项目的 `lib/` 目录
3. 重新编译

### Q4: 看不到任何流量数据

**可能原因**:
1. 选择了错误的网络接口
2. 当前没有网络活动
3. 防火墙阻止了抓包

**解决**:
- 尝试切换不同的网络接口
- 打开浏览器访问网页产生流量
- 检查防火墙设置

### Q5: CPU 占用过高

**原因**: 高流量环境下处理大量数据包

**解决**:
- 暂时停止捕获
- 考虑添加数据包过滤规则
- 降低刷新频率（修改代码中的 refresh_interval）

## 📊 性能优化建议

1. **选择合适的接口**: 只监控需要的网卡，避免同时监控多个接口
2. **定期清空统计**: 长时间运行后统计数据会累积，定期清空可保持性能
3. **关闭不必要的进程**: 减少进程关联的开销

## 🛠️ 高级用法

### 命令行参数（未来扩展）

目前版本暂不支持命令行参数，计划在未来版本中添加：
- `-i <interface>`: 指定网络接口
- `-f <filter>`: 设置 BPF 过滤规则
- `-o <output>`: 导出统计数据到文件
- `--no-gui`: 命令行模式运行

### 配置文件

参考 `config.example.toml` 创建自己的配置文件（未来版本支持）。

## 📝 日志查看

程序使用 `env_logger` 记录日志，可以通过环境变量控制日志级别：

```bash
# Windows PowerShell
$env:RUST_LOG="debug"
cargo run --release -p netmon-gui

# Linux/macOS
RUST_LOG=debug cargo run --release -p netmon-gui
```

日志级别：`trace` < `debug` < `info` < `warn` < `error`

## 🆘 获取帮助

如果遇到问题：

1. 查看 [BUILD.md](BUILD.md) 了解详细构建说明
2. 查看 [README.md](README.md) 了解项目架构
3. 检查是否以管理员身份运行
4. 确认 Npcap/WinPcap 已正确安装
5. 查看控制台输出的错误信息

## 🎯 下一步

- 探索更多网络监控功能
- 尝试不同的过滤条件
- 关注项目更新和新特性

---

**祝您使用愉快！** 🎉
