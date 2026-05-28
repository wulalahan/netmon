# 构建指南

## Windows 平台构建

### 方法一：安装 Npcap（推荐）

1. 下载并安装 [Npcap](https://npcap.com/#download)
   - 安装时务必勾选 **"Install Npcap in WinPcap API-compatible Mode"**
   - 这会创建兼容 WinPcap 的 DLL 和 LIB 文件

2. 设置环境变量（如果编译时找不到库）：
   ```powershell
   # 假设 Npcap SDK 安装在 C:\Program Files\Npcap-sdk
   $env:LIB = "C:\Program Files\Npcap-sdk\Lib\x64;" + $env:LIB
   ```

3. 编译项目：
   ```bash
   cargo build --release
   ```

### 方法二：手动配置 WinPcap SDK

1. 下载 [WinPcap Developer's Pack](https://www.winpcap.org/install/bin/WpdPack_4_1_2.zip)

2. 解压到项目根目录：
   ```
   netmon/
   └── WpdPack/
       ├── Lib/
       │   ├── Packet.lib
       │   └── wpcap.lib
       └── Include/
   ```

3. 在 `netmon-core/Cargo.toml` 中添加 build script 配置链接路径

### 方法三：使用简化模式（无抓包功能）

如果只需要查看进程网络信息而不需要实时抓包，可以暂时注释掉 GUI 中的抓包功能。

## Linux 平台构建

### 安装依赖

```bash
# Debian/Ubuntu
sudo apt-get install libpcap-dev

# CentOS/RHEL/Fedora
sudo yum install libpcap-devel

# Arch Linux
sudo pacman -S libpcap
```

### 编译

```bash
cargo build --release
```

### 运行权限

需要 root 权限或 CAP_NET_RAW 能力：

```bash
# 方法1：使用 sudo
sudo cargo run --release -p netmon-gui

# 方法2：设置能力（推荐）
sudo setcap cap_net_raw,cap_net_admin=eip target/release/netmon
./target/release/netmon
```

## macOS 平台构建

macOS 通常无需额外依赖，直接编译即可：

```bash
cargo build --release
```

运行时需要授予网络访问权限。

## 常见问题

### 1. LINK : fatal error LNK1181: cannot open input file 'Packet.lib'

**原因**：Windows 上缺少 WinPcap/Npcap SDK

**解决**：按照上述"方法一"安装 Npcap

### 2. 权限不足

**原因**：抓包需要管理员权限

**解决**：以管理员/root身份运行程序

### 3. 无法关联进程

**原因**：某些系统调用可能需要更高权限或被安全软件阻止

**解决**：
- 确保以管理员身份运行
- 检查防火墙/杀毒软件设置
- Windows 上确保 Npcap 服务正在运行

## 开发模式

快速测试编译（debug 模式）：

```bash
cargo build -p netmon-gui
```

仅编译核心库进行测试：

```bash
cargo build -p netmon-core -p netmon-process
```

运行测试：

```bash
cargo test
```
