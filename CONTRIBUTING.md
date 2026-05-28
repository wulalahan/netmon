# 贡献指南

感谢你对 NetMon 项目的关注！欢迎提交代码、报告问题或提出建议。

## 📋 目录

- [开发环境设置](#开发环境设置)
- [代码规范](#代码规范)
- [提交 Pull Request](#提交-pull-request)
- [报告 Bug](#报告-bug)
- [功能建议](#功能建议)

## 🛠️ 开发环境设置

### 1. 克隆仓库

```bash
git clone https://github.com/yourusername/netmon.git
cd netmon
```

### 2. 安装依赖

**Rust 工具链**:
```bash
# 安装 Rust（如果尚未安装）
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# 确认安装
rustc --version
cargo --version
```

**Windows 额外依赖**:
- 安装 [Npcap](https://npcap.com/)（选择 WinPcap 兼容模式）
- 确保 `lib/` 目录包含 Packet.lib 和 wpcap.lib

**Linux 额外依赖**:
```bash
# Debian/Ubuntu
sudo apt-get install libpcap-dev

# CentOS/RHEL
sudo yum install libpcap-devel
```

### 3. 编译项目

```bash
# 编译调试版本（用于开发）
cargo build

# 编译发布版本
cargo build --release

# 运行测试
cargo test
```

### 4. 运行程序

```bash
# Windows（需要管理员权限）
.\run.ps1

# Linux/macOS
sudo cargo run --release -p netmon-gui
```

## 📝 代码规范

### Rust 代码风格

我们遵循官方的 [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/)：

1. **命名规范**:
   - 类型和 trait: `PascalCase`
   - 函数和变量: `snake_case`
   - 常量: `SCREAMING_SNAKE_CASE`
   - 模块: `snake_case`

2. **文档注释**:
   ```rust
   /// 计算两个数的和
   /// 
   /// # Examples
   /// 
   /// ```
   /// let result = add(2, 3);
   /// assert_eq!(result, 5);
   /// ```
   pub fn add(a: i32, b: i32) -> i32 {
       a + b
   }
   ```

3. **错误处理**:
   - 使用 `Result<T, E>` 而非 `panic!`
   - 提供有意义的错误信息
   - 使用 `thiserror` 定义错误类型

4. **代码格式化**:
   ```bash
   # 使用 rustfmt 格式化代码
   cargo fmt
   
   # 检查格式
   cargo fmt --check
   ```

5. **代码检查**:
   ```bash
   # 使用 clippy 进行 lint 检查
   cargo clippy -- -D warnings
   ```

### Git 提交规范

使用约定式提交（Conventional Commits）：

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

**Type 类型**:
- `feat`: 新功能
- `fix`: 修复 bug
- `docs`: 文档更新
- `style`: 代码格式（不影响功能）
- `refactor`: 重构
- `perf`: 性能优化
- `test`: 测试相关
- `chore`: 构建过程或辅助工具变动

**示例**:
```bash
feat(core): 添加 ICMPv6 协议支持

fix(gui): 修复表格滚动条显示问题

docs: 更新 README 中的使用说明

refactor(process): 简化进程解析逻辑
```

## 🔄 提交流程

### 1. 创建分支

```bash
# 从 main 分支创建新分支
git checkout -b feat/your-feature-name
```

### 2. 开发并提交

```bash
# 编写代码...

# 格式化代码
cargo fmt

# 运行测试
cargo test

# 运行 clippy
cargo clippy

# 提交更改
git add .
git commit -m "feat: 添加你的功能描述"
```

### 3. 推送并创建 PR

```bash
# 推送到远程仓库
git push origin feat/your-feature-name

# 然后在 GitHub/GitLab 上创建 Pull Request
```

### 4. PR 要求

- ✅ 通过所有测试
- ✅ 无 clippy 警告
- ✅ 代码已格式化
- ✅ 添加了必要的文档
- ✅ 更新了 CHANGELOG（如果有）
- ✅ 关联了相关的 Issue

## 🐛 报告 Bug

### Bug 报告模板

```markdown
**Bug 描述**
清晰简洁地描述 bug 是什么。

**复现步骤**
1. 执行 '...'
2. 点击 '....'
3. 观察到 '....'

**预期行为**
清晰简洁地描述你期望发生什么。

**截图**
如果适用，添加截图帮助说明。

**环境信息**
- OS: [e.g. Windows 11, Ubuntu 22.04]
- Rust 版本: [e.g. 1.75.0]
- NetMon 版本: [e.g. 0.1.0]
- Npcap 版本: [e.g. 1.79]

**其他信息**
添加任何其他相关信息。
```

### 提交方式

1. 在 Issues 页面搜索是否已有相同问题
2. 如果没有，点击 "New Issue"
3. 选择 "Bug Report" 模板
4. 填写详细信息

## 💡 功能建议

### 功能建议模板

```markdown
**功能描述**
清晰简洁地描述你想要的功能。

**使用场景**
解释这个功能能解决什么问题。

**实现方案**
如果你有实现思路，可以分享一下。

**替代方案**
描述你考虑过的替代解决方案。

**其他信息**
添加任何其他相关信息或截图。
```

## 🏗️ 项目结构

```
netmon/
├── netmon-core/          # 核心库
│   ├── capture.rs        # 数据包捕获
│   ├── models.rs         # 数据模型
│   └── stats.rs          # 统计收集
├── netmon-process/       # 进程关联
│   └── resolver.rs       # 进程解析器
└── netmon-gui/           # GUI 界面
    └── main.rs           # eframe 应用
```

**修改建议**:
- 核心功能改动 → `netmon-core/`
- 进程关联改进 → `netmon-process/`
- UI 调整 → `netmon-gui/`

## 🧪 测试要求

### 单元测试

为新增功能添加单元测试：

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_your_feature() {
        // 测试代码
        assert_eq!(result, expected);
    }
}
```

### 运行测试

```bash
# 运行所有测试
cargo test

# 运行特定 crate 的测试
cargo test -p netmon-core

# 运行测试并显示输出
cargo test -- --nocapture
```

## 📚 学习资源

- [Rust Book](https://doc.rust-lang.org/book/)
- [Rust By Example](https://doc.rust-lang.org/rust-by-example/)
- [pnet Documentation](https://docs.rs/pnet/)
- [egui Documentation](https://docs.rs/egui/)
- [eframe Documentation](https://docs.rs/eframe/)

## ❓ 获取帮助

- 查看 [README.md](README.md)
- 查看 [USAGE.md](USAGE.md)
- 查看现有 Issues
- 在 Discussions 中提问

## 📄 许可证

本项目采用 MIT 许可证。提交代码即表示你同意将代码以 MIT 许可证发布。

---

感谢你的贡献！🎉
