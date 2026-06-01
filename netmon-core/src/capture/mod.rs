//! 抓包子系统的公共入口。
//!
//! # 模块结构
//!
//! ```text
//! capture/
//! ├── mod.rs            ← PacketCapturer (对外的"调度门面")
//! ├── backend.rs        ← trait CaptureBackend + Capabilities + IfaceStats
//! ├── parser.rs         ← 数据包解析 (后端无关)
//! └── pnet_backend.rs   ← pnet/Npcap 具体实现 (目前唯一)
//! ```
//!
//! # 为什么要 trait 化（Step 1）
//!
//! pnet/Npcap 在有 EDR / 安全软件的机器上不可靠 —— 经常装不上、
//! 或装了也看不到外置 USB 网卡。未来要加 WinDivert 后端（兼容性更好
//! 且天然支持丢包/注入），现在先把接缝打开。
//!
//! # 对外 API（Step 1 不变）
//!
//! `PacketCapturer` 是个薄壳，方法都委托给内部的 `Box<dyn CaptureBackend>`。
//! GUI 代码无需改动 —— `new()` / `start_capture_all()` / `stop()` /
//! `iface_stats()` / `get_interfaces()` / `refresh_interfaces()` 签名照旧。
//!
//! # 新增 API（给 Step 2 准备）
//!
//! - `BackendKind` —— 启动期选后端的枚举
//! - `PacketCapturer::new_with_backend(BackendKind)` —— 显式指定
//! - `capabilities()` —— UI 据此灰显控制按钮
//! - `inject(&[u8])` —— 注入包（pnet 后端永远返回 Err）

pub mod backend;
mod parser;
mod pnet_backend;

pub use backend::{
    BackendKind, Capabilities, CaptureBackend, IfaceStats, IfaceStatsSnapshot, PacketCallback,
};

use std::sync::Arc;

use pnet::datalink::NetworkInterface;

use crate::models::PacketInfo;
use pnet_backend::PnetBackend;

/// 对上层的统一抓包入口。
///
/// 内部持有一个 `Box<dyn CaptureBackend>`；具体哪个后端在
/// `new` / `new_with_backend` 时决定。
pub struct PacketCapturer {
    inner: Box<dyn CaptureBackend>,
}

impl PacketCapturer {
    /// 用默认后端（pnet/Npcap）创建。
    /// Step 2 加 WinDivert 后，默认顺序会变成 "WinDivert 优先 → pnet 回退"。
    pub fn new() -> Result<Self, String> {
        Self::new_with_backend(BackendKind::Pnet)
    }

    /// 显式指定后端。用于 UI 上手动切换 / 诊断弹窗强制选择。
    pub fn new_with_backend(kind: BackendKind) -> Result<Self, String> {
        let inner: Box<dyn CaptureBackend> = match kind {
            BackendKind::Pnet => Box::new(PnetBackend::new()?),
        };
        Ok(Self { inner })
    }

    // ============== 委托方法（API 与 Step 1 之前完全兼容） ==============

    pub fn get_interfaces(&self) -> &[NetworkInterface] {
        self.inner.get_interfaces()
    }

    pub fn refresh_interfaces(&mut self) {
        self.inner.refresh_interfaces();
    }

    /// 同时在所有可用网卡上抓包。返回 (网卡名, 启动结果)。
    pub fn start_capture_all<F>(
        &mut self,
        callback: F,
    ) -> Vec<(String, Result<(), String>)>
    where
        F: Fn(PacketInfo) + Send + Sync + 'static,
    {
        let cb: PacketCallback = Arc::new(callback);
        self.inner.start(cb)
    }

    pub fn stop(&mut self) {
        self.inner.stop();
    }

    pub fn iface_stats(&self, name: &str) -> Option<IfaceStatsSnapshot> {
        self.inner.iface_stats(name)
    }

    // ============== 新增 API（Step 2 给 UI 用） ==============

    /// 当前后端的能力描述（UI 据此灰显控制按钮等）
    pub fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    /// 注入一个原始包（IP 包或以太网帧，由后端约定）。
    /// pnet 后端永远 Err；WinDivert 后端会真的注入。
    pub fn inject(&self, pkt: &[u8]) -> Result<(), String> {
        self.inner.inject(pkt)
    }
}
