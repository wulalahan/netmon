//! 抓包后端抽象层 —— trait + 能力描述 + 计数模型。
//!
//! Step 1 引入的接缝：把 "怎么抓包" 与上层 "拿到 PacketInfo 后做什么"
//! 解耦，方便未来加 WinDivert/ETW 等可选后端而不必动统计 / UI 层。
//!
//! 当前唯一的具体实现是 `pnet_backend::PnetBackend`，Step 2 计划加
//! WinDivert 后端。

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pnet::datalink::NetworkInterface;

use crate::models::PacketInfo;

/// 用户态回调签名：每抓到一个**解码成功**的包就会被调一次。
/// 多线程后端会并发调用 → `Send + Sync` 是硬要求。
pub type PacketCallback = Arc<dyn Fn(PacketInfo) + Send + Sync>;

/// 不同抓包后端的能力差异。
///
/// UI 据此灰显/打开控制相关按钮 —— 例如"断开此连接" 只在
/// `can_inject == true` 的后端下显示。
#[derive(Debug, Clone, Copy)]
pub struct Capabilities {
    /// 后端短名（pnet / windivert / etw）；UI 诊断弹窗展示用
    pub backend_name: &'static str,
    /// 能看到完整以太网帧（含 ARP）。
    /// pnet=true；WinDivert 工作在 IP 层 → false
    pub has_ethernet_frame: bool,
    /// 能在内核侧丢弃指定包（不让 TCP 栈 / 对端看到）
    pub can_drop: bool,
    /// 能合成包注入回栈（用来发 RST/FIN 关连接、伪造响应等）
    pub can_inject: bool,
    /// 能改写包后续转发
    pub can_modify: bool,
}

impl Capabilities {
    /// 只读后端（pnet）的标准能力集 —— 只能看，不能动
    pub const READ_ONLY_PNET: Self = Self {
        backend_name: "pnet",
        has_ethernet_frame: true,
        can_drop: false,
        can_inject: false,
        can_modify: false,
    };
}

/// 启动期选择的后端类型。
///
/// 目前只有 `Pnet`；保留 enum 是为了 Step 2 加 WinDivert 时
/// 不必再次破坏 API。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// pnet/Npcap (默认) — 兼容性最好，但被部分安全软件拉黑、且不能做控制
    Pnet,
    // WinDivert,   // Step 2 实装
    // Etw,         // Step 3 (只读兜底)
}

/// 抓包后端要实现的接口。
///
/// 注意：所有方法签名都不假设后端线程模型；
/// 内部线程由各后端自管，UI 只看到回调。
pub trait CaptureBackend: Send + Sync {
    /// 同时在所有 "可用" 网卡上抓包，每张卡一个独立线程。
    ///
    /// 返回 `(网卡名, 启动结果)`，UI 用来报告启动失败的接口与原因。
    fn start(&mut self, callback: PacketCallback) -> Vec<(String, Result<(), String>)>;

    /// 停止所有抓包线程。幂等，多次调用安全。
    fn stop(&mut self);

    /// 拿某张网卡的实时收包计数；尚未启动该卡时返回 None。
    fn iface_stats(&self, name: &str) -> Option<IfaceStatsSnapshot>;

    /// 当前已知的接口列表（来源：pnet::datalink::interfaces() 或后端自有枚举）
    fn get_interfaces(&self) -> &[NetworkInterface];

    /// 重新扫描接口（用户拔插网线 / 启 VPN 后调）。
    /// 不影响已在跑的抓包线程；下次 `start` 生效。
    fn refresh_interfaces(&mut self);

    /// 后端能力描述
    fn capabilities(&self) -> Capabilities;

    /// 把一个原始包注入回栈（发 RST/FIN/伪造响应用）。
    ///
    /// 默认实现返回 Err；只读后端（pnet）不必覆盖。
    fn inject(&self, _pkt: &[u8]) -> Result<(), String> {
        Err(format!(
            "{} 后端不支持包注入",
            self.capabilities().backend_name
        ))
    }
}

// =========================================================================
//                       抓包计数（所有后端共用）
// =========================================================================

/// 单张网卡的抓包计数（用户态视角，跟 Wireshark 同窗口对比可推断驱动级丢包）。
/// 详见 `mod.rs` 顶部 doc。
#[derive(Debug)]
pub struct IfaceStats {
    /// rx 一次成功的次数（即驱动已把这一帧交给我们）
    pub received: AtomicU64,
    /// parse 成功的次数（即进了统计聚合）
    pub parsed_ok: AtomicU64,
    /// 该卡 start 的时刻，用于 pps
    pub started_at: Instant,
}

impl IfaceStats {
    pub fn new() -> Self {
        Self {
            received: AtomicU64::new(0),
            parsed_ok: AtomicU64::new(0),
            started_at: Instant::now(),
        }
    }
}

impl Default for IfaceStats {
    fn default() -> Self {
        Self::new()
    }
}

/// 给 UI 看的计数快照（不持有 atomic 引用，可跨线程传）。
#[derive(Debug, Clone, Copy)]
pub struct IfaceStatsSnapshot {
    pub received: u64,
    pub parsed_ok: u64,
    pub elapsed: Duration,
}

impl IfaceStatsSnapshot {
    /// 平均收包速率 (pps)
    pub fn pps(&self) -> f64 {
        let s = self.elapsed.as_secs_f64();
        if s > 0.0 {
            self.received as f64 / s
        } else {
            0.0
        }
    }
}
