//! pnet/Npcap 抓包后端 —— 当前的（也是 Step 1 之前唯一的）实现。
//!
//! 工作在 L2，能看到以太网帧（含 ARP）。
//! 只读：不支持 drop / inject / modify ——
//! 这是 trait 默认实现兜底，UI 灰显控制按钮。

use dashmap::DashMap;
use pnet::datalink::{self, Channel::Ethernet, NetworkInterface};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::backend::{
    CaptureBackend, Capabilities, IfaceStats, IfaceStatsSnapshot, PacketCallback,
};
use super::parser::parse_eth_frame;
use crate::tls_reassembly::TlsReassembler;

/// pnet datalink::channel 的统一配置 —— 关键是 `read_buffer_size`。
///
/// pnet 的 `Default::default()` 给的是 **4 KiB**，约 3 个 MTU 包；
/// 400Mbps（~3.3万 pps）的突发流量几十微秒就把环写满，Npcap 内核侧 drop。
/// 16 MiB 是 Wireshark / dumpcap 的默认值，也是 Npcap 单实例推荐上限。
fn capture_config() -> datalink::Config {
    datalink::Config {
        read_timeout: Some(Duration::from_millis(100)),
        write_timeout: None,
        read_buffer_size: 16 * 1024 * 1024, // 16 MiB Npcap 内核环 (vs 默认 4 KiB)
        write_buffer_size: 4 * 1024 * 1024,
        ..Default::default()
    }
}

pub struct PnetBackend {
    interfaces: Vec<NetworkInterface>,
    running: Arc<AtomicBool>,
    /// TLS ClientHello 跨段重组器，所有抓包线程共享
    tls_reasm: Arc<TlsReassembler>,
    /// 每张网卡的抓包计数，UI 可随时拿快照
    iface_stats: Arc<DashMap<String, Arc<IfaceStats>>>,
}

impl PnetBackend {
    pub fn new() -> Result<Self, String> {
        let interfaces = datalink::interfaces();
        if interfaces.is_empty() {
            return Err("No network interfaces found".to_string());
        }
        Ok(Self {
            interfaces,
            running: Arc::new(AtomicBool::new(false)),
            tls_reasm: Arc::new(TlsReassembler::new()),
            iface_stats: Arc::new(DashMap::new()),
        })
    }

    /// 为单张网卡打开 channel 并启动抓包线程
    fn spawn_capture_thread(
        interface: NetworkInterface,
        running: Arc<AtomicBool>,
        callback: PacketCallback,
        tls_reasm: Arc<TlsReassembler>,
        stats: Arc<IfaceStats>,
    ) -> Result<(), String> {
        let config = capture_config();

        let (mut _tx, mut rx) = match datalink::channel(&interface, config) {
            Ok(Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => return Err("不支持的 channel 类型".to_string()),
            Err(e) => return Err(format!("打开抓包通道失败: {}", e)),
        };

        let interface_name = interface.name.clone();
        let interface_ips = interface.ips.clone();

        thread::spawn(move || {
            // 为该网卡构造一次性的 NetworkInterface（避免每个包重建）
            let cached_iface = NetworkInterface {
                name: interface_name.clone(),
                description: String::new(),
                ips: interface_ips.clone(),
                mac: None,
                index: 0,
                flags: 0,
            };

            while running.load(Ordering::SeqCst) {
                match rx.next() {
                    Ok(packet) => {
                        stats.received.fetch_add(1, Ordering::Relaxed);
                        if let Some(packet_info) =
                            parse_eth_frame(packet, &cached_iface, &tls_reasm)
                        {
                            stats.parsed_ok.fetch_add(1, Ordering::Relaxed);
                            callback(packet_info);
                        }
                    }
                    Err(_) => continue,
                }
            }
        });

        Ok(())
    }
}

impl CaptureBackend for PnetBackend {
    /// 同时在所有 "可用" 网卡（含 IP **且 is_up=true**）上抓包。
    ///
    /// 跳过 is_up=false 的卡：开 channel 后基本不出包，浪费线程 + 内核环缓冲。
    /// 注意：用 `crate::iface_status::is_interface_up` 而非 pnet 的 `is_up()`
    /// —— Windows 上 pnet 的 flag 填不全，is_up() 几乎一直 false。
    fn start(&mut self, callback: PacketCallback) -> Vec<(String, Result<(), String>)> {
        self.running.store(true, Ordering::SeqCst);

        let candidates: Vec<NetworkInterface> = self
            .interfaces
            .iter()
            .filter(|i| !i.ips.is_empty() && crate::iface_status::is_interface_up(i))
            .cloned()
            .collect();

        let mut results = Vec::with_capacity(candidates.len());
        for iface in candidates {
            let name = iface.name.clone();
            let stats = self
                .iface_stats
                .entry(name.clone())
                .or_insert_with(|| Arc::new(IfaceStats::new()))
                .clone();
            let res = Self::spawn_capture_thread(
                iface,
                self.running.clone(),
                callback.clone(),
                self.tls_reasm.clone(),
                stats,
            );
            if let Err(e) = &res {
                log::warn!("跳过网卡 {}: {}", name, e);
            }
            results.push((name, res));
        }

        results
    }

    fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
    }

    fn iface_stats(&self, name: &str) -> Option<IfaceStatsSnapshot> {
        self.iface_stats.get(name).map(|s| IfaceStatsSnapshot {
            received: s.received.load(Ordering::Relaxed),
            parsed_ok: s.parsed_ok.load(Ordering::Relaxed),
            elapsed: s.started_at.elapsed(),
        })
    }

    fn get_interfaces(&self) -> &[NetworkInterface] {
        &self.interfaces
    }

    fn refresh_interfaces(&mut self) {
        self.interfaces = datalink::interfaces();
        log::info!("Interfaces refreshed: {:#?}", self.interfaces);
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::READ_ONLY_PNET
    }
    // inject() 走 trait 默认实现 → 返回 Err（只读后端）
}
