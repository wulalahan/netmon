use dashmap::DashMap;
use std::sync::Arc;

use crate::models::*;

/// 统计收集器 - 线程安全的流量统计聚合
///
/// 内部维护两张并发 map：
/// - `stats`：StatsKey → TrafficStats（核心字节/包计数）
/// - `process_info`：StatsKey → ProcessInfo（PID 与进程名，软属性）
///
/// 这样即使首批包到达时 PID 还没解析出来，后续解析成功也会回填到同一条流上，
/// 而不是另开一条 "未识别" 条目。
pub struct StatsCollector {
    stats: Arc<DashMap<StatsKey, TrafficStats>>,
    process_info: Arc<DashMap<StatsKey, ProcessInfo>>,
}

impl StatsCollector {
    pub fn new() -> Self {
        Self {
            stats: Arc::new(DashMap::new()),
            process_info: Arc::new(DashMap::new()),
        }
    }

    /// 获取统计数据的共享引用
    pub fn get_stats(&self) -> Arc<DashMap<StatsKey, TrafficStats>> {
        self.stats.clone()
    }

    /// 处理数据包并更新统计
    pub fn process_packet(
        &self,
        packet_info: &PacketInfo,
        pid: Option<u32>,
        app_name: Option<String>,
    ) {
        let key = StatsKey::new_normalized(
            packet_info.flow_key.interface.clone(),
            packet_info.flow_key.src_ip,
            packet_info.flow_key.dst_ip,
            packet_info.flow_key.src_port,
            packet_info.flow_key.dst_port,
            packet_info.flow_key.protocol,
            packet_info.flow_key.app_protocol,
        );

        // 流量计数
        let mut entry = self.stats.entry(key.clone()).or_insert_with(TrafficStats::new);
        entry.add_packet(packet_info.size, packet_info.is_incoming);
        drop(entry);

        // 进程信息：只在拿到非空 PID 时回填，避免 "Some -> None" 覆盖
        if pid.is_some() {
            self.process_info.insert(key, ProcessInfo { pid, name: app_name });
        }
    }

    /// 获取所有统计数据（不含进程信息）
    pub fn get_all_stats(&self) -> Vec<(StatsKey, TrafficStats)> {
        self.stats
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect()
    }

    /// 获取所有统计数据，附带每条流的最新进程信息
    pub fn get_all_with_process(&self) -> Vec<(StatsKey, TrafficStats, ProcessInfo)> {
        self.stats
            .iter()
            .map(|entry| {
                let key = entry.key().clone();
                let stats = entry.value().clone();
                let info = self
                    .process_info
                    .get(&key)
                    .map(|p| p.clone())
                    .unwrap_or_default();
                (key, stats, info)
            })
            .collect()
    }

    /// 清空统计数据（同时清空进程信息映射）
    pub fn clear(&self) {
        self.stats.clear();
        self.process_info.clear();
    }
}
