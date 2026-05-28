use dashmap::DashMap;
use std::sync::Arc;

use crate::models::*;

/// 统计收集器 - 线程安全的流量统计聚合
pub struct StatsCollector {
    stats: Arc<DashMap<StatsKey, TrafficStats>>,
}

impl StatsCollector {
    pub fn new() -> Self {
        Self {
            stats: Arc::new(DashMap::new()),
        }
    }

    /// 获取统计数据的共享引用
    pub fn get_stats(&self) -> Arc<DashMap<StatsKey, TrafficStats>> {
        self.stats.clone()
    }

    /// 处理数据包并更新统计
    pub fn process_packet(&self, packet_info: &PacketInfo, pid: Option<u32>, app_name: Option<String>) {
        // 使用规范化的键，双向流量合并到同一条目
        let key = StatsKey::new_normalized(
            packet_info.flow_key.interface.clone(),
            packet_info.flow_key.src_ip,
            packet_info.flow_key.dst_ip,
            packet_info.flow_key.src_port,
            packet_info.flow_key.dst_port,
            packet_info.flow_key.protocol,
            packet_info.flow_key.app_protocol,
            app_name,
            pid,
        );

        let mut entry = self.stats.entry(key).or_insert_with(TrafficStats::new);
        entry.add_packet(packet_info.size, packet_info.is_incoming);
    }

    /// 获取所有统计数据
    pub fn get_all_stats(&self) -> Vec<(StatsKey, TrafficStats)> {
        self.stats
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect()
    }

    /// 清空统计数据
    pub fn clear(&self) {
        self.stats.clear();
    }
}
