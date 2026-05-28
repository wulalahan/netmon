//! 主机名 (反向 DNS) 异步解析器
//!
//! UI 渲染时同步调用 `get(ip)`：
//! - 缓存命中 → 立即返回 Some(name) 或 None
//! - 缓存未命中 → 把 IP 推到后台 channel，并占位为 Pending；UI 立刻返回 None
//!
//! 后台线程串行做 `dns_lookup::lookup_addr`（getnameinfo），写回缓存。
//! 下一次 UI 重绘（500ms 一次）就能看到结果。
//!
//! 单线程后台，避免一波 DNS 查询打爆系统（多线程并发也不会更快，因为
//! getnameinfo 通常受 nscd / OS DNS 缓存保护）。

use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::thread;

#[derive(Debug, Clone)]
enum HostState {
    /// 已加入查询队列，结果未到
    Pending,
    /// 查询成功且不等于 IP 字符串本身
    Resolved(String),
    /// 查不到 / 等于 IP 字符串 / 应跳过
    NoName,
}

pub struct HostnameResolver {
    cache: Arc<DashMap<IpAddr, HostState>>,
    tx: Sender<IpAddr>,
}

impl HostnameResolver {
    pub fn new() -> Self {
        let cache: Arc<DashMap<IpAddr, HostState>> = Arc::new(DashMap::new());
        let (tx, rx) = channel::<IpAddr>();

        let cache_clone = cache.clone();
        thread::spawn(move || {
            // 后台串行处理 DNS 查询
            while let Ok(ip) = rx.recv() {
                // 双重保险：如果有人已经把它解析了，跳过
                if let Some(entry) = cache_clone.get(&ip) {
                    if !matches!(entry.value(), HostState::Pending) {
                        continue;
                    }
                }

                let state = lookup_one(ip);
                cache_clone.insert(ip, state);
            }
        });

        Self { cache, tx }
    }

    /// 查询主机名。
    /// - 缓存有结果：返回 Some(name)（不会返回 IP 字符串本身）
    /// - 缓存无结果或正在查询：返回 None，并把 IP 入队后台查询
    /// - 对组播/广播/未指定地址直接返回 None，不入队
    pub fn get(&self, ip: IpAddr) -> Option<String> {
        if should_skip(ip) {
            return None;
        }
        if let Some(entry) = self.cache.get(&ip) {
            return match entry.value() {
                HostState::Resolved(name) => Some(name.clone()),
                _ => None,
            };
        }
        // 未见过：插入 Pending 并入队
        // 注意：use `.entry().or_insert_with()` 可避免和后台线程的竞态
        self.cache
            .entry(ip)
            .or_insert_with(|| {
                let _ = self.tx.send(ip);
                HostState::Pending
            });
        None
    }

    /// 已缓存的条目数（用于调试/状态显示）
    #[allow(dead_code)]
    pub fn cached_len(&self) -> usize {
        self.cache.len()
    }
}

fn should_skip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_multicast()
                || v.is_broadcast()
                || v.is_unspecified()
                // IPv4 link-local (169.254.0.0/16) 通常无 PTR 记录，查不到反而浪费时间
                || v.octets()[0] == 169 && v.octets()[1] == 254
        }
        IpAddr::V6(v) => {
            v.is_multicast()
                || v.is_unspecified()
                // IPv6 link-local (fe80::/10)
                || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn lookup_one(ip: IpAddr) -> HostState {
    match dns_lookup::lookup_addr(&ip) {
        Ok(name) => {
            // getnameinfo 失败时常返回 IP 字符串本身
            if name == ip.to_string() || name.is_empty() {
                HostState::NoName
            } else {
                HostState::Resolved(name)
            }
        }
        Err(_) => HostState::NoName,
    }
}

impl Default for HostnameResolver {
    fn default() -> Self {
        Self::new()
    }
}
