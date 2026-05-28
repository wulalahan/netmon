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
    /// 反向 DNS (getnameinfo) 拿到的名字
    Resolved(String),
    /// DNS 嗅探（A/AAAA 响应）拿到的名字 —— 权威，优先级最高
    Authoritative(String),
    /// 查不到 / 等于 IP 字符串 / 应跳过
    NoName,
}

pub struct HostnameResolver {
    inner: Arc<HostnameResolverInner>,
}

pub struct HostnameResolverInner {
    cache: DashMap<IpAddr, HostState>,
    tx: Sender<IpAddr>,
}

impl HostnameResolver {
    pub fn new() -> Self {
        let (tx, rx) = channel::<IpAddr>();
        let inner = Arc::new(HostnameResolverInner {
            cache: DashMap::new(),
            tx,
        });

        let inner_clone = inner.clone();
        thread::spawn(move || {
            // 后台串行处理 DNS 查询
            while let Ok(ip) = rx.recv() {
                if let Some(entry) = inner_clone.cache.get(&ip) {
                    if !matches!(entry.value(), HostState::Pending) {
                        continue;
                    }
                }

                let state = lookup_one(ip);
                // 在我们查询期间可能被 DNS 嗅探权威覆盖了，不要覆盖回去
                let should_write = match inner_clone.cache.get(&ip) {
                    Some(e) if matches!(e.value(), HostState::Authoritative(_)) => false,
                    _ => true,
                };
                if should_write {
                    inner_clone.cache.insert(ip, state);
                }
            }
        });

        Self { inner }
    }

    /// 拿到可跨线程共享的句柄（用于把 DNS 嗅探结果从抓包线程注入）
    pub fn shareable(&self) -> Arc<HostnameResolverInner> {
        self.inner.clone()
    }

    pub fn get(&self, ip: IpAddr) -> Option<String> {
        self.inner.get(ip)
    }

    /// 给 UI "DNS 缓存" 页用：列出所有 DNS 嗅探得到的 (ip, hostname) 对
    pub fn authoritative_entries(&self) -> Vec<(IpAddr, String)> {
        self.inner.authoritative_entries()
    }
}

impl HostnameResolverInner {
    /// 查询主机名（同 HostnameResolver::get）
    pub fn get(&self, ip: IpAddr) -> Option<String> {
        if should_skip(ip) {
            return None;
        }
        if let Some(entry) = self.cache.get(&ip) {
            return match entry.value() {
                HostState::Authoritative(name) => Some(name.clone()),
                HostState::Resolved(name) => Some(name.clone()),
                _ => None,
            };
        }
        self.cache.entry(ip).or_insert_with(|| {
            let _ = self.tx.send(ip);
            HostState::Pending
        });
        None
    }

    /// 由 DNS 嗅探(A/AAAA 响应)注入的权威映射。
    /// 优先级高于反向 DNS：即使 cache 里已有 Resolved 也覆盖。
    pub fn set_authoritative(&self, ip: IpAddr, name: String) {
        if should_skip(ip) || name.is_empty() {
            return;
        }
        self.cache.insert(ip, HostState::Authoritative(name));
    }

    /// 导出所有 DNS 嗅探得到的 (ip, hostname) 对（用于 UI 展示 DNS 缓存）
    pub fn authoritative_entries(&self) -> Vec<(IpAddr, String)> {
        self.cache
            .iter()
            .filter_map(|e| match e.value() {
                HostState::Authoritative(name) => Some((*e.key(), name.clone())),
                _ => None,
            })
            .collect()
    }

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
