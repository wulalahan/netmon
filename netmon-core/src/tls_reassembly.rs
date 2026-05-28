//! TLS ClientHello 跨 TCP 段重组器。
//!
//! 现实问题：现代 TLS ClientHello 包含 PQ key-share / GREASE / 大量扩展时
//! 经常超过 ~1460 字节 MSS，被 TCP 切成 2~3 段。单包 SNI 解析只看到首段，
//! 而 SNI 扩展可能落在后段，于是漏抓。
//!
//! 方案：按 5 元组 (src_ip, sp, dst_ip, dp) 缓存这条单向 TCP 流的字节，
//! 每收到一段就 append 到 buffer 并重试 `tls_sni::parse_client_hello_sni`。
//! 命中即清空并 `done = true`；明显非 TLS 也立即 `done` 防止后续浪费。
//!
//! 内存约束：
//! - 单 buffer 16 KB 上限（远大于任何真实 ClientHello）
//! - 全局 entry 数 8192 上限
//! - 30 秒 TTL，摊销 GC（每 1024 次 feed 触发一次扫描）
//!
//! 不处理：TCP 乱序 / 重传去重。乱序段会污染 buffer 导致 parse 失败，最终命中
//! 上限被丢弃；这种情况在 LAN 内部罕见，可接受。

use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::tls_sni::parse_client_hello_sni;

/// 单向 TCP 流的标识（源端 → 目的端）
pub type FiveTuple = (IpAddr, u16, IpAddr, u16);

const MAX_BUF_PER_CONN: usize = 16 * 1024;
const MAX_ENTRIES: usize = 8192;
const ENTRY_TTL: Duration = Duration::from_secs(30);
const GC_INTERVAL_CALLS: usize = 1024;

#[derive(Debug)]
struct BufState {
    bytes: Vec<u8>,
    /// 已经命中 SNI 或已确认非 TLS，后续段直接丢弃
    done: bool,
    updated_at: Instant,
}

pub struct TlsReassembler {
    state: DashMap<FiveTuple, BufState>,
    feed_counter: AtomicUsize,
}

impl TlsReassembler {
    pub fn new() -> Self {
        Self {
            state: DashMap::new(),
            feed_counter: AtomicUsize::new(0),
        }
    }

    /// 喂一段 TCP payload。
    /// 返回 `Some(hostname)` 当且仅当此次 append 后能够完整解析出 SNI。
    /// 单连接保证至多触发一次返回（后续段在 `done` 标记下静默丢弃）。
    pub fn feed(&self, key: FiveTuple, tcp_payload: &[u8]) -> Option<String> {
        if tcp_payload.is_empty() {
            return None;
        }

        // 摊销 GC
        let n = self.feed_counter.fetch_add(1, Ordering::Relaxed);
        if n % GC_INTERVAL_CALLS == 0 {
            self.gc();
        }

        // 快速拒绝：没有 buffer 且首字节不像 TLS Handshake (0x16) → 不入表
        // 这样 99% 的非 TLS 流量根本不会在 state 里留痕
        if !self.state.contains_key(&key) {
            if tcp_payload[0] != 0x16 {
                return None;
            }
            // 进一步：首段还要满足 TLS 版本 + 内嵌 handshake type=0x01 (ClientHello)
            // (避免给 ServerHello/Alert 等留 buffer)
            if tcp_payload.len() >= 2 && tcp_payload[1] != 0x03 {
                return None;
            }
            if tcp_payload.len() >= 6 && tcp_payload[5] != 0x01 {
                return None;
            }
        }

        let mut entry = self.state.entry(key).or_insert_with(|| BufState {
            bytes: Vec::new(),
            done: false,
            updated_at: Instant::now(),
        });
        let st = entry.value_mut();

        if st.done {
            return None;
        }

        // 单包内已能跑通的快速路径：先在不入 buffer 的情况下试一次，
        // 命中就免去一次 Vec 复制
        if st.bytes.is_empty() {
            if let Some(host) = parse_client_hello_sni(tcp_payload) {
                st.done = true;
                st.updated_at = Instant::now();
                return Some(host);
            }
        }

        // 否则进入分片重组
        st.bytes.extend_from_slice(tcp_payload);
        st.updated_at = Instant::now();

        if let Some(host) = parse_client_hello_sni(&st.bytes) {
            st.done = true;
            st.bytes.clear();
            st.bytes.shrink_to_fit();
            return Some(host);
        }

        if st.bytes.len() >= MAX_BUF_PER_CONN {
            // 超限放弃
            st.done = true;
            st.bytes.clear();
            st.bytes.shrink_to_fit();
        }

        None
    }

    /// 显式 GC（定时器调用，或在 feed 内被摊销触发）
    pub fn gc(&self) {
        let now = Instant::now();
        // 1) 按 TTL 剔除
        self.state.retain(|_, v| {
            now.saturating_duration_since(v.updated_at) < ENTRY_TTL
        });

        // 2) 总条数硬上限：超过就按最旧时间 drain 一半
        if self.state.len() > MAX_ENTRIES {
            let mut by_age: Vec<(FiveTuple, Instant)> = self
                .state
                .iter()
                .map(|e| (*e.key(), e.value().updated_at))
                .collect();
            by_age.sort_by_key(|(_, t)| *t);
            // 移除最旧的一半
            for (k, _) in by_age.into_iter().take(self.state.len() / 2) {
                self.state.remove(&k);
            }
        }
    }

    pub fn tracked_connections(&self) -> usize {
        self.state.len()
    }
}

impl Default for TlsReassembler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// 拼一个含 SNI 的 ClientHello（来自 tls_sni::tests 的同款逻辑）
    fn build_client_hello(hostname: &str) -> Vec<u8> {
        let hn = hostname.as_bytes();

        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x00, 0x35]);
        body.extend_from_slice(&[1, 0]);

        let mut sni: Vec<u8> = Vec::new();
        sni.extend_from_slice(&[0, 0]);
        sni.push(0);
        sni.extend_from_slice(&(hn.len() as u16).to_be_bytes());
        sni.extend_from_slice(hn);
        let list_len = (1 + 2 + hn.len()) as u16;
        sni[0..2].copy_from_slice(&list_len.to_be_bytes());

        let mut exts: Vec<u8> = Vec::new();
        exts.extend_from_slice(&[0, 0]);
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let body_len = body.len() as u32;
        let mut handshake: Vec<u8> = Vec::new();
        handshake.push(0x01);
        handshake.push(((body_len >> 16) & 0xFF) as u8);
        handshake.push(((body_len >> 8) & 0xFF) as u8);
        handshake.push((body_len & 0xFF) as u8);
        handshake.extend_from_slice(&body);

        let mut record: Vec<u8> = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        record
    }

    fn key() -> FiveTuple {
        (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            54321,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            443,
        )
    }

    #[test]
    fn single_segment_hits_fast_path() {
        let reasm = TlsReassembler::new();
        let pkt = build_client_hello("example.com");
        assert_eq!(reasm.feed(key(), &pkt).as_deref(), Some("example.com"));
        // 第二次 feed 同一连接：done 已设置，不再触发
        assert!(reasm.feed(key(), &pkt).is_none());
    }

    #[test]
    fn two_segments_reassemble() {
        let reasm = TlsReassembler::new();
        let full = build_client_hello("upos-sz-mirror08h.bilivideo.com");
        // 故意切到 "正好不够" 长度，比如前 60 字节
        let cut = 60;
        let part1 = &full[..cut];
        let part2 = &full[cut..];

        assert!(reasm.feed(key(), part1).is_none(), "首段不应单独命中");
        let r = reasm.feed(key(), part2);
        assert_eq!(r.as_deref(), Some("upos-sz-mirror08h.bilivideo.com"));
    }

    #[test]
    fn three_segments_reassemble() {
        let reasm = TlsReassembler::new();
        let full = build_client_hello("api.github.com");
        let n = full.len();
        let a = &full[..n / 3];
        let b = &full[n / 3..2 * n / 3];
        let c = &full[2 * n / 3..];

        assert!(reasm.feed(key(), a).is_none());
        assert!(reasm.feed(key(), b).is_none());
        assert_eq!(reasm.feed(key(), c).as_deref(), Some("api.github.com"));
    }

    #[test]
    fn non_tls_does_not_buffer() {
        let reasm = TlsReassembler::new();
        let http_get = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(reasm.feed(key(), http_get).is_none());
        // 关键：未入表，不会占内存
        assert_eq!(reasm.tracked_connections(), 0);
    }

    #[test]
    fn server_hello_rejected() {
        let reasm = TlsReassembler::new();
        let mut buf = build_client_hello("example.com");
        buf[5] = 0x02; // ServerHello type
        assert!(reasm.feed(key(), &buf).is_none());
        // 不入表（首段校验失败）
        assert_eq!(reasm.tracked_connections(), 0);
    }

    #[test]
    fn done_state_swallows_repeat_segments() {
        let reasm = TlsReassembler::new();
        let pkt = build_client_hello("example.com");
        assert!(reasm.feed(key(), &pkt).is_some());
        // 重传 / 续传相同数据，应已 done，不再触发
        for _ in 0..5 {
            assert!(reasm.feed(key(), &pkt).is_none());
        }
    }

    #[test]
    fn different_connections_isolated() {
        let reasm = TlsReassembler::new();
        let a = build_client_hello("a.example.com");
        let b = build_client_hello("b.example.com");
        let key_a = (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            10000,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
        );
        let key_b = (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            10001,
            IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
            443,
        );
        assert_eq!(reasm.feed(key_a, &a).as_deref(), Some("a.example.com"));
        assert_eq!(reasm.feed(key_b, &b).as_deref(), Some("b.example.com"));
    }
}
