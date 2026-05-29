//! 方案 A：按 PID 维护最近观察到的主机名环形缓冲。
//!
//! 抓包时，每解出一条 (DNS / TLS SNI / STUN SOFTWARE) → 主机名 的关联，
//! 都用其当前的 PID 写入。后续如果同一 PID 又产生 STUN/DTLS 媒体流但
//! 拿不到主机名（典型 WebRTC 场景），就从该 PID 最近的 N 秒内挑出
//! "业务相关性最强" 的主机名作为推断。
//!
//! 例如浏览器先访问 `https://zoom.us` 拿到 SNI=zoom.us，几秒后开始 STUN，
//! 推断结果就是 "zoom.us"，再叠加 known_services CIDR 表，效果更好。
//!
//! 数据结构：DashMap<pid, Mutex<VecDeque<HostEvent>>>
//! - 单 PID 至多 MAX_PER_PID 条；溢出从队首 pop（FIFO）
//! - 查询时只看时间窗内的事件
//! - 全局 PID 数上限 MAX_PIDS，超出时 GC 最旧 PID

use dashmap::DashMap;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_PER_PID: usize = 32;
const MAX_PIDS: usize = 4096;
const RECENT_WINDOW: Duration = Duration::from_secs(15);
const GC_EVERY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostSource {
    Dns,
    Sni,
    StunSoftware,
}

#[derive(Debug, Clone)]
struct HostEvent {
    at: Instant,
    name: String,
    #[allow(dead_code)]
    source: HostSource,
}

pub struct RecentHostsByPid {
    map: DashMap<u32, Mutex<VecDeque<HostEvent>>>,
    write_counter: AtomicUsize,
}

impl RecentHostsByPid {
    pub fn new() -> Self {
        Self {
            map: DashMap::new(),
            write_counter: AtomicUsize::new(0),
        }
    }

    /// 记录一条 PID 看到的主机名。`pid == 0` 直接丢弃（无信息量）。
    pub fn record(&self, pid: u32, name: String, source: HostSource) {
        if pid == 0 || name.is_empty() {
            return;
        }

        // 摊销 GC
        let n = self.write_counter.fetch_add(1, Ordering::Relaxed);
        if n % GC_EVERY == 0 {
            self.gc();
        }

        let mut entry = self
            .map
            .entry(pid)
            .or_insert_with(|| Mutex::new(VecDeque::with_capacity(MAX_PER_PID)));
        let mut q = entry.value_mut().lock().unwrap();
        if q.len() >= MAX_PER_PID {
            q.pop_front();
        }
        q.push_back(HostEvent {
            at: Instant::now(),
            name,
            source,
        });
    }

    /// 从指定 PID 的近期（默认 15s 内）观察中挑选"最像业务名"的主机名。
    /// 评分逻辑见 `score_business`。
    pub fn infer_business(&self, pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let cutoff = Instant::now().checked_sub(RECENT_WINDOW)?;
        let entry = self.map.get(&pid)?;
        let q = entry.value().lock().unwrap();

        let mut best: Option<(i32, String)> = None;
        for ev in q.iter().rev() {
            if ev.at < cutoff {
                break; // 队列大致按时间序，越靠后越新
            }
            let s = score_business(&ev.name);
            if s <= 0 {
                continue;
            }
            match &best {
                Some((bs, _)) if *bs >= s => {}
                _ => best = Some((s, ev.name.clone())),
            }
        }
        best.map(|(_, n)| n)
    }

    /// PID 数量上限保护 + 过期 entry 清理
    fn gc(&self) {
        let cutoff = Instant::now().checked_sub(RECENT_WINDOW * 4);

        // 1) PID 过期：所有事件都早于 cutoff*4 的 PID 整条删
        if let Some(co) = cutoff {
            self.map.retain(|_, q| {
                let qg = q.lock().unwrap();
                qg.back().map(|ev| ev.at > co).unwrap_or(false)
            });
        }

        // 2) PID 上限：超过就按"最近事件"时间排序，留新的一半
        let n = self.map.len();
        if n > MAX_PIDS {
            let mut by_age: Vec<(u32, Instant)> = self
                .map
                .iter()
                .filter_map(|e| {
                    let q = e.value().lock().unwrap();
                    q.back().map(|ev| (*e.key(), ev.at))
                })
                .collect();
            by_age.sort_by_key(|(_, t)| *t);
            for (k, _) in by_age.into_iter().take(n / 2) {
                self.map.remove(&k);
            }
        }
    }

    #[allow(dead_code)]
    pub fn tracked_pids(&self) -> usize {
        self.map.len()
    }
}

impl Default for RecentHostsByPid {
    fn default() -> Self {
        Self::new()
    }
}

/// 给主机名打"业务相关性"分。正分进入候选集，分数越高越可能被选中。
/// 0 或负分表示"基础设施泛名"，不考虑。
///
/// 设计原则：
/// - 已知业务 SLD（zoom/teams/webex/...）直接给大分
/// - 含业务关键字（meet/conf/call/voice/video/rtc）加分
/// - CDN/云基础设施域名压制（cloudflare/akamai/aws/...）→ 0
fn score_business(name: &str) -> i32 {
    let low = name.to_lowercase();

    // 已知"基础设施"域名 → 不要
    const INFRA: &[&str] = &[
        "cloudflare.net",
        "cloudflare.com",
        "cloudfront.net",
        "akamai.net",
        "akamaiedge.net",
        "akamaihd.net",
        "amazonaws.com",
        "googleusercontent.com",
        "ggpht.com",
        "azureedge.net",
        "fastly.net",
        "fastlylb.net",
        "edgekey.net",
        "edgesuite.net",
        "msecnd.net",
        "cdninstagram.com",
        "trafficmanager.net",
    ];
    for sub in INFRA {
        if low.ends_with(sub) {
            return 0;
        }
    }

    // 已知"实时通信业务" → 高分
    const HIGH_VALUE: &[(&str, i32)] = &[
        ("zoom.us", 100),
        ("zoomgov.com", 100),
        ("teams.microsoft.com", 100),
        ("teams.live.com", 100),
        ("skype.com", 95),
        ("webex.com", 100),
        ("ciscospark.com", 95),
        ("webexcontent.com", 90),
        ("dingtalk.com", 100),
        ("feishu.cn", 100),
        ("larksuite.com", 100),
        ("meet.google.com", 100),
        ("googletalk.com", 90),
        ("discord.com", 95),
        ("discord.gg", 95),
        ("slack.com", 95),
        ("whereby.com", 95),
        ("livekit.cloud", 95),
        ("agora.io", 95),
        ("wechat.com", 90),
        ("weixin.qq.com", 90),
        ("qq.com", 70),
    ];
    for (sub, sc) in HIGH_VALUE {
        if low.ends_with(sub) {
            return *sc;
        }
    }

    // 关键字加分
    let mut score = 0i32;
    for kw in &["meet", "conf", "call", "voice", "video", "rtc", "live"] {
        if low.contains(kw) {
            score += 20;
        }
    }
    // 没有任何关键字匹配 → 0（不靠 dot_count 单独提分，避免普通域名误算）
    if score == 0 {
        return 0;
    }
    // 已有关键字命中：子域名层级越深通常越具体，叠加小幅奖励
    let dot_count = low.matches('.').count() as i32;
    score += dot_count.min(3) * 5;
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_and_infer_zoom() {
        let r = RecentHostsByPid::new();
        r.record(1234, "rwcdn.zoom.us".to_string(), HostSource::Sni);
        r.record(1234, "1.1.1.1.in-addr.arpa".to_string(), HostSource::Dns);
        let inferred = r.infer_business(1234);
        assert_eq!(inferred.as_deref(), Some("rwcdn.zoom.us"));
    }

    #[test]
    fn ignores_pid_zero() {
        let r = RecentHostsByPid::new();
        r.record(0, "zoom.us".to_string(), HostSource::Sni);
        assert!(r.infer_business(0).is_none());
    }

    #[test]
    fn picks_business_over_infra() {
        let r = RecentHostsByPid::new();
        r.record(99, "edge.cloudflare.net".to_string(), HostSource::Sni); // 0 分
        r.record(99, "teams.microsoft.com".to_string(), HostSource::Sni); // 100 分
        let inferred = r.infer_business(99);
        assert_eq!(inferred.as_deref(), Some("teams.microsoft.com"));
    }

    #[test]
    fn ring_buffer_eviction() {
        let r = RecentHostsByPid::new();
        for i in 0..(MAX_PER_PID + 10) {
            r.record(1, format!("h{}.zoom.us", i), HostSource::Dns);
        }
        // 队列至多 MAX_PER_PID 条
        let entry = r.map.get(&1).unwrap();
        let q = entry.value().lock().unwrap();
        assert_eq!(q.len(), MAX_PER_PID);
    }

    #[test]
    fn no_business_no_infer() {
        let r = RecentHostsByPid::new();
        r.record(5, "edge.cloudfront.net".to_string(), HostSource::Sni);
        r.record(5, "random.example.com".to_string(), HostSource::Dns);
        assert!(r.infer_business(5).is_none());
    }
}
