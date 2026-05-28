//! 极简的 DNS 报文解析器，只关心 **响应包中的 A / AAAA 记录**。
//!
//! 用法：把 UDP/TCP 53 包的 payload 传给 `parse_response`，
//! 拿到 `Vec<DnsRecord> { name, ip }`。
//!
//! 故意做得很容错：任何畸形、被截断的包都会被丢弃，不会 panic。
//! 不支持 EDNS、不验证 class，只匹配 IN(1) 类的 A / AAAA。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub name: String,
    pub ip: IpAddr,
}

/// 解析 TCP 上的 DNS 流。
///
/// TCP DNS (RFC 1035 §4.2.2) 比 UDP 多了一个 2 字节大端长度前缀，可能在
/// 一个 TCP segment 里背靠背放多条 `[len(2B)][msg(len B)]`。
/// 跨段被截断的消息会被丢弃（不做重组）—— 单段够放 1.5KB 已覆盖绝大多数响应。
pub fn parse_tcp_stream(payload: &[u8]) -> Vec<DnsRecord> {
    let mut out = Vec::new();
    let mut p = 0usize;
    // 防御：异常长度会让我们快速退出
    while p + 2 <= payload.len() {
        let len = u16::from_be_bytes([payload[p], payload[p + 1]]) as usize;
        p += 2;
        if len == 0 || p + len > payload.len() {
            // 长度为 0 或本段装不下整条消息 → 不重组，退出
            break;
        }
        out.extend(parse_response(&payload[p..p + len]));
        p += len;
    }
    out
}

/// 仅在响应包（QR=1）且 ancount > 0 时返回非空结果
pub fn parse_response(payload: &[u8]) -> Vec<DnsRecord> {
    let mut out = Vec::new();
    if payload.len() < 12 {
        return out;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    // QR bit (响应标志)
    if (flags & 0x8000) == 0 {
        return out;
    }
    // RCODE != 0 表示错误响应，忽略
    if (flags & 0x000F) != 0 {
        return out;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if ancount == 0 {
        return out;
    }

    let mut p = 12usize;

    // 跳过 questions 段
    for _ in 0..qdcount {
        if let Some(next) = skip_name(payload, p) {
            // qtype(2) + qclass(2)
            if next + 4 > payload.len() {
                return out;
            }
            p = next + 4;
        } else {
            return out;
        }
    }

    // 解析 answers
    for _ in 0..ancount {
        // 拿到记录归属的域名
        let (name, after_name) = match read_name(payload, p) {
            Some(v) => v,
            None => return out,
        };
        p = after_name;
        if p + 10 > payload.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([payload[p], payload[p + 1]]);
        let rclass = u16::from_be_bytes([payload[p + 2], payload[p + 3]]);
        // skip ttl(4)
        let rdlen = u16::from_be_bytes([payload[p + 8], payload[p + 9]]) as usize;
        p += 10;
        if p + rdlen > payload.len() {
            return out;
        }

        // 只关心 IN 类
        if rclass == 1 {
            match rtype {
                1 if rdlen == 4 => {
                    let ip = Ipv4Addr::new(
                        payload[p],
                        payload[p + 1],
                        payload[p + 2],
                        payload[p + 3],
                    );
                    out.push(DnsRecord {
                        name: name.clone(),
                        ip: IpAddr::V4(ip),
                    });
                }
                28 if rdlen == 16 => {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&payload[p..p + 16]);
                    let ip = Ipv6Addr::from(bytes);
                    out.push(DnsRecord {
                        name: name.clone(),
                        ip: IpAddr::V6(ip),
                    });
                }
                _ => {} // CNAME / NS / TXT 等忽略
            }
        }
        p += rdlen;
    }

    out
}

/// 跳过一个 DNS 名字（不需要解析出文本，仅返回跳过后的偏移）
fn skip_name(payload: &[u8], start: usize) -> Option<usize> {
    let mut p = start;
    // 防御性上限：DNS 名字至多 255 字节，加上标签开销，给 300
    for _ in 0..300 {
        if p >= payload.len() {
            return None;
        }
        let b = payload[p];
        if b == 0 {
            return Some(p + 1);
        }
        if (b & 0xC0) == 0xC0 {
            // 压缩指针：占 2 字节
            if p + 1 >= payload.len() {
                return None;
            }
            return Some(p + 2);
        }
        // 正常 label：len byte + label bytes
        let len = b as usize;
        p += 1 + len;
    }
    None
}

/// 读取一个 DNS 名字为 Rust 字符串（处理压缩指针）。
/// 返回 (name, 紧跟在原始偏移之后的位置 — 注意不是压缩指针跳到的位置)
fn read_name(payload: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut p = start;
    let mut after_initial: Option<usize> = None;
    // 防御性：最多展开 32 次指针 + 上限 300 字节
    let mut hops = 0;
    for _ in 0..300 {
        if p >= payload.len() {
            return None;
        }
        let b = payload[p];
        if b == 0 {
            let end = p + 1;
            return Some((labels_to_string(&labels), after_initial.unwrap_or(end)));
        }
        if (b & 0xC0) == 0xC0 {
            // 压缩指针
            if p + 1 >= payload.len() {
                return None;
            }
            let off = ((b as usize & 0x3F) << 8) | payload[p + 1] as usize;
            if after_initial.is_none() {
                after_initial = Some(p + 2);
            }
            if off >= payload.len() || off >= p {
                // 只允许往前指（防止循环引用 / 自指）
                return None;
            }
            p = off;
            hops += 1;
            if hops > 32 {
                return None;
            }
            continue;
        }
        // 正常 label
        let len = b as usize;
        if p + 1 + len > payload.len() {
            return None;
        }
        labels.push(&payload[p + 1..p + 1 + len]);
        p += 1 + len;
    }
    None
}

fn labels_to_string(labels: &[&[u8]]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(labels.len());
    for l in labels {
        parts.push(String::from_utf8_lossy(l).to_string());
    }
    parts.join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_minimal_a_response() {
        // 构造一个最小的 DNS 响应：1 个问题 + 1 个 A 记录
        // 域名：example.com (A 记录 1.2.3.4)
        let mut buf: Vec<u8> = Vec::new();
        // header: id, flags=0x8180 (QR + RD + RA, NoError), qd=1, an=1, ns=0, ar=0
        buf.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        // question: example.com IN A
        buf.extend_from_slice(&[7]);
        buf.extend_from_slice(b"example");
        buf.extend_from_slice(&[3]);
        buf.extend_from_slice(b"com");
        buf.extend_from_slice(&[0]); // root
        buf.extend_from_slice(&[0, 1, 0, 1]); // type A, class IN
        // answer: name pointer back to offset 12, type A, class IN, ttl 60, rdlen 4, rdata 1.2.3.4
        buf.extend_from_slice(&[0xC0, 12]);
        buf.extend_from_slice(&[0, 1, 0, 1]);
        buf.extend_from_slice(&[0, 0, 0, 60]);
        buf.extend_from_slice(&[0, 4]);
        buf.extend_from_slice(&[1, 2, 3, 4]);

        let records = parse_response(&buf);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "example.com");
        assert_eq!(records[0].ip, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn test_query_packet_returns_empty() {
        // 查询包（QR=0），应当返回空
        let buf = vec![
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            3, b'c', b'o', b'm', 0,
            0, 1, 0, 1,
        ];
        assert!(parse_response(&buf).is_empty());
    }

    #[test]
    fn test_truncated_does_not_panic() {
        // 截断的报文不应该 panic，只是返回空
        let buf = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1];
        let _ = parse_response(&buf);
    }

    /// 构造一个完整 DNS 响应（example.com -> 1.2.3.4）
    fn minimal_a_response_bytes() -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        buf.extend_from_slice(&[7]);
        buf.extend_from_slice(b"example");
        buf.extend_from_slice(&[3]);
        buf.extend_from_slice(b"com");
        buf.extend_from_slice(&[0]);
        buf.extend_from_slice(&[0, 1, 0, 1]);
        buf.extend_from_slice(&[0xC0, 12]);
        buf.extend_from_slice(&[0, 1, 0, 1]);
        buf.extend_from_slice(&[0, 0, 0, 60]);
        buf.extend_from_slice(&[0, 4]);
        buf.extend_from_slice(&[1, 2, 3, 4]);
        buf
    }

    #[test]
    fn test_tcp_stream_single_message() {
        // TCP DNS = 2字节长度前缀 + 消息
        let msg = minimal_a_response_bytes();
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        buf.extend_from_slice(&msg);

        let records = parse_tcp_stream(&buf);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "example.com");
        assert_eq!(records[0].ip, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn test_tcp_stream_back_to_back_messages() {
        // 一个 TCP segment 里背靠背两条 DNS 响应都应该解出
        let msg = minimal_a_response_bytes();
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..2 {
            buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            buf.extend_from_slice(&msg);
        }
        let records = parse_tcp_stream(&buf);
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn test_tcp_stream_truncated() {
        // 长度声明 1000，但段里实际只够前几十字节 -> 应该静默退出，不 panic
        let msg = minimal_a_response_bytes();
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&(1000u16).to_be_bytes()); // 谎报
        buf.extend_from_slice(&msg);
        assert!(parse_tcp_stream(&buf).is_empty());
    }
}
