//! STUN / DTLS 内容指纹识别，以及 STUN SOFTWARE 属性提取。
//!
//! ## STUN (RFC 5389)
//! UDP payload 形如：
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |0 0|     STUN Message Type     |         Message Length        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                         Magic Cookie  (0x2112A442)            |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                     Transaction ID (96 bits)                  |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//! 接 TLV 属性列表：[type(2) + length(2) + value + padding to 4 bytes]
//!
//! ## DTLS Record (RFC 6347)
//! ```text
//!  byte 0:    ContentType (20=CCS, 21=Alert, 22=Handshake, 23=AppData, 24=Heartbeat, 25=tls12_cid, 26=ACK)
//!  bytes 1-2: ProtocolVersion (DTLSv1.0=0xFEFF, DTLSv1.2=0xFEFD)
//!  bytes 3-4: Epoch
//!  bytes 5-10: Sequence Number (48-bit)
//!  bytes 11-12: Length
//!  ...
//! ```
//!
//! ## 用途
//! WebRTC 实时通信流量没有 DNS / SNI，但满屏 STUN + DTLS 是它的标志。
//! 至少能把"应用协议"列从"?xxx/UDP"提升成 "STUN" / "DTLS"，
//! 并且若 STUN 报文带 SOFTWARE，能拿到对端应用/SDK 名（部分主机名替代）。

/// 判断 payload 是否是 STUN 报文（RFC 5389）
/// 要求：长度 ≥ 20，且 magic cookie 在 offset 4..8 = 0x2112A442
pub fn is_stun(payload: &[u8]) -> bool {
    payload.len() >= 20 && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

/// 判断 payload 是否是 DTLS 记录（RFC 6347）
/// 要求：长度 ≥ 13，content type ∈ [20,26]，版本字段 ∈ {DTLSv1.0, DTLSv1.2}
pub fn is_dtls(payload: &[u8]) -> bool {
    if payload.len() < 13 {
        return false;
    }
    let ct = payload[0];
    if !(20..=26).contains(&ct) {
        return false;
    }
    let ver = u16::from_be_bytes([payload[1], payload[2]]);
    // DTLSv1.0 = 0xFEFF, DTLSv1.2 = 0xFEFD (DTLSv1.3 record 仍兼容这些值)
    ver == 0xFEFF || ver == 0xFEFD
}

/// 解析 STUN 报文中的 SOFTWARE 属性 (type=0x8022)，返回 UTF-8 字符串
/// 不是 STUN / 没有 SOFTWARE / 编码错误 → None
pub fn parse_stun_software(payload: &[u8]) -> Option<String> {
    if !is_stun(payload) {
        return None;
    }
    let attrs_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    let attrs_end = 20usize.checked_add(attrs_len)?;
    if attrs_end > payload.len() {
        return None;
    }

    let mut p = 20usize;
    while p + 4 <= attrs_end {
        let attr_type = u16::from_be_bytes([payload[p], payload[p + 1]]);
        let attr_len = u16::from_be_bytes([payload[p + 2], payload[p + 3]]) as usize;
        p += 4;
        if p + attr_len > attrs_end {
            return None;
        }

        if attr_type == 0x8022 {
            // SOFTWARE: UTF-8 字符串
            if let Ok(s) = std::str::from_utf8(&payload[p..p + attr_len]) {
                // 去掉可能的 NUL 填充和首尾空白
                let cleaned: String = s
                    .chars()
                    .filter(|c| *c != '\0')
                    .collect::<String>()
                    .trim()
                    .to_string();
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
            return None;
        }

        // STUN 属性按 4 字节对齐：value 末尾 pad
        let padded = (attr_len + 3) & !3;
        p = match p.checked_add(padded) {
            Some(v) => v,
            None => return None,
        };
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个 STUN Binding Request，可选附带 SOFTWARE 属性
    fn build_stun(software: Option<&str>) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        // header (header length 占 2 字节，回填)
        buf.extend_from_slice(&[0x00, 0x01]); // type = Binding Request
        buf.extend_from_slice(&[0x00, 0x00]); // length 占位
        buf.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // magic cookie
        buf.extend_from_slice(&[0; 12]); // transaction id

        // 属性
        let attrs_start = buf.len();
        if let Some(sw) = software {
            let val = sw.as_bytes();
            buf.extend_from_slice(&[0x80, 0x22]); // SOFTWARE
            buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
            buf.extend_from_slice(val);
            // pad 到 4
            while (buf.len() - attrs_start) % 4 != 0 {
                buf.push(0);
            }
        }
        let attrs_len = (buf.len() - attrs_start) as u16;
        buf[2..4].copy_from_slice(&attrs_len.to_be_bytes());
        buf
    }

    #[test]
    fn detects_stun() {
        let buf = build_stun(None);
        assert!(is_stun(&buf));
    }

    #[test]
    fn rejects_random_udp_as_stun() {
        let buf = vec![0u8; 100];
        assert!(!is_stun(&buf));
    }

    #[test]
    fn extracts_software_wechat() {
        let buf = build_stun(Some("WeChat/8.0.32"));
        assert_eq!(parse_stun_software(&buf).as_deref(), Some("WeChat/8.0.32"));
    }

    #[test]
    fn extracts_software_with_padding() {
        // 长度 7 的字符串需要 1 字节 pad
        let buf = build_stun(Some("Cisco-X"));
        assert_eq!(parse_stun_software(&buf).as_deref(), Some("Cisco-X"));
    }

    #[test]
    fn no_software_attribute() {
        let buf = build_stun(None);
        assert!(parse_stun_software(&buf).is_none());
    }

    #[test]
    fn detects_dtls_v12() {
        // 最小合法 DTLSv1.2 ApplicationData record
        let mut buf = Vec::new();
        buf.push(23); // ApplicationData
        buf.extend_from_slice(&[0xFE, 0xFD]); // DTLSv1.2
        buf.extend_from_slice(&[0; 8]); // epoch + seq
        buf.extend_from_slice(&[0, 0]); // length
        buf.push(0); // body
        assert!(is_dtls(&buf));
    }

    #[test]
    fn detects_dtls_v10() {
        let mut buf = vec![22, 0xFE, 0xFF]; // Handshake, DTLSv1.0
        buf.extend_from_slice(&[0; 10]);
        assert!(is_dtls(&buf));
    }

    #[test]
    fn rejects_tls_as_dtls() {
        // TLS handshake (0x16 0x03 0x03) is NOT DTLS
        let buf = vec![0x16, 0x03, 0x03, 0x00, 0x10];
        assert!(!is_dtls(&buf));
    }

    #[test]
    fn rejects_short_payload_as_dtls() {
        let buf = vec![23, 0xFE, 0xFD]; // too short
        assert!(!is_dtls(&buf));
    }
}
