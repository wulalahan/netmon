//! 从 TLS ClientHello 报文中提取 Server Name Indication (SNI) 主机名。
//!
//! TLS 在握手阶段会发送 ClientHello，其中 extensions 段携带 SNI 扩展，
//! 指明客户端想连接的服务器域名 (如 "claude.ai")。这部分是明文，
//! 因此即使是 HTTPS 流量也能从这里拿到真实域名 —— 比反向 DNS 准得多
//! (反向 DNS 在 CDN/Anycast 场景常返回 cdn.cloudflare.net 之类的泛名)。
//!
//! 故意写得很容错：任何不像 ClientHello 的 payload 都会被快速拒掉
//! (前 2~3 字节比较)；畸形或被截断的也只是返回 None，不会 panic。
//! 不支持跨 TCP segment 重组：一般 ClientHello < 1500B，单段够用。

/// 尝试从 TCP payload 解析 TLS ClientHello 并返回 SNI 中的 host_name。
/// 不是 TLS ClientHello 或没有 SNI 扩展时返回 None。
pub fn parse_client_hello_sni(payload: &[u8]) -> Option<String> {
    // 最小合理长度：TLS Record(5) + Handshake Header(4) + ClientHello 主体最小(几十字节)
    if payload.len() < 43 {
        return None;
    }

    // TLS Record Header
    //   byte 0: ContentType, 0x16 = Handshake
    //   byte 1-2: ProtocolVersion (TLS 1.0=0x0301, 1.1=0x0302, 1.2=0x0303, 1.3 仍用 0x0303)
    //   byte 3-4: Length
    if payload[0] != 0x16 {
        return None;
    }
    if payload[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_end = 5usize.saturating_add(record_len).min(payload.len());

    // Handshake Header (在 TLS Record 内偏移 0)
    //   byte 5: HandshakeType, 0x01 = ClientHello
    //   byte 6-8: Length (3 bytes)
    if record_end < 9 || payload[5] != 0x01 {
        return None;
    }
    // 不读 handshake length，因为我们用 record_end 做边界已经够了

    // ClientHello 主体从偏移 9 开始
    let mut p = 9usize;

    // client_version(2) + random(32)
    p = p.checked_add(2 + 32)?;
    if p > record_end {
        return None;
    }

    // session_id: len(1) + bytes
    if p >= record_end {
        return None;
    }
    let sid_len = payload[p] as usize;
    p = p.checked_add(1 + sid_len)?;
    if p > record_end {
        return None;
    }

    // cipher_suites: len(2) + bytes
    if p + 2 > record_end {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[p], payload[p + 1]]) as usize;
    p = p.checked_add(2 + cs_len)?;
    if p > record_end {
        return None;
    }

    // compression_methods: len(1) + bytes
    if p >= record_end {
        return None;
    }
    let cm_len = payload[p] as usize;
    p = p.checked_add(1 + cm_len)?;
    if p > record_end {
        return None;
    }

    // extensions: len(2) + extensions
    if p + 2 > record_end {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[p], payload[p + 1]]) as usize;
    p += 2;
    let ext_end = p.checked_add(ext_total)?;
    if ext_end > record_end {
        return None;
    }

    // 遍历扩展，找 ext_type == 0 (SNI)
    while p + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[p], payload[p + 1]]);
        let ext_len = u16::from_be_bytes([payload[p + 2], payload[p + 3]]) as usize;
        p += 4;
        let this_ext_end = p.checked_add(ext_len)?;
        if this_ext_end > ext_end {
            return None;
        }

        if ext_type == 0 {
            // SNI: server_name_list
            //   list_len(2)
            //   entries[]: name_type(1) + name_len(2) + name(name_len)
            if ext_len < 5 {
                return None;
            }
            // 跳过 list_len
            let mut sp = p + 2;
            let sp_end = this_ext_end;
            while sp + 3 <= sp_end {
                let name_type = payload[sp];
                let name_len =
                    u16::from_be_bytes([payload[sp + 1], payload[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > sp_end {
                    return None;
                }
                if name_type == 0 {
                    // host_name
                    return std::str::from_utf8(&payload[sp..sp + name_len])
                        .ok()
                        .map(|s| s.to_string());
                }
                sp += name_len;
            }
            return None;
        }

        p = this_ext_end;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工拼一个最小可解析的 ClientHello，extensions 段只有 SNI("example.com")
    fn build_client_hello(hostname: &str) -> Vec<u8> {
        let hn = hostname.as_bytes();

        // ClientHello 主体
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_len = 0
        body.extend_from_slice(&[0, 2, 0x00, 0x35]); // cipher_suites: len=2, TLS_RSA_WITH_AES_256_CBC_SHA
        body.extend_from_slice(&[1, 0]); // compression_methods: len=1, null

        // 单个 SNI 扩展
        let mut sni: Vec<u8> = Vec::new();
        // list_len placeholder
        sni.extend_from_slice(&[0, 0]);
        sni.push(0); // name_type = host_name
        sni.extend_from_slice(&(hn.len() as u16).to_be_bytes());
        sni.extend_from_slice(hn);
        // 回填 list_len = 1 + 2 + hn.len()
        let list_len = (1 + 2 + hn.len()) as u16;
        sni[0..2].copy_from_slice(&list_len.to_be_bytes());

        let mut exts: Vec<u8> = Vec::new();
        exts.extend_from_slice(&[0, 0]); // ext_type = SNI
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        // Handshake Header
        let body_len = body.len() as u32;
        let mut handshake: Vec<u8> = Vec::new();
        handshake.push(0x01); // ClientHello
        handshake.push(((body_len >> 16) & 0xFF) as u8);
        handshake.push(((body_len >> 8) & 0xFF) as u8);
        handshake.push((body_len & 0xFF) as u8);
        handshake.extend_from_slice(&body);

        // TLS Record Header
        let mut record: Vec<u8> = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // version
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        record
    }

    #[test]
    fn extracts_example_com() {
        let buf = build_client_hello("example.com");
        assert_eq!(
            parse_client_hello_sni(&buf).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn extracts_long_hostname() {
        let host = "upos-sz-mirror08h.bilivideo.com";
        let buf = build_client_hello(host);
        assert_eq!(parse_client_hello_sni(&buf).as_deref(), Some(host));
    }

    #[test]
    fn rejects_non_tls() {
        // 随便的 HTTP 请求开头
        let buf = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(parse_client_hello_sni(buf).is_none());
    }

    #[test]
    fn rejects_server_hello() {
        let mut buf = build_client_hello("example.com");
        // 把 handshake type 改成 0x02 (ServerHello) -> 应该被拒
        buf[5] = 0x02;
        assert!(parse_client_hello_sni(&buf).is_none());
    }

    #[test]
    fn truncated_does_not_panic() {
        let buf = build_client_hello("example.com");
        for cut in 1..buf.len() {
            // 任何长度被截断都不应 panic
            let _ = parse_client_hello_sni(&buf[..cut]);
        }
    }
}
