//! Lower-level packet classification for BitTorrent DPI and game UDP/TCP port bypass.
//!
//! Runs strictly in global L3 mode (`0.0.0.0/1` + `128.0.0.0/1`). When an outbound packet matches
//! a bypass rule, the engine records a physical-interface `/32` (or `/128`) bypass route for the
//! destination IP and drops the packet from the tunnel (sending a synthesized TCP RST for TCP
//! flows so clients reconnect directly right away).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Runtime toggles for packet-level bypass in global L3 mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BypassConfig {
    pub torrent: bool,
    pub games: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassKind {
    Torrent,
    Game,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassMatch {
    pub kind: BypassKind,
    pub dst_ip: IpAddr,
    pub is_tcp: bool,
    pub src_port: u16,
    pub dst_port: u16,
}

/// BEP-15 UDP tracker connect magic (`0x41727101980`).
const BEP15_MAGIC: [u8; 8] = 0x0000_0417_2710_1980u64.to_be_bytes();

/// Classify a raw IPv4 or IPv6 outbound packet against BitTorrent DPI and game port rules.
pub fn classify_outbound_packet(pkt: &[u8], cfg: BypassConfig) -> Option<BypassMatch> {
    if !cfg.torrent && !cfg.games {
        return None;
    }
    let (dst_ip, proto, l4) = parse_l3(pkt)?;
    let (is_tcp, src_port, dst_port, payload) = match proto {
        6 if l4.len() >= 20 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > l4.len() {
                return None;
            }
            (true, src_port, dst_port, &l4[data_offset..])
        }
        17 if l4.len() >= 8 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            (false, src_port, dst_port, &l4[8..])
        }
        _ => return None,
    };

    if cfg.torrent && is_bittorrent(is_tcp, dst_port, payload) {
        return Some(BypassMatch {
            kind: BypassKind::Torrent,
            dst_ip,
            is_tcp,
            src_port,
            dst_port,
        });
    }

    if cfg.games && is_game_port(is_tcp, dst_port) {
        return Some(BypassMatch {
            kind: BypassKind::Game,
            dst_ip,
            is_tcp,
            src_port,
            dst_port,
        });
    }

    None
}

fn parse_l3(pkt: &[u8]) -> Option<(IpAddr, u8, &[u8])> {
    let version = pkt.first()? >> 4;
    match version {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
            if total_len < ihl {
                return None;
            }
            let proto = pkt[9];
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some((dst_ip, proto, &pkt[ihl..total_len]))
        }
        6 if pkt.len() >= 40 => {
            let next_hdr = pkt[6];
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let end = (40 + payload_len).min(pkt.len());
            let dst_octets: [u8; 16] = pkt[24..40].try_into().ok()?;
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));
            Some((dst_ip, next_hdr, &pkt[40..end]))
        }
        _ => None,
    }
}

fn is_bittorrent(is_tcp: bool, dst_port: u16, payload: &[u8]) -> bool {
    if (6881..=6889).contains(&dst_port) {
        return true;
    }
    if is_tcp {
        if payload.starts_with(b"\x13BitTorrent protocol") {
            return true;
        }
        if payload.starts_with(b"GET ") {
            let head = &payload[..payload.len().min(256)];
            if contains_bytes(head, b"info_hash=") {
                return true;
            }
        }
        return false;
    }

    // Never classify standard non-torrent UDP services (DNS, HTTP/3 QUIC, NTP, DoQ) as BitTorrent.
    if matches!(dst_port, 53 | 80 | 443 | 123 | 853) {
        return false;
    }

    // UDP: BEP-15 UDP tracker connect magic
    if payload.len() >= 16 && payload[..8] == BEP15_MAGIC {
        return true;
    }
    // UDP: BEP-5 DHT Bencode message
    if is_dht_bencode(payload) {
        return true;
    }
    // UDP: BEP-29 uTP ST_SYN (version=1, type=4 => 0x41) on non-system ports only.
    if dst_port >= 1024 && is_utp_syn(payload) {
        return true;
    }
    false
}

fn is_dht_bencode(payload: &[u8]) -> bool {
    if payload.len() < 12 || payload[0] != b'd' {
        return false;
    }
    let starts_dht = payload.starts_with(b"d1:a")
        || payload.starts_with(b"d1:r")
        || payload.starts_with(b"d1:e")
        || payload.starts_with(b"d1:q")
        || payload.starts_with(b"d1:y");
    if !starts_dht {
        return false;
    }
    contains_bytes(payload, b"2:id20:")
        || contains_bytes(payload, b"9:info_hash")
        || contains_bytes(payload, b"9:find_node")
        || contains_bytes(payload, b"9:get_peers")
        || contains_bytes(payload, b"4:ping")
}

fn is_utp_syn(payload: &[u8]) -> bool {
    // BEP-29 ST_SYN carries no application payload: strictly a 20-byte header + optional small TLVs.
    if payload.len() < 20 || payload.len() > 64 || payload[0] != 0x41 || payload[1] > 2 {
        return false;
    }
    // On ST_SYN the initiator has not heard from the peer yet:
    // timestamp_difference_microseconds ([8..12]) == 0 and ack_nr ([18..20]) == 0.
    if payload[8..12] != [0, 0, 0, 0] || payload[18..20] != [0, 0] {
        return false;
    }
    // Advertised receive window ([12..16]) must be non-zero.
    if u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]) == 0 {
        return false;
    }
    // Walk extension chain and require exact consumption (no trailing payload bytes).
    let mut ext = payload[1];
    let mut pos = 20usize;
    let mut steps = 0usize;
    while ext != 0 {
        if steps >= 4 || pos + 2 > payload.len() || ext > 2 {
            return false;
        }
        let next_ext = payload[pos];
        let ext_len = payload[pos + 1] as usize;
        pos = pos.saturating_add(2).saturating_add(ext_len);
        if pos > payload.len() {
            return false;
        }
        ext = next_ext;
        steps += 1;
    }
    pos == payload.len()
}

fn is_game_port(is_tcp: bool, dst_port: u16) -> bool {
    // Strictly never bypass DNS, HTTP/S, NTP, or Discord Voice RTC (50000..=65535).
    if matches!(dst_port, 53 | 80 | 443 | 123) || dst_port >= 50000 {
        return false;
    }
    if dst_port == 25565 {
        return true; // Minecraft TCP/UDP
    }
    if is_tcp {
        return false;
    }
    matches!(
        dst_port,
        1119
            | 3074
            | 3659
            | 3724
            | 5000..=5500
            | 6112..=6119
            | 7000..=8100
            | 27000..=27050
            | 37000..=38000
    )
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Craft a valid IPv4 or IPv6 TCP RST packet replying to an outbound TCP packet so the client
/// closes its tunnelled socket immediately and reconnects over the physical interface.
pub fn build_tcp_rst(pkt: &[u8]) -> Option<Vec<u8>> {
    let version = pkt.first()? >> 4;
    match version {
        4 if pkt.len() >= 40 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != 6 {
                return None;
            }
            let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
            let l4 = &pkt[ihl..total_len];
            if l4.len() < 20 {
                return None;
            }
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > l4.len() {
                return None;
            }
            let flags = l4[13];
            // Never reply with RST to an existing RST.
            if (flags & 0x04) != 0 {
                return None;
            }
            let payload_len = (l4.len() - data_offset) as u32;
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let (out_seq, out_ack, out_flags) = if (flags & 0x10) != 0 {
                (ack, seq.wrapping_add(payload_len.max(u32::from((flags & 0x03) != 0))), 0x14u8)
            } else {
                let inc = payload_len + u32::from((flags & 0x02) != 0) + u32::from((flags & 0x01) != 0);
                (0u32, seq.wrapping_add(inc), 0x14u8)
            };

            let mut rst = vec![0u8; 40];
            rst[0] = 0x45;
            rst[2..4].copy_from_slice(&40u16.to_be_bytes());
            rst[6..8].copy_from_slice(&[0x40, 0x00]); // DF
            rst[8] = 64;
            rst[9] = 6; // TCP
            // Swap src/dst IP
            rst[12..16].copy_from_slice(&pkt[16..20]);
            rst[16..20].copy_from_slice(&pkt[12..16]);
            let ip_csum = crate::ip::ipv4_checksum(&rst[..20]);
            rst[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            // Swap src/dst port
            rst[20..22].copy_from_slice(&l4[2..4]);
            rst[22..24].copy_from_slice(&l4[0..2]);
            rst[24..28].copy_from_slice(&out_seq.to_be_bytes());
            rst[28..32].copy_from_slice(&out_ack.to_be_bytes());
            rst[32] = 5 << 4; // 20-byte TCP header
            rst[33] = out_flags;
            let tcp_csum = ipv4_tcp_checksum(&rst[12..16], &rst[16..20], &rst[20..40]);
            rst[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
            Some(rst)
        }
        6 if pkt.len() >= 60 && pkt[6] == 6 => {
            let payload_len = (u16::from_be_bytes([pkt[4], pkt[5]]) as usize).min(pkt.len() - 40);
            let l4 = &pkt[40..40 + payload_len];
            if l4.len() < 20 {
                return None;
            }
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > l4.len() {
                return None;
            }
            let flags = l4[13];
            if (flags & 0x04) != 0 {
                return None;
            }
            let data_len = (l4.len() - data_offset) as u32;
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let (out_seq, out_ack, out_flags) = if (flags & 0x10) != 0 {
                (ack, seq.wrapping_add(data_len.max(u32::from((flags & 0x03) != 0))), 0x14u8)
            } else {
                let inc = data_len + u32::from((flags & 0x02) != 0) + u32::from((flags & 0x01) != 0);
                (0u32, seq.wrapping_add(inc), 0x14u8)
            };

            let mut rst = vec![0u8; 60];
            rst[0] = 0x60;
            rst[4..6].copy_from_slice(&20u16.to_be_bytes());
            rst[6] = 6; // TCP
            rst[7] = 64; // Hop limit
            // Swap src/dst IPv6
            rst[8..24].copy_from_slice(&pkt[24..40]);
            rst[24..40].copy_from_slice(&pkt[8..24]);
            // Swap src/dst port
            rst[40..42].copy_from_slice(&l4[2..4]);
            rst[42..44].copy_from_slice(&l4[0..2]);
            rst[44..48].copy_from_slice(&out_seq.to_be_bytes());
            rst[48..52].copy_from_slice(&out_ack.to_be_bytes());
            rst[52] = 5 << 4;
            rst[53] = out_flags;
            let tcp_csum = ipv6_tcp_checksum(&rst[8..24], &rst[24..40], &rst[40..60]);
            rst[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
            Some(rst)
        }
        _ => None,
    }
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    sum
}

fn ipv4_tcp_checksum(src: &[u8], dst: &[u8], tcp: &[u8]) -> u16 {
    let mut sum = sum_bytes(src) + sum_bytes(dst) + 6u32 + tcp.len() as u32 + sum_bytes(tcp);
    // Avoid overflow warning
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv6_tcp_checksum(src: &[u8], dst: &[u8], tcp: &[u8]) -> u16 {
    let sum = sum_bytes(src) + sum_bytes(dst) + tcp.len() as u32 + 6u32 + sum_bytes(tcp);
    finish_checksum(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_tcp(src_port: u16, dst_ip: [u8; 4], dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = 40 + payload.len();
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 5 << 4;
        pkt[33] = flags;
        pkt.extend_from_slice(payload);
        pkt
    }

    fn ipv4_udp(src_port: u16, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    #[test]
    fn detects_bittorrent_tcp_handshake_and_http_announce() {
        let cfg = BypassConfig { torrent: true, games: true };
        let hs = ipv4_tcp(51234, [93, 184, 216, 34], 51413, 0x18, b"\x13BitTorrent protocol\0\0\0\0\0\0\0\0");
        let hit = classify_outbound_packet(&hs, cfg).expect("BT handshake");
        assert_eq!(hit.kind, BypassKind::Torrent);
        assert!(hit.is_tcp);

        let ann = ipv4_tcp(51235, [93, 184, 216, 34], 80, 0x18, b"GET /announce?info_hash=%aa%bb HTTP/1.1\r\n");
        let hit = classify_outbound_packet(&ann, cfg).expect("HTTP announce");
        assert_eq!(hit.kind, BypassKind::Torrent);
    }

    #[test]
    fn detects_bep15_dht_and_utp_syn() {
        let cfg = BypassConfig { torrent: true, games: true };
        let mut bep15 = vec![0u8; 16];
        bep15[..8].copy_from_slice(&BEP15_MAGIC);
        assert_eq!(
            classify_outbound_packet(&ipv4_udp(40000, [1, 2, 3, 4], 1337, &bep15), cfg).unwrap().kind,
            BypassKind::Torrent
        );

        let dht = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
        assert_eq!(
            classify_outbound_packet(&ipv4_udp(40001, [1, 2, 3, 4], 6881, dht), cfg).unwrap().kind,
            BypassKind::Torrent
        );
        assert_eq!(
            classify_outbound_packet(&ipv4_udp(40001, [1, 2, 3, 4], 25432, dht), cfg).unwrap().kind,
            BypassKind::Torrent
        );

        let mut utp = vec![0u8; 20];
        utp[0] = 0x41; // ver=1, ST_SYN=4
        utp[1] = 0; // no ext
        utp[12..16].copy_from_slice(&1_048_576u32.to_be_bytes()); // wnd_size
        assert_eq!(
            classify_outbound_packet(&ipv4_udp(40002, [1, 2, 3, 4], 49152, &utp), cfg).unwrap().kind,
            BypassKind::Torrent
        );

        // Valid uTP ST_SYN with an 8-byte extension-bits TLV (total 30 bytes)
        let mut utp_ext = vec![0u8; 30];
        utp_ext[0] = 0x41;
        utp_ext[1] = 2; // extension bits
        utp_ext[12..16].copy_from_slice(&1_048_576u32.to_be_bytes());
        utp_ext[20] = 0; // next_ext = none
        utp_ext[21] = 8; // ext_len = 8
        assert_eq!(
            classify_outbound_packet(&ipv4_udp(40003, [1, 2, 3, 4], 49152, &utp_ext), cfg)
                .unwrap()
                .kind,
            BypassKind::Torrent
        );
    }

    #[test]
    fn never_misclassifies_discord_rtc_or_quic() {
        let cfg = BypassConfig { torrent: true, games: true };
        // Discord RTP audio on UDP 50005
        let mut rtp = vec![0u8; 40];
        rtp[0] = 0x80;
        rtp[1] = 0x78;
        assert!(classify_outbound_packet(&ipv4_udp(54321, [66, 22, 192, 1], 50005, &rtp), cfg).is_none());

        // QUIC Initial on UDP 443
        let mut quic = vec![0u8; 1200];
        quic[0] = 0xC3;
        assert!(classify_outbound_packet(&ipv4_udp(54322, [104, 16, 0, 1], 443, &quic), cfg).is_none());

        // Chrome QUIC 1-RTT Short Header on UDP 443 starting with 0x41 0x00 (formerly collided with uTP ST_SYN)
        let mut quic_short = vec![0u8; 1200];
        quic_short[0] = 0x41;
        quic_short[1] = 0x00;
        quic_short[12..16].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        assert!(
            classify_outbound_packet(&ipv4_udp(54324, [172, 67, 167, 222], 443, &quic_short), cfg)
                .is_none()
        );

        // Even a 20-byte QUIC 1-RTT packet on UDP 443 with matching bytes must never trigger torrent DPI
        let mut quic_short_20 = vec![0u8; 20];
        quic_short_20[0] = 0x41;
        quic_short_20[1] = 0x00;
        quic_short_20[12..16].copy_from_slice(&1_048_576u32.to_be_bytes());
        assert!(
            classify_outbound_packet(&ipv4_udp(54325, [172, 67, 167, 222], 443, &quic_short_20), cfg)
                .is_none()
        );

        // Random encrypted UDP packet on a high port starting with 0x41 0x00 with non-zero ts_diff/ack_nr or extra bytes
        let mut rand_udp_trailing = vec![0u8; 48];
        rand_udp_trailing[0] = 0x41;
        rand_udp_trailing[1] = 0x00;
        rand_udp_trailing[12..16].copy_from_slice(&1_048_576u32.to_be_bytes());
        assert!(
            classify_outbound_packet(&ipv4_udp(54326, [93, 184, 216, 34], 49152, &rand_udp_trailing), cfg)
                .is_none()
        );

        let mut rand_udp_nonzero_ack = vec![0u8; 20];
        rand_udp_nonzero_ack[0] = 0x41;
        rand_udp_nonzero_ack[1] = 0x00;
        rand_udp_nonzero_ack[12..16].copy_from_slice(&1_048_576u32.to_be_bytes());
        rand_udp_nonzero_ack[18..20].copy_from_slice(&42u16.to_be_bytes());
        assert!(
            classify_outbound_packet(&ipv4_udp(54327, [93, 184, 216, 34], 49152, &rand_udp_nonzero_ack), cfg)
                .is_none()
        );

        // STUN binding request on UDP 50000
        let mut stun = vec![0u8; 20];
        stun[0] = 0x00;
        stun[1] = 0x01;
        assert!(classify_outbound_packet(&ipv4_udp(54323, [66, 22, 192, 1], 50000, &stun), cfg).is_none());
    }

    #[test]
    fn detects_game_ports() {
        let cfg = BypassConfig { torrent: true, games: true };
        for port in [27015u16, 7777, 5200, 25565, 3074, 37500] {
            let hit = classify_outbound_packet(&ipv4_udp(51000, [155, 133, 248, 1], port, b"game"), cfg)
                .expect("game port should match");
            assert_eq!(hit.kind, BypassKind::Game);
        }
        assert_eq!(
            classify_outbound_packet(&ipv4_tcp(51001, [155, 133, 248, 1], 25565, 0x02, b""), cfg)
                .unwrap()
                .kind,
            BypassKind::Game
        );
    }

    #[test]
    fn builds_valid_ipv4_tcp_rst_with_valid_checksums() {
        let syn = ipv4_tcp(51234, [93, 184, 216, 34], 6881, 0x02, b"");
        let rst = build_tcp_rst(&syn).expect("rst built");
        assert_eq!(rst.len(), 40);
        assert_eq!(&rst[12..16], &[93, 184, 216, 34]);
        assert_eq!(&rst[16..20], &[172, 16, 0, 2]);
        assert_eq!(u16::from_be_bytes([rst[20], rst[21]]), 6881);
        assert_eq!(u16::from_be_bytes([rst[22], rst[23]]), 51234);
        assert_eq!(rst[33], 0x14); // RST+ACK
        assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 1001);
        assert_eq!(crate::ip::checksum(&rst[..20]), 0);
        assert_eq!(ipv4_tcp_checksum(&rst[12..16], &rst[16..20], &rst[20..40]), 0);
    }
}
