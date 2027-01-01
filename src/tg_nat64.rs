//! Transparent IPv4-to-IPv6 NAT64 translation for Telegram DC2, DC4, and web endpoints.
//!
//! On networks/exits where Cloudflare WARP blackholes IPv4 TCP to Telegram's European
//! datacenters (`149.154.164.0/22`, `149.154.167.90–99`, `91.108.4.0/22`) while IPv6
//! (`2001:67c:4e8::/48`) passes freely, native Telegram clients that dial hardcoded IPv4
//! DC addresses hang unless translated transparently to IPv6 inside the tunnel.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ip::{Sum, ipv4_checksum};
use crate::transport::Tunnel;

pub const TG_DC2_PROBE_V4: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 51);
pub const TG_DC2_PROBE_V6: Ipv6Addr =
    Ipv6Addr::new(0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a);
pub const TG_PROBE_PORT: u16 = 443;

pub const TG_DC2_V6: Ipv6Addr = TG_DC2_PROBE_V6;
pub const TG_DC4_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a);
pub const TG_WEB_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x0009);

pub const NAT_PORT_START: u16 = 20_000;
pub const NAT_PORT_END: u16 = 29_999;

const MAX_FLOWS: usize = 1024;
const CLOSED_IDLE: Duration = Duration::from_secs(15);
const OPEN_IDLE: Duration = Duration::from_secs(300);

pub fn map_telegram_v4_to_v6(dst: Ipv4Addr) -> Option<Ipv6Addr> {
    let octets = dst.octets();
    // api.telegram.org stays on IPv4 (reachable directly and used by bot/API clients).
    if octets == [149, 154, 167, 220] {
        return None;
    }
    // web.telegram.org / t.me / telegram.org / kws*.web.telegram.org
    if octets == [149, 154, 167, 99] {
        return Some(TG_WEB_V6);
    }
    // Telegram DC4 (Amsterdam media/main): 149.154.167.90-98 and 91.108.4.0/22
    if (octets[0] == 149 && octets[1] == 154 && octets[2] == 167 && (90..=98).contains(&octets[3]))
        || (octets[0] == 91 && octets[1] == 108 && (octets[2] & 0xfc) == 4)
    {
        return Some(TG_DC4_V6);
    }
    // Telegram DC2 (Amsterdam): 149.154.164.0/22
    if octets[0] == 149 && octets[1] == 154 && (octets[2] & 0xfc) == 164 {
        return Some(TG_DC2_V6);
    }
    None
}

type ForwardKey = (Ipv4Addr, u16, u16); // (orig_dst_v4, orig_sport, orig_dport)
type ReverseKey = (Ipv6Addr, u16, u16); // (remote_v6, remote_sport, nat_sport)

#[derive(Clone)]
struct ForwardFlow {
    dst_v6: Ipv6Addr,
    nat_sport: u16,
    last_seen: Instant,
    closed: bool,
}

#[derive(Clone)]
struct ReverseFlow {
    orig_dst_v4: Ipv4Addr,
    orig_sport: u16,
    last_seen: Instant,
    closed: bool,
}

pub struct TgNat64 {
    inside_v4: Ipv4Addr,
    inside_v6: Ipv6Addr,
    max_mss: u16,
    next_port: u16,
    forward: HashMap<ForwardKey, ForwardFlow>,
    reverse: HashMap<ReverseKey, ReverseFlow>,
}

impl TgNat64 {
    pub fn new(inside_v4: Ipv4Addr, inside_v6: Ipv6Addr, mtu: usize) -> Self {
        let max_mss = mtu.saturating_sub(60).clamp(536, 1200) as u16;
        Self {
            inside_v4,
            inside_v6,
            max_mss,
            next_port: NAT_PORT_START,
            forward: HashMap::new(),
            reverse: HashMap::new(),
        }
    }

    pub fn reset(&mut self) {
        self.forward.clear();
        self.reverse.clear();
        self.next_port = NAT_PORT_START;
    }

    pub fn translate_v4_to_v6(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return None;
        }
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total_len < ihl + 20 || total_len > pkt.len() {
            return None;
        }
        let src_v4 = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        if src_v4 != self.inside_v4 {
            return None;
        }
        let dst_v4 = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let dst_v6 = map_telegram_v4_to_v6(dst_v4)?;

        let tcp_in = &pkt[ihl..total_len];
        let data_offset = ((tcp_in[12] >> 4) as usize) * 4;
        if data_offset < 20 || tcp_in.len() < data_offset {
            return None;
        }

        let orig_sport = u16::from_be_bytes([tcp_in[0], tcp_in[1]]);
        let dport = u16::from_be_bytes([tcp_in[2], tcp_in[3]]);
        let flags = tcp_in[13];
        let is_pure_syn = (flags & 0x12) == 0x02;
        let is_closing = (flags & 0x05) != 0;
        let now = Instant::now();

        let fwd_key = (dst_v4, orig_sport, dport);
        let nat_sport = if let Some(entry) = self.forward.get_mut(&fwd_key) {
            entry.last_seen = now;
            if is_pure_syn {
                entry.closed = false;
            } else if is_closing {
                entry.closed = true;
            }
            let nat_sport = entry.nat_sport;
            if let Some(rev) = self.reverse.get_mut(&(entry.dst_v6, dport, nat_sport)) {
                rev.last_seen = now;
                if is_pure_syn {
                    rev.closed = false;
                } else if is_closing {
                    rev.closed = true;
                }
            }
            nat_sport
        } else if is_pure_syn {
            if self.forward.len() >= MAX_FLOWS {
                self.evict(now);
            }
            let nat_sport = self.alloc_port(dst_v6, dport)?;
            self.forward.insert(
                fwd_key,
                ForwardFlow {
                    dst_v6,
                    nat_sport,
                    last_seen: now,
                    closed: is_closing,
                },
            );
            self.reverse.insert(
                (dst_v6, dport, nat_sport),
                ReverseFlow {
                    orig_dst_v4: dst_v4,
                    orig_sport,
                    last_seen: now,
                    closed: is_closing,
                },
            );
            nat_sport
        } else {
            return None;
        };

        let mut tcp = tcp_in.to_vec();
        tcp[0..2].copy_from_slice(&nat_sport.to_be_bytes());
        if (flags & 0x02) != 0 {
            clamp_tcp_mss(&mut tcp[..data_offset], self.max_mss);
        }
        tcp[16] = 0;
        tcp[17] = 0;
        let sum = tcp_checksum_v6(self.inside_v6, dst_v6, &tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());

        Some(assemble_ipv6_tcp(self.inside_v6, dst_v6, &tcp))
    }

    pub fn translate_v6_to_v4(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < 60 || (pkt[0] >> 4) != 6 || pkt[6] != 6 {
            return None;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        if payload_len < 20 || pkt.len() < 40 + payload_len {
            return None;
        }
        let dst_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?);
        if dst_v6 != self.inside_v6 {
            return None;
        }

        let tcp_in = &pkt[40..40 + payload_len];
        let nat_dport = u16::from_be_bytes([tcp_in[2], tcp_in[3]]);
        if !(NAT_PORT_START..=NAT_PORT_END).contains(&nat_dport) {
            return None;
        }
        let data_offset = ((tcp_in[12] >> 4) as usize) * 4;
        if data_offset < 20 || tcp_in.len() < data_offset {
            return None;
        }

        let src_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?);
        let sport = u16::from_be_bytes([tcp_in[0], tcp_in[1]]);
        let flags = tcp_in[13];
        let is_closing = (flags & 0x05) != 0;
        let now = Instant::now();

        let (orig_dst_v4, orig_sport) = {
            let rev = self.reverse.get_mut(&(src_v6, sport, nat_dport))?;
            rev.last_seen = now;
            if is_closing {
                rev.closed = true;
            }
            (rev.orig_dst_v4, rev.orig_sport)
        };
        if let Some(fwd) = self.forward.get_mut(&(orig_dst_v4, orig_sport, sport)) {
            fwd.last_seen = now;
            if is_closing {
                fwd.closed = true;
            }
        }

        let mut tcp = tcp_in.to_vec();
        tcp[2..4].copy_from_slice(&orig_sport.to_be_bytes());
        if (flags & 0x02) != 0 {
            clamp_tcp_mss(&mut tcp[..data_offset], self.max_mss);
        }
        tcp[16] = 0;
        tcp[17] = 0;
        let tsum = tcp_checksum_v4(orig_dst_v4, self.inside_v4, &tcp);
        tcp[16..18].copy_from_slice(&tsum.to_be_bytes());

        Some(assemble_ipv4_tcp(
            orig_dst_v4,
            self.inside_v4,
            orig_sport,
            &tcp,
        ))
    }

    fn alloc_port(&mut self, remote_v6: Ipv6Addr, remote_port: u16) -> Option<u16> {
        let span = (NAT_PORT_END - NAT_PORT_START) as usize + 1;
        for _ in 0..span {
            let candidate = self.next_port;
            self.next_port = if self.next_port >= NAT_PORT_END {
                NAT_PORT_START
            } else {
                self.next_port + 1
            };
            if !self
                .reverse
                .contains_key(&(remote_v6, remote_port, candidate))
            {
                return Some(candidate);
            }
        }
        None
    }

    fn evict(&mut self, now: Instant) {
        let mut stale_rev = Vec::new();
        self.forward.retain(|k, v| {
            let max_age = if v.closed { CLOSED_IDLE } else { OPEN_IDLE };
            let keep = now.saturating_duration_since(v.last_seen) < max_age;
            if !keep {
                stale_rev.push((v.dst_v6, k.2, v.nat_sport));
            }
            keep
        });
        if !stale_rev.is_empty() {
            self.reverse.retain(|(rv6, dport, nat_port), rv| {
                let max_age = if rv.closed { CLOSED_IDLE } else { OPEN_IDLE };
                let expired = now.saturating_duration_since(rv.last_seen) >= max_age;
                !expired && !stale_rev.contains(&(*rv6, *dport, *nat_port))
            });
        }

        if self.forward.len() >= MAX_FLOWS
            && let Some((oldest_fwd, oldest_rev)) = self
                .forward
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, v)| (*k, (v.dst_v6, k.2, v.nat_sport)))
        {
            self.forward.remove(&oldest_fwd);
            self.reverse.remove(&oldest_rev);
        }
    }
}

/// Probe whether Telegram DC2 IPv4 (`149.154.167.51:443`) is blackholed while IPv6
/// (`2001:67c:4e8:f002::a:443`) answers on a newly opened tunnel.
pub async fn probe_v4_blackhole(
    tunnel: &mut Tunnel,
    inside_v4: Ipv4Addr,
    inside_v6: Ipv6Addr,
) -> bool {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(4242);
    let base = (nanos % 1900) as u16;
    let sport_v4 = 30_000 + base;
    let sport_v6 = 30_001 + base;
    let isn4 = ((nanos >> 8) as u32) ^ 0x3b91_4a07 ^ u32::from(sport_v4);
    let isn6 = ((nanos >> 12) as u32) ^ 0x71c2_9d11 ^ u32::from(sport_v6);

    let syn4 = build_ipv4_tcp_packet(
        inside_v4,
        TG_DC2_PROBE_V4,
        sport_v4,
        TG_PROBE_PORT,
        isn4,
        0,
        0x02,
        &[],
    );
    let syn6 = build_ipv6_tcp_packet(
        inside_v6,
        TG_DC2_PROBE_V6,
        sport_v6,
        TG_PROBE_PORT,
        isn6,
        0,
        0x02,
        &[],
    );
    if tunnel.send(syn4).await.is_err() || tunnel.send(syn6).await.is_err() {
        return false;
    }

    let mut deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    let mut v6_ok = false;

    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout_at(deadline, tunnel.recv()).await {
            Ok(Ok(Some(pkt))) => {
                if let Some((flags, seq, ack, _)) =
                    parse_ipv4_tcp_packet(&pkt, TG_DC2_PROBE_V4, inside_v4, TG_PROBE_PORT, sport_v4)
                    && (flags & 0x12) == 0x12
                    && ack == isn4.wrapping_add(1)
                {
                    let rst4 = build_ipv4_tcp_packet(
                        inside_v4,
                        TG_DC2_PROBE_V4,
                        sport_v4,
                        TG_PROBE_PORT,
                        isn4.wrapping_add(1),
                        seq.wrapping_add(1),
                        0x14,
                        &[],
                    );
                    let _ = tunnel.send(rst4).await;
                    return false;
                }
                if !v6_ok
                    && let Some((flags, seq, ack, _)) = parse_ipv6_tcp_packet(
                        &pkt,
                        TG_DC2_PROBE_V6,
                        inside_v6,
                        TG_PROBE_PORT,
                        sport_v6,
                    )
                    && (flags & 0x12) == 0x12
                    && ack == isn6.wrapping_add(1)
                {
                    v6_ok = true;
                    let rst6 = build_ipv6_tcp_packet(
                        inside_v6,
                        TG_DC2_PROBE_V6,
                        sport_v6,
                        TG_PROBE_PORT,
                        isn6.wrapping_add(1),
                        seq.wrapping_add(1),
                        0x14,
                        &[],
                    );
                    let _ = tunnel.send(rst6).await;
                    deadline =
                        deadline.min(tokio::time::Instant::now() + Duration::from_millis(600));
                }
            }
            Ok(Ok(None)) | Ok(Err(_)) => return false,
            Err(_) => break,
        }
    }

    v6_ok
}

#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = vec![0u8; 20 + payload.len()];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let tsum = tcp_checksum_v4(src, dst, &tcp);
    tcp[16..18].copy_from_slice(&tsum.to_be_bytes());
    assemble_ipv4_tcp(src, dst, src_port, &tcp)
}

pub fn parse_ipv4_tcp_packet(
    pkt: &[u8],
    expected_src: Ipv4Addr,
    expected_dst: Ipv4Addr,
    expected_sport: u16,
    expected_dport: u16,
) -> Option<(u8, u32, u32, &[u8])> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    if total_len < ihl + 20 {
        return None;
    }
    if pkt[12..16] != expected_src.octets() || pkt[16..20] != expected_dst.octets() {
        return None;
    }
    let tcp = &pkt[ihl..total_len];
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    if sport != expected_sport || dport != expected_dport {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }
    let flags = tcp[13];
    Some((flags, seq, ack, &tcp[data_offset..]))
}

#[allow(clippy::too_many_arguments)]
pub fn build_ipv6_tcp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = vec![0u8; 20 + payload.len()];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let tsum = tcp_checksum_v6(src, dst, &tcp);
    tcp[16..18].copy_from_slice(&tsum.to_be_bytes());
    assemble_ipv6_tcp(src, dst, &tcp)
}

pub fn parse_ipv6_tcp_packet(
    pkt: &[u8],
    expected_src: Ipv6Addr,
    expected_dst: Ipv6Addr,
    expected_sport: u16,
    expected_dport: u16,
) -> Option<(u8, u32, u32, &[u8])> {
    if pkt.len() < 60 || (pkt[0] >> 4) != 6 || pkt[6] != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if payload_len < 20 || pkt.len() < 40 + payload_len {
        return None;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?);
    if src != expected_src || dst != expected_dst {
        return None;
    }
    let tcp = &pkt[40..40 + payload_len];
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    if sport != expected_sport || dport != expected_dport {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }
    let flags = tcp[13];
    Some((flags, seq, ack, &tcp[data_offset..]))
}

fn assemble_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, tcp: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + tcp.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    pkt[6] = 6; // TCP
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(tcp);
    pkt
}

fn assemble_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, id_seed: u16, tcp: &[u8]) -> Vec<u8> {
    let total_len = 20 + tcp.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&(id_seed ^ 0x64a1).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_sum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt[20..].copy_from_slice(tcp);
    pkt
}

fn clamp_tcp_mss(tcp_header: &mut [u8], max_mss: u16) {
    if tcp_header.len() <= 20 {
        return;
    }
    let opts = &mut tcp_header[20..];
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        match kind {
            0 => break,
            1 => {
                i += 1;
            }
            _ => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == 2 && len == 4 {
                    let mss = u16::from_be_bytes([opts[i + 2], opts[i + 3]]);
                    if mss > max_mss {
                        opts[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                    }
                }
                i += len;
            }
        }
    }
}

fn tcp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut sum = Sum::default();
    sum.add(&src.octets());
    sum.add(&dst.octets());
    sum.add(&[0, 6]);
    sum.add(&(tcp_segment.len() as u16).to_be_bytes());
    sum.add(tcp_segment);
    sum.fold()
}

fn tcp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, tcp_segment: &[u8]) -> u16 {
    let mut sum = Sum::default();
    sum.add(&src.octets());
    sum.add(&dst.octets());
    sum.add(&(tcp_segment.len() as u32).to_be_bytes());
    sum.add(&[0, 0, 0, 6]);
    sum.add(tcp_segment);
    sum.fold()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_v4() -> Ipv4Addr {
        Ipv4Addr::new(172, 16, 0, 2)
    }

    fn test_v6() -> Ipv6Addr {
        Ipv6Addr::new(
            0x2606, 0x4700, 0x110, 0x8d29, 0x583d, 0xe2db, 0x933b, 0x2b58,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ipv4_tcp_with_opts(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        opts: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_hlen = 20 + opts.len();
        assert_eq!(tcp_hlen % 4, 0);
        let total_len = 20 + tcp_hlen + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_sum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = ((tcp_hlen / 4) << 4) as u8;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..20 + opts.len()].copy_from_slice(opts);
        tcp[tcp_hlen..].copy_from_slice(payload);
        let tsum = tcp_checksum_v4(src, dst, tcp);
        pkt[36..38].copy_from_slice(&tsum.to_be_bytes());
        pkt
    }

    #[test]
    fn maps_only_telegram_dc2_dc4_and_web_v4_addresses() {
        assert_eq!(
            map_telegram_v4_to_v6(Ipv4Addr::new(149, 154, 167, 50)),
            Some(TG_DC2_V6)
        );
        assert_eq!(
            map_telegram_v4_to_v6(Ipv4Addr::new(149, 154, 167, 51)),
            Some(TG_DC2_V6)
        );
        assert_eq!(
            map_telegram_v4_to_v6(Ipv4Addr::new(149, 154, 167, 91)),
            Some(TG_DC4_V6)
        );
        assert_eq!(
            map_telegram_v4_to_v6(Ipv4Addr::new(91, 108, 4, 1)),
            Some(TG_DC4_V6)
        );
        assert_eq!(
            map_telegram_v4_to_v6(Ipv4Addr::new(149, 154, 167, 99)),
            Some(TG_WEB_V6)
        );
        // api.telegram.org and DC1/DC3/DC5 are unaffected
        assert_eq!(
            map_telegram_v4_to_v6(Ipv4Addr::new(149, 154, 167, 220)),
            None
        );
        assert_eq!(
            map_telegram_v4_to_v6(Ipv4Addr::new(149, 154, 175, 53)),
            None
        );
        assert_eq!(map_telegram_v4_to_v6(Ipv4Addr::new(91, 108, 56, 130)), None);
        assert_eq!(map_telegram_v4_to_v6(Ipv4Addr::new(1, 1, 1, 1)), None);
    }

    #[test]
    fn round_trips_syn_synack_data_and_rst_with_valid_checksums_and_mss_clamp() {
        let mut nat = TgNat64::new(test_v4(), test_v6(), 1280);
        let orig_dst = Ipv4Addr::new(149, 154, 167, 50);
        let orig_sport = 45678u16;

        let syn_opts = [0x02, 0x04, 0x05, 0xb4];
        let syn4 = make_ipv4_tcp_with_opts(
            test_v4(),
            orig_dst,
            orig_sport,
            443,
            1000,
            0,
            0x02,
            &syn_opts,
            &[],
        );
        let syn6 = nat.translate_v4_to_v6(&syn4).expect("SYN must translate");
        assert_eq!(syn6[0] >> 4, 6);
        assert_eq!(&syn6[8..24], &test_v6().octets());
        assert_eq!(&syn6[24..40], &TG_DC2_V6.octets());
        let nat_sport = u16::from_be_bytes([syn6[40], syn6[41]]);
        assert!((NAT_PORT_START..=NAT_PORT_END).contains(&nat_sport));
        assert_eq!(tcp_checksum_v6(test_v6(), TG_DC2_V6, &syn6[40..]), 0);
        assert_eq!(&syn6[60..64], &[0x02, 0x04, 0x04, 0xb0]);

        let syn6_re = nat.translate_v4_to_v6(&syn4).unwrap();
        assert_eq!(u16::from_be_bytes([syn6_re[40], syn6_re[41]]), nat_sport);

        let small_syn4 = make_ipv4_tcp_with_opts(
            test_v4(),
            Ipv4Addr::new(149, 154, 167, 91),
            45679,
            443,
            2000,
            0,
            0x02,
            &[0x02, 0x04, 0x02, 0x18],
            &[],
        );
        let small_syn6 = nat.translate_v4_to_v6(&small_syn4).unwrap();
        assert_eq!(&small_syn6[60..64], &[0x02, 0x04, 0x02, 0x18]);

        let synack6 =
            build_ipv6_tcp_packet(TG_DC2_V6, test_v6(), 443, nat_sport, 5000, 1001, 0x12, &[]);
        let synack4 = nat
            .translate_v6_to_v4(&synack6)
            .expect("SYN-ACK must reverse");
        assert_eq!(crate::ip::checksum(&synack4[..20]), 0);
        assert_eq!(&synack4[12..16], &orig_dst.octets());
        assert_eq!(&synack4[16..20], &test_v4().octets());
        assert_eq!(u16::from_be_bytes([synack4[20], synack4[21]]), 443);
        assert_eq!(u16::from_be_bytes([synack4[22], synack4[23]]), orig_sport);
        assert_eq!(tcp_checksum_v4(orig_dst, test_v4(), &synack4[20..]), 0);

        let data4 = make_ipv4_tcp_with_opts(
            test_v4(),
            orig_dst,
            orig_sport,
            443,
            1001,
            5001,
            0x18,
            &[],
            b"mtproto",
        );
        let data6 = nat.translate_v4_to_v6(&data4).unwrap();
        assert_eq!(&data6[60..], b"mtproto");
        assert_eq!(tcp_checksum_v6(test_v6(), TG_DC2_V6, &data6[40..]), 0);

        let rst6 =
            build_ipv6_tcp_packet(TG_DC2_V6, test_v6(), 443, nat_sport, 5001, 1008, 0x14, &[]);
        let rst4 = nat.translate_v6_to_v4(&rst6).unwrap();
        assert_eq!(crate::ip::checksum(&rst4[..20]), 0);
        assert_eq!(tcp_checksum_v4(orig_dst, test_v4(), &rst4[20..]), 0);
    }

    #[test]
    fn passes_through_native_ipv6_outside_nat_port_range() {
        let mut nat = TgNat64::new(test_v4(), test_v6(), 1280);
        let native_pkt =
            build_ipv6_tcp_packet(TG_DC2_V6, test_v6(), 443, 49158, 10, 20, 0x18, b"hello");
        assert!(nat.translate_v6_to_v4(&native_pkt).is_none());
    }

    #[test]
    fn evicting_expired_flow_does_not_drop_active_flow_sharing_nat_port_on_different_dport() {
        let mut nat = TgNat64::new(test_v4(), test_v6(), 1280);
        let orig_dst = Ipv4Addr::new(149, 154, 167, 50);
        let now = Instant::now();
        let old = now - CLOSED_IDLE - Duration::from_secs(1);

        nat.forward.insert(
            (orig_dst, 1000, 80),
            ForwardFlow {
                dst_v6: TG_DC2_V6,
                nat_sport: 20_500,
                last_seen: old,
                closed: true,
            },
        );
        nat.reverse.insert(
            (TG_DC2_V6, 80, 20_500),
            ReverseFlow {
                orig_dst_v4: orig_dst,
                orig_sport: 1000,
                last_seen: old,
                closed: true,
            },
        );

        nat.forward.insert(
            (orig_dst, 2000, 443),
            ForwardFlow {
                dst_v6: TG_DC2_V6,
                nat_sport: 20_500,
                last_seen: now,
                closed: false,
            },
        );
        nat.reverse.insert(
            (TG_DC2_V6, 443, 20_500),
            ReverseFlow {
                orig_dst_v4: orig_dst,
                orig_sport: 2000,
                last_seen: now,
                closed: false,
            },
        );

        nat.evict(now);

        assert!(!nat.forward.contains_key(&(orig_dst, 1000, 80)));
        assert!(!nat.reverse.contains_key(&(TG_DC2_V6, 80, 20_500)));
        assert!(nat.forward.contains_key(&(orig_dst, 2000, 443)));
        assert!(nat.reverse.contains_key(&(TG_DC2_V6, 443, 20_500)));
    }
}
