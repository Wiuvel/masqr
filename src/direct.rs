//! Userspace direct TCP/UDP netstack for per-application and packet-DPI bypass.
//!
//! When an outbound flow from Wintun is classified as [`crate::app_router::FlowAction::Direct`],
//! its raw IP packets are handed here instead of entering the MASQUE tunnel.
//!
//! * **UDP** is handled by [`DirectUdpNat`], which creates one `socket2` UDP socket per client
//!   `(src_ip, src_port)` bound to the physical interface's source address (Windows Strong Host
//!   Model bypasses Wintun without adding OS host routes) and wraps replies back into valid
//!   checksummed IPv4/IPv6+UDP packets written to Wintun.
//! * **TCP** is terminated in userspace by [`DirectTcpStack`] (`smoltcp` 0.14) and bridged to an
//!   outbound `tokio::net::TcpSocket` bound to the physical interface's source address, with
//!   bounded channels, half-close FIN propagation, RST on closed/unreachable ports, and instant
//!   hot-reload abort when app-routing rules move a program back into the tunnel.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::{Notify, mpsc, watch};
use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET, WSAIoctl};

use crate::app_router::{FlowKey, parse_flow_key};
use crate::bypass;
use crate::core::Core;
use crate::dns::asker::Program;
use crate::dns::server::{Resolver, RouteSink};
use crate::ip::Sum;
use crate::tun::Writer;

const DIRECT_QUEUE_CAP: usize = 4096;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_SOCK_BUF: usize = 1024 * 1024;
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(15);
const TCP_BUF_SIZE: usize = 256 * 1024;
const TCP_CHUNK_SIZE: usize = 16 * 1024;
const TCP_CHANNEL_CAP: usize = 32;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const TCP_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_POLL_WAIT: Duration = Duration::from_millis(50);

/// Sink for synthesized IP packets returning to Windows (Wintun or test collector).
pub trait PacketOut: Send + Sync + 'static {
    fn send_packet(&self, packet: &[u8]);
}

impl PacketOut for Writer {
    fn send_packet(&self, packet: &[u8]) {
        let _ = self.send(packet);
    }
}

/// Source address resolver bypassing Wintun (Core or test stub).
pub trait SourceLookup: Send + Sync + 'static {
    fn line_source(&self, dst: IpAddr) -> Option<IpAddr>;
}

impl SourceLookup for Core {
    fn line_source(&self, dst: IpAddr) -> Option<IpAddr> {
        RouteSink::line_source(self, dst)
    }
}

/// One raw outbound IP packet queued for the direct netstack.
pub struct DirectPacket {
    pub bytes: Vec<u8>,
    pub program: Option<Arc<Program>>,
}

struct SharedQueue {
    packets: Mutex<VecDeque<DirectPacket>>,
    dropped: AtomicU64,
    notify: Notify,
}

/// Cheap cloneable handle used by the Wintun reader thread to enqueue direct packets without
/// blocking.
#[derive(Clone)]
pub struct DirectHandle {
    queue: Arc<SharedQueue>,
}

impl DirectHandle {
    fn new() -> Self {
        Self {
            queue: Arc::new(SharedQueue {
                packets: Mutex::new(VecDeque::with_capacity(256)),
                dropped: AtomicU64::new(0),
                notify: Notify::new(),
            }),
        }
    }

    pub fn push(&self, packet: Vec<u8>) {
        self.push_with_program(packet, None);
    }

    pub fn push_with_program(&self, packet: Vec<u8>, program: Option<Arc<Program>>) {
        let mut q = self
            .queue
            .packets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() >= DIRECT_QUEUE_CAP {
            let count = self.queue.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if count == 1 || count.is_multiple_of(1000) {
                warn!(
                    "direct",
                    "direct packet queue full ({DIRECT_QUEUE_CAP}); dropped {count} packet(s)"
                );
            }
            return;
        }
        q.push_back(DirectPacket { bytes: packet, program });
        drop(q);
        self.queue.notify.notify_one();
    }

    pub fn dropped(&self) -> u64 {
        self.queue.dropped.load(Ordering::Relaxed)
    }
}

/// Spawn the userspace direct TCP/UDP netstack bound to `core` and Wintun `writer`.
pub fn spawn(
    core: Arc<Core>,
    resolver: Arc<Resolver>,
    writer: Arc<Writer>,
    mtu: u32,
) -> DirectHandle {
    let handle = DirectHandle::new();
    let queue = Arc::clone(&handle.queue);
    let gen_rx = core.app_routing_generation();
    let wake = Arc::new(Notify::new());
    let source_lookup = Arc::clone(&core);
    let should_tunnel = move |prog: Option<&Program>| {
        let now = Instant::now();
        core.should_program_be_tunnel(prog, &resolver, now)
    };
    tokio::spawn(run_loop_deps(
        queue,
        writer,
        source_lookup,
        should_tunnel,
        gen_rx,
        wake,
        mtu as usize,
    ));
    handle
}

/// Spawn the direct netstack with injectable sinks (useful for loopback tests).
pub fn spawn_with_deps<O, S, F>(
    out: Arc<O>,
    source_lookup: Arc<S>,
    should_tunnel: F,
    gen_rx: watch::Receiver<u64>,
    mtu: usize,
) -> DirectHandle
where
    O: PacketOut,
    S: SourceLookup,
    F: Fn(Option<&Program>) -> bool + Send + Sync + 'static,
{
    let handle = DirectHandle::new();
    let queue = Arc::clone(&handle.queue);
    let wake = Arc::new(Notify::new());
    tokio::spawn(run_loop_deps(
        queue,
        out,
        source_lookup,
        should_tunnel,
        gen_rx,
        wake,
        mtu,
    ));
    handle
}

async fn run_loop_deps<O, S, F>(
    queue: Arc<SharedQueue>,
    out: Arc<O>,
    source_lookup: Arc<S>,
    should_tunnel: F,
    mut gen_rx: watch::Receiver<u64>,
    wake: Arc<Notify>,
    mtu: usize,
) where
    O: PacketOut,
    S: SourceLookup,
    F: Fn(Option<&Program>) -> bool + Send + Sync + 'static,
{
    let mut udp = DirectUdpNat::new(Arc::clone(&out), Arc::clone(&source_lookup));
    let mut tcp = DirectTcpStack::new(out, source_lookup, mtu, Arc::clone(&wake));
    let mut batch: Vec<DirectPacket> = Vec::with_capacity(64);
    let mut sweep = tokio::time::interval(UDP_SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        // 1. Drain any packets already queued from the reader thread.
        {
            let mut q = queue
                .packets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            batch.extend(q.drain(..));
        }
        if !batch.is_empty() {
            for pkt in batch.drain(..) {
                let Some((key, _is_ipv6)) = parse_flow_key(&pkt.bytes) else {
                    continue;
                };
                match key.proto {
                    17 => udp.handle_packet(&pkt.bytes, key, pkt.program),
                    6 => tcp.handle_packet(&pkt.bytes, key, pkt.program),
                    _ => {}
                }
            }
        }

        // 2. Drive TCP stack and remote bridges.
        let delay = tcp.poll();
        let wait = delay.unwrap_or(MAX_POLL_WAIT).min(MAX_POLL_WAIT);

        // 3. Sleep until next packet, bridge activity, timer, hot-reload, or UDP sweep.
        tokio::select! {
            _ = queue.notify.notified() => {}
            _ = wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
            _ = sweep.tick() => {
                udp.sweep_idle();
            }
            changed = gen_rx.changed() => {
                if changed.is_ok() {
                    let evicted_udp = udp.evict_matching(&should_tunnel);
                    let evicted_tcp = tcp.evict_matching(&should_tunnel);
                    if evicted_udp > 0 || evicted_tcp > 0 {
                        info!(
                            "direct",
                            "hot-reload moved {evicted_tcp} TCP flow(s) and {evicted_udp} UDP session(s) back to tunnel"
                        );
                    }
                }
            }
        }
    }
}

// ── DirectUdpNat ────────────────────────────────────────────────────

struct UdpSession {
    socket: Arc<UdpSocket>,
    last_seen_ms: Arc<AtomicU64>,
    program: Option<Arc<Program>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct DirectUdpNat<O: PacketOut, S: SourceLookup> {
    start: Instant,
    out: Arc<O>,
    source_lookup: Arc<S>,
    sessions: HashMap<(IpAddr, u16), UdpSession>,
}

impl<O: PacketOut, S: SourceLookup> DirectUdpNat<O, S> {
    pub fn new(out: Arc<O>, source_lookup: Arc<S>) -> Self {
        Self {
            start: Instant::now(),
            out,
            source_lookup,
            sessions: HashMap::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn handle_packet(&mut self, pkt: &[u8], key: FlowKey, program: Option<Arc<Program>>) {
        let Some(payload) = udp_payload(pkt) else {
            return;
        };
        let dst = SocketAddr::new(key.dst_ip, key.dst_port);
        let client_key = (key.src_ip, key.src_port);
        let now_ms = self.now_ms();

        if !self.sessions.contains_key(&client_key) {
            let Some(line_src) = self.source_lookup.line_source(key.dst_ip) else {
                return;
            };
            let Ok(socket) = bind_udp_socket(line_src) else {
                return;
            };
            let socket = Arc::new(socket);
            let last_seen_ms = Arc::new(AtomicU64::new(now_ms));
            let task = spawn_udp_reader(
                Arc::clone(&socket),
                SocketAddr::new(key.src_ip, key.src_port),
                Arc::clone(&self.out),
                Arc::clone(&last_seen_ms),
                self.start,
            );
            self.sessions.insert(
                client_key,
                UdpSession {
                    socket,
                    last_seen_ms,
                    program,
                    task,
                },
            );
        }

        if let Some(session) = self.sessions.get(&client_key) {
            session.last_seen_ms.store(now_ms, Ordering::Relaxed);
            if let Err(err) = session.socket.try_send_to(payload, dst) {
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    let socket = Arc::clone(&session.socket);
                    let data = payload.to_vec();
                    tokio::spawn(async move {
                        let _ = socket.send_to(&data, dst).await;
                    });
                } else {
                    debug!("direct", "udp send to {dst} failed: {err}");
                }
            }
        }
    }

    pub fn sweep_idle(&mut self) {
        let now_ms = self.now_ms();
        let timeout_ms = UDP_IDLE_TIMEOUT.as_millis() as u64;
        self.sessions
            .retain(|_, session| now_ms.saturating_sub(session.last_seen_ms.load(Ordering::Relaxed)) < timeout_ms);
    }

    pub fn evict_matching(&mut self, should_tunnel: &impl Fn(Option<&Program>) -> bool) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|_, session| !should_tunnel(session.program.as_deref()));
        before - self.sessions.len()
    }
}

fn bind_udp_socket(line_src: IpAddr) -> std::io::Result<UdpSocket> {
    let domain = match line_src {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if line_src.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    let _ = sock.set_recv_buffer_size(UDP_SOCK_BUF);
    let _ = sock.set_send_buffer_size(UDP_SOCK_BUF);
    sock.set_nonblocking(true)?;
    disable_udp_connreset(sock.as_raw_socket() as SOCKET);
    sock.bind(&SockAddr::from(SocketAddr::new(line_src, 0)))?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

fn disable_udp_connreset(handle: SOCKET) {
    let mut off: u32 = 0;
    let mut returned: u32 = 0;
    unsafe {
        WSAIoctl(
            handle,
            SIO_UDP_CONNRESET,
            std::ptr::addr_of_mut!(off).cast(),
            size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
}

fn spawn_udp_reader<O: PacketOut>(
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    out: Arc<O>,
    last_seen_ms: Arc<AtomicU64>,
    start: Instant,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    last_seen_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if let Some(pkt) = build_udp_packet(peer, client, &buf[..len]) {
                        out.send_packet(&pkt);
                    }
                }
                Err(_) => {
                    // Transient ICMP errors on Windows should not tear down the NAT session.
                    tokio::task::yield_now().await;
                }
            }
        }
    })
}

fn udp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let version = pkt.first()? >> 4;
    match version {
        4 if pkt.len() >= 28 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
                return None;
            }
            let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
            let udp = &pkt[ihl..total_len];
            if udp.len() < 8 {
                return None;
            }
            let udp_len = (u16::from_be_bytes([udp[4], udp[5]]) as usize).min(udp.len());
            if udp_len < 8 {
                return None;
            }
            Some(&udp[8..udp_len])
        }
        6 if pkt.len() >= 48 && pkt[6] == 17 => {
            let payload_len = (u16::from_be_bytes([pkt[4], pkt[5]]) as usize).min(pkt.len() - 40);
            let udp = &pkt[40..40 + payload_len];
            if udp.len() < 8 {
                return None;
            }
            let udp_len = (u16::from_be_bytes([udp[4], udp[5]]) as usize).min(udp.len());
            if udp_len < 8 {
                return None;
            }
            Some(&udp[8..udp_len])
        }
        _ => None,
    }
}

pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6..8].copy_from_slice(&[0x40, 0x00]); // DF
            pkt[8] = 64;
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&src_v4.ip().octets());
            pkt[16..20].copy_from_slice(&dst_v4.ip().octets());
            let ip_csum = crate::ip::ipv4_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20..22].copy_from_slice(&src_v4.port().to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_v4.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);

            let mut sum = Sum::default();
            sum.add(&src_v4.ip().octets());
            sum.add(&dst_v4.ip().octets());
            sum.add(&[0, 17]);
            sum.add(&(udp_len as u16).to_be_bytes());
            sum.add(&pkt[20..]);
            let mut udp_csum = sum.fold();
            if udp_csum == 0 {
                udp_csum = 0xffff;
            }
            pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
            Some(pkt)
        }
        (SocketAddr::V6(src_v6), SocketAddr::V6(dst_v6)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            if udp_len > u16::MAX as usize {
                return None;
            }
            let total_len = 40usize + udp_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17; // UDP
            pkt[7] = 64; // Hop limit
            pkt[8..24].copy_from_slice(&src_v6.ip().octets());
            pkt[24..40].copy_from_slice(&dst_v6.ip().octets());

            pkt[40..42].copy_from_slice(&src_v6.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_v6.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            let mut sum = Sum::default();
            sum.add(&src_v6.ip().octets());
            sum.add(&dst_v6.ip().octets());
            sum.add(&(udp_len as u32).to_be_bytes());
            sum.add(&[0, 0, 0, 17]);
            sum.add(&pkt[40..]);
            let mut udp_csum = sum.fold();
            if udp_csum == 0 {
                udp_csum = 0xffff;
            }
            pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

// ── DirectTcpStack (smoltcp 0.14) ───────────────────────────────────

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.max(1280),
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct RxToken {
    packet: Vec<u8>,
}

impl phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

struct TxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> phy::TxToken for TxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.tx_queue.push_back(buf);
        result
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx_queue.pop_front()?;
        Some((
            RxToken { packet },
            TxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct TcpFlow {
    handle: SocketHandle,
    program: Option<Arc<Program>>,
    to_remote: Option<mpsc::Sender<Bytes>>,
    from_remote: mpsc::Receiver<Bytes>,
    pending_send: Option<Bytes>,
    pending_recv: Option<Bytes>,
    remote_eof: bool,
    server_fin_sent: bool,
    abort_flag: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TcpFlow {
    fn drop(&mut self) {
        self.to_remote.take();
        self.task.abort();
    }
}

pub struct DirectTcpStack<O: PacketOut, S: SourceLookup> {
    start: Instant,
    out: Arc<O>,
    source_lookup: Arc<S>,
    wake: Arc<Notify>,
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<FlowKey, TcpFlow>,
}

impl<O: PacketOut, S: SourceLookup> DirectTcpStack<O, S> {
    pub fn new(out: Arc<O>, source_lookup: Arc<S>, mtu: usize, wake: Arc<Notify>) -> Self {
        let mut device = VirtualIpDevice::new(mtu);
        let config = Config::new(HardwareAddress::Ip);
        let start = Instant::now();
        let mut iface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
            let _ = addrs.push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 0));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
        iface.set_any_ip(true);

        Self {
            start,
            out,
            source_lookup,
            wake,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
        }
    }

    fn now_smol(&self) -> SmolInstant {
        SmolInstant::from_millis(self.start.elapsed().as_millis() as i64)
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn handle_packet(&mut self, pkt: &[u8], key: FlowKey, program: Option<Arc<Program>>) {
        let Some(flags) = tcp_flags(pkt) else {
            return;
        };
        let is_syn = (flags & 0x02) != 0;
        let is_ack = (flags & 0x10) != 0;
        let is_rst = (flags & 0x04) != 0;

        if self.flows.contains_key(&key) {
            self.device.rx_queue.push_back(pkt.to_vec());
            let now = self.now_smol();
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            self.flush_tx();
            return;
        }

        if is_syn && !is_ack && !is_rst {
            let Some(line_src) = self.source_lookup.line_source(key.dst_ip) else {
                if let Some(rst) = bypass::build_tcp_rst(pkt) {
                    self.out.send_packet(&rst);
                }
                return;
            };

            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let mut socket = tcp::Socket::new(rx_buf, tx_buf);
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(
                TCP_KEEPALIVE.as_secs(),
            )));
            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(
                TCP_TIMEOUT.as_secs(),
            )));

            let listen_ep = IpListenEndpoint {
                addr: Some(ip_to_smol(key.dst_ip)),
                port: key.dst_port,
            };
            if socket.listen(listen_ep).is_err() {
                if let Some(rst) = bypass::build_tcp_rst(pkt) {
                    self.out.send_packet(&rst);
                }
                return;
            }
            let handle = self.sockets.add(socket);

            // Push SYN and poll immediately so this exact listening socket accepts this flow.
            self.device.rx_queue.push_back(pkt.to_vec());
            let now = self.now_smol();
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            self.flush_tx();

            let (to_remote_tx, to_remote_rx) = mpsc::channel::<Bytes>(TCP_CHANNEL_CAP);
            let (from_remote_tx, from_remote_rx) = mpsc::channel::<Bytes>(TCP_CHANNEL_CAP);
            let abort_flag = Arc::new(AtomicBool::new(false));
            let dst_addr = SocketAddr::new(key.dst_ip, key.dst_port);
            let task = spawn_tcp_bridge(
                line_src,
                dst_addr,
                to_remote_rx,
                from_remote_tx,
                Arc::clone(&abort_flag),
                Arc::clone(&self.wake),
            );

            self.flows.insert(
                key,
                TcpFlow {
                    handle,
                    program,
                    to_remote: Some(to_remote_tx),
                    from_remote: from_remote_rx,
                    pending_send: None,
                    pending_recv: None,
                    remote_eof: false,
                    server_fin_sent: false,
                    abort_flag,
                    task,
                },
            );
            return;
        }

        // Unknown non-SYN packet: reset the client cleanly instead of silently blackholing.
        if !is_rst
            && let Some(rst) = bypass::build_tcp_rst(pkt)
        {
            self.out.send_packet(&rst);
        }
    }

    pub fn poll(&mut self) -> Option<Duration> {
        let now = self.now_smol();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.flush_tx();

        let mut finished: Vec<FlowKey> = Vec::new();
        for (&key, flow) in self.flows.iter_mut() {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);

            if flow.abort_flag.load(Ordering::Acquire) {
                socket.abort();
                flow.to_remote.take();
                flow.task.abort();
                finished.push(key);
                continue;
            }

            // Client -> Remote (bounded backpressure via try_reserve before recv).
            if let Some(chunk) = flow.pending_send.take()
                && let Some(tx) = flow.to_remote.as_ref()
            {
                match tx.try_send(chunk) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(returned)) => {
                        flow.pending_send = Some(returned);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        socket.abort();
                        finished.push(key);
                        continue;
                    }
                }
            }
            while flow.pending_send.is_none() && socket.can_recv() {
                let Some(tx) = flow.to_remote.as_ref() else {
                    break;
                };
                let Ok(permit) = tx.try_reserve() else {
                    break;
                };
                match socket.recv(|buf| {
                    let take = buf.len().min(TCP_CHUNK_SIZE);
                    let data = Bytes::copy_from_slice(&buf[..take]);
                    (take, data)
                }) {
                    Ok(data) if !data.is_empty() => {
                        permit.send(data);
                    }
                    Ok(_) => {
                        drop(permit);
                        break;
                    }
                    Err(_) => {
                        drop(permit);
                        break;
                    }
                }
            }
            if !socket.may_recv() && flow.pending_send.is_none() && flow.to_remote.is_some() {
                // Propagate client FIN (half-close) to remote TCP socket.
                flow.to_remote.take();
            }

            // Remote -> Client.
            if let Some(chunk) = flow.pending_recv.take() {
                match socket.send_slice(&chunk) {
                    Ok(sent) if sent < chunk.len() => {
                        flow.pending_recv = Some(chunk.slice(sent..));
                    }
                    Ok(_) => {}
                    Err(_) => {
                        flow.pending_recv = Some(chunk);
                    }
                }
            }
            while flow.pending_recv.is_none() && !flow.remote_eof && socket.can_send() {
                match flow.from_remote.try_recv() {
                    Ok(chunk) if !chunk.is_empty() => match socket.send_slice(&chunk) {
                        Ok(sent) if sent < chunk.len() => {
                            flow.pending_recv = Some(chunk.slice(sent..));
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            flow.pending_recv = Some(chunk);
                            break;
                        }
                    },
                    Ok(_) => {}
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow.remote_eof = true;
                        break;
                    }
                }
            }
            if flow.remote_eof && flow.pending_recv.is_none() && !flow.server_fin_sent {
                socket.close();
                flow.server_fin_sent = true;
            }

            if socket.state() == tcp::State::Closed {
                finished.push(key);
            }
        }

        // Poll again after feeding bytes/FIN/abort so responses leave immediately.
        let now = self.now_smol();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.flush_tx();

        for key in finished {
            if let Some(flow) = self.flows.remove(&key) {
                self.sockets.remove(flow.handle);
            }
        }

        self.iface
            .poll_delay(now, &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
    }

    pub fn evict_matching(&mut self, should_tunnel: &impl Fn(Option<&Program>) -> bool) -> usize {
        let victims: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, flow)| should_tunnel(flow.program.as_deref()))
            .map(|(&key, _)| key)
            .collect();
        let count = victims.len();
        for key in victims {
            if let Some(flow) = self.flows.remove(&key) {
                let handle = flow.handle;
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                socket.abort();
                drop(flow);
                let now = self.now_smol();
                self.iface.poll(now, &mut self.device, &mut self.sockets);
                self.flush_tx();
                self.sockets.remove(handle);
            }
        }
        count
    }

    fn flush_tx(&mut self) {
        while let Some(pkt) = self.device.tx_queue.pop_front() {
            self.out.send_packet(&pkt);
        }
    }
}

fn spawn_tcp_bridge(
    line_src: IpAddr,
    dst: SocketAddr,
    mut to_remote: mpsc::Receiver<Bytes>,
    from_remote: mpsc::Sender<Bytes>,
    abort_flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let socket = match line_src {
            IpAddr::V4(_) => TcpSocket::new_v4(),
            IpAddr::V6(_) => TcpSocket::new_v6(),
        };
        let Ok(socket) = socket else {
            abort_flag.store(true, Ordering::Release);
            wake.notify_one();
            return;
        };
        if socket.bind(SocketAddr::new(line_src, 0)).is_err() {
            abort_flag.store(true, Ordering::Release);
            wake.notify_one();
            return;
        }
        let _ = socket.set_nodelay(true);
        let stream = match tokio::time::timeout(TCP_CONNECT_TIMEOUT, socket.connect(dst)).await {
            Ok(Ok(stream)) => stream,
            _ => {
                abort_flag.store(true, Ordering::Release);
                wake.notify_one();
                return;
            }
        };
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();

        let write_abort = Arc::clone(&abort_flag);
        let write_wake = Arc::clone(&wake);
        let writer = tokio::spawn(async move {
            while let Some(chunk) = to_remote.recv().await {
                if wr.write_all(&chunk).await.is_err() {
                    write_abort.store(true, Ordering::Release);
                    write_wake.notify_one();
                    return;
                }
            }
            let _ = wr.shutdown().await;
        });

        let mut buf = vec![0u8; TCP_CHUNK_SIZE];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) => {
                    // Normal remote EOF; dropping `from_remote` closes the channel.
                    break;
                }
                Ok(n) => {
                    let data = Bytes::copy_from_slice(&buf[..n]);
                    if from_remote.send(data).await.is_err() {
                        break;
                    }
                    wake.notify_one();
                }
                Err(_) => {
                    abort_flag.store(true, Ordering::Release);
                    wake.notify_one();
                    break;
                }
            }
        }
        drop(from_remote);
        wake.notify_one();
        let _ = writer.await;
    })
}

fn ip_to_smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from_octets(v4.octets())),
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_octets(v6.octets())),
    }
}

fn tcp_flags(pkt: &[u8]) -> Option<u8> {
    let version = pkt.first()? >> 4;
    match version {
        4 if pkt.len() >= 40 && pkt[9] == 6 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return None;
            }
            Some(pkt[ihl + 13])
        }
        6 if pkt.len() >= 60 && pkt[6] == 6 => Some(pkt[40 + 13]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;

    struct Collector {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    }

    impl PacketOut for Collector {
        fn send_packet(&self, packet: &[u8]) {
            let _ = self.tx.send(packet.to_vec());
        }
    }

    struct LoopbackSource;

    impl SourceLookup for LoopbackSource {
        fn line_source(&self, dst: IpAddr) -> Option<IpAddr> {
            match dst {
                IpAddr::V4(_) => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                IpAddr::V6(_) => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp_packet(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let total_len = 20 + tcp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&[0x40, 0x00]);
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = crate::ip::ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 5 << 4;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);

        let mut sum = Sum::default();
        sum.add(&src_ip.octets());
        sum.add(&dst_ip.octets());
        sum.add(&[0, 6]);
        sum.add(&(tcp_len as u16).to_be_bytes());
        sum.add(&pkt[20..]);
        let tcp_csum = sum.fold();
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn parse_tcp_reply(pkt: &[u8]) -> (u16, u16, u32, u32, u8, &[u8]) {
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        let tcp = &pkt[ihl..total];
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let flags = tcp[13];
        (src_port, dst_port, seq, ack, flags, &tcp[data_off..])
    }

    #[tokio::test]
    async fn direct_udp_nat_loopback_echo() {
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
        let server_addr = server.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            server.send_to(&buf[..n], peer).await.unwrap();
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut nat = DirectUdpNat::new(Arc::new(Collector { tx }), Arc::new(LoopbackSource));

        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)), 45001);
        let payload = b"hello direct udp";
        let outbound = build_udp_packet(client_addr, server_addr, payload).unwrap();
        let (key, _) = parse_flow_key(&outbound).unwrap();
        nat.handle_packet(&outbound, key, None);
        assert_eq!(nat.session_count(), 1);

        let reply = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("udp echo timeout")
            .expect("channel open");
        assert_eq!(reply[9], 17);
        assert_eq!(crate::ip::checksum(&reply[..20]), 0);
        assert_eq!(udp_payload(&reply), Some(&payload[..]));
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn direct_tcp_stack_loopback_multi_chunk_echo_and_rst_on_closed_port() {
        // Multi-chunk TCP echo server.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let mut stack = DirectTcpStack::new(
            Arc::new(Collector { tx }),
            Arc::new(LoopbackSource),
            1280,
            Arc::clone(&wake),
        );

        let client_ip = Ipv4Addr::new(172, 16, 0, 2);
        let client_port = 52001;
        let server_ip = match server_addr.ip() {
            IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let server_port = server_addr.port();

        // 1. Unknown non-SYN packet gets an immediate RST.
        let stray = build_ipv4_tcp_packet(
            client_ip,
            client_port + 1,
            server_ip,
            server_port,
            10,
            20,
            0x10,
            b"",
        );
        let (stray_key, _) = parse_flow_key(&stray).unwrap();
        stack.handle_packet(&stray, stray_key, None);
        let stray_rst = rx.recv().await.expect("stray RST");
        assert_eq!(parse_tcp_reply(&stray_rst).4 & 0x04, 0x04);

        // 2. Three-way handshake + multi-chunk echo (30 KiB across chunks).
        let syn = build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            1000,
            0,
            0x02,
            b"",
        );
        let (key, _) = parse_flow_key(&syn).unwrap();
        stack.handle_packet(&syn, key, None);

        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("SYN-ACK timeout")
            .expect("SYN-ACK");
        let (_, _, srv_seq, srv_ack, flags, _) = parse_tcp_reply(&syn_ack);
        assert_eq!(flags & 0x12, 0x12);
        assert_eq!(srv_ack, 1001);

        let mut client_seq = 1001u32;
        let mut client_ack = srv_seq.wrapping_add(1);
        let ack = build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            client_ack,
            0x10,
            b"",
        );
        stack.handle_packet(&ack, key, None);

        let total_payload: Vec<u8> = (0..30_000u32).map(|i| (i % 251) as u8).collect();
        for chunk in total_payload.chunks(1000) {
            let data_pkt = build_ipv4_tcp_packet(
                client_ip,
                client_port,
                server_ip,
                server_port,
                client_seq,
                client_ack,
                0x18,
                chunk,
            );
            client_seq = client_seq.wrapping_add(chunk.len() as u32);
            stack.handle_packet(&data_pkt, key, None);
            stack.poll();
        }

        let mut echoed = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while echoed.len() < total_payload.len() && Instant::now() < deadline {
            stack.poll();
            tokio::select! {
                Some(pkt) = rx.recv() => {
                    let (_, _, seq, _ack, flags, data) = parse_tcp_reply(&pkt);
                    if !data.is_empty() && seq == client_ack {
                        echoed.extend_from_slice(data);
                        client_ack = client_ack.wrapping_add(data.len() as u32);
                        let ack_pkt = build_ipv4_tcp_packet(
                            client_ip,
                            client_port,
                            server_ip,
                            server_port,
                            client_seq,
                            client_ack,
                            0x10,
                            b"",
                        );
                        stack.handle_packet(&ack_pkt, key, None);
                    } else if (flags & 0x04) != 0 {
                        panic!("unexpected RST during echo");
                    }
                }
                _ = wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
        assert_eq!(echoed, total_payload);

        // Close client side cleanly and poll so `to_remote` drops and half-closes the backend.
        let fin = build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            client_ack,
            0x11,
            b"",
        );
        stack.handle_packet(&fin, key, None);
        stack.poll();
        let _ = tokio::time::timeout(Duration::from_secs(2), echo_task).await;

        // 3. Connecting to a closed port sends RST.
        let closed_port = {
            let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tmp.local_addr().unwrap().port()
        };
        let syn_closed = build_ipv4_tcp_packet(
            client_ip,
            client_port + 2,
            server_ip,
            closed_port,
            2000,
            0,
            0x02,
            b"",
        );
        let (closed_key, _) = parse_flow_key(&syn_closed).unwrap();
        stack.handle_packet(&syn_closed, closed_key, None);
        let rst_deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_rst = false;
        while Instant::now() < rst_deadline && !saw_rst {
            stack.poll();
            tokio::select! {
                Some(pkt) = rx.recv() => {
                    let (sp, dp, _, _, flags, _) = parse_tcp_reply(&pkt);
                    if sp == closed_port && dp == client_port + 2 && (flags & 0x04) != 0 {
                        saw_rst = true;
                    }
                }
                _ = wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
        assert!(saw_rst, "closed port should elicit RST");
    }
}
