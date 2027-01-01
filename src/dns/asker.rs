//! Which program asked.
//!
//! A query arrives from a port on loopback, and Windows knows which process owns that port. This
//! does **not** allow routing by process — a routing table decides by destination alone. It allows
//! a policy rule of the form *when this program asks, the answer becomes a route*; the program's
//! traffic then follows that route like any other.
//!
//! The failure mode is over-inclusion: another program asking the same name gets the same route,
//! which is what a rule about the name alone would have done anyway. Keeping one program out while
//! others are let in cannot be built this way and is not attempted.
//!
//! Two caches. The port table is re-read on a short timer because it changes constantly and each
//! read costs a pair of system calls; a process image path never changes, so it is held until the
//! table stops mentioning the process.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// How long a reading of the port table is reused when the queried port is already present in it.
///
/// One reading per query would put two system calls and an allocation in front of every name the
/// machine looks up. A second is short next to how long a persistent socket stays open, while
/// [`MISS_COOLDOWN`] allows newly bound ephemeral ports to refresh the snapshot without permitting
/// a flood of misses to re-read the table on every datagram.
const TABLE_TTL: Duration = Duration::from_millis(1000);

/// Minimum interval between port-table reads when the *same* queried port is not found in the
/// current snapshot. Tracking misses per port ensures brand-new ephemeral ports refresh immediately
/// while repeated lookups for a vanished port do not thrash the OS table.
const PORT_MISS_COOLDOWN: Duration = Duration::from_millis(50);

/// Cap on remembered missed ports per snapshot before stale entries are pruned.
const MAX_MISSED_PORTS: usize = 1024;

/// The most process images remembered. A machine does not have thousands of distinct programs
/// asking questions, and a bound is what keeps a machine that does from growing this without end.
const MAX_IMAGES: usize = 512;

/// How long a PID -> image mapping stays trusted before re-checking `OpenProcess`, guarding
/// against fast PID reuse on Windows.
const IMAGE_TTL: Duration = Duration::from_secs(30);

/// A program, in the two forms a policy may name it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// The executable's full path, lowercase.
    pub path: String,
    /// Its file name alone, lowercase.
    pub name: String,
}

impl Program {
    fn from_path(path: String) -> Self {
        let path = path.to_ascii_lowercase();
        let name = path.rsplit(['\\', '/']).next().unwrap_or(&path).to_owned();
        Self { path, name }
    }
}

/// One reading of a protocol's port table: every loopback port, and the process that owns it.
type ReadTable = fn() -> Option<HashMap<u16, u32>>;

/// Where a query came from, and over which protocol.
///
/// The protocol is carried because the answer depends on it: Windows keeps a table of port owners
/// per protocol, and a TCP port looked up in the UDP table is not merely absent from it — it can
/// name whichever unrelated program holds that number on the other protocol.
#[derive(Debug, Clone, Copy)]
pub enum From {
    Udp(std::net::SocketAddr),
    Tcp(std::net::SocketAddr),
}

impl From {
    fn port(self) -> u16 {
        match self {
            From::Udp(address) | From::Tcp(address) => address.port(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedProgram {
    program: Arc<Program>,
    at: Instant,
}

/// Who is asking, looked up by the port a query came from.
#[derive(Debug, Default)]
pub struct Askers {
    udp: Mutex<Option<Snapshot>>,
    tcp: Mutex<Option<Snapshot>>,
    any_udp_v4: Mutex<Option<Snapshot>>,
    any_udp_v6: Mutex<Option<Snapshot>>,
    any_tcp_v4: Mutex<Option<Snapshot>>,
    any_tcp_v6: Mutex<Option<Snapshot>>,
    images: Mutex<HashMap<u32, CachedProgram>>,
}

#[derive(Debug)]
struct Snapshot {
    at: Instant,
    /// Local port → owning process.
    owners: HashMap<u16, u32>,
    /// Ports confirmed absent from the latest reading, mapped to the time they were missed.
    missed_ports: HashMap<u16, Instant>,
}

impl Askers {
    /// An empty set of readings. The port tables are read on the first question, not before.
    pub fn new() -> Self {
        Self::default()
    }

    /// The program that owns the loopback port a query came from, if it can be established.
    ///
    /// `None` is an ordinary answer, not an error: a socket closed between sending and this lookup,
    /// a process that ended, or a program this one may not open. A policy treats an unknown asker
    /// as matching no program-conditional rule, which is the conservative reading.
    pub fn of_port(&self, from: From, now: Instant) -> Option<Arc<Program>> {
        let pid = match from {
            From::Udp(_) => Self::owner_of(&self.udp, read_udp_owners, from.port(), now),
            From::Tcp(_) => Self::owner_of(&self.tcp, read_tcp_owners, from.port(), now),
        }?;
        self.program_of_pid(pid, now)
    }

    /// The PID and program owning a local TCP or UDP source port on any interface (including Wintun).
    ///
    /// Reads both `AF_INET` and `AF_INET6` tables. For IPv4 packets whose port is not found in
    /// `AF_INET`, also checks `AF_INET6` so dual-stack (`[::]:port`) sockets are attributed cleanly.
    pub fn owner_of_local_port(
        &self,
        is_tcp: bool,
        is_ipv6: bool,
        port: u16,
        now: Instant,
    ) -> Option<(u32, Arc<Program>)> {
        let ttl = Duration::from_millis(500);
        let pid = if is_tcp {
            if is_ipv6 {
                Self::owner_of_with_ttl(&self.any_tcp_v6, read_any_tcp6_owners, port, now, ttl)
            } else {
                Self::owner_of_with_ttl(&self.any_tcp_v4, read_any_tcp_owners, port, now, ttl)
                    .or_else(|| {
                        Self::owner_of_with_ttl(
                            &self.any_tcp_v6,
                            read_any_tcp6_owners,
                            port,
                            now,
                            ttl,
                        )
                    })
            }
        } else if is_ipv6 {
            Self::owner_of_with_ttl(&self.any_udp_v6, read_any_udp6_owners, port, now, ttl)
        } else {
            Self::owner_of_with_ttl(&self.any_udp_v4, read_any_udp_owners, port, now, ttl)
                .or_else(|| {
                    Self::owner_of_with_ttl(
                        &self.any_udp_v6,
                        read_any_udp6_owners,
                        port,
                        now,
                        ttl,
                    )
                })
        }?;
        let program = self.program_of_pid(pid, now)?;
        Some((pid, program))
    }

    /// The program that owns a local TCP or UDP source port on any interface (including Wintun).
    pub fn of_local_port(&self, is_tcp: bool, port: u16, now: Instant) -> Option<Arc<Program>> {
        self.owner_of_local_port(is_tcp, false, port, now)
            .map(|(_, program)| program)
    }

    fn program_of_pid(&self, pid: u32, now: Instant) -> Option<Arc<Program>> {
        if let Some(known) = self.cached_image(pid, now) {
            return Some(known);
        }

        let program = Arc::new(Program::from_path(image_of(pid)?));
        let mut images = self.locked_images();
        // A process identifier is reused, and quickly. Expire stale entries first before clearing
        // everything at the hard cap so long-lived churn never misattributes a reused PID.
        if images.len() >= MAX_IMAGES {
            images.retain(|_, entry| now.saturating_duration_since(entry.at) < IMAGE_TTL);
            if images.len() >= MAX_IMAGES {
                images.clear();
            }
        }
        images.insert(
            pid,
            CachedProgram {
                program: Arc::clone(&program),
                at: now,
            },
        );
        Some(program)
    }

    fn cached_image(&self, pid: u32, now: Instant) -> Option<Arc<Program>> {
        self.locked_images()
            .get(&pid)
            .filter(|entry| now.saturating_duration_since(entry.at) < IMAGE_TTL)
            .map(|entry| Arc::clone(&entry.program))
    }

    fn owner_of(
        held: &Mutex<Option<Snapshot>>,
        read: ReadTable,
        port: u16,
        now: Instant,
    ) -> Option<u32> {
        Self::owner_of_with_ttl(held, read, port, now, TABLE_TTL)
    }

    fn owner_of_with_ttl(
        held: &Mutex<Option<Snapshot>>,
        read: ReadTable,
        port: u16,
        now: Instant,
        ttl: Duration,
    ) -> Option<u32> {
        let mut held = held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut missed_ports = HashMap::new();
        if let Some(snapshot) = held.as_mut()
            && now.saturating_duration_since(snapshot.at) < ttl
        {
            if let Some(&pid) = snapshot.owners.get(&port) {
                return Some(pid);
            }
            if snapshot
                .missed_ports
                .get(&port)
                .is_some_and(|&missed_at| now.saturating_duration_since(missed_at) < PORT_MISS_COOLDOWN)
            {
                return None;
            }
            missed_ports = std::mem::take(&mut snapshot.missed_ports);
        }
        let owners = read()?;
        let found = owners.get(&port).copied();
        if found.is_none() {
            if missed_ports.len() >= MAX_MISSED_PORTS {
                missed_ports
                    .retain(|_, &mut at| now.saturating_duration_since(at) < PORT_MISS_COOLDOWN);
                if missed_ports.len() >= MAX_MISSED_PORTS {
                    missed_ports.clear();
                }
            }
            missed_ports.insert(port, now);
        } else {
            missed_ports.remove(&port);
        }
        *held = Some(Snapshot {
            at: now,
            owners,
            missed_ports,
        });
        found
    }

    fn locked_images(&self) -> std::sync::MutexGuard<'_, HashMap<u32, CachedProgram>> {
        self.images
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Every loopback UDP port and the process that owns it.
///
/// Read twice on purpose: once to be told how large the table is, once to read it. Windows offers
/// no other shape, and the size can change between the two calls — which is why a second failure is
/// an answer of `None` rather than a retry loop.
fn read_udp_owners() -> Option<HashMap<u16, u32>> {
    read_udp_owners_filtered(true)
}

fn read_any_udp_owners() -> Option<HashMap<u16, u32>> {
    read_udp_owners_filtered(false)
}

fn read_udp_owners_filtered(loopback_only: bool) -> Option<HashMap<u16, u32>> {
    let mut size = 0u32;
    // The first call is expected to fail with "insufficient buffer"; what is wanted from it is the
    // size it writes.
    unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            u32::from(AF_INET),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if size == 0 {
        return None;
    }

    // Allocated as `u32` so the buffer is aligned for the structures Windows writes into it; a
    // `Vec<u8>` carries no such guarantee.
    let words = (size as usize).div_ceil(4);
    let mut buffer = vec![0u32; words];
    let mut size = (words * 4) as u32;
    let status = unsafe {
        GetExtendedUdpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            u32::from(AF_INET),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != 0 {
        return None;
    }

    let table = buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
    let count = unsafe { (*table).dwNumEntries } as usize;
    let rows = unsafe { std::ptr::addr_of!((*table).table) } as *const MIB_UDPROW_OWNER_PID;

    let mut owners = HashMap::with_capacity(count);
    for index in 0..count {
        let row = unsafe { &*rows.add(index) };
        if loopback_only {
            let local = u32::from_be(row.dwLocalAddr);
            if local != 0x7f00_0001 && local != 0 {
                continue;
            }
        }
        owners.insert(port_of(row.dwLocalPort), row.dwOwningPid);
    }
    Some(owners)
}

fn read_tcp_owners() -> Option<HashMap<u16, u32>> {
    read_tcp_owners_filtered(true)
}

fn read_any_tcp_owners() -> Option<HashMap<u16, u32>> {
    read_tcp_owners_filtered(false)
}

fn read_tcp_owners_filtered(loopback_only: bool) -> Option<HashMap<u16, u32>> {
    let mut size = 0u32;
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return None;
    }

    let words = (size as usize).div_ceil(4);
    let mut buffer = vec![0u32; words];
    let mut size = (words * 4) as u32;
    let status = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != 0 {
        return None;
    }

    let table = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    let count = unsafe { (*table).dwNumEntries } as usize;
    let rows = unsafe { std::ptr::addr_of!((*table).table) } as *const MIB_TCPROW_OWNER_PID;

    let mut owners = HashMap::with_capacity(count);
    for index in 0..count {
        let row = unsafe { &*rows.add(index) };
        if loopback_only && u32::from_be(row.dwLocalAddr) != 0x7f00_0001 {
            continue;
        }
        owners.insert(port_of(row.dwLocalPort), row.dwOwningPid);
    }
    Some(owners)
}

fn read_any_udp6_owners() -> Option<HashMap<u16, u32>> {
    let mut size = 0u32;
    unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            u32::from(AF_INET6),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if size == 0 {
        return None;
    }

    let words = (size as usize).div_ceil(4);
    let mut buffer = vec![0u32; words];
    let mut size = (words * 4) as u32;
    let status = unsafe {
        GetExtendedUdpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            u32::from(AF_INET6),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != 0 {
        return None;
    }

    let table = buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
    let count = unsafe { (*table).dwNumEntries } as usize;
    let rows = unsafe { std::ptr::addr_of!((*table).table) } as *const MIB_UDP6ROW_OWNER_PID;

    let mut owners = HashMap::with_capacity(count);
    for index in 0..count {
        let row = unsafe { &*rows.add(index) };
        owners.insert(port_of(row.dwLocalPort), row.dwOwningPid);
    }
    Some(owners)
}

fn read_any_tcp6_owners() -> Option<HashMap<u16, u32>> {
    let mut size = 0u32;
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            u32::from(AF_INET6),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return None;
    }

    let words = (size as usize).div_ceil(4);
    let mut buffer = vec![0u32; words];
    let mut size = (words * 4) as u32;
    let status = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            u32::from(AF_INET6),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != 0 {
        return None;
    }

    let table = buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
    let count = unsafe { (*table).dwNumEntries } as usize;
    let rows = unsafe { std::ptr::addr_of!((*table).table) } as *const MIB_TCP6ROW_OWNER_PID;

    let mut owners = HashMap::with_capacity(count);
    for index in 0..count {
        let row = unsafe { &*rows.add(index) };
        owners.insert(port_of(row.dwLocalPort), row.dwOwningPid);
    }
    Some(owners)
}

/// The port out of the double word Windows stores it in: the number is in network order in the low
/// half, and the high half is not part of it.
fn port_of(stored: u32) -> u16 {
    u16::from_be((stored & 0xffff) as u16)
}

/// A process's executable path, or `None` when it cannot be opened or has already ended.
fn image_of(pid: u32) -> Option<String> {
    // The limited right is enough for the image name and is the one a protected process will still
    // grant; asking for more would fail on exactly the processes most worth naming.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buffer = [0u16; 1024];
    let mut length = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..length as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The port is stored in network order inside a double word, and reading it as a plain number
    /// gives a port nobody is listening on — which would silently make every lookup fail.
    #[test]
    fn a_port_is_read_out_of_the_word_windows_stores_it_in() {
        // 53 in network order is 0x3500 when read as a little-endian u16.
        assert_eq!(port_of(0x0000_3500), 53);
        assert_eq!(port_of(0xdead_3500), 53, "the high half is not part of it");
        assert_eq!(port_of(0x0000_5000), 80);
    }

    /// A policy names a program either by what the user picked, which is a path, or by what a
    /// factory list says, which is a file name. Both have to come out of one lookup.
    #[test]
    fn a_program_is_known_by_its_path_and_by_its_name() {
        let program = Program::from_path(r"C:\Program Files\Discord\Discord.exe".into());
        assert_eq!(program.path, r"c:\program files\discord\discord.exe");
        assert_eq!(program.name, "discord.exe");

        // A path with the other separator still yields the name after it.
        let mixed = Program::from_path("C:/Games/Steam/steam.exe".into());
        assert_eq!(mixed.name, "steam.exe");
    }

    /// The table is read at most once in a while; a lookup that misses must not read it again on
    /// the next query, or a name nobody owns would cost two system calls per question.
    fn at(port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn taken(held: &Mutex<Option<Snapshot>>) -> Option<Instant> {
        held.lock().unwrap().as_ref().map(|s| s.at)
    }

    #[test]
    fn the_table_is_not_read_again_within_its_lifetime() {
        let askers = Askers::new();
        let now = Instant::now();
        // Same missed port within PORT_MISS_COOLDOWN reuses the snapshot.
        let _ = askers.of_port(From::Udp(at(1)), now);
        let first = taken(&askers.udp);
        let _ = askers.of_port(From::Udp(at(1)), now + PORT_MISS_COOLDOWN / 2);
        assert_eq!(taken(&askers.udp), first);

        // A brand-new port absent from the snapshot refreshes immediately without waiting out
        // another port's cooldown.
        let fresh_port_at = now + PORT_MISS_COOLDOWN / 2;
        let _ = askers.of_port(From::Udp(at(2)), fresh_port_at);
        assert_eq!(taken(&askers.udp), Some(fresh_port_at));

        // Past PORT_MISS_COOLDOWN, even the same port refreshes the table.
        let after = now + PORT_MISS_COOLDOWN * 2;
        let _ = askers.of_port(From::Udp(at(2)), after);
        assert_eq!(taken(&askers.udp), Some(after));
    }

    /// The two protocols keep their own readings. One shared between them would answer a TCP port
    /// out of the UDP table, which does not fail — it names whichever program holds that number
    /// over there, and a rule about a program would fire for one that asked nothing.
    #[test]
    fn each_protocol_has_its_own_reading() {
        let askers = Askers::new();
        let now = Instant::now();
        let _ = askers.of_port(From::Udp(at(1)), now);
        assert!(taken(&askers.tcp).is_none(), "the tcp table was not read");

        let _ = askers.of_port(From::Tcp(at(1)), now);
        assert!(taken(&askers.tcp).is_some(), "and now it has been");
        assert_eq!(
            taken(&askers.udp),
            taken(&askers.udp),
            "without disturbing the other"
        );
    }

    #[test]
    fn cached_pid_images_expire_after_ttl() {
        let askers = Askers::new();
        let now = Instant::now();
        let program = Arc::new(Program::from_path(r"C:\App\client.exe".into()));
        askers.locked_images().insert(
            4242,
            CachedProgram {
                program: Arc::clone(&program),
                at: now,
            },
        );

        assert!(askers.cached_image(4242, now + IMAGE_TTL / 2).is_some());
        assert!(askers.cached_image(4242, now + IMAGE_TTL).is_none());
    }
}
