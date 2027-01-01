//! Per-application flow routing and smart executable matching.
//!
//! When enabled in global L3 mode, outbound TCP/UDP packets arriving from Wintun are attributed to
//! their owning process on the first packet of a flow and cached by 5-tuple. Flows marked
//! [`FlowAction::Direct`] are handed to the userspace direct netstack (`direct.rs`), which dials
//! out bound to the physical interface's source address (bypassing Wintun via the Windows Strong
//! Host Model).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::dns::asker::Program;
use crate::dns::server::Resolver;

const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const FLOW_CACHE_MAX: usize = 8192;

const GENERIC_EXE_NAMES: &[&str] = &[
    "update.exe",
    "setup.exe",
    "install.exe",
    "installer.exe",
    "uninstall.exe",
    "launcher.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppRoutingMode {
    #[default]
    Exclude,
    Include,
}

impl AppRoutingMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "exclude" => Some(Self::Exclude),
            "include" => Some(Self::Include),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exclude => "exclude",
            Self::Include => "include",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppRoutingConfig {
    pub enabled: bool,
    pub mode: AppRoutingMode,
    pub programs: Vec<String>,
    pub supervisor_pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowAction {
    Tunnel,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Clone)]
struct FlowEntry {
    action: FlowAction,
    seen_at: Instant,
    #[allow(dead_code)]
    pid: Option<u32>,
    #[allow(dead_code)]
    program: Option<Arc<Program>>,
}

#[derive(Debug, Default, Clone)]
pub struct AppMatcher {
    exact_paths: HashSet<String>,
    exact_names: HashSet<String>,
    app_roots: Vec<String>,
}

impl AppMatcher {
    pub fn compile(programs: &[String]) -> Self {
        let mut exact_paths = HashSet::new();
        let mut exact_names = HashSet::new();
        let mut app_roots_set = HashSet::new();

        for raw in programs {
            let norm = normalise_path(raw);
            if norm.is_empty() {
                continue;
            }
            if norm.contains('\\') {
                exact_paths.insert(norm.clone());
                if let Some(name) = norm.rsplit('\\').next()
                    && is_matchable_exe_name(name)
                {
                    exact_names.insert(name.to_owned());
                }
                for root in derive_app_roots(&norm) {
                    app_roots_set.insert(root);
                }
            } else if is_matchable_exe_name(&norm) {
                exact_names.insert(norm);
            }
        }

        let mut app_roots: Vec<String> = app_roots_set.into_iter().collect();
        app_roots.sort();
        Self {
            exact_paths,
            exact_names,
            app_roots,
        }
    }

    pub fn matches(&self, program: &Program) -> bool {
        let path = normalise_path(&program.path);
        let name = program.name.to_ascii_lowercase();
        if self.exact_paths.contains(&path) {
            return true;
        }
        if is_matchable_exe_name(&name) && self.exact_names.contains(&name) {
            return true;
        }
        self.app_roots.iter().any(|root| path.starts_with(root))
    }
}

fn normalise_path(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('/', "\\")
}

fn is_matchable_exe_name(name: &str) -> bool {
    name.ends_with(".exe") && !GENERIC_EXE_NAMES.contains(&name)
}

fn derive_app_roots(path: &str) -> Vec<String> {
    let mut roots = Vec::new();
    let Some((dir, file)) = path.rsplit_once('\\') else {
        return roots;
    };

    // Squirrel/Electron layout: ...\AppData\Local\<app>\app-1.2.3\foo.exe
    // or ...\AppData\Local\<app>\update.exe -> match ...\<app>\
    if let Some(idx) = path.find("\\app-") {
        let candidate = &path[..idx];
        if is_safe_app_root(candidate) {
            roots.push(format!("{candidate}\\"));
        }
        return roots;
    }
    if file == "update.exe" && dir.contains("\\appdata\\local\\") {
        if is_safe_app_root(dir) {
            roots.push(format!("{dir}\\"));
        }
        return roots;
    }

    // Any other non-generic application directory (depth >= 3).
    if is_safe_app_root(dir) {
        roots.push(format!("{dir}\\"));
    }
    roots
}

fn is_safe_app_root(dir: &str) -> bool {
    let trimmed = dir.trim_end_matches('\\');
    let parts: Vec<&str> = trimmed.split('\\').filter(|p| !p.is_empty()).collect();
    // Require at least e.g. `c:\apps\mytool` (3 segments).
    if parts.len() < 3 {
        return false;
    }

    // Strip optional drive prefix like `c:` for path comparisons.
    let rel = if parts[0].len() == 2 && parts[0].as_bytes()[1] == b':' {
        &parts[1..]
    } else {
        &parts[..]
    };
    if rel.is_empty() {
        return false;
    }

    // Reject Windows, Program Files, Program Files (x86) roots.
    if matches!(rel[0], "windows" | "program files" | "program files (x86)") && rel.len() == 1 {
        return false;
    }
    if rel[0] == "windows" {
        return false;
    }

    // Reject shared user directories.
    if rel[0] == "users" {
        match rel.len() {
            1 | 2 => return false, // \users or \users\<user>
            3 if matches!(rel[2], "desktop" | "downloads" | "documents") => return false,
            4 if rel[2] == "appdata" && matches!(rel[3], "local" | "roaming") => return false,
            5 if rel[2] == "appdata" && rel[3] == "local" && rel[4] == "temp" => return false,
            _ => {}
        }
    }

    // Also guard against relative paths without a drive root pointing at generic folders.
    if rel.len() == 1 && matches!(rel[0], "desktop" | "downloads" | "documents" | "temp") {
        return false;
    }

    true
}

#[derive(Debug, Default)]
struct FlowRouterState {
    config: AppRoutingConfig,
    matcher: AppMatcher,
    cache: HashMap<FlowKey, FlowEntry>,
}

/// Thread-safe per-flow application router with hot-reload notification.
pub struct FlowRouter {
    enabled: AtomicBool,
    state: Mutex<FlowRouterState>,
    generation: watch::Sender<u64>,
}

impl Default for FlowRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowRouter {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            state: Mutex::new(FlowRouterState::default()),
            generation: watch::Sender::new(0),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn config(&self) -> AppRoutingConfig {
        self.locked().config.clone()
    }

    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    pub fn set_config(&self, config: AppRoutingConfig) {
        let matcher = AppMatcher::compile(&config.programs);
        let enabled = config.enabled;
        {
            let mut state = self.locked();
            state.config = config;
            state.matcher = matcher;
            state.cache.clear();
        }
        self.enabled.store(enabled, Ordering::Release);
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Evaluate the routing decision and owning program for a single outbound IP packet.
    pub fn classify_packet(
        &self,
        pkt: &[u8],
        server_priority: bool,
        resolver: &Resolver,
        now: Instant,
    ) -> (FlowAction, Option<Arc<Program>>) {
        if !self.enabled.load(Ordering::Acquire) {
            return (FlowAction::Tunnel, None);
        }
        if server_priority {
            return (FlowAction::Tunnel, None);
        }
        let Some((key, is_ipv6)) = parse_flow_key(pkt) else {
            return (FlowAction::Tunnel, None);
        };
        if key.proto != 6 && key.proto != 17 {
            return (FlowAction::Tunnel, None);
        }

        // Fast cache lookup under the lock; never call OS port-table APIs while holding it.
        let (cfg, matcher, gen_before) = {
            let mut state = self.locked();
            if let Some(entry) = state.cache.get_mut(&key) {
                entry.seen_at = now;
                return (entry.action, entry.program.clone());
            }
            (
                state.config.clone(),
                state.matcher.clone(),
                *self.generation.borrow(),
            )
        };

        let owner = resolver.identify_local_owner(key.proto == 6, is_ipv6, key.src_port, now);
        let dyn_excluded = owner
            .as_ref()
            .is_some_and(|(_, prog)| resolver.is_dynamically_excluded(&prog.path, now));
        let action = decide_action(
            key.dst_ip,
            owner.as_ref().map(|(pid, prog)| (*pid, prog.as_ref())),
            &cfg,
            &matcher,
            dyn_excluded,
        );

        let program_out = owner.as_ref().map(|(_, prog)| Arc::clone(prog));
        // Cache attributed flows; leave unknown owners uncached so a subsequent packet can retry
        // once `asker.rs`'s per-port miss cooldown expires.
        if let Some((pid, program)) = owner {
            let mut state = self.locked();
            if *self.generation.borrow() == gen_before {
                if state.cache.len() > FLOW_CACHE_MAX {
                    state
                        .cache
                        .retain(|_, entry| now.saturating_duration_since(entry.seen_at) <= FLOW_IDLE_TIMEOUT);
                }
                state.cache.insert(
                    key,
                    FlowEntry {
                        action,
                        seen_at: now,
                        pid: Some(pid),
                        program: Some(program),
                    },
                );
            }
        }
        (action, program_out)
    }

    /// Returns `true` when an active direct socket owned by `program` now belongs in the tunnel
    /// after an app-routing hot-reload.
    pub fn should_program_be_tunnel(
        &self,
        program: Option<&Program>,
        is_dynamically_excluded: bool,
    ) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return true;
        }
        let state = self.locked();
        let owner = program.map(|p| (0u32, p));
        // Use a neutral non-CF address so 1.1.1.1 special-case doesn't falsely abort sockets.
        let neutral_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        decide_action(neutral_ip, owner, &state.config, &state.matcher, is_dynamically_excluded)
            == FlowAction::Tunnel
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, FlowRouterState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub fn decide_action(
    dst_ip: IpAddr,
    owner: Option<(u32, &Program)>,
    cfg: &AppRoutingConfig,
    matcher: &AppMatcher,
    dynamically_excluded: bool,
) -> FlowAction {
    if !cfg.enabled {
        return FlowAction::Tunnel;
    }
    match owner {
        Some((pid, program)) => {
            if pid == std::process::id() {
                return FlowAction::Tunnel;
            }
            if cfg.supervisor_pid == Some(pid) && is_cloudflare_dns(dst_ip) {
                return FlowAction::Tunnel;
            }
            if dynamically_excluded {
                return FlowAction::Direct;
            }
            let matched = matcher.matches(program);
            match cfg.mode {
                AppRoutingMode::Exclude => {
                    if matched {
                        FlowAction::Direct
                    } else {
                        FlowAction::Tunnel
                    }
                }
                AppRoutingMode::Include => {
                    if matched {
                        FlowAction::Tunnel
                    } else {
                        FlowAction::Direct
                    }
                }
            }
        }
        None => match cfg.mode {
            AppRoutingMode::Exclude => FlowAction::Tunnel,
            AppRoutingMode::Include => {
                if is_cloudflare_dns(dst_ip) {
                    FlowAction::Tunnel
                } else {
                    FlowAction::Direct
                }
            }
        },
    }
}

fn is_cloudflare_dns(ip: IpAddr) -> bool {
    matches!(
        ip,
        IpAddr::V4(v4) if v4 == Ipv4Addr::new(1, 1, 1, 1) || v4 == Ipv4Addr::new(1, 0, 0, 1)
    )
}

/// Extract `(FlowKey, is_ipv6)` from a raw IPv4 or IPv6 packet.
pub fn parse_flow_key(pkt: &[u8]) -> Option<(FlowKey, bool)> {
    let version = pkt.first()? >> 4;
    match version {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto = pkt[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let l4 = &pkt[ihl..];
            let (src_port, dst_port) = parse_ports(proto, l4)?;
            Some((
                FlowKey {
                    proto,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                },
                false,
            ))
        }
        6 if pkt.len() >= 40 => {
            let proto = pkt[6];
            let src_octets: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_octets: [u8; 16] = pkt[24..40].try_into().ok()?;
            let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));
            let l4 = &pkt[40..];
            let (src_port, dst_port) = parse_ports(proto, l4)?;
            Some((
                FlowKey {
                    proto,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                },
                true,
            ))
        }
        _ => None,
    }
}

fn parse_ports(proto: u8, l4: &[u8]) -> Option<(u16, u16)> {
    match proto {
        6 if l4.len() >= 20 => Some((
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
        )),
        17 if l4.len() >= 8 => Some((
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
        )),
        _ => Some((0, 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prog(path: &str) -> Program {
        let norm = normalise_path(path);
        let name = norm.rsplit('\\').next().unwrap_or(&norm).to_owned();
        Program { path: norm, name }
    }

    #[test]
    fn matcher_handles_squirrel_discord_and_update_exe() {
        let m = AppMatcher::compile(&[
            r"C:\Users\User\AppData\Local\Discord\app-1.0.9163\Discord.exe".into(),
        ]);
        assert!(m.matches(&prog(
            r"C:\Users\User\AppData\Local\Discord\app-1.0.9163\Discord.exe"
        )));
        assert!(m.matches(&prog(
            r"C:\Users\User\AppData\Local\Discord\app-1.0.9164\Discord.exe"
        )));
        assert!(m.matches(&prog(
            r"C:\Users\User\AppData\Local\Discord\Update.exe"
        )));
        assert!(m.matches(&prog(
            r"C:\Users\User\AppData\Local\Discord\app-1.0.9164\helper.exe"
        )));
        assert!(!m.matches(&prog(
            r"C:\Users\User\AppData\Local\OtherApp\Update.exe"
        )));

        let m_upd = AppMatcher::compile(&[r"C:\Users\User\AppData\Local\Slack\Update.exe".into()]);
        assert!(m_upd.matches(&prog(
            r"C:\Users\User\AppData\Local\Slack\app-4.38.0\slack.exe"
        )));
        // Generic name Update.exe must NOT match unrelated apps.
        assert!(!m_upd.matches(&prog(
            r"C:\Users\User\AppData\Local\Discord\Update.exe"
        )));
    }

    #[test]
    fn matcher_matches_nested_helpers_without_crossing_sibling_apps() {
        let m = AppMatcher::compile(&[r"C:\Program Files\ExampleVendor\ExampleApp\app.exe".into()]);
        assert!(m.matches(&prog(r"C:\Program Files\ExampleVendor\ExampleApp\app.exe")));
        assert!(m.matches(&prog(
            r"C:\Program Files\ExampleVendor\ExampleApp\bin\helper.exe"
        )));
        assert!(!m.matches(&prog(
            r"C:\Program Files\ExampleVendor\OtherApp\other.exe"
        )));
    }

    #[test]
    fn matcher_does_not_expand_generic_downloads_or_windows_dirs() {
        let m = AppMatcher::compile(&[
            r"C:\Users\User\Downloads\mytool.exe".into(),
            r"C:\Windows\System32\curl.exe".into(),
            r"C:\Users\User\Desktop\launcher.exe".into(),
        ]);
        assert!(m.matches(&prog(r"C:\Users\User\Downloads\mytool.exe")));
        assert!(!m.matches(&prog(r"C:\Users\User\Downloads\other_app.exe")));
        assert!(m.matches(&prog(r"C:\Windows\System32\curl.exe")));
        assert!(!m.matches(&prog(r"C:\Windows\System32\svchost.exe")));
        assert!(m.matches(&prog(r"C:\Users\User\Desktop\launcher.exe")));
        assert!(!m.matches(&prog(r"C:\Users\User\Desktop\unrelated.exe")));
        assert!(!m.matches(&prog(r"C:\Games\launcher.exe")));
    }

    #[test]
    fn matcher_expands_normal_app_dir_helpers() {
        let m = AppMatcher::compile(&[r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()]);
        assert!(m.matches(&prog(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        )));
        assert!(m.matches(&prog(
            r"C:\Program Files\Google\Chrome\Application\120.0\elevation_service.exe"
        )));
        assert!(!m.matches(&prog(
            r"C:\Program Files\Mozilla Firefox\firefox.exe"
        )));
    }

    #[test]
    fn decide_action_exclude_and_include_modes() {
        let chrome = prog(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
        let discord = prog(r"C:\Users\User\AppData\Local\Discord\app-1.0\Discord.exe");
        let cf_dns = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let web_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let self_pid = std::process::id();
        let sup_pid = 999_991;

        let exclude_cfg = AppRoutingConfig {
            enabled: true,
            mode: AppRoutingMode::Exclude,
            programs: vec![chrome.path.clone()],
            supervisor_pid: Some(sup_pid),
        };
        let exclude_matcher = AppMatcher::compile(&exclude_cfg.programs);

        // Excluded browser goes Direct even for 1.1.1.1 DoH.
        assert_eq!(
            decide_action(cf_dns, Some((100, &chrome)), &exclude_cfg, &exclude_matcher, false),
            FlowAction::Direct
        );
        // Non-excluded app goes Tunnel.
        assert_eq!(
            decide_action(web_ip, Some((200, &discord)), &exclude_cfg, &exclude_matcher, false),
            FlowAction::Tunnel
        );
        // masqr's own DoH always goes Tunnel.
        assert_eq!(
            decide_action(cf_dns, Some((self_pid, &chrome)), &exclude_cfg, &exclude_matcher, false),
            FlowAction::Tunnel
        );
        // Supervisor probe to 1.1.1.1 always goes Tunnel.
        assert_eq!(
            decide_action(cf_dns, Some((sup_pid, &chrome)), &exclude_cfg, &exclude_matcher, false),
            FlowAction::Tunnel
        );
        // Supervisor traffic to normal IP follows normal rule.
        assert_eq!(
            decide_action(web_ip, Some((sup_pid, &chrome)), &exclude_cfg, &exclude_matcher, false),
            FlowAction::Direct
        );
        // Dynamically excluded (e.g. torrent) goes Direct.
        assert_eq!(
            decide_action(web_ip, Some((200, &discord)), &exclude_cfg, &exclude_matcher, true),
            FlowAction::Direct
        );
        // Unknown owner in Exclude mode goes Tunnel.
        assert_eq!(
            decide_action(web_ip, None, &exclude_cfg, &exclude_matcher, false),
            FlowAction::Tunnel
        );

        let include_cfg = AppRoutingConfig {
            enabled: true,
            mode: AppRoutingMode::Include,
            programs: vec![discord.path.clone()],
            supervisor_pid: Some(sup_pid),
        };
        let include_matcher = AppMatcher::compile(&include_cfg.programs);

        assert_eq!(
            decide_action(web_ip, Some((200, &discord)), &include_cfg, &include_matcher, false),
            FlowAction::Tunnel
        );
        assert_eq!(
            decide_action(web_ip, Some((100, &chrome)), &include_cfg, &include_matcher, false),
            FlowAction::Direct
        );
        // Unknown owner in Include mode goes Direct except 1.1.1.1/1.0.0.1 probe.
        assert_eq!(
            decide_action(web_ip, None, &include_cfg, &include_matcher, false),
            FlowAction::Direct
        );
        assert_eq!(
            decide_action(cf_dns, None, &include_cfg, &include_matcher, false),
            FlowAction::Tunnel
        );
    }

    #[test]
    fn flow_router_hot_reload_bumps_generation_and_clears_cache() {
        let router = FlowRouter::new();
        assert!(!router.is_enabled());
        let mut rx = router.subscribe_generation();
        let chrome = prog(r"C:\Program Files\Google\Chrome\Application\chrome.exe");

        router.set_config(AppRoutingConfig {
            enabled: true,
            mode: AppRoutingMode::Exclude,
            programs: vec![chrome.path.clone()],
            supervisor_pid: None,
        });
        assert!(router.is_enabled());
        assert_eq!(*rx.borrow_and_update(), 1);
        assert!(!router.should_program_be_tunnel(Some(&chrome), false));

        // Remove chrome from exclusions -> should now be tunnel.
        router.set_config(AppRoutingConfig {
            enabled: true,
            mode: AppRoutingMode::Exclude,
            programs: vec![],
            supervisor_pid: None,
        });
        assert_eq!(*rx.borrow_and_update(), 2);
        assert!(router.should_program_be_tunnel(Some(&chrome), false));
    }

    #[test]
    fn flow_router_server_priority_always_tunnels() {
        let router = FlowRouter::new();
        router.set_config(AppRoutingConfig {
            enabled: true,
            mode: AppRoutingMode::Include,
            programs: vec![],
            supervisor_pid: None,
        });
        let resolver = Resolver::new(
            Arc::new(crate::dns::lease::Leases::new()),
            Arc::new(NoopSink),
            None,
        );
        let pkt = vec![0x45u8; 40]; // minimal IPv4 header
        let (action, prog) = router.classify_packet(&pkt, true, &resolver, Instant::now());
        assert_eq!(action, FlowAction::Tunnel);
        assert!(prog.is_none());
    }

    struct NoopSink;
    impl crate::dns::server::RouteSink for NoopSink {
        fn routes_changed(&self) -> usize {
            0
        }
        fn line_source(&self, _destination: IpAddr) -> Option<IpAddr> {
            None
        }
    }
}
