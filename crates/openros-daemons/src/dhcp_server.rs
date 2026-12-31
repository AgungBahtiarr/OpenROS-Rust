//! RFC 2131 pure-Rust async DHCPv4 server for OpenROS-Rust (`/ip dhcp-server`).
//!
//! Replaces external `dnsmasq` with a zero-unsafe, hot-reloadable DHCPv4 server supporting:
//! - `DHCPDISCOVER` -> `DHCPOFFER`, `DHCPREQUEST` -> `DHCPACK`/`DHCPNAK`, `DHCPRELEASE`, `DHCPINFORM`
//! - Multiple IP pool ranges (`/ip pool`) and static MAC reservations (`/ip dhcp-server lease`)
//! - Dynamic lease tracking with expiry and live state snapshot
//! - Standard options: Subnet Mask (1), Router (3), DNS Servers (6), Domain Name (15),
//!   Lease Time (51), Message Type (53), Server Identifier (54).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const DHCPDISCOVER: u8 = 1;
pub const DHCPOFFER: u8 = 2;
pub const DHCPREQUEST: u8 = 3;
pub const DHCPDECLINE: u8 = 4;
pub const DHCPACK: u8 = 5;
pub const DHCPNAK: u8 = 6;
pub const DHCPRELEASE: u8 = 7;
pub const DHCPINFORM: u8 = 8;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_DOMAIN: u8 = 15;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_RELAY_INFO: u8 = 82;
const OPT_END: u8 = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpRelayConfig {
    pub name: String,
    pub interface: String,
    pub dhcp_servers: Vec<Ipv4Addr>,
    pub local_address: Ipv4Addr,
    pub local_address_as_src: bool,
    pub delay_threshold_secs: u16,
    pub add_relay_info: bool,
    pub relay_info_remote_id: String,
    pub vrf: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpRelayCounters {
    pub requests: u64,
    pub responses: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpServerConfig {
    pub name: String,
    pub interface: String,
    pub server_id: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub lease_secs: u32,
    pub ranges: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub static_leases: BTreeMap<[u8; 6], Ipv4Addr>,
}

#[derive(Debug, Clone)]
pub struct ActiveLease {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub server: String,
    pub hostname: String,
    pub expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct DhcpServerState {
    pub configs: Vec<DhcpServerConfig>,
    pub leases: BTreeMap<[u8; 6], ActiveLease>,
    pub relays: Vec<DhcpRelayConfig>,
    pub relay_counters: BTreeMap<String, DhcpRelayCounters>,
}

/// Parse RouterOS duration strings like `"10m"`, `"1h"`, `"1d"`, `"00:10:00"`, or seconds `"600"`.
pub fn parse_lease_time_secs(raw: &str) -> u32 {
    let s = raw.trim();
    if let Ok(n) = s.parse::<u32>() {
        return n.max(60);
    }
    if let Some(d) = s.strip_suffix('d').and_then(|v| v.parse::<u32>().ok()) {
        return d.saturating_mul(86_400).max(60);
    }
    if let Some(h) = s.strip_suffix('h').and_then(|v| v.parse::<u32>().ok()) {
        return h.saturating_mul(3600).max(60);
    }
    if let Some(m) = s.strip_suffix('m').and_then(|v| v.parse::<u32>().ok()) {
        return m.saturating_mul(60).max(60);
    }
    if let Some(sec) = s.strip_suffix('s').and_then(|v| v.parse::<u32>().ok()) {
        return sec.max(60);
    }
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() == 3
        && let (Ok(h), Ok(m), Ok(sec)) = (
            parts[0].parse::<u32>(),
            parts[1].parse::<u32>(),
            parts[2].parse::<u32>(),
        )
    {
        return (h * 3600 + m * 60 + sec).max(60);
    }
    600
}

pub fn parse_mac(raw: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if prefix >= 32 {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from(!0u32 << (32 - prefix))
    }
}

#[derive(Debug, Clone)]
pub struct DhcpPacket {
    pub op: u8,
    pub xid: [u8; 4],
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: u8,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub hostname: String,
}

pub fn parse_packet(pkt: &[u8]) -> Option<DhcpPacket> {
    if pkt.len() < 240 {
        return None;
    }
    if pkt[0] != 1 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    if pkt[236..240] != MAGIC_COOKIE {
        return None;
    }
    let mut xid = [0u8; 4];
    xid.copy_from_slice(&pkt[4..8]);
    let flags = u16::from_be_bytes([pkt[10], pkt[11]]);
    let ciaddr = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let giaddr = Ipv4Addr::new(pkt[24], pkt[25], pkt[26], pkt[27]);
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&pkt[28..34]);

    let mut msg_type = 0u8;
    let mut requested_ip = None;
    let mut server_id = None;
    let mut hostname = String::new();

    let mut pos = 240usize;
    while pos < pkt.len() {
        let code = pkt[pos];
        pos += 1;
        if code == 0 {
            continue;
        }
        if code == OPT_END {
            break;
        }
        if pos >= pkt.len() {
            break;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if pos + len > pkt.len() {
            break;
        }
        let val = &pkt[pos..pos + len];
        pos += len;
        match code {
            OPT_MSG_TYPE if len == 1 => msg_type = val[0],
            OPT_REQUESTED_IP if len == 4 => {
                requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_SERVER_ID if len == 4 => {
                server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_HOSTNAME => {
                hostname = String::from_utf8_lossy(val).trim().to_string();
            }
            _ => {}
        }
    }

    if msg_type == 0 {
        return None;
    }
    Some(DhcpPacket {
        op: pkt[0],
        xid,
        flags,
        ciaddr,
        giaddr,
        chaddr,
        msg_type,
        requested_ip,
        server_id,
        hostname,
    })
}

fn build_reply(
    req: &DhcpPacket,
    msg_type: u8,
    yiaddr: Ipv4Addr,
    cfg: &DhcpServerConfig,
) -> Vec<u8> {
    let mut out = vec![0u8; 240];
    out[0] = 2; // BOOTREPLY
    out[1] = 1; // Ethernet
    out[2] = 6; // MAC length
    out[4..8].copy_from_slice(&req.xid);
    out[10..12].copy_from_slice(&req.flags.to_be_bytes());
    out[12..16].copy_from_slice(&req.ciaddr.octets());
    out[16..20].copy_from_slice(&yiaddr.octets());
    out[20..24].copy_from_slice(&cfg.server_id.octets());
    out[24..28].copy_from_slice(&req.giaddr.octets());
    out[28..34].copy_from_slice(&req.chaddr);
    out[236..240].copy_from_slice(&MAGIC_COOKIE);

    // Option 53: DHCP Message Type
    out.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
    // Option 54: Server Identifier
    out.extend_from_slice(&[OPT_SERVER_ID, 4]);
    out.extend_from_slice(&cfg.server_id.octets());

    if msg_type != DHCPNAK {
        if msg_type != DHCPINFORM {
            out.extend_from_slice(&[OPT_LEASE_TIME, 4]);
            out.extend_from_slice(&cfg.lease_secs.to_be_bytes());
        }
        out.extend_from_slice(&[OPT_SUBNET_MASK, 4]);
        out.extend_from_slice(&cfg.subnet_mask.octets());

        if let Some(router) = cfg.router {
            out.extend_from_slice(&[OPT_ROUTER, 4]);
            out.extend_from_slice(&router.octets());
        }
        if !cfg.dns_servers.is_empty() {
            let count = cfg.dns_servers.len().min(4);
            out.push(OPT_DNS);
            out.push((count * 4) as u8);
            for dns in &cfg.dns_servers[..count] {
                out.extend_from_slice(&dns.octets());
            }
        }
        if let Some(domain) = &cfg.domain
            && !domain.is_empty()
            && domain.len() <= 253
        {
            out.push(OPT_DOMAIN);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.push(OPT_END);
    if out.len() < 300 {
        out.resize(300, 0);
    }
    out
}

impl DhcpServerState {
    pub fn reconfigure(&mut self, configs: Vec<DhcpServerConfig>) {
        self.configs = configs;
    }

    pub fn reconfigure_relays(&mut self, relays: Vec<DhcpRelayConfig>) {
        let names: std::collections::BTreeSet<String> =
            relays.iter().map(|r| r.name.clone()).collect();
        self.relay_counters.retain(|k, _| names.contains(k));
        for r in &relays {
            self.relay_counters.entry(r.name.clone()).or_default();
        }
        self.relays = relays;
    }

    pub fn reset_relay_counters(&mut self, name: Option<&str>) {
        if let Some(target) = name {
            if let Some(c) = self.relay_counters.get_mut(target) {
                c.requests = 0;
                c.responses = 0;
            }
        } else {
            for c in self.relay_counters.values_mut() {
                c.requests = 0;
                c.responses = 0;
            }
        }
    }

    /// Persist live DHCP Relay counters (`name\trequests\tresponses`) for WinBox & WebFig.
    pub fn write_relay_counters_tsv(&self, path: &std::path::Path) {
        let mut out = String::new();
        for (name, c) in &self.relay_counters {
            out.push_str(&format!("{name}\t{}\t{}\n", c.requests, c.responses));
        }
        let _ = std::fs::write(path, out);
    }

    /// Process a DHCPv4 packet for RFC 2131 / RFC 3046 (Option 82) Relay forwarding.
    /// Returns a list of `(destination_addr, optional_source_ip, packet_bytes)` to transmit.
    pub fn handle_relay_packet(
        &mut self,
        raw: &[u8],
        peer: SocketAddr,
    ) -> Vec<(SocketAddr, Option<Ipv4Addr>, Vec<u8>)> {
        if self.relays.is_empty() || raw.len() < 240 || raw[236..240] != MAGIC_COOKIE {
            return Vec::new();
        }
        let op = raw[0];
        let mut out_pkts = Vec::new();

        if op == 1 {
            // BOOTREQUEST (Client -> Upstream DHCP Server)
            let hops = raw[3];
            if hops >= 16 {
                return Vec::new();
            }
            let secs = u16::from_be_bytes([raw[8], raw[9]]);
            let giaddr = Ipv4Addr::new(raw[24], raw[25], raw[26], raw[27]);

            // Match relay by existing giaddr if non-zero, otherwise by peer IP subnet or first active relay
            let matching_idx: Vec<usize> = if !giaddr.is_unspecified() {
                self.relays
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.local_address == giaddr)
                    .map(|(i, _)| i)
                    .collect()
            } else if let SocketAddr::V4(v4) = peer
                && !v4.ip().is_unspecified()
            {
                let by_ip: Vec<usize> = self
                    .relays
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        let a = r.local_address.octets();
                        let b = v4.ip().octets();
                        a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
                    })
                    .map(|(i, _)| i)
                    .collect();
                if by_ip.is_empty() {
                    (0..self.relays.len()).collect()
                } else {
                    by_ip
                }
            } else {
                (0..self.relays.len()).collect()
            };

            for idx in matching_idx {
                let relay = self.relays[idx].clone();
                if relay.dhcp_servers.is_empty() || secs < relay.delay_threshold_secs {
                    continue;
                }
                let mut fwd = raw.to_vec();
                fwd[3] = hops.saturating_add(1);
                if giaddr.is_unspecified() && !relay.local_address.is_unspecified() {
                    fwd[24..28].copy_from_slice(&relay.local_address.octets());
                }
                if relay.add_relay_info {
                    inject_option_82(
                        &mut fwd,
                        relay.interface.as_bytes(),
                        relay.relay_info_remote_id.as_bytes(),
                    );
                }
                let src_ip = if relay.local_address_as_src && !relay.local_address.is_unspecified()
                {
                    Some(relay.local_address)
                } else {
                    None
                };
                self.relay_counters
                    .entry(relay.name.clone())
                    .or_default()
                    .requests += 1;
                for srv in &relay.dhcp_servers {
                    out_pkts.push((
                        SocketAddr::V4(SocketAddrV4::new(*srv, 67)),
                        src_ip,
                        fwd.clone(),
                    ));
                }
            }
        } else if op == 2 {
            // BOOTREPLY (Upstream DHCP Server -> Client)
            let giaddr = Ipv4Addr::new(raw[24], raw[25], raw[26], raw[27]);
            let relay = self
                .relays
                .iter()
                .find(|r| !giaddr.is_unspecified() && r.local_address == giaddr)
                .or_else(|| (self.relays.len() == 1).then(|| &self.relays[0]))
                .cloned();
            if let Some(r) = relay {
                let cleaned = strip_option_82(raw);
                self.relay_counters
                    .entry(r.name.clone())
                    .or_default()
                    .responses += 1;
                let flags = u16::from_be_bytes([cleaned[10], cleaned[11]]);
                let ciaddr = Ipv4Addr::new(cleaned[12], cleaned[13], cleaned[14], cleaned[15]);
                let dst = if (flags & 0x8000) == 0 && !ciaddr.is_unspecified() {
                    SocketAddr::V4(SocketAddrV4::new(ciaddr, 68))
                } else {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
                };
                out_pkts.push((dst, None, cleaned));
            }
        }

        out_pkts
    }

    pub fn active_leases(&self, now: Instant) -> Vec<ActiveLease> {
        self.leases
            .values()
            .filter(|l| l.expires_at > now)
            .cloned()
            .collect()
    }

    fn prune_expired(&mut self, now: Instant) {
        self.leases.retain(|_, l| l.expires_at > now);
    }

    fn ip_in_config(cfg: &DhcpServerConfig, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        cfg.ranges
            .iter()
            .any(|(start, end)| v >= u32::from(*start) && v <= u32::from(*end))
    }

    fn select_config(&self, req: &DhcpPacket) -> Option<&DhcpServerConfig> {
        if let Some(sid) = req.server_id
            && let Some(c) = self.configs.iter().find(|c| c.server_id == sid)
        {
            return Some(c);
        }
        if let Some(rip) = req.requested_ip
            && let Some(c) = self.configs.iter().find(|c| {
                c.static_leases.get(&req.chaddr) == Some(&rip) || Self::ip_in_config(c, rip)
            })
        {
            return Some(c);
        }
        if let Some(c) = self
            .configs
            .iter()
            .find(|c| c.static_leases.contains_key(&req.chaddr))
        {
            return Some(c);
        }
        self.configs.first()
    }

    fn allocate_ip(
        &self,
        cfg: &DhcpServerConfig,
        mac: [u8; 6],
        preferred: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        // 1. Static reservation wins
        if let Some(&ip) = cfg.static_leases.get(&mac) {
            return Some(ip);
        }
        // 2. Existing active lease for this MAC if still in range
        if let Some(existing) = self.leases.get(&mac)
            && Self::ip_in_config(cfg, existing.ip)
        {
            return Some(existing.ip);
        }
        // Collect IPs already held by other MACs or reserved statically for other MACs
        let is_taken = |cand: Ipv4Addr| -> bool {
            self.leases.iter().any(|(m, l)| *m != mac && l.ip == cand)
                || cfg
                    .static_leases
                    .iter()
                    .any(|(m, ip)| *m != mac && *ip == cand)
        };
        // 3. Honor client's requested IP if inside pool and free
        if let Some(ip) = preferred
            && Self::ip_in_config(cfg, ip)
            && !is_taken(ip)
        {
            return Some(ip);
        }
        // 4. First available IP in configured pool ranges
        for (start, end) in &cfg.ranges {
            let s = u32::from(*start);
            let e = u32::from(*end);
            for raw in s..=e {
                let cand = Ipv4Addr::from(raw);
                if !is_taken(cand) {
                    return Some(cand);
                }
            }
        }
        None
    }

    /// Process a single incoming DHCPv4 packet and return an optional reply packet.
    pub fn handle_packet(&mut self, raw: &[u8], now: Instant) -> Option<Vec<u8>> {
        self.prune_expired(now);
        if self.configs.is_empty() {
            return None;
        }
        let req = parse_packet(raw)?;
        let cfg = self.select_config(&req)?.clone();

        match req.msg_type {
            DHCPDISCOVER => {
                let offered = self.allocate_ip(&cfg, req.chaddr, req.requested_ip)?;
                Some(build_reply(&req, DHCPOFFER, offered, &cfg))
            }
            DHCPREQUEST => {
                let desired = req
                    .requested_ip
                    .or_else(|| (!req.ciaddr.is_unspecified()).then_some(req.ciaddr));
                let assigned = match desired {
                    Some(ip) => {
                        let static_ok = cfg.static_leases.get(&req.chaddr) == Some(&ip);
                        let taken_by_other = self
                            .leases
                            .iter()
                            .any(|(m, l)| *m != req.chaddr && l.ip == ip);
                        if (static_ok || Self::ip_in_config(&cfg, ip)) && !taken_by_other {
                            Some(ip)
                        } else {
                            None
                        }
                    }
                    None => self.allocate_ip(&cfg, req.chaddr, None),
                };
                if let Some(ip) = assigned {
                    self.leases.insert(
                        req.chaddr,
                        ActiveLease {
                            ip,
                            mac: req.chaddr,
                            server: cfg.name.clone(),
                            hostname: req.hostname.clone(),
                            expires_at: now + Duration::from_secs(u64::from(cfg.lease_secs)),
                        },
                    );
                    Some(build_reply(&req, DHCPACK, ip, &cfg))
                } else {
                    Some(build_reply(&req, DHCPNAK, Ipv4Addr::UNSPECIFIED, &cfg))
                }
            }
            DHCPRELEASE => {
                self.leases.remove(&req.chaddr);
                None
            }
            DHCPINFORM => Some(build_reply(&req, DHCPACK, req.ciaddr, &cfg)),
            _ => None,
        }
    }

    /// Persist active dynamic leases to a lightweight TSV snapshot for WinBox & CLI inspection.
    pub fn write_leases_tsv(&self, path: &std::path::Path, now: Instant) {
        let mut out = String::new();
        for lease in self.active_leases(now) {
            let rem = lease.expires_at.saturating_duration_since(now).as_secs();
            let host = lease.hostname.replace(['\t', '\n', '\r'], " ");
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                lease.ip,
                format_mac(&lease.mac),
                lease.server,
                host,
                rem
            ));
        }
        let _ = std::fs::write(path, out);
    }
}

/// Run an async UDP DHCPv4 server on `bind_addr` (typically `0.0.0.0:67`).
pub async fn serve_udp(
    bind_addr: SocketAddr,
    state: Arc<Mutex<DhcpServerState>>,
    max_packets: Option<u32>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let _ = sock.set_broadcast(true);
    serve_udp_on_socket(sock, state, max_packets).await
}

/// Inject RFC 3046 Option 82 (Relay Agent Information: Sub-option 1 Circuit-ID, Sub-option 2 Remote-ID)
/// immediately before `OPT_END (255)` if Option 82 is not already present.
pub fn inject_option_82(pkt: &mut Vec<u8>, circuit_id: &[u8], remote_id: &[u8]) {
    if pkt.len() < 240 || pkt[236..240] != MAGIC_COOKIE {
        return;
    }
    // Locate OPT_END and ensure Option 82 is not duplicated
    let mut pos = 240usize;
    let mut end_pos = pkt.len();
    while pos < pkt.len() {
        let code = pkt[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == OPT_END {
            end_pos = pos;
            break;
        }
        if pos + 1 >= pkt.len() {
            break;
        }
        let len = pkt[pos + 1] as usize;
        if code == OPT_RELAY_INFO {
            return; // Already carries Option 82 from downstream relay
        }
        pos += 2 + len;
    }
    let mut subopts = Vec::new();
    if !circuit_id.is_empty() {
        let n = circuit_id.len().min(120);
        subopts.push(1u8); // Agent Circuit ID
        subopts.push(n as u8);
        subopts.extend_from_slice(&circuit_id[..n]);
    }
    if !remote_id.is_empty() {
        let n = remote_id.len().min(120);
        subopts.push(2u8); // Agent Remote ID
        subopts.push(n as u8);
        subopts.extend_from_slice(&remote_id[..n]);
    }
    if subopts.is_empty() || subopts.len() > 255 {
        return;
    }
    pkt.truncate(end_pos);
    pkt.push(OPT_RELAY_INFO);
    pkt.push(subopts.len() as u8);
    pkt.extend_from_slice(&subopts);
    pkt.push(OPT_END);
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
}

/// Strip RFC 3046 Option 82 (Relay Agent Information) from a `BOOTREPLY` before delivering to client.
pub fn strip_option_82(raw: &[u8]) -> Vec<u8> {
    if raw.len() < 240 || raw[236..240] != MAGIC_COOKIE {
        return raw.to_vec();
    }
    let mut out = raw[..240].to_vec();
    let mut pos = 240usize;
    while pos < raw.len() {
        let code = raw[pos];
        if code == 0 {
            out.push(0);
            pos += 1;
            continue;
        }
        if code == OPT_END {
            out.push(OPT_END);
            break;
        }
        if pos + 1 >= raw.len() {
            break;
        }
        let len = raw[pos + 1] as usize;
        let next = (pos + 2 + len).min(raw.len());
        if code != OPT_RELAY_INFO {
            out.extend_from_slice(&raw[pos..next]);
        }
        pos = next;
    }
    if out.last().copied() != Some(OPT_END) {
        out.push(OPT_END);
    }
    if out.len() < 300 {
        out.resize(300, 0);
    }
    out
}

/// Read live DHCP Relay counters (`name -> (requests, responses)`) from `/run/openros-dhcp-relay-counters.tsv`.
pub fn read_relay_counters_tsv(path: &std::path::Path) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    let Ok(txt) = std::fs::read_to_string(path) else {
        return out;
    };
    for line in txt.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 3
            && let (Ok(req), Ok(rep)) = (cols[1].parse::<u64>(), cols[2].parse::<u64>())
        {
            out.insert(cols[0].to_string(), (req, rep));
        }
    }
    out
}

pub async fn serve_udp_on_socket(
    sock: UdpSocket,
    state: Arc<Mutex<DhcpServerState>>,
    max_packets: Option<u32>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 1500];
    let mut handled = 0u32;
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let pkt = &buf[..n];
        let (reply, relay_pkts) = {
            let mut guard = state.lock().expect("dhcp server mutex poisoned");
            if std::path::Path::new("/run/openros-dhcp-relay-reset").exists() {
                let _ = std::fs::remove_file("/run/openros-dhcp-relay-reset");
                guard.reset_relay_counters(None);
            }
            let now = Instant::now();
            let is_bootreply = pkt.first().copied() == Some(2);
            let rep = if is_bootreply {
                None
            } else {
                guard.handle_packet(pkt, now)
            };
            let rel = if rep.is_none() {
                guard.handle_relay_packet(pkt, peer)
            } else {
                Vec::new()
            };
            if std::path::Path::new("/run").is_dir() {
                guard.write_leases_tsv(std::path::Path::new("/run/openros-dhcp-leases.tsv"), now);
                guard.write_relay_counters_tsv(std::path::Path::new(
                    "/run/openros-dhcp-relay-counters.tsv",
                ));
            }
            (rep, rel)
        };
        if let Some(resp) = reply {
            // For real DHCP clients with 0.0.0.0 source, broadcast to 255.255.255.255:68.
            // For unicast/loopback clients (and tests), reply directly to the sender socket.
            let target = match peer {
                SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
                }
                other => other,
            };
            let _ = sock.send_to(&resp, target).await;
            handled += 1;
            if let Some(limit) = max_packets
                && handled >= limit
            {
                break;
            }
        } else if !relay_pkts.is_empty() {
            for (dst, src_ip, payload) in relay_pkts {
                let mut sent = false;
                if let Some(sip) = src_ip
                    && let Ok(src_sock) = UdpSocket::bind(SocketAddrV4::new(sip, 0)).await
                {
                    let _ = src_sock.set_broadcast(true);
                    if src_sock.send_to(&payload, dst).await.is_ok() {
                        sent = true;
                    }
                }
                if !sent {
                    let _ = sock.send_to(&payload, dst).await;
                }
            }
            handled += 1;
            if let Some(limit) = max_packets
                && handled >= limit
            {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_packet(msg_type: u8, mac: [u8; 6], requested_ip: Option<Ipv4Addr>) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1;
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        pkt[28..34].copy_from_slice(&mac);
        pkt[236..240].copy_from_slice(&MAGIC_COOKIE);
        pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
        if let Some(ip) = requested_ip {
            pkt.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
            pkt.extend_from_slice(&ip.octets());
        }
        pkt.push(OPT_END);
        pkt
    }

    fn extract_reply_type_and_ip(pkt: &[u8]) -> (u8, Ipv4Addr) {
        let yiaddr = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let mut pos = 240;
        let mut msg_type = 0;
        while pos < pkt.len() && pkt[pos] != OPT_END {
            let code = pkt[pos];
            let len = pkt[pos + 1] as usize;
            if code == OPT_MSG_TYPE && len == 1 {
                msg_type = pkt[pos + 2];
            }
            pos += 2 + len;
        }
        (msg_type, yiaddr)
    }

    #[test]
    fn dhcp_dora_flow_and_static_reservation() {
        let mut state = DhcpServerState::default();
        let static_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut static_leases = BTreeMap::new();
        static_leases.insert(static_mac, Ipv4Addr::new(192, 168, 88, 55));

        state.reconfigure(vec![DhcpServerConfig {
            name: "lan".into(),
            interface: "ether2".into(),
            server_id: Ipv4Addr::new(192, 168, 88, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Some(Ipv4Addr::new(192, 168, 88, 1)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 88, 1)],
            domain: Some("lan.local".into()),
            lease_secs: 600,
            ranges: vec![(
                Ipv4Addr::new(192, 168, 88, 100),
                Ipv4Addr::new(192, 168, 88, 110),
            )],
            static_leases,
        }]);

        let now = Instant::now();
        let dyn_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let offer = state
            .handle_packet(&make_client_packet(DHCPDISCOVER, dyn_mac, None), now)
            .unwrap();
        let (t1, ip1) = extract_reply_type_and_ip(&offer);
        assert_eq!(t1, DHCPOFFER);
        assert_eq!(ip1, Ipv4Addr::new(192, 168, 88, 100));

        let ack = state
            .handle_packet(&make_client_packet(DHCPREQUEST, dyn_mac, Some(ip1)), now)
            .unwrap();
        let (t2, ip2) = extract_reply_type_and_ip(&ack);
        assert_eq!(t2, DHCPACK);
        assert_eq!(ip2, Ipv4Addr::new(192, 168, 88, 100));
        assert_eq!(state.active_leases(now).len(), 1);

        // Static MAC receives its reserved IP
        let static_offer = state
            .handle_packet(&make_client_packet(DHCPDISCOVER, static_mac, None), now)
            .unwrap();
        let (ts, ips) = extract_reply_type_and_ip(&static_offer);
        assert_eq!(ts, DHCPOFFER);
        assert_eq!(ips, Ipv4Addr::new(192, 168, 88, 55));

        // Release frees the dynamic lease
        assert!(
            state
                .handle_packet(&make_client_packet(DHCPRELEASE, dyn_mac, None), now)
                .is_none()
        );
        assert_eq!(state.active_leases(now).len(), 0);
    }

    #[test]
    fn dhcp_udp_server_replies_over_loopback() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();

            let mut st = DhcpServerState::default();
            st.reconfigure(vec![DhcpServerConfig {
                name: "test".into(),
                interface: "ether2".into(),
                server_id: Ipv4Addr::new(10, 0, 0, 1),
                subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
                router: Some(Ipv4Addr::new(10, 0, 0, 1)),
                dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
                domain: None,
                lease_secs: 300,
                ranges: vec![(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 60))],
                static_leases: BTreeMap::new(),
            }]);
            let shared = Arc::new(Mutex::new(st));
            let server = tokio::spawn(serve_udp_on_socket(sock, shared, Some(1)));

            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let discover = make_client_packet(DHCPDISCOVER, [0x02, 1, 2, 3, 4, 5], None);
            client.send_to(&discover, addr).await.unwrap();

            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            server.await.unwrap().unwrap();
            let (mtype, ip) = extract_reply_type_and_ip(&buf[..n]);
            assert_eq!(mtype, DHCPOFFER);
            assert_eq!(ip, Ipv4Addr::new(10, 0, 0, 50));
        });
    }

    #[test]
    fn dhcp_relay_forwards_request_with_opt82_and_strips_on_reply() {
        let mut st = DhcpServerState::default();
        st.reconfigure_relays(vec![DhcpRelayConfig {
            name: "relay1".into(),
            interface: "ether2".into(),
            dhcp_servers: vec![Ipv4Addr::new(10, 10, 0, 2), Ipv4Addr::new(10, 10, 0, 3)],
            local_address: Ipv4Addr::new(192, 168, 50, 1),
            local_address_as_src: true,
            delay_threshold_secs: 2,
            add_relay_info: true,
            relay_info_remote_id: "router-core-1".into(),
            vrf: "main".into(),
        }]);

        let mut discover =
            make_client_packet(DHCPDISCOVER, [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01], None);
        let peer: SocketAddr = "0.0.0.0:68".parse().unwrap();

        // 1. secs=0 < delay_threshold_secs=2 -> suppressed
        assert!(st.handle_relay_packet(&discover, peer).is_empty());

        // 2. secs=3 >= delay_threshold_secs=2 -> forwarded to both upstream DHCP servers with giaddr, hops=1, Option 82
        discover[8..10].copy_from_slice(&3u16.to_be_bytes());
        let fwds = st.handle_relay_packet(&discover, peer);
        assert_eq!(fwds.len(), 2);
        assert_eq!(fwds[0].0, "10.10.0.2:67".parse::<SocketAddr>().unwrap());
        assert_eq!(fwds[0].1, Some(Ipv4Addr::new(192, 168, 50, 1)));
        assert_eq!(fwds[1].0, "10.10.0.3:67".parse::<SocketAddr>().unwrap());
        let fwd_pkt = &fwds[0].2;
        assert_eq!(fwd_pkt[3], 1); // hops incremented
        assert_eq!(&fwd_pkt[24..28], &[192, 168, 50, 1]); // giaddr set
        assert!(fwd_pkt[240..].windows(6).any(|w| w == b"ether2")); // Option 82 Circuit-ID
        assert!(fwd_pkt[240..].windows(13).any(|w| w == b"router-core-1")); // Option 82 Remote-ID
        assert_eq!(st.relay_counters["relay1"].requests, 1);

        // 3. Upstream DHCP server sends BOOTREPLY with giaddr=192.168.50.1 and echoed Option 82 -> stripped & broadcast to :68
        let mut reply = fwd_pkt.clone();
        reply[0] = 2; // BOOTREPLY
        let reps = st.handle_relay_packet(&reply, "10.10.0.2:67".parse().unwrap());
        assert_eq!(reps.len(), 1);
        assert_eq!(
            reps[0].0,
            "255.255.255.255:68".parse::<SocketAddr>().unwrap()
        );
        assert!(!reps[0].2[240..].windows(13).any(|w| w == b"router-core-1"));
        assert_eq!(st.relay_counters["relay1"].responses, 1);

        // 4. Reset counters zeroes both
        st.reset_relay_counters(Some("relay1"));
        assert_eq!(st.relay_counters["relay1"].requests, 0);
        assert_eq!(st.relay_counters["relay1"].responses, 0);
    }
}
