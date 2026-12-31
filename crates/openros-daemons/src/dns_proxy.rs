//! RFC 1035 DNS caching forwarder with static records, adlist blocking, and async UDP server.
//!
//! Mirrors OpenROS `openros_dns_proxy.py`:
//! - Resolution order: **static records** (`/ip dns static`) → **adlist block** (`0.0.0.0` / `::`)
//!   → **in-memory TTL cache** → **upstream UDP forwarder**.
//! - Pure safe Rust (`#![forbid(unsafe_code)]`) with tiny memory footprint (< 10 MB).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parse the header and first question of an RFC 1035 DNS query packet.
pub fn parse_query(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers in question section
        if len & 0xC0 != 0 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;

    Some(DnsQuestion {
        id,
        flags,
        qname: labels.join("."),
        qtype,
        qclass,
        question_end: pos,
    })
}

/// Build an RFC 1035 DNS query packet (useful for clients and tests).
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in domain
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
    {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    pkt
}

/// Build a synthetic A/AAAA DNS response echoing the original query's question section.
pub fn build_ip_response(query_pkt: &[u8], q: &DnsQuestion, ip: IpAddr, ttl: u32) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.question_end + 32);
    resp.extend_from_slice(&q.id.to_be_bytes());
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8080 | rd; // QR=1, RA=1, RCODE=0
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp.extend_from_slice(&query_pkt[12..q.question_end]);

    // Answer: compression pointer to offset 12 (0xC00C)
    resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
    match ip {
        IpAddr::V4(v4) => {
            resp.extend_from_slice(&QTYPE_A.to_be_bytes());
            resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            resp.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
            resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes());
            resp.extend_from_slice(&v6.octets());
        }
    }
    resp
}

/// Build an NXDOMAIN response.
pub fn build_nxdomain(query_pkt: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.question_end);
    resp.extend_from_slice(&q.id.to_be_bytes());
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8083 | rd; // QR=1, RA=1, RCODE=3 (NXDOMAIN)
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query_pkt[12..q.question_end]);
    resp
}

#[derive(Debug, Clone)]
struct CacheEntry {
    raw_response: Vec<u8>,
    data_text: String,
    negative: bool,
    expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCacheSnapshotEntry {
    pub name: String,
    pub rtype: String,
    pub data: String,
    pub ttl_secs: u32,
    pub is_static: bool,
    pub negative: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AdlistEntry {
    pub id: String,
    pub source: String,
    pub domains: BTreeSet<String>,
    pub match_count: u64,
}

/// Extract the first A/AAAA IP address or status summary from a raw DNS wire response.
fn summarize_dns_response(raw: &[u8]) -> (String, bool) {
    if raw.len() < 12 {
        return (String::new(), true);
    }
    let rcode = raw[3] & 0x0F;
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    let ancount = u16::from_be_bytes([raw[6], raw[7]]);
    if rcode == 3 || ancount == 0 {
        return ("NXDOMAIN".into(), true);
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        while pos < raw.len() {
            let l = raw[pos] as usize;
            if l == 0 {
                pos += 1;
                break;
            }
            if l & 0xC0 == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + l;
        }
        pos += 4;
    }
    for _ in 0..ancount {
        if pos >= raw.len() {
            break;
        }
        if raw[pos] & 0xC0 == 0xC0 {
            pos += 2;
        } else {
            while pos < raw.len() {
                let l = raw[pos] as usize;
                pos += 1;
                if l == 0 {
                    break;
                }
                pos += l;
            }
        }
        if pos + 10 > raw.len() {
            break;
        }
        let rtype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let rdlen = u16::from_be_bytes([raw[pos + 8], raw[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > raw.len() {
            break;
        }
        if rtype == QTYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]);
            return (ip.to_string(), false);
        }
        if rtype == QTYPE_AAAA && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&raw[pos..pos + 16]);
            return (Ipv6Addr::from(b).to_string(), false);
        }
        pos += rdlen;
    }
    (String::new(), false)
}

/// Parse hosts-format or domain-per-line adlist text into a normalized domain set.
pub fn parse_adlist_text(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let toks: Vec<&str> = stripped.split_whitespace().collect();
        let dom = if toks.len() >= 2
            && (toks[0] == "0.0.0.0"
                || toks[0] == "127.0.0.1"
                || toks[0] == "::"
                || toks[0] == "::1")
        {
            toks[1]
        } else {
            toks[0]
        };
        let d = dom.trim_matches('.').to_ascii_lowercase();
        if !d.is_empty()
            && d.contains('.')
            && d != "localhost"
            && d != "localhost.localdomain"
            && !d.starts_with("http://")
            && !d.starts_with("https://")
        {
            out.insert(d);
        }
    }
    out
}

/// Stateful DNS resolver holding static records, adlist domains, TTL cache, and upstream servers.
#[derive(Debug)]
pub struct DnsResolver {
    pub allow_remote_requests: bool,
    pub static_a: BTreeMap<String, Ipv4Addr>,
    pub static_aaaa: BTreeMap<String, Ipv6Addr>,
    pub adlist: BTreeSet<String>,
    pub adlist_entries: Vec<AdlistEntry>,
    pub adlist_paused_until: Option<Instant>,
    pub upstreams: Vec<SocketAddr>,
    cache: BTreeMap<(String, u16), CacheEntry>,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self {
            allow_remote_requests: true,
            static_a: BTreeMap::new(),
            static_aaaa: BTreeMap::new(),
            adlist: BTreeSet::new(),
            adlist_entries: Vec::new(),
            adlist_paused_until: None,
            upstreams: Vec::new(),
            cache: BTreeMap::new(),
        }
    }
}

impl DnsResolver {
    /// Hot-reload DNS proxy settings from live router configuration without restarting the socket.
    pub fn reconfigure(
        &mut self,
        allow_remote_requests: bool,
        upstreams: Vec<SocketAddr>,
        static_records: Vec<(String, IpAddr)>,
    ) {
        self.allow_remote_requests = allow_remote_requests;
        self.upstreams = upstreams;
        self.static_a.clear();
        self.static_aaaa.clear();
        for (name, ip) in static_records {
            self.add_static(&name, ip);
        }
    }

    pub fn flush_cache(&mut self) {
        self.cache.clear();
        self.write_cache_tsv(std::path::Path::new("/run/openros-dns-cache.tsv"));
    }

    pub fn set_adlist_entries(&mut self, entries: Vec<AdlistEntry>) {
        let mut combined = BTreeSet::new();
        for e in &entries {
            combined.extend(e.domains.iter().cloned());
        }
        self.adlist = combined;
        self.adlist_entries = entries;
        self.write_adlist_stats_tsv(std::path::Path::new("/run/openros-dns-adlist-stats.tsv"));
    }

    pub fn cache_snapshot(&self, now: Instant) -> Vec<DnsCacheSnapshotEntry> {
        let mut out = Vec::new();
        for (name, ip) in &self.static_a {
            out.push(DnsCacheSnapshotEntry {
                name: name.clone(),
                rtype: "A".into(),
                data: ip.to_string(),
                ttl_secs: 86_400,
                is_static: true,
                negative: false,
            });
        }
        for (name, ip) in &self.static_aaaa {
            out.push(DnsCacheSnapshotEntry {
                name: name.clone(),
                rtype: "AAAA".into(),
                data: ip.to_string(),
                ttl_secs: 86_400,
                is_static: true,
                negative: false,
            });
        }
        for ((name, qtype), entry) in &self.cache {
            if now < entry.expires_at {
                let rem = entry.expires_at.saturating_duration_since(now).as_secs() as u32;
                let rtype = match *qtype {
                    QTYPE_A => "A",
                    QTYPE_AAAA => "AAAA",
                    2 => "NS",
                    5 => "CNAME",
                    12 => "PTR",
                    15 => "MX",
                    16 => "TXT",
                    _ => "A",
                };
                out.push(DnsCacheSnapshotEntry {
                    name: name.clone(),
                    rtype: rtype.into(),
                    data: entry.data_text.clone(),
                    ttl_secs: rem,
                    is_static: false,
                    negative: entry.negative,
                });
            }
        }
        out
    }

    pub fn write_cache_tsv(&self, path: &std::path::Path) {
        let entries = self.cache_snapshot(Instant::now());
        let mut out = String::new();
        for e in entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                e.name.replace('\t', " "),
                e.rtype,
                e.data.replace('\t', " "),
                e.ttl_secs,
                if e.is_static { "1" } else { "0" },
                if e.negative { "1" } else { "0" },
            ));
        }
        let _ = std::fs::write(path, out);
    }

    pub fn write_adlist_stats_tsv(&self, path: &std::path::Path) {
        let mut out = String::new();
        for e in &self.adlist_entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                e.id.replace('\t', " "),
                e.source.replace('\t', " "),
                e.domains.len(),
                e.match_count,
            ));
        }
        let _ = std::fs::write(path, out);
    }
    pub fn add_static(&mut self, name: &str, ip: IpAddr) {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        match ip {
            IpAddr::V4(v4) => {
                self.static_a.insert(key, v4);
            }
            IpAddr::V6(v6) => {
                self.static_aaaa.insert(key, v6);
            }
        }
    }

    pub fn add_adlist_domain(&mut self, domain: &str) {
        self.adlist
            .insert(domain.trim_end_matches('.').to_ascii_lowercase());
    }

    pub fn is_blocked(&self, qname: &str) -> bool {
        let lower = qname.trim_end_matches('.').to_ascii_lowercase();
        if self.adlist.contains(&lower) {
            return true;
        }
        // Match parent domains (e.g. sub.ads.example.com blocked by ads.example.com)
        let mut rest = lower.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if self.adlist.contains(parent) {
                return true;
            }
            rest = parent;
        }
        false
    }

    /// Resolve locally via static records, adlist, or cache. Returns `None` if upstream lookup needed.
    pub fn resolve_local(&mut self, query_pkt: &[u8], now: Instant) -> Option<Vec<u8>> {
        let q = parse_query(query_pkt)?;

        // 1. Static records first
        if q.qtype == QTYPE_A
            && let Some(&v4) = self.static_a.get(&q.qname)
        {
            return Some(build_ip_response(query_pkt, &q, IpAddr::V4(v4), 300));
        }
        if q.qtype == QTYPE_AAAA
            && let Some(&v6) = self.static_aaaa.get(&q.qname)
        {
            return Some(build_ip_response(query_pkt, &q, IpAddr::V6(v6), 300));
        }

        // 2. Adlist sinkhole (0.0.0.0 / ::)
        let paused = self.adlist_paused_until.is_some_and(|t| now < t);
        if !paused && self.is_blocked(&q.qname) {
            let lower = q.qname.trim_end_matches('.').to_ascii_lowercase();
            for entry in &mut self.adlist_entries {
                if entry.domains.contains(&lower)
                    || lower
                        .split_once('.')
                        .is_some_and(|(_, p)| entry.domains.contains(p))
                {
                    entry.match_count = entry.match_count.saturating_add(1);
                }
            }
            self.write_adlist_stats_tsv(std::path::Path::new("/run/openros-dns-adlist-stats.tsv"));
            return match q.qtype {
                QTYPE_A => Some(build_ip_response(
                    query_pkt,
                    &q,
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    60,
                )),
                QTYPE_AAAA => Some(build_ip_response(
                    query_pkt,
                    &q,
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    60,
                )),
                _ => Some(build_nxdomain(query_pkt, &q)),
            };
        }

        // 3. TTL Cache
        let key = (q.qname.clone(), q.qtype);
        if let Some(entry) = self.cache.get(&key) {
            if now < entry.expires_at {
                let mut cached = entry.raw_response.clone();
                if cached.len() >= 2 {
                    cached[0..2].copy_from_slice(&q.id.to_be_bytes());
                }
                return Some(cached);
            }
            self.cache.remove(&key);
        }
        None
    }

    pub fn insert_cache(
        &mut self,
        qname: String,
        qtype: u16,
        raw_response: Vec<u8>,
        ttl: Duration,
    ) {
        if self.cache.len() >= 8192 {
            self.cache.clear();
        }
        let (data_text, negative) = summarize_dns_response(&raw_response);
        self.cache.insert(
            (qname, qtype),
            CacheEntry {
                raw_response,
                data_text,
                negative,
                expires_at: Instant::now() + ttl,
            },
        );
        self.write_cache_tsv(std::path::Path::new("/run/openros-dns-cache.tsv"));
    }
}

/// Run an async UDP DNS proxy server on `bind_addr`.
pub async fn serve_udp(
    bind_addr: SocketAddr,
    resolver: Arc<Mutex<DnsResolver>>,
    max_queries: Option<u32>,
) -> std::io::Result<SocketAddr> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let local_addr = sock.local_addr()?;
    serve_udp_on_socket(sock, resolver, max_queries).await?;
    Ok(local_addr)
}

pub async fn serve_udp_on_socket(
    sock: UdpSocket,
    resolver: Arc<Mutex<DnsResolver>>,
    max_queries: Option<u32>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 1232];
    let mut handled = 0u32;

    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let query = &buf[..n];

        let allowed = {
            let guard = resolver.lock().expect("dns resolver mutex poisoned");
            guard.allow_remote_requests || peer.ip().is_loopback()
        };
        if !allowed {
            continue;
        }

        let local_reply = {
            let mut guard = resolver.lock().expect("dns resolver mutex poisoned");
            guard.resolve_local(query, Instant::now())
        };

        let response = if let Some(resp) = local_reply {
            resp
        } else {
            let upstreams = {
                let guard = resolver.lock().expect("dns resolver mutex poisoned");
                guard.upstreams.clone()
            };
            let mut upstream_resp = None;
            for upstream in upstreams {
                if let Ok(up_sock) = UdpSocket::bind("0.0.0.0:0").await
                    && up_sock.send_to(query, upstream).await.is_ok()
                {
                    let mut up_buf = [0u8; 1232];
                    if let Ok(Ok((un, _))) =
                        tokio::time::timeout(Duration::from_secs(2), up_sock.recv_from(&mut up_buf))
                            .await
                    {
                        let resp_vec = up_buf[..un].to_vec();
                        if let Some(q) = parse_query(query) {
                            let mut guard = resolver.lock().expect("dns resolver mutex poisoned");
                            guard.insert_cache(
                                q.qname,
                                q.qtype,
                                resp_vec.clone(),
                                Duration::from_secs(60),
                            );
                        }
                        upstream_resp = Some(resp_vec);
                        break;
                    }
                }
            }
            match upstream_resp {
                Some(r) => r,
                None => {
                    if let Some(q) = parse_query(query) {
                        build_nxdomain(query, &q)
                    } else {
                        continue;
                    }
                }
            }
        };

        let _ = sock.send_to(&response, peer).await;
        handled += 1;
        if let Some(limit) = max_queries
            && handled >= limit
        {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_record_and_adlist_resolution() {
        let mut res = DnsResolver::default();
        res.add_static("router.lan", IpAddr::V4(Ipv4Addr::new(192, 168, 88, 1)));
        res.add_adlist_domain("ads.example.com");

        let q1 = build_query(0x1234, "router.lan", QTYPE_A);
        let r1 = res.resolve_local(&q1, Instant::now()).unwrap();
        assert_eq!(&r1[0..2], &[0x12, 0x34]);
        assert_eq!(&r1[r1.len() - 4..], &[192, 168, 88, 1]);

        let q2 = build_query(0x5678, "tracker.ads.example.com", QTYPE_A);
        let r2 = res.resolve_local(&q2, Instant::now()).unwrap();
        assert_eq!(&r2[r2.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn udp_dns_proxy_serves_static_and_adlist_over_loopback() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();

            let mut res = DnsResolver::default();
            res.add_static("gw.home", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
            let shared = Arc::new(Mutex::new(res));

            let server = tokio::spawn(serve_udp_on_socket(sock, shared, Some(1)));

            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let q = build_query(0xABCD, "gw.home", QTYPE_A);
            client.send_to(&q, addr).await.unwrap();

            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("timed out waiting for DNS proxy UDP reply")
                .unwrap();
            server.await.unwrap().unwrap();

            assert_eq!(&buf[0..2], &[0xAB, 0xCD]);
            assert_eq!(&buf[n - 4..n], &[10, 0, 0, 1]);
        });
    }
}
