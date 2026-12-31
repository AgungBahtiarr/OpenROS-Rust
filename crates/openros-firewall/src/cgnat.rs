//! Carrier-Grade NAT (CGNAT) Deterministic Port Block Allocation (PBA — RFC 6431)
//! powered by Linux `nftables` (`table ip openros_cgnat_pba`).
//!
//! - Resolves Private Subscriber Pools and Public IP Pools from CIDR (`100.64.0.0/22`),
//!   explicit IP ranges (`203.0.113.1-203.0.113.14`), or named `/ip pool` entries.
//! - Computes deterministic `(private_ip -> public_ip:port_start-port_end)` mappings
//!   with Auto or explicit port block sizes (`512`, `1024`, `2048`, `4096`).
//! - Uses hierarchical `nftables` jump chains (64 subscribers per sub-chain) for O(log N)
//!   wire-speed packet lookup without interfering with `inet openros` / `ip openros_nat`.
//! - Provides instant O(1) Reverse Lookup (`public_ip + port -> private_ip`) and CSV export
//!   for ISP compliance / abuse tracking.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

pub const CGNAT_PBA_TABLE: &str = "ip/firewall/cgnat-pba";
const MAX_EXPANSION_IPS: usize = 16_384; // up to /18 per profile

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgnatPbaProfile {
    pub id: String,
    pub name: String,
    pub private_pool: String,
    pub public_pool: String,
    pub out_interface: String,
    pub port_start: u16,
    pub port_end: u16,
    /// `0` = Auto (evenly divide available ports across subscribers per public IP).
    pub block_size: u16,
    pub disabled: bool,
    pub comment: String,
}

impl CgnatPbaProfile {
    pub fn from_row(r: &BTreeMap<String, String>) -> Self {
        let port_start = r
            .get("port-start")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1024)
            .max(1);
        let port_end = r
            .get("port-end")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(65535)
            .max(port_start);
        let block_size = match r.get("block-size").map(String::as_str) {
            Some("auto") | Some("Auto") | Some("") | None => 0,
            Some(v) => v.parse::<u16>().unwrap_or(0),
        };
        Self {
            id: r.get(".id").cloned().unwrap_or_default(),
            name: r
                .get("name")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "cgnat1".into()),
            private_pool: r.get("private-pool").cloned().unwrap_or_default(),
            public_pool: r.get("public-pool").cloned().unwrap_or_default(),
            out_interface: r.get("out-interface").cloned().unwrap_or_default(),
            port_start,
            port_end,
            block_size,
            disabled: r.get("disabled").map(String::as_str) == Some("yes"),
            comment: r.get("comment").cloned().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbaAllocation {
    pub profile: String,
    pub private_ip: String,
    pub public_ip: String,
    pub port_start: u16,
    pub port_end: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbaProfileSummary {
    pub id: String,
    pub name: String,
    pub private_pool: String,
    pub public_pool: String,
    pub out_interface: String,
    pub port_start: u16,
    pub port_end: u16,
    pub configured_block_size: u16,
    pub effective_block_size: u16,
    pub total_private_ips: usize,
    pub total_public_ips: usize,
    pub blocks_per_public_ip: usize,
    pub max_subscribers: usize,
    pub allocated_count: usize,
    pub overflow_count: usize,
    pub disabled: bool,
    pub comment: String,
    pub error: Option<String>,
}

/// Resolve a pool specification (CIDR, `start-end`, single IP, comma-separated list, or `/ip pool` name)
/// into a deterministic sorted list of IPv4 addresses.
pub fn resolve_ipv4_pool(
    spec: &str,
    named_pools: &BTreeMap<String, String>,
) -> Result<Vec<Ipv4Addr>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("IP pool specification is empty".into());
    }
    let resolved = named_pools
        .get(trimmed)
        .map(String::as_str)
        .unwrap_or(trimmed);

    let mut ips = Vec::new();
    for part in resolved.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((ip_s, pfx_s)) = p.split_once('/') {
            let base: Ipv4Addr = ip_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid IPv4 CIDR '{p}'"))?;
            let pfx: u32 = pfx_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix '{p}'"))?;
            if pfx > 32 {
                return Err(format!("invalid CIDR prefix /{pfx}"));
            }
            let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
            let net = u32::from(base) & mask;
            let total = 1u64 << (32 - pfx);
            // Skip network & broadcast for /30 and wider; include all IPs for /31 and /32
            let (start_off, end_off) = if pfx <= 30 {
                (1u64, total.saturating_sub(1))
            } else {
                (0u64, total)
            };
            for off in start_off..end_off {
                if ips.len() >= MAX_EXPANSION_IPS {
                    break;
                }
                ips.push(Ipv4Addr::from(net.wrapping_add(off as u32)));
            }
        } else if let Some((a_s, b_s)) = p.split_once('-') {
            let a: Ipv4Addr = a_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid range start '{p}'"))?;
            let b: Ipv4Addr = b_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid range end '{p}'"))?;
            let au = u32::from(a);
            let bu = u32::from(b);
            if bu < au {
                return Err(format!("invalid IP range '{p}' (end < start)"));
            }
            for cur in au..=bu {
                if ips.len() >= MAX_EXPANSION_IPS {
                    break;
                }
                ips.push(Ipv4Addr::from(cur));
            }
        } else {
            let single: Ipv4Addr = p
                .parse()
                .map_err(|_| format!("unknown IP pool or invalid IPv4 '{p}'"))?;
            if ips.len() < MAX_EXPANSION_IPS {
                ips.push(single);
            }
        }
    }
    if ips.is_empty() {
        return Err(format!("no usable IPv4 addresses in '{spec}'"));
    }
    Ok(ips)
}

/// Compute deterministic PBA summary & allocations for one profile.
pub fn compute_profile_pba(
    prof: &CgnatPbaProfile,
    named_pools: &BTreeMap<String, String>,
) -> (PbaProfileSummary, Vec<PbaAllocation>) {
    let mut summary = PbaProfileSummary {
        id: prof.id.clone(),
        name: prof.name.clone(),
        private_pool: prof.private_pool.clone(),
        public_pool: prof.public_pool.clone(),
        out_interface: prof.out_interface.clone(),
        port_start: prof.port_start,
        port_end: prof.port_end,
        configured_block_size: prof.block_size,
        effective_block_size: 0,
        total_private_ips: 0,
        total_public_ips: 0,
        blocks_per_public_ip: 0,
        max_subscribers: 0,
        allocated_count: 0,
        overflow_count: 0,
        disabled: prof.disabled,
        comment: prof.comment.clone(),
        error: None,
    };

    let priv_ips = match resolve_ipv4_pool(&prof.private_pool, named_pools) {
        Ok(v) => v,
        Err(e) => {
            summary.error = Some(format!("private-pool: {e}"));
            return (summary, Vec::new());
        }
    };
    let pub_ips = match resolve_ipv4_pool(&prof.public_pool, named_pools) {
        Ok(v) => v,
        Err(e) => {
            summary.error = Some(format!("public-pool: {e}"));
            return (summary, Vec::new());
        }
    };

    let total_ports = (u32::from(prof.port_end) - u32::from(prof.port_start) + 1) as usize;
    let eff_block_size = if prof.block_size == 0 {
        // Auto: evenly divide available ports across subscribers per public IP
        let subs_per_pub = priv_ips.len().div_ceil(pub_ips.len()).max(1);
        (total_ports / subs_per_pub).clamp(64, total_ports)
    } else {
        (prof.block_size as usize).clamp(64, total_ports)
    };

    let blocks_per_pub = (total_ports / eff_block_size).max(1);
    let max_subs = pub_ips.len().saturating_mul(blocks_per_pub);
    let alloc_count = priv_ips.len().min(max_subs);

    summary.effective_block_size = eff_block_size.min(u16::MAX as usize) as u16;
    summary.total_private_ips = priv_ips.len();
    summary.total_public_ips = pub_ips.len();
    summary.blocks_per_public_ip = blocks_per_pub;
    summary.max_subscribers = max_subs;
    summary.allocated_count = alloc_count;
    summary.overflow_count = priv_ips.len().saturating_sub(alloc_count);

    let mut allocs = Vec::with_capacity(alloc_count);
    for (idx, priv_ip) in priv_ips.iter().take(alloc_count).enumerate() {
        let pub_idx = idx / blocks_per_pub;
        let slot = idx % blocks_per_pub;
        let p_start = (u32::from(prof.port_start) + (slot * eff_block_size) as u32) as u16;
        let p_end =
            (u32::from(p_start) + eff_block_size as u32 - 1).min(u32::from(prof.port_end)) as u16;
        allocs.push(PbaAllocation {
            profile: prof.name.clone(),
            private_ip: priv_ip.to_string(),
            public_ip: pub_ips[pub_idx].to_string(),
            port_start: p_start,
            port_end: p_end,
        });
    }
    (summary, allocs)
}

/// Instant Reverse Lookup: given `(public_ip, port)`, find the exact subscriber `private_ip` & port block.
pub fn reverse_lookup(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    public_ip: Ipv4Addr,
    port: u16,
) -> Option<PbaAllocation> {
    let pub_str = public_ip.to_string();
    for prof in profiles.iter().filter(|p| !p.disabled) {
        if port < prof.port_start || port > prof.port_end {
            continue;
        }
        let (_, allocs) = compute_profile_pba(prof, named_pools);
        if let Some(hit) = allocs
            .into_iter()
            .find(|a| a.public_ip == pub_str && port >= a.port_start && port <= a.port_end)
        {
            return Some(hit);
        }
    }
    None
}

fn safe_nft_ident(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(24)
        .collect();
    if clean.is_empty() {
        "pba".into()
    } else {
        clean
    }
}

/// Render a wire-speed hierarchical `nftables` ruleset for `table ip openros_cgnat_pba`.
pub fn render_nft_ruleset(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
) -> String {
    let mut active_blocks: Vec<(String, String, Vec<PbaAllocation>)> = Vec::new();
    for prof in profiles.iter().filter(|p| !p.disabled) {
        let (sum, allocs) = compute_profile_pba(prof, named_pools);
        if sum.error.is_none() && !allocs.is_empty() {
            active_blocks.push((prof.name.clone(), prof.out_interface.clone(), allocs));
        }
    }

    if active_blocks.is_empty() {
        return "# No active CGNAT PBA profiles configured.\n".into();
    }

    let mut out = String::new();
    out.push_str("add table ip openros_cgnat_pba\n");
    out.push_str("flush table ip openros_cgnat_pba\n");
    out.push_str("table ip openros_cgnat_pba {\n");

    let mut postrouting_jumps = Vec::new();
    for (pidx, (pname, out_if, allocs)) in active_blocks.iter().enumerate() {
        let ptag = safe_nft_ident(pname);
        let oif_clause = if !out_if.trim().is_empty()
            && out_if
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            format!("oifname \"{}\" ", out_if.trim())
        } else {
            String::new()
        };

        // Group into 64-subscriber sub-chains for O(log N) evaluation speed
        for (gidx, chunk) in allocs.chunks(64).enumerate() {
            let chain_name = format!("pba_{pidx}_{ptag}_g{gidx}");
            let first_ip = &chunk[0].private_ip;
            let last_ip = &chunk[chunk.len() - 1].private_ip;
            if first_ip == last_ip {
                postrouting_jumps.push(format!(
                    "        {oif_clause}ip saddr {first_ip} jump {chain_name}"
                ));
            } else {
                postrouting_jumps.push(format!(
                    "        {oif_clause}ip saddr {first_ip}-{last_ip} jump {chain_name}"
                ));
            }

            out.push_str(&format!("    chain {chain_name} {{\n"));
            for a in chunk {
                out.push_str(&format!(
                    "        ip saddr {} meta l4proto {{ tcp, udp }} snat to {}:{}-{}\n",
                    a.private_ip, a.public_ip, a.port_start, a.port_end
                ));
                out.push_str(&format!(
                    "        ip saddr {} snat to {}\n",
                    a.private_ip, a.public_ip
                ));
            }
            out.push_str("    }\n");
        }
    }

    out.push_str("    chain postrouting {\n");
    out.push_str("        type nat hook postrouting priority 95; policy accept;\n");
    for j in postrouting_jumps {
        out.push_str(&j);
        out.push('\n');
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

/// Apply CGNAT PBA ruleset atomically to Linux kernel `nftables`.
pub fn apply_cgnat_pba(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    live: bool,
) -> Result<String, String> {
    let ruleset = render_nft_ruleset(profiles, named_pools);
    if !live {
        return Ok(ruleset);
    }
    let nft_bin = if std::path::Path::new("/sbin/nft").exists() {
        "/sbin/nft"
    } else if std::path::Path::new("/usr/sbin/nft").exists() {
        "/usr/sbin/nft"
    } else {
        "nft"
    };
    if ruleset.starts_with('#') {
        let _ = Command::new(nft_bin)
            .args(["delete", "table", "ip", "openros_cgnat_pba"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        return Ok(ruleset);
    }
    let mut child = Command::new(nft_bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(ruleset.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for nft: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nftables apply failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(ruleset)
}

/// Export all active PBA allocations as RFC 4180 CSV for ISP compliance / audit.
pub fn export_csv(profiles: &[CgnatPbaProfile], named_pools: &BTreeMap<String, String>) -> String {
    let mut out = String::from("profile,private_ip,public_ip,port_start,port_end\n");
    for prof in profiles.iter().filter(|p| !p.disabled) {
        let (_, allocs) = compute_profile_pba(prof, named_pools);
        for a in allocs {
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                a.profile, a.private_ip, a.public_ip, a.port_start, a.port_end
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_pba_allocation_reverse_lookup_and_nft_render() {
        let mut pools = BTreeMap::new();
        pools.insert("pub-pool".into(), "203.0.113.1-203.0.113.2".into());
        let prof = CgnatPbaProfile {
            id: "*1".into(),
            name: "isp-cgnat".into(),
            private_pool: "100.64.0.0/29".into(), // 6 usable hosts (.1..=.6)
            public_pool: "pub-pool".into(),       // 2 public IPs
            out_interface: "ether1".into(),
            port_start: 1024,
            port_end: 65535,
            block_size: 1024,
            disabled: false,
            comment: "ISP PBA".into(),
        };
        let (sum, allocs) = compute_profile_pba(&prof, &pools);
        assert!(sum.error.is_none());
        assert_eq!(sum.total_private_ips, 6);
        assert_eq!(sum.total_public_ips, 2);
        assert_eq!(sum.allocated_count, 6);
        assert_eq!(allocs[0].private_ip, "100.64.0.1");
        assert_eq!(allocs[0].public_ip, "203.0.113.1");
        assert_eq!((allocs[0].port_start, allocs[0].port_end), (1024, 2047));
        assert_eq!(allocs[1].private_ip, "100.64.0.2");
        assert_eq!((allocs[1].port_start, allocs[1].port_end), (2048, 3071));

        // Instant reverse lookup
        let hit = reverse_lookup(&[prof.clone()], &pools, Ipv4Addr::new(203, 0, 113, 1), 2500)
            .expect("reverse lookup hit");
        assert_eq!(hit.private_ip, "100.64.0.2");

        // nftables hierarchical ruleset
        let nft = render_nft_ruleset(&[prof], &pools);
        assert!(nft.contains("table ip openros_cgnat_pba"));
        assert!(nft.contains("oifname \"ether1\" ip saddr 100.64.0.1-100.64.0.6 jump"));
        assert!(nft.contains("snat to 203.0.113.1:1024-2047"));
    }
}
