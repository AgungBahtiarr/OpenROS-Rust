//! RouterOS-compatible `nftables` translator and atomic applier for OpenROS-Rust.
//!
//! Mirrors the safety and semantics of OpenROS's firewall design:
//! - Only manages two dedicated tables (`inet openros` and `ip openros_nat`) — never runs
//!   `flush ruleset`.
//! - Validates every rule parameter before emitting any `nft` syntax.
//! - Supports `filter`, `nat`, `mangle`, `raw`, `address-list`, connection tracking
//!   (`established,related,untracked,invalid,new`), and `interface-list` (`include`/`exclude`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::str::FromStr;

use openros_sys::{FirewallRuleRecord, StateSnapshot};

pub mod cgnat;
pub mod conntrack;

/// Encode an address-list name into a safe nftables set identifier (`addr_<hex>`).
pub fn address_list_set_name(list_name: &str) -> Result<String, String> {
    if list_name.is_empty() || list_name.len() > 64 {
        return Err(format!("invalid address-list name '{list_name}'"));
    }
    let hex: String = list_name
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("addr_{hex}"))
}

/// Deterministic non-zero 32-bit mark value for RouterOS string marks (`packet-mark`, `connection-mark`, `routing-mark`).
pub fn mark_hash_u32(name: &str) -> u32 {
    if let Ok(n) = name.parse::<u32>()
        && n > 0
    {
        return n;
    }
    let mut h: u32 = 2166136261;
    for b in name.as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(16777619);
    }
    if h == 0 { 1 } else { h }
}

fn custom_chain_id(table: &str, chain: &str) -> Result<String, String> {
    if chain.is_empty() || chain.len() > 64 {
        return Err(format!("invalid firewall chain name '{chain}'"));
    }
    let hex: String = chain
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("usr_{table}_{hex}"))
}

fn split_negation(raw: &str) -> (bool, &str) {
    if let Some(rest) = raw.strip_prefix('!') {
        (true, rest)
    } else {
        (false, raw)
    }
}

fn validate_iface_name(name: &str) -> Result<&str, String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!("invalid interface name '{name}'"));
    }
    Ok(name)
}

fn validate_ipv4_or_cidr_or_range(raw: &str) -> Result<String, String> {
    if let Some((ip_s, pfx_s)) = raw.split_once('/') {
        let ip = Ipv4Addr::from_str(ip_s).map_err(|_| format!("invalid IPv4 address '{raw}'"))?;
        let pfx: u8 = pfx_s
            .parse()
            .map_err(|_| format!("invalid IPv4 prefix '{raw}'"))?;
        if pfx > 32 {
            return Err(format!("IPv4 prefix out of range '{raw}'"));
        }
        return Ok(format!("{ip}/{pfx}"));
    }
    if let Some((start_s, end_s)) = raw.split_once('-') {
        let start =
            Ipv4Addr::from_str(start_s).map_err(|_| format!("invalid IPv4 range '{raw}'"))?;
        let end = Ipv4Addr::from_str(end_s).map_err(|_| format!("invalid IPv4 range '{raw}'"))?;
        if u32::from(end) < u32::from(start) {
            return Err(format!("IPv4 range '{raw}' ends before it starts"));
        }
        return Ok(format!("{start}-{end}"));
    }
    let ip = Ipv4Addr::from_str(raw).map_err(|_| format!("invalid IPv4 address '{raw}'"))?;
    Ok(ip.to_string())
}

fn resolve_protocol(raw: &str) -> Result<(bool, String, Option<&'static str>), String> {
    let (neg, val) = split_negation(raw);
    let lower = val.to_ascii_lowercase();
    let (nft_proto, port_proto) = match lower.as_str() {
        "tcp" | "6" => ("tcp".to_string(), Some("tcp")),
        "udp" | "17" => ("udp".to_string(), Some("udp")),
        "icmp" | "1" => ("icmp".to_string(), None),
        "sctp" | "132" => ("sctp".to_string(), Some("sctp")),
        "dccp" | "33" => ("dccp".to_string(), Some("dccp")),
        "gre" | "47" => ("gre".to_string(), None),
        "ipsec-esp" | "esp" | "50" => ("esp".to_string(), None),
        "ipsec-ah" | "ah" | "51" => ("ah".to_string(), None),
        "ospf" | "89" => ("89".to_string(), None),
        "vrrp" | "112" => ("112".to_string(), None),
        other => {
            let num: u8 = other
                .parse()
                .map_err(|_| format!("unsupported protocol '{raw}'"))?;
            (num.to_string(), None)
        }
    };
    Ok((neg, nft_proto, port_proto))
}

fn format_ports(raw: &str) -> Result<(bool, String), String> {
    let (neg, val) = split_negation(raw);
    let mut parts = Vec::new();
    for item in val.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(format!("invalid port specification '{raw}'"));
        }
        if let Some((a, b)) = item.split_once('-') {
            let p1: u16 = a.parse().map_err(|_| format!("invalid port '{a}'"))?;
            let p2: u16 = b.parse().map_err(|_| format!("invalid port '{b}'"))?;
            if p1 == 0 || p2 < p1 {
                return Err(format!("invalid port range '{item}'"));
            }
            parts.push(format!("{p1}-{p2}"));
        } else {
            let p: u16 = item.parse().map_err(|_| format!("invalid port '{item}'"))?;
            if p == 0 {
                return Err(format!("invalid port '{item}'"));
            }
            parts.push(p.to_string());
        }
    }
    if parts.is_empty() {
        return Err(format!("empty port specification '{raw}'"));
    }
    let expr = if parts.len() == 1 {
        parts[0].clone()
    } else {
        format!("{{ {} }}", parts.join(", "))
    };
    Ok((neg, expr))
}

/// Resolve all member interfaces of an interface list, honoring `include` and `exclude` lists.
pub fn resolve_interface_list(
    state: &StateSnapshot,
    list_name: &str,
) -> Result<Vec<String>, String> {
    let mut visited = BTreeSet::new();
    let set = resolve_list_recursive(state, list_name, &mut visited)?;
    Ok(set.into_iter().collect())
}

fn resolve_list_recursive(
    state: &StateSnapshot,
    list_name: &str,
    visited: &mut BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    match list_name {
        "all" => return Ok(state.interfaces.iter().map(|i| i.name.clone()).collect()),
        "none" => return Ok(BTreeSet::new()),
        _ => {}
    }
    if !visited.insert(list_name.to_string()) {
        return Ok(BTreeSet::new());
    }
    let list_def = state
        .interface_lists
        .iter()
        .find(|l| l.name == list_name)
        .ok_or_else(|| format!("unknown interface list '{list_name}'"))?;

    let mut members: BTreeSet<String> = state
        .interface_list_members
        .iter()
        .filter(|m| m.list == list_name)
        .map(|m| m.interface.clone())
        .collect();

    if !list_def.include.is_empty() {
        for inc in list_def
            .include
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            members.extend(resolve_list_recursive(state, inc, visited)?);
        }
    }
    if !list_def.exclude.is_empty() {
        for exc in list_def
            .exclude
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let excluded = resolve_list_recursive(state, exc, visited)?;
            for e in excluded {
                members.remove(&e);
            }
        }
    }
    visited.remove(list_name);
    Ok(members)
}

fn format_ct_state(raw: &str) -> Result<String, String> {
    let (neg, val) = split_negation(raw);
    let mut states = Vec::new();
    for s in val.split(',').map(str::trim) {
        match s {
            "established" | "related" | "new" | "invalid" | "untracked" => states.push(s),
            _ => return Err(format!("invalid connection-state '{s}'")),
        }
    }
    if states.is_empty() {
        return Err("connection-state cannot be empty".into());
    }
    let op = if neg { "!= " } else { "" };
    if states.len() == 1 {
        Ok(format!("ct state {op}{}", states[0]))
    } else {
        Ok(format!("ct state {op}{{ {} }}", states.join(", ")))
    }
}

/// [D-02] Allowlist of firewall matcher/action parameters actually compiled by `compile_rule_expr`.
/// Any unknown or misspelled key (e.g. `src-addres=`, `content=`, `tls-host=`) is rejected so
/// rules never silently widen into "match everything".
pub fn validate_firewall_params(params: &BTreeMap<String, String>) -> Result<(), String> {
    const ALLOWED: &[&str] = &[
        "connection-state",
        "in-interface",
        "out-interface",
        "in-interface-list",
        "out-interface-list",
        "protocol",
        "src-address",
        "dst-address",
        "src-address-list",
        "dst-address-list",
        "src-port",
        "dst-port",
        "connection-mark",
        "packet-mark",
        "routing-mark",
        "reject-with",
        "jump-target",
        "new-connection-mark",
        "new-packet-mark",
        "new-routing-mark",
        "new-dscp",
        "new-ttl",
        "new-mss",
        "to-addresses",
        "to-ports",
        "log",
        "log-prefix",
        "passthrough",
    ];
    for (k, v) in params {
        if v.trim().is_empty() {
            continue;
        }
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unsupported or unknown firewall parameter '{k}'"));
        }
    }
    Ok(())
}

fn compile_rule_expr(
    rule: &FirewallRuleRecord,
    state: &StateSnapshot,
    defined_sets: &BTreeSet<String>,
) -> Result<String, String> {
    validate_firewall_params(&rule.params)?;
    let mut terms: Vec<String> = Vec::new();

    if let Some(cs) = rule.params.get("connection-state") {
        if rule.table == "raw" {
            return Err("connection-state is not valid in raw table".into());
        }
        terms.push(format_ct_state(cs)?);
    }

    if let Some(in_if) = rule.params.get("in-interface") {
        let (neg, name) = split_negation(in_if);
        validate_iface_name(name)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("iifname {op}\"{name}\""));
    }
    if let Some(out_if) = rule.params.get("out-interface") {
        let (neg, name) = split_negation(out_if);
        validate_iface_name(name)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("oifname {op}\"{name}\""));
    }

    if let Some(in_list) = rule.params.get("in-interface-list") {
        let (neg, list_name) = split_negation(in_list);
        let ifaces = resolve_interface_list(state, list_name)?;
        if !ifaces.is_empty() {
            let op = if neg { "!= " } else { "" };
            let quoted: Vec<String> = ifaces.iter().map(|i| format!("\"{i}\"")).collect();
            terms.push(format!("iifname {op}{{ {} }}", quoted.join(", ")));
        } else if !neg {
            // Matching an empty list can never match any packet
            terms.push("meta iifname \"__openros_never__\"".into());
        }
    }
    if let Some(out_list) = rule.params.get("out-interface-list") {
        let (neg, list_name) = split_negation(out_list);
        let ifaces = resolve_interface_list(state, list_name)?;
        if !ifaces.is_empty() {
            let op = if neg { "!= " } else { "" };
            let quoted: Vec<String> = ifaces.iter().map(|i| format!("\"{i}\"")).collect();
            terms.push(format!("oifname {op}{{ {} }}", quoted.join(", ")));
        } else if !neg {
            terms.push("meta oifname \"__openros_never__\"".into());
        }
    }

    let mut port_proto: Option<&'static str> = None;
    if let Some(proto_raw) = rule.params.get("protocol") {
        let (neg, nft_proto, pp) = resolve_protocol(proto_raw)?;
        port_proto = if neg { None } else { pp };
        let op = if neg { "!= " } else { "" };
        terms.push(format!("meta l4proto {op}{nft_proto}"));
    }

    if let Some(src) = rule.params.get("src-address") {
        let (neg, val) = split_negation(src);
        let clean = validate_ipv4_or_cidr_or_range(val)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ip saddr {op}{clean}"));
    }
    if let Some(dst) = rule.params.get("dst-address") {
        let (neg, val) = split_negation(dst);
        let clean = validate_ipv4_or_cidr_or_range(val)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ip daddr {op}{clean}"));
    }

    if let Some(sal) = rule.params.get("src-address-list") {
        let (neg, name) = split_negation(sal);
        let set_id = address_list_set_name(name)?;
        if defined_sets.contains(&set_id) {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("ip saddr {op}@{set_id}"));
        } else if !neg {
            terms.push("ip saddr 255.255.255.255/32 ip saddr != 255.255.255.255/32".into());
        }
    }
    if let Some(dal) = rule.params.get("dst-address-list") {
        let (neg, name) = split_negation(dal);
        let set_id = address_list_set_name(name)?;
        if defined_sets.contains(&set_id) {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("ip daddr {op}@{set_id}"));
        } else if !neg {
            terms.push("ip daddr 255.255.255.255/32 ip daddr != 255.255.255.255/32".into());
        }
    }

    for (key, nft_field) in [("src-port", "sport"), ("dst-port", "dport")] {
        if let Some(p_raw) = rule.params.get(key) {
            let proto = port_proto
                .ok_or_else(|| format!("'{key}' requires protocol=tcp, udp, sctp, or dccp"))?;
            let (neg, expr) = format_ports(p_raw)?;
            let op = if neg { "!= " } else { "" };
            terms.push(format!("{proto} {nft_field} {op}{expr}"));
        }
    }

    if let Some(cm) = rule.params.get("connection-mark") {
        let (neg, val) = split_negation(cm);
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ct mark {op}0x{:08x}", mark_hash_u32(val)));
    }
    if let Some(pm) = rule
        .params
        .get("packet-mark")
        .or_else(|| rule.params.get("routing-mark"))
    {
        let (neg, val) = split_negation(pm);
        let op = if neg { "!= " } else { "" };
        terms.push(format!("meta mark {op}0x{:08x}", mark_hash_u32(val)));
    }

    terms.push("counter".into());

    let has_flowtable = has_flowtable_devices(state);
    let action_expr = match (rule.table.as_str(), rule.action.as_str()) {
        (_, "accept") => "accept".to_string(),
        ("filter" | "mangle" | "raw", "drop") => "drop".to_string(),
        ("filter", "reject") => match rule.params.get("reject-with").map(String::as_str) {
            Some("tcp-reset") => "reject with tcp reset".to_string(),
            Some("icmp-admin-prohibited") => "reject with icmp type admin-prohibited".to_string(),
            Some("icmp-host-unreachable") => "reject with icmp type host-unreachable".to_string(),
            Some("icmp-network-unreachable") => "reject with icmp type net-unreachable".to_string(),
            _ => "reject with icmp type port-unreachable".to_string(),
        },
        ("filter", "fasttrack-connection") => {
            if has_flowtable {
                "flow offload @f".to_string()
            } else {
                "accept".to_string()
            }
        }
        (_, "jump") => {
            let tgt = rule
                .params
                .get("jump-target")
                .ok_or("jump action requires jump-target")?;
            format!("jump {}", custom_chain_id(&rule.table, tgt)?)
        }
        ("mangle", "mark-connection") => {
            let m = rule
                .params
                .get("new-connection-mark")
                .ok_or("mark-connection requires new-connection-mark")?;
            format!("ct mark set 0x{:08x}", mark_hash_u32(m))
        }
        ("mangle", "mark-packet") => {
            let m = rule
                .params
                .get("new-packet-mark")
                .ok_or("mark-packet requires new-packet-mark")?;
            format!("meta mark set 0x{:08x}", mark_hash_u32(m))
        }
        ("mangle", "mark-routing") => {
            let m = rule
                .params
                .get("new-routing-mark")
                .ok_or("mark-routing requires new-routing-mark")?;
            format!("meta mark set 0x{:08x}", mark_hash_u32(m))
        }
        ("mangle", "change-dscp") => {
            let dscp: u8 = rule
                .params
                .get("new-dscp")
                .ok_or("change-dscp requires new-dscp")?
                .parse()
                .map_err(|_| "invalid new-dscp (expected 0..=63)".to_string())?;
            if dscp > 63 {
                return Err("new-dscp must be in 0..=63".into());
            }
            format!("ip dscp set {dscp}")
        }
        ("mangle", "change-ttl") => {
            let ttl: u8 = rule
                .params
                .get("new-ttl")
                .ok_or("change-ttl requires new-ttl")?
                .parse()
                .map_err(|_| "invalid new-ttl (expected 1..=255)".to_string())?;
            if ttl == 0 {
                return Err("new-ttl must be in 1..=255".into());
            }
            format!("ip ttl set {ttl}")
        }
        ("nat", "masquerade") => {
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("masquerade to :{port_expr}")
            } else {
                "masquerade".to_string()
            }
        }
        ("nat", "src-nat") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("src-nat requires to-addresses")?;
            let clean = validate_ipv4_or_cidr_or_range(to)?;
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("snat to {clean}:{port_expr}")
            } else {
                format!("snat to {clean}")
            }
        }
        ("nat", "dst-nat") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("dst-nat requires to-addresses")?;
            let clean = validate_ipv4_or_cidr_or_range(to)?;
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("dnat to {clean}:{port_expr}")
            } else {
                format!("dnat to {clean}")
            }
        }
        ("nat", "netmap") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("netmap requires to-addresses")?;
            let clean_to = validate_ipv4_or_cidr_or_range(to)?;
            let is_dst = rule.chain.eq_ignore_ascii_case("dstnat");
            if clean_to.contains('/') {
                if is_dst {
                    let src_net = rule
                        .params
                        .get("dst-address")
                        .map(|s| validate_ipv4_or_cidr_or_range(s))
                        .transpose()?
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    format!("dnat ip prefix to ip daddr map {{ {src_net} : {clean_to} }}")
                } else {
                    let src_net = rule
                        .params
                        .get("src-address")
                        .map(|s| validate_ipv4_or_cidr_or_range(s))
                        .transpose()?
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    format!("snat ip prefix to ip saddr map {{ {src_net} : {clean_to} }}")
                }
            } else if is_dst {
                format!("dnat to {clean_to}")
            } else {
                format!("snat to {clean_to}")
            }
        }
        ("nat", "same") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("same requires to-addresses")?;
            let clean = validate_ipv4_or_cidr_or_range(to)?;
            let verb = if rule.chain.eq_ignore_ascii_case("dstnat") {
                "dnat"
            } else {
                "snat"
            };
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("{verb} to {clean}:{port_expr} persistent")
            } else {
                format!("{verb} to {clean} persistent")
            }
        }
        ("nat", "redirect") => {
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("redirect to :{port_expr}")
            } else {
                "redirect".to_string()
            }
        }
        ("raw", "notrack") => "notrack".to_string(),
        ("mangle", "change-mss") => {
            let mss = rule
                .params
                .get("new-mss")
                .ok_or("change-mss requires new-mss")?;
            if mss == "clamp-to-pmtu" {
                "tcp option maxseg size set rt mtu".to_string()
            } else {
                let n: u16 = mss
                    .parse()
                    .map_err(|_| format!("invalid new-mss '{mss}'"))?;
                format!("tcp option maxseg size set {n}")
            }
        }
        (_, "log") => {
            let prefix = rule
                .params
                .get("log-prefix")
                .map(|s| s.replace('"', ""))
                .unwrap_or_else(|| "openros".into());
            format!("log prefix \"{prefix}: \"")
        }
        (_, "return") => "return".to_string(),
        (_, "passthrough") => String::new(),
        (table, action) => {
            return Err(format!(
                "unsupported firewall action '{action}' in table '{table}'"
            ));
        }
    };
    if rule.action != "log"
        && matches!(
            rule.params.get("log").map(String::as_str),
            Some("yes" | "true")
        )
    {
        let prefix = rule
            .params
            .get("log-prefix")
            .map(|s| s.replace('"', ""))
            .unwrap_or_else(|| "openros".into());
        terms.push(format!("log prefix \"{prefix}: \""));
    }
    if !action_expr.is_empty() {
        terms.push(action_expr);
    }

    let safe_id = rule.id.replace('"', "");
    terms.push(format!("comment \"{safe_id}\""));
    Ok(terms.join(" "))
}

fn flowtable_devices(state: &StateSnapshot) -> Vec<String> {
    state
        .interfaces
        .iter()
        .filter(|i| {
            !i.disabled
                && matches!(i.kind.as_str(), "ether" | "bridge" | "vlan")
                && !matches!(i.name.as_str(), "lo" | "sit0")
        })
        .map(|i| i.name.clone())
        .collect()
}

fn has_flowtable_devices(state: &StateSnapshot) -> bool {
    !flowtable_devices(state).is_empty()
}

/// Render a complete atomic `nftables` script managing only `inet openros` and `ip openros_nat`.
pub fn render_nftables(state: &StateSnapshot) -> Result<String, String> {
    let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &state.address_lists {
        if entry.disabled {
            continue;
        }
        let set_id = address_list_set_name(&entry.list)?;
        let elem = validate_ipv4_or_cidr_or_range(&entry.address)?;
        sets.entry(set_id).or_default().push(elem);
    }
    let defined_sets: BTreeSet<String> = sets.keys().cloned().collect();
    let wants_fasttrack = state
        .firewall_rules
        .iter()
        .any(|r| !r.disabled && r.table == "filter" && r.action == "fasttrack-connection");
    let ft_devs = flowtable_devices(state);

    let mut out = String::new();
    out.push_str("# Generated atomically by OpenROS-Rust\n");
    out.push_str("table inet openros\n");
    out.push_str("delete table inet openros\n");
    out.push_str("table ip openros_nat\n");
    out.push_str("delete table ip openros_nat\n\n");

    // 1. inet openros (sets, flowtable, user chains, raw, mangle, filter)
    out.push_str("table inet openros {\n");
    for (set_id, elems) in &sets {
        out.push_str(&format!("  set {set_id} {{\n"));
        out.push_str("    type ipv4_addr\n");
        out.push_str("    flags interval\n");
        if !elems.is_empty() {
            out.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("  }\n");
    }
    if wants_fasttrack && !ft_devs.is_empty() {
        let quoted: Vec<String> = ft_devs.iter().map(|d| format!("\"{d}\"")).collect();
        out.push_str(&format!(
            "  flowtable f {{\n    hook ingress priority 0;\n    devices = {{ {} }};\n  }}\n",
            quoted.join(", ")
        ));
    }

    let inet_chains: &[(&str, &str, &str, &str, i32)] = &[
        ("raw", "prerouting", "raw_prerouting", "filter", -300),
        ("raw", "output", "raw_output", "filter", -300),
        ("mangle", "prerouting", "mangle_prerouting", "filter", -150),
        ("mangle", "input", "mangle_input", "filter", -150),
        ("mangle", "forward", "mangle_forward", "filter", -150),
        ("mangle", "output", "mangle_output", "route", -150),
        (
            "mangle",
            "postrouting",
            "mangle_postrouting",
            "filter",
            -150,
        ),
        ("filter", "input", "input", "filter", 0),
        ("filter", "forward", "forward", "filter", 0),
        ("filter", "output", "output", "filter", 0),
    ];

    // Collect user-defined custom chains for inet tables (filter, mangle, raw)
    let mut inet_custom: BTreeSet<(String, String)> = BTreeSet::new();
    for rule in state.firewall_rules.iter().filter(|r| !r.disabled) {
        if matches!(rule.table.as_str(), "filter" | "mangle" | "raw") {
            let builtin = inet_chains
                .iter()
                .any(|&(t, c, _, _, _)| t == rule.table && c == rule.chain);
            if !builtin {
                inet_custom.insert((rule.table.clone(), rule.chain.clone()));
            }
            if rule.action == "jump"
                && let Some(tgt) = rule.params.get("jump-target")
            {
                inet_custom.insert((rule.table.clone(), tgt.clone()));
            }
        }
    }
    for (tbl, ch) in &inet_custom {
        let cid = custom_chain_id(tbl, ch)?;
        out.push_str(&format!("  chain {cid} {{\n"));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == *tbl && r.chain == *ch)
        {
            let expr = compile_rule_expr(rule, state, &defined_sets)?;
            out.push_str(&format!("    {expr}\n"));
        }
        out.push_str("  }\n");
    }

    for &(table, ros_chain, nft_chain, kind, prio) in inet_chains {
        out.push_str(&format!("  chain {nft_chain} {{\n"));
        out.push_str(&format!(
            "    type {kind} hook {ros_chain} priority {prio}; policy accept;\n"
        ));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == table && r.chain == ros_chain)
        {
            let expr = compile_rule_expr(rule, state, &defined_sets)?;
            out.push_str(&format!("    {expr}\n"));
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n\n");

    // 2. ip openros_nat (user chains + dstnat, srcnat, input, output)
    out.push_str("table ip openros_nat {\n");
    let nat_chains: &[(&str, &str, i32)] = &[
        ("dstnat", "prerouting", -100),
        ("srcnat", "postrouting", 100),
        ("input", "input", 100),
        ("output", "output", -100),
    ];
    let mut nat_custom: BTreeSet<String> = BTreeSet::new();
    for rule in state
        .firewall_rules
        .iter()
        .filter(|r| !r.disabled && r.table == "nat")
    {
        if !nat_chains.iter().any(|&(c, _, _)| c == rule.chain) {
            nat_custom.insert(rule.chain.clone());
        }
        if rule.action == "jump"
            && let Some(tgt) = rule.params.get("jump-target")
        {
            nat_custom.insert(tgt.clone());
        }
    }
    for ch in &nat_custom {
        let cid = custom_chain_id("nat", ch)?;
        out.push_str(&format!("  chain {cid} {{\n"));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == "nat" && r.chain == *ch)
        {
            let expr = compile_rule_expr(rule, state, &defined_sets)?;
            out.push_str(&format!("    {expr}\n"));
        }
        out.push_str("  }\n");
    }
    for &(ros_chain, hook, prio) in nat_chains {
        out.push_str(&format!("  chain {ros_chain} {{\n"));
        out.push_str(&format!(
            "    type nat hook {hook} priority {prio}; policy accept;\n"
        ));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == "nat" && r.chain == ros_chain)
        {
            let expr = compile_rule_expr(rule, state, &defined_sets)?;
            out.push_str(&format!("    {expr}\n"));
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");

    // 3. IPv6 Firewall (`table ip6 openros_v6`) when IPv6 firewall rules or address-lists exist
    let v6_tables = [
        "ipv6/firewall/filter",
        "ipv6/firewall/nat",
        "ipv6/firewall/mangle",
        "ipv6/firewall/raw",
        "ipv6/firewall/address-list",
    ];
    let has_v6_fw = v6_tables
        .iter()
        .any(|t| state.generic_tables.get(*t).is_some_and(|v| !v.is_empty()));
    // [D-11] Always flush `table ip6 openros_v6` even when no IPv6 rules remain, so deleting
    // the last IPv6 rule removes it from the kernel immediately.
    out.push_str("\ntable ip6 openros_v6\ndelete table ip6 openros_v6\n");
    if has_v6_fw {
        out.push_str("table ip6 openros_v6 {\n");
        let mut sets6: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(rows) = state.generic_tables.get("ipv6/firewall/address-list") {
            for r in rows {
                if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                    continue;
                }
                if let (Some(list), Some(addr)) = (r.get("list"), r.get("address")) {
                    let set_id = format!("v6_{}", address_list_set_name(list)?);
                    sets6.entry(set_id).or_default().push(addr.clone());
                }
            }
        }
        // [D-13] Pre-register any referenced IPv6 address-list as an empty set so
        // non-existent or all-disabled lists match nothing instead of widening or aborting nft.
        for tbl_key in [
            "ipv6/firewall/raw",
            "ipv6/firewall/mangle",
            "ipv6/firewall/filter",
            "ipv6/firewall/nat",
        ] {
            if let Some(rows) = state.generic_tables.get(tbl_key) {
                for r in rows {
                    if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                        continue;
                    }
                    for lk in ["src-address-list", "dst-address-list"] {
                        if let Some(val) = r.get(lk).filter(|s| !s.is_empty()) {
                            let (_, name) = split_negation(val);
                            let sid = format!("v6_{}", address_list_set_name(name)?);
                            sets6.entry(sid).or_default();
                        }
                    }
                }
            }
        }
        for (sid, elems) in &sets6 {
            out.push_str(&format!(
                "  set {sid} {{\n    type ipv6_addr\n    flags interval\n"
            ));
            if !elems.is_empty() {
                out.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
            }
            out.push_str("  }\n");
        }
        let v6_chains: &[(&str, &str, &str, &str, i32)] = &[
            (
                "ipv6/firewall/raw",
                "prerouting",
                "raw_prerouting",
                "filter",
                -300,
            ),
            (
                "ipv6/firewall/mangle",
                "prerouting",
                "mangle_prerouting",
                "filter",
                -150,
            ),
            ("ipv6/firewall/filter", "input", "input", "filter", 0),
            ("ipv6/firewall/filter", "forward", "forward", "filter", 0),
            ("ipv6/firewall/filter", "output", "output", "filter", 0),
            ("ipv6/firewall/nat", "dstnat", "dstnat", "nat", -100),
            ("ipv6/firewall/nat", "srcnat", "srcnat", "nat", 100),
        ];
        const V6_ALLOWED_KEYS: &[&str] = &[
            ".id",
            "chain",
            "action",
            "protocol",
            "src-address",
            "dst-address",
            "src-port",
            "dst-port",
            "in-interface",
            "out-interface",
            "src-address-list",
            "dst-address-list",
            "connection-state",
            "log",
            "log-prefix",
            "disabled",
            "comment",
            "numbers",
        ];
        for &(tbl_key, ros_ch, nft_ch, kind, prio) in v6_chains {
            let hook = match ros_ch {
                "dstnat" => "prerouting",
                "srcnat" => "postrouting",
                other => other,
            };
            out.push_str(&format!("  chain {nft_ch} {{\n"));
            out.push_str(&format!(
                "    type {kind} hook {hook} priority {prio}; policy accept;\n"
            ));
            if let Some(rows) = state.generic_tables.get(tbl_key) {
                for r in rows {
                    if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                        continue;
                    }
                    if r.get("chain").map(String::as_str) != Some(ros_ch) {
                        continue;
                    }
                    // [D-13] Reject unknown/unsupported IPv6 matcher keys so rules never silently widen
                    for (k, v) in r {
                        if !v.is_empty() && !V6_ALLOWED_KEYS.contains(&k.as_str()) {
                            return Err(format!(
                                "unsupported IPv6 firewall matcher/property '{k}'"
                            ));
                        }
                    }
                    let mut terms: Vec<String> = Vec::new();
                    if let Some(cs) = r.get("connection-state").filter(|s| !s.is_empty()) {
                        terms.push(format_ct_state(cs)?);
                    }
                    if let Some(in_if) = r.get("in-interface").filter(|s| !s.is_empty()) {
                        let (neg, n) = split_negation(in_if);
                        validate_iface_name(n)?;
                        terms.push(format!("iifname {}\"{n}\"", if neg { "!= " } else { "" }));
                    }
                    if let Some(out_if) = r.get("out-interface").filter(|s| !s.is_empty()) {
                        let (neg, n) = split_negation(out_if);
                        validate_iface_name(n)?;
                        terms.push(format!("oifname {}\"{n}\"", if neg { "!= " } else { "" }));
                    }
                    let mut pp: Option<&'static str> = None;
                    if let Some(p) = r.get("protocol").filter(|s| !s.is_empty()) {
                        let (neg, val) = split_negation(p);
                        let low = val.to_ascii_lowercase();
                        let np = match low.as_str() {
                            "icmpv6" | "icmp" | "58" => "icmpv6".to_string(),
                            "tcp" | "6" => {
                                if !neg {
                                    pp = Some("tcp");
                                }
                                "tcp".to_string()
                            }
                            "udp" | "17" => {
                                if !neg {
                                    pp = Some("udp");
                                }
                                "udp".to_string()
                            }
                            other => other.to_string(),
                        };
                        terms.push(format!("meta l4proto {}{np}", if neg { "!= " } else { "" }));
                    }
                    if let Some(src) = r.get("src-address").filter(|s| !s.is_empty()) {
                        let (neg, v) = split_negation(src);
                        terms.push(format!("ip6 saddr {}{v}", if neg { "!= " } else { "" }));
                    }
                    if let Some(dst) = r.get("dst-address").filter(|s| !s.is_empty()) {
                        let (neg, v) = split_negation(dst);
                        terms.push(format!("ip6 daddr {}{v}", if neg { "!= " } else { "" }));
                    }
                    if let Some(sal) = r.get("src-address-list").filter(|s| !s.is_empty()) {
                        let (neg, name) = split_negation(sal);
                        let sid = format!("v6_{}", address_list_set_name(name)?);
                        terms.push(format!("ip6 saddr {}@{sid}", if neg { "!= " } else { "" }));
                    }
                    if let Some(dal) = r.get("dst-address-list").filter(|s| !s.is_empty()) {
                        let (neg, name) = split_negation(dal);
                        let sid = format!("v6_{}", address_list_set_name(name)?);
                        terms.push(format!("ip6 daddr {}@{sid}", if neg { "!= " } else { "" }));
                    }
                    if let Some(sp) = r.get("src-port").filter(|s| !s.is_empty()) {
                        let Some(proto) = pp else {
                            return Err(
                                "IPv6 src-port requires protocol=tcp or protocol=udp".into()
                            );
                        };
                        let (neg, pe) = format_ports(sp)?;
                        terms.push(format!(
                            "{proto} sport {}{pe}",
                            if neg { "!= " } else { "" }
                        ));
                    }
                    if let Some(dp) = r.get("dst-port").filter(|s| !s.is_empty()) {
                        let Some(proto) = pp else {
                            return Err(
                                "IPv6 dst-port requires protocol=tcp or protocol=udp".into()
                            );
                        };
                        let (neg, pe) = format_ports(dp)?;
                        terms.push(format!(
                            "{proto} dport {}{pe}",
                            if neg { "!= " } else { "" }
                        ));
                    }
                    if matches!(r.get("log").map(String::as_str), Some("yes" | "true")) {
                        let prefix = r
                            .get("log-prefix")
                            .map(|s| s.replace('"', ""))
                            .unwrap_or_else(|| "openros-v6: ".into());
                        terms.push(format!("log prefix \"{prefix}\""));
                    }
                    terms.push("counter".into());
                    // [D-12] Never fall back to `accept` for unknown IPv6 actions; support `log`/`return`.
                    match r.get("action").map(String::as_str).unwrap_or("accept") {
                        "accept" => terms.push("accept".into()),
                        "drop" => terms.push("drop".into()),
                        "reject" => terms.push("reject".into()),
                        "return" => terms.push("return".into()),
                        "masquerade" => terms.push("masquerade".into()),
                        "notrack" => terms.push("notrack".into()),
                        "log" => {
                            let prefix = r
                                .get("log-prefix")
                                .map(|s| s.replace('"', ""))
                                .unwrap_or_else(|| "openros-v6: ".into());
                            terms.push(format!("log prefix \"{prefix}\""));
                        }
                        other => {
                            return Err(format!("unsupported IPv6 firewall action '{other}'"));
                        }
                    }
                    if let Some(id) = r.get(".id") {
                        terms.push(format!("comment \"{}\"", id.replace('"', "")));
                    }
                    out.push_str(&format!("    {}\n", terms.join(" ")));
                }
            }
            out.push_str("  }\n");
        }
        out.push_str("}\n");
    }

    // 4. Bridge L2 Firewall (`table bridge openros_bridge`) when bridge filter/nat rules exist
    let has_br_fw = ["interface/bridge/filter", "interface/bridge/nat"]
        .iter()
        .any(|t| state.generic_tables.get(*t).is_some_and(|v| !v.is_empty()));
    if has_br_fw {
        out.push_str("\ntable bridge openros_bridge\ndelete table bridge openros_bridge\n");
        out.push_str("table bridge openros_bridge {\n");
        for &(ch, hook) in &[
            ("input", "input"),
            ("forward", "forward"),
            ("output", "output"),
        ] {
            out.push_str(&format!(
                "  chain {ch} {{\n    type filter hook {hook} priority -200; policy accept;\n"
            ));
            if let Some(rows) = state.generic_tables.get("interface/bridge/filter") {
                for r in rows {
                    if r.get("disabled").map(String::as_str) == Some("yes")
                        || r.get("chain").map(String::as_str) != Some(ch)
                    {
                        continue;
                    }
                    let mut terms: Vec<String> = Vec::new();
                    if let Some(iif) = r.get("in-interface") {
                        validate_iface_name(iif)?;
                        terms.push(format!("iifname \"{iif}\""));
                    }
                    if let Some(mp) = r.get("mac-protocol") {
                        let mp_lc = mp.to_ascii_lowercase();
                        let eth_t = match mp_lc.as_str() {
                            "ip" | "ipv4" => "0x0800",
                            "ipv6" => "0x86dd",
                            "arp" => "0x0806",
                            "vlan" => "0x8100",
                            other => other,
                        };
                        terms.push(format!("ether type {eth_t}"));
                    }
                    terms.push("counter".into());
                    let act = match r.get("action").map(String::as_str).unwrap_or("accept") {
                        "drop" => "drop",
                        _ => "accept",
                    };
                    terms.push(act.into());
                    out.push_str(&format!("    {}\n", terms.join(" ")));
                }
            }
            out.push_str("  }\n");
        }
        out.push_str("}\n");
    }

    // 5. Hotspot Captive Portal (`table ip openros_hotspot`) when enabled Hotspot servers exist
    let active_hs_ifaces: Vec<String> = state
        .generic_tables
        .get("ip/hotspot")
        .map(|rows| {
            rows.iter()
                .filter(|r| r.get("disabled").map(String::as_str) != Some("yes"))
                .filter_map(|r| r.get("interface").filter(|s| !s.trim().is_empty()).cloned())
                .collect()
        })
        .unwrap_or_default();

    out.push_str("\ntable ip openros_hotspot\ndelete table ip openros_hotspot\n");
    if !active_hs_ifaces.is_empty() {
        let mut auth_ips: Vec<String> = Vec::new();
        let mut blocked_ips: Vec<String> = Vec::new();

        if let Some(rows) = state.generic_tables.get("ip/hotspot/active") {
            for r in rows {
                if let Some(ip) = r.get("address")
                    && let Ok(clean) = validate_ipv4_or_cidr_or_range(ip)
                    && !auth_ips.contains(&clean)
                {
                    auth_ips.push(clean);
                }
            }
        }
        if let Some(rows) = state.generic_tables.get("ip/hotspot/ip-binding") {
            for r in rows {
                if r.get("disabled").map(String::as_str) == Some("yes") {
                    continue;
                }
                if let Some(ip) = r.get("address")
                    && let Ok(clean) = validate_ipv4_or_cidr_or_range(ip)
                {
                    match r.get("type").map(String::as_str).unwrap_or("regular") {
                        "bypassed" => {
                            if !auth_ips.contains(&clean) {
                                auth_ips.push(clean);
                            }
                        }
                        "blocked" => {
                            if !blocked_ips.contains(&clean) {
                                blocked_ips.push(clean);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        out.push_str("table ip openros_hotspot {\n");
        out.push_str("  set hs_authorized {\n    type ipv4_addr\n    flags interval\n");
        if !auth_ips.is_empty() {
            out.push_str(&format!("    elements = {{ {} }}\n", auth_ips.join(", ")));
        }
        out.push_str("  }\n");
        out.push_str("  set hs_blocked {\n    type ipv4_addr\n    flags interval\n");
        if !blocked_ips.is_empty() {
            out.push_str(&format!(
                "    elements = {{ {} }}\n",
                blocked_ips.join(", ")
            ));
        }
        out.push_str("  }\n");

        // NAT prerouting: redirect unauthorized guest HTTP traffic to router captive portal (:80)
        out.push_str("  chain hs_prerouting {\n");
        out.push_str("    type nat hook prerouting priority -105; policy accept;\n");
        for iface in &active_hs_ifaces {
            if validate_iface_name(iface).is_err() {
                continue;
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_authorized return\n"
            ));
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_blocked return\n"
            ));
            // Allow walled-garden IP accept destinations without redirecting
            if let Some(wg_rows) = state.generic_tables.get("ip/hotspot/walled-garden/ip") {
                for r in wg_rows {
                    if r.get("disabled").map(String::as_str) == Some("yes")
                        || r.get("action").map(String::as_str).unwrap_or("accept") != "accept"
                    {
                        continue;
                    }
                    if let Some(dst) = r.get("dst-address")
                        && let Ok(clean) = validate_ipv4_or_cidr_or_range(dst)
                    {
                        out.push_str(&format!(
                            "    iifname \"{iface}\" ip daddr {clean} return\n"
                        ));
                    }
                }
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" fib daddr type != local tcp dport 80 redirect to :80\n"
            ));
        }
        out.push_str("  }\n");

        // Forward filter: permit authorized, DNS, DHCP, and walled-garden IPs; block unauthorized guests
        out.push_str("  chain hs_forward {\n");
        out.push_str("    type filter hook forward priority -5; policy accept;\n");
        for iface in &active_hs_ifaces {
            if validate_iface_name(iface).is_err() {
                continue;
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_blocked counter drop\n"
            ));
            out.push_str(&format!(
                "    iifname \"{iface}\" ct state established,related accept\n"
            ));
            out.push_str(&format!(
                "    iifname \"{iface}\" udp dport {{ 53, 67 }} accept\n"
            ));
            out.push_str(&format!("    iifname \"{iface}\" tcp dport 53 accept\n"));
            if let Some(wg_rows) = state.generic_tables.get("ip/hotspot/walled-garden/ip") {
                for r in wg_rows {
                    if r.get("disabled").map(String::as_str) == Some("yes") {
                        continue;
                    }
                    let act = match r.get("action").map(String::as_str).unwrap_or("accept") {
                        "drop" => "drop",
                        "reject" => "reject",
                        _ => "accept",
                    };
                    let mut terms = vec![format!("iifname \"{iface}\"")];
                    if let Some(src) = r.get("src-address")
                        && let Ok(clean) = validate_ipv4_or_cidr_or_range(src)
                    {
                        terms.push(format!("ip saddr {clean}"));
                    }
                    if let Some(dst) = r.get("dst-address")
                        && let Ok(clean) = validate_ipv4_or_cidr_or_range(dst)
                    {
                        terms.push(format!("ip daddr {clean}"));
                    }
                    if terms.len() > 1 {
                        terms.push(act.into());
                        out.push_str(&format!("    {}\n", terms.join(" ")));
                    }
                }
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_authorized accept\n"
            ));
            out.push_str(&format!("    iifname \"{iface}\" counter drop\n"));
        }
        out.push_str("  }\n");
        out.push_str("}\n");
    }

    Ok(out)
}

/// Parse `nft -j list ruleset` JSON output into `rule_id -> (packets, bytes)`.
pub fn parse_nft_counters_json(raw_json: &str) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return out;
    };
    let Some(items) = root.get("nftables").and_then(|v| v.as_array()) else {
        return out;
    };
    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let table = rule.get("table").and_then(|v| v.as_str()).unwrap_or("");
        if table != "openros" && table != "openros_nat" && table != "openros_v6" {
            continue;
        }
        let Some(comment) = rule.get("comment").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(exprs) = rule.get("expr").and_then(|v| v.as_array()) else {
            continue;
        };
        for expr in exprs {
            if let Some(cnt) = expr.get("counter") {
                let packets = cnt.get("packets").and_then(|v| v.as_u64()).unwrap_or(0);
                let bytes = cnt.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                out.insert(comment.to_string(), (packets, bytes));
            }
        }
    }
    out
}

/// Query live per-rule packet & byte counters from kernel `nftables` (`nft -j list ruleset`).
pub fn read_nft_rule_counters() -> BTreeMap<String, (u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = std::process::Command::new("nft")
            .args(["-j", "list", "ruleset"])
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            return parse_nft_counters_json(&text);
        }
    }
    BTreeMap::new()
}

/// Atomically apply the rendered `nftables` script via `nft -f -` on Linux.
/// Returns the applied script on success.
pub fn apply_nftables(state: &StateSnapshot) -> Result<String, String> {
    let script = render_nftables(state)?;
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = match Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Minimal rootfs without userspace `nft` binary: keep rules persisted & exportable.
                return Ok(script);
            }
            Err(e) => return Err(format!("failed to spawn nft: {e}")),
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("failed to write nft script: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on nft: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("nft apply failed: {}", stderr.trim()));
        }
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::{MockBackend, SystemBackend};

    #[test]
    fn renders_filter_nat_conntrack_and_interface_list_include_exclude() {
        let mut backend = MockBackend::new();
        backend
            .add_interface_list("ALL_LAN".into(), "all".into(), "WAN".into(), String::new())
            .unwrap();
        backend
            .add_interface_list("WAN".into(), String::new(), String::new(), String::new())
            .unwrap();
        backend
            .add_interface_list_member("WAN".into(), "ether1".into(), String::new())
            .unwrap();
        backend
            .add_address_list("mgmt".into(), "192.168.88.0/24".into(), String::new())
            .unwrap();

        let mut p1 = BTreeMap::new();
        p1.insert(
            "connection-state".into(),
            "established,related,untracked".into(),
        );
        backend
            .add_firewall_rule(
                "filter",
                "forward".into(),
                "accept".into(),
                p1,
                String::new(),
            )
            .unwrap();

        let mut p2 = BTreeMap::new();
        p2.insert("in-interface-list".into(), "WAN".into());
        p2.insert("src-address-list".into(), "!mgmt".into());
        backend
            .add_firewall_rule("filter", "forward".into(), "drop".into(), p2, String::new())
            .unwrap();

        let mut p3 = BTreeMap::new();
        p3.insert("out-interface-list".into(), "WAN".into());
        backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "masquerade".into(),
                p3,
                String::new(),
            )
            .unwrap();

        let mut p4 = BTreeMap::new();
        p4.insert("in-interface-list".into(), "ALL_LAN".into());
        p4.insert("protocol".into(), "tcp".into());
        p4.insert("dst-port".into(), "80,443".into());
        backend
            .add_firewall_rule("filter", "input".into(), "accept".into(), p4, String::new())
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(script.contains("table inet openros {"));
        assert!(script.contains("table ip openros_nat {"));
        assert!(script.contains("ct state { established, related, untracked } counter accept"));
        assert!(script.contains("iifname { \"ether1\" } ip saddr != @addr_6d676d74 counter drop"));
        assert!(script.contains("oifname { \"ether1\" } counter masquerade"));
        // ALL_LAN = all - WAN = { ether2 }
        assert!(script.contains(
            "iifname { \"ether2\" } meta l4proto tcp tcp dport { 80, 443 } counter accept"
        ));
    }

    #[test]
    fn rejects_conntrack_in_raw_and_ports_without_l4_protocol() {
        let mut backend = MockBackend::new();
        let mut raw_params = BTreeMap::new();
        raw_params.insert("connection-state".into(), "established".into());
        backend
            .add_firewall_rule(
                "raw",
                "prerouting".into(),
                "drop".into(),
                raw_params,
                String::new(),
            )
            .unwrap();
        assert!(render_nftables(&backend.snapshot()).is_err());

        let mut backend2 = MockBackend::new();
        let mut bad_port = BTreeMap::new();
        bad_port.insert("dst-port".into(), "443".into());
        backend2
            .add_firewall_rule(
                "filter",
                "input".into(),
                "accept".into(),
                bad_port,
                String::new(),
            )
            .unwrap();
        assert!(render_nftables(&backend2.snapshot()).is_err());
    }

    #[test]
    fn renders_fasttrack_flowtable_custom_jump_mangle_and_parses_counters() {
        let mut backend = MockBackend::new();
        let mut ft = BTreeMap::new();
        ft.insert("connection-state".into(), "established,related".into());
        backend
            .add_firewall_rule(
                "filter",
                "forward".into(),
                "fasttrack-connection".into(),
                ft,
                String::new(),
            )
            .unwrap();
        let mut jmp = BTreeMap::new();
        jmp.insert("jump-target".into(), "custom-in".into());
        backend
            .add_firewall_rule("filter", "input".into(), "jump".into(), jmp, String::new())
            .unwrap();
        backend
            .add_firewall_rule(
                "filter",
                "custom-in".into(),
                "accept".into(),
                BTreeMap::new(),
                String::new(),
            )
            .unwrap();
        let mut mgl = BTreeMap::new();
        mgl.insert("new-packet-mark".into(), "voip".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "mark-packet".into(),
                mgl,
                String::new(),
            )
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(script.contains("flowtable f {"));
        assert!(script.contains("flow offload @f"));
        assert!(script.contains("jump usr_filter_"));
        assert!(script.contains("chain usr_filter_"));
        assert!(script.contains("meta mark set 0x"));

        let sample_json = r#"{"nftables":[{"rule":{"table":"openros","comment":"*1","expr":[{"counter":{"packets":42,"bytes":4096}}]}}]}"#;
        let cnt = parse_nft_counters_json(sample_json);
        assert_eq!(cnt.get("*1"), Some(&(42, 4096)));
    }

    #[test]
    fn renders_cgnat_netmap_same_and_masquerade_port_ranges() {
        let mut backend = MockBackend::new();

        let mut nm_src = BTreeMap::new();
        nm_src.insert("src-address".into(), "10.0.0.0/24".into());
        nm_src.insert("to-addresses".into(), "198.51.100.0/24".into());
        backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "netmap".into(),
                nm_src,
                String::new(),
            )
            .unwrap();

        let mut nm_dst = BTreeMap::new();
        nm_dst.insert("dst-address".into(), "198.51.100.0/24".into());
        nm_dst.insert("to-addresses".into(), "10.0.0.0/24".into());
        backend
            .add_firewall_rule(
                "nat",
                "dstnat".into(),
                "netmap".into(),
                nm_dst,
                String::new(),
            )
            .unwrap();

        let mut same = BTreeMap::new();
        same.insert("src-address".into(), "100.64.0.0/22".into());
        same.insert("to-addresses".into(), "203.0.113.1-203.0.113.14".into());
        backend
            .add_firewall_rule("nat", "srcnat".into(), "same".into(), same, String::new())
            .unwrap();

        let mut masq = BTreeMap::new();
        masq.insert("protocol".into(), "tcp".into());
        masq.insert("to-ports".into(), "10000-60000".into());
        backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "masquerade".into(),
                masq,
                String::new(),
            )
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(
            script.contains("snat ip prefix to ip saddr map { 10.0.0.0/24 : 198.51.100.0/24 }")
        );
        assert!(
            script.contains("dnat ip prefix to ip daddr map { 198.51.100.0/24 : 10.0.0.0/24 }")
        );
        assert!(script.contains("snat to 203.0.113.1-203.0.113.14 persistent"));
        assert!(script.contains("masquerade to :10000-60000"));
    }
}
