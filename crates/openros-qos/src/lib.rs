//! RouterOS QoS (`/queue simple`, `/queue tree`, `/queue type`) to Linux `tc` translator
//! and live dataplane applier.
//!
//! - Built-in RouterOS 7 default queue types (`default`, `default-small`, `ethernet-default`,
//!   `wireless-default`, `synchronous-default`, `hotspot-default`, `pcq-upload-default`,
//!   `pcq-download-default`, `only-hardware-queue`, `multi-queue-ethernet-default`,
//!   `fq-codel-default`, `cake-default`).
//! - Parses RouterOS bitrates (`500k`, `10M`, `1G`, `10M/50M` upload/download).
//! - Generates and applies Linux `tc` HTB + leaf qdiscs + `u32`/`fw` traffic filters so
//!   bandwidth shaping actually enforces upload/download limits on routed interfaces.
//! - Reads live `tc -s class show` byte/packet/drop/rate counters for WinBox 4 & CLI.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QueueKind {
    Bfifo,
    Pfifo,
    Red,
    Sfq,
    Pcq,
    MqPfifo,
    None,
    Codel,
    FqCodel,
    Cake,
}

impl QueueKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bfifo" => Some(Self::Bfifo),
            "pfifo" => Some(Self::Pfifo),
            "red" => Some(Self::Red),
            "sfq" => Some(Self::Sfq),
            "pcq" => Some(Self::Pcq),
            "mq-pfifo" | "mq pfifo" => Some(Self::MqPfifo),
            "none" => Some(Self::None),
            "codel" => Some(Self::Codel),
            "fq-codel" | "fq codel" | "fq_codel" => Some(Self::FqCodel),
            "cake" => Some(Self::Cake),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bfifo => "bfifo",
            Self::Pfifo => "pfifo",
            Self::Red => "red",
            Self::Sfq => "sfq",
            Self::Pcq => "pcq",
            Self::MqPfifo => "mq-pfifo",
            Self::None => "none",
            Self::Codel => "codel",
            Self::FqCodel => "fq-codel",
            Self::Cake => "cake",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueType {
    pub name: String,
    pub kind: QueueKind,
    #[serde(default)]
    pub cake_diffserv: String,
    #[serde(default)]
    pub cake_flowmode: String,
    #[serde(default)]
    pub cake_rtt: String,
    #[serde(default)]
    pub fq_codel_quantum: Option<u32>,
    #[serde(default)]
    pub pfifo_limit: Option<u32>,
    #[serde(default)]
    pub bfifo_limit: Option<u32>,
    #[serde(default)]
    pub sfq_perturb: Option<u32>,
    #[serde(default)]
    pub sfq_allot: Option<u32>,
    #[serde(default)]
    pub is_builtin: bool,
}

impl QueueType {
    fn builtin(name: &str, kind: QueueKind, pfifo_limit: Option<u32>) -> Self {
        Self {
            name: name.into(),
            kind,
            cake_diffserv: String::new(),
            cake_flowmode: String::new(),
            cake_rtt: String::new(),
            fq_codel_quantum: None,
            pfifo_limit,
            bfifo_limit: None,
            sfq_perturb: None,
            sfq_allot: None,
            is_builtin: true,
        }
    }
}

/// Built-in default RouterOS 7 queue types (always present on a fresh router).
pub fn default_queue_types() -> Vec<QueueType> {
    vec![
        QueueType::builtin("default", QueueKind::Pfifo, Some(50)),
        QueueType::builtin("ethernet-default", QueueKind::Pfifo, Some(50)),
        QueueType::builtin("wireless-default", QueueKind::Sfq, None),
        QueueType::builtin("synchronous-default", QueueKind::Red, None),
        QueueType::builtin("hotspot-default", QueueKind::Sfq, None),
        QueueType::builtin("pcq-upload-default", QueueKind::Pcq, None),
        QueueType::builtin("pcq-download-default", QueueKind::Pcq, None),
        QueueType::builtin("only-hardware-queue", QueueKind::None, None),
        QueueType::builtin("multi-queue-ethernet-default", QueueKind::MqPfifo, Some(50)),
        QueueType::builtin("default-small", QueueKind::Pfifo, Some(10)),
        QueueType::builtin("fq-codel-default", QueueKind::FqCodel, None),
        QueueType::builtin("cake-default", QueueKind::Cake, None),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleQueue {
    pub name: String,
    pub target: String,
    #[serde(default)]
    pub dst: String,
    pub max_limit: String, // "upload/download" e.g. "10M/50M"
    #[serde(default)]
    pub limit_at: String,
    #[serde(default = "default_prio")]
    pub priority: u8,
    #[serde(default)]
    pub queue_type: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeQueue {
    pub name: String,
    pub parent: String,
    pub packet_mark: String,
    pub max_limit: String,
    #[serde(default)]
    pub limit_at: String,
    #[serde(default = "default_prio")]
    pub priority: u8,
    #[serde(default)]
    pub queue_type: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcClassStats {
    pub bytes: u64,
    pub packets: u64,
    pub dropped: u64,
    pub rate_bps: u64,
}

fn default_prio() -> u8 {
    8
}

/// Parse a RouterOS bitrate (`0`, `500k`, `10M`, `1G`, or bare bps) into bits per second.
pub fn parse_rate_bps(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" || s.eq_ignore_ascii_case("unlimited") {
        return Ok(0);
    }
    let (num_s, mult) = match s.chars().last() {
        Some('k' | 'K') => (&s[..s.len() - 1], 1_000u64),
        Some('m' | 'M') => (&s[..s.len() - 1], 1_000_000u64),
        Some('g' | 'G') => (&s[..s.len() - 1], 1_000_000_000u64),
        _ => (s, 1u64),
    };
    let n: u64 = num_s
        .parse()
        .map_err(|_| format!("invalid QoS rate '{raw}'"))?;
    Ok(n.saturating_mul(mult))
}

/// Format bits-per-second into compact RouterOS notation (`0`, `500k`, `10M`, `1G`).
pub fn format_rate_bps(bps: u64) -> String {
    if bps == 0 {
        "0".into()
    } else if bps.is_multiple_of(1_000_000_000) {
        format!("{}G", bps / 1_000_000_000)
    } else if bps.is_multiple_of(1_000_000) {
        format!("{}M", bps / 1_000_000)
    } else if bps.is_multiple_of(1_000) {
        format!("{}k", bps / 1_000)
    } else {
        bps.to_string()
    }
}

/// Parse `"upload/download"` or single `"upload"` rate string into `(upload_bps, download_bps)`.
pub fn parse_up_down_bps(raw: &str) -> Result<(u64, u64), String> {
    if let Some((up, down)) = raw.split_once('/') {
        Ok((parse_rate_bps(up)?, parse_rate_bps(down)?))
    } else {
        let up = parse_rate_bps(raw)?;
        Ok((up, 0))
    }
}

/// Deterministic HTB class minor IDs for Simple Queues (`0x10 + idx*2` download, `+1` upload).
pub fn simple_queue_class_ids(idx: usize) -> (u16, u16) {
    let base = 0x0010u16.saturating_add((idx as u16).saturating_mul(2));
    (base, base.saturating_add(1))
}

/// Deterministic HTB class minor ID for Queue Tree (`0x400 + idx`).
pub fn tree_queue_class_id(idx: usize) -> u16 {
    0x0400u16.saturating_add(idx as u16)
}

/// Render a leaf `tc qdisc` specification for a [`QueueType`].
pub fn render_leaf_qdisc(qt: &QueueType) -> String {
    match qt.kind {
        QueueKind::Cake => {
            let mut parts = vec!["cake".to_string()];
            if !qt.cake_diffserv.is_empty() {
                parts.push(qt.cake_diffserv.clone());
            } else {
                parts.push("diffserv3".into());
            }
            if !qt.cake_flowmode.is_empty() {
                parts.push(qt.cake_flowmode.clone());
            } else {
                parts.push("triple-isolate".into());
            }
            if !qt.cake_rtt.is_empty() {
                parts.push(format!("rtt {}", qt.cake_rtt));
            }
            parts.join(" ")
        }
        QueueKind::FqCodel => {
            let q = qt.fq_codel_quantum.unwrap_or(1514);
            format!("fq_codel quantum {q} ecn")
        }
        QueueKind::Codel => "fq_codel".to_string(),
        QueueKind::Sfq => format!("sfq perturb {}", qt.sfq_perturb.unwrap_or(5)),
        QueueKind::Pfifo | QueueKind::MqPfifo => {
            format!("pfifo limit {}", qt.pfifo_limit.unwrap_or(50))
        }
        QueueKind::Bfifo => format!("bfifo limit {}", qt.bfifo_limit.unwrap_or(15000)),
        QueueKind::Red => "fq_codel ecn".to_string(),
        QueueKind::Pcq => "fq_codel flows 1024".to_string(),
        QueueKind::None => "pfifo limit 1000".to_string(),
    }
}

fn normalize_cidr(raw: &str) -> Option<(String, bool)> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some((ip_s, pfx_s)) = t.split_once('/') {
        if ip_s.parse::<std::net::Ipv4Addr>().is_ok() && pfx_s.parse::<u8>().is_ok_and(|p| p <= 32)
        {
            return Some((t.to_string(), false));
        }
        if ip_s.parse::<std::net::Ipv6Addr>().is_ok() && pfx_s.parse::<u8>().is_ok_and(|p| p <= 128)
        {
            return Some((t.to_string(), true));
        }
        return None;
    }
    if t.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some((format!("{t}/32"), false));
    }
    if t.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((format!("{t}/128"), true));
    }
    None
}

fn packet_mark_to_fwmark(mark: &str) -> u32 {
    if let Ok(n) = mark.trim().parse::<u32>()
        && n > 0
    {
        return n;
    }
    if let Some(hex) = mark.trim().strip_prefix("0x")
        && let Ok(n) = u32::from_str_radix(hex, 16)
        && n > 0
    {
        return n;
    }
    // Stable FNV-1a 24-bit non-zero mark matching firewall packet marks
    let mut h: u32 = 0x811c_9dc5;
    for b in mark.trim().as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    (h & 0x00FF_FFFF).max(1)
}

/// Render a `tc -batch -` script configuring HTB classes, leaf qdiscs, and `u32`/`fw` filters
/// on `iface` (note: callers should run `tc qdisc del dev <iface> root` beforehand).
pub fn render_tc_batch(
    iface: &str,
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<String, String> {
    let mut all_types = default_queue_types();
    for t in types {
        if let Some(slot) = all_types.iter_mut().find(|x| x.name == t.name) {
            *slot = t.clone();
        } else {
            all_types.push(t.clone());
        }
    }

    let mut lines = vec![
        format!("qdisc replace dev {iface} root handle 7100: htb default 1"),
        format!(
            "class replace dev {iface} parent 7100: classid 7100:1 htb rate 100gbit ceil 100gbit"
        ),
    ];

    let mut any_rule = false;
    let mut filter_prio = 10u16;

    for (idx, q) in simple.iter().enumerate() {
        if q.disabled {
            continue;
        }
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "queue '{}' priority {} out of range (1..=8)",
                q.name, q.priority
            ));
        }
        let (up_bps, down_bps) = parse_up_down_bps(&q.max_limit)?;
        if up_bps == 0 && down_bps == 0 {
            continue;
        }
        let (lat_up, lat_down) = if q.limit_at.trim().is_empty() {
            (0, 0)
        } else {
            parse_up_down_bps(&q.limit_at).unwrap_or((0, 0))
        };

        let (cid_down, cid_up) = simple_queue_class_ids(idx);
        let qtype_name = q
            .queue_type
            .split('/')
            .next()
            .unwrap_or(&q.queue_type)
            .trim();
        let leaf = all_types
            .iter()
            .find(|t| t.name == qtype_name)
            .map(render_leaf_qdisc)
            .unwrap_or_else(|| "fq_codel ecn".to_string());

        let targets: Vec<&str> = q
            .target
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let dst_cidr = normalize_cidr(&q.dst);

        for tgt in targets {
            if tgt == iface {
                // Interface target: egress shapes download (router -> client)
                let ceil = if down_bps > 0 { down_bps } else { up_bps }.max(1_000);
                let rate = if lat_down > 0 {
                    lat_down.min(ceil)
                } else {
                    ceil
                }
                .max(1_000);
                lines.push(format!(
                    "class replace dev {iface} parent 7100:1 classid 7100:{cid_down:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                    q.priority
                ));
                lines.push(format!(
                    "qdisc replace dev {iface} parent 7100:{cid_down:x} handle {cid_down:x}: {leaf}"
                ));
                lines.push(format!(
                    "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} u32 match u32 0 0 flowid 7100:{cid_down:x}"
                ));
                filter_prio = filter_prio.saturating_add(1);
                any_rule = true;
            } else if let Some((cidr, is_v6)) = normalize_cidr(tgt) {
                let proto = if is_v6 { "ipv6" } else { "ip" };
                let ip_kw = if is_v6 { "ip6" } else { "ip" };

                if cidr == "0.0.0.0/0" || cidr == "::/0" {
                    // Catch-all target: single egress class per interface
                    let ceil = if down_bps > 0 { down_bps } else { up_bps }.max(1_000);
                    let rate = if lat_down > 0 {
                        lat_down.min(ceil)
                    } else {
                        ceil
                    }
                    .max(1_000);
                    lines.push(format!(
                        "class replace dev {iface} parent 7100:1 classid 7100:{cid_down:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                        q.priority
                    ));
                    lines.push(format!(
                        "qdisc replace dev {iface} parent 7100:{cid_down:x} handle {cid_down:x}: {leaf}"
                    ));
                    lines.push(format!(
                        "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} dst {cidr} flowid 7100:{cid_down:x}"
                    ));
                    filter_prio = filter_prio.saturating_add(1);
                    any_rule = true;
                } else {
                    // Specific IP/subnet target: Download = dst match, Upload = src match
                    if down_bps > 0 {
                        let ceil = down_bps.max(1_000);
                        let rate = if lat_down > 0 {
                            lat_down.min(ceil)
                        } else {
                            ceil
                        }
                        .max(1_000);
                        lines.push(format!(
                            "class replace dev {iface} parent 7100:1 classid 7100:{cid_down:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                            q.priority
                        ));
                        lines.push(format!(
                            "qdisc replace dev {iface} parent 7100:{cid_down:x} handle {cid_down:x}: {leaf}"
                        ));
                        let extra_dst = match &dst_cidr {
                            Some((d, dv6)) if *dv6 == is_v6 => format!(" match {ip_kw} src {d}"),
                            _ => String::new(),
                        };
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} dst {cidr}{extra_dst} flowid 7100:{cid_down:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        any_rule = true;
                    }
                    if up_bps > 0 {
                        let ceil = up_bps.max(1_000);
                        let rate = if lat_up > 0 { lat_up.min(ceil) } else { ceil }.max(1_000);
                        lines.push(format!(
                            "class replace dev {iface} parent 7100:1 classid 7100:{cid_up:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                            q.priority
                        ));
                        lines.push(format!(
                            "qdisc replace dev {iface} parent 7100:{cid_up:x} handle {cid_up:x}: {leaf}"
                        ));
                        let extra_dst = match &dst_cidr {
                            Some((d, dv6)) if *dv6 == is_v6 => format!(" match {ip_kw} dst {d}"),
                            _ => String::new(),
                        };
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} src {cidr}{extra_dst} flowid 7100:{cid_up:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        any_rule = true;
                    }
                }
            }
        }
    }

    for (t_idx, q) in tree.iter().enumerate() {
        if q.disabled {
            continue;
        }
        if q.parent != iface && q.parent != "global" {
            continue;
        }
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "tree queue '{}' priority {} out of range",
                q.name, q.priority
            ));
        }
        let ceil = parse_rate_bps(&q.max_limit)?;
        if ceil == 0 {
            continue;
        }
        let lat = if q.limit_at.trim().is_empty() {
            0
        } else {
            parse_rate_bps(&q.limit_at).unwrap_or(0)
        };
        let ceil = ceil.max(1_000);
        let rate = if lat > 0 { lat.min(ceil) } else { ceil }.max(1_000);
        let cid = tree_queue_class_id(t_idx);
        let leaf = all_types
            .iter()
            .find(|t| t.name == q.queue_type)
            .map(render_leaf_qdisc)
            .unwrap_or_else(|| "sfq perturb 5".to_string());
        lines.push(format!(
            "class replace dev {iface} parent 7100:1 classid 7100:{cid:x} htb rate {rate}bit ceil {ceil}bit prio {}",
            q.priority
        ));
        lines.push(format!(
            "qdisc replace dev {iface} parent 7100:{cid:x} handle {cid:x}: {leaf}"
        ));
        if !q.packet_mark.trim().is_empty() {
            for mark in q
                .packet_mark
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let fw = packet_mark_to_fwmark(mark);
                lines.push(format!(
                    "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} handle {fw} fw flowid 7100:{cid:x}"
                ));
                filter_prio = filter_prio.saturating_add(1);
            }
        } else if q.parent == iface {
            lines.push(format!(
                "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} u32 match u32 0 0 flowid 7100:{cid:x}"
            ));
            filter_prio = filter_prio.saturating_add(1);
        }
        any_rule = true;
    }

    if !any_rule {
        return Ok(String::new());
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn find_tc() -> Option<&'static str> {
    for p in ["/sbin/tc", "/usr/sbin/tc", "/bin/tc", "tc"] {
        if p == "tc" || std::path::Path::new(p).exists() {
            return Some(p);
        }
    }
    None
}

/// Apply all Simple Queues, Queue Trees, and Queue Types to live Linux interfaces via `tc`.
pub fn apply_tc_qos(
    ifaces: &[String],
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<(), String> {
    let Some(tc) = find_tc() else {
        return Ok(());
    };
    for iface in ifaces {
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        // Always clear previous root/ingress qdisc cleanly (ignore errors if none existed)
        let _ = Command::new(tc)
            .args(["qdisc", "del", "dev", iface, "root"])
            .output();
        let _ = Command::new(tc)
            .args(["qdisc", "del", "dev", iface, "ingress"])
            .output();

        let batch = render_tc_batch(iface, simple, tree, types)?;
        if !batch.is_empty() {
            let mut child = Command::new(tc)
                .args(["-batch", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to spawn tc: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(batch.as_bytes());
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("tc wait failed: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("tc apply failed on {iface}: {stderr}"));
            }
        }

        // Apply ingress policing for interface-targeted Simple Queues that specify upload limit
        for q in simple.iter().filter(|q| !q.disabled) {
            let targets_iface = q.target.split(',').map(str::trim).any(|t| t == iface);
            if !targets_iface {
                continue;
            }
            if let Ok((up_bps, _)) = parse_up_down_bps(&q.max_limit)
                && up_bps > 0
            {
                let burst = (up_bps / 8 / 10).clamp(16_384, 1_048_576);
                let _ = Command::new(tc)
                    .args([
                        "qdisc", "replace", "dev", iface, "handle", "ffff:", "ingress",
                    ])
                    .output();
                let _ = Command::new(tc)
                    .args([
                        "filter",
                        "replace",
                        "dev",
                        iface,
                        "parent",
                        "ffff:",
                        "protocol",
                        "ip",
                        "prio",
                        "1",
                        "u32",
                        "match",
                        "u32",
                        "0",
                        "0",
                        "police",
                        "rate",
                        &format!("{up_bps}bit"),
                        "burst",
                        &burst.to_string(),
                        "drop",
                        "flowid",
                        ":1",
                    ])
                    .output();
            }
        }
    }
    Ok(())
}

/// Read live Linux `tc -s class show` statistics summed across interfaces per HTB minor ID.
pub fn read_tc_class_stats(ifaces: &[String]) -> BTreeMap<u16, TcClassStats> {
    let mut totals: BTreeMap<u16, TcClassStats> = BTreeMap::new();
    let Some(tc) = find_tc() else {
        return totals;
    };
    for iface in ifaces {
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        let Ok(out) = Command::new(tc)
            .args(["-s", "class", "show", "dev", iface])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut cur_minor: Option<u16> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("class htb 7100:") {
                let cid_tok = trimmed.split_whitespace().nth(2).unwrap_or("");
                cur_minor = cid_tok
                    .strip_prefix("7100:")
                    .and_then(|h| u16::from_str_radix(h, 16).ok());
            } else if let Some(minor) = cur_minor {
                if let Some(rest) = trimmed.strip_prefix("Sent ") {
                    let toks: Vec<&str> = rest.split_whitespace().collect();
                    let bytes = toks
                        .first()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let pkts = toks.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    let dropped = rest
                        .split("dropped ")
                        .nth(1)
                        .and_then(|s| s.split([',', ')']).next())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    let e = totals.entry(minor).or_default();
                    e.bytes = e.bytes.saturating_add(bytes);
                    e.packets = e.packets.saturating_add(pkts);
                    e.dropped = e.dropped.saturating_add(dropped);
                } else if let Some(rest) = trimmed.strip_prefix("rate ") {
                    if let Some(rate_tok) = rest.split_whitespace().next() {
                        let bps = parse_tc_rate_token(rate_tok);
                        let e = totals.entry(minor).or_default();
                        e.rate_bps = e.rate_bps.saturating_add(bps);
                    }
                }
            }
        }
    }
    totals
}

fn parse_tc_rate_token(tok: &str) -> u64 {
    let s = tok.trim();
    if let Some(n) = s.strip_suffix("Gbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000_000)
    } else if let Some(n) = s.strip_suffix("Mbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000)
    } else if let Some(n) = s.strip_suffix("Kbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000)
    } else if let Some(n) = s.strip_suffix("bit") {
        n.parse::<u64>().unwrap_or(0)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rates_and_renders_htb_cake_tc_batch_with_filters() {
        assert_eq!(
            parse_up_down_bps("10M/50M").unwrap(),
            (10_000_000, 50_000_000)
        );
        assert_eq!(parse_rate_bps("512k").unwrap(), 512_000);
        assert_eq!(format_rate_bps(10_000_000), "10M");
        assert!(
            default_queue_types()
                .iter()
                .any(|t| t.name == "default-small")
        );

        let qt = QueueType {
            name: "wan-cake".into(),
            kind: QueueKind::Cake,
            cake_diffserv: "diffserv4".into(),
            cake_flowmode: "triple-isolate".into(),
            cake_rtt: "50ms".into(),
            fq_codel_quantum: None,
            pfifo_limit: None,
            bfifo_limit: None,
            sfq_perturb: None,
            sfq_allot: None,
            is_builtin: false,
        };
        let sq = SimpleQueue {
            name: "lan-client".into(),
            target: "192.168.88.0/24".into(),
            dst: String::new(),
            max_limit: "20M/100M".into(),
            limit_at: String::new(),
            priority: 4,
            queue_type: "wan-cake".into(),
            disabled: false,
        };

        let batch = render_tc_batch("ether1", &[sq], &[], &[qt]).unwrap();
        assert!(batch.contains("qdisc replace dev ether1 root handle 7100: htb default 1"));
        assert!(batch.contains("class replace dev ether1 parent 7100:1 classid 7100:10 htb rate 100000000bit ceil 100000000bit prio 4"));
        assert!(batch.contains("u32 match ip dst 192.168.88.0/24 flowid 7100:10"));
        assert!(batch.contains("class replace dev ether1 parent 7100:1 classid 7100:11 htb rate 20000000bit ceil 20000000bit prio 4"));
        assert!(batch.contains("u32 match ip src 192.168.88.0/24 flowid 7100:11"));
        assert!(batch.contains("cake diffserv4 triple-isolate rtt 50ms"));
    }
}
