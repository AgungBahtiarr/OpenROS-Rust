//! Full WinBox 4 **IP → IPsec** (`secure.jg.gz`, `[85, *]`) handler suite.
//!
//! Covers all 12 IPsec tabs with full CRUD, RouterOS 7 default presets, live strongSwan /
//! Linux XFRM telemetry, and seamless integration with `openros-engine` (`ip/ipsec/*`):
//! - `[85, 1]`  Policies (`ip/ipsec/policy` + built-in default template)
//! - `[85, 2]`  Installed SAs (`ip/ipsec/installed-sa` / live XFRM & swanctl)
//! - `[85, 4]`  Peers (`ip/ipsec/peer`)
//! - `[85, 5]`  Keys (`ip/ipsec/key`)
//! - `[85, 6]`  Mode Configs (`ip/ipsec/mode-config` + built-in `request-only`)
//! - `[85, 7]`  Proposals (`ip/ipsec/proposal` + built-in `default`)
//! - `[85, 8]`  Statistics (singleton item from `/proc/net/xfrm_stat`)
//! - `[85, 9]`  Active Peers (`ip/ipsec/active-peers`)
//! - `[85, 10]` Policy Groups (`ip/ipsec/policy/group` + built-in `default`)
//! - `[85, 12]` Settings (singleton item `ip/ipsec/settings`)
//! - `[85, 13]` Profiles (`ip/ipsec/profile` + built-in `default`)
//! - `[85, 14]` Identities (`ip/ipsec/identity`)

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, M2Message, STD_ADD, STD_COMMENT, STD_CURSOR, STD_DEFAULT,
    STD_DISABLED, STD_DYNAMIC, STD_GET, STD_ID, STD_ITEM_GET, STD_ITEM_SET, STD_LIST, STD_NAME,
    STD_NEXT, STD_REMOVE, STD_SET,
};
use crate::{
    SessionState, base_reply, error_reply, ipv4_to_le_u32, le_u32_to_ipv4, list_reply,
    prefix_to_mask_le, stable_obj_id,
};

fn escape_q(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn non_preset_id(raw_id: &str) -> u32 {
    let v = stable_obj_id(raw_id);
    if v <= 1 { v.saturating_add(100) } else { v }
}

fn encode_ipv4_net(o: &mut M2Message, ip_key: u32, mask_key: u32, cidr: &str) {
    let trimmed = cidr.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some((std::net::IpAddr::V4(ip), pfx)) = openros_model::Value::parse_cidr(trimmed) {
        o.add_u32(ip_key, ipv4_to_le_u32(ip));
        o.add_u32(mask_key, prefix_to_mask_le(pfx));
    } else if let Ok(ip) = Ipv4Addr::from_str(trimmed) {
        o.add_u32(ip_key, ipv4_to_le_u32(ip));
        o.add_u32(mask_key, prefix_to_mask_le(32));
    }
}

fn decode_ipv4_net(msg: &M2Message, ip_key: u32, mask_key: u32) -> Option<String> {
    let ip_le = msg.get_u32(ip_key)?;
    let ip = le_u32_to_ipv4(ip_le);
    if let Some(mask_le) = msg.get_u32(mask_key) {
        let pfx = u32::from(le_u32_to_ipv4(mask_le)).leading_ones() as u8;
        Some(format!("{ip}/{pfx}"))
    } else {
        Some(format!("{ip}/32"))
    }
}

fn parse_interval_secs(s: &str, default_secs: u32) -> u32 {
    let t = s.trim();
    if t.is_empty() {
        return default_secs;
    }
    if let Ok(n) = t.parse::<u32>() {
        return n;
    }
    let mut total: u64 = 0;
    let mut num = String::new();
    for ch in t.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
        } else if !num.is_empty() {
            let v: u64 = num.parse().unwrap_or(0);
            num.clear();
            total += match ch {
                'w' | 'W' => v * 604_800,
                'd' | 'D' => v * 86_400,
                'h' | 'H' => v * 3_600,
                'm' | 'M' => v * 60,
                _ => v,
            };
        }
    }
    if !num.is_empty() {
        total += num.parse::<u64>().unwrap_or(0);
    }
    if total == 0 {
        default_secs
    } else {
        total.min(u64::from(u32::MAX)) as u32
    }
}

fn format_interval_secs(secs: u32) -> String {
    if secs == 0 {
        return "0s".into();
    }
    if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("{}h", secs / 3_600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Top-level dispatcher for all `[85, *]` IPsec paths.
pub(crate) fn handle_ipsec<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    to: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd == STD_NEXT && msg.get_u32(STD_CURSOR).is_some() {
        return base_reply(msg);
    }
    match to {
        [85, 1] => handle_policies(session, msg, cmd, engine),
        [85, 2] => handle_installed_sas(session, msg, cmd, engine),
        [85, 4] => handle_peers(session, msg, cmd, engine),
        [85, 5] => handle_keys(session, msg, cmd, engine),
        [85, 6] => handle_mode_configs(session, msg, cmd, engine),
        [85, 7] => handle_proposals(session, msg, cmd, engine),
        [85, 8] => handle_statistics(msg, cmd),
        [85, 9] => handle_active_peers(session, msg, cmd, engine),
        [85, 10] => handle_groups(session, msg, cmd, engine),
        [85, 12] => handle_settings(session, msg, cmd, engine),
        [85, 13] => handle_profiles(session, msg, cmd, engine),
        [85, 14] => handle_identities(session, msg, cmd, engine),
        _ => base_reply(msg),
    }
}

// ---- Helpers for resolving cross-table dynamic enum IDs <-> names ----

fn resolve_profile_id<B: SystemBackend>(g: &Engine<B>, name: &str) -> u32 {
    if name.is_empty() || name.eq_ignore_ascii_case("default") {
        return 1;
    }
    g.backend()
        .list_generic("ip/ipsec/profile")
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name))
        .and_then(|r| r.get(".id"))
        .map(|id| non_preset_id(id))
        .unwrap_or(1)
}

fn resolve_profile_name<B: SystemBackend>(g: &Engine<B>, id: u32) -> String {
    if id <= 1 {
        return "default".into();
    }
    g.backend()
        .list_generic("ip/ipsec/profile")
        .iter()
        .find(|r| {
            r.get(".id")
                .map(|s| non_preset_id(s) == id)
                .unwrap_or(false)
        })
        .and_then(|r| r.get("name"))
        .cloned()
        .unwrap_or_else(|| "default".into())
}

fn resolve_proposal_id<B: SystemBackend>(g: &Engine<B>, name: &str) -> u32 {
    if name.is_empty() || name.eq_ignore_ascii_case("default") {
        return 1;
    }
    g.backend()
        .list_generic("ip/ipsec/proposal")
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name))
        .and_then(|r| r.get(".id"))
        .map(|id| non_preset_id(id))
        .unwrap_or(1)
}

fn resolve_proposal_name<B: SystemBackend>(g: &Engine<B>, id: u32) -> String {
    if id <= 1 {
        return "default".into();
    }
    g.backend()
        .list_generic("ip/ipsec/proposal")
        .iter()
        .find(|r| {
            r.get(".id")
                .map(|s| non_preset_id(s) == id)
                .unwrap_or(false)
        })
        .and_then(|r| r.get("name"))
        .cloned()
        .unwrap_or_else(|| "default".into())
}

fn resolve_group_id<B: SystemBackend>(g: &Engine<B>, name: &str) -> u32 {
    if name.is_empty() || name.eq_ignore_ascii_case("default") {
        return 1;
    }
    g.backend()
        .list_generic("ip/ipsec/policy/group")
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name))
        .and_then(|r| r.get(".id"))
        .map(|id| non_preset_id(id))
        .unwrap_or(1)
}

fn resolve_group_name<B: SystemBackend>(g: &Engine<B>, id: u32) -> String {
    if id <= 1 {
        return "default".into();
    }
    g.backend()
        .list_generic("ip/ipsec/policy/group")
        .iter()
        .find(|r| {
            r.get(".id")
                .map(|s| non_preset_id(s) == id)
                .unwrap_or(false)
        })
        .and_then(|r| r.get("name"))
        .cloned()
        .unwrap_or_else(|| "default".into())
}

fn resolve_peer_id<B: SystemBackend>(g: &Engine<B>, name: &str) -> Option<u32> {
    if name.is_empty() {
        return None;
    }
    g.backend()
        .list_generic("ip/ipsec/peer")
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name))
        .and_then(|r| r.get(".id"))
        .map(|id| stable_obj_id(id))
}

fn resolve_peer_name<B: SystemBackend>(g: &Engine<B>, id: u32) -> Option<String> {
    g.backend()
        .list_generic("ip/ipsec/peer")
        .iter()
        .find(|r| {
            r.get(".id")
                .map(|s| stable_obj_id(s) == id)
                .unwrap_or(false)
        })
        .and_then(|r| r.get("name"))
        .cloned()
}

fn resolve_mode_config_id<B: SystemBackend>(g: &Engine<B>, name: &str) -> u32 {
    if name.is_empty() || name.eq_ignore_ascii_case("none") {
        return u32::MAX;
    }
    if name.eq_ignore_ascii_case("request-only") {
        return 1;
    }
    g.backend()
        .list_generic("ip/ipsec/mode-config")
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name))
        .and_then(|r| r.get(".id"))
        .map(|id| non_preset_id(id))
        .unwrap_or(u32::MAX)
}

fn resolve_mode_config_name<B: SystemBackend>(g: &Engine<B>, id: u32) -> String {
    if id == u32::MAX || id == 0 {
        return String::new();
    }
    if id == 1 {
        return "request-only".into();
    }
    g.backend()
        .list_generic("ip/ipsec/mode-config")
        .iter()
        .find(|r| {
            r.get(".id")
                .map(|s| non_preset_id(s) == id)
                .unwrap_or(false)
        })
        .and_then(|r| r.get("name"))
        .cloned()
        .unwrap_or_default()
}

// ---- 1. Profiles ([85, 13]) ----

fn profile_hash_to_u32(s: &str) -> u32 {
    match s.to_ascii_lowercase().as_str() {
        "md5" => 1,
        "sha1" => 2,
        "sha384" => 5,
        "sha512" => 6,
        _ => 4, // sha256
    }
}

fn profile_hash_from_u32(v: u32) -> &'static str {
    match v {
        1 => "md5",
        2 => "sha1",
        5 => "sha384",
        6 => "sha512",
        _ => "sha256",
    }
}

fn profile_enc_to_mask(s: &str) -> u32 {
    let mut mask = 0u32;
    for tok in s.split(',').map(|x| x.trim().to_ascii_lowercase()) {
        match tok.as_str() {
            "des" => mask |= 1 << 1,
            "3des" => mask |= 1 << 2,
            "aes-128" | "aes128" => mask |= 1 << 3,
            "aes-192" | "aes192" => mask |= 1 << 4,
            "aes-256" | "aes256" | "aes256gcm16" => mask |= 1 << 5,
            _ => {}
        }
    }
    if mask == 0 { (1 << 5) | (1 << 3) } else { mask }
}

fn profile_enc_from_mask(mask: u32) -> String {
    let mut out = Vec::new();
    for (bit, name) in [
        (1, "des"),
        (2, "3des"),
        (3, "aes-128"),
        (4, "aes-192"),
        (5, "aes-256"),
    ] {
        if mask & (1 << bit) != 0 {
            out.push(name);
        }
    }
    if out.is_empty() {
        "aes-256".into()
    } else {
        out.join(",")
    }
}

fn dh_group_to_mask(s: &str) -> u32 {
    let mut mask = 0u32;
    for tok in s.split(',').map(|x| x.trim().to_ascii_lowercase()) {
        match tok.as_str() {
            "modp768" => mask |= 1 << 1,
            "modp1024" => mask |= 1 << 2,
            "modp1536" => mask |= 1 << 5,
            "modp2048" => mask |= 1 << 14,
            "modp3072" => mask |= 1 << 15,
            "modp4096" => mask |= 1 << 16,
            "modp6144" => mask |= 1 << 17,
            "modp8192" => mask |= 1 << 18,
            "ecp256" => mask |= 1 << 19,
            "ecp384" => mask |= 1 << 20,
            "ecp521" => mask |= 1 << 21,
            "x25519" => mask |= 1 << 22,
            _ => {}
        }
    }
    if mask == 0 { 1 << 14 } else { mask }
}

fn dh_group_from_mask(mask: u32) -> String {
    let mut out = Vec::new();
    for (bit, name) in [
        (1, "modp768"),
        (2, "modp1024"),
        (5, "modp1536"),
        (14, "modp2048"),
        (15, "modp3072"),
        (16, "modp4096"),
        (17, "modp6144"),
        (18, "modp8192"),
        (19, "ecp256"),
        (20, "ecp384"),
        (21, "ecp521"),
        (22, "x25519"),
    ] {
        if mask & (1 << bit) != 0 {
            out.push(name);
        }
    }
    if out.is_empty() {
        "modp2048".into()
    } else {
        out.join(",")
    }
}

fn encode_profile(id: u32, r: &BTreeMap<String, String>, preset: bool) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, id);
    let name = r.get("name").map(String::as_str).unwrap_or("default");
    o.add_string(STD_NAME, name);
    o.add_u32(
        0x02,
        profile_hash_to_u32(
            r.get("hash-algorithm")
                .map(String::as_str)
                .unwrap_or("sha256"),
        ),
    );
    let prf = match r.get("prf-algorithm").map(String::as_str).unwrap_or("auto") {
        "sha1" => 2,
        "sha256" => 4,
        "sha384" => 5,
        "sha512" => 6,
        _ => 0,
    };
    o.add_u32(0x0B, prf);
    o.add_u32(
        0x01,
        profile_enc_to_mask(
            r.get("enc-algorithm")
                .map(String::as_str)
                .unwrap_or("aes-256"),
        ),
    );
    o.add_u32(
        0x03,
        dh_group_to_mask(r.get("dh-group").map(String::as_str).unwrap_or("modp2048")),
    );
    let pcheck = match r
        .get("proposal-check")
        .map(String::as_str)
        .unwrap_or("obey")
    {
        "strict" => 2,
        "claim" => 3,
        "exact" => 4,
        _ => 1,
    };
    o.add_u32(0x04, pcheck);
    o.add_u32(
        0x05,
        parse_interval_secs(
            r.get("lifetime").map(String::as_str).unwrap_or("1d"),
            86_400,
        ),
    );
    o.add_u32(
        0x06,
        r.get("lifebytes").and_then(|s| s.parse().ok()).unwrap_or(0),
    );
    o.add_bool(
        0x07,
        r.get("nat-traversal").map(String::as_str) != Some("no"),
    );
    o.add_u32(
        0x08,
        parse_interval_secs(r.get("dpd-interval").map(String::as_str).unwrap_or("8s"), 8),
    );
    o.add_u32(
        0x09,
        r.get("dpd-maximum-failures")
            .and_then(|s| s.parse().ok())
            .unwrap_or(4),
    );
    if preset {
        o.add_bool(STD_DEFAULT, true);
    }
    o
}

fn handle_profiles<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/ipsec/profile");
            let mut objs = Vec::new();
            let def_row = rows
                .iter()
                .find(|r| r.get("name").map(String::as_str) == Some("default"))
                .cloned()
                .unwrap_or_else(|| {
                    let mut m = BTreeMap::new();
                    m.insert("name".into(), "default".into());
                    m.insert("hash-algorithm".into(), "sha256".into());
                    m.insert("enc-algorithm".into(), "aes-256,aes-128".into());
                    m.insert("dh-group".into(), "modp2048".into());
                    m.insert("lifetime".into(), "1d".into());
                    m.insert("nat-traversal".into(), "yes".into());
                    m.insert("dpd-interval".into(), "8s".into());
                    m.insert("dpd-maximum-failures".into(), "4".into());
                    m
                });
            objs.push(encode_profile(1, &def_row, true));
            for r in &rows {
                if r.get("name").map(String::as_str) == Some("default") {
                    continue;
                }
                let id = r.get(".id").map(|s| non_preset_id(s)).unwrap_or(2);
                objs.push(encode_profile(id, r, false));
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IPsec profile not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "profile1".into());
            let mut parts = vec![format!("name=\"{}\"", escape_q(&name))];
            if let Some(v) = msg.get_u32(0x02) {
                parts.push(format!("hash-algorithm={}", profile_hash_from_u32(v)));
            }
            if let Some(v) = msg.get_u32(0x01) {
                parts.push(format!("enc-algorithm={}", profile_enc_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x03) {
                parts.push(format!("dh-group={}", dh_group_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x05) {
                parts.push(format!("lifetime={}", format_interval_secs(v)));
            }
            if let Some(b) = msg.get_bool(0x07) {
                parts.push(format!("nat-traversal={}", if b { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_u32(0x08) {
                parts.push(format!("dpd-interval={}", format_interval_secs(v)));
            }
            if let Some(v) = msg.get_u32(0x09) {
                parts.push(format!("dpd-maximum-failures={v}"));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/ip ipsec profile add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| non_preset_id(s))
                        .unwrap_or(2);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing profile id");
            };
            let mut parts = Vec::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.is_empty()) {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            }
            if let Some(v) = msg.get_u32(0x02) {
                parts.push(format!("hash-algorithm={}", profile_hash_from_u32(v)));
            }
            if let Some(v) = msg.get_u32(0x01) {
                parts.push(format!("enc-algorithm={}", profile_enc_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x03) {
                parts.push(format!("dh-group={}", dh_group_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x05) {
                parts.push(format!("lifetime={}", format_interval_secs(v)));
            }
            if let Some(b) = msg.get_bool(0x07) {
                parts.push(format!("nat-traversal={}", if b { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_u32(0x08) {
                parts.push(format!("dpd-interval={}", format_interval_secs(v)));
            }
            if let Some(v) = msg.get_u32(0x09) {
                parts.push(format!("dpd-maximum-failures={v}"));
            }
            if parts.is_empty() {
                return base_reply(msg);
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/profile");
            let rid = if id == 1 {
                rows.iter()
                    .find(|r| r.get("name").map(String::as_str) == Some("default"))
                    .and_then(|r| r.get(".id").cloned())
            } else {
                rows.iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| non_preset_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
            };
            let res = if let Some(rid) = rid {
                g.execute(
                    &format!("/ip ipsec profile set {rid} {}", parts.join(" ")),
                    &session.username,
                )
            } else if id == 1 {
                parts.push("name=default".into());
                g.execute(
                    &format!("/ip ipsec profile add {}", parts.join(" ")),
                    &session.username,
                )
            } else {
                Err("IPsec profile not found".into())
            };
            match res {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/profile");
            for &id in &ids {
                if id == 1 {
                    continue;
                }
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (non_preset_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(
                        &format!("/ip ipsec profile remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---- 2. Proposals ([85, 7]) ----

fn proposal_auth_to_mask(s: &str) -> u32 {
    let mut mask = 0u32;
    for tok in s.split(',').map(|x| x.trim().to_ascii_lowercase()) {
        match tok.as_str() {
            "md5" => mask |= 1 << 6,
            "sha1" => mask |= 1 << 7,
            "null" => mask |= 1 << 8,
            "sha256" => mask |= 1 << 14,
            "sha512" => mask |= 1 << 15,
            _ => {}
        }
    }
    if mask == 0 { 1 << 14 } else { mask }
}

fn proposal_auth_from_mask(mask: u32) -> String {
    let mut out = Vec::new();
    for (bit, name) in [
        (6, "md5"),
        (7, "sha1"),
        (8, "null"),
        (14, "sha256"),
        (15, "sha512"),
    ] {
        if mask & (1 << bit) != 0 {
            out.push(name);
        }
    }
    if out.is_empty() {
        "sha256".into()
    } else {
        out.join(",")
    }
}

fn proposal_enc_to_mask(s: &str) -> u32 {
    let mut mask = 0u32;
    for tok in s.split(',').map(|x| x.trim().to_ascii_lowercase()) {
        match tok.as_str() {
            "null" => mask |= 1 << 0,
            "des" => mask |= 1 << 1,
            "3des" => mask |= 1 << 2,
            "aes-128-cbc" | "aes128" => mask |= 1 << 3,
            "aes-192-cbc" | "aes192" => mask |= 1 << 4,
            "aes-256-cbc" | "aes256" => mask |= 1 << 5,
            "aes-128-ctr" => mask |= 1 << 16,
            "aes-192-ctr" => mask |= 1 << 17,
            "aes-256-ctr" => mask |= 1 << 18,
            "aes-128-gcm" | "aes128gcm16" => mask |= 1 << 19,
            "aes-192-gcm" => mask |= 1 << 20,
            "aes-256-gcm" | "aes256gcm16" => mask |= 1 << 21,
            "chacha20-poly1305" => mask |= 1 << 22,
            _ => {}
        }
    }
    if mask == 0 {
        (1 << 21) | (1 << 5)
    } else {
        mask
    }
}

fn proposal_enc_from_mask(mask: u32) -> String {
    let mut out = Vec::new();
    for (bit, name) in [
        (0, "null"),
        (1, "des"),
        (2, "3des"),
        (3, "aes-128-cbc"),
        (4, "aes-192-cbc"),
        (5, "aes-256-cbc"),
        (16, "aes-128-ctr"),
        (17, "aes-192-ctr"),
        (18, "aes-256-ctr"),
        (19, "aes-128-gcm"),
        (20, "aes-192-gcm"),
        (21, "aes-256-gcm"),
        (22, "chacha20-poly1305"),
    ] {
        if mask & (1 << bit) != 0 {
            out.push(name);
        }
    }
    if out.is_empty() {
        "aes-256-gcm".into()
    } else {
        out.join(",")
    }
}

fn pfs_to_u32(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "none" => 0,
        "modp768" => 1,
        "modp1024" => 2,
        "modp1536" => 5,
        "modp2048" => 14,
        "modp3072" => 15,
        "modp4096" => 16,
        "modp6144" => 17,
        "modp8192" => 18,
        "ecp256" => 19,
        "ecp384" => 20,
        "ecp521" => 21,
        _ => 14,
    }
}

fn pfs_from_u32(v: u32) -> &'static str {
    match v {
        0 => "none",
        1 => "modp768",
        2 => "modp1024",
        5 => "modp1536",
        14 => "modp2048",
        15 => "modp3072",
        16 => "modp4096",
        17 => "modp6144",
        18 => "modp8192",
        19 => "ecp256",
        20 => "ecp384",
        21 => "ecp521",
        _ => "modp2048",
    }
}

fn encode_proposal(id: u32, r: &BTreeMap<String, String>, preset: bool) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, id);
    let name = r.get("name").map(String::as_str).unwrap_or("default");
    o.add_string(0x01, name);
    o.add_string(STD_NAME, name);
    o.add_u32(
        0x05,
        proposal_auth_to_mask(
            r.get("auth-algorithms")
                .map(String::as_str)
                .unwrap_or("sha256"),
        ),
    );
    o.add_u32(
        0x06,
        proposal_enc_to_mask(
            r.get("enc-algorithms")
                .map(String::as_str)
                .unwrap_or("aes-256-gcm,aes-256-cbc"),
        ),
    );
    o.add_u32(
        0x02,
        parse_interval_secs(r.get("lifetime").map(String::as_str).unwrap_or("30m"), 1800),
    );
    o.add_u32(
        0x04,
        pfs_to_u32(r.get("pfs-group").map(String::as_str).unwrap_or("modp2048")),
    );
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if preset {
        o.add_bool(STD_DEFAULT, true);
    }
    o
}

fn handle_proposals<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/ipsec/proposal");
            let mut objs = Vec::new();
            let def_row = rows
                .iter()
                .find(|r| r.get("name").map(String::as_str) == Some("default"))
                .cloned()
                .unwrap_or_else(|| {
                    let mut m = BTreeMap::new();
                    m.insert("name".into(), "default".into());
                    m.insert("auth-algorithms".into(), "sha256".into());
                    m.insert("enc-algorithms".into(), "aes-256-gcm,aes-256-cbc".into());
                    m.insert("lifetime".into(), "30m".into());
                    m.insert("pfs-group".into(), "modp2048".into());
                    m
                });
            objs.push(encode_proposal(1, &def_row, true));
            for r in &rows {
                if r.get("name").map(String::as_str) == Some("default") {
                    continue;
                }
                let id = r.get(".id").map(|s| non_preset_id(s)).unwrap_or(2);
                objs.push(encode_proposal(id, r, false));
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IPsec proposal not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(0x01)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "proposal1".into());
            let mut parts = vec![format!("name=\"{}\"", escape_q(&name))];
            if let Some(v) = msg.get_u32(0x05) {
                parts.push(format!("auth-algorithms={}", proposal_auth_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x06) {
                parts.push(format!("enc-algorithms={}", proposal_enc_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x02) {
                parts.push(format!("lifetime={}", format_interval_secs(v)));
            }
            if let Some(v) = msg.get_u32(0x04) {
                parts.push(format!("pfs-group={}", pfs_from_u32(v)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/ip ipsec proposal add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| non_preset_id(s))
                        .unwrap_or(2);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing proposal id");
            };
            let mut parts = Vec::new();
            if let Some(n) = msg
                .get_text(0x01)
                .or_else(|| msg.get_text(STD_NAME))
                .filter(|s| !s.is_empty())
            {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            }
            if let Some(v) = msg.get_u32(0x05) {
                parts.push(format!("auth-algorithms={}", proposal_auth_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x06) {
                parts.push(format!("enc-algorithms={}", proposal_enc_from_mask(v)));
            }
            if let Some(v) = msg.get_u32(0x02) {
                parts.push(format!("lifetime={}", format_interval_secs(v)));
            }
            if let Some(v) = msg.get_u32(0x04) {
                parts.push(format!("pfs-group={}", pfs_from_u32(v)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if parts.is_empty() {
                return base_reply(msg);
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/proposal");
            let rid = if id == 1 {
                rows.iter()
                    .find(|r| r.get("name").map(String::as_str) == Some("default"))
                    .and_then(|r| r.get(".id").cloned())
            } else {
                rows.iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| non_preset_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
            };
            let res = if let Some(rid) = rid {
                g.execute(
                    &format!("/ip ipsec proposal set {rid} {}", parts.join(" ")),
                    &session.username,
                )
            } else if id == 1 {
                parts.push("name=default".into());
                g.execute(
                    &format!("/ip ipsec proposal add {}", parts.join(" ")),
                    &session.username,
                )
            } else {
                Err("IPsec proposal not found".into())
            };
            match res {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/proposal");
            for &id in &ids {
                if id == 1 {
                    continue;
                }
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (non_preset_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(
                        &format!("/ip ipsec proposal remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---- 3. Policy Groups ([85, 10]) ----

fn handle_groups<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/ipsec/policy/group");
            let mut objs = Vec::new();
            let mut def = M2Message::new();
            def.add_u32(STD_ID, 1);
            def.add_string(STD_NAME, "default");
            def.add_bool(STD_DEFAULT, true);
            objs.push(def);
            for r in &rows {
                let name = r.get("name").map(String::as_str).unwrap_or("");
                if name.is_empty() || name == "default" {
                    continue;
                }
                let mut o = M2Message::new();
                o.add_u32(STD_ID, r.get(".id").map(|s| non_preset_id(s)).unwrap_or(2));
                o.add_string(STD_NAME, name);
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IPsec group not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "group1".into());
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/ip ipsec policy group add name=\"{}\"", escape_q(&name)),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| non_preset_id(s))
                        .unwrap_or(2);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/policy/group");
            for &id in &ids {
                if id == 1 {
                    continue;
                }
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (non_preset_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(
                        &format!("/ip ipsec policy group remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---- 4. Peers ([85, 4]) ----

fn encode_peer<B: SystemBackend>(
    g: &Engine<B>,
    idx: usize,
    r: &BTreeMap<String, String>,
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    let name = r.get("name").map(String::as_str).unwrap_or("peer1");
    o.add_string(STD_NAME, name);
    let addr = r.get("address").map(String::as_str).unwrap_or("0.0.0.0/0");
    if openros_model::Value::parse_cidr(addr).is_some() || Ipv4Addr::from_str(addr).is_ok() {
        encode_ipv4_net(&mut o, 0x01, 0x0D, addr);
    } else if !addr.is_empty() {
        o.add_string(0x2F, addr);
    }
    if let Some(port) = r.get("port").and_then(|s| s.parse::<u32>().ok()) {
        o.add_u32(0x02, port);
    }
    if let Some(la) = r.get("local-address").filter(|s| !s.is_empty())
        && let Ok(ip) = Ipv4Addr::from_str(la.split('/').next().unwrap_or(la))
    {
        o.add_u32(0x24, ipv4_to_le_u32(ip));
    }
    let prof_name = r.get("profile").map(String::as_str).unwrap_or("default");
    o.add_u32(0x30, resolve_profile_id(g, prof_name));
    let exch = match r
        .get("exchange-mode")
        .map(String::as_str)
        .unwrap_or("ike2")
        .to_ascii_lowercase()
        .as_str()
    {
        "main" => 2,
        "aggressive" => 4,
        _ => 8, // IKE2
    };
    o.add_u32(0x04, exch);
    o.add_bool(0x23, r.get("passive").map(String::as_str) == Some("yes"));
    o.add_bool(
        0x05,
        r.get("send-initial-contact").map(String::as_str) != Some("no"),
    );
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn handle_peers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/peer");
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_peer(&g, i, r))
                .collect();
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IPsec peer not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "peer1".into());
            let mut parts = vec![format!("name=\"{}\"", escape_q(&name))];
            if let Some(dns) = msg.get_text(0x2F).filter(|s| !s.is_empty()) {
                parts.push(format!("address=\"{}\"", escape_q(&dns)));
            } else if let Some(cidr) = decode_ipv4_net(msg, 0x01, 0x0D) {
                parts.push(format!("address={cidr}"));
            } else {
                parts.push("address=0.0.0.0/0".into());
            }
            if let Some(port) = msg.get_u32(0x02) {
                parts.push(format!("port={port}"));
            }
            if let Some(la) = msg.get_u32(0x24) {
                parts.push(format!("local-address={}", le_u32_to_ipv4(la)));
            }
            let prof_name = msg
                .get_u32(0x30)
                .map(|pid| resolve_profile_name(&g, pid))
                .unwrap_or_else(|| "default".into());
            parts.push(format!("profile=\"{}\"", escape_q(&prof_name)));
            let exch = match msg.get_u32(0x04).unwrap_or(8) {
                2 => "main",
                4 => "aggressive",
                _ => "ike2",
            };
            parts.push(format!("exchange-mode={exch}"));
            if let Some(p) = msg.get_bool(0x23) {
                parts.push(format!("passive={}", if p { "yes" } else { "no" }));
            }
            if let Some(ic) = msg.get_bool(0x05) {
                parts.push(format!(
                    "send-initial-contact={}",
                    if ic { "yes" } else { "no" }
                ));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match g.execute(
                &format!("/ip ipsec peer add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET | STD_COMMENT => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing peer id");
            };
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/peer");
            let Some(rid) = rows
                .iter()
                .find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == id)
                        .unwrap_or(false)
                })
                .and_then(|r| r.get(".id").cloned())
            else {
                return error_reply(msg, ERR_NO_ITEM, "IPsec peer not found");
            };
            let mut parts = Vec::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.is_empty()) {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            }
            if let Some(dns) = msg.get_text(0x2F).filter(|s| !s.is_empty()) {
                parts.push(format!("address=\"{}\"", escape_q(&dns)));
            } else if let Some(cidr) = decode_ipv4_net(msg, 0x01, 0x0D) {
                parts.push(format!("address={cidr}"));
            }
            if let Some(port) = msg.get_u32(0x02) {
                parts.push(format!("port={port}"));
            }
            if let Some(la) = msg.get_u32(0x24) {
                parts.push(format!("local-address={}", le_u32_to_ipv4(la)));
            }
            if let Some(pid) = msg.get_u32(0x30) {
                let pname = resolve_profile_name(&g, pid);
                parts.push(format!("profile=\"{}\"", escape_q(&pname)));
            }
            if let Some(ex) = msg.get_u32(0x04) {
                let exch = match ex {
                    2 => "main",
                    4 => "aggressive",
                    _ => "ike2",
                };
                parts.push(format!("exchange-mode={exch}"));
            }
            if let Some(p) = msg.get_bool(0x23) {
                parts.push(format!("passive={}", if p { "yes" } else { "no" }));
            }
            if let Some(ic) = msg.get_bool(0x05) {
                parts.push(format!(
                    "send-initial-contact={}",
                    if ic { "yes" } else { "no" }
                ));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            if parts.is_empty() {
                return base_reply(msg);
            }
            match g.execute(
                &format!("/ip ipsec peer set {rid} {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/peer");
            for &id in &ids {
                if let Some(rid) = rows
                    .iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| stable_obj_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
                {
                    let _ = g.execute(&format!("/ip ipsec peer remove {rid}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---- 5. Identities ([85, 14]) ----

fn auth_method_to_u32(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "rsa-key" | "rsa key" => 2,
        "digital-signature" | "digital signature" => 3,
        "pre-shared-key-xauth" | "pre shared key xauth" => 4,
        "rsa-signature-hybrid" => 6,
        "eap-radius" | "eap radius" => 7,
        "eap" => 8,
        _ => 1, // pre-shared-key
    }
}

fn auth_method_from_u32(v: u32) -> &'static str {
    match v {
        2 => "rsa-key",
        3 => "digital-signature",
        4 => "pre-shared-key-xauth",
        6 => "rsa-signature-hybrid",
        7 => "eap-radius",
        8 => "eap",
        _ => "pre-shared-key",
    }
}

fn id_type_to_u32(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "fqdn" => 1,
        "user-fqdn" | "user fqdn" => 2,
        "key-id" | "key id" => 3,
        "address" => 4,
        "dn" => 5,
        "ignore" => 101,
        _ => 100, // auto
    }
}

fn id_type_from_u32(v: u32) -> &'static str {
    match v {
        1 => "fqdn",
        2 => "user-fqdn",
        3 => "key-id",
        4 => "address",
        5 => "dn",
        101 => "ignore",
        _ => "auto",
    }
}

fn encode_identity<B: SystemBackend>(
    g: &Engine<B>,
    idx: usize,
    r: &BTreeMap<String, String>,
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    if let Some(peer) = r.get("peer").filter(|s| !s.is_empty())
        && let Some(pid) = resolve_peer_id(g, peer)
    {
        o.add_u32(0x02, pid);
    }
    o.add_u32(
        0x01,
        auth_method_to_u32(
            r.get("auth-method")
                .map(String::as_str)
                .unwrap_or("pre-shared-key"),
        ),
    );
    if let Some(sec) = r.get("secret").filter(|s| !s.is_empty()) {
        o.add_string(0x07, sec);
    }
    if let Some(u) = r.get("username").filter(|s| !s.is_empty()) {
        o.add_string(0x0C, u);
    }
    if let Some(p) = r.get("password").filter(|s| !s.is_empty()) {
        o.add_string(0x0D, p);
    }
    let grp = r
        .get("policy-template-group")
        .map(String::as_str)
        .unwrap_or("default");
    o.add_u32(0x03, resolve_group_id(g, grp));
    if let Some(nt) = r.get("notrack-chain").filter(|s| !s.is_empty()) {
        o.add_string(0x06, nt);
    }
    o.add_u32(
        0x0E,
        id_type_to_u32(r.get("my-id-type").map(String::as_str).unwrap_or("auto")),
    );
    if let Some(mid) = r.get("my-id").filter(|s| !s.is_empty()) {
        o.add_string(0x11, mid);
    }
    o.add_u32(
        0x12,
        id_type_to_u32(
            r.get("remote-id-type")
                .map(String::as_str)
                .unwrap_or("auto"),
        ),
    );
    if let Some(rid) = r.get("remote-id").filter(|s| !s.is_empty()) {
        o.add_string(0x15, rid);
    }
    let match_by = if r.get("match-by").map(String::as_str) == Some("certificate") {
        50
    } else {
        100
    };
    o.add_u32(0x16, match_by);
    let mc = r.get("mode-config").map(String::as_str).unwrap_or("");
    o.add_u32(0x05, resolve_mode_config_id(g, mc));
    let gen_pol = match r.get("generate-policy").map(String::as_str).unwrap_or("no") {
        "port-override" => 1,
        "port-strict" => 2,
        _ => 0,
    };
    o.add_u32(0x04, gen_pol);
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn handle_identities<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/identity");
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_identity(&g, i, r))
                .collect();
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IPsec identity not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut parts = Vec::new();
            if let Some(pid) = msg.get_u32(0x02)
                && let Some(pname) = resolve_peer_name(&g, pid)
            {
                parts.push(format!("peer=\"{}\"", escape_q(&pname)));
            }
            parts.push(format!(
                "auth-method={}",
                auth_method_from_u32(msg.get_u32(0x01).unwrap_or(1))
            ));
            if let Some(sec) = msg.get_text(0x07).filter(|s| !s.is_empty()) {
                parts.push(format!("secret=\"{}\"", escape_q(&sec)));
            }
            if let Some(u) = msg.get_text(0x0C).filter(|s| !s.is_empty()) {
                parts.push(format!("username=\"{}\"", escape_q(&u)));
            }
            if let Some(p) = msg.get_text(0x0D).filter(|s| !s.is_empty()) {
                parts.push(format!("password=\"{}\"", escape_q(&p)));
            }
            if let Some(gid) = msg.get_u32(0x03) {
                parts.push(format!(
                    "policy-template-group=\"{}\"",
                    escape_q(&resolve_group_name(&g, gid))
                ));
            }
            if let Some(v) = msg.get_u32(0x0E) {
                parts.push(format!("my-id-type={}", id_type_from_u32(v)));
            }
            if let Some(s) = msg.get_text(0x11).filter(|s| !s.is_empty()) {
                parts.push(format!("my-id=\"{}\"", escape_q(&s)));
            }
            if let Some(v) = msg.get_u32(0x12) {
                parts.push(format!("remote-id-type={}", id_type_from_u32(v)));
            }
            if let Some(s) = msg.get_text(0x15).filter(|s| !s.is_empty()) {
                parts.push(format!("remote-id=\"{}\"", escape_q(&s)));
            }
            if let Some(mc) = msg.get_u32(0x05) {
                let name = resolve_mode_config_name(&g, mc);
                if !name.is_empty() {
                    parts.push(format!("mode-config=\"{}\"", escape_q(&name)));
                }
            }
            if let Some(gen_pol) = msg.get_u32(0x04) {
                let gv = match gen_pol {
                    1 => "port-override",
                    2 => "port-strict",
                    _ => "no",
                };
                parts.push(format!("generate-policy={gv}"));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match g.execute(
                &format!("/ip ipsec identity add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET | STD_COMMENT => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing identity id");
            };
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/identity");
            let Some(rid) = rows
                .iter()
                .find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == id)
                        .unwrap_or(false)
                })
                .and_then(|r| r.get(".id").cloned())
            else {
                return error_reply(msg, ERR_NO_ITEM, "IPsec identity not found");
            };
            let mut parts = Vec::new();
            if let Some(pid) = msg.get_u32(0x02)
                && let Some(pname) = resolve_peer_name(&g, pid)
            {
                parts.push(format!("peer=\"{}\"", escape_q(&pname)));
            }
            if let Some(am) = msg.get_u32(0x01) {
                parts.push(format!("auth-method={}", auth_method_from_u32(am)));
            }
            if let Some(sec) = msg.get_text(0x07) {
                parts.push(format!("secret=\"{}\"", escape_q(&sec)));
            }
            if let Some(u) = msg.get_text(0x0C) {
                parts.push(format!("username=\"{}\"", escape_q(&u)));
            }
            if let Some(p) = msg.get_text(0x0D) {
                parts.push(format!("password=\"{}\"", escape_q(&p)));
            }
            if let Some(gid) = msg.get_u32(0x03) {
                parts.push(format!(
                    "policy-template-group=\"{}\"",
                    escape_q(&resolve_group_name(&g, gid))
                ));
            }
            if let Some(gen_pol) = msg.get_u32(0x04) {
                let gv = match gen_pol {
                    1 => "port-override",
                    2 => "port-strict",
                    _ => "no",
                };
                parts.push(format!("generate-policy={gv}"));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            if parts.is_empty() {
                return base_reply(msg);
            }
            match g.execute(
                &format!("/ip ipsec identity set {rid} {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/identity");
            for &id in &ids {
                if let Some(rid) = rows
                    .iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| stable_obj_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
                {
                    let _ = g.execute(
                        &format!("/ip ipsec identity remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---- 6. Policies ([85, 1]) ----

fn proto_to_u32(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "icmp" | "1" => 1,
        "igmp" | "2" => 2,
        "tcp" | "6" => 6,
        "udp" | "17" => 17,
        "ipsec" | "esp" | "50" => 50,
        _ => 255, // all
    }
}

fn proto_from_u32(v: u32) -> &'static str {
    match v {
        1 => "icmp",
        2 => "igmp",
        6 => "tcp",
        17 => "udp",
        50 => "ipsec",
        _ => "all",
    }
}

fn encode_policy<B: SystemBackend>(
    g: &Engine<B>,
    id: u32,
    r: &BTreeMap<String, String>,
    preset: bool,
) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, id);
    let peer_names = r.get("peer").map(String::as_str).unwrap_or("");
    let peer_ids: Vec<u32> = peer_names
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|p| resolve_peer_id(g, p))
        .collect();
    if !peer_ids.is_empty() {
        o.add_u32_array(0x1F, peer_ids);
    }
    o.add_bool(0x0B, r.get("tunnel").map(String::as_str) == Some("yes"));
    encode_ipv4_net(
        &mut o,
        0x01,
        0x02,
        r.get("src-address")
            .map(String::as_str)
            .unwrap_or("0.0.0.0/0"),
    );
    if let Some(sp) = r.get("src-port").and_then(|s| s.parse::<u32>().ok()) {
        o.add_u32(0x03, sp);
    }
    encode_ipv4_net(
        &mut o,
        0x04,
        0x05,
        r.get("dst-address")
            .map(String::as_str)
            .unwrap_or("0.0.0.0/0"),
    );
    if let Some(dp) = r.get("dst-port").and_then(|s| s.parse::<u32>().ok()) {
        o.add_u32(0x06, dp);
    }
    o.add_u32(
        0x07,
        proto_to_u32(r.get("protocol").map(String::as_str).unwrap_or("all")),
    );
    let is_tmpl = r.get("template").map(String::as_str) == Some("yes") || preset;
    o.add_bool(0x1C, is_tmpl);
    let grp = r.get("group").map(String::as_str).unwrap_or("default");
    o.add_u32(0x1B, resolve_group_id(g, grp));
    let action = match r.get("action").map(String::as_str).unwrap_or("encrypt") {
        "discard" => 0,
        "none" => 1,
        _ => 2,
    };
    o.add_u32(0x11, action);
    let level = match r.get("level").map(String::as_str).unwrap_or("require") {
        "use" => 1,
        "unique" => 3,
        _ => 2,
    };
    o.add_u32(0x12, level);
    let ipsec_proto = if r.get("ipsec-protocols").map(String::as_str) == Some("ah") {
        1
    } else {
        2
    };
    o.add_u32(0x09, ipsec_proto);
    let prop = r.get("proposal").map(String::as_str).unwrap_or("default");
    o.add_u32(0x0F, resolve_proposal_id(g, prop));
    let disabled = r.get("disabled").map(String::as_str) == Some("yes");
    o.add_bool(STD_DISABLED, disabled);
    o.add_bool(0x08, !disabled && !is_tmpl); // Active flag
    if preset {
        o.add_bool(STD_DEFAULT, true);
    }
    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn handle_policies<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/policy");
            let mut objs = Vec::new();
            let mut tmpl = BTreeMap::new();
            tmpl.insert("template".into(), "yes".into());
            tmpl.insert("group".into(), "default".into());
            tmpl.insert("src-address".into(), "0.0.0.0/0".into());
            tmpl.insert("dst-address".into(), "0.0.0.0/0".into());
            tmpl.insert("proposal".into(), "default".into());
            objs.push(encode_policy(&g, 1, &tmpl, true));
            for r in &rows {
                if r.get("default").map(String::as_str) == Some("yes") {
                    continue;
                }
                let id = r.get(".id").map(|s| non_preset_id(s)).unwrap_or(2);
                objs.push(encode_policy(&g, id, r, false));
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IPsec policy not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut parts = Vec::new();
            if let Some(pids) = msg.get_u32_array(0x1F) {
                let names: Vec<String> = pids
                    .iter()
                    .filter_map(|&pid| resolve_peer_name(&g, pid))
                    .collect();
                if !names.is_empty() {
                    parts.push(format!("peer=\"{}\"", escape_q(&names.join(","))));
                }
            }
            if let Some(t) = msg.get_bool(0x0B) {
                parts.push(format!("tunnel={}", if t { "yes" } else { "no" }));
            }
            if let Some(src) = decode_ipv4_net(msg, 0x01, 0x02) {
                parts.push(format!("src-address={src}"));
            } else {
                parts.push("src-address=0.0.0.0/0".into());
            }
            if let Some(sp) = msg.get_u32(0x03) {
                parts.push(format!("src-port={sp}"));
            }
            if let Some(dst) = decode_ipv4_net(msg, 0x04, 0x05) {
                parts.push(format!("dst-address={dst}"));
            } else {
                parts.push("dst-address=0.0.0.0/0".into());
            }
            if let Some(dp) = msg.get_u32(0x06) {
                parts.push(format!("dst-port={dp}"));
            }
            if let Some(pr) = msg.get_u32(0x07) {
                parts.push(format!("protocol={}", proto_from_u32(pr)));
            }
            if let Some(tmpl) = msg.get_bool(0x1C) {
                parts.push(format!("template={}", if tmpl { "yes" } else { "no" }));
            }
            if let Some(gid) = msg.get_u32(0x1B) {
                parts.push(format!(
                    "group=\"{}\"",
                    escape_q(&resolve_group_name(&g, gid))
                ));
            }
            if let Some(act) = msg.get_u32(0x11) {
                let av = match act {
                    0 => "discard",
                    1 => "none",
                    _ => "encrypt",
                };
                parts.push(format!("action={av}"));
            }
            if let Some(lv) = msg.get_u32(0x12) {
                let lvv = match lv {
                    1 => "use",
                    3 => "unique",
                    _ => "require",
                };
                parts.push(format!("level={lvv}"));
            }
            if let Some(ip) = msg.get_u32(0x09) {
                parts.push(format!(
                    "ipsec-protocols={}",
                    if ip == 1 { "ah" } else { "esp" }
                ));
            }
            if let Some(prop_id) = msg.get_u32(0x0F) {
                parts.push(format!(
                    "proposal=\"{}\"",
                    escape_q(&resolve_proposal_name(&g, prop_id))
                ));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match g.execute(
                &format!("/ip ipsec policy add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| non_preset_id(s))
                        .unwrap_or(2);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET | STD_COMMENT => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing policy id");
            };
            if id == 1 {
                return base_reply(msg);
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/policy");
            let Some(rid) = rows
                .iter()
                .find(|r| {
                    r.get(".id")
                        .map(|s| non_preset_id(s) == id)
                        .unwrap_or(false)
                })
                .and_then(|r| r.get(".id").cloned())
            else {
                return error_reply(msg, ERR_NO_ITEM, "IPsec policy not found");
            };
            let mut parts = Vec::new();
            if let Some(pids) = msg.get_u32_array(0x1F) {
                let names: Vec<String> = pids
                    .iter()
                    .filter_map(|&pid| resolve_peer_name(&g, pid))
                    .collect();
                parts.push(format!("peer=\"{}\"", escape_q(&names.join(","))));
            }
            if let Some(t) = msg.get_bool(0x0B) {
                parts.push(format!("tunnel={}", if t { "yes" } else { "no" }));
            }
            if let Some(src) = decode_ipv4_net(msg, 0x01, 0x02) {
                parts.push(format!("src-address={src}"));
            }
            if let Some(dst) = decode_ipv4_net(msg, 0x04, 0x05) {
                parts.push(format!("dst-address={dst}"));
            }
            if let Some(pr) = msg.get_u32(0x07) {
                parts.push(format!("protocol={}", proto_from_u32(pr)));
            }
            if let Some(act) = msg.get_u32(0x11) {
                let av = match act {
                    0 => "discard",
                    1 => "none",
                    _ => "encrypt",
                };
                parts.push(format!("action={av}"));
            }
            if let Some(prop_id) = msg.get_u32(0x0F) {
                parts.push(format!(
                    "proposal=\"{}\"",
                    escape_q(&resolve_proposal_name(&g, prop_id))
                ));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            if parts.is_empty() {
                return base_reply(msg);
            }
            match g.execute(
                &format!("/ip ipsec policy set {rid} {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/policy");
            for &id in &ids {
                if id == 1 {
                    continue;
                }
                if let Some(rid) = rows
                    .iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| non_preset_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
                {
                    let _ = g.execute(&format!("/ip ipsec policy remove {rid}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---- 7. Mode Configs ([85, 6]) ----

fn handle_mode_configs<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/ipsec/mode-config");
            let mut objs = Vec::new();
            let mut def = M2Message::new();
            def.add_u32(STD_ID, 1);
            def.add_string(STD_NAME, "request-only");
            def.add_bool(0x0B, false);
            def.add_u32(0x01, u32::MAX);
            def.add_u32(0x02, 24);
            def.add_u32(0x0F, 2);
            def.add_bool(STD_DEFAULT, true);
            objs.push(def);
            for r in &rows {
                let name = r.get("name").map(String::as_str).unwrap_or("");
                if name.is_empty() || name == "request-only" {
                    continue;
                }
                let mut o = M2Message::new();
                o.add_u32(STD_ID, r.get(".id").map(|s| non_preset_id(s)).unwrap_or(2));
                o.add_string(STD_NAME, name);
                o.add_bool(0x0B, r.get("responder").map(String::as_str) == Some("yes"));
                o.add_u32(0x01, u32::MAX);
                if let Some(a) = r.get("address").and_then(|s| Ipv4Addr::from_str(s).ok()) {
                    o.add_u32(0x0C, ipv4_to_le_u32(a));
                }
                o.add_u32(
                    0x02,
                    r.get("address-prefix-length")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(24),
                );
                o.add_bool(0x06, r.get("system-dns").map(String::as_str) != Some("no"));
                o.add_u32(0x0F, 2);
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IPsec mode-config not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "modeconf1".into());
            let mut parts = vec![format!("name=\"{}\"", escape_q(&name))];
            if let Some(r) = msg.get_bool(0x0B) {
                parts.push(format!("responder={}", if r { "yes" } else { "no" }));
            }
            if let Some(a) = msg.get_u32(0x0C) {
                parts.push(format!("address={}", le_u32_to_ipv4(a)));
            }
            if let Some(p) = msg.get_u32(0x02) {
                parts.push(format!("address-prefix-length={p}"));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/ip ipsec mode-config add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| non_preset_id(s))
                        .unwrap_or(2);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/mode-config");
            for &id in &ids {
                if id == 1 {
                    continue;
                }
                if let Some(rid) = rows
                    .iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| non_preset_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
                {
                    let _ = g.execute(
                        &format!("/ip ipsec mode-config remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---- 8. Active Peers ([85, 9]) & Installed SAs ([85, 2]) ----

fn handle_active_peers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST && cmd != STD_GET {
        return base_reply(msg);
    }
    let rows = {
        let mut g = engine.lock().expect("engine mutex poisoned");
        g.execute("/ip ipsec active-peers print", &session.username)
            .map(|o| o.rows)
            .unwrap_or_default()
    };
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx + 1) as u32);
        o.add_string(STD_NAME, r.get("id").map(String::as_str).unwrap_or("ikev2"));
        o.add_u32(0x04, 9); // established
        if let Some(la) = r
            .get("local-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
        {
            o.add_u32(0x01, ipv4_to_le_u32(la));
        }
        if let Some(ra) = r
            .get("remote-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
        {
            o.add_u32(0x02, ipv4_to_le_u32(ra));
        }
        o.add_u32(0x0C, 500);
        o.add_u32(0x0D, 500);
        o.add_bool(0x05, r.get("side").map(String::as_str) == Some("responder"));
        o.add_u32(0x07, 1);
        o.add_bool(STD_DYNAMIC, true);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_installed_sas<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST && cmd != STD_GET {
        return base_reply(msg);
    }
    let rows = {
        let mut g = engine.lock().expect("engine mutex poisoned");
        g.execute("/ip ipsec installed-sa print", &session.username)
            .map(|o| o.rows)
            .unwrap_or_default()
    };
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx + 1) as u32);
        let spi = r
            .get("spi")
            .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or((idx + 1) as u32);
        o.add_u32(0x01, spi);
        if let Some(sa) = r
            .get("src-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
        {
            o.add_u32(0x07, ipv4_to_le_u32(sa));
        }
        if let Some(da) = r
            .get("dst-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
        {
            o.add_u32(0x08, ipv4_to_le_u32(da));
        }
        o.add_u32(0x03, 1); // mature
        o.add_u32(0x0F, 3); // ESP
        o.add_u32(0x04, 5); // sha256
        o.add_u32(0x05, 20); // aes gcm
        o.add_u32(0x0B, 256);
        o.add_u64(
            0x13,
            r.get("current-bytes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
        );
        objs.push(o);
    }
    list_reply(msg, objs)
}

// ---- 9. Keys ([85, 5]), Settings ([85, 12]), Statistics ([85, 8]) ----

fn handle_keys<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/ipsec/key");
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(
                        STD_ID,
                        r.get(".id")
                            .map(|s| stable_obj_id(s))
                            .unwrap_or((i + 1) as u32),
                    );
                    o.add_string(
                        STD_NAME,
                        r.get("name").map(String::as_str).unwrap_or("key1"),
                    );
                    o.add_u32(
                        0x01,
                        r.get("key-size")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(2048),
                    );
                    o.add_bool(0x0B, true);
                    o.add_bool(0x0C, true);
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/ipsec/key");
            for &id in &ids {
                if let Some(rid) = rows
                    .iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| stable_obj_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
                {
                    let _ = g.execute(&format!("/ip ipsec key remove {rid}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

fn handle_settings<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let saved = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/ipsec/settings")
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_bool(
                0x01,
                saved.get("xauth-use-radius").map(String::as_str) == Some("yes"),
            );
            rep.add_bool(
                0x02,
                saved.get("accounting").map(String::as_str) != Some("no"),
            );
            rep.add_u32(
                0x03,
                parse_interval_secs(
                    saved
                        .get("interim-update")
                        .map(String::as_str)
                        .unwrap_or("0s"),
                    0,
                ),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut fields = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/ipsec/settings")
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(b) = msg.get_bool(0x01) {
                fields.insert(
                    "xauth-use-radius".into(),
                    if b { "yes" } else { "no" }.into(),
                );
            }
            if let Some(b) = msg.get_bool(0x02) {
                fields.insert("accounting".into(), if b { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_u32(0x03) {
                fields.insert("interim-update".into(), format_interval_secs(v));
            }
            let _ = session;
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.set_generic_singleton("ip/ipsec/settings", fields) {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        _ => base_reply(msg),
    }
}

fn handle_statistics(msg: &M2Message, cmd: u32) -> M2Message {
    if cmd != STD_ITEM_GET && cmd != STD_GET {
        return base_reply(msg);
    }
    let mut stats: BTreeMap<String, u32> = BTreeMap::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/net/xfrm_stat") {
        for line in raw.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(k), Some(v)) = (parts.next(), parts.next())
                && let Ok(n) = v.parse::<u32>()
            {
                stats.insert(k.to_string(), n);
            }
        }
    }
    let mut rep = base_reply(msg);
    let mapping: &[(u32, &str)] = &[
        (0x01, "XfrmInError"),
        (0x02, "XfrmInBufferError"),
        (0x03, "XfrmInHdrError"),
        (0x04, "XfrmInNoStates"),
        (0x05, "XfrmInStateProtoError"),
        (0x06, "XfrmInStateModeError"),
        (0x07, "XfrmInStateSeqError"),
        (0x08, "XfrmInStateExpired"),
        (0x09, "XfrmInStateMismatch"),
        (0x0A, "XfrmInStateInvalid"),
        (0x0B, "XfrmInTmplMismatch"),
        (0x0C, "XfrmInNoPols"),
        (0x0D, "XfrmInPolBlock"),
        (0x0E, "XfrmInPolError"),
        (0x0F, "XfrmOutError"),
        (0x10, "XfrmOutBundleGenError"),
        (0x11, "XfrmOutBundleCheckError"),
        (0x12, "XfrmOutNoStates"),
        (0x13, "XfrmOutStateProtoError"),
        (0x14, "XfrmOutStateModeError"),
        (0x15, "XfrmOutStateSeqError"),
        (0x16, "XfrmOutStateExpired"),
        (0x17, "XfrmOutPolBlock"),
        (0x18, "XfrmOutPolDead"),
        (0x19, "XfrmOutPolError"),
    ];
    for &(field, name) in mapping {
        rep.add_u32(field, stats.get(name).copied().unwrap_or(0));
    }
    rep
}
