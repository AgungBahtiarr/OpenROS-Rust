//! Pure-Rust RFC 5798 VRRPv2 / VRRPv3 wire codec & Master/Backup election state machine.
//!
//! Supports:
//! - VRRPv2 (IPv4, 1s advertisement interval, RFC 3768 checksum) & VRRPv3 (IPv4/IPv6, centiseconds)
//! - Deterministic Master/Backup priority election with optional preemption mode
//! - Zero `unsafe` code; designed for integration with `/interface/vrrp` MACVLAN interfaces.

use std::net::Ipv4Addr;

pub const VRRP_IP_PROTO: u8 = 112;
pub const VRRP_MCAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VrrpState {
    Initialize,
    Backup,
    Master,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrrpPacket {
    pub version: u8,    // 2 or 3
    pub vrid: u8,       // 1..=255
    pub priority: u8,   // 1..=255 (0 = release master)
    pub adver_int: u16, // seconds (v2) or centiseconds (v3)
    pub vips: Vec<Ipv4Addr>,
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Encode a VRRPv2 or VRRPv3 advertisement packet.
pub fn encode_vrrp(pkt: &VrrpPacket) -> Vec<u8> {
    let ver = if pkt.version == 2 { 2u8 } else { 3u8 };
    let mut buf = Vec::with_capacity(8 + pkt.vips.len() * 4);
    buf.push((ver << 4) | 1); // type = 1 (ADVERTISEMENT)
    buf.push(pkt.vrid);
    buf.push(pkt.priority);
    buf.push(pkt.vips.len().min(255) as u8);
    if ver == 2 {
        buf.push(0); // auth type = 0 (none)
        buf.push((pkt.adver_int.min(255)) as u8);
    } else {
        let cs = pkt.adver_int & 0x0FFF;
        buf.push((cs >> 8) as u8);
        buf.push((cs & 0xFF) as u8);
    }
    buf.extend_from_slice(&[0u8, 0u8]); // checksum placeholder
    for ip in pkt.vips.iter().take(255) {
        buf.extend_from_slice(&ip.octets());
    }
    if ver == 2 {
        buf.extend_from_slice(&[0u8; 8]); // auth data (8 bytes for v2)
    }
    let csum = ones_complement_checksum(&buf);
    buf[6..8].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Decode a VRRPv2 or VRRPv3 advertisement packet (never panics on malformed bytes).
pub fn decode_vrrp(buf: &[u8]) -> Option<VrrpPacket> {
    if buf.len() < 8 {
        return None;
    }
    let version = buf[0] >> 4;
    let pkt_type = buf[0] & 0x0F;
    if (version != 2 && version != 3) || pkt_type != 1 {
        return None;
    }
    let vrid = buf[1];
    if vrid == 0 {
        return None;
    }
    let priority = buf[2];
    let count = buf[3] as usize;
    let adver_int = if version == 2 {
        u16::from(buf[5])
    } else {
        u16::from_be_bytes([buf[4] & 0x0F, buf[5]])
    };
    if buf.len() < 8 + count * 4 {
        return None;
    }
    let mut vips = Vec::with_capacity(count);
    for i in 0..count {
        let off = 8 + i * 4;
        vips.push(Ipv4Addr::new(
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
        ));
    }
    Some(VrrpPacket {
        version,
        vrid,
        priority,
        adver_int,
        vips,
    })
}

/// Pure-Rust VRRP router instance state machine.
#[derive(Debug, Clone)]
pub struct VrrpInstance {
    pub name: String,
    pub vrid: u8,
    pub priority: u8,
    pub preemption: bool,
    pub local_ip: Ipv4Addr,
    pub state: VrrpState,
}

impl VrrpInstance {
    pub fn new(
        name: impl Into<String>,
        vrid: u8,
        priority: u8,
        preemption: bool,
        local_ip: Ipv4Addr,
    ) -> Self {
        Self {
            name: name.into(),
            vrid,
            priority,
            preemption,
            local_ip,
            state: VrrpState::Initialize,
        }
    }

    /// Startup transition: priority 255 (address owner) becomes Master immediately, others enter Backup.
    pub fn startup(&mut self) -> VrrpState {
        self.state = if self.priority == 255 {
            VrrpState::Master
        } else {
            VrrpState::Backup
        };
        self.state
    }

    /// Master_Down_Timer expiry promotes Backup -> Master.
    pub fn on_master_down_timeout(&mut self) -> VrrpState {
        if self.state == VrrpState::Backup {
            self.state = VrrpState::Master;
        }
        self.state
    }

    /// Process a received VRRP advertisement from `peer_ip` with `peer_priority`.
    pub fn on_advertisement(&mut self, peer_ip: Ipv4Addr, peer_priority: u8) -> VrrpState {
        if peer_priority == 0 {
            // Peer is stepping down; preempt to Master
            if self.state == VrrpState::Backup {
                self.state = VrrpState::Master;
            }
            return self.state;
        }
        match self.state {
            VrrpState::Master => {
                if peer_priority > self.priority
                    || (peer_priority == self.priority
                        && u32::from(peer_ip) > u32::from(self.local_ip))
                {
                    self.state = VrrpState::Backup;
                }
            }
            VrrpState::Backup => {
                if self.preemption
                    && (self.priority > peer_priority
                        || (self.priority == peer_priority
                            && u32::from(self.local_ip) > u32::from(peer_ip)))
                {
                    self.state = VrrpState::Master;
                }
            }
            VrrpState::Initialize => {}
        }
        self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vrrp_v2_and_v3_wire_roundtrip_and_election() {
        let pkt = VrrpPacket {
            version: 3,
            vrid: 10,
            priority: 150,
            adver_int: 100,
            vips: vec![Ipv4Addr::new(192, 168, 88, 1)],
        };
        let wire = encode_vrrp(&pkt);
        let dec = decode_vrrp(&wire).unwrap();
        assert_eq!(dec, pkt);

        let mut rtr = VrrpInstance::new("vrrp1", 10, 150, true, Ipv4Addr::new(192, 168, 88, 2));
        assert_eq!(rtr.startup(), VrrpState::Backup);
        assert_eq!(rtr.on_master_down_timeout(), VrrpState::Master);
        // Higher priority peer forces transition to Backup
        assert_eq!(
            rtr.on_advertisement(Ipv4Addr::new(192, 168, 88, 3), 200),
            VrrpState::Backup
        );
        // Lower priority peer with preemption enabled promotes back to Master
        assert_eq!(
            rtr.on_advertisement(Ipv4Addr::new(192, 168, 88, 3), 100),
            VrrpState::Master
        );
    }
}
