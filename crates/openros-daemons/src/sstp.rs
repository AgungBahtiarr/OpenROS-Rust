//! Pure-Rust async MS-SSTP (Secure Socket Tunneling Protocol) server codec & session handler.
//!
//! Implements `[MS-SSTP]` framing over TLS (`SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9454-C843031D5F83}/`),
//! control messages (`CALL_CONNECT_REQUEST`/`ACK`, `CALL_CONNECTED`, `ECHO_REQUEST`/`RESPONSE`,
//! `CALL_DISCONNECT`/`ACK`, `CALL_ABORT`), and PPP LCP/PAP/IPCP negotiation with IP Pool allocation.

use std::io;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SSTP_URI: &str = "/sra_{BA195980-CD49-458b-9454-C843031D5F83}/";
pub const SSTP_VERSION: u8 = 0x10;
pub const SSTP_FLAG_CONTROL: u8 = 0x01;

// MS-SSTP Control Message Types ([MS-SSTP] 2.2.4)
pub const MSG_CALL_CONNECT_REQUEST: u16 = 0x0001;
pub const MSG_CALL_CONNECT_ACK: u16 = 0x0002;
pub const MSG_CALL_CONNECT_NAK: u16 = 0x0003;
pub const MSG_CALL_CONNECTED: u16 = 0x0004;
pub const MSG_CALL_ABORT: u16 = 0x0005;
pub const MSG_CALL_DISCONNECT: u16 = 0x0006;
pub const MSG_CALL_DISCONNECT_ACK: u16 = 0x0007;
pub const MSG_ECHO_REQUEST: u16 = 0x0008;
pub const MSG_ECHO_RESPONSE: u16 = 0x0009;

// MS-SSTP Attribute IDs ([MS-SSTP] 2.2.6)
pub const ATTR_ENCAPSULATED_PROTOCOL_ID: u8 = 0x01;
pub const ATTR_STATUS_INFO: u8 = 0x02;
pub const ATTR_CRYPTO_BINDING: u8 = 0x03;
pub const ATTR_CRYPTO_BINDING_REQ: u8 = 0x04;

// PPP Protocol numbers
const PPP_LCP: u16 = 0xC021;
const PPP_PAP: u16 = 0xC023;
const PPP_IPCP: u16 = 0x8021;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SstpPacket {
    Control {
        msg_type: u16,
        attrs: Vec<(u8, Vec<u8>)>,
    },
    Data(Vec<u8>),
}

/// Encode an MS-SSTP control packet with attributes.
pub fn encode_control(msg_type: u16, attrs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&msg_type.to_be_bytes());
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    for (attr_id, val) in attrs {
        let attr_len = (4 + val.len()) as u16;
        body.push(0x00); // reserved
        body.push(*attr_id);
        body.extend_from_slice(&(attr_len & 0x0FFF).to_be_bytes());
        body.extend_from_slice(val);
    }
    let total_len = (4 + body.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(SSTP_VERSION);
    pkt.push(SSTP_FLAG_CONTROL);
    pkt.extend_from_slice(&(total_len & 0x0FFF).to_be_bytes());
    pkt.extend_from_slice(&body);
    pkt
}

/// Encode an MS-SSTP data packet carrying a PPP frame.
pub fn encode_data(ppp_frame: &[u8]) -> Vec<u8> {
    let total_len = (4 + ppp_frame.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(SSTP_VERSION);
    pkt.push(0x00);
    pkt.extend_from_slice(&(total_len & 0x0FFF).to_be_bytes());
    pkt.extend_from_slice(ppp_frame);
    pkt
}

/// Decode one MS-SSTP packet from `buf`, returning `(packet, bytes_consumed)`.
pub fn decode_packet(buf: &[u8]) -> Result<Option<(SstpPacket, usize)>, String> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != SSTP_VERSION {
        return Err(format!("invalid SSTP version 0x{:02X}", buf[0]));
    }
    let flags = buf[1];
    let total_len = (u16::from_be_bytes([buf[2], buf[3]]) & 0x0FFF) as usize;
    if total_len < 4 {
        return Err(format!("invalid SSTP length {total_len}"));
    }
    if buf.len() < total_len {
        return Ok(None);
    }
    let payload = &buf[4..total_len];
    if (flags & SSTP_FLAG_CONTROL) != 0 {
        if payload.len() < 4 {
            return Err("truncated SSTP control header".into());
        }
        let msg_type = u16::from_be_bytes([payload[0], payload[1]]);
        let num_attrs = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        let mut attrs = Vec::with_capacity(num_attrs);
        let mut off = 4usize;
        for _ in 0..num_attrs {
            if off + 4 > payload.len() {
                break;
            }
            let attr_id = payload[off + 1];
            let attr_len =
                (u16::from_be_bytes([payload[off + 2], payload[off + 3]]) & 0x0FFF) as usize;
            if attr_len < 4 || off + attr_len > payload.len() {
                break;
            }
            attrs.push((attr_id, payload[off + 4..off + attr_len].to_vec()));
            off += attr_len;
        }
        Ok(Some((SstpPacket::Control { msg_type, attrs }, total_len)))
    } else {
        Ok(Some((SstpPacket::Data(payload.to_vec()), total_len)))
    }
}

/// Build an `SSTP_MSG_CALL_CONNECT_ACK` packet with a 32-byte `CRYPTO_BINDING_REQ` nonce.
pub fn build_call_connect_ack(nonce: [u8; 32]) -> Vec<u8> {
    // [MS-SSTP] 2.2.7: Reserved(3) + HashProtocolBitmask(1: SHA256=2 | SHA1=1) + Nonce(32)
    let mut val = Vec::with_capacity(36);
    val.extend_from_slice(&[0x00, 0x00, 0x00, 0x03]);
    val.extend_from_slice(&nonce);
    encode_control(MSG_CALL_CONNECT_ACK, &[(ATTR_CRYPTO_BINDING_REQ, val)])
}

/// Generate a deterministic-safe 32-byte nonce from monotonic time and counter.
pub fn generate_nonce(seed: u64) -> [u8; 32] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = nanos ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut out = [0u8; 32];
    for chunk in out.chunks_exact_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    out
}

/// Callback result when an SSTP client authenticates via PPP PAP.
#[derive(Debug, Clone)]
pub struct SstpAuthLease {
    pub username: String,
    pub local_ip: Ipv4Addr,
    pub remote_ip: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
    pub session_id: String,
}

/// Strip optional HDLC address/control (`0xFF 0x03`) prefix from a PPP frame.
fn strip_ppp_hdlc(frame: &[u8]) -> &[u8] {
    if frame.len() >= 2 && frame[0] == 0xFF && frame[1] == 0x03 {
        &frame[2..]
    } else {
        frame
    }
}

fn wrap_ppp_frame(proto: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(0xFF);
    out.push(0x03);
    out.extend_from_slice(&proto.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Run an MS-SSTP duplex tunnel over an already TLS-terminated stream right after
/// receiving the `SSTP_DUPLEX_POST ... \r\n\r\n` HTTP headers.
pub async fn serve_sstp_session<S, FAuth, FCleanup>(
    mut stream: S,
    initial_trailing: &[u8],
    peer_addr: String,
    mtu: u16,
    mut on_auth: FAuth,
    mut on_cleanup: FCleanup,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    FAuth: FnMut(&str, &str, &str) -> Result<SstpAuthLease, String>,
    FCleanup: FnMut(&SstpAuthLease),
{
    // Send MS-SSTP HTTP 200 OK duplex response
    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n";
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = initial_trailing.to_vec();
    let mut tmp = [0u8; 4096];
    let mut active_lease: Option<SstpAuthLease> = None;
    let mut lcp_sent = false;
    let mut ipcp_sent = false;

    'outer: loop {
        loop {
            match decode_packet(&buf) {
                Ok(Some((pkt, consumed))) => {
                    buf.drain(..consumed);
                    match pkt {
                        SstpPacket::Control { msg_type, .. } => match msg_type {
                            MSG_CALL_CONNECT_REQUEST => {
                                let nonce = generate_nonce(0x5577_0001);
                                let ack = build_call_connect_ack(nonce);
                                stream.write_all(&ack).await?;
                                stream.flush().await?;
                            }
                            MSG_CALL_CONNECTED => {}
                            MSG_ECHO_REQUEST => {
                                let rep = encode_control(MSG_ECHO_RESPONSE, &[]);
                                stream.write_all(&rep).await?;
                                stream.flush().await?;
                            }
                            MSG_CALL_DISCONNECT => {
                                let rep = encode_control(MSG_CALL_DISCONNECT_ACK, &[]);
                                let _ = stream.write_all(&rep).await;
                                let _ = stream.flush().await;
                                break 'outer;
                            }
                            MSG_CALL_ABORT => {
                                break 'outer;
                            }
                            _ => {}
                        },
                        SstpPacket::Data(frame) => {
                            let inner = strip_ppp_hdlc(&frame);
                            if inner.len() < 6 {
                                continue;
                            }
                            let proto = u16::from_be_bytes([inner[0], inner[1]]);
                            let code = inner[2];
                            let id = inner[3];
                            let plen = u16::from_be_bytes([inner[4], inner[5]]) as usize;
                            let pdata = &inner[2..inner.len().min(2 + plen)];

                            match proto {
                                PPP_LCP if code == 1 => {
                                    // Echo client's LCP Configure-Request back as Configure-Ack (code 2)
                                    let mut ack = pdata.to_vec();
                                    ack[0] = 2;
                                    stream
                                        .write_all(&encode_data(&wrap_ppp_frame(PPP_LCP, &ack)))
                                        .await?;
                                    if !lcp_sent {
                                        lcp_sent = true;
                                        // Server LCP Configure-Request: MRU + Auth PAP (0xC023)
                                        let mru_be = mtu.to_be_bytes();
                                        let req = [
                                            1, 1, 0, 12, // Config-Req id=1 len=12
                                            1, 4, mru_be[0], mru_be[1], // MRU
                                            3, 4, 0xC0, 0x23, // Auth Protocol = PAP
                                        ];
                                        stream
                                            .write_all(&encode_data(&wrap_ppp_frame(PPP_LCP, &req)))
                                            .await?;
                                    }
                                    stream.flush().await?;
                                }
                                PPP_LCP if code == 5 => {
                                    // Terminate-Request -> Terminate-Ack (code 6)
                                    let ack = [6, id, 0, 4];
                                    let _ = stream
                                        .write_all(&encode_data(&wrap_ppp_frame(PPP_LCP, &ack)))
                                        .await;
                                    let _ = stream.flush().await;
                                    break 'outer;
                                }
                                PPP_LCP if code == 9 => {
                                    // Echo-Request -> Echo-Reply (code 10)
                                    let mut rep = pdata.to_vec();
                                    rep[0] = 10;
                                    stream
                                        .write_all(&encode_data(&wrap_ppp_frame(PPP_LCP, &rep)))
                                        .await?;
                                    stream.flush().await?;
                                }
                                PPP_PAP if code == 1 => {
                                    // PAP Authenticate-Request: [1, id, len_hi, len_lo, ulen, user..., plen, pass...]
                                    if pdata.len() >= 6 {
                                        let ulen = pdata[4] as usize;
                                        if 5 + ulen < pdata.len() {
                                            let user = String::from_utf8_lossy(&pdata[5..5 + ulen])
                                                .to_string();
                                            let plen_b = pdata[5 + ulen] as usize;
                                            let pass_start = 6 + ulen;
                                            let pass_end = (pass_start + plen_b).min(pdata.len());
                                            let pass = String::from_utf8_lossy(
                                                &pdata[pass_start..pass_end],
                                            )
                                            .to_string();
                                            match on_auth(&user, &pass, &peer_addr) {
                                                Ok(lease) => {
                                                    let local_ip = lease.local_ip;
                                                    active_lease = Some(lease);
                                                    let msg = b"OK";
                                                    let mut ack = vec![
                                                        2,
                                                        id,
                                                        0,
                                                        (5 + msg.len()) as u8,
                                                        msg.len() as u8,
                                                    ];
                                                    ack.extend_from_slice(msg);
                                                    stream
                                                        .write_all(&encode_data(&wrap_ppp_frame(
                                                            PPP_PAP, &ack,
                                                        )))
                                                        .await?;
                                                    if !ipcp_sent {
                                                        ipcp_sent = true;
                                                        let o = local_ip.octets();
                                                        let ipcp_req = [
                                                            1, 1, 0, 10, 3, 6, o[0], o[1], o[2],
                                                            o[3],
                                                        ];
                                                        stream
                                                            .write_all(&encode_data(
                                                                &wrap_ppp_frame(
                                                                    PPP_IPCP, &ipcp_req,
                                                                ),
                                                            ))
                                                            .await?;
                                                    }
                                                    stream.flush().await?;
                                                }
                                                Err(reason) => {
                                                    let msg = reason.as_bytes();
                                                    let take = msg.len().min(64);
                                                    let mut nak = vec![
                                                        3,
                                                        id,
                                                        0,
                                                        (5 + take) as u8,
                                                        take as u8,
                                                    ];
                                                    nak.extend_from_slice(&msg[..take]);
                                                    let _ = stream
                                                        .write_all(&encode_data(&wrap_ppp_frame(
                                                            PPP_PAP, &nak,
                                                        )))
                                                        .await;
                                                    let _ = stream.flush().await;
                                                    break 'outer;
                                                }
                                            }
                                        }
                                    }
                                }
                                PPP_IPCP if code == 1 => {
                                    // IPCP Configure-Request from client: assign pool remote_ip & DNS!
                                    if let Some(ref lease) = active_lease {
                                        let mut client_req_ip = Ipv4Addr::UNSPECIFIED;
                                        let mut wants_dns1 = false;
                                        let mut wants_dns2 = false;
                                        let mut i = 4usize;
                                        while i + 2 <= pdata.len() {
                                            let opt_t = pdata[i];
                                            let opt_l = pdata[i + 1] as usize;
                                            if opt_l < 2 || i + opt_l > pdata.len() {
                                                break;
                                            }
                                            if opt_t == 3 && opt_l == 6 {
                                                client_req_ip = Ipv4Addr::new(
                                                    pdata[i + 2],
                                                    pdata[i + 3],
                                                    pdata[i + 4],
                                                    pdata[i + 5],
                                                );
                                            } else if opt_t == 129 && opt_l == 6 {
                                                wants_dns1 = true;
                                            } else if opt_t == 131 && opt_l == 6 {
                                                wants_dns2 = true;
                                            }
                                            i += opt_l;
                                        }
                                        if client_req_ip == lease.remote_ip {
                                            let mut ack = pdata.to_vec();
                                            ack[0] = 2; // Config-Ack
                                            stream
                                                .write_all(&encode_data(&wrap_ppp_frame(
                                                    PPP_IPCP, &ack,
                                                )))
                                                .await?;
                                        } else {
                                            // Config-Nak (code 3) proposing the allocated pool IP (+ DNS)
                                            let mut opts = Vec::new();
                                            let ro = lease.remote_ip.octets();
                                            opts.extend_from_slice(&[
                                                3, 6, ro[0], ro[1], ro[2], ro[3],
                                            ]);
                                            if wants_dns1
                                                && let Some(d1) = lease.dns_servers.first()
                                            {
                                                let d = d1.octets();
                                                opts.extend_from_slice(&[
                                                    129, 6, d[0], d[1], d[2], d[3],
                                                ]);
                                            }
                                            if wants_dns2 && let Some(d2) = lease.dns_servers.get(1)
                                            {
                                                let d = d2.octets();
                                                opts.extend_from_slice(&[
                                                    131, 6, d[0], d[1], d[2], d[3],
                                                ]);
                                            }
                                            let mut nak = Vec::with_capacity(4 + opts.len());
                                            nak.push(3);
                                            nak.push(id);
                                            nak.extend_from_slice(
                                                &((4 + opts.len()) as u16).to_be_bytes(),
                                            );
                                            nak.extend_from_slice(&opts);
                                            stream
                                                .write_all(&encode_data(&wrap_ppp_frame(
                                                    PPP_IPCP, &nak,
                                                )))
                                                .await?;
                                        }
                                        stream.flush().await?;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => break 'outer,
            }
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 65_536 {
            break;
        }
    }

    if let Some(ref lease) = active_lease {
        on_cleanup(lease);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sstp_control_and_data_roundtrip() {
        let nonce = [0xABu8; 32];
        let raw = build_call_connect_ack(nonce);
        let (pkt, consumed) = decode_packet(&raw).unwrap().unwrap();
        assert_eq!(consumed, raw.len());
        match pkt {
            SstpPacket::Control { msg_type, attrs } => {
                assert_eq!(msg_type, MSG_CALL_CONNECT_ACK);
                assert_eq!(attrs.len(), 1);
                assert_eq!(attrs[0].0, ATTR_CRYPTO_BINDING_REQ);
                assert_eq!(attrs[0].1.len(), 36);
            }
            _ => panic!("expected control packet"),
        }

        let data = encode_data(&[0xFF, 0x03, 0xC0, 0x21, 0x01, 0x01, 0x00, 0x04]);
        let (dpkt, dlen) = decode_packet(&data).unwrap().unwrap();
        assert_eq!(dlen, data.len());
        assert!(matches!(dpkt, SstpPacket::Data(v) if v.len() == 8));
    }
}
