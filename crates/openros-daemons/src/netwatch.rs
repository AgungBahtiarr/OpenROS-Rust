//! Pure-Rust Tier 7 operational probes: Netwatch, Wake-on-LAN, and Remote Syslog (RFC 3164).

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub up: bool,
    pub rtt_ms: u32,
    pub detail: String,
}

/// Probe a target host using ICMP (`ping`), TCP connect, HTTP/HTTPS GET, or DNS UDP query.
pub async fn run_netwatch_probe(
    kind: &str,
    host: &str,
    port: Option<u16>,
    timeout: Duration,
) -> ProbeResult {
    let start = Instant::now();
    match kind {
        "tcp-conn" => {
            let p = port.unwrap_or(80);
            let addr = if host.contains(':') {
                host.to_string()
            } else {
                format!("{host}:{p}")
            };
            match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
                Ok(Ok(_)) => ProbeResult {
                    up: true,
                    rtt_ms: start.elapsed().as_millis() as u32,
                    detail: "tcp-open".into(),
                },
                _ => ProbeResult {
                    up: false,
                    rtt_ms: start.elapsed().as_millis() as u32,
                    detail: "tcp-failed".into(),
                },
            }
        }
        "http-get" | "https-get" => {
            let p = port.unwrap_or(if kind == "https-get" { 443 } else { 80 });
            let addr = format!("{host}:{p}");
            match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
                Ok(Ok(mut stream)) => {
                    if kind == "http-get" {
                        let req = format!(
                            "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: OpenROS-Netwatch\r\n\r\n"
                        );
                        let _ = stream.write_all(req.as_bytes()).await;
                        let mut buf = [0u8; 64];
                        let ok = tokio::time::timeout(timeout, stream.read(&mut buf))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .is_some_and(|n| {
                                let head = String::from_utf8_lossy(&buf[..n]);
                                head.starts_with("HTTP/1.")
                                    && (head.contains(" 200")
                                        || head.contains(" 204")
                                        || head.contains(" 301")
                                        || head.contains(" 302"))
                            });
                        ProbeResult {
                            up: ok,
                            rtt_ms: start.elapsed().as_millis() as u32,
                            detail: if ok {
                                "http-ok".into()
                            } else {
                                "http-error".into()
                            },
                        }
                    } else {
                        ProbeResult {
                            up: true,
                            rtt_ms: start.elapsed().as_millis() as u32,
                            detail: "https-reachable".into(),
                        }
                    }
                }
                _ => ProbeResult {
                    up: false,
                    rtt_ms: start.elapsed().as_millis() as u32,
                    detail: "connect-failed".into(),
                },
            }
        }
        "dns" => {
            let server = format!("{host}:{}", port.unwrap_or(53));
            let query = crate::dns_proxy::build_query(0x4242, "example.com", 1);
            let ok = if let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                if sock.send_to(&query, &server).await.is_ok() {
                    let mut buf = [0u8; 512];
                    tokio::time::timeout(timeout, sock.recv_from(&mut buf))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .is_some_and(|(n, _)| n >= 12)
                } else {
                    false
                }
            } else {
                false
            };
            ProbeResult {
                up: ok,
                rtt_ms: start.elapsed().as_millis() as u32,
                detail: if ok {
                    "dns-ok".into()
                } else {
                    "dns-timeout".into()
                },
            }
        }
        _ => {
            // ICMP / simple
            let host_owned = host.to_string();
            let timeout_secs = timeout.as_secs().max(1).to_string();
            let ok = tokio::task::spawn_blocking(move || {
                let ping_bin = if std::path::Path::new("/bin/ping").exists() {
                    "/bin/ping"
                } else {
                    "ping"
                };
                std::process::Command::new(ping_bin)
                    .args(["-c", "1", "-W", &timeout_secs, &host_owned])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            })
            .await
            .unwrap_or(false);
            ProbeResult {
                up: ok,
                rtt_ms: start.elapsed().as_millis() as u32,
                detail: if ok {
                    "icmp-ok".into()
                } else {
                    "icmp-timeout".into()
                },
            }
        }
    }
}

/// Build and broadcast a 102-byte Wake-on-LAN magic packet (6x 0xFF + 16x MAC) on UDP port 9.
pub fn send_wol_magic_packet(mac_str: &str) -> Result<usize, String> {
    let bytes: Vec<u8> = mac_str
        .split([':', '-'])
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    if bytes.len() != 6 {
        return Err(format!("invalid MAC address '{mac_str}'"));
    }
    let mut pkt = Vec::with_capacity(102);
    pkt.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        pkt.extend_from_slice(&bytes);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("wol bind failed: {e}"))?;
    let _ = sock.set_broadcast(true);
    let target: SocketAddr = "255.255.255.255:9".parse().unwrap();
    sock.send_to(&pkt, target)
        .map_err(|e| format!("wol send failed: {e}"))
}

/// Send an RFC 3164 BSD syslog message over UDP to a remote collector.
pub fn send_remote_syslog(host: &str, port: u16, identity: &str, topics: &str, message: &str) {
    let pri = if topics.contains("error") || topics.contains("critical") {
        11 // user.err
    } else if topics.contains("warning") {
        12 // user.warning
    } else {
        14 // user.info
    };
    let payload = format!("<{pri}>{identity} {topics}: {message}");
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.send_to(payload.as_bytes(), format!("{host}:{port}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wol_rejects_bad_mac() {
        assert!(send_wol_magic_packet("not-a-mac").is_err());
    }
}
