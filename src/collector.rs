#[cxx::bridge(namespace = "portdog")]
pub mod ffi {
    struct SocketRecord {
        protocol: String,
        family: String,
        local: String,
        remote: String,
        state: String,
        pid: u32,
        process: String,
        executable: String,
        uid: u32,
        parent_pid: u32,
        parent_process: String,
        started_at: String,
        process_start_ticks: u64,
        owner_count: u32,
    }

    struct Snapshot {
        sockets: Vec<SocketRecord>,
        error: String,
    }

    struct ConnectionEvent {
        timestamp: String,
        timestamp_ms: u64,
        kind: String,
        source: String,
        direction: String,
        protocol: String,
        family: String,
        local: String,
        remote: String,
        state: String,
        pid: u32,
        process: String,
        executable: String,
        uid: u32,
        parent_pid: u32,
        parent_process: String,
        started_at: String,
        process_start_ticks: u64,
        fd: i32,
        remote_ip: String,
        domain: String,
        resolved_ip: String,
        dns_ttl: u32,
    }

    struct EventBatch {
        events: Vec<ConnectionEvent>,
        error: String,
        coverage: String,
        dropped: u64,
    }

    unsafe extern "C++" {
        include!("portdog/collector.hpp");

        fn collect_sockets() -> Snapshot;
        fn start_event_capture() -> String;
        fn poll_event_capture() -> EventBatch;
    }
}

#[derive(Clone, Debug)]
pub struct Socket {
    pub protocol: String,
    pub family: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
    pub executable: String,
    pub uid: u32,
    pub parent_pid: u32,
    pub parent_process: String,
    pub started_at: String,
    pub process_start_ticks: u64,
    pub owner_count: u32,
    pub domain: Option<String>,
    pub domain_evidence: Option<String>,
}

#[derive(Debug)]
pub struct SocketSnapshot {
    pub sockets: Vec<Socket>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ConnectionEvent {
    pub timestamp: String,
    pub timestamp_ms: u64,
    pub kind: String,
    pub source: String,
    pub direction: String,
    pub protocol: String,
    pub family: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
    pub executable: String,
    pub uid: u32,
    pub parent_pid: u32,
    pub parent_process: String,
    pub started_at: String,
    pub process_start_ticks: u64,
    pub fd: i32,
    pub remote_ip: Option<String>,
    pub domain: Option<String>,
    pub resolved_ip: Option<String>,
    pub dns_ttl: u32,
    pub domain_evidence: Option<String>,
    pub alert: Option<String>,
}

#[derive(Debug)]
pub struct EventBatch {
    pub events: Vec<ConnectionEvent>,
    pub error: Option<String>,
    pub coverage: Option<String>,
    pub dropped: u64,
}

pub fn collect() -> SocketSnapshot {
    let snapshot = ffi::collect_sockets();
    SocketSnapshot {
        sockets: snapshot
            .sockets
            .into_iter()
            .map(|socket| Socket {
                protocol: socket.protocol.to_string(),
                family: socket.family.to_string(),
                local: socket.local.to_string(),
                remote: socket.remote.to_string(),
                state: socket.state.to_string(),
                pid: socket.pid,
                process: socket.process.to_string(),
                executable: socket.executable.to_string(),
                uid: socket.uid,
                parent_pid: socket.parent_pid,
                parent_process: socket.parent_process.to_string(),
                started_at: socket.started_at.to_string(),
                process_start_ticks: socket.process_start_ticks,
                owner_count: socket.owner_count,
                domain: None,
                domain_evidence: None,
            })
            .collect(),
        error: match snapshot.error.to_string() {
            message if message.is_empty() => None,
            message => Some(message),
        },
    }
}

pub fn start_event_capture() -> Option<String> {
    match ffi::start_event_capture().to_string() {
        message if message.is_empty() => None,
        message => Some(message),
    }
}

pub fn poll_events() -> EventBatch {
    let batch = ffi::poll_event_capture();
    EventBatch {
        events: batch
            .events
            .into_iter()
            .map(|event| ConnectionEvent {
                timestamp: event.timestamp.to_string(),
                timestamp_ms: event.timestamp_ms,
                kind: event.kind.to_string(),
                source: event.source.to_string(),
                direction: event.direction.to_string(),
                protocol: event.protocol.to_string(),
                family: event.family.to_string(),
                local: event.local.to_string(),
                remote: event.remote.to_string(),
                state: event.state.to_string(),
                pid: event.pid,
                process: event.process.to_string(),
                executable: event.executable.to_string(),
                uid: event.uid,
                parent_pid: event.parent_pid,
                parent_process: event.parent_process.to_string(),
                started_at: event.started_at.to_string(),
                process_start_ticks: event.process_start_ticks,
                fd: event.fd,
                remote_ip: if event.remote_ip.is_empty() {
                    None
                } else {
                    Some(event.remote_ip.to_string())
                },
                domain: if event.domain.is_empty() {
                    None
                } else {
                    Some(event.domain.to_string())
                },
                resolved_ip: if event.resolved_ip.is_empty() {
                    None
                } else {
                    Some(event.resolved_ip.to_string())
                },
                dns_ttl: event.dns_ttl,
                domain_evidence: None,
                alert: None,
            })
            .collect(),
        error: match batch.error.to_string() {
            message if message.is_empty() => None,
            message => Some(message),
        },
        coverage: match batch.coverage.to_string() {
            message if message.is_empty() => None,
            message => Some(message),
        },
        dropped: batch.dropped,
    }
}

#[cfg(test)]
mod portable_tests {
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};

    use super::{SocketSnapshot, collect};

    fn assert_owned(snapshot: &SocketSnapshot, protocol: &str, local: &str) {
        let pid = std::process::id();
        let socket = snapshot
            .sockets
            .iter()
            .find(|socket| {
                socket.protocol == protocol && socket.local == local && socket.pid == pid
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing {protocol} {local} owned by {pid}; collection error: {:?}",
                    snapshot.error
                )
            });
        assert!(!socket.process.is_empty());
        assert!(!socket.executable.is_empty());
        assert!(socket.process_start_ticks > 0);
        assert!(!socket.started_at.is_empty());
        assert_eq!(socket.owner_count, 1);
    }

    #[test]
    fn collects_native_loopback_sockets() {
        let listener4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client4 = TcpStream::connect(listener4.local_addr().unwrap()).unwrap();
        let (_server4, _) = listener4.accept().unwrap();
        let listener6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let client6 = TcpStream::connect(listener6.local_addr().unwrap()).unwrap();
        let (_server6, _) = listener6.accept().unwrap();
        let udp4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let udp6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let snapshot = collect();
        assert_owned(&snapshot, "TCP", &client4.local_addr().unwrap().to_string());
        assert_owned(&snapshot, "TCP", &client6.local_addr().unwrap().to_string());
        assert_owned(&snapshot, "UDP", &udp4.local_addr().unwrap().to_string());
        assert_owned(&snapshot, "UDP", &udp6.local_addr().unwrap().to_string());
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    fn wait_for_native_capture() {
        use std::time::{Duration, Instant};

        assert_eq!(super::start_event_capture(), None);
        let ready_deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let batch = super::poll_events();
            assert!(batch.error.is_none(), "{:?}", batch.error);
            if batch.coverage.is_some() {
                break;
            }
            assert!(
                Instant::now() < ready_deadline,
                "event capture did not start"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    #[ignore = "requires elevated native event tracing"]
    fn captures_native_tcp_connect() {
        use std::time::{Duration, Instant};

        wait_for_native_capture();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let remote = listener.local_addr().unwrap().to_string();
        let _client = TcpStream::connect(&remote).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let batch = super::poll_events();
            assert!(batch.error.is_none(), "{:?}", batch.error);
            if batch.events.iter().any(|event| {
                event.pid == std::process::id()
                    && event.protocol == "TCP"
                    && event.kind.starts_with("CONNECT")
                    && event.remote == remote
            }) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("no attributed TCP connect event for {remote}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires elevated DTrace and a local DNS port"]
    fn captures_native_dns_evidence() {
        use std::time::{Duration, Instant};

        wait_for_native_capture();
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 53)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let responder = std::thread::spawn(move || {
            let mut packet = [0u8; 512];
            let (length, peer) = server.recv_from(&mut packet).unwrap();
            packet[2] = 0x81;
            packet[3] = 0x80;
            packet[7] = 1;
            let mut answer = packet[..length].to_vec();
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]);
            server.send_to(&answer, peer).unwrap();
        });
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01";
        client.send_to(query, (Ipv4Addr::LOCALHOST, 53)).unwrap();
        client.recv_from(&mut [0u8; 512]).unwrap();
        responder.join().unwrap();

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let batch = super::poll_events();
            assert!(batch.error.is_none(), "{:?}", batch.error);
            if batch.events.iter().any(|event| {
                event.pid == std::process::id()
                    && event.kind == "DNS RESPONSE"
                    && event.domain.as_deref() == Some("example.test")
                    && event.resolved_ip.as_deref() == Some("203.0.113.5")
                    && event.dns_ttl == 60
            }) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("no attributed local DNS response with TTL");
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "requires elevated capture and PORTDOG_TEST_DNS_SERVER"]
    fn captures_native_windows_dns_evidence() {
        use std::time::{Duration, Instant};

        let server: Ipv4Addr = std::env::var("PORTDOG_TEST_DNS_SERVER")
            .expect("set PORTDOG_TEST_DNS_SERVER to the configured IPv4 DNS server")
            .parse()
            .unwrap();
        wait_for_native_capture();
        let client = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        // Packet Monitor can report startup loss. Allow its correlation window
        // to recover before sending another real, independently checked query.
        for _ in 0..3 {
            client.send_to(query, (server, 53)).unwrap();
            let mut response = [0u8; 4096];
            let (length, peer) = client.recv_from(&mut response).unwrap();
            assert_eq!(peer, std::net::SocketAddr::from((server, 53)));
            assert!(length >= 12, "short DNS response of {length} bytes");
            let flags = u16::from_be_bytes([response[2], response[3]]);
            let answers = u16::from_be_bytes([response[6], response[7]]);
            assert_eq!(&response[..2], &query[..2], "DNS transaction ID mismatch");
            assert!(
                flags & 0x8000 != 0 && flags & 0x000f == 0 && answers > 0,
                "DNS response length={length} flags={flags:#06x} answers={answers}"
            );
            let deadline = Instant::now() + Duration::from_secs(12);
            while Instant::now() < deadline {
                let batch = super::poll_events();
                assert!(batch.error.is_none(), "{:?}", batch.error);
                if batch.events.iter().any(|event| {
                    event.pid == std::process::id()
                        && event.kind == "DNS RESPONSE"
                        && event.domain.as_deref() == Some("example.com")
                        && event.resolved_ip.is_some()
                        && event.dns_ttl > 0
                }) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        panic!("no attributed DNS response with TTL from {server}");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};

    use super::{SocketSnapshot, collect};

    fn assert_owned_endpoint(
        snapshot: &SocketSnapshot,
        protocol: &str,
        family: &str,
        local: &str,
        remote: &str,
        state: &str,
        pid: u32,
        process: &str,
        executable: &str,
    ) {
        let socket = snapshot
            .sockets
            .iter()
            .find(|socket| {
                socket.protocol == protocol
                    && socket.family == family
                    && socket.local == local
                    && socket.remote == remote
            })
            .unwrap_or_else(|| panic!("missing {protocol} {family} socket {local} -> {remote}"));

        assert_eq!(socket.state, state);
        assert_eq!(socket.pid, pid);
        assert_eq!(socket.process, process);
        assert_eq!(socket.executable, executable);
        assert_ne!(socket.uid, u32::MAX);
        assert!(socket.parent_pid > 0);
        assert!(socket.process_start_ticks > 0);
        assert!(!socket.started_at.is_empty());
        assert_eq!(socket.owner_count, 1);
    }

    #[test]
    fn collects_ipv4_ipv6_tcp_udp_endpoints_and_process_owners() {
        let tcp4_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let tcp4_client = TcpStream::connect(tcp4_listener.local_addr().unwrap()).unwrap();
        let (_tcp4_server, _) = tcp4_listener.accept().unwrap();

        let tcp6_listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let tcp6_client = TcpStream::connect(tcp6_listener.local_addr().unwrap()).unwrap();
        let (_tcp6_server, _) = tcp6_listener.accept().unwrap();

        let udp4_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let udp4_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp4_client
            .connect(udp4_server.local_addr().unwrap())
            .unwrap();
        udp4_client.send(&[1]).unwrap();
        let mut received = [0; 1];
        udp4_server.recv_from(&mut received).unwrap();

        let udp6_server =
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
        let udp6_client =
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
        udp6_client
            .connect(udp6_server.local_addr().unwrap())
            .unwrap();
        udp6_client.send(&[1]).unwrap();
        udp6_server.recv_from(&mut received).unwrap();

        let pid = std::process::id();
        let process = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
        let process = process.trim();
        let executable = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let snapshot = collect();
        assert!(snapshot.error.is_none(), "{:?}", snapshot.error);

        assert_owned_endpoint(
            &snapshot,
            "TCP",
            "IPv4",
            &tcp4_client.local_addr().unwrap().to_string(),
            &tcp4_client.peer_addr().unwrap().to_string(),
            "ESTABLISHED",
            pid,
            process,
            &executable,
        );
        assert_owned_endpoint(
            &snapshot,
            "TCP",
            "IPv6",
            &tcp6_client.local_addr().unwrap().to_string(),
            &tcp6_client.peer_addr().unwrap().to_string(),
            "ESTABLISHED",
            pid,
            process,
            &executable,
        );
        assert_owned_endpoint(
            &snapshot,
            "UDP",
            "IPv4",
            &udp4_client.local_addr().unwrap().to_string(),
            &udp4_client.peer_addr().unwrap().to_string(),
            "N/A",
            pid,
            process,
            &executable,
        );
        assert_owned_endpoint(
            &snapshot,
            "UDP",
            "IPv6",
            &udp6_client.local_addr().unwrap().to_string(),
            &udp6_client.peer_addr().unwrap().to_string(),
            "N/A",
            pid,
            process,
            &executable,
        );
    }
}
