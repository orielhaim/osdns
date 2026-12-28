//! Narrow test authority. Echo exactly one ordinary question, record it,
//! and give each endpoint distinguishable A and AAAA answers with TTL zero.
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Query {
    pub name: String,
    pub kind: u16,
    pub tcp: bool,
    pub at: Instant,
}

type Log = Arc<Mutex<Vec<Query>>>;

pub struct Server {
    pub address: IpAddr,
    pub answer: [IpAddr; 2],
    log: Log,
    stopped: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Server {
    pub fn new(ip: &str, id: u8) -> Self {
        let address = ip.parse().unwrap();
        let endpoint = SocketAddr::new(address, 53);
        let udp = UdpSocket::bind(endpoint).unwrap();
        let tcp = TcpListener::bind(endpoint).unwrap();
        Self::with_sockets(udp, tcp, id)
    }

    fn with_sockets(udp: UdpSocket, tcp: TcpListener, id: u8) -> Self {
        let address = udp.local_addr().unwrap().ip();
        udp.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        tcp.set_nonblocking(true).unwrap();
        let answer = [
            format!("192.0.2.{id}").parse().unwrap(),
            format!("2001:db8::{id}").parse().unwrap(),
        ];
        let log = Log::default();
        let stopped = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        let stop = Arc::clone(&stopped);
        let udp_log = Arc::clone(&log);
        threads.push(thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            while !stop.load(Ordering::Acquire) {
                if let Ok((length, peer)) = udp.recv_from(&mut buffer)
                    && let Some(reply) = respond(&buffer[..length], false, answer, &udp_log)
                {
                    let _ = udp.send_to(&reply, peer);
                }
            }
        }));
        // The Windows resolver can retry A and AAAA on separate TCP
        // connections and leave the first open. Serve both concurrently,
        // without starting an unbounded number of per-connection threads.
        // On Windows a duplicated socket can block in accept even when the
        // original is nonblocking. Both workers share the same handle.
        let tcp = Arc::new(tcp);
        for _ in 0..2 {
            let listener = Arc::clone(&tcp);
            let stop = Arc::clone(&stopped);
            let tcp_log = Arc::clone(&log);
            threads.push(thread::spawn(move || {
                serve_tcp(&listener, &stop, answer, &tcp_log);
            }));
        }
        Self {
            address,
            answer,
            log,
            stopped,
            threads,
        }
    }

    pub fn queries(&self) -> Vec<Query> {
        self.log.lock().unwrap().clone()
    }

    pub fn received(&self, name: &str) -> Vec<Query> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|q| q.name == name)
            .cloned()
            .collect()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        for worker in self.threads.drain(..) {
            worker.join().unwrap();
        }
    }
}

fn serve_tcp(listener: &TcpListener, stop: &AtomicBool, answer: [IpAddr; 2], log: &Log) {
    let mut buffer = [0u8; 4096];
    while !stop.load(Ordering::Acquire) {
        let Ok((mut stream, _)) = listener.accept() else {
            thread::sleep(Duration::from_millis(2));
            continue;
        };
        // Accepted sockets may inherit nonblocking mode from the listener.
        stream.set_nonblocking(false).unwrap();
        let timeout = Some(Duration::from_millis(200));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        while !stop.load(Ordering::Acquire) {
            let mut len = [0; 2];
            if stream.read_exact(&mut len).is_err() {
                break;
            }
            let Some(query) = buffer.get_mut(..usize::from(u16::from_be_bytes(len))) else {
                break;
            };
            if stream.read_exact(query).is_err() {
                break;
            }
            let Some(reply) = respond(query, true, answer, log) else {
                break;
            };
            if write_frame(&mut stream, &reply).is_err() {
                break;
            }
        }
    }
}

// Send a complete DNS frame together. Sending only the length prefix
// first can stall the payload behind a delayed TCP ACK.
fn write_frame(stream: &mut TcpStream, message: &[u8]) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend((message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    stream.write_all(&frame)
}

fn respond(request: &[u8], tcp: bool, answer: [IpAddr; 2], log: &Log) -> Option<Vec<u8>> {
    if request.get(4..6)? != [0, 1] || request[2] & 0x80 != 0 {
        return None;
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(*request.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 || at + length > 267 {
            return None;
        }
        labels.push(std::str::from_utf8(request.get(at..at + length)?).ok()?);
        at += length;
    }
    let kind = u16::from_be_bytes(request.get(at..at + 2)?.try_into().ok()?);
    if request.get(at + 2..at + 4)? != [0, 1] {
        return None;
    }
    let name = labels.join(".").to_ascii_lowercase();
    let truncate = !tcp && name.starts_with("tcp-");
    log.lock().unwrap().push(Query {
        name,
        kind,
        tcp,
        at: Instant::now(),
    });
    let mut out = request[..at + 4].to_vec();
    out[2..4].copy_from_slice(&[if truncate { 0x83 } else { 0x81 }, 0x80]);
    out[6..12].fill(0);
    if !truncate && matches!(kind, 1 | 28) {
        out[7] = 1;
        out.extend([0xc0, 12]);
        out.extend(&request[at..at + 4]);
        out.extend(0_u32.to_be_bytes());
        match answer[usize::from(kind == 28)] {
            IpAddr::V4(ip) => {
                out.extend(4_u16.to_be_bytes());
                out.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                out.extend(16_u16.to_be_bytes());
                out.extend(ip.octets());
            }
        }
    }
    Some(out)
}

#[test]
fn malformed_datagrams_are_not_reflected() {
    let log = Log::default();
    for request in [
        &[][..],
        &[0, 0, 0, 0, 0, 1][..],
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 192, 12][..],
    ] {
        assert!(respond(request, false, [IpAddr::from([127, 0, 0, 1]); 2], &log).is_none());
    }
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn tcp_fallback_handles_two_open_connections_and_shuts_down() {
    let tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let server = Server::with_sockets(udp, tcp, 1);
    let mut v4 = TcpStream::connect(endpoint).unwrap();
    let mut v6 = TcpStream::connect(endpoint).unwrap();
    let exchange = |stream: &mut TcpStream, kind: u16| {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut question = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x03tcp\x04test\0".to_vec();
        question.extend(kind.to_be_bytes());
        question.extend(1u16.to_be_bytes());
        write_frame(stream, &question).unwrap();
        let mut size = [0; 2];
        stream.read_exact(&mut size).unwrap();
        let mut answer = vec![0; usize::from(u16::from_be_bytes(size))];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(answer[6..8], [0, 1]);
        assert_eq!(&answer[12..question.len()], &question[12..]);
    };
    // The first stream must still work after a query on the second.
    exchange(&mut v4, 1);
    exchange(&mut v6, 28);
    exchange(&mut v4, 1);
    assert_eq!(server.received("tcp.test").len(), 3);
}
