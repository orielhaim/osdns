//! Narrow test authority. Echo exactly one ordinary question, record it,
//! and give each endpoint distinguishable A and AAAA answers with TTL zero.
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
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
        let stop = Arc::clone(&stopped);
        let tcp_log = Arc::clone(&log);
        threads.push(thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = tcp.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                while !stop.load(Ordering::Acquire) {
                    let mut len = [0; 2];
                    if stream.read_exact(&mut len).is_err() {
                        break;
                    }
                    let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if query.len() > 4096 || stream.read_exact(&mut query).is_err() {
                        break;
                    }
                    let Some(reply) = respond(&query, true, answer, &tcp_log) else {
                        break;
                    };
                    if stream
                        .write_all(&(reply.len() as u16).to_be_bytes())
                        .is_err()
                        || stream.write_all(&reply).is_err()
                    {
                        break;
                    }
                }
            }
        }));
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
