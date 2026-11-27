//! Overlay DNS server (`[dns]`): UDP and TCP listeners on `dns.listen` backed
//! by [`NodeDns`].
//!
//! Because the default listen address is the node's first overlay address
//! (available only after the TUN device is activated), the runtime starts the
//! server last. On reload, the shared resolver is swapped in place; sockets and
//! threads restart only if `[dns]` config changed or the previous bind failed.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown as SockShutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use clawbula_core::config::{DNS_PORT, DnsConfig};
use clawbula_core::dns::{Handled, Held, NodeDns, Transport};
use clawbula_core::node::Node;
use clawbula_core::time::Now;
use parking_lot::{Mutex, RwLock};
use tracing::{debug, error, info, warn};

use super::dnstap::{DnsTap, Sink};
use crate::linux::sys::Shutdown;

/// Maximum concurrent TCP connections; excess connections are closed immediately.
const MAX_TCP_CONNS: usize = 16;
/// Idle read/write timeout per TCP connection.
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle refresh cadence so duplicate-name ordering stays aligned with active tunnels.
const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
/// Poll interval for queries held waiting on a lookup.
const HOLD_POLL: Duration = Duration::from_millis(20);

/// Shared resolver handle swapped in place on config reload.
pub(crate) type Resolver = Arc<RwLock<Arc<NodeDns>>>;

pub(crate) struct DnsService {
    node: Mutex<Arc<Node>>,
    resolver: Resolver,
    state: Mutex<State>,
}

struct State {
    cfg: DnsConfig,
    server: Option<Server>,
    /// When set, queries arrive via the TUN device ([`DnsTap`]) and no sockets
    /// are opened.
    tap: Option<Arc<DnsTap>>,
}

impl DnsService {
    pub fn new(node: &Arc<Node>, cfg: &DnsConfig) -> DnsService {
        DnsService {
            node: Mutex::new(node.clone()),
            resolver: Arc::new(RwLock::new(Arc::new(NodeDns::new(node.clone(), cfg)))),
            state: Mutex::new(State {
                cfg: cfg.clone(),
                server: None,
                tap: None,
            }),
        }
    }

    /// Enables TUN-based DNS interception (see [`DnsTap`]), writing responses
    /// up to `mtu` bytes to `sink`.
    pub fn tap(&self, mtu: usize, sink: Sink) -> Arc<DnsTap> {
        let tap = DnsTap::start(self.resolver.clone(), mtu, sink);
        self.state.lock().tap = Some(tap.clone());
        tap
    }

    /// Starts, stops, or rebinds sockets to match the current config.
    pub fn apply(&self) {
        let mut st = self.state.lock();
        if st.tap.is_some() {
            return;
        }
        let want = st.cfg.enabled.then(|| self.listen_addr(&st.cfg)).flatten();
        if st.server.as_ref().map(|s| s.addr) == want {
            return;
        }
        if let Some(s) = st.server.take() {
            info!(addr = %s.addr, "dns server stopped");
            s.stop();
        }
        let Some(addr) = want else {
            if st.cfg.enabled {
                warn!("dns.enabled is set but there is no overlay address to listen on");
            }
            return;
        };
        match Server::start(addr, self.resolver.clone()) {
            Ok(s) => {
                let zone = self.resolver.read().zone().suffix.join(".");
                info!(addr = %addr, zone = %zone, "dns server listening");
                st.server = Some(s);
            }
            Err(e) => error!(addr = %addr, error = %e, "failed to start the dns server"),
        }
    }

    /// Swaps in the reloaded node and `[dns]` config, restarting sockets only
    /// if `[dns]` changed.
    pub fn replace(&self, node: &Arc<Node>, cfg: &DnsConfig) {
        *self.node.lock() = node.clone();
        *self.resolver.write() = Arc::new(NodeDns::new(node.clone(), cfg));
        {
            let mut st = self.state.lock();
            if st.cfg != *cfg {
                if let Some(s) = st.server.take() {
                    debug!(addr = %s.addr, "[dns] changed, restarting the dns server");
                    s.stop();
                }
                st.cfg = cfg.clone();
            }
        }
        self.apply();
    }

    pub fn stop(&self) {
        let mut st = self.state.lock();
        if let Some(t) = &st.tap {
            t.close();
        }
        if let Some(s) = st.server.take() {
            s.stop();
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.state.lock().server.as_ref().map(|s| s.addr)
    }

    fn listen_addr(&self, cfg: &DnsConfig) -> Option<SocketAddr> {
        cfg.listen.or_else(|| {
            let ip = *self.node.lock().vpn_addrs().first()?;
            Some(SocketAddr::new(ip, DNS_PORT))
        })
    }
}

struct Server {
    addr: SocketAddr,
    stop: Arc<Shutdown>,
    conns: Arc<Mutex<HashMap<u64, TcpStream>>>,
    threads: Vec<JoinHandle<()>>,
}

impl Server {
    fn start(addr: SocketAddr, dns: Resolver) -> io::Result<Server> {
        let udp = UdpSocket::bind(addr)?;
        udp.set_nonblocking(true)?;
        let tcp = TcpListener::bind(addr)?;
        tcp.set_nonblocking(true)?;
        let stop = Arc::new(Shutdown::new()?);
        let conns = Arc::new(Mutex::new(HashMap::new()));
        let mut s = Server {
            addr,
            stop: stop.clone(),
            conns: conns.clone(),
            threads: Vec::new(),
        };
        let (st, d) = (stop.clone(), dns.clone());
        s.threads.push(
            std::thread::Builder::new()
                .name("dns-udp".into())
                .spawn(move || udp_loop(udp, &st, &d))?,
        );
        s.threads.push(
            std::thread::Builder::new()
                .name("dns-tcp".into())
                .spawn(move || tcp_loop(tcp, &stop, &dns, &conns))?,
        );
        Ok(s)
    }

    fn stop(mut self) {
        self.stop.trigger();
        // Join acceptor thread before shutting down active connections so no
        // new connections can be added after the loop below.
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
        for c in self.conns.lock().values() {
            let _ = c.shutdown(SockShutdown::Both);
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.trigger();
    }
}

fn udp_loop(sock: UdpSocket, stop: &Shutdown, dns: &Resolver) {
    let mut buf = vec![0u8; 65535];
    let mut out = Vec::with_capacity(1500);
    let mut held: Vec<(Held, SocketAddr)> = Vec::new();
    let send = |out: &[u8], to: SocketAddr| {
        if let Err(e) = sock.send_to(out, to) {
            debug!(error = %e, client = %to, "failed to send a dns response");
        }
    };
    loop {
        let wait = if held.is_empty() {
            REFRESH_INTERVAL
        } else {
            HOLD_POLL
        };
        match stop.wait_timeout(sock.as_raw_fd(), libc::POLLIN, Some(wait)) {
            Err(_) => return,
            Ok(false) => dns.read().refresh(Now::system()),
            Ok(true) => loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        let d = dns.read().clone();
                        let now = Now::system();
                        match d.handle_query(now, src.ip(), &buf[..n], Transport::Udp, &mut out) {
                            Handled::Answered => send(&out, src),
                            Handled::Held(h) => held.push((h, src)),
                            Handled::Ignore => {}
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        debug!(error = %e, "dns udp receive failed");
                        break;
                    }
                }
            },
        }
        if !held.is_empty() {
            let d = dns.read().clone();
            let now = Now::system();
            held.retain(|(h, src)| {
                let done = d.settle(now, h, &mut out);
                if done {
                    send(&out, *src);
                }
                !done
            });
        }
    }
}

fn tcp_loop(
    listener: TcpListener,
    stop: &Shutdown,
    dns: &Resolver,
    conns: &Arc<Mutex<HashMap<u64, TcpStream>>>,
) {
    let next_id = AtomicU64::new(0);
    loop {
        if stop.wait(listener.as_raw_fd(), libc::POLLIN).is_err() {
            return;
        }
        loop {
            let (stream, peer) = match listener.accept() {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    // Back off briefly on transient accept errors (e.g. EMFILE).
                    debug!(error = %e, "dns tcp accept failed");
                    std::thread::sleep(Duration::from_millis(50));
                    break;
                }
            };
            if conns.lock().len() >= MAX_TCP_CONNS {
                debug!(client = %peer, "too many dns tcp connections, closing one");
                continue;
            }
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            let Ok(handle) = stream.try_clone() else {
                continue;
            };
            conns.lock().insert(id, handle);
            let (d, c) = (dns.clone(), conns.clone());
            let spawned = std::thread::Builder::new()
                .name("dns-tcp-conn".into())
                .spawn(move || {
                    if let Err(e) = serve_tcp(stream, &d) {
                        debug!(error = %e, client = %peer, "dns tcp connection ended");
                    }
                    c.lock().remove(&id);
                });
            if spawned.is_err() {
                conns.lock().remove(&id);
            }
        }
    }
}

/// Serves length-prefixed DNS messages (RFC 1035 4.2.2, RFC 7766) until EOF,
/// timeout, or an ignored query.
fn serve_tcp(mut s: TcpStream, dns: &Resolver) -> io::Result<()> {
    let client = s.peer_addr()?.ip();
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(TCP_TIMEOUT))?;
    s.set_write_timeout(Some(TCP_TIMEOUT))?;
    let mut msg = vec![0u8; 65535];
    let mut out = Vec::with_capacity(1500);
    loop {
        let mut len = [0u8; 2];
        match s.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let n = u16::from_be_bytes(len) as usize;
        s.read_exact(&mut msg[..n])?;
        let d = dns.read().clone();
        match d.handle_query(Now::system(), client, &msg[..n], Transport::Tcp, &mut out) {
            Handled::Answered => {}
            Handled::Held(h) => {
                while !dns.read().clone().settle(Now::system(), &h, &mut out) {
                    std::thread::sleep(HOLD_POLL);
                }
            }
            Handled::Ignore => return Ok(()),
        }
        let mut framed = Vec::with_capacity(2 + out.len());
        framed.extend_from_slice(&(out.len() as u16).to_be_bytes());
        framed.extend_from_slice(&out);
        s.write_all(&framed)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clawbula_core::cert::test_helpers::{new_test_ca, new_test_cert};
    use clawbula_core::config::Config;
    use clawbula_core::dns::HOLD;
    use clawbula_core::pki::PkiMaterial;
    use std::time::Instant;

    fn query(name: &str) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        m
    }

    fn outcome(r: &[u8]) -> (u8, u16) {
        assert_eq!(&r[..2], &[0x12, 0x34]);
        (r[3] & 0xF, u16::from_be_bytes([r[6], r[7]]))
    }

    fn tcp_ask(addr: SocketAddr, name: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        let q = query(name);
        s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&q).unwrap();
        s
    }

    fn tcp_read(s: &mut TcpStream) -> (u8, u16) {
        let mut len = [0u8; 2];
        s.read_exact(&mut len).unwrap();
        let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut r).unwrap();
        outcome(&r)
    }

    #[test]
    fn held_queries_are_answered_at_the_deadline() {
        let now = Now::system();
        let s = now.unix_secs();
        let ca = new_test_ca(s - 60, s + 3600, &[], &[], &[]);
        let host = new_test_cert(
            &ca,
            "me",
            s - 60,
            s + 3600,
            &["10.0.0.1/24".parse().unwrap()],
            &[],
            &[],
        );
        let material = PkiMaterial {
            cert_pem: host.cert.marshal_pem(),
            key_pem: host.private_key_pem.clone(),
            ca_pem: ca.cert.marshal_pem(),
            psk_files: Vec::new(),
        };
        let cfg = Config::from_toml_str(
            "[lighthouse]\nhosts = [\"10.0.0.100\"]\n\
             [static_host_map]\n\"10.0.0.100\" = [\"127.0.0.1:9\"]\n\
             [psk]\nkeys = [\"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=\"]\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let node = Arc::new(Node::new(&cfg, &material, now).unwrap());
        let resolver = Arc::new(RwLock::new(Arc::new(NodeDns::new(node, &cfg.dns))));
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let server = Server::start(addr, resolver).unwrap();

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 512];
        let t = Instant::now();
        udp.send_to(&query("nobody"), addr).unwrap();
        udp.send_to(&query("me"), addr).unwrap();
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(outcome(&buf[..n]), (0, 1), "its own name first");
        assert!(t.elapsed() < HOLD);
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(outcome(&buf[..n]), (3, 0), "NXDOMAIN at the deadline");
        assert!(t.elapsed() >= HOLD);

        let t = Instant::now();
        let mut held = tcp_ask(addr, "nobody.else");
        let mut other = tcp_ask(addr, "me");
        assert_eq!(tcp_read(&mut other), (0, 1), "not held up by the other");
        assert!(t.elapsed() < HOLD);
        assert_eq!(tcp_read(&mut held), (3, 0));
        assert!(t.elapsed() >= HOLD);
        server.stop();
    }
}
