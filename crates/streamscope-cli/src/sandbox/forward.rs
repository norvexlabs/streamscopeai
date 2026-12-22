//! Forwarded ports (`ssai run --forward`, `sandbox.json`'s `forward`): while a
//! run lives, `127.0.0.1:<port>` on this
//! computer reaches `<port>` on the sandbox's own loopback. Same number on
//! both sides — a dev server's page names its own origin.
//!
//! The native sandboxes share the computer's loopback: nothing to forward.
//! The FreeBSD jail and the docker container have a loopback of their own;
//! there the host listens ([`HostForwards::start`]) and passes each
//! connection to a unix socket whose far end, inside the sandbox, connects to
//! the port. How the host reaches that socket is the tier's
//! ([`Connector`]): the socket lies in a folder the agent can write, so a
//! connector never trusts the path alone.
//!
//! Invariant: a forward lets the developer's browser in, never the agent
//! out — the far end connects only to the sandbox's own loopback port the
//! run was started with.

use std::collections::BTreeMap;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::sync::Arc;

use anyhow::{bail, Result};

/// Where a forwarded port was asked for: the banner names it, and it decides
/// what a port the host cannot listen on does to the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ForwardFrom {
    /// `--forward`: the developer asked for it now — a port that cannot be
    /// had refuses the run.
    Flag,
    /// The project's `sandbox.json` `forward`.
    Project,
}

impl ForwardFrom {
    fn label(self) -> &'static str {
        match self {
            Self::Flag => "--forward",
            Self::Project => "sandbox.json",
        }
    }
}

/// One forwarded port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forward {
    pub port: u16,
    pub from: ForwardFrom,
}

/// The most ports a run forwards: each is a listener pair on the host and a
/// thread in the sandbox, and a project's file must not be able to take the
/// computer's loopback ports wholesale.
pub const MAX_FORWARDS: usize = 32;

/// Refuse a run forwarding more than [`MAX_FORWARDS`] ports.
pub fn check_count(forwards: &[Forward]) -> Result<()> {
    if forwards.len() > MAX_FORWARDS {
        bail!(
            "{} ports to forward (from --forward and sandbox.json `forward`) — a run forwards at most {MAX_FORWARDS}",
            forwards.len()
        );
    }
    Ok(())
}

/// A port as a run takes it: 1–65535.
pub fn check_port(port: u16, what: &str) -> Result<u16> {
    if port == 0 {
        bail!("{what}: port 0 is not a port a server listens on — name the port it serves (1–65535)");
    }
    Ok(port)
}

/// The run's forwards: every source's ports, each once, sorted, keeping the
/// most direct source of a port named twice (`--forward` before the project).
pub fn merge(sources: impl IntoIterator<Item = (ForwardFrom, Vec<u16>)>) -> Vec<Forward> {
    let mut by_port: BTreeMap<u16, ForwardFrom> = BTreeMap::new();
    for (from, ports) in sources {
        for port in ports {
            by_port.entry(port).and_modify(|f| *f = (*f).min(from)).or_insert(from);
        }
    }
    by_port.into_iter().map(|(port, from)| Forward { port, from }).collect()
}

/// `5173 (--forward), 8000 (sandbox.json)`.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn describe(forwards: &[Forward]) -> String {
    forwards.iter().map(|f| format!("{} ({})", f.port, f.from.label())).collect::<Vec<_>>().join(", ")
}

/// `http://127.0.0.1:5173 (--forward), http://127.0.0.1:8000 (sandbox.json)`:
/// what the developer opens.
fn urls(forwards: &[Forward]) -> String {
    forwards.iter().map(|f| format!("http://127.0.0.1:{} ({})", f.port, f.from.label())).collect::<Vec<_>>().join(", ")
}

/// Refuse a forward of a port the sandbox's own plumbing listens on inside
/// (`reserved`: the port and what holds it): the host's loopback would reach
/// that plumbing — the relay to the egress guard among it — instead of a
/// server of the project's. `sandbox` names the sandbox in the message.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn refuse_reserved(forwards: &[Forward], reserved: &[(u16, &str)], sandbox: &str) -> Result<()> {
    for f in forwards {
        if let Some((_, what)) = reserved.iter().find(|(p, _)| *p == f.port) {
            bail!(
                "port {} cannot be forwarded from {sandbox}: the sandbox itself listens there ({what}) — serve on another port",
                describe(std::slice::from_ref(f)),
            );
        }
    }
    Ok(())
}

/// The line a sandbox sharing this computer's loopback prints for its
/// forwards: there is nothing to do.
pub fn shared_loopback_note(forwards: &[Forward]) {
    if forwards.is_empty() {
        return;
    }
    crate::ui::note(
        "",
        format_args!(
            "nothing to forward: the sandbox uses this computer's own loopback — open {}",
            urls(forwards)
        ),
    );
}

/// The banner line of a sandbox that forwards.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn forwarding_note(forwards: &[Forward]) {
    if forwards.is_empty() {
        return;
    }
    crate::ui::ssai(format_args!("forwarding {} — open them while the run lasts", urls(forwards)));
}

/// How the host reaches the sandbox's end of one forward: a connected unix
/// stream to the far end of `port`, or an error (the browser's connection is
/// then closed). Runs on a blocking thread.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub type Connector = Arc<dyn Fn(u16) -> std::io::Result<std::os::unix::net::UnixStream> + Send + Sync>;

/// The host's listeners of a run's forwards; dropping it closes them and
/// every connection they carry.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub struct HostForwards {
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl Drop for HostForwards {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl HostForwards {
    /// Listen on `127.0.0.1:<port>` and `[::1]:<port>` for every forward —
    /// before the sandbox starts, so a port that cannot be had is known
    /// first. A port `--forward` named refuses the run; one from a project
    /// file is a warning and the run goes on (two runs of one project share
    /// its file's ports, and the second must still start). `[::1]` is best
    /// effort: a host without IPv6 loopback, or with the port taken there
    /// alone, keeps the IPv4 listener.
    pub async fn start(forwards: &[Forward], connect: Connector) -> Result<Self> {
        let mut listeners = Vec::new();
        for f in forwards {
            let v4 = match listen_alone((std::net::Ipv4Addr::LOCALHOST, f.port).into()) {
                Ok(l) => l,
                Err(e) => {
                    let why = format!("cannot listen on 127.0.0.1:{} for port {} ({}): {e}", f.port, f.port, f.from.label());
                    match f.from {
                        ForwardFrom::Flag => bail!("{why} — free the port or forward another one"),
                        ForwardFrom::Project => {
                            crate::ui::warn("", format_args!("{why} — the sandbox's server on port {} will not be reachable from your browser in this run", f.port));
                            continue;
                        }
                    }
                }
            };
            listeners.push((f.port, v4));
            if let Ok(v6) = listen_alone((std::net::Ipv6Addr::LOCALHOST, f.port).into()) {
                listeners.push((f.port, v6));
            }
        }
        let tasks = listeners
            .into_iter()
            .map(|(port, listener)| {
                let connect = connect.clone();
                tokio::spawn(accept_loop(port, listener, connect))
            })
            .collect();
        Ok(Self { tasks })
    }
}

/// A listener on `addr`, with `SO_REUSEADDR` as `TcpListener::bind` sets it
/// (a port the last run's connections left in TIME_WAIT can be had again at
/// once). On Linux that never lets this loopback bind share a port a program
/// of the developer's holds on every address; on FreeBSD it would — the more
/// specific bind would quietly take that program's loopback traffic — so
/// there a port something already answers on counts as taken.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn listen_alone(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    #[cfg(target_os = "freebsd")]
    if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok() {
        return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "a program on this computer already answers there"));
    }
    let socket = match addr {
        std::net::SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
async fn accept_loop(port: u16, listener: tokio::net::TcpListener, connect: Connector) {
    // A connection's task is aborted with this one: `JoinSet` drops (and
    // aborts) what it holds.
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((mut tcp, _)) = accepted else {
                    // Out of descriptors, say: back off instead of spinning.
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                };
                let connect = connect.clone();
                conns.spawn(async move {
                    let Ok(Ok(unix)) = tokio::task::spawn_blocking(move || connect(port)).await else { return };
                    if unix.set_nonblocking(true).is_err() {
                        return;
                    }
                    let Ok(mut unix) = tokio::net::UnixStream::from_std(unix) else { return };
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                });
            }
            // Reap finished connections so the set does not grow.
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_each_port_once_sorted_with_its_most_direct_source() {
        let m = merge([(ForwardFrom::Project, vec![8000, 5173, 3000]), (ForwardFrom::Flag, vec![5173])]);
        assert_eq!(
            m,
            vec![
                Forward { port: 3000, from: ForwardFrom::Project },
                Forward { port: 5173, from: ForwardFrom::Flag },
                Forward { port: 8000, from: ForwardFrom::Project },
            ]
        );
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        assert_eq!(describe(&m), "3000 (sandbox.json), 5173 (--forward), 8000 (sandbox.json)");
        assert_eq!(
            urls(&m),
            "http://127.0.0.1:3000 (sandbox.json), http://127.0.0.1:5173 (--forward), http://127.0.0.1:8000 (sandbox.json)"
        );
        assert!(merge([]).is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn a_port_the_sandbox_holds_is_refused_by_name_and_its_neighbours_are_ports() {
        let fw = |port, from| Forward { port, from };
        let reserved = [(3128, "its relay to the egress guard")];
        let err = refuse_reserved(&[fw(8000, ForwardFrom::Flag), fw(3128, ForwardFrom::Project)], &reserved, "the FreeBSD sandbox")
            .unwrap_err()
            .to_string();
        assert!(err.contains("port 3128 (sandbox.json) cannot be forwarded from the FreeBSD sandbox"), "{err}");
        assert!(err.contains("its relay to the egress guard"), "{err}");
        assert!(refuse_reserved(&[fw(3127, ForwardFrom::Flag), fw(3129, ForwardFrom::Flag)], &reserved, "x").is_ok());
        assert!(refuse_reserved(&[], &reserved, "x").is_ok());
    }

    #[test]
    fn a_run_forwards_at_most_its_cap() {
        let ports = |n: u16| merge([(ForwardFrom::Project, (1..=n).collect())]);
        assert!(check_count(&ports(MAX_FORWARDS as u16)).is_ok());
        let err = check_count(&ports(MAX_FORWARDS as u16 + 1)).unwrap_err().to_string();
        assert!(err.contains("at most 32"), "{err}");
        assert!(check_count(&[]).is_ok());
    }

    #[test]
    fn port_zero_is_refused_and_the_range_ends_are_ports() {
        assert!(check_port(0, "--forward").is_err());
        assert_eq!(check_port(1, "--forward").unwrap(), 1);
        assert_eq!(check_port(65535, "--forward").unwrap(), 65535);
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[tokio::test]
    async fn the_host_listener_carries_both_ways_and_a_taken_port_refuses_only_a_flag() {
        use std::io::{Read, Write};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("ssai-forward-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("echo.sock");
        let _ = std::fs::remove_file(&sock);
        let echo = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for mut c in echo.incoming().flatten() {
                let mut buf = [0u8; 5];
                c.read_exact(&mut buf).unwrap();
                c.write_all(&buf).unwrap();
            }
        });
        let path = sock.clone();
        let connect: Connector = Arc::new(move |_| std::os::unix::net::UnixStream::connect(&path));
        // A free port is another test's to take until it is ours: try a few.
        let mut started = None;
        for _ in 0..10 {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            if let Ok(fw) = HostForwards::start(&[Forward { port, from: ForwardFrom::Flag }], connect.clone()).await {
                started = Some((port, fw));
                break;
            }
        }
        let (port, fw) = started.expect("one of ten free ports");
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        c.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello");

        // The port is now ours: a second run's flag refuses, its file warns.
        assert!(HostForwards::start(&[Forward { port, from: ForwardFrom::Flag }], connect.clone()).await.is_err());
        assert!(HostForwards::start(&[Forward { port, from: ForwardFrom::Project }], connect.clone()).await.is_ok());

        // A program holding the port on every address holds it here too.
        let wildcard = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let held = wildcard.local_addr().unwrap().port();
        assert!(
            HostForwards::start(&[Forward { port: held, from: ForwardFrom::Flag }], connect.clone()).await.is_err(),
            "a port taken on every address is taken on loopback"
        );

        // Dropped: the port is free again.
        drop(fw);
        tokio::task::yield_now().await;
        let mut freed = false;
        for _ in 0..50 {
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                freed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(freed, "the listener is closed with the run");
    }
}
