//! A TCP listener on a sandbox's loopback that passes every connection to
//! the egress guard's unix socket: inside a docker-tier container (its init
//! runs it) and inside a FreeBSD jail (`ssai __jail-relay`), the client's
//! only way out. Also the reverse, in the docker sandbox: a unix socket the
//! host reaches passed to a forwarded port on the container's own loopback.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;

use anyhow::{Context, Result};

/// Listen on `<addr>:<port>` and pass every connection to the guard's
/// socket, one thread pair per connection. It lives in init, so it lives as
/// long as the container.
pub fn relay(addr: std::net::Ipv4Addr, port: u16, socket: String) -> Result<()> {
    let listener = TcpListener::bind((addr, port)).with_context(|| format!("listen on {addr}:{port}"))?;
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            // A failed accept (out of fds, say) backs off instead of
            // spinning PID 1; a connection ending frees what it held.
            let Ok(conn) = conn else {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            };
            let socket = socket.clone();
            // Out of threads (the pids limit): this connection is dropped,
            // the relay lives on.
            let _ = std::thread::Builder::new().spawn(move || {
                if let Ok(up) = UnixStream::connect(&socket) {
                    pipe(conn, up);
                }
            });
        }
    });
    Ok(())
}

/// Copy both ways. The client closing its side passes on to the guard; the
/// guard closing ends the connection both ways, so an idle client that never
/// closes does not hold the upload thread.
pub fn pipe(tcp: TcpStream, unix: UnixStream) {
    let (Ok(mut tcp_r), Ok(mut unix_r)) = (tcp.try_clone(), unix.try_clone()) else { return };
    let (mut tcp_w, mut unix_w) = (tcp, unix);
    let Ok(up) = std::thread::Builder::new().spawn(move || {
        let _ = copy(&mut tcp_r, &mut unix_w);
        let _ = unix_w.shutdown(std::net::Shutdown::Write);
    }) else {
        return;
    };
    let _ = copy(&mut unix_r, &mut tcp_w);
    let _ = tcp_w.shutdown(std::net::Shutdown::Both);
    let _ = up.join();
}

/// Copy both ways between a server on the sandbox's loopback (`server`)
/// and the host's client (`client`): the reverse of [`pipe`]. The client
/// closing its side passes on to the server as a half-close, and the
/// server's reply still comes back; the server closing ends the connection
/// both ways, so a client that never closes does not hold the thread.
pub fn pipe_to_server(server: TcpStream, client: UnixStream) {
    let (Ok(mut server_r), Ok(mut client_r)) = (server.try_clone(), client.try_clone()) else { return };
    let (mut server_w, mut client_w) = (server, client);
    let Ok(up) = std::thread::Builder::new().spawn(move || {
        let _ = copy(&mut client_r, &mut server_w);
        let _ = server_w.shutdown(std::net::Shutdown::Write);
    }) else {
        return;
    };
    let _ = copy(&mut server_r, &mut client_w);
    let _ = client_w.shutdown(std::net::Shutdown::Both);
    let _ = up.join();
}

fn copy(from: &mut impl Read, to: &mut impl Write) -> std::io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n])?;
    }
}


/// Listen on the unix socket `path` and pass every connection to
/// `127.0.0.1:<port>`, else `[::1]:<port>` (a server bound to `localhost`
/// may hold the IPv6 loopback only). A connection while nothing listens
/// there is closed at once. Invariant: it connects only to the sandbox's own
/// loopback port it was started with. The docker sandbox's (Linux); the
/// FreeBSD jail is reached without a socket file (`freebsd::link`).
#[cfg(target_os = "linux")]
pub fn reverse(path: &std::path::Path, port: u16) -> Result<()> {
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path).with_context(|| format!("listen on {}", path.display()))?;
    // Out of threads (the pids limit): an error, never a panic of init.
    std::thread::Builder::new().spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            };
            let _ = std::thread::Builder::new().spawn(move || {
                let tcp = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                    .or_else(|_| TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)));
                if let Ok(tcp) = tcp {
                    pipe_to_server(tcp, conn);
                }
            });
        }
    })
    .with_context(|| format!("start the relay of port {port}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_carries_both_ways_to_the_socket() {
        let dir = std::env::temp_dir().join(format!("ssai-relay-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("g.sock");
        let echo = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for mut c in echo.incoming().flatten() {
                let mut buf = [0u8; 5];
                c.read_exact(&mut buf).unwrap();
                c.write_all(&buf).unwrap();
            }
        });
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        relay(std::net::Ipv4Addr::LOCALHOST, port, sock.to_string_lossy().into_owned()).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(b"hello").unwrap();
        let mut back = [0u8; 5];
        c.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello");
        let _ = std::fs::remove_dir_all(&dir);
    }


    /// A server on `[::1]` only (Node's `localhost`) is reached; the same
    /// socket reaches one on `127.0.0.1` (the positive control of the first
    /// try), and with nothing listening the connection is closed at once.
    #[cfg(target_os = "linux")]
    #[test]
    fn reverse_reaches_a_server_on_either_loopback() {
        let dir = std::env::temp_dir().join(format!("ssai-reverse-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let echo = |listener: TcpListener| {
            std::thread::spawn(move || {
                for mut c in listener.incoming().flatten() {
                    let mut buf = [0u8; 5];
                    if c.read_exact(&mut buf).is_ok() {
                        let _ = c.write_all(&buf);
                    }
                }
            });
        };
        let ask = |sock: &std::path::Path| -> Option<[u8; 5]> {
            let mut c = UnixStream::connect(sock).ok()?;
            c.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;
            c.write_all(b"hello").ok()?;
            let mut back = [0u8; 5];
            c.read_exact(&mut back).ok()?;
            Some(back)
        };

        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let v4_port = v4.local_addr().unwrap().port();
        echo(v4);
        let sock4 = dir.join("f4.sock");
        reverse(&sock4, v4_port).unwrap();
        assert_eq!(ask(&sock4), Some(*b"hello"), "a server on 127.0.0.1");

        let Ok(v6) = TcpListener::bind("[::1]:0") else {
            eprintln!("no IPv6 loopback on this host: the fallback is not exercised");
            return;
        };
        let v6_port = v6.local_addr().unwrap().port();
        // The port is free on 127.0.0.1: only the fallback can reach the server.
        assert!(TcpStream::connect(("127.0.0.1", v6_port)).is_err());
        echo(v6);
        let sock6 = dir.join("f6.sock");
        reverse(&sock6, v6_port).unwrap();
        assert_eq!(ask(&sock6), Some(*b"hello"), "a server on ::1 only");

        let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let sock0 = dir.join("f0.sock");
        reverse(&sock0, free).unwrap();
        assert_eq!(ask(&sock0), None, "nothing listens: closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_guard_closing_ends_the_pipe_while_the_client_stays_open() {
        let (guard_end, relay_end) = UnixStream::pair().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            pipe(accepted, relay_end);
            let _ = done_tx.send(());
        });
        drop(guard_end);
        // The client never closes; the pipe returns anyway.
        assert!(done_rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(), "the pipe held on an open client");
        drop(client);
    }

    /// The reverse pipe: a host client that sends its request and closes its
    /// side (a half-close) still gets the server's whole reply; the server
    /// closing ends the pipe while the client stays open.
    #[test]
    fn a_half_closed_client_still_gets_the_servers_reply() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            let mut request = Vec::new();
            // Reads to the client's end of stream, then answers.
            c.read_to_end(&mut request).unwrap();
            c.write_all(b"reply to ").unwrap();
            c.write_all(&request).unwrap();
        });
        let (mut host, far) = UnixStream::pair().unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            pipe_to_server(tcp, far);
            let _ = done_tx.send(());
        });
        host.write_all(b"GET").unwrap();
        host.shutdown(std::net::Shutdown::Write).unwrap();
        let mut back = String::new();
        host.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        host.read_to_string(&mut back).unwrap();
        assert_eq!(back, "reply to GET");
        assert!(done_rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(), "the pipe outlived the server");
    }
}
