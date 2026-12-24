//! How the host reaches a port on a run's jail loopback (a forwarded port,
//! the engine's readiness probe): through the jail relay's stdin, a unix
//! socket pair the host made. For each connection the host makes a fresh
//! socket pair, passes one end to the relay beside the port it wants
//! (`SCM_RIGHTS`), and keeps the other; the relay connects that end to
//! `127.0.0.1:<port>` in the jail (else `[::1]:<port>`).
//!
//! Why no socket file: every folder the jail shares with the host (the run's
//! scratch dir among them) is writable by the jailed agent, which runs as the
//! developer — it could put a symbolic link to any host socket of the
//! developer's (an ssh agent, a D-Bus bus) where the host would connect, and
//! the host's forward would become a door from the browser's side to it. A
//! connect by path follows that link; a check of the peer after the connect
//! is no better (`LOCAL_PEERCRED` names the pid that listened, which may be
//! gone and its number reused by a jailed process). A descriptor the host
//! made and handed over names no path: nothing in the jail can swap it.
//!
//! Invariants: the host only ever writes to the channel, never reads what
//! comes back on it (a descriptor the jail passes is never taken); the relay
//! connects only to the ports it was started with.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

/// The host's end of the channel to a run's relay: a `SOCK_SEQPACKET`
/// socket, so each request (two bytes, the port, and one descriptor) arrives
/// whole or not at all — a request the relay cannot take (out of
/// descriptors: the kernel drops what it passed) is lost alone, and the next
/// one is read from its start.
pub struct Link(Mutex<OwnedFd>);

impl Link {
    /// The channel: the host's end, and the end the relay gets as its stdin.
    pub fn pair() -> io::Result<(Self, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // Both ends close on exec: nothing the run starts inherits the host's
        // end, and the relay gets its own only as the stdin it is given.
        // SAFETY: socketpair into a two-element array we own.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both descriptors were just made and are owned here alone.
        let (host, relay) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // A relay that stopped reading must not hold a connection's thread
        // for ever.
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        // SAFETY: setsockopt with a `timeval` of the size given.
        let rc = unsafe {
            libc::setsockopt(
                host.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&raw const timeout).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((Self(Mutex::new(host)), relay))
    }

    /// A stream to `127.0.0.1:<port>` in the jail (else `[::1]`). The
    /// connection itself is the relay's: a port nothing listens on closes
    /// this stream at once.
    pub fn connect(&self, port: u16) -> io::Result<UnixStream> {
        let (ours, theirs) = UnixStream::pair()?;
        // One request at a time: connections are asked from several threads.
        let channel = self.0.lock().map_err(|_| io::Error::other("the jail relay's channel is poisoned"))?;
        send_request(&channel, port, theirs.as_raw_fd())?;
        Ok(ours)
    }
}

/// One request: the port, big-endian, and `pass` beside it.
fn send_request(channel: &OwnedFd, port: u16, pass: RawFd) -> io::Result<()> {
    let mut bytes = port.to_be_bytes();
    // u64-backed: the buffer is written as a `cmsghdr`, which needs its
    // alignment.
    // SAFETY: CMSG_SPACE is a size computation.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut control = vec![0u64; space.div_ceil(8)];
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    // SAFETY: a msghdr over our own buffers, one SCM_RIGHTS message holding
    // one descriptor we keep open until the call returns.
    let n = unsafe {
        let mut hdr: libc::msghdr = std::mem::zeroed();
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.as_mut_ptr().cast();
        hdr.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), pass);
        loop {
            let n = libc::sendmsg(channel.as_raw_fd(), &hdr, libc::MSG_NOSIGNAL);
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break n;
        }
    };
    match n {
        2 => Ok(()),
        n if n < 0 => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("the jail relay's channel took part of a request")),
    }
}

/// A request read whole: its port and its descriptor; `None` for one that
/// arrived without exactly one descriptor or not two bytes long (dropped,
/// what it carried closed).
type Request = Option<(u16, OwnedFd)>;

/// Read one request; `Ok(None)` when the host's end is closed.
fn recv_request(channel: &OwnedFd) -> io::Result<Option<Request>> {
    let mut bytes = [0u8; 2];
    let mut fds = Vec::new();
    // SAFETY: CMSG_SPACE is a size computation.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut control = vec![0u64; space.div_ceil(8)];
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    // SAFETY: a msghdr over our own buffers; every descriptor received is
    // taken into an OwnedFd at once, never read past the control buffer.
    let (n, flags) = unsafe {
        let mut hdr: libc::msghdr = std::mem::zeroed();
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = control.as_mut_ptr().cast();
        hdr.msg_controllen = space as _;
        let n = loop {
            let n = libc::recvmsg(channel.as_raw_fd(), &mut hdr, libc::MSG_CMSG_CLOEXEC);
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break n;
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let end = (control.as_ptr() as usize) + hdr.msg_controllen as usize;
        let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg) as *const RawFd;
                let claimed = ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize) / std::mem::size_of::<RawFd>();
                let fits = end.saturating_sub(data as usize) / std::mem::size_of::<RawFd>();
                for i in 0..claimed.min(fits) {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
        }
        (n, hdr.msg_flags)
    };
    if n == 0 {
        return Ok(None);
    }
    let whole = n == 2 && flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) == 0 && fds.len() == 1;
    Ok(Some(match whole {
        true => fds.pop().map(|fd| (u16::from_be_bytes(bytes), fd)),
        false => None,
    }))
}

/// The relay's side: take connections from the host on `channel` until it
/// closes, connecting each to `127.0.0.1:<port>` (else `[::1]`) when `port`
/// is one of `ports`, and dropping it otherwise. A request it cannot take is
/// dropped alone and the next one is served: one failure never ends the
/// forwards of the run. One thread per connection.
pub fn serve(channel: OwnedFd, ports: &[u16]) {
    loop {
        let (port, fd) = match recv_request(&channel) {
            Ok(Some(Some(request))) => request,
            Ok(Some(None)) => continue,
            // The host is gone.
            Ok(None) => return,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK | libc::ENOTCONN | libc::ECONNRESET)) => return,
            Err(e) => {
                eprintln!("ssai: the sandbox's relay could not take a connection: {e}");
                // Out of descriptors or memory, say: back off, then go on.
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
        };
        if !ports.contains(&port) {
            continue;
        }
        let conn = UnixStream::from(fd);
        // Out of threads (the jail's process limit): this connection is
        // dropped, the relay goes on.
        let _ = std::thread::Builder::new().spawn(move || {
            // A server bound to `localhost` may hold the IPv6 loopback alone.
            let tcp = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                .or_else(|_| std::net::TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)));
            if let Ok(tcp) = tcp {
                crate::sandbox::relay::pipe_to_server(tcp, conn);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn echo_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 5];
                    if c.read_exact(&mut buf).is_ok() {
                        let _ = c.write_all(&buf);
                    }
                });
            }
        });
        port
    }

    /// A connection asked for a port the relay was started with reaches the
    /// server on it, both ways, from several threads at once; one for any
    /// other port is closed without reaching it.
    #[test]
    fn the_relay_connects_only_the_ports_it_was_started_with() {
        let allowed = echo_server();
        let other = echo_server();
        let (link, relay_end) = Link::pair().unwrap();
        std::thread::spawn(move || serve(relay_end, &[allowed]));
        let link = std::sync::Arc::new(link);
        let threads: Vec<_> = (0..8u8)
            .map(|i| {
                let link = link.clone();
                std::thread::spawn(move || {
                    let mut s = link.connect(allowed).unwrap();
                    let msg = [b'a' + i; 5];
                    s.write_all(&msg).unwrap();
                    let mut back = [0u8; 5];
                    s.read_exact(&mut back).unwrap();
                    assert_eq!(back, msg);
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }

        let mut refused = link.connect(other).unwrap();
        refused.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let _ = refused.write_all(b"hello");
        let mut buf = [0u8; 5];
        // Closed by the relay: end of stream (or a reset), never the echo.
        assert!(!matches!(refused.read(&mut buf), Ok(n) if n > 0), "a port the relay was not started with was reached");
    }

    /// The host's end ends the relay's loop when it closes, and a host whose
    /// relay is gone gets an error, not a hang.
    #[test]
    fn either_end_closing_ends_the_other() {
        let (link, relay_end) = Link::pair().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            serve(relay_end, &[1]);
            let _ = done_tx.send(());
        });
        drop(link);
        assert!(done_rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(), "the relay outlived the host's channel");

        let (link, relay_end) = Link::pair().unwrap();
        drop(relay_end);
        // A program another test starts at this moment holds a copy of the closed
        // end until its exec closes it.
        let gone = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while link.connect(1).is_ok() {
            assert!(std::time::Instant::now() < gone, "the host's channel outlived the relay");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// A request the relay cannot take whole — no descriptor beside it, or
    /// cut short — is dropped alone: the next one is served.
    #[test]
    fn a_request_it_cannot_take_is_dropped_alone() {
        use std::os::fd::AsRawFd;
        let port = echo_server();
        let (link, relay_end) = Link::pair().unwrap();
        std::thread::spawn(move || serve(relay_end, &[port]));
        {
            let channel = link.0.lock().unwrap();
            for bad in [&port.to_be_bytes()[..], &[1u8][..]] {
                // SAFETY: send on a live socket, from a buffer we own.
                let n = unsafe { libc::send(channel.as_raw_fd(), bad.as_ptr().cast(), bad.len(), 0) };
                assert_eq!(n, bad.len() as isize);
            }
        }
        let mut s = link.connect(port).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        s.write_all(b"after").unwrap();
        let mut back = [0u8; 5];
        s.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"after");
    }
}
