//! Native-sandbox `connect()` address interposer (Linux, seccomp user-notification).
//!
//! Landlock's network access is port-only (it cannot match an address), so the
//! Landlock-net rule pins TCP-connect to the loopback guard *port* but leaves it
//! reachable on any host — a sandboxed process that learns the ephemeral guard
//! port (it is in its own `HTTPS_PROXY`) could open a raw socket to
//! `attacker:<guard_port>` and exfiltrate, bypassing the userspace guard.
//!
//! This closes that hole: a seccomp filter routes every `connect()` to a
//! user-notification listener held by the supervisor (the trampoline's parent
//! after the fork), which reads the target `sockaddr` and permits only
//! `127.0.0.1:<port>` / `[::1]:<port>` for the policy's connect ports (the
//! guard, a gateway on this computer, and the engine port of an engine-backed
//! client). Everything else
//! gets `EPERM` without the syscall running.
//!
//! **Best-effort, never a regression.** If the kernel can't provide a notify
//! listener (or the supervisor can't read the address), the connect degrades to
//! the still-active Landlock-net port pin — i.e. back to the pre-interposer
//! state, never worse, and the agent keeps working.
//!
//! **TOCTOU caveat.** An allowed `connect()` is resumed with
//! `SECCOMP_USER_NOTIF_FLAG_CONTINUE`, so the kernel re-reads the `sockaddr`
//! from the (potentially racing) target memory. Combined with the Landlock-net
//! port pin, the worst a deliberate race achieves is "any host on one of
//! those ports" — exactly the residual this interposer otherwise removes, so a race
//! never drops below the baseline guarantee.

//!
//! **A shell's start files.** `bash -l` reads `~/.profile` and its kin, which the
//! sandbox keeps to itself: they may hold secrets. Refused, bash writes an error
//! before the output of every command, and a model takes a command that worked for
//! one that failed. The same filter diverts the opens bash makes of a file it sources
//! (`O_RDONLY` and no other flag, which nearly nothing else uses), and the supervisor
//! answers that a start file the sandbox denies is not there. It opens nothing for
//! anyone: every other call is resumed, and the sandbox decides.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};

use libc::{c_int, c_long, c_void, pid_t};

// seccomp(2) mode + flag + return-action constants (not all exposed by `libc`).
const SECCOMP_SET_MODE_FILTER: c_long = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: c_long = 1 << 3;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

// classic-BPF opcodes for the tiny filter program.
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

// seccomp_data field offsets (arch-independent layout).
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;

/// The lower half of a call's argument `i`, where its `int` is.
const fn off_arg(i: u32) -> u32 {
    16 + 8 * i + if cfg!(target_endian = "big") { 4 } else { 0 }
}

/// Linux `SECCOMP_IOCTL_NOTIF_*` numbers, derived from the `_IOC` encoding so
/// they stay correct without hardcoding magic ints. `'!'` (0x21) is the seccomp
/// ioctl type; dir READ=2, WRITE=1; size is the payload struct's byte size.
const fn ioc(dir: u64, nr: u64, size: u64) -> u64 {
    (dir << 30) | (size << 16) | (0x21u64 << 8) | nr
}
const SECCOMP_IOCTL_NOTIF_RECV: u64 = ioc(3, 0, size_of::<SeccompNotif>() as u64);
const SECCOMP_IOCTL_NOTIF_SEND: u64 = ioc(3, 1, size_of::<SeccompNotifResp>() as u64);
const SECCOMP_IOCTL_NOTIF_ID_VALID: u64 = ioc(2, 2, size_of::<u64>() as u64);

// The ioctl payload structs MUST match the kernel ABI sizes the `_IOC` numbers
// above encode (80 / 24 / 8 bytes) — assert at compile time.
const _: () = assert!(size_of::<SeccompNotif>() == 80);
const _: () = assert!(size_of::<SeccompNotifResp>() == 24);

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// The kernel `AUDIT_ARCH_*` token for this build's architecture (the value the
/// seccomp filter compares `seccomp_data.arch` against).
const fn audit_arch() -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(0xC000_003E)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(0xC00000B7)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

/// The calls that open a file: `(number, its path argument, its flags argument)`.
const OPENS: &[(c_long, usize, usize)] = &[
    (libc::SYS_openat, 1, 2),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_open, 0, 1),
];

/// The kernel's `O_LARGEFILE`, which a libc may add to every open (musl) or to none
/// (glibc, where the constant is 0).
const O_LARGEFILE: u32 = if cfg!(target_arch = "aarch64") { 0o400_000 } else { 0o100_000 };

/// Build the filter: `connect`, and a plain open to read ([`OPENS`], its flags
/// `O_RDONLY` alone, [`O_LARGEFILE`] or not), on the native arch → `USER_NOTIF`; everything else (and any
/// other arch) → `ALLOW`. The denylist filter installed earlier handles the real
/// syscall denials.
///
/// INVARIANT: the supervisor runs under this filter too, so it makes no such open
/// itself: it would wait for its own answer. `std` opens with `O_CLOEXEC`.
fn program() -> Option<Vec<SockFilter>> {
    let arch = audit_arch()?;
    let nr_connect = libc::SYS_connect as u32;
    let stmt = |code: u16, k: u32| SockFilter { code, jt: 0, jf: 0, k };
    let jump = |k: u32, jt: u8, jf: u8| SockFilter { code: BPF_JMP_JEQ_K, jt, jf, k };
    let mut program = vec![
        stmt(BPF_LD_W_ABS, OFF_ARCH), // A = arch
        jump(arch, 1, 0),             // not the native one → ALLOW
        stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        stmt(BPF_LD_W_ABS, OFF_NR), // A = nr
        jump(nr_connect, 0, 1),     // connect → notify the supervisor
        stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF),
    ];
    for (nr, _, flags) in OPENS {
        program.extend([
            jump(*nr as u32, 0, 5), // another call: to the next test, A still nr
            stmt(BPF_LD_W_ABS, off_arg(*flags as u32)),
            jump(libc::O_RDONLY as u32, 1, 0),
            jump(libc::O_RDONLY as u32 | O_LARGEFILE, 0, 1),
            stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF),
            stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        ]);
    }
    program.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    Some(program)
}

/// Install that filter on THIS process (and, by inheritance,
/// every descendant) and return the notification listener fd. `None` if the
/// kernel won't provide a listener — the caller then runs without the address
/// pin (Landlock-net still pins the port). Requires `no_new_privs`, already set.
pub fn try_install() -> Option<c_int> {
    let prog = program()?;
    let fprog = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
    // SAFETY: `fprog` (and the `prog` Vec it points into) outlive the call; the
    // kernel copies the program in. NEW_LISTENER returns the listener fd.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &fprog as *const SockFprog,
        )
    };
    if fd < 0 {
        None
    } else {
        Some(fd as c_int)
    }
}

/// The process the supervisor stands in front of, for [`forward_to_child`].
static SUPERVISED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// The run parent the supervisor was started by.
static RUN_PARENT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn forward_to_child(sig: c_int, info: *mut libc::siginfo_t, _: *mut c_void) {
    let child = SUPERVISED.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: the kernel hands a valid siginfo to an SA_SIGINFO handler;
    // si_pid, getppid and kill are async-signal-safe.
    unsafe {
        // What the run parent sends is passed on; a signal sent to the whole
        // process group (a terminal hangup) has reached the client already.
        // Once the run parent is gone, anyone's signal is passed on, so the
        // leftover supervisor still stops its client.
        let parent = RUN_PARENT.load(std::sync::atomic::Ordering::Relaxed);
        if child > 0 && ((*info).si_pid() == parent || libc::getppid() != parent) {
            libc::kill(child, sig);
        }
    }
}

/// Make the supervisor transparent to the run parent's signals: SIGTERM and
/// SIGHUP from it are passed on to `child`, so stopping the process the parent
/// launched stops the client, and the supervisor still finishes after it (a
/// learn pass writes its record). The same signals from anyone else neither
/// stop the supervisor nor are passed on while the run parent lives; SIGINT is
/// ignored (the terminal delivers Ctrl-C to the client itself).
fn forward_signals(child: pid_t) {
    SUPERVISED.store(child, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: getppid(2) has no failure mode.
    RUN_PARENT.store(unsafe { libc::getppid() }, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: installs async-signal-safe dispositions on this single-threaded
    // process; the handler only reads an atomic and calls getppid/kill.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        let handler: extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void) = forward_to_child;
        action.sa_sigaction = handler as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut());
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
}

/// Supervise the listener until the agent (`child`) exits, then exit with its
/// code. Permits only loopback connects to one of `ports`; denies the rest
/// with `EPERM`. `hidden`: the files it says are not there. Never returns.
pub fn supervise(notify_fd: c_int, ports: &[u16], hidden: &[PathBuf], child: pid_t) -> ! {
    forward_signals(child);
    loop {
        let mut pfd = libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 };
        // 200ms cadence: service connect notifications promptly while still
        // noticing the agent's exit (POLLHUP fires only once every filter
        // holder is gone, which can lag a lingering grandchild).
        let n = unsafe { libc::poll(&mut pfd, 1, 200) };
        if n > 0 && (pfd.revents & libc::POLLIN) != 0 {
            handle_one(notify_fd, ports, hidden);
        }

        let mut status = 0;
        let r = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if r == child {
            unsafe { libc::close(notify_fd) };
            std::process::exit(exit_code(status));
        }
    }
}

fn exit_code(status: c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

/// Receive one notification, decide, and answer it.
fn handle_one(fd: c_int, ports: &[u16], hidden: &[PathBuf]) {
    // SAFETY: zeroed `SeccompNotif` is a valid all-integer struct; the kernel
    // fills it on a successful RECV.
    let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV as _, &mut notif) };
    if r != 0 {
        // EINTR / ENOENT (target vanished before RECV) — the poll loop retries.
        return;
    }

    // What can't be inspected is resumed: Landlock still judges it (a connect by
    // its port alone), and the agent keeps working.
    let args = &notif.data.args;
    let refused = if notif.data.nr == libc::SYS_connect as i32 {
        let buf = read_sockaddr(notif.pid, args[1], args[2] as usize);
        buf.is_some_and(|buf| !is_loopback_allowed(&buf, ports)).then_some(libc::EPERM)
    } else {
        let path = OPENS.iter().find(|(nr, ..)| *nr == c_long::from(notif.data.nr)).map(|(_, path, _)| args[*path]);
        path.is_some_and(|at| is_one_of(notif.pid, at, hidden)).then_some(libc::ENOENT)
    };

    // Confirm the notification is still live before answering. If the target
    // died (and its pid was possibly reused) between RECV and the
    // /proc/<pid>/mem read, this fails → we skip SEND and the original connect
    // gets ENOENT from the kernel. It guards the *answer*, not the read itself,
    // so a stale read can't resume a connect on a wrong decision.
    let mut id = notif.id;
    if unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID as _, &mut id) } != 0 {
        return;
    }

    let resp = match refused {
        None => SeccompNotifResp { id: notif.id, val: 0, error: 0, flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE },
        Some(error) => SeccompNotifResp { id: notif.id, val: 0, error: -error, flags: 0 },
    };
    // Ignore the result: ENOENT just means the target already went away.
    unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND as _, &resp) };
}

/// Read the `connect` target `sockaddr` from the calling process's memory.
fn read_sockaddr(pid: u32, uaddr: u64, len: usize) -> Option<Vec<u8>> {
    if uaddr == 0 || len < 4 {
        return None;
    }
    // A sockaddr_in6 is 28 bytes — never read more (and never an absurd len).
    let want = len.min(28);
    let f = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut buf = vec![0u8; want];
    f.read_at(&mut buf, uaddr).ok()?;
    Some(buf)
}

/// Whether the path at `uaddr` in the process's memory is one of `files`, as it is
/// written: a shell names its start files from `$HOME`.
fn is_one_of(pid: u32, uaddr: u64, files: &[PathBuf]) -> bool {
    let Some(longest) = files.iter().map(|f| f.as_os_str().len()).max() else { return false };
    let Ok(memory) = std::fs::File::open(format!("/proc/{pid}/mem")) else { return false };
    // The path's end included; shorter where the memory ends first.
    let mut buf = vec![0u8; longest + 1];
    let Ok(read) = memory.read_at(&mut buf, uaddr) else { return false };
    let Some(end) = buf[..read].iter().position(|b| *b == 0) else { return false };
    files.iter().any(|f| f.as_os_str().as_bytes() == &buf[..end])
}

/// True only for `127.0.0.1:<port>` (IPv4) or `[::1]:<port>` (IPv6) with
/// `<port>` one of `ports`.
fn is_loopback_allowed(buf: &[u8], ports: &[u16]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]) as i32;
    let port = u16::from_be_bytes([buf[2], buf[3]]); // sockaddr port is network order
    if !ports.contains(&port) {
        return false;
    }
    match family {
        libc::AF_INET => buf.len() >= 8 && buf[4..8] == [127, 0, 0, 1],
        libc::AF_INET6 => {
            const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            buf.len() >= 24 && buf[8..24] == LOOPBACK6
        }
        _ => false,
    }
}

// ── Learn mode: divert connect() AND the calls that name a file ─────────────
//
// The learn pass observes what the client opens and changes. The filter routes
// the calls of `FILE_CALLS` (plus `connect`, unchanged) to the supervisor, which
// records the resolved path, and whether the call could change it, and resumes
// the call (CONTINUE — learn never blocks a file).
// The supervisor reads the child's memory with `process_vm_readv` and writes
// through a pre-opened fd, so it never issues an `openat` of its own (which
// would trap into its own listener and deadlock).

/// How a call of [`FILE_CALLS`] says whether it changes what it names.
#[derive(Clone, Copy)]
enum Access {
    /// By its open flags, in this argument.
    Flags(usize),
    /// By the open flags at the start of the `open_how` this argument points to.
    OpenHow(usize),
    /// It makes the file, or cuts it where there is one.
    Creat,
    /// It moves the first path to the second. `Some`: its rename flags, in this argument.
    Move(Option<usize>),
    /// It gives the first path a second name, the second path. The first counts as
    /// changed too: Landlock asks for its right to refer to another folder on both sides.
    Link,
    /// It makes an entry.
    Make,
    /// It removes an entry.
    Remove,
    /// It cuts a file.
    Cut,
}

/// The calls that open a file or change a folder's entries — what the enforcing
/// sandbox judges: `(number, (dirfd argument, path argument) pairs, access)`.
/// `None` for the dirfd: the path is relative to the working directory.
type FileCall = (c_long, &'static [(Option<usize>, usize)], Access);
const FILE_CALLS: &[FileCall] = &[
    (libc::SYS_openat, &[(Some(0), 1)], Access::Flags(2)),
    (libc::SYS_openat2, &[(Some(0), 1)], Access::OpenHow(2)),
    (libc::SYS_mkdirat, &[(Some(0), 1)], Access::Make),
    (libc::SYS_mknodat, &[(Some(0), 1)], Access::Make),
    (libc::SYS_unlinkat, &[(Some(0), 1)], Access::Remove),
    (libc::SYS_symlinkat, &[(Some(1), 2)], Access::Make),
    (libc::SYS_linkat, &[(Some(0), 1), (Some(2), 3)], Access::Link),
    (libc::SYS_renameat2, &[(Some(0), 1), (Some(2), 3)], Access::Move(Some(4))),
    (libc::SYS_renameat, &[(Some(0), 1), (Some(2), 3)], Access::Move(None)),
    (libc::SYS_truncate, &[(None, 0)], Access::Cut),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_open, &[(None, 0)], Access::Flags(1)),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_creat, &[(None, 0)], Access::Creat),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_mkdir, &[(None, 0)], Access::Make),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_mknod, &[(None, 0)], Access::Make),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_rmdir, &[(None, 0)], Access::Remove),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_unlink, &[(None, 0)], Access::Remove),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_symlink, &[(None, 1)], Access::Make),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_link, &[(None, 0), (None, 1)], Access::Link),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_rename, &[(None, 0), (None, 1)], Access::Move(None)),
];

/// Whether an open with `flags` can change the file or make it. `O_PATH` opens
/// nothing: the kernel ignores the other flags beside it (open(2)).
fn opens_to_write(flags: u64) -> bool {
    let has = |f: c_int| flags & f as u64 != 0;
    !has(libc::O_PATH) && (flags & libc::O_ACCMODE as u64 != libc::O_RDONLY as u64 || has(libc::O_CREAT) || has(libc::O_TRUNC))
}

/// Whether an open of `path` with `flags` changes something ([`changes`]).
fn open_changes(flags: u64, path: &Path) -> bool {
    let has = |f: c_int| flags & f as u64 == f as u64;
    if !opens_to_write(flags) {
        return false;
    }
    match path.metadata() {
        // A nameless file, made in this folder.
        Ok(found) if has(libc::O_TMPFILE) => found.is_dir(),
        // There already: `O_CREAT` makes nothing, and with `O_EXCL` fails.
        Ok(_) if has(libc::O_CREAT | libc::O_EXCL) => false,
        Ok(_) if flags & libc::O_ACCMODE as u64 == libc::O_RDONLY as u64 && !has(libc::O_TRUNC) => false,
        Ok(_) => can_be_written(path),
        // A symbolic link to nothing: the file is made where it points, unless `O_EXCL`.
        Err(_) => has(libc::O_CREAT) && (can_be_made(path) || (is_there(path) && !has(libc::O_EXCL))),
    }
}

/// Whether a call on `paths` changes them: whether the kernel gets as far as asking
/// the sandbox. It first refuses a call that cannot be done (an entry to make that is
/// there, one to move or remove that is not, two filesystems), in the enforcing sandbox
/// too, so such a call needs no right, and tools make them at every start. Asked with
/// `stat`, which the learn filter does not divert. `flags` are a rename's.
///
/// Two mounts of one filesystem pass for one: a link between them is then recorded.
fn changes(access: Access, flags: u64, paths: &[PathBuf]) -> bool {
    match (access, paths) {
        (Access::Creat, [path]) => open_changes((libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64, path),
        (Access::Make, [new]) => can_be_made(new),
        (Access::Remove, [old]) => is_there(old),
        (Access::Cut, [file]) => can_be_written(file),
        (Access::Link, [old, new]) => is_there(old) && can_be_made(new) && on_one_filesystem(old, new),
        (Access::Move(_), [old, new]) => {
            is_there(old) && on_one_filesystem(old, new) && (flags & u64::from(libc::RENAME_NOREPLACE) == 0 || !is_there(new))
        }
        _ => false,
    }
}

fn is_there(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

fn can_be_made(path: &Path) -> bool {
    !is_there(path) && path.parent().is_some_and(Path::is_dir)
}

/// Whether `path` is a file, or a link to one, that the file system lets this user
/// write: asked before the sandbox is, unlike the right to change a folder's entries.
fn can_be_written(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    // A socket or a folder is never opened to be written.
    let writable_kind = path.metadata().is_ok_and(|m| !m.is_dir() && !m.file_type().is_socket());
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: a NUL-terminated string that outlives the call.
    writable_kind && unsafe { libc::faccessat(libc::AT_FDCWD, name.as_ptr(), libc::W_OK, libc::AT_EACCESS) } == 0
}

/// Whether the folders of `a` and `b` are there and on one filesystem.
fn on_one_filesystem(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let device = |p: &Path| p.parent()?.metadata().ok().map(|m| m.dev());
    device(a).is_some_and(|d| device(b) == Some(d))
}

/// Build the learn filter: `connect` and [`FILE_CALLS`] on the native arch →
/// `USER_NOTIF`; everything else → `ALLOW`.
fn program_learn() -> Option<Vec<SockFilter>> {
    let arch = audit_arch()?;
    let stmt = |code: u16, k: u32| SockFilter { code, jt: 0, jf: 0, k };
    let jump = |k: u32, jt: u8, jf: u8| SockFilter { code: BPF_JMP_JEQ_K, jt, jf, k };
    let calls: Vec<u32> = std::iter::once(libc::SYS_connect).chain(FILE_CALLS.iter().map(|c| c.0)).map(|nr| nr as u32).collect();
    // A = arch; not the native one: past the load and every test, to ALLOW.
    let mut program = vec![
        stmt(BPF_LD_W_ABS, OFF_ARCH),
        jump(arch, 0, u8::try_from(calls.len() + 1).ok()?),
        stmt(BPF_LD_W_ABS, OFF_NR),
    ];
    // Each test, when it holds, skips the ones after it and the ALLOW.
    for (i, nr) in calls.iter().enumerate() {
        program.push(jump(*nr, u8::try_from(calls.len() - i).ok()?, 0));
    }
    program.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    program.push(stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF));
    Some(program)
}

/// Install the learn filter and return the notification listener fd, or `None`
/// if the kernel won't provide one (the pass then records nothing but still
/// runs the client under the Landlock-net egress pin).
pub fn try_install_learn() -> Option<c_int> {
    let prog = program_learn()?;
    let fprog = SockFprog { len: prog.len() as u16, filter: prog.as_ptr() };
    // SAFETY: `fprog` (and `prog`) outlive the call; the kernel copies the program.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &fprog as *const SockFprog,
        )
    };
    if fd < 0 { None } else { Some(fd as c_int) }
}

/// What a learn pass saw: each path, and whether a call could change it.
type Seen = BTreeMap<PathBuf, bool>;

/// Supervise the learn listener until the child exits: record every non-secret
/// `$HOME` path it opens or changes, deny non-gateway connects, then write the observed
/// paths to `record_fd` and exit with the child's code. Never returns.
pub fn supervise_learn(
    notify_fd: c_int,
    ports: &[u16],
    child: pid_t,
    record_fd: c_int,
    home: &Path,
    deny: &[PathBuf],
) -> ! {
    forward_signals(child);
    let mut seen = Seen::new();
    // The working directory of the client is read resolved, whatever `$HOME` says.
    let real_home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    loop {
        let mut pfd = libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 };
        let n = unsafe { libc::poll(&mut pfd, 1, 200) };
        if n > 0 && (pfd.revents & libc::POLLIN) != 0 {
            handle_one_learn(notify_fd, ports, (home, &real_home), deny, &mut seen);
        }

        let mut status = 0;
        let r = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if r == child {
            flush_seen(record_fd, &seen);
            unsafe { libc::close(notify_fd) };
            std::process::exit(exit_code(status));
        }
    }
}

/// The record's first character on a line whose path was opened to be changed,
/// and on one whose path was only read. The path follows.
const WROTE: char = 'w';
const READ: char = 'r';

/// A line of the record: the path, and whether it was opened to be changed.
/// `None` for a line that is not one.
pub fn observed(line: &str) -> Option<(&Path, bool)> {
    let mark = line.chars().next().filter(|c| [WROTE, READ].contains(c))?;
    Some((Path::new(&line[1..]), mark == WROTE))
}

/// Write the recorded path set to the pre-opened record fd ([`observed`]).
fn flush_seen(fd: c_int, seen: &Seen) {
    if fd < 0 {
        return;
    }
    let mut out = String::new();
    for (p, wrote) in seen {
        // A line is one path: one holding a line break could pass for two.
        if p.as_os_str().as_bytes().contains(&b'\n') {
            continue;
        }
        out.push(if *wrote { WROTE } else { READ });
        out.push_str(&p.to_string_lossy());
        out.push('\n');
    }
    // SAFETY: the fd was opened for this record and is this function's to close.
    let mut file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let _ = std::io::Write::write_all(&mut file, out.as_bytes());
}

/// Receive one learn notification: record the paths of a file call, gate `connect`
/// to the loopback guard, and resume everything else.
fn handle_one_learn(
    fd: c_int,
    ports: &[u16],
    (home, real_home): (&Path, &Path),
    deny: &[PathBuf],
    seen: &mut Seen,
) {
    // SAFETY: zeroed `SeccompNotif` is a valid all-integer struct the kernel fills.
    let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV as _, &mut notif) } != 0 {
        return;
    }

    let nr = notif.data.nr as i64;
    let mut deny_connect = false;
    if nr == libc::SYS_connect {
        // Address pin (same as the enforcing path) — but read via process_vm_readv,
        // since the supervisor must not open /proc/<pid>/mem in learn mode.
        let permitted = match read_bytes_vm(notif.pid, notif.data.args[1], notif.data.args[2] as usize) {
            Some(buf) => is_loopback_allowed(&buf, ports),
            None => true, // can't inspect → fall back to allow (Landlock-net still pins the port)
        };
        deny_connect = !permitted;
    } else if let Some((_, paths, access)) = FILE_CALLS.iter().find(|c| c.0 == nr) {
        let args = &notif.data.args;
        let named: Option<Vec<PathBuf>> = paths
            .iter()
            .map(|(dirfd, path)| {
                // The kernel takes a dirfd as an int: the upper half means nothing.
                let dirfd = dirfd.map_or(libc::AT_FDCWD, |i| args[i] as c_int);
                resolve_at(notif.pid, i64::from(dirfd), &read_cstr_vm(notif.pid, args[*path])?)
            })
            .collect();
        // A path that cannot be read fails the call itself.
        let named = named.unwrap_or_default();
        // An open that changes nothing is a read; any other call is then no use at all.
        let wrote = match *access {
            Access::Flags(i) => Some(named.first().is_some_and(|p| open_changes(args[i], p))),
            // Not readable: the call itself fails on it too.
            Access::OpenHow(i) => Some(
                read_bytes_vm(notif.pid, args[i], 8)
                    .and_then(|b| b.try_into().ok())
                    .is_some_and(|b| named.first().is_some_and(|p| open_changes(u64::from_ne_bytes(b), p))),
            ),
            Access::Move(Some(i)) => changes(*access, args[i], &named).then_some(true),
            _ => changes(*access, 0, &named).then_some(true),
        };
        // Record each path that is a non-secret one under $HOME.
        if let Some(wrote) = wrote {
            for path in named {
                let path = path.strip_prefix(real_home).map(|rest| home.join(rest)).unwrap_or(path);
                if path.starts_with(home) && !path_under_secret(&path, deny) {
                    *seen.entry(path).or_default() |= wrote;
                }
            }
        }
    }

    // Confirm the notification is still live before answering (target may have died).
    let mut id = notif.id;
    if unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID as _, &mut id) } != 0 {
        return;
    }
    let resp = if deny_connect {
        SeccompNotifResp { id: notif.id, val: 0, error: -libc::EPERM, flags: 0 }
    } else {
        // A file call, an allowed connect, anything else: resume the real syscall.
        SeccompNotifResp { id: notif.id, val: 0, error: 0, flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE }
    };
    unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND as _, &resp) };
}

/// True when `p` is at or under a `SECRET_DENY` prefix, by **string** prefix —
/// the entries are filename prefixes (`~/.ssh/id_` guards `id_rsa`), which the
/// component-wise `Path::starts_with` would miss. `state_dirs::dir_touches_secret`
/// additionally rejects a candidate that is an *ancestor* of a secret; this
/// front-line check just keeps direct secret-file opens out of the record file.
fn path_under_secret(p: &Path, deny: &[PathBuf]) -> bool {
    let p = p.to_string_lossy();
    deny.iter().any(|d| p.starts_with(&*d.to_string_lossy()))
}

/// Read `len` bytes from process `pid`'s address space at `addr` via
/// `process_vm_readv` (no `openat`, unlike `/proc/<pid>/mem`).
fn read_bytes_vm(pid: u32, addr: u64, len: usize) -> Option<Vec<u8>> {
    if addr == 0 || len == 0 {
        return None;
    }
    let want = len.min(28); // sockaddr_in6 is 28 bytes — never read more.
    let mut buf = vec![0u8; want];
    let local = libc::iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: want };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: want };
    // SAFETY: both iovecs describe valid, correctly-sized buffers; the kernel
    // copies at most `want` bytes and validates the remote range itself.
    let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

/// Read a NUL-terminated path string (up to `PATH_MAX`) from `pid`'s memory.
fn read_cstr_vm(pid: u32, addr: u64) -> Option<PathBuf> {
    if addr == 0 {
        return None;
    }
    let mut buf = vec![0u8; 4096];
    let local = libc::iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: buf.len() };
    // SAFETY: as read_bytes_vm; a short read near an unmapped page still yields the
    // NUL-terminated prefix, which is all we need.
    let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
    if n <= 0 {
        return None;
    }
    let read = &buf[..n as usize];
    let end = read.iter().position(|&b| b == 0).unwrap_or(read.len());
    if end == 0 {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(&read[..end])))
}

/// Resolve an `openat` `(dirfd, pathname)` pair to an absolute path (best effort).
/// Absolute pathnames pass through; a relative one is joined onto the directory
/// `dirfd` points at (`AT_FDCWD` → the child's cwd), read via `readlink` on
/// `/proc/<pid>/…` (a `readlinkat`, not an `openat`). Returns `None` when the base
/// can't be resolved — the path is simply not recorded.
fn resolve_at(pid: u32, dirfd: i64, path: &Path) -> Option<PathBuf> {
    if path.is_absolute() {
        return without_parents(path);
    }
    let base = if dirfd == libc::AT_FDCWD as i64 {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?
    } else {
        std::fs::read_link(format!("/proc/{pid}/fd/{dirfd}")).ok()?
    };
    without_parents(&base.join(path))
}

/// `path` with no `..` left in it: everything that reads the record compares paths
/// name by name, and would take `~/a/../b` for something in `~/a`. A symbolic link is
/// followed only where a `..` steps out of what it points to; the other names stay as
/// they were given, as what a link in the home stands for may be outside it. `None`
/// where a `..` steps out of something that is no folder, which fails the call too.
fn without_parents(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                if !out.is_dir() {
                    return None;
                }
                if out.is_symlink() {
                    // `realpath`, which reads links and opens nothing.
                    out = out.canonicalize().ok()?;
                }
                out.pop();
            }
            part => out.push(part),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa_in(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        v.extend_from_slice(&port.to_be_bytes());
        v.extend_from_slice(&ip);
        v
    }

    #[test]
    fn loopback_matches_only_localhost_and_an_allowed_port() {
        assert!(is_loopback_allowed(&sa_in([127, 0, 0, 1], 5000), &[5000]));
        // wrong host, right port — the residual this interposer closes.
        assert!(!is_loopback_allowed(&sa_in([10, 0, 0, 9], 5000), &[5000]));
        // right host, wrong port.
        assert!(!is_loopback_allowed(&sa_in([127, 0, 0, 1], 5001), &[5000]));
        // An engine-backed client: the guard and the engine port, nothing between.
        assert!(is_loopback_allowed(&sa_in([127, 0, 0, 1], 5000), &[5000, 6000]));
        assert!(is_loopback_allowed(&sa_in([127, 0, 0, 1], 6000), &[5000, 6000]));
        assert!(!is_loopback_allowed(&sa_in([127, 0, 0, 1], 5999), &[5000, 6000]));
        assert!(!is_loopback_allowed(&sa_in([10, 0, 0, 9], 6000), &[5000, 6000]));
        // No allowed port: nothing connects.
        assert!(!is_loopback_allowed(&sa_in([127, 0, 0, 1], 5000), &[]));
    }

    #[test]
    fn ipv6_loopback_matches() {
        let mut v = Vec::new();
        v.extend_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        v.extend_from_slice(&7000u16.to_be_bytes());
        v.extend_from_slice(&0u32.to_ne_bytes()); // flowinfo
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // ::1
        assert!(is_loopback_allowed(&v, &[7000]));
        v[23] = 2; // ::2
        assert!(!is_loopback_allowed(&v, &[7000]));
    }

    #[test]
    fn an_open_changes_a_file_unless_it_only_reads() {
        for flags in [libc::O_WRONLY, libc::O_RDWR, libc::O_RDONLY | libc::O_CREAT, libc::O_RDONLY | libc::O_TRUNC, libc::O_WRONLY | libc::O_APPEND, libc::O_RDWR | libc::O_TMPFILE] {
            assert!(opens_to_write(flags as u64), "{flags:#o}");
        }
        for flags in [libc::O_RDONLY, libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY, libc::O_PATH, libc::O_PATH | libc::O_RDWR | libc::O_CREAT] {
            assert!(!opens_to_write(flags as u64), "{flags:#o}");
        }
    }

    #[test]
    fn a_call_changes_something_only_where_the_kernel_would_ask_the_sandbox() {
        let dir = std::env::temp_dir().join(format!("ssai-learn-changes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (there, gone, lost) = (dir.join("there"), dir.join("gone"), dir.join("no-folder/x"));
        std::fs::write(&there, "x").unwrap();
        let one = |a, p: &Path| changes(a, 0, &[p.to_path_buf()]);
        let two = |a, flags: u32, p: &Path, q: &Path| changes(a, flags.into(), &[p.to_path_buf(), q.to_path_buf()]);
        assert!(one(Access::Make, &gone) && !one(Access::Make, &there) && !one(Access::Make, &lost));
        assert!(one(Access::Remove, &there) && !one(Access::Remove, &gone));
        assert!(one(Access::Creat, &gone) && one(Access::Creat, &there) && !one(Access::Creat, &lost));
        assert!(two(Access::Link, 0, &there, &gone));
        assert!(!two(Access::Link, 0, &gone, &gone) && !two(Access::Link, 0, &there, &there) && !two(Access::Link, 0, &there, &lost));
        let other = Path::new("/proc/self/x");
        assert!(!two(Access::Link, 0, &there, other), "another filesystem");
        let mv = Access::Move(Some(4));
        assert!(two(mv, 0, &there, &gone) && two(mv, 0, &there, &there) && !two(mv, 0, &gone, &there) && !two(mv, 0, &there, other));
        assert!(two(mv, libc::RENAME_NOREPLACE, &there, &gone) && !two(mv, libc::RENAME_NOREPLACE, &there, &there));
        // Paths that could not be read, or the wrong number of them: the call fails.
        assert!(!changes(Access::Remove, 0, &[]) && !changes(Access::Link, 0, std::slice::from_ref(&there)));

        let open = |flags: c_int, p: &Path| open_changes(flags as u64, p);
        assert!(open(libc::O_WRONLY, &there) && !open(libc::O_WRONLY, &gone) && !open(libc::O_RDONLY, &there));
        assert!(open(libc::O_WRONLY | libc::O_CREAT, &gone) && open(libc::O_WRONLY | libc::O_CREAT, &there));
        let exclusive = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        assert!(open(exclusive, &gone) && !open(exclusive, &there) && !open(exclusive, &lost));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_path_is_recorded_without_its_parent_steps() {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("ssai-learn-dots-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("far/in/sub")).unwrap();
        std::os::unix::fs::symlink(dir.join("far/in"), dir.join("near")).unwrap();
        let clean = |p: &str| without_parents(&dir.join(p));
        assert_eq!(clean("far/../new/x"), Some(dir.join("new/x")));
        // Through a symbolic link, `..` is the folder of what it points to.
        assert_eq!(clean("near/../x"), Some(dir.join("far/x")));
        // Below one, and out of a real folder, the names stay: `near` may lead out of the home.
        assert_eq!(clean("near/sub/../x"), Some(dir.join("near/x")));
        // Nothing to resolve: the names stay as they were given.
        assert_eq!(clean("near/x"), Some(dir.join("near/x")));
        assert_eq!(clean("missing/../x"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_record_line_is_a_path_and_how_it_was_opened() {
        assert_eq!(observed("w/home/u/.x y"), Some((Path::new("/home/u/.x y"), true)));
        assert_eq!(observed("r/home/u/.x"), Some((Path::new("/home/u/.x"), false)));
        for other in ["", "/home/u/.x", "é/x"] {
            assert_eq!(observed(other), None, "{other}");
        }
    }

    /// Run the learn filter as the kernel does: every call it must see is
    /// diverted, and no other, whatever the length of the list.
    #[test]
    fn the_learn_filter_diverts_its_calls_and_no_other() {
        let (Some(program), Some(arch)) = (program_learn(), audit_arch()) else { return };
        let run = |arch: u32, nr: u32| {
            let (mut at, mut a) = (0usize, 0u32);
            loop {
                let i = program[at];
                at += 1;
                match i.code {
                    BPF_LD_W_ABS => a = if i.k == OFF_ARCH { arch } else { nr },
                    BPF_JMP_JEQ_K => at += usize::from(if a == i.k { i.jt } else { i.jf }),
                    _ => return i.k,
                }
            }
        };
        let diverted: Vec<c_long> = std::iter::once(libc::SYS_connect).chain(FILE_CALLS.iter().map(|c| c.0)).collect();
        for nr in 0..600 {
            let want = if diverted.contains(&c_long::from(nr)) { SECCOMP_RET_USER_NOTIF } else { SECCOMP_RET_ALLOW };
            assert_eq!(run(arch, nr as u32), want, "call {nr}");
            assert_eq!(run(arch ^ 1, nr as u32), SECCOMP_RET_ALLOW, "call {nr} of another architecture");
        }
    }

    #[test]
    fn program_builds_for_supported_arch() {
        assert_eq!(program().is_some(), audit_arch().is_some());
    }

    /// Run a filter as the kernel does, on a call and its arguments.
    fn verdict(program: &[SockFilter], arch: u32, nr: c_long, args: [u64; 6]) -> u32 {
        let (mut at, mut a) = (0usize, 0u32);
        loop {
            let i = program[at];
            at += 1;
            match i.code {
                BPF_LD_W_ABS => {
                    a = match i.k {
                        OFF_ARCH => arch,
                        OFF_NR => nr as u32,
                        arg => args[(arg as usize - 16) / 8] as u32,
                    }
                }
                BPF_JMP_JEQ_K => at += usize::from(if a == i.k { i.jt } else { i.jf }),
                _ => return i.k,
            }
        }
    }

    #[test]
    fn the_filter_diverts_connect_and_plain_opens_to_read_and_no_other_call() {
        let (Some(program), Some(arch)) = (program(), audit_arch()) else { return };
        for nr in 0..600 {
            let nr = c_long::from(nr);
            let flags = OPENS.iter().find(|(open, ..)| *open == nr).map(|(.., flags)| *flags);
            for given in [libc::O_RDONLY, O_LARGEFILE as i32, O_LARGEFILE as i32 | libc::O_CLOEXEC, libc::O_CLOEXEC, libc::O_WRONLY, libc::O_RDONLY | libc::O_DIRECTORY] {
                // Every other argument is another number: only the flags are read.
                let mut args = [7u64; 6];
                if let Some(flags) = flags {
                    args[flags] = given as u64;
                }
                let diverted = nr == libc::SYS_connect || (flags.is_some() && [libc::O_RDONLY, O_LARGEFILE as i32].contains(&given));
                let want = if diverted { SECCOMP_RET_USER_NOTIF } else { SECCOMP_RET_ALLOW };
                assert_eq!(verdict(&program, arch, nr, args), want, "call {nr}, flags {given:#o}");
                assert_eq!(verdict(&program, arch ^ 1, nr, args), SECCOMP_RET_ALLOW, "call {nr} of another architecture");
            }
        }
    }

    #[test]
    fn a_path_in_a_process_is_matched_whole() {
        let me = std::process::id();
        let hidden = ["/home/u/.profile", "/home/u/.bash_profile"].map(PathBuf::from);
        let is = |path: &std::ffi::CStr| is_one_of(me, path.as_ptr() as u64, &hidden);
        assert!(is(c"/home/u/.profile") && is(c"/home/u/.bash_profile"));
        assert!(!is(c"/home/u/.profile2") && !is(c"/home/u/.profil") && !is(c"/home/u/.bash_profile.old") && !is(c""));
        assert!(!is_one_of(me, 0, &hidden) && !is_one_of(me, c"x".as_ptr() as u64, &[]));
    }
}
