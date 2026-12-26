//! Read and write a standard handle that is a pipe.
//!
//! Such a pipe may be open for overlapped I/O (sshd's are) and is then shared,
//! as one file object, by every process the parent gave it to: two `ssai run`
//! started side by side, say. std reads it without an `OVERLAPPED` and waits on
//! the pipe itself, which the end of ANY process's read or write on it signals;
//! it finds its own read unfinished and aborts the process. Each transfer here
//! has an event of its own, which only its own end signals (`ReadFile`: the
//! structure must be "valid and unique").

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// Whether `handle` is a pipe: what [`read`] and [`write_all`] are for. A file
/// is not (a transfer with an `OVERLAPPED` takes its place in the file from it).
pub fn is_pipe(handle: HANDLE) -> bool {
    // SAFETY: plain call on a handle the caller holds.
    unsafe { GetFileType(handle) == FILE_TYPE_PIPE }
}

/// Read what the pipe holds, waiting for the first byte; 0 once every writer is
/// gone, or once `stop` is set.
pub fn read(handle: HANDLE, buf: &mut [u8], stop: &AtomicBool) -> io::Result<usize> {
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    // SAFETY: `buf` outlives the transfer, which `transfer` sees to its end.
    let done = transfer(handle, Some(stop), |o| unsafe { ReadFile(handle, buf.as_mut_ptr(), len, std::ptr::null_mut(), o) });
    match done {
        Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
        Err(_) if stop.load(Ordering::SeqCst) => Ok(0),
        done => done,
    }
}

/// Write all of `bytes`.
pub fn write_all(handle: HANDLE, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        // SAFETY: `bytes` outlives the transfer, which `transfer` sees to its end.
        let n = transfer(handle, None, |o| unsafe { WriteFile(handle, bytes.as_ptr(), len, std::ptr::null_mut(), o) })?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

/// Begin a transfer with `begin` and wait for its end, which `stop` hastens. It
/// never returns while the kernel may still use the buffer or the structure.
fn transfer(handle: HANDLE, stop: Option<&AtomicBool>, begin: impl FnOnce(*mut OVERLAPPED) -> windows_sys::core::BOOL) -> io::Result<usize> {
    struct Event(HANDLE);
    impl Drop for Event {
        fn drop(&mut self) {
            // SAFETY: the event made below, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
    // SAFETY: plain call: a manual-reset event, not signalled, of this process alone.
    let event = Event(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) });
    if event.0.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: an all-zero OVERLAPPED is a valid one.
    let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
    // The low bit keeps the end of the transfer off a completion port: a parent that
    // tied the pipe to its own would be handed an address of this process
    // (`GetQueuedCompletionStatus`). The kernel does not read it as part of the handle.
    o.hEvent = event.0.map_addr(|a| a | 1);
    let o: *mut OVERLAPPED = &mut o;
    if begin(o) == 0 {
        let e = io::Error::last_os_error();
        match e.raw_os_error().map(|c| c as u32) {
            Some(ERROR_IO_PENDING | ERROR_MORE_DATA) => {}
            _ => return Err(e),
        }
        // SAFETY: the event is open until the end of this function.
        while unsafe { WaitForSingleObject(event.0, 100) } == WAIT_TIMEOUT {
            if stop.is_some_and(|s| s.load(Ordering::SeqCst)) {
                // SAFETY: the transfer begun above; its end is awaited below.
                unsafe { CancelIoEx(handle, o) };
                break;
            }
        }
    }
    let mut n = 0u32;
    // SAFETY: the transfer begun above; waits until it has ended.
    if unsafe { GetOverlappedResult(handle, o, &mut n, 1) } == 0 {
        let e = io::Error::last_os_error();
        // A message longer than the buffer: its start is read, the rest is next.
        if e.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
            return Err(e);
        }
    }
    Ok(n as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::CreateNamedPipeW;

    /// A pipe open for overlapped I/O, as sshd gives its commands, and its other end.
    fn shared(tag: &str) -> (std::fs::File, std::fs::File) {
        let name = format!(r"\\.\pipe\ssai-std-pipe-{tag}-{}", std::process::id());
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: a NUL-terminated name; default security, byte mode.
        let h = unsafe { CreateNamedPipeW(wide.as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, std::ptr::null()) };
        assert_ne!(h, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
        // SAFETY: the pipe made above, closed with the file.
        let ours = unsafe { std::fs::File::from_raw_handle(h) };
        (ours, std::fs::OpenOptions::new().read(true).write(true).open(&name).unwrap())
    }

    /// Two readers of one pipe: the end of one's read leaves the other waiting,
    /// for bytes of its own.
    #[test]
    fn the_end_of_anothers_read_does_not_end_this_one() {
        let (ours, mut theirs) = shared("two");
        assert!(is_pipe(ours.as_raw_handle() as HANDLE));
        let ours = Arc::new(ours);
        let (tx, rx) = mpsc::channel();
        for _ in 0..2 {
            let (ours, tx) = (ours.clone(), tx.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 16];
                let n = read(ours.as_raw_handle() as HANDLE, &mut buf, &AtomicBool::new(false));
                tx.send(n.map(|n| buf[..n].to_vec())).unwrap();
            });
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "nothing was written yet");
        theirs.write_all(b"one").unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(), b"one");
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "the other read ended with it");
        theirs.write_all(b"two").unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(), b"two");
    }

    /// The parent's completion port, tied to the pipe it shares, hears of its own
    /// transfers and never of ours.
    #[test]
    fn a_parents_completion_port_is_told_nothing() {
        use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
        let (ours, mut theirs) = shared("port");
        let h = ours.as_raw_handle() as HANDLE;
        // SAFETY: a new port for the pipe, open until the end of the test process.
        let port = unsafe { CreateIoCompletionPort(h, std::ptr::null_mut(), 7, 0) };
        assert!(!port.is_null(), "{}", io::Error::last_os_error());
        let told = |ms: u32| {
            let (mut n, mut key, mut o) = (0u32, 0usize, std::ptr::null_mut());
            // SAFETY: out-pointers to locals; the structure's address is only compared.
            unsafe { GetQueuedCompletionStatus(port, &mut n, &mut key, &mut o, ms) };
            key == 7
        };
        theirs.write_all(b"in").unwrap();
        assert_eq!(read(h, &mut [0u8; 16], &AtomicBool::new(false)).unwrap(), 2);
        write_all(h, b"out").unwrap();
        assert!(!told(200), "the port was told of our transfer");

        // Control: a transfer without the bit is one the port hears of.
        // SAFETY: an all-zero OVERLAPPED is valid; it lives until the port has told of it.
        let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
        // SAFETY: a static buffer; the structure outlives the transfer, awaited here.
        unsafe { WriteFile(h, b"x".as_ptr(), 1, std::ptr::null_mut(), &mut o) };
        assert!(told(2000));
    }

    #[test]
    fn a_read_ends_when_stopped_and_when_the_writer_is_gone() {
        let (ours, theirs) = shared("end");
        let h = ours.as_raw_handle() as HANDLE;
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            let reading = s.spawn(|| read(ours.as_raw_handle() as HANDLE, &mut [0u8; 16], &stop).unwrap());
            std::thread::sleep(Duration::from_millis(200));
            assert!(!reading.is_finished());
            stop.store(true, Ordering::SeqCst);
            assert_eq!(reading.join().unwrap(), 0);
        });
        drop(theirs);
        assert_eq!(read(h, &mut [0u8; 16], &AtomicBool::new(false)).unwrap(), 0);
    }

    /// More than the pipe holds at once: a write waits for the reader.
    #[test]
    fn a_long_write_arrives_whole() {
        let (ours, mut theirs) = shared("long");
        let sent: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        let mut got = vec![0u8; sent.len()];
        std::thread::scope(|s| {
            s.spawn(|| write_all(ours.as_raw_handle() as HANDLE, &sent).unwrap());
            theirs.read_exact(&mut got).unwrap();
        });
        assert_eq!(got, sent);
    }
}
