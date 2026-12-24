//! The clock of a test that says how much work a function does.

/// The time this thread has spent on a CPU. A busy machine makes a thread wait,
/// and what it waits says nothing of its work: a wall clock counts the wait,
/// this one does not.
pub(crate) fn thread_cpu_time() -> std::time::Duration {
    let mut spent = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes the timespec it is given, which we own.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut spent) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    std::time::Duration::new(spent.tv_sec as u64, spent.tv_nsec as u32)
}
