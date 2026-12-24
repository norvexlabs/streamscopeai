//! What every `print!` and `println!` of the CLI writes through ([`crate`]'s
//! own macros, declared before its modules, stand in for the standard ones).
//!
//! A reader may close the pipe before the command has written everything
//! (`ssai status | head`). The standard macros panic there. Here the command
//! goes on to its end with its exit code, the rest of the text unread: a
//! `provision` or a `sync` stopped at that point would leave files half done.

use std::io::{ErrorKind, Write};
use std::sync::OnceLock;

/// The first failure to write to stdout that was not a closed reader (a full
/// disk behind `> file`): the text is lost, so the command did not succeed.
static LOST: OnceLock<std::io::Error> = OnceLock::new();

/// Write to `out`; an error only when text a reader still wants is lost.
fn write_to(out: &mut impl Write, text: std::fmt::Arguments<'_>) -> std::io::Result<()> {
    match out.write_fmt(text) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

pub fn stdout(text: std::fmt::Arguments<'_>) {
    if let Err(e) = write_to(&mut std::io::stdout().lock(), text) {
        let _ = LOST.set(e);
    }
}

/// A failure here has no place left to be told.
pub fn stderr(text: std::fmt::Arguments<'_>) {
    let _ = write_to(&mut std::io::stderr().lock(), text);
}

/// Send what stdout still holds, and answer why text was lost, if any was.
pub fn finish() -> Option<&'static std::io::Error> {
    if let Err(e) = std::io::stdout().flush()
        && e.kind() != ErrorKind::BrokenPipe
    {
        let _ = LOST.set(e);
    }
    LOST.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fails(ErrorKind);

    impl Write for Fails {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(self.0.into())
        }
    }

    #[test]
    fn a_reader_gone_is_no_failure_and_a_full_disk_is_one() {
        assert!(write_to(&mut Fails(ErrorKind::BrokenPipe), format_args!("x")).is_ok());
        assert_eq!(write_to(&mut Fails(ErrorKind::StorageFull), format_args!("x")).unwrap_err().kind(), ErrorKind::StorageFull);
    }
}
