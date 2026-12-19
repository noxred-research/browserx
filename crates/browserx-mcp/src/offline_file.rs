//! The one read-only file policy of the offline audit commands (`audit verify`, `audit summary`
//! and `audit-review`, including portable reports).
//!
//! A path lookup says nothing about a later `open`, and a named pipe without a writer stalls an
//! unattended job. The input is therefore opened once, without following a final symlink and
//! without blocking, and the descriptor itself is checked before anything is decoded. Callers
//! read from the returned handle and never reopen the path.
//!
//! This is the whole policy. It does not restrict symlinks in parent directories, establish who
//! wrote the file, or stop a writer that appends while the file is read. A hard link to a
//! regular file is a regular file. The crate builds for Unix only, so `O_NOFOLLOW` and
//! `O_NONBLOCK` are always available.

use nix::fcntl::OFlag;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// Opens `path` read-only and returns the handle when it is a regular file.
///
/// # Errors
/// When the final path component is a symlink (`ELOOP`), when the opened descriptor is a
/// directory, FIFO, socket or device (`InvalidInput`, "not a regular file"), or when the open
/// itself fails. Error text never contains file content.
pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let flags = OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(test)]
pub(crate) mod testing {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A FIFO with no writer, which blocks a plain read-only `open` forever.
    pub(crate) fn fifo(path: &Path) {
        nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU).unwrap();
    }

    /// Runs `work` on its own thread and fails the test when it has not finished in ten seconds,
    /// so a reader that blocks cannot hang CI.
    pub(crate) fn bounded<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(work());
        });
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("the reader blocked on its input")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::testing::{bounded, fifo};
    use super::*;
    use std::io::Read as _;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_regular_file_and_a_hard_link_to_it_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        std::fs::write(&path, b"abc").unwrap();
        let link = dir.path().join("hard");
        std::fs::hard_link(&path, &link).unwrap();
        for candidate in [&path, &link] {
            let mut text = String::new();
            open_regular(candidate)
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            assert_eq!(text, "abc");
        }
    }

    #[test]
    fn a_final_symlink_directory_and_fifo_are_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"abc").unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        let dangling = dir.path().join("dangling");
        symlink(dir.path().join("missing"), &dangling).unwrap();
        let pipe = dir.path().join("pipe");
        fifo(&pipe);
        let directory = dir.path().to_path_buf();
        let outcomes = bounded(move || {
            [link, dangling, directory, pipe].map(|path| open_regular(&path).unwrap_err())
        });
        assert_eq!(outcomes[0].raw_os_error(), Some(nix::libc::ELOOP));
        assert_eq!(outcomes[1].raw_os_error(), Some(nix::libc::ELOOP));
        for refused in &outcomes[2..] {
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(refused.to_string(), "not a regular file");
        }
    }

    #[test]
    fn a_missing_path_keeps_its_error_kind() {
        let dir = tempfile::tempdir().unwrap();
        let error = open_regular(&dir.path().join("missing")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}
