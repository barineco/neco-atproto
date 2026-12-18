use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputEvent {
    Written,
    Interrupted,
}

pub struct InterruptibleOutput {
    #[cfg(unix)]
    descriptor: OwnedFd,
    #[cfg(unix)]
    saved_flags: Option<libc::c_int>,
}

impl InterruptibleOutput {
    pub fn stdout() -> io::Result<Self> {
        #[cfg(unix)]
        {
            Self::from_descriptor(unsafe { BorrowedFd::borrow_raw(libc::STDOUT_FILENO) })
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interruptible output requires a Unix descriptor",
            ))
        }
    }

    #[cfg(unix)]
    pub fn from_descriptor(descriptor: BorrowedFd<'_>) -> io::Result<Self> {
        let duplicate = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(duplicate) };
        let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe {
                libc::fcntl(
                    descriptor.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                )
            } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            descriptor,
            saved_flags: Some(flags),
        })
    }

    pub fn write_all(&mut self, bytes: &[u8], stopped: &AtomicBool) -> io::Result<OutputEvent> {
        #[cfg(unix)]
        {
            let fd = self.descriptor.as_raw_fd();
            let mut offset = 0;
            while offset < bytes.len() {
                if stopped.load(Ordering::Acquire) {
                    return Ok(OutputEvent::Interrupted);
                }
                let Some(remaining) = bytes.get(offset..) else {
                    break;
                };
                let written =
                    unsafe { libc::write(fd, remaining.as_ptr().cast(), remaining.len()) };
                if written > 0 {
                    offset += written as usize;
                    continue;
                }
                if written == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if error.kind() != io::ErrorKind::WouldBlock {
                    return Err(error);
                }
                let mut ready = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let result = unsafe { libc::poll(&mut ready, 1, 25) };
                if stopped.load(Ordering::Acquire) {
                    return Ok(OutputEvent::Interrupted);
                }
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if result == 0 {
                    continue;
                }
                if ready.revents & libc::POLLNVAL != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "output descriptor is invalid",
                    ));
                }
                if ready.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
            }
            Ok(OutputEvent::Written)
        }
        #[cfg(not(unix))]
        {
            let _ = (bytes, stopped);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interruptible output requires a Unix descriptor",
            ))
        }
    }

    pub fn finish(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        if let Some(flags) = self.saved_flags {
            if unsafe { libc::fcntl(self.descriptor.as_raw_fd(), libc::F_SETFL, flags) } < 0 {
                return Err(io::Error::last_os_error());
            }
            self.saved_flags = None;
        }
        Ok(())
    }
}

impl Drop for InterruptibleOutput {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        os::fd::AsFd,
        sync::{mpsc, Arc},
        thread,
        time::{Duration, Instant},
    };

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn full_pipe_with_open_reader_is_cancelled_and_restores_flags() {
        let (_reader, writer) = pipe();
        assert_eq!(
            unsafe { libc::write(writer.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let before = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) };
        let mut output = InterruptibleOutput::from_descriptor(writer.as_fd()).unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let requested = stopped.clone();
        let (started, ready) = mpsc::channel();
        let (completed, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            started.send(()).unwrap();
            let event = output.write_all(&vec![b'x'; 4 * 1024 * 1024], &requested);
            output.finish().unwrap();
            completed.send(event).unwrap();
        });
        ready.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            result.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        let started = Instant::now();
        stopped.store(true, Ordering::Release);
        assert_eq!(
            result
                .recv_timeout(Duration::from_millis(750))
                .unwrap()
                .unwrap(),
            OutputEvent::Interrupted
        );
        worker.join().unwrap();
        assert!(started.elapsed() < Duration::from_millis(750));
        assert_eq!(
            unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) },
            before
        );
    }

    #[test]
    fn dropped_output_restores_existing_descriptor_flags() {
        let (_reader, writer) = pipe();
        let before = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) };
        let output = InterruptibleOutput::from_descriptor(writer.as_fd()).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
        drop(output);
        assert_eq!(
            unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) },
            before
        );
    }

    #[test]
    fn closed_reader_preserves_broken_pipe_error() {
        let (reader, writer) = pipe();
        drop(reader);
        let mut output = InterruptibleOutput::from_descriptor(writer.as_fd()).unwrap();
        assert_eq!(
            output
                .write_all(b"line\n", &AtomicBool::new(false))
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
