//! Protocol-independent terminal interaction building blocks for repository CLIs.

mod output;
pub use output::{InterruptibleOutput, OutputEvent};

use std::{
    fmt,
    io::{self, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, OnceLock,
    },
    thread::{self, JoinHandle},
};

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Debug, PartialEq, Eq)]
pub enum InputEvent {
    Value(String),
    Interrupted,
    EndOfInput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    Confirmed,
    Cancelled,
    Interrupted,
    EndOfInput,
}

pub fn parse_yn(event: InputEvent) -> Confirmation {
    match event {
        InputEvent::Value(value) => {
            if matches!(value.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                Confirmation::Confirmed
            } else {
                Confirmation::Cancelled
            }
        }
        InputEvent::Interrupted => Confirmation::Interrupted,
        InputEvent::EndOfInput => Confirmation::EndOfInput,
    }
}

pub fn stdin_is_terminal() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

enum Quote {
    Single,
    Double,
}

pub fn split_shell_words(line: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<Quote> = None;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(Quote::Single) => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some(Quote::Double) => match ch {
                '"' => quote = None,
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    } else {
                        return Err("unterminated escape in double-quoted string".into());
                    }
                }
                _ => current.push(ch),
            },
            None => match ch {
                '\'' => {
                    quote = Some(Quote::Single);
                    in_word = true;
                }
                '"' => {
                    quote = Some(Quote::Double);
                    in_word = true;
                }
                '\\' => {
                    in_word = true;
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    } else {
                        return Err("trailing backslash".into());
                    }
                }
                c if c.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut current));
                        in_word = false;
                    }
                }
                _ => {
                    in_word = true;
                    current.push(ch);
                }
            },
        }
    }
    if quote.is_some() {
        return Err("unterminated quoted string".into());
    }
    if in_word {
        words.push(current);
    }
    Ok(words)
}

#[derive(Debug, Clone)]
pub enum InputFailure {
    PromptWrite { source: Arc<io::Error> },
    Descriptor,
    TerminalMode,
    Poll,
    PollError,
    PollInvalid,
    Read,
    InvalidUtf8,
    WorkerStopped,
    WorkerPanicked,
    CallbackPoisoned,
    InterruptBusy,
    InterruptHandler { source: Arc<ctrlc::Error> },
}

impl fmt::Display for InputFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::PromptWrite { .. } => "terminal prompt cannot be written",
            Self::Descriptor => "terminal descriptor cannot be opened",
            Self::TerminalMode => "terminal mode cannot be changed",
            Self::Poll => "terminal input poll failed",
            Self::PollError => "terminal input reported an error",
            Self::PollInvalid => "terminal input descriptor is invalid",
            Self::Read => "terminal input cannot be read",
            Self::InvalidUtf8 => "terminal input is not valid UTF-8",
            Self::WorkerStopped => "terminal input worker stopped",
            Self::WorkerPanicked => "terminal input worker panicked",
            Self::CallbackPoisoned => "interrupt callback mutex poisoned",
            Self::InterruptBusy => "another interruptible command is already running",
            Self::InterruptHandler { source } => return write!(formatter, "{source}"),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for InputFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PromptWrite { source } => Some(source.as_ref()),
            Self::InterruptHandler { source } => Some(source.as_ref()),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProcessResult<T, E> {
    Completed(T),
    Interrupted,
    Failed(E),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplDecision {
    Continue,
    Exit,
}
pub fn lifecycle(operation: &str, message: &str) -> String {
    format!("{operation}: {message}")
}

enum InputRequest {
    ReadVisible {
        prompt: String,
        reply: mpsc::Sender<Result<InputEvent, InputFailure>>,
    },
    ReadVisibleStderr {
        prompt: String,
        reply: mpsc::Sender<Result<InputEvent, InputFailure>>,
    },
    ReadHidden {
        prompt: String,
        reply: mpsc::Sender<Result<InputEvent, InputFailure>>,
    },
    Shutdown,
}

pub struct ReplContext {
    sender: mpsc::Sender<InputRequest>,
}
impl ReplContext {
    pub fn read_visible_line(&mut self, prompt: &str) -> Result<InputEvent, InputFailure> {
        request(&self.sender, |reply| InputRequest::ReadVisible {
            prompt: prompt.into(),
            reply,
        })
    }
    pub fn read_hidden_secret(&mut self, prompt: &str) -> Result<InputEvent, InputFailure> {
        request(&self.sender, |reply| InputRequest::ReadHidden {
            prompt: prompt.into(),
            reply,
        })
    }
    pub fn confirm_yn(&mut self, prompt: &str) -> Result<Confirmation, InputFailure> {
        request(&self.sender, |reply| InputRequest::ReadVisibleStderr {
            prompt: prompt.into(),
            reply,
        })
        .map(parse_yn)
    }
}

#[derive(Debug)]
pub enum ReplFailure<E> {
    Input(InputFailure),
    Output(io::Error),
    Command(E),
}

pub fn run_repl_with<E>(
    prompt: &str,
    mut command: impl FnMut(InputEvent, &mut ReplContext) -> Result<ReplDecision, E>,
) -> Result<(), ReplFailure<E>> {
    let mut worker = InputWorker::start().map_err(ReplFailure::Input)?;
    let result = {
        let mut context = ReplContext {
            sender: worker.sender.clone(),
        };
        loop {
            match worker.read_visible_line(prompt) {
                Ok(InputEvent::Value(value)) if value.trim().is_empty() => continue,
                Ok(event) => {
                    if command(event, &mut context).map_err(ReplFailure::Command)?
                        == ReplDecision::Exit
                    {
                        break Ok(());
                    }
                }
                Err(error) => {
                    writeln!(io::stderr().lock(), "input: {error}").map_err(ReplFailure::Output)?;
                }
            }
        }
    };
    worker.shutdown().map_err(ReplFailure::Input)?;
    result
}

pub fn run_repl(
    prompt: &str,
    command: impl FnMut(InputEvent, &mut ReplContext) -> Result<ReplDecision, String>,
) -> Result<(), String> {
    run_repl_with(prompt, command).map_err(|failure| match failure {
        ReplFailure::Input(error) => error.to_string(),
        ReplFailure::Output(error) => format!("repl error cannot be written: {error}"),
        ReplFailure::Command(error) => error,
    })
}

pub fn read_visible_line(prompt: &str) -> Result<InputEvent, InputFailure> {
    let mut worker = InputWorker::start()?;
    let result = worker.read_visible_line(prompt);
    worker.shutdown()?;
    result
}
pub fn read_hidden_secret(prompt: &str) -> Result<InputEvent, InputFailure> {
    let mut worker = InputWorker::start()?;
    let result = worker.read_hidden_secret(prompt);
    worker.shutdown()?;
    result
}
pub fn confirm_yn(prompt: &str) -> Result<Confirmation, InputFailure> {
    let mut worker = InputWorker::start()?;
    let result = worker.read_visible_stderr(prompt);
    worker.shutdown()?;
    result.map(parse_yn)
}

struct InputWorker {
    sender: mpsc::Sender<InputRequest>,
    join: Option<JoinHandle<()>>,
}
impl InputWorker {
    fn start() -> Result<Self, InputFailure> {
        let fd = duplicate_stdin()?;
        let (sender, receiver) = mpsc::channel();
        Ok(Self {
            sender,
            join: Some(thread::spawn(move || worker_loop(receiver, fd))),
        })
    }
    fn read_visible_line(&mut self, prompt: &str) -> Result<InputEvent, InputFailure> {
        request(&self.sender, |reply| InputRequest::ReadVisible {
            prompt: prompt.into(),
            reply,
        })
    }
    fn read_visible_stderr(&mut self, prompt: &str) -> Result<InputEvent, InputFailure> {
        request(&self.sender, |reply| InputRequest::ReadVisibleStderr {
            prompt: prompt.into(),
            reply,
        })
    }
    fn read_hidden_secret(&mut self, prompt: &str) -> Result<InputEvent, InputFailure> {
        request(&self.sender, |reply| InputRequest::ReadHidden {
            prompt: prompt.into(),
            reply,
        })
    }
    fn shutdown(&mut self) -> Result<(), InputFailure> {
        let _ = self.sender.send(InputRequest::Shutdown);
        if let Some(join) = self.join.take() {
            if let Err(_panic) = join.join() {
                return Err(InputFailure::WorkerPanicked);
            }
        }
        Ok(())
    }
}
impl Drop for InputWorker {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
fn request(
    sender: &mpsc::Sender<InputRequest>,
    request: impl FnOnce(mpsc::Sender<Result<InputEvent, InputFailure>>) -> InputRequest,
) -> Result<InputEvent, InputFailure> {
    let (reply, response) = mpsc::channel();
    if let Err(_error) = sender.send(request(reply)) {
        return Err(InputFailure::WorkerStopped);
    }
    match response.recv() {
        Ok(result) => result,
        Err(_error) => Err(InputFailure::WorkerStopped),
    }
}
fn worker_loop(receiver: mpsc::Receiver<InputRequest>, stdin: InputDescriptor) {
    while let Ok(request) = receiver.recv() {
        match request {
            InputRequest::Shutdown => return,
            InputRequest::ReadVisible { prompt, reply } => {
                let _ = reply.send(read_terminal(&prompt, false, false, stdin.raw_fd()));
            }
            InputRequest::ReadVisibleStderr { prompt, reply } => {
                let _ = reply.send(read_terminal(&prompt, false, true, stdin.raw_fd()));
            }
            InputRequest::ReadHidden { prompt, reply } => {
                let _ = reply.send(read_terminal(&prompt, true, false, stdin.raw_fd()));
            }
        }
    }
}

#[cfg(unix)]
type InputDescriptor = OwnedFd;
#[cfg(not(unix))]
struct InputDescriptor;

#[cfg(unix)]
fn duplicate_stdin() -> Result<InputDescriptor, InputFailure> {
    let fd = unsafe { libc::dup(libc::STDIN_FILENO) };
    if fd < 0 {
        Err(InputFailure::Descriptor)
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}
#[cfg(not(unix))]
fn duplicate_stdin() -> Result<InputDescriptor, InputFailure> {
    Ok(InputDescriptor)
}

#[cfg(unix)]
trait RawInputDescriptor {
    fn raw_fd(&self) -> libc::c_int;
}
#[cfg(unix)]
impl RawInputDescriptor for InputDescriptor {
    fn raw_fd(&self) -> libc::c_int {
        self.as_raw_fd()
    }
}
#[cfg(not(unix))]
trait RawInputDescriptor {
    fn raw_fd(&self) -> libc::c_int;
}
#[cfg(not(unix))]
impl RawInputDescriptor for InputDescriptor {
    fn raw_fd(&self) -> libc::c_int {
        -1
    }
}

#[cfg(unix)]
fn read_terminal(
    prompt: &str,
    hidden: bool,
    to_stderr: bool,
    fd: libc::c_int,
) -> Result<InputEvent, InputFailure> {
    let write_prompt = |bytes: &[u8]| -> Result<(), InputFailure> {
        if to_stderr {
            let mut output = io::stderr().lock();
            output
                .write_all(bytes)
                .and_then(|()| output.flush())
                .map_err(|source| InputFailure::PromptWrite {
                    source: Arc::new(source),
                })
        } else {
            let mut output = io::stdout().lock();
            output
                .write_all(bytes)
                .and_then(|()| output.flush())
                .map_err(|source| InputFailure::PromptWrite {
                    source: Arc::new(source),
                })
        }
    };
    write_prompt(prompt.as_bytes())?;
    let result = if hidden {
        read_hidden_fd(fd)
    } else {
        read_bytes(fd)
    };
    if hidden && matches!(result, Ok(InputEvent::Value(_))) {
        write_prompt(b"\n")?;
    }
    result
}
#[cfg(not(unix))]
fn read_terminal(_: &str, _: bool, _: bool, _: i32) -> Result<InputEvent, InputFailure> {
    Err(InputFailure::Descriptor)
}
#[cfg(unix)]
fn read_hidden_fd(fd: libc::c_int) -> Result<InputEvent, InputFailure> {
    let _guard = TerminalModeGuard::hide_echo(fd)?;
    read_bytes(fd)
}
#[cfg(unix)]
fn poll_ready_for_read(revents: libc::c_short) -> Result<bool, InputFailure> {
    if (revents & libc::POLLNVAL) != 0 {
        Err(InputFailure::PollInvalid)
    } else if (revents & libc::POLLERR) != 0 {
        Err(InputFailure::PollError)
    } else if (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        Ok(true)
    } else {
        Err(InputFailure::PollError)
    }
}
#[cfg(unix)]
fn input_is_eof_character_device(fd: libc::c_int) -> Result<bool, InputFailure> {
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut status) } != 0 {
        return Err(InputFailure::Descriptor);
    }
    Ok((status.st_mode & libc::S_IFMT) == libc::S_IFCHR && unsafe { libc::isatty(fd) } == 0)
}
#[cfg(unix)]
fn read_bytes(fd: libc::c_int) -> Result<InputEvent, InputFailure> {
    let eof_character_device = input_is_eof_character_device(fd)?;
    let interrupted = Arc::new(AtomicBool::new(false));
    let requested = Arc::clone(&interrupted);
    let _guard = on_interrupt(move || requested.store(true, Ordering::Release))?;
    let mut value = Vec::new();
    loop {
        if interrupted.load(Ordering::Acquire) {
            return Ok(InputEvent::Interrupted);
        }
        let mut byte = 0u8;
        if !eof_character_device {
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pollfd, 1, 50) };
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(InputFailure::Poll);
            }
            if ready == 0 {
                continue;
            }
            poll_ready_for_read(pollfd.revents)?;
        }
        let read = unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) };
        if read == 0 {
            return Ok(InputEvent::EndOfInput);
        }
        if read < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(InputFailure::Read);
        }
        match byte {
            b'\n' => {
                return match String::from_utf8(value) {
                    Ok(text) => Ok(InputEvent::Value(text)),
                    Err(_error) => Err(InputFailure::InvalidUtf8),
                };
            }
            b'\r' => {}
            8 | 127 => {
                value.pop();
            }
            _ => value.push(byte),
        }
    }
}
#[cfg(unix)]
struct TerminalModeGuard {
    fd: libc::c_int,
    saved: libc::termios,
}
#[cfg(unix)]
impl TerminalModeGuard {
    fn hide_echo(fd: libc::c_int) -> Result<Self, InputFailure> {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(InputFailure::TerminalMode);
        }
        let mut hidden = saved;
        hidden.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
            return Err(InputFailure::TerminalMode);
        }
        Ok(Self { fd, saved })
    }
}
#[cfg(unix)]
impl Drop for TerminalModeGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

type Callback = Arc<dyn Fn() + Send + Sync + 'static>;
static CALLBACK: OnceLock<Mutex<Option<Callback>>> = OnceLock::new();
static HANDLER: OnceLock<Result<(), Arc<ctrlc::Error>>> = OnceLock::new();
pub struct InterruptGuard {
    active: bool,
}
impl Drop for InterruptGuard {
    fn drop(&mut self) {
        if self.active {
            *callback_slot()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            self.active = false;
        }
    }
}
pub fn on_interrupt(
    callback: impl Fn() + Send + Sync + 'static,
) -> Result<InterruptGuard, InputFailure> {
    ensure_handler()?;
    let mut slot = match callback_slot().lock() {
        Ok(slot) => slot,
        Err(_poison) => return Err(InputFailure::CallbackPoisoned),
    };
    if slot.is_some() {
        return Err(InputFailure::InterruptBusy);
    }
    *slot = Some(Arc::new(callback));
    Ok(InterruptGuard { active: true })
}
pub fn interruptible<T, E>(
    operation: impl FnOnce(Arc<AtomicBool>) -> Result<T, E>,
) -> Result<ProcessResult<T, E>, InputFailure> {
    let interrupted = Arc::new(AtomicBool::new(false));
    let requested = Arc::clone(&interrupted);
    let guard = on_interrupt(move || requested.store(true, Ordering::Release))?;
    let result = operation(Arc::clone(&interrupted));
    drop(guard);
    if interrupted.load(Ordering::Acquire) {
        Ok(ProcessResult::Interrupted)
    } else {
        Ok(match result {
            Ok(value) => ProcessResult::Completed(value),
            Err(error) => ProcessResult::Failed(error),
        })
    }
}
fn callback_slot() -> &'static Mutex<Option<Callback>> {
    CALLBACK.get_or_init(|| Mutex::new(None))
}
fn ensure_handler() -> Result<(), InputFailure> {
    match HANDLER.get_or_init(|| {
        ctrlc::set_handler(|| {
            if let Some(callback) = callback_slot()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(Arc::clone)
            {
                callback();
            }
        })
        .map_err(Arc::new)
    }) {
        Ok(()) => Ok(()),
        Err(source) => Err(InputFailure::InterruptHandler {
            source: Arc::clone(source),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_yn, split_shell_words, Confirmation};
    #[cfg(unix)]
    use super::{
        poll_ready_for_read, read_bytes, read_hidden_fd, worker_loop, InputEvent, InputFailure,
        InputRequest, TerminalModeGuard,
    };
    #[cfg(unix)]
    use std::os::fd::FromRawFd;
    #[cfg(unix)]
    use std::{
        sync::{mpsc, Mutex, OnceLock},
        thread,
    };

    #[cfg(unix)]
    fn input_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[test]
    #[cfg(unix)]
    fn pollin_with_hangup_still_reads_the_first_byte() {
        assert!(matches!(
            poll_ready_for_read(libc::POLLIN | libc::POLLHUP),
            Ok(true)
        ));
    }

    #[test]
    #[cfg(unix)]
    fn pure_hangup_is_ready_for_read() {
        assert!(matches!(poll_ready_for_read(libc::POLLHUP), Ok(true)));
    }

    #[test]
    #[cfg(unix)]
    fn poll_error_is_an_input_failure() {
        assert!(matches!(
            poll_ready_for_read(libc::POLLERR),
            Err(InputFailure::PollError)
        ));
    }

    #[test]
    #[cfg(unix)]
    fn invalid_poll_descriptor_is_an_input_failure() {
        assert!(matches!(
            poll_ready_for_read(libc::POLLNVAL),
            Err(InputFailure::PollInvalid)
        ));
    }

    #[test]
    #[cfg(unix)]
    fn read_eof_is_end_of_input() {
        let _lock = input_test_lock()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        unsafe {
            let mut pipe = [-1; 2];
            assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
            libc::close(pipe[1]);
            assert!(matches!(read_bytes(pipe[0]), Ok(InputEvent::EndOfInput)));
            libc::close(pipe[0]);
        }
    }

    #[test]
    #[cfg(unix)]
    fn null_device_eof_is_end_of_input() {
        let _lock = input_test_lock()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        unsafe {
            let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
            assert!(fd >= 0);
            assert!(matches!(read_bytes(fd), Ok(InputEvent::EndOfInput)));
            libc::close(fd);
        }
    }

    #[test]
    #[cfg(unix)]
    fn worker_returns_to_its_event_loop_after_eof() {
        let _lock = input_test_lock()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        unsafe {
            let mut pipe = [-1; 2];
            assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
            libc::close(pipe[1]);
            let stdin = std::os::fd::OwnedFd::from_raw_fd(pipe[0]);
            let (sender, receiver) = mpsc::channel();
            let worker = thread::spawn(move || worker_loop(receiver, stdin));
            let (reply, response) = mpsc::channel();
            sender
                .send(InputRequest::ReadVisible {
                    prompt: String::new(),
                    reply,
                })
                .unwrap();
            assert!(matches!(
                response.recv().unwrap(),
                Ok(InputEvent::EndOfInput)
            ));
            sender.send(InputRequest::Shutdown).unwrap();
            worker.join().unwrap();
        }
    }

    #[test]
    #[cfg(unix)]
    fn hidden_input_non_terminal_is_a_terminal_mode_failure() {
        unsafe {
            let mut pipe = [-1; 2];
            assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
            assert!(matches!(
                read_hidden_fd(pipe[0]),
                Err(InputFailure::TerminalMode)
            ));
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
    }

    #[test]
    #[cfg(unix)]
    fn terminal_mode_guard_restores_attributes() {
        unsafe {
            let mut master = -1;
            let mut slave = -1;
            assert_eq!(
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut()
                ),
                0
            );
            let mut before: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(slave, &mut before), 0);
            {
                let _guard = TerminalModeGuard::hide_echo(slave).unwrap();
            }
            let mut after: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(slave, &mut after), 0);
            assert_eq!(before.c_lflag, after.c_lflag);
            libc::close(master);
            libc::close(slave);
        }
    }

    #[test]
    fn parse_yn_defaults_to_cancel_and_accepts_yes() {
        assert_eq!(
            parse_yn(InputEvent::Value("y".into())),
            Confirmation::Confirmed
        );
        assert_eq!(
            parse_yn(InputEvent::Value("Y".into())),
            Confirmation::Confirmed
        );
        assert_eq!(
            parse_yn(InputEvent::Value(" yes ".into())),
            Confirmation::Confirmed
        );
        assert_eq!(
            parse_yn(InputEvent::Value("".into())),
            Confirmation::Cancelled
        );
        assert_eq!(
            parse_yn(InputEvent::Value("n".into())),
            Confirmation::Cancelled
        );
        assert_eq!(
            parse_yn(InputEvent::Value("nope".into())),
            Confirmation::Cancelled
        );
        assert_eq!(parse_yn(InputEvent::Interrupted), Confirmation::Interrupted);
        assert_eq!(parse_yn(InputEvent::EndOfInput), Confirmation::EndOfInput);
    }

    #[test]
    fn split_shell_words_handles_quotes_and_escapes() {
        assert_eq!(
            split_shell_words(r#"post "hello world" --yes"#).unwrap(),
            vec!["post", "hello world", "--yes"]
        );
        assert_eq!(
            split_shell_words("post 'quoted \"inner\" text'").unwrap(),
            vec!["post", "quoted \"inner\" text"]
        );
        assert_eq!(
            split_shell_words(r#"post hello\ world"#).unwrap(),
            vec!["post", "hello world"]
        );
        assert!(split_shell_words("post \"unterminated").is_err());
    }

    #[test]
    fn input_worker_stopped_names_condition() {
        let (sender, receiver) = mpsc::channel();
        drop(receiver);
        let failure = super::request(&sender, |reply| InputRequest::ReadVisible {
            prompt: String::new(),
            reply,
        })
        .unwrap_err();
        assert!(matches!(failure, InputFailure::WorkerStopped));
        assert!(std::error::Error::source(&failure).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn input_prompt_write_keeps_io_source() {
        let _lock = input_test_lock()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        struct StderrGuard(libc::c_int);
        impl Drop for StderrGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::dup2(self.0, libc::STDERR_FILENO);
                    libc::close(self.0);
                }
            }
        }
        unsafe {
            let saved_stderr = libc::dup(libc::STDERR_FILENO);
            assert!(saved_stderr >= 0);
            let _restore = StderrGuard(saved_stderr);
            let mut pipe = [-1; 2];
            assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
            assert_eq!(
                libc::dup2(pipe[1], libc::STDERR_FILENO),
                libc::STDERR_FILENO
            );
            libc::close(pipe[0]);
            libc::close(pipe[1]);
            let failure = super::read_terminal("prompt: ", false, true, -1).unwrap_err();
            assert!(matches!(failure, InputFailure::PromptWrite { .. }));
            let source = std::error::Error::source(&failure)
                .and_then(|err| err.downcast_ref::<std::io::Error>());
            assert!(source.is_some());
        }
    }

    #[test]
    fn input_callback_poisoned_names_condition() {
        let _lock = input_test_lock()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        struct PoisonClearGuard;
        impl Drop for PoisonClearGuard {
            fn drop(&mut self) {
                super::callback_slot().clear_poison();
                *super::callback_slot()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            }
        }
        let _clear = PoisonClearGuard;
        let _ = std::thread::spawn(|| {
            let _slot = super::callback_slot().lock().unwrap();
            panic!("poison callback mutex");
        })
        .join();
        let Err(failure) = super::on_interrupt(|| ()) else {
            panic!("expected CallbackPoisoned");
        };
        assert!(matches!(failure, InputFailure::CallbackPoisoned));
        assert!(std::error::Error::source(&failure).is_none());
    }

    #[test]
    fn input_worker_panicked_names_condition() {
        let (sender, _receiver) = mpsc::channel();
        let join = std::thread::spawn(|| panic!("worker panic"));
        let mut worker = super::InputWorker {
            sender,
            join: Some(join),
        };
        let failure = worker.shutdown().unwrap_err();
        assert!(matches!(failure, InputFailure::WorkerPanicked));
        assert!(std::error::Error::source(&failure).is_none());
    }
}
