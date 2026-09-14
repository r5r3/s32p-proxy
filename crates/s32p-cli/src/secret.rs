//! A secret — a key's secret, or a password at login — typed at a prompt that
//! does not echo, or read from stdin.
//!
//! Never a flag or an environment variable. A flag lands in shell history and in
//! every user's `ps`; an environment variable is inherited by everything the
//! shell starts. Nothing read here is stored: what `s32p login` keeps is the
//! token the password bought ([`crate::session`]), never the password.

use std::{
    io::{self, BufRead, Read, Write},
    sync::OnceLock,
};

use anyhow::{Context, Result, bail};

/// Read a secret: after `prompt` when stdin is a terminal, otherwise from stdin —
/// a pipe, a file, a here-string.
pub fn read(prompt: &str) -> Result<String> {
    let stdin = io::stdin();
    let mut text = String::new();
    if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        let _echo = EchoOff::on(libc::STDIN_FILENO).context("turn terminal echo off")?;
        stdin.lock().read_line(&mut text).context("read the secret")?;
    } else {
        stdin.lock().read_to_string(&mut text).context("read the secret from stdin")?;
    }
    from_text(&text)
}

/// The secret in `text`: a single line, its line ending removed.
fn from_text(text: &str) -> Result<String> {
    let line = text.strip_suffix('\n').map_or(text, |t| t.strip_suffix('\r').unwrap_or(t));
    if line.is_empty() {
        bail!("no secret given");
    }
    if line.contains(['\n', '\r']) {
        bail!("expected the secret alone, on one line");
    }
    Ok(line.to_string())
}

/// The terminal settings to put back if a signal ends the process at the prompt.
/// Set at most once: `s32p` prompts at most once.
static SAVED: OnceLock<(libc::c_int, libc::termios)> = OnceLock::new();

/// What a user sends to abandon a prompt, or what ends a session under it.
const SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

/// Terminal echo, off until dropped.
///
/// The settings found are restored on drop — after an error or a panic too — and
/// by a handler if one of [`SIGNALS`] ends the process first. Without that, a
/// Ctrl-C at the prompt would leave the user's terminal not echoing, and the
/// shell's line editor would carry the state on to the next program.
struct EchoOff {
    fd:    libc::c_int,
    saved: libc::termios,
}

impl EchoOff {
    fn on(fd: libc::c_int) -> io::Result<Self> {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // The handlers go in before echo goes off, so there is no instant in
        // which a signal leaves it off.
        let _ = SAVED.set((fd, saved));
        let handler = restore_and_reraise as extern "C" fn(libc::c_int) as libc::sighandler_t;
        for signal in SIGNALS {
            unsafe { libc::signal(signal, handler) };
        }

        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // The newline the user types is still echoed, so what follows starts on a
        // line of its own.
        quiet.c_lflag |= libc::ECHONL;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
            let error = io::Error::last_os_error();
            default_signals();
            return Err(error);
        }
        Ok(Self { fd, saved })
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved) };
        default_signals();
    }
}

fn default_signals() {
    for signal in SIGNALS {
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
}

/// Put the terminal back, then die of the signal as if no handler had been
/// installed. Async-signal-safe calls only: `tcsetattr`, `signal`, `raise`, and
/// the lock-free read of an already-set `OnceLock`.
extern "C" fn restore_and_reraise(signal: libc::c_int) {
    if let Some((fd, saved)) = SAVED.get() {
        unsafe { libc::tcsetattr(*fd, libc::TCSANOW, saved) };
    }
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_ending_is_not_part_of_the_secret() {
        for text in ["s3cr3t", "s3cr3t\n", "s3cr3t\r\n"] {
            assert_eq!(from_text(text).unwrap(), "s3cr3t", "{text:?}");
        }
    }

    #[test]
    fn surrounding_spaces_are_part_of_the_secret() {
        assert_eq!(from_text(" s3cr3t \n").unwrap(), " s3cr3t ");
    }

    #[test]
    fn nothing_or_more_than_one_line_is_refused() {
        for text in ["", "\n", "s3cr3t\nmore\n", "s3cr3t\n\n"] {
            assert!(from_text(text).is_err(), "{text:?}");
        }
    }
}
