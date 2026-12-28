//! Bounded native commands. Pump the three pipes together and stop after
//! the direct child exits, even when a hook left descriptors in a daemon.
use crate::{BackendKind, Error, Result};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) fn run(
    kind: BackendKind,
    binary: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Result<Vec<u8>> {
    run_bounded(
        kind,
        binary,
        args,
        stdin,
        Duration::from_secs(15),
        1024 * 1024,
    )
}

fn run_bounded(
    kind: BackendKind,
    binary: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    timeout: Duration,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut child = Command::new(binary)
        .env_clear()
        .env(
            "PATH",
            "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
        )
        .env("LC_ALL", "C")
        .current_dir("/")
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|error| Error::platform(kind, format_args!("cannot spawn {binary:?}: {error}")))?;

    let mut reaped = false;
    let result = (|| -> io::Result<_> {
        let mut input = child.stdin.take();
        let mut output = child.stdout.take();
        let mut errors = child.stderr.take();
        nonblocking(&input)?;
        nonblocking(&output)?;
        nonblocking(&errors)?;
        let mut remaining = stdin.unwrap_or_default();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let deadline = Instant::now() + timeout;
        loop {
            let status = child.try_wait()?;
            reaped = status.is_some();
            drain(&mut output, &mut stdout, limit)?;
            drain(&mut errors, &mut stderr, limit)?;
            if let Some(status) = status {
                if status.success() && !remaining.is_empty() {
                    return Err(io::Error::other(
                        "native command exited before accepting its input",
                    ));
                }
                return Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                });
            }

            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native command exceeded its execution deadline",
                ));
            }
            if let Some(writer) = &mut input {
                if !remaining.is_empty() {
                    match writer.write(remaining) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(n) => remaining = &remaining[n..],
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) => return Err(e),
                    }
                }
                if remaining.is_empty() {
                    input = None;
                }
            }
            let mut fds = Vec::with_capacity(3);
            if let Some(pipe) = &output {
                fds.push(PollFd::new(pipe, PollFlags::IN));
            }
            if let Some(pipe) = &errors {
                fds.push(PollFd::new(pipe, PollFlags::IN));
            }
            if let Some(pipe) = &input {
                fds.push(PollFd::new(pipe, PollFlags::OUT));
            }
            // Do not depend on EOF. A subscriber can leave a daemon running.
            let interval = if fds.is_empty() { 1 } else { 20 };
            let wait = Timespec::try_from(left.min(Duration::from_millis(interval)))
                .expect("bounded timeout");
            match poll(&mut fds, Some(&wait)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    })();

    let output = result.map_err(|error| {
        if !reaped {
            terminate_child(&mut child);
        }
        Error::IndeterminateMutation {
            backend: kind,
            message: format!("{binary:?} failed after spawn ({error})"),
        }
    })?;
    finish(kind, binary, output, args)
}

fn nonblocking(pipe: &Option<impl AsFd>) -> io::Result<()> {
    if let Some(fd) = pipe {
        fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
    }
    Ok(())
}

fn drain(pipe: &mut Option<impl Read>, bytes: &mut Vec<u8>, limit: usize) -> io::Result<()> {
    let Some(reader) = pipe else { return Ok(()) };
    match reader
        .take((limit + 1 - bytes.len()) as u64)
        .read_to_end(bytes)
    {
        Ok(_) if bytes.len() > limit => Err(io::Error::other(
            "native command exceeded its output budget",
        )),
        Ok(_) => {
            *pipe = None;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error),
    }
}

fn terminate_child(child: &mut std::process::Child) {
    if let Some(group) = rustix::process::Pid::from_raw(child.id() as i32) {
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn finish(
    kind: BackendKind,
    binary: &Path,
    output: std::process::Output,
    args: &[&str],
) -> Result<Vec<u8>> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = if stderr.trim().is_empty() {
            "no stderr".to_string()
        } else {
            stderr.trim().to_string()
        };
        Err(Error::platform(
            kind,
            format_args!(
                "{binary:?} {:?} exited with {}: {}",
                args, output.status, stderr
            ),
        ))
    }
}

#[cfg(test)]
mod execution_tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("sleep 10", Duration::from_millis(50), 1024)]
    #[case(
        "while :; do printf 12345678901234567890; done",
        Duration::from_secs(2),
        1024
    )]
    fn interrupted_children_are_indeterminate_and_reaped(
        #[case] script: &str,
        #[case] timeout: Duration,
        #[case] limit: usize,
    ) {
        let started = std::time::Instant::now();
        let result = run_bounded(
            BackendKind::Openresolv,
            Path::new("/bin/sh"),
            &["-c", script],
            None,
            timeout,
            limit,
        );
        assert!(
            matches!(result, Err(Error::IndeterminateMutation { .. })),
            "{result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn a_descendant_holding_the_output_pipe_does_not_delay_completion() {
        let start = Instant::now();
        let output = run_bounded(
            BackendKind::Openresolv,
            Path::new("/bin/sh"),
            &["-c", "sleep 1 & printf done"],
            None,
            Duration::from_millis(500),
            1024,
        )
        .unwrap();
        assert_eq!(output, b"done");
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn output_before_stdin_does_not_deadlock() {
        let output = run_bounded(
            BackendKind::Openresolv,
            Path::new("/bin/sh"),
            &[
                "-c",
                "head -c 131072 /dev/zero; head -c 131072 /dev/zero >&2; cat >/dev/null",
            ],
            Some(&vec![b'x'; 1024 * 1024]),
            Duration::from_secs(2),
            2 * 1024 * 1024,
        )
        .unwrap();
        assert_eq!(output, vec![0; 131072]);
    }
}
