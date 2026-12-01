# crates/fips/src/bin/fips

Submodules of the `fips` daemon binary, whose entry point is
`../fips.rs` (the `[[bin]]` target in `Cargo.toml`). The files here are
not a binary of their own: this directory holds no `main.rs`, and
`../fips.rs` attaches each file with `#[path = "fips/<file>.rs"]`.

## Files

- `shutdown.rs`: foreground shutdown on Unix, declared `#[cfg(unix)]` as
  `mod shutdown`.
  - `foreground_signal` registers SIGTERM and SIGINT when it is called,
    at the top of `main`, and returns a future that completes when either
    arrives, so a signal sent before the future is first polled is held
    rather than taking the default action.
  - `start_within_grace` runs node start-up while watching that future.
    Without a stop it is just start-up; after a stop, start-up gets at
    most `STARTUP_STOP_GRACE` (5 seconds) to finish, and the outcome
    (`StartOutcome`) tells `../fips.rs` whether to shut down normally or
    exit without a drain. The start-up future is borrowed so that on
    `GraceElapsed` the caller can exit with it still in place rather than
    drop it part-way through.
  - Its inline `mod tests` block drives these with tokio's paused clock.
- `signal_tests.rs`: Linux-only tests, declared
  `#[cfg(all(test, target_os = "linux"))]` as `mod signal_tests`, that a
  SIGTERM or SIGINT raised after the future is built but before it is
  polled still completes it. Each test re-runs the test binary as a child
  process and raises the signal there, because an unhandled signal ends
  the process that receives it and a registered handler stays registered
  for the life of the process.

Windows does not use this directory: its foreground stop is Ctrl+C, and
its service mode lives in `../fips.rs`.

## Rules for this level

- **Register the signals before start-up.** Until a handler exists, a
  SIGTERM kills the daemon at once, and when the daemon is PID 1 in a
  container the kernel discards it and the container is killed at its
  stop timeout. Moving the registration into the future's first poll
  reopens that window.
- **The grace fits a container's stop timeout.** 5 seconds of start-up
  grace plus the default 2 second drain stays inside Docker's default 10
  second stop timeout; changing either changes that budget.
- **A half-run start-up is not torn down.** When the grace elapses the
  daemon exits without dropping the start-up future.
- Do not add a `main.rs` here: Cargo would take the directory for a
  binary of its own.
