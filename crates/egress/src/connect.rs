//! Upstream connection attempts (EGR-DST-005, EGR-DST-006).

use std::net::SocketAddr;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Try `addrs` in order with `dial`, starting the next attempt when the current one hasn't
/// succeeded within `delay`; give up after `overall`. Returns the first success.
// @spec EGR-DST-005, EGR-DST-006
pub fn staggered<T: Send + 'static>(
    addrs: &[SocketAddr],
    dial: std::sync::Arc<dyn Fn(SocketAddr) -> std::io::Result<T> + Send + Sync>,
    delay: Duration,
    overall: Duration,
) -> std::io::Result<T> {
    let start = Instant::now();
    let deadline = start + overall;
    let (tx, rx) = channel::<std::io::Result<T>>();
    let mut next = 0;
    let mut pending = 0;
    let mut last_start = start;
    let mut last_err =
        std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses to connect to");
    loop {
        let now = Instant::now();
        if next < addrs.len() && (pending == 0 || now >= last_start + delay) {
            let (a, d, tx) = (addrs[next], dial.clone(), tx.clone());
            std::thread::Builder::new()
                .name("muzzle-connect".into())
                .spawn(move || {
                    let _ = tx.send(d(a));
                })?;
            next += 1;
            pending += 1;
            last_start = now;
        }
        if pending == 0 {
            return Err(last_err);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            ));
        }
        let wake = if next < addrs.len() {
            (last_start + delay).min(deadline)
        } else {
            deadline
        };
        match rx.recv_timeout(wake.saturating_duration_since(now)) {
            Ok(Ok(t)) => return Ok(t),
            Ok(Err(e)) => {
                pending -= 1;
                last_err = e;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(last_err),
        }
    }
}
