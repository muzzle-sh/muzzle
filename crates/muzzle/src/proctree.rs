//! The agent's process tree as the dash's status needs it: each process's name, start time and
//! CPU time (DASH-STAT-003, DASH-STAT-004). Read only while a dash is connected.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub pid: i32,
    pub name: String,
    /// Wall-clock start, µs since the epoch.
    pub start_us: u64,
    pub cpu: Duration,
}

/// The facts of each live process in `pids`.
// @spec DASH-STAT-004
pub fn read(pids: &[i32]) -> Vec<Proc> {
    pids.iter().filter_map(|p| one(*p)).collect()
}

/// When a process started, as an `Instant` on this clock.
pub fn started_at(start_us: u64, now: std::time::Instant) -> std::time::Instant {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    now.checked_sub(Duration::from_micros(wall.saturating_sub(start_us)))
        .unwrap_or(now)
}

#[cfg(target_os = "linux")]
fn one(pid: i32) -> Option<Proc> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let name = s[open + 1..close].to_string();
    // Fields after the name, from field 3 (state).
    let f: Vec<&str> = s[close + 2..].split(' ').collect();
    let num = |i: usize| f.get(i - 3).and_then(|v| v.parse::<u64>().ok());
    // SAFETY: sysconf has no failure mode that matters here.
    let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    // utime + stime, and cutime + cstime: reaped children's CPU counts (DASH-STAT-001).
    let cpu_ticks = num(14)? + num(15)? + num(16)? + num(17)?;
    let start_ticks = num(22)?;
    let btime = boot_time_s()?;
    Some(Proc {
        pid,
        name,
        start_us: btime * 1_000_000 + start_ticks * 1_000_000 / tck,
        cpu: Duration::from_micros(cpu_ticks * 1_000_000 / tck),
    })
}

#[cfg(target_os = "linux")]
fn boot_time_s() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn one(pid: i32) -> Option<Proc> {
    let mut b: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let sz = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: fills a proc_bsdinfo of the given size.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut b as *mut libc::proc_bsdinfo).cast(),
            sz,
        )
    };
    if n != sz {
        return None;
    }
    let field = |v: &[libc::c_char]| -> String {
        let bytes: Vec<u8> = v
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| *c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let mut name = field(&b.pbi_name);
    if name.is_empty() {
        name = field(&b.pbi_comm);
    }
    let mut r: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: fills a rusage_info_v2 for RUSAGE_INFO_V2.
    let ok = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V2,
            (&mut r as *mut libc::rusage_info_v2).cast(),
        )
    } == 0;
    let cpu = if ok {
        let mut tb = libc::mach_timebase_info { numer: 0, denom: 0 };
        // SAFETY: fills the timebase.
        unsafe { libc::mach_timebase_info(&mut tb) };
        // Its own CPU and its reaped children's (DASH-STAT-001).
        let ticks =
            r.ri_user_time + r.ri_system_time + r.ri_child_user_time + r.ri_child_system_time;
        let ns = if tb.denom == 0 {
            ticks
        } else {
            (ticks as u128 * tb.numer as u128 / tb.denom as u128) as u64
        };
        Duration::from_nanos(ns)
    } else {
        Duration::ZERO
    };
    Some(Proc {
        pid,
        name,
        start_us: b.pbi_start_tvsec * 1_000_000 + b.pbi_start_tvusec,
        cpu,
    })
}
