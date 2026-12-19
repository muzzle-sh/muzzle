//! `muzzle trust …` (EGR-CMD, EGR-CA-003, EGR-TRUST-007): the CLI side.

/// Runs `/usr/bin/security` for EGR's trust commands.
pub struct SystemKeychain;

impl egress::trust_cmd::Keychain for SystemKeychain {
    fn run(&self, argv: &[String]) -> std::io::Result<(i32, String)> {
        let o = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .output()?;
        let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&o.stderr));
        Ok((o.status.code().unwrap_or(1), text))
    }
    fn gui_session(&self) -> bool {
        // A GUI login session has a console user; SSH-only sessions have none.
        std::fs::metadata("/dev/console").ok().is_some_and(|m| {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: getuid has no failure mode.
            m.uid() == unsafe { libc::getuid() }
        })
    }
}
