//! The file-backed providers: user config (layer 3) and project file (layer 4).

use std::sync::Mutex;

use super::parse::{MAX_POLICY_BYTES, parse_layer};
use super::trust::{ProjectFile, Reviewer, TrustStore, trust_gate};
use super::{LayerKind, LoadContext, PolicyError, PolicyLayer, PolicyProvider, Source, TrustClass};

/// Read and parse `<config dir>/config.toml`, if present.
// @spec POL-LEG-003
pub(crate) fn load_user_layer(ctx: &LoadContext) -> Result<Option<PolicyLayer>, PolicyError> {
    let path = ctx.locations.config_dir.join("config.toml");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A user config left under the old name would silently drop its rules (POL-LEG-003).
            let old = ctx.locations.legacy_dirs()[0].join("config.toml");
            if std::fs::symlink_metadata(&old).is_ok() {
                return Err(PolicyError {
                    spec: "POL-LEG-003",
                    file: Some(old.clone()),
                    line: None,
                    col: None,
                    message: format!(
                        "your user config is still at {} (muzzle was called airlock); move it to {} so its rules apply",
                        old.display(),
                        path.display()
                    ),
                });
            }
            return Ok(None);
        }
        Err(e) => {
            return Err(PolicyError {
                spec: "POL-PROV-003",
                file: Some(path),
                line: None,
                col: None,
                message: format!("cannot read the user config: {e}"),
            });
        }
    };
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(PolicyError {
            spec: "POL-FILE-002",
            file: Some(path),
            line: None,
            col: None,
            message: "policy file is larger than 256 KiB".into(),
        });
    }
    let src = Source {
        provider: "user-file".into(),
        location: path.to_string_lossy().into_owned(),
    };
    let mut l = parse_layer(&bytes, LayerKind::User, src)?;
    l.kind = Some(LayerKind::User);
    Ok(Some(l))
}

/// `<config dir>/config.toml`.
#[derive(Debug, Default)]
pub struct UserFileProvider;

impl PolicyProvider for UserFileProvider {
    fn id(&self) -> &str {
        "user-file"
    }
    fn trust(&self) -> TrustClass {
        TrustClass::Trusted
    }
    // @spec POL-PROV-002
    fn load(&self, ctx: &LoadContext) -> Result<Vec<PolicyLayer>, PolicyError> {
        Ok(load_user_layer(ctx)?.into_iter().collect())
    }
}

/// `muzzle.toml` at the project root, behind the trust gate (POL-TRUST).
pub struct ProjectFileProvider {
    pub store: TrustStore,
    pub reviewer: Mutex<Box<dyn Reviewer + Send>>,
}

impl PolicyProvider for ProjectFileProvider {
    fn id(&self) -> &str {
        "project-file"
    }
    fn trust(&self) -> TrustClass {
        TrustClass::Untrusted
    }
    // @spec POL-TRUST-002, POL-TRUST-003, POL-TRUST-004, POL-LEG-002
    fn load(&self, ctx: &LoadContext) -> Result<Vec<PolicyLayer>, PolicyError> {
        let (new, old) = (
            ctx.project_root.join("muzzle.toml"),
            ctx.project_root.join("airlock.toml"),
        );
        if std::fs::symlink_metadata(&new).is_err() && std::fs::symlink_metadata(&old).is_ok() {
            return Err(PolicyError {
                spec: "POL-LEG-002",
                file: Some(old),
                line: None,
                col: None,
                message: "this project's policy is in airlock.toml (muzzle was called airlock); rename it to muzzle.toml, then run `muzzle policy trust`".into(),
            });
        }
        let file = ProjectFile::load(&ctx.project_root)?;
        if let Some(pin) = &ctx.trust_pin {
            super::trust::pinned_gate(&ctx.project_root, file.as_ref(), pin)?;
        } else {
            let mut reviewer = self.reviewer.lock().unwrap_or_else(|p| p.into_inner());
            trust_gate(
                &self.store,
                &ctx.project_root,
                file.as_ref(),
                ctx.interactive,
                reviewer.as_mut(),
            )?;
        }
        let Some(f) = file else { return Ok(vec![]) };
        // The same bytes that were reviewed and hashed are parsed (POL-TRUST-003).
        let src = Source {
            provider: "project-file".into(),
            location: f.path.to_string_lossy().into_owned(),
        };
        let mut l = parse_layer(&f.bytes, LayerKind::Project, src)?;
        l.kind = Some(LayerKind::Project);
        l.sha256 = Some(f.sha256);
        Ok(vec![l])
    }
}
