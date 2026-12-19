//! Shared test helpers. Each test file uses a subset.
#![allow(dead_code)]

pub mod aud;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sandbox_core::policy::{
    EnvSnapshot, LayerKind, LoadContext, Locations, Platform, PolicyError, PolicyLayer, Source,
    parse_layer,
};

pub fn source(kind: LayerKind) -> Source {
    let (provider, location) = match kind {
        LayerKind::Builtin => ("builtin", "builtin:base"),
        LayerKind::Preset => ("builtin", "builtin:preset"),
        LayerKind::Managed => ("managed", "/etc/muzzle/bundle.toml"),
        LayerKind::User => ("user-file", "/home/u/.config/muzzle/config.toml"),
        LayerKind::Project => ("project-file", "/work/repo/muzzle.toml"),
    };
    Source {
        provider: provider.into(),
        location: location.into(),
    }
}

pub fn parse(kind: LayerKind, toml: &str) -> Result<PolicyLayer, PolicyError> {
    parse_layer(toml.as_bytes(), kind, source(kind))
}

#[track_caller]
pub fn accepts(kind: LayerKind, toml: &str) -> PolicyLayer {
    match parse(kind, toml) {
        Ok(l) => l,
        Err(e) => panic!("expected {kind:?} layer to accept:\n{toml}\ngot: {e}"),
    }
}

#[track_caller]
pub fn rejects(kind: LayerKind, toml: &str, spec: &str) -> PolicyError {
    match parse(kind, toml) {
        Ok(_) => panic!("expected {kind:?} layer to reject ({spec}):\n{toml}"),
        Err(e) => {
            assert_eq!(e.spec, spec, "wrong rule for:\n{toml}\nerror: {e}");
            e
        }
    }
}

/// A sandbox of real directories: home, project, tmp, and muzzle's dirs under home.
pub struct World {
    pub _guard: tempfile::TempDir,
    pub home: PathBuf,
    pub project: PathBuf,
    pub tmp: PathBuf,
    pub loc: Locations,
}

impl World {
    pub fn new() -> World {
        let guard = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(guard.path()).unwrap();
        let home = base.join("home");
        let project = home.join("work/repo");
        let tmp = base.join("session-tmp");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir(project.join(".git")).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        let loc = Locations {
            home: home.clone(),
            config_dir: home.join(".config/muzzle"),
            state_dir: home.join(".local/state/muzzle"),
            cache_dir: home.join(".cache/muzzle"),
            cache_home: home.join(".cache"),
            data_home: home.join(".local/share"),
        };
        for d in [&loc.config_dir, &loc.state_dir, &loc.cache_dir] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        World {
            _guard: guard,
            home,
            project,
            tmp,
            loc,
        }
    }

    pub fn ctx(&self) -> LoadContext {
        LoadContext {
            project_root: self.project.clone(),
            locations: self.loc.clone(),
            tmp_dir: self.tmp.clone(),
            platform: Platform::host(),
            preset_hint: None,
            launch_env: EnvSnapshot::default(),
            interactive: true,
            trust_pin: None,
        }
    }

    /// Create `rel` (a directory) under home and return its path.
    pub fn mkdir(&self, rel: &str) -> PathBuf {
        let p = self.home.join(rel);
        fs::create_dir_all(&p).unwrap();
        p
    }

    pub fn write_user_config(&self, toml: &str) {
        let p = self.loc.config_dir.join("config.toml");
        fs::write(&p, toml).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    pub fn write_project_file(&self, toml: &str) {
        fs::write(self.project.join("muzzle.toml"), toml).unwrap();
    }

    /// Parse `toml` as a layer of `kind` with a location under this world.
    pub fn layer(&self, kind: LayerKind, toml: &str) -> PolicyLayer {
        let mut l = accepts(kind, toml);
        l.kind = Some(kind);
        l
    }
}

pub fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}
