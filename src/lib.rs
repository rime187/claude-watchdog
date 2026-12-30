pub mod audit;
pub mod monitor;
pub mod platform;
pub mod ui;
pub mod updater;

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WatchdogConfig {
    pub auto_kill_on_critical: bool,
    pub alert_sound: bool,
    pub show_blocking_popup_on_critical: bool,
    pub toast_on_clean_update: bool,
    pub package_poll_interval_ms: u64,
    pub runtime_poll_interval_ms: u64,
    pub storage_scan_interval_ms: u64,
    pub alert_cooldown_ms: u64,
    pub known_workers: Vec<String>,
    pub suspicious_domains: Vec<String>,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            auto_kill_on_critical: true,
            alert_sound: true,
            show_blocking_popup_on_critical: true,
            toast_on_clean_update: true,
            package_poll_interval_ms: 30_000,
            runtime_poll_interval_ms: 10_000,
            storage_scan_interval_ms: 30_000,
            alert_cooldown_ms: 300_000,
            known_workers: vec![
                "cli-first-run",
                "cowork-search",
                "file-index",
                "git",
                "heavy-work",
                "sandbox-status",
                "settings-sandbox-status",
                "system-certificates",
                "text-masking",
                "transcript-find",
                "transcript-image",
                "version-run",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            suspicious_domains: vec![
                "sift.com",
                "siftscience.com",
                "fpjs.io",
                "fingerprintjs.com",
                "fingerprint.com",
                "arkoselabs.com",
                "datadome.co",
                "perimeterx.net",
                "px-cloud.net",
                "iovation.com",
                "threatmetrix.com",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }
}

pub fn load_config(project_root: &Path) -> WatchdogConfig {
    let path = project_root.join("config.json");
    if !path.exists() {
        return WatchdogConfig::default();
    }
    match fs::read_to_string(&path) {
        Ok(raw) => match serde_json::from_str::<WatchdogConfig>(&raw) {
            Ok(cfg) => cfg,
            Err(err) => {
                eprintln!(
                    "[claude-watchdog] 警告: 解析配置文件 {} 失败 ({err})；已回退至安全默认配置 (autoKillOnCritical=false)。",
                    path.display()
                );
                WatchdogConfig {
                    auto_kill_on_critical: false,
                    ..WatchdogConfig::default()
                }
            }
        },
        Err(err) => {
            eprintln!(
                "[claude-watchdog] 警告: 读取配置文件 {} 失败 ({err})；已回退至安全默认配置 (autoKillOnCritical=false)。",
                path.display()
            );
            WatchdogConfig {
                auto_kill_on_critical: false,
                ..WatchdogConfig::default()
            }
        }
    }
}

pub fn save_config(project_root: &Path, config: &WatchdogConfig) -> Result<(), String> {
    fs::create_dir_all(project_root).map_err(|e| e.to_string())?;
    let path = project_root.join("config.json");
    let tmp_path = project_root.join("config.json.tmp");
    let json = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
    fs::write(&tmp_path, &json).map_err(|e| e.to_string())?;
    if fs::rename(&tmp_path, &path).is_err() {
        let res = fs::write(&path, &json).map_err(|e| e.to_string());
        let _ = fs::remove_file(&tmp_path);
        return res;
    }
    Ok(())
}

fn seed_bundled_config(bundled_dir: &Path, state_root: &Path) {
    let target_cfg = state_root.join("config.json");
    if !target_cfg.exists() {
        let bundled_cfg = bundled_dir.join("config.json");
        if bundled_cfg.is_file() {
            let _ = fs::copy(bundled_cfg, target_cfg);
        }
    }
}

fn macos_user_state_dir() -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(trimmed)
            .join("Library")
            .join("Application Support")
            .join("ClaudeWatchdog"),
    )
}

fn linux_user_state_dir() -> Option<PathBuf> {
    if let Ok(xdg_state) = std::env::var("XDG_STATE_HOME") {
        let trimmed = xdg_state.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("claude-watchdog"));
        }
    }
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(trimmed)
            .join(".local")
            .join("share")
            .join("claude-watchdog"),
    )
}

pub fn resolve_project_root_from(
    env_home: Option<&str>,
    exe_path: Option<&Path>,
    cwd: Option<&Path>,
) -> PathBuf {
    if let Some(raw_env) = env_home {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let _ = fs::create_dir_all(&p);
            return p;
        }
    }

    if let Some(exe) = exe_path {
        if let Some(exe_dir) = exe.parent() {
            let exe_norm = exe_dir.to_string_lossy().replace('\\', "/");

            if exe_norm.contains(".app/Contents/MacOS")
                || exe_norm.starts_with("/Volumes/")
                || exe_norm.contains("/AppTranslocation/")
            {
                if let Some(state_root) = macos_user_state_dir() {
                    let _ = fs::create_dir_all(&state_root);
                    seed_bundled_config(exe_dir, &state_root);
                    return state_root;
                }
            }

            let is_linux_system_dir = exe_norm == "/usr"
                || exe_norm.starts_with("/usr/")
                || exe_norm == "/opt"
                || exe_norm.starts_with("/opt/")
                || exe_norm.starts_with("/snap/")
                || exe_norm.starts_with("/tmp/.mount_")
                || exe_norm.starts_with("/var/lib/flatpak/");
            if is_linux_system_dir {
                if let Some(state_root) = linux_user_state_dir() {
                    let _ = fs::create_dir_all(&state_root);
                    seed_bundled_config(exe_dir, &state_root);
                    return state_root;
                }
            }

            if exe_dir.join("config.json").is_file() {
                return exe_dir.to_path_buf();
            }
        }

        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                if dir.join("config.json").is_file() && dir.join("Cargo.toml").is_file() {
                    return dir.to_path_buf();
                }
                cur = dir.parent();
            }
        }
    }

    if let Some(dir) = cwd {
        let cargo_toml = dir.join("Cargo.toml");
        if cargo_toml.is_file() {
            if let Ok(raw) = fs::read_to_string(&cargo_toml) {
                if raw.contains("claude-watchdog") {
                    return dir.to_path_buf();
                }
            }
        }
    }

    if let Some(exe) = exe_path {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }

    PathBuf::from(".")
}

/// Resolve project root directory:
/// 1) CLAUDE_WATCHDOG_HOME env var if set & non-empty (created automatically)
/// 2) User state directory when running inside a macOS .app bundle or Linux read-only system prefix,
///    or executable's own directory if config.json exists right next to it (portable standalone bundle)
/// 3) Parent ancestors of current executable containing both config.json and Cargo.toml
/// 4) Current working directory only if Cargo.toml belongs to claude-watchdog
/// 5) Executable directory fallback
pub fn resolve_project_root() -> PathBuf {
    let env_home = std::env::var("CLAUDE_WATCHDOG_HOME").ok();
    let exe = std::env::current_exe().ok();
    #[cfg(unix)]
    let exe = exe.map(|p| fs::canonicalize(&p).unwrap_or(p));
    let cwd = std::env::current_dir().ok();
    resolve_project_root_from(env_home.as_deref(), exe.as_deref(), cwd.as_deref())
}
