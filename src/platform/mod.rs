use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[derive(Debug, Clone)]
pub struct InstalledPackage {
    pub name: String,
    pub version: String,
    pub package_full_name: String,
    pub install_location: PathBuf,
    pub resources_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ClaudePaths {
    pub logs_dir: PathBuf,
    pub data_root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct OsProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub command_line: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TcpEndpoint {
    pub owning_pid: u32,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub remote_host: Option<String>,
}

pub fn platform_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        "Other"
    }
}

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub(crate) fn merge_hosts_file_entries(path: &Path, map: &mut HashMap<String, Vec<String>>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines() {
        let uncommented = line.split('#').next().unwrap_or("").trim();
        if uncommented.is_empty() {
            continue;
        }
        let mut tokens = uncommented.split_whitespace();
        let Some(ip_tok) = tokens.next() else {
            continue;
        };
        let Ok(parsed_ip) = ip_tok.parse::<IpAddr>() else {
            continue;
        };
        let ip = normalize_ip(parsed_ip);
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let ip_key = ip.to_string();
        for host_tok in tokens {
            let host = host_tok.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || host == "localhost" {
                continue;
            }
            let list = map.entry(ip_key.clone()).or_default();
            if !list.contains(&host) {
                list.push(host);
            }
        }
    }
}

/// Pure-Rust UTC calendar conversion (Howard Hinnant civil-from-days), zero OS/crate deps.
fn utc_parts() -> (i32, u32, u32, u32, u32, u32, u32) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32, hour, minute, second, millis)
}

pub fn utc_now_rfc3339() -> String {
    let (y, m, d, hh, mm, ss, ms) = utc_parts();
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{ms:03}Z")
}

pub fn utc_now_filename_stamp() -> String {
    let (y, m, d, hh, mm, ss, ms) = utc_parts();
    format!("{y:04}-{m:02}-{d:02}T{hh:02}-{mm:02}-{ss:02}-{ms:03}Z")
}

pub fn parse_version_tuple(v: &str) -> Vec<u64> {
    v.split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect()
}

pub fn open_github_release_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://github.com/rime187/claude-watchdog/")
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '`'))
    {
        return Err("拒绝打开非官方 GitHub Release 链接".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("explorer.exe")
            .arg(trimmed)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("无法打开默认浏览器: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        let mut child = std::process::Command::new("/usr/bin/open")
            .args(["--", trimmed])
            .spawn()
            .map_err(|e| format!("无法打开默认浏览器: {e}"))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let mut child = std::process::Command::new("xdg-open")
            .args(["--", trimmed])
            .spawn()
            .map_err(|e| format!("无法打开默认浏览器: {e}"))?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err(format!(
            "当前系统不支持自动打开浏览器，请手动访问: {trimmed}"
        ))
    }
}
