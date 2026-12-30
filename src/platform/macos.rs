use crate::audit::asar::AsarArchive;
use crate::audit::rules::Severity;
use crate::platform::{
    merge_hosts_file_entries, normalize_ip, utc_now_rfc3339, ClaudePaths, InstalledPackage,
    OsProcessInfo, TcpEndpoint,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, SystemTime};

const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;

extern "C" {
    fn proc_pidpath(pid: i32, buffer: *mut u8, buffersize: u32) -> i32;
}

fn reap_child_async(mut child: Child) {
    thread::spawn(move || {
        let _ = child.wait();
    });
}

fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/"))
}

pub fn local_now_display() -> String {
    Command::new("date")
        .arg("+%Y-%m-%d %H:%M:%S")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(utc_now_rfc3339)
}

pub fn get_claude_paths() -> ClaudePaths {
    let home = home_dir();
    ClaudePaths {
        logs_dir: home.join("Library").join("Logs").join("Claude"),
        data_root: home
            .join("Library")
            .join("Application Support")
            .join("Claude"),
    }
}

fn read_asar_version(asar_path: &Path) -> Option<String> {
    let mut asar = AsarArchive::open(asar_path).ok()?;
    let entry = asar
        .entries
        .iter()
        .find(|e| e.path == "package.json")
        .cloned()?;
    let txt = asar.read_string(&entry).ok()??;
    let v = serde_json::from_str::<serde_json::Value>(&txt).ok()?;
    v.get("version").and_then(|x| x.as_str()).map(String::from)
}

fn read_plist_version(app_bundle: &Path) -> Option<String> {
    let plist = app_bundle.join("Contents").join("Info.plist");
    if let Ok(raw) = fs::read_to_string(&plist) {
        static VER_RE: OnceLock<Regex> = OnceLock::new();
        let re = VER_RE.get_or_init(|| {
            Regex::new(r"<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>").unwrap()
        });
        if let Some(cap) = re.captures(&raw) {
            return cap.get(1).map(|m| m.as_str().trim().to_string());
        }
    }
    // Fallback for binary plists via macOS built-in plutil
    if let Some(out) = Command::new("/usr/bin/plutil")
        .args(["-extract", "CFBundleShortVersionString", "raw", "-o", "-"])
        .arg(&plist)
        .output()
        .ok()
        .filter(|o| o.status.success())
    {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !v.is_empty() {
            return Some(v);
        }
    }
    // Fallback: package.json inside app.asar
    let asar_path = app_bundle
        .join("Contents")
        .join("Resources")
        .join("app.asar");
    read_asar_version(&asar_path)
}

pub fn get_installed_claude_package() -> Option<InstalledPackage> {
    let candidates = [
        PathBuf::from("/Applications/Claude.app"),
        home_dir().join("Applications").join("Claude.app"),
    ];
    for app_dir in candidates {
        let resources_dir = app_dir.join("Contents").join("Resources");
        if resources_dir.join("app.asar").exists() {
            let version = read_plist_version(&app_dir).unwrap_or_else(|| "unknown".into());
            return Some(InstalledPackage {
                name: "Claude".to_string(),
                package_full_name: format!("Claude.app_{version}"),
                version,
                install_location: app_dir,
                resources_dir,
            });
        }
    }
    None
}

fn query_proc_pidpath_fast(pid: u32) -> Option<String> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut buf = [0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe { proc_pidpath(pid as i32, buf.as_mut_ptr(), PROC_PIDPATHINFO_MAXSIZE) };
    if len <= 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn resolve_pid_exe_path(pid: u32) -> Option<String> {
    if let Some(path) = query_proc_pidpath_fast(pid) {
        return Some(path);
    }
    let out = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(out) = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "state="])
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let state = String::from_utf8_lossy(&out.stdout);
    let trimmed = state.trim();
    !trimmed.is_empty() && !trimmed.starts_with('Z')
}

pub fn is_watchdog_daemon_process(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(out) = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "state=,comm="])
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let trimmed = line.trim();
    let Some((state, comm)) = trimmed.split_once(char::is_whitespace) else {
        return false;
    };
    if state.starts_with('Z') {
        return false;
    }
    let full = query_proc_pidpath_fast(pid).unwrap_or_else(|| comm.trim().to_string());
    let base = Path::new(&full)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(comm.trim());
    matches!(base, "claude-watchdog-daemon" | "claude-watchdog")
}

pub fn terminate_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let term_ok = Command::new("/bin/kill")
        .args(["-15", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if term_ok {
        for _ in 0..5 {
            if !is_process_alive(pid) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    Command::new("/bin/kill")
        .args(["-9", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        || !is_process_alive(pid)
}

fn is_claude_desktop_macos_exe(pid: u32, my_pid: u32, exe_path: &str) -> bool {
    if pid == 0 || pid == my_pid {
        return false;
    }
    let base = Path::new(exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if base.to_ascii_lowercase().starts_with("claude-watchdog") {
        return false;
    }
    exe_path.contains("/Claude.app/Contents/MacOS/")
        || exe_path.contains("/Claude.app/Contents/Frameworks/")
}

pub fn find_claude_processes_and_children() -> (Vec<u32>, Vec<OsProcessInfo>) {
    let Ok(out) = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,args="])
        .output()
    else {
        return (Vec::new(), Vec::new());
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let my_pid = std::process::id();
    let mut all = Vec::new();
    let mut claude_pids = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pid_s, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let rest = rest.trim_start();
        let (ppid_s, args_raw) = match rest.split_once(char::is_whitespace) {
            Some((p, a)) => (p, a),
            None => (rest, ""),
        };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        let Ok(ppid) = ppid_s.parse::<u32>() else {
            continue;
        };
        let args = args_raw.trim().to_string();

        // Resolve real executable binary path via libSystem proc_pidpath (ps comm= fallback if needed)
        // — never classify Claude Desktop from full CLI arguments so Claude Code CLI & editors are safe.
        let exe_opt = query_proc_pidpath_fast(pid).or_else(|| {
            if args.contains("/Claude.app/Contents/") {
                resolve_pid_exe_path(pid)
            } else {
                None
            }
        });

        if exe_opt
            .as_deref()
            .is_some_and(|p| is_claude_desktop_macos_exe(pid, my_pid, p))
        {
            claude_pids.insert(pid);
        }

        let fallback_token = args.split_whitespace().next().unwrap_or("");
        let name_source = exe_opt.as_deref().unwrap_or(fallback_token);
        let name = Path::new(name_source)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| name_source.to_string());

        all.push(OsProcessInfo {
            pid,
            parent_pid: ppid,
            name,
            exe_path: exe_opt,
            command_line: Some(args),
        });
    }

    if claude_pids.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut tree_pids = claude_pids.clone();
    loop {
        let mut added = false;
        for p in &all {
            if p.pid != 0
                && p.pid != my_pid
                && !tree_pids.contains(&p.pid)
                && tree_pids.contains(&p.parent_pid)
            {
                tree_pids.insert(p.pid);
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    let children = all
        .into_iter()
        .filter(|p| tree_pids.contains(&p.pid) && !claude_pids.contains(&p.pid))
        .collect();
    let mut pids: Vec<u32> = claude_pids.into_iter().collect();
    pids.sort();
    (pids, children)
}

pub fn kill_claude_desktop_processes() -> Vec<u32> {
    let (pids, _) = find_claude_processes_and_children();
    let mut killed = Vec::new();
    for pid in pids {
        if terminate_pid(pid) {
            killed.push(pid);
        }
    }
    killed
}

fn parse_lsof_remote_endpoint(remote: &str) -> Option<(IpAddr, u16)> {
    let clean = remote.split('(').next().unwrap_or(remote).trim();
    let (host_part, port_s) = clean.rsplit_once(':')?;
    let port = port_s.parse::<u16>().ok()?;
    let raw_host = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_part);
    let ip_str = raw_host.split('%').next().unwrap_or(raw_host);
    let ip = normalize_ip(ip_str.parse::<IpAddr>().ok()?);
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    Some((ip, port))
}

pub fn get_tcp_connections_for_pids(pids: &[u32]) -> Vec<TcpEndpoint> {
    if pids.is_empty() {
        return Vec::new();
    }
    let pid_arg = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    // Pass -n and -P so lsof never sends external reverse-DNS PTR queries over the network.
    let Ok(out) = Command::new("/usr/sbin/lsof")
        .args([
            "-n",
            "-P",
            "-Fn",
            "-iTCP",
            "-sTCP:ESTABLISHED,SYN_SENT",
            "-a",
            "-p",
            &pid_arg,
        ])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut endpoints = Vec::new();
    let mut current_pid: u32 = 0;

    for line in text.lines() {
        if let Some(p) = line
            .strip_prefix('p')
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            current_pid = p;
        } else if let Some(net_str) = line.strip_prefix('n') {
            if current_pid == 0 {
                continue;
            }
            let Some((_, remote)) = net_str.split_once("->") else {
                continue;
            };
            let Some((remote_ip, remote_port)) = parse_lsof_remote_endpoint(remote) else {
                continue;
            };
            endpoints.push(TcpEndpoint {
                owning_pid: current_pid,
                remote_ip,
                remote_port,
                remote_host: None,
            });
        }
    }
    endpoints
}

pub fn query_command_lines_for_pids(pids: &[u32]) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if pids.is_empty() {
        return map;
    }
    let pid_arg = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    if let Ok(out) = Command::new("/bin/ps")
        .args(["-p", &pid_arg, "-o", "pid=,args="])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if let Some((pid, args)) = trimmed
                .split_once(char::is_whitespace)
                .and_then(|(p, a)| Some((p.parse::<u32>().ok()?, a)))
            {
                map.insert(pid, args.trim().to_string());
            }
        }
    }
    map
}

pub fn query_dns_cache_map() -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    merge_hosts_file_entries(Path::new("/etc/hosts"), &mut map);
    map
}

fn osascript_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\n', '\r'], " ")
}

pub fn play_alert_beep(severity: Severity) {
    let sound = match severity {
        Severity::Critical => "/System/Library/Sounds/Sosumi.aiff",
        Severity::Warning => "/System/Library/Sounds/Ping.aiff",
        Severity::Info => return,
    };
    if let Ok(child) = Command::new("/usr/bin/afplay").arg(sound).spawn() {
        reap_child_async(child);
    }
}

pub fn send_desktop_notification(title: &str, body: &str, severity: Severity, sound: bool) {
    let sound_clause = if !sound {
        ""
    } else if severity == Severity::Critical {
        r#" sound name "Sosumi""#
    } else {
        r#" sound name "Ping""#
    };
    let script = format!(
        r#"display notification "{}" with title "{}"{}"#,
        osascript_escape(body),
        osascript_escape(title),
        sound_clause
    );
    let _ = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output();
}

pub fn show_topmost_critical_popup(title: String, message: String) {
    thread::spawn(move || {
        let script = format!(
            r#"display alert "{}" message "{}" as critical buttons {{"知道了"}}"#,
            osascript_escape(&title),
            osascript_escape(&message)
        );
        let _ = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output();
    });
}

pub fn open_in_file_manager(target: &Path) {
    if let Ok(child) = Command::new("/usr/bin/open").arg(target).spawn() {
        reap_child_async(child);
    }
}

pub fn launch_detached_daemon(project_root: &Path) -> Result<(), String> {
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        candidates.push(dir.join("claude-watchdog-daemon"));
    }
    candidates.push(project_root.join("claude-watchdog-daemon"));
    candidates.push(
        project_root
            .join("target")
            .join("release")
            .join("claude-watchdog-daemon"),
    );

    let daemon_bin = candidates.into_iter().find(|p| p.exists()).ok_or_else(|| {
        "未找到 claude-watchdog-daemon，请先执行 cargo build --release 或打包脚本。".to_string()
    })?;

    let child = Command::new(&daemon_bin)
        .current_dir(project_root)
        .env("CLAUDE_WATCHDOG_HOME", project_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("启动守护进程失败: {e}"))?;
    reap_child_async(child);
    Ok(())
}

pub fn query_autostart_status() -> (bool, String) {
    let agents_dir = home_dir().join("Library").join("LaunchAgents");
    let primary = agents_dir.join("io.github.claude-watchdog.app.plist");
    if primary.exists() {
        return (true, format!("LaunchAgent 已启用 · {}", primary.display()));
    }
    let legacy = agents_dir.join("com.claude.watchdog.plist");
    if legacy.exists() {
        return (
            true,
            format!("LaunchAgent 已启用 (旧标识) · {}", legacy.display()),
        );
    }
    (false, "未注册 macOS 登录自启 (LaunchAgent)".into())
}

pub fn run_autostart_script(project_root: &Path, install: bool) -> Result<String, String> {
    let name = if install {
        "install-autostart.sh"
    } else {
        "uninstall-autostart.sh"
    };
    let mut candidates = vec![
        project_root.join(name),
        project_root.join("scripts").join("macos").join(name),
    ];
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                candidates.push(dir.join(name));
                candidates.push(dir.join("scripts").join("macos").join(name));
                cur = dir.parent();
            }
        }
    }
    let script = candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| format!("找不到脚本: {name}"))?;

    let out = Command::new("/bin/bash")
        .arg(&script)
        .current_dir(project_root)
        .env("CLAUDE_WATCHDOG_HOME", project_root)
        .output()
        .map_err(|e| format!("执行脚本失败: {e}"))?;

    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Lightweight cross-platform directory change watcher for macOS (1.5s stat diff, zero extra C deps).
pub fn spawn_directory_watcher<F>(dir: PathBuf, on_change: F)
where
    F: Fn(&str) + Send + 'static,
{
    thread::spawn(move || {
        let snapshot = |d: &Path| -> HashMap<String, (u64, Option<SystemTime>)> {
            let mut map = HashMap::new();
            if let Ok(rd) = fs::read_dir(d) {
                for ent in rd.flatten() {
                    if let Ok(meta) = ent.metadata() {
                        map.insert(
                            ent.file_name().to_string_lossy().into_owned(),
                            (meta.len(), meta.modified().ok()),
                        );
                    }
                }
            }
            map
        };
        let mut prev = snapshot(&dir);
        loop {
            thread::sleep(Duration::from_millis(1500));
            let curr = snapshot(&dir);
            for (name, sig) in &curr {
                if prev.get(name) != Some(sig) {
                    on_change(name);
                }
            }
            prev = curr;
        }
    });
}
