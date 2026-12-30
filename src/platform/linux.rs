use crate::audit::asar::AsarArchive;
use crate::audit::rules::Severity;
use crate::platform::{
    merge_hosts_file_entries, normalize_ip, utc_now_rfc3339, ClaudePaths, InstalledPackage,
    OsProcessInfo, TcpEndpoint,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime};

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

fn xdg_config_home() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join(".config"))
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
    let config_home = xdg_config_home();
    let flatpak_config = home_dir()
        .join(".var")
        .join("app")
        .join("com.anthropic.Claude")
        .join("config")
        .join("Claude");
    let candidates = [
        config_home.join("Claude"),
        flatpak_config,
        config_home.join("claude-desktop"),
    ];

    let data_root = candidates
        .iter()
        .find(|d| d.join("Local Storage").exists() || d.join("config.json").exists())
        .or_else(|| candidates.iter().find(|d| d.exists()))
        .cloned()
        .unwrap_or_else(|| candidates[0].clone());

    ClaudePaths {
        logs_dir: data_root.join("logs"),
        data_root,
    }
}

fn read_asar_version(asar_path: &Path) -> Option<String> {
    let mut asar = AsarArchive::open(asar_path).ok()?;
    let pkg_entry = asar
        .entries
        .iter()
        .find(|e| e.path == "package.json")
        .cloned()?;
    let txt = asar.read_string(&pkg_entry).ok()??;
    let val = serde_json::from_str::<serde_json::Value>(&txt).ok()?;
    val.get("version")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

pub fn get_installed_claude_package() -> Option<InstalledPackage> {
    let home = home_dir();
    let candidate_roots = [
        PathBuf::from("/usr/lib/claude-desktop"),
        PathBuf::from("/usr/share/claude-desktop"),
        PathBuf::from("/opt/Claude"),
        PathBuf::from("/opt/claude-desktop"),
        home.join(".local/share/claude-desktop"),
        PathBuf::from("/var/lib/flatpak/app/com.anthropic.Claude/current/active/files"),
        home.join(".local/share/flatpak/app/com.anthropic.Claude/current/active/files"),
    ];

    for root in candidate_roots {
        let resource_candidates = [
            root.join("resources"),
            root.join("app").join("resources"),
            root.join("lib").join("claude-desktop").join("resources"),
            root.clone(),
        ];
        for res_dir in resource_candidates {
            let asar = res_dir.join("app.asar");
            if asar.exists() {
                let version = read_asar_version(&asar).unwrap_or_else(|| "unknown".into());
                return Some(InstalledPackage {
                    name: "Claude".to_string(),
                    package_full_name: format!("claude-desktop_{version}"),
                    version,
                    install_location: root,
                    resources_dir: res_dir,
                });
            }
        }
    }
    None
}

fn read_proc_state_and_ppid(pid: u32) -> Option<(char, u32)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Format: pid (comm with possible spaces/parens) state ppid ...
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let mut fields = after.split_whitespace();
    let state_ch = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    Some((state_ch, ppid))
}

pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    matches!(read_proc_state_and_ppid(pid), Some((state, _)) if state != 'Z')
}

pub fn is_watchdog_daemon_process(pid: u32) -> bool {
    if !is_process_alive(pid) {
        return false;
    }
    if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
        let raw = exe.to_string_lossy();
        let clean = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
        if Path::new(clean)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|base| matches!(base, "claude-watchdog-daemon" | "claude-watchdog"))
        {
            return true;
        }
    }
    if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
        let c = comm.trim();
        // Linux TASK_COMM_LEN truncates "claude-watchdog-daemon" to 15 chars ("claude-watchdog").
        if matches!(c, "claude-watchdog" | "claude-watchdog-daemon") {
            return true;
        }
    }
    false
}

pub fn terminate_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let term_ok = Command::new("kill")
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
    Command::new("kill")
        .args(["-9", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        || !is_process_alive(pid)
}

fn read_proc_cmdline(pid: u32) -> String {
    let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return String::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn has_flatpak_claude_env(pid: u32) -> bool {
    let Ok(bytes) = fs::read(format!("/proc/{pid}/environ")) else {
        return false;
    };
    bytes
        .split(|&b| b == 0)
        .any(|entry| entry.eq_ignore_ascii_case(b"FLATPAK_ID=com.anthropic.Claude"))
}

fn is_electron_runtime_binary(base: &str) -> bool {
    base == "electron"
        || base.starts_with("electron-")
        || base.starts_with("electron1")
        || base.starts_with("electron2")
        || base.starts_with("electron3")
        || base.starts_with("electron4")
}

fn is_claude_desktop_linux_proc(pid: u32, my_pid: u32, exe: &str, cmdline: &str) -> bool {
    if pid == 0 || pid == my_pid {
        return false;
    }
    let exe_clean = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    let exe_l = exe_clean.to_ascii_lowercase();
    let base = Path::new(&exe_l)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if base.starts_with("claude-watchdog") {
        return false;
    }

    if exe_l.ends_with("/claude-desktop") || exe_l.contains("/claude-desktop/") {
        return true;
    }

    // For /opt/Claude/claude or /opt/claude/claude, require an Electron resources/app.asar bundle
    // so a standalone Claude Code CLI placed in /opt/claude/ is never misidentified.
    if exe_l.starts_with("/opt/claude/")
        && base == "claude"
        && (Path::new("/opt/Claude/resources/app.asar").exists()
            || Path::new("/opt/claude/resources/app.asar").exists())
    {
        return true;
    }

    // Flatpak sandboxed com.anthropic.Claude
    if exe_l.starts_with("/app/")
        && (exe_l.contains("/claude-desktop")
            || ((base == "claude" || is_electron_runtime_binary(base))
                && has_flatpak_claude_env(pid)))
    {
        return true;
    }

    // System Electron runtime launching claude-desktop's app.asar (never match editors/grep/CLI!)
    let cmd_l = cmdline.to_ascii_lowercase();
    is_electron_runtime_binary(base)
        && (cmd_l.contains("claude-desktop/app.asar")
            || cmd_l.contains("claude-desktop/resources/app.asar"))
}

/// Pure /proc process & descendant-tree scan on Linux (zero subprocesses, < 1ms).
pub fn find_claude_processes_and_children() -> (Vec<u32>, Vec<OsProcessInfo>) {
    let Ok(rd) = fs::read_dir("/proc") else {
        return (Vec::new(), Vec::new());
    };
    let my_pid = std::process::id();
    let mut all = Vec::new();
    let mut claude_pids = HashSet::new();

    for ent in rd.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Some((state, ppid)) = read_proc_state_and_ppid(pid) else {
            continue;
        };
        if state == 'Z' {
            continue;
        }
        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        let cmdline = read_proc_cmdline(pid);
        let name = exe
            .as_deref()
            .map(|p| p.strip_suffix(" (deleted)").unwrap_or(p))
            .and_then(|p| Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| {
                fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|s| s.trim().to_string())
            })
            .unwrap_or_default();

        if is_claude_desktop_linux_proc(pid, my_pid, exe.as_deref().unwrap_or(""), &cmdline) {
            claude_pids.insert(pid);
        }

        all.push(OsProcessInfo {
            pid,
            parent_pid: ppid,
            name,
            exe_path: exe,
            command_line: Some(cmdline),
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

fn parse_proc_net_ipv4(ip_hex: &str) -> Option<IpAddr> {
    let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(ip_u32.to_ne_bytes())))
}

fn parse_proc_net_ipv6(ip_hex: &str) -> Option<IpAddr> {
    if ip_hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
        octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    Some(normalize_ip(IpAddr::V6(Ipv6Addr::from(octets))))
}

fn collect_proc_tcp_table(
    path: &str,
    ipv6: bool,
    inode_to_pid: &HashMap<u64, u32>,
    endpoints: &mut Vec<TcpEndpoint>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        // State 01 = ESTABLISHED, 02 = SYN_SENT
        if cols[3] != "01" && cols[3] != "02" {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        let Some(&pid) = inode_to_pid.get(&inode) else {
            continue;
        };
        let Some((ip_hex, port_hex)) = cols[2].split_once(':') else {
            continue;
        };
        let Some(ip) = (if ipv6 {
            parse_proc_net_ipv6(ip_hex)
        } else {
            parse_proc_net_ipv4(ip_hex)
        }) else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        endpoints.push(TcpEndpoint {
            owning_pid: pid,
            remote_ip: ip,
            remote_port: port,
            remote_host: None,
        });
    }
}

/// Pure /proc/net/{tcp,tcp6} + /proc/<pid>/fd socket inode scan on Linux (zero subprocesses).
pub fn get_tcp_connections_for_pids(pids: &[u32]) -> Vec<TcpEndpoint> {
    if pids.is_empty() {
        return Vec::new();
    }
    let mut inode_to_pid: HashMap<u64, u32> = HashMap::new();
    for &pid in pids {
        let Ok(rd) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for ent in rd.flatten() {
            if let Ok(target) = fs::read_link(ent.path()) {
                let s = target.to_string_lossy();
                if let Some(inode) = s
                    .strip_prefix("socket:[")
                    .and_then(|x| x.strip_suffix(']'))
                    .and_then(|x| x.parse::<u64>().ok())
                {
                    inode_to_pid.insert(inode, pid);
                }
            }
        }
    }
    if inode_to_pid.is_empty() {
        return Vec::new();
    }

    let mut endpoints = Vec::new();
    collect_proc_tcp_table("/proc/net/tcp", false, &inode_to_pid, &mut endpoints);
    collect_proc_tcp_table("/proc/net/tcp6", true, &inode_to_pid, &mut endpoints);
    endpoints
}

pub fn query_command_lines_for_pids(pids: &[u32]) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for &pid in pids {
        let cmd = read_proc_cmdline(pid);
        if !cmd.is_empty() {
            map.insert(pid, cmd);
        }
    }
    map
}

pub fn query_dns_cache_map() -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    merge_hosts_file_entries(Path::new("/etc/hosts"), &mut map);
    map
}

pub fn play_alert_beep(severity: Severity) {
    let sound = match severity {
        Severity::Critical => "/usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga",
        Severity::Warning => "/usr/share/sounds/freedesktop/stereo/bell.oga",
        Severity::Info => return,
    };
    if Path::new(sound).exists() {
        if let Ok(child) = Command::new("paplay").arg(sound).spawn() {
            reap_child_async(child);
            return;
        }
        if let Ok(child) = Command::new("pw-play").arg(sound).spawn() {
            reap_child_async(child);
            return;
        }
    }
    if let Ok(child) = Command::new("canberra-gtk-play")
        .args(["-i", "bell"])
        .spawn()
    {
        reap_child_async(child);
    }
}

pub fn send_desktop_notification(title: &str, body: &str, severity: Severity, _sound: bool) {
    let urgency = match severity {
        Severity::Critical => "critical",
        Severity::Warning => "normal",
        Severity::Info => "low",
    };
    let _ = Command::new("notify-send")
        .args(["-u", urgency, "-a", "Claude Watchdog", "--", title, body])
        .output();
}

pub fn show_topmost_critical_popup(title: String, message: String) {
    thread::spawn(move || {
        if Command::new("zenity")
            .args([
                "--error",
                "--no-markup",
                "--title",
                &title,
                "--text",
                &message,
                "--width=460",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return;
        }
        if Command::new("kdialog")
            .args(["--title", &title, "--error", &message])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return;
        }
        let _ = Command::new("xmessage")
            .args(["-center", &format!("{title}\n\n{message}")])
            .status();
    });
}

pub fn open_in_file_manager(target: &Path) {
    if let Ok(child) = Command::new("xdg-open").arg(target).spawn() {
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
    let config_home = xdg_config_home();
    let systemd_unit = config_home
        .join("systemd")
        .join("user")
        .join("claude-watchdog.service");
    if systemd_unit.exists() {
        return (
            true,
            format!("systemd --user 服务已配置 · {}", systemd_unit.display()),
        );
    }
    let xdg_desktop = config_home
        .join("autostart")
        .join("claude-watchdog-daemon.desktop");
    if xdg_desktop.exists() {
        return (
            true,
            format!("XDG Autostart 已配置 · {}", xdg_desktop.display()),
        );
    }
    (false, "未注册 Linux 登录自启".into())
}

pub fn run_autostart_script(project_root: &Path, install: bool) -> Result<String, String> {
    let name = if install {
        "install-autostart.sh"
    } else {
        "uninstall-autostart.sh"
    };
    let mut candidates = vec![
        project_root.join(name),
        project_root.join("scripts").join("linux").join(name),
    ];
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                candidates.push(dir.join(name));
                candidates.push(dir.join("scripts").join("linux").join(name));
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
