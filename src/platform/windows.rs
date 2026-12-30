use crate::audit::asar::AsarArchive;
use crate::audit::rules::Severity;
use crate::platform::{
    merge_hosts_file_entries, normalize_ip, parse_version_tuple, ClaudePaths, InstalledPackage,
    OsProcessInfo, TcpEndpoint,
};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FALSE,
    INVALID_HANDLE_VALUE, MAX_PATH, SYSTEMTIME,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Diagnostics::Debug::Beep;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const STILL_ACTIVE: u32 = 259;
const WIN_PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const PS_AUMID: &str =
    r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe";

pub fn local_now_display() -> String {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

fn local_app_data_dir() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let profile =
                std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
            PathBuf::from(profile).join("AppData").join("Local")
        })
}

fn roaming_app_data_dir() -> PathBuf {
    std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let profile =
                std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
            PathBuf::from(profile).join("AppData").join("Roaming")
        })
}

pub fn get_claude_paths() -> ClaudePaths {
    let local_app_data = local_app_data_dir();
    let roaming_app_data = roaming_app_data_dir();

    let data_candidates = [
        local_app_data
            .join("Claude-Data")
            .join("claude_pzs8sxrjxfjjc"),
        local_app_data
            .join("Packages")
            .join("Claude_pzs8sxrjxfjjc")
            .join("LocalCache")
            .join("Roaming")
            .join("Claude"),
        roaming_app_data.join("Claude"),
    ];

    let data_root = data_candidates
        .iter()
        .find(|d| d.join("Local Storage").exists() || d.join("config.json").exists())
        .or_else(|| data_candidates.iter().find(|d| d.exists()))
        .cloned()
        .unwrap_or_else(|| {
            if local_app_data.join("AnthropicClaude").exists() {
                roaming_app_data.join("Claude")
            } else {
                data_candidates[0].clone()
            }
        });

    let log_candidates = [
        local_app_data.join("Claude").join("logs"),
        local_app_data
            .join("Packages")
            .join("Claude_pzs8sxrjxfjjc")
            .join("LocalCache")
            .join("Roaming")
            .join("Claude")
            .join("logs"),
        roaming_app_data.join("Claude").join("logs"),
    ];

    let logs_dir = log_candidates
        .iter()
        .find(|d| d.join("main.log").exists())
        .or_else(|| log_candidates.iter().find(|d| d.exists()))
        .cloned()
        .unwrap_or_else(|| {
            if data_root == roaming_app_data.join("Claude") {
                roaming_app_data.join("Claude").join("logs")
            } else {
                log_candidates[0].clone()
            }
        });

    ClaudePaths {
        logs_dir,
        data_root,
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn from_wide_slice(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    OsString::from_wide(&slice[..end])
        .to_string_lossy()
        .into_owned()
}

fn read_reg_sz(hkey: HKEY, value_name: &str) -> Option<String> {
    let wname = to_wide_null(value_name);
    let mut dtype: u32 = 0;
    let mut byte_len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            ptr::null_mut(),
            &mut dtype,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS || (dtype != REG_SZ && dtype != REG_EXPAND_SZ) || byte_len == 0 {
        return None;
    }
    let mut buf = vec![0u16; (byte_len as usize / 2) + 1];
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            ptr::null_mut(),
            &mut dtype,
            buf.as_mut_ptr() as *mut u8,
            &mut byte_len,
        )
    };
    if rc2 != ERROR_SUCCESS {
        return None;
    }
    Some(from_wide_slice(&buf))
}

fn read_asar_package_version(asar_path: &Path) -> Option<String> {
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
        .map(String::from)
}

fn collect_squirrel_claude_packages(candidates: &mut Vec<InstalledPackage>) {
    let squirrel_root = local_app_data_dir().join("AnthropicClaude");
    if !squirrel_root.exists() {
        return;
    }
    if let Ok(rd) = fs::read_dir(&squirrel_root) {
        for ent in rd.flatten() {
            let path = ent.path();
            if !path.is_dir() {
                continue;
            }
            let dir_name = ent.file_name().to_string_lossy().into_owned();
            let lower = dir_name.to_ascii_lowercase();
            if !lower.starts_with("app-") {
                continue;
            }
            let resources_dir = path.join("resources");
            let asar_path = resources_dir.join("app.asar");
            if !asar_path.exists() {
                continue;
            }
            let fallback_ver = dir_name[4..].to_string();
            let version = read_asar_package_version(&asar_path)
                .filter(|v| !v.is_empty())
                .unwrap_or(fallback_ver);
            candidates.push(InstalledPackage {
                name: "Claude".to_string(),
                package_full_name: format!("AnthropicClaude_{version}"),
                version,
                install_location: path,
                resources_dir,
            });
        }
    }
    let direct_res = squirrel_root.join("resources");
    let direct_asar = direct_res.join("app.asar");
    if direct_asar.exists() {
        let version = read_asar_package_version(&direct_asar).unwrap_or_else(|| "unknown".into());
        candidates.push(InstalledPackage {
            name: "Claude".to_string(),
            package_full_name: format!("AnthropicClaude_{version}"),
            version,
            install_location: squirrel_root,
            resources_dir: direct_res,
        });
    }
}

/// Win32 Registry MSIX lookup + Squirrel `%LOCALAPPDATA%\AnthropicClaude` discovery.
pub fn get_installed_claude_package() -> Option<InstalledPackage> {
    let mut candidates = Vec::new();

    let subkey = to_wide_null(
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
    );
    let mut root_key: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut root_key,
        )
    };
    if rc == ERROR_SUCCESS {
        let mut index: u32 = 0;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let erc = unsafe {
                RegEnumKeyExW(
                    root_key,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if erc == ERROR_NO_MORE_ITEMS {
                break;
            }
            index += 1;
            if erc != ERROR_SUCCESS {
                continue;
            }
            let pkg_full = from_wide_slice(&name_buf[..name_len as usize]);
            if !pkg_full.starts_with("Claude_") {
                continue;
            }
            let mut pkg_key: HKEY = ptr::null_mut();
            let wpkg = to_wide_null(&pkg_full);
            if unsafe { RegOpenKeyExW(root_key, wpkg.as_ptr(), 0, KEY_READ, &mut pkg_key) }
                == ERROR_SUCCESS
            {
                if let Some(root_folder) = read_reg_sz(pkg_key, "PackageRootFolder") {
                    let version = pkg_full.split('_').nth(1).unwrap_or("unknown").to_string();
                    let install_location = PathBuf::from(&root_folder);
                    let resources_dir = install_location.join("app").join("resources");
                    if install_location.exists() {
                        candidates.push(InstalledPackage {
                            name: "Claude".to_string(),
                            version,
                            package_full_name: pkg_full,
                            install_location,
                            resources_dir,
                        });
                    }
                }
                unsafe { RegCloseKey(pkg_key) };
            }
        }
        unsafe { RegCloseKey(root_key) };
    }

    collect_squirrel_claude_packages(&mut candidates);

    candidates.sort_by_key(|a| parse_version_tuple(&a.version));
    candidates.pop()
}

fn query_process_image_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(handle) };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(from_wide_slice(&buf[..len as usize]))
}

pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() {
        return false;
    }
    let mut code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
    unsafe { CloseHandle(handle) };
    ok != 0 && code == STILL_ACTIVE
}

pub fn is_watchdog_daemon_process(pid: u32) -> bool {
    if !is_process_alive(pid) {
        return false;
    }
    let exe_name = query_process_image_path(pid)
        .and_then(|p| {
            Path::new(&p)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .or_else(|| {
            snapshot_all_processes()
                .into_iter()
                .find(|p| p.pid == pid)
                .map(|p| p.name)
        });
    let Some(name) = exe_name else {
        return false;
    };
    matches!(
        name.to_ascii_lowercase().as_str(),
        "claude-watchdog-daemon.exe"
            | "claude-watchdog.exe"
            | "claude-watchdog-daemon"
            | "claude-watchdog"
    )
}

pub fn terminate_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, FALSE, pid) };
    if handle.is_null() {
        return false;
    }
    let ok = unsafe { TerminateProcess(handle, 1) };
    unsafe { CloseHandle(handle) };
    ok != 0
}

fn snapshot_all_processes() -> Vec<OsProcessInfo> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut list = Vec::new();
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let name = from_wide_slice(&entry.szExeFile[..MAX_PATH as usize]);
            list.push(OsProcessInfo {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                name,
                exe_path: None,
                command_line: None,
            });
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    list
}

fn is_claude_desktop_exe(path: &str) -> bool {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    if !lower.ends_with(r"\claude.exe") || lower.contains("claude-watchdog") {
        return false;
    }
    // Never match Claude Code CLI (`.local\bin\claude.exe`, npm/nodejs, scoop, cargo, bun, etc.)
    for cli_marker in [
        r"\.local\",
        r"\nodejs\",
        r"\npm\",
        r"\nvm\",
        r"\pnpm\",
        r"\yarn\",
        r"\scoop\",
        r"\cargo\",
        r"\bun\",
    ] {
        if lower.contains(cli_marker) {
            return false;
        }
    }
    lower.contains(r"windowsapps\claude_")
        || lower.contains(r"\anthropicclaude\app-")
        || lower.ends_with(r"\anthropicclaude\claude.exe")
}

pub fn find_claude_processes_and_children() -> (Vec<u32>, Vec<OsProcessInfo>) {
    let all = snapshot_all_processes();
    let my_pid = std::process::id();
    let mut claude_pids = HashSet::new();

    for p in &all {
        if p.pid != my_pid
            && p.name.eq_ignore_ascii_case("claude.exe")
            && query_process_image_path(p.pid).is_some_and(|path| is_claude_desktop_exe(&path))
        {
            claude_pids.insert(p.pid);
        }
    }

    if claude_pids.is_empty() {
        return (Vec::new(), Vec::new());
    }

    // Propagate multi-hop descendants so grandchild recon tools are inspected too,
    // while keeping `claude_pids` strictly restricted to verified Claude Desktop binaries.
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

    let mut children = Vec::new();
    for mut p in all {
        if tree_pids.contains(&p.pid) && !claude_pids.contains(&p.pid) {
            p.exe_path = query_process_image_path(p.pid);
            children.push(p);
        }
    }

    let mut pids: Vec<u32> = claude_pids.into_iter().collect();
    pids.sort();
    (pids, children)
}

pub fn kill_claude_desktop_processes() -> Vec<u32> {
    let (claude_pids, _) = find_claude_processes_and_children();
    let mut killed = Vec::new();
    for pid in claude_pids {
        if terminate_pid(pid) {
            killed.push(pid);
        }
    }
    killed
}

fn fetch_extended_tcp_table(family: u32) -> Option<(Vec<u64>, usize)> {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(
            ptr::null_mut(),
            &mut size,
            FALSE,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return None;
    }

    for _ in 0..4 {
        let u64_len = (size as usize + 128).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; u64_len];
        let mut cap = (buf.len() * std::mem::size_of::<u64>()) as u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut cap,
                FALSE,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_SUCCESS {
            return Some((buf, cap as usize));
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = cap;
            continue;
        }
        return None;
    }
    None
}

pub fn get_tcp_connections_for_pids(pids: &[u32]) -> Vec<TcpEndpoint> {
    if pids.is_empty() {
        return Vec::new();
    }
    let pid_set: HashSet<u32> = pids.iter().copied().collect();
    let mut out = Vec::new();

    if let Some((buf, byte_len)) = fetch_extended_tcp_table(AF_INET as u32)
        .filter(|(_, len)| *len >= std::mem::size_of::<u32>())
    {
        let table_ptr = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let raw_count = unsafe { (*table_ptr).dwNumEntries as usize };
        let max_rows = byte_len.saturating_sub(std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let count = raw_count.min(max_rows);
        let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table) as *const MIB_TCPROW_OWNER_PID };

        for i in 0..count {
            let row = unsafe { &*rows_ptr.add(i) };
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            let state = row.dwState as i32;
            if state != MIB_TCP_STATE_ESTAB && state != MIB_TCP_STATE_SYN_SENT {
                continue;
            }
            let ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            let port = u16::from_be(row.dwRemotePort as u16);
            out.push(TcpEndpoint {
                owning_pid: row.dwOwningPid,
                remote_ip: IpAddr::V4(ip),
                remote_port: port,
                remote_host: None,
            });
        }
    }

    if let Some((buf, byte_len)) = fetch_extended_tcp_table(AF_INET6 as u32)
        .filter(|(_, len)| *len >= std::mem::size_of::<u32>())
    {
        let table_ptr = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
        let raw_count = unsafe { (*table_ptr).dwNumEntries as usize };
        let max_rows = byte_len.saturating_sub(std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        let count = raw_count.min(max_rows);
        let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table) as *const MIB_TCP6ROW_OWNER_PID };

        for i in 0..count {
            let row = unsafe { &*rows_ptr.add(i) };
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            let state = row.dwState as i32;
            if state != MIB_TCP_STATE_ESTAB && state != MIB_TCP_STATE_SYN_SENT {
                continue;
            }
            let ip = normalize_ip(IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)));
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            let port = u16::from_be(row.dwRemotePort as u16);
            out.push(TcpEndpoint {
                owning_pid: row.dwOwningPid,
                remote_ip: ip,
                remote_port: port,
                remote_host: None,
            });
        }
    }

    out
}

pub fn play_alert_beep(severity: Severity) {
    match severity {
        Severity::Critical => {
            unsafe { Beep(1200, 180) };
            thread::sleep(Duration::from_millis(70));
            unsafe { Beep(900, 180) };
            thread::sleep(Duration::from_millis(70));
            unsafe { Beep(1450, 320) };
        }
        Severity::Warning => {
            unsafe { Beep(1000, 200) };
            thread::sleep(Duration::from_millis(70));
            unsafe { Beep(1250, 200) };
        }
        Severity::Info => {}
    }
}

pub fn show_topmost_critical_popup(title: String, message: String) {
    thread::spawn(move || {
        let wtitle = to_wide_null(&title);
        let wmsg = to_wide_null(&message);
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wmsg.as_ptr(),
                wtitle.as_ptr(),
                MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND,
            );
        }
    });
}

fn encode_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if (ch as u32) < 0x20 && ch != '\t' && ch != '\n' && ch != '\r' {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn run_hidden_powershell_with_env(script: &str, envs: &[(&str, &str)]) -> Option<String> {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n$ErrorActionPreference = 'SilentlyContinue'\n{script}"
    );
    let encoded = encode_utf16le_base64(&wrapped);
    let mut cmd = Command::new(WIN_PS);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-EncodedCommand",
        &encoded,
    ])
    .creation_flags(CREATE_NO_WINDOW);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn run_hidden_powershell(script: &str) -> Option<String> {
    run_hidden_powershell_with_env(script, &[])
}

pub fn send_desktop_notification(title: &str, body: &str, severity: Severity, sound: bool) {
    let scenario_attr = if severity == Severity::Critical {
        r#" scenario="alarm""#
    } else {
        ""
    };
    let audio_xml = if !sound {
        r#"<audio silent="true"/>"#
    } else if severity == Severity::Critical {
        r#"<audio src="ms-winsoundevent:Notification.Looping.Alarm" loop="false"/>"#
    } else if severity == Severity::Warning {
        r#"<audio src="ms-winsoundevent:Notification.Reminder"/>"#
    } else {
        r#"<audio src="ms-winsoundevent:Notification.Default"/>"#
    };

    let xml = format!(
        r#"<toast{scenario_attr}><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual>{audio_xml}</toast>"#,
        xml_escape(title),
        xml_escape(body),
    );

    // Static script reading environment variables — zero untrusted text interpolated into PS code.
    const TOAST_SCRIPT: &str = r#"
$xml = $env:CW_TOAST_XML
$aumid = $env:CW_TOAST_AUMID
if (-not $xml -or -not $aumid) { exit 1 }
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$doc = New-Object Windows.Data.Xml.Dom.XmlDocument
$doc.LoadXml($xml)
$toast = New-Object Windows.UI.Notifications.ToastNotification $doc
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid).Show($toast)
"#;
    let _ = run_hidden_powershell_with_env(
        TOAST_SCRIPT,
        &[("CW_TOAST_XML", &xml), ("CW_TOAST_AUMID", PS_AUMID)],
    );
}

pub fn query_command_lines_for_pids(pids: &[u32]) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if pids.is_empty() {
        return map;
    }
    let filter = pids
        .iter()
        .map(|p| format!("ProcessId={p}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let script = format!(
        "@(Get-CimInstance Win32_Process -Filter \"{filter}\" | Select-Object ProcessId, CommandLine) | ConvertTo-Json -Compress"
    );
    let Some(json_str) = run_hidden_powershell(&script) else {
        return map;
    };
    if json_str.is_empty() {
        return map;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
        let items: Vec<&serde_json::Value> = match &val {
            serde_json::Value::Array(arr) => arr.iter().collect(),
            serde_json::Value::Object(_) => vec![&val],
            _ => Vec::new(),
        };
        for item in items {
            if let (Some(pid), Some(cmd)) = (
                item.get("ProcessId").and_then(|v| v.as_u64()),
                item.get("CommandLine").and_then(|v| v.as_str()),
            ) {
                map.insert(pid as u32, cmd.to_string());
            }
        }
    }
    map
}

pub fn query_dns_cache_map() -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let hosts_path = PathBuf::from(sys_root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts");
    merge_hosts_file_entries(&hosts_path, &mut map);

    let script = "@(Get-DnsClientCache | Where-Object { $_.Data -and $_.Entry } | Select-Object Data, Entry) | ConvertTo-Json -Compress";
    let Some(json_str) = run_hidden_powershell(script) else {
        return map;
    };
    if json_str.is_empty() {
        return map;
    }

    let mut cname_to_aliases: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
        let items: Vec<&serde_json::Value> = match &val {
            serde_json::Value::Array(arr) => arr.iter().collect(),
            serde_json::Value::Object(_) => vec![&val],
            _ => Vec::new(),
        };
        for item in items {
            if let (Some(data), Some(entry)) = (
                item.get("Data").and_then(|v| v.as_str()),
                item.get("Entry").and_then(|v| v.as_str()),
            ) {
                let entry_norm = entry.trim().trim_end_matches('.').to_ascii_lowercase();
                let data_trimmed = data.trim();
                if entry_norm.is_empty() || data_trimmed.is_empty() {
                    continue;
                }
                if let Ok(parsed_ip) = data_trimmed.parse::<IpAddr>() {
                    let ip = normalize_ip(parsed_ip);
                    if ip.is_loopback() || ip.is_unspecified() {
                        continue;
                    }
                    let list = map.entry(ip.to_string()).or_default();
                    if !list.contains(&entry_norm) {
                        list.push(entry_norm);
                    }
                } else {
                    let cname_target = data_trimmed.trim_end_matches('.').to_ascii_lowercase();
                    if !cname_target.is_empty() && cname_target != entry_norm {
                        let aliases = cname_to_aliases.entry(cname_target).or_default();
                        if !aliases.contains(&entry_norm) {
                            aliases.push(entry_norm);
                        }
                    }
                }
            }
        }
    }

    // Resolve multi-hop CNAME chains (e.g. api.fpjs.io -> *.cloudfront.net -> IP)
    if !cname_to_aliases.is_empty() {
        for names in map.values_mut() {
            let mut frontier = names.clone();
            for _ in 0..8 {
                let mut next_frontier = Vec::new();
                for target in &frontier {
                    if let Some(aliases) = cname_to_aliases.get(target) {
                        for alias in aliases {
                            if !names.contains(alias) {
                                names.push(alias.clone());
                                next_frontier.push(alias.clone());
                            }
                        }
                    }
                }
                if next_frontier.is_empty() {
                    break;
                }
                frontier = next_frontier;
            }
        }
    }

    map
}

pub fn open_in_file_manager(target: &Path) {
    let _ = Command::new("explorer.exe")
        .arg(target)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

pub fn launch_detached_daemon(project_root: &Path) -> Result<(), String> {
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        candidates.push(dir.join("claude-watchdog-daemon.exe"));
    }
    candidates.push(project_root.join("claude-watchdog-daemon.exe"));
    candidates.push(
        project_root
            .join("target")
            .join("release")
            .join("claude-watchdog-daemon.exe"),
    );

    let daemon_exe = candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| "未找到 claude-watchdog-daemon.exe，请先编译或打包应用。".to_string())?;

    Command::new(&daemon_exe)
        .current_dir(project_root)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("启动守护进程失败: {e}"))?;
    Ok(())
}

pub fn query_autostart_status() -> (bool, String) {
    let out = run_hidden_powershell(
        r#"
$t = Get-ScheduledTask -TaskName 'ClaudeWatchdog' -ErrorAction SilentlyContinue
if ($t) {
    $act = ($t.Actions | Select-Object -First 1).Execute
    Write-Output "TASK|$($t.State)|$act"
    exit 0
}
$lnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'ClaudeWatchdog.lnk'
if (Test-Path $lnk) {
    Write-Output "STARTUP|Ready|$lnk"
    exit 0
}
Write-Output "NONE"
"#,
    )
    .unwrap_or_else(|| "NONE".into());

    if let Some(rest) = out.strip_prefix("TASK|") {
        let parts: Vec<&str> = rest.split('|').collect();
        let state = parts.first().copied().unwrap_or("Ready");
        let target = parts.get(1).copied().unwrap_or("");
        if state.eq_ignore_ascii_case("Disabled") {
            (false, format!("计划任务已禁用 ({state}) · {target}"))
        } else {
            (true, format!("计划任务已启用 ({state}) · {target}"))
        }
    } else if let Some(rest) = out.strip_prefix("STARTUP|") {
        (true, format!("启动目录快捷方式已启用 ({rest})"))
    } else {
        (false, "未注册开机自启".to_string())
    }
}

pub fn run_autostart_script(project_root: &Path, install: bool) -> Result<String, String> {
    let script_name = if install {
        "install-autostart.ps1"
    } else {
        "uninstall-autostart.ps1"
    };
    let mut candidates = vec![
        project_root.join(script_name),
        project_root
            .join("scripts")
            .join("windows")
            .join(script_name),
    ];
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                candidates.push(dir.join(script_name));
                candidates.push(dir.join("scripts").join("windows").join(script_name));
                cur = dir.parent();
            }
        }
    }
    let script_path = candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| format!("找不到脚本: {script_name}"))?;
    let out = Command::new(WIN_PS)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .current_dir(project_root)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行脚本失败: {e}"))?;

    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            "脚本执行失败".into()
        } else {
            stderr
        })
    }
}

pub fn spawn_directory_watcher<F>(dir: PathBuf, on_change: F)
where
    F: Fn(&str) + Send + 'static,
{
    thread::spawn(move || {
        let wpath = to_wide_null(&dir.to_string_lossy());
        let handle = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return;
        }

        let mut buf = vec![0u32; 4096];
        let filter =
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
        let fname_offset = std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);

        loop {
            let mut bytes_returned: u32 = 0;
            let ok = unsafe {
                ReadDirectoryChangesW(
                    handle,
                    buf.as_mut_ptr() as *mut _,
                    (buf.len() * std::mem::size_of::<u32>()) as u32,
                    FALSE,
                    filter,
                    &mut bytes_returned,
                    ptr::null_mut(),
                    None,
                )
            };
            if ok == 0 {
                thread::sleep(Duration::from_secs(2));
                continue;
            }
            if bytes_returned == 0 {
                continue;
            }

            let base_ptr = buf.as_ptr() as *const u8;
            let mut offset: usize = 0;
            loop {
                if offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() > bytes_returned as usize
                {
                    break;
                }
                let info = unsafe { &*(base_ptr.add(offset) as *const FILE_NOTIFY_INFORMATION) };
                let name_bytes = info.FileNameLength as usize;
                if offset
                    .checked_add(fname_offset)
                    .and_then(|n| n.checked_add(name_bytes))
                    .is_none_or(|end| end > bytes_returned as usize)
                {
                    break;
                }
                let name_chars = name_bytes / 2;
                let name_ptr = ptr::addr_of!(info.FileName) as *const u16;
                let name_slice = unsafe { std::slice::from_raw_parts(name_ptr, name_chars) };
                let filename = OsString::from_wide(name_slice)
                    .to_string_lossy()
                    .into_owned();
                on_change(&filename);

                if info.NextEntryOffset == 0 {
                    break;
                }
                let Some(next) = offset.checked_add(info.NextEntryOffset as usize) else {
                    break;
                };
                if (next & (std::mem::align_of::<FILE_NOTIFY_INFORMATION>() - 1)) != 0 {
                    break;
                }
                offset = next;
            }
        }
    });
}
