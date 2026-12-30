use crate::audit::rules::{audit_package, capture_baseline, Baseline, Finding, Severity};
use crate::load_config;
use crate::monitor::alerter::{
    append_watchdog_log, dispatch_alert, reset_critical_popup_guard, AlertDispatchResult,
};
use crate::monitor::runtime::{
    audit_claude_local_data, audit_log_file_tail, get_claude_paths, inspect_live_claude_runtime,
    LiveRuntimeReport, LogTailer,
};
use crate::platform::{
    get_installed_claude_package, is_watchdog_daemon_process, platform_label,
    send_desktop_notification, spawn_directory_watcher, terminate_pid, utc_now_rfc3339,
    InstalledPackage,
};
use crate::WatchdogConfig;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonPidFile {
    pub pid: u32,
    pub started_at: String,
    pub binary: String,
}

pub struct OneShotResult {
    pub pkg: Option<InstalledPackage>,
    pub baseline_version: Option<String>,
    pub live_runtime: LiveRuntimeReport,
    pub findings: Vec<Finding>,
    pub alert_result: Option<AlertDispatchResult>,
}

#[derive(Debug, Clone)]
pub enum BaselineLoadState {
    Loaded(Box<Baseline>),
    Missing,
    Corrupt(String),
}

type FileMtimeSig = (u64, Option<SystemTime>);

fn file_mtime_sig(path: &Path) -> Option<FileMtimeSig> {
    fs::metadata(path)
        .ok()
        .map(|m| (m.len(), m.modified().ok()))
}

fn package_files_sig(pkg: &InstalledPackage) -> (Option<FileMtimeSig>, Option<FileMtimeSig>) {
    (
        file_mtime_sig(&pkg.resources_dir.join("app.asar")),
        file_mtime_sig(&pkg.resources_dir.join("ion-dist.asar")),
    )
}

fn daemon_pid_path(project_root: &Path) -> PathBuf {
    project_root.join("state").join("daemon.pid")
}

fn daemon_stop_path(project_root: &Path) -> PathBuf {
    project_root.join("state").join("daemon.stop")
}

pub fn load_baseline_state(project_root: &Path) -> BaselineLoadState {
    let path = project_root.join("baseline.json");
    if !path.exists() {
        return BaselineLoadState::Missing;
    }
    match fs::read_to_string(&path) {
        Ok(raw) => match serde_json::from_str::<Baseline>(&raw) {
            Ok(b) => BaselineLoadState::Loaded(Box::new(b)),
            Err(e) => BaselineLoadState::Corrupt(format!("{}: {e}", path.display())),
        },
        Err(e) => BaselineLoadState::Corrupt(format!("{}: {e}", path.display())),
    }
}

pub fn load_baseline(project_root: &Path) -> Option<Baseline> {
    match load_baseline_state(project_root) {
        BaselineLoadState::Loaded(b) => Some(*b),
        BaselineLoadState::Missing | BaselineLoadState::Corrupt(_) => None,
    }
}

pub fn save_baseline(project_root: &Path, baseline: &Baseline) -> Result<PathBuf, String> {
    fs::create_dir_all(project_root).map_err(|e| e.to_string())?;
    let out = project_root.join("baseline.json");
    let tmp = project_root.join("baseline.json.tmp");
    let json = serde_json::to_string_pretty(baseline).map_err(|e| e.to_string())?;
    fs::write(&tmp, &json).map_err(|e| e.to_string())?;
    if fs::rename(&tmp, &out).is_err() {
        let res = fs::write(&out, &json).map_err(|e| e.to_string());
        let _ = fs::remove_file(&tmp);
        res?;
    }
    Ok(out)
}

pub fn get_daemon_status(project_root: &Path) -> (bool, Option<DaemonPidFile>) {
    let pid_path = daemon_pid_path(project_root);
    let Ok(raw) = fs::read_to_string(&pid_path) else {
        return (false, None);
    };
    let Ok(info) = serde_json::from_str::<DaemonPidFile>(&raw) else {
        let _ = fs::remove_file(&pid_path);
        return (false, None);
    };
    if is_watchdog_daemon_process(info.pid) {
        (true, Some(info))
    } else {
        let _ = fs::remove_file(&pid_path);
        (false, None)
    }
}

pub fn stop_daemon(project_root: &Path) -> Result<Option<u32>, String> {
    let pid_path = daemon_pid_path(project_root);
    let stop_path = daemon_stop_path(project_root);
    let (running, info) = get_daemon_status(project_root);
    if !running {
        let _ = fs::remove_file(&stop_path);
        return Ok(None);
    }
    let pid = info.unwrap().pid;

    let _ = fs::create_dir_all(project_root.join("state"));
    let _ = fs::write(&stop_path, utc_now_rfc3339());

    let deadline = Instant::now() + Duration::from_millis(1_100);
    while Instant::now() < deadline {
        if !is_watchdog_daemon_process(pid) {
            let _ = fs::remove_file(&pid_path);
            let _ = fs::remove_file(&stop_path);
            append_watchdog_log(
                project_root,
                "INFO",
                &format!("守护进程已通过优雅停止信号退出 (PID={pid})"),
            );
            return Ok(Some(pid));
        }
        thread::sleep(Duration::from_millis(40));
    }

    if !is_watchdog_daemon_process(pid) {
        let _ = fs::remove_file(&pid_path);
        let _ = fs::remove_file(&stop_path);
        return Ok(Some(pid));
    }

    if terminate_pid(pid) {
        let _ = fs::remove_file(&pid_path);
        let _ = fs::remove_file(&stop_path);
        append_watchdog_log(
            project_root,
            "INFO",
            &format!("守护进程已通过 stop 命令终止 (PID={pid})"),
        );
        Ok(Some(pid))
    } else {
        let _ = fs::remove_file(&stop_path);
        Err(format!("无法终止进程 PID={pid}"))
    }
}

pub fn run_one_shot_scan(
    project_root: &Path,
    source: &str,
    silent: bool,
    dry_run: bool,
) -> OneShotResult {
    let config = load_config(project_root);
    let baseline_state = load_baseline_state(project_root);
    let paths = get_claude_paths();
    let pkg = get_installed_claude_package();

    let mut findings = Vec::new();
    let mut baseline_corrupt = false;
    let mut baseline = match baseline_state {
        BaselineLoadState::Loaded(b) => Some(*b),
        BaselineLoadState::Missing => None,
        BaselineLoadState::Corrupt(err) => {
            baseline_corrupt = true;
            append_watchdog_log(
                project_root,
                "WARNING",
                &format!("baseline.json 损坏或无法解析，已拒绝自动覆盖: {err}"),
            );
            findings.push(Finding {
                severity: Severity::Warning,
                rule_id: "BASELINE_CORRUPT".into(),
                title: "本地基线文件 baseline.json 损坏（已拒绝自动覆盖，请人工复核后执行 baseline 重建）".into(),
                detail: err,
            });
            None
        }
    };

    if let Some(ref p) = pkg {
        let ephemeral_base;
        let base = if let Some(ref b) = baseline {
            b
        } else if baseline_corrupt {
            // Do NOT overwrite corrupt baseline.json on disk; still run absolute rule checks in-memory
            ephemeral_base = capture_baseline(&p.install_location, &p.version);
            &ephemeral_base
        } else {
            let captured = capture_baseline(&p.install_location, &p.version);
            match save_baseline(project_root, &captured) {
                Ok(_) => append_watchdog_log(
                    project_root,
                    "INFO",
                    &format!("已自动初始化基线 baseline.json (v{})", p.version),
                ),
                Err(err) => append_watchdog_log(
                    project_root,
                    "WARNING",
                    &format!("自动保存基线 baseline.json 失败: {err}"),
                ),
            }
            baseline = Some(captured);
            baseline.as_ref().unwrap()
        };
        let audit = audit_package(&p.install_location, base, &p.version);
        findings.extend(audit.findings);
    }

    findings.extend(audit_claude_local_data(&paths.data_root));
    findings.extend(audit_log_file_tail(
        &paths.logs_dir.join("main.log"),
        &config.known_workers,
        256 * 1024,
    ));

    let mut seen_ips = HashSet::new();
    let mut dns_cache = HashMap::new();
    let live_runtime =
        inspect_live_claude_runtime(&config.suspicious_domains, &mut seen_ips, &mut dns_cache);
    findings.extend(live_runtime.findings.clone());

    let alert_result = if !findings.is_empty() && !silent {
        let ver = pkg
            .as_ref()
            .map(|p| p.version.as_str())
            .unwrap_or("unknown");
        dispatch_alert(project_root, &config, source, ver, &findings, dry_run)
    } else {
        None
    };

    OneShotResult {
        pkg,
        baseline_version: baseline.map(|b| b.package_version),
        live_runtime,
        findings,
        alert_result,
    }
}

enum WatchSignal {
    LogActivity,
    DataActivity,
    ClaudeConfigActivity,
    StopRequested,
}

fn filter_new_findings(
    findings: Vec<Finding>,
    recent: &mut HashMap<String, Instant>,
    cooldown_ms: u64,
) -> Vec<Finding> {
    let now = Instant::now();
    let cooldown = Duration::from_millis(cooldown_ms);
    recent.retain(|_, ts| now.duration_since(*ts) < cooldown);
    let mut fresh = Vec::new();
    for f in findings {
        let fp = format!("{}|{}|{}", f.severity.as_str(), f.rule_id, f.title);
        let allowed = recent
            .get(&fp)
            .map(|last| now.duration_since(*last) >= cooldown)
            .unwrap_or(true);
        if allowed {
            recent.insert(fp, now);
            fresh.push(f);
        }
    }
    fresh
}

#[allow(clippy::too_many_arguments)]
fn check_package(
    project_root: &Path,
    config: &WatchdogConfig,
    reason: &str,
    baseline: &mut Option<Baseline>,
    baseline_corrupt: &mut bool,
    baseline_sig: &mut Option<FileMtimeSig>,
    last_audited_pkg: &mut Option<String>,
    last_audited_files: &mut Option<(Option<FileMtimeSig>, Option<FileMtimeSig>)>,
    recent: &mut HashMap<String, Instant>,
) {
    let Some(pkg) = get_installed_claude_package() else {
        return;
    };
    if baseline.is_none() && !*baseline_corrupt {
        let cap = capture_baseline(&pkg.install_location, &pkg.version);
        if let Err(err) = save_baseline(project_root, &cap) {
            append_watchdog_log(
                project_root,
                "WARNING",
                &format!("保存自动捕获基线失败: {err}"),
            );
        } else {
            append_watchdog_log(
                project_root,
                "INFO",
                &format!("已自动捕获基线 v{}", pkg.version),
            );
        }
        *baseline_sig = file_mtime_sig(&project_root.join("baseline.json"));
        *baseline = Some(cap);
    }

    let cur_files_sig = package_files_sig(&pkg);
    let is_version_change = last_audited_pkg
        .as_deref()
        .map(|prev| prev != pkg.package_full_name)
        .unwrap_or(false);
    let is_files_modified = last_audited_files
        .as_ref()
        .map(|prev| *prev != cur_files_sig)
        .unwrap_or(false);
    let should_scan = last_audited_pkg.is_none()
        || is_version_change
        || is_files_modified
        || reason == "update-hint";
    if !should_scan {
        return;
    }

    let effective_reason = if !is_version_change && is_files_modified && reason == "poll" {
        "file-modified"
    } else {
        reason
    };

    append_watchdog_log(
        project_root,
        "INFO",
        &format!(
            "开始审计安装包 {} (原因: {effective_reason})",
            pkg.package_full_name
        ),
    );
    let ephemeral_base;
    let base_ref = match baseline {
        Some(ref b) => b,
        None => {
            ephemeral_base = capture_baseline(&pkg.install_location, &pkg.version);
            &ephemeral_base
        }
    };
    let audit = audit_package(&pkg.install_location, base_ref, &pkg.version);
    *last_audited_pkg = Some(pkg.package_full_name.clone());
    *last_audited_files = Some(cur_files_sig);

    if !audit.findings.is_empty() {
        let fresh = filter_new_findings(audit.findings, recent, config.alert_cooldown_ms);
        if !fresh.is_empty() {
            dispatch_alert(
                project_root,
                config,
                &format!("package-audit:{effective_reason}"),
                &pkg.version,
                &fresh,
                false,
            );
        }
    } else {
        append_watchdog_log(
            project_root,
            "INFO",
            &format!("安装包 {} 审计通过，未发现异常。", pkg.package_full_name),
        );
        if is_version_change && config.toast_on_clean_update {
            send_desktop_notification(
                &format!("✅ Claude Desktop 已更新至 {}", pkg.version),
                "Watchdog 自动审计通过：未发现隐藏监测模块、新增敏感原生接口或复活的采集脚本。",
                Severity::Info,
                false,
            );
        }
    }
}

pub fn start_daemon(project_root: &Path) {
    let state_dir = project_root.join("state");
    let _ = fs::create_dir_all(&state_dir);

    let (running, existing) = get_daemon_status(project_root);
    let my_pid = std::process::id();
    if running {
        if let Some(info) = existing {
            if info.pid != my_pid {
                return;
            }
        }
    }

    let pid_path = daemon_pid_path(project_root);
    let stop_path = daemon_stop_path(project_root);
    let _ = fs::remove_file(&stop_path);

    let pid_info = DaemonPidFile {
        pid: my_pid,
        started_at: utc_now_rfc3339(),
        binary: std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "claude-watchdog-daemon".into()),
    };
    if let Ok(js) = serde_json::to_string_pretty(&pid_info) {
        let _ = fs::write(&pid_path, js);
    }

    let config_path = project_root.join("config.json");
    let baseline_path = project_root.join("baseline.json");
    let mut config_sig = file_mtime_sig(&config_path);
    let mut baseline_sig = file_mtime_sig(&baseline_path);

    let mut config = load_config(project_root);
    let paths = get_claude_paths();

    let mut recent_alerts: HashMap<String, Instant> = HashMap::new();
    let mut baseline_corrupt = false;
    let mut baseline = match load_baseline_state(project_root) {
        BaselineLoadState::Loaded(b) => Some(*b),
        BaselineLoadState::Missing => None,
        BaselineLoadState::Corrupt(err) => {
            baseline_corrupt = true;
            append_watchdog_log(
                project_root,
                "WARNING",
                &format!("启动时发现 baseline.json 损坏，已拒绝自动覆盖: {err}"),
            );
            let f = filter_new_findings(
                vec![Finding {
                    severity: Severity::Warning,
                    rule_id: "BASELINE_CORRUPT".into(),
                    title: "本地基线文件 baseline.json 损坏（未自动覆盖，请人工重建）".into(),
                    detail: err,
                }],
                &mut recent_alerts,
                config.alert_cooldown_ms,
            );
            if !f.is_empty() {
                dispatch_alert(
                    project_root,
                    &config,
                    "daemon:startup",
                    "unknown",
                    &f,
                    false,
                );
            }
            None
        }
    };

    let mut last_audited_pkg_full: Option<String> = None;
    let mut last_audited_files_sig: Option<(Option<FileMtimeSig>, Option<FileMtimeSig>)> = None;
    let mut seen_remote_ips: HashSet<String> = HashSet::new();
    let mut dns_cache: HashMap<String, Vec<String>> = HashMap::new();

    append_watchdog_log(
        project_root,
        "INFO",
        &format!(
            "Claude Watchdog (Rust / {}) 后台常驻启动成功 (PID={my_pid}, autoKillOnCritical={})",
            platform_label(),
            config.auto_kill_on_critical
        ),
    );

    // Initial startup audit
    check_package(
        project_root,
        &config,
        "startup",
        &mut baseline,
        &mut baseline_corrupt,
        &mut baseline_sig,
        &mut last_audited_pkg_full,
        &mut last_audited_files_sig,
        &mut recent_alerts,
    );
    {
        let f = filter_new_findings(
            audit_claude_local_data(&paths.data_root),
            &mut recent_alerts,
            config.alert_cooldown_ms,
        );
        if !f.is_empty() {
            let ver = last_audited_pkg_full.as_deref().unwrap_or("unknown");
            dispatch_alert(project_root, &config, "local-data:startup", ver, &f, false);
        }
        let rt = inspect_live_claude_runtime(
            &config.suspicious_domains,
            &mut seen_remote_ips,
            &mut dns_cache,
        );
        let rf = filter_new_findings(rt.findings, &mut recent_alerts, config.alert_cooldown_ms);
        if !rf.is_empty() {
            let ver = last_audited_pkg_full.as_deref().unwrap_or("unknown");
            dispatch_alert(
                project_root,
                &config,
                "live-runtime:startup",
                ver,
                &rf,
                false,
            );
        }
    }

    let (tx, rx) = mpsc::channel::<WatchSignal>();

    {
        let tx_state = tx.clone();
        spawn_directory_watcher(state_dir.clone(), move |filename| {
            if filename.eq_ignore_ascii_case("daemon.stop") {
                let _ = tx_state.send(WatchSignal::StopRequested);
            }
        });
    }

    if paths.logs_dir.exists() {
        let tx_log = tx.clone();
        spawn_directory_watcher(paths.logs_dir.clone(), move |filename| {
            let lower = filename.to_ascii_lowercase();
            if lower == "main.log" || lower == "claude.ai-web.log" {
                let _ = tx_log.send(WatchSignal::LogActivity);
            }
        });
    }

    if paths.data_root.exists() {
        let tx_data = tx.clone();
        spawn_directory_watcher(paths.data_root.clone(), move |filename| {
            if filename.eq_ignore_ascii_case("config.json") {
                let _ = tx_data.send(WatchSignal::ClaudeConfigActivity);
            } else {
                let _ = tx_data.send(WatchSignal::DataActivity);
            }
        });
    }

    let mut tailers = vec![
        LogTailer::new(paths.logs_dir.join("main.log"), &config.known_workers, true),
        LogTailer::new(
            paths.logs_dir.join("claude.ai-web.log"),
            &config.known_workers,
            true,
        ),
    ];

    let log_interval = Duration::from_secs(5);
    let meta_reload_interval = Duration::from_secs(2);

    let mut last_pkg_poll = Instant::now();
    let mut last_rt_poll = Instant::now();
    let mut last_storage_poll = Instant::now();
    let mut last_log_poll = Instant::now();
    let mut last_meta_reload = Instant::now();
    let mut pending_pkg_check_at: Option<Instant> = None;
    let mut pending_data_check_at: Option<Instant> = None;
    let mut pending_log_check = false;

    loop {
        if stop_path.exists() {
            append_watchdog_log(
                project_root,
                "INFO",
                &format!("收到停止信号 (state/daemon.stop)，守护进程退出 (PID={my_pid})"),
            );
            let _ = fs::remove_file(&pid_path);
            let _ = fs::remove_file(&stop_path);
            return;
        }

        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(sig) => {
                let mut got_stop = matches!(sig, WatchSignal::StopRequested);
                let mut got_log = matches!(sig, WatchSignal::LogActivity);
                let mut got_data = matches!(sig, WatchSignal::DataActivity);
                let mut got_cfg = matches!(sig, WatchSignal::ClaudeConfigActivity);
                while let Ok(more) = rx.try_recv() {
                    match more {
                        WatchSignal::StopRequested => got_stop = true,
                        WatchSignal::LogActivity => got_log = true,
                        WatchSignal::DataActivity => got_data = true,
                        WatchSignal::ClaudeConfigActivity => got_cfg = true,
                    }
                }
                if got_stop || stop_path.exists() {
                    append_watchdog_log(
                        project_root,
                        "INFO",
                        &format!("收到停止信号 (state/daemon.stop)，守护进程退出 (PID={my_pid})"),
                    );
                    let _ = fs::remove_file(&pid_path);
                    let _ = fs::remove_file(&stop_path);
                    return;
                }
                if got_log {
                    pending_log_check = true;
                }
                if got_data {
                    pending_data_check_at = Some(Instant::now() + Duration::from_secs(2));
                }
                if got_cfg {
                    pending_pkg_check_at = Some(Instant::now() + Duration::from_secs(3));
                    pending_data_check_at = Some(Instant::now() + Duration::from_secs(2));
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {}
        }

        let now = Instant::now();

        // 0. Hot-reload Watchdog config.json & baseline.json on disk modification
        if now.duration_since(last_meta_reload) >= meta_reload_interval {
            last_meta_reload = now;

            let cur_cfg_sig = file_mtime_sig(&config_path);
            if cur_cfg_sig != config_sig {
                config_sig = cur_cfg_sig;
                config = load_config(project_root);
                for t in &mut tailers {
                    t.set_known_workers(&config.known_workers);
                }
                append_watchdog_log(project_root, "INFO", "已热重载配置文件 config.json");
            }

            let cur_base_sig = file_mtime_sig(&baseline_path);
            if cur_base_sig != baseline_sig {
                baseline_sig = cur_base_sig;
                match load_baseline_state(project_root) {
                    BaselineLoadState::Loaded(b) => {
                        let ver = b.package_version.clone();
                        baseline = Some(*b);
                        baseline_corrupt = false;
                        last_audited_files_sig = None;
                        reset_critical_popup_guard();
                        append_watchdog_log(
                            project_root,
                            "INFO",
                            &format!("已热重载基线文件 baseline.json (v{ver})"),
                        );
                    }
                    BaselineLoadState::Missing => {
                        baseline = None;
                        baseline_corrupt = false;
                        last_audited_files_sig = None;
                    }
                    BaselineLoadState::Corrupt(err) => {
                        baseline_corrupt = true;
                        append_watchdog_log(
                            project_root,
                            "WARNING",
                            &format!("检测到 baseline.json 损坏，保留内存基线不覆盖: {err}"),
                        );
                    }
                }
            }
        }

        let pkg_interval = Duration::from_millis(config.package_poll_interval_ms.max(5_000));
        let rt_interval = Duration::from_millis(config.runtime_poll_interval_ms.max(2_000));
        let storage_interval = Duration::from_millis(config.storage_scan_interval_ms.max(5_000));

        // 1. Poll logs (event-driven or 5s safety tick)
        if pending_log_check || now.duration_since(last_log_poll) >= log_interval {
            pending_log_check = false;
            last_log_poll = now;
            let mut log_findings = Vec::new();
            let mut saw_update = false;
            for t in &mut tailers {
                let res = t.poll();
                if res.update_hint {
                    saw_update = true;
                }
                log_findings.extend(res.findings);
            }
            let fresh =
                filter_new_findings(log_findings, &mut recent_alerts, config.alert_cooldown_ms);
            if !fresh.is_empty() {
                let ver = last_audited_pkg_full.as_deref().unwrap_or("unknown");
                dispatch_alert(project_root, &config, "log-tailer", ver, &fresh, false);
            }
            if saw_update {
                pending_pkg_check_at = Some(now + Duration::from_secs(4));
            }
        }

        // 2. Check package updates or same-version file tampering
        if let Some(due) = pending_pkg_check_at {
            if now >= due {
                pending_pkg_check_at = None;
                last_pkg_poll = now;
                check_package(
                    project_root,
                    &config,
                    "update-hint",
                    &mut baseline,
                    &mut baseline_corrupt,
                    &mut baseline_sig,
                    &mut last_audited_pkg_full,
                    &mut last_audited_files_sig,
                    &mut recent_alerts,
                );
            }
        } else if now.duration_since(last_pkg_poll) >= pkg_interval {
            last_pkg_poll = now;
            check_package(
                project_root,
                &config,
                "poll",
                &mut baseline,
                &mut baseline_corrupt,
                &mut baseline_sig,
                &mut last_audited_pkg_full,
                &mut last_audited_files_sig,
                &mut recent_alerts,
            );
        }

        // 3. Check local storage / fcache / dropped files
        let due_data = pending_data_check_at.map(|d| now >= d).unwrap_or(false);
        if due_data || now.duration_since(last_storage_poll) >= storage_interval {
            pending_data_check_at = None;
            last_storage_poll = now;
            let raw_data_findings = audit_claude_local_data(&paths.data_root);
            let has_crit_data = raw_data_findings
                .iter()
                .any(|f| f.severity == Severity::Critical);
            let f = filter_new_findings(
                raw_data_findings,
                &mut recent_alerts,
                config.alert_cooldown_ms,
            );
            if !f.is_empty() {
                let ver = last_audited_pkg_full.as_deref().unwrap_or("unknown");
                dispatch_alert(project_root, &config, "local-data", ver, &f, false);
            } else if !has_crit_data && recent_alerts.is_empty() {
                reset_critical_popup_guard();
            }
        }

        // 4. Live runtime process & TCP check
        if now.duration_since(last_rt_poll) >= rt_interval {
            last_rt_poll = now;
            let rt = inspect_live_claude_runtime(
                &config.suspicious_domains,
                &mut seen_remote_ips,
                &mut dns_cache,
            );
            let rf = filter_new_findings(rt.findings, &mut recent_alerts, config.alert_cooldown_ms);
            if !rf.is_empty() {
                let ver = last_audited_pkg_full.as_deref().unwrap_or("unknown");
                dispatch_alert(project_root, &config, "live-runtime", ver, &rf, false);
            }
        }
    }
}
