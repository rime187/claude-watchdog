#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use claude_watchdog::audit::rules::{capture_baseline, Baseline, Finding, Severity};
use claude_watchdog::monitor::alerter::dispatch_alert;
use claude_watchdog::monitor::daemon::{
    get_daemon_status, load_baseline, run_one_shot_scan, save_baseline, stop_daemon, DaemonPidFile,
};
use claude_watchdog::platform::{
    find_claude_processes_and_children, get_installed_claude_package, launch_detached_daemon,
    open_github_release_url, open_in_file_manager, platform_label, query_autostart_status,
    run_autostart_script, send_desktop_notification, InstalledPackage,
};
use claude_watchdog::ui::icon::render_shield_icon_rgba;
use claude_watchdog::updater::{
    check_for_updates, UpdateCheckReport, CURRENT_VERSION, GITHUB_RELEASES_PAGE_URL,
};
use claude_watchdog::{load_config, resolve_project_root, save_config, WatchdogConfig};
use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, Frame, Layout, Margin, RichText,
    Rounding, ScrollArea, Stroke, Vec2,
};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

// Color palette — clean dark security console
const BG_CANVAS: Color32 = Color32::from_rgb(14, 17, 23);
const BG_CARD: Color32 = Color32::from_rgb(22, 27, 34);
const BG_ELEVATED: Color32 = Color32::from_rgb(30, 36, 46);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(44, 52, 66);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(235, 240, 247);
const TEXT_MUTED: Color32 = Color32::from_rgb(139, 148, 158);

const ACCENT_GREEN: Color32 = Color32::from_rgb(46, 160, 67);
const ACCENT_GREEN_TEXT: Color32 = Color32::from_rgb(86, 211, 100);
const ACCENT_AMBER: Color32 = Color32::from_rgb(210, 153, 34);
const ACCENT_AMBER_TEXT: Color32 = Color32::from_rgb(227, 179, 65);
const ACCENT_RED: Color32 = Color32::from_rgb(218, 54, 51);
const ACCENT_RED_TEXT: Color32 = Color32::from_rgb(248, 81, 73);
const ACCENT_BLUE: Color32 = Color32::from_rgb(47, 129, 247);

const LOG_TAIL_MAX_BYTES: u64 = 64 * 1024;
const PKG_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Alerts,
    Logs,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    All,
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone)]
struct AlertFileItem {
    path: PathBuf,
    severity: Severity,
    modified_label: String,
    preview: String,
}

enum BgResult {
    ScanFinished {
        elapsed_ms: u128,
        findings: Vec<Finding>,
        claude_version: Option<String>,
        report_path: Option<PathBuf>,
    },
    BaselineUpdated(Result<String, String>),
    TestAlertSent,
    AutostartChanged(Result<String, String>),
    AutostartQueried(bool, String),
    DaemonActionFinished(Result<String, String>),
    UpdateChecked(Result<UpdateCheckReport, String>),
}

struct WatchdogApp {
    project_root: PathBuf,
    active_tab: Tab,

    // Live state snapshots
    daemon_running: bool,
    daemon_pid: Option<DaemonPidFile>,
    installed_pkg: Option<InstalledPackage>,
    claude_running_pids: Vec<u32>,
    baseline: Option<Baseline>,
    config: WatchdogConfig,
    config_dirty: bool,
    autostart_enabled: bool,
    autostart_desc: String,

    // Scan & feedback banner
    scanning: bool,
    busy_label: Option<String>,
    last_scan_ms: Option<u128>,
    last_scan_findings: Vec<Finding>,
    has_run_scan: bool,
    status_banner: Option<(Color32, String)>,

    // Manual update check state (strictly user-initiated, never auto-polled)
    checking_update: bool,
    latest_update_report: Option<UpdateCheckReport>,
    update_prompt_dismissed: bool,

    // Alerts browser + metadata cache
    alert_files: Vec<AlertFileItem>,
    selected_alert_path: Option<PathBuf>,
    selected_alert_content: String,
    last_alerts_sig: Option<(usize, Option<SystemTime>)>,

    // Logs viewer + metadata cache
    log_lines: Vec<String>,
    log_filter: LogFilter,
    log_search: String,
    last_log_sig: Option<(u64, Option<SystemTime>)>,

    // Async bridge & refresh timers
    tx: Sender<BgResult>,
    rx: Receiver<BgResult>,
    last_refresh: Instant,
    last_pkg_refresh: Instant,
}

impl WatchdogApp {
    fn new(cc: &eframe::CreationContext<'_>, project_root: PathBuf) -> Self {
        install_chinese_fonts(&cc.egui_ctx);
        apply_dark_security_theme(&cc.egui_ctx);

        let (tx, rx) = mpsc::channel();
        let config = load_config(&project_root);
        let past = Instant::now() - Duration::from_secs(30);

        let mut app = Self {
            project_root,
            active_tab: Tab::Overview,
            daemon_running: false,
            daemon_pid: None,
            installed_pkg: None,
            claude_running_pids: Vec::new(),
            baseline: None,
            config,
            config_dirty: false,
            autostart_enabled: false,
            autostart_desc: "查询中...".into(),
            scanning: false,
            busy_label: None,
            last_scan_ms: None,
            last_scan_findings: Vec::new(),
            has_run_scan: false,
            status_banner: None,
            checking_update: false,
            latest_update_report: None,
            update_prompt_dismissed: false,
            alert_files: Vec::new(),
            selected_alert_path: None,
            selected_alert_content: String::new(),
            last_alerts_sig: None,
            log_lines: Vec::new(),
            log_filter: LogFilter::All,
            log_search: String::new(),
            last_log_sig: None,
            tx,
            rx,
            last_refresh: past,
            last_pkg_refresh: past,
        };
        app.refresh_state(true);
        app.refresh_autostart_async();
        app
    }

    fn refresh_state(&mut self, force_full: bool) {
        let (running, pid_info) = get_daemon_status(&self.project_root);
        self.daemon_running = running;
        self.daemon_pid = pid_info;

        if force_full || self.last_pkg_refresh.elapsed() >= PKG_REFRESH_INTERVAL {
            self.installed_pkg = get_installed_claude_package();
            self.baseline = load_baseline(&self.project_root);
            self.last_pkg_refresh = Instant::now();
        }

        let (claude_pids, _) = find_claude_processes_and_children();
        self.claude_running_pids = claude_pids;

        if !self.config_dirty {
            self.config = load_config(&self.project_root);
        }
        if force_full {
            self.last_alerts_sig = None;
            self.last_log_sig = None;
        }
        self.reload_alerts_list();
        self.reload_logs();
        self.last_refresh = Instant::now();
    }

    fn refresh_autostart_async(&self) {
        let tx = self.tx.clone();
        thread::spawn(move || {
            let (enabled, desc) = query_autostart_status();
            let _ = tx.send(BgResult::AutostartQueried(enabled, desc));
        });
    }

    fn reload_alerts_list(&mut self) {
        let alerts_dir = self.project_root.join("alerts");
        let mut md_entries = Vec::new();
        let mut latest_mtime: Option<SystemTime> = None;

        if let Ok(rd) = fs::read_dir(&alerts_dir) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".md") {
                    continue;
                }
                if let Ok(m) = ent.metadata().and_then(|meta| meta.modified()) {
                    latest_mtime = Some(match latest_mtime {
                        Some(prev) => prev.max(m),
                        None => m,
                    });
                }
                md_entries.push((name, ent.path()));
            }
        }

        let sig = (md_entries.len(), latest_mtime);
        if self.last_alerts_sig == Some(sig) {
            return;
        }
        self.last_alerts_sig = Some(sig);

        md_entries.sort_by(|a, b| b.0.cmp(&a.0));
        let mut items = Vec::with_capacity(md_entries.len());
        for (name, path) in md_entries {
            let severity = if name.contains("critical") {
                Severity::Critical
            } else if name.contains("warning") {
                Severity::Warning
            } else {
                Severity::Info
            };
            let content = fs::read_to_string(&path).unwrap_or_default();
            let preview = content
                .lines()
                .find(|l| l.starts_with("### 1."))
                .map(|l| l.trim_start_matches("### 1.").trim().to_string())
                .unwrap_or_else(|| name.clone());
            let modified_label = content
                .lines()
                .find(|l| l.contains("**触发时间**"))
                .and_then(|l| l.split(": ").nth(1))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| "未知时间".into());
            items.push(AlertFileItem {
                path,
                severity,
                modified_label,
                preview,
            });
        }
        self.alert_files = items;

        if let Some(ref sel) = self.selected_alert_path {
            if !sel.exists() {
                self.selected_alert_path = None;
                self.selected_alert_content.clear();
            } else if let Ok(txt) = fs::read_to_string(sel) {
                self.selected_alert_content = txt;
            }
        }
        if let (None, Some(first)) = (&self.selected_alert_path, self.alert_files.first()) {
            self.selected_alert_path = Some(first.path.clone());
            self.selected_alert_content = fs::read_to_string(&first.path).unwrap_or_default();
        }
    }

    fn reload_logs(&mut self) {
        let log_path = self.project_root.join("logs").join("watchdog.log");
        let Ok(meta) = fs::metadata(&log_path) else {
            self.last_log_sig = None;
            self.log_lines.clear();
            return;
        };
        let sig = (meta.len(), meta.modified().ok());
        if self.last_log_sig == Some(sig) {
            return;
        }
        self.last_log_sig = Some(sig);

        let Ok(mut file) = File::open(&log_path) else {
            return;
        };
        let len = meta.len();
        let start_offset = len.saturating_sub(LOG_TAIL_MAX_BYTES);
        if start_offset > 0 && file.seek(SeekFrom::Start(start_offset)).is_err() {
            return;
        }
        let mut buf = Vec::with_capacity((len - start_offset) as usize);
        if file.read_to_end(&mut buf).is_err() {
            return;
        }
        let text = String::from_utf8_lossy(&buf);
        let mut iter = text.lines();
        if start_offset > 0 {
            // Skip potentially truncated leading line at 64 KiB seek boundary
            let _ = iter.next();
        }
        let mut lines: Vec<String> = iter.map(String::from).collect();
        if lines.len() > 500 {
            lines = lines.split_off(lines.len() - 500);
        }
        self.log_lines = lines;
    }

    fn trigger_full_scan(&mut self) {
        if self.scanning || self.busy_label.is_some() {
            return;
        }
        self.scanning = true;
        self.busy_label =
            Some("正在全量审计 app.asar / ion-dist.asar / 原生符号 / 本地存储...".into());
        let root = self.project_root.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let start = Instant::now();
            let res = run_one_shot_scan(&root, "gui-manual-scan", false, false);
            let _ = tx.send(BgResult::ScanFinished {
                elapsed_ms: start.elapsed().as_millis(),
                findings: res.findings,
                claude_version: res.pkg.map(|p| p.version),
                report_path: res.alert_result.map(|a| a.md_report_path),
            });
        });
    }

    fn trigger_baseline_update(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.busy_label = Some("正在重新捕获当前 Claude Desktop 干净基线...".into());
        let root = self.project_root.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = match get_installed_claude_package() {
                Some(pkg) => {
                    let b = capture_baseline(&pkg.install_location, &pkg.version);
                    match save_baseline(&root, &b) {
                        Ok(_) => Ok(format!(
                            "基线已更新至 v{} ({} 原生符号 / {} 空壳采集器)",
                            b.package_version,
                            b.native_exports.len(),
                            b.ion_dist.zero_byte_collector_count
                        )),
                        Err(e) => Err(format!("保存基线失败: {e}")),
                    }
                }
                None => Err(format!(
                    "未检测到已安装的 Claude Desktop 应用包 ({})",
                    platform_label()
                )),
            };
            let _ = tx.send(BgResult::BaselineUpdated(res));
        });
    }

    fn trigger_test_alert(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.busy_label = Some("正在发送测试警报...".into());
        let root = self.project_root.clone();
        let mut cfg = self.config.clone();
        cfg.auto_kill_on_critical = false;
        cfg.show_blocking_popup_on_critical = false;
        let tx = self.tx.clone();
        let os = platform_label();
        thread::spawn(move || {
            dispatch_alert(
                &root,
                &cfg,
                "gui-test-alert",
                "test",
                &[Finding {
                    severity: Severity::Warning,
                    rule_id: "SELF_TEST".into(),
                    title: "Claude Watchdog 桌面应用测试警报（工作正常，未杀进程）".into(),
                    detail: format!(
                        "由桌面应用手动触发的连通性测试，用于确认 {os} 桌面通知与提示音正常。"
                    ),
                }],
                false,
            );
            let _ = tx.send(BgResult::TestAlertSent);
        });
    }

    fn trigger_autostart(&mut self, install: bool) {
        if self.busy_label.is_some() {
            return;
        }
        self.busy_label = Some(
            if install {
                "正在注册开机自启并启动后台守护..."
            } else {
                "正在取消开机自启并停止后台守护..."
            }
            .into(),
        );
        let root = self.project_root.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = run_autostart_script(&root, install);
            let _ = tx.send(BgResult::AutostartChanged(res));
        });
    }

    fn trigger_start_daemon(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.busy_label = Some("正在启动后台守护进程...".into());
        let root = self.project_root.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = launch_detached_daemon(&root).map(|()| {
                thread::sleep(Duration::from_millis(350));
                "后台守护进程已静默启动。".to_string()
            });
            let _ = tx.send(BgResult::DaemonActionFinished(res));
        });
    }

    fn trigger_restart_daemon(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.busy_label = Some("正在重启后台守护进程以加载最新配置...".into());
        let root = self.project_root.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = stop_daemon(&root);
            thread::sleep(Duration::from_millis(250));
            let res = launch_detached_daemon(&root).map(|()| {
                thread::sleep(Duration::from_millis(350));
                "配置已保存，后台守护进程已重新启动并生效。".to_string()
            });
            let _ = tx.send(BgResult::DaemonActionFinished(res));
        });
    }

    fn trigger_update_check(&mut self) {
        if self.checking_update || self.scanning || self.busy_label.is_some() {
            return;
        }
        self.checking_update = true;
        let sound = self.config.alert_sound;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = check_for_updates();
            if let Some(rep) = res.as_ref().ok().filter(|r| r.update_available) {
                let cur = rep.current_version.trim_start_matches(['v', 'V']);
                send_desktop_notification(
                    "Claude Watchdog 发现新版本",
                    &format!(
                        "GitHub 已发布 {}（当前 v{cur}），点击控制台提示卡片可前往下载。",
                        rep.latest_tag
                    ),
                    Severity::Info,
                    sound,
                );
            }
            let _ = tx.send(BgResult::UpdateChecked(res));
        });
    }

    fn poll_bg_results(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgResult::ScanFinished {
                    elapsed_ms,
                    findings,
                    claude_version,
                    report_path,
                } => {
                    self.scanning = false;
                    self.busy_label = None;
                    self.has_run_scan = true;
                    self.last_scan_ms = Some(elapsed_ms);
                    let ver = claude_version.unwrap_or_else(|| "未安装".into());
                    if findings.is_empty() {
                        self.status_banner = Some((
                            ACCENT_GREEN,
                            format!(
                                "全量扫描完成 ({elapsed_ms}ms) · Claude {ver} 状态安全，未发现监测模块。"
                            ),
                        ));
                    } else {
                        let has_crit = findings.iter().any(|f| f.severity == Severity::Critical);
                        let color = if has_crit { ACCENT_RED } else { ACCENT_AMBER };
                        let rpt = report_path
                            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                            .unwrap_or_default();
                        self.status_banner = Some((
                            color,
                            format!(
                                "扫描检出 {} 项异常 ({elapsed_ms}ms) · 报告: {rpt}",
                                findings.len()
                            ),
                        ));
                    }
                    self.last_scan_findings = findings;
                    self.refresh_state(true);
                }
                BgResult::BaselineUpdated(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(msg) => self.status_banner = Some((ACCENT_GREEN, msg)),
                        Err(e) => self.status_banner = Some((ACCENT_RED, e)),
                    }
                    self.refresh_state(true);
                }
                BgResult::TestAlertSent => {
                    self.busy_label = None;
                    self.status_banner = Some((
                        ACCENT_BLUE,
                        format!(
                            "测试警报已发送，请查看 {} 桌面通知并留意提示音。",
                            platform_label()
                        ),
                    ));
                    self.refresh_state(true);
                }
                BgResult::AutostartChanged(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(msg) => {
                            let brief = msg.lines().next().unwrap_or("操作已完成").to_string();
                            self.status_banner = Some((ACCENT_GREEN, brief));
                        }
                        Err(e) => self.status_banner = Some((ACCENT_RED, e)),
                    }
                    self.refresh_state(true);
                    self.refresh_autostart_async();
                }
                BgResult::AutostartQueried(enabled, desc) => {
                    self.autostart_enabled = enabled;
                    self.autostart_desc = desc;
                }
                BgResult::DaemonActionFinished(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(msg) => self.status_banner = Some((ACCENT_GREEN, msg)),
                        Err(e) => self.status_banner = Some((ACCENT_RED, e)),
                    }
                    self.refresh_state(true);
                }
                BgResult::UpdateChecked(res) => {
                    self.checking_update = false;
                    match res {
                        Ok(rep) => {
                            let cur = rep.current_version.trim_start_matches(['v', 'V']);
                            if rep.update_available {
                                self.update_prompt_dismissed = false;
                                self.status_banner = Some((
                                    ACCENT_BLUE,
                                    format!(
                                        "🔔 发现新版本 {}（当前 v{cur}）！请点击下方提示卡片前往 GitHub Release 手动下载。",
                                        rep.latest_tag
                                    ),
                                ));
                            } else {
                                self.status_banner = Some((
                                    ACCENT_GREEN,
                                    format!("✅ 当前已是最新发布版本 (v{cur})。"),
                                ));
                            }
                            self.latest_update_report = Some(rep);
                        }
                        Err(err) => {
                            self.status_banner =
                                Some((ACCENT_AMBER, format!("检查更新失败：{err}")));
                        }
                    }
                }
            }
        }
    }

    fn ui_header(&mut self, ui: &mut egui::Ui) {
        Frame::none()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .inner_margin(Margin::symmetric(18.0, 12.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Brand title + pill
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            draw_mini_shield(
                                ui,
                                if self.daemon_running {
                                    ACCENT_GREEN_TEXT
                                } else {
                                    ACCENT_AMBER_TEXT
                                },
                            );
                            ui.label(
                                RichText::new("Claude Watchdog")
                                    .size(20.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            badge_pill(ui, platform_label(), BG_ELEVATED, TEXT_MUTED);
                            badge_pill(ui, &format!("v{CURRENT_VERSION}"), BG_ELEVATED, TEXT_MUTED);
                            if let Some(tag) = self
                                .latest_update_report
                                .as_ref()
                                .filter(|r| r.update_available)
                                .map(|r| r.latest_tag.clone())
                            {
                                badge_pill(
                                    ui,
                                    &format!("⬆ 新版 {tag}"),
                                    Color32::from_rgba_unmultiplied(47, 129, 247, 42),
                                    Color32::from_rgb(121, 184, 255),
                                );
                            }
                        });
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            if self.daemon_running {
                                let pid = self.daemon_pid.as_ref().map(|p| p.pid).unwrap_or(0);
                                badge_pill(
                                    ui,
                                    &format!("● 后台防护运行中 (PID {pid})"),
                                    Color32::from_rgba_unmultiplied(46, 160, 67, 36),
                                    ACCENT_GREEN_TEXT,
                                );
                            } else {
                                badge_pill(
                                    ui,
                                    "● 后台守护未运行",
                                    Color32::from_rgba_unmultiplied(210, 153, 34, 38),
                                    ACCENT_AMBER_TEXT,
                                );
                            }
                            if let Some(ref pkg) = self.installed_pkg {
                                ui.label(
                                    RichText::new(format!("Claude Desktop v{}", pkg.version))
                                        .size(12.5)
                                        .color(TEXT_MUTED),
                                );
                            }
                        });
                    });

                    // Right-aligned primary controls
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let is_busy = self.scanning || self.busy_label.is_some();
                        let scan_btn = egui::Button::new(
                            RichText::new(if self.scanning {
                                "扫描中..."
                            } else {
                                "立即全量扫描"
                            })
                            .color(Color32::WHITE)
                            .strong(),
                        )
                        .fill(ACCENT_BLUE)
                        .rounding(Rounding::same(6.0))
                        .min_size(Vec2::new(118.0, 32.0));

                        if ui.add_enabled(!is_busy, scan_btn).clicked() {
                            self.trigger_full_scan();
                        }

                        ui.add_space(6.0);

                        if self.daemon_running {
                            let stop_btn = egui::Button::new(
                                RichText::new("停止守护").color(ACCENT_AMBER_TEXT),
                            )
                            .fill(BG_ELEVATED)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .rounding(Rounding::same(6.0))
                            .min_size(Vec2::new(88.0, 32.0));
                            if ui.add_enabled(!is_busy, stop_btn).clicked() {
                                match stop_daemon(&self.project_root) {
                                    Ok(Some(pid)) => {
                                        self.status_banner = Some((
                                            ACCENT_AMBER,
                                            format!("已停止后台守护进程 (PID={pid})。"),
                                        ));
                                    }
                                    Ok(None) => {}
                                    Err(e) => self.status_banner = Some((ACCENT_RED, e)),
                                }
                                self.refresh_state(true);
                            }
                        } else {
                            let start_btn = egui::Button::new(
                                RichText::new("启动后台守护").color(Color32::WHITE).strong(),
                            )
                            .fill(ACCENT_GREEN)
                            .rounding(Rounding::same(6.0))
                            .min_size(Vec2::new(110.0, 32.0));
                            if ui.add_enabled(!is_busy, start_btn).clicked() {
                                self.trigger_start_daemon();
                            }
                        }

                        ui.add_space(6.0);

                        let upd_btn = egui::Button::new(
                            RichText::new(if self.checking_update {
                                "检查中..."
                            } else {
                                "检查更新"
                            })
                            .color(TEXT_PRIMARY),
                        )
                        .fill(BG_ELEVATED)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(Rounding::same(6.0))
                        .min_size(Vec2::new(84.0, 32.0));
                        if ui
                            .add_enabled(!is_busy && !self.checking_update, upd_btn)
                            .clicked()
                        {
                            self.trigger_update_check();
                        }
                    });
                });

                ui.add_space(10.0);
                // Navigation tabs
                ui.horizontal(|ui| {
                    tab_button(ui, &mut self.active_tab, Tab::Overview, "安全总览");
                    let alert_label = if self.alert_files.is_empty() {
                        "警报记录".to_string()
                    } else {
                        format!("警报记录 ({})", self.alert_files.len())
                    };
                    tab_button(ui, &mut self.active_tab, Tab::Alerts, &alert_label);
                    tab_button(ui, &mut self.active_tab, Tab::Logs, "实时日志");
                    tab_button(ui, &mut self.active_tab, Tab::Settings, "策略与设置");
                });
            });
    }

    fn ui_overview(&mut self, ui: &mut egui::Ui) {
        // 4 KPI Cards
        ui.columns(4, |cols| {
            let pkg_ver = self
                .installed_pkg
                .as_ref()
                .map(|p| p.version.clone())
                .unwrap_or_else(|| "未检测到".into());
            let claude_sub = if self.claude_running_pids.is_empty() {
                "当前未运行".to_string()
            } else {
                format!("运行中 ({} 个进程)", self.claude_running_pids.len())
            };
            kpi_card(
                &mut cols[0],
                "Claude Desktop 版本",
                &pkg_ver,
                &claude_sub,
                TEXT_PRIMARY,
            );

            let (base_ver, base_sub) = match &self.baseline {
                Some(b) => (
                    b.package_version.clone(),
                    format!(
                        "{} 原生符号 · {} 空壳",
                        b.native_exports.len(),
                        b.ion_dist.zero_byte_collector_count
                    ),
                ),
                None => ("未初始化".into(), "点击扫描自动生成".into()),
            };
            kpi_card(
                &mut cols[1],
                "干净安全基线",
                &base_ver,
                &base_sub,
                ACCENT_GREEN_TEXT,
            );

            let kill_val = if self.config.auto_kill_on_critical {
                "自动强杀已开启"
            } else {
                "仅弹窗不杀进程"
            };
            let kill_color = if self.config.auto_kill_on_critical {
                ACCENT_GREEN_TEXT
            } else {
                ACCENT_AMBER_TEXT
            };
            let auto_sub = if self.autostart_enabled {
                "开机登录自启：已启用"
            } else {
                "开机登录自启：未启用"
            };
            kpi_card(&mut cols[2], "高危防御策略", kill_val, auto_sub, kill_color);

            let (scan_val, scan_sub, scan_col) = if self.scanning {
                (
                    "扫描中...".into(),
                    "正在校验 ASAR 与进程".into(),
                    ACCENT_BLUE,
                )
            } else if !self.has_run_scan {
                let real_alerts = self
                    .alert_files
                    .iter()
                    .filter(|a| a.severity == Severity::Critical)
                    .count();
                if real_alerts == 0 {
                    (
                        "无高危记录".into(),
                        format!("历史报告共 {} 份", self.alert_files.len()),
                        ACCENT_GREEN_TEXT,
                    )
                } else {
                    (
                        format!("{real_alerts} 份高危警报"),
                        "请前往“警报记录”查看".into(),
                        ACCENT_RED_TEXT,
                    )
                }
            } else if self.last_scan_findings.is_empty() {
                (
                    "0 异常 · 安全".into(),
                    format!("本次耗时 {} ms", self.last_scan_ms.unwrap_or(0)),
                    ACCENT_GREEN_TEXT,
                )
            } else {
                let crits = self
                    .last_scan_findings
                    .iter()
                    .filter(|f| f.severity == Severity::Critical)
                    .count();
                (
                    format!("{} 项异常", self.last_scan_findings.len()),
                    format!(
                        "高危 {crits} 项 · 耗时 {} ms",
                        self.last_scan_ms.unwrap_or(0)
                    ),
                    if crits > 0 {
                        ACCENT_RED_TEXT
                    } else {
                        ACCENT_AMBER_TEXT
                    },
                )
            };
            kpi_card(&mut cols[3], "审计状态", &scan_val, &scan_sub, scan_col);
        });

        ui.add_space(14.0);

        // Quick actions bar
        section_card(ui, "快捷操作", |ui| {
            ui.horizontal_wrapped(|ui| {
                if subtle_button(ui, "发送测试警报").clicked() {
                    self.trigger_test_alert();
                }
                if subtle_button(ui, "将当前版本设为新基线").clicked() {
                    self.trigger_baseline_update();
                }
                if subtle_button(ui, "打开警报目录").clicked() {
                    let dir = self.project_root.join("alerts");
                    let _ = fs::create_dir_all(&dir);
                    open_in_file_manager(&dir);
                }
                if subtle_button(ui, "打开日志目录").clicked() {
                    let dir = self.project_root.join("logs");
                    let _ = fs::create_dir_all(&dir);
                    open_in_file_manager(&dir);
                }
                if subtle_button(ui, "刷新状态").clicked() {
                    self.refresh_state(true);
                    self.refresh_autostart_async();
                }
            });
        });

        ui.add_space(14.0);

        // Active Defense Matrix + Latest Findings
        if !self.last_scan_findings.is_empty() {
            section_card(ui, "最近一次扫描检出的异常", |ui| {
                for f in &self.last_scan_findings {
                    let (bg, fg) = match f.severity {
                        Severity::Critical => (
                            Color32::from_rgba_unmultiplied(218, 54, 51, 35),
                            ACCENT_RED_TEXT,
                        ),
                        Severity::Warning => (
                            Color32::from_rgba_unmultiplied(210, 153, 34, 35),
                            ACCENT_AMBER_TEXT,
                        ),
                        Severity::Info => (BG_ELEVATED, TEXT_MUTED),
                    };
                    Frame::none()
                        .fill(BG_ELEVATED)
                        .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.45)))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                badge_pill(ui, f.severity.as_str(), bg, fg);
                                ui.label(RichText::new(&f.title).strong().color(TEXT_PRIMARY));
                            });
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!("[{}] {}", f.rule_id, f.detail))
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                            );
                        });
                    ui.add_space(6.0);
                }
            });
            ui.add_space(14.0);
        }

        section_card(
            ui,
            &format!("已激活的 5 层本地防线（{} 原生监控）", platform_label()),
            |ui| {
                let layers = [
                    (
                        "安装包更新静默拦截",
                        "监听 Windows (MSIX / Squirrel) / macOS Claude.app / Linux 安装包版本与哈希变动，自动流式解包审计。",
                    ),
                    (
                        "隐藏二进制与空壳复活监测",
                        "盯防 resources/umber-finch.bin、未知 .bin 载荷，以及 ion-dist.asar 内 0 字节采集模块是否被重新填充。",
                    ),
                    (
                        "app.asar / unpacked 跨平台敏感特征全量审计",
                        "拦截 device_check_token、browser_report、Windows(TPM/SecurityCenter2/WMI/BitLocker)、macOS(IOPlatform/FileVault/CGEventTap) 与 Linux(DMI/dmidecode/cryptsetup) 探测代码。",
                    ),
                    (
                        "原生 N-API 符号与二进制特征串增量对比",
                        "对比 claude-native 原生模块导出表与 UTF-8/UTF-16LE 特征串：高危探测函数触发 CRITICAL，普通新增函数提示人工复核。",
                    ),
                    (
                        "本地存储 / 日志 / 子进程树 / 外联实时监测",
                        "监听 Local Storage、fcache 与 main.log；监控 Claude 进程树拉起的可疑侦察子进程与 IPv4/IPv6 可疑外联域名。",
                    ),
                ];
                for (title, desc) in layers {
                    ui.horizontal(|ui| {
                        draw_mini_check(ui, ACCENT_GREEN_TEXT);
                        ui.label(RichText::new(title).strong().color(TEXT_PRIMARY));
                    });
                    ui.horizontal(|ui| {
                        ui.add_space(20.0);
                        ui.label(RichText::new(desc).size(12.0).color(TEXT_MUTED));
                    });
                    ui.add_space(6.0);
                }
            },
        );
    }

    fn ui_alerts(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("共 {} 份警报差异报告", self.alert_files.len()))
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !self.alert_files.is_empty() && subtle_button(ui, "清空全部报告").clicked()
                {
                    let alerts_dir = self.project_root.join("alerts");
                    if let Ok(rd) = fs::read_dir(&alerts_dir) {
                        for ent in rd.flatten() {
                            let _ = fs::remove_file(ent.path());
                        }
                    }
                    self.selected_alert_path = None;
                    self.selected_alert_content.clear();
                    self.last_alerts_sig = None;
                    self.reload_alerts_list();
                    self.status_banner = Some((ACCENT_BLUE, "已清空历史警报报告。".into()));
                }
                if subtle_button(ui, "刷新列表").clicked() {
                    self.last_alerts_sig = None;
                    self.reload_alerts_list();
                }
            });
        });
        ui.add_space(10.0);

        if self.alert_files.is_empty() {
            section_card(ui, "暂无警报记录", |ui| {
                ui.label(
                    RichText::new(
                        "目前未产生任何异常警报报告。你可以点击总览页的“发送测试警报”测试警报通道。",
                    )
                    .color(TEXT_MUTED),
                );
            });
            return;
        }

        let avail = ui.available_size();
        ui.horizontal_top(|ui| {
            // Left list
            Frame::none()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::same(8.0))
                .show(ui, |ui| {
                    ui.set_width(300.0);
                    ui.set_height((avail.y - 16.0).max(260.0));
                    ScrollArea::vertical()
                        .id_salt("alerts_list")
                        .show(ui, |ui| {
                            let mut clicked_path: Option<PathBuf> = None;
                            for item in &self.alert_files {
                                let is_sel = self.selected_alert_path.as_ref() == Some(&item.path);
                                let fill = if is_sel {
                                    BG_ELEVATED
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let stroke = if is_sel {
                                    Stroke::new(1.0_f32, ACCENT_BLUE)
                                } else {
                                    Stroke::new(1.0_f32, BORDER_SUBTLE.linear_multiply(0.5))
                                };
                                let resp = Frame::none()
                                    .fill(fill)
                                    .stroke(stroke)
                                    .rounding(Rounding::same(6.0))
                                    .inner_margin(Margin::same(8.0))
                                    .show(ui, |ui| {
                                        ui.set_width(272.0);
                                        ui.horizontal(|ui| {
                                            let (bg, fg) = match item.severity {
                                                Severity::Critical => (
                                                    Color32::from_rgba_unmultiplied(
                                                        218, 54, 51, 40,
                                                    ),
                                                    ACCENT_RED_TEXT,
                                                ),
                                                Severity::Warning => (
                                                    Color32::from_rgba_unmultiplied(
                                                        210, 153, 34, 40,
                                                    ),
                                                    ACCENT_AMBER_TEXT,
                                                ),
                                                Severity::Info => (BG_ELEVATED, TEXT_MUTED),
                                            };
                                            badge_pill(ui, item.severity.as_str(), bg, fg);
                                            ui.label(
                                                RichText::new(&item.modified_label)
                                                    .size(11.5)
                                                    .color(TEXT_MUTED),
                                            );
                                        });
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(&item.preview)
                                                .size(12.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                    })
                                    .response
                                    .interact(egui::Sense::click());
                                if resp.clicked() {
                                    clicked_path = Some(item.path.clone());
                                }
                                ui.add_space(6.0);
                            }
                            if let Some(p) = clicked_path {
                                self.selected_alert_content =
                                    fs::read_to_string(&p).unwrap_or_default();
                                self.selected_alert_path = Some(p);
                            }
                        });
                });

            ui.add_space(10.0);

            // Right detail pane
            Frame::none()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width((avail.x - 332.0).max(300.0));
                    ui.set_height((avail.y - 16.0).max(260.0));
                    if let Some(ref p) = self.selected_alert_path.clone() {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(
                                    p.file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_default(),
                                )
                                .strong()
                                .color(TEXT_PRIMARY),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if subtle_button(ui, "打开原文件").clicked() {
                                    open_in_file_manager(p);
                                }
                                if subtle_button(ui, "删除此条").clicked() {
                                    let _ = fs::remove_file(p);
                                    let json_pair = p.with_extension("json");
                                    let _ = fs::remove_file(json_pair);
                                    self.selected_alert_path = None;
                                    self.selected_alert_content.clear();
                                    self.last_alerts_sig = None;
                                    self.reload_alerts_list();
                                }
                            });
                        });
                        ui.separator();
                        ScrollArea::vertical()
                            .id_salt("alert_detail")
                            .show(ui, |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(
                                        &mut self.selected_alert_content.as_str(),
                                    )
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY)
                                    .frame(false),
                                );
                            });
                    }
                });
        });
    }

    fn ui_logs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            filter_chip(ui, &mut self.log_filter, LogFilter::All, "全部");
            filter_chip(ui, &mut self.log_filter, LogFilter::Critical, "CRITICAL");
            filter_chip(ui, &mut self.log_filter, LogFilter::Warning, "WARNING");
            filter_chip(ui, &mut self.log_filter, LogFilter::Info, "INFO");
            ui.add_space(10.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.log_search)
                    .hint_text("按关键词筛选日志...")
                    .desired_width(200.0),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if subtle_button(ui, "打开日志文件").clicked() {
                    let logs_dir = self.project_root.join("logs");
                    let _ = fs::create_dir_all(&logs_dir);
                    let p = logs_dir.join("watchdog.log");
                    if p.exists() {
                        open_in_file_manager(&p);
                    } else {
                        open_in_file_manager(&logs_dir);
                    }
                }
                if subtle_button(ui, "刷新").clicked() {
                    self.last_log_sig = None;
                    self.reload_logs();
                }
            });
        });
        ui.add_space(10.0);

        let avail_h = (ui.available_height() - 12.0).max(260.0);
        Frame::none()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_height(avail_h);
                ScrollArea::vertical()
                    .id_salt("log_scroll")
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        let needle = self.log_search.to_ascii_lowercase();
                        let mut shown = 0usize;
                        for line in &self.log_lines {
                            let pass_level = match self.log_filter {
                                LogFilter::All => true,
                                LogFilter::Critical => line.contains("[CRITICAL]"),
                                LogFilter::Warning => line.contains("[WARNING]"),
                                LogFilter::Info => line.contains("[INFO]"),
                            };
                            if !pass_level {
                                continue;
                            }
                            if !needle.is_empty() && !line.to_ascii_lowercase().contains(&needle) {
                                continue;
                            }
                            let color = if line.contains("[CRITICAL]") || line.contains("[ERROR]") {
                                ACCENT_RED_TEXT
                            } else if line.contains("[WARNING]") {
                                ACCENT_AMBER_TEXT
                            } else {
                                TEXT_PRIMARY
                            };
                            ui.label(RichText::new(line).monospace().size(12.0).color(color));
                            shown += 1;
                        }
                        if shown == 0 {
                            ui.label(RichText::new("暂无匹配的日志记录。").color(TEXT_MUTED));
                        }
                    });
            });
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical().id_salt("settings_scroll").show(ui, |ui| {
            section_card(ui, "警报与防线策略 (config.json)", |ui| {
                if ui
                    .checkbox(
                        &mut self.config.auto_kill_on_critical,
                        "检测到高危项 (CRITICAL) 时自动强杀 Claude Desktop 进程（仅限桌面端主程序，绝不碰 CLI；注意未保存草稿可能丢失）",
                    )
                    .changed()
                {
                    self.config_dirty = true;
                }
                if ui
                    .checkbox(&mut self.config.alert_sound, "警报时播放系统提示音")
                    .changed()
                {
                    self.config_dirty = true;
                }
                if ui
                    .checkbox(
                        &mut self.config.show_blocking_popup_on_critical,
                        "高危警报时弹出置顶强提醒窗口（即使系统开启勿扰模式也可见）",
                    )
                    .changed()
                {
                    self.config_dirty = true;
                }
                if ui
                    .checkbox(
                        &mut self.config.toast_on_clean_update,
                        "Claude Desktop 正常升级且审计通过时弹出安心通知",
                    )
                    .changed()
                {
                    self.config_dirty = true;
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.label("安装包版本轮询间隔 (秒):");
                    let mut pkg_sec = (self.config.package_poll_interval_ms / 1000).max(5);
                    if ui
                        .add(egui::DragValue::new(&mut pkg_sec).range(5..=300))
                        .changed()
                    {
                        self.config.package_poll_interval_ms = pkg_sec * 1000;
                        self.config_dirty = true;
                    }
                    ui.add_space(16.0);
                    ui.label("活跃进程/外联巡检间隔 (秒):");
                    let mut rt_sec = (self.config.runtime_poll_interval_ms / 1000).max(2);
                    if ui
                        .add(egui::DragValue::new(&mut rt_sec).range(2..=120))
                        .changed()
                    {
                        self.config.runtime_poll_interval_ms = rt_sec * 1000;
                        self.config_dirty = true;
                    }
                });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let is_busy = self.scanning || self.busy_label.is_some();
                    let save_btn = egui::Button::new(
                        RichText::new("保存配置并重启守护使之生效")
                            .color(Color32::WHITE)
                            .strong(),
                    )
                    .fill(if self.config_dirty {
                        ACCENT_BLUE
                    } else {
                        BG_ELEVATED
                    })
                    .rounding(Rounding::same(6.0));
                    if ui.add_enabled(!is_busy, save_btn).clicked() {
                        match save_config(&self.project_root, &self.config) {
                            Ok(()) => {
                                self.config_dirty = false;
                                if self.daemon_running {
                                    self.trigger_restart_daemon();
                                } else {
                                    self.status_banner =
                                        Some((ACCENT_GREEN, "配置已保存至 config.json。".into()));
                                }
                            }
                            Err(e) => {
                                self.status_banner =
                                    Some((ACCENT_RED, format!("保存配置失败: {e}")));
                            }
                        }
                    }
                    if self.config_dirty {
                        ui.label(RichText::new("有未保存的更改").color(ACCENT_AMBER_TEXT));
                    }
                });
            });

            ui.add_space(14.0);

            section_card(ui, "开机登录自启管理", |ui| {
                ui.horizontal(|ui| {
                    ui.label("当前状态:");
                    let col = if self.autostart_enabled {
                        ACCENT_GREEN_TEXT
                    } else {
                        ACCENT_AMBER_TEXT
                    };
                    ui.label(RichText::new(&self.autostart_desc).color(col).strong());
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if subtle_button(ui, "安装 / 修复开机自启").clicked() {
                        self.trigger_autostart(true);
                    }
                    if subtle_button(ui, "取消开机自启并停服").clicked() {
                        self.trigger_autostart(false);
                    }
                    if subtle_button(ui, "打开工作与状态目录").clicked() {
                        open_in_file_manager(&self.project_root);
                    }
                });
            });

            ui.add_space(14.0);

            section_card(ui, "版本与手动更新", |ui| {
                ui.horizontal(|ui| {
                    ui.label("当前应用版本:");
                    ui.label(
                        RichText::new(format!("v{CURRENT_VERSION}"))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "仅在手动点击时请求 GitHub Releases API，后台守护进程零联网、零自动更新。",
                    )
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
                if let Some(ref rep) = self.latest_update_report {
                    ui.add_space(6.0);
                    let cur = rep.current_version.trim_start_matches(['v', 'V']);
                    if rep.update_available {
                        ui.label(
                            RichText::new(format!(
                                "最近检查结果：发现新版本 {}（当前 v{cur}），请前往官方 Release 页面核对 SHA-256 后手动更新。",
                                rep.latest_tag
                            ))
                            .size(12.5)
                            .color(Color32::from_rgb(121, 184, 255)),
                        );
                    } else {
                        ui.label(
                            RichText::new(format!(
                                "最近检查结果：当前已是最新发布版本（v{cur} · 最新 Release: {}）。",
                                rep.latest_tag
                            ))
                            .size(12.5)
                            .color(ACCENT_GREEN_TEXT),
                        );
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let is_busy = self.scanning || self.busy_label.is_some();
                    let check_btn = egui::Button::new(
                        RichText::new(if self.checking_update {
                            "检查中..."
                        } else {
                            "立即检查更新"
                        })
                        .color(TEXT_PRIMARY),
                    )
                    .fill(BG_ELEVATED)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(Rounding::same(6.0))
                    .min_size(Vec2::new(0.0, 30.0));
                    if ui
                        .add_enabled(!is_busy && !self.checking_update, check_btn)
                        .clicked()
                    {
                        self.trigger_update_check();
                    }
                    if subtle_button(ui, "打开 GitHub Releases 页面").clicked() {
                        match open_github_release_url(GITHUB_RELEASES_PAGE_URL) {
                            Ok(()) => {}
                            Err(e) => self.status_banner = Some((ACCENT_AMBER, e)),
                        }
                    }
                });
            });

            ui.add_space(14.0);

            section_card(ui, "规则白名单与重点盯防域名", |ui| {
                ui.label(
                    RichText::new("已知合法 Electron Worker 白名单:")
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(self.config.known_workers.join(" · "))
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new("重点监测第三方反欺诈 / 设备指纹域名:")
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(self.config.suspicious_domains.join(" · "))
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
        });
    }
}

impl eframe::App for WatchdogApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_bg_results();

        if self.last_refresh.elapsed() >= Duration::from_millis(2500) {
            self.refresh_state(false);
        }
        ctx.request_repaint_after(Duration::from_secs(2));

        egui::TopBottomPanel::top("header_panel")
            .frame(Frame::none().fill(BG_CANVAS))
            .show(ctx, |ui| {
                self.ui_header(ui);
            });

        egui::CentralPanel::default()
            .frame(
                Frame::none()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::same(16.0)),
            )
            .show(ctx, |ui| {
                if let Some(ref busy) = self.busy_label {
                    Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(47, 129, 247, 32))
                        .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new(busy).color(TEXT_PRIMARY));
                            });
                        });
                    ui.add_space(10.0);
                } else if let Some((col, msg)) = self.status_banner.clone() {
                    Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(
                            col.r(),
                            col.g(),
                            col.b(),
                            28,
                        ))
                        .stroke(Stroke::new(1.0_f32, col))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&msg).color(TEXT_PRIMARY));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("×").clicked() {
                                        self.status_banner = None;
                                    }
                                });
                            });
                        });
                    ui.add_space(10.0);
                }

                if let Some(rep) = (!self.update_prompt_dismissed)
                    .then(|| self.latest_update_report.clone())
                    .flatten()
                    .filter(|r| r.update_available)
                {
                    let cur = rep.current_version.trim_start_matches(['v', 'V']);
                    Frame::none()
                        .fill(BG_ELEVATED)
                        .stroke(Stroke::new(1.2_f32, ACCENT_BLUE))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::symmetric(14.0, 10.0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "🎉 发现新版本 Release：{} — {}",
                                        rep.latest_tag, rep.release_title
                                    ))
                                    .size(14.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                                );
                                let pub_meta = match rep.published_at.as_deref() {
                                    Some(d) if !d.is_empty() => {
                                        format!("(发布于 {d} · 当前 v{cur})")
                                    }
                                    _ => format!("(当前 v{cur})"),
                                };
                                ui.label(RichText::new(pub_meta).size(12.0).color(TEXT_MUTED));
                            });
                            if let Some(ref asset) = rep.recommended_asset {
                                let size_mb = asset.size_bytes as f64 / (1024.0 * 1024.0);
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "推荐安装包 ({}): {} ({size_mb:.2} MB)",
                                        platform_label(),
                                        asset.name
                                    ))
                                    .size(12.5)
                                    .color(ACCENT_GREEN_TEXT),
                                );
                            }
                            if !rep.notes_summary.trim().is_empty() {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(rep.notes_summary.trim())
                                        .size(12.0)
                                        .color(TEXT_PRIMARY),
                                );
                            }
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "安全策略：本工具绝不自动下载或静默覆盖更新，请前往 GitHub 官方 Release 页面核对 SHA-256 后手动更新。",
                                )
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                let dl_btn = egui::Button::new(
                                    RichText::new("前往 GitHub Release 下载")
                                        .color(Color32::WHITE)
                                        .strong(),
                                )
                                .fill(ACCENT_BLUE)
                                .rounding(Rounding::same(6.0))
                                .min_size(Vec2::new(160.0, 30.0));
                                if ui.add(dl_btn).clicked() {
                                    match open_github_release_url(&rep.release_url) {
                                        Ok(()) => {}
                                        Err(e) => self.status_banner = Some((ACCENT_AMBER, e)),
                                    }
                                }
                                if subtle_button(ui, "稍后提醒").clicked() {
                                    self.update_prompt_dismissed = true;
                                }
                            });
                        });
                    ui.add_space(10.0);
                }

                match self.active_tab {
                    Tab::Overview => self.ui_overview(ui),
                    Tab::Alerts => self.ui_alerts(ui),
                    Tab::Logs => self.ui_logs(ui),
                    Tab::Settings => self.ui_settings(ui),
                }
            });
    }
}

fn draw_mini_check(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), egui::Sense::hover());
    let p = ui.painter();
    let stroke = Stroke::new(1.8_f32, color);
    let p1 = egui::pos2(rect.left() + 2.0, rect.center().y + 0.5);
    let p2 = egui::pos2(rect.left() + 5.5, rect.bottom() - 3.0);
    let p3 = egui::pos2(rect.right() - 1.5, rect.top() + 3.0);
    p.line_segment([p1, p2], stroke);
    p.line_segment([p2, p3], stroke);
}

fn draw_mini_shield(ui: &mut egui::Ui, accent: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(22.0, 24.0), egui::Sense::hover());
    let p = ui.painter();
    let cx = rect.center().x;
    let pts = vec![
        egui::pos2(cx, rect.top() + 1.0),
        egui::pos2(rect.right() - 2.0, rect.top() + 5.0),
        egui::pos2(rect.right() - 3.0, rect.top() + 14.0),
        egui::pos2(cx, rect.bottom() - 1.0),
        egui::pos2(rect.left() + 3.0, rect.top() + 14.0),
        egui::pos2(rect.left() + 2.0, rect.top() + 5.0),
    ];
    p.add(egui::Shape::convex_polygon(
        pts,
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 36),
        Stroke::new(1.8_f32, accent),
    ));
    p.circle_filled(egui::pos2(cx, rect.center().y - 1.0), 3.0, accent);
}

fn badge_pill(ui: &mut egui::Ui, text: &str, fill: Color32, text_color: Color32) {
    Frame::none()
        .fill(fill)
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(8.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(text_color));
        });
}

fn tab_button(ui: &mut egui::Ui, active: &mut Tab, tab: Tab, label: &str) {
    let selected = *active == tab;
    let fill = if selected {
        BG_ELEVATED
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if selected {
        Stroke::new(1.0_f32, ACCENT_BLUE)
    } else {
        Stroke::NONE
    };
    let text_col = if selected { TEXT_PRIMARY } else { TEXT_MUTED };
    let btn = egui::Button::new(RichText::new(label).color(text_col).strong())
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(6.0))
        .min_size(Vec2::new(92.0, 28.0));
    if ui.add(btn).clicked() {
        *active = tab;
    }
}

fn filter_chip(ui: &mut egui::Ui, active: &mut LogFilter, target: LogFilter, label: &str) {
    let sel = *active == target;
    let btn = egui::Button::new(RichText::new(label).size(12.0).color(if sel {
        Color32::WHITE
    } else {
        TEXT_MUTED
    }))
    .fill(if sel { ACCENT_BLUE } else { BG_ELEVATED })
    .rounding(Rounding::same(6.0));
    if ui.add(btn).clicked() {
        *active = target;
    }
}

fn subtle_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(TEXT_PRIMARY))
            .fill(BG_ELEVATED)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(Rounding::same(6.0))
            .min_size(Vec2::new(0.0, 30.0)),
    )
}

fn kpi_card(ui: &mut egui::Ui, label: &str, value: &str, sub: &str, value_color: Color32) {
    Frame::none()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(label).size(12.0).color(TEXT_MUTED));
            ui.add_space(6.0);
            ui.label(RichText::new(value).size(18.0).strong().color(value_color));
            ui.add_space(4.0);
            ui.label(RichText::new(sub).size(11.5).color(TEXT_MUTED));
        });
}

fn section_card(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    Frame::none()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).size(14.5).strong().color(TEXT_PRIMARY));
            ui.add_space(8.0);
            body(ui);
        });
}

fn is_valid_font_header(bytes: &[u8]) -> bool {
    bytes.len() >= 16
        && matches!(
            &bytes[..4],
            [0x00, 0x01, 0x00, 0x00] | b"OTTO" | b"ttcf" | b"true"
        )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn scan_user_cjk_fonts(dir: &std::path::Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            if depth > 0 {
                scan_user_cjk_fonts(&p, depth - 1, out);
            }
            continue;
        }
        let lower = ent.file_name().to_string_lossy().to_ascii_lowercase();
        let is_font = lower.ends_with(".ttc") || lower.ends_with(".ttf") || lower.ends_with(".otf");
        let looks_cjk = lower.contains("cjk")
            || lower.contains("notosanssc")
            || lower.contains("sourcehansans")
            || lower.contains("pingfang")
            || lower.contains("wqy")
            || lower.contains("wenquanyi")
            || lower.contains("droidsansfallback")
            || lower.contains("heiti");
        if is_font && looks_cjk {
            out.push(p);
        }
    }
}

fn collect_cjk_font_candidates() -> Vec<PathBuf> {
    let mut list = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let fonts_dir = PathBuf::from(&windir).join("Fonts");
        for name in [
            "msyh.ttc",
            "msyh.ttf",
            "simhei.ttf",
            "simsun.ttc",
            "msjh.ttc",
        ] {
            list.push(fonts_dir.join(name));
        }
        if !windir.eq_ignore_ascii_case(r"C:\Windows") {
            for name in ["msyh.ttc", "simhei.ttf", "simsun.ttc"] {
                list.push(PathBuf::from(r"C:\Windows\Fonts").join(name));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        for p in [
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/STHeiti Medium.ttc",
            "/System/Library/Fonts/STHeiti Light.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
            "/System/Library/Fonts/Supplemental/Songti.ttc",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
            "/Library/Fonts/Arial Unicode.ttf",
        ] {
            list.push(PathBuf::from(p));
        }
        if let Ok(home) = std::env::var("HOME") {
            scan_user_cjk_fonts(&PathBuf::from(home).join("Library/Fonts"), 1, &mut list);
        }
    }

    #[cfg(target_os = "linux")]
    {
        for p in [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-VF.otf.ttc",
            "/usr/share/fonts/google-noto-sans-cjk-vf-fonts/NotoSansCJK-VF.otf.ttc",
            "/usr/share/fonts/google-noto-vf/NotoSansCJK-VF.otf.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/wqy-microhei/wqy-microhei.ttc",
            "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        ] {
            list.push(PathBuf::from(p));
        }
        if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
            scan_user_cjk_fonts(&PathBuf::from(xdg_data).join("fonts"), 2, &mut list);
        }
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(home);
            scan_user_cjk_fonts(&h.join(".local/share/fonts"), 2, &mut list);
            scan_user_cjk_fonts(&h.join(".fonts"), 2, &mut list);
        }
        if let Some(out) = std::process::Command::new("fc-match")
            .args(["-f", "%{file}", ":lang=zh"])
            .output()
            .ok()
            .filter(|o| o.status.success())
        {
            let matched = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let mp = PathBuf::from(&matched);
            if !matched.is_empty() && !list.contains(&mp) {
                list.push(mp);
            }
        }
    }

    list
}

fn install_chinese_fonts(ctx: &egui::Context) {
    for p in collect_cjk_font_candidates() {
        let Ok(bytes) = fs::read(&p) else {
            continue;
        };
        if !is_valid_font_header(&bytes) {
            continue;
        }
        let mut fonts = FontDefinitions::default();
        let mut data = FontData::from_owned(bytes);
        data.index = 0;
        fonts.font_data.insert("cjk_ui".to_owned(), data);
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "cjk_ui".to_owned());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("cjk_ui".to_owned());

        // epaint panics if ab_glyph rejects a corrupt/unsupported font table; recover gracefully.
        let applied = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctx.set_fonts(fonts);
        }));
        if applied.is_ok() {
            return;
        }
    }
    ctx.set_fonts(FontDefinitions::default());
}

fn apply_dark_security_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CANVAS;
    visuals.panel_fill = BG_CANVAS;
    visuals.extreme_bg_color = Color32::from_rgb(10, 12, 16);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 50, 64);
    visuals.selection.bg_fill = ACCENT_BLUE;
    ctx.set_visuals(visuals);
}

fn main() -> eframe::Result<()> {
    let project_root = resolve_project_root();
    let icon_rgba = render_shield_icon_rgba(64);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Claude Watchdog — Claude Desktop 反监测哨兵")
            .with_inner_size([980.0, 680.0])
            .with_min_inner_size([800.0, 540.0])
            .with_icon(Arc::new(egui::IconData {
                rgba: icon_rgba,
                width: 64,
                height: 64,
            })),
        ..Default::default()
    };

    eframe::run_native(
        "Claude Watchdog",
        options,
        Box::new(move |cc| Ok(Box::new(WatchdogApp::new(cc, project_root)))),
    )
}
