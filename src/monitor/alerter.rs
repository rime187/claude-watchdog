use crate::audit::rules::{Finding, Severity};
use crate::platform::{
    kill_claude_desktop_processes, local_now_display, play_alert_beep, send_desktop_notification,
    show_topmost_critical_popup, utc_now_filename_stamp, utc_now_rfc3339,
};
use crate::WatchdogConfig;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const MAX_WATCHDOG_LOG_BYTES: u64 = 2 * 1024 * 1024;
static CRITICAL_POPUP_OPEN: AtomicBool = AtomicBool::new(false);
static ALERT_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn reset_critical_popup_guard() {
    CRITICAL_POPUP_OPEN.store(false, Ordering::SeqCst);
}

#[derive(Debug, Clone)]
pub struct AlertDispatchResult {
    pub highest_severity: Severity,
    pub killed_pids: Vec<u32>,
    pub md_report_path: PathBuf,
    pub json_report_path: PathBuf,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AlertReportJson<'a> {
    timestamp: String,
    source: &'a str,
    version: &'a str,
    highest_severity: Severity,
    auto_kill_attempted: bool,
    killed_pids: &'a [u32],
    report_path: String,
    findings: &'a [Finding],
}

pub fn append_watchdog_log(project_root: &Path, level: &str, message: &str) {
    let logs_dir = project_root.join("logs");
    let _ = fs::create_dir_all(&logs_dir);
    let log_path = logs_dir.join("watchdog.log");
    if let Ok(meta) = fs::metadata(&log_path) {
        if meta.len() > MAX_WATCHDOG_LOG_BYTES {
            let rotated = logs_dir.join("watchdog.log.1");
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(&log_path, &rotated);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(f, "{} [{}] {}", utc_now_rfc3339(), level, message);
    }
}

pub fn write_alert_report(
    project_root: &Path,
    source: &str,
    version: &str,
    highest_severity: Severity,
    auto_kill_attempted: bool,
    killed_pids: &[u32],
    findings: &[Finding],
) -> (PathBuf, PathBuf) {
    let alerts_dir = project_root.join("alerts");
    let _ = fs::create_dir_all(&alerts_dir);

    let stamp = utc_now_filename_stamp();
    let seq = ALERT_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = format!(
        "alert-{}-{stamp}-{seq:04}",
        highest_severity.as_str().to_ascii_lowercase()
    );
    let md_path = alerts_dir.join(format!("{base}.md"));
    let json_path = alerts_dir.join(format!("{base}.json"));

    let crit_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let warn_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let kill_status = if !killed_pids.is_empty() {
        format!(
            "是 (已结束 PID: {})",
            killed_pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else if auto_kill_attempted {
        "已执行防线保护（当前无运行中的 Claude Desktop 进程）".to_string()
    } else {
        "否".to_string()
    };

    let mut md = String::new();
    md.push_str(&format!(
        "# Claude Watchdog 警报报告 ({})\n\n",
        highest_severity.as_str()
    ));
    md.push_str(&format!("- **触发时间**: {}\n", local_now_display()));
    md.push_str(&format!("- **触发来源**: {source}\n"));
    md.push_str(&format!("- **Claude 版本**: {version}\n"));
    md.push_str(&format!("- **高危项数量**: {crit_count}\n"));
    md.push_str(&format!("- **警告项数量**: {warn_count}\n"));
    md.push_str(&format!(
        "- **是否已自动终止 Claude Desktop**: {kill_status}\n\n"
    ));
    md.push_str("## 检测明细\n\n");

    for (i, f) in findings.iter().enumerate() {
        md.push_str(&format!(
            "### {}. [{}] {}\n",
            i + 1,
            f.severity.as_str(),
            f.title
        ));
        md.push_str(&format!("- 规则 ID: `{}`\n", f.rule_id));
        md.push_str(&format!("- 详情: {}\n\n", f.detail));
    }

    let _ = fs::write(&md_path, md);

    let json_payload = AlertReportJson {
        timestamp: utc_now_rfc3339(),
        source,
        version,
        highest_severity,
        auto_kill_attempted,
        killed_pids,
        report_path: md_path.to_string_lossy().into_owned(),
        findings,
    };
    if let Ok(js) = serde_json::to_string_pretty(&json_payload) {
        let _ = fs::write(&json_path, js);
    }

    (md_path, json_path)
}

pub fn dispatch_alert(
    project_root: &Path,
    config: &WatchdogConfig,
    source: &str,
    version: &str,
    findings: &[Finding],
    dry_run: bool,
) -> Option<AlertDispatchResult> {
    if findings.is_empty() {
        return None;
    }

    let has_critical = findings.iter().any(|f| f.severity == Severity::Critical);
    let highest_severity = if has_critical {
        Severity::Critical
    } else {
        Severity::Warning
    };

    // Execute emergency kill FIRST (<2ms) before notifications/IO so exfiltration is halted immediately
    let mut killed_pids = Vec::new();
    let mut auto_kill_attempted = false;
    if has_critical && config.auto_kill_on_critical && !dry_run {
        auto_kill_attempted = true;
        killed_pids = kill_claude_desktop_processes();
    }

    let (md_path, json_path) = write_alert_report(
        project_root,
        source,
        version,
        highest_severity,
        auto_kill_attempted,
        &killed_pids,
        findings,
    );

    let rule_ids = findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let kill_log = if !killed_pids.is_empty() {
        format!(
            " | 已终止 Claude PID={}",
            killed_pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )
    } else {
        String::new()
    };
    append_watchdog_log(
        project_root,
        highest_severity.as_str(),
        &format!(
            "[{source}] v{version} 检出 {} 项异常 ({rule_ids}){kill_log} | 报告: {}",
            findings.len(),
            md_path.display()
        ),
    );

    let top_titles = findings
        .iter()
        .take(3)
        .map(|f| format!("• [{}] {}", f.severity.as_str(), f.title))
        .collect::<Vec<_>>()
        .join("\n");

    let kill_note = if has_critical {
        if !killed_pids.is_empty() {
            format!(
                "已立即强杀 Claude Desktop 进程 (PID: {})。",
                killed_pids
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else if config.auto_kill_on_critical {
            "已执行防线保护（当前未检测到运行中的 Claude 进程）。".to_string()
        } else {
            "自动强杀已关闭。".to_string()
        }
    } else {
        "仅警告级别，未终止 Claude 进程，请核查差异报告。".to_string()
    };

    let toast_title = if has_critical {
        "🚨 Claude Watchdog 高危警报：检测到疑似监测/采集模块！"
    } else {
        "⚠️ Claude Watchdog 提醒：检测到版本/行为异常变更"
    };
    let report_name = md_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let toast_body = format!("{top_titles}\n{kill_note}\n报告: {report_name}");

    if !dry_run {
        if config.alert_sound {
            play_alert_beep(highest_severity);
        }
        send_desktop_notification(
            toast_title,
            &toast_body,
            highest_severity,
            config.alert_sound,
        );

        if has_critical
            && config.show_blocking_popup_on_critical
            && CRITICAL_POPUP_OPEN
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let extra = if findings.len() > 3 {
                format!("\n... 另有 {} 项，详见报告", findings.len() - 3)
            } else {
                String::new()
            };
            show_topmost_critical_popup(
                "Claude Watchdog 高危隐私警报".to_string(),
                format!(
                    "检测到 Claude Desktop 存在高危监测/数据采集特征！\n\n版本: {version}\n来源: {source}\n\n{top_titles}{extra}\n\n处置结果: {kill_note}\n\n详细差异报告已保存至:\n{}",
                    md_path.display()
                ),
            );
        }
    }

    Some(AlertDispatchResult {
        highest_severity,
        killed_pids,
        md_report_path: md_path,
        json_report_path: json_path,
    })
}
