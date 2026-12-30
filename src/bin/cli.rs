use claude_watchdog::audit::rules::{capture_baseline, Finding, Severity};
use claude_watchdog::monitor::alerter::dispatch_alert;
use claude_watchdog::monitor::daemon::{
    get_daemon_status, load_baseline, run_one_shot_scan, save_baseline, start_daemon, stop_daemon,
};
use claude_watchdog::platform::{
    get_installed_claude_package, platform_label, send_desktop_notification,
};
use claude_watchdog::ui::icon::{write_png_icon, write_windows_ico};
use claude_watchdog::updater::{check_for_updates, CURRENT_VERSION, GITHUB_RELEASES_PAGE_URL};
use claude_watchdog::{load_config, resolve_project_root};
use std::fs;
use std::process::ExitCode;

fn daemon_binary_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "claude-watchdog-daemon.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "claude-watchdog-daemon"
    }
}

fn print_usage() {
    println!(
        "Claude Watchdog (Rust / {}) — Claude Desktop 反隐蔽监测本地哨兵\n\n\
用法:\n\
  claude-watchdog scan [--no-alert] [--dry-run]   立即执行一次全量扫描（静态包审计 + 本地存储 + 运行时进程/外联）\n\
  claude-watchdog daemon                          前台启动监控守护进程（后台静默版请运行 {}）\n\
  claude-watchdog baseline                        将当前已安装的 Claude Desktop 重新记录为干净基线\n\
  claude-watchdog status                          查看后台守护进程状态、当前基线与最近警报\n\
  claude-watchdog stop                            优雅停止正在运行的后台守护进程\n\
  claude-watchdog test-alert                      发送一条无害的测试警报通知与提示音（不会终止任何进程）\n\
  claude-watchdog check-update [--no-alert]       手动检查 GitHub 最新 Release 版本（仅提示，不自动覆盖更新）\n\
  claude-watchdog generate-icon [path] [size]     生成矢量盾牌应用图标（.ico 或指定像素尺寸的 .png）",
        platform_label(),
        daemon_binary_name()
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") || args.first().is_some_and(|a| a == "help")
    {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let cmd = args.first().map(String::as_str).unwrap_or("scan");
    let project_root = resolve_project_root();

    match cmd {
        "baseline" => {
            let Some(pkg) = get_installed_claude_package() else {
                eprintln!(
                    "未检测到已安装的 Claude Desktop 应用包 ({})。",
                    platform_label()
                );
                return ExitCode::FAILURE;
            };
            let baseline = capture_baseline(&pkg.install_location, &pkg.version);
            let out = match save_baseline(&project_root, &baseline) {
                Ok(path) => path,
                Err(e) => {
                    eprintln!("保存干净基线失败: {e}");
                    return ExitCode::FAILURE;
                }
            };
            println!("已保存干净基线: {}", out.display());
            println!(
                "  版本: {} (app.asar: {})",
                baseline.package_version, baseline.app_version
            );
            println!(
                "  resources 二进制文件数: {}",
                baseline.resource_binaries.len()
            );
            println!("  app.asar 二进制文件数: {}", baseline.asar_binaries.len());
            println!("  原生 N-API 导出符号数: {}", baseline.native_exports.len());
            println!(
                "  ion-dist.asar 采集模块状态: {} 个 0 字节空壳 / {} 个基础辅助模块",
                baseline.ion_dist.zero_byte_collector_count,
                baseline.ion_dist.non_zero_collector_count
            );
            ExitCode::SUCCESS
        }
        "scan" => {
            let mut silent = false;
            let mut dry_run = false;
            for arg in args.iter().skip(1) {
                match arg.as_str() {
                    "--no-alert" => silent = true,
                    "--dry-run" => dry_run = true,
                    other => {
                        eprintln!("未知选项: {other}");
                        print_usage();
                        return ExitCode::FAILURE;
                    }
                }
            }
            let started = std::time::Instant::now();
            let res = run_one_shot_scan(&project_root, "cli-scan", silent, dry_run);
            let elapsed_ms = started.elapsed().as_millis();

            println!("=== Claude Watchdog (Rust) 扫描结果 ({elapsed_ms}ms) ===");
            match &res.pkg {
                Some(p) => println!("已安装版本: {} ({})", p.version, p.package_full_name),
                None => println!("已安装版本: 未安装"),
            }
            println!(
                "当前基线版本: {}",
                res.baseline_version.as_deref().unwrap_or("无")
            );
            if res.live_runtime.running {
                let pids = res
                    .live_runtime
                    .pids
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("Claude Desktop 正在运行: 是 (PID: {pids})");
            } else {
                println!("Claude Desktop 正在运行: 否");
            }
            println!("检出异常数量: {}", res.findings.len());
            if res.findings.is_empty() {
                println!(
                    "✅ 状态安全：未发现 Umber Finch、复活的采集脚本、新增敏感原生接口或可疑运行时行为。"
                );
                ExitCode::SUCCESS
            } else {
                for f in &res.findings {
                    println!("  [{}] ({}) {}", f.severity.as_str(), f.rule_id, f.title);
                    println!("     {}", f.detail);
                }
                if let Some(ar) = &res.alert_result {
                    println!("详细报告: {}", ar.md_report_path.display());
                }
                ExitCode::from(2)
            }
        }
        "daemon" => {
            start_daemon(&project_root);
            ExitCode::SUCCESS
        }
        "status" => {
            let (running, pid_info) = get_daemon_status(&project_root);
            let baseline = load_baseline(&project_root);
            let config = load_config(&project_root);
            let pkg = get_installed_claude_package();

            let alerts_dir = project_root.join("alerts");
            let mut recent_reports: Vec<String> = fs::read_dir(&alerts_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.ends_with(".md").then_some(n)
                })
                .collect();
            recent_reports.sort();
            let tail: Vec<String> = recent_reports.into_iter().rev().take(5).rev().collect();

            println!("=== Claude Watchdog (Rust) 状态 ===");
            if running {
                if let Some(info) = pid_info {
                    println!(
                        "后台守护进程: 运行中 (PID={}, 启动于 {})",
                        info.pid, info.started_at
                    );
                } else {
                    println!("后台守护进程: 运行中");
                }
            } else {
                println!("后台守护进程: 未运行");
            }
            println!(
                "当前安装版本: {}",
                pkg.as_ref()
                    .map(|p| p.version.as_str())
                    .unwrap_or("未检测到")
            );
            match baseline {
                Some(b) => {
                    println!("基线版本: {} (捕获于 {})", b.package_version, b.captured_at)
                }
                None => println!("基线版本: 未初始化"),
            }
            println!(
                "高危自动强杀 Claude: {}",
                if config.auto_kill_on_critical {
                    "已开启"
                } else {
                    "已关闭"
                }
            );
            println!(
                "最近警报报告 ({}): {}",
                tail.len(),
                if tail.is_empty() {
                    "无".to_string()
                } else {
                    tail.join(", ")
                }
            );
            ExitCode::SUCCESS
        }
        "stop" => match stop_daemon(&project_root) {
            Ok(Some(pid)) => {
                println!("已停止后台守护进程 (PID={pid})。");
                ExitCode::SUCCESS
            }
            Ok(None) => {
                println!("Claude Watchdog 当前未在运行。");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("停止失败: {e}");
                ExitCode::FAILURE
            }
        },
        "test-alert" => {
            let os = platform_label();
            let mut config = load_config(&project_root);
            config.auto_kill_on_critical = false;
            config.show_blocking_popup_on_critical = false;
            dispatch_alert(
                &project_root,
                &config,
                "test-alert",
                "test",
                &[Finding {
                    severity: Severity::Warning,
                    rule_id: "SELF_TEST".into(),
                    title: "Claude Watchdog (Rust) 测试警报（工作正常，未终止任何进程）".into(),
                    detail: format!(
                        "这是一条手动触发的连通性测试警报，用于验证 {os} 原生响铃与桌面通知通道。"
                    ),
                }],
                false,
            );
            println!("已发送测试警报，请检查 {os} 桌面通知与提示音。");
            ExitCode::SUCCESS
        }
        "check-update" => {
            let mut no_alert = false;
            for arg in args.iter().skip(1) {
                match arg.as_str() {
                    "--no-alert" => no_alert = true,
                    other => {
                        eprintln!("未知选项: {other}");
                        print_usage();
                        return ExitCode::FAILURE;
                    }
                }
            }
            println!("正在检查 GitHub 最新 Release 版本 (当前版本: v{CURRENT_VERSION})...");
            match check_for_updates() {
                Ok(report) => {
                    let cur_ver = report.current_version.trim_start_matches(['v', 'V']);
                    if report.update_available {
                        println!(
                            "🔔 发现新版本发布: {} (当前版本: v{cur_ver})",
                            report.latest_tag
                        );
                        let pub_date = report.published_at.as_deref().unwrap_or("未知日期");
                        println!("  版本标题: {} (发布于 {pub_date})", report.release_title);
                        if let Some(ref asset) = report.recommended_asset {
                            let size_mb = asset.size_bytes as f64 / (1024.0 * 1024.0);
                            println!(
                                "  推荐安装包 ({}): {} ({size_mb:.2} MB)",
                                platform_label(),
                                asset.name
                            );
                        }
                        if !report.notes_summary.trim().is_empty() {
                            println!(
                                "  更新摘要:\n    {}",
                                report.notes_summary.trim().replace('\n', "\n    ")
                            );
                        }
                        println!(
                            "  前往下载 (请核对 SHA-256 后手动更新，本工具不执行自动覆盖更新): {}",
                            report.release_url
                        );
                        if !no_alert {
                            let cfg = load_config(&project_root);
                            send_desktop_notification(
                                "Claude Watchdog 发现新版本",
                                &format!(
                                    "GitHub 已发布 {}（当前 v{cur_ver}），请前往 Release 页面手动下载更新。",
                                    report.latest_tag
                                ),
                                Severity::Info,
                                cfg.alert_sound,
                            );
                        }
                        ExitCode::SUCCESS
                    } else {
                        println!(
                            "✅ 当前已是最新发布版本 (v{cur_ver} · 最新 Release: {})",
                            report.latest_tag
                        );
                        println!("  Release 页面: {}", report.release_url);
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!(
                        "检查更新失败: {e}\n可手动访问官方 Releases 页面: {GITHUB_RELEASES_PAGE_URL}"
                    );
                    ExitCode::FAILURE
                }
            }
        }
        "generate-icon" => {
            let out = args
                .get(1)
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| project_root.join("claude-watchdog.ico"));
            let is_png = out
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("png"));
            let res = if is_png {
                let size = match args.get(2) {
                    Some(raw) => match raw.parse::<u32>() {
                        Ok(sz) if (1..=4096).contains(&sz) => sz,
                        _ => {
                            eprintln!("无效的 PNG 尺寸: {raw}（需在 1..=4096 之间）");
                            return ExitCode::FAILURE;
                        }
                    },
                    None => 256,
                };
                write_png_icon(&out, size)
            } else {
                write_windows_ico(&out)
            };
            match res {
                Ok(()) => {
                    println!("已生成应用图标 ({}): {}", platform_label(), out.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("生成图标失败: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("未知命令: {other}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}
