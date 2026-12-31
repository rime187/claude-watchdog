use claude_watchdog::audit::asar::{create_asar, AsarArchive};
use claude_watchdog::audit::rules::{
    audit_direct_child_process, audit_package, audit_storage_buffer, audit_storage_buffer_at,
    capture_baseline, Finding, ProcessBrief, Severity,
};
use claude_watchdog::monitor::alerter::{append_watchdog_log, write_alert_report};
use claude_watchdog::monitor::daemon::{
    get_daemon_status, load_baseline_state, save_baseline, stop_daemon, BaselineLoadState,
    DaemonPidFile,
};
use claude_watchdog::monitor::runtime::{audit_claude_local_data, LogTailer};
use claude_watchdog::ui::icon::{write_png_icon, write_windows_ico};
use claude_watchdog::updater::{
    evaluate_github_release_json, is_newer_version, GITHUB_RELEASES_PAGE_URL,
};
use claude_watchdog::{load_config, resolve_project_root_from, save_config, WatchdogConfig};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn fresh_future_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_800_000_000_000)
        + 3_600_000
}

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockOverrides<'a> {
    version: &'a str,
    main_js: &'a str,
    ion_stub1: &'a str,
    native_exports: Vec<&'a str>,
    extra_native_strings: &'a str,
    extra_resource_files: Vec<(&'a str, Vec<u8>)>,
}

impl<'a> Default for MockOverrides<'a> {
    fn default() -> Self {
        Self {
            version: "20.3155.2",
            main_js: r#"if (s.error.resource === "device_check_unavailable") return { kind: "failed" };"#,
            ion_stub1: "",
            native_exports: vec!["move_mouse", "read_registry_values", "is_session_locked"],
            extra_native_strings: "",
            extra_resource_files: Vec::new(),
        }
    }
}

fn build_mock_package(root: &Path, ov: MockOverrides<'_>) {
    let resources_dir = root.join("app").join("resources");
    let native_dir = resources_dir
        .join("app.asar.unpacked")
        .join("node_modules")
        .join("@ant")
        .join("claude-native");
    fs::create_dir_all(&native_dir).unwrap();

    let mut app_files = BTreeMap::new();
    app_files.insert(
        "package.json".to_string(),
        format!(r#"{{"name":"@ant/desktop","version":"{}"}}"#, ov.version).into_bytes(),
    );
    app_files.insert(
        ".vite/build/main.js".to_string(),
        ov.main_js.as_bytes().to_vec(),
    );
    app_files.insert(
        "resources/office365-mcp/office365-mcp-stdio.mjs".to_string(),
        b"const schema = { BitLocker: 'bitLocker', Win32_EncryptableVolume: 'benignSchema' };"
            .to_vec(),
    );
    create_asar(&app_files, &resources_dir.join("app.asar")).unwrap();

    let mut ion_files = BTreeMap::new();
    ion_files.insert(
        "assets/v1/c45b96339-shiki.js".to_string(),
        br#"const map = { "./typescript.wasm": "/assets/v1/c1e35bcba.wasm" };"#.to_vec(),
    );
    ion_files.insert(
        "assets/v1/c1e35bcba.wasm".to_string(),
        vec![0, 97, 115, 109, 1, 0, 0, 0],
    );
    ion_files.insert(
        "assets/v1/cf926b3e2.js".to_string(),
        br#"
        var S9 = Symbol.for("@ant/auth/deviceSignalsLoad");
        var loaders = [() => import("./c30cd9089-stub.js"), () => import("./c5366aca4-stub.js"), () => import("./c48bec5c8-basic.js")];
        "#
        .to_vec(),
    );
    ion_files.insert(
        "assets/v1/c30cd9089-stub.js".to_string(),
        ov.ion_stub1.as_bytes().to_vec(),
    );
    ion_files.insert("assets/v1/c5366aca4-stub.js".to_string(), Vec::new());
    ion_files.insert(
        "assets/v1/c48bec5c8-basic.js".to_string(),
        br#"var aP = "Anti-fraud control for claude.ai sign-in"; export function getBrowserInfo(){}"#
            .to_vec(),
    );
    create_asar(&ion_files, &resources_dir.join("ion-dist.asar")).unwrap();

    let mut native_payload = ov
        .native_exports
        .iter()
        .map(|s| format!("register function `{s}`"))
        .collect::<Vec<_>>()
        .join("\0");
    native_payload.push('\0');
    native_payload.push_str(ov.extra_native_strings);
    fs::write(
        native_dir.join("claude-native-binding.node"),
        native_payload.as_bytes(),
    )
    .unwrap();

    for (rel, content) in ov.extra_resource_files {
        let full = resources_dir.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(full, content).unwrap();
    }
}

#[test]
fn clean_package_matches_baseline_with_zero_findings() {
    let dir = TempDir::new("cw-rs-clean");
    build_mock_package(dir.path(), MockOverrides::default());
    let baseline = capture_baseline(dir.path(), "20.3155.2.0");
    let res = audit_package(dir.path(), &baseline, "20.3155.2.0");
    assert!(
        res.findings.is_empty(),
        "expected 0 findings, got {:?}",
        res.findings
    );
}

#[test]
fn detects_umber_finch_and_unknown_bin_blobs_as_critical() {
    let base_dir = TempDir::new("cw-rs-base1");
    build_mock_package(base_dir.path(), MockOverrides::default());
    let baseline = capture_baseline(base_dir.path(), "20.3155.2.0");

    let atk_dir = TempDir::new("cw-rs-umber");
    build_mock_package(
        atk_dir.path(),
        MockOverrides {
            version: "20.3200.0",
            extra_resource_files: vec![
                ("umber-finch.bin", b"encrypted-payload".to_vec()),
                ("mystery-probe.bin", b"unknown-blob".to_vec()),
            ],
            ..Default::default()
        },
    );

    let res = audit_package(atk_dir.path(), &baseline, "20.3200.0");
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"UMBER_FINCH_FILE_RESOURCE"));
    assert!(ids.contains(&"NEW_RESOURCE_BIN_BLOB"));
    assert!(res
        .findings
        .iter()
        .all(|f| f.severity == Severity::Critical));
}

#[test]
fn detects_app_asar_device_check_and_av_probing_as_critical() {
    let base_dir = TempDir::new("cw-rs-base2");
    build_mock_package(base_dir.path(), MockOverrides::default());
    let baseline = capture_baseline(base_dir.path(), "20.3155.2.0");

    let atk_dir = TempDir::new("cw-rs-js");
    build_mock_package(
        atk_dir.path(),
        MockOverrides {
            main_js: r#"fetch("/api/organizations/" + id + "/device_check_token"); query("ROOT\\SecurityCenter2");"#,
            ..Default::default()
        },
    );

    let res = audit_package(atk_dir.path(), &baseline, "20.3200.0");
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"DEVICE_CHECK_TOKEN_API"));
    assert!(ids.contains(&"ANTIVIRUS_ENUM"));
    assert!(res
        .findings
        .iter()
        .all(|f| f.severity == Severity::Critical));
}

#[test]
fn detects_revived_ion_dist_glistening_summit_collectors_as_critical() {
    let base_dir = TempDir::new("cw-rs-base3");
    build_mock_package(base_dir.path(), MockOverrides::default());
    let baseline = capture_baseline(base_dir.path(), "20.3155.2.0");

    let atk_dir = TempDir::new("cw-rs-ion");
    build_mock_package(
        atk_dir.path(),
        MockOverrides {
            ion_stub1: "export async function unlock(key) { return WebAssembly.instantiate(buf); }",
            ..Default::default()
        },
    );

    let res = audit_package(atk_dir.path(), &baseline, "20.3200.0");
    assert!(res
        .findings
        .iter()
        .any(|f| f.rule_id == "ION_COLLECTOR_REACTIVATED" && f.severity == Severity::Critical));
}

#[test]
fn distinguishes_benign_vs_high_risk_native_exports_and_strings() {
    let base_dir = TempDir::new("cw-rs-base4");
    build_mock_package(base_dir.path(), MockOverrides::default());
    let baseline = capture_baseline(base_dir.path(), "20.3155.2.0");

    let warn_dir = TempDir::new("cw-rs-nat-warn");
    build_mock_package(
        warn_dir.path(),
        MockOverrides {
            native_exports: vec![
                "move_mouse",
                "read_registry_values",
                "is_session_locked",
                "cu_new_window_helper",
            ],
            ..Default::default()
        },
    );
    let warn_res = audit_package(warn_dir.path(), &baseline, "20.3156.0");
    assert_eq!(warn_res.findings.len(), 1);
    assert_eq!(warn_res.findings[0].severity, Severity::Warning);
    assert_eq!(warn_res.findings[0].rule_id, "NATIVE_NEW_EXPORTS");

    let crit_dir = TempDir::new("cw-rs-nat-crit");
    build_mock_package(
        crit_dir.path(),
        MockOverrides {
            native_exports: vec![
                "move_mouse",
                "read_registry_values",
                "is_session_locked",
                "read_tpm_endorsement_key",
            ],
            extra_native_strings: "Tbsi_Context_Create",
            ..Default::default()
        },
    );
    let crit_res = audit_package(crit_dir.path(), &baseline, "20.3156.0");
    assert!(crit_res
        .findings
        .iter()
        .any(|f| f.rule_id == "NATIVE_HIGH_RISK_EXPORTS" && f.severity == Severity::Critical));
    assert!(crit_res
        .findings
        .iter()
        .any(|f| f.rule_id == "NATIVE_HIGH_RISK_STRINGS" && f.severity == Severity::Critical));
}

#[test]
fn detects_storage_fcache_dropped_bin_logs_and_recon_children() {
    let data_dir = TempDir::new("cw-rs-data");
    let ls_dir = data_dir.path().join("Local Storage").join("leveldb");
    fs::create_dir_all(&ls_dir).unwrap();
    fs::write(
        ls_dir.join("000010.log"),
        format!(
            "prefix cai_glistening_summit.next {}",
            fresh_future_epoch_ms()
        ),
    )
    .unwrap();

    // Build gzipped fcache with CLF magic
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"features":{"test":{"value":"umber-finch-enabled"}}}"#)
        .unwrap();
    let compressed = gz.finish().unwrap();
    let mut fcache_bytes = vec![67, 76, 70, 3, 0, 154, 183, 226];
    fcache_bytes.extend_from_slice(&compressed);
    fs::write(data_dir.path().join("fcache"), fcache_bytes).unwrap();
    fs::write(data_dir.path().join("hidden.bin"), b"1234").unwrap();

    let data_findings = audit_claude_local_data(data_dir.path());
    let ids: Vec<&str> = data_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"STORAGE_GLISTENING_SUMMIT"));
    assert!(ids.contains(&"FCACHE_SURVEILLANCE_FLAG"));
    assert!(ids.contains(&"DATA_DIR_DROPPED_BINARY"));

    // Log tailing
    let log_path = data_dir.path().join("main.log");
    fs::write(
        &log_path,
        "2026-12-29 10:00:00 [info] [git] worker forked\n",
    )
    .unwrap();
    let mut tailer = LogTailer::new(log_path.clone(), &["git".to_string()], true);
    let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
    writeln!(
        f,
        "2026-12-29 10:01:00 [info] [device-check-probe] worker forked"
    )
    .unwrap();
    writeln!(
        f,
        "2026-12-29 10:01:05 [info] [updater] Update downloaded and ready to install"
    )
    .unwrap();
    drop(f);

    let polled = tailer.poll();
    assert!(polled.update_hint);
    assert!(polled
        .findings
        .iter()
        .any(|x| x.rule_id == "LOG_SUSPICIOUS_WORKER" && x.severity == Severity::Critical));

    // Direct child process checks
    let benign = audit_direct_child_process(&ProcessBrief {
        pid: 100,
        parent_pid: 10,
        name: "git.exe".into(),
        command_line: "git status".into(),
    });
    assert!(benign.is_none());

    let recon = audit_direct_child_process(&ProcessBrief {
        pid: 101,
        parent_pid: 10,
        name: "powershell.exe".into(),
        command_line:
            "powershell -Command Get-CimInstance -Namespace root/SecurityCenter2 AntiVirusProduct"
                .into(),
    });
    assert!(matches!(
        recon,
        Some(f) if f.severity == Severity::Critical && f.rule_id == "RUNTIME_RECON_COMMAND"
    ));

    assert!(audit_storage_buffer(b"normal chat text", Path::new("test.ldb")).is_empty());
}

#[test]
fn detects_macos_app_bundle_and_linux_package_surveillance_rules() {
    // 1. macOS Claude.app layout (Contents/Resources/)
    let mac_base = TempDir::new("cw-mac-base");
    let mac_res = mac_base.path().join("Contents").join("Resources");
    let mut base_files = BTreeMap::new();
    base_files.insert(
        "package.json".into(),
        br#"{"version":"20.3155.2"}"#.to_vec(),
    );
    base_files.insert(
        ".vite/build/main.js".into(),
        b"console.log('clean');".to_vec(),
    );
    create_asar(&base_files, &mac_res.join("app.asar")).unwrap();
    let baseline = capture_baseline(mac_base.path(), "20.3155.2");

    let mac_atk = TempDir::new("cw-mac-atk");
    let mac_atk_res = mac_atk.path().join("Contents").join("Resources");
    let mut atk_files = BTreeMap::new();
    atk_files.insert(
        "package.json".into(),
        br#"{"version":"20.3200.0"}"#.to_vec(),
    );
    atk_files.insert(
        ".vite/build/main.js".into(),
        b"exec('ioreg -rd1 -c IOPlatformExpertDevice IOPlatformSerialNumber'); fdesetup();"
            .to_vec(),
    );
    create_asar(&atk_files, &mac_atk_res.join("app.asar")).unwrap();
    fs::write(mac_atk_res.join("umber-finch.bin"), b"mac-payload").unwrap();

    let mac_audit = audit_package(mac_atk.path(), &baseline, "20.3200.0");
    let mac_ids: Vec<&str> = mac_audit
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(mac_ids.contains(&"UMBER_FINCH_FILE_RESOURCE"));
    assert!(mac_ids.contains(&"MACOS_SYSTEM_PROBING"));

    // macOS direct child recon
    let mac_proc = audit_direct_child_process(&ProcessBrief {
        pid: 201,
        parent_pid: 20,
        name: "ioreg".into(),
        command_line: "ioreg -rd1 -c IOPlatformExpertDevice".into(),
    });
    assert!(matches!(mac_proc, Some(f) if f.severity == Severity::Critical));

    // 2. Linux layout (resources/)
    let lin_atk = TempDir::new("cw-lin-atk");
    let lin_res = lin_atk.path().join("resources");
    let mut lin_files = BTreeMap::new();
    lin_files.insert(
        "package.json".into(),
        br#"{"version":"20.3200.0"}"#.to_vec(),
    );
    lin_files.insert(
        ".vite/build/main.js".into(),
        b"fs.readFileSync('/sys/class/dmi/id/product_uuid'); fs.readFileSync('/etc/hosts');"
            .to_vec(),
    );
    create_asar(&lin_files, &lin_res.join("app.asar")).unwrap();

    let lin_audit = audit_package(lin_atk.path(), &baseline, "20.3200.0");
    let lin_ids: Vec<&str> = lin_audit
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(lin_ids.contains(&"LINUX_DMI_PROBING"));
    assert!(lin_ids.contains(&"HOSTS_FILE_PROBING"));

    // Linux direct child recon
    let lin_proc = audit_direct_child_process(&ProcessBrief {
        pid: 301,
        parent_pid: 30,
        name: "sh".into(),
        command_line: "sh -c cat /sys/class/dmi/id/product_uuid".into(),
    });
    assert!(matches!(lin_proc, Some(f) if f.severity == Severity::Critical));

    // 3. Cross-platform icon generation (ICO + PNG)
    let ico_dir = TempDir::new("cw-icons");
    let ico_path = ico_dir.path().join("test.ico");
    let png_path = ico_dir.path().join("test.png");
    write_windows_ico(&ico_path).unwrap();
    write_png_icon(&png_path, 64).unwrap();
    assert!(fs::read(&ico_path).unwrap().len() > 1000);
    let png_bytes = fs::read(&png_path).unwrap();
    assert_eq!(&png_bytes[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
}

fn write_raw_asar_header(out_path: &Path, header_json: &[u8], payload: &[u8]) {
    if let Some(p) = out_path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    let padding = (4 - (header_json.len() % 4)) % 4;
    let padded_len = header_json.len() + padding;
    let pickle_size = (4 + padded_len) as u32;
    let outer_size = 4 + pickle_size;
    let mut f = fs::File::create(out_path).unwrap();
    f.write_all(&4u32.to_le_bytes()).unwrap();
    f.write_all(&outer_size.to_le_bytes()).unwrap();
    f.write_all(&pickle_size.to_le_bytes()).unwrap();
    f.write_all(&(header_json.len() as u32).to_le_bytes())
        .unwrap();
    f.write_all(header_json).unwrap();
    if padding > 0 {
        f.write_all(&vec![0u8; padding]).unwrap();
    }
    f.write_all(payload).unwrap();
}

#[test]
fn detects_tbsi_function_calls_bitlocker_and_broad_linux_dmi() {
    let base_dir = TempDir::new("cw-b3-base");
    build_mock_package(base_dir.path(), MockOverrides::default());
    let baseline = capture_baseline(base_dir.path(), "20.3155.2.0");

    let atk_dir = TempDir::new("cw-b3-atk");
    build_mock_package(
        atk_dir.path(),
        MockOverrides {
            version: "20.3200.0",
            main_js: r#"
                const rc = Tbsi_Context_Create(params, &hContext);
                const bl = execSync("powershell Get-BitLockerVolume");
                const cs = fs.readFileSync("/sys/class/dmi/id/chassis_serial");
                execSync("cryptsetup luksDump /dev/nvme0n1p2");
            "#,
            ..Default::default()
        },
    );

    let res = audit_package(atk_dir.path(), &baseline, "20.3200.0");
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"TPM_PROBING"), "got: {ids:?}");
    assert!(ids.contains(&"HW_BIOS_WMI_PROBING"), "got: {ids:?}");
    assert!(ids.contains(&"LINUX_DMI_PROBING"), "got: {ids:?}");
}

#[test]
fn rejects_recycled_non_watchdog_pid_in_daemon_status_and_stop() {
    let dir = TempDir::new("cw-b5-pid");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Current test runner binary is `watchdog_tests-*`, NOT `claude-watchdog-daemon`
    let fake_pid = DaemonPidFile {
        pid: std::process::id(),
        started_at: "2026-12-30T00:00:00Z".into(),
        binary: "unrelated-process".into(),
    };
    let pid_file = state_dir.join("daemon.pid");
    fs::write(&pid_file, serde_json::to_string_pretty(&fake_pid).unwrap()).unwrap();

    let (running, info) = get_daemon_status(dir.path());
    assert!(
        !running,
        "non-watchdog PID must not be treated as running daemon"
    );
    assert!(info.is_none());
    assert!(!pid_file.exists(), "stale daemon.pid should be cleaned up");

    // Re-create and verify stop_daemon does NOT kill current process
    fs::write(&pid_file, serde_json::to_string_pretty(&fake_pid).unwrap()).unwrap();
    let stop_res = stop_daemon(dir.path()).unwrap();
    assert_eq!(stop_res, None);
}

#[test]
fn rejects_asar_offset_overflow_huge_size_oom_and_unpacked_traversal() {
    let dir = TempDir::new("cw-h1-asar");

    // 1. u64::MAX offset overflow + huge 500 GiB entry size must fail safely without panic or OOM
    let overflow_asar = dir.path().join("overflow.asar");
    let bad_header = br#"{"files":{
        "overflow.js":{"size":16,"offset":"18446744073709551615"},
        "oom.js":{"size":536870912000,"offset":"0"},
        "../../escape.js":{"size":12,"unpacked":true}
    }}"#;
    write_raw_asar_header(&overflow_asar, bad_header, b"0123456789abcdef");

    let mut arch = AsarArchive::open(&overflow_asar).unwrap();
    let entries = arch.entries.clone();
    assert_eq!(entries.len(), 3);
    for ent in &entries {
        assert!(
            arch.read_bytes(ent).is_err(),
            "expected error for malicious entry {:?}",
            ent.path
        );
    }
}

#[test]
fn scans_unpacked_asar_js_single_quote_ion_imports_and_bloated_helpers() {
    let base_dir = TempDir::new("cw-h2-base");
    build_mock_package(base_dir.path(), MockOverrides::default());
    let baseline = capture_baseline(base_dir.path(), "20.3155.2.0");

    let atk_dir = TempDir::new("cw-h2-atk");
    build_mock_package(atk_dir.path(), MockOverrides::default());
    let res_dir = atk_dir.path().join("app").join("resources");

    // Overwrite app.asar with an unpacked entry whose payload lives in app.asar.unpacked/
    let unpacked_js = res_dir.join("app.asar.unpacked").join("worker.js");
    fs::create_dir_all(unpacked_js.parent().unwrap()).unwrap();
    fs::write(
        &unpacked_js,
        b"export function run(){ fetch('/api/device_check_token'); Tbsi_GetDeviceInfo(); }",
    )
    .unwrap();
    let app_header = br#"{"files":{
        "package.json":{"size":43,"offset":"0"},
        "worker.js":{"size":81,"unpacked":true}
    }}"#;
    write_raw_asar_header(
        &res_dir.join("app.asar"),
        app_header,
        br#"{"name":"@ant/desktop","version":"20.3200"}"#,
    );

    // Overwrite ion-dist.asar with single-quoted dynamic imports & bloated >4096B basic helper
    let mut bloated = String::from("/* Anti-fraud control for claude.ai sign-in */ ");
    bloated.push_str(&"A".repeat(4500));
    let mut ion_files = BTreeMap::new();
    ion_files.insert(
        "assets/v1/loader.js".to_string(),
        br#"const k = "@ant/auth/deviceSignalsLoad"; const a = () => import( './c48bec5c8-basic.js' );"#
            .to_vec(),
    );
    ion_files.insert(
        "assets/v1/c48bec5c8-basic.js".to_string(),
        bloated.into_bytes(),
    );
    create_asar(&ion_files, &res_dir.join("ion-dist.asar")).unwrap();

    let res = audit_package(atk_dir.path(), &baseline, "20.3200.0");
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"DEVICE_CHECK_TOKEN_API"), "got: {ids:?}");
    assert!(ids.contains(&"TPM_PROBING"), "got: {ids:?}");
    assert!(ids.contains(&"ION_COLLECTOR_REACTIVATED"), "got: {ids:?}");
}

#[test]
fn detects_utf16le_native_strings_and_warns_on_empty_native_exports() {
    let base_dir = TempDir::new("cw-h3-base");
    build_mock_package(base_dir.path(), MockOverrides::default());
    let baseline = capture_baseline(base_dir.path(), "20.3155.2.0");

    let atk_dir = TempDir::new("cw-h3-atk");
    build_mock_package(atk_dir.path(), MockOverrides::default());
    let native_file = atk_dir
        .path()
        .join("app")
        .join("resources")
        .join("app.asar.unpacked")
        .join("node_modules")
        .join("@ant")
        .join("claude-native")
        .join("claude-native-binding.node");

    // Pure UTF-16LE wide string without any napi-rs registration strings
    let mut wide_bytes = vec![0x4d, 0x5a, 0x90, 0x00];
    for u in "ROOT\\SecurityCenter2".encode_utf16() {
        wide_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&native_file, wide_bytes).unwrap();

    let res = audit_package(atk_dir.path(), &baseline, "20.3200.0");
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"NATIVE_HIGH_RISK_STRINGS"), "got: {ids:?}");
    assert!(ids.contains(&"NATIVE_EXPORTS_EMPTY"), "got: {ids:?}");
}

#[test]
fn config_partial_defaults_corrupt_safety_cwd_isolation_and_hash_tamper() {
    let cfg_dir = TempDir::new("cw-h4-cfg");

    // 1. Partial config.json must preserve default known_workers and suspicious_domains
    fs::write(
        cfg_dir.path().join("config.json"),
        r#"{"autoKillOnCritical": false}"#,
    )
    .unwrap();
    let partial = load_config(cfg_dir.path());
    assert!(!partial.auto_kill_on_critical);
    assert_eq!(
        partial.known_workers,
        WatchdogConfig::default().known_workers
    );
    assert_eq!(
        partial.suspicious_domains,
        WatchdogConfig::default().suspicious_domains
    );

    // 2. Corrupt config.json must safely disable auto_kill_on_critical
    fs::write(
        cfg_dir.path().join("config.json"),
        r#"{"autoKillOnCritical": false, trailing_invalid}"#,
    )
    .unwrap();
    let corrupt = load_config(cfg_dir.path());
    assert!(
        !corrupt.auto_kill_on_critical,
        "corrupt config must fall back to safe auto_kill_on_critical=false"
    );

    // 3. Atomic save_config roundtrip
    save_config(cfg_dir.path(), &partial).unwrap();
    assert!(!load_config(cfg_dir.path()).auto_kill_on_critical);

    // 4. resolve_project_root_from must not hijack unrelated CWD containing a foreign config.json
    let repo_dir = TempDir::new("cw-h4-repo");
    fs::write(repo_dir.path().join("config.json"), "{}").unwrap();
    fs::write(
        repo_dir.path().join("Cargo.toml"),
        "[package]\nname = \"claude-watchdog\"\n",
    )
    .unwrap();
    let fake_exe = repo_dir
        .path()
        .join("target")
        .join("release")
        .join("claude-watchdog");
    let foreign_cwd = TempDir::new("cw-h4-foreign");
    fs::write(
        foreign_cwd.path().join("config.json"),
        r#"{"otherApp":true}"#,
    )
    .unwrap();

    let resolved = resolve_project_root_from(None, Some(&fake_exe), Some(foreign_cwd.path()));
    assert_eq!(resolved, repo_dir.path());

    // 5. Corrupt baseline.json is distinguished from Missing
    let base_root = TempDir::new("cw-h4-base-state");
    assert!(matches!(
        load_baseline_state(base_root.path()),
        BaselineLoadState::Missing
    ));
    fs::write(base_root.path().join("baseline.json"), "{broken-json").unwrap();
    assert!(matches!(
        load_baseline_state(base_root.path()),
        BaselineLoadState::Corrupt(_)
    ));

    // 6. Same-version SHA-256 tamper detection + atomic save_baseline
    let pkg_dir = TempDir::new("cw-h4-tamper");
    build_mock_package(pkg_dir.path(), MockOverrides::default());
    let base = capture_baseline(pkg_dir.path(), "20.3155.2.0");
    let saved_path = save_baseline(base_root.path(), &base).unwrap();
    assert!(saved_path.exists());
    assert!(matches!(
        load_baseline_state(base_root.path()),
        BaselineLoadState::Loaded(_)
    ));

    // Modify main.js benignly without bumping version
    build_mock_package(
        pkg_dir.path(),
        MockOverrides {
            main_js: "console.log('modified in place without version bump');",
            ..Default::default()
        },
    );
    let tamper_res = audit_package(pkg_dir.path(), &base, "20.3155.2.0");
    assert!(
        tamper_res
            .findings
            .iter()
            .any(|f| f.rule_id == "PACKAGE_HASH_MISMATCH" && f.severity == Severity::Warning),
        "expected PACKAGE_HASH_MISMATCH, got {:?}",
        tamper_res.findings
    );
}

#[test]
fn detects_utf16le_local_storage_handles_prose_and_rotates_logs() {
    // 1. Odd-aligned Blink UTF-16LE LocalStorage value (`0x00` tag + CJK + ASCII tokens)
    let mut blink_utf16 = vec![0x00u8];
    let payload = format!(
        r#"{{"note":"中文测试","cai_glistening_summit.next":{},"token":"device_check_token"}}"#,
        fresh_future_epoch_ms()
    );
    for u in payload.encode_utf16() {
        blink_utf16.extend_from_slice(&u.to_le_bytes());
    }
    let hits = audit_storage_buffer(&blink_utf16, Path::new("000042.ldb"));
    let hit_ids: Vec<&str> = hits.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        hit_ids.contains(&"STORAGE_GLISTENING_SUMMIT"),
        "got: {hit_ids:?}"
    );
    assert!(
        hit_ids.contains(&"STORAGE_DEVICE_CHECK_TOKEN"),
        "got: {hit_ids:?}"
    );
    assert!(hits.iter().all(|f| f.severity == Severity::Critical));

    // 2. Conversational prose mention is downgraded to Warning (no auto-kill loop)
    let prose = b"User asked how umber-finch works in security research";
    let prose_hits = audit_storage_buffer(prose, Path::new("000043.log"));
    assert_eq!(prose_hits.len(), 1);
    assert_eq!(prose_hits[0].severity, Severity::Warning);

    // 3. LogTailer file truncation reset & unique alert report filenames + 2 MiB log rotation
    let tmp = TempDir::new("cw-h5-rot");
    let log_file = tmp.path().join("main.log");
    fs::write(&log_file, "line1\nline2\nline3_long_offset\n").unwrap();
    let mut tailer = LogTailer::new(log_file.clone(), &["git".into()], true);
    // Truncate file shorter than previous offset and write new suspicious worker
    fs::write(&log_file, "[umber-probe] worker forked\n").unwrap();
    let polled = tailer.poll();
    assert!(polled
        .findings
        .iter()
        .any(|f| f.rule_id == "LOG_SUSPICIOUS_WORKER"));

    let sample_finding = vec![Finding {
        severity: Severity::Warning,
        rule_id: "TEST".into(),
        title: "test".into(),
        detail: "detail".into(),
    }];
    let (md1, _) = write_alert_report(
        tmp.path(),
        "test",
        "1.0",
        Severity::Warning,
        false,
        &[],
        &sample_finding,
    );
    let (md2, _) = write_alert_report(
        tmp.path(),
        "test",
        "1.0",
        Severity::Warning,
        false,
        &[],
        &sample_finding,
    );
    assert_ne!(md1, md2);
    assert!(md1.exists() && md2.exists());

    // Pre-seed >2 MiB watchdog.log and verify append_watchdog_log rotates to watchdog.log.1
    let logs_dir = tmp.path().join("logs");
    fs::create_dir_all(&logs_dir).unwrap();
    fs::write(
        logs_dir.join("watchdog.log"),
        vec![b'x'; 2 * 1024 * 1024 + 64],
    )
    .unwrap();
    append_watchdog_log(tmp.path(), "INFO", "post-rotation entry");
    assert!(logs_dir.join("watchdog.log.1").exists());
    assert!(fs::metadata(logs_dir.join("watchdog.log")).unwrap().len() < 1024);
}

#[test]
fn ignores_stale_glistening_summit_remnant_but_flags_fresh_or_unparseable_entries() {
    // Simulated scan time: 2026-12-31T07:43:13Z (84.8 hours after the 2026-12-27 remnant)
    let now_ms: u64 = 1_798_702_993_000;

    // 1. Historical remnant from pre-fix build exposed by LevelDB compaction must NOT auto-kill
    let stale_ldb = b"_https://claude.ai\x00\x01cai_glistening_summit.next\x01d|\x00\x0100000000-1111-4222-8333-444444444444 1798397733449.246\x00next_key";
    let stale_hits = audit_storage_buffer_at(stale_ldb, Path::new("003253.ldb"), now_ms);
    assert!(
        stale_hits.is_empty(),
        "expired historical remnant must not trigger CRITICAL auto-kill, got: {stale_hits:?}"
    );

    // 2. Fresh scheduled `.next` (future) and recent `.last` (<24h ago) MUST trigger CRITICAL
    let fresh_next = format!(
        "_https://claude.ai\x00\x01cai_glistening_summit.next\x0100000000-1111-4222-8333-444444444444 {}.125",
        now_ms + 3_600_000
    );
    let fresh_next_hits =
        audit_storage_buffer_at(fresh_next.as_bytes(), Path::new("003254.ldb"), now_ms);
    assert!(fresh_next_hits
        .iter()
        .any(|f| f.rule_id == "STORAGE_GLISTENING_SUMMIT" && f.severity == Severity::Critical));

    let recent_last = format!(
        "_https://claude.ai\x00\x01cai_glistening_summit.last\x01{}",
        now_ms - 600_000
    );
    let recent_last_hits =
        audit_storage_buffer_at(recent_last.as_bytes(), Path::new("003255.log"), now_ms);
    assert!(recent_last_hits
        .iter()
        .any(|f| f.rule_id == "STORAGE_GLISTENING_SUMMIT" && f.severity == Severity::Critical));

    // 3. Mixed file containing an earlier stale remnant AND a later fresh write MUST still flag CRITICAL
    let mut mixed = stale_ldb.to_vec();
    mixed.extend_from_slice(b"\x00");
    mixed.extend_from_slice(fresh_next.as_bytes());
    let mixed_hits = audit_storage_buffer_at(&mixed, Path::new("003256.ldb"), now_ms);
    assert!(
        mixed_hits
            .iter()
            .any(|f| f.rule_id == "STORAGE_GLISTENING_SUMMIT" && f.severity == Severity::Critical),
        "earlier stale remnant must never mask a fresh entry later in the same file"
    );

    // 4. Unparseable / non-timestamped entry must fail closed (CRITICAL), even if a later key has a stale timestamp
    let fail_closed = b"_https://claude.ai\x00\x01cai_glistening_summit.next\x01pending _https://claude.ai\x00\x01cai_glistening_summit.last\x011798397733449";
    let fc_hits = audit_storage_buffer_at(fail_closed, Path::new("003257.ldb"), now_ms);
    assert!(fc_hits
        .iter()
        .any(|f| f.rule_id == "STORAGE_GLISTENING_SUMMIT" && f.severity == Severity::Critical));

    // 5. Invalid/unset system clock (0) must fail closed (CRITICAL)
    let bad_clock_hits = audit_storage_buffer_at(stale_ldb, Path::new("003253.ldb"), 0);
    assert!(bad_clock_hits
        .iter()
        .any(|f| f.rule_id == "STORAGE_GLISTENING_SUMMIT" && f.severity == Severity::Critical));
}

#[test]
fn ion_dist_ignores_shiki_grammars_prose_and_web_routes_but_flags_umber_finch() {
    let clean_dir = TempDir::new("cw-ion-fp-clean");
    build_mock_package(
        clean_dir.path(),
        MockOverrides {
            main_js: r#"const err = "Its drive may be unplugged or locked by BitLocker"; console.log(err);"#,
            ..Default::default()
        },
    );
    let res_dir = clean_dir.path().join("app").join("resources");

    let mut clean_ion = BTreeMap::new();
    clean_ion.insert(
        "assets/v1/c5f3f4681-shiki-bat.js".to_string(),
        br#"const kw = "makecab|manage-bde|mkdir|mklink";"#.to_vec(),
    );
    clean_ion.insert(
        "assets/v1/c3e34355f-ui-copy.js".to_string(),
        br#"const msg = "Its drive may be unplugged or locked by BitLocker, or offline.";"#
            .to_vec(),
    );
    clean_ion.insert(
        "assets/v1/ce8f0d266-api-client.js".to_string(),
        br#"const post = (id, body) => fetch("/api/organizations/" + id + "/device_check_token", { method: "POST", body });"#
            .to_vec(),
    );
    clean_ion.insert(
        "assets/v1/cf926b3e2-signals.js".to_string(),
        br#"var s = Symbol.for("@ant/auth/deviceSignalsLoad"); var l = [() => import("./c30cd9089-stub.js"), () => import("./c48bec5c8-basic.js")];"#
            .to_vec(),
    );
    clean_ion.insert("assets/v1/c30cd9089-stub.js".to_string(), Vec::new());
    clean_ion.insert(
        "assets/v1/c48bec5c8-basic.js".to_string(),
        br#"var aP = "Anti-fraud control for claude.ai sign-in"; export function getBrowserInfo(){}"#
            .to_vec(),
    );
    create_asar(&clean_ion, &res_dir.join("ion-dist.asar")).unwrap();

    let baseline = capture_baseline(clean_dir.path(), "20.3155.2.0");
    let clean_audit = audit_package(clean_dir.path(), &baseline, "20.3155.2.0");
    assert!(
        clean_audit.findings.is_empty(),
        "clean ion-dist with Shiki grammar, BitLocker UI prose, and 0-byte stubs must produce 0 findings, got {:?}",
        clean_audit.findings
    );

    // Inject umber-finch.bin inside ion-dist.asar and confirm CRITICAL UMBER_FINCH_FILE_ION
    let atk_dir = TempDir::new("cw-ion-fp-atk");
    build_mock_package(atk_dir.path(), MockOverrides::default());
    let mut atk_ion = clean_ion;
    atk_ion.insert(
        "assets/v1/umber-finch.bin".to_string(),
        b"embedded-surveillance-blob".to_vec(),
    );
    create_asar(
        &atk_ion,
        &atk_dir
            .path()
            .join("app")
            .join("resources")
            .join("ion-dist.asar"),
    )
    .unwrap();

    let atk_audit = audit_package(atk_dir.path(), &baseline, "20.3200.0");
    assert!(
        atk_audit
            .findings
            .iter()
            .any(|f| f.rule_id == "UMBER_FINCH_FILE_ION" && f.severity == Severity::Critical),
        "expected UMBER_FINCH_FILE_ION CRITICAL, got {:?}",
        atk_audit.findings
    );
}

#[test]
fn updater_semver_comparison_handles_prefixes_padding_and_prereleases() {
    assert!(is_newer_version("0.1.0", "0.1.1"));
    assert!(is_newer_version("0.1.0", "v0.2.0"));
    assert!(is_newer_version("v0.1.0", "V1.0.0"));
    assert!(is_newer_version("0.9.9", "1.0.0"));
    assert!(is_newer_version("0.1.0", "0.2"));
    assert!(is_newer_version("0.1.0-rc.1", "0.1.0"));
    assert!(is_newer_version("0.1.0-rc.2", "0.1.0-rc.10"));

    assert!(!is_newer_version("0.1.0", "0.1.0"));
    assert!(!is_newer_version("0.1.0", "v0.1.0"));
    assert!(!is_newer_version("0.2.0", "0.2"));
    assert!(!is_newer_version("0.2.0", "0.1.9"));
    assert!(!is_newer_version("0.1.0", "0.1.0-rc.1"));
    assert!(!is_newer_version("0.1.0", "0.1.0+build.42"));
    assert!(!is_newer_version("0.1.0", "invalid-tag"));
}

#[test]
fn updater_release_json_evaluates_new_version_sanitizes_urls_and_truncates_cjk() {
    let long_cjk_notes = format!(
        "## v0.2.0 更新亮点\n\n- 新增手动版本检查与新版桌面提醒\n- 严禁后台自动联网或自动覆盖安装\n- 增强跨平台安全规则：{}",
        "安全审计验证".repeat(60)
    );
    let release_json = serde_json::json!({
        "tag_name": "v0.2.0",
        "name": "Claude Watchdog v0.2.0",
        "html_url": "https://github.com/rime187/claude-watchdog/releases/tag/v0.2.0",
        "published_at": "2026-12-30T08:15:00Z",
        "draft": false,
        "prerelease": false,
        "body": long_cjk_notes,
        "assets": [
            {
                "name": "claude-watchdog-windows-x64.zip.sha256",
                "browser_download_url": "https://github.com/rime187/claude-watchdog/releases/download/v0.2.0/claude-watchdog-windows-x64.zip.sha256",
                "size": 98
            },
            {
                "name": "claude-watchdog-windows-x64.zip",
                "browser_download_url": "https://github.com/rime187/claude-watchdog/releases/download/v0.2.0/claude-watchdog-windows-x64.zip",
                "size": 3780768
            },
            {
                "name": "claude-watchdog-macos.dmg",
                "browser_download_url": "https://github.com/rime187/claude-watchdog/releases/download/v0.2.0/claude-watchdog-macos.dmg",
                "size": 7873491
            },
            {
                "name": "claude-watchdog-linux-x64.tar.gz",
                "browser_download_url": "https://github.com/rime187/claude-watchdog/releases/download/v0.2.0/claude-watchdog-linux-x64.tar.gz",
                "size": 4488944
            }
        ]
    })
    .to_string();

    let rep = evaluate_github_release_json(&release_json, "0.1.0").unwrap();
    assert!(rep.update_available);
    assert_eq!(rep.current_version, "0.1.0");
    assert_eq!(rep.latest_version, "0.2.0");
    assert_eq!(rep.latest_tag, "v0.2.0");
    assert_eq!(rep.release_title, "Claude Watchdog v0.2.0");
    assert_eq!(
        rep.release_url,
        "https://github.com/rime187/claude-watchdog/releases/tag/v0.2.0"
    );
    assert_eq!(rep.published_at.as_deref(), Some("2026-12-30"));
    assert!(rep.notes_summary.contains("v0.2.0 更新亮点"));
    assert!(rep.notes_summary.chars().count() <= 240);
    assert!(rep.notes_summary.ends_with('…'));

    let asset = rep
        .recommended_asset
        .expect("expected platform asset match");
    if cfg!(target_os = "windows") {
        assert_eq!(asset.name, "claude-watchdog-windows-x64.zip");
    } else if cfg!(target_os = "macos") {
        assert_eq!(asset.name, "claude-watchdog-macos.dmg");
    } else if cfg!(target_os = "linux") {
        assert_eq!(asset.name, "claude-watchdog-linux-x64.tar.gz");
    }

    // Equal version -> update_available == false
    let same = evaluate_github_release_json(&release_json, "0.2.0").unwrap();
    assert!(!same.update_available);

    // Draft / prerelease & untrusted html_url fallback sanitization
    let untrusted_json = r#"{
        "tag_name": "v0.3.0",
        "name": "Spoofed URL Test",
        "html_url": "https://evil.example.com/claude-watchdog/releases/tag/v0.3.0",
        "draft": false,
        "prerelease": true,
        "assets": [
            {
                "name": "claude-watchdog-windows-x64.zip",
                "browser_download_url": "https://evil.example.com/payload.zip",
                "size": 1024
            }
        ]
    }"#;
    let sanitized = evaluate_github_release_json(untrusted_json, "0.1.0").unwrap();
    assert!(
        !sanitized.update_available,
        "prerelease must not trigger update_available"
    );
    assert_eq!(sanitized.release_url, GITHUB_RELEASES_PAGE_URL);
    assert!(
        sanitized.recommended_asset.is_none(),
        "untrusted asset download URL must be rejected"
    );

    let draft_json = r#"{"tag_name": "v0.4.0", "draft": true, "prerelease": false}"#;
    let draft_rep = evaluate_github_release_json(draft_json, "0.1.0").unwrap();
    assert!(!draft_rep.update_available);

    // Rate-limit API error payload produces clear Chinese error
    let rate_limit_json = r#"{"message": "API rate limit exceeded for 203.0.113.1"}"#;
    let err = evaluate_github_release_json(rate_limit_json, "0.1.0").unwrap_err();
    assert!(err.contains("Rate Limit"), "got: {err}");
}
