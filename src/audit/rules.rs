use crate::audit::asar::AsarArchive;
use crate::platform::utc_now_rfc3339;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::Warning => "WARNING",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub severity: Severity,
    pub rule_id: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BaselineHashes {
    pub app_asar: Option<String>,
    pub ion_dist_asar: Option<String>,
    pub native_binding: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IonCollectorMeta {
    pub path: String,
    pub size: u64,
    pub is_known_basic_helper: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IonDistBaseline {
    pub zero_byte_collector_count: usize,
    pub non_zero_collector_count: usize,
    pub non_zero_collector_files: Vec<IonCollectorMeta>,
    pub non_shiki_wasm_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Baseline {
    pub schema_version: u32,
    pub captured_at: String,
    pub package_version: String,
    pub app_version: String,
    pub install_location: String,
    pub hashes: BaselineHashes,
    pub resource_binaries: Vec<String>,
    pub asar_binaries: Vec<String>,
    pub native_exports: Vec<String>,
    pub ion_dist: IonDistBaseline,
}

#[derive(Debug, Clone)]
pub struct PackageAuditResult {
    pub scanned_at: String,
    pub install_location: String,
    pub package_version: String,
    pub app_version: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct ProcessBrief {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub command_line: String,
}

struct CodeRule {
    id: &'static str,
    label: &'static str,
    regex: Regex,
    skip_office_schema_allowlist: bool,
}

fn binary_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\.(bin|wasm|node|dll|dylib|so|exe|ps1|sh|bat|cmd|vbs|msi|msix|appimage)$")
            .unwrap()
    })
}

fn text_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\.(js|mjs|cjs|json)$").unwrap())
}

fn umber_finch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)umber[-_]?finch").unwrap())
}

fn high_risk_symbol_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)umber|finch|tpm|tbsi|antivirus|defender|security[-_]?center|bitlocker|bios|baseboard|serial[-_]?number|hosts[-_]?file|read[-_]?hosts|proxy[-_]?detect|vpn[-_]?detect|clash|sing[-_]?box|keylog|keystroke[-_]?count|mouse[-_]?count|device[-_]?check|fingerprint|attest[-_]?device|collect[-_]?signal|probe[-_]?system|anti[-_]?fraud|anti[-_]?abuse|endorsement").unwrap()
    })
}

fn app_asar_critical_rules() -> &'static [CodeRule] {
    static RULES: OnceLock<Vec<CodeRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            CodeRule {
                id: "UMBER_FINCH_REF",
                label: "疑似 Umber Finch 隐藏模块引用",
                regex: Regex::new(r"(?i)umber[-_]?finch").unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "DEVICE_CHECK_TOKEN_API",
                label: "疑似 device_check_token 上报接口调用",
                regex: Regex::new(r"(?i)device_check_token").unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "BROWSER_REPORT_API",
                label: "疑似 browser_report 设备指纹上报逻辑",
                regex: Regex::new(r"(?i)\bbrowser_report\b").unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "GLISTENING_SUMMIT_IN_MAIN",
                label: "主进程出现 cai_glistening_summit 采集逻辑",
                regex: Regex::new(r"(?i)cai_glistening_summit").unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "TPM_PROBING",
                label: "疑似 TPM 安全芯片探测代码",
                regex: Regex::new(r"(?i)\b(Tbsi_[A-Za-z0-9_]*|tbs\.dll|Win32_Tpm|Get-Tpm)\b")
                    .unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "ANTIVIRUS_ENUM",
                label: "疑似杀毒软件/安全中心枚举代码",
                regex: Regex::new(r"(?i)(SecurityCenter2|AntiVirusProduct|Get-MpComputerStatus)")
                    .unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "HW_BIOS_WMI_PROBING",
                label: "疑似硬件序列号/BitLocker WMI 探测代码",
                regex: Regex::new(
                    r"(?i)\b(Win32_BIOS|Win32_BaseBoard|Win32_DiskDrive|Win32_EncryptableVolume|manage-bde|Get-BitLockerVolume|BitLockerVolume|MicrosoftVolumeEncryption)\b",
                )
                .unwrap(),
                skip_office_schema_allowlist: true,
            },
            CodeRule {
                id: "HOSTS_FILE_PROBING",
                label: "疑似读取系统 hosts 文件代码",
                regex: Regex::new(r"(?i)(drivers[\\/]+etc[\\/]+hosts|/etc/hosts)").unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "MACOS_SYSTEM_PROBING",
                label: "疑似 macOS 硬件序列号/FileVault/SIP/全局输入钩子探测代码",
                regex: Regex::new(
                    r"(?i)\b(IOPlatformSerialNumber|IOPlatformUUID|fdesetup|csrutil|CGEventTapCreate)\b",
                )
                .unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "LINUX_DMI_PROBING",
                label: "疑似 Linux DMI 硬件序列号/磁盘加密探测代码",
                regex: Regex::new(
                    r"(?i)(/sys/class/dmi/id/[A-Za-z0-9_-]+|\bdmidecode\b|\bcryptsetup\b)",
                )
                .unwrap(),
                skip_office_schema_allowlist: false,
            },
            CodeRule {
                id: "PROXY_TOOL_SNIFFING",
                label: "疑似检测代理/翻墙客户端特征代码",
                regex: Regex::new(r"(?i)\b(sing-box|mihomo|clash-verge|clash\.meta|v2rayN)\b")
                    .unwrap(),
                skip_office_schema_allowlist: false,
            },
        ]
    })
}

const NATIVE_BINARY_CRITICAL_STRINGS: &[&str] = &[
    "umber-finch",
    "umber_finch",
    "device_check_token",
    "Tbsi_Context_Create",
    "Tbsi_GetDeviceInfo",
    "tbs.dll",
    "ROOT\\SecurityCenter2",
    "AntiVirusProduct",
    "Win32_BIOS",
    "Win32_BaseBoard",
    "Win32_DiskDrive",
    "Win32_EncryptableVolume",
    "drivers\\etc\\hosts",
    "IOPlatformSerialNumber",
    "IOPlatformUUID",
    "CGEventTapCreate",
    "/sys/class/dmi/id/product_uuid",
    "sing-box",
    "v2rayN",
];

const OFFICE_SCHEMA_ALLOWLIST: &[&str] = &["resources/office365-mcp/office365-mcp-stdio.mjs"];

pub fn sha256_file(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn extract_native_exports(native_path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(native_path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    static REG_RE: OnceLock<Regex> = OnceLock::new();
    let re =
        REG_RE.get_or_init(|| Regex::new(r"register (?:function|class|struct) `([^`]+)`").unwrap());
    let mut syms = BTreeSet::new();
    for cap in re.captures_iter(&text) {
        if let Some(m) = cap.get(1) {
            syms.insert(m.as_str().to_string());
        }
    }
    syms.into_iter().collect()
}

struct LooseFile {
    rel_path: String,
    full_path: PathBuf,
    size: u64,
}

fn list_dir_recursive(root: &Path, base: &Path, out: &mut Vec<LooseFile>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let full = ent.path();
        if let Ok(meta) = ent.metadata() {
            if meta.is_dir() {
                list_dir_recursive(&full, base, out);
            } else if meta.is_file() {
                let rel = full
                    .strip_prefix(base)
                    .unwrap_or(&full)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(LooseFile {
                    rel_path: rel,
                    full_path: full,
                    size: meta.len(),
                });
            }
        }
    }
}

fn resolve_asar_rel_import(parent_dir: &str, rel: &str) -> Option<String> {
    if !rel.starts_with("./") && !rel.starts_with("../") {
        return None;
    }
    let mut stack: Vec<&str> = if parent_dir.is_empty() {
        Vec::new()
    } else {
        parent_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            seg => stack.push(seg),
        }
    }
    (!stack.is_empty()).then(|| stack.join("/"))
}

fn is_ion_js_ext(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs")
}

pub struct IonInspection {
    pub zero_byte_collectors: Vec<IonCollectorMeta>,
    pub non_zero_collectors: Vec<IonCollectorMeta>,
    pub non_shiki_wasm_files: Vec<(String, u64)>,
}

fn inspect_ion_dist_from_archive(ion: &mut AsarArchive) -> IonInspection {
    let entries = ion.entries.clone();
    let entry_map: HashMap<String, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.path.clone(), i))
        .collect();

    let mut wasm_files = Vec::new();
    for e in &entries {
        if e.path.ends_with(".wasm") {
            wasm_files.push((e.path.clone(), e.size));
        }
    }

    static SHIKI_WASM_RE: OnceLock<Regex> = OnceLock::new();
    let shiki_re =
        SHIKI_WASM_RE.get_or_init(|| Regex::new(r"assets/v1/([a-zA-Z0-9_-]+\.wasm)").unwrap());
    static IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    let import_re =
        IMPORT_RE.get_or_init(|| Regex::new(r#"import\(\s*["'`]([^"'`]+)["'`]\s*\)"#).unwrap());

    let mut shiki_wasms = HashSet::new();
    let mut zero_byte_collectors = Vec::new();
    let mut non_zero_collectors = Vec::new();
    let mut seen_collectors = HashSet::new();

    for e in &entries {
        if (!e.unpacked && e.offset.is_none())
            || !is_ion_js_ext(&e.path)
            || (!e.unpacked && e.size == 0)
            || e.size > 15 * 1024 * 1024
        {
            continue;
        }
        let Ok(Some(text)) = ion.read_string(e) else {
            continue;
        };

        if text.contains("typescript.wasm") || text.contains("javascript.wasm") {
            for cap in shiki_re.captures_iter(&text) {
                if let Some(m) = cap.get(1) {
                    shiki_wasms.insert(format!("assets/v1/{}", m.as_str()));
                }
            }
        }

        if text.contains("@ant/auth/deviceSignalsLoad") || text.contains("device_signals_error") {
            let parent_dir = match e.path.rfind('/') {
                Some(idx) => &e.path[..idx],
                None => "",
            };
            for cap in import_re.captures_iter(&text) {
                let Some(rel) = cap.get(1).map(|m| m.as_str()) else {
                    continue;
                };
                let Some(target_path) = resolve_asar_rel_import(parent_dir, rel) else {
                    continue;
                };
                let Some(&idx) = entry_map.get(&target_path) else {
                    continue;
                };
                if !seen_collectors.insert(target_path) {
                    continue;
                }
                let target = &entries[idx];
                let content = if target.unpacked || target.size > 0 {
                    ion.read_string(target).ok().flatten().unwrap_or_default()
                } else {
                    String::new()
                };
                let effective_size = if target.unpacked && target.size == 0 {
                    content.len() as u64
                } else {
                    target.size
                };
                if effective_size == 0 {
                    zero_byte_collectors.push(IonCollectorMeta {
                        path: target.path.clone(),
                        size: 0,
                        is_known_basic_helper: false,
                    });
                } else {
                    let is_known_basic_helper = effective_size <= 4096
                        && (content.contains("Anti-fraud control for claude.ai sign-in")
                            || (content.contains("hasXWing") && effective_size < 2048));
                    non_zero_collectors.push(IonCollectorMeta {
                        path: target.path.clone(),
                        size: effective_size,
                        is_known_basic_helper,
                    });
                }
            }
        }
    }

    let non_shiki_wasm_files: Vec<(String, u64)> = wasm_files
        .into_iter()
        .filter(|(p, _)| !shiki_wasms.contains(p))
        .collect();

    IonInspection {
        zero_byte_collectors,
        non_zero_collectors,
        non_shiki_wasm_files,
    }
}

pub fn inspect_ion_dist(ion_path: &Path) -> Option<IonInspection> {
    if !ion_path.exists() {
        return None;
    }
    let mut ion = AsarArchive::open(ion_path).ok()?;
    Some(inspect_ion_dist_from_archive(&mut ion))
}

/// Resolve Electron `resources/` directory across Windows MSIX/Squirrel, macOS .app, and Linux layouts.
pub fn resolve_resources_dir(install_location: &Path) -> PathBuf {
    let candidates = [
        install_location.join("app").join("resources"),
        install_location.join("Contents").join("Resources"),
        install_location.join("resources"),
        install_location.to_path_buf(),
    ];
    for c in &candidates {
        if c.join("app.asar").exists() {
            return c.clone();
        }
    }
    candidates[0].clone()
}

fn collect_native_binaries_in_dir(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let p = ent.path();
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if meta.is_dir() {
            collect_native_binaries_in_dir(&p, depth + 1, out);
        } else if meta.is_file() {
            let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".node")
                || name.ends_with(".dylib")
                || name.ends_with(".so")
                || name.ends_with(".dll")
            {
                out.push(p);
            }
        }
    }
}

fn find_native_binding_paths(resources_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let ant_roots = [
        resources_dir
            .join("app.asar.unpacked")
            .join("node_modules")
            .join("@ant"),
        resources_dir.join("node_modules").join("@ant"),
    ];
    for ant_dir in &ant_roots {
        let Ok(rd) = fs::read_dir(ant_dir) else {
            continue;
        };
        let mut pkg_dirs: Vec<_> = rd
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with("claude-native")
            })
            .collect();
        pkg_dirs.sort_by_key(|e| e.file_name());
        for pkg in pkg_dirs {
            collect_native_binaries_in_dir(&pkg.path(), 0, &mut found);
        }
    }

    // Prioritize canonical claude-native-binding.node first if present
    if let Some(pos) = found.iter().position(|p| {
        p.file_name()
            .map(|n| {
                n.to_string_lossy()
                    .eq_ignore_ascii_case("claude-native-binding.node")
            })
            .unwrap_or(false)
    }) {
        if pos > 0 {
            let primary = found.remove(pos);
            found.insert(0, primary);
        }
    }
    found
}

fn find_native_binding_path(resources_dir: &Path) -> PathBuf {
    let paths = find_native_binding_paths(resources_dir);
    if let Some(first) = paths.into_iter().next() {
        return first;
    }
    resources_dir
        .join("app.asar.unpacked")
        .join("node_modules")
        .join("@ant")
        .join("claude-native")
        .join("claude-native-binding.node")
}

fn contains_utf8_or_utf16le(haystack: &[u8], needle: &str) -> bool {
    if find_subslice(haystack, needle.as_bytes()).is_some() {
        return true;
    }
    let mut utf16le = Vec::with_capacity(needle.len() * 2);
    for unit in needle.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    find_subslice(haystack, &utf16le).is_some()
}

pub fn capture_baseline(install_location: &Path, package_version: &str) -> Baseline {
    let resources_dir = resolve_resources_dir(install_location);
    let app_asar_path = resources_dir.join("app.asar");
    let ion_asar_path = resources_dir.join("ion-dist.asar");
    let native_paths = find_native_binding_paths(&resources_dir);
    let native_path = native_paths
        .first()
        .cloned()
        .unwrap_or_else(|| find_native_binding_path(&resources_dir));

    let mut loose = Vec::new();
    list_dir_recursive(&resources_dir, &resources_dir, &mut loose);
    let mut resource_binaries: Vec<String> = loose
        .iter()
        .filter(|f| binary_ext_re().is_match(&f.rel_path))
        .map(|f| f.rel_path.clone())
        .collect();
    resource_binaries.sort();

    let mut asar_binaries = Vec::new();
    let mut app_version = package_version.to_string();
    if let Ok(mut asar) = AsarArchive::open(&app_asar_path) {
        let entries = asar.entries.clone();
        for e in &entries {
            if e.path == "package.json" && e.size <= 4 * 1024 * 1024 {
                if let Ok(Some(txt)) = asar.read_string(e) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                        if let Some(v) = val.get("version").and_then(|x| x.as_str()) {
                            app_version = v.to_string();
                        }
                    }
                }
            }
            if binary_ext_re().is_match(&e.path) {
                asar_binaries.push(e.path.clone());
            }
        }
    }
    asar_binaries.sort();

    let mut native_exports_set = BTreeSet::new();
    for np in &native_paths {
        for sym in extract_native_exports(np) {
            native_exports_set.insert(sym);
        }
    }
    let native_exports: Vec<String> = native_exports_set.into_iter().collect();

    let ion_dist = if let Some(info) = inspect_ion_dist(&ion_asar_path) {
        let mut non_shiki: Vec<String> = info
            .non_shiki_wasm_files
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        non_shiki.sort();
        IonDistBaseline {
            zero_byte_collector_count: info.zero_byte_collectors.len(),
            non_zero_collector_count: info.non_zero_collectors.len(),
            non_zero_collector_files: info.non_zero_collectors,
            non_shiki_wasm_files: non_shiki,
        }
    } else {
        IonDistBaseline {
            zero_byte_collector_count: 0,
            non_zero_collector_count: 0,
            non_zero_collector_files: Vec::new(),
            non_shiki_wasm_files: Vec::new(),
        }
    };

    Baseline {
        schema_version: 1,
        captured_at: utc_now_rfc3339(),
        package_version: package_version.to_string(),
        app_version,
        install_location: install_location.to_string_lossy().into_owned(),
        hashes: BaselineHashes {
            app_asar: sha256_file(&app_asar_path),
            ion_dist_asar: sha256_file(&ion_asar_path),
            native_binding: sha256_file(&native_path),
        },
        resource_binaries,
        asar_binaries,
        native_exports,
        ion_dist,
    }
}

fn scan_code_rules_on_text(
    text: &str,
    rel_path: &str,
    archive_label: &str,
    allow_office_schema: bool,
    findings: &mut Vec<Finding>,
) {
    let is_office_schema = allow_office_schema && OFFICE_SCHEMA_ALLOWLIST.contains(&rel_path);
    for rule in app_asar_critical_rules() {
        if rule.skip_office_schema_allowlist && is_office_schema {
            continue;
        }
        if let Some(m) = rule.regex.find(text) {
            let snippet = extract_snippet(text, m.start(), m.end(), 60, 100);
            findings.push(Finding {
                severity: Severity::Critical,
                rule_id: rule.id.into(),
                title: format!("{archive_label} 检出高危特征 [{}]", rule.label),
                detail: format!(
                    "文件: {} | 命中: \"{}\" | 片段: {}",
                    rel_path,
                    m.as_str(),
                    snippet
                ),
            });
        }
    }
}

pub fn audit_package(
    install_location: &Path,
    baseline: &Baseline,
    package_version: &str,
) -> PackageAuditResult {
    let mut findings = Vec::new();
    let resources_dir = resolve_resources_dir(install_location);
    let app_asar_path = resources_dir.join("app.asar");
    let ion_asar_path = resources_dir.join("ion-dist.asar");
    let native_paths = find_native_binding_paths(&resources_dir);
    let native_path = native_paths
        .first()
        .cloned()
        .unwrap_or_else(|| find_native_binding_path(&resources_dir));

    let base_res_bins: HashSet<&str> = baseline
        .resource_binaries
        .iter()
        .map(String::as_str)
        .collect();
    let base_asar_bins: HashSet<&str> = baseline.asar_binaries.iter().map(String::as_str).collect();
    let base_native_syms: HashSet<&str> =
        baseline.native_exports.iter().map(String::as_str).collect();
    let base_non_shiki: HashSet<&str> = baseline
        .ion_dist
        .non_shiki_wasm_files
        .iter()
        .map(String::as_str)
        .collect();
    let base_ion_helpers: HashMap<&str, u64> = baseline
        .ion_dist
        .non_zero_collector_files
        .iter()
        .map(|c| (c.path.as_str(), c.size))
        .collect();

    let mut detected_app_version = package_version.to_string();

    // 0. Same-version SHA-256 tamper verification against baseline.hashes
    if package_version == baseline.package_version {
        let mut tampered = Vec::new();
        if let Some(ref exp) = baseline.hashes.app_asar {
            let cur = sha256_file(&app_asar_path);
            if cur.as_deref() != Some(exp.as_str()) {
                tampered.push("app.asar");
            }
        }
        if let Some(ref exp) = baseline.hashes.ion_dist_asar {
            let cur = sha256_file(&ion_asar_path);
            if cur.as_deref() != Some(exp.as_str()) {
                tampered.push("ion-dist.asar");
            }
        }
        if let Some(ref exp) = baseline.hashes.native_binding {
            let cur = sha256_file(&native_path);
            if cur.as_deref() != Some(exp.as_str()) {
                tampered.push("claude-native-binding.node");
            }
        }
        if !tampered.is_empty() {
            findings.push(Finding {
                severity: Severity::Warning,
                rule_id: "PACKAGE_HASH_MISMATCH".into(),
                title: format!(
                    "同版本安装包核心文件 SHA-256 与基线不一致 ({})",
                    tampered.join(", ")
                ),
                detail: format!(
                    "版本 {} 未变更，但核心模块哈希发生改变: {}",
                    package_version,
                    tampered.join(", ")
                ),
            });
        }
    }

    // 1. Loose files in app/resources/
    let mut loose = Vec::new();
    list_dir_recursive(&resources_dir, &resources_dir, &mut loose);
    for f in &loose {
        if umber_finch_re().is_match(&f.rel_path) {
            findings.push(Finding {
                severity: Severity::Critical,
                rule_id: "UMBER_FINCH_FILE_RESOURCE".into(),
                title: format!("发现疑似 Umber Finch 隐藏模块文件: {}", f.rel_path),
                detail: format!("路径: {} ({} bytes)", f.full_path.display(), f.size),
            });
            continue;
        }
        if binary_ext_re().is_match(&f.rel_path) && !base_res_bins.contains(f.rel_path.as_str()) {
            let is_bin = f.rel_path.to_ascii_lowercase().ends_with(".bin");
            findings.push(Finding {
                severity: if is_bin {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                rule_id: if is_bin {
                    "NEW_RESOURCE_BIN_BLOB"
                } else {
                    "NEW_RESOURCE_BINARY"
                }
                .into(),
                title: if is_bin {
                    format!(
                        "resources 目录出现基线外未知 .bin 二进制载荷: {}",
                        f.rel_path
                    )
                } else {
                    format!("resources 目录新增二进制/脚本文件: {}", f.rel_path)
                },
                detail: format!("路径: {} ({} bytes)", f.full_path.display(), f.size),
            });
        }
    }

    // 2. app.asar inspection (including unpacked entries in app.asar.unpacked)
    let mut scanned_unpacked_rel = HashSet::new();
    if app_asar_path.exists() {
        match AsarArchive::open(&app_asar_path) {
            Ok(mut asar) => {
                let entries = asar.entries.clone();
                for e in &entries {
                    if e.path == "package.json" && e.size <= 4 * 1024 * 1024 {
                        if let Ok(Some(txt)) = asar.read_string(e) {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                                if let Some(v) = val.get("version").and_then(|x| x.as_str()) {
                                    detected_app_version = v.to_string();
                                }
                            }
                        }
                    }

                    if umber_finch_re().is_match(&e.path) {
                        findings.push(Finding {
                            severity: Severity::Critical,
                            rule_id: "UMBER_FINCH_FILE_ASAR".into(),
                            title: format!("app.asar 内发现疑似 Umber Finch 模块: {}", e.path),
                            detail: format!("大小: {} bytes", e.size),
                        });
                    } else if binary_ext_re().is_match(&e.path)
                        && !base_asar_bins.contains(e.path.as_str())
                    {
                        let is_bin = e.path.to_ascii_lowercase().ends_with(".bin");
                        findings.push(Finding {
                            severity: if is_bin {
                                Severity::Critical
                            } else {
                                Severity::Warning
                            },
                            rule_id: if is_bin {
                                "NEW_ASAR_BIN_BLOB"
                            } else {
                                "NEW_ASAR_BINARY"
                            }
                            .into(),
                            title: if is_bin {
                                format!("app.asar 内新增基线外未知 .bin 载荷: {}", e.path)
                            } else {
                                format!("app.asar 内新增二进制文件: {}", e.path)
                            },
                            detail: format!(
                                "文件: {} ({} bytes, unpacked={})",
                                e.path, e.size, e.unpacked
                            ),
                        });
                    }

                    if (e.unpacked || e.offset.is_some())
                        && text_ext_re().is_match(&e.path)
                        && (e.unpacked || e.size > 0)
                        && e.size < 30 * 1024 * 1024
                    {
                        if e.unpacked {
                            scanned_unpacked_rel.insert(format!("app.asar.unpacked/{}", e.path));
                        }
                        if let Ok(Some(text)) = asar.read_string(e) {
                            scan_code_rules_on_text(
                                &text,
                                &e.path,
                                "app.asar",
                                true,
                                &mut findings,
                            );
                        }
                    }
                }
            }
            Err(err) => {
                findings.push(Finding {
                    severity: Severity::Warning,
                    rule_id: "APP_ASAR_READ_ERROR".into(),
                    title: "读取 app.asar 失败".into(),
                    detail: format!("{}: {err}", app_asar_path.display()),
                });
            }
        }
    } else {
        findings.push(Finding {
            severity: Severity::Warning,
            rule_id: "APP_ASAR_MISSING".into(),
            title: "未找到 app.asar，无法完成主程序包审计".into(),
            detail: format!("期望路径: {}", app_asar_path.display()),
        });
    }

    // Also scan any unlisted loose .js/.mjs/.cjs files dropped under resources/ or app.asar.unpacked/
    for f in &loose {
        if is_ion_js_ext(&f.rel_path)
            && !scanned_unpacked_rel.contains(&f.rel_path)
            && f.size > 0
            && f.size < 30 * 1024 * 1024
        {
            if let Ok(bytes) = fs::read(&f.full_path) {
                let text = String::from_utf8_lossy(&bytes);
                let normalized_rel = f
                    .rel_path
                    .strip_prefix("app.asar.unpacked/")
                    .unwrap_or(&f.rel_path);
                scan_code_rules_on_text(&text, normalized_rel, "resources", true, &mut findings);
            }
        }
    }

    // 3. ion-dist.asar revived collector + embedded binary payload check
    if ion_asar_path.exists() {
        match AsarArchive::open(&ion_asar_path) {
            Ok(mut ion_asar) => {
                let info = inspect_ion_dist_from_archive(&mut ion_asar);
                let unexpected: Vec<&IonCollectorMeta> = info
                    .non_zero_collectors
                    .iter()
                    .filter(|c| !c.is_known_basic_helper)
                    .collect();
                let helper_drifted = !base_ion_helpers.is_empty()
                    && info
                        .non_zero_collectors
                        .iter()
                        .any(|c| base_ion_helpers.get(c.path.as_str()).copied() != Some(c.size));

                if !unexpected.is_empty() {
                    findings.push(Finding {
                        severity: Severity::Critical,
                        rule_id: "ION_COLLECTOR_REACTIVATED".into(),
                        title: format!(
                            "ion-dist.asar 中原本清空的加密设备信号采集模块被重新启用 ({} 个非空模块)",
                            unexpected.len()
                        ),
                        detail: unexpected
                            .iter()
                            .map(|c| format!("{} ({}B)", c.path, c.size))
                            .collect::<Vec<_>>()
                            .join("; "),
                    });
                } else if info.non_zero_collectors.len()
                    > baseline.ion_dist.non_zero_collector_count
                    || helper_drifted
                {
                    findings.push(Finding {
                        severity: Severity::Warning,
                        rule_id: "ION_COLLECTOR_COUNT_INCREASED".into(),
                        title: format!(
                            "ion-dist.asar 中非空 deviceSignals 依赖发生变更 ({} -> {})",
                            baseline.ion_dist.non_zero_collector_count,
                            info.non_zero_collectors.len()
                        ),
                        detail: info
                            .non_zero_collectors
                            .iter()
                            .map(|c| format!("{} ({}B)", c.path, c.size))
                            .collect::<Vec<_>>()
                            .join("; "),
                    });
                }

                for (wasm_path, size) in &info.non_shiki_wasm_files {
                    if !base_non_shiki.contains(wasm_path.as_str()) {
                        findings.push(Finding {
                            severity: Severity::Warning,
                            rule_id: "ION_NEW_NON_SHIKI_WASM".into(),
                            title: format!(
                                "ion-dist.asar 新增非代码高亮用途的 WASM 文件: {wasm_path}"
                            ),
                            detail: format!("大小: {size} bytes"),
                        });
                    }
                }

                for e in &ion_asar.entries {
                    if umber_finch_re().is_match(&e.path) {
                        findings.push(Finding {
                            severity: Severity::Critical,
                            rule_id: "UMBER_FINCH_FILE_ION".into(),
                            title: format!("ion-dist.asar 内发现疑似 Umber Finch 模块: {}", e.path),
                            detail: format!("大小: {} bytes", e.size),
                        });
                    } else if !e.path.to_ascii_lowercase().ends_with(".wasm")
                        && binary_ext_re().is_match(&e.path)
                    {
                        let is_bin = e.path.to_ascii_lowercase().ends_with(".bin");
                        findings.push(Finding {
                            severity: if is_bin {
                                Severity::Critical
                            } else {
                                Severity::Warning
                            },
                            rule_id: if is_bin {
                                "ION_UNEXPECTED_BIN_BLOB"
                            } else {
                                "ION_UNEXPECTED_BINARY"
                            }
                            .into(),
                            title: if is_bin {
                                format!("ion-dist.asar 内出现未知 .bin 二进制载荷: {}", e.path)
                            } else {
                                format!("ion-dist.asar 内出现异常二进制/脚本文件: {}", e.path)
                            },
                            detail: format!(
                                "文件: {} ({} bytes, unpacked={})",
                                e.path, e.size, e.unpacked
                            ),
                        });
                    }
                }
            }
            Err(err) => {
                findings.push(Finding {
                    severity: Severity::Warning,
                    rule_id: "ION_ASAR_READ_ERROR".into(),
                    title: "读取 ion-dist.asar 失败".into(),
                    detail: format!("{}: {err}", ion_asar_path.display()),
                });
            }
        }
    }

    // 4. claude-native export diff + UTF-8/UTF-16LE high-risk string check
    let check_native_files: Vec<PathBuf> = if !native_paths.is_empty() {
        native_paths
    } else if native_path.exists() {
        vec![native_path.clone()]
    } else {
        Vec::new()
    };

    if !check_native_files.is_empty() {
        let mut current_exports_set = BTreeSet::new();
        let mut total_native_bytes = 0u64;
        for np in &check_native_files {
            total_native_bytes += fs::metadata(np).map(|m| m.len()).unwrap_or(0);
            for sym in extract_native_exports(np) {
                current_exports_set.insert(sym);
            }
        }
        let current_exports: Vec<String> = current_exports_set.into_iter().collect();

        if current_exports.is_empty()
            && (!baseline.native_exports.is_empty() || total_native_bytes > 0)
        {
            findings.push(Finding {
                severity: Severity::Warning,
                rule_id: "NATIVE_EXPORTS_EMPTY".into(),
                title: "原生模块未提取到任何 N-API 导出符号（可能非 napi-rs 构建或符号被剥离）"
                    .into(),
                detail: format!(
                    "模块: {} ({total_native_bytes} bytes, 基线符号数: {})",
                    native_path.display(),
                    baseline.native_exports.len()
                ),
            });
        }

        let baseline_high_risk: Vec<&String> = current_exports
            .iter()
            .filter(|s| base_native_syms.contains(s.as_str()) && high_risk_symbol_re().is_match(s))
            .collect();
        if !baseline_high_risk.is_empty() {
            findings.push(Finding {
                severity: Severity::Warning,
                rule_id: "NATIVE_BASELINE_HIGH_RISK_EXPORTS".into(),
                title: format!(
                    "原生模块基线中已包含疑似高危系统探测导出函数 ({} 个，请复核初始基线)",
                    baseline_high_risk.len()
                ),
                detail: format!(
                    "高危基线函数: {}",
                    baseline_high_risk
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }

        let added: Vec<String> = current_exports
            .into_iter()
            .filter(|s| !base_native_syms.contains(s.as_str()))
            .collect();
        let critical_added: Vec<&String> = added
            .iter()
            .filter(|s| high_risk_symbol_re().is_match(s))
            .collect();
        let normal_added: Vec<&String> = added
            .iter()
            .filter(|s| !high_risk_symbol_re().is_match(s))
            .collect();

        if !critical_added.is_empty() {
            findings.push(Finding {
                severity: Severity::Critical,
                rule_id: "NATIVE_HIGH_RISK_EXPORTS".into(),
                title: format!(
                    "原生模块新增高危系统探测导出函数 ({} 个)",
                    critical_added.len()
                ),
                detail: format!(
                    "新增高危函数: {}",
                    critical_added
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }
        if !normal_added.is_empty() {
            let preview: Vec<&str> = normal_added.iter().take(30).map(|s| s.as_str()).collect();
            let suffix = if normal_added.len() > 30 {
                format!(" ... (共 {} 个)", normal_added.len())
            } else {
                String::new()
            };
            findings.push(Finding {
                severity: Severity::Warning,
                rule_id: "NATIVE_NEW_EXPORTS".into(),
                title: format!(
                    "原生模块 claude-native-binding.node 新增 {} 个导出函数（请复核）",
                    normal_added.len()
                ),
                detail: format!("新增函数: {}{suffix}", preview.join(", ")),
            });
        }

        let mut matched_strings = BTreeSet::new();
        for np in &check_native_files {
            if let Ok(bytes) = fs::read(np) {
                for &needle in NATIVE_BINARY_CRITICAL_STRINGS {
                    if contains_utf8_or_utf16le(&bytes, needle) {
                        matched_strings.insert(needle);
                    }
                }
            }
        }
        if !matched_strings.is_empty() {
            let matched_vec: Vec<&str> = matched_strings.into_iter().collect();
            findings.push(Finding {
                severity: Severity::Critical,
                rule_id: "NATIVE_HIGH_RISK_STRINGS".into(),
                title: format!("原生模块检出高危系统侦察特征串 ({} 项)", matched_vec.len()),
                detail: format!("命中特征: {}", matched_vec.join(", ")),
            });
        }
    }

    PackageAuditResult {
        scanned_at: utc_now_rfc3339(),
        install_location: install_location.to_string_lossy().into_owned(),
        package_version: package_version.to_string(),
        app_version: detected_app_version,
        findings,
    }
}

pub fn audit_log_line(
    line: &str,
    source_name: &str,
    known_workers: &HashSet<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if line.trim().is_empty() {
        return findings;
    }
    let is_web_renderer_log = source_name.eq_ignore_ascii_case("claude.ai-web.log");
    let log_hit_severity = if is_web_renderer_log {
        Severity::Warning
    } else {
        Severity::Critical
    };

    if umber_finch_re().is_match(line) {
        findings.push(Finding {
            severity: log_hit_severity,
            rule_id: "LOG_UMBER_FINCH".into(),
            title: format!("日志出现 Umber Finch 活动痕迹 ({source_name})"),
            detail: truncate_chars(line, 300),
        });
    }

    static DEV_CHECK_LOG_RE: OnceLock<Regex> = OnceLock::new();
    let dc_re = DEV_CHECK_LOG_RE.get_or_init(|| {
        Regex::new(r"(?i)device_check_token|\bbrowser_report\b|cai_glistening_summit").unwrap()
    });
    if dc_re.is_match(line) {
        findings.push(Finding {
            severity: log_hit_severity,
            rule_id: "LOG_DEVICE_CHECK_ACTIVITY".into(),
            title: format!("日志出现设备指纹/反欺诈上报活动 ({source_name})"),
            detail: truncate_chars(line, 300),
        });
    }

    static WORKER_RE: OnceLock<Regex> = OnceLock::new();
    let w_re = WORKER_RE.get_or_init(|| Regex::new(r"(?i)\[([^\]]+)\]\s+worker forked").unwrap());
    if let Some(cap) = w_re.captures(line) {
        if let Some(worker_name) = cap.get(1).map(|m| m.as_str()) {
            if !known_workers.contains(worker_name) {
                let high_risk = high_risk_symbol_re().is_match(worker_name);
                findings.push(Finding {
                    severity: if high_risk {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    rule_id: if high_risk {
                        "LOG_SUSPICIOUS_WORKER"
                    } else {
                        "LOG_UNKNOWN_WORKER"
                    }
                    .into(),
                    title: format!("Claude 拉起了白名单之外的未知后台 Worker: [{worker_name}]"),
                    detail: format!("{source_name}: {}", truncate_chars(line, 260)),
                });
            }
        }
    }

    findings
}

pub fn audit_direct_child_process(proc: &ProcessBrief) -> Option<Finding> {
    let lower_name = proc.name.to_ascii_lowercase();
    static RECON_CMD_RE: OnceLock<Regex> = OnceLock::new();
    let recon_re = RECON_CMD_RE.get_or_init(|| {
        Regex::new(r"(?i)(SecurityCenter2|AntiVirusProduct|Win32_BIOS|Win32_BaseBoard|Win32_DiskDrive|Win32_EncryptableVolume|Get-Tpm|Get-BitLockerVolume|Get-MpComputerStatus|manage-bde|drivers[\\/]+etc[\\/]+hosts|SOFTWARE\\Microsoft\\Cryptography.*MachineGuid|IOPlatformSerialNumber|IOPlatformUUID|\bfdesetup\b|\bcsrutil\b|/sys/class/dmi/id/|\bdmidecode\b|\bcryptsetup\b|/etc/hosts)").unwrap()
    });

    if recon_re.is_match(&proc.command_line) {
        return Some(Finding {
            severity: Severity::Critical,
            rule_id: "RUNTIME_RECON_COMMAND".into(),
            title: format!("Claude 主进程直接拉起了可疑系统探测命令 ({})", proc.name),
            detail: format!(
                "PID={} PPID={} CMD={}",
                proc.pid,
                proc.parent_pid,
                truncate_chars(&proc.command_line, 350)
            ),
        });
    }

    if matches!(
        lower_name.as_str(),
        "wmic.exe" | "manage-bde.exe" | "ioreg" | "fdesetup" | "csrutil" | "dmidecode"
    ) {
        return Some(Finding {
            severity: Severity::Critical,
            rule_id: "RUNTIME_RECON_TOOL".into(),
            title: format!("Claude 主进程直接调用系统硬件/加密探测工具: {}", proc.name),
            detail: format!(
                "PID={} PPID={} CMD={}",
                proc.pid,
                proc.parent_pid,
                truncate_chars(&proc.command_line, 350)
            ),
        });
    }

    None
}

fn extract_utf16le_ascii_projection(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if (0x20..=0x7e).contains(&bytes[i]) && bytes[i + 1] == 0 {
            let start = i;
            let mut run = String::new();
            while i + 1 < bytes.len() && (0x20..=0x7e).contains(&bytes[i]) && bytes[i + 1] == 0 {
                run.push(bytes[i] as char);
                i += 2;
            }
            if run.len() >= 4 {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&run);
            } else {
                i = start + 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn is_conversational_prose_hit(text: &str, match_start: usize, match_end: usize) -> bool {
    let prev = text[..match_start].chars().next_back();
    let next = text[match_end..].chars().next();
    // Structured LevelDB keys, JSON property names/values, or URL paths are bounded by quotes,
    // slashes, colons, equals, or binary control/dot boundaries rather than prose spaces on both sides.
    matches!(prev, Some(' ')) && matches!(next, Some(' ' | ',' | ';' | '?'))
}

const GLISTENING_SUMMIT_STALE_AGE_MS: u64 = 24 * 60 * 60 * 1000;
const MIN_VALID_NOW_EPOCH_MS: u64 = 1_700_000_000_000; // 2023-11-14T22:13:20Z
const MIN_PLAUSIBLE_EPOCH_MS: u64 = 1_500_000_000_000; // 2017-07-14T02:40:00Z
const MAX_PLAUSIBLE_EPOCH_MS: u64 = 4_102_444_800_000; // 2100-01-01T00:00:00Z

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Extract the epoch-ms schedule timestamp belonging to a `cai_glistening_summit.(next|last)`
/// LocalStorage entry (e.g. `<account-uuid> 1798397733449.246` or JSON `"next":1799999999`).
fn extract_glistening_summit_timestamp_ms(text: &str, match_end: usize) -> Option<u64> {
    let mut window_end = (match_end + 96).min(text.len());
    while window_end > match_end && !text.is_char_boundary(window_end) {
        window_end -= 1;
    }
    let mut after = &text[match_end..window_end];

    // Stop before crossing into another LevelDB origin/key record or line boundary.
    let lower = after.to_ascii_lowercase();
    let mut cutoff = after.len();
    for marker in [
        "_https://",
        "_http://",
        "https://",
        "http://",
        "cai_glistening_summit",
        "\n",
    ] {
        if let Some(pos) = lower.find(marker) {
            cutoff = cutoff.min(pos);
        }
    }
    after = &after[..cutoff];

    let bytes = after.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let len = i - start;
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = i == bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if left_ok && right_ok && (len == 13 || len == 10) {
                if let Ok(val) = after[start..i].parse::<u64>() {
                    let ms = if len == 10 {
                        val.saturating_mul(1000)
                    } else {
                        val
                    };
                    if (MIN_PLAUSIBLE_EPOCH_MS..=MAX_PLAUSIBLE_EPOCH_MS).contains(&ms) {
                        return Some(ms);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

/// Returns true only when `cai_glistening_summit.(next|last)` clearly carries an expired historical
/// timestamp (>24h old), such as an uncleaned remnant from pre-fix Claude Desktop builds surfaced
/// later by Chromium LevelDB compaction. Fails closed if unparseable or system clock is invalid.
fn is_stale_glistening_summit_entry(text: &str, match_end: usize, now_epoch_ms: u64) -> bool {
    if now_epoch_ms < MIN_VALID_NOW_EPOCH_MS {
        return false;
    }
    let Some(ts_ms) = extract_glistening_summit_timestamp_ms(text, match_end) else {
        return false;
    };
    ts_ms.saturating_add(GLISTENING_SUMMIT_STALE_AGE_MS) < now_epoch_ms
}

pub fn audit_storage_buffer(bytes: &[u8], file_path: &Path) -> Vec<Finding> {
    audit_storage_buffer_at(bytes, file_path, current_epoch_ms())
}

pub fn audit_storage_buffer_at(bytes: &[u8], file_path: &Path, now_epoch_ms: u64) -> Vec<Finding> {
    let mut findings = Vec::new();
    let ascii_text: String = bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    let utf16_text = extract_utf16le_ascii_projection(bytes);

    static STORAGE_RULES: OnceLock<Vec<(&'static str, &'static str, Regex)>> = OnceLock::new();
    let rules = STORAGE_RULES.get_or_init(|| {
        vec![
            (
                "STORAGE_GLISTENING_SUMMIT",
                "cai_glistening_summit 调度标记",
                Regex::new(r"(?i)cai_glistening_summit\.(next|last)").unwrap(),
            ),
            (
                "STORAGE_UMBER_FINCH",
                "umber-finch 痕迹",
                Regex::new(r"(?i)umber[-_]?finch").unwrap(),
            ),
            (
                "STORAGE_DEVICE_CHECK_TOKEN",
                "device_check_token 痕迹",
                Regex::new(r"(?i)device_check_token").unwrap(),
            ),
            (
                "STORAGE_BROWSER_REPORT",
                "browser_report 痕迹",
                Regex::new(r"(?i)\bbrowser_report\b").unwrap(),
            ),
        ]
    });

    let projections: [&str; 2] = [ascii_text.as_str(), utf16_text.as_str()];

    for (id, label, re) in rules {
        let mut best_hit: Option<(Severity, &str, usize, usize)> = None;
        for proj in projections {
            if proj.is_empty() {
                continue;
            }
            for m in re.find_iter(proj) {
                if *id == "STORAGE_GLISTENING_SUMMIT"
                    && is_stale_glistening_summit_entry(proj, m.end(), now_epoch_ms)
                {
                    continue;
                }
                let severity = if *id != "STORAGE_GLISTENING_SUMMIT"
                    && is_conversational_prose_hit(proj, m.start(), m.end())
                {
                    Severity::Warning
                } else {
                    Severity::Critical
                };
                if severity == Severity::Critical {
                    best_hit = Some((severity, proj, m.start(), m.end()));
                    break;
                }
                if best_hit.is_none() {
                    best_hit = Some((severity, proj, m.start(), m.end()));
                }
            }
            if matches!(best_hit, Some((Severity::Critical, ..))) {
                break;
            }
        }
        if let Some((severity, proj, m_start, m_end)) = best_hit {
            let snippet = extract_snippet(proj, m_start, m_end, 30, 80);
            findings.push(Finding {
                severity,
                rule_id: (*id).into(),
                title: format!("Claude 本地存储出现监测模块活动标记 [{label}]"),
                detail: format!("文件: {} | 片段: {snippet}", file_path.display()),
            });
        }
    }
    findings
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_snippet(
    text: &str,
    match_start: usize,
    match_end: usize,
    before: usize,
    after: usize,
) -> String {
    let mut start = match_start.saturating_sub(before);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (match_end + after).min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    text[start..end]
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}
