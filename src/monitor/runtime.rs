use crate::audit::rules::{
    audit_direct_child_process, audit_log_line, audit_storage_buffer, Finding, ProcessBrief,
    Severity,
};
use crate::platform::{
    find_claude_processes_and_children, get_claude_paths as platform_get_claude_paths,
    get_tcp_connections_for_pids, query_command_lines_for_pids, query_dns_cache_map, ClaudePaths,
};
use flate2::read::GzDecoder;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const FCACHE_MAGIC: &[u8; 8] = &[67, 76, 70, 3, 0, 154, 183, 226];
const MAX_LOG_REMAINDER_BYTES: usize = 256 * 1024;

const RUNTIME_BUNDLE_SUBDIRS: &[&str] = &[
    "claude-code",
    "claude-code-vm",
    "claude-code-spare",
    "vm_bundles",
    "uv-runtime",
];

const ALLOWED_DROP_SUBDIRS: &[&str] = &[
    "claude-code",
    "claude-code-vm",
    "claude-code-spare",
    "vm_bundles",
    "uv-runtime",
    "ssh-cli-cache",
    "cache",
    "code cache",
    "gpucache",
    "gpupersistentcache",
    "grshadercache",
    "dawngraphitecache",
    "dawnwebgpucache",
    "shadercache",
    "service worker",
    "blob_storage",
    "crashpad",
    "dictionaries",
    "extension state",
    "file system",
    "git-shadow",
    "indexeddb",
    "local storage",
    "local-agent-mode-sessions",
    "network",
    "partitions",
    "plugin-list",
    "preview-last-frames",
    "rpm",
    "scheduled-task-grants",
    "sentry",
    "session storage",
    "shared dictionary",
    "shared_proto_db",
    "spaces-present",
    "videodecodestats",
    "webstorage",
    "claude-code-sessions",
    "claude-ssh-remote",
    "downloads-under-way",
    "logs",
];

pub fn get_claude_paths() -> ClaudePaths {
    platform_get_claude_paths()
}

#[derive(Debug, Clone)]
pub struct LiveRuntimeReport {
    pub running: bool,
    pub pids: Vec<u32>,
    pub findings: Vec<Finding>,
}

/// Inspect running Claude Desktop processes, child/grandchild descendants, and outbound TCP endpoints
/// across Windows, macOS, and Linux.
pub fn inspect_live_claude_runtime(
    suspicious_domains: &[String],
    seen_remote_ips: &mut HashSet<String>,
    dns_cache: &mut HashMap<String, Vec<String>>,
) -> LiveRuntimeReport {
    let (pids, raw_children) = find_claude_processes_and_children();
    if pids.is_empty() {
        seen_remote_ips.clear();
        return LiveRuntimeReport {
            running: false,
            pids: Vec::new(),
            findings: Vec::new(),
        };
    }

    // Deduplicate children and propagate multi-hop descendant PIDs
    let mut tracked_tree_pids: HashSet<u32> = pids.iter().copied().collect();
    let mut seen_child_pids = HashSet::new();
    let mut children = Vec::new();
    for ch in raw_children {
        if seen_child_pids.insert(ch.pid) {
            tracked_tree_pids.insert(ch.pid);
            children.push(ch);
        }
    }

    let mut findings = Vec::new();

    // Query command lines on demand for platforms/processes that didn't already populate them
    let mut need_cmdline_pids = Vec::new();
    for ch in &children {
        if ch.command_line.is_some() {
            continue;
        }
        let lower = ch.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "powershell.exe"
                | "pwsh.exe"
                | "cmd.exe"
                | "reg.exe"
                | "wmic.exe"
                | "manage-bde.exe"
                | "sc.exe"
                | "systeminfo.exe"
                | "cscript.exe"
                | "wscript.exe"
                | "mshta.exe"
                | "rundll32.exe"
                | "python.exe"
                | "python3.exe"
                | "uv.exe"
                | "node.exe"
                | "sh"
                | "bash"
                | "zsh"
                | "dash"
                | "python"
                | "python3"
                | "ioreg"
                | "fdesetup"
                | "csrutil"
                | "system_profiler"
                | "dmidecode"
                | "cryptsetup"
        ) {
            need_cmdline_pids.push(ch.pid);
        }
    }

    let queried_cmdlines = if need_cmdline_pids.is_empty() {
        HashMap::new()
    } else {
        query_command_lines_for_pids(&need_cmdline_pids)
    };

    for ch in &children {
        let cmdline = ch
            .command_line
            .clone()
            .or_else(|| queried_cmdlines.get(&ch.pid).cloned())
            .unwrap_or_default();
        let brief = ProcessBrief {
            pid: ch.pid,
            parent_pid: ch.parent_pid,
            name: ch.name.clone(),
            command_line: cmdline,
        };
        if let Some(f) = audit_direct_child_process(&brief) {
            findings.push(f);
        }
    }

    let mut tcp_pids: Vec<u32> = tracked_tree_pids.into_iter().collect();
    tcp_pids.sort_unstable();
    let conns = get_tcp_connections_for_pids(&tcp_pids);
    let mut has_new_ip = false;
    for c in &conns {
        if c.remote_host.is_none()
            && !c.remote_ip.is_unspecified()
            && seen_remote_ips.insert(c.remote_ip.to_string())
        {
            has_new_ip = true;
        }
    }
    if has_new_ip {
        *dns_cache = query_dns_cache_map();
    }

    let needles: Vec<String> = suspicious_domains
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut flagged_domains = HashSet::new();

    for c in &conns {
        let ip_str = c.remote_ip.to_string();
        let mut candidate_hosts: Vec<(String, bool)> = Vec::new();
        if let Some(ref h) = c.remote_host {
            candidate_hosts.push((h.to_ascii_lowercase(), true));
        }
        if let Some(cached) = dns_cache.get(&ip_str) {
            for h in cached {
                candidate_hosts.push((h.clone(), false));
            }
        }

        for (host, is_direct_host) in candidate_hosts {
            if let Some(hit) = needles
                .iter()
                .find(|d| host == **d || host.ends_with(&format!(".{d}")))
            {
                if flagged_domains.insert(host.clone()) {
                    let high_risk =
                        hit.contains("sift") || hit.contains("fpjs") || hit.contains("fingerprint");
                    // OS-wide DNS/hosts cache matches (remote_host == None) are downgraded to Warning
                    // so shared Cloudflare/CDN Anycast IPs cached by web browsers never auto-kill Claude.
                    let severity = if is_direct_host && high_risk {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    };
                    let endpoint_fmt = if c.remote_ip.is_ipv6() {
                        format!("[{ip_str}]:{}", c.remote_port)
                    } else {
                        format!("{ip_str}:{}", c.remote_port)
                    };
                    let attr_note = if is_direct_host {
                        ""
                    } else {
                        " [系统 DNS/hosts 缓存关联，可能为共享 CDN IP]"
                    };
                    findings.push(Finding {
                        severity,
                        rule_id: "RUNTIME_SUSPICIOUS_DOMAIN".into(),
                        title: format!("Claude 进程检测到连接第三方反欺诈/设备指纹域名: {host}"),
                        detail: format!(
                            "PID={} -> {endpoint_fmt} ({host}){attr_note}",
                            c.owning_pid
                        ),
                    });
                }
            }
        }
    }

    LiveRuntimeReport {
        running: true,
        pids,
        findings,
    }
}

/// Scan Claude local data directory for Local Storage markers, fcache flags,
/// and unexpected dropped binaries.
pub fn audit_claude_local_data(data_root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !data_root.exists() {
        return findings;
    }

    // Intentionally skip Session Storage (tab/chat draft cache) to avoid prose false-positive loops
    let mut storage_dirs = vec![data_root.join("Local Storage").join("leveldb")];
    let partitions = data_root.join("Partitions");
    if let Ok(rd) = fs::read_dir(&partitions) {
        for ent in rd.flatten() {
            if ent.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                storage_dirs.push(ent.path().join("Local Storage").join("leveldb"));
            }
        }
    }

    for dir in storage_dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 || meta.len() > 30 * 1024 * 1024 {
                continue;
            }
            let lower_name = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if !(lower_name.ends_with(".ldb") || lower_name.ends_with(".log")) {
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                findings.extend(audit_storage_buffer(&bytes, &path));
            }
        }
    }

    let fcache_path = data_root.join("fcache");
    if let Ok(bytes) = fs::read(&fcache_path) {
        if bytes.len() > 8 && &bytes[..8] == FCACHE_MAGIC {
            let mut decoder = GzDecoder::new(&bytes[8..]);
            let mut json_text = String::new();
            if decoder.read_to_string(&mut json_text).is_ok() {
                static FCACHE_RE: OnceLock<Regex> = OnceLock::new();
                let re = FCACHE_RE.get_or_init(|| {
                    Regex::new(
                        r"(?i)umber[-_]?finch|device_check_token|\bbrowser_report\b|cai_glistening_summit",
                    )
                    .unwrap()
                });
                if let Some(m) = re.find(&json_text) {
                    let mut s = m.start().saturating_sub(60);
                    while s > 0 && !json_text.is_char_boundary(s) {
                        s -= 1;
                    }
                    let mut e = (m.end() + 120).min(json_text.len());
                    while e < json_text.len() && !json_text.is_char_boundary(e) {
                        e += 1;
                    }
                    findings.push(Finding {
                        severity: Severity::Critical,
                        rule_id: "FCACHE_SURVEILLANCE_FLAG".into(),
                        title: format!(
                            "本地特性开关缓存 fcache 中出现敏感采集配置 ({})",
                            m.as_str()
                        ),
                        detail: format!(
                            "文件: {} | 片段: {}",
                            fcache_path.display(),
                            &json_text[s..e]
                        ),
                    });
                }
            }
        }
    }

    static DROP_EXT_RE: OnceLock<Regex> = OnceLock::new();
    let ext_re = DROP_EXT_RE
        .get_or_init(|| Regex::new(r"(?i)\.(bin|wasm|dll|dylib|so|exe|node|ps1|sh)$").unwrap());
    static STRICT_NATIVE_DROP_RE: OnceLock<Regex> = OnceLock::new();
    let strict_native_re = STRICT_NATIVE_DROP_RE
        .get_or_init(|| Regex::new(r"(?i)\.(bin|dll|node|dylib|so)$").unwrap());
    static UMBER_RE: OnceLock<Regex> = OnceLock::new();
    let umber_re = UMBER_RE.get_or_init(|| Regex::new(r"(?i)umber[-_]?finch").unwrap());

    if let Ok(rd) = fs::read_dir(data_root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let lower_dir = name.to_ascii_lowercase();
            let full = ent.path();
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            if meta.is_file() {
                if umber_re.is_match(&name) || ext_re.is_match(&name) {
                    let is_crit = umber_re.is_match(&name) || lower_dir.ends_with(".bin");
                    findings.push(Finding {
                        severity: if is_crit {
                            Severity::Critical
                        } else {
                            Severity::Warning
                        },
                        rule_id: "DATA_DIR_DROPPED_BINARY".into(),
                        title: format!("Claude 数据根目录出现异常二进制/脚本文件: {name}"),
                        detail: format!("路径: {}", full.display()),
                    });
                }
            } else if meta.is_dir() {
                let is_allowed = ALLOWED_DROP_SUBDIRS.contains(&lower_dir.as_str());
                let is_runtime_bundle = RUNTIME_BUNDLE_SUBDIRS.contains(&lower_dir.as_str());

                let Ok(sub_rd) = fs::read_dir(&full) else {
                    continue;
                };
                for sub in sub_rd.flatten() {
                    let Ok(sub_meta) = sub.metadata() else {
                        continue;
                    };
                    let sname = sub.file_name().to_string_lossy().into_owned();
                    if sub_meta.is_file() {
                        let matched = if !is_allowed {
                            umber_re.is_match(&sname) || ext_re.is_match(&sname)
                        } else if !is_runtime_bundle {
                            umber_re.is_match(&sname) || strict_native_re.is_match(&sname)
                        } else {
                            umber_re.is_match(&sname)
                        };
                        if matched {
                            let is_crit = umber_re.is_match(&sname)
                                || sname.to_ascii_lowercase().ends_with(".bin");
                            findings.push(Finding {
                                severity: if is_crit {
                                    Severity::Critical
                                } else {
                                    Severity::Warning
                                },
                                rule_id: "DATA_SUBDIR_DROPPED_BINARY".into(),
                                title: format!(
                                    "Claude 数据子目录出现异常二进制文件: {name}/{sname}"
                                ),
                                detail: format!("路径: {}", sub.path().display()),
                            });
                        }
                    } else if sub_meta.is_dir() && !is_allowed {
                        // Also inspect 2nd-level unknown subdirectories
                        if let Ok(sub2_rd) = fs::read_dir(sub.path()) {
                            for sub2 in sub2_rd.flatten() {
                                if !sub2.metadata().map(|m| m.is_file()).unwrap_or(false) {
                                    continue;
                                }
                                let s2name = sub2.file_name().to_string_lossy().into_owned();
                                if umber_re.is_match(&s2name) || ext_re.is_match(&s2name) {
                                    let is_crit = umber_re.is_match(&s2name)
                                        || s2name.to_ascii_lowercase().ends_with(".bin");
                                    findings.push(Finding {
                                        severity: if is_crit {
                                            Severity::Critical
                                        } else {
                                            Severity::Warning
                                        }
                                        ,
                                        rule_id: "DATA_SUBDIR_DROPPED_BINARY".into(),
                                        title: format!(
                                            "Claude 数据未知子目录出现异常二进制文件: {name}/{sname}/{s2name}"
                                        ),
                                        detail: format!("路径: {}", sub2.path().display()),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    findings
}

/// Audit the tail (up to `max_tail_bytes`) of a Claude log file during one-shot scans.
pub fn audit_log_file_tail(
    file_path: &Path,
    known_workers: &[String],
    max_tail_bytes: u64,
) -> Vec<Finding> {
    let Ok(meta) = fs::metadata(file_path) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() == 0 {
        return Vec::new();
    }
    let Ok(mut f) = File::open(file_path) else {
        return Vec::new();
    };
    let len = meta.len();
    let skip_partial_first_line = len > max_tail_bytes;
    let start = len.saturating_sub(max_tail_bytes);
    if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let slice = if skip_partial_first_line {
        match text.find('\n') {
            Some(idx) => &text[idx + 1..],
            None => text.as_ref(),
        }
    } else {
        text.as_ref()
    };

    let source_name = file_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "log".into());
    let known_set: HashSet<String> = known_workers.iter().cloned().collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw_line in slice.lines() {
        let line = raw_line.trim_end_matches('\r');
        for finding in audit_log_line(line, &source_name, &known_set) {
            let key = format!("{}|{}", finding.rule_id, finding.title);
            if seen.insert(key) {
                out.push(finding);
            }
        }
    }
    out
}

pub struct LogPollResult {
    pub findings: Vec<Finding>,
    pub update_hint: bool,
    pub lines_read: usize,
}

pub struct LogTailer {
    file_path: PathBuf,
    source_name: String,
    known_workers: HashSet<String>,
    offset: u64,
    remainder: String,
}

impl LogTailer {
    pub fn new(file_path: PathBuf, known_workers: &[String], start_at_end: bool) -> Self {
        let source_name = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "log".into());
        let offset = if start_at_end {
            fs::metadata(&file_path).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        Self {
            file_path,
            source_name,
            known_workers: known_workers.iter().cloned().collect(),
            offset,
            remainder: String::new(),
        }
    }

    pub fn set_known_workers(&mut self, known_workers: &[String]) {
        self.known_workers = known_workers.iter().cloned().collect();
    }

    pub fn poll(&mut self) -> LogPollResult {
        let mut res = LogPollResult {
            findings: Vec::new(),
            update_hint: false,
            lines_read: 0,
        };
        let Ok(meta) = fs::metadata(&self.file_path) else {
            return res;
        };
        let size = meta.len();
        if size < self.offset {
            self.offset = 0;
            self.remainder.clear();
        }
        if size == self.offset {
            return res;
        }
        let to_read = (size - self.offset).min(4 * 1024 * 1024) as usize;
        let Ok(mut f) = File::open(&self.file_path) else {
            return res;
        };
        if f.seek(SeekFrom::Start(self.offset)).is_err() {
            return res;
        }
        let mut buf = vec![0u8; to_read];
        if f.read_exact(&mut buf).is_err() {
            return res;
        }
        self.offset += to_read as u64;

        let mut text = std::mem::take(&mut self.remainder);
        text.push_str(&String::from_utf8_lossy(&buf));

        let mut parts: Vec<&str> = text.split('\n').collect();
        self.remainder = parts.pop().unwrap_or("").to_string();
        res.lines_read = parts.len();

        static UPDATE_HINT_RE: OnceLock<Regex> = OnceLock::new();
        let hint_re = UPDATE_HINT_RE.get_or_init(|| {
            Regex::new(
                r"(?i)Update downloaded and ready to install|Version changed since last launch",
            )
            .unwrap()
        });

        for raw_line in parts {
            let line = raw_line.trim_end_matches('\r');
            if hint_re.is_match(line) {
                res.update_hint = true;
            }
            res.findings
                .extend(audit_log_line(line, &self.source_name, &self.known_workers));
        }

        // Cap unterminated single-line remainder at 256 KiB (auditing before clearing)
        if self.remainder.len() > MAX_LOG_REMAINDER_BYTES {
            let chunk = std::mem::take(&mut self.remainder);
            let line = chunk.trim_end_matches('\r');
            if hint_re.is_match(line) {
                res.update_hint = true;
            }
            res.findings
                .extend(audit_log_line(line, &self.source_name, &self.known_workers));
        }

        res
    }
}
