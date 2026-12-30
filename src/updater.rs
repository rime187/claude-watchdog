use serde::Deserialize;
use std::cmp::Ordering;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

pub const GITHUB_REPO_SLUG: &str = "rime187/claude-watchdog";
pub const GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/rime187/claude-watchdog/releases";
pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/rime187/claude-watchdog/releases/latest";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_RELEASE_JSON_BYTES: usize = 2 * 1024 * 1024;
const SAFE_RELEASE_HTML_PREFIX: &str = "https://github.com/rime187/claude-watchdog/releases/";
const SAFE_ASSET_DOWNLOAD_PREFIX: &str =
    "https://github.com/rime187/claude-watchdog/releases/download/";
const MAX_NOTES_LINES: usize = 4;
const MAX_NOTES_CHARS: usize = 240;

#[derive(Debug, Clone)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct UpdateCheckReport {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub release_title: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes_summary: String,
    pub recommended_asset: Option<ReleaseAssetInfo>,
    pub update_available: bool,
}

#[derive(Debug, Deserialize)]
struct GitHubAssetPayload {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Debug, Deserialize)]
struct GitHubReleasePayload {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAssetPayload>,
    #[serde(default)]
    message: Option<String>,
}

fn strip_v_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
}

fn parse_semver(raw: &str) -> Option<(Vec<u64>, Option<&str>)> {
    let without_v = strip_v_prefix(raw);
    let without_build = without_v.split('+').next().unwrap_or("");
    if without_build.is_empty() {
        return None;
    }
    let (core_str, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) => (core, (!pre.is_empty()).then_some(pre)),
        None => (without_build, None),
    };
    if core_str.is_empty() {
        return None;
    }
    let mut nums = Vec::new();
    for seg in core_str.split('.') {
        if seg.is_empty() {
            return None;
        }
        nums.push(seg.parse::<u64>().ok()?);
    }
    Some((nums, prerelease))
}

fn compare_prerelease(cur_pre: &str, cand_pre: &str) -> Ordering {
    let mut cur_iter = cur_pre.split('.');
    let mut cand_iter = cand_pre.split('.');
    loop {
        match (cur_iter.next(), cand_iter.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(a), Some(b)) => {
                let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => a.cmp(b),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Compare two SemVer version strings (with optional `v`/`V` prefix, `-prerelease`, and `+build`).
/// Returns `true` strictly when `candidate` is newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    let Some((cur_nums, cur_pre)) = parse_semver(current) else {
        return false;
    };
    let Some((cand_nums, cand_pre)) = parse_semver(candidate) else {
        return false;
    };

    let max_len = cur_nums.len().max(cand_nums.len());
    for i in 0..max_len {
        let a = cur_nums.get(i).copied().unwrap_or(0);
        let b = cand_nums.get(i).copied().unwrap_or(0);
        match b.cmp(&a) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
    }

    match (cur_pre, cand_pre) {
        // Stable release is newer than a prerelease of the same numeric core (e.g. 0.1.0 > 0.1.0-rc.1)
        (Some(_), None) => true,
        // Prerelease is NOT newer than an already-stable release of the same numeric core
        (None, Some(_)) => false,
        (None, None) => false,
        (Some(c_pre), Some(k_pre)) => compare_prerelease(c_pre, k_pre) == Ordering::Less,
    }
}

fn is_safe_github_url(url: &str, required_prefix: &str) -> bool {
    url.starts_with(required_prefix)
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '`'))
}

fn sanitize_release_url(raw: Option<&str>) -> String {
    if let Some(trimmed) = raw.map(str::trim) {
        if is_safe_github_url(trimmed, SAFE_RELEASE_HTML_PREFIX) {
            return trimmed.to_string();
        }
    }
    GITHUB_RELEASES_PAGE_URL.to_string()
}

fn format_published_date(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let is_iso_date = bytes.len() >= 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit);
    if is_iso_date {
        return Some(trimmed[..10].to_string());
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(24)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn summarize_release_notes(body: Option<&str>) -> String {
    let Some(raw) = body else {
        return String::new();
    };
    let mut lines = Vec::new();
    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "***" {
            continue;
        }
        let without_hashes = trimmed.trim_start_matches('#').trim();
        let cleaned: String = without_hashes.chars().filter(|c| !c.is_control()).collect();
        if cleaned.is_empty() {
            continue;
        }
        lines.push(cleaned);
        if lines.len() >= MAX_NOTES_LINES {
            break;
        }
    }

    let joined = lines.join("\n");
    let total_chars = joined.chars().count();
    if total_chars <= MAX_NOTES_CHARS {
        joined
    } else {
        let mut truncated: String = joined.chars().take(MAX_NOTES_CHARS - 1).collect();
        truncated.push('…');
        truncated
    }
}

fn select_recommended_asset(
    assets: &[GitHubAssetPayload],
    target_os: &str,
    target_arch: &str,
) -> Option<ReleaseAssetInfo> {
    let mut candidates = Vec::new();
    for asset in assets {
        let name = asset.name.trim();
        let url = asset.browser_download_url.trim();
        if name.is_empty()
            || name.chars().any(|c| c.is_control())
            || !is_safe_github_url(url, SAFE_ASSET_DOWNLOAD_PREFIX)
        {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".sha256") || lower.ends_with(".sig") || lower.ends_with(".asc") {
            continue;
        }
        let os_match = match target_os {
            "windows" => lower.contains("windows") && lower.ends_with(".zip"),
            "macos" => {
                (lower.contains("macos") || lower.contains("darwin")) && lower.ends_with(".dmg")
            }
            "linux" => lower.contains("linux") && lower.ends_with(".tar.gz"),
            _ => false,
        };
        if os_match {
            candidates.push(ReleaseAssetInfo {
                name: name.to_string(),
                download_url: url.to_string(),
                size_bytes: asset.size,
            });
        }
    }

    if candidates.len() <= 1 {
        return candidates.into_iter().next();
    }

    // Prefer architecture-specific match when multiple packages exist for the same OS
    let arch_needles: &[&str] = match target_arch {
        "aarch64" => &["arm64", "aarch64", "universal"],
        "x86_64" => &["x64", "x86_64", "amd64", "universal"],
        _ => &["universal"],
    };
    if let Some(idx) = candidates.iter().position(|c| {
        let lower = c.name.to_ascii_lowercase();
        arch_needles.iter().any(|n| lower.contains(n))
    }) {
        return Some(candidates.swap_remove(idx));
    }

    candidates.into_iter().next()
}

/// Validate and evaluate a GitHub Releases `/releases/latest` JSON payload against `current_version`.
pub fn evaluate_github_release_json(
    raw_json: &str,
    current_version: &str,
) -> Result<UpdateCheckReport, String> {
    if raw_json.len() > MAX_RELEASE_JSON_BYTES {
        return Err("GitHub Release 响应体超过 2 MiB 安全上限".into());
    }
    let payload: GitHubReleasePayload = serde_json::from_str(raw_json)
        .map_err(|e| format!("解析 GitHub Release JSON 失败: {e}"))?;

    let latest_tag = payload.tag_name.trim();
    if latest_tag.is_empty() {
        if let Some(msg) = payload.message {
            let clean_msg: String = msg.chars().filter(|c| !c.is_control()).take(200).collect();
            if clean_msg.to_ascii_lowercase().contains("rate limit") {
                return Err(format!(
                    "GitHub API 请求频率受限（Rate Limit），请稍后再试: {clean_msg}"
                ));
            }
            return Err(format!("GitHub API 返回错误: {clean_msg}"));
        }
        return Err("GitHub Release 响应缺少有效的 tag_name 字段".into());
    }
    if latest_tag
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("GitHub Release tag_name 包含非法空白或控制字符".into());
    }

    let clean_current = strip_v_prefix(current_version).to_string();
    let latest_version = strip_v_prefix(latest_tag).to_string();
    if parse_semver(&latest_version).is_none() {
        return Err(format!("GitHub Release 版本号格式无效: {latest_tag}"));
    }

    let release_title = payload
        .name
        .as_deref()
        .map(|s| {
            s.trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(120)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| latest_tag.to_string());

    let release_url = sanitize_release_url(payload.html_url.as_deref());
    let published_at = format_published_date(payload.published_at.as_deref());
    let notes_summary = summarize_release_notes(payload.body.as_deref());
    let recommended_asset = select_recommended_asset(
        &payload.assets,
        std::env::consts::OS,
        std::env::consts::ARCH,
    );

    let update_available =
        !payload.draft && !payload.prerelease && is_newer_version(&clean_current, &latest_version);

    Ok(UpdateCheckReport {
        current_version: clean_current,
        latest_version,
        latest_tag: latest_tag.to_string(),
        release_title,
        release_url,
        published_at,
        notes_summary,
        recommended_asset,
        update_available,
    })
}

fn run_http_command(cmd: &mut Command) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;

    let mut stdout_buf = Vec::new();
    if let Some(out) = child.stdout.take() {
        out.take((MAX_RELEASE_JSON_BYTES + 1) as u64)
            .read_to_end(&mut stdout_buf)
            .map_err(|e| {
                let _ = child.kill();
                let _ = child.wait();
                format!("读取网络响应流失败: {e}")
            })?;
    }
    if stdout_buf.len() > MAX_RELEASE_JSON_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err("GitHub Release 响应体超过 2 MiB 安全上限".into());
    }

    let mut stderr_buf = Vec::new();
    if let Some(err) = child.stderr.take() {
        let _ = err.take(8192).read_to_end(&mut stderr_buf);
    }

    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        let stderr_msg = String::from_utf8_lossy(&stderr_buf).trim().to_string();
        let stdout_msg = String::from_utf8_lossy(&stdout_buf).trim().to_string();
        let detail = if !stderr_msg.is_empty() {
            stderr_msg
        } else if !stdout_msg.is_empty() {
            stdout_msg
        } else {
            format!("退出码 {:?}", status.code())
        };
        if detail.contains("403") || detail.to_ascii_lowercase().contains("rate limit") {
            return Err(format!(
                "GitHub API 访问频率受限 (HTTP 403 / Rate Limit)，请稍后重试 ({detail})"
            ));
        }
        if detail.contains("404") {
            return Err("当前仓库尚未发布正式 GitHub Release (HTTP 404)".into());
        }
        return Err(format!("请求 GitHub Releases API 失败 ({detail})"));
    }

    String::from_utf8(stdout_buf)
        .map_err(|_| "GitHub Release 响应包含无效的 UTF-8 数据".to_string())
}

fn resolve_curl_binary() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        if Path::new(r"C:\Windows\System32\curl.exe").is_file() {
            return r"C:\Windows\System32\curl.exe";
        }
        "curl"
    }
    #[cfg(not(target_os = "windows"))]
    {
        if Path::new("/usr/bin/curl").is_file() {
            return "/usr/bin/curl";
        }
        "curl"
    }
}

fn fetch_latest_release_json() -> Result<String, String> {
    let ua_header = format!("User-Agent: claude-watchdog/{CURRENT_VERSION}");
    let mut curl_cmd = Command::new(resolve_curl_binary());
    curl_cmd.args([
        "-fsSL",
        "--max-time",
        "10",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        &ua_header,
        GITHUB_LATEST_RELEASE_API,
    ]);

    let curl_err = match run_http_command(&mut curl_cmd) {
        Ok(body) => return Ok(body),
        Err(e) => e,
    };

    #[cfg(target_os = "windows")]
    {
        let ps_exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        if Path::new(ps_exe).is_file() {
            let ps_script = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                (Invoke-WebRequest -Uri $env:CW_UPDATE_API_URL -UseBasicParsing -TimeoutSec 10 \
                -Headers @{ 'Accept'='application/vnd.github+json'; 'User-Agent'=$env:CW_UPDATE_UA }).Content";
            let mut ps_cmd = Command::new(ps_exe);
            ps_cmd
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    ps_script,
                ])
                .env("CW_UPDATE_API_URL", GITHUB_LATEST_RELEASE_API)
                .env("CW_UPDATE_UA", format!("claude-watchdog/{CURRENT_VERSION}"));
            if let Ok(body) = run_http_command(&mut ps_cmd) {
                return Ok(body);
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let mut wget_cmd = Command::new("wget");
        wget_cmd.args([
            "-qO-",
            "--timeout=10",
            "--header=Accept: application/vnd.github+json",
            &format!("--header={ua_header}"),
            "--",
            GITHUB_LATEST_RELEASE_API,
        ]);
        if let Ok(body) = run_http_command(&mut wget_cmd) {
            return Ok(body);
        }
    }

    Err(format!("无法连接 GitHub Releases 服务: {curl_err}"))
}

/// Manually check GitHub Releases for a newer version of Claude Watchdog.
/// Never downloads binaries, never modifies local files, and never runs automatically in the background.
pub fn check_for_updates() -> Result<UpdateCheckReport, String> {
    if let Ok(mock_file) = std::env::var("CLAUDE_WATCHDOG_UPDATE_MOCK_FILE") {
        let trimmed = mock_file.trim();
        if !trimmed.is_empty() {
            let meta = fs::metadata(trimmed)
                .map_err(|e| format!("读取模拟更新响应文件 {trimmed} 失败: {e}"))?;
            if meta.len() > MAX_RELEASE_JSON_BYTES as u64 {
                return Err("模拟更新响应文件超过 2 MiB 安全上限".into());
            }
            let raw = fs::read_to_string(trimmed)
                .map_err(|e| format!("读取模拟更新响应文件 {trimmed} 失败: {e}"))?;
            return evaluate_github_release_json(&raw, CURRENT_VERSION);
        }
    }

    let raw_json = fetch_latest_release_json()?;
    evaluate_github_release_json(&raw_json, CURRENT_VERSION)
}
