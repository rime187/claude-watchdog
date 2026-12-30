use std::io;
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

fn validate_http_url(url: &str) -> io::Result<&str> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to open non-HTTP(S) URL",
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL contains control characters",
        ));
    }
    Ok(trimmed)
}

/// Minimal cross-platform HTTP(S) URL opener (Windows explorer.exe / macOS open / Linux xdg-open).
/// Avoids shlwapi.lib linkage issues on windows-gnu toolchains while enforcing HTTP(S) scheme safety.
pub fn open(url: &str) -> io::Result<()> {
    let safe_url = validate_http_url(url)?;

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("explorer.exe")
            .arg(safe_url)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("/usr/bin/open")
            .args(["--", safe_url])
            .spawn()?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let mut child = Command::new("xdg-open").args(["--", safe_url]).spawn()?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = safe_url;
        Ok(())
    }
}
