#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use claude_watchdog::monitor::daemon::start_daemon;
use claude_watchdog::resolve_project_root;

fn main() {
    let project_root = resolve_project_root();
    start_daemon(&project_root);
}
