<div align="center">

<img src="assets/logo.png" width="96" height="96" alt="Claude Watchdog" />

# Claude Watchdog

**面向 Windows / macOS / Linux 版 Claude Desktop 的轻量级原生 Rust 本地反隐蔽监测与完整性哨兵**

*Cross-platform native Rust anti-surveillance & integrity watchdog for Claude Desktop*

[![CI Build Status](https://github.com/rime187/claude-watchdog/actions/workflows/build-all.yml/badge.svg)](https://github.com/rime187/claude-watchdog/actions/workflows/build-all.yml)
[![Latest Release](https://img.shields.io/github/v/release/rime187/claude-watchdog?display_name=tag&logo=github&color=2ea44f)](https://github.com/rime187/claude-watchdog/releases/latest)
[![Total Downloads](https://img.shields.io/github/downloads/rime187/claude-watchdog/total?logo=github&color=0969da)](https://github.com/rime187/claude-watchdog/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/Rust-1.89%2B-dea584.svg?logo=rust)](./Cargo.toml)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-555555)
![Daemon RAM](https://img.shields.io/badge/Daemon%20RAM-~4%20MB-success)

[**核心特性**](#核心特性) · [**下载安装**](#下载安装) · [**工作原理**](#工作原理) · [**从源码构建**](#从源码构建) · [**CLI 与配置**](#cli-与配置) · [**安全策略**](#安全策略)

</div>

---

## 核心特性

- **极低开销常驻守护**：纯原生 Rust 编写，后台静默守护进程常驻私有内存仅 **约 4 MB**，无 Electron / Node.js 运行时负担，配备原生深色安全控制台 GUI 与全功能 CLI。
- **零遥测、零网络劫持**：后台常驻守护进程 100% 离线运行，不上传任何数据，不安装任何 TLS 根证书或 MITM 代理，亦不主动发起外网反向 DNS `PTR` 查询。
- **本机自适应干净基线**：首次扫描或启动守护进程时，自动基于你本机当前安装的 Claude Desktop 生成本地基线 `baseline.json`（已纳入 `.gitignore`，发行包绝不预置构建机基线或泄露个人路径）。
- **手动检查更新与新版 Release 提示（严禁后台静默联网与自动覆盖更新）**：后台 `claude-watchdog-daemon` 零外网 HTTP 请求；仅当你主动点击 GUI **“检查更新”** 或运行 CLI `claude-watchdog check-update` 时才只读查询 GitHub Releases，发现新版即推送系统桌面通知并提供一键打开官方 Release 页面的提示卡片，方便核对 `.sha256` 后手动升级。

### 5 层本地纵深防线
1. **安装包更新与完整性静默审计**：监听 Windows（MSIX 注册表与 `%LOCALAPPDATA%\AnthropicClaude` Squirrel `.exe` 安装版）、macOS（`Claude.app`）与 Linux（系统目录 / 用户目录 / Flatpak）安装目录变更及核心包 SHA-256 校验，新版落地或同版本文件被篡改即自动流式解包审计（含 `app.asar.unpacked`）。
2. **隐藏二进制与空壳复活监测**：检测 `resources/umber-finch.bin`、基线外未知 `.bin` 载荷，以及 `ion-dist.asar` 中被清空的 0 字节 `glistening_summit` 设备信号采集模块是否被重新填充或植入异常二进制。
3. **跨平台敏感探测代码审计**：扫描 `app.asar` / `app.asar.unpacked`（及 `resources/` 独立脚本）是否引入 `device_check_token`、`browser_report`、Windows（`Tbsi_*` / `SecurityCenter2` / `Win32_BIOS` / `Get-BitLockerVolume` / `Win32_EncryptableVolume`）、macOS（`IOPlatformSerialNumber` / `fdesetup` / `csrutil` / `CGEventTapCreate`）、Linux（`/sys/class/dmi/id/*` / `dmidecode` / `cryptsetup`）及 `hosts` / 代理软件特征嗅探。
4. **原生 N-API 注册符号与高危特征串增量对比**：提取 `@ant/claude-native` 原生绑定模块的注册符号串并扫描 UTF-8 / UTF-16LE 二进制高危特征——新增高危探测符号/特征串触发 `CRITICAL`，普通新增符号或异常空符号表触发 `WARNING` 便于人工复核。
5. **本地存储 / 日志 / 子进程树 / 外联监控**：监测 `Local Storage`（含 Blink UTF-16LE 键值）、`fcache`、`main.log` 未知后台 Worker、Claude 主进程拉起的可疑系统侦察子进程链，以及 IPv4 / IPv6 第三方反欺诈与设备指纹域名外联。

---

## 下载安装

前往 [**GitHub Releases 页面**](https://github.com/rime187/claude-watchdog/releases/latest) 下载对应操作系统的预编译发行包（每个发行包均附带 `.sha256` 校验文件）：

| 平台 | 架构 | 预编译发行包 | 快速启用方式 |
|---|---|---|---|
| **Windows** | `x64` (Windows 10 / 11) | [`claude-watchdog-windows-x64.zip`](https://github.com/rime187/claude-watchdog/releases/latest) | 解压后双击 `claude-watchdog-gui.exe`，或运行 PowerShell `.\install-autostart.ps1` 注册开始菜单与登录自启 |
| **macOS** | `Universal` (Apple Silicon & Intel) | [`claude-watchdog-macos.dmg`](https://github.com/rime187/claude-watchdog/releases/latest) | 打开 DMG 将 `ClaudeWatchdog.app` 拖入 `/Applications`；若遇未公证拦截执行 `xattr -cr /Applications/ClaudeWatchdog.app` |
| **Linux** | `x64` (X11 & Wayland) | [`claude-watchdog-linux-x64.tar.gz`](https://github.com/rime187/claude-watchdog/releases/latest) | `tar -xzf claude-watchdog-linux-x64.tar.gz && bash claude-watchdog-linux/install-autostart.sh` |

**校验下载包 SHA-256 完整性（可选）**：
```bash
# Windows (PowerShell)
(Get-FileHash .\claude-watchdog-windows-x64.zip -Algorithm SHA256).Hash.ToLower()
Get-Content .\claude-watchdog-windows-x64.zip.sha256

# macOS
shasum -a 256 -c claude-watchdog-macos.dmg.sha256

# Linux
sha256sum -c claude-watchdog-linux-x64.tar.gz.sha256
```

---

## 工作原理

```mermaid
flowchart LR
  subgraph Surface["Claude Desktop 本地监测面"]
    S1["安装包目录与 SHA-256 哈希"]
    S2["app.asar 与 unpacked 静态脚本"]
    S3["claude-native 原生符号与特征串"]
    S4["Local Storage / fcache / main.log"]
    S5["子进程树与 IPv4/IPv6 外联套接字"]
  end

  subgraph Engine["Claude Watchdog 原生引擎 (~4 MB)"]
    E1["流式 ASAR 解包与基线对比"]
    E2["5 层规则引擎与冷却去重"]
    E3["告警分发器与安全进程守卫"]
  end

  subgraph Action["分级响应与可视化终端"]
    A1["CRITICAL: 校验路径后终止 Claude Desktop"]
    A2["系统提示音 / 原生通知 / 置顶强提醒"]
    A3["差异报告 (alerts/*.md, *.json)"]
    A4["原生深色 GUI 控制台 & CLI"]
  end

  S1 & S2 & S3 & S4 & S5 --> E1 --> E2 --> E3
  E3 --> A1 & A2 & A3 & A4
```

### 检测分级与响应矩阵
| 级别 | 触发场景 | 默认动作 |
|---|---|---|
| **`CRITICAL`** | `umber-finch` / 未知 `.bin`、空壳采集器复活、`device_check_token`、高危探测代码/原生符号/侦察子进程、本地追踪键值 | **自动终止已验证的 Claude Desktop 进程**（可在 `config.json` 关闭，严格校验可执行路径，绝不误杀 Claude Code CLI）+ 系统警报音 + 桌面通知 + 置顶强提醒弹窗 + 写入 `alerts/*.md` / `.json` 差异报告 |
| **`WARNING`** | 新增普通原生注册符号、同版本哈希变更、未知普通 Worker、或通过系统共享 DNS 缓存推断的 CDN 疑似外联域名 | 桌面通知 + 提示音 + 差异报告，**不终止进程**（避免共享 CDN IP 误杀） |
| **`INFO`** | 正常升级且全量审计零异常 | 弹出一条温和的通过提示 |

> [!WARNING]
> **自动终止与未保存数据安全提示**：默认配置 `"autoKillOnCritical": true` 会在命中 `CRITICAL` 规则的瞬间强制终止 Claude Desktop 以阻断潜在外传，这可能导致正在编辑的未发送草稿或运行中的本地 MCP 工具会话中断。若你偏好仅告警不杀进程，可在 `config.json`（或 GUI **“策略与设置”** 页）将 `"autoKillOnCritical"` 设为 `false`，或使用 `claude-watchdog scan --dry-run` 进行无副作用演练。

> [!NOTE]
> **客观能力边界说明**：
> - **零网络侵入与手动更新边界**：常驻守护进程（`claude-watchdog-daemon`）零外网 HTTP 请求、无后台自动更新轮询，不安装 HTTPS 根证书 / MITM 代理，也不发起外网反向 DNS `PTR` 请求（因此无法透视加密 TLS 1.3 流量内部的明文 URL 路径）；仅在用户手动触发“检查更新”时只读请求 GitHub Releases API，绝不自动下载或静默覆盖本地程序。
> - **跨平台外联域名归因边界**：支持三端 IPv4 与 IPv6 TCP 连接巡检。Windows 结合系统 DNS 缓存（含多跳 CNAME 链解析）与 `hosts` 归因；macOS 与 Linux 在不注入网络驱动的前提下通过本地 `/etc/hosts` 归因。凡仅由系统全局 DNS 缓存推断的共享 CDN IP 命中统一降级为 `WARNING`（仅告警不强杀），防御核心聚焦于静态包差异、原生符号增量、本地落盘/存储/日志痕迹与侦察子进程拦截。

---

## 从源码构建

### 目录结构
```text
claude-watchdog/
├── .github/workflows/build-all.yml    # Windows / macOS (Universal) / Linux 自动构建与 Release 发布 CI
├── assets/logo.png                    # 矢量渲染生成的应用盾牌徽标
├── Cargo.toml                         # Crate 配置（cli / daemon / gui 三可执行入口）
├── config.json                        # 默认检测与告警策略配置
├── SECURITY.md                        # 安全策略、能力边界与漏洞私密披露指南
├── LICENSE                            # MIT 开源协议
├── src/
│   ├── lib.rs                         # Crate 入口与安全配置/状态目录解析
│   ├── updater.rs                     # 手动 GitHub Release 版本检查器（无自动更新）
│   ├── audit/                         # 静态审计引擎（流式 ASAR 解析 + 规则与基线）
│   ├── monitor/                       # 运行时监控、告警分发与守护进程生命周期
│   ├── platform/                      # Windows / macOS / Linux 原生适配层
│   ├── ui/                            # 矢量盾牌图标生成器（RGBA / ICO / PNG）
│   └── bin/                           # cli.rs / daemon.rs / gui.rs
├── scripts/
│   ├── windows/                       # package.ps1 / install-autostart.ps1 / uninstall-autostart.ps1
│   ├── macos/                         # package.sh  / install-autostart.sh  / uninstall-autostart.sh
│   └── linux/                         # package.sh  / install-autostart.sh  / uninstall-autostart.sh
├── tests/watchdog_tests.rs            # 跨平台模拟攻击与回归集成测试
└── vendor/webbrowser/                 # 无 shlwapi 依赖的轻量跨平台 HTTP(S) URL 打开桥接
```

### 前置依赖
- **Rust 工具链（`1.89+`）**：支持 `cargo test --locked` / `cargo build --release --locked`
- **Linux 构建与中文字体依赖**（Ubuntu / Debian 示例，含 `fonts-noto-cjk` 以确保 GUI 中文正常渲染）：
  ```bash
  sudo apt install pkg-config libx11-dev libwayland-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libgl1-mesa-dev libegl1-mesa-dev fonts-noto-cjk
  ```

### Windows（PowerShell）
```powershell
cargo test --locked
cargo build --release --locked
# 纯净打包至 dist\claude-watchdog-windows\（不修改本机开始菜单或计划任务）：
.\scripts\windows\package.ps1
# 注册开始菜单快捷方式 "Claude Watchdog" 并启用登录自启守护进程（也可运行 package.ps1 -Install）：
.\dist\claude-watchdog-windows\install-autostart.ps1
# 卸载自启与开始菜单快捷方式并优雅停止守护进程：
.\dist\claude-watchdog-windows\uninstall-autostart.ps1
```

### macOS（Apple Silicon & Intel）
```bash
cargo test --locked
# 若已安装 aarch64-apple-darwin 与 x86_64-apple-darwin 双目标则自动 lipo 合成 Universal 通用包并进行 ad-hoc 签名：
bash scripts/macos/package.sh
# 启用 LaunchAgent 登录自启（也可在打开 App 后于“策略与设置”页一键开启）：
bash dist/ClaudeWatchdog.app/Contents/MacOS/install-autostart.sh
# 卸载登录自启并停止守护进程：
bash dist/ClaudeWatchdog.app/Contents/MacOS/uninstall-autostart.sh
```
> 运行时可变状态（`config.json`、`baseline.json`、`alerts/`、`logs/`、`state/`）统一存储于 `~/Library/Application Support/ClaudeWatchdog/`，支持只读 DMG 预览、App Translocation 与无损覆盖升级。

### Linux（X11 & Wayland）
```bash
cargo test --locked
# 纯净打包至 dist/claude-watchdog-linux/ 与 dist/claude-watchdog-linux-x64.tar.gz（ARM64 为 -arm64.tar.gz）：
bash scripts/linux/package.sh
# 注册桌面启动器 (~/.local/share/applications/claude-watchdog.desktop) 并启用 systemd --user / XDG 登录自启：
bash dist/claude-watchdog-linux/install-autostart.sh
# 卸载登录自启、清理桌面启动器并停止守护进程：
bash dist/claude-watchdog-linux/uninstall-autostart.sh
```

---

## CLI 与配置

### CLI 命令参考
```bash
claude-watchdog scan [--no-alert] [--dry-run]   # 立即执行一次全量扫描（--no-alert 静默不发通知；--dry-run 演练不杀进程）
claude-watchdog daemon                          # 前台启动监控守护进程（后台静默常驻请运行 claude-watchdog-daemon）
claude-watchdog baseline                        # 人工复核新版安全后，将当前已安装版本重新记录为干净基线
claude-watchdog status                          # 查看后台守护进程状态、当前基线与最近警报报告
claude-watchdog stop                            # 优雅停止正在运行的后台守护进程
claude-watchdog check-update [--no-alert]       # 手动检查 GitHub 最新 Release 版本（仅提示，不自动覆盖更新；--no-alert 不发桌面通知）
claude-watchdog test-alert                      # 发送无害的连通性测试警报（强制关闭强杀，不会终止任何进程）
claude-watchdog generate-icon [out_path] [size] # 生成应用盾牌图标（默认 .ico，指定 .png 时可传像素尺寸）
claude-watchdog --help                          # 查看命令行帮助说明
```

### `config.json` 核心配置项
| 字段名 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `autoKillOnCritical` | `bool` | `true` | 命中 `CRITICAL` 高危规则时是否立即终止已验证的 Claude Desktop 进程 |
| `alertSound` | `bool` | `true` | 触发警报时是否播放原生系统警报提示音 |
| `showBlockingPopupOnCritical` | `bool` | `true` | 命中 `CRITICAL` 时是否弹出置顶强提醒对话框（穿透勿扰模式） |
| `toastOnCleanUpdate` | `bool` | `true` | Claude Desktop 正常版本更新且审计零异常时是否发送安心通知 |
| `packagePollIntervalMs` | `u64` | `30000` | 安装包版本与文件哈希轮询间隔（毫秒，最低 `5000`） |
| `runtimePollIntervalMs` | `u64` | `10000` | 活跃子进程树与双栈 TCP 外联巡检间隔（毫秒，最低 `2000`） |
| `storageScanIntervalMs` | `u64` | `30000` | `Local Storage`、`fcache` 与落盘异常二进制扫描间隔（毫秒，最低 `5000`） |
| `alertCooldownMs` | `u64` | `300000` | 同一规则指纹重复告警冷却抑制窗口（毫秒） |
| `knownWorkers` | `string[]` | 12 项内置 | 允许出现在 `main.log` 中的已知合法 Electron Worker 名称白名单 |
| `suspiciousDomains` | `string[]` | 11 项内置 | 重点盯防的第三方反欺诈与设备指纹采集服务域名后缀列表 |

---

## 安全策略

- **漏洞私密报告与安全边界**：请参阅 [SECURITY.md](./SECURITY.md)。
- **免责声明**：本项目为独立社区开源安全审计与自保工具，与 Anthropic 无任何关联。请仅在你拥有管理权限的个人设备上使用。
- **开源协议**：基于 [MIT License](./LICENSE) 许可发布。
