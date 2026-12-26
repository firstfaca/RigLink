# RigLink

[![CI](https://github.com/firstfaca/RigLink/actions/workflows/ci.yml/badge.svg)](https://github.com/firstfaca/RigLink/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/firstfaca/RigLink)](https://github.com/firstfaca/RigLink/releases)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows&logoColor=white)](#快速开始windows)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[English](README.md) | **简体中文**

面向 AI 编程 Agent 的轻量、单文件、便携 Windows 远程工作站与 MCP 桥接工具。

把同一份 `riglink.exe` 分别放到台式机（算力与工作空间，如 Windows 11 + RTX 4070 Ti 12 GB）和轻薄本（运行 Antigravity / Cursor / Claude Desktop / Windsurf 等 AI 客户端）上。完成一次配对并锁定 TLS 证书 SHA-256 指纹后，轻薄本上的 AI 即可通过标准 `stdio` MCP 直接操控台式机：浏览与编辑远端文件、流式直传大文件、发现并调用 Python/Conda/uv 工具链、执行无乱码 UTF-8 命令，并在三档显存锁保护下异步托管长计算与 GPU 训练任务。

无云端账号、严禁内置公共中继、零外部运行时依赖——所有通信严格端到端加密，所有配置与数据只保存在你自己的电脑上。

![RigLink 简体中文界面（设备列表与多机开关）](assets/preview-zh.png)

---

## 系统架构

![RigLink 系统架构](assets/architecture-zh.png)

---

## 核心特性

### 原生暖色桌面体验、双语界面与自动更新
- **紧凑原生 Windows 11 窗口、设备列表与多工作站并发操控**：零黑框闪烁（`-H=windowsgui`），支持 Per-Monitor V2 高分屏缩放；新增独立**「设备」**页，支持搜索筛选、星标设为默认、实时在线延迟与**单机一键启停开关**（熄灭即同时阻断页面与 MCP 访问，保留凭证免重配）；多机启用时在**工作站 / 传输 / 链路**自动浮现轻量目标选择器；**「设置」**页采用紧凑单栏暖色胶囊开关，独立配置「开机自动启动（`HKCU\Run`）」、「启动后自动开启主机」、「关闭最小化到托盘」与「跟随系统 / 简体中文 / English」显示语言。
- **双栏文件传输工作台（多机并行传输 & 断点续传）**：按目标主机独立并发队列（可同时向多台工作站上传/下载）、支持**单任务/全部暂停与恢复**（偏移量分块续传 + 整文件/分片 SHA-256 校验）、右键菜单与二次确认弹窗（**本机删除安全移入 Windows 回收站**，远端删除明确标明目标主机与不可撤销提示）、表头排序、即时筛选、同名冲突策略（覆盖/跳过/自动重命名）、跨栏拖拽直传，以及纯字节滑动瞬时速率（`GB/s` → `MB/s` → `KB/s` → `B/s`）。
- **双语界面 & SHA-256 自动更新**：在设置中自由切换跟随系统 / 简体中文 / English；自动更新对接 GitHub Releases `release-manifest.json`（不触发 API 限流），自动识别 Windows 系统代理，支持安装版在 `riglink.exe mcp` 运行中无弹窗静默升级与便携版原地原子替换。

### 双栈直连、双向测速与端到端强认证
- **IPv4 + 校园网公网 IPv6 竞速 & 双向纯内存测速**：自动双栈监听、多路并行竞速与可达地址自动优选；内置**链路检测**，提供多轮 Min/Avg/P95 RTT、**抖动（Jitter）**、丢包率、**零落盘双向纯内存吞吐测速**，以及跨子网隔离与代理/TUN 冲突排查。
- **严格 TLS 指纹锁定与主机安全审计**：ECDSA P-256 自签名证书（`identity.pem`）+ 6 位一次性配对码 + `VerifyPeerCertificate` 叶证书 SHA-256 强校验 + 256-bit Bearer Token（仅存哈希）；支持对单个已配对设备**一键临时暂停/恢复访问**，并提供主机端**安全审计日志（`audit.jsonl`）**。
- **严禁内置公共中继**：`allow_public_relay` 固定强制为 `false`。纯局域网/校园网 IPv6 开箱直连，跨网动态 IP 可按需自建开源的私有 `coord/` 信令或盲转发中继。

### 面向 Windows 与单卡 / 多卡 GPU 的执行引擎
- **零竞态进程树彻底回收**：`CREATE_SUSPENDED` → `AssignProcessToJobObject` → `ResumeThread` 绑定 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `taskkill /T /F` 兜底，所有子进程统一附带 `CREATE_NO_WINDOW` 彻底杜绝终端闪窗），超时/取消/退出时完整回收 PyTorch DataLoader 子进程树，并在 `job_kill` 后自动复采对应释放卡的空闲显存。
- **多 N 卡独立显存调度 & 实时 CPU 占用率**：按显卡独立加锁的 `exclusive` / `shared` / `cpu_only` 三档调度（支持 `gpu_index` 指定卡号或自动挑选空闲显存最多的 GPU 并自动注入 `CUDA_VISIBLE_DEVICES`）；基于 `gpu_uuid` 精确分卡归属 CUDA 进程并折叠 0 MB WDDM 桌面噪音；通过 Win32 `GetSystemTimes` 零子进程采样实时 CPU 占用率（`cpu_percent`）；支持 `idempotency_key` 防重复提交与 `wait_s`（0–10 秒）短等待快速返回。
- **AI 上下文优化与 NTFS 路径边界**：MCP 响应采用紧凑 JSON 与瘦身目录列表（省 50%–70% Token）；纯 Go 读取 `conda-meta/python-*.json` 零子进程探测各 Conda 环境 Python 版本；日志 25% 头 + 75% 尾 UTF-8 安全截断；原始二进制流 `fs_transfer` 支持 HTTP Trailer SHA-256 下载校验与 4 并发文件夹同步；默认 `scoped` 模式 `allowed_roots` 为空 `[]`。

---

## 界面预览

### 英文界面（支持一键切换）
![RigLink 英文界面](assets/preview-en.png)

### 远端工作站硬件、RTX 显存与异步任务队列
![RigLink 工作站与 GPU 调度](assets/preview-workstation.png)

### 双栏文件传输（多机并行直传、无中转）
![RigLink 双栏文件传输](assets/preview-transfer.png)

### 紧凑单栏安全与设置（暖色胶囊开关）
![RigLink 安全与设置](assets/preview-settings.png)

---

## 快速开始（Windows）

前往本仓库 [Releases](https://github.com/firstfaca/RigLink/releases) 页面，按需选择以下任一 Windows 版本下载（均无需 Python、Node.js 或 Docker）：

- **安装程序版（`RigLink-x.x.x-setup.exe`，日常桌面使用推荐）**
  - 标准 Windows 安装向导，支持自选安装目录、开始菜单与可选桌面快捷方式、可选开机自启及完整卸载项。
  - **覆盖升级或卸载绝不会删除你的配置与密钥**（`config.json`、`peer.json`、`identity.pem`、`devices.json`、`ui-prefs.json`、`jobs/` 全程保留）。
  - 内置**自动与手动检查更新**，拉取 GitHub Releases 清单并进行 SHA-256 校验后静默升级。
- **绿色便携版（`RigLink-x.x.x-portable.exe`）**
  - 放入任意文件夹（或 U 盘）双击即用，绝不写入 `%AppData%` 或 Windows 注册表。
  - 同样内置 SHA-256 校验的原地原子自更新，一键重启即切换到新版本。
  - 所有文件严格保存在可执行文件同级目录中：

```text
你的 RigLink 目录/
├─ riglink.exe
├─ config.json          # 主机端配置（首次启动自动生成，allowed_roots 默认为空 []）
├─ identity.pem         # 主机端 ECDSA P-256 证书与私钥
├─ devices.json         # 已授权客户端列表（Token SHA-256 哈希与暂停状态）
├─ peer.json            # 当前激活工作站的目标地址、证书指纹与 Bearer Token（供 MCP/CLI 使用）
├─ peers.json           # 多工作站常用设备簿与自定义别名
├─ audit.jsonl          # 主机端轻量安全审计日志（自动滚动截断）
├─ ui-prefs.json        # 中英文界面、关闭窗口行为、开机自启与传输冲突策略偏好
├─ jobs/<job_id>/       # 异步任务元数据（meta.json）与全量日志（output.log）
├─ .riglink_bak/        # 文件覆写前的自动单步轻量备份
└─ .webview2/           # 原生窗口 WebView2 便携缓存目录
```

### 30 秒完成双机配对与 AI 接入
1. **台式机（算力端）**：双击打开 `riglink.exe` → 点击 **开启被控** → 前往「安全与权限」按需添加允许访问的目录（或显式开启 `full_host`）→ 点击 **复制一键连接口令**（`riglink://pair?...`）。关闭窗口 `×` 时会自动隐藏到右下角托盘继续运行。
2. **轻薄本（控制端）**：在右侧粘贴 `riglink://...` 口令 → 点击 **一键配对并自检**。
3. **接入 AI 客户端**：切到「MCP 接入」点击 **一键复制 JSON**，粘贴到 Antigravity / Cursor / Windsurf / Claude Desktop 的 MCP 配置中即可：

```json
{
  "mcpServers": {
    "riglink": {
      "command": "C:\\Tools\\RigLink\\riglink.exe",
      "args": [
        "mcp"
      ]
    }
  }
}
```

### 无头命令行模式（CLI）

```powershell
.\riglink.exe serve            # 无头启动台式机主机端
.\riglink.exe pair             # 交互式配对并自动执行端到端自检
.\riglink.exe status --smoke   # 诊断选路、RTT/丢包、代理/TUN、TLS 指纹、GPU 并跑冒烟测试
.\riglink.exe print-mcp        # 输出带当前绝对路径的 mcpServers JSON
.\riglink.exe update --apply   # 检查 GitHub Releases 并执行 SHA-256 校验更新
.\riglink.exe --version        # 查看当前版本号
```

---

## 14 个 MCP 工具清单（单 MCP 并发操控多台工作站）

除 `peers_list` 外，下列全部 13 个工具均支持可选参数 `target`（传别名 / 主机名 / `device_id`），AI 客户端只需配置一个 `riglink` MCP 即可并发操控多台已配对工作站；不传 `target` 时自动沿用当前默认工作站，且严格拒绝 `*`/`all` 广播与重名歧义目标以防误操作。

| 分类 | 工具名 | 核心参数与用途 |
|---|---|---|
| 多机管理 | `peers_list` | 列出 `peers.json` 中所有已配对工作站（别名、默认激活项、证书短指纹、候选地址）；传 `probe=true` 并发探测在线状态与 RTT |
| 环境与硬件 | `host_info` | 实时 CPU 占用率（`cpu_percent`）、内存/磁盘、`user_home`/`desktop_dir`/`base_dir`、多 NVIDIA GPU 独立显存与按 UUID 归属的 CUDA 进程（折叠 0 MB WDDM 噪音）、Python/Conda/venv/uv/Git/Node/FFmpeg |
| 文件系统 | `fs_list` | 紧凑过滤噪音列目录（`depth` 1–4、`glob`、`include_hidden`），默认跳过 `.git`/`node_modules`/`__pycache__`/`.venv`/`.riglink_bak` |
| 文件系统 | `fs_read` | 带行号读取文本（`start_line`/`end_line`）、截断标记、自动拒绝二进制文件 |
| 文件系统 | `fs_write` | 原子写入文本、保留 UTF-8 BOM 与 CRLF/LF、覆写前自动备份至 `.riglink_bak/` |
| 文件系统 | `fs_edit` | 单条（`old_text`/`new_text`）或批量多处（`edits[]`）统一原子精确替换，拦截重叠与部分失败，保留 BOM / 换行并备份至 `.riglink_bak/` |
| 文件系统 | `fs_search` | 极速文本/正则搜索，自动跳过噪音目录、>2 MB 文件与常见权重/二进制扩展名（`.pt`/`.safetensors`/`.onnx` 等） |
| 文件系统 | `fs_manage` | `mkdir` / `move` / `copy` / `delete`（支持 `recursive`；Windows 下 `delete` 统一安全移入远端 Windows 回收站） |
| 跨机传输 | `fs_transfer` | HTTP 原始二进制流 `upload`/`download`，支持端到端 SHA-256 校验（下载通过 HTTP Trailer 校验）、网络瞬断自动重连与 4 并发目录同步（绝不塞 base64 进 MCP 上下文） |
| 短命令 | `exec_cmd` | 无状态短命令（`powershell`/`cmd`、`conda_env`、最长 120s），零竞态 Job Object + 25%/75% 头尾清洗输出 |
| 异步长任务 | `job_start` | 按卡独立显存锁异步任务（`exclusive`/`shared`/`cpu_only`、可选 `gpu_index` 并自动注入 `CUDA_VISIBLE_DEVICES`、`required_vram_mb`、`conda_env`、`idempotency_key`、`wait_s` 0–10 秒） |
| 异步长任务 | `job_status` | 查询单个任务或最近任务列表，含状态机、退出码、耗时与 `waiting_gpu` 占用归因 |
| 异步长任务 | `job_logs` | 清洗日志查看，支持 `tail` / `head` / `range` 分页翻看 |
| 异步长任务 | `job_kill` | 取消排队任务或经 Job Object 彻底回收整棵进程树，并返回释放后的实时空闲显存 |

---

## 安全模型、防火墙与独立账户隔离

完整安全架构与威胁模型请参阅 [SECURITY.md](SECURITY.md)。

- `fs_*` 严格执行 `access_mode`（默认 `scoped` 且 `allowed_roots` 为空 `[]`；显式开启 `full_host` 时在 `EvalSymlinks` 前后均拦截 Windows 核心系统目录）。
- 开启 `enable_shell: true` 时，Shell 命令以运行主机端的当前 Windows 账户权限执行。若需严格隔离个人隐私文档与浏览器凭证，建议使用独立的 Windows 标准用户（如 `riglink-agent`）运行主机端。
- **校园网防火墙与代理 / TUN 提示**：必要时在台式机管理员 PowerShell 放行 TCP `8787` / UDP `8788`，并将校园网 IPv4/IPv6 网段加入 Clash/Mihomo/sing-box 的直连绕过列表（`DIRECT` / `route_exclude_address`）。

---

## 可选私有 `Coord` 信令与自建盲转发 Relay

校园网动态 DHCP 换 IP 或异地跨网时，可自建 `coord/` 私有信令服务（强制校验 `X-Coord-Secret`，**绝不存储** Bearer Token、命令、文件或日志）：

```bash
docker build -f coord/Dockerfile -t riglink-coord .
docker run -d --name riglink-coord --restart unless-stopped \
  -p 8790:8790 \
  -e COORD_SECRET="请替换为高强度随机密钥" \
  -e COORD_ENABLE_RELAY=false \
  riglink-coord
```

仓库亦内置极简 Cloudflare Worker 实现（[`coord/cloudflare-worker.js`](coord/cloudflare-worker.js)），可用于零服务器维护的动态地址同步。

---

## 源码构建与自动发布

需要 Go 1.22+（本地打包 `setup.exe` 需安装 [Inno Setup 6](https://jrsoftware.org/isinfo.php)，GitHub Actions `windows-latest` 已内置）：

```powershell
# 一键静态检查、全量测试、打包便携版 + 安装版 + Coord 并生成 SHA256SUMS.txt 与 release-manifest.json
.\scripts\build.ps1 -Version v0.3.3

# 或直接运行测试与编译 riglink.exe
go test -count=1 ./...
go build -trimpath -ldflags="-s -w -H=windowsgui" -o riglink.exe .
```

仓库已内置 [`.github/workflows/ci.yml`](.github/workflows/ci.yml) 与 [`.github/workflows/release.yml`](.github/workflows/release.yml)：推送 `v*` 标签（如 `git tag v0.1.0 && git push origin v0.1.0`）即可自动构建并发布 `RigLink-x.x.x-setup.exe`、`RigLink-x.x.x-portable.exe`、`riglink-coord-*`、`release-manifest.json` 及 `SHA256SUMS.txt`。

---

## 更新日志与开源协议

- 变更记录见 [CHANGELOG.md](CHANGELOG.md)
- 基于 [MIT License](LICENSE) 开源
