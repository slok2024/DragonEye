# 🐉 DragonEye 龙睛 · 网络抓包分析器

<img width="1482" height="976" alt="image" src="https://github.com/user-attachments/assets/f943a1d7-3f13-4179-a412-2e652196b717" />
<img width="1482" height="976" alt="image" src="https://github.com/user-attachments/assets/6b56d5c6-e0f7-46db-855b-6190a88775e7" />

> 一款基于 **Scapy + Npcap + Tkinter** 的**全中文、单文件免安装、支持 Win7 32 位到 Win11** 实时网络抓包与协议分析工具。

<p align="left">
  <img alt="Version" src="https://img.shields.io/badge/version-2.0-blue">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%207%20%7C%2010%20%7C%2011-lightgrey?logo=windows">
  <img alt="Arch" src="https://img.shields.io/badge/arch-x64%20%26%20x86%20(32--bit)-orange">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.8%20~%203.12+-3776AB?logo=python&logoColor=white">
  <img alt="GUI" src="https://img.shields.io/badge/GUI-Tkinter%20中文界面-2dd4bf">
</p>

DragonEye 将**实时抓包、精确到具体程序的进程溯源、IP 地理位置归属、深度协议解析、会话流追踪与实时流量统计**集成在一个干净直观的中文桌面窗口中。无需配置环境、下载单文件 EXE 双击即可运行（自动请求管理员权限）。

---

## ✨ 核心特性

### 📡 实时抓包与进程溯源
- **毫秒级停止**：基于 Scapy `AsyncSniffer` 与独立控制管道，即使网络完全无流量也能瞬间停止抓包。
- **精确进程归属**：通过精确连接四元组（协议 + 源 IP:端口 + 目的 IP:端口）优先匹配系统连接表，准确识别 `chrome.exe`、微信、游戏等具体进程，**避免传统按端口匹配导致的误判**（例如本机访问外部 443 端口不会错配给本地监听 443 的进程）。

### 🌍 IP 地理位置归属（离线秒查）
- **国内精确到省市和运营商**：如 `中国·浙江杭州`、`中国·广东广州`，详情中显示运营商/机构（电信、移动、联通、阿里等）。
- **境外中文国家名**：如 `美国·加州`、`澳大利亚·昆士兰`、`新加坡`，自动将国家代码映射为简体中文。
- **内网与特殊地址本地识别**：自动标记 `局域网`、`本机回环`、`运营商内网`、`链路本地`、`组播地址`、`广播地址` 等。
- **隐私友好、极速无锁**：
  - 内置开源 [ip2region](https://github.com/lionsoul2014/ip2region) 离线库检索器（纯内存模式），单次查询约 **7 微秒**，IPv4 与内网流量**完全离线查询，不向外发送任何 IP**。
  - 公网 IPv6 等离线库未覆盖的少量地址，支持**可选的后台批量在线补查**（严格限速、结果本地持久化缓存，可随时在“工具”菜单关闭）。

### 🔍 深度协议解析与载荷预览
- 支持识别：`Ethernet`、`IPv4`、`IPv6`、`ARP`、`ICMP`、`TCP`、`UDP` 等底层协议，以及上层应用协议 **`HTTP`、`DNS`、`TLS / HTTPS`、`QUIC`、`DHCP`、`SSH`、`FTP`**。
- **TLS SNI 域名提取**：即便 HTTPS 内容已加密，也能从握手阶段解析出客户端访问的**目标域名（SNI）**。
- **三视图详情面板**：中文分层字段详解（含 TTL、TCP 标志位、窗口大小、DNS 记录、HTTP 头等中文解释）、完整十六进制 Hex + ASCII 对照、载荷明文/密文预览。

### 💬 会话流追踪（Follow Stream）
- 一键还原一次 TCP / UDP 会话的**双向通信内容**，按方向用蓝色（发起方）与橙色（对端）区分显示。
- 支持切换显示/隐藏握手控制包、一键复制流内容、保存为文本文件。

### 📊 实时统计仪表盘
- 顶部指标卡片：总包数、实时包速率（pps）、吞吐量、累计流量、活跃会话/进程数。
- 最近 **120 秒实时包速率趋势折线图**、**协议分布占比条**。
- **进程流量排行**、**会话流量排行**、**源 IP 排行**三大实时榜单。

### 🏷️ IP 归属地与网络过滤
- **BPF 抓包过滤**：内置常用规则下拉预设（仅 TCP/UDP、仅 DNS、仅 HTTP/HTTPS、排除 ARP 等），启动前**同步预校验语法**，写错立即中文弹窗提示。
- **显示过滤语法**：支持关键字模糊搜索与组合条件过滤，多个条件空格分隔为“与”关系，`!` 表示排除：

  | 语法示例 | 说明 |
  | --- | --- |
  | `tcp` / `udp` / `dns` / `http` / `tls` / `arp` | 按协议快速筛选 |
  | `src:192.168.1.0/24` / `dst:8.8.8.8` / `ip:1.1.1.1` | 按源/目的/任意 IP 筛选（支持 CIDR 网段） |
  | `port:443` / `port:8000-9000` | 按端口或端口范围筛选（支持 `sport:` / `dport:`） |
  | `proc:chrome` | 按进程名称筛选（不区分大小写） |
  | `geo:美国` / `srcgeo:中国` / `dstgeo:局域网` | **按 IP 归属地筛选**（也支持直接输入 `美国` 关键字搜索） |
  | `len>1000` / `!dns` | 按长度筛选 / 排除某类流量 |

### ⚡ 高性能架构与数据防丢
- **三线分离架构**：抓包线程只负责收包与写盘、独立解析线程批量解析、UI 主线程批量渲染表格，互不阻塞。
- **低内存占用**：内存中仅保存原始帧字节，点击查看详情或导出时才还原协议对象。
- **内存环形缓冲**：内存保留上限可在 `1万 ~ 50万` 条之间随时调整，超出后自动淘汰最旧记录，保证长时间抓包不撑爆内存。
- **完整落盘防丢（默认开启）**：抓包时同步写入系统临时目录的完整 `.pcap` 文件——即使内存中超上限淘汰了旧记录，**导出的完整文件仍包含全部历史数据包**，可直接用 Wireshark 打开。
- **界面暂停刷新**：空格键冻结表格滚动（后台抓包与统计不中断），恢复后自动同步，方便静心查看某段流量。

### 💾 离线分析与多格式导出
- **离线 PCAP 导入**：随时导入本地 `.pcap` / `.pcapng` 文件回放分析，支持清空导入或追加导入。
- **多种导出格式**：
  - **PCAP**：支持导出当前过滤结果或仅选中的包，可直接用 Wireshark 打开。
  - **CSV**：中文表头，`UTF-8 BOM` 编码，Excel 双击直接打开不乱码。
  - **SQLite**：批量事务写入，含原始报文十六进制字段，方便二次开发分析。
  - **HTML 中文分析报告**：内嵌精美网页样式与图表，包含协议分布、进程 TOP20、会话 TOP20、源/目的归属地排行等，双击即可用浏览器查看。
- **标记与右键操作**：支持红/黄/绿三色标记重点数据包、右键一键过滤/排除主机或进程、双击弹出独立详情窗口对照查看。

### 🎨 界面体验
- 全中文界面，内置**深色 / 浅色双主题**一键切换，支持 Windows 高 DPI 清晰缩放。
- 列排序、列显示/隐藏自定义、可拖拽上下分栏比例、非管理员启动时提供**“一键以管理员身份重启”**。

---

## 📸 界面预览

<!-- 提示：发布前请将软件界面截图保存到仓库 docs/screenshots/ 目录下，并删除下面两行图片标签外的 HTML 注释符号 -->
<!--
![主界面 - 深色主题](docs/screenshots/main-dark.png)
![统计分析仪表盘](docs/screenshots/dashboard.png)
-->

---

## 🚀 快速开始（推荐使用预编译 EXE）

前往本仓库的 **Releases** 页面下载与你系统对应的版本：

| 文件名 | 适用系统 | 说明 |
| --- | --- | --- |
| **`DragonEye-Sniffer-Win64.exe`** | Windows 10 / 11（64 位） | 基于 Python 3.12 编译，体积约 19.7 MB |
| **`DragonEye-Sniffer-Win7-32.exe`** | **Windows 7（32 位）**（也兼容 64 位系统） | 基于 Python 3.8.10 (32-bit) 编译，体积约 16.4 MB |

**两个 EXE 均具备以下特性：**
- ✅ **单文件、免安装 Python**：自带 Python 运行环境与依赖库，拷到 U 盘或任意电脑双击即用。
- ✅ **内嵌离线 IP 归属地库**：无需额外携带 `.xdb` 文件，归属地功能开箱即用。
- ✅ **双击自动请求管理员权限**：内置 UAC 提权清单，自动弹出权限确认框，无黑色命令行窗口。

### 抓包前准备（重要）
1. **安装抓包驱动 Npcap**（实时抓包必需）：
   - Windows 10 / 11：前往 [Npcap 官网](https://npcap.com/#download) 下载最新版安装，建议勾选 **“Install Npcap in WinPcap API-compatible Mode”**（WinPcap 兼容模式）。
   - Windows 7：请安装**支持 Win7 的 Npcap 版本**（例如 `1.7x` 系列如 Npcap 1.79，并勾选 WinPcap 兼容模式），或安装经典的 WinPcap 4.1.3（最新版 Npcap 可能已不再支持 Win7）。
   - *提示：如果只是“打开离线 PCAP”查看已保存的抓包文件，不安装驱动也可以使用离线分析功能。*
2. **以管理员权限运行**：直接双击 EXE 并在弹出的 UAC 窗口点击“是”即可。

---

## 🐍 从源码运行

### 环境要求
- Windows 10 / 11：Python 3.12（推荐）或 Python 3.8 ~ 3.14（64 位/32 位均可）
- Windows 7：需使用 **Python 3.8.x（32 位）**（Python 3.9 及以上官方不再支持 Windows 7）

### 安装依赖
```bash
pip install scapy psutil
```
> 💡 **小贴士**：如果你设置了 `PIP_TARGET` 环境变量导致 `pip install` 后程序仍提示找不到模块，请临时清除该变量再安装（如 Git Bash 中执行 `env -u PIP_TARGET python -m pip install scapy psutil`），确保包装入解释器的 `site-packages`。

### 准备离线 IP 库（可选但推荐）
将 `ip2region_v4.xdb` 放到 `DragonEye-Sniffer.py` **同一目录**下。
- 如果该文件不存在，也可以先启动程序，点击菜单栏 **“工具 → 下载 / 更新 IP 归属地离线数据库…”** 一键自动下载并加载。

### 启动程序
```bash
# 建议在管理员权限的终端中运行
python DragonEye-Sniffer.py
```

### 命令行打开离线抓包文件
支持启动时直接导入指定 PCAP 文件（也可以把 `.pcap` 文件的“打开方式”设置为 EXE 或 Python 脚本）：
```bash
# EXE 版本
DragonEye-Sniffer-Win64.exe --offline D:\captures\demo.pcap

# 或直接传入文件路径
DragonEye-Sniffer-Win64.exe D:\captures\demo.pcap
```

---

## ⌨️ 快捷键与操作技巧

| 快捷键 / 操作 | 功能说明 |
| --- | --- |
| `F5` | 开始抓包 / 停止抓包（切换） |
| `Shift + F5` | 停止抓包 |
| `Space`（空格） | 暂停界面刷新 / 恢复界面刷新（焦点在输入框时不触发） |
| `Ctrl + F` | 聚焦“显示过滤”输入框 |
| `Ctrl + L` | 清空当前数据包列表 |
| `Ctrl + O` | 导入离线 PCAP 文件 |
| `Ctrl + S` | 导出当前过滤结果为 PCAP |
| 鼠标左键双击数据包 | 在独立窗口中打开完整详情（支持多窗口对照查看） |
| 鼠标右键点击数据包 | 打开操作菜单：过滤/排除 IP、按进程过滤、追踪会话流、颜色标记、复制、导出 |

---

## 🛠️ 自行打包构建 EXE（开发者指南）

本项目使用 [PyInstaller](https://pyinstaller.org/) 打包为单文件 EXE。若需自行编译，推荐以下经过验证的版本组合：

### 1. Windows 10 / 11（64 位）版本
使用 Python 3.12 (64-bit) 环境：
```bash
pip install pyinstaller==6.22.3 scapy==2.8.0 psutil==7.2.2

pyinstaller --noconfirm --clean --onefile --windowed --uac-admin ^
  --name "DragonEye-Sniffer-Win64" ^
  --add-data "ip2region_v4.xdb;." ^
  --collect-submodules scapy.layers --collect-data scapy ^
  --exclude-module cryptography --exclude-module OpenSSL ^
  --exclude-module matplotlib --exclude-module PIL --exclude-module numpy ^
  DragonEye-Sniffer.py
```

### 2. Windows 7（32 位）专用版本
**必须使用 32 位 Python 3.8** 以及兼容 Win7 的旧版 PyInstaller：
```bash
# 使用 32 位 Python 3.8 的 pip 安装
pip install pyinstaller==5.13.2 scapy==2.6.1 psutil==5.9.8

pyinstaller --noconfirm --clean --onefile --windowed --uac-admin ^
  --name "DragonEye-Sniffer-Win7-32" ^
  --add-data "ip2region_v4.xdb;." ^
  --collect-submodules scapy.layers --collect-data scapy ^
  --exclude-module cryptography --exclude-module OpenSSL ^
  --exclude-module matplotlib --exclude-module PIL --exclude-module numpy ^
  DragonEye-Sniffer.py
```
> ⚠️ **打包说明**：
> - `--add-data` 在 Windows 下使用**分号 `;`** 分隔源路径与目标路径（Linux/macOS 为冒号 `:`）。
> - 排除 `cryptography` / `OpenSSL` 是为了避免捆绑不兼容 Win7 的新版 OpenSSL DLL，Scapy 会自动回退到内置纯 Python 实现，不影响本软件任何功能（软件的 TLS 识别与 SNI 提取为内置独立实现）。
> - 如果不需要自定义图标，可以去掉 `--icon` 参数，或自行添加 `--icon your_icon.ico`。
> - 编译产物位于 `dist/` 目录下。内嵌的 `.xdb` 在运行时会优先使用 EXE 同目录的外部同名文件，因此后续更新离线库无需重新编译。

---

## ❓ 常见问题（FAQ）

**Q1：为什么点击“开始抓包”提示权限不足或抓不到包？**
A：请确保以**管理员身份**运行，并且已正确安装 **Npcap** 驱动。程序右上角在非管理员运行时会显示橙色的“以管理员身份重启”按钮。

**Q2：为什么网卡列表里只有一个“本地回环 (Loopback)”？**
A：只有具备有效非 `169.254.x.x` IPv4 地址的活动网卡会被列出。请检查物理网卡或 Wi-Fi 是否已连接网络，或点击“刷新网卡”。

**Q3：为什么 HTTPS 的内容显示为乱码？**
A：这是正常现象。HTTPS 使用 TLS 加密保护数据内容，除了通信双方任何人都无法直接看到明文。本工具可以解析出握手阶段的**目标域名（SNI）**、证书交换与包大小时间特征，密文部分会明确标注“TLS 加密应用数据”。

**Q4：IP 归属地查询会不会泄露我的网络访问记录？**
A：不会泄露日常 IPv4 流量。内网 IP 由本地规则识别，公网 IPv4 由本地离线库查询（**零网络请求**）。只有少量公网 IPv6 等离线库未覆盖的地址在开启“在线补查”时才会通过批量接口查询，且结果缓存在本地 `geoip_cache.json`。如需 100% 物理断网，可在 **“工具”菜单取消勾选“在线补查…”**。

**Q5：长时间抓包会不会把电脑内存占满？**
A：默认内存最多保留 10 万条记录（可自行调整），超出的旧记录会自动淘汰；同时默认开启“完整落盘防丢”，所有数据包都会实时完整写入磁盘的临时 `.pcap` 文件中，停止后导出不会丢失早期数据。

---

## 📄 开源协议与鸣谢

- **本项目代码**：采用 **[GPL-2.0](https://www.gnu.org/licenses/gpl-2.0.html)** 开源协议发布。
  > **为什么使用 GPL-2.0？** 因为本项目链接并打包了采用 GPL-2.0 许可证的网络数据包处理库 **Scapy**。通过 PyInstaller 分发包含 Scapy 的二进制可执行文件时，遵循 GPL-2.0 并提供对应源代码属于许可要求（在 GitHub 公开源码即满足此要求）。
- **内置组件与依赖鸣谢**：
  - [**Scapy**](https://scapy.net/)（GPL-2.0）：强大的 Python 数据包构造与嗅探库。
  - [**psutil**](https://github.com/giampaolo/psutil)（BSD-3-Clause）：跨平台进程与连接信息获取库。
  - [**ip2region**](https://github.com/lionsoul2014/ip2region)（Apache-2.0）：离线 IP 地理位置数据库及检索算法（本程序内置了其 xdb 检索逻辑并保留了相应版权声明）。
  - [**Npcap**](https://npcap.com/)：Windows 网络数据包捕获驱动。
  - [**ip-api.com**](https://ip-api.com/)：可选的公网 IP 归属地在线补充查询服务（非商业免费，已做严格限速）。

> ⚠️ **发布与分发合规提醒**：Npcap 有自己的[再分发许可条款](https://npcap.com/license)，未经许可直接打包再分发 Npcap 安装程序可能违反其条款。建议在 Release 或文档中引导用户前往 Npcap 官网自行下载安装驱动，而不要在仓库或 Release 附件中直接附带 Npcap 安装包。

## 使用 https://github.com/xuanyuanzhifeng/easytshark 项目进行的二次修改，在此表示感谢。
