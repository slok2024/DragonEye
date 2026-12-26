#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DragonEye 龙睛 · 网络抓包分析器 v2.0
=====================================
基于 Scapy + Npcap + Tkinter 的中文网络流量捕获与分析工具。

功能特性：
  * 全中文图形界面（深色 / 浅色主题一键切换），支持高 DPI 清晰显示
  * 实时抓包与进程溯源（精确四元组匹配，避免端口误判）
  * 深度协议解析：Ethernet / IPv4 / IPv6 / ARP / ICMP / TCP / UDP /
    DNS / HTTP / TLS(SNI) / QUIC / DHCP / SSH 等常见应用协议识别
  * 高性能架构：独立抓包、解析、界面三线分离；原始字节存储；批量渲染；内存环形缓冲
  * 统计分析仪表盘：实时速率曲线、协议分布、进程 / 会话 / IP 流量排行
  * 会话流追踪（Follow Stream）：还原一次 TCP/UDP 会话的双向通信内容
  * 灵活的显示过滤器（支持语法过滤与关键字混合）、BPF 抓包过滤预设与中文帮助
  * 自动落盘完整 PCAP（防止内存淘汰丢历史数据）、离线导入 PCAP 回放分析
  * 导出 PCAP / CSV / SQLite / HTML 中文分析报告
  * 右键标记、一键过滤主机或进程、自定义右键菜单、丰富快捷键

运行环境（Windows）：
  1. 安装 Npcap（https://npcap.com/#download，建议勾选 WinPcap 兼容模式）
  2. pip install scapy psutil
  3. 建议以管理员身份运行（程序内也提供“一键以管理员身份重启”）
"""

import os
import sys
import csv
import html
import time
import shlex
import queue
import ctypes
import shutil
import socket
import sqlite3
import struct
import tempfile
import threading
import traceback
import ipaddress
import subprocess
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime
from collections import Counter, deque

# ---------------------------------------------------------------------------
# 依赖检查（中文提示）
# ---------------------------------------------------------------------------
try:
    from scapy.all import (
        sniff, AsyncSniffer, wrpcap, PcapReader, RawPcapReader, PcapWriter,
        get_if_list, conf, Ether, IP, IPv6, TCP, UDP, ICMP, ARP, Raw,
    )
    from scapy.packet import NoPayload, Padding
    from scapy.layers.dns import DNS, DNSQR
except ImportError:
    print("错误：未安装 scapy 库，请先执行: py -m pip install scapy")
    print("注意：若设置了 PIP_TARGET 环境变量，请确认包装到了当前解释器的 site-packages。")
    sys.exit(1)

try:
    import psutil
except ImportError:
    print("错误：未安装 psutil 库，请先执行: py -m pip install psutil")
    sys.exit(1)


APP_NAME = "DragonEye 龙睛 · 网络抓包分析器"
APP_VERSION = "2.0"
APP_SUBTITLE = "实时抓包 · 进程溯源 · 深度协议解析 · 会话追踪 · 统计分析"

# 默认内存中最多保留的数据包数量（防止长时间抓包耗尽内存）
DEFAULT_MAX_PACKETS = 100000
# 表格中最多同时显示的行数（超过后仅更新计数，保证界面流畅）
MAX_TREE_ROWS = 12000
# 单次界面刷新最多插入的行数
MAX_INSERT_PER_TICK = 1500

# ---------------------------------------------------------------------------
# 主题配色
# ---------------------------------------------------------------------------
THEMES = {
    "dark": {
        "name": "深色",
        "bg": "#0f1420",
        "panel": "#171e2e",
        "panel2": "#1f293d",
        "header_bg": "#121a2a",
        "accent": "#2dd4bf",
        "accent_hover": "#14b8a6",
        "accent2": "#38bdf8",
        "btn_bg": "#25324a",
        "btn_fg": "#e5e7eb",
        "text": "#e5e7eb",
        "muted": "#94a3b8",
        "border": "#2c3a56",
        "select_bg": "#0e7490",
        "select_fg": "#ffffff",
        "entry_bg": "#111827",
        "ok": "#34d399",
        "warn": "#fbbf24",
        "danger": "#f87171",
        "mark_red": "#5b1f2b",
        "mark_yellow": "#544517",
        "mark_green": "#1d4d36",
        "proto": {
            "TCP": "#38bdf8",
            "HTTP": "#34d399",
            "TLS": "#c084fc",
            "QUIC": "#c084fc",
            "UDP": "#fbbf24",
            "DNS": "#f472b6",
            "ICMP": "#fb7185",
            "ARP": "#94a3b8",
            "DHCP": "#fb923c",
            "SSH": "#4ade80",
            "FTP": "#4ade80",
            "DTLS": "#c084fc",
            "OTHER": "#cbd5e1",
        },
        "flow_a": "#38bdf8",
        "flow_b": "#fb923c",
    },
    "light": {
        "name": "浅色",
        "bg": "#eef2f8",
        "panel": "#ffffff",
        "panel2": "#f1f5fb",
        "header_bg": "#e5ebf5",
        "accent": "#0d9488",
        "accent_hover": "#0f766e",
        "accent2": "#0284c7",
        "btn_bg": "#e2e8f0",
        "btn_fg": "#1e293b",
        "text": "#1e293b",
        "muted": "#64748b",
        "border": "#cbd5e1",
        "select_bg": "#0d9488",
        "select_fg": "#ffffff",
        "entry_bg": "#ffffff",
        "ok": "#059669",
        "warn": "#b45309",
        "danger": "#dc2626",
        "mark_red": "#fee2e2",
        "mark_yellow": "#fef3c7",
        "mark_green": "#dcfce7",
        "proto": {
            "TCP": "#0284c7",
            "HTTP": "#059669",
            "TLS": "#7c3aed",
            "QUIC": "#7c3aed",
            "UDP": "#b45309",
            "DNS": "#db2777",
            "ICMP": "#e11d48",
            "ARP": "#64748b",
            "DHCP": "#ea580c",
            "SSH": "#15803d",
            "FTP": "#15803d",
            "DTLS": "#7c3aed",
            "OTHER": "#334155",
        },
        "flow_a": "#0284c7",
        "flow_b": "#ea580c",
    },
}

# ---------------------------------------------------------------------------
# 常见端口与协议说明（中文）
# ---------------------------------------------------------------------------
PORT_SERVICES = {
    20: "FTP 数据", 21: "FTP 控制", 22: "SSH 远程登录", 23: "Telnet 远程终端",
    25: "SMTP 邮件发送", 53: "DNS 域名解析", 67: "DHCP 服务端", 68: "DHCP 客户端",
    69: "TFTP 简单文件传输", 80: "HTTP 网页服务", 110: "POP3 邮件接收",
    119: "NNTP 新闻组", 123: "NTP 时间同步", 135: "RPC 远程过程调用",
    137: "NetBIOS 名称服务", 138: "NetBIOS 数据报", 139: "NetBIOS 会话",
    143: "IMAP 邮件访问", 161: "SNMP 网络管理", 162: "SNMP Trap",
    389: "LDAP 目录服务", 443: "HTTPS 加密网页", 445: "SMB 文件共享",
    465: "SMTPS 加密邮件", 514: "Syslog 系统日志", 587: "SMTP 邮件提交",
    631: "IPP 网络打印", 993: "IMAPS 加密邮件", 995: "POP3S 加密邮件",
    1433: "SQL Server 数据库", 3306: "MySQL 数据库", 3389: "RDP 远程桌面",
    5353: "mDNS 组播域名", 5432: "PostgreSQL 数据库", 5900: "VNC 远程桌面",
    6379: "Redis 缓存", 8000: "HTTP 备用端口", 8080: "HTTP 代理/备用",
    8443: "HTTPS 备用端口", 8888: "HTTP 备用端口", 27015: "游戏服务端口",
}

# BPF 常用抓包规则预设（显示名, 表达式）
BPF_PRESETS = [
    ("常用规则预设…", ""),
    ("全部流量（不设过滤）", ""),
    ("仅 TCP 流量", "tcp"),
    ("仅 UDP 流量", "udp"),
    ("仅 DNS 域名解析", "port 53"),
    ("仅 HTTP 明文网页", "tcp port 80"),
    ("仅 HTTPS 加密网页", "tcp port 443"),
    ("HTTP + HTTPS 网页", "tcp port 80 or tcp port 443"),
    ("仅 Ping / ICMP", "icmp"),
    ("仅 ARP 地址解析", "arp"),
    ("排除 ARP 广播噪音", "not arp"),
    ("排除本地回环流量", "not host 127.0.0.1"),
    ("仅指定主机(改IP)", "host 192.168.1.1"),
    ("仅指定端口(改端口)", "port 3389"),
    ("大于 1000 字节的大包", "greater 1000"),
]

DNS_TYPE_NAMES = {
    1: "A(IPv4地址)", 2: "NS(域名服务器)", 5: "CNAME(别名)", 6: "SOA(授权起始)",
    12: "PTR(反向解析)", 15: "MX(邮件交换)", 16: "TXT(文本)", 28: "AAAA(IPv6地址)",
    33: "SRV(服务定位)", 41: "OPT(扩展)", 65: "HTTPS", 255: "ANY(任意)",
}


# ---------------------------------------------------------------------------
# 基础工具函数
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    """判断当前进程是否具有 Windows 管理员权限。"""
    try:
        if os.name == "nt":
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.geteuid() == 0
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """通过 ShellExecute runas 以管理员权限重新启动本程序。返回是否成功发起。"""
    try:
        if getattr(sys, "frozen", False):
            # 打包为 exe 时直接用 exe 路径重新拉起，保留命令行参数
            exe_path = os.path.abspath(sys.executable)
            params = " ".join(f'"{a}"' for a in sys.argv[1:])
        else:
            script = os.path.abspath(__file__)
            exe_path = sys.executable
            params = f'"{script}" ' + " ".join(f'"{a}"' for a in sys.argv[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe_path, params.strip() or None, None, 1)
        return rc > 32
    except Exception:
        return False


def fmt_bytes(n: float) -> str:
    """人性化字节单位格式化。"""
    try:
        n = float(n)
    except Exception:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


def fmt_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def port_service(port: int) -> str:
    return PORT_SERVICES.get(int(port or 0), "")


def fmt_port(port: int, with_service: bool = False) -> str:
    if not port:
        return "-"
    svc = port_service(port)
    return f"{port} ({svc})" if (with_service and svc) else str(port)


def hex_dump(data: bytes, width: int = 16) -> str:
    """标准十六进制 + ASCII 转储（左侧偏移、中间 Hex、右侧字符）。"""
    if not data:
        return "（无字节内容）"
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        if len(chunk) > 8:
            hex_part = hex_part[:23] + "  " + hex_part[24:]
        hex_part = hex_part.ljust(width * 3 + 1)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines)


def printable_preview(data: bytes, limit: int = 120) -> str:
    """提取字节流中的可读文本预览；不可打印字节替换为 '.'。"""
    chunk = data[:limit]
    out = []
    for b in chunk:
        if b in (9, 10, 13):
            out.append(" ")
        elif 32 <= b < 127:
            out.append(chr(b))
        elif b >= 128:
            out.append(".")
        else:
            out.append(".")
    return "".join(out)


def flow_key(proto: str, src: str, sport: int, dst: str, dport: int):
    """双向归一化五元组键，使同一会话的往返包归入同一流。"""
    a = (src, int(sport or 0))
    b = (dst, int(dport or 0))
    lo, hi = (a, b) if a <= b else (b, a)
    return (proto, lo, hi)


def get_app_dir() -> str:
    """
    返回程序的外部主目录（用于存放/查找外部离线库与缓存）：
      - 普通 .py 脚本运行时：脚本所在目录
      - PyInstaller 打包为 exe 运行时：exe 所在目录（而不是临时解压目录）
    """
    if getattr(sys, "frozen", False):
        try:
            return os.path.dirname(os.path.abspath(sys.executable))
        except Exception:
            pass
    return os.path.dirname(os.path.abspath(__file__))


def get_internal_bundle_dir() -> str:
    """返回内嵌资源目录（PyInstaller 的 sys._MEIPASS）；非打包模式返回脚本目录。"""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))


def get_fallback_data_dir() -> str:
    """返回当前用户本地应用数据目录（当程序所在目录只读时用于写入缓存/下载库）。"""
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "DragonEye")


def get_local_ips():
    """收集本机全部 IP 地址（含回环与通配地址）。"""
    ips = {"0.0.0.0", "::", "127.0.0.1", "::1"}
    try:
        for _, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                    ips.add(a.address.split("%")[0])
    except Exception:
        pass
    return ips


def get_interface_choices():
    """
    返回 [(显示标签, scapy网卡对象或名称, 友好名称), ...]
    优先列出有真实 IPv4 地址的活动网卡，并在标签中带上中文友好名称。
    """
    choices = []
    seen = set()
    # psutil 友好名称兜底表（IP -> 友好名称）
    ps_friendly = {}
    try:
        for pname, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and a.address:
                    ps_friendly[a.address] = pname
    except Exception:
        pass

    if sys.platform.startswith("win"):
        try:
            from scapy.arch.windows import get_windows_if_list
            for info in get_windows_if_list():
                ips = info.get("ips") or []
                ipv4 = next(
                    (ip for ip in ips if "." in str(ip) and not str(ip).startswith("169.254")),
                    None,
                )
                if not ipv4:
                    continue
                raw_name = info.get("name") or info.get("description") or "网卡"
                desc = info.get("description") or ""
                guid = info.get("guid") or ""

                nice_name = raw_name
                if raw_name.startswith("\\Device\\") or raw_name.startswith("{"):
                    nice_name = ps_friendly.get(ipv4, raw_name)
                if "loopback" in nice_name.lower() or ipv4 == "127.0.0.1":
                    nice_name = "本地回环 (Loopback)"

                # 解析 scapy 可用的抓包设备标识（返回 \\Device\\NPF_{GUID} 字符串或对象）
                iface_obj = f"\\Device\\NPF_{guid}" if guid else raw_name
                try:
                    dev = conf.ifaces.dev_from_name(raw_name)
                    iface_obj = getattr(dev, "name", dev) or iface_obj
                except Exception:
                    pass

                short_desc = desc if len(desc) <= 20 else desc[:18] + "…"
                if ipv4 == "127.0.0.1":
                    label = f"{nice_name} ({ipv4}) — 抓本机程序间通信"
                else:
                    label = f"{nice_name} ({ipv4}) — {short_desc}" if short_desc else f"{nice_name} ({ipv4})"

                key = guid or str(iface_obj)
                if key in seen:
                    continue
                seen.add(key)
                choices.append((label, iface_obj, nice_name))
        except Exception:
            pass

    if not choices:
        for name in get_if_list():
            if name not in seen:
                seen.add(name)
                choices.append((name, name, name))
    return choices


# ---------------------------------------------------------------------------
# 应用层快速解析辅助
# ---------------------------------------------------------------------------
def tcp_flags_cn(flags_str: str) -> str:
    mapping = {
        "S": "SYN(发起连接)",
        "A": "ACK(确认)",
        "F": "FIN(关闭连接)",
        "R": "RST(重置连接)",
        "P": "PSH(立即推送)",
        "U": "URG(紧急指针)",
        "E": "ECE",
        "C": "CWR",
        "N": "NS",
    }
    parts = [mapping[c] for c in "SFAPRU E C".replace(" ", "") if c in flags_str and c in mapping]
    return "、".join(parts) if parts else "无标志"


def tcp_flags_short(flags_str: str) -> str:
    names = {
        "S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR",
    }
    out = []
    for c in "SFRAUP":
        if c in flags_str and c in names:
            out.append(names[c])
    for c in "UEC":
        if c in flags_str and c in names:
            out.append(names[c])
    return ",".join(out) if out else "数据"


def icmp_desc(t: int, code: int) -> str:
    table = {
        0: "Ping 回显应答",
        3: f"目的不可达 (代码 {code})",
        4: "源站抑制/需要分片",
        8: "Ping 回显请求",
        9: "路由器通告",
        10: "路由器 solicitation 请求",
        11: f"数据包超时/TTL耗尽 (代码 {code})",
        12: "参数错误",
        13: "时间戳请求",
        14: "时间戳应答",
    }
    return table.get(t, f"ICMP 类型 {t} / 代码 {code}")


def parse_tls_clienthello_sni(payload: bytes):
    """
    纯 Python 解析 TLS ClientHello 扩展中的 SNI（服务器名称指示）。
    返回域名 str，若无法解析则返回 None。
    """
    try:
        if len(payload) < 9 or payload[0] != 0x16 or payload[1] != 0x03:
            return None
        rec_len = int.from_bytes(payload[3:5], "big")
        hs = payload[5:5 + rec_len]
        if len(hs) < 42 or hs[0] != 0x01:
            return None
        hs_len = int.from_bytes(hs[1:4], "big")
        body = hs[4:4 + hs_len]
        if len(body) < 34:
            return None
        idx = 34  # 跳过版本(2) + 随机数(32)
        sid_len = body[idx]
        idx += 1 + sid_len
        if idx + 2 > len(body):
            return None
        cs_len = int.from_bytes(body[idx:idx + 2], "big")
        idx += 2 + cs_len
        if idx + 1 > len(body):
            return None
        cm_len = body[idx]
        idx += 1 + cm_len
        if idx + 2 > len(body):
            return None
        ext_len = int.from_bytes(body[idx:idx + 2], "big")
        idx += 2
        end = min(len(body), idx + ext_len)
        while idx + 4 <= end:
            etype = int.from_bytes(body[idx:idx + 2], "big")
            elen = int.from_bytes(body[idx + 2:idx + 4], "big")
            idx += 4
            edata = body[idx:idx + elen]
            if len(edata) < elen:
                return None
            if etype == 0 and elen >= 5:
                name_type = edata[2]
                nlen = int.from_bytes(edata[3:5], "big")
                host = edata[5:5 + nlen]
                if name_type == 0 and len(host) == nlen:
                    return host.decode("utf-8", errors="replace")
            idx += elen
    except Exception:
        return None
    return None


def parse_tls_summary(payload: bytes, sport: int, dport: int):
    """识别 TLS 记录类型并生成中文摘要。"""
    if len(payload) >= 3 and payload[0] == 0x16 and payload[1] == 0x03:
        rec_type = payload[5] if len(payload) > 5 else -1
        if rec_type == 0x01:
            sni = parse_tls_clienthello_sni(payload)
            if sni:
                return "TLS", f"TLS ClientHello 握手请求（目标域名 SNI: {sni}）", sni
            return "TLS", "TLS ClientHello 握手请求", None
        if rec_type == 0x02:
            return "TLS", "TLS ServerHello 握手响应", None
        if rec_type == 0x0B:
            return "TLS", "TLS Certificate 证书交换", None
        return "TLS", "TLS 握手协议数据", None
    if len(payload) >= 3 and payload[0] == 0x17 and payload[1] == 0x03:
        return "TLS", f"TLS 加密应用数据（{len(payload)} 字节）", None
    if len(payload) >= 3 and payload[0] == 0x15 and payload[1] == 0x03:
        return "TLS", "TLS 告警通知 (Alert)", None
    if len(payload) >= 3 and payload[0] == 0x14 and payload[1] == 0x03:
        return "TLS", "TLS 密码规格变更 (ChangeCipherSpec)", None
    if sport in (443, 8443, 853) or dport in (443, 8443, 853):
        return "TLS", f"TLS/HTTPS 流量（{len(payload)} 字节）", None
    return None, None, None


HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")


def parse_http_summary(payload: bytes):
    """识别 HTTP 请求/响应并提取关键头部。返回 (摘要, 头部字典, 首行) 或 None。"""
    if not payload:
        return None
    head = payload[:1024]
    is_req = head.startswith(HTTP_METHODS)
    is_resp = head.startswith(b"HTTP/1.") or head.startswith(b"HTTP/2")
    if not is_req and not is_resp:
        return None
    try:
        text = head.decode("iso-8859-1", errors="replace")
        lines = text.split("\r\n")
        first_line = lines[0].strip()
        headers = {}
        for ln in lines[1:]:
            if not ln:
                break
            if ":" in ln:
                k, v = ln.split(":", 1)
                kl = k.strip().lower()
                if kl in ("host", "user-agent", "content-type", "content-length", "referer", "connection", "server", "location", "authorization", "cookie"):
                    if kl not in headers:
                        val = v.strip()
                        if kl in ("cookie", "authorization") and len(val) > 24:
                            val = val[:24] + "…(已截断)"
                        headers[kl] = val
        if is_req:
            parts = first_line.split()
            method = parts[0] if parts else ""
            uri = parts[1] if len(parts) > 1 else ""
            host = headers.get("host", "")
            if method == "CONNECT":
                return f"HTTP CONNECT 隧道请求 {uri}", headers, first_line, "HTTP"
            target = f"{host}{uri}" if host and uri.startswith("/") else (host or uri)
            if len(target) > 75:
                target = target[:73] + "…"
            return f"HTTP {method} {target}", headers, first_line, "HTTP"
        else:
            parts = first_line.split(None, 2)
            code = parts[1] if len(parts) > 1 else ""
            reason = parts[2] if len(parts) > 2 else ""
            extra = ""
            if "content-length" in headers:
                extra = f"，长度 {headers['content-length']} 字节"
            return f"HTTP 响应 {code} {reason}{extra}".strip(), headers, first_line, "HTTP"
    except Exception:
        return None
    return None


def parse_dns_payload(payload: bytes, is_tcp: bool = False):
    """解析 DNS 报文，返回 (摘要, 详情文本列表)；失败返回 None。"""
    try:
        data = payload[2:] if is_tcp else payload
        if len(data) < 12:
            return None
        d = DNS(data)
        if d.qdcount > 50 or d.ancount > 200:
            return None
        qr = int(d.qr)
        qname = ""
        qtype_s = ""
        try:
            qr_pkt = d.getlayer(DNSQR)
            if qr_pkt is not None:
                qname = (qr_pkt.qname or b"").decode("utf-8", errors="replace").rstrip(".")
                qtype_s = DNS_TYPE_NAMES.get(int(qr_pkt.qtype), str(qr_pkt.qtype))
        except Exception:
            pass
        details = [f"事务 ID: {d.id}", f"报文类型: {'响应 (Response)' if qr else '查询 (Query)'}"]
        if qname:
            details.append(f"查询域名: {qname}")
            details.append(f"查询类型: {qtype_s}")
            details.append(f"问题数: {d.qdcount}  应答数: {d.ancount}")

        answers = []
        try:
            an = d.an
            for i in range(min(int(d.ancount), 6)):
                rr = an[i]
                t = int(rr.type)
                rdata = rr.rdata
                if isinstance(rdata, bytes):
                    if t in (1, 28):
                        rdata = rdata.decode() if False else socket.inet_ntop(
                            socket.AF_INET if t == 1 else socket.AF_INET6, rdata
                        )
                    else:
                        rdata = rdata.decode("utf-8", errors="replace")
                answers.append(f"{str(rdata).rstrip('.')}")
        except Exception:
            pass

        if qr == 0:
            summary = f"DNS 查询 {qtype_s or ''} {qname or '(未知域名)'}".strip()
        else:
            rcode = int(d.rcode)
            if rcode != 0:
                rcode_map = {1: "格式错误", 2: "服务器故障", 3: "域名不存在 NXDOMAIN", 5: "拒绝查询 REFUSED"}
                summary = f"DNS 响应失败：{rcode_map.get(rcode, f'错误码 {rcode}')}（{qname}）"
                details.append("响应状态: " + rcode_map.get(rcode, f"错误码 {rcode}"))
            elif answers:
                ans_text = ", ".join(answers[:4]) + (" 等" if len(answers) > 4 else "")
                summary = f"DNS 响应 {qname} → {ans_text}"
            else:
                summary = f"DNS 响应 {qname}（无直接 IP 应答记录，应答数 {d.ancount}）"
        return summary, details, answers
    except Exception:
        return None


# ---------------------------------------------------------------------------
# IP 地理位置归属地引擎（内置 ip2region 离线库 + IPv6 在线后台补查 + 本地缓存）
# xdb 读取核心算法参考自 ip2region 官方 Python 实现（https://github.com/lionsoul2014/ip2region）
# Copyright 2022 The Ip2Region Authors. Licensed under Apache License 2.0.
# ---------------------------------------------------------------------------
_XDB_HEADER_LEN = 256
_XDB_VECTOR_LEN = 524288  # 256 * 256 * 8


def _le32(b, o):
    return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)


def _le16(b, o):
    return b[o] | (b[o + 1] << 8)


class XdbSearcher:
    """
    内置的 ip2region xdb 离线检索器（纯内存模式）。
    一次性把整个 xdb 文件读入内存（约 10~11MB），查询时不做任何文件 IO、无需加锁，
    单次查询约 7 微秒，多线程并发完全安全。
    """

    def __init__(self, db_path: str):
        with open(db_path, "rb") as f:
            self.c_buff = f.read()
        if len(self.c_buff) < _XDB_HEADER_LEN + _XDB_VECTOR_LEN:
            raise ValueError("xdb 文件大小异常，可能未完整下载")
        b = self.c_buff
        self.struct_ver = _le16(b, 0)
        if self.struct_ver not in (2, 3):
            raise ValueError(f"不支持的 xdb 结构版本: {self.struct_ver}")
        ip_ver = 4 if self.struct_ver < 3 else _le16(b, 16)
        if ip_ver == 4:
            self.byte_num = 4
            self.index_size = 14
            self.idx_endian = "little"  # IPv4 索引中 IP 按小端序存储，需按 little 解码到统一整数空间
        elif ip_ver == 6:
            self.byte_num = 16
            self.index_size = 38
            self.idx_endian = "big"
        else:
            raise ValueError(f"未知 IP 版本标识: {ip_ver}")
        self.db_path = db_path

    def search(self, ip_str: str) -> str:
        packed = ipaddress.ip_address(ip_str).packed
        if len(packed) != self.byte_num:
            raise ValueError("IP 版本与数据库不匹配")
        b = self.c_buff
        bn = self.byte_num
        d_off = bn << 1
        isize = self.index_size
        # 1. 向量索引定位块
        i0, i1 = packed[0], packed[1]
        idx = _XDB_HEADER_LEN + i0 * 256 * 8 + i1 * 8
        s_ptr = _le32(b, idx)
        e_ptr = _le32(b, idx + 4)
        if s_ptr == 0 or e_ptr == 0:
            return ""
        # 2. 二分查找段索引（查询 packed 为网络大端字节；索引字节按 idx_endian 解码到同一整数空间）
        ip_int = int.from_bytes(packed, "big")
        low, high = 0, (e_ptr - s_ptr) // isize
        d_len, d_ptr = 0, 0
        while low <= high:
            mid = (low + high) >> 1
            ptr = s_ptr + mid * isize
            start_ip = int.from_bytes(b[ptr:ptr + bn], self.idx_endian)
            if ip_int < start_ip:
                high = mid - 1
            elif ip_int > int.from_bytes(b[ptr + bn:ptr + d_off], self.idx_endian):
                low = mid + 1
            else:
                d_len = _le16(b, ptr + d_off)
                d_ptr = _le32(b, ptr + d_off + 2)
                break
        if d_len == 0:
            return ""
        return b[d_ptr:d_ptr + d_len].decode("utf-8", errors="replace")


# ISO 3166-1 国家/地区代码 → 简体中文名称（保证境外 IP 也显示规范中文国家名）
COUNTRY_CODE_ZH = {
    "CN": "中国", "HK": "中国香港", "MO": "中国澳门", "TW": "中国台湾",
    "US": "美国", "JP": "日本", "KR": "韩国", "KP": "朝鲜", "SG": "新加坡", "MY": "马来西亚",
    "TH": "泰国", "VN": "越南", "PH": "菲律宾", "ID": "印度尼西亚", "IN": "印度", "PK": "巴基斯坦",
    "BD": "孟加拉国", "MM": "缅甸", "KH": "柬埔寨", "LA": "老挝", "BN": "文莱", "TL": "东帝汶",
    "NP": "尼泊尔", "LK": "斯里兰卡", "MV": "马尔代夫", "AF": "阿富汗", "BT": "不丹",
    "MN": "蒙古", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦", "TM": "土库曼斯坦", "TJ": "塔吉克斯坦", "KG": "吉尔吉斯斯坦",
    "GB": "英国", "DE": "德国", "FR": "法国", "IT": "意大利", "ES": "西班牙", "PT": "葡萄牙",
    "NL": "荷兰", "BE": "比利时", "LU": "卢森堡", "CH": "瑞士", "AT": "奥地利", "SE": "瑞典",
    "NO": "挪威", "DK": "丹麦", "FI": "芬兰", "IS": "冰岛", "IE": "爱尔兰", "PL": "波兰",
    "CZ": "捷克", "SK": "斯洛伐克", "HU": "匈牙利", "RO": "罗马尼亚", "BG": "保加利亚", "HR": "克罗地亚",
    "SI": "斯洛文尼亚", "RS": "塞尔维亚", "BA": "波黑", "ME": "黑山", "MK": "北马其顿", "AL": "阿尔巴尼亚",
    "GR": "希腊", "CY": "塞浦路斯", "MT": "马耳他", "EE": "爱沙尼亚", "LV": "拉脱维亚", "LT": "立陶宛",
    "BY": "白俄罗斯", "UA": "乌克兰", "MD": "摩尔多瓦", "RU": "俄罗斯", "GE": "格鲁吉亚", "AM": "亚美尼亚", "AZ": "阿塞拜疆",
    "TR": "土耳其", "IL": "以色列", "PS": "巴勒斯坦", "LB": "黎巴嫩", "SY": "叙利亚", "JO": "约旦",
    "IQ": "伊拉克", "IR": "伊朗", "KW": "科威特", "SA": "沙特阿拉伯", "YE": "也门", "OM": "阿曼",
    "AE": "阿联酋", "QA": "卡塔尔", "BH": "巴林",
    "CA": "加拿大", "MX": "墨西哥", "BR": "巴西", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "PE": "秘鲁", "VE": "委内瑞拉", "EC": "厄瓜多尔", "BO": "玻利维亚", "PY": "巴拉圭", "UY": "乌拉圭",
    "CU": "古巴", "JM": "牙买加", "HT": "海地", "DO": "多米尼加", "GT": "危地马拉", "HN": "洪都拉斯",
    "SV": "萨尔瓦多", "NI": "尼加拉瓜", "CR": "哥斯达黎加", "PA": "巴拿马", "TT": "特立尼达和多巴哥", "PR": "波多黎各",
    "AU": "澳大利亚", "NZ": "新西兰", "FJ": "斐济", "PG": "巴布亚新几内亚", "NC": "新喀里多尼亚",
    "ZA": "南非", "EG": "埃及", "LY": "利比亚", "TN": "突尼斯", "DZ": "阿尔及利亚", "MA": "摩洛哥",
    "NG": "尼日利亚", "GH": "加纳", "KE": "肯尼亚", "ET": "埃塞俄比亚", "TZ": "坦桑尼亚", "UG": "乌干达",
    "SD": "苏丹", "AO": "安哥拉", "MZ": "莫桑比克", "ZW": "津巴布韦", "CI": "科特迪瓦", "CM": "喀麦隆", "SN": "塞内加尔",
    "IS": "冰岛", "AD": "安道尔", "MC": "摩纳哥", "LI": "列支敦士登", "SM": "圣马力诺", "VA": "梵蒂冈",
    "GL": "格陵兰", "BM": "百慕大", "KY": "开曼群岛", "VG": "英属维尔京群岛", "IO": "英属印度洋领地",
    "SC": "塞舌尔", "MU": "毛里求斯", "MV": "马尔代夫", "GU": "关岛", "AS": "美属萨摩亚",
    "MP": "北马里亚纳群岛", "PW": "帕劳", "FM": "密克罗尼西亚", "MH": "马绍尔群岛", "VU": "瓦努阿图",
    "WS": "萨摩亚", "TO": "汤加", "PF": "法属波利尼西亚", "AW": "阿鲁巴", "CW": "库拉索", "SX": "荷属圣马丁",
    "AN": "荷属安的列斯", "BQ": "加勒比荷兰", "LC": "圣卢西亚", "GD": "格林纳达", "BB": "巴巴多斯",
    "AG": "安提瓜和巴布达", "DM": "多米尼克", "KN": "圣基茨和尼维斯", "VC": "圣文森特和格林纳丁斯",
    "BS": "巴哈马", "BZ": "伯利兹", "SR": "苏里南", "GY": "圭亚那", "GF": "法属圭亚那",
    "NA": "纳米比亚", "BW": "博茨瓦纳", "ZM": "赞比亚", "MW": "马拉维", "RW": "卢旺达", "BI": "布隆迪",
    "DJ": "吉布提", "SO": "索马里", "ER": "厄立特里亚", "CF": "中非", "TD": "乍得", "NE": "尼日尔",
    "ML": "马里", "BF": "布基纳法索", "MR": "毛里塔尼亚", "GM": "冈比亚", "GN": "几内亚", "GW": "几内亚比绍",
    "SL": "塞拉利昂", "LR": "利比里亚", "TG": "多哥", "BJ": "贝宁", "GA": "加蓬", "CG": "刚果(布)", "CD": "刚果(金)",
    "GQ": "赤道几内亚", "ST": "圣多美和普林西比", "KM": "科摩罗", "MG": "马达加斯加", "LS": "莱索托", "SZ": "斯威士兰",
    "TV": "图瓦卢", "NR": "瑙鲁", "KI": "基里巴斯", "SB": "所罗门群岛", "AX": "奥兰群岛", "FO": "法罗群岛",
    "SJ": "斯瓦尔巴群岛", "GI": "直布罗陀", "JE": "根西岛", "GG": "根西岛", "IM": "马恩岛",
    "XK": "科索沃", "SS": "南苏丹", "EH": "西撒哈拉", "FK": "福克兰群岛", "GS": "南乔治亚岛", "TF": "法属南部领地",
    "HM": "赫德岛", "PN": "皮特凯恩群岛", "NU": "纽埃", "CK": "库克群岛", "TK": "托克劳", "WF": "瓦利斯和富图纳",
    "PM": "圣皮埃尔和密克隆", "SH": "圣赫勒拿", "RE": "留尼汪", "YT": "马约特", "GP": "瓜德罗普", "MQ": "马提尼克",
    "MF": "圣马丁", "BL": "圣巴泰勒米", "VI": "美属维尔京群岛", "UM": "美国本土外小岛屿", "AQ": "南极洲",
}

# 常见海外地区/州/城市中文简称映射（命中则拼在中文国家名后，未命中保留原文）
COMMON_REGION_ZH = {
    "california": "加州", "virginia": "弗吉尼亚", "new york": "纽约", "texas": "得克萨斯", "washington": "华盛顿州",
    "florida": "佛罗里达", "illinois": "伊利诺伊", "oregon": "俄勒冈", "georgia": "佐治亚", "new jersey": "新泽西",
    "massachusetts": "马萨诸塞", "pennsylvania": "宾夕法尼亚", "ohio": "俄亥俄", "colorado": "科罗拉多", "arizona": "亚利桑那",
    "michigan": "密歇根", "north carolina": "北卡罗来纳", "queensland": "昆士兰", "new south wales": "新南威尔士",
    "victoria": "维多利亚", "england": "英格兰", "ontario": "安大略", "quebec": "魁北克", "british columbia": "不列颠哥伦比亚",
    "hessen": "黑森州", "bavaria": "巴伐利亚", "north rhine-westphalia": "北威州", "tokyo": "东京", "osaka": "大阪",
    "seoul": "首尔", "singapore": "新加坡", "london": "伦敦", "paris": "巴黎", "frankfurt": "法兰克福",
    "amsterdam": "阿姆斯特丹", "ashburn": "阿什本", "mountain view": "山景城", "san francisco": "旧金山", "los angeles": "洛杉矶",
    "seattle": "西雅图", "chicago": "芝加哥", "hong kong": "香港",
}

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BROADCAST_IP = ipaddress.ip_address("255.255.255.255")


def _short_cn_place(name: str) -> str:
    """把中文省份/城市名精简为短称（浙江省->浙江，杭州市->杭州，北京市->北京）。"""
    if not name or name == "0":
        return ""
    for suffix in ("壮族自治区", "回族自治区", "维吾尔自治区", "自治区", "特别行政区", "省", "市"):
        if name.endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)]
    return name


def _short_oversea_label(country_zh: str, code: str, region_raw: str) -> str:
    """生成表格中展示的简短归属地（如：美国·加州、澳大利亚、新加坡）。"""
    if not region_raw:
        return country_zh
    r_key = region_raw.strip().lower()
    r_zh = COMMON_REGION_ZH.get(r_key)
    if not r_zh:
        # 若原文包含 region_zh 忽略
        r_zh = ""
    label = country_zh
    if r_zh and r_zh not in label:
        label = f"{country_zh}·{r_zh}"
    # 控制列宽内的长度（约 10 个汉字以内），超长截断
    if len(label) > 11:
        return label[:10] + "…"
    return label


class GeoIPResolver:
    """
    IP 归属地统一解析器：
      1. 内网/回环/组播/链路本地/CGNAT 地址：纯本地规则立即识别（中文说明，不发网络请求）
      2. IPv4 公网地址：本地 ip2region 离线库 7 微秒秒查（中文国家/省/市/运营商）
      3. IPv6 公网或离线未覆盖地址：后台低优先级批量在线补查（默认每 5 秒一批，严格限速），
         结果持久化到脚本目录 geoip_cache.json，下次启动直接读缓存不再请求网络
    """

    def __init__(self, db_dir: str = None, online_enabled: bool = True, on_updated=None):
        self.db_dir = db_dir or get_app_dir()
        self.bundle_dir = get_internal_bundle_dir()
        self.fallback_dir = get_fallback_data_dir()
        self.cache_path = self._resolve_cache_path()
        self.online_enabled = online_enabled
        self.on_updated = on_updated    # 回调(list_of_updated_ips)，用于通知 UI 刷新

        self._cache_lock = threading.RLock()
        self._mem_cache = {}            # ip -> (short, detail)
        self._online_cache = {}         # ip -> (short, detail) 持久化
        self._pending_online = set()
        self._fail_cooldown = {}        # ip -> 冷却截止时间戳
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._thread = None

        self.s_v4 = None
        self.s_v6 = None
        self.v4_db_path = None
        self.v6_db_path = None
        self.load_offline_dbs()
        self._load_online_disk_cache()

        self._start_worker()

    def _is_dir_writable(self, d: str) -> bool:
        try:
            os.makedirs(d, exist_ok=True)
            probe = os.path.join(d, f".write_test_{os.getpid()}")
            with open(probe, "w") as f:
                f.write("1")
            os.remove(probe)
            return True
        except Exception:
            return False

    def _resolve_cache_path(self) -> str:
        """缓存文件优先写程序同目录，只读目录（如 Program Files）回退到用户目录。"""
        if self._is_dir_writable(self.db_dir):
            return os.path.join(self.db_dir, "geoip_cache.json")
        os.makedirs(self.fallback_dir, exist_ok=True)
        return os.path.join(self.fallback_dir, "geoip_cache.json")

    # ---------------- 离线库加载 ----------------
    def _candidate_db_dirs(self):
        """离线库查找目录优先级：exe/脚本同目录 -> 用户数据目录 -> exe 内嵌资源目录。"""
        dirs = [self.db_dir, self.fallback_dir]
        if self.bundle_dir not in dirs:
            dirs.append(self.bundle_dir)
        return dirs

    def load_offline_dbs(self):
        """加载或热重载本地离线 xdb 库，返回 (ipv4是否可用, ipv6是否可用, 状态说明)。"""
        s4, s6 = None, None
        p4 = p6 = None
        search_dirs = self._candidate_db_dirs()

        for d in search_dirs:
            if s4 is not None:
                break
            for cand in ("ip2region_v4.xdb", "ip2region.xdb"):
                p = os.path.join(d, cand)
                if os.path.isfile(p):
                    try:
                        s4 = XdbSearcher(p)
                        p4 = p
                    except Exception:
                        s4 = None
                    if s4 is not None:
                        break

        for d in search_dirs:
            if s6 is not None:
                break
            p_v6 = os.path.join(d, "ip2region_v6.xdb")
            if os.path.isfile(p_v6):
                try:
                    cand_s = XdbSearcher(p_v6)
                    if cand_s.byte_num == 16:
                        s6, p6 = cand_s, p_v6
                except Exception:
                    s6 = None

        with self._cache_lock:
            self.s_v4, self.s_v6 = s4, s6
            self.v4_db_path, self.v6_db_path = p4, p6
            # 离线库重载后清空内存缓存，确保按最新库刷新（在线缓存仍保留兜底）
            self._mem_cache.clear()

        ready_v4 = s4 is not None
        ready_v6 = s6 is not None
        desc = f"IPv4 离线库{'已加载' if ready_v4 else '未找到'}"
        if ready_v6:
            desc += "，IPv6 离线库已加载"
        return ready_v4, ready_v6, desc

    # ---------------- 在线磁盘缓存 ----------------
    def _load_online_disk_cache(self):
        try:
            if os.path.isfile(self.cache_path):
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    import json
                    data = json.load(f)
                if isinstance(data, dict):
                    self._online_cache = {k: (v[0], v[1]) for k, v in data.items() if isinstance(v, list) and len(v) >= 2}
        except Exception:
            pass

    def _save_online_disk_cache(self):
        try:
            import json
            tmp = self.cache_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._online_cache, f, ensure_ascii=False)
            os.replace(tmp, self.cache_path)
        except Exception:
            pass

    # ---------------- 核心查询入口 ----------------
    def lookup(self, ip: str) -> tuple:
        """同步返回 (表格简短归属地, 详情面板完整归属地说明)。绝不发起同步网络请求。"""
        if not ip or ip == "-":
            return "-", "非 IP 地址"
        ip = ip.split("%")[0]  # 去除 IPv6 作用域后缀

        with self._cache_lock:
            hit = self._mem_cache.get(ip)
        if hit is not None:
            return hit

        # 1. 特殊用途地址本地判定
        special = self._local_special(ip)
        if special is not None:
            with self._cache_lock:
                self._mem_cache[ip] = special
            return special

        # 2. 离线库查询
        offline = self._query_offline(ip)
        if offline is not None:
            with self._cache_lock:
                self._mem_cache[ip] = offline
            return offline

        # 3. 离线未覆盖（例如 IPv6 无本地库）：走缓存或异步在线补查
        with self._cache_lock:
            online_hit = self._online_cache.get(ip)
            if online_hit is not None:
                self._mem_cache[ip] = online_hit
                return online_hit
            cool_until = self._fail_cooldown.get(ip, 0)
            now = time.time()
            if cool_until and now < cool_until:
                # 处于失败冷却期，避免无网络时反复后台超时请求
                failed_val = ("归属未知", f"{ip} 公网地址归属暂不可用（离线库未收录且在线查询失败冷却中）")
                self._mem_cache[ip] = failed_val
                return failed_val

        if self.online_enabled:
            self._enqueue_online(ip)
            tmp = ("查询中…", f"{ip} 公网地址正在后台查询归属地（稍后自动刷新）")
            # 注意：占位结果不写 _mem_cache，确保查询完成后可写入正式结果
            return tmp
        return ("公网地址", f"{ip} 公网地址（未启用在线补充查询）")

    def _local_special(self, ip: str):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ("无效地址", "无效的 IP 地址格式")
        if addr.is_loopback:
            return "本机回环", f"{ip} 本机回环地址（Loopback），表示本机程序与程序之间的内部通信，不经过外部网络"
        if addr.is_multicast:
            return "组播地址", f"{ip} 组播地址（Multicast），用于一对多的局域网协议通信（如 mDNS、SSDP 设备发现等）"
        if addr.is_link_local:
            return "链路本地", f"{ip} 链路本地地址（Link-Local），用于同一链路内设备自动寻址"
        if addr == _BROADCAST_IP or ip == "255.255.255.255":
            return "广播地址", f"{ip} 广播地址，发送给局域网内所有主机"
        if addr in _CGNAT_NET:
            return "运营商内网", f"{ip} 运营商级 NAT 保留网段（100.64.0.0/10），常用于宽带运营商内部大内网或 VPN 内网"
        if addr.is_private:
            return "局域网", f"{ip} 私有局域网地址（内网保留 IP，不在公网直接路由）"
        if addr.is_unspecified or addr.is_reserved:
            return "保留地址", f"{ip} 特殊保留/未指定地址，不属于公网路由地址"
        return None

    def _query_offline(self, ip: str):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        s = self.s_v4 if addr.version == 4 else self.s_v6
        if s is None:
            return None
        try:
            raw = s.search(ip)
        except Exception:
            return None
        if not raw:
            return None
        return self._format_xdb(raw)

    @staticmethod
    def _format_xdb(raw: str) -> tuple:
        """把 ip2region 的 '国家|省份|城市|ISP|代码' 格式化为 (简短标签, 完整说明)。"""
        parts = (raw.split("|") + [""] * 5)[:5]
        country_en, prov, city, isp, code = [("" if p == "0" else p.strip()) for p in parts]
        code = code.upper()
        country_zh = COUNTRY_CODE_ZH.get(code) or country_en or code or "未知地区"

        if code == "CN" or country_zh == "中国":
            sp = _short_cn_place(prov)
            sc = _short_cn_place(city)
            if sc and sc != sp:
                region_short = sp + sc
            else:
                region_short = sp or sc
            short = f"中国·{region_short}" if region_short else "中国"
            detail_items = [f"国家/地区：中国（{code or 'CN'}）"]
            for label, v in (("省份", prov), ("城市", city), ("运营商/机构", isp)):
                if v:
                    detail_items.append(f"{label}：{v}")
            return short, "；".join(detail_items)

        # 境外
        short = _short_oversea_label(country_zh, code, prov or city)
        detail_items = [f"国家/地区：{country_zh}" + (f"（{code}）" if code else "")]
        if prov and prov != country_en:
            prov_cn = COMMON_REGION_ZH.get(prov.lower(), prov)
            detail_items.append(f"省/州：{prov_cn}")
        if city and city != prov:
            city_cn = COMMON_REGION_ZH.get(city.lower(), city)
            detail_items.append(f"城市：{city_cn}")
        if isp:
            detail_items.append(f"运营商/机构：{isp}")
        return short, "；".join(detail_items)

    # ---------------- 后台在线补查 ----------------
    def _start_worker(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._online_loop, daemon=True)
        self._thread.start()

    def _enqueue_online(self, ip: str):
        with self._cond:
            self._pending_online.add(ip)
            self._cond.notify_all()

    def _online_loop(self):
        import json
        import urllib.request

        last_req = 0.0
        while not self._stop.is_set():
            with self._cond:
                if self._stop.is_set():
                    break
                if not self.online_enabled or not self._pending_online:
                    self._cond.wait(timeout=1.5)
                    continue
                # 严格限速：批量请求至少间隔 5 秒（免费接口限制 15 次/分钟，此速率约 12 次/分钟以内）
                wait_s = max(0.0, 5.0 - (time.time() - last_req))
                if wait_s > 0:
                    self._cond.wait(timeout=wait_s)
                    continue
                batch = list(self._pending_online)[:30]
                for ip in batch:
                    self._pending_online.discard(ip)

            if self._stop.is_set() or not self.online_enabled:
                continue
            last_req = time.time()
            updated_ips = []
            try:
                req = urllib.request.Request(
                    "http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,countryCode,regionName,city,isp",
                    data=json.dumps(batch).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "DragonEye-Sniffer/2.0"},
                )
                with urllib.request.urlopen(req, timeout=8) as resp:
                    results = json.loads(resp.read().decode("utf-8", errors="replace"))
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    qip = item.get("query")
                    if not qip or item.get("status") != "success":
                        continue
                    cc = (item.get("countryCode") or "").upper()
                    country_zh = COUNTRY_CODE_ZH.get(cc) or item.get("country") or "未知"
                    prov = item.get("regionName") or ""
                    city = item.get("city") or ""
                    isp = item.get("isp") or ""
                    raw_like = f"{country_zh}|{prov}|{city}|{isp}|{cc or 'XX'}"
                    # 复用格式化逻辑（country_zh 已是中文，确保 code 传 CN 时才走中国拼接）
                    if cc == "CN":
                        sp, sc = _short_cn_place(prov), _short_cn_place(city)
                        rs = (sp + sc) if (sc and sc != sp) else (sp or sc)
                        short = f"中国·{rs}" if rs else "中国"
                    else:
                        # 城市若有常见中文映射也加上
                        short = _short_oversea_label(country_zh, cc, prov) if prov else country_zh
                        if len(short) <= 4 and city:
                            c_zh = COMMON_REGION_ZH.get(city.lower(), city)
                            cand = f"{short}·{c_zh}"
                            short = cand if len(cand) <= 11 else short
                    d_items = [f"国家/地区：{country_zh}" + (f"（{cc}）" if cc else "")]
                    if prov:
                        d_items.append(f"省/州：{COMMON_REGION_ZH.get(prov.lower(), prov)}")
                    if city and city != prov:
                        d_items.append(f"城市：{COMMON_REGION_ZH.get(city.lower(), city)}")
                    if isp:
                        d_items.append(f"运营商/机构：{isp}")
                    detail = "；".join(d_items) + "（在线查询结果）"
                    with self._cache_lock:
                        self._online_cache[qip] = (short, detail)
                        self._mem_cache[qip] = (short, detail)
                    updated_ips.append(qip)
            except Exception:
                # 网络失败：所有本批 IP 进入 5 分钟冷却，避免无网络环境下死循环重试
                now = time.time()
                with self._cache_lock:
                    for ip in batch:
                        self._fail_cooldown[ip] = now + 300
                        failed_val = ("归属未知", f"{ip} 公网地址在线查询失败（离线库未收录，5 分钟后可重试）")
                        self._mem_cache[ip] = failed_val
                        updated_ips.append(ip)

            try:
                self._save_online_disk_cache()
            except Exception:
                pass
            if updated_ips and self.on_updated:
                try:
                    self.on_updated(updated_ips)
                except Exception:
                    pass

    def refresh_offline_results(self, ip_list):
        """离线库更新后，用最新离线库重新解析一批 IP（不触发网络查询）。"""
        out = {}
        for ip in ip_list:
            special = self._local_special(ip)
            val = special or self._query_offline(ip)
            if val is not None:
                with self._cache_lock:
                    self._mem_cache[ip] = val
                out[ip] = val
        return out

    def close(self):
        self._stop.set()
        with self._cond:
            self._cond.notify_all()
        self._save_online_disk_cache()


_DEFAULT_GEO = None
_DEFAULT_GEO_LOCK = threading.Lock()


def get_geo_resolver() -> GeoIPResolver:
    global _DEFAULT_GEO
    with _DEFAULT_GEO_LOCK:
        if _DEFAULT_GEO is None:
            _DEFAULT_GEO = GeoIPResolver()
        return _DEFAULT_GEO


def download_offline_xdb(db_dir: str, fallback_dir: str = None) -> str:
    """从 jsDelivr CDN 下载 ip2region IPv4 离线数据库（先写临时文件再原子替换；目录只读时自动写入用户目录）。"""
    import urllib.request
    url = "https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb"

    dirs = [db_dir]
    if fallback_dir and fallback_dir not in dirs:
        dirs.append(fallback_dir)
    dirs.append(get_fallback_data_dir())

    last_err = None
    for target_dir in dirs:
        try:
            os.makedirs(target_dir, exist_ok=True)
            dst = os.path.join(target_dir, "ip2region_v4.xdb")
            tmp = dst + ".part"
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (DragonEye-Sniffer)"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
                shutil.copyfileobj(resp, out)
            size = os.path.getsize(tmp)
            if size < 1000000:
                raise RuntimeError(f"下载文件大小异常（{size} 字节），请稍后重试")
            os.replace(tmp, dst)
            return dst
        except Exception as e:
            last_err = e
            continue
    raise RuntimeError(f"所有候选目录写入失败，最后错误：{last_err}")


# ---------------------------------------------------------------------------
# 进程归属映射（精确四元组 + 监听端口兜底，杜绝端口误判）
# ---------------------------------------------------------------------------
class ProcessMapper:
    """后台定时刷新系统连接表，提供 (协议, IP, 端口) 到进程名的精确映射。"""

    def __init__(self, interval: float = 2.0):
        self.interval = interval
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()

        self._flow_map = {}          # (proto, lip, lport, rip, rport) -> 进程名
        self._tcp_listen = {}       # lport -> [(bind_ip, 进程名)]
        self._udp_bind = {}         # lport -> [(bind_ip, 进程名)]
        self._local_ips = get_local_ips()
        self._pid_cache = {}        # pid -> (名称, 缓存时间)
        self.last_refresh = 0.0
        self.connected_endpoints = 0

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.refresh_now()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            self._stop.wait(self.interval)
            if self._stop.is_set():
                break
            try:
                self.refresh_now()
            except Exception:
                pass

    def _proc_name(self, pid, now):
        if not pid:
            return None
        cached = self._pid_cache.get(pid)
        if cached and now - cached[1] < 30:
            return cached[0]
        try:
            name = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, Exception):
            name = None
        self._pid_cache[pid] = (name or f"PID:{pid}", now)
        return name or f"PID:{pid}"

    def refresh_now(self):
        now = time.time()
        flow_map = {}
        tcp_listen = {}
        udp_bind = {}
        endpoints = 0

        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            return

        for conn in conns:
            try:
                if not conn.laddr:
                    continue
                proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                lport = conn.laddr.port
                lip = conn.laddr.ip
                pname = self._proc_name(conn.pid, now)
                if not pname:
                    continue

                if proto == "TCP" and conn.status == psutil.CONN_LISTEN:
                    lst = tcp_listen.setdefault(lport, [])
                    if (lip, pname) not in lst and len(lst) < 16:
                        lst.append((lip, pname))
                    continue

                if conn.raddr and len(conn.raddr) >= 2 and conn.raddr[1]:
                    rip, rport = conn.raddr[0], conn.raddr[1]
                    flow_map[(proto, lip, lport, rip, rport)] = pname
                    endpoints += 1
                if proto == "UDP":
                    lst = udp_bind.setdefault(lport, [])
                    if (lip, pname) not in lst and len(lst) < 32:
                        lst.append((lip, pname))
            except Exception:
                continue

        # 清理过期 PID 缓存
        for pid in list(self._pid_cache.keys()):
            if now - self._pid_cache[pid][1] > 90:
                self._pid_cache.pop(pid, None)

        with self._lock:
            self._flow_map = flow_map
            self._tcp_listen = tcp_listen
            self._udp_bind = udp_bind
            self._local_ips = get_local_ips()
            self.connected_endpoints = endpoints
            self.last_refresh = now

    def lookup(self, proto: str, src: str, sport: int, dst: str, dport: int) -> str:
        if proto not in ("TCP", "UDP") or not sport or not dport:
            return "-"
        with self._lock:
            fm = self._flow_map
            # ① 精确四元组：本机作为源发起方（正向）
            p = fm.get((proto, src, sport, dst, dport))
            if p:
                return p
            # ② 精确四元组：本机作为目的接收方（反向）
            p = fm.get((proto, dst, dport, src, sport))
            if p:
                return p

            local_ips = self._local_ips
            # ③ 目的地址是本机（入站首包 SYN 或新 UDP 数据报）：匹配本机监听/绑定端口
            if dst in local_ips and (src not in local_ips or src.startswith("127.") or src == "::1"):
                table = self._tcp_listen if proto == "TCP" else self._udp_bind
                for bind_ip, pname in table.get(dport, ()):
                    if bind_ip in ("0.0.0.0", "::", "") or bind_ip == dst:
                        return pname
            # ④ UDP 本机主动发往外部的新数据报（四元组尚未入表）：匹配本机源端口绑定
            if proto == "UDP" and src in local_ips and dst not in local_ips:
                for bind_ip, pname in self._udp_bind.get(sport, ()):
                    if bind_ip in ("0.0.0.0", "::", "") or bind_ip == src:
                        return pname
        return "未知"


# ---------------------------------------------------------------------------
# 数据包对象与解析
# ---------------------------------------------------------------------------
class PacketInfo:
    """预解析的数据包元数据；仅保存原始字节（内存占用极小），详情按需解析。"""

    __slots__ = (
        "no", "ts", "time", "raw", "length", "src_mac", "dst_mac",
        "src", "dst", "sport", "dport", "proto", "transport", "app_proto",
        "flags", "ttl", "process", "info", "payload_len", "payload_preview",
        "flow_id", "mark", "_search", "extra", "src_geo", "dst_geo",
    )

    def __init__(self):
        self.no = 0
        self.ts = time.time()
        self.time = ""
        self.raw = b""
        self.length = 0
        self.src_mac = ""
        self.dst_mac = ""
        self.src = "-"
        self.dst = "-"
        self.src_geo = "-"
        self.dst_geo = "-"
        self.sport = 0
        self.dport = 0
        self.proto = "OTHER"
        self.transport = ""
        self.app_proto = ""
        self.flags = ""
        self.ttl = 0
        self.process = "-"
        self.info = ""
        self.payload_len = 0
        self.payload_preview = ""
        self.flow_id = None
        self.mark = ""
        self.extra = {}
        self._search = ""

    def row_values(self):
        return (
            self.no, self.time, self.src, self.src_geo, self.sport or "-",
            self.dst, self.dst_geo, self.dport or "-",
            self.proto, self.length, self.process, self.info,
        )

    def to_scapy(self):
        """按需把原始字节还原为 Scapy 包对象。"""
        return Ether(self.raw)

    def searchable_text(self) -> str:
        if not self._search:
            self._search = (
                f"{self.src} {self.dst} {self.src_geo} {self.dst_geo} {self.sport} {self.dport} "
                f"{self.transport} {self.app_proto} {self.proto} "
                f"{self.process} {self.info} {self.src_mac} {self.dst_mac}"
            ).lower()
        return self._search

    def detail_text(self) -> str:
        """生成结构化中文协议分层详解（仅在用户选中查看时调用）。"""
        try:
            pkt = self.to_scapy()
        except Exception as e:
            return f"解析原始字节失败：{e}"

        L = []
        L.append(f"【数据包概览】")
        L.append(f"  序号: #{self.no}    捕获时间: {datetime.fromtimestamp(self.ts).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}")
        L.append(f"  帧总长度: {self.length} 字节    协议: {self.proto}    关联进程: {self.process}")
        L.append(f"  摘要: {self.info}")
        L.append("")

        # IP 归属地
        if self.extra.get("src_geo_detail") or self.extra.get("dst_geo_detail") or self.src_geo != "-":
            L.append("【IP 地理位置归属】")
            L.append(f"  源 IP ({self.src}) 归属: {self.extra.get('src_geo_detail') or self.src_geo}")
            L.append(f"  目的 IP ({self.dst}) 归属: {self.extra.get('dst_geo_detail') or self.dst_geo}")
            L.append("")

        # 以太网层
        L.append("【链路层 · 以太网 Ethernet II】")
        L.append(f"  源 MAC 地址: {self.src_mac or '-'}")
        L.append(f"  目的 MAC 地址: {self.dst_mac or '-'}")
        if pkt.haslayer(Ether):
            etype = pkt[Ether].type
            etype_map = {0x0800: "IPv4 (0x0800)", 0x86DD: "IPv6 (0x86DD)", 0x0806: "ARP (0x0806)", 0x8100: "IEEE 802.1Q VLAN"}
            L.append(f"  上层协议类型: {etype_map.get(etype, hex(etype))}")
        L.append("")

        # 网络层
        if pkt.haslayer(IP):
            ip = pkt[IP]
            ip_proto_map = {1: "ICMP (1)", 6: "TCP (6)", 17: "UDP (17)", 2: "IGMP (2)", 47: "GRE (47)", 58: "ICMPv6"}
            L.append("【网络层 · IPv4 互联网协议】")
            L.append(f"  版本 / 首部长度: IPv4 / {ip.ihl * 4} 字节")
            L.append(f"  服务类型 (TOS/DSCP): {ip.tos}")
            L.append(f"  数据报总长度: {ip.len} 字节    标识 (ID): {ip.id}    片偏移: {ip.frag}")
            L.append(f"  生存时间 TTL: {ip.ttl} 跳（每经过一个路由器减 1，防止无限循环）")
            L.append(f"  上层协议: {ip_proto_map.get(int(ip.proto), str(ip.proto))}")
            L.append(f"  首部校验和: 0x{int(ip.chksum or 0):04x}")
            L.append(f"  源 IP 地址: {ip.src}")
            L.append(f"  目的 IP 地址: {ip.dst}")
            L.append("")
        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            L.append("【网络层 · IPv6 互联网协议】")
            L.append(f"  版本: IPv6    流量类别: {ip6.tc}    流标签: {ip6.fl}")
            L.append(f"  有效载荷长度: {ip6.plen} 字节    跳数限制 (Hop Limit): {ip6.hlim}")
            L.append(f"  下一首部协议号: {ip6.nh}")
            L.append(f"  源 IPv6 地址: {ip6.src}")
            L.append(f"  目的 IPv6 地址: {ip6.dst}")
            L.append("")

        # 传输层
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            L.append("【传输层 · TCP 传输控制协议（面向连接、可靠传输）】")
            L.append(f"  源端口: {fmt_port(tcp.sport, True)}")
            L.append(f"  目的端口: {fmt_port(tcp.dport, True)}")
            L.append(f"  标志位: {tcp_flags_cn(str(tcp.flags))}  [{str(tcp.flags)}]")
            L.append(f"  序列号 (Seq): {tcp.seq}    确认号 (Ack): {tcp.ack}")
            L.append(f"  首部长度: {tcp.dataofs * 4 if tcp.dataofs else 20} 字节    窗口大小: {tcp.window} 字节")
            L.append(f"  校验和: 0x{int(tcp.chksum or 0):04x}    紧急指针: {tcp.urgptr}")
            L.append("")
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            L.append("【传输层 · UDP 用户数据报协议（无连接、轻量快速）】")
            L.append(f"  源端口: {fmt_port(udp.sport, True)}")
            L.append(f"  目的端口: {fmt_port(udp.dport, True)}")
            L.append(f"  UDP 报文总长度: {udp.len} 字节（含 8 字节首部，即载荷 {max(0, udp.len - 8)} 字节）")
            L.append(f"  校验和: 0x{int(udp.chksum or 0):04x}")
            L.append("")

        # 应用层 / 载荷
        L.append("【应用层与载荷内容分析】")
        for item in self.extra.get("app_details", []):
            L.append("  " + item)

        raw_payload = self._get_transport_payload(pkt)
        if raw_payload is not None:
            L.append(f"  传输层载荷长度: {len(raw_payload)} 字节")
            L.append("")
            if self.proto in ("TLS",) or (self.sport in (443, 8443) and self.app_proto != "HTTP"):
                L.append("  [加密提示] 这是 TLS/HTTPS 加密流量，载荷内容已被加密保护。")
                L.append("  下方显示的乱码或不可读字符是加密后的正常密文，并非程序错误；")
                L.append("  只有通信双方持有密钥才能解密查看明文内容。")
                L.append("")
            else:
                text_view = decode_readable_text(raw_payload)
                if text_view:
                    L.append("  [可读文本预览] 检测到明文字符内容：")
                    for ln in text_view[:40].splitlines():
                        L.append("    " + ln[:150])
                    if len(text_view) > 2500:
                        L.append("    …（内容较长已截断，完整字节请查看“十六进制视图”标签页）")
                    L.append("")
        elif self.transport in ("TCP", "UDP"):
            L.append("  本数据包不携带应用层载荷（属于纯控制报文，如握手 SYN、确认 ACK、关闭 FIN 等）。")

        L.append("")
        L.append("─" * 60)
        L.append("Scapy 原始分层摘要：" + pkt.summary())
        return "\n".join(L)

    def _get_transport_payload(self, pkt):
        try:
            if pkt.haslayer(TCP):
                t = pkt[TCP]
            elif pkt.haslayer(UDP):
                t = pkt[UDP]
            else:
                return None
            p = t.payload
            if isinstance(p, NoPayload) or isinstance(p, Padding):
                return b""
            # 拼接连续的 Raw 层（防止分片/粘连）
            out = b""
            while p is not None and not isinstance(p, NoPayload):
                if isinstance(p, Raw):
                    out += bytes(p.load)
                p = p.payload
            return out
        except Exception:
            return b""

    def payload_text_view(self) -> str:
        """“载荷内容”标签页展示文本。"""
        pkt = self.to_scapy()
        payload = self._get_transport_payload(pkt)
        if not payload:
            return "该数据包没有应用层载荷（例如 TCP 三次握手 SYN/ACK 或纯 ACK 确认包仅传输控制信息）。\n\n可切换到“十六进制视图”查看完整帧结构。"
        out = [
            f"传输层载荷长度：{len(payload)} 字节",
            f"源端点：{self.src}:{self.sport}    →    目的端点：{self.dst}:{self.dport}",
            f"识别协议：{self.proto}    关联进程：{self.process}",
            "=" * 68,
        ]
        if self.proto == "TLS":
            out.append("说明：该载荷属于 TLS 加密通信，以下为密文十六进制与 ASCII 对照，不代表明文内容。")
            out.append("")
            out.append(hex_dump(payload))
            return "\n".join(out)

        text_view = decode_readable_text(payload)
        if text_view:
            out.append("【明文/可读文本内容】")
            out.append(text_view)
            out.append("")
            out.append("=" * 68)
        else:
            out.append("（未检测到连续可打印文本，以下以十六进制展示）")
            out.append("")
        out.append("【原始载荷十六进制】")
        out.append(hex_dump(payload))
        return "\n".join(out)


def decode_readable_text(data: bytes, max_show: int = 6000):
    """判断载荷是否主要是文本，返回可读字符串（二进制字节替换为点）。"""
    if not data:
        return ""
    sample = data[:1024]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    if printable / len(sample) < 0.75:
        return ""
    # 尝试 UTF-8 解码（支持中文），失败则用逐字节替换
    try:
        s = data[:max_show].decode("utf-8")
        cleaned = []
        for ch in s:
            if ch in ("\n", "\r", "\t") or (ord(ch) >= 32 and ord(ch) != 0x7f):
                cleaned.append(ch)
            else:
                cleaned.append(".")
        return "".join(cleaned)
    except UnicodeDecodeError:
        out = []
        for b in data[:max_show]:
            if b in (10, 13):
                out.append("\n" if b == 10 else "")
            elif b == 9 or 32 <= b < 127:
                out.append(chr(b))
            else:
                out.append(".")
        return "".join(out)


def parse_packet(no: int, raw: bytes, ts: float, mapper: ProcessMapper, linktype: int = 1, geo: "GeoIPResolver" = None) -> PacketInfo:
    """轻量快速解析数据包（避免 scapy summary() 等高开销调用）。"""
    p = PacketInfo()
    p.no = no
    p.ts = ts if ts else time.time()
    p.time = datetime.fromtimestamp(p.ts).strftime("%H:%M:%S.") + f"{int((p.ts % 1) * 1000):03d}"

    # 非以太网链路类型（如离线导入的 Raw IP / Loopback 文件）统一规范化为以太网帧
    if linktype != 1:
        try:
            cls = conf.l2types[linktype] or Raw
            pkt0 = cls(raw)
            inner = None
            for layer in (IP, IPv6, ARP):
                if pkt0.haslayer(layer):
                    inner = pkt0[layer]
                    break
            if inner is not None:
                raw = bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / inner)
                linktype = 1
        except Exception:
            pass

    p.raw = raw
    p.length = len(raw)

    try:
        pkt = Ether(raw)
    except Exception:
        p.proto = "OTHER"
        p.info = f"无法解析的原始数据（{len(raw)} 字节）"
        p._search = f"{p.proto} {p.info}".lower()
        return p

    # 单次遍历层栈，避免反复 haslayer 线性查找
    has_arp = has_ip = has_ip6 = False
    tcp_l = udp_l = icmp_l = arp_l = None
    ip_l = ip6_l = None
    cur = pkt
    payload_bytes = b""
    for _ in range(24):
        if cur is None or isinstance(cur, (NoPayload, Padding)):
            break
        if isinstance(cur, Ether):
            p.src_mac, p.dst_mac = cur.src, cur.dst
        elif isinstance(cur, ARP):
            has_arp, arp_l = True, cur
        elif isinstance(cur, IP):
            has_ip, ip_l = True, cur
        elif isinstance(cur, IPv6):
            has_ip6, ip6_l = True, cur
        elif isinstance(cur, TCP):
            tcp_l = cur
        elif isinstance(cur, UDP):
            udp_l = cur
        elif isinstance(cur, ICMP):
            icmp_l = cur
        elif isinstance(cur, Raw):
            payload_bytes = bytes(cur.load)
            break
        nxt = cur.payload
        if nxt is cur:
            break
        cur = nxt

    p.transport = ""
    p.proto = "OTHER"
    app_proto = ""
    summary = ""

    if has_arp and arp_l is not None:
        p.proto = "ARP"
        p.src, p.dst = str(arp_l.psrc), str(arp_l.pdst)
        op = int(arp_l.op)
        if op == 1:
            summary = f"ARP 广播请求：谁有 {p.dst} 的 MAC 地址？请告诉 {p.src}"
        elif op == 2:
            summary = f"ARP 应答：{p.src} 的 MAC 地址是 {arp_l.hwsrc}"
        else:
            summary = f"ARP 报文（操作码 {op}）：{p.src} ↔ {p.dst}"
        p.extra["app_details"] = [
            f"ARP 操作类型: {'请求 (Request / Who has)' if op == 1 else '应答 (Reply / Is at)' if op == 2 else str(op)}",
            f"发送方 MAC: {arp_l.hwsrc}    发送方 IP: {arp_l.psrc}",
            f"目标 MAC: {arp_l.hwdst}    目标 IP: {arp_l.pdst}",
        ]

    elif has_ip or has_ip6:
        if has_ip and ip_l is not None:
            p.src, p.dst = str(ip_l.src), str(ip_l.dst)
            p.ttl = int(ip_l.ttl)
        else:
            p.src, p.dst = str(ip6_l.src), str(ip6_l.dst)
            p.ttl = int(ip6_l.hlim)

        if tcp_l is not None:
            p.transport = "TCP"
            p.proto = "TCP"
            p.sport, p.dport = int(tcp_l.sport), int(tcp_l.dport)
            fstr = str(tcp_l.flags)
            p.flags = tcp_flags_short(fstr)
            payload_bytes = _extract_l4_payload(raw, p, "tcp", payload_bytes)

            # 1. 应用层识别
            http = parse_http_summary(payload_bytes)
            dns_info = None
            if payload_bytes:
                if p.sport == 53 or p.dport == 53:
                    dns_info = parse_dns_payload(payload_bytes, is_tcp=True)

            if http:
                summary, http_headers, first_line, app_proto = http
                p.extra["app_details"] = [f"应用层协议: {app_proto} 超文本传输协议（明文）", f"请求/状态行: {first_line}"]
                for k, v in http_headers.items():
                    p.extra["app_details"].append(f"HTTP 头 {k}: {v}")
            elif dns_info:
                app_proto = "DNS"
                summary = dns_info[0]
                p.extra["app_details"] = ["应用层协议: DNS 域名解析服务"] + dns_info[1]
            else:
                tls_app, tls_sum, sni = None, None, None
                if (p.sport in (443, 8443, 853) or p.dport in (443, 8443, 853) or (len(payload_bytes) >= 3 and payload_bytes[0] == 0x16 and payload_bytes[1] == 0x03)) and payload_bytes:
                    tls_app, tls_sum, sni = parse_tls_summary(payload_bytes, p.sport, p.dport)
                if tls_app:
                    app_proto = tls_app
                    summary = tls_sum
                    details = [f"应用层协议: {app_proto}（传输层安全/加密传输）"]
                    if sni:
                        details.append(f"TLS 服务器名称指示 (SNI): {sni}（客户端明文告知服务器要访问的域名）")
                    details.append(f"源端口: {p.sport}    目的端口: {p.dport}")
                    p.extra["app_details"] = details
                else:
                    # 常见 TCP 端口服务标识
                    svc_p = port_service(p.dport) or port_service(p.sport)
                    # SSH banner
                    if payload_bytes.startswith(b"SSH-"):
                        app_proto = "SSH"
                        summary = f"SSH 协议协商: {payload_bytes[:60].decode('ascii', errors='replace').strip()}"
                    elif (p.sport == 21 or p.dport == 21) and payload_bytes:
                        app_proto = "FTP"
                        txt = printable_preview(payload_bytes, 60)
                        summary = f"FTP 控制命令/响应: {txt}"
                    else:
                        app_proto = ""
                        if payload_bytes:
                            preview = printable_preview(payload_bytes, 50)
                            label = svc_p.split(" ")[0] if svc_p and " " in svc_p else ""
                            summary = f"{label + ' ' if label else ''}载荷 {len(payload_bytes)} 字节: {preview}"
                        else:
                            summary = f"TCP {p.flags} {p.sport} → {p.dport}（{tcp_flags_cn(fstr)}）"

        elif udp_l is not None:
            p.transport = "UDP"
            p.proto = "UDP"
            p.sport, p.dport = int(udp_l.sport), int(udp_l.dport)
            payload_bytes = _extract_l4_payload(raw, p, "udp", payload_bytes)

            dns_info = None
            if p.sport in (53, 5353) or p.dport in (53, 5353):
                dns_info = parse_dns_payload(payload_bytes, is_tcp=False) if payload_bytes else None

            if dns_info:
                app_proto = "DNS"
                summary = dns_info[0]
                p.extra["app_details"] = ["应用层协议: DNS 域名解析服务（基于 UDP）"] + dns_info[1]
            elif (p.sport in (67, 68) or p.dport in (67, 68)) and payload_bytes:
                app_proto = "DHCP"
                msg_map = {1: "DHCP Discover 发现请求", 2: "DHCP Offer 地址提供", 3: "DHCP Request 地址申请", 5: "DHCP ACK 确认分配", 6: "DHCP NAK 拒绝分配", 7: "DHCP Release 地址释放"}
                opt_type = _parse_dhcp_type(payload_bytes)
                summary = msg_map.get(opt_type, f"DHCP 动态主机配置报文（类型 {opt_type or '未知'}）")
                p.extra["app_details"] = [f"DHCP 消息类型: {summary}"]
            elif _is_quic_long_header(payload_bytes) and (p.sport == 443 or p.dport == 443 or p.sport == 8443 or p.dport == 8443):
                app_proto = "QUIC"
                summary = f"QUIC 加密传输报文（基于 UDP，载荷 {len(payload_bytes)} 字节）"
                p.extra["app_details"] = ["应用层协议: QUIC（HTTP/3 底层传输协议，基于 UDP 加密）"]
            elif payload_bytes:
                tls_app, tls_sum, _ = parse_tls_summary(payload_bytes, p.sport, p.dport)
                if tls_app:
                    app_proto = "DTLS" if tls_app == "TLS" else tls_app
                    summary = tls_sum
                else:
                    app_proto = ""
                    svc_p = port_service(p.dport) or port_service(p.sport)
                    preview = printable_preview(payload_bytes, 50)
                    label = svc_p.split(" ")[0] if svc_p and " " in svc_p else ""
                    summary = f"{label + ' ' if label else ''}载荷 {len(payload_bytes)} 字节: {preview}"
            else:
                summary = f"UDP 数据报 {p.sport} → {p.dport}（无载荷）"

        elif icmp_l is not None:
            p.transport = "ICMP"
            p.proto = "ICMP"
            summary = icmp_desc(int(icmp_l.type), int(icmp_l.code))
            p.extra["app_details"] = [f"ICMP 类型: {int(icmp_l.type)}    代码: {int(icmp_l.code)}", f"含义: {summary}"]

        elif payload_bytes:
            p.transport = "IP"
            svc_p = port_service(p.dport) or port_service(p.sport)
            summary = f"IP 协议载荷 {len(payload_bytes)} 字节"
        else:
            p.transport = ""
            summary = f"IP 报文 {p.src} → {p.dst}（协议号 {int(ip_l.proto) if has_ip else int(ip6_l.nh)}）"
            p.extra["app_details"] = ["未识别的上层传输协议载荷。"]

        # 补充通用概要信息
        if "app_details" not in p.extra:
            p.extra["app_details"] = [
                f"识别协议: {app_proto or p.proto}",
                f"通信端点: {p.src}:{p.sport or '-'}  ↔  {p.dst}:{p.dport or '-'}",
            ]

    else:
        # 非 ARP / IP / IPv6（如 VLAN、LLDP 等二层帧）
        try:
            p.proto = "OTHER"
            summary = pkt.payload.summary() if not isinstance(pkt.payload, NoPayload) else "以太网控制帧"
        except Exception:
            summary = "二层以太网帧"
        p.extra["app_details"] = [f"以太网帧，源 MAC {p.src_mac}，目的 MAC {p.dst_mac}"]

    # 协议列显示最具体的已识别协议（如 HTTP/DNS/TLS），否则显示传输层协议
    if app_proto and not has_arp:
        p.proto = app_proto

    # 清理摘要中可能出现的长串空白与控制字符
    summary = " ".join(str(summary).replace("\r", " ").replace("\n", " ").split())
    p.app_proto = app_proto
    p.info = summary[:160]
    p.payload_len = len(payload_bytes)
    p.process = mapper.lookup(p.transport, p.src, p.sport, p.dst, p.dport) if mapper else "-"
    if p.proto in ("TCP", "UDP"):
        p.flow_id = flow_key(p.proto, p.src, p.sport, p.dst, p.dport)

    # 填充源/目的 IP 地理位置归属（内网地址直接本地秒出，公网离线库微秒级查询）
    try:
        geo_resolver = geo or get_geo_resolver()
        for attr_ip, attr_geo, key_detail in (("src", "src_geo", "src_geo_detail"), ("dst", "dst_geo", "dst_geo_detail")):
            ip_val = getattr(p, attr_ip)
            if ip_val and ip_val != "-" and not has_arp:
                g_short, g_detail = geo_resolver.lookup(ip_val)
                setattr(p, attr_geo, g_short)
                p.extra[key_detail] = g_detail
    except Exception:
        pass
    return p


def _is_quic_long_header(data: bytes) -> bool:
    # QUIC 长首部首字节高两位固定为 0b11（首比特固定位 1 + 长包头标志 1）
    return len(data) >= 7 and (data[0] & 0xC0) == 0xC0


def _extract_l4_payload(raw: bytes, p: PacketInfo, kind: str, fallback: bytes = b"") -> bytes:
    """
    根据以太网帧与 IP/TCP/UDP 首部长度直接从原始字节切片提取传输层载荷。
    优点：不依赖 Scapy 上层 dissector 行为，且能按 IP 总长度/UDP 长度精确剔除以太网 Padding 填充字节。
    无法精确切片的场景（如 IPv6 扩展首部）自动回退到 Scapy 解析出的 Raw 载荷。
    """
    try:
        eth_len = 14
        if len(raw) < 14:
            return fallback
        eth_type = int.from_bytes(raw[12:14], "big")
        # 跳过 VLAN 802.1Q / Q-in-Q 标签
        while eth_type in (0x8100, 0x88A8) and eth_len + 4 <= len(raw):
            eth_type = int.from_bytes(raw[eth_len + 2:eth_len + 4], "big")
            eth_len += 4
        t_off = eth_len
        end = len(raw)
        ver = raw[eth_len] >> 4
        if ver == 4:
            ihl = (raw[eth_len] & 0x0F) * 4
            if ihl < 20:
                return b""
            tot_len = int.from_bytes(raw[eth_len + 2:eth_len + 4], "big")
            t_off = eth_len + ihl
            end = min(len(raw), eth_len + tot_len) if tot_len > ihl else len(raw)
        elif ver == 6:
            # IPv6 可能存在扩展首部，交由上层 scapy 层遍历提取
            raise ValueError("ipv6")
        else:
            return b""

        if kind == "tcp" and t_off + 20 <= end:
            dataofs = (raw[t_off + 12] >> 4) * 4
            if dataofs < 20:
                dataofs = 20
            return raw[t_off + dataofs:end] if end > t_off + dataofs else b""
        if kind == "udp" and t_off + 8 <= end:
            ulen = int.from_bytes(raw[t_off + 4:t_off + 6], "big")
            u_end = min(end, t_off + ulen) if ulen >= 8 else end
            return raw[t_off + 8:u_end] if u_end > t_off + 8 else b""
    except Exception:
        pass
    return fallback


def _raw_below(transport_layer):
    """提取传输层下方 Raw 载荷（忽略 Padding 填充字节）。"""
    out = b""
    p = transport_layer.payload
    for _ in range(8):
        if p is None or isinstance(p, (NoPayload, Padding)):
            break
        if isinstance(p, Raw):
            out += bytes(p.load)
            break
        p = getattr(p, "payload", None)
    return out


def _parse_dhcp_type(data: bytes):
    """从 BOOTP 固定头后查找 DHCP Option 53（消息类型）。"""
    try:
        idx = 236 + 4  # 236 字节固定首部 + 4 字节魔术 Cookie
        if len(data) < idx:
            return None
        while idx + 1 < len(data):
            opt = data[idx]
            idx += 1
            if opt == 255:
                break
            if opt == 0:
                continue
            ln = data[idx]
            idx += 1
            if opt == 53 and ln >= 1 and idx < len(data):
                return data[idx]
            idx += ln
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# 显示过滤器编译（支持中文/英文语法与关键字混合）
# ---------------------------------------------------------------------------
FILTER_HELP_TEXT = """【显示过滤器使用说明】
显示过滤器只改变“表格里显示什么”，不会中断或改变正在抓的数据；清空输入框即可恢复显示全部。

一、最简单的用法（普通关键字）
  • 直接输入 IP、端口、进程名或摘要中的任意文字：
      chrome          → 只看 Chrome 相关流量
      192.168         → 包含 192.168 的 IP

二、协议关键字（直接输入即可）
  tcp   udp   dns   http   tls（或 https）   quic   icmp   arp   ssh   dhcp

三、高级字段语法（多个条件用空格分隔，表示“同时满足” AND）
  src:192.168.1.1        源 IP 是指定地址（支持网段如 src:192.168.1.0/24）
  dst:8.8.8.8            目的 IP 是指定地址
  ip:1.1.1.1             源或目的 IP 匹配即可
  port:443               源端口或目的端口是 443（支持范围如 port:8000-9000）
  sport:5000             指定源端口
  dport:80               指定目的端口
  proc:WeChat            进程名包含 WeChat（不区分大小写）
  len>1000 / len<100     按数据包长度（字节）筛选
  mac:aa:bb:cc           按 MAC 地址片段筛选
  geo:美国               按归属地筛选（源或目的归属地包含“美国”即可）
  srcgeo:中国            仅源 IP 归属地包含“中国”（dstgeo: 同理筛选目的归属地）

四、组合与排除示例
  !dns                   排除所有 DNS 流量（感叹号 ! 表示“非/排除”）
  tcp !port:443          只看 TCP 但排除 443 端口
  http proc:chrome       只看 Chrome 浏览器的 HTTP 流量
  "HTTP GET" !192.168    包含“HTTP GET”且不含 192.168（带空格短语用双引号包住）
  美国                   直接输入地区关键字也能搜索（因为表格包含归属地列）
  geo:局域网             只看局域网地址通信

小提示：上方一排快捷按钮（全部 / TCP / HTTP 等）可以快速填入对应过滤条件。
"""


def compile_display_filter(expr: str):
    """把显示过滤字符串编译成 Predicate 函数。返回 (predicate, error_msg_or_None)。"""
    expr = (expr or "").strip()
    if not expr:
        return (lambda p: True), None

    # 优先提取全部 token（兼容双引号）
    try:
        tokens = shlex.split(expr, posix=False)
    except ValueError:
        tokens = expr.split()
    tokens = [t.strip('"').strip("'") for t in tokens if t.strip('"').strip("'")]

    checks = []
    err = None

    def ip_match_factory(val, field):
        nonlocal err
        try:
            if "/" in val:
                net = ipaddress.ip_network(val, strict=False)
                def _m(ip_s):
                    try:
                        return ipaddress.ip_address(ip_s) in net
                    except Exception:
                        return False
            else:
                target = ipaddress.ip_address(val)
                def _m(ip_s):
                    try:
                        return ipaddress.ip_address(ip_s) == target
                    except Exception:
                        return False
        except ValueError:
            err = f"IP 地址格式无法识别：{val}（已按普通文本处理）"
            needle = val.lower()
            return lambda p: needle in (p.src + " " + p.dst).lower()

        if field == "src":
            return lambda p: _m(p.src)
        if field == "dst":
            return lambda p: _m(p.dst)
        return lambda p: _m(p.src) or _m(p.dst)

    for tok in tokens:
        neg = False
        t = tok
        if t.startswith("!") and len(t) > 1:
            neg = True
            t = t[1:]
        tl = t.lower()
        fn = None

        # 纯协议关键字（与 BPF 语义一致：tcp/udp 按传输层协议归类，包含其上层 HTTP/DNS 等）
        proto_alias = {
            "tcp": lambda p: p.transport == "TCP",
            "udp": lambda p: p.transport == "UDP",
            "dns": lambda p: p.proto == "DNS" or p.app_proto == "DNS",
            "http": lambda p: p.proto == "HTTP" or p.app_proto == "HTTP",
            "https": lambda p: p.proto == "TLS" or p.proto == "QUIC",
            "tls": lambda p: p.proto == "TLS" or p.proto == "QUIC",
            "quic": lambda p: p.proto == "QUIC",
            "icmp": lambda p: p.proto == "ICMP",
            "arp": lambda p: p.proto == "ARP",
            "ssh": lambda p: p.proto == "SSH" or p.sport == 22 or p.dport == 22,
            "dhcp": lambda p: p.proto == "DHCP",
        }
        if tl in proto_alias:
            fn = proto_alias[tl]
        elif tl in ("payload", "有载荷"):
            fn = lambda p: p.payload_len > 0
        elif ":" in t or "：" in t:
            sep = "：" if "：" in t else ":"
            key, _, val = t.partition(sep)
            k = key.strip().lower()
            v = val.strip().strip('"').strip("'")
            if not v:
                fn = lambda p: True
            elif k in ("src", "源", "源ip", "源地址"):
                fn = ip_match_factory(v, "src")
            elif k in ("dst", "目的", "目的ip", "目的地址"):
                fn = ip_match_factory(v, "dst")
            elif k in ("ip", "host", "主机"):
                fn = ip_match_factory(v, "any")
            elif k in ("port", "端口"):
                try:
                    if "-" in v:
                        a, b = v.split("-", 1)
                        lo, hi = int(a), int(b)
                        fn = lambda p: (lo <= p.sport <= hi) or (lo <= p.dport <= hi)
                    else:
                        pv = int(v)
                        fn = lambda p: p.sport == pv or p.dport == pv
                except ValueError:
                    err = f"端口格式错误：{v}，已按文本匹配处理"
                    lv = v.lower()
                    fn = lambda p: lv in p.searchable_text()
            elif k in ("sport", "源端口"):
                try:
                    pv = int(v)
                    fn = lambda p: p.sport == pv
                except ValueError:
                    fn = lambda p: True
            elif k in ("dport", "目的端口"):
                try:
                    pv = int(v)
                    fn = lambda p: p.dport == pv
                except ValueError:
                    fn = lambda p: True
            elif k in ("proc", "进程"):
                lv = v.lower()
                fn = lambda p: lv in p.process.lower()
            elif k in ("mac", "物理地址"):
                lv = v.lower().replace("-", ":")
                fn = lambda p: lv in p.src_mac.lower() or lv in p.dst_mac.lower()
            elif k in ("geo", "country", "归属", "地区", "国家"):
                lv = v.lower()
                fn = lambda p: lv in p.src_geo.lower() or lv in p.dst_geo.lower()
            elif k in ("srcgeo", "源地区", "源归属"):
                lv = v.lower()
                fn = lambda p: lv in p.src_geo.lower()
            elif k in ("dstgeo", "目的地区", "目的归属"):
                lv = v.lower()
                fn = lambda p: lv in p.dst_geo.lower()
            else:
                # 未知 key:value 时按全文匹配整个 token
                lv = t.lower()
                fn = lambda p: lv in p.searchable_text()
        elif (tl.startswith("len>") or tl.startswith("长度>")) and len(t) > 4:
            try:
                nv = int(t.split(">")[1])
                fn = lambda p: p.length > nv
            except ValueError:
                fn = None
        elif (tl.startswith("len<") or tl.startswith("长度<")) and len(t) > 4:
            try:
                nv = int(t.split("<")[1])
                fn = lambda p: p.length < nv
            except ValueError:
                fn = None
        elif (tl.startswith("len=") or tl.startswith("长度=")) and len(t) > 4:
            try:
                nv = int(t.split("=")[1])
                fn = lambda p: p.length == nv
            except ValueError:
                fn = None

        if fn is None:
            lv = t.lower()
            fn = lambda p, needle=lv: needle in p.searchable_text()

        if neg:
            prev = fn
            fn = lambda p, f=prev: not f(p)
        checks.append(fn)

    if not checks:
        return (lambda p: True), err
    return (lambda p: all(c(p) for c in checks)), err


# ---------------------------------------------------------------------------
# 实时统计收集器（线程安全）
# ---------------------------------------------------------------------------
class StatsCollector:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with self.lock:
            self.total_pkts = 0
            self.total_bytes = 0
            self.proto_pkts = Counter()
            self.proto_bytes = Counter()
            self.proc_pkts = Counter()
            self.proc_bytes = Counter()
            self.flow_pkts = Counter()
            self.flow_bytes = Counter()
            self.src_ip_bytes = Counter()
            self.dst_ip_bytes = Counter()
            self.start_ts = time.time()
            self.buckets = {}        # 整数秒 -> [包数, 字节数]
            self.cur_sec = int(self.start_ts)
            self.cur_sec_pkts = 0
            self.cur_sec_bytes = 0

    def record_batch(self, items):
        if not items:
            return
        now_sec = int(time.time())
        with self.lock:
            for p in items:
                self.total_pkts += 1
                self.total_bytes += p.length
                self.proto_pkts[p.proto] += 1
                self.proto_bytes[p.proto] += p.length
                if p.process and p.process not in ("-", "未知"):
                    self.proc_pkts[p.process] += 1
                    self.proc_bytes[p.process] += p.length
                if p.flow_id:
                    self.flow_pkts[p.flow_id] += 1
                    self.flow_bytes[p.flow_id] += p.length
                self.src_ip_bytes[p.src] += p.length
                self.dst_ip_bytes[p.dst] += p.length
                s = int(p.ts)
                b = self.buckets.get(s)
                if b is None:
                    if len(self.buckets) > 300:
                        # 清理旧桶
                        for old in [k for k in self.buckets if k < s - 180]:
                            self.buckets.pop(old, None)
                    b = self.buckets[s] = [0, 0]
                b[0] += 1
                b[1] += p.length

    def snapshot(self):
        now = time.time()
        now_i = int(now)
        with self.lock:
            # 计算最近 1 秒速率
            last1s_pkts = self.buckets.get(now_i, [0, 0])[0] + self.buckets.get(now_i - 1, [0, 0])[0]
            last1s_bytes = self.buckets.get(now_i, [0, 0])[1] + self.buckets.get(now_i - 1, [0, 0])[1]
            series = [self.buckets.get(now_i - 119 + i, [0, 0]) for i in range(120)]
            elapsed = max(0.001, now - self.start_ts)
            return {
                "total_pkts": self.total_pkts,
                "total_bytes": self.total_bytes,
                "pps": last1s_pkts / 2.0,
                "bps": last1s_bytes / 2.0,
                "avg_pps": self.total_pkts / elapsed,
                "avg_bps": self.total_bytes / elapsed,
                "elapsed": elapsed,
                "series": series,
                "proto_pkts": dict(self.proto_pkts),
                "proto_bytes": dict(self.proto_bytes),
                "proc_top": self.proc_bytes.most_common(15),
                "proc_pkts": dict(self.proc_pkts),
                "flow_top": self.flow_bytes.most_common(15),
                "flow_pkts": dict(self.flow_pkts),
                "src_top": self.src_ip_bytes.most_common(15),
                "src_pkts": self._ip_pkts_snapshot(),
                "dst_top": self.dst_ip_bytes.most_common(15),
                "active_flows": len(self.flow_pkts),
                "active_procs": len(self.proc_bytes),
            }

    def _ip_pkts_snapshot(self):
        return {}


# ---------------------------------------------------------------------------
# SQLite 数据库导出（批量事务）
# ---------------------------------------------------------------------------
class PacketDB:
    def __init__(self, path):
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                no INTEGER, time TEXT, timestamp REAL,
                src TEXT, src_geo TEXT, sport INTEGER, dst TEXT, dst_geo TEXT, dport INTEGER,
                proto TEXT, length INTEGER, process TEXT, info TEXT, raw_hex TEXT
            )
        """)
        # 兼容旧版本导出的数据库表结构，自动补齐归属地列
        for col in ("src_geo", "dst_geo"):
            try:
                self.conn.execute(f"ALTER TABLE packets ADD COLUMN {col} TEXT")
            except sqlite3.OperationalError:
                pass
        self.conn.commit()

    def insert_batch(self, items):
        rows = [
            (p.no, p.time, p.ts, p.src, p.src_geo, p.sport, p.dst, p.dst_geo, p.dport, p.proto, p.length, p.process, p.info, p.raw.hex())
            for p in items
        ]
        with self.conn:
            self.conn.executemany(
                "INSERT INTO packets (no, time, timestamp, src, src_geo, sport, dst, dst_geo, dport, proto, length, process, info, raw_hex) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )

    def close(self):
        try:
            self.conn.commit()
            self.conn.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 抓包引擎（AsyncSniffer + 独立落盘 + 批量回调）
# ---------------------------------------------------------------------------
class CaptureEngine:
    def __init__(self, iface, bpf, on_batch, save_pcap=True, timeout=None):
        self.iface = iface
        self.bpf = bpf or None
        self.on_batch = on_batch          # 回调(list[(raw, ts)])
        self.save_pcap = save_pcap
        self.timeout = timeout           # 秒，None 表示不自动超时
        self.sniffer = None
        self.writer = None
        self.temp_pcap = None
        self._q = queue.Queue(maxsize=40000)
        self._stop = threading.Event()
        self._thread = None
        self.dropped_capture = 0
        self.started_ts = time.time()
        self.closed = False

    def validate(self):
        """同步短超时打开网卡一次，提前发现网卡不可用或 BPF 语法错误。"""
        sniff(iface=self.iface, filter=self.bpf, timeout=0.05, store=False)

    def start(self):
        # 启动前先同步短超时校验网卡与 BPF 语法，避免留下空临时文件或后台线程报错
        self.validate()
        if self.save_pcap:
            fname = f"DragonEye_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
            self.temp_pcap = os.path.join(tempfile.gettempdir(), fname)
            self.writer = PcapWriter(self.temp_pcap, append=False, sync=True)

        kwargs = dict(iface=self.iface, filter=self.bpf, prn=self._on_pkt, store=False)
        if self.timeout and self.timeout > 0:
            kwargs["timeout"] = self.timeout
        self.sniffer = AsyncSniffer(**kwargs)
        self.sniffer.start()

        self._thread = threading.Thread(target=self._dispatch_loop, daemon=True)
        self._thread.start()

    def is_running(self) -> bool:
        return bool(self.sniffer is not None and getattr(self.sniffer, "running", False))

    def _on_pkt(self, pkt):
        if self._stop.is_set():
            return
        try:
            raw = bytes(pkt)
            ts = float(pkt.time) if getattr(pkt, "time", None) else time.time()
        except Exception:
            return
        # 1. 写临时完整 PCAP（保证内存淘汰后历史数据仍完整保存在磁盘）
        if self.writer is not None:
            try:
                self.writer.write(pkt)
            except Exception:
                pass
        # 2. 获取真实链路层类型（以太网=1，回环 Loopback=0，Linux Cooked=113 等），保证解析准确
        try:
            linktype = conf.l2types.layer2num.get(pkt.__class__, 1)
        except Exception:
            linktype = 1
        # 3. 投递给分发线程，回调内绝不做慢操作
        try:
            self._q.put_nowait((raw, ts, linktype))
        except queue.Full:
            self.dropped_capture += 1

    def _dispatch_loop(self):
        batch = []
        last_flush = time.time()
        while True:
            try:
                item = self._q.get(timeout=0.05)
                batch.append(item)
            except queue.Empty:
                pass
            now = time.time()
            if batch and (len(batch) >= 250 or now - last_flush >= 0.05 or self._stop.is_set()):
                try:
                    self.on_batch(batch)
                except Exception:
                    pass
                batch = []
                last_flush = now
            if self._stop.is_set() and self._q.empty():
                break

    def stop(self, join_timeout=3.0):
        self._stop.set()
        if self.sniffer is not None:
            try:
                self.sniffer.stop(join=False)
            except Exception:
                pass
        # 在独立线程里 join，避免极端情况卡住调用线程
        if self.sniffer is not None:
            t = threading.Thread(target=self._safe_join, daemon=True)
            t.start()
            t.join(timeout=join_timeout)
        if self._thread is not None:
            self._thread.join(timeout=join_timeout)
        self.close_writer()
        self.closed = True

    def _safe_join(self):
        try:
            self.sniffer.join(timeout=2.0)
        except Exception:
            pass

    def close_writer(self):
        w = self.writer
        self.writer = None
        if w is not None:
            try:
                w.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 界面辅助组件：带占位提示的输入框
# ---------------------------------------------------------------------------
class PlaceholderEntry(ttk.Entry):
    def __init__(self, master, placeholder="", **kw):
        self._placeholder = placeholder
        self._has_placeholder = False
        super().__init__(master, **kw)
        self._ph_color = "#64748b"
        self._fg_color = kw.get("foreground") or ""
        self._install_style_foreground()

        self.bind("<FocusIn>", self._on_focus_in, add="+")
        self.bind("<FocusOut>", self._on_focus_out, add="+")
        self._show_placeholder()

    def _install_style_foreground(self):
        pass

    def _configure_fg(self, color):
        try:
            self.configure(foreground=color)
        except Exception:
            pass

    def _show_placeholder(self):
        self._has_placeholder = True
        self.delete(0, "end")
        self.insert(0, self._placeholder)
        self._configure_fg(self._ph_color)

    def _on_focus_in(self, _e=None):
        if self._has_placeholder:
            self._has_placeholder = False
            self.delete(0, "end")
            if self._fg_color:
                self._configure_fg(self._fg_color)

    def _on_focus_out(self, _e=None):
        if not self.get().strip():
            self._show_placeholder()

    def get_value(self) -> str:
        return "" if self._has_placeholder else self.get().strip()

    def set_value(self, text: str):
        self._has_placeholder = False
        self.delete(0, "end")
        if text:
            self.insert(0, text)
            if self._fg_color:
                self._configure_fg(self._fg_color)
        else:
            self._show_placeholder()

    def set_colors(self, fg, ph_color):
        self._fg_color = fg
        self._ph_color = ph_color
        self._configure_fg(ph_color if self._has_placeholder else fg)


# ---------------------------------------------------------------------------
# 会话流追踪窗口
# ---------------------------------------------------------------------------
class StreamWindow(tk.Toplevel):
    def __init__(self, master, theme: dict, pkt, all_packets):
        super().__init__(master)
        self.title(f"会话流追踪 — {pkt.src}:{pkt.sport} ↔ {pkt.dst}:{pkt.dport}")
        self.geometry("980x680")
        self.configure(bg=theme["bg"])
        self.minsize(720, 480)
        self.theme = theme
        self.transient(master)

        # 以目标流的第一个包方向作为 A→B 方向
        flow_pkts = [p for p in all_packets if p.flow_id and p.flow_id == pkt.flow_id]
        flow_pkts.sort(key=lambda x: (x.ts, x.no))
        if flow_pkts:
            first = flow_pkts[0]
            a_ep, b_ep = f"{first.src}:{first.sport}", f"{first.dst}:{first.dport}"
        else:
            a_ep, b_ep = f"{pkt.src}:{pkt.sport}", f"{pkt.dst}:{pkt.dport}"

        top = ttk.Frame(self, padding=(12, 10))
        top.pack(fill="x")
        ttk.Label(top, text=f"会话流内容还原（共 {len(flow_pkts)} 个包）", font=("微软雅黑", 12, "bold")).pack(side="left")
        ttk.Label(
            top,
            text=f"  蓝色方向: {a_ep} → {b_ep}   |   橙色方向: {b_ep} → {a_ep}",
            foreground=theme["accent2"],
        ).pack(side="left", padx=(16, 0))

        btns = ttk.Frame(self, padding=(12, 0, 12, 8))
        btns.pack(fill="x")
        self.show_control = tk.BooleanVar(value=True)
        ttk.Checkbutton(btns, text="显示握手/确认等控制包摘要", variable=self.show_control, command=self._render).pack(side="left")

        self.txt = tk.Text(
            self, bg=theme["panel"], fg=theme["text"], insertbackground=theme["text"],
            font=("Consolas", 10), wrap="none", relief="flat", padx=10, pady=8, undo=False,
        )
        vsb = ttk.Scrollbar(self, orient="vertical", command=self.txt.yview)
        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.txt.xview)
        self.txt.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.txt.tag_configure("dir_a", foreground=theme["flow_a"], font=("微软雅黑", 10, "bold"))
        self.txt.tag_configure("dir_b", foreground=theme["flow_b"], font=("微软雅黑", 10, "bold"))
        self.txt.tag_configure("muted", foreground=theme["muted"])
        self.txt.tag_configure("ctrl", foreground=theme["muted"])
        self.txt.tag_configure("sep", foreground=theme["border"])

        self.txt.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=(0, 4))
        vsb.pack(side="right", fill="y", padx=(0, 12), pady=(0, 4))

        bot = ttk.Frame(self, padding=(12, 4, 12, 10))
        bot.pack(fill="x")
        ttk.Button(bot, text="复制全部流内容", command=self._copy_all).pack(side="left")
        ttk.Button(bot, text="保存为文本文件…", command=self._save_txt).pack(side="left", padx=8)
        ttk.Button(bot, text="关闭窗口", command=self.destroy).pack(side="right")

        self._flow_pkts = flow_pkts
        self._endpoints = (a_ep, b_ep, f"{first.src}:{first.sport}" if flow_pkts else "", f"{first.dst}:{first.dport}" if flow_pkts else "")
        self._render()

    def _render(self):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        a_ep, b_ep = self._endpoints[0], self._endpoints[1]
        show_ctrl = self.show_control.get()

        for p in self._flow_pkts:
            src_ep = f"{p.src}:{p.sport}"
            is_a = (src_ep == a_ep)
            if not show_ctrl and p.payload_len == 0:
                continue
            tag = "dir_a" if is_a else "dir_b"
            arrow = "→ 发起方 → 对端" if is_a else "← 对端 → 发起方"
            head = f"\n[{p.time}]  包 #{p.no}   {arrow}   ({p.src}:{p.sport} → {p.dst}:{p.dport})   {p.proto}   {p.length} 字节   进程: {p.process}\n"
            self.txt.insert("end", head, tag)
            self.txt.insert("end", "─" * 90 + "\n", "sep")
            if p.payload_len > 0:
                payload = p._get_transport_payload(p.to_scapy()) or b""
                text = decode_readable_text(payload, max_show=20000)
                if text:
                    self.txt.insert("end", text + "\n")
                else:
                    self.txt.insert("end", hex_dump(payload[:1024]) + ("\n…（载荷过大，仅显示前 1024 字节）\n" if len(payload) > 1024 else "\n"))
            else:
                self.txt.insert("end", f"[控制报文] {p.info}\n", "ctrl")

        self.txt.configure(state="normal")

    def _copy_all(self):
        txt = self.txt.get("1.0", "end-1c")
        self.clipboard_clear()
        self.clipboard_append(txt)
        messagebox.showinfo("已复制", "会话流内容已复制到剪贴板。", parent=self)

    def _save_txt(self):
        path = filedialog.asksaveasfilename(
            parent=self, defaultextension=".txt",
            filetypes=[("文本文件", "*.txt")], initialfile="会话流追踪.txt",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8-sig") as f:
            f.write(self.txt.get("1.0", "end-1c"))
        messagebox.showinfo("保存成功", f"会话流内容已保存到：\n{path}", parent=self)


# ---------------------------------------------------------------------------
# 单个数据包独立详情窗口
# ---------------------------------------------------------------------------
class PacketDetailWindow(tk.Toplevel):
    def __init__(self, master, app, p: PacketInfo):
        super().__init__(master)
        self.app = app
        self.p = p
        t = app.theme
        self.title(f"数据包详情 #{p.no} — {p.proto}")
        self.geometry("860x620")
        self.configure(bg=t["bg"])
        self.minsize(600, 420)

        bar = ttk.Frame(self, padding=(10, 8))
        bar.pack(fill="x")
        ttk.Button(bar, text="追踪会话流", command=lambda: app.follow_stream(p)).pack(side="left")
        ttk.Button(bar, text="复制详情文本", command=lambda: self._copy()).pack(side="left", padx=6)
        ttk.Button(bar, text="导出此数据包 (PCAP)", command=lambda: app.export_single_packet(p)).pack(side="left")
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="right")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        t1 = ttk.Frame(nb)
        self.txt_detail = tk.Text(t1, font=("微软雅黑", 10), wrap="word", bg=t["panel"], fg=t["text"], relief="flat", padx=10, pady=8)
        self._fill_text(self.txt_detail, p.detail_text())
        self._add_scroll(t1, self.txt_detail)
        nb.add(t1, text=" 协议详解 ")

        t2 = ttk.Frame(nb)
        self.txt_hex = tk.Text(t2, font=("Consolas", 10), wrap="none", bg=t["panel"], fg=t["text"], relief="flat", padx=10, pady=8)
        self._fill_text(self.txt_hex, f"完整以太网帧（共 {len(p.raw)} 字节）\n\n" + hex_dump(p.raw))
        self._add_scroll(t2, self.txt_hex)
        nb.add(t2, text=" 十六进制视图 ")

        t3 = ttk.Frame(nb)
        self.txt_pay = tk.Text(t3, font=("Consolas", 10), wrap="none", bg=t["panel"], fg=t["text"], relief="flat", padx=10, pady=8)
        self._fill_text(self.txt_pay, p.payload_text_view())
        self._add_scroll(t3, self.txt_pay)
        nb.add(t3, text=" 载荷内容 ")

    def _add_scroll(self, frame, txt):
        vsb = ttk.Scrollbar(frame, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

    def _fill_text(self, txt, content):
        txt.insert("end", content)
        txt.configure(state="disabled")

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.txt_detail.get("1.0", "end-1c"))
        messagebox.showinfo("已复制", "详情内容已复制到剪贴板。", parent=self)


# ---------------------------------------------------------------------------
# 主应用程序
# ---------------------------------------------------------------------------
class SnifferApp(tk.Tk):
    COLUMNS = ("no", "time", "src", "sgeo", "sport", "dst", "dgeo", "dport", "proto", "len", "proc", "info")
    COL_HEADERS = {
        "no": "序号", "time": "时间", "src": "源地址", "sgeo": "源归属地", "sport": "源端口",
        "dst": "目的地址", "dgeo": "目的归属地", "dport": "目的端口", "proto": "协议",
        "len": "长度", "proc": "进程", "info": "摘要信息",
    }
    COL_WIDTHS = {
        "no": 58, "time": 110, "src": 128, "sgeo": 112, "sport": 62,
        "dst": 128, "dgeo": 112, "dport": 68, "proto": 70, "len": 60,
        "proc": 118, "info": 360,
    }

    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1480x920")
        self.minsize(1120, 720)

        self.theme_name = "dark"
        self.theme = THEMES[self.theme_name]

        # 核心状态
        self.mapper = ProcessMapper(interval=2.0)
        self.mapper.start()
        self.geo = get_geo_resolver()
        self.geo.on_updated = lambda ip_list: self.gui_q.put(("geo_updated", ip_list))
        self.stats = StatsCollector()

        self.capturing = False
        self.freeze_ui = False
        self.exporting = False
        self.importing = False
        self.no_counter = 0

        self.packets = []             # 全部保留在内存中的数据包
        self.by_no = {}               # no -> PacketInfo
        self.evicted_total = 0        # 因超过内存上限被淘汰的历史包数量
        self.dropped_total = 0        # 解析队列满丢弃的包数量

        self.max_packets = DEFAULT_MAX_PACKETS
        self.filter_fn = lambda p: True
        self.filter_expr = ""
        self.sort_col = "no"
        self.sort_reverse = False
        self.selected_no = None

        self.gui_q = queue.Queue()
        self.parse_in_q = queue.Queue(maxsize=800)
        self.engine = None  # type: CaptureEngine
        self.capture_start_ts = 0.0
        self._iface_last_label = ""

        self.iface_choices = get_interface_choices()
        self.iface_by_label = {c[0]: c for c in self.iface_choices}

        self._build_style()
        self._build_menu()
        self._build_layout()
        self._bind_shortcuts()

        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # 定时任务
        self.after(60, self._poll_gui_queue)
        self.after(200, self._parser_loop_start)
        self.after(1000, self._tick_second)

        if not self.iface_choices:
            self.after(400, lambda: messagebox.showwarning(
                "未检测到可用网卡",
                "未找到处于活动状态的网络接口。\n\n请检查：\n1. 是否已安装 Npcap（https://npcap.com/#download）\n2. 网络连接是否正常\n3. 安装 Npcap 后是否重启过本程序",
            ))
        elif not is_admin():
            self.status_var.set("提示：当前非管理员权限，抓包可能受限，建议点击右上角“以管理员身份重启”")

    # ==================================================================
    # 样式与主题
    # ==================================================================
    def _build_style(self):
        t = self.theme
        self.configure(bg=t["bg"])
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        font_ui = ("微软雅黑", 10)
        font_sm = ("微软雅黑", 9)

        style.configure(".", background=t["bg"], foreground=t["text"], font=font_ui)
        style.configure("TFrame", background=t["bg"])
        style.configure("Panel.TFrame", background=t["panel"])
        style.configure("Card.TFrame", background=t["panel2"])
        style.configure("TLabel", background=t["bg"], foreground=t["text"], font=font_ui)
        style.configure("Panel.TLabel", background=t["panel"], foreground=t["text"], font=font_ui)
        style.configure("Muted.TLabel", background=t["bg"], foreground=t["muted"], font=font_sm)
        style.configure("PanelMuted.TLabel", background=t["panel"], foreground=t["muted"], font=font_sm)
        style.configure("Title.TLabel", background=t["bg"], foreground=t["text"], font=("微软雅黑", 16, "bold"))
        style.configure("Subtitle.TLabel", background=t["bg"], foreground=t["muted"], font=font_sm)
        style.configure("Accent.TLabel", background=t["bg"], foreground=t["accent"], font=("微软雅黑", 10, "bold"))
        style.configure("Status.TLabel", background=t["bg"], foreground=t["accent"], font=("微软雅黑", 10, "bold"))

        # 按钮
        style.configure("TButton", background=t["btn_bg"], foreground=t["btn_fg"], font=font_ui, padding=(10, 5), borderwidth=0, relief="flat")
        style.map("TButton", background=[("active", t["border"]), ("disabled", t["panel2"])], foreground=[("disabled", t["muted"])])
        style.configure("Primary.TButton", background=t["accent"], foreground="#082f2e", font=("微软雅黑", 10, "bold"), padding=(14, 6))
        style.map("Primary.TButton", background=[("active", t["accent_hover"]), ("disabled", t["btn_bg"])], foreground=[("disabled", t["muted"])])
        style.configure("Danger.TButton", background="#dc2626" if self.theme_name == "dark" else "#ef4444", foreground="#ffffff", font=("微软雅黑", 10, "bold"), padding=(14, 6))
        style.map("Danger.TButton", background=[("active", "#b91c1c"), ("disabled", t["btn_bg"])], foreground=[("disabled", t["muted"])])
        style.configure("Small.TButton", background=t["btn_bg"], foreground=t["text"], font=font_sm, padding=(7, 3))
        style.map("Small.TButton", background=[("active", t["border"])])
        style.configure("Chip.TButton", background=t["panel2"], foreground=t["text"], font=font_sm, padding=(8, 3))
        style.map("Chip.TButton", background=[("active", t["border"])])

        # 输入框与下拉框
        style.configure("TEntry", fieldbackground=t["entry_bg"], foreground=t["text"], insertcolor=t["text"], bordercolor=t["border"], lightcolor=t["border"], darkcolor=t["border"], padding=4)
        style.configure("TSpinbox", fieldbackground=t["entry_bg"], background=t["btn_bg"], foreground=t["text"], arrowcolor=t["text"], insertcolor=t["text"], bordercolor=t["border"], padding=2)
        style.configure("TCombobox", fieldbackground=t["entry_bg"], foreground=t["text"], background=t["btn_bg"], arrowcolor=t["text"], bordercolor=t["border"], padding=3)
        style.map("TCombobox", fieldbackground=[("readonly", t["entry_bg"])], foreground=[("readonly", t["text"])], selectbackground=[("readonly", t["entry_bg"])], selectforeground=[("readonly", t["text"])])
        self.option_add("*TCombobox*Listbox.background", t["entry_bg"])
        self.option_add("*TCombobox*Listbox.foreground", t["text"])
        self.option_add("*TCombobox*Listbox.selectBackground", t["select_bg"])
        self.option_add("*TCombobox*Listbox.selectForeground", t["select_fg"])
        self.option_add("*TCombobox*Listbox.font", font_ui)

        # 复选框
        style.configure("TCheckbutton", background=t["bg"], foreground=t["text"], font=font_sm)
        style.map("TCheckbutton", background=[("active", t["bg"])])
        style.configure("Panel.TCheckbutton", background=t["panel"], foreground=t["text"], font=font_sm)
        style.map("Panel.TCheckbutton", background=[("active", t["panel"])])

        # 表格
        style.configure(
            "Treeview", background=t["panel"], fieldbackground=t["panel"],
            foreground=t["text"], rowheight=25, borderwidth=0, font=("微软雅黑", 9),
        )
        style.configure(
            "Treeview.Heading", background=t["panel2"], foreground=t["accent"],
            font=("微软雅黑", 9, "bold"), relief="flat", padding=(4, 5),
        )
        style.map("Treeview.Heading", background=[("active", t["border"])])
        style.map("Treeview", background=[("selected", t["select_bg"])], foreground=[("selected", t["select_fg"])])

        # 其他容器
        style.configure("TNotebook", background=t["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=t["panel2"], foreground=t["muted"], font=("微软雅黑", 10), padding=(14, 6), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", t["panel"])], foreground=[("selected", t["accent"])])
        style.configure("TPanedwindow", background=t["bg"])
        style.configure("TScrollbar", background=t["btn_bg"], troughcolor=t["bg"], arrowcolor=t["text"], bordercolor=t["bg"])
        style.configure("TMenubutton", background=t["btn_bg"], foreground=t["text"], font=font_ui, padding=(10, 5))
        style.configure("TSeparator", background=t["border"])
        style.configure("Horizontal.TProgressbar", background=t["accent"], troughcolor=t["panel2"])


    def _apply_tree_tags(self):
        t = self.theme
        self._valid_proto_tags = {f"proto_{k}" for k in t["proto"]}
        for proto_key, color in t["proto"].items():
            self.tree.tag_configure(f"proto_{proto_key}", foreground=color)
        self.tree.tag_configure("mark_red", background=t["mark_red"])
        self.tree.tag_configure("mark_yellow", background=t["mark_yellow"])
        self.tree.tag_configure("mark_green", background=t["mark_green"])
        # 菜单配色
        try:
            self._configure_menus_colors()
        except Exception:
            pass

    def _configure_menus_colors(self):
        t = self.theme
        menus = getattr(self, "_all_menus", [])
        for m in menus:
            try:
                m.configure(bg=t["panel"], fg=t["text"], activebackground=t["select_bg"], activeforeground=t["select_fg"], bd=0)
            except Exception:
                pass

    def toggle_theme(self):
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self.theme = THEMES[self.theme_name]
        self._build_style()
        self.theme_btn.config(text="切换深色主题" if self.theme_name == "light" else "切换浅色主题")
        self._apply_tree_tags()
        self._refresh_text_widgets_colors()
        self._rebuild_tree()
        self._draw_dashboard(self.stats.snapshot())
        self._tick_second(force=True)

    def _refresh_text_widgets_colors(self):
        t = self.theme
        for txt in (self.detail_txt, self.hex_txt, self.pay_txt):
            txt.configure(bg=t["panel"], fg=t["text"], insertbackground=t["text"])

    # ==================================================================
    # 菜单栏
    # ==================================================================
    def _build_menu(self):
        self._all_menus = []
        menubar = tk.Menu(self)
        self._all_menus.append(menubar)
        self.config(menu=menubar)

        # 文件
        m_file = tk.Menu(menubar, tearoff=0)
        self._all_menus.append(m_file)
        menubar.add_cascade(label="文件", menu=m_file)
        m_file.add_command(label="导入 PCAP 文件离线分析…", accelerator="Ctrl+O", command=self.open_pcap_offline)
        m_file.add_separator()
        m_file.add_command(label="导出数据包为 PCAP（当前过滤）…", accelerator="Ctrl+S", command=lambda: self.export_pcap(False))
        m_file.add_command(label="仅导出选中数据包 (PCAP)…", command=lambda: self.export_pcap(True))
        m_file.add_command(label="导出表格为 CSV（Excel 兼容）…", command=self.export_csv)
        m_file.add_command(label="导出到 SQLite 数据库…", command=self.export_sqlite)
        m_file.add_command(label="生成 HTML 中文分析报告…", command=self.export_html_report)
        m_file.add_separator()
        m_file.add_command(label="打开临时完整抓包文件所在目录", command=self.open_temp_folder)
        m_file.add_separator()
        m_file.add_command(label="退出程序", command=self.on_close)

        # 捕获
        m_cap = tk.Menu(menubar, tearoff=0)
        self._all_menus.append(m_cap)
        menubar.add_cascade(label="捕获", menu=m_cap)
        m_cap.add_command(label="开始抓包", accelerator="F5", command=self.start_capture)
        m_cap.add_command(label="停止抓包", accelerator="Shift+F5", command=self.stop_capture)
        m_cap.add_command(label="暂停/恢复界面刷新（后台继续抓包）", accelerator="Space", command=self.toggle_freeze)
        m_cap.add_separator()
        m_cap.add_command(label="清空当前数据包列表", accelerator="Ctrl+L", command=self.clear_packets)
        m_cap.add_command(label="刷新网卡列表", command=self.refresh_interfaces)

        # 视图
        m_view = tk.Menu(menubar, tearoff=0)
        self._all_menus.append(m_view)
        menubar.add_cascade(label="视图", menu=m_view)
        m_view.add_command(label="切换深色 / 浅色主题", command=self.toggle_theme)
        self.autoscroll_menu_var = tk.BooleanVar(value=True)
        m_view.add_checkbutton(label="自动滚动到最新数据包", variable=self.autoscroll_menu_var, command=self._sync_autoscroll_vars)
        self.detail_pane_var = tk.BooleanVar(value=True)
        m_view.add_checkbutton(label="显示底部详情面板", variable=self.detail_pane_var, command=self._toggle_detail_pane)
        m_view.add_separator()
        col_menu = tk.Menu(m_view, tearoff=0)
        self._all_menus.append(col_menu)
        m_view.add_cascade(label="显示 / 隐藏列", menu=col_menu)
        self.col_visible_vars = {}
        for c in self.COLUMNS:
            var = tk.BooleanVar(value=True)
            self.col_visible_vars[c] = var
            col_menu.add_checkbutton(label=self.COL_HEADERS[c], variable=var, command=self._apply_col_visibility)

        # 工具
        m_tool = tk.Menu(menubar, tearoff=0)
        self._all_menus.append(m_tool)
        menubar.add_cascade(label="工具", menu=m_tool)
        v4_ready = self.geo.s_v4 is not None
        geo_status_label = f"归属地离线库状态：{'已加载' if v4_ready else '未加载（点击下载）'}"
        m_tool.add_command(label=geo_status_label, command=self._show_geo_status)
        m_tool.add_command(label="下载 / 更新 IP 归属地离线数据库…", command=self._download_geo_db)
        self.geo_online_var = tk.BooleanVar(value=self.geo.online_enabled)
        m_tool.add_checkbutton(label="在线补查离线库未覆盖的公网 IP（如 IPv6，自动缓存）", variable=self.geo_online_var, command=self._toggle_geo_online)
        m_tool.add_separator()
        m_tool.add_command(label="重新刷新当前列表的 IP 归属地", command=self._refresh_all_geo_columns)

        # 帮助
        m_help = tk.Menu(menubar, tearoff=0)
        self._all_menus.append(m_help)
        menubar.add_cascade(label="帮助", menu=m_help)
        m_help.add_command(label="显示过滤器语法指南", command=self.show_filter_help)
        m_help.add_command(label="BPF 抓包过滤器指南", command=self.show_bpf_help)
        m_help.add_command(label="键盘快捷键说明", command=self.show_shortcuts_help)
        m_help.add_separator()
        m_help.add_command(label="关于本软件", command=self.show_about)

    def _bind_shortcuts(self):
        self.bind("<F5>", lambda e: self.stop_capture() if self.capturing else self.start_capture())
        self.bind("<Shift-F5>", lambda e: self.stop_capture())
        self.bind("<Control-o>", lambda e: self.open_pcap_offline())
        self.bind("<Control-O>", lambda e: self.open_pcap_offline())
        self.bind("<Control-s>", lambda e: self.export_pcap(False))
        self.bind("<Control-S>", lambda e: self.export_pcap(False))
        self.bind("<Control-l>", lambda e: self.clear_packets())
        self.bind("<Control-L>", lambda e: self.clear_packets())
        self.bind("<Control-f>", self._focus_search)
        self.bind("<Control-F>", self._focus_search)

        def on_space(e):
            # 焦点在输入框或文本框时不拦截空格
            w = self.focus_get()
            if isinstance(w, (tk.Entry, ttk.Entry, tk.Text, ttk.Combobox)):
                return
            self.toggle_freeze()
        self.bind("<space>", on_space)

    def _focus_search(self, _e=None):
        self.search_entry.focus_set()
        try:
            self.search_entry.selection_range(0, "end")
        except Exception:
            pass
        return "break"

    def _sync_autoscroll_vars(self):
        self.autoscroll_var.set(self.autoscroll_menu_var.get())

    def _toggle_detail_pane(self):
        try:
            if self.detail_pane_var.get():
                if str(self.bottom_pane) not in [str(x) for x in self.main_pane.panes()]:
                    self.main_pane.add(self.bottom_pane, weight=1)
            else:
                if str(self.bottom_pane) in [str(x) for x in self.main_pane.panes()]:
                    self.main_pane.forget(self.bottom_pane)
        except Exception:
            pass

    def _apply_col_visibility(self):
        # Treeview 中通过 displaycolumns 控制显示哪些列
        disp = [c for c in self.COLUMNS if self.col_visible_vars[c].get()]
        if not disp:
            self.col_visible_vars["no"].set(True)
            disp = ["no"]
        self.tree.configure(displaycolumns=disp)

    # ==================================================================
    # 主界面布局
    # ==================================================================
    def _build_layout(self):
        t = self.theme

        # ---------- 顶部标题栏 ----------
        header = ttk.Frame(self, padding=(14, 10, 14, 4))
        header.pack(fill="x")
        left_h = ttk.Frame(header)
        left_h.pack(side="left")
        ttk.Label(left_h, text=f"🐉 {APP_NAME}", style="Title.TLabel").pack(anchor="w")
        ttk.Label(left_h, text=APP_SUBTITLE, style="Subtitle.TLabel").pack(anchor="w", pady=(2, 0))

        right_h = ttk.Frame(header)
        right_h.pack(side="right", anchor="n")
        if is_admin():
            ttk.Label(right_h, text="● 管理员权限已就绪", style="Accent.TLabel").pack(side="left", padx=(0, 12))
        else:
            ttk.Button(right_h, text="以管理员身份重启", style="Danger.TButton", command=self._do_relaunch_admin).pack(side="left", padx=(0, 10))
        self.theme_btn = ttk.Button(right_h, text="切换浅色主题", style="Small.TButton", command=self.toggle_theme)
        self.theme_btn.pack(side="left")

        # ---------- 工具控制面板 ----------
        ctrl = ttk.Frame(self, style="Panel.TFrame", padding=(12, 10))
        ctrl.pack(fill="x", padx=12, pady=(4, 6))

        # 行 1：网卡 + BPF
        r1 = ttk.Frame(ctrl, style="Panel.TFrame")
        r1.pack(fill="x")
        ttk.Label(r1, text="网络接口：", style="Panel.TLabel").pack(side="left")
        self.iface_var = tk.StringVar()
        labels = [c[0] for c in self.iface_choices]
        self.iface_combo = ttk.Combobox(r1, textvariable=self.iface_var, values=labels, width=37, state="readonly")
        if labels:
            self.iface_combo.current(0)
        self.iface_combo.pack(side="left", padx=(0, 5))
        ttk.Button(r1, text="刷新网卡", style="Small.TButton", command=self.refresh_interfaces).pack(side="left", padx=(0, 12))

        ttk.Label(r1, text="抓包过滤(BPF)：", style="Panel.TLabel").pack(side="left")
        self.bpf_entry = PlaceholderEntry(r1, placeholder="留空抓全部，如 tcp port 443", width=24)
        self.bpf_entry.pack(side="left", padx=(0, 4))
        self.bpf_preset_var = tk.StringVar(value=BPF_PRESETS[0][0])
        self.bpf_preset = ttk.Combobox(
            r1, textvariable=self.bpf_preset_var, state="readonly", width=16,
            values=[p[0] for p in BPF_PRESETS],
        )
        self.bpf_preset.pack(side="left")
        self.bpf_preset.bind("<<ComboboxSelected>>", self._on_bpf_preset)
        ttk.Button(r1, text="帮助", style="Small.TButton", command=self.show_bpf_help).pack(side="left", padx=(5, 10))

        # 定时自动停止（秒）
        ttk.Label(r1, text="自动停止(秒)：", style="Panel.TLabel").pack(side="left")
        self.duration_var = tk.StringVar(value="0")
        sp = ttk.Spinbox(r1, from_=0, to=86400, textvariable=self.duration_var, width=6)
        sp.pack(side="left", padx=(0, 2))
        ttk.Label(r1, text="(0=不限)", style="PanelMuted.TLabel").pack(side="left")

        # 行 2：主要操作按钮
        r2 = ttk.Frame(ctrl, style="Panel.TFrame")
        r2.pack(fill="x", pady=(10, 6))
        self.start_btn = ttk.Button(r2, text="▶ 开始抓包", style="Primary.TButton", command=self.start_capture)
        self.start_btn.pack(side="left", padx=(0, 6))
        self.stop_btn = ttk.Button(r2, text="■ 停止抓包", style="Danger.TButton", command=self.stop_capture, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 6))
        self.freeze_btn = ttk.Button(r2, text="❚❚ 暂停界面", command=self.toggle_freeze)
        self.freeze_btn.pack(side="left", padx=(0, 6))
        ttk.Button(r2, text="清空列表", command=self.clear_packets).pack(side="left", padx=(0, 14))

        # 导出下拉按钮
        export_mb = ttk.Menubutton(r2, text="导出与分析 ▾")
        export_mb.pack(side="left", padx=(0, 6))
        em = tk.Menu(export_mb, tearoff=0)
        self._all_menus.append(em)
        em.add_command(label="导出数据包 PCAP（按当前过滤）…", command=lambda: self.export_pcap(False))
        em.add_command(label="仅导出选中的数据包 (PCAP)…", command=lambda: self.export_pcap(True))
        em.add_command(label="导出 CSV 表格（Excel 可打开）…", command=self.export_csv)
        em.add_command(label="导出到 SQLite 数据库…", command=self.export_sqlite)
        em.add_command(label="生成 HTML 中文分析报告…", command=self.export_html_report)
        export_mb.configure(menu=em)

        ttk.Button(r2, text="打开离线 PCAP…", command=self.open_pcap_offline).pack(side="left", padx=(0, 14))

        self.autoscroll_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(r2, text="自动滚动", variable=self.autoscroll_var, style="Panel.TCheckbutton").pack(side="left")
        self.save_pcap_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(r2, text="完整落盘防丢", variable=self.save_pcap_var, style="Panel.TCheckbutton").pack(side="left", padx=(8, 0))

        # 状态文字（右侧）
        self.status_var = tk.StringVar(value="就绪：请选择网络接口后点击“开始抓包”")
        ttk.Label(r2, textvariable=self.status_var, style="Status.TLabel").pack(side="right")

        # 行 3：显示过滤器
        r3 = ttk.Frame(ctrl, style="Panel.TFrame")
        r3.pack(fill="x")
        ttk.Label(r3, text="显示过滤：", style="Panel.TLabel").pack(side="left")

        chips = [
            ("全部", ""), ("TCP", "tcp"), ("HTTP", "http"), ("DNS", "dns"),
            ("TLS/加密", "tls"), ("UDP", "udp"), ("ICMP", "icmp"), ("ARP", "arp"),
            ("仅载荷", "payload"),
        ]
        for label, expr in chips:
            ttk.Button(r3, text=label, style="Chip.TButton", command=lambda e=expr: self._quick_filter(e)).pack(side="left", padx=(0, 3))

        self.search_entry = PlaceholderEntry(
            r3,
            placeholder="关键字或过滤语法：如 tcp port:443 proc:chrome !dns",
            width=46,
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(8, 4), pady=(2, 0))
        self.search_entry.bind("<KeyRelease>", self._on_search_key)
        self.search_entry.bind("<Return>", self._apply_search_now)
        ttk.Button(r3, text="清除", style="Small.TButton", command=lambda: self._set_filter_expr("")).pack(side="left", padx=2)
        ttk.Button(r3, text="语法说明", style="Small.TButton", command=self.show_filter_help).pack(side="left", padx=(2, 8))

        self.match_var = tk.StringVar(value="显示 0 / 共 0 条")
        ttk.Label(r3, textvariable=self.match_var, style="Panel.TLabel").pack(side="right")

        # 内存上限设置栏（紧凑放在过滤栏下面一行或右侧）—— 合并进状态行右侧? 放一行小条
        r4 = ttk.Frame(ctrl, style="Panel.TFrame")
        r4.pack(fill="x", pady=(6, 0))
        ttk.Label(r4, text="内存保留上限：", style="PanelMuted.TLabel").pack(side="left")
        self.max_pkt_var = tk.StringVar(value=str(DEFAULT_MAX_PACKETS))
        mp_box = ttk.Combobox(
            r4, textvariable=self.max_pkt_var, width=10, state="readonly",
            values=["10000", "50000", "100000", "300000", "500000"],
        )
        mp_box.pack(side="left")
        mp_box.bind("<<ComboboxSelected>>", self._on_max_pkts_change)
        ttk.Label(r4, text="条（超出后自动淘汰最旧记录，若开启“完整落盘”则磁盘文件不丢）", style="PanelMuted.TLabel").pack(side="left", padx=4)

        self.temp_file_var = tk.StringVar(value="")
        ttk.Label(r4, textvariable=self.temp_file_var, style="PanelMuted.TLabel").pack(side="right")

        # ---------- 主体可拖拽分割区 ----------
        self.main_pane = ttk.Panedwindow(self, orient="vertical")
        self.main_pane.pack(fill="both", expand=True, padx=12, pady=4)

        # 上半区 Notebook：数据包列表 / 统计分析
        top_frame = ttk.Frame(self.main_pane)
        self.main_pane.add(top_frame, weight=3)
        self.top_nb = ttk.Notebook(top_frame)
        self.top_nb.pack(fill="both", expand=True)
        self._initial_sash_done = False

        # --- Tab 1：数据包列表 ---
        tab_pkts = ttk.Frame(self.top_nb)
        self.top_nb.add(tab_pkts, text=" 数据包列表 ")
        tree_wrap = ttk.Frame(tab_pkts)
        tree_wrap.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(tree_wrap, columns=self.COLUMNS, show="headings", selectmode="extended")
        self._apply_col_visibility()
        for c in self.COLUMNS:
            self.tree.heading(c, text=self.COL_HEADERS[c], anchor="center" if c != "info" else "w", command=lambda col=c: self._on_sort_column(col))
            anchor = "center" if c in ("no", "time", "proto", "len") else ("e" if c in ("sport", "dport") else "w")
            self.tree.column(c, width=self.COL_WIDTHS[c], minwidth=45, anchor=anchor, stretch=(c in ("info", "proc", "src", "dst")))

        vsb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(tree_wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tree_wrap.rowconfigure(0, weight=1)
        tree_wrap.columnconfigure(0, weight=1)
        self._apply_tree_tags()

        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", self._on_double_click)
        self.tree.bind("<Button-3>", self._show_context_menu)

        # 右键菜单
        self.ctx_menu = tk.Menu(self, tearoff=0)
        self._all_menus.append(self.ctx_menu)
        self.ctx_menu.add_command(label="在新窗口查看完整详情", command=self._ctx_open_window)
        self.ctx_menu.add_command(label="追踪此会话流 (Follow Stream)", command=self._ctx_follow_stream)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="复制源 IP", command=lambda: self._copy_field("src"))
        self.ctx_menu.add_command(label="复制目的 IP", command=lambda: self._copy_field("dst"))
        self.ctx_menu.add_command(label="复制整行摘要", command=self._ctx_copy_row)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="仅显示此源 IP 的流量", command=lambda: self._ctx_filter_field("src"))
        self.ctx_menu.add_command(label="仅显示此目的 IP 的流量", command=lambda: self._ctx_filter_field("dst"))
        self.ctx_menu.add_command(label="仅显示此主机的所有通信", command=self._ctx_filter_host)
        self.ctx_menu.add_command(label="排除此源 IP（不看它的流量）", command=lambda: self._ctx_exclude_ip("src"))
        self.ctx_menu.add_command(label="按此进程过滤", command=self._ctx_filter_proc)
        self.ctx_menu.add_separator()
        mark_m = tk.Menu(self.ctx_menu, tearoff=0)
        self._all_menus.append(mark_m)
        self.ctx_menu.add_cascade(label="标记数据包颜色", menu=mark_m)
        mark_m.add_command(label="取消标记", command=lambda: self._mark_selected(""))
        mark_m.add_command(label="红色标记（重点关注）", command=lambda: self._mark_selected("mark_red"))
        mark_m.add_command(label="黄色标记（稍后分析）", command=lambda: self._mark_selected("mark_yellow"))
        mark_m.add_command(label="绿色标记（正常/已确认）", command=lambda: self._mark_selected("mark_green"))
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="导出选中数据包 (PCAP)…", command=lambda: self.export_pcap(True))

        # --- Tab 2：统计分析仪表盘 ---
        self._build_dashboard_tab()

        # ---------- 下半区：详情面板 ----------
        self.bottom_pane = ttk.Frame(self.main_pane)
        self.main_pane.add(self.bottom_pane, weight=1)

        d_head = ttk.Frame(self.bottom_pane, padding=(4, 2))
        d_head.pack(fill="x")
        self.detail_title_var = tk.StringVar(value="数据包详情（点击上方任意数据包查看分层解析）")
        ttk.Label(d_head, textvariable=self.detail_title_var, font=("微软雅黑", 10, "bold")).pack(side="left")
        ttk.Button(d_head, text="新窗口打开", style="Small.TButton", command=self._ctx_open_window).pack(side="right", padx=(4, 0))
        ttk.Button(d_head, text="复制详情", style="Small.TButton", command=self._copy_detail).pack(side="right", padx=(4, 0))
        ttk.Button(d_head, text="追踪会话流", style="Small.TButton", command=lambda: self.follow_stream(self._current_selected_pkt())).pack(side="right", padx=(4, 0))

        self.detail_nb = ttk.Notebook(self.bottom_pane)
        self.detail_nb.pack(fill="both", expand=True, padx=2, pady=(2, 0))

        d1 = ttk.Frame(self.detail_nb)
        self.detail_txt = tk.Text(d1, height=9, font=("微软雅黑", 10), wrap="none", relief="flat", padx=10, pady=8)
        self.detail_txt.tag_configure("sec", foreground=t["accent"], font=("微软雅黑", 10, "bold"))
        self._pack_text_with_scroll(d1, self.detail_txt, horizontal=False)
        self.detail_nb.add(d1, text=" 协议详解 ")

        d2 = ttk.Frame(self.detail_nb)
        self.hex_txt = tk.Text(d2, height=9, font=("Consolas", 10), wrap="none", relief="flat", padx=10, pady=8)
        self._pack_text_with_scroll(d2, self.hex_txt, horizontal=True)
        self.detail_nb.add(d2, text=" 十六进制视图 (Hex) ")

        d3 = ttk.Frame(self.detail_nb)
        self.pay_txt = tk.Text(d3, height=9, font=("Consolas", 10), wrap="none", relief="flat", padx=10, pady=8)
        self._pack_text_with_scroll(d3, self.pay_txt, horizontal=True)
        self.detail_nb.add(d3, text=" 载荷内容 ")

        self._refresh_text_widgets_colors()
        self._set_detail_texts("尚未选中数据包。\n\n抓包开始后，点击上方表格中的任意一行即可查看：\n  • 协议详解：逐层解释以太网、IP、TCP/UDP、HTTP/DNS/TLS 等字段含义\n  • 十六进制视图：原始网络帧字节与 ASCII 对照\n  • 载荷内容：传输层携带的明文内容或加密数据说明")

        # ---------- 底部状态栏 ----------
        status_bar = ttk.Frame(self, style="Panel.TFrame", padding=(12, 6))
        status_bar.pack(fill="x", side="bottom")
        self.sb_left = tk.StringVar(value="● 就绪")
        ttk.Label(status_bar, textvariable=self.sb_left, style="Panel.TLabel", font=("微软雅黑", 9, "bold")).pack(side="left")
        self.sb_mid = tk.StringVar(value="总计: 0  |  显示: 0  |  淘汰: 0")
        ttk.Label(status_bar, textvariable=self.sb_mid, style="PanelMuted.TLabel").pack(side="left", padx=(24, 0))
        self.sb_right = tk.StringVar(value="")
        ttk.Label(status_bar, textvariable=self.sb_right, style="PanelMuted.TLabel").pack(side="right")

        self._configure_menus_colors()
        # 窗口完成首次布局后显式调整主分割比例，保证上方表格获得充足空间
        self.after(120, self._init_sash_position)

    def _init_sash_position(self):
        if self._initial_sash_done or getattr(self, "_closing", False):
            return
        self._initial_sash_done = True
        try:
            self.update_idletasks()
            total_h = self.main_pane.winfo_height()
            if total_h > 250:
                self.main_pane.sashpos(0, int(total_h * 0.68))
        except Exception:
            pass

    def _pack_text_with_scroll(self, frame, txt, horizontal=False):
        vsb = ttk.Scrollbar(frame, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vsb.set)
        if horizontal:
            hsb = ttk.Scrollbar(frame, orient="horizontal", command=txt.xview)
            txt.configure(xscrollcommand=hsb.set)
            txt.grid(row=0, column=0, sticky="nsew")
            vsb.grid(row=0, column=1, sticky="ns")
            hsb.grid(row=1, column=0, sticky="ew")
            frame.rowconfigure(0, weight=1)
            frame.columnconfigure(0, weight=1)
        else:
            txt.pack(side="left", fill="both", expand=True)
            vsb.pack(side="right", fill="y")

    def _build_dashboard_tab(self):
        t = self.theme
        tab = ttk.Frame(self.top_nb)
        self.top_nb.add(tab, text=" 统计分析仪表盘 ")
        self.dash_tab = tab

        # 顶部 5 个指标卡
        self._card_title_labels = []
        self._card_value_labels = []
        self._card_frames = []
        cards_row = ttk.Frame(tab, padding=(10, 6, 10, 4))
        cards_row.pack(fill="x")
        self.card_vars = {}
        card_defs = [
            ("pkts", "捕获总包数", "0"),
            ("pps", "当前速率 (pps)", "0 包/秒"),
            ("bps", "当前吞吐量", "0 B/s"),
            ("bytes", "累计捕获流量", "0 B"),
            ("flows", "活跃会话 / 进程", "0 / 0"),
        ]
        self._card_frames = []
        for i, (key, title, default) in enumerate(card_defs):
            card = tk.Frame(cards_row, bg=t["panel2"], highlightthickness=1, highlightbackground=t["border"], padx=12, pady=5)
            card.pack(side="left", fill="both", expand=True, padx=(0 if i == 0 else 6, 0))
            t_lbl = tk.Label(card, text=title, bg=t["panel2"], fg=t["muted"], font=("微软雅黑", 9))
            t_lbl.pack(anchor="w")
            var = tk.StringVar(value=default)
            self.card_vars[key] = var
            lbl = tk.Label(card, textvariable=var, bg=t["panel2"], fg=t["accent"], font=("微软雅黑", 14, "bold"))
            lbl.pack(anchor="w", pady=(2, 0))
            self._card_frames.append(card)
            self._card_title_labels.append(t_lbl)
            self._card_value_labels.append(lbl)

        # 中部主体：左侧速率曲线 + 协议分布，右侧 Top 排行
        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(0, weight=1)

        left_col = ttk.Frame(body)
        left_col.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        self._rate_title = None
        # 先 pack 底部的协议分布区，确保其高度不被速率曲线挤压
        proto_frame = ttk.Frame(left_col, style="Panel.TFrame", padding=(10, 4))
        proto_frame.pack(side="bottom", fill="x")
        ttk.Label(proto_frame, text="协议分布（包数占比）", style="Panel.TLabel", font=("微软雅黑", 10, "bold")).pack(anchor="w")
        self.proto_canvas = tk.Canvas(proto_frame, bg=t["panel"], height=118, highlightthickness=0)
        self.proto_canvas.pack(fill="x", pady=(2, 0))

        rate_frame = ttk.Frame(left_col, style="Panel.TFrame", padding=(10, 4))
        rate_frame.pack(fill="both", expand=True, pady=(0, 8))
        self._rate_title = ttk.Label(rate_frame, text="实时包速率趋势（包/秒，最近 120 秒）", style="Panel.TLabel", font=("微软雅黑", 10, "bold"))
        self._rate_title.pack(anchor="w")
        self.rate_canvas = tk.Canvas(rate_frame, bg=t["panel"], height=125, highlightthickness=0)
        self.rate_canvas.pack(fill="both", expand=True, pady=(4, 0))

        right_col = ttk.Frame(body)
        right_col.grid(row=0, column=1, sticky="nsew")
        self.dash_nb = ttk.Notebook(right_col)
        self.dash_nb.pack(fill="both", expand=True)

        self.top_trees = {}
        top_defs = [
            ("proc", " 进程流量排行 ", ("排名", "进程名称", "流量", "包数")),
            ("flow", " 会话流量排行 ", ("排名", "双向会话流 (IP:端口)", "流量", "包数")),
            ("src", " 源 IP 排行 ", ("排名", "源 IP 地址", "发送流量", "包数")),
        ]
        for key, label, heads in top_defs:
            f = ttk.Frame(self.dash_nb)
            self.dash_nb.add(f, text=label)
            cols = [f"{key}_{i}" for i in range(4)]
            tv = ttk.Treeview(f, columns=cols, show="headings", height=12)
            for i, (cid, h) in enumerate(zip(cols, heads)):
                tv.heading(cid, text=h)
                w = 50 if i == 0 else (135 if key != "flow" or i != 1 else 210)
                if i == 1 and key == "proc":
                    w = 140
                tv.column(cid, width=w, anchor="w" if i == 1 else "center")
            vs = ttk.Scrollbar(f, orient="vertical", command=tv.yview)
            tv.configure(yscrollcommand=vs.set)
            tv.pack(side="left", fill="both", expand=True, padx=(4, 0), pady=4)
            vs.pack(side="right", fill="y", pady=4, padx=(0, 4))
            self.top_trees[key] = (tv, cols)

    def on_close(self):
        """关闭窗口前的优雅清理：停止抓包与后台映射线程。"""
        if getattr(self, "_closing", False):
            return
        self._closing = True
        try:
            if self.engine is not None:
                self.engine.stop(join_timeout=1.5)
        except Exception:
            pass
        try:
            self.mapper.stop()
        except Exception:
            pass
        try:
            self.geo.close()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass

    # ==================================================================
    # 提示与帮助窗口
    # ==================================================================
    def _show_help_dialog(self, title, content):
        win = tk.Toplevel(self)
        win.title(title)
        win.geometry("760x620")
        t = self.theme
        win.configure(bg=t["bg"])
        txt = tk.Text(win, font=("微软雅黑", 10), bg=t["panel"], fg=t["text"], wrap="word", padx=14, pady=12, relief="flat")
        vsb = ttk.Scrollbar(win, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=12)
        vsb.pack(side="right", fill="y", pady=12, padx=(0, 12))
        txt.insert("end", content)
        txt.configure(state="disabled")

    def show_filter_help(self):
        self._show_help_dialog("显示过滤器语法指南", FILTER_HELP_TEXT)

    def show_bpf_help(self):
        text = (
            "【BPF 抓包过滤器说明】\n\n"
            "BPF（Berkeley Packet Filter）是抓包前在内核/驱动层执行的过滤规则，\n"
            "决定哪些数据包会被捕获进来。填错语法时程序会在开始前立即提示。\n"
            "如果不填（留空），则捕获网卡上的所有数据包。\n\n"
            "常用示例：\n"
            "  tcp                         只抓 TCP 协议\n"
            "  udp                         只抓 UDP 协议\n"
            "  port 53                     源端口或目的端口为 53（DNS 流量）\n"
            "  tcp port 80                 TCP 协议且端口为 80（HTTP 网页）\n"
            "  tcp port 443                TCP 443 端口（HTTPS 加密网页）\n"
            "  host 8.8.8.8                源或目的 IP 是 8.8.8.8 的所有流量\n"
            "  src host 192.168.1.100       只看源 IP 为该地址的包\n"
            "  dst port 3389               目的端口为 3389（远程桌面）\n"
            "  not arp                     排除 ARP 地址解析广播包\n"
            "  not port 22                 排除 22 端口（SSH）流量\n"
            "  port 80 or port 443         80 端口或 443 端口的流量\n"
            "  tcp and not port 443        TCP 流量但排除 HTTPS\n"
            "  net 192.168.1.0/24          指定网段的流量\n"
            "  greater 1000                只抓长度大于 1000 字节的包\n\n"
            "逻辑连接符：and（与）、or（或）、not（非），可用英文括号 ( ) 分组。\n\n"
            "与“显示过滤”的区别：\n"
            "  • 抓包过滤 (BPF)：在抓包瞬间就丢弃不匹配的包，不消耗内存和 CPU，修改后需重新开始抓包。\n"
            "  • 显示过滤：已经抓到内存里的包，随时按条件筛选显示，立即生效，不影响抓包。\n"
        )
        self._show_help_dialog("BPF 抓包过滤器使用指南", text)

    def show_shortcuts_help(self):
        text = (
            "【键盘快捷键一览】\n\n"
            "  F5                  开始抓包（未抓包时）/ 停止抓包（抓包中切换 F5 可快捷启停）\n"
            "  Shift + F5          停止抓包\n"
            "  Space（空格）       暂停界面刷新 / 恢复界面刷新（后台抓包不中断）\n"
            "  Ctrl + F            快速聚焦到“显示过滤”输入框\n"
            "  Ctrl + L            清空当前列表\n"
            "  Ctrl + O            打开离线 PCAP 文件进行分析\n"
            "  Ctrl + S            导出当前过滤结果为 PCAP 文件\n"
            "  鼠标左键双击        在独立窗口中查看该数据包的完整详情\n"
            "  鼠标右键           打开数据包操作菜单（过滤、追踪流、标记、导出等）\n"
        )
        self._show_help_dialog("键盘快捷键说明", text)

    def show_about(self):
        messagebox.showinfo(
            f"关于 {APP_NAME}",
            f"{APP_NAME}  v{APP_VERSION}\n\n"
            "一款基于 Scapy + Npcap 的中文实时网络抓包与协议分析工具。\n\n"
            "• 精确四元组进程归属（避免端口误匹配）\n"
            "• 异步抓包架构，无流量时也可瞬间停止\n"
            "• 三线分离 + 原始字节存储 + 批量渲染，高吞吐不卡界面\n"
            "• 内置 HTTP/DNS/TLS(SNI) 解析、会话流追踪与统计仪表盘\n"
            "• IP 地理位置归属：内置 ip2region 离线库（Apache-2.0），国内精确到省市运营商、境外中文国家名；内网本地识别，IPv6 可选在线补查\n\n"
            f"当前运行架构：{struct.calcsize('P') * 8} 位（Python {sys.version.split()[0]}）\n"
            "抓包前请确保已安装 Npcap 驱动并以管理员身份运行。",
        )

    # ==================================================================
    # IP 归属地辅助功能
    # ==================================================================
    def _apply_geo_updates(self, ip_list):
        if not ip_list:
            return
        ip_set = set(ip_list)
        changed = False
        for p in self.packets:
            hit = False
            if p.src in ip_set and p.src != "-":
                g_short, g_detail = self.geo.lookup(p.src)
                if g_short != p.src_geo or p.extra.get("src_geo_detail") != g_detail:
                    p.src_geo = g_short
                    p.extra["src_geo_detail"] = g_detail
                    hit = True
            if p.dst in ip_set and p.dst != "-":
                g_short, g_detail = self.geo.lookup(p.dst)
                if g_short != p.dst_geo or p.extra.get("dst_geo_detail") != g_detail:
                    p.dst_geo = g_short
                    p.extra["dst_geo_detail"] = g_detail
                    hit = True
            if hit:
                p._search = ""
                changed = True
        if changed and not self.freeze_ui:
            self._rebuild_preserving_selection()

    def _rebuild_preserving_selection(self):
        try:
            sel = [s for s in self.tree.selection()]
            y0 = self.tree.yview()[0]
            self._rebuild_tree()
            valid = [s for s in sel if self.tree.exists(s)]
            if valid:
                self.tree.selection_set(valid)
                self._on_select()
            self.tree.yview_moveto(y0)
        except Exception:
            self._rebuild_tree()

    def _refresh_all_geo_columns(self):
        for p in self.packets:
            if p.src and p.src != "-" and p.src_geo != "-":
                g_short, g_detail = self.geo.lookup(p.src)
                p.src_geo = g_short
                p.extra["src_geo_detail"] = g_detail
            if p.dst and p.dst != "-" and p.dst_geo != "-":
                g_short, g_detail = self.geo.lookup(p.dst)
                p.dst_geo = g_short
                p.extra["dst_geo_detail"] = g_detail
            p._search = ""
        self._rebuild_preserving_selection()
        self.status_var.set("已刷新当前列表全部数据包的 IP 归属地")

    def _show_geo_status(self):
        v4_ok = self.geo.s_v4 is not None
        v6_ok = self.geo.s_v6 is not None
        msg = (
            f"【IP 归属地数据源状态】\n\n"
            f"• IPv4 离线库：{'已加载（本地微秒级查询，无需联网）' if v4_ok else '未加载'}\n"
            f"  路径：{self.geo.v4_db_path or os.path.join(self.geo.db_dir, 'ip2region_v4.xdb')}\n"
            f"• IPv6 离线库：{'已加载' if v6_ok else '未安装（公网 IPv6 可由在线补查自动识别）'}\n\n"
            f"• 在线补充查询：{'已开启' if self.geo.online_enabled else '已关闭'}\n"
            f"  （仅用于离线库未覆盖的公网 IP，结果自动缓存在本地 geoip_cache.json）\n"
            f"• 内网 / 回环 / 组播地址：纯本地规则识别，绝不上传任何 IP\n\n"
            f"离线数据来源：开源 ip2region 项目（Apache-2.0 许可证），国内精确到省市和运营商，境外显示中文国家名。"
        )
        messagebox.showinfo("IP 归属地数据源状态", msg)

    def _toggle_geo_online(self):
        self.geo.online_enabled = bool(self.geo_online_var.get())
        self.status_var.set(f"IP 归属地在线补查已{'开启' if self.geo.online_enabled else '关闭'}")

    def _download_geo_db(self):
        if messagebox.askyesno("下载离线归属地库", "将从公开 CDN 下载最新 ip2region IPv4 离线数据库（约 11 MB）到程序目录并自动加载。\n是否继续？"):
            self.status_var.set("正在后台下载 IP 归属地离线数据库（约 11 MB）…")

            def work():
                try:
                    path = download_offline_xdb(self.geo.db_dir, self.geo.fallback_dir)
                    self.gui_q.put(("geo_db_done", (True, f"离线归属地数据库已成功下载并自动加载：\n{path}")))
                except Exception as e:
                    self.gui_q.put(("geo_db_done", (False, f"下载离线库失败：{e}\n\n您可以稍后重试，或手动下载 ip2region_v4.xdb 放到程序所在目录：\n{self.geo.db_dir}")))

            threading.Thread(target=work, daemon=True).start()

    def _do_relaunch_admin(self):
        if messagebox.askyesno(
            "以管理员身份重启",
            "程序将请求 Windows 管理员权限并重新启动一个新窗口。\n"
            "当前未保存的数据请先导出。是否继续？",
        ):
            if relaunch_as_admin():
                self.destroy()
            else:
                messagebox.showwarning("未能启动", "管理员权限请求被取消或启动失败。")

    def _on_bpf_preset(self, _e=None):
        label = self.bpf_preset_var.get()
        for name, expr in BPF_PRESETS:
            if name == label:
                if expr:
                    self.bpf_entry.set_value(expr)
                break
        self.bpf_preset_var.set(BPF_PRESETS[0][0])

    def _on_max_pkts_change(self, _e=None):
        try:
            self.max_packets = int(self.max_pkt_var.get())
        except ValueError:
            self.max_packets = DEFAULT_MAX_PACKETS

    def _quick_filter(self, expr):
        self._set_filter_expr(expr)

    def _set_filter_expr(self, expr: str):
        self.search_entry.set_value(expr)
        self._apply_search_now()

    def _on_search_key(self, _e=None):
        # 防抖：停止输入 200ms 后再执行过滤，避免大列表频繁重绘
        if self._search_after_id is not None:
            try:
                self.after_cancel(self._search_after_id)
            except Exception:
                pass
        self._search_after_id = self.after(200, self._apply_search_now)

    _search_after_id = None

    def _apply_search_now(self, _e=None):
        if self._search_after_id is not None:
            try:
                self.after_cancel(self._search_after_id)
            except Exception:
                pass
            self._search_after_id = None
        expr = self.search_entry.get_value()
        self.filter_expr = expr
        fn, err = compile_display_filter(expr)
        self.filter_fn = fn
        if err:
            self.status_var.set(f"过滤提示：{err}")
        self._rebuild_tree()

    # ==================================================================
    # 网卡刷新
    # ==================================================================
    def refresh_interfaces(self):
        if self.capturing:
            messagebox.showinfo("抓包进行中", "抓包运行中无法刷新网卡列表，请先停止抓包。")
            return
        old_label = self.iface_var.get()
        self.iface_choices = get_interface_choices()
        self.iface_by_label = {c[0]: c for c in self.iface_choices}
        labels = [c[0] for c in self.iface_choices]
        self.iface_combo.configure(values=labels)
        if old_label in labels:
            self.iface_var.set(old_label)
        elif labels:
            self.iface_combo.current(0)
        else:
            self.iface_var.set("")
        self.status_var.set(f"已刷新网卡列表，共发现 {len(labels)} 个活动网络接口")

    # ==================================================================
    # 抓包控制
    # ==================================================================
    def start_capture(self):
        if self.capturing:
            return
        if not self.iface_choices or not self.iface_var.get():
            messagebox.showerror("未选择网卡", "请先选择一个网络接口，然后再点击开始抓包。")
            return
        if not is_admin():
            ans = messagebox.askyesno(
                "建议管理员权限",
                "当前不是管理员权限运行，在 Windows 上抓包可能失败或无法读取网卡。\n\n是否仍尝试开始抓包？（建议点击“否”，然后使用右上角“以管理员身份重启”）",
            )
            if not ans:
                return

        label = self.iface_var.get()
        iface_obj = self.iface_by_label.get(label, (label, label, label))[1]
        bpf = self.bpf_entry.get_value()
        try:
            dur = int(self.duration_var.get() or "0")
            if dur < 0:
                dur = 0
        except ValueError:
            dur = 0

        self.status_var.set("正在初始化抓包（校验网卡与过滤器）…")
        self.start_btn.configure(state="disabled")
        self.update_idletasks()

        engine = CaptureEngine(
            iface=iface_obj,
            bpf=bpf,
            on_batch=self._on_capture_batch,
            save_pcap=self.save_pcap_var.get(),
            timeout=dur if dur > 0 else None,
        )
        try:
            engine.start()
        except Exception as e:
            engine.close_writer()
            msg = str(e) or repr(e)
            self.start_btn.configure(state="normal")
            self.status_var.set("抓包启动失败")
            err_text = (
                f"无法在当前网卡上启动抓包：\n\n{msg}\n\n"
                "常见原因与解决方法：\n"
                "1. BPF 抓包过滤语法错误 → 点击“BPF 帮助”查看正确写法\n"
                "2. 未以管理员权限运行 → 点击右上角“以管理员身份重启”\n"
                "3. Npcap 驱动未安装或未启用兼容模式 → 重新安装 Npcap\n"
                "4. 选中的网卡被禁用或已断开连接 → 点击“刷新网卡”重新选择"
            )
            messagebox.showerror("抓包启动失败", err_text)
            return

        self.engine = engine
        self.capturing = True
        self.capture_start_ts = time.time()
        self.stats.start_ts = time.time()
        self.freeze_ui = False
        self.freeze_btn.configure(text="❚❚ 暂停界面")

        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.iface_combo.configure(state="disabled")

        extra = f"，定时 {dur} 秒自动停止" if dur > 0 else ""
        bpf_desc = f"过滤: {bpf}" if bpf else "全部流量"
        self.status_var.set(f"正在抓包（{bpf_desc}{extra}）…")
        self.sb_left.set("● 抓包进行中")
        if engine.temp_pcap:
            self.temp_file_var.set(f"实时保存: {os.path.basename(engine.temp_pcap)}")

    def _on_capture_batch(self, batch):
        """抓包分发线程回调：非阻塞写入解析输入队列，绝不阻塞抓包。"""
        items = list(batch)
        try:
            self.parse_in_q.put_nowait(items)
        except queue.Full:
            self.dropped_total += len(items)

    _parser_thread_started = False

    def _parser_loop_start(self):
        """解析工作线程主循环：批量从原始队列解析为 PacketInfo 并更新统计（保证单线程消费、顺序不乱）。"""
        if self._parser_thread_started:
            return
        self._parser_thread_started = True

        def loop():
            while True:
                try:
                    first = self.parse_in_q.get(timeout=0.2)
                except queue.Empty:
                    continue
                fetched = 1
                batch = list(first) if isinstance(first, list) else [first]
                while len(batch) < 400:
                    try:
                        nxt = self.parse_in_q.get_nowait()
                        fetched += 1
                        batch.extend(nxt if isinstance(nxt, list) else [nxt])
                    except queue.Empty:
                        break

                results = []
                for raw, ts, linktype in batch:
                    self.no_counter += 1
                    try:
                        info = parse_packet(self.no_counter, raw, ts, self.mapper, linktype, geo=self.geo)
                        results.append(info)
                    except Exception:
                        # 极端畸形包保护：绝不因单个包崩溃解析线程，但记录前几条异常便于排查
                        self.dropped_total += 1
                        if not getattr(self, "_parse_err_logged", 0):
                            self._parse_err_logged = 0
                        if self._parse_err_logged < 3:
                            self._parse_err_logged += 1
                            try:
                                err_log = os.path.join(tempfile.gettempdir(), "DragonEye_parse_errors.log")
                                with open(err_log, "a", encoding="utf-8") as ef:
                                    ef.write(f"=== {datetime.now()} ===\n" + traceback.format_exc() + "\n\n")
                            except Exception:
                                pass
                        continue
                self.stats.record_batch(results)
                self.gui_q.put(("pkts", results))
                # 标记已消费的队列批次任务完成（供离线导入 join 精确等待）
                for _ in range(fetched):
                    try:
                        self.parse_in_q.task_done()
                    except Exception:
                        pass

        threading.Thread(target=loop, daemon=True).start()

    def stop_capture(self):
        if not self.capturing and self.engine is None:
            return
        self.status_var.set("正在停止抓包并整理数据…")
        self.stop_btn.configure(state="disabled")
        engine = self.engine
        # 放到后台线程执行停止，杜绝 join 等待卡住界面
        threading.Thread(target=self._stop_capture_worker, args=(engine,), daemon=True).start()

    def _stop_capture_worker(self, engine):
        if engine is not None:
            try:
                engine.stop()
            except Exception:
                pass
        self.gui_q.put(("capture_stopped", None))

    def _finish_capture_ui(self):
        self.capturing = False
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.iface_combo.configure(state="readonly")
        if self.freeze_ui:
            self.freeze_ui = False
            self.freeze_btn.configure(text="❚❚ 暂停界面")
            self._rebuild_tree()
        eng = self.engine
        self.engine = None
        saved_hint = ""
        if eng and eng.temp_pcap and os.path.exists(eng.temp_pcap):
            saved_hint = f"\n完整抓包文件已保留在磁盘：\n{eng.temp_pcap}\n（即使内存中超上限被淘汰的历史数据包也完整保存在该文件中，可直接用 Wireshark 打开）"
        total = self.stats.snapshot()["total_pkts"]
        self.status_var.set(f"已停止抓包 — 本次共捕获 {total:,} 个数据包")
        self.sb_left.set("● 已停止")

    def toggle_freeze(self):
        self.freeze_ui = not self.freeze_ui
        if self.freeze_ui:
            self.freeze_btn.configure(text="▶ 恢复界面刷新")
            self.status_var.set("界面刷新已暂停（后台仍在继续抓包，按空格或点击按钮恢复）")
        else:
            self.freeze_btn.configure(text="❚❚ 暂停界面")
            if self.capturing:
                self.status_var.set("正在抓包…")
            self._rebuild_tree()

    def clear_packets(self):
        self.packets.clear()
        self.by_no.clear()
        self.evicted_total = 0
        self.stats.reset()
        if hasattr(self, "tree"):
            children = self.tree.get_children()
            if children:
                self.tree.delete(*children)
        self._set_detail_texts("列表已清空，等待新数据或选择数据包。")
        self.detail_title_var.set("数据包详情（点击上方任意数据包查看分层解析）")
        self.match_var.set("显示 0 / 共 0 条")
        if self.capturing:
            self.status_var.set("列表已清空，抓包继续进行中…")
        else:
            self.status_var.set("列表已清空")

    # ==================================================================
    # 队列处理与表格渲染（批量、非阻塞）
    # ==================================================================
    _polling = False

    def _poll_gui_queue(self):
        # 防重入保护：模态对话框运行局部事件循环时会触发 after 定时器，禁止嵌套重入导致数据栈帧积压与定时器叠加
        if self._polling or getattr(self, "_closing", False):
            return
        self._polling = True
        pending_dialogs = []   # 延迟到本轮数据全部落库、表格刷新完毕后再弹出的模态框
        pkts_to_handle = []
        try:
            try:
                budget_pkts = 0
                while True:
                    kind, payload = self.gui_q.get_nowait()
                    if kind == "pkts":
                        pkts_to_handle.extend(payload)
                        budget_pkts += len(payload)
                        if budget_pkts >= MAX_INSERT_PER_TICK * 2:
                            break
                    elif kind == "capture_stopped":
                        self._finish_capture_ui()
                    elif kind == "status":
                        self.status_var.set(str(payload))
                    elif kind == "error":
                        self.status_var.set("操作出错")
                        pending_dialogs.append(("error", "操作失败", str(payload)))
                    elif kind == "export_done":
                        self.exporting = False
                        self.status_var.set("导出完成")
                        pending_dialogs.append(("info", "导出成功", str(payload)))
                    elif kind == "export_error":
                        self.exporting = False
                        pending_dialogs.append(("error", "导出失败", str(payload)))
                    elif kind == "offline_progress":
                        self.status_var.set(f"正在解析离线 PCAP 文件：已读取 {payload:,} 个数据包…")
                    elif kind == "offline_done":
                        self.importing = False
                        self.status_var.set(f"离线 PCAP 导入完成，共读取 {payload[0]:,} 个数据包")
                        if self.freeze_ui:
                            self.freeze_ui = False
                            self.freeze_btn.configure(text="❚❚ 暂停界面")
                        pending_dialogs.append(("info", "导入完成", f"已导入 {payload[0]:,} 个数据包进行分析。\n文件路径：\n{payload[1]}"))
                    elif kind == "geo_updated":
                        self._apply_geo_updates(payload)
                    elif kind == "geo_db_done":
                        ok_flag, msg = payload
                        if ok_flag:
                            self.geo.load_offline_dbs()
                            self._refresh_all_geo_columns()
                            pending_dialogs.append(("info", "归属地离线库已更新", msg))
                        else:
                            pending_dialogs.append(("error", "离线库下载失败", msg))
            except queue.Empty:
                pass

            # 先把本轮所有解析好的包写入内存并刷新表格，确保用户看到弹窗时背后数据已完整呈现
            if pkts_to_handle:
                self.packets.extend(pkts_to_handle)
                for p in pkts_to_handle:
                    self.by_no[p.no] = p
                self._enforce_memory_limit()
                if not self.freeze_ui:
                    alive_items = [p for p in pkts_to_handle if p.no in self.by_no]
                    self._append_rows_incremental(alive_items)
            # 离线导入完成等节点做一次全量对齐，保证表格行与内存严格一致
            if pending_dialogs and not self.freeze_ui:
                self._rebuild_tree()

            self._trim_tree_to_limit()

            # 数据已入表后再弹出模态提示框；整个过程中 _polling 保持 True 且尚未注册下一次 after，
            # 彻底杜绝弹窗局部事件循环引起的队列重入与 after 定时器叠加
            for level, title, msg in pending_dialogs:
                if getattr(self, "_closing", False):
                    break
                try:
                    if level == "error":
                        messagebox.showerror(title, msg)
                    else:
                        messagebox.showinfo(title, msg)
                except Exception:
                    pass
        finally:
            self._polling = False
            if not getattr(self, "_closing", False):
                try:
                    self.after(60, self._poll_gui_queue)
                except Exception:
                    pass

    def _enforce_memory_limit(self):
        if self.max_packets <= 0 or len(self.packets) <= self.max_packets:
            return
        excess = len(self.packets) - self.max_packets
        # 一次多淘汰 3%，减少触发频率
        cut = min(len(self.packets), int(excess * 1.03) + 64)
        removed = self.packets[:cut]
        del self.packets[:cut]
        for p in removed:
            self.by_no.pop(p.no, None)
        self.evicted_total += len(removed)
        # 同步移除 Treeview 中存在的对应行
        existing_ids = set(self.tree.get_children())
        to_del = [str(p.no) for p in removed if str(p.no) in existing_ids]
        for i in range(0, len(to_del), 2000):
            try:
                self.tree.delete(*to_del[i:i + 2000])
            except Exception:
                pass

    def _trim_tree_to_limit(self):
        if self.freeze_ui:
            return
        children = self.tree.get_children()
        if len(children) > MAX_TREE_ROWS:
            cut = len(children) - MAX_TREE_ROWS
            batch = children[:min(cut, 5000)]
            for i in range(0, len(batch), 2000):
                try:
                    self.tree.delete(*batch[i:i + 2000])
                except Exception:
                    pass

    def _append_rows_incremental(self, items):
        children_count = len(self.tree.get_children()) if self.tree.get_children() else 0
        room = max(0, MAX_TREE_ROWS - children_count)
        last_iid = None
        inserted = 0
        auto = self.autoscroll_var.get()
        for p in items:
            if inserted >= room:
                break
            if not self.filter_fn(p):
                continue
            iid = str(p.no)
            if self.tree.exists(iid):
                continue
            tags = self._tags_for(p)
            self.tree.insert("", "end", iid=iid, values=p.row_values(), tags=tags)
            last_iid = iid
            inserted += 1
        if auto and last_iid is not None:
            # 只在用户本来就在底部附近时自动滚动，方便翻看历史时不被打扰
            try:
                y0, y1 = self.tree.yview()
                if y1 >= 0.96 or children_count == 0:
                    self.tree.see(last_iid)
            except Exception:
                pass

    def _tags_for(self, p):
        tags = []
        if p.mark:
            tags.append(p.mark)
        ptag = f"proto_{p.proto}"
        valid = getattr(self, "_valid_proto_tags", None)
        tags.append(ptag if (valid is None or ptag in valid) else "proto_OTHER")
        return tuple(tags)

    def _rebuild_tree(self):
        self.tree.delete(*self.tree.get_children())
        if self.freeze_ui:
            return
        items = [p for p in self.packets if self.filter_fn(p)]
        self.match_var.set(f"显示 {len(items):,} / 共 {len(self.packets):,} 条")
        if self.sort_col != "no" or self.sort_reverse:
            items = self._sorted_items(items)
        else:
            items = items[-MAX_TREE_ROWS:]
        batch = items[-MAX_TREE_ROWS:] if len(items) > MAX_TREE_ROWS else items
        # 分批插入防止单次 Tcl 调用过多参数导致卡顿
        for start in range(0, len(batch), 1000):
            for p in batch[start:start + 1000]:
                self.tree.insert("", "end", iid=str(p.no), values=p.row_values(), tags=self._tags_for(p))

    def _sorted_items(self, items):
        col = self.sort_col
        key_map = {
            "no": lambda p: p.no,
            "time": lambda p: p.ts,
            "src": lambda p: p.src,
            "sport": lambda p: p.sport,
            "sgeo": lambda p: p.src_geo,
            "dgeo": lambda p: p.dst_geo,
            "dst": lambda p: p.dst,
            "dport": lambda p: p.dport,
            "proto": lambda p: p.proto,
            "len": lambda p: p.length,
            "proc": lambda p: p.process,
            "info": lambda p: p.info,
        }
        return sorted(items, key=key_map.get(col, lambda p: p.no), reverse=self.sort_reverse)

    def _on_sort_column(self, col):
        if self.sort_col == col:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_col = col
            self.sort_reverse = False
        for c in self.COLUMNS:
            mark = " ▲" if (c == col and not self.sort_reverse) else (" ▼" if c == col else "")
            self.tree.heading(c, text=self.COL_HEADERS[c] + mark)
        self._rebuild_tree()

    def _tick_second(self, force=False):
        """每秒更新状态栏与仪表盘。"""
        if getattr(self, "_closing", False):
            return
        snap = self.stats.snapshot()
        children_len = len(self.tree.get_children())
        extra_drop = ""
        if self.dropped_total:
            extra_drop = f"  |  队列丢弃: {self.dropped_total}"
        self.sb_mid.set(
            f"内存保留: {len(self.packets):,}  |  表格显示: {children_len:,}  |  累计捕获: {snap['total_pkts']:,}  |  已淘汰: {self.evicted_total:,}{extra_drop}"
        )
        rate = f"{snap['pps']:.0f} pps / {fmt_bytes(snap['bps'])}/s"
        self.sb_right.set(
            f"速率: {rate}  |  时长: {fmt_duration(snap['elapsed']) if self.capturing else '00:00:00'}  |  "
            f"会话: {snap['active_flows']}  |  内存: {self._proc_mem_mb():.0f} MB"
        )
        self.match_var.set(f"显示 {children_len:,} / 共 {len(self.packets):,} 条")

        if self.capturing:
            self.status_var.set(f"正在抓包中：累计 {snap['total_pkts']:,} 个包，当前速率 {snap['pps']:.0f} 包/秒（{fmt_bytes(snap['bps'])}/秒）")
            # 检测自动超时停止（AsyncSniffer 到时自动结束）
            if self.engine is not None and not self.engine.is_running():
                self.stop_capture()

        # 仪表盘卡片与图表
        self.card_vars["pkts"].set(f"{snap['total_pkts']:,}")
        self.card_vars["pps"].set(f"{snap['pps']:.0f} 包/秒")
        self.card_vars["bps"].set(f"{fmt_bytes(snap['bps'])}/s")
        self.card_vars["bytes"].set(fmt_bytes(snap["total_bytes"]))
        self.card_vars["flows"].set(f"{snap['active_flows']} / {snap['active_procs']}")

        try:
            if str(self.dash_tab) in [str(x) for x in self.top_nb.tabs()] and self.top_nb.select() == str(self.dash_tab):
                self._draw_dashboard(snap)
        except Exception:
            pass

        if not getattr(self, "_closing", False):
            try:
                self.after(1000, self._tick_second)
            except Exception:
                pass

    def _proc_mem_mb(self) -> float:
        try:
            if not hasattr(self, "_self_psutil"):
                self._self_psutil = psutil.Process(os.getpid())
            return self._self_psutil.memory_info().rss / (1024 * 1024)
        except Exception:
            return 0.0

    # ==================================================================
    # 仪表盘绘制（纯 Canvas，无第三方绘图依赖）
    # ==================================================================
    def _draw_dashboard(self, snap):
        t = self.theme
        # 更新卡片底色与标签颜色以精确适配主题
        for w in getattr(self, "_card_frames", []):
            w.configure(bg=t["panel2"], highlightbackground=t["border"])
        for lbl in getattr(self, "_card_title_labels", []):
            lbl.configure(bg=t["panel2"], fg=t["muted"])
        for lbl in getattr(self, "_card_value_labels", []):
            lbl.configure(bg=t["panel2"], fg=t["accent"])

        # ---- 速率折线图 ----
        c = self.rate_canvas
        c.configure(bg=t["panel"])
        c.delete("all")
        w = max(100, c.winfo_width())
        h = max(80, c.winfo_height())
        pad_l, pad_r, pad_t, pad_b = 48, 16, 16, 26
        gw, gh = w - pad_l - pad_r, h - pad_t - pad_b
        series = snap["series"]
        max_v = max((s[0] for s in series), default=0)
        max_v = max(max_v, 10)

        # 网格线
        for i in range(5):
            y = pad_t + gh - gh * (i / 4.0)
            val = max_v * (i / 4.0)
            c.create_line(pad_l, y, w - pad_r, y, fill=t["border"], dash=(2, 4))
            c.create_text(pad_l - 6, y, text=f"{int(val)}", anchor="e", fill=t["muted"], font=("微软雅黑", 8))

        # 折线与底部半透明填充柱
        pts = []
        n = len(series)
        for i, s in enumerate(series):
            x = pad_l + gw * (i / max(1, n - 1))
            y = pad_t + gh - gh * (s[0] / max_v)
            pts.append((x, y))
        # 柱形填充（每 2 个点画一根细柱形成面积感）
        bar_w = max(1.0, gw / n * 0.8)
        for i, (x, y) in enumerate(pts):
            if s_val := series[i][0]:
                c.create_rectangle(x - bar_w / 2, y, x + bar_w / 2, pad_t + gh, outline="", fill=t["panel2"])
        if len(pts) >= 2:
            flat = [coord for pt in pts for coord in pt]
            c.create_line(*flat, fill=t["accent"], width=2, smooth=True)
        last_v = series[-1][0] if series else 0
        c.create_text(w - pad_r - 4, pad_t - 6, text=f"峰值: {max_v} pps", anchor="ne", fill=t["muted"], font=("微软雅黑", 8))

        # ---- 协议分布横条 ----
        pc = self.proto_canvas
        pc.configure(bg=t["panel"])
        pc.delete("all")
        proto_items = sorted(snap["proto_pkts"].items(), key=lambda kv: kv[1], reverse=True)[:5]
        total_p = sum(snap["proto_pkts"].values()) or 1
        pw = max(200, pc.winfo_width())
        row_h = 21
        for i, (proto, cnt) in enumerate(proto_items):
            y = 4 + i * row_h
            pct = cnt / total_p * 100.0
            color = t["proto"].get(proto, t["proto"]["OTHER"])
            pc.create_text(8, y + 7, text=proto, anchor="w", fill=t["text"], font=("微软雅黑", 9, "bold"))
            bx0, bx1 = 88, pw - 150
            bw = max(2, (bx1 - bx0) * (cnt / max(1, proto_items[0][1])))
            pc.create_rectangle(bx0, y, bx1, y + 13, outline="", fill=t["panel2"])
            pc.create_rectangle(bx0, y, bx0 + bw, y + 13, outline="", fill=color)
            pc.create_text(pw - 8, y + 7, text=f"{cnt:,} ({pct:.1f}%)", anchor="e", fill=t["muted"], font=("微软雅黑", 9))

        # ---- Top 排行表格 ----
        def fill_top(key, rows):
            tv, cols = self.top_trees[key]
            tv.delete(*tv.get_children())
            for rank, (name, val, cnt) in enumerate(rows, 1):
                tv.insert("", "end", values=(rank, name, val, f"{cnt:,}"))

        proc_rows = [(name, fmt_bytes(b), snap["proc_pkts"].get(name, 0)) for name, b in snap["proc_top"]]
        fill_top("proc", proc_rows)

        flow_rows = []
        for fk, b in snap["flow_top"]:
            (proto, (a_ip, a_p), (b_ip, b_p)) = fk
            label = f"{a_ip}:{a_p} ↔ {b_ip}:{b_p}"
            flow_rows.append((label, fmt_bytes(b), snap["flow_pkts"].get(fk, 0)))
        fill_top("flow", flow_rows)

        # 源 IP 包数用字节比例估算或直接展示流量即可
        src_rows = [(ip, fmt_bytes(b), 0) for ip, b in snap["src_top"]]
        fill_top("src", src_rows)

    # ==================================================================
    # 选择、详情与右键菜单
    # ==================================================================
    def _current_selected_pkt(self):
        sel = self.tree.selection()
        if not sel:
            return None
        try:
            return self.by_no.get(int(sel[-1]))
        except Exception:
            return None

    def _get_selected_packets(self):
        out = []
        for iid in self.tree.selection():
            try:
                p = self.by_no.get(int(iid))
            except Exception:
                p = None
            if p is not None:
                out.append(p)
        return out

    def _on_select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        p = self._current_selected_pkt()
        if p is None:
            return
        self.selected_no = p.no
        self.detail_title_var.set(f"数据包 #{p.no}  |  {p.proto}  |  {p.src}:{p.sport} → {p.dst}:{p.dport}  |  进程: {p.process}  |  长度: {p.length} 字节")
        dtxt = p.detail_text()
        self.detail_txt.configure(state="normal")
        self.detail_txt.delete("1.0", "end")
        self.detail_txt.insert("end", dtxt)
        # 给【】小节标题高亮
        import re
        for m in re.finditer(r"【[^】]+】", dtxt):
            line_no = dtxt.count("\n", 0, m.start()) + 1
            col_start = m.start() - (dtxt.rfind("\n", 0, m.start()) + 1)
            self.detail_txt.tag_add("sec", f"{line_no}.{col_start}", f"{line_no}.{col_start + len(m.group(0))}")
        self.detail_txt.configure(state="disabled")

        self.hex_txt.configure(state="normal")
        self.hex_txt.delete("1.0", "end")
        self.hex_txt.insert("end", f"完整以太网帧（共 {len(p.raw)} 字节）\n格式：偏移量  十六进制字节（每 8 字节分组）  ASCII 可打印字符\n\n" + hex_dump(p.raw))
        self.hex_txt.configure(state="disabled")

        self.pay_txt.configure(state="normal")
        self.pay_txt.delete("1.0", "end")
        self.pay_txt.insert("end", p.payload_text_view())
        self.pay_txt.configure(state="disabled")

    def _set_detail_texts(self, text):
        for txt in (self.detail_txt, self.hex_txt, self.pay_txt):
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("end", text)
            txt.configure(state="disabled")

    def _on_double_click(self, _e=None):
        p = self._current_selected_pkt()
        if p:
            PacketDetailWindow(self, self, p)

    def _show_context_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if iid and iid not in self.tree.selection():
            self.tree.selection_set(iid)
        self._configure_menus_colors()
        try:
            self.ctx_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.ctx_menu.grab_release()

    def _ctx_open_window(self):
        p = self._current_selected_pkt()
        if p:
            PacketDetailWindow(self, self, p)

    def _ctx_follow_stream(self):
        self.follow_stream(self._current_selected_pkt())

    def follow_stream(self, p):
        if p is None:
            return
        if p.flow_id is None:
            messagebox.showinfo("无法追踪", "该数据包不是 TCP/UDP 传输层报文，没有可追踪的会话流。")
            return
        StreamWindow(self, self.theme, p, self.packets)

    def _copy_field(self, field):
        p = self._current_selected_pkt()
        if not p:
            return
        val = p.src if field == "src" else p.dst
        self.clipboard_clear()
        self.clipboard_append(val)
        self.status_var.set(f"已复制 IP 到剪贴板：{val}")

    def _ctx_copy_row(self):
        p = self._current_selected_pkt()
        if not p:
            return
        line = "  ".join(str(v) for v in p.row_values())
        self.clipboard_clear()
        self.clipboard_append(line)
        self.status_var.set("已复制整行摘要到剪贴板")

    def _ctx_filter_field(self, field):
        p = self._current_selected_pkt()
        if not p:
            return
        val = p.src if field == "src" else p.dst
        self._set_filter_expr(f"{field}:{val}")

    def _ctx_filter_host(self):
        p = self._current_selected_pkt()
        if not p:
            return
        self._set_filter_expr(f"(ip:{p.src})")

    def _ctx_exclude_ip(self, field):
        p = self._current_selected_pkt()
        if not p:
            return
        val = p.src if field == "src" else p.dst
        self._set_filter_expr(f"!{field}:{val}")

    def _ctx_filter_proc(self):
        p = self._current_selected_pkt()
        if not p or p.process in ("-", "未知"):
            messagebox.showinfo("无法按进程过滤", "该数据包未识别到关联进程。")
            return
        pname = p.process
        if " " in pname:
            pname = pname.split()[0]
        self._set_filter_expr(f"proc:{pname}")

    def _mark_selected(self, mark_tag):
        for p in self._get_selected_packets():
            p.mark = mark_tag
            iid = str(p.no)
            if self.tree.exists(iid):
                self.tree.item(iid, tags=self._tags_for(p))

    def _copy_detail(self):
        txt = self.detail_txt.get("1.0", "end-1c")
        if txt.strip():
            self.clipboard_clear()
            self.clipboard_append(txt)
            self.status_var.set("详情文本已复制到剪贴板")

    # ==================================================================
    # 导出与导入
    # ==================================================================
    def _target_packets(self, only_selected=False, filtered=True):
        if only_selected:
            return self._get_selected_packets()
        if filtered:
            return [p for p in self.packets if self.filter_fn(p)]
        return list(self.packets)

    def export_pcap(self, only_selected=False):
        if self.exporting:
            messagebox.showinfo("请稍候", "已有导出任务正在执行，请等待完成。")
            return
        pkts = self._target_packets(only_selected=only_selected, filtered=True)
        if not pkts and only_selected:
            messagebox.showinfo("未选中数据包", "请先在表格中选中要导出的数据包。")
            return
        if not pkts:
            messagebox.showinfo("没有可导出的数据", "当前没有符合条件的数据包可导出。")
            return

        path = filedialog.asksaveasfilename(
            title="导出 PCAP 抓包文件",
            defaultextension=".pcap",
            initialfile=f"DragonEye_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap",
            filetypes=[("Wireshark 抓包文件", "*.pcap"), ("所有文件", "*.*")],
        )
        if not path:
            return

        # 优化：导出全部且无显示过滤且开启过实时落盘时，直接复制磁盘完整文件（包含被淘汰历史包且瞬间完成）
        eng = self.engine
        temp_pcap = eng.temp_pcap if eng else None
        is_full_unfiltered = (not only_selected) and (not self.filter_expr) and (self.evicted_total == 0)

        self.exporting = True
        self.status_var.set("正在后台写入 PCAP 文件…")

        def work():
            if is_full_unfiltered and temp_pcap and os.path.exists(temp_pcap):
                # 注意：抓包进行中时临时文件仍在追加，因此仅在已停止时直接复制保证完整一致
                if not self.capturing:
                    shutil.copyfile(temp_pcap, path)
                    cnt = sum(1 for _ in RawPcapReader(path))
                    size_str = fmt_bytes(os.path.getsize(path))
                    return f"已成功导出完整抓包文件（共 {cnt:,} 个数据包，{size_str}）。\n保存位置：\n{path}\n\n可直接使用 Wireshark 打开。"
            writer = PcapWriter(path, append=False, sync=False)
            try:
                batch = []
                for p in pkts:
                    try:
                        batch.append(Ether(p.raw))
                    except Exception:
                        continue
                    if len(batch) >= 1000:
                        writer.write(batch)
                        batch = []
                if batch:
                    writer.write(batch)
            finally:
                writer.close()
            size_str = fmt_bytes(os.path.getsize(path))
            return f"已导出 {len(pkts):,} 个数据包到 PCAP 文件（{size_str}）。\n保存位置：\n{path}\n\n可直接用 Wireshark 打开分析。"

        self._run_background(work)

    def export_single_packet(self, p):
        if p is None:
            return
        path = filedialog.asksaveasfilename(defaultextension=".pcap", initialfile=f"packet_{p.no}.pcap", filetypes=[("PCAP 文件", "*.pcap")])
        if not path:
            return
        try:
            wrpcap(path, [Ether(p.raw)])
            messagebox.showinfo("导出成功", f"数据包 #{p.no} 已保存到：\n{path}")
        except Exception as e:
            messagebox.showerror("导出失败", str(e))

    def export_csv(self):
        if self.exporting:
            messagebox.showinfo("请稍候", "已有导出任务正在执行，请等待完成。")
            return
        pkts = self._target_packets(only_selected=False, filtered=True)
        if not pkts:
            messagebox.showinfo("没有数据", "当前没有符合过滤条件的数据包可导出。")
            return
        path = filedialog.asksaveasfilename(
            title="导出 CSV 表格",
            defaultextension=".csv",
            initialfile=f"DragonEye_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            filetypes=[("CSV 表格文件（Excel 兼容）", "*.csv")],
        )
        if not path:
            return
        self.exporting = True
        self.status_var.set("正在后台导出 CSV…")

        def work():
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["序号", "捕获时间", "源IP", "源归属地", "源端口", "目的IP", "目的归属地", "目的端口", "协议", "长度(字节)", "关联进程", "摘要信息", "源MAC", "目的MAC"])
                for p in pkts:
                    w.writerow([p.no, p.time, p.src, p.src_geo, p.sport, p.dst, p.dst_geo, p.dport, p.proto, p.length, p.process, p.info, p.src_mac, p.dst_mac])
            return f"已导出 {len(pkts):,} 行数据到 CSV 文件：\n{path}\n\n文件采用 UTF-8 BOM 编码，可直接用 Excel 双击打开且中文不乱码。"

        self._run_background(work)

    def export_sqlite(self):
        if self.exporting:
            messagebox.showinfo("请稍候", "已有导出任务正在执行，请等待完成。")
            return
        pkts = self._target_packets(only_selected=False, filtered=True)
        if not pkts:
            messagebox.showinfo("没有数据", "当前没有符合过滤条件的数据包可导出。")
            return
        path = filedialog.asksaveasfilename(
            title="导出 SQLite 数据库",
            defaultextension=".db",
            initialfile=f"DragonEye_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db",
            filetypes=[("SQLite 数据库文件", "*.db"), ("所有文件", "*.*")],
        )
        if not path:
            return
        self.exporting = True
        self.status_var.set("正在后台批量写入 SQLite 数据库…")

        def work():
            db = PacketDB(path)
            try:
                for i in range(0, len(pkts), 2000):
                    db.insert_batch(pkts[i:i + 2000])
            finally:
                db.close()
            return f"已将 {len(pkts):,} 条记录批量写入 SQLite 数据库：\n{path}\n\n表名: packets（包含原始报文十六进制 raw_hex 字段，便于后续深度还原分析）"

        self._run_background(work)

    def export_html_report(self):
        if self.exporting:
            messagebox.showinfo("请稍候", "已有导出任务正在执行，请等待完成。")
            return
        pkts = self._target_packets(only_selected=False, filtered=True)
        if not pkts:
            messagebox.showinfo("没有数据", "当前没有数据包可生成报告。")
            return
        path = filedialog.asksaveasfilename(
            title="保存 HTML 分析报告",
            defaultextension=".html",
            initialfile=f"DragonEye报告_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
            filetypes=[("HTML 网页报告", "*.html")],
        )
        if not path:
            return
        self.exporting = True
        self.status_var.set("正在生成 HTML 分析报告…")
        iface_label = self.iface_var.get()
        bpf = self.bpf_entry.get_value() or "全部流量"
        filter_expr = self.filter_expr or "（无）"

        def work():
            html_text = build_html_report(pkts, self.stats.snapshot(), iface_label, bpf, filter_expr)
            with open(path, "w", encoding="utf-8") as f:
                f.write(html_text)
            return f"HTML 分析报告已生成：\n{path}\n\n报告包含：流量概览、协议分布图、进程流量 TOP20、会话 TOP20、IP 排行及明细样本。\n可直接双击用浏览器打开。"

        self._run_background(work)

    def open_temp_folder(self):
        folder = tempfile.gettempdir()
        try:
            os.startfile(folder)
        except Exception as e:
            messagebox.showinfo("临时目录位置", f"临时文件保存目录为：\n{folder}\n\n（自动打开失败：{e}）")

    def _run_background(self, fn):
        def runner():
            try:
                msg = fn()
                self.gui_q.put(("export_done", msg))
            except Exception:
                self.gui_q.put(("export_error", traceback.format_exc()))
        threading.Thread(target=runner, daemon=True).start()

    def open_pcap_offline(self):
        if self.capturing:
            messagebox.showinfo("请先停止抓包", "离线导入分析前，请先点击“停止抓包”结束当前实时抓包。")
            return
        if self.importing:
            messagebox.showinfo("正在导入", "已有离线文件正在导入，请稍候。")
            return
        path = filedialog.askopenfilename(
            title="选择要分析的 PCAP / PCAPNG 文件",
            filetypes=[("抓包文件", "*.pcap *.pcapng *.cap"), ("所有文件", "*.*")],
        )
        if not path:
            return

        choice = True
        if self.packets:
            choice = messagebox.askyesnocancel(
                "导入方式",
                f"即将导入离线文件：\n{path}\n\n"
                "点击“是”：清空当前列表后导入（推荐）\n"
                "点击“否”：追加到当前列表末尾\n"
                "点击“取消”：取消导入",
            )
        if choice is None:
            return
        self._start_offline_import(path, clear_first=bool(choice))

    def _start_offline_import(self, path, clear_first=True):
        choice = clear_first

        if choice:
            self.clear_packets()

        self.importing = True
        self.status_var.set(f"开始解析离线文件：{os.path.basename(path)}")

        def worker():
            reader = None
            total = 0
            try:
                reader = RawPcapReader(path)
                linktype = getattr(reader, "linktype", 1)
                batch = []
                last_report = time.time()
                for raw_bytes, pkt_info in reader:
                    ts = float(getattr(pkt_info, "time", time.time()) or time.time())
                    batch.append((bytes(raw_bytes), ts, linktype))
                    total += 1
                    if len(batch) >= 500:
                        self.parse_in_q.put(batch)
                        batch = []
                    if time.time() - last_report >= 0.5:
                        self.gui_q.put(("offline_progress", total))
                        last_report = time.time()
                if batch:
                    self.parse_in_q.put(batch)
            except Exception:
                self.gui_q.put(("error", f"读取 PCAP 文件失败：\n\n{traceback.format_exc()}"))
                self.importing = False
                return
            finally:
                try:
                    if reader is not None:
                        reader.close()
                except Exception:
                    pass
            # 精确等待解析队列全部消费完毕（且 pkts 已按 FIFO 顺序放入 gui_q）后再通知完成
            try:
                self.parse_in_q.join()
            except Exception:
                time.sleep(0.3)
            self.gui_q.put(("offline_done", (total, path)))

        threading.Thread(target=worker, daemon=True).start()


def build_html_report(pkts, snap, iface_label, bpf, filter_expr) -> str:
    """生成独立、美观的中文 HTML 分析报告（纯内联 CSS 与条形图）。"""
    total_bytes = sum(p.length for p in pkts) or 1
    total_pkts = len(pkts)

    def bar_row(label, val_text, pct, color="#0d9488"):
        return (
            f'<tr><td class="lbl">{html.escape(str(label))}</td>'
            f'<td class="barcell"><div class="bar" style="width:{pct:.1f}%;background:{color}"></div></td>'
            f'<td class="val">{html.escape(val_text)}</td><td class="pct">{pct:.1f}%</td></tr>'
        )

    proto_counter = Counter(p.proto for p in pkts)
    proto_bytes_counter = Counter()
    proc_counter = Counter()
    proc_bytes_counter = Counter()
    flow_counter = Counter()
    flow_bytes_counter = Counter()
    src_counter = Counter()
    dst_counter = Counter()
    src_geo_counter = Counter()
    dst_geo_counter = Counter()
    for p in pkts:
        proto_bytes_counter[p.proto] += p.length
        if p.process not in ("-", "未知", ""):
            proc_counter[p.process] += 1
            proc_bytes_counter[p.process] += p.length
        if p.flow_id:
            flow_counter[p.flow_id] += 1
            flow_bytes_counter[p.flow_id] += p.length
        src_counter[p.src] += p.length
        dst_counter[p.dst] += p.length
        if p.src_geo and p.src_geo != "-":
            src_geo_counter[p.src_geo] += p.length
        if p.dst_geo and p.dst_geo != "-":
            dst_geo_counter[p.dst_geo] += p.length

    proto_rows_html = "".join(
        bar_row(k, f"{proto_bytes_counter[k] and fmt_bytes(proto_bytes_counter[k]) or '0 B'} / {v:,} 包", v / total_pkts * 100, "#2563eb")
        for k, v in proto_counter.most_common(12)
    )

    proc_rows = "".join(
        f"<tr><td>{i}</td><td>{html.escape(name)}</td><td>{fmt_bytes(b)}</td><td>{proc_counter[name]:,}</td></tr>"
        for i, (name, b) in enumerate(proc_bytes_counter.most_common(20), 1)
    ) or '<tr><td colspan="4">未关联到具体进程（可能为网络底层流量或权限受限）</td></tr>'

    flow_rows_list = []
    for fk, b in flow_bytes_counter.most_common(20):
        _, (ip1, p1), (ip2, p2) = fk
        flow_rows_list.append(f"<tr><td>{html.escape(f'{ip1}:{p1} ↔ {ip2}:{p2}')}</td><td>{fmt_bytes(b)}</td><td>{flow_counter[fk]:,}</td></tr>")
    flow_rows_html = "".join(flow_rows_list) or '<tr><td colspan="3">无会话数据</td></tr>'

    src_html = "".join(
        f"<tr><td>{i}</td><td>{html.escape(ip)}</td><td>{fmt_bytes(b)}</td></tr>"
        for i, (ip, b) in enumerate(src_counter.most_common(15), 1)
    )
    dst_html = "".join(
        f"<tr><td>{i}</td><td>{html.escape(ip)}</td><td>{fmt_bytes(b)}</td></tr>"
        for i, (ip, b) in enumerate(dst_counter.most_common(15), 1)
    )

    sgeo_html = "".join(
        f"<tr><td>{i}</td><td>{html.escape(g)}</td><td>{fmt_bytes(b)}</td></tr>"
        for i, (g, b) in enumerate(src_geo_counter.most_common(15), 1)
    ) or '<tr><td colspan="3">暂无归属地数据</td></tr>'
    dgeo_html = "".join(
        f"<tr><td>{i}</td><td>{html.escape(g)}</td><td>{fmt_bytes(b)}</td></tr>"
        for i, (g, b) in enumerate(dst_geo_counter.most_common(15), 1)
    ) or '<tr><td colspan="3">暂无归属地数据</td></tr>'

    sample_rows = "".join(
        f"<tr><td>{p.no}</td><td>{html.escape(p.time)}</td><td>{html.escape(p.src)}:{p.sport}</td><td>{html.escape(p.src_geo)}</td>"
        f"<td>{html.escape(p.dst)}:{p.dport}</td><td>{html.escape(p.dst_geo)}</td>"
        f'<td><span class="badge">{html.escape(p.proto)}</span></td><td>{p.length}</td><td>{html.escape(p.process)}</td><td>{html.escape(p.info)}</td></tr>'
        for p in pkts[:300]
    )

    now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>DragonEye 龙睛 · 网络流量分析报告</title>
<style>
  body {{ font-family: "Microsoft YaHei", "微软雅黑", sans-serif; background: #f3f6fb; color: #1e293b; margin: 0; padding: 28px; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; color: #0f766e; }}
  .sub {{ color: #64748b; margin-bottom: 20px; font-size: 14px; }}
  .cards {{ display: flex; flex-wrap: wrap; gap: 14px; margin-bottom: 24px; }}
  .card {{ flex: 1; min-width: 170px; background: #fff; border-radius: 12px; padding: 16px 20px; box-shadow: 0 2px 10px rgba(15,23,42,.06); }}
  .card .t {{ font-size: 13px; color: #64748b; }}
  .card .v {{ font-size: 24px; font-weight: bold; color: #0d9488; margin-top: 6px; }}
  .box {{ background: #fff; border-radius: 12px; padding: 20px 24px; margin-bottom: 22px; box-shadow: 0 2px 10px rgba(15,23,42,.06); overflow-x: auto; }}
  h2 {{ margin: 0 0 14px; font-size: 18px; color: #0f172a; border-left: 4px solid #0d9488; padding-left: 10px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th {{ text-align: left; background: #f1f5f9; color: #475569; padding: 9px 10px; border-bottom: 2px solid #e2e8f0; white-space: nowrap; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #eef2f7; vertical-align: middle; }}
  .barcell {{ width: 40%; }}
  .bar {{ height: 14px; border-radius: 4px; }}
  .val, .pct {{ white-space: nowrap; text-align: right; font-variant-numeric: tabular-nums; }}
  .badge {{ background: #e0f2fe; color: #0369a1; padding: 2px 8px; border-radius: 10px; font-size: 12px; font-weight: bold; }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
  .meta {{ background: #f8fafc; padding: 12px 16px; border-radius: 8px; font-size: 13px; line-height: 1.8; margin-bottom: 20px; }}
  @media (max-width: 800px) {{ .grid2 {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<div class="wrap">
  <h1>🐉 DragonEye 龙睛 · 网络流量分析报告</h1>
  <div class="sub">生成时间：{html.escape(now_s)} ｜ 报告工具：DragonEye-Sniffer v{APP_VERSION}</div>
  <div class="meta">
    <b>分析数据包数：</b>{total_pkts:,} 个　|　<b>分析总字节数：</b>{fmt_bytes(total_bytes)}<br>
    <b>抓包接口：</b>{html.escape(iface_label)}　|　<b>BPF 抓包过滤：</b>{html.escape(bpf)}<br>
    <b>当前显示过滤条件：</b>{html.escape(filter_expr)}
  </div>

  <div class="cards">
    <div class="card"><div class="t">数据包总数</div><div class="v">{total_pkts:,}</div></div>
    <div class="card"><div class="t">总流量大小</div><div class="v">{fmt_bytes(total_bytes)}</div></div>
    <div class="card"><div class="t">协议种类数</div><div class="v">{len(proto_counter)}</div></div>
    <div class="card"><div class="t">关联进程数</div><div class="v">{len(proc_counter)}</div></div>
    <div class="card"><div class="t">双向会话数</div><div class="v">{len(flow_counter)}</div></div>
  </div>

  <div class="box">
    <h2>一、协议分布统计（按包数占比）</h2>
    <table>
      <thead><tr><th>协议类型</th><th>占比图示</th><th>流量 / 包数</th><th>百分比</th></tr></thead>
      <tbody>{proto_rows_html}</tbody>
    </table>
  </div>

  <div class="box">
    <h2>二、进程流量排行榜 TOP 20</h2>
    <table>
      <thead><tr><th>排名</th><th>进程名称</th><th>流量</th><th>数据包数</th></tr></thead>
      <tbody>{proc_rows}</tbody>
    </table>
  </div>

  <div class="box">
    <h2>三、通信会话流量排行榜 TOP 20</h2>
    <table>
      <thead><tr><th>双向通信端点</th><th>总流量</th><th>数据包数</th></tr></thead>
      <tbody>{flow_rows_html}</tbody>
    </table>
  </div>

  <div class="grid2">
    <div class="box">
      <h2>四、源 IP 发送流量 TOP 15</h2>
      <table><thead><tr><th>排名</th><th>源 IP</th><th>发送字节</th></tr></thead><tbody>{src_html}</tbody></table>
    </div>
    <div class="box">
      <h2>五、目的 IP 接收流量 TOP 15</h2>
      <table><thead><tr><th>排名</th><th>目的 IP</th><th>接收字节</th></tr></thead><tbody>{dst_html}</tbody></table>
    </div>
  </div>

  <div class="grid2">
    <div class="box">
      <h2>六、源 IP 归属地流量 TOP 15</h2>
      <table><thead><tr><th>排名</th><th>源归属地</th><th>发送流量</th></tr></thead><tbody>{sgeo_html}</tbody></table>
    </div>
    <div class="box">
      <h2>七、目的 IP 归属地流量 TOP 15</h2>
      <table><thead><tr><th>排名</th><th>目的归属地</th><th>接收流量</th></tr></thead><tbody>{dgeo_html}</tbody></table>
    </div>
  </div>

  <div class="box">
    <h2>八、数据包明细样本（前 300 条）</h2>
    <table>
      <thead><tr><th>序号</th><th>时间</th><th>源地址:端口</th><th>源归属地</th><th>目的地址:端口</th><th>目的归属地</th><th>协议</th><th>长度</th><th>进程</th><th>摘要信息</th></tr></thead>
      <tbody>{sample_rows}</tbody>
    </table>
  </div>
</div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# 程序入口
# ---------------------------------------------------------------------------
def main():
    # Windows 高 DPI 缩放清晰化（避免界面模糊）
    try:
        if os.name == "nt":
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    if not is_admin():
        print("提示：当前未以管理员权限运行，抓包功能可能受限，可在软件界面右上角点击“以管理员身份重启”。")

    app = SnifferApp()

    # 支持命令行传入 --offline 文件路径，或直接传入 .pcap/.pcapng 文件（可设为文件“打开方式”）
    offline_file = None
    argv = sys.argv[1:]
    if "--offline" in argv:
        idx = argv.index("--offline")
        if idx + 1 < len(argv):
            offline_file = argv[idx + 1]
    elif argv:
        cand = argv[0]
        if cand.lower().endswith((".pcap", ".pcapng", ".cap")) and os.path.isfile(cand):
            offline_file = cand

    if offline_file and os.path.isfile(offline_file):
        offline_abs = os.path.abspath(offline_file)
        app.after(700, lambda: app._start_offline_import(offline_abs, clear_first=True))
        app.status_var.set(f"准备自动导入离线抓包文件：{os.path.basename(offline_abs)}")

    app.mainloop()


if __name__ == "__main__":
    main()
