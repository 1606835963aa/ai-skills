#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
跨平台（macOS / Windows / Linux）全盘三档只读硬盘扫描与清理诊断引擎 v3
零第三方依赖（仅使用 Python 3.9+ 标准库），多线程极速扫描，APFS/NTFS 物理占用校准，100% 安全只读。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import datetime
import glob
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import string
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

if platform.system() == "Windows":
    try:
        import winreg  # type: ignore
    except ImportError:
        winreg = None
else:
    winreg = None


IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"
UNIT_BASE = 1024 if IS_WINDOWS else 1000
MB_UNIT = UNIT_BASE * UNIT_BASE
GB_UNIT = UNIT_BASE * UNIT_BASE * UNIT_BASE

TIER_NAMES = {
    1: "第 1 档 · 轻量快清",
    2: "第 2 档 · 深度扫雷",
    3: "第 3 档 · 终极全盘优化",
}

# 默认不限时长（0 = 完整扫完所有选中盘符）；用户如需限时可显式传 --timeout <秒数>
TIER_DEFAULT_TIMEOUTS = {
    1: 0.0,
    2: 0.0,
    3: 0.0,
}

# 分类配色与元信息（供仪表盘 Apple 风格分类条与总表展示）
CATEGORIES_META: Dict[str, Dict[str, str]] = {
    "chat": {"name": "聊天与社交软件", "icon": "💬", "color": "#f59e0b"},
    "cache": {"name": "系统与应用缓存", "icon": "🧹", "color": "#10b981"},
    "downloads": {"name": "下载与安装包", "icon": "📥", "color": "#06b6d4"},
    "trash": {"name": "回收站 / 废纸篓", "icon": "🗑️", "color": "#22c55e"},
    "dev": {"name": "开发与 AI 模型缓存", "icon": "🛠️", "color": "#8b5cf6"},
    "media": {"name": "影音与创意素材", "icon": "🎬", "color": "#ec4899"},
    "apps": {"name": "应用程序与系统", "icon": "⚙️", "color": "#ef4444"},
    "docs": {"name": "个人文档与桌面", "icon": "📁", "color": "#3b82f6"},
    "other": {"name": "其他目录与数据", "icon": "📦", "color": "#64748b"},
}

RISK_LABELS = {
    "safe": "放心清理",
    "caution": "确认后清",
    "protected": "千万别动",
}

KIND_LABELS = {
    "cache": "缓存日志",
    "trash": "回收站",
    "downloads": "下载目录",
    "orphan": "软件残留",
    "duplicate": "重复文件",
    "stale": "长期吃灰",
    "large_file": "超大单文件",
    "caution_dir": "用户/应用目录",
    "protected": "系统/核心保护",
}

# 常见软件/目录名 -> (中文人话名称, 分类, 风险等级, 人话解释, 清理建议)
APP_KNOWLEDGE: Dict[str, Tuple[str, str, str, str, str]] = {
    "google": (
        "Chrome 浏览器缓存",
        "cache",
        "safe",
        "Chrome 浏览器上网积累的网页缓存、图片和更新包，清理后不影响书签和密码。",
        "可在 Chrome 设置 -> 隐私和安全 -> 清除浏览数据中清理，或关闭浏览器后删除缓存目录。",
    ),
    "chrome": (
        "Chrome 浏览器数据/缓存",
        "cache",
        "safe",
        "Chrome 浏览器产生的网页缓存、多媒体预加载与旧版本更新文件。",
        "可在浏览器设置中一键清除缓存，不影响书签、密码和扩展。",
    ),
    "microsoft": (
        "微软办公 / Edge 缓存",
        "cache",
        "safe",
        "Edge 浏览器或 Office 产生的临时缓存文件，删掉后软件会自动重建。",
        "关闭 Edge / Office 后可安全清理缓存子目录。",
    ),
    "edge": (
        "Edge 浏览器缓存",
        "cache",
        "safe",
        "Edge 浏览器的网页与多媒体缓存，清理不影响收藏夹。",
        "可在 Edge 设置中清理缓存，或关闭浏览器后清理。",
    ),
    "firefox": (
        "Firefox 浏览器缓存",
        "cache",
        "safe",
        "火狐浏览器上网留下的网页与视频缓存，清理不影响书签和账号。",
        "在 Firefox 设置 -> 隐私与安全 -> 清除缓存即可。",
    ),
    "arc": (
        "Arc 浏览器缓存",
        "cache",
        "safe",
        "Arc 浏览器的页面缓存与更新残留，清理不影响空间和书签。",
        "关闭 Arc 后可安全清理其 Cache 子目录。",
    ),
    "brave": (
        "Brave 浏览器缓存",
        "cache",
        "safe",
        "Brave 浏览器的临时网页与媒体缓存。",
        "在 Brave 设置中清理缓存即可。",
    ),
    "tencent": (
        "腾讯系软件数据/缓存",
        "chat",
        "caution",
        "微信、QQ、腾讯会议等软件的数据或缓存，可能包含聊天图片和接收文件。",
        "强烈建议打开对应软件的「设置 -> 存储空间」清理缓存，不要整目录暴力删除。",
    ),
    "wechat": (
        "微信聊天记录与缓存",
        "chat",
        "caution",
        "微信电脑端自动下载的图片、视频、文件和小程序缓存，通常是最占硬盘的元凶。",
        "打开电脑微信 -> 左下角菜单 -> 设置 -> 文件管理 / 存储空间管理，只清缓存保留聊天记录。",
    ),
    "xwechat": (
        "新版微信 4.0 数据与缓存",
        "chat",
        "caution",
        "新版微信（4.0+）存放聊天附件、视频和缓存的目录，体积增长非常快。",
        "打开微信 -> 设置 -> 账号与存储 -> 存储空间管理，只清理缓存和过期视频，切勿直接删整个目录。",
    ),
    "wxwork": (
        "企业微信聊天文件与缓存",
        "chat",
        "caution",
        "企业微信自动接收的工作文档、图片、录屏与群聊缓存。",
        "在企业微信「设置 -> 文档/文件管理 -> 清理缓存」中安全释放。",
    ),
    "wework": (
        "企业微信数据与缓存",
        "chat",
        "caution",
        "企业微信日常办公积累的媒体附件与缓存。",
        "建议在软件内设置清理缓存，重要工作文件先备份。",
    ),
    "qq": (
        "QQ 聊天文件与缓存",
        "chat",
        "caution",
        "QQ 接收的图片、群视频、表情包和临时缓存文件。",
        "打开 QQ -> 设置 -> 存储管理 -> 一键清理缓存，重要文件先另存。",
    ),
    "dingtalk": (
        "钉钉办公缓存与文件",
        "chat",
        "caution",
        "钉钉群里的图片、会议缓存及接收的工作文件。",
        "在钉钉「设置 -> 通用 -> 清理缓存」中安全释放，不要误删工作文档。",
    ),
    "feishu": (
        "飞书缓存与本地文件",
        "chat",
        "caution",
        "飞书日常办公产生的离线缓存和附件。",
        "在飞书「设置 -> 通用 -> 清除缓存」里清理即可。",
    ),
    "lark": (
        "飞书 / Lark 缓存",
        "chat",
        "caution",
        "飞书客户端的离线缓存、日志与媒体预加载文件。",
        "在客户端设置中清理缓存即可，不会影响云端文档。",
    ),
    "telegram": (
        "Telegram 媒体缓存",
        "chat",
        "safe",
        "Telegram 浏览群组自动下载的视频和图片缓存，云端均有保存。",
        "在 Telegram 设置 -> 高级 -> 管理本地存储 -> 一键清除缓存。",
    ),
    "whatsapp": (
        "WhatsApp 聊天媒体缓存",
        "chat",
        "caution",
        "WhatsApp 桌面端本地缓存的图片与视频附件。",
        "在软件内按对话管理存储空间，确认重要文件已备份后再清。",
    ),
    "slack": (
        "Slack 办公缓存",
        "cache",
        "safe",
        "Slack 聊天图片与网页缓存。",
        "在 Slack 菜单 -> 帮助 -> 疑难解答 -> 清除缓存并重启。",
    ),
    "discord": (
        "Discord 语音与图片缓存",
        "cache",
        "safe",
        "Discord 浏览频道积累的图片视频缓存。",
        "关闭 Discord 后可安全清理 Cache 目录。",
    ),
    "teams": (
        "Microsoft Teams 缓存",
        "cache",
        "safe",
        "Teams 会议与聊天的离线网页和媒体缓存。",
        "退出 Teams 后可安全清空 Cache 目录。",
    ),
    "zoom": (
        "Zoom 会议录制与缓存",
        "media",
        "caution",
        "会议本地录屏文件与临时缓存。",
        "检查是否有不再需要的旧会议录像。",
    ),
    "jianying": (
        "剪映草稿与渲染缓存",
        "media",
        "caution",
        "剪映剪辑视频时生成的代理素材、渲染缓存和历史草稿，单条视频就能吃掉几十 GB。",
        "打开剪映 -> 设置 -> 清理缓存；已导出且不再修改的老项目草稿可在软件内删除。",
    ),
    "剪映": (
        "剪映草稿与视频工程",
        "media",
        "caution",
        "剪映项目草稿、代理视频和渲染缓存，非常占空间。",
        "在剪映内清理缓存，已发布不再修改的旧草稿可删除或移至外接盘。",
    ),
    "capcut": (
        "CapCut / 剪映缓存与草稿",
        "media",
        "caution",
        "视频剪辑产生的渲染缓存、特效素材与工程草稿。",
        "优先在软件设置里清空缓存，确认导出无误的旧草稿再删除。",
    ),
    "adobe": (
        "Adobe 创意软件媒体缓存",
        "media",
        "safe",
        "PR / AE / PS 等软件自动生成的预览渲染和媒体缓存文件，删掉不影响工程文件。",
        "在 Adobe 软件首选项 -> 媒体缓存中清理，或关闭软件后清空 Media Cache 目录。",
    ),
    "davinci": (
        "达芬奇调色缓存与代理",
        "media",
        "caution",
        "DaVinci Resolve 生成的渲染缓存（CacheClip）与优化媒体，体积极易爆涨。",
        "在达芬奇菜单「回放 -> 删除渲染缓存」清理已完工项目的缓存。",
    ),
    "final cut": (
        "Final Cut Pro 剪辑资源库",
        "media",
        "caution",
        "FCPX 资源库内的渲染文件和代理媒体常占几十上百 GB。",
        "在 Final Cut Pro 选中资源库 -> 文件 -> 删除生成的资源库文件（只删渲染与代理，不丢素材）。",
    ),
    "obs": (
        "OBS 录屏与推流素材",
        "media",
        "caution",
        "OBS Studio 录制的本地高清视频文件。",
        "排查旧录屏文件，已完成剪辑的原始录屏可归档或删除。",
    ),
    "blender": (
        "Blender 3D 工程与缓存",
        "media",
        "caution",
        "3D 建模贴图、物理烘焙缓存与渲染输出。",
        "清理旧项目烘焙缓存，保留 .blend 源文件。",
    ),
    "figma": (
        "Figma 设计客户端缓存",
        "cache",
        "safe",
        "Figma 桌面客户端本地离线缓存，设计稿都在云端保存。",
        "退出 Figma 后可安全清理缓存目录。",
    ),
    "notion": (
        "Notion 笔记本地缓存",
        "cache",
        "safe",
        "Notion 客户端离线缓存文件，笔记均同步在云端。",
        "在 Notion 菜单选择「帮助 -> 疑难解答 -> 重置并清空缓存」。",
    ),
    "docker": (
        "Docker 镜像与虚拟磁盘",
        "dev",
        "caution",
        "Docker 容器和旧版本镜像占用的虚拟硬盘（Docker.raw / vhdx），常常不知不觉涨到几十 GB。",
        "在终端运行 docker system prune -a 清理无用镜像和构建缓存，不要直接删虚拟磁盘文件。",
    ),
    "homebrew": (
        "Homebrew 安装包缓存",
        "dev",
        "safe",
        "用 brew 安装/升级软件后遗留的旧版本压缩包缓存，完全可以放心清理。",
        "在终端运行 brew cleanup 即可一键安全释放。",
    ),
    "pip": (
        "Python pip 下载缓存",
        "dev",
        "safe",
        "安装 Python 库时留下的离线安装包缓存，清理不影响已安装的程序。",
        "可放心删除该缓存目录，或运行 pip cache purge。",
    ),
    "uv": (
        "Python uv 包缓存",
        "dev",
        "safe",
        "uv 包管理工具缓存的 Python 依赖轮子，清理不影响已有虚拟环境。",
        "运行 uv cache clean 即可安全释放空间。",
    ),
    "npm": (
        "Node.js npm 包缓存",
        "dev",
        "safe",
        "前端/脚本工具下载依赖留下的本地缓存，删掉后需要时会自动重新拉取。",
        "可运行 npm cache clean --force 或直接清理缓存目录。",
    ),
    "pnpm": (
        "pnpm 全局依赖缓存",
        "dev",
        "safe",
        "pnpm 本地包存储缓存，包含已卸载项目的历史包。",
        "可运行 pnpm store prune 安全清理无用包。",
    ),
    "yarn": (
        "Yarn 依赖缓存",
        "dev",
        "safe",
        "Yarn 包管理工具留下的下载缓存。",
        "可运行 yarn cache clean 或直接清理。",
    ),
    "huggingface": (
        "HuggingFace AI 模型缓存",
        "dev",
        "caution",
        "本地下载的 AI 大模型权重文件，单个模型动辄几 GB 到几十 GB。",
        "打开目录核对哪些模型已经不用，挑不需要的模型文件夹删除。",
    ),
    "ollama": (
        "Ollama 本地大模型",
        "dev",
        "caution",
        "本地部署的大语言模型权重文件，非常占空间。",
        "建议在终端用 ollama list 查看并用 ollama rm <模型名> 删掉不用的模型。",
    ),
    "lm-studio": (
        "LM Studio 本地大模型",
        "dev",
        "caution",
        "LM Studio 下载的 GGUF 大模型权重文件。",
        "在 LM Studio 软件内「My Models」中删除不再使用的模型。",
    ),
    "lmstudio": (
        "LM Studio 本地大模型",
        "dev",
        "caution",
        "LM Studio 下载的本地大模型文件。",
        "在软件模型管理页清理不再使用的权重。",
    ),
    "comfyui": (
        "ComfyUI 绘图软件与模型",
        "dev",
        "caution",
        "AI 绘图工作流工具及大模型权重文件，通常体积巨大。",
        "检查 models 文件夹删掉不再使用的旧模型，不要误删工作流文件。",
    ),
    "playwright": (
        "Playwright 浏览器内核缓存",
        "dev",
        "safe",
        "自动化测试/爬虫下载的 Chromium/WebKit 浏览器二进制缓存，常占 1~3 GB。",
        "若近期不用可安全删除，下次运行会自动重新下载。",
    ),
    "puppeteer": (
        "Puppeteer 浏览器缓存",
        "dev",
        "safe",
        "自动化脚本缓存的无头浏览器内核。",
        "确认不需要离线运行时可放心清理。",
    ),
    "steam": (
        "Steam 游戏安装与缓存",
        "media",
        "caution",
        "已下载的 Steam 游戏本体和着色器缓存。",
        "在 Steam 客户端库里右键卸载不玩的游戏，存档通常在云端同步。",
    ),
    "epic": (
        "Epic 游戏库与缓存",
        "media",
        "caution",
        "Epic Games 下载的游戏本体和更新缓存。",
        "在 Epic 启动器中卸载不常玩的游戏即可。",
    ),
    "wegame": (
        "WeGame 游戏与更新缓存",
        "media",
        "caution",
        "腾讯 WeGame 下载的游戏本体及更新安装包。",
        "在 WeGame 内清理安装包缓存或卸载不玩的游戏。",
    ),
    "genshin": (
        "原神游戏资源",
        "media",
        "caution",
        "原神客户端本体及历史任务语音包，单个游戏常占 80GB+。",
        "可在游戏内「设置 -> 资源」清理已完成的历史任务资源。",
    ),
    "mihoyo": (
        "米哈游游戏资源",
        "media",
        "caution",
        "米哈游启动器及游戏本体资源。",
        "请在启动器内管理游戏和清理历史资源。",
    ),
    "hoyoverse": (
        "HoYoverse 游戏资源",
        "media",
        "caution",
        "HoYoverse 游戏安装文件与资源包。",
        "请在启动器内清理历史资源或卸载。",
    ),
    "spotify": (
        "Spotify 音乐缓存",
        "cache",
        "safe",
        "听歌时缓存的音频文件，清理不影响歌单。",
        "在 Spotify 设置 -> 存储 -> 清除缓存。",
    ),
    "netease": (
        "网易云音乐缓存",
        "cache",
        "safe",
        "听歌自动缓存的音频与 MV 文件。",
        "在网易云音乐设置中清理播放缓存即可。",
    ),
    "qqmusic": (
        "QQ 音乐缓存",
        "cache",
        "safe",
        "QQ 音乐播放产生的音频缓存。",
        "在 QQ 音乐设置 -> 下载与缓存中一键清除。",
    ),
    "bilibili": (
        "B站客户端缓存",
        "cache",
        "safe",
        "B站客户端离线缓存或播放临时文件。",
        "打开 B站客户端 -> 设置 -> 清除缓存。",
    ),
    "douyin": (
        "抖音桌面端缓存",
        "cache",
        "safe",
        "刷视频自动缓存的视频片段与封面图。",
        "在抖音客户端设置里清理缓存即可。",
    ),
    "baidu": (
        "百度网盘缓存/下载",
        "downloads",
        "caution",
        "百度网盘的传输缓存和本地下载目录。",
        "清理缓存放心删，下载目录里的文件请确认是否已移走。",
    ),
    "aliyundrive": (
        "阿里云盘缓存/下载",
        "downloads",
        "caution",
        "阿里云盘客户端本地缓存与下载文件。",
        "在客户端设置中清理缓存，下载文件请核对后再删。",
    ),
    "quark": (
        "夸克网盘缓存/下载",
        "downloads",
        "caution",
        "夸克网盘本地缓存和已下载文件。",
        "在客户端清理缓存，下载文件夹按需整理。",
    ),
    "xunlei": (
        "迅雷下载文件与缓存",
        "downloads",
        "caution",
        "迅雷下载的影音、压缩包和未完成的临时文件。",
        "检查并清理看完的视频、已解压压缩包和废弃的 .xltd 临时任务。",
    ),
    "thunder": (
        "迅雷下载目录",
        "downloads",
        "caution",
        "迅雷默认下载保存的各类大文件。",
        "按大小排序，清理不再需要的旧下载文件。",
    ),
    "vscode": (
        "VS Code 扩展与缓存",
        "dev",
        "caution",
        "代码编辑器的插件缓存、工作区索引与旧版更新包。",
        "优先清理 CachedData / Cache 子目录，不要直接删整个配置文件夹。",
    ),
    "cursor": (
        "Cursor 编辑器缓存",
        "dev",
        "caution",
        "Cursor AI 编辑器缓存与历史索引数据。",
        "可清理 Cache / CachedData 子目录，保留配置与登录状态。",
    ),
    "jetbrains": (
        "JetBrains IDE 缓存与索引",
        "dev",
        "safe",
        "IDEA / PyCharm / WebStorm 等开发工具的旧版本缓存与索引。",
        "可安全删除已卸载旧版本的缓存目录，或在 IDE 内点击「失效缓存」。",
    ),
    "antigravity": (
        "Antigravity 工具数据",
        "dev",
        "caution",
        "本地 AI 工具的缓存、会话记录与媒体附件。",
        "请按需清理历史媒体缓存，不要误删重要配置。",
    ),
    "gemini": (
        "Gemini / Antigravity 本地数据与缓存",
        "dev",
        "caution",
        "AI 助手本地保存的历史对话产物、图片和工具缓存，用久了容易涨到几个 G。",
        "可按需清理旧会话里的视频/大图临时产物，保留配置和常用技能（Skills）。",
    ),
    "codex": (
        "Codex 本地记录与缓存",
        "dev",
        "caution",
        "Codex AI 编程工具的本地会话记录、日志与依赖缓存。",
        "可清理老旧日志和临时缓存，保留核心配置目录。",
    ),
    "rustup": (
        "Rust 工具链 (rustup)",
        "dev",
        "caution",
        "Rust 编译器与历史版本工具链文件。",
        "如果不做 Rust 开发或有旧版本，可用 rustup toolchain list 查看并卸载不用的工具链。",
    ),
    "xcode": (
        "Xcode 编译产物与模拟器",
        "dev",
        "safe",
        "苹果开发工具产生的编译中间文件（DerivedData）与旧版本模拟器缓存，极易膨胀到几十 GB。",
        "DerivedData 和旧版本 DeviceSupport 可完全放心删除，重新编译时会自动生成。",
    ),
    "android": (
        "Android SDK / 模拟器镜像",
        "dev",
        "caution",
        "安卓开发 SDK 与虚拟设备镜像（AVD），单个模拟器常占 10GB+。",
        "在 Android Studio 的 Device Manager / SDK Manager 里删除不用的旧版镜像。",
    ),
    "gradle": (
        "Gradle Java/安卓构建缓存",
        "dev",
        "safe",
        "编译安卓或 Java 项目时下载的历史依赖包缓存。",
        "久未开发的项目缓存可放心删除。",
    ),
    "maven": (
        "Maven Java 依赖缓存",
        "dev",
        "safe",
        "Java 项目编译下载的本地仓库缓存。",
        "不常用项目的旧依赖可按需清理。",
    ),
    "cocoapods": (
        "CocoaPods iOS 依赖缓存",
        "dev",
        "safe",
        "iOS 开发拉取第三方库留下的本地缓存。",
        "运行 pod cache clean --all 即可安全清空。",
    ),
    "cargo": (
        "Rust Cargo 依赖缓存",
        "dev",
        "safe",
        "Rust 编译工具留下的源码包和注册表缓存。",
        "可安全清理 cache 子目录。",
    ),
    "miniconda": (
        "Conda Python 虚拟环境",
        "dev",
        "caution",
        "包含多个 Python 环境的包和缓存，pkgs 目录通常能清出数 GB。",
        "可在终端运行 conda clean --all 安全清理无用安装包缓存。",
    ),
    "anaconda": (
        "Anaconda 环境与缓存",
        "dev",
        "caution",
        "科学计算环境及安装包缓存，pkgs 目录常占很大空间。",
        "可运行 conda clean --all 清理压缩包缓存。",
    ),
    "parallels": (
        "Parallels 虚拟机磁盘",
        "apps",
        "protected",
        "Mac 上运行的 Windows/Linux 虚拟机硬盘文件，体积通常几十 GB。",
        "切勿直接删除！如需瘦身请在 Parallels 控制中心里选择「释放磁盘空间」或删除旧快照。",
    ),
    "vmware": (
        "VMware 虚拟机文件",
        "apps",
        "protected",
        "虚拟机系统磁盘和快照文件。",
        "请在 VMware 软件内清理旧快照或压缩磁盘，勿直接删目录。",
    ),
    "wps": (
        "WPS Office 缓存与云同步副本",
        "cache",
        "caution",
        "WPS 本地文档缓存、模板库和历史备份。",
        "在 WPS 设置中清理缓存即可，不要直接删除整个云文档目录。",
    ),
}

LARGE_FILE_TAGS: Dict[str, Tuple[str, str]] = {
    ".dmg": ("safe", "Mac 安装包镜像（装完软件后基本没用）"),
    ".pkg": ("safe", "Mac 安装包（装完软件后基本没用）"),
    ".exe": ("caution", "Windows 安装程序/软件（装完一般可删）"),
    ".msi": ("safe", "Windows 安装包（装完一般可删）"),
    ".iso": ("caution", "系统/光盘镜像文件（体积很大，用完可删）"),
    ".zip": ("caution", "压缩包（如已解压，原压缩包可考虑删除）"),
    ".rar": ("caution", "压缩包（如已解压，原压缩包可考虑删除）"),
    ".7z": ("caution", "压缩包（如已解压，原压缩包可考虑删除）"),
    ".tar": ("caution", "归档压缩包"),
    ".gz": ("caution", "压缩文件"),
    ".mp4": ("caution", "视频文件（检查是否为旧录屏/看完的视频）"),
    ".mov": ("caution", "高清视频/录屏文件（非常占空间）"),
    ".mkv": ("caution", "高清影视文件"),
    ".avi": ("caution", "视频文件"),
    ".wav": ("caution", "无损音频文件"),
    ".psd": ("caution", "Photoshop 设计源文件"),
    ".safetensors": ("caution", "AI 绘图/大模型权重文件"),
    ".gguf": ("caution", "本地大模型权重文件"),
    ".ckpt": ("caution", "AI 模型权重文件"),
    ".pt": ("caution", "深度学习模型文件"),
    ".bin": ("caution", "二进制大文件/模型文件"),
    ".log": ("safe", "巨型日志文件（可直接清理）"),
    ".tmp": ("safe", "临时垃圾文件（放心清理）"),
    ".bak": ("caution", "旧备份文件"),
    ".vmdk": ("protected", "虚拟机硬盘文件（误删会丢虚拟机）"),
    ".qcow2": ("protected", "虚拟机硬盘文件（误删会丢虚拟机）"),
    ".vhdx": ("protected", "虚拟磁盘文件（请谨慎处理）"),
    ".pvm": ("protected", "Parallels 虚拟机磁盘（请谨慎处理）"),
    ".ipsw": ("safe", "iPhone/iPad 刷机固件包（刷完可放心删）"),
}

# 孤立软件残留检测的安全白名单（系统 / 厂商框架 / 常见开发运行库，绝不误判为已卸载残留）
ORPHAN_SAFE_ALLOWLIST: Set[str] = {
    # Apple / macOS 系统组件
    "apple", "com.apple", "cloudkit", "coreservices", "crashreporter", "knowledge",
    "addressbook", "calendars", "contacts", "dock", "finder", "icloud", "mobilesync",
    "syncservices", "safari", "spotlight", "system", "webkit", "xpc", "callhistory",
    "familycircle", "fileprovider", "homekit", "mail", "messages", "notes", "photos",
    "reminders", "siri", "voice", "audio", "fonts", "keychains", "accounts", "assistant",
    "biome", "bird", "bluetooth", "cachedelete", "chronod", "clouddocs", "coredata",
    "coreduet", "coreml", "coremedia", "coreimage", "corespeech", "coretelephony",
    "datadetectors", "desktop", "differentialprivacy", "familycontrols", "findmy",
    "gamecenter", "geoservices", "health", "identities", "imagent", "intelligenceplatform",
    "intents", "itunes", "locationd", "mediaanalysis", "metadata", "music", "news",
    "notificationcenter", "passkit", "podcasts", "preferences", "quicklook", "screentime",
    "searchparty", "security", "sharing", "shortcuts", "sleep", "stocks", "suggestions",
    "tips", "translation", "trial", "tv", "wallet", "weather", "widgets", "group.com.apple",
    # Windows / Microsoft 系统与硬件驱动
    "microsoft", "windows", "windowsapps", "packages", "temp", "tmp", "intel", "amd",
    "nvidia", "realtek", "qualcomm", "broadcom", "dell", "hp", "lenovo", "asus", "acer",
    "logitech", "razer", "corsair", "common files", "package cache", "crashdumps",
    "d3dscache", "elevateddiagnostics", "fontcache", "history", "iconcache", "low",
    "programs", "published", "squirreltemp", "connecteddevicesplatform", "comms", "dbg",
    "diagnostics", "peerdistrepub", "publishers", "speech", "usoprivate", "usoshared",
    "windows defender", "microsoftedge", "edge", "onedrive", "office", "dotnet", "nuget",
    "assembly", "cryptneturlcache", "inetcache", "webcache", "wmi", "cbs", "dism",
    # 通用开发工具 / 运行时 / 常用生态目录（未必在 /Applications 或注册表里）
    "python", "pip", "uv", "conda", "miniconda", "anaconda", "npm", "npm-cache", "yarn",
    "pnpm", "node", "nodejs", "deno", "bun", "nvm", "fnm", "brew", "homebrew", "go",
    "go-build", "golang", "rust", "cargo", "rustup", "gradle", "maven", "m2", "java",
    "oracle", "jdk", "cocoapods", "flutter", "dart", "pub-cache", "ruby", "gem", "rbenv",
    "php", "composer", "perl", "swift", "xcode", "clang", "llvm", "cmake", "vcpkg",
    "docker", "podman", "colima", "orbstack", "lima", "kubernetes", "kubectl", "helm",
    "terraform", "aws", "gcloud", "azure", "aliyun", "git", "github", "gh", "ssh", "gnupg",
    "playwright", "puppeteer", "ms-playwright", "selenium", "chromium", "cef", "electron",
    "mesa", "mesa_shader_cache", "opengl", "vulkan", "gpu", "shader", "shadercache",
    "huggingface", "torch", "pytorch", "tensorflow", "keras", "nltk", "spacy", "ollama",
    "openai", "anthropic", "claude", "gemini", "antigravity", "codex",
    "cursor", "vscode", "code", "jetbrains", "google", "mozilla", "adobe", "tencent",
    "baidu", "alibaba", "bytedance", "netease", "kingsoft", "wps",
    # 常见子组件 / 便携绿色工具 / 游戏平台与 MOD 管理（防误报为已卸载残留）
    "qqex", "rime", "modorganizer", "devin", "steam", "epic", "wegame", "riot",
    "mihoyo", "hoyoverse", "blizzard", "ubisoft", "rockstar", "paradox", "capcom",
    "bandai", "fromsoftware", "larian", "nexus", "vortex", "curseforge", "overwolf",
    "discord", "telegram", "wechat", "xwechat", "dingtalk", "feishu", "lark",
    "clash", "v2ray", "mihomo", "sing-box", "tailscale", "zerotier", "frp", "syncthing",
    "obsidian", "notion", "logseq", "typora", "snipaste", "everything", "listary",
    "utools", "potplayer", "vlc", "mpv", "obs", "obs-studio", "blender", "davinci",
    "capcut", "jianying", "ffmpeg", "imagemagick", "7-zip", "winrar", "bandizip",
    "bitwarden", "1password", "keepass", "sublime", "notepad++", "neovim", "vim",
    "emacs", "tmux", "zsh", "oh-my-zsh", "starship", "fzf", "ripgrep", "fd",
    # 通用容器名
    "default", "caches", "cache", "logs", "log", "shared", "common", "extensions",
    "plugins", "themes", "backup", "backups", "updates", "updater", "installer",
    "crashpad", "sentry", "squirrel", "local", "roaming", "data", "config", "state",
    "storage", "tempfiles", "downloads", "uploads", "sessions", "profiles", "users",
}

ORPHAN_NOISE_TOKENS: Set[str] = {
    "com", "org", "net", "io", "cn", "co", "app", "mac", "macos", "osx", "win", "windows",
    "desktop", "client", "helper", "agent", "service", "services", "launcher", "updater",
    "update", "cache", "caches", "data", "files", "file", "pro", "lite", "plus", "free",
    "studio", "inc", "ltd", "llc", "corp", "soft", "software", "tech", "technology",
    "group", "container", "containers", "shared", "local", "roaming", "version", "bin",
    "lib", "x64", "x86", "arm64", "universal", "release", "beta", "alpha", "dev", "prod",
    "main", "core", "base", "common", "user", "default", "config", "settings", "temp",
}

# 查重与吃灰排查需跳过的内部目录名（避免把程序内部文件/git/node_modules当成用户重复文件）
DUP_SKIP_DIR_NAMES: Set[str] = {
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "venv", ".tox",
    ".mypy_cache", ".pytest_cache", ".next", ".nuxt", ".turbo", ".gradle", ".cargo",
    "site-packages", "dist-packages", "$recycle.bin", "system volume information",
    ".trash", ".trashes", ".spotlight-v100", ".fseventsd", ".documentrevisions-v100",
    ".temporaryitems", "windows", "program files", "program files (x86)", "programdata",
    "appdata", "library", "applications", "steamapps", "steamlibrary", "winsxs",
    "installer", "recovery", "config.msi", "perflogs",
}

DUP_SKIP_BUNDLE_EXTS = (".app", ".framework", ".xcodeproj", ".xcworkspace", ".photoslibrary", ".photolibrary", ".bundle", ".kext", ".plugin", ".pvm", ".vmwarevm")

# 内部只读海量小文件容器快车道：仅快速累加物理字节数与文件数，跳过单文件大文件/查重追踪
FAST_PATH_DIR_NAMES: Set[str] = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
}
FAST_PATH_BUNDLE_EXTS = (".app", ".framework", ".xcodeproj", ".xcworkspace", ".photoslibrary", ".photolibrary", ".bundle", ".kext")

INSTALLER_EXTS: Set[str] = {".dmg", ".pkg", ".exe", ".msi", ".ipsw"}
ARCHIVE_EXTS: Set[str] = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"}

# Windows 云端占位符属性位（Offline | RecallOnOpen | RecallOnDataAccess）
WIN_CLOUD_STUB_MASK = 0x1000 | 0x40000 | 0x400000

# 严禁进入 group_all_dups 一键自动清理的程序/游戏运行库扩展名与目录特征
RUNTIME_DUP_EXTS: Set[str] = {
    ".dll", ".exe", ".sys", ".so", ".dylib", ".pyd", ".ocx",
    ".pak", ".vpk", ".dat", ".bin", ".asar", ".node", ".jar",
    ".class", ".bundle", ".framework", ".app",
}
RUNTIME_DUP_DIR_SEGMENTS: Set[str] = {
    "program files", "program files (x86)", "steamlibrary", "steamapps",
    "wegameapps", "epic games", "epic", "genshin", "genshin impact",
    "riot games", "league of legends", "node_modules", ".venv", "venv",
    "site-packages", "dist-packages", "applications",
}
RUNTIME_DUP_PATH_SUBSTRS: Tuple[str, ...] = (
    "/appdata/local/programs/",
    "/library/application support/",
    "/program files/",
    "/program files (x86)/",
    "/applications/",
)


def _is_runtime_dup_file(path: str) -> bool:
    """判断文件是否为程序/游戏运行库、二进制包或位于应用安装目录内（禁止进入自动去重分组）。"""
    ext = os.path.splitext(path)[1].lower()
    if ext in RUNTIME_DUP_EXTS:
        return True
    p_low = "/" + path.replace("\\", "/").lower().strip("/") + "/"
    if any(sub in p_low for sub in RUNTIME_DUP_PATH_SUBSTRS):
        return True
    segs = [s for s in p_low.split("/") if s]
    for seg in segs[:-1]:
        if seg in RUNTIME_DUP_DIR_SEGMENTS or seg.endswith(FAST_PATH_BUNDLE_EXTS):
            return True
    return False


def make_unique_id(prefix: str, label: str, abs_path: str) -> str:
    """生成带路径 6 位 SHA-256 哈希后缀的防碰撞唯一 ID（解决中文目录名截断撞车问题）。"""
    h6 = hashlib.sha256(norm_path(abs_path).encode("utf-8", errors="ignore")).hexdigest()[:6]
    slug = re.sub(r"[^a-zA-Z0-9_]+", "_", label).strip("_")[:20]
    return f"{prefix}_{slug}_{h6}" if slug else f"{prefix}_{h6}"


def _compute_deduped_caution_bytes(master_table: List[Dict[str, Any]]) -> int:
    """按路径前缀去重叠计算净 caution 字节数（避免文件夹与内部 stale/large 文件重复叠加）。"""
    cands: List[Tuple[int, str, int]] = []
    for it in master_table:
        r = it.get("risk", "caution")
        kind = str(it.get("kind", ""))
        if r == "protected" or kind == "duplicate":
            continue
        if r != "caution" and kind != "stale":
            continue
        raw_p = str(it.get("path", "")).strip()
        if not raw_p:
            continue
        np = os.path.normcase(os.path.normpath(raw_p)).rstrip("\\/")
        depth = len([seg for seg in np.replace("\\", "/").split("/") if seg])
        cands.append((depth, np, max(0, int(it.get("bytes", 0)))))
    cands.sort(key=lambda x: (x[0], len(x[1])))
    accepted: List[str] = []
    total = 0
    for _, np, b in cands:
        covered = False
        for pref in accepted:
            if np == pref or np.startswith(pref + "/") or np.startswith(pref + "\\"):
                covered = True
                break
        if not covered:
            accepted.append(np)
            total += b
    return total


def _physical_file_bytes(st: os.stat_result) -> Tuple[int, bool]:
    """
    返回 (实际本地物理占用字节数, 是否为云端占位/未分配稀疏桩文件)。
    - POSIX (macOS/Linux): 优先使用 st_blocks * 512 精确反映 APFS 压缩/稀疏文件（如 Docker.raw）；
      st_blocks == 0 且 st_size > 0 视为云端占位或纯稀疏桩，计 0 字节且跳过查重哈希。
    - Windows: 检测 Offline / RecallOnOpen / RecallOnDataAccess，跳过 OneDrive 云端占位文件避免触发下载。
    """
    if IS_WINDOWS:
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & WIN_CLOUD_STUB_MASK:
            return 0, True
        return st.st_size, False
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None:
        if blocks == 0 and st.st_size > 0:
            return 0, True
        if blocks > 0:
            return blocks * 512, False
    return st.st_size, False


def norm_path(p: str) -> str:
    try:
        return os.path.normcase(os.path.realpath(p))
    except Exception:
        return os.path.normcase(os.path.abspath(p))


def fmt_size(num_bytes: int, unit_base: int = UNIT_BASE) -> str:
    b = max(0, int(num_bytes))
    gb = float(unit_base ** 3)
    mb = float(unit_base ** 2)
    if b >= gb:
        return f"{b / gb:.2f} GB"
    if b >= mb:
        return f"{b / mb:.1f} MB"
    if b >= unit_base:
        return f"{b / unit_base:.1f} KB"
    return f"{b} B"


def make_open_cmd(path: str, is_file: bool = False) -> str:
    escaped = path.replace('"', '\\"')
    if IS_WINDOWS:
        if is_file:
            return f'explorer /select,"{escaped}"'
        return f'explorer "{escaped}"'
    elif IS_MACOS:
        if is_file:
            return f'open -R "{escaped}"'
        return f'open "{escaped}"'
    else:
        target = os.path.dirname(path) if is_file else path
        target_esc = target.replace('"', '\\"')
        return f'xdg-open "{target_esc}"'


def _is_reparse_or_symlink(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        if IS_WINDOWS:
            st = entry.stat(follow_symlinks=False)
            attrs = getattr(st, "st_file_attributes", 0)
            # FILE_ATTRIBUTE_REPARSE_POINT = 0x0400 (覆盖 NTFS Junction / MountPoint)
            if attrs & 0x0400:
                return True
    except OSError:
        return True
    return False


def _get_win_volume_label(drive: str) -> str:
    try:
        buf = ctypes.create_unicode_buffer(261)
        res = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(drive),
            buf,
            ctypes.sizeof(buf),
            None,
            None,
            None,
            None,
            0,
        )
        if res:
            return buf.value.strip()
    except Exception:
        pass
    return ""


def get_disks() -> List[Dict[str, Any]]:
    """瞬间（<0.2s）探测本机所有可用本地硬盘与已挂载用户卷。"""
    disks: List[Dict[str, Any]] = []
    if IS_WINDOWS:
        sys_letter = os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C"
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for idx, letter in enumerate(string.ascii_uppercase):
                if bitmask & (1 << idx):
                    drive = f"{letter}:\\"
                    drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive)
                    # 3 = DRIVE_FIXED (本地硬盘), 2 = DRIVE_REMOVABLE (U盘/移动硬盘)
                    if drive_type in (2, 3):
                        try:
                            usage = shutil.disk_usage(drive)
                            if usage.total <= 0:
                                continue
                            pct = round(usage.used / usage.total * 100, 1)
                            vol_name = _get_win_volume_label(drive)
                            is_sys = (letter == sys_letter)
                            if is_sys:
                                suffix = "系统主盘"
                            elif drive_type == 2:
                                suffix = "移动存储"
                            else:
                                suffix = "本地磁盘"
                            label = f"{letter} 盘 · {vol_name} ({suffix})" if vol_name else f"{letter} 盘 ({suffix})"
                            disks.append({
                                "mount": drive,
                                "label": label,
                                "total_bytes": usage.total,
                                "used_bytes": usage.used,
                                "free_bytes": usage.free,
                                "used_percent": pct,
                                "scanned": False,
                            })
                        except Exception:
                            pass
        except Exception:
            pass
        if not disks:
            fallback = f"{sys_letter}:\\"
            try:
                usage = shutil.disk_usage(fallback)
                pct = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
                disks.append({
                    "mount": fallback,
                    "label": f"{sys_letter} 盘 (系统主盘)",
                    "total_bytes": usage.total,
                    "used_bytes": usage.used,
                    "free_bytes": usage.free,
                    "used_percent": pct,
                    "scanned": False,
                })
            except Exception:
                pass
    elif IS_MACOS:
        seen_devs: Set[int] = set()
        root_name = "Macintosh HD"
        # 查找指向 "/" 的符号链接以获取真实系统盘卷名
        try:
            if os.path.isdir("/Volumes"):
                for entry in os.scandir("/Volumes"):
                    try:
                        if entry.is_symlink() and os.path.realpath(entry.path) == "/":
                            root_name = entry.name
                            break
                    except OSError:
                        pass
        except OSError:
            pass

        try:
            root_st = os.stat("/")
            seen_devs.add(root_st.st_dev)
            usage = shutil.disk_usage("/")
            pct = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
            disks.append({
                "mount": "/",
                "label": f"{root_name} (系统主盘)",
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "used_percent": pct,
                "scanned": False,
            })
        except Exception:
            pass

        # 识别 macOS 挂载的网络/远程卷（smbfs/afpfs/nfs/webdav），默认 --drives ALL 不扫远程盘
        remote_mounts: Set[str] = set()
        try:
            mp = subprocess.run(["mount"], capture_output=True, text=True, timeout=2)
            if mp.returncode == 0 and mp.stdout:
                for line in mp.stdout.splitlines():
                    low_l = line.lower()
                    if any(fs in low_l for fs in ("(smbfs", "(afpfs", "(nfs", "(webdav", "(cifs")):
                        m_on = re.search(r"\son\s+(.+?)\s+\(", line)
                        if m_on:
                            remote_mounts.add(m_on.group(1).strip())
        except Exception:
            pass

        # 探测 /Volumes 下真实挂载的外接硬盘 / 独立分区（跳过虚拟盘、TimeMachine、只读 DMG）
        skip_vol_tokens = (
            "timemachine", "backups.backupdb", "recovery", "preboot", "update",
            "com.apple.", "macintosh hd - data",
        )
        rdonly_flag = getattr(os, "ST_RDONLY", 1)
        if os.path.isdir("/Volumes"):
            try:
                for entry in sorted(os.scandir("/Volumes"), key=lambda e: e.name.lower()):
                    try:
                        if entry.name.startswith(".") or entry.is_symlink():
                            continue
                        low_name = entry.name.lower()
                        if low_name == "vm" or any(tok in low_name for tok in skip_vol_tokens):
                            continue
                        epath = entry.path
                        if not os.path.isdir(epath) or not os.path.ismount(epath):
                            continue
                        st = os.stat(epath)
                        if st.st_dev in seen_devs:
                            continue
                        # 跳过只读镜像卷（如临时挂载的 .dmg 安装盘）
                        try:
                            vfs = os.statvfs(epath)
                            if vfs.f_flag & rdonly_flag:
                                continue
                        except OSError:
                            pass
                        usage = shutil.disk_usage(epath)
                        if usage.total < 50 * MB_UNIT:
                            continue
                        seen_devs.add(st.st_dev)
                        pct = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
                        is_rem = (epath in remote_mounts) or ("远程" in entry.name)
                        disks.append({
                            "mount": epath,
                            "label": f"{entry.name} ({'网络/远程盘' if is_rem else '外接/扩展卷'})",
                            "total_bytes": usage.total,
                            "used_bytes": usage.used,
                            "free_bytes": usage.free,
                            "used_percent": pct,
                            "is_remote": is_rem,
                            "scanned": False,
                        })
                    except OSError:
                        pass
            except OSError:
                pass
    else:
        # Linux
        seen_devs_linux: Set[int] = set()
        try:
            seen_devs_linux.add(os.stat("/").st_dev)
            usage = shutil.disk_usage("/")
            pct = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
            disks.append({
                "mount": "/",
                "label": "根目录 / (系统主盘)",
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "used_percent": pct,
                "scanned": False,
            })
        except Exception:
            pass

        skip_fs = {
            "squashfs", "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
            "overlay", "iso9660", "autofs", "ramfs", "debugfs", "tracefs", "fusectl",
        }
        skip_prefixes = ("/boot", "/snap", "/sys", "/proc", "/dev", "/run", "/var/lib/docker")
        if os.path.exists("/proc/mounts"):
            try:
                with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) < 3:
                            continue
                        dev, mnt, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
                        if not dev.startswith("/dev/") or dev.startswith(("/dev/loop", "/dev/ram", "/dev/sr")):
                            continue
                        if fstype in skip_fs or mnt == "/" or mnt.startswith(skip_prefixes):
                            continue
                        try:
                            st = os.stat(mnt)
                            if st.st_dev in seen_devs_linux:
                                continue
                            usage = shutil.disk_usage(mnt)
                            if usage.total < 50 * MB_UNIT:
                                continue
                            seen_devs_linux.add(st.st_dev)
                            pct = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
                            short = os.path.basename(mnt.rstrip("/")) or mnt
                            disks.append({
                                "mount": mnt,
                                "label": f"{short} ({mnt})",
                                "total_bytes": usage.total,
                                "used_bytes": usage.used,
                                "free_bytes": usage.free,
                                "used_percent": pct,
                                "scanned": False,
                            })
                        except OSError:
                            pass
            except OSError:
                pass
    return disks


def get_system_mount(disks: List[Dict[str, Any]]) -> str:
    if IS_WINDOWS:
        sys_drive = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"
        return sys_drive
    return disks[0]["mount"] if disks else "/"


def resolve_selected_drives(
    disks: List[Dict[str, Any]],
    drives_arg: str,
) -> Tuple[List[str], List[str]]:
    """
    解析 --drives 参数，标记 disks[*]['scanned']，返回 (选中的挂载点列表, 额外自定义路径列表)。
    """
    raw = (drives_arg or "ALL").strip()
    if not raw or raw.upper() == "ALL":
        selected = []
        for d in disks:
            # 默认 ALL 自动跳过网络/远程盘（除非用户显式指定该盘），避免慢速 SMB 拖垮扫描
            if d.get("is_remote"):
                d["scanned"] = False
                continue
            d["scanned"] = True
            selected.append(d["mount"])
        if not selected and disks:
            disks[0]["scanned"] = True
            selected.append(disks[0]["mount"])
        return selected, []

    tokens = [t.strip() for t in re.split(r"[,，;]+", raw) if t.strip()]
    selected_set: Set[str] = set()
    extra_dirs: List[str] = []

    for tok in tokens:
        matched = False
        if IS_WINDOWS:
            clean = tok.rstrip("\\/").upper()
            if len(clean) == 1 and clean in string.ascii_uppercase:
                clean = f"{clean}:\\"
            elif len(clean) == 2 and clean[1] == ":":
                clean = f"{clean}\\"
            for d in disks:
                if d["mount"].upper() == clean or d["mount"].rstrip("\\").upper() == clean.rstrip("\\"):
                    d["scanned"] = True
                    selected_set.add(d["mount"])
                    matched = True
                    break
        else:
            clean = "/" if tok == "/" else tok.rstrip("/")
            for d in disks:
                dm = "/" if d["mount"] == "/" else d["mount"].rstrip("/")
                base = os.path.basename(dm)
                if clean == dm or (base and clean.lower() == base.lower()):
                    d["scanned"] = True
                    selected_set.add(d["mount"])
                    matched = True
                    break

        if not matched and os.path.exists(tok):
            extra_dirs.append(os.path.abspath(os.path.expanduser(tok)))
            # 同时标记它所属的磁盘为 scanned
            host = detect_drive_for_path(tok, disks)
            for d in disks:
                if d["mount"] == host:
                    d["scanned"] = True
                    selected_set.add(d["mount"])

    if not selected_set and disks:
        disks[0]["scanned"] = True
        selected_set.add(disks[0]["mount"])

    ordered = [d["mount"] for d in disks if d["mount"] in selected_set]
    return ordered, extra_dirs


def detect_drive_for_path(path: str, disks: List[Dict[str, Any]]) -> str:
    if IS_WINDOWS:
        drv = os.path.splitdrive(path)[0]
        if drv:
            return drv.upper() + "\\"
        return get_system_mount(disks)
    p_norm = norm_path(path)
    best = "/"
    best_len = 0
    for d in disks:
        m = d["mount"]
        m_norm = norm_path(m)
        if m_norm == "/":
            if 1 > best_len:
                best = m
                best_len = 1
        elif p_norm == m_norm or p_norm.startswith(m_norm + os.sep):
            if len(m_norm) > best_len:
                best = m
                best_len = len(m_norm)
    return best


def match_app_knowledge(name: str) -> Optional[Tuple[str, str, str, str, str]]:
    lower = name.lower()
    for key, info in APP_KNOWLEDGE.items():
        if key in lower:
            return info
    return None


def _tokenize_name(raw: str) -> Tuple[str, Set[str]]:
    """返回 (去符号紧凑小写串, 有意义词元集合)。"""
    low = raw.lower()
    compact = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", low)
    parts = re.split(r"[\s._\-/()\[\]+]+", low)
    tokens: Set[str] = set()
    for p in parts:
        p = p.strip()
        if not p or p in ORPHAN_NOISE_TOKENS:
            continue
        if len(p) >= 3:
            tokens.add(p)
        # 也去掉末尾版本号（如 python3 -> python, app2 -> app）
        stripped = re.sub(r"\d+$", "", p)
        if len(stripped) >= 3 and stripped not in ORPHAN_NOISE_TOKENS:
            tokens.add(stripped)
    return compact, tokens


def _collect_installed_app_signatures() -> Tuple[Set[str], Set[str]]:
    """
    收集本机已安装软件与常见 CLI 的紧凑标识与关键词集合，用于孤立残留比对。
    返回 (compact_names, meaningful_tokens)。
    """
    compacts: Set[str] = set()
    tokens: Set[str] = set()

    def _add(text: Optional[str]) -> None:
        if not text or not isinstance(text, str):
            return
        c, toks = _tokenize_name(text)
        if len(c) >= 3:
            compacts.add(c)
        tokens.update(toks)

    if IS_MACOS:
        app_roots = [
            "/Applications",
            os.path.join(str(Path.home()), "Applications"),
            "/System/Applications",
            "/System/Library/CoreServices",
        ]
        for root in app_roots:
            if not os.path.isdir(root):
                continue
            try:
                for entry in os.scandir(root):
                    try:
                        if entry.name.endswith(".app"):
                            _add(entry.name[:-4])
                            plist_path = os.path.join(entry.path, "Contents", "Info.plist")
                            if os.path.isfile(plist_path):
                                try:
                                    with open(plist_path, "rb") as pf:
                                        info = plistlib.load(pf)
                                    for k in ("CFBundleIdentifier", "CFBundleName", "CFBundleDisplayName", "CFBundleExecutable"):
                                        val = info.get(k)
                                        if isinstance(val, str):
                                            _add(val)
                                except Exception:
                                    pass
                        elif entry.is_dir(follow_symlinks=False) and not entry.name.startswith("."):
                            # 兼容一层子目录（如 /Applications/Utilities 或厂商文件夹）
                            _add(entry.name)
                            try:
                                for sub in os.scandir(entry.path):
                                    if sub.name.endswith(".app"):
                                        _add(sub.name[:-4])
                            except OSError:
                                pass
                    except OSError:
                        pass
            except OSError:
                pass

        # 顺手收录常见 CLI 可执行文件名（<2ms，大幅减少 CLI 工具被误报为卸载残留）
        home = str(Path.home())
        cli_dirs = [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            os.path.join(home, ".local", "bin"),
            os.path.join(home, "bin"),
            os.path.join(home, ".cargo", "bin"),
        ]
        for bdir in cli_dirs:
            if os.path.isdir(bdir):
                try:
                    for name in os.listdir(bdir):
                        _add(name)
                except OSError:
                    pass

    elif IS_WINDOWS:
        # 1. 注册表卸载列表
        if winreg is not None:
            reg_paths = [
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            ]
            for hive, subkey in reg_paths:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        count = winreg.QueryInfoKey(key)[0]
                        for i in range(count):
                            try:
                                sk_name = winreg.EnumKey(key, i)
                                _add(sk_name)
                                with winreg.OpenKey(key, sk_name) as sk:
                                    for val_name in ("DisplayName", "Publisher", "InstallLocation"):
                                        try:
                                            val, _ = winreg.QueryValueEx(sk, val_name)
                                            if isinstance(val, str) and val.strip():
                                                if val_name == "InstallLocation":
                                                    _add(os.path.basename(val.rstrip("\\/")))
                                                else:
                                                    _add(val)
                                        except OSError:
                                            pass
                            except OSError:
                                pass
                except OSError:
                    pass

        # 2. Program Files 目录名
        sys_drive = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"
        pf_dirs = [
            os.path.join(sys_drive, "Program Files"),
            os.path.join(sys_drive, "Program Files (x86)"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs"),
        ]
        for pf in pf_dirs:
            if pf and os.path.isdir(pf):
                try:
                    for entry in os.scandir(pf):
                        if entry.is_dir(follow_symlinks=False):
                            _add(entry.name)
                except OSError:
                    pass

    return compacts, tokens


def _is_likely_orphan_name(
    folder_name: str,
    installed_compacts: Set[str],
    installed_tokens: Set[str],
) -> bool:
    """严格判断目录名是否疑似已卸载软件残留（宁可少报，绝不误报系统/正在用软件）。"""
    low = folder_name.lower().strip()
    if not low or low.startswith(".") or low.startswith("{"):
        return False
    if low in ORPHAN_SAFE_ALLOWLIST:
        return False
    for prefix in ("com.apple.", "group.com.apple.", "microsoft.", "windows.", "regid."):
        if low.startswith(prefix):
            return False

    compact, tokens = _tokenize_name(folder_name)
    if len(compact) < 3:
        return False
    if compact in ORPHAN_SAFE_ALLOWLIST:
        return False
    if any(tok in ORPHAN_SAFE_ALLOWLIST for tok in tokens):
        return False
    # 如果包含白名单里的核心厂商/系统词（长度>=5）也保守放过
    for safe_w in ("apple", "microsoft", "windows", "google", "adobe", "jetbrains", "nvidia", "intel", "mozilla", "tencent"):
        if safe_w in compact:
            return False

    # 与已安装软件签名交叉比对
    if compact in installed_compacts:
        return False
    for tok in tokens:
        if len(tok) >= 4 and tok in installed_tokens:
            return False
    if len(compact) >= 5:
        for ic in installed_compacts:
            if len(ic) >= 5 and (compact in ic or ic in compact):
                return False

    return True


def _format_orphan_display_name(raw_name: str) -> str:
    """将 com.vendor.AppName 等 Bundle ID 转换成更易读的软件名。"""
    if "." in raw_name and re.match(r"^(com|org|net|io|cn|app)\.", raw_name.lower()):
        parts = [p for p in raw_name.split(".") if p and p.lower() not in ("com", "org", "net", "io", "cn", "app", "mac", "desktop")]
        if parts:
            return " ".join(parts[-2:]) if len(parts) >= 2 else parts[-1]
    return raw_name


def _partial_file_hash(path: str, size: int) -> Optional[str]:
    """极速局部指纹：读取前 64KB + 尾 64KB + 文件长度计算 SHA-256。"""
    chunk = 65536
    h = hashlib.sha256()
    h.update(struct.pack("<Q", size))
    try:
        with open(path, "rb") as f:
            head = f.read(chunk)
            h.update(head)
            if size > chunk:
                f.seek(max(chunk, size - chunk))
                tail = f.read(chunk)
                h.update(tail)
        return h.hexdigest()
    except OSError:
        return None


def _full_file_hash(path: str, deadline_fn: Any) -> Optional[str]:
    """流式全量 SHA-256（1MB 缓冲，响应超时）。"""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                if not deadline_fn():
                    return None
                buf = f.read(1048576)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()
    except OSError:
        return None


class DiskScannerV2:
    def __init__(
        self,
        tier: int = 2,
        drives_arg: str = "ALL",
        timeout_seconds: Optional[float] = None,
        min_large_mb: int = 100,
        min_dup_mb: int = 20,
        extra_dir: Optional[str] = None,
    ):
        self.start_time = time.monotonic()
        self.tier = tier if tier in (1, 2, 3) else 2
        self.tier_name = TIER_NAMES[self.tier]
        self.drives_arg = drives_arg or "ALL"
        self.timeout_seconds = (
            float(timeout_seconds) if timeout_seconds is not None else TIER_DEFAULT_TIMEOUTS[self.tier]
        )
        self.min_large_bytes = max(10, int(min_large_mb)) * MB_UNIT
        self.min_dup_bytes = max(1, int(min_dup_mb)) * MB_UNIT
        self.min_stale_bytes = 50 * MB_UNIT
        self.stale_days_threshold = 180
        self.extra_dir = extra_dir

        self.claimed_paths: Set[str] = set()
        self._lock = threading.Lock()
        self.max_workers = min(8, os.cpu_count() or 4)
        self.skipped_permission_count = 0
        self.total_files_scanned = 0
        self.timed_out = False
        self.now_ts = time.time()

        self.large_files: List[Dict[str, Any]] = []
        self.seen_large_paths: Set[str] = set()
        self.stale_files: List[Dict[str, Any]] = []
        self.seen_stale_paths: Set[str] = set()
        self.dup_size_buckets: Dict[int, List[Tuple[str, float]]] = {}
        self.seen_dup_paths: Set[str] = set()
        # 预聚合清理分组候选（Downloads / Desktop 里的安装包与旧压缩包）
        self.old_installers: List[Tuple[str, int, int]] = []
        self.seen_installer_paths: Set[str] = set()
        self.old_archives: List[Tuple[str, int, int]] = []
        self.seen_archive_paths: Set[str] = set()
        self.wechat_breakdown: List[Dict[str, Any]] = []
        self.hidden_space: List[Dict[str, Any]] = []
        self.drive_deadlines: Dict[str, float] = {}
        self.drive_timed_out: Set[str] = set()
        self._last_heartbeat_ts = self.start_time
        self._last_heartbeat_files = 0
        # timeout_seconds <= 0 表示不限时完整扫描；显式传入 >0 时 Tier 3 为查重预留至少 25% 预算
        if self.timeout_seconds <= 0:
            self.walk_deadline_seconds = 0.0
        elif self.tier >= 3 and self.timeout_seconds >= 15.0:
            self.walk_deadline_seconds = min(self.timeout_seconds * 0.75, max(5.0, self.timeout_seconds - 10.0))
        else:
            self.walk_deadline_seconds = self.timeout_seconds

        self.disks: List[Dict[str, Any]] = []
        self.selected_drives: List[str] = []
        self.extra_targets_from_drives: List[str] = []

        # 跳过虚拟文件系统 / 容易引发系统循环或触发云盘下载的目录
        self.skip_exact_paths: Set[str] = set()
        home = str(Path.home())
        if IS_MACOS:
            for sp in [
                "/Volumes",
                "/dev",
                "/System/Volumes",
                "/private/var/vm",
                "/net",
                "/home",
                os.path.join(home, "Library", "Mobile Documents"),
                os.path.join(home, "Library", "CloudStorage"),
                os.path.join(home, "Library", "Mail"),
                os.path.join(home, "Library", "Messages"),
            ]:
                self.skip_exact_paths.add(norm_path(sp))
        elif IS_LINUX:
            for sp in ["/proc", "/sys", "/dev", "/run", "/mnt", "/media"]:
                self.skip_exact_paths.add(norm_path(sp))

        self.skip_dir_names_lower: Set[str] = {
            "system volume information",
            "config.msi",
            ".spotlight-v100",
            ".fseventsd",
            ".documentrevisions-v100",
            ".temporaryitems",
        }

    def _time_left(self) -> bool:
        if self.timeout_seconds <= 0:
            return True
        if (time.monotonic() - self.start_time) >= self.timeout_seconds:
            self.timed_out = True
            return False
        return True

    def _walk_time_left(self) -> bool:
        if self.walk_deadline_seconds <= 0:
            return True
        elapsed = time.monotonic() - self.start_time
        if elapsed >= self.walk_deadline_seconds:
            if self.timeout_seconds > 0 and elapsed >= self.timeout_seconds:
                self.timed_out = True
            return False
        return True

    def _drive_time_left(self, drive_mount: Optional[str] = None) -> bool:
        if self.timeout_seconds <= 0:
            return True
        if not self._walk_time_left():
            if drive_mount:
                with self._lock:
                    self.drive_timed_out.add(drive_mount)
            return False
        if drive_mount:
            dl = self.drive_deadlines.get(drive_mount)
            if dl is not None and time.monotonic() >= dl:
                with self._lock:
                    self.drive_timed_out.add(drive_mount)
                return False
        return True

    def _maybe_heartbeat(self, current_drive: Optional[str] = None) -> None:
        """每 ~5 秒或每 10 万文件向 stderr 输出轻量心跳，防止宿主误判长时间全盘扫描卡死。"""
        now = time.monotonic()
        if (now - self._last_heartbeat_ts) < 5.0 and (self.total_files_scanned - self._last_heartbeat_files) < 100000:
            return
        with self._lock:
            now = time.monotonic()
            if (now - self._last_heartbeat_ts) < 5.0 and (self.total_files_scanned - self._last_heartbeat_files) < 100000:
                return
            self._last_heartbeat_ts = now
            self._last_heartbeat_files = self.total_files_scanned
            elapsed = now - self.start_time
            drv_str = f", 当前盘: {current_drive}" if current_drive else ""
            try:
                print(
                    f"[进度] 已扫 {self.total_files_scanned:,} 个文件 ({elapsed:.1f}s{drv_str})...",
                    file=sys.stderr,
                    flush=True,
                )
            except Exception:
                pass

    def _is_dup_excluded_path(self, path: str) -> bool:
        parts = path.replace("\\", "/").lower().split("/")
        for seg in parts[:-1]:
            if seg in DUP_SKIP_DIR_NAMES or seg.endswith(DUP_SKIP_BUNDLE_EXTS):
                return True
        return False

    def _record_dup_candidate(self, path: str, logical_size: int, mtime: float) -> None:
        if self.tier < 3 or logical_size < self.min_dup_bytes:
            return
        if self._is_dup_excluded_path(path):
            return
        np = norm_path(path)
        with self._lock:
            if np in self.seen_dup_paths:
                return
            self.seen_dup_paths.add(np)
            self.dup_size_buckets.setdefault(logical_size, []).append((path, mtime))

    def _record_group_candidate(self, path: str, name: str, phys_size: int, mtime: float, source_tag: str) -> None:
        """收集 Downloads / Desktop 内的旧安装包与旧压缩包，供 action_groups 预聚合一键清理。"""
        if phys_size < 20 * MB_UNIT:
            return
        ext = os.path.splitext(name)[1].lower()
        days_old = max(0, int((self.now_ts - mtime) / 86400))
        if ext in INSTALLER_EXTS and (source_tag == "downloads" or days_old >= 14):
            np = norm_path(path)
            with self._lock:
                if np not in self.seen_installer_paths:
                    self.seen_installer_paths.add(np)
                    self.old_installers.append((path, phys_size, days_old))
        elif source_tag == "downloads" and ext in ARCHIVE_EXTS and phys_size >= 50 * MB_UNIT and days_old >= 60:
            np = norm_path(path)
            with self._lock:
                if np not in self.seen_archive_paths:
                    self.seen_archive_paths.add(np)
                    self.old_archives.append((path, phys_size, days_old))

    def _is_large_file_excluded_path(self, path: str) -> bool:
        low = path.lower()
        if IS_MACOS:
            if ".app/" in low or ".framework/" in low or ".photoslibrary/" in low or "/.trash/" in low:
                return True
        elif IS_WINDOWS:
            if "\\windows\\winsxs\\" in low or "\\windows\\system32\\" in low or "\\$recycle.bin\\" in low:
                return True
        return False

    def _record_large_and_stale(self, path: str, name: str, size: int, mtime: float, allow_stale: bool = True) -> None:
        if size < self.min_large_bytes and not (self.tier >= 3 and allow_stale and size >= self.min_stale_bytes):
            return
        if self._is_large_file_excluded_path(path):
            return

        np = norm_path(path)
        days_old = max(0, int((self.now_ts - mtime) / 86400))
        mod_str = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
        ext = os.path.splitext(name)[1].lower()
        risk, tag = LARGE_FILE_TAGS.get(ext, ("caution", "超大单文件（请确认是否仍需要）"))
        drive = detect_drive_for_path(path, self.disks)

        with self._lock:
            if size >= self.min_large_bytes and np not in self.seen_large_paths:
                self.seen_large_paths.add(np)
                self.large_files.append({
                    "name": name,
                    "path": path,
                    "drive": drive,
                    "bytes": size,
                    "ext": ext or "(无后缀)",
                    "days_old": days_old,
                    "modified": mod_str,
                    "risk": risk,
                    "risk_label": RISK_LABELS[risk],
                    "tag": tag,
                    "open_cmd": make_open_cmd(path, is_file=True),
                })

            if (
                self.tier >= 3
                and allow_stale
                and size >= self.min_stale_bytes
                and days_old >= self.stale_days_threshold
                and np not in self.seen_stale_paths
            ):
                self.seen_stale_paths.add(np)
                self.stale_files.append({
                    "name": name,
                    "path": path,
                    "drive": drive,
                    "bytes": size,
                    "ext": ext or "(无后缀)",
                    "days_old": days_old,
                    "modified": mod_str,
                    "risk": risk,
                    "risk_label": RISK_LABELS[risk],
                    "tag": tag,
                    "open_cmd": make_open_cmd(path, is_file=True),
                })

    def _fast_physical_walk(self, start_dir: str, drive_mount: Optional[str] = None) -> Tuple[int, int]:
        """
        极速快车道：针对 .app / .git / node_modules / .photoslibrary 等只读海量小文件容器，
        跳过 realpath、大文件与查重追踪，纯累加本地物理字节数与文件数（大幅提速 3~5x）。
        """
        total_bytes = 0
        total_files = 0
        local_skipped = 0
        stack = [start_dir]
        checks = 0
        while stack:
            checks += 1
            if checks % 400 == 0 and not self._drive_time_left(drive_mount):
                break
            curr = stack.pop()
            try:
                with os.scandir(curr) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                phys_sz, _ = _physical_file_bytes(st)
                                total_bytes += phys_sz
                                total_files += 1
                            elif entry.is_dir(follow_symlinks=False):
                                if IS_WINDOWS:
                                    st = entry.stat(follow_symlinks=False)
                                    if getattr(st, "st_file_attributes", 0) & 0x0400:
                                        continue
                                stack.append(entry.path)
                        except OSError:
                            local_skipped += 1
            except OSError:
                local_skipped += 1
        with self._lock:
            self.total_files_scanned += total_files
            self.skipped_permission_count += local_skipped
        self._maybe_heartbeat(drive_mount)
        return total_bytes, total_files

    def scan_dir_stats(
        self,
        root_path: str,
        collect_children: bool = True,
        max_sub_items: int = 12,
        exclude_claimed: bool = True,
        max_depth: Optional[int] = None,
        record_stale: bool = True,
        collect_dups: bool = False,
        own_norm: Optional[str] = None,
        group_source_tag: str = "",
        drive_mount: Optional[str] = None,
    ) -> Tuple[int, int, List[Dict[str, Any]]]:
        """
        极速统计目录物理总大小、文件数，以及一级子项大小排行。
        迭代式 os.scandir 遍历，不跟随符号链接与 NTFS Junction，自动跳过云端占位文件。
        """
        if not os.path.exists(root_path):
            return 0, 0, []

        if os.path.isfile(root_path) and not os.path.islink(root_path):
            try:
                st = os.stat(root_path)
                phys_sz, is_stub = _physical_file_bytes(st)
                with self._lock:
                    self.total_files_scanned += 1
                if not is_stub:
                    self._record_large_and_stale(root_path, os.path.basename(root_path), phys_sz, st.st_mtime, allow_stale=record_stale)
                    if collect_dups and st.st_size >= self.min_dup_bytes:
                        self._record_dup_candidate(root_path, st.st_size, st.st_mtime)
                return phys_sz, 1, []
            except OSError:
                with self._lock:
                    self.skipped_permission_count += 1
                return 0, 0, []

        root_norm = own_norm or norm_path(root_path)
        root_prefix = root_norm.rstrip(os.sep) + os.sep
        # 仅当当前目录下确实存在更深层的 claimed/skip 路径时，才在递归中调用昂贵的 norm_path(realpath)
        has_nested_claims = exclude_claimed and any(
            c != root_norm and c.startswith(root_prefix) for c in self.claimed_paths
        )
        has_nested_skips = any(s.startswith(root_prefix) for s in self.skip_exact_paths)

        total_bytes = 0
        total_files = 0
        local_files = 0
        local_skipped = 0
        top_children: List[Dict[str, Any]] = []

        try:
            first_level_entries = list(os.scandir(root_path))
        except OSError:
            with self._lock:
                self.skipped_permission_count += 1
            return 0, 0, []

        for entry in first_level_entries:
            if not self._drive_time_left(drive_mount):
                break
            try:
                if _is_reparse_or_symlink(entry):
                    continue
                low_name = entry.name.lower()
                if low_name in self.skip_dir_names_lower:
                    continue
                epath = entry.path
                if has_nested_claims or has_nested_skips:
                    enorm = norm_path(epath)
                    if has_nested_skips and enorm in self.skip_exact_paths:
                        continue
                    if has_nested_claims and enorm in self.claimed_paths and enorm != root_norm:
                        continue

                if entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    phys_sz, is_stub = _physical_file_bytes(st)
                    total_bytes += phys_sz
                    total_files += 1
                    local_files += 1
                    if not is_stub:
                        self._record_large_and_stale(epath, entry.name, phys_sz, st.st_mtime, allow_stale=record_stale)
                        if collect_dups and st.st_size >= self.min_dup_bytes:
                            self._record_dup_candidate(epath, st.st_size, st.st_mtime)
                        if group_source_tag:
                            self._record_group_candidate(epath, entry.name, phys_sz, st.st_mtime, group_source_tag)
                    if collect_children and phys_sz >= 15 * MB_UNIT:
                        top_children.append({
                            "name": entry.name,
                            "path": epath,
                            "bytes": phys_sz,
                            "is_dir": False,
                        })
                elif entry.is_dir(follow_symlinks=False):
                    if max_depth is not None and max_depth <= 1:
                        continue
                    # 只读内部海量小文件容器直接走快车道（前提是内部无嵌套 claimed 路径）
                    if (
                        not has_nested_claims
                        and not has_nested_skips
                        and max_depth is None
                        and (low_name in FAST_PATH_DIR_NAMES or low_name.endswith(FAST_PATH_BUNDLE_EXTS))
                    ):
                        sub_bytes, sub_files = self._fast_physical_walk(epath, drive_mount=drive_mount)
                    else:
                        sub_max = (max_depth - 1) if max_depth is not None else None
                        sub_collect_dups = collect_dups and (low_name not in DUP_SKIP_DIR_NAMES) and (not low_name.endswith(DUP_SKIP_BUNDLE_EXTS))
                        sub_bytes, sub_files = self._walk_subtree(
                            epath,
                            exclude_claimed=has_nested_claims,
                            check_skips=has_nested_skips,
                            own_norm=root_norm,
                            max_depth=sub_max,
                            record_stale=record_stale,
                            collect_dups=sub_collect_dups,
                            group_source_tag=group_source_tag,
                            drive_mount=drive_mount,
                        )
                    total_bytes += sub_bytes
                    total_files += sub_files
                    if collect_children and sub_bytes > 0:
                        top_children.append({
                            "name": entry.name,
                            "path": epath,
                            "bytes": sub_bytes,
                            "is_dir": True,
                        })
            except OSError:
                local_skipped += 1

        if local_files or local_skipped:
            with self._lock:
                self.total_files_scanned += local_files
                self.skipped_permission_count += local_skipped

        top_children.sort(key=lambda x: x["bytes"], reverse=True)
        return total_bytes, total_files, top_children[:max_sub_items]

    def scan_dir_stats_parallel(
        self,
        root_path: str,
        collect_children: bool = True,
        max_sub_items: int = 12,
        exclude_claimed: bool = True,
        record_stale: bool = True,
        collect_dups: bool = False,
        own_norm: Optional[str] = None,
        group_source_tag: str = "",
        workers: int = 4,
        drive_mount: Optional[str] = None,
    ) -> Tuple[int, int, List[Dict[str, Any]]]:
        """对特大顶层容器（Documents / Applications / Program Files 等）按一级子目录多线程扇出遍历。"""
        if not os.path.isdir(root_path):
            return self.scan_dir_stats(
                root_path,
                collect_children=collect_children,
                max_sub_items=max_sub_items,
                exclude_claimed=exclude_claimed,
                record_stale=record_stale,
                collect_dups=collect_dups,
                own_norm=own_norm,
                group_source_tag=group_source_tag,
                drive_mount=drive_mount,
            )

        root_norm = own_norm or norm_path(root_path)
        root_prefix = root_norm.rstrip(os.sep) + os.sep
        has_nested_claims = exclude_claimed and any(
            c != root_norm and c.startswith(root_prefix) for c in self.claimed_paths
        )
        has_nested_skips = any(s.startswith(root_prefix) for s in self.skip_exact_paths)

        try:
            first_level_entries = list(os.scandir(root_path))
        except OSError:
            with self._lock:
                self.skipped_permission_count += 1
            return 0, 0, []

        total_bytes = 0
        total_files = 0
        local_files = 0
        local_skipped = 0
        top_children: List[Dict[str, Any]] = []
        sub_dirs: List[Tuple[str, str, str]] = []

        for entry in first_level_entries:
            if not self._walk_time_left():
                break
            try:
                if _is_reparse_or_symlink(entry):
                    continue
                low_name = entry.name.lower()
                if low_name in self.skip_dir_names_lower:
                    continue
                epath = entry.path
                if has_nested_claims or has_nested_skips:
                    enorm = norm_path(epath)
                    if has_nested_skips and enorm in self.skip_exact_paths:
                        continue
                    if has_nested_claims and enorm in self.claimed_paths and enorm != root_norm:
                        continue

                if entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    phys_sz, is_stub = _physical_file_bytes(st)
                    total_bytes += phys_sz
                    total_files += 1
                    local_files += 1
                    if not is_stub:
                        self._record_large_and_stale(epath, entry.name, phys_sz, st.st_mtime, allow_stale=record_stale)
                        if collect_dups and st.st_size >= self.min_dup_bytes:
                            self._record_dup_candidate(epath, st.st_size, st.st_mtime)
                        if group_source_tag:
                            self._record_group_candidate(epath, entry.name, phys_sz, st.st_mtime, group_source_tag)
                    if collect_children and phys_sz >= 15 * MB_UNIT:
                        top_children.append({"name": entry.name, "path": epath, "bytes": phys_sz, "is_dir": False})
                elif entry.is_dir(follow_symlinks=False):
                    sub_dirs.append((entry.name, low_name, epath))
            except OSError:
                local_skipped += 1

        if local_files or local_skipped:
            with self._lock:
                self.total_files_scanned += local_files
                self.skipped_permission_count += local_skipped

        def _scan_one_sub(item: Tuple[str, str, str]) -> Tuple[str, str, int, int]:
            ename, low_name, epath = item
            if not self._drive_time_left(drive_mount):
                return ename, epath, 0, 0
            if (
                not has_nested_claims
                and not has_nested_skips
                and (low_name in FAST_PATH_DIR_NAMES or low_name.endswith(FAST_PATH_BUNDLE_EXTS))
            ):
                sb, sf = self._fast_physical_walk(epath, drive_mount=drive_mount)
            else:
                sub_collect_dups = collect_dups and (low_name not in DUP_SKIP_DIR_NAMES) and (not low_name.endswith(DUP_SKIP_BUNDLE_EXTS))
                sb, sf = self._walk_subtree(
                    epath,
                    exclude_claimed=has_nested_claims,
                    check_skips=has_nested_skips,
                    own_norm=root_norm,
                    max_depth=None,
                    record_stale=record_stale,
                    collect_dups=sub_collect_dups,
                    group_source_tag=group_source_tag,
                    drive_mount=drive_mount,
                )
            return ename, epath, sb, sf

        if sub_dirs:
            w = min(workers, len(sub_dirs))
            if w <= 1:
                results = [_scan_one_sub(sd) for sd in sub_dirs]
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=w) as ex:
                    results = list(ex.map(_scan_one_sub, sub_dirs))
            for ename, epath, sb, sf in results:
                total_bytes += sb
                total_files += sf
                if collect_children and sb > 0:
                    top_children.append({"name": ename, "path": epath, "bytes": sb, "is_dir": True})

        top_children.sort(key=lambda x: x["bytes"], reverse=True)
        return total_bytes, total_files, top_children[:max_sub_items]

    def _walk_subtree(
        self,
        start_dir: str,
        exclude_claimed: bool = True,
        check_skips: bool = True,
        own_norm: str = "",
        max_depth: Optional[int] = None,
        record_stale: bool = True,
        collect_dups: bool = False,
        group_source_tag: str = "",
        drive_mount: Optional[str] = None,
    ) -> Tuple[int, int]:
        total_bytes = 0
        total_files = 0
        local_skipped = 0
        stack: List[Tuple[str, int, bool]] = [(start_dir, 0, collect_dups)]
        checks = 0
        need_norm = exclude_claimed or check_skips
        min_track_sz = min(self.min_stale_bytes, self.min_dup_bytes) if self.tier >= 3 else self.min_large_bytes
        if group_source_tag:
            min_track_sz = min(min_track_sz, 20 * MB_UNIT)

        while stack:
            checks += 1
            if checks % 300 == 0 and not self._drive_time_left(drive_mount):
                break
            curr, depth, dup_on = stack.pop()
            try:
                with os.scandir(curr) as it:
                    for entry in it:
                        try:
                            if _is_reparse_or_symlink(entry):
                                continue
                            epath = entry.path
                            if entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                phys_sz, is_stub = _physical_file_bytes(st)
                                total_bytes += phys_sz
                                total_files += 1
                                if not is_stub and (phys_sz >= min_track_sz or st.st_size >= min_track_sz):
                                    if phys_sz >= self.min_stale_bytes or phys_sz >= self.min_large_bytes:
                                        self._record_large_and_stale(epath, entry.name, phys_sz, st.st_mtime, allow_stale=record_stale)
                                    if dup_on and st.st_size >= self.min_dup_bytes:
                                        self._record_dup_candidate(epath, st.st_size, st.st_mtime)
                                    if group_source_tag and phys_sz >= 20 * MB_UNIT:
                                        self._record_group_candidate(epath, entry.name, phys_sz, st.st_mtime, group_source_tag)
                            elif entry.is_dir(follow_symlinks=False):
                                if max_depth is not None and depth >= max_depth:
                                    continue
                                low_name = entry.name.lower()
                                if low_name in self.skip_dir_names_lower:
                                    continue
                                if need_norm:
                                    enorm = norm_path(epath)
                                    if check_skips and enorm in self.skip_exact_paths:
                                        continue
                                    if exclude_claimed and enorm in self.claimed_paths and enorm != own_norm:
                                        continue
                                if (
                                    not need_norm
                                    and max_depth is None
                                    and (low_name in FAST_PATH_DIR_NAMES or low_name.endswith(FAST_PATH_BUNDLE_EXTS))
                                ):
                                    fb, ff = self._fast_physical_walk(epath, drive_mount=drive_mount)
                                    total_bytes += fb
                                    total_files += ff
                                    continue
                                child_dup_on = dup_on and (low_name not in DUP_SKIP_DIR_NAMES) and (not low_name.endswith(DUP_SKIP_BUNDLE_EXTS))
                                stack.append((epath, depth + 1, child_dup_on))
                        except OSError:
                            local_skipped += 1
            except OSError:
                local_skipped += 1

        if total_files or local_skipped:
            with self._lock:
                self.total_files_scanned += total_files
                self.skipped_permission_count += local_skipped
            self._maybe_heartbeat(drive_mount)
        return total_bytes, total_files

    def _dir_kind(self, target: Dict[str, Any]) -> str:
        if target.get("kind"):
            return str(target["kind"])
        cat = target["category"]
        risk = target["risk"]
        if cat == "trash":
            return "trash"
        if cat == "downloads":
            return "downloads"
        if risk == "protected":
            return "protected"
        if risk == "safe" or cat == "cache":
            return "cache"
        return "caution_dir"

    def _get_system_targets(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        返回 (优先热点目录列表, 宽泛容器目录列表)。
        热点目录先扫并 claim，然后 Tier 2/3 执行孤立残留检测，最后再扫宽泛容器目录，彻底杜绝重复计数。
        """
        home = str(Path.home())
        hotspots: List[Dict[str, Any]] = []
        containers: List[Dict[str, Any]] = []

        if IS_MACOS:
            # Tier 1 必扫热点
            hotspots = [
                {
                    "id": "mac_trash",
                    "title": "废纸篓（已删除但未清空）",
                    "path": os.path.join(home, ".Trash"),
                    "category": "trash",
                    "kind": "trash",
                    "risk": "safe",
                    "reason": "你以前删掉但还没倒掉的垃圾，依然实打实占着硬盘空间。",
                    "action_tip": "点开程序坞右下角「废纸篓」，快速瞄一眼没有误删的重要文件，点「清倒」即可秒释放。",
                },
                {
                    "id": "mac_brew_cache",
                    "title": "Homebrew 安装包缓存",
                    "path": os.path.join(home, "Library", "Caches", "Homebrew"),
                    "category": "dev",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "使用 brew 安装软件后留下的旧安装包压缩包，软件已装好，安装包没用了。",
                    "action_tip": "在终端执行 brew cleanup，或直接删除此缓存文件夹。",
                },
                {
                    "id": "mac_pip_cache",
                    "title": "Python pip 下载缓存",
                    "path": os.path.join(home, "Library", "Caches", "pip"),
                    "category": "dev",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "安装 Python 工具时留下的本地缓存包。",
                    "action_tip": "放心清空，或运行 pip3 cache purge。",
                },
                {
                    "id": "mac_chrome_cache",
                    "title": "Chrome 浏览器缓存",
                    "path": os.path.join(home, "Library", "Caches", "Google", "Chrome"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "Chrome 刷网页、看视频积攒的缓存，清理不影响书签和密码。",
                    "action_tip": "关闭 Chrome 后可放心清空，或在浏览器设置里一键清除缓存。",
                },
                {
                    "id": "mac_edge_cache",
                    "title": "Edge 浏览器缓存",
                    "path": os.path.join(home, "Library", "Caches", "Microsoft Edge"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "Edge 浏览器产生的临时网页和多媒体缓存。",
                    "action_tip": "关闭 Edge 后可放心清空。",
                },
                {
                    "id": "mac_npm_cache",
                    "title": "Node.js (npm) 本地缓存",
                    "path": os.path.join(home, ".npm"),
                    "category": "dev",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "安装前端/AI工具依赖时积攒的缓存包。",
                    "action_tip": "放心清理，或运行 npm cache clean --force。",
                },
                {
                    "id": "mac_user_logs",
                    "title": "应用运行日志 (Library/Logs)",
                    "path": os.path.join(home, "Library", "Logs"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "软件崩溃报告和运行记录文本，普通用户完全用不到。",
                    "action_tip": "可放心全选清理。",
                },
                {
                    "id": "mac_sys_caches",
                    "title": "系统级应用缓存 (/Library/Caches)",
                    "path": "/Library/Caches",
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "系统全局软件留下的公共缓存文件。",
                    "action_tip": "可选择性清理体积较大的第三方软件缓存目录。",
                },
                {
                    "id": "mac_downloads",
                    "title": "下载文件夹 (Downloads)",
                    "path": os.path.join(home, "Downloads"),
                    "category": "downloads",
                    "kind": "downloads",
                    "risk": "caution",
                    "reason": "平时浏览器下载的软件安装包（.dmg/.pkg）、压缩包、临时素材全堆在这里，极易忘删。",
                    "action_tip": "打开下载目录按「大小」倒序排列，装完软件的 .dmg/.pkg 安装包和旧压缩包可以直接清掉。",
                },
            ]

            if self.tier == 1:
                # Tier 1 快速扫完 Library/Caches 和 ~/.cache 即可收工
                containers = [
                    {
                        "id": "mac_user_caches",
                        "title": "个人应用缓存总目录 (Library/Caches)",
                        "path": os.path.join(home, "Library", "Caches"),
                        "category": "cache",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "浏览器、音乐、剪辑软件等日常产生的临时缓存，删掉后软件需要时会重新生成，不影响文档和账号。",
                        "action_tip": "点开按体积排序，把占几百 MB～几 GB 的软件子目录放心清掉（先退出对应软件）。",
                    },
                    {
                        "id": "mac_dot_cache",
                        "title": "通用工具与 AI 缓存 (~/.cache)",
                        "path": os.path.join(home, ".cache"),
                        "category": "dev",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "各类开源工具、Python/UV/HuggingFace 留下的缓存文件（注意查看是否含想保留的 AI 模型）。",
                        "action_tip": "点开文件夹，优先清掉 uv/pip/playwright 等临时缓存；若里面有常用 AI 模型可保留。",
                    },
                ]
            else:
                # Tier 2 & 3 扩展深度热点
                hotspots.extend([
                    {
                        "id": "mac_xcode_derived",
                        "title": "Xcode 编译缓存 (DerivedData)",
                        "path": os.path.join(home, "Library", "Developer", "Xcode", "DerivedData"),
                        "category": "dev",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "苹果开发工具生成的临时编译产物，删掉后下次编译会自动重建。",
                        "action_tip": "可放心清空整个文件夹，经常能一次性腾出好几个 G。",
                    },
                    {
                        "id": "mac_xcode_sim",
                        "title": "iOS 模拟器镜像与缓存",
                        "path": os.path.join(home, "Library", "Developer", "CoreSimulator"),
                        "category": "dev",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "历史版本的 iPhone/iPad 模拟器系统文件，非常占空间。",
                        "action_tip": "可在终端执行 xcrun simctl delete unavailable 安全清理不可用的旧模拟器。",
                    },
                    {
                        "id": "mac_docker",
                        "title": "Docker 镜像与虚拟磁盘",
                        "path": os.path.join(home, "Library", "Containers", "com.docker.docker", "Data"),
                        "category": "dev",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "Docker 虚拟磁盘与容器镜像存储目录，常不知不觉膨胀到几十 GB。",
                        "action_tip": "请在终端运行 docker system prune -a 清理无用镜像和缓存，切勿直接删虚拟磁盘文件。",
                    },
                    {
                        "id": "mac_dot_cache",
                        "title": "通用工具与 AI 缓存 (~/.cache)",
                        "path": os.path.join(home, ".cache"),
                        "category": "dev",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "各类开源工具、Python/UV/HuggingFace 留下的缓存文件（注意查看是否含想保留的 AI 模型）。",
                        "action_tip": "点开文件夹，优先清掉 uv/pip/playwright 等临时缓存；若里面有常用 AI 模型可保留。",
                    },
                    {
                        "id": "mac_ollama",
                        "title": "Ollama 本地 AI 大模型",
                        "path": os.path.join(home, ".ollama"),
                        "category": "dev",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "本地运行的大语言模型文件，单个动辄 4~20 GB。",
                        "action_tip": "建议用终端 ollama rm <不用的模型名> 精准删掉吃灰模型。",
                    },
                    {
                        "id": "mac_wechat",
                        "title": "微信聊天记录与媒体缓存",
                        "path": os.path.join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Library", "Application Support", "com.tencent.xinWeChat"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "Mac 上最常见的「空间黑洞」！群里的图片、视频、表情包和接收文件全堆在这里。",
                        "action_tip": "⚠️千万别直接删整个文件夹！请打开微信 -> 左下角「更多」-> 设置 -> 通用 -> 存储空间管理，放心清缓存和过期大视频。",
                    },
                    {
                        "id": "mac_qq",
                        "title": "QQ 聊天文件与缓存",
                        "path": os.path.join(home, "Library", "Containers", "com.tencent.qq"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "QQ 接收的群视频、图片和历史文件缓存。",
                        "action_tip": "打开 QQ -> 设置 -> 存储管理 -> 清理缓存，不要手动暴力删除文件夹。",
                    },
                    {
                        "id": "mac_dingtalk",
                        "title": "钉钉办公文件与缓存",
                        "path": os.path.join(home, "Library", "Application Support", "DingTalkMac"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "钉钉桌面端接收的工作文件、图片和会议缓存。",
                        "action_tip": "打开钉钉 -> 设置 -> 通用 -> 清理缓存，切勿直接删除整个数据目录。",
                    },
                    {
                        "id": "mac_feishu",
                        "title": "飞书本地缓存与附件",
                        "path": os.path.join(home, "Library", "Application Support", "LarkShell"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "飞书桌面端离线缓存、图片预加载和下载附件。",
                        "action_tip": "在飞书设置 -> 通用 -> 清除缓存即可，不影响云端文档。",
                    },
                    {
                        "id": "mac_adobe_cache",
                        "title": "Adobe 媒体渲染缓存",
                        "path": os.path.join(home, "Library", "Application Support", "Adobe", "Common"),
                        "category": "media",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "PR / AE / PS 自动生成的视频预览与媒体缓存文件，删掉不影响工程。",
                        "action_tip": "关闭 Adobe 软件后可放心清空 Media Cache Files 子目录。",
                    },
                    {
                        "id": "mac_ios_backup",
                        "title": "iPhone / iPad 本地整机备份",
                        "path": os.path.join(home, "Library", "Application Support", "MobileSync", "Backup"),
                        "category": "docs",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "以前连数据线给手机做过的本地备份，一份就能占掉 50~150 GB。",
                        "action_tip": "如果手机已经换新或开了 iCloud 备份，可在访达连接手机或在此删除陈旧备份。",
                    },
                    {
                        "id": "mac_jianying",
                        "title": "剪映专业版草稿与缓存",
                        "path": os.path.join(home, "Movies", "JianyingPro"),
                        "category": "media",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "剪辑视频时自动生成的渲染缓存、代理视频和历史项目草稿。",
                        "action_tip": "打开剪映 -> 设置清理缓存；已发完不再改的旧视频草稿在软件内删掉即可腾出大量空间。",
                    },
                    {
                        "id": "mac_jianying_container",
                        "title": "剪映专业版应用容器缓存",
                        "path": os.path.join(home, "Library", "Containers", "com.lemon.lvpro"),
                        "category": "media",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "剪映 App Store 版存储的特效素材、渲染缓存和项目数据。",
                        "action_tip": "请在剪映软件设置内清理缓存，避免误删未导出的草稿。",
                    },
                ])
                # 宽泛容器（在孤立残留检测之后再扫，避免重复计数）
                containers = [
                    {
                        "id": "mac_user_caches",
                        "title": "个人应用缓存总目录 (Library/Caches)",
                        "path": os.path.join(home, "Library", "Caches"),
                        "category": "cache",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "浏览器、音乐、剪辑软件等日常产生的临时缓存，删掉后软件需要时会重新生成，不影响文档和账号。",
                        "action_tip": "点开按体积排序，把占几百 MB～几 GB 的软件子目录放心清掉（先退出对应软件）。",
                    },
                    {
                        "id": "mac_app_support",
                        "title": "软件数据大本营 (Application Support)",
                        "path": os.path.join(home, "Library", "Application Support"),
                        "category": "cache",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "存放各类已装软件的配置、扩展和本地数据（已扣除单独列出的残留与缓存热点）。",
                        "action_tip": "只清理明确不再使用的软件数据或 Cache 子目录，正在用的软件别乱删。",
                    },
                    {
                        "id": "mac_movies",
                        "title": "影片文件夹 (Movies)",
                        "path": os.path.join(home, "Movies"),
                        "category": "media",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "存放屏幕录制、视频素材和影视文件，单个文件体积大。",
                        "action_tip": "挑出已剪完、已发布的旧素材转存到移动硬盘或删除。",
                    },
                    {
                        "id": "mac_pictures",
                        "title": "图片与照片图库 (Pictures)",
                        "path": os.path.join(home, "Pictures"),
                        "category": "media",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "存放个人照片图库和图片资产，属于珍贵个人回忆。",
                        "action_tip": "建议先备份或开启云相册优化，切勿直接删除照片图库文件。",
                    },
                    {
                        "id": "mac_desktop",
                        "title": "桌面文件 (Desktop)",
                        "path": os.path.join(home, "Desktop"),
                        "category": "docs",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "随手放在桌面上的临时截图、录屏和工作资料。",
                        "action_tip": "定期整理归档，删掉用完的临时截图和安装包。",
                    },
                    {
                        "id": "mac_documents",
                        "title": "个人文稿 (Documents)",
                        "path": os.path.join(home, "Documents"),
                        "category": "docs",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "存放你的项目文件、合同文档、笔记等核心资料，默认保护级别最高。",
                        "action_tip": "重要资料请先确认再手动归档，切勿一键清理。",
                    },
                    {
                        "id": "mac_apps",
                        "title": "已安装的应用程序 (/Applications)",
                        "path": "/Applications",
                        "category": "apps",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "电脑上所有软件的本体所在位置。",
                        "action_tip": "如果看到长期吃灰的大型软件（如大型游戏、不用的剪辑软件），可手动拖入废纸篓卸载。",
                    },
                ]

        elif IS_WINDOWS:
            local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
            roaming_app = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
            prog_data = os.environ.get("ProgramData", os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "ProgramData"))
            temp_dir = os.environ.get("TEMP", os.path.join(local_app, "Temp"))
            sys_drive = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"

            hotspots = [
                {
                    "id": "win_recycle_c",
                    "title": f"回收站 ({sys_drive}$Recycle.Bin)",
                    "path": os.path.join(sys_drive, "$Recycle.Bin"),
                    "category": "trash",
                    "kind": "trash",
                    "risk": "safe",
                    "reason": "你平时按 Delete 删掉但没清空的文件，其实还在占系统盘空间。",
                    "action_tip": "直接右键桌面「回收站 -> 清空回收站」即可瞬间释放。",
                },
                {
                    "id": "win_user_temp",
                    "title": "当前用户临时文件 (Temp)",
                    "path": temp_dir,
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "软件安装、解压和运行时留下的临时垃圾，用完就不会再被系统自动清掉。",
                    "action_tip": "打开文件夹全选删除即可，提示「正在使用」的几个文件点跳过就行。",
                },
                {
                    "id": "win_sys_temp",
                    "title": "Windows 系统临时目录",
                    "path": os.path.join(sys_drive, "Windows", "Temp"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "系统服务和后台更新留下的临时垃圾文件。",
                    "action_tip": "全选删除，遇到提示正在占用的直接跳过，完全安全。",
                },
                {
                    "id": "win_update_dl",
                    "title": "Windows 系统更新残留安装包",
                    "path": os.path.join(sys_drive, "Windows", "SoftwareDistribution", "Download"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "系统升级完以后遗留的旧更新安装包，动辄占掉几个 G。",
                    "action_tip": "系统已更新完毕时，里面的文件可放心清空（或用系统自带「磁盘清理 -> 清理系统文件」）。",
                },
                {
                    "id": "win_chrome_cache",
                    "title": "Chrome 浏览器缓存",
                    "path": os.path.join(local_app, "Google", "Chrome", "User Data", "Default", "Cache"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "刷网页、看视频自动存下来的临时缓存，不影响书签和密码。",
                    "action_tip": "关闭 Chrome 后可直接清空，或在浏览器设置里一键清除缓存。",
                },
                {
                    "id": "win_edge_cache",
                    "title": "Edge 浏览器缓存",
                    "path": os.path.join(local_app, "Microsoft", "Edge", "User Data", "Default", "Cache"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "微软自带 Edge 浏览器积累的网页图片和多媒体缓存。",
                    "action_tip": "关闭 Edge 后可放心清空，或在浏览器设置里清除。",
                },
                {
                    "id": "win_downloads",
                    "title": "下载文件夹 (Downloads)",
                    "path": os.path.join(home, "Downloads"),
                    "category": "downloads",
                    "kind": "downloads",
                    "risk": "caution",
                    "reason": "浏览器默认下载到 C 盘的安装包（.exe/.msi）、压缩包和各类文件，常年只进不出。",
                    "action_tip": "按大小倒序看，装完软件的 .exe 安装包和旧压缩包放心删，有用的文件移到 D 盘。",
                },
            ]

            if self.tier >= 2:
                hotspots.extend([
                    {
                        "id": "win_pip_cache",
                        "title": "Python pip 下载缓存",
                        "path": os.path.join(local_app, "pip", "Cache"),
                        "category": "dev",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "安装 Python 工具留下的离线安装包缓存。",
                        "action_tip": "可放心直接清空。",
                    },
                    {
                        "id": "win_npm_cache",
                        "title": "Node.js (npm) 缓存",
                        "path": os.path.join(roaming_app, "npm-cache"),
                        "category": "dev",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "前端/脚本工具下载依赖留下的本地缓存。",
                        "action_tip": "可放心清理。",
                    },
                    {
                        "id": "win_wechat_old",
                        "title": "微信聊天文件与缓存 (WeChat Files)",
                        "path": os.path.join(home, "Documents", "WeChat Files"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "Windows C 盘爆红的头号元凶！微信默认把所有群图片、视频、文件全存在 C 盘。",
                        "action_tip": "⚠️千万别直接删整个文件夹！请打开微信 -> 设置 -> 文件管理 -> 更改默认保存位置到 D 盘，并点「存储空间管理」清缓存。",
                    },
                    {
                        "id": "win_wechat_new",
                        "title": "新版微信 4.0 数据目录 (xwechat_files)",
                        "path": os.path.join(home, "Documents", "xwechat_files"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "新版微信默认存放在 C 盘文档里的聊天附件、图片与视频大本营。",
                        "action_tip": "打开微信 -> 设置 -> 账号与存储 -> 存储空间管理，只清理缓存和过期视频，切勿暴力删目录。",
                    },
                    {
                        "id": "win_qq",
                        "title": "QQ 聊天文件与缓存 (Tencent Files)",
                        "path": os.path.join(home, "Documents", "Tencent Files"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "QQ 多年积攒的群图、表情包和接收文件，往往占几十 GB。",
                        "action_tip": "打开 QQ -> 设置 -> 文件管理/存储管理，清理缓存并把文件目录迁移到 D 盘。",
                    },
                    {
                        "id": "win_dingtalk",
                        "title": "钉钉办公缓存与文件",
                        "path": os.path.join(roaming_app, "DingTalk"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "钉钉接收的工作附件、图片与会议缓存。",
                        "action_tip": "在钉钉设置里清理缓存并将文件目录迁至 D 盘。",
                    },
                    {
                        "id": "win_feishu",
                        "title": "飞书本地缓存与数据",
                        "path": os.path.join(local_app, "LarkShell"),
                        "category": "chat",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "飞书桌面端缓存与本地离线文件。",
                        "action_tip": "在飞书「设置 -> 通用 -> 清除缓存」释放空间。",
                    },
                    {
                        "id": "win_jianying",
                        "title": "剪映专业版缓存与草稿",
                        "path": os.path.join(local_app, "JianyingPro"),
                        "category": "media",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "剪辑视频时默认堆在 C 盘的渲染缓存、特效素材和草稿。",
                        "action_tip": "打开剪映 -> 全局设置 -> 清理缓存，并把草稿路径改到非系统盘。",
                    },
                    {
                        "id": "win_adobe_cache",
                        "title": "Adobe 媒体缓存",
                        "path": os.path.join(roaming_app, "Adobe", "Common"),
                        "category": "media",
                        "kind": "cache",
                        "risk": "safe",
                        "reason": "PR / AE 等 Adobe 软件自动生成的预览与媒体缓存。",
                        "action_tip": "关闭 Adobe 软件后可放心清空 Media Cache Files 目录。",
                    },
                    {
                        "id": "win_docker",
                        "title": "Docker 虚拟磁盘与镜像",
                        "path": os.path.join(local_app, "Docker"),
                        "category": "dev",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "Docker Desktop 的 WSL2 虚拟硬盘（ext4.vhdx），极易膨胀占满 C 盘。",
                        "action_tip": "运行 docker system prune -a 清理无用镜像，并可在 Docker 设置中将镜像位置改到 D 盘。",
                    },
                    {
                        "id": "win_hiberfil",
                        "title": "系统休眠镜像文件 (hiberfil.sys)",
                        "path": os.path.join(sys_drive, "hiberfil.sys"),
                        "category": "apps",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "Windows 休眠功能预留的巨型文件，通常直接吃掉内存容量 40%~75%（8~24 GB）。",
                        "action_tip": "如果平时不用「休眠」（只用关机/睡眠），可用管理员终端运行 powercfg -h off 直接腾出十几个 G，切勿强行手动删文件。",
                    },
                ])
                containers = [
                    {
                        "id": "win_desktop",
                        "title": "桌面文件 (Desktop)",
                        "path": os.path.join(home, "Desktop"),
                        "category": "docs",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "很多小白不知道：桌面上的所有大视频、文件夹其实全都占着 C 盘空间！",
                        "action_tip": "把桌面上的大文件夹和大视频剪切挪到 D 盘，桌面只留快捷方式，C 盘立马瘦身。",
                    },
                    {
                        "id": "win_videos",
                        "title": "视频文件夹 (Videos)",
                        "path": os.path.join(home, "Videos"),
                        "category": "media",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "录屏软件和剪辑工具默认输出的视频，默认也在 C 盘。",
                        "action_tip": "把不需要再编辑的大视频移到 D 盘或外接硬盘。",
                    },
                    {
                        "id": "win_pictures",
                        "title": "图片文件夹 (Pictures)",
                        "path": os.path.join(home, "Pictures"),
                        "category": "media",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "存放个人照片、截图和图片素材，属于重要个人资料。",
                        "action_tip": "先备份再整理，切勿整目录删除。",
                    },
                    {
                        "id": "win_documents",
                        "title": "个人文档 (Documents)",
                        "path": os.path.join(home, "Documents"),
                        "category": "docs",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "存放个人文档、游戏存档及部分软件配置（已扣除单独列出的微信/QQ目录）。",
                        "action_tip": "属于核心个人数据，请逐个确认后再移动或归档，切勿整目录删除。",
                    },
                    {
                        "id": "win_appdata_local",
                        "title": "软件本地数据 (AppData\\Local)",
                        "path": local_app,
                        "category": "cache",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "存放各类 Windows 软件的缓存、更新包和离线数据（已扣除单独列出的残留与缓存）。",
                        "action_tip": "展开看体积排名前几的软件，只清理已卸载软件残留或明确的 Cache 文件夹，别删整个 AppData。",
                    },
                    {
                        "id": "win_appdata_roaming",
                        "title": "软件漫游配置 (AppData\\Roaming)",
                        "path": roaming_app,
                        "category": "cache",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "存放软件配置、登录态及部分客户端缓存。",
                        "action_tip": "不要整目录清空，只针对已确认的大体积缓存子目录清理。",
                    },
                    {
                        "id": "win_program_data",
                        "title": "系统公共应用数据 (ProgramData)",
                        "path": prog_data,
                        "category": "apps",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "存放跨用户共享的软件数据、安装包缓存与服务日志。",
                        "action_tip": "切勿整目录删除，仅清理明确识别出的已卸载软件残留或大体积缓存。",
                    },
                    {
                        "id": "win_program_files",
                        "title": "已安装软件目录 (Program Files)",
                        "path": os.path.join(sys_drive, "Program Files"),
                        "category": "apps",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "Windows 安装的大型软件本体所在目录。",
                        "action_tip": "⚠️千万别直接删文件夹！请到「设置 -> 应用 -> 已安装的应用」里正常卸载不用的软件。",
                    },
                    {
                        "id": "win_program_files_x86",
                        "title": "32位软件安装目录 (Program Files x86)",
                        "path": os.path.join(sys_drive, "Program Files (x86)"),
                        "category": "apps",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "大量常见软件与游戏（如 Steam 等）的默认安装目录。",
                        "action_tip": "⚠️请通过系统「卸载程序」或软件自带卸载器移除，切勿直接删除目录。",
                    },
                    {
                        "id": "win_windows_dir",
                        "title": "Windows 操作系统核心 (C:\\Windows)",
                        "path": os.path.join(sys_drive, "Windows"),
                        "category": "apps",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "操作系统命根子（包含 System32、WinSxS 等核心组件），删错会导致电脑开不了机。",
                        "action_tip": "🔴严禁手动删文件！如需瘦身只能用系统自带「设置 -> 系统 -> 存储 -> 临时文件」清理。",
                    },
                ]
        else:
            # Linux
            hotspots = [
                {
                    "id": "linux_trash",
                    "title": "回收站 (Trash)",
                    "path": os.path.join(home, ".local", "share", "Trash"),
                    "category": "trash",
                    "kind": "trash",
                    "risk": "safe",
                    "reason": "已删除但未清空的文件。",
                    "action_tip": "确认无误后清空回收站。",
                },
                {
                    "id": "linux_cache",
                    "title": "用户缓存 (~/.cache)",
                    "path": os.path.join(home, ".cache"),
                    "category": "cache",
                    "kind": "cache",
                    "risk": "safe",
                    "reason": "系统和应用生成的临时缓存。",
                    "action_tip": "可按需清理体积大的缓存子目录。",
                },
                {
                    "id": "linux_downloads",
                    "title": "下载目录 (Downloads)",
                    "path": os.path.join(home, "Downloads"),
                    "category": "downloads",
                    "kind": "downloads",
                    "risk": "caution",
                    "reason": "日常下载的安装包与临时文件。",
                    "action_tip": "按大小倒序清理不再需要的文件。",
                },
            ]
            if self.tier >= 2:
                containers = [
                    {
                        "id": "linux_local_share",
                        "title": "本地应用数据 (~/.local/share)",
                        "path": os.path.join(home, ".local", "share"),
                        "category": "cache",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "存放各类桌面软件的本地数据与缓存。",
                        "action_tip": "仅清理确认不再使用的软件目录。",
                    },
                    {
                        "id": "linux_documents",
                        "title": "个人文档 (Documents)",
                        "path": os.path.join(home, "Documents"),
                        "category": "docs",
                        "kind": "protected",
                        "risk": "protected",
                        "reason": "存放个人重要文档与项目资料。",
                        "action_tip": "请确认后再归档，切勿一键清理。",
                    },
                    {
                        "id": "linux_videos",
                        "title": "视频文件夹 (Videos)",
                        "path": os.path.join(home, "Videos"),
                        "category": "media",
                        "kind": "caution_dir",
                        "risk": "caution",
                        "reason": "本地视频与录屏文件。",
                        "action_tip": "清理不再需要的旧视频素材。",
                    },
                ]

        return hotspots, containers

    def _scan_wechat_or_qq_breakdown(
        self,
        root_path: str,
        app_label: str,
        collect_dups: bool = False,
        drive_mount: Optional[str] = None,
    ) -> Tuple[int, int, List[Dict[str, Any]], Dict[str, Any]]:
        """
        微信 / QQ 内部结构化拆解：将底层晦涩哈希目录分类汇总成 5 个大白话桶：
        群视频与小视频 / 聊天图片 / 接收文件 / 缓存与临时数据 / 其他聊天数据。
        """
        buckets = {
            "video": {"label": "群视频与小视频 (Video)", "bytes": 0, "note": "群聊和私聊自动缓存的视频，通常是最大头，可在软件内存储空间管理安全清理"},
            "image": {"label": "聊天图片 (Image)", "bytes": 0, "note": "日常收发的图片、表情包与缩略图缓存"},
            "file": {"label": "接收文件 (File)", "bytes": 0, "note": "聊天中接收的文档、压缩包与工作附件，清理前请先确认重要文件已另存"},
            "cache": {"label": "缓存与临时数据 (Cache/Temp)", "bytes": 0, "note": "小程序、网页预览、日志与头像缓存，在软件内一键清理缓存即可安全释放"},
            "other": {"label": "其他聊天数据", "bytes": 0, "note": "聊天记录数据库、语音与核心配置，切勿手动删除"},
        }
        video_exts = {".mp4", ".mov", ".m4v", ".avi", ".mkv", ".flv"}
        img_exts = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic"}
        doc_exts = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".7z", ".dmg", ".exe", ".pkg"}

        total_bytes = 0
        total_files = 0
        local_skipped = 0
        stack = [root_path]
        checks = 0
        root_len = len(root_path.rstrip("\\/"))

        while stack:
            checks += 1
            if checks % 300 == 0 and not self._drive_time_left(drive_mount):
                break
            curr = stack.pop()
            rel_low = curr[root_len:].replace("\\", "/").lower()
            try:
                with os.scandir(curr) as it:
                    for entry in it:
                        try:
                            if _is_reparse_or_symlink(entry):
                                continue
                            epath = entry.path
                            if entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                phys_sz, is_stub = _physical_file_bytes(st)
                                total_bytes += phys_sz
                                total_files += 1
                                if not is_stub:
                                    if phys_sz >= self.min_stale_bytes or phys_sz >= self.min_large_bytes:
                                        self._record_large_and_stale(epath, entry.name, phys_sz, st.st_mtime, allow_stale=True)
                                    if collect_dups and st.st_size >= self.min_dup_bytes:
                                        self._record_dup_candidate(epath, st.st_size, st.st_mtime)

                                ext = os.path.splitext(entry.name)[1].lower()
                                if "/video" in rel_low or "videos" in rel_low or ext in video_exts:
                                    bkey = "video"
                                elif any(k in rel_low for k in ("/file", "filestorage/file", "/documents", "/attach")) or ext in doc_exts:
                                    bkey = "file"
                                elif any(k in rel_low for k in ("/cache", "/temp", "/tmp", "/log", "/wxa", "/applet", "/xweb", "/avatar", "/sns", "webview")):
                                    bkey = "cache"
                                elif any(k in rel_low for k in ("/image", "/pic", "/thumb", "/emoticon", "/sticker", "msgattach")) or ext in img_exts:
                                    bkey = "image"
                                else:
                                    bkey = "other"
                                buckets[bkey]["bytes"] += phys_sz
                            elif entry.is_dir(follow_symlinks=False):
                                stack.append(epath)
                        except OSError:
                            local_skipped += 1
            except OSError:
                local_skipped += 1

        if total_files or local_skipped:
            with self._lock:
                self.total_files_scanned += total_files
                self.skipped_permission_count += local_skipped

        sub_items: List[Dict[str, Any]] = []
        parts_brief: List[Dict[str, Any]] = []
        for k, info in sorted(buckets.items(), key=lambda kv: kv[1]["bytes"], reverse=True):
            if info["bytes"] >= 10 * MB_UNIT:
                sub_items.append({
                    "name": info["label"],
                    "display_name": info["label"],
                    "path": root_path,
                    "bytes": info["bytes"],
                    "risk": "safe" if k == "cache" else "caution",
                    "note": info["note"],
                })
                parts_brief.append({"name": info["label"], "bytes": info["bytes"]})

        record = {
            "app": app_label,
            "path": root_path,
            "total_bytes": total_bytes,
            "parts": parts_brief,
        }
        return total_bytes, total_files, sub_items, record

    def _scan_target_list(
        self,
        targets: List[Dict[str, Any]],
        dir_items: List[Dict[str, Any]],
        min_bytes: int = 5 * MB_UNIT,
        drive_mount: Optional[str] = None,
    ) -> None:
        """预声明路径后多线程并行扫描目标列表，确保零重复计数且大幅提速。"""
        chat_breakdown_ids = {"mac_wechat", "mac_qq", "win_wechat_old", "win_wechat_new", "win_qq"}
        download_ids = {"mac_downloads", "win_downloads", "linux_downloads"}
        desktop_ids = {"mac_desktop", "win_desktop"}

        work_list: List[Tuple[Dict[str, Any], str]] = []
        with self._lock:
            for t in targets:
                p = t["path"]
                if not os.path.exists(p):
                    continue
                p_norm = norm_path(p)
                if p_norm in self.claimed_paths:
                    continue
                # 预先占坑再并发：父子目录可同时并发扫描，父目录会自动跳过已占坑的子目录！
                self.claimed_paths.add(p_norm)
                work_list.append((t, p_norm))

        if not work_list or not self._drive_time_left(drive_mount):
            return

        def _worker(item_pair: Tuple[Dict[str, Any], str]) -> Optional[Dict[str, Any]]:
            t, p_norm = item_pair
            if not self._drive_time_left(drive_mount):
                return None
            p = t["path"]
            tid = t["id"]
            allow_stale = t["category"] not in ("trash", "cache", "apps")
            allow_dups = self.tier >= 3 and t["category"] in ("downloads", "docs", "media", "chat")

            if tid in chat_breakdown_ids and os.path.isdir(p):
                app_lbl = "微信" if "wechat" in tid else "QQ"
                sz, fcount, enriched_subs, bd_rec = self._scan_wechat_or_qq_breakdown(
                    p, app_label=app_lbl, collect_dups=allow_dups, drive_mount=drive_mount
                )
                if sz >= min_bytes and bd_rec["parts"]:
                    with self._lock:
                        self.wechat_breakdown.append(bd_rec)
            else:
                grp_tag = "downloads" if tid in download_ids else ("desktop" if tid in desktop_ids else "")
                giant_ids = {"mac_documents", "mac_apps", "mac_app_support", "win_documents", "win_program_files", "win_program_files_x86", "win_windows_dir"}
                if tid in giant_ids and os.path.isdir(p):
                    sz, fcount, sub_items = self.scan_dir_stats_parallel(
                        p,
                        collect_children=True,
                        max_sub_items=10,
                        exclude_claimed=True,
                        record_stale=allow_stale,
                        collect_dups=allow_dups,
                        own_norm=p_norm,
                        group_source_tag=grp_tag,
                        workers=min(4, self.max_workers),
                        drive_mount=drive_mount,
                    )
                else:
                    sz, fcount, sub_items = self.scan_dir_stats(
                        p,
                        collect_children=True,
                        max_sub_items=10,
                        exclude_claimed=True,
                        record_stale=allow_stale,
                        collect_dups=allow_dups,
                        own_norm=p_norm,
                        group_source_tag=grp_tag,
                        drive_mount=drive_mount,
                    )
                enriched_subs = []
                for s in sub_items:
                    info = match_app_knowledge(s["name"])
                    enriched_subs.append({
                        "name": s["name"],
                        "display_name": info[0] if info else s["name"],
                        "path": s["path"],
                        "bytes": s["bytes"],
                        "risk": info[2] if info else t["risk"],
                        "note": info[3] if info else "",
                    })

            if sz < min_bytes:
                return None

            kind = self._dir_kind(t)
            drive = detect_drive_for_path(p, self.disks)
            return {
                "id": tid,
                "name": t["title"],
                "path": p,
                "drive": drive,
                "bytes": sz,
                "file_count": fcount,
                "category": t["category"],
                "category_name": CATEGORIES_META[t["category"]]["name"],
                "kind": kind,
                "kind_label": KIND_LABELS[kind],
                "risk": t["risk"],
                "risk_label": RISK_LABELS[t["risk"]],
                "reason": t["reason"],
                "action_tip": t["action_tip"],
                "days_old": None,
                "open_cmd": make_open_cmd(p, is_file=os.path.isfile(p)),
                "sub_items": enriched_subs,
            }

        workers = min(self.max_workers, len(work_list))
        if workers <= 1:
            for wp in work_list:
                res = _worker(wp)
                if res:
                    dir_items.append(res)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                for res in ex.map(_worker, work_list):
                    if res:
                        dir_items.append(res)

    def _inspect_orphan_dir_signals(self, dir_path: str, base_mtime: float) -> Tuple[int, bool, bool]:
        """
        快速检查候选残留目录的一级子项（上限 120 项）：
        返回 (最新修改距今天数, 是否含可执行启动器 .exe/.app, 是否疑似游戏存档目录)。
        """
        newest = base_mtime
        has_launcher = False
        has_save_hint = False
        save_tokens = ("save", "saves", "savedata", "savegames", "profile", "profiles")
        low_path = dir_path.lower()
        if any(tok in low_path for tok in ("savedata", "savegames", "saves")):
            has_save_hint = True
        try:
            with os.scandir(dir_path) as it:
                for idx, child in enumerate(it):
                    if idx >= 120:
                        break
                    try:
                        if child.is_symlink():
                            continue
                        cname_low = child.name.lower()
                        if cname_low.endswith((".exe", ".app")):
                            has_launcher = True
                        if cname_low in save_tokens or cname_low.endswith(".sav"):
                            has_save_hint = True
                        cm = child.stat(follow_symlinks=False).st_mtime
                        if cm > newest:
                            newest = cm
                    except OSError:
                        pass
        except OSError:
            pass
        return max(0, int((self.now_ts - newest) / 86400)), has_launcher, has_save_hint

    def _scan_orphan_apps(self, dir_items: List[Dict[str, Any]], drive_mount: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Tier 2 & 3：交叉比对本机已安装软件与 Application Support / Caches / AppData / ProgramData，
        并行测算候选目录体积，揪出疑似已卸载软件的残留目录（>=20MB 且最近 30 天内无任何变动，避免误报绿色版软件），
        同时加入 claimed_paths 防止与父目录重复计算。
        """
        if self.tier < 2 or not self._drive_time_left(drive_mount):
            return []

        home = str(Path.home())
        installed_compacts, installed_tokens = _collect_installed_app_signatures()

        scan_roots: List[Tuple[str, str]] = []
        if IS_MACOS:
            scan_roots = [
                (os.path.join(home, "Library", "Application Support"), "Application Support"),
                (os.path.join(home, "Library", "Caches"), "Library/Caches"),
            ]
        elif IS_WINDOWS:
            local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
            roaming_app = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
            prog_data = os.environ.get("ProgramData", os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "ProgramData"))
            scan_roots = [
                (local_app, "AppData\\Local"),
                (roaming_app, "AppData\\Roaming"),
                (prog_data, "ProgramData"),
            ]
        else:
            scan_roots = [
                (os.path.join(home, ".local", "share"), "~/.local/share"),
                (os.path.join(home, ".config"), "~/.config"),
            ]

        # 收集主目录下的隐藏配置目录名（如 ~/.rime / ~/.cursor），防止误判活跃 CLI/工具
        home_dotfiles: Set[str] = set()
        try:
            for he in os.scandir(home):
                if he.name.startswith(".") and len(he.name) > 2:
                    home_dotfiles.add(he.name[1:].lower())
        except OSError:
            pass

        min_orphan_bytes = 20 * MB_UNIT
        raw_tasks: List[Tuple[str, str, str, str, int, bool]] = []

        for root, root_label in scan_roots:
            if not self._drive_time_left(drive_mount) or not os.path.isdir(root):
                continue
            try:
                entries = list(os.scandir(root))
            except OSError:
                with self._lock:
                    self.skipped_permission_count += 1
                continue

            for entry in entries:
                try:
                    if _is_reparse_or_symlink(entry) or not entry.is_dir(follow_symlinks=False):
                        continue
                    epath = entry.path
                    enorm = norm_path(epath)
                    if enorm in self.claimed_paths or enorm in self.skip_exact_paths:
                        continue
                    if entry.name.lower() in home_dotfiles:
                        continue
                    if not _is_likely_orphan_name(entry.name, installed_compacts, installed_tokens):
                        continue
                    st = entry.stat(follow_symlinks=False)
                    # 综合目录自身与一级子项：30 天内活跃变动或含 .exe/.app 启动器的跳过（便携/绿色版软件）
                    last_mod_days, has_launcher, has_save_hint = self._inspect_orphan_dir_signals(epath, st.st_mtime)
                    if last_mod_days < 30 or has_launcher:
                        continue
                    raw_tasks.append((epath, enorm, entry.name, root_label, last_mod_days, has_save_hint))
                except OSError:
                    with self._lock:
                        self.skipped_permission_count += 1

        if not raw_tasks:
            return []

        def _measure_orphan(item: Tuple[str, str, str, str, int, bool]) -> Optional[Dict[str, Any]]:
            epath, enorm, raw_name, root_label, last_mod_days, has_save_hint = item
            if not self._drive_time_left(drive_mount):
                return None
            sz, fcount, sub_items = self.scan_dir_stats(
                epath,
                collect_children=True,
                max_sub_items=6,
                exclude_claimed=True,
                record_stale=False,
                own_norm=enorm,
                drive_mount=drive_mount,
            )
            if sz < min_orphan_bytes:
                return None
            disp_name = _format_orphan_display_name(raw_name)
            drive = detect_drive_for_path(epath, self.disks)
            idle_label = "长期闲置 (≥90天)" if last_mod_days >= 90 else "中期闲置 (30–89天)"
            if has_save_hint:
                confidence = "medium"
                reason = (
                    f"未在已安装列表中找到「{disp_name}」，位于 {root_label}（{idle_label}，约 {last_mod_days} 天未变动），"
                    f"但目录含疑似游戏存档/配置文件，已保守降级，请务必核实后再处理。"
                )
            else:
                confidence = "high" if last_mod_days >= 90 else "medium"
                reason = (
                    f"未在已安装应用列表中找到「{disp_name}」，位于 {root_label}（{idle_label}，约 {last_mod_days} 天未变动），"
                    f"疑似已卸载软件数据或长期未用的绿色工具目录。"
                )
            action_tip = (
                f"先点开目录确认你确实已卸载「{disp_name}」（且不是绿色版工具或需保留的游戏存档）后，可移入废纸篓/回收站释放空间。"
            )
            return {
                "enorm": enorm,
                "app_name": disp_name,
                "raw_name": raw_name,
                "path": epath,
                "drive": drive,
                "bytes": sz,
                "file_count": fcount,
                "last_modified_days": last_mod_days,
                "idle_label": idle_label,
                "confidence": confidence,
                "is_possible_save": has_save_hint,
                "reason": reason,
                "action_tip": action_tip,
                "open_cmd": make_open_cmd(epath, is_file=False),
                "sub_items": [
                    {
                        "name": s["name"],
                        "display_name": s["name"],
                        "path": s["path"],
                        "bytes": s["bytes"],
                        "note": "",
                    }
                    for s in sub_items
                ],
            }

        candidates: List[Dict[str, Any]] = []
        workers = min(self.max_workers, len(raw_tasks))
        if workers <= 1:
            for rt in raw_tasks:
                res = _measure_orphan(rt)
                if res:
                    candidates.append(res)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                for res in ex.map(_measure_orphan, raw_tasks):
                    if res:
                        candidates.append(res)

        candidates.sort(key=lambda x: x["bytes"], reverse=True)
        top_orphans = candidates[:25]

        orphan_apps: List[Dict[str, Any]] = []
        for idx, c in enumerate(top_orphans, start=1):
            with self._lock:
                self.claimed_paths.add(c["enorm"])
            oid = make_unique_id("orphan", c["app_name"], c["path"])
            orphan_apps.append({
                "id": oid,
                "app_name": c["app_name"],
                "path": c["path"],
                "drive": c["drive"],
                "bytes": c["bytes"],
                "last_modified_days": c["last_modified_days"],
                "idle_label": c["idle_label"],
                "confidence": c["confidence"],
                "is_possible_save": c["is_possible_save"],
                "reason": c["reason"],
                "action_tip": c["action_tip"],
                "open_cmd": c["open_cmd"],
            })
            dir_items.append({
                "id": oid,
                "name": f"疑似残留：{c['app_name']}",
                "path": c["path"],
                "drive": c["drive"],
                "bytes": c["bytes"],
                "file_count": c["file_count"],
                "category": "cache",
                "category_name": CATEGORIES_META["cache"]["name"],
                "kind": "orphan",
                "kind_label": KIND_LABELS["orphan"],
                "risk": "caution",
                "risk_label": RISK_LABELS["caution"],
                "reason": c["reason"],
                "action_tip": c["action_tip"],
                "days_old": c["last_modified_days"],
                "open_cmd": c["open_cmd"],
                "sub_items": c["sub_items"],
            })

        return orphan_apps

    def _scan_home_hidden_dirs(self, dir_items: List[Dict[str, Any]], drive_mount: Optional[str] = None) -> None:
        """Tier 2 & 3：并行扫描用户主目录下尚未覆盖的大目录（如 ~/ComfyUI, ~/miniconda3, ~/.cursor 等）。"""
        home = str(Path.home())
        if self.tier < 2 or not self._drive_time_left(drive_mount) or not os.path.isdir(home):
            return
        skip_home_containers = {"Library", "AppData", "Applications", "Public"}
        work_list: List[Tuple[str, str, str]] = []
        try:
            for entry in os.scandir(home):
                try:
                    if _is_reparse_or_symlink(entry) or not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name in skip_home_containers:
                        continue
                    epath = entry.path
                    enorm = norm_path(epath)
                    with self._lock:
                        if enorm in self.claimed_paths or enorm in self.skip_exact_paths:
                            continue
                        self.claimed_paths.add(enorm)
                    work_list.append((epath, enorm, entry.name))
                except OSError:
                    with self._lock:
                        self.skipped_permission_count += 1
        except OSError:
            return

        if not work_list:
            return

        def _worker(item: Tuple[str, str, str]) -> Optional[Dict[str, Any]]:
            epath, enorm, ename = item
            if not self._drive_time_left(drive_mount):
                return None
            sz, fcount, sub_items = self.scan_dir_stats(
                epath,
                collect_children=True,
                max_sub_items=8,
                exclude_claimed=True,
                record_stale=True,
                collect_dups=(self.tier >= 3 and not ename.startswith(".")),
                own_norm=enorm,
                drive_mount=drive_mount,
            )
            if sz < 150 * MB_UNIT:
                return None

            info = match_app_knowledge(ename)
            if info:
                title, cat, risk, reason, tip = info
                title = f"{title} ({ename})"
            else:
                title = f"用户目录：{ename}"
                cat = "dev" if ename.startswith(".") else "other"
                risk = "caution"
                reason = f"位于主目录下的较大文件夹「{ename}」，可能是某款软件、开发工具或个人存放的资料。"
                tip = "点击打开查看里面是否是旧项目或已卸载工具残留，确认无用后再清理。"

            kind = "cache" if risk == "safe" else ("protected" if risk == "protected" else "caution_dir")
            drive = detect_drive_for_path(epath, self.disks)
            return {
                "id": make_unique_id("home", ename, epath),
                "name": title,
                "path": epath,
                "drive": drive,
                "bytes": sz,
                "file_count": fcount,
                "category": cat,
                "category_name": CATEGORIES_META[cat]["name"],
                "kind": kind,
                "kind_label": KIND_LABELS[kind],
                "risk": risk,
                "risk_label": RISK_LABELS[risk],
                "reason": reason,
                "action_tip": tip,
                "days_old": None,
                "open_cmd": make_open_cmd(epath, is_file=False),
                "sub_items": [
                    {
                        "name": s["name"],
                        "display_name": s["name"],
                        "path": s["path"],
                        "bytes": s["bytes"],
                        "note": "",
                    }
                    for s in sub_items
                ],
            }

        workers = min(self.max_workers, len(work_list))
        if workers <= 1:
            for item in work_list:
                res = _worker(item)
                if res:
                    dir_items.append(res)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                for res in ex.map(_worker, work_list):
                    if res:
                        dir_items.append(res)

    def _scan_non_system_drive(self, mount: str, dir_items: List[Dict[str, Any]]) -> None:
        """扫描非系统盘（如 D:\\、E:\\、/Volumes/SSD）：带单盘公平时间预算，Tier 1 极速扫回收站+热点，Tier 2/3 并行全盘扫顶层大目录。"""
        if not self._drive_time_left(mount) or not os.path.isdir(mount):
            return

        drive_tag = re.sub(r"[^a-zA-Z0-9]+", "_", mount).strip("_") or "vol"

        # 1. 先扫该盘回收站 / .Trashes
        trash_candidates = ["$Recycle.Bin", "$RECYCLE.BIN"] if IS_WINDOWS else [".Trashes", ".Trash-1000"]
        for tname in trash_candidates:
            tpath = os.path.join(mount, tname)
            if os.path.exists(tpath):
                tnorm = norm_path(tpath)
                already = False
                with self._lock:
                    if tnorm in self.claimed_paths:
                        already = True
                    else:
                        self.claimed_paths.add(tnorm)
                if not already:
                    sz, fcount, sub_items = self.scan_dir_stats(
                        tpath,
                        collect_children=True,
                        max_sub_items=6,
                        exclude_claimed=True,
                        record_stale=False,
                        own_norm=tnorm,
                        drive_mount=mount,
                    )
                    if sz >= 5 * MB_UNIT:
                        with self._lock:
                            dir_items.append({
                                "id": f"trash_{drive_tag}",
                                "name": f"回收站 ({mount})",
                                "path": tpath,
                                "drive": mount,
                                "bytes": sz,
                                "file_count": fcount,
                                "category": "trash",
                                "category_name": CATEGORIES_META["trash"]["name"],
                                "kind": "trash",
                                "kind_label": KIND_LABELS["trash"],
                                "risk": "safe",
                                "risk_label": RISK_LABELS["safe"],
                                "reason": f"{mount} 盘里已删除但尚未清空的回收站文件。",
                                "action_tip": "确认没有误删文件后，清空回收站即可立即释放空间。",
                                "days_old": None,
                                "open_cmd": make_open_cmd(tpath, is_file=False),
                                "sub_items": [
                                    {"name": s["name"], "display_name": s["name"], "path": s["path"], "bytes": s["bytes"], "note": ""}
                                    for s in sub_items
                                ],
                            })
                break

        # 2. Tier 1: 只扫常见下载/缓存目录 + 浅层扫描大文件
        if self.tier == 1:
            quick_names = ("downloads", "download", "temp", "tmp", "cache", "caches", "迅雷下载", "百度网盘下载")
            try:
                for entry in os.scandir(mount):
                    if not self._drive_time_left(mount):
                        break
                    try:
                        if _is_reparse_or_symlink(entry):
                            continue
                        low = entry.name.lower()
                        if low in self.skip_dir_names_lower or low.startswith("$"):
                            continue
                        epath = entry.path
                        enorm = norm_path(epath)
                        if enorm in self.claimed_paths:
                            continue
                        if entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            phys_sz, is_stub = _physical_file_bytes(st)
                            with self._lock:
                                self.total_files_scanned += 1
                            if not is_stub:
                                self._record_large_and_stale(epath, entry.name, phys_sz, st.st_mtime, allow_stale=False)
                        elif entry.is_dir(follow_symlinks=False):
                            if any(qn in low for qn in quick_names):
                                with self._lock:
                                    self.claimed_paths.add(enorm)
                                sz, fcount, sub_items = self.scan_dir_stats(
                                    epath,
                                    collect_children=True,
                                    max_sub_items=8,
                                    exclude_claimed=True,
                                    max_depth=4,
                                    record_stale=False,
                                    own_norm=enorm,
                                    drive_mount=mount,
                                )
                                if sz >= 20 * MB_UNIT:
                                    is_dl = "download" in low or "下载" in low
                                    cat = "downloads" if is_dl else "cache"
                                    risk = "caution" if is_dl else "safe"
                                    kind = "downloads" if is_dl else "cache"
                                    with self._lock:
                                        dir_items.append({
                                            "id": make_unique_id(f"drv_{drive_tag}", entry.name, epath),
                                            "name": f"{mount} · {entry.name}",
                                            "path": epath,
                                            "drive": mount,
                                            "bytes": sz,
                                            "file_count": fcount,
                                            "category": cat,
                                            "category_name": CATEGORIES_META[cat]["name"],
                                            "kind": kind,
                                            "kind_label": KIND_LABELS[kind],
                                            "risk": risk,
                                            "risk_label": RISK_LABELS[risk],
                                            "reason": f"位于 {mount} 的下载或临时缓存目录。",
                                            "action_tip": "打开核对旧安装包、压缩包和临时缓存后清理。",
                                            "days_old": None,
                                            "open_cmd": make_open_cmd(epath, is_file=False),
                                            "sub_items": [
                                                {"name": s["name"], "display_name": s["name"], "path": s["path"], "bytes": s["bytes"], "note": ""}
                                                for s in sub_items
                                            ],
                                        })
                            else:
                                # 仅浅扫 2 层收集大文件
                                self._walk_subtree(epath, exclude_claimed=True, max_depth=2, record_stale=False, drive_mount=mount)
                    except OSError:
                        with self._lock:
                            self.skipped_permission_count += 1
            except OSError:
                with self._lock:
                    self.skipped_permission_count += 1
            return

        # 3. Tier 2 & 3：并行扫描该盘全部顶层目录（受该盘公平时间预算约束）
        skip_root_names = {
            "system volume information", "$recycle.bin", "recovery", "config.msi",
            "msocache", "perflogs", ".trashes", ".spotlight-v100", ".fseventsd",
            ".documentrevisions-v100", ".temporaryitems",
        }
        try:
            entries = list(os.scandir(mount))
        except OSError:
            with self._lock:
                self.skipped_permission_count += 1
            return

        dir_tasks: List[Tuple[str, str, str, str]] = []
        for entry in entries:
            if not self._drive_time_left(mount):
                break
            try:
                if _is_reparse_or_symlink(entry):
                    continue
                low = entry.name.lower()
                if low in skip_root_names or low.startswith(".spotlight") or low.startswith(".fsevents"):
                    continue
                epath = entry.path
                enorm = norm_path(epath)
                with self._lock:
                    if enorm in self.claimed_paths or enorm in self.skip_exact_paths:
                        continue

                if entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    phys_sz, is_stub = _physical_file_bytes(st)
                    with self._lock:
                        self.total_files_scanned += 1
                    if not is_stub:
                        self._record_large_and_stale(epath, entry.name, phys_sz, st.st_mtime, allow_stale=True)
                        if self.tier >= 3 and st.st_size >= self.min_dup_bytes:
                            self._record_dup_candidate(epath, st.st_size, st.st_mtime)
                    continue

                if not entry.is_dir(follow_symlinks=False):
                    continue
                with self._lock:
                    self.claimed_paths.add(enorm)
                dir_tasks.append((entry.name, low, epath, enorm))
            except OSError:
                with self._lock:
                    self.skipped_permission_count += 1

        def _scan_root_dir(item: Tuple[str, str, str, str]) -> Optional[Dict[str, Any]]:
            ename, low, epath, enorm = item
            if not self._drive_time_left(mount):
                return None
            sz, fcount, sub_items = self.scan_dir_stats(
                epath,
                collect_children=True,
                max_sub_items=10,
                exclude_claimed=True,
                record_stale=True,
                collect_dups=(self.tier >= 3 and low not in DUP_SKIP_DIR_NAMES),
                own_norm=enorm,
                drive_mount=mount,
            )
            if sz < 50 * MB_UNIT:
                return None

            info = match_app_knowledge(ename)
            if info:
                title, cat, risk, reason, tip = info
                title = f"{mount} · {title} ({ename})"
            elif low in ("program files", "program files (x86)", "windowsapps", "applications"):
                title = f"{mount} · 已安装软件目录 ({ename})"
                cat = "apps"
                risk = "protected"
                reason = f"位于 {mount} 的软件安装目录，请勿直接删除文件夹。"
                tip = "如需腾空间请通过系统卸载程序正常卸载不用的软件。"
            elif "download" in low or "下载" in low:
                title = f"{mount} · 下载目录 ({ename})"
                cat = "downloads"
                risk = "caution"
                reason = f"位于 {mount} 的下载目录，容易堆积旧安装包和压缩包。"
                tip = "按大小排序清理已安装的旧安装包和无用下载文件。"
            elif "temp" in low or "cache" in low or "缓存" in low:
                title = f"{mount} · 缓存/临时目录 ({ename})"
                cat = "cache"
                risk = "safe"
                reason = f"位于 {mount} 的临时或缓存文件夹。"
                tip = "确认无正在运行的程序占用后可安全清理。"
            elif any(k in low for k in ("game", "游戏", "steam", "epic", "wegame")):
                title = f"{mount} · 游戏目录 ({ename})"
                cat = "media"
                risk = "caution"
                reason = f"位于 {mount} 的游戏安装与资源目录，占用体积通常较大。"
                tip = "优先在对应游戏平台内卸载长期不玩的游戏。"
            elif any(k in low for k in ("video", "movie", "影视", "视频", "素材", "photo", "照片", "图片")):
                title = f"{mount} · 影音/素材目录 ({ename})"
                cat = "media"
                risk = "caution"
                reason = f"位于 {mount} 的视频、照片或创作素材文件夹。"
                tip = "排查已完工旧素材或重复拷贝的视频文件，按需归档清理。"
            elif any(k in low for k in ("backup", "备份", "doc", "工作", "资料", "project", "项目")):
                title = f"{mount} · 资料/项目目录 ({ename})"
                cat = "docs"
                risk = "protected"
                reason = f"位于 {mount} 的个人工作资料、项目或备份文件夹，默认重点保护。"
                tip = "请逐项核对后再手动归档或清理，切勿整目录删除。"
            else:
                title = f"{mount} · {ename}"
                cat = "other"
                risk = "caution"
                reason = f"位于 {mount} 根目录的较大文件夹，共含 {fcount} 个文件。"
                tip = "展开子目录查看主要占用内容，确认无用后再清理或整理。"

            kind = "downloads" if cat == "downloads" else ("cache" if risk == "safe" else ("protected" if risk == "protected" else "caution_dir"))
            return {
                "id": make_unique_id(f"drv_{drive_tag}", ename, epath),
                "name": title,
                "path": epath,
                "drive": mount,
                "bytes": sz,
                "file_count": fcount,
                "category": cat,
                "category_name": CATEGORIES_META[cat]["name"],
                "kind": kind,
                "kind_label": KIND_LABELS[kind],
                "risk": risk,
                "risk_label": RISK_LABELS[risk],
                "reason": reason,
                "action_tip": tip,
                "days_old": None,
                "open_cmd": make_open_cmd(epath, is_file=False),
                "sub_items": [
                    {
                        "name": s["name"],
                        "display_name": (match_app_knowledge(s["name"]) or (s["name"],))[0],
                        "path": s["path"],
                        "bytes": s["bytes"],
                        "note": (match_app_knowledge(s["name"]) or ("", "", "", ""))[3],
                    }
                    for s in sub_items
                ],
            }

        if dir_tasks:
            w = min(max(2, self.max_workers // max(1, len(self.selected_drives))), len(dir_tasks))
            if w <= 1:
                for dt in dir_tasks:
                    res = _scan_root_dir(dt)
                    if res:
                        with self._lock:
                            dir_items.append(res)
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=w) as ex:
                    for res in ex.map(_scan_root_dir, dir_tasks):
                        if res:
                            with self._lock:
                                dir_items.append(res)

    def _scan_duplicates_tier3(self) -> List[Dict[str, Any]]:
        """
        Tier 3 极速精确文件查重（三阶段漏斗：遍历时同步收集精确大小分桶 -> 64KB 首尾局部哈希 -> 全量 SHA-256）。
        复用主扫描阶段已采集的 dup_size_buckets，零二次全盘遍历，并把总超时的最后 25% 专用于哈希验重。
        """
        if self.tier < 3 or not self._time_left():
            return []

        size_buckets = self.dup_size_buckets

        # 按潜在可回收空间优先排序，大文件优先验重（即使超时也能抓住最大头！）
        candidate_sizes = [
            (sz * (len(files) - 1), sz, files)
            for sz, files in size_buckets.items()
            if len(files) >= 2
        ]
        candidate_sizes.sort(key=lambda x: x[0], reverse=True)

        # Stage 2: 64KB 首尾局部哈希筛选（并发释放 I/O + OpenSSL GIL）
        partial_tasks: List[Tuple[int, str, float]] = []
        for _, sz, files in candidate_sizes:
            for fpath, mtime in files:
                partial_tasks.append((sz, fpath, mtime))

        partial_buckets: Dict[Tuple[int, str], List[Tuple[str, float]]] = {}

        def _do_partial(item: Tuple[int, str, float]) -> Optional[Tuple[int, str, str, float]]:
            sz, fpath, mtime = item
            if not self._time_left():
                return None
            ph = _partial_file_hash(fpath, sz)
            return (sz, ph, fpath, mtime) if ph else None

        if partial_tasks:
            pw = min(4, len(partial_tasks))
            with concurrent.futures.ThreadPoolExecutor(max_workers=pw) as ex:
                for res in ex.map(_do_partial, partial_tasks):
                    if res:
                        sz, ph, fpath, mtime = res
                        partial_buckets.setdefault((sz, ph), []).append((fpath, mtime))

        # Stage 3: 全量 SHA-256 精确验证（并发释放 OpenSSL GIL，3~4x 提速）
        partial_candidates = [
            (sz * (len(files) - 1), sz, files)
            for (sz, _), files in partial_buckets.items()
            if len(files) >= 2
        ]
        partial_candidates.sort(key=lambda x: x[0], reverse=True)
        # 仅对潜在可回收空间前 80 组执行全量 SHA-256，防止极端情况下无谓耗尽时间
        partial_candidates = partial_candidates[:80]

        full_tasks: List[Tuple[int, str, float]] = []
        for _, sz, files in partial_candidates:
            for fpath, mtime in files:
                full_tasks.append((sz, fpath, mtime))

        full_map: Dict[Tuple[int, str], List[Tuple[str, float]]] = {}

        def _do_full(item: Tuple[int, str, float]) -> Optional[Tuple[int, str, str, float]]:
            sz, fpath, mtime = item
            if not self._time_left():
                return None
            fh = _full_file_hash(fpath, self._time_left)
            return (sz, fh, fpath, mtime) if fh else None

        if full_tasks:
            fw = min(4, len(full_tasks))
            with concurrent.futures.ThreadPoolExecutor(max_workers=fw) as ex:
                for res in ex.map(_do_full, full_tasks):
                    if res:
                        sz, fh, fpath, mtime = res
                        full_map.setdefault((sz, fh), []).append((fpath, mtime))

        confirmed_groups: List[Dict[str, Any]] = []
        for (sz, fh), matched in full_map.items():
            if len(matched) < 2:
                continue
            matched.sort(key=lambda x: x[1], reverse=True)
            copies = len(matched)
            reclaimable = sz * (copies - 1)
            file_entries = []
            for fpath, mtime in matched:
                days_old = max(0, int((self.now_ts - mtime) / 86400))
                mod_str = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
                file_entries.append({
                    "path": fpath,
                    "drive": detect_drive_for_path(fpath, self.disks),
                    "modified": mod_str,
                    "days_old": days_old,
                    "open_cmd": make_open_cmd(fpath, is_file=True),
                })
            mtimes = [m for _, m in matched]
            mod_dates = {f["modified"] for f in file_entries}
            same_mtime = (len(mod_dates) == 1) or ((max(mtimes) - min(mtimes)) <= 60.0)
            has_runtime = any(_is_runtime_dup_file(f["path"]) for f in file_entries)
            if has_runtime:
                auto_cleanable = False
                skip_auto_reason = "runtime_file"
            elif same_mtime:
                auto_cleanable = False
                skip_auto_reason = "same_mtime"
            else:
                auto_cleanable = True
                skip_auto_reason = ""
            confirmed_groups.append({
                "id": "",
                "hash": fh[:16],
                "file_name": os.path.basename(matched[0][0]),
                "size_each": sz,
                "copies": copies,
                "reclaimable_bytes": reclaimable,
                "same_mtime": same_mtime,
                "auto_cleanable": auto_cleanable,
                "skip_auto_reason": skip_auto_reason,
                "files": file_entries,
            })

        confirmed_groups.sort(key=lambda x: x["reclaimable_bytes"], reverse=True)
        top_groups = confirmed_groups[:40]
        for idx, g in enumerate(top_groups, start=1):
            g["id"] = f"dup_{idx}"
        return top_groups

    def _inspect_clutter_dir(self, dir_path: str) -> Dict[str, Any]:
        """统计桌面或下载目录的散落文件混乱度（零递归，极速完成）。"""
        stats = {
            "exists": False,
            "loose_files": 0,
            "subdirs": 0,
            "total_loose_bytes": 0,
            "installers_count": 0,
            "installers_bytes": 0,
            "archives_count": 0,
            "archives_bytes": 0,
            "screenshots_count": 0,
            "old_90d_count": 0,
            "old_90d_bytes": 0,
        }
        if not os.path.isdir(dir_path):
            return stats
        stats["exists"] = True
        installer_exts = {".dmg", ".pkg", ".exe", ".msi"}
        archive_exts = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"}
        try:
            for entry in os.scandir(dir_path):
                try:
                    if entry.name.startswith(".") or _is_reparse_or_symlink(entry):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stats["subdirs"] += 1
                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        sz = st.st_size
                        stats["loose_files"] += 1
                        stats["total_loose_bytes"] += sz
                        ext = os.path.splitext(entry.name)[1].lower()
                        low = entry.name.lower()
                        if ext in installer_exts:
                            stats["installers_count"] += 1
                            stats["installers_bytes"] += sz
                        elif ext in archive_exts:
                            stats["archives_count"] += 1
                            stats["archives_bytes"] += sz
                        if any(k in low for k in ("screenshot", "screen shot", "截屏", "截图", "微信图片", "snipaste")):
                            stats["screenshots_count"] += 1
                        days_old = int((self.now_ts - st.st_mtime) / 86400)
                        if days_old >= 90:
                            stats["old_90d_count"] += 1
                            stats["old_90d_bytes"] += sz
                except OSError:
                    pass
        except OSError:
            pass
        return stats

    def _build_optimization_plan(
        self,
        dir_items: List[Dict[str, Any]],
        orphan_apps: List[Dict[str, Any]],
        duplicate_groups: List[Dict[str, Any]],
        stale_bytes: int,
        stale_count: int,
    ) -> List[Dict[str, Any]]:
        """Tier 3：生成结构化、可落地的全面优化与目录整理方案卡片。"""
        if self.tier < 3:
            return []

        plans: List[Dict[str, Any]] = []
        home = str(Path.home())
        sys_mount = get_system_mount(self.disks)
        by_id = {x["id"]: x for x in dir_items}

        # 找出除系统盘外剩余空间最大的本地盘（用于 Windows 迁盘建议）
        other_disks = [d for d in self.disks if d["mount"] != sys_mount and d["free_bytes"] >= 20 * GB_UNIT]
        other_disks.sort(key=lambda d: d["free_bytes"], reverse=True)
        best_target_disk = other_disks[0] if other_disks else None

        # 1. 微信 / QQ / 剪映大户优化或迁盘（系统瘦身）
        chat_ids = ["win_wechat_old", "win_wechat_new", "win_qq", "win_jianying", "mac_wechat", "mac_qq", "mac_jianying", "mac_jianying_container"]
        heavy_apps = [by_id[cid] for cid in chat_ids if cid in by_id and by_id[cid]["bytes"] >= 2 * GB_UNIT]
        if heavy_apps:
            total_heavy = sum(x["bytes"] for x in heavy_apps)
            names = "、".join(x["name"].split(" (")[0] for x in heavy_apps[:3])
            heavy_src_ids = [x["id"] for x in heavy_apps]
            if IS_WINDOWS and best_target_disk:
                tgt = best_target_disk["mount"]
                tgt_free = fmt_size(best_target_disk["free_bytes"])
                plans.append({
                    "id": "opt_chat_migrate",
                    "area": "系统瘦身",
                    "title": f"将 {names} 默认存储从 C 盘迁移至 {tgt}",
                    "impact_bytes": int(total_heavy * 0.7),
                    "impact_label": f"预计可为 C 盘腾出约 {fmt_size(int(total_heavy * 0.7))}",
                    "priority": "高",
                    "source_ids": heavy_src_ids,
                    "metric_basis": "items_sum:chat_and_video_apps",
                    "description": f"检测到 {names} 在 C 盘合计占用 {fmt_size(total_heavy)}，而 {tgt} 还有 {tgt_free} 空闲空间。改默认目录是最治本的防爆红手段。",
                    "steps": [
                        f"打开微信 -> 设置 -> 文件管理 -> 更改默认文件位置到 {tgt}WeChatData（微信会自动迁移，切勿手动剪切文件夹）。",
                        f"打开 QQ / 剪映 -> 全局设置 -> 将接收文件与草稿路径修改至 {tgt} 对应文件夹。",
                        "迁移前先在各软件「存储空间管理」内清空一次性缓存，可大幅加快迁移速度。",
                    ],
                })
            else:
                plans.append({
                    "id": "opt_chat_slim",
                    "area": "系统瘦身",
                    "title": f"通过软件内置存储管理给 {names} 瘦身",
                    "impact_bytes": int(total_heavy * 0.4),
                    "impact_label": f"预计可安全释放约 {fmt_size(int(total_heavy * 0.4))}",
                    "priority": "高",
                    "source_ids": heavy_src_ids,
                    "metric_basis": "items_sum:chat_and_video_apps",
                    "description": f"{names} 合计占用 {fmt_size(total_heavy)}，其中很大一部分是群聊自动缓存的图片、短视频与剪辑渲染代理。",
                    "steps": [
                        "打开微信 -> 设置 -> 通用 -> 存储空间管理，先一键清理「缓存」，再按群聊体积删掉不重要的过期大视频。",
                        "如使用剪映，打开全局设置清空渲染缓存，把已发布不再修改的老工程草稿归档到外接硬盘后删除。",
                    ],
                })

        # 2. Windows 休眠文件诊断（系统瘦身）
        if IS_WINDOWS and "win_hiberfil" in by_id and by_id["win_hiberfil"]["bytes"] >= 2 * GB_UNIT:
            hb = by_id["win_hiberfil"]["bytes"]
            plans.append({
                "id": "opt_win_hiberfil",
                "area": "系统瘦身",
                "title": "关闭极少使用的系统休眠镜像 (hiberfil.sys)",
                "impact_bytes": hb,
                "impact_label": f"立即释放 {fmt_size(hb)}",
                "priority": "高" if hb >= 8 * GB_UNIT else "中",
                "source_ids": ["win_hiberfil"],
                "metric_basis": "item:win_hiberfil",
                "description": f"C 盘根目录的休眠镜像独占了 {fmt_size(hb)}。如果你平时只用关机/睡眠（几乎不用“休眠”），关闭它最立竿见影。",
                "steps": [
                    "右键开始菜单，选择「终端 (管理员)」或「命令提示符 (管理员)」。",
                    "输入 powercfg -h off 并回车，即可立即安全释放该空间（随时可用 powercfg -h on 恢复）。",
                ],
            })

        # 3. 开发者 / Docker / Xcode / Homebrew / Conda 缓存瘦身（系统瘦身）
        dev_items = [x for x in dir_items if x["category"] == "dev" and x["bytes"] >= 500 * MB_UNIT]
        dev_total = sum(x["bytes"] for x in dev_items)
        if dev_total >= 2 * GB_UNIT:
            dev_sorted = sorted(dev_items, key=lambda i: i["bytes"], reverse=True)
            dev_names = "、".join(x["name"].split(" (")[0] for x in dev_sorted[:4])
            steps = []
            if any("xcode" in x["id"] for x in dev_items):
                steps.append("清理 Xcode 编译缓存与不可用旧模拟器：清空 DerivedData 并运行 xcrun simctl delete unavailable。")
            if any("docker" in x["id"] for x in dev_items):
                steps.append("清理无用 Docker 镜像与构建缓存：在终端运行 docker system prune -a --volumes（确认无未保存容器）。")
            if any("brew" in x["id"] for x in dev_items):
                steps.append("清理 Homebrew 旧安装包：运行 brew cleanup -s。")
            if any("pip" in x["id"] or "npm" in x["id"] or "dot_cache" in x["id"] for x in dev_items):
                steps.append("清理包管理下载缓存：运行 pip cache purge、npm cache clean --force 或 uv cache clean。")
            if any("ollama" in x["id"] or "conda" in x["id"] or "anaconda" in x["name"].lower() for x in dev_items):
                steps.append("排查闲置 AI 模型与虚拟环境：运行 ollama list / conda clean --all 删除吃灰大权重。")
            if not steps:
                steps.append("在下方总表中筛选「开发与 AI 模型缓存」，优先清空标记为 🟢 放心清理 的构建和下载缓存。")
            plans.append({
                "id": "opt_dev_bloat",
                "area": "系统瘦身",
                "title": "清理开发工具链与 AI 模型缓存膨胀",
                "impact_bytes": int(dev_total * 0.5),
                "impact_label": f"开发相关共 {fmt_size(dev_total)}，预计可释出 {fmt_size(int(dev_total * 0.5))}",
                "priority": "高" if dev_total >= 10 * GB_UNIT else "中",
                "source_ids": [x["id"] for x in dev_sorted[:8]],
                "metric_basis": "category_sum:dev",
                "description": f"检测到 {dev_names} 等开发/AI 缓存占用明显（合计 {fmt_size(dev_total)}），这类目录属于最容易在后台悄悄膨胀数十 GB 的重灾区。",
                "steps": steps,
            })

        # 4. 已卸载软件残留清理（软件残留）
        if orphan_apps:
            orphan_total = sum(o["bytes"] for o in orphan_apps)
            if orphan_total >= 50 * MB_UNIT:
                top_o = "、".join(o["app_name"] for o in orphan_apps[:4])
                plans.append({
                    "id": "opt_orphan_cleanup",
                    "area": "软件残留",
                    "title": f"核查 {len(orphan_apps)} 处疑似长期闲置/已卸载软件目录",
                    "impact_bytes": orphan_total,
                    "impact_label": f"最高可回收 {fmt_size(orphan_total)}",
                    "priority": "高" if orphan_total >= 1 * GB_UNIT else "中",
                    "source_ids": [o["id"] for o in orphan_apps[:10]],
                    "metric_basis": "items_sum:orphan_apps",
                    "description": f"交叉比对已安装应用后，发现「{top_o}」等 {len(orphan_apps)} 个超过 30 天未变动的目录（可能为已卸载软件残留或闲置绿色工具）。",
                    "steps": [
                        "切换到下方总表的「👻 软件残留」标签页逐项核对闲置天数与路径。",
                        "确认对应软件确实已经卸载且无须保留历史配置/游戏存档后，移入废纸篓/回收站。",
                    ],
                })

        # 5. 重复文件与吃灰堆积（重复与堆积，诚实区分可一键清理 vs 运行库/同时间戳需人工核对）
        dup_total = sum(g["reclaimable_bytes"] for g in duplicate_groups)
        auto_dups = [g for g in duplicate_groups if g.get("auto_cleanable") is True]
        auto_dup_bytes = sum(g["reclaimable_bytes"] for g in auto_dups)
        if dup_total >= 50 * MB_UNIT:
            top_d = duplicate_groups[0]
            if len(auto_dups) < len(duplicate_groups):
                dup_title = f"排查 {len(duplicate_groups)} 组重复文件（其中 {len(auto_dups)} 组适合一键清理多余副本）"
                dup_impact_lbl = f"总重复 {fmt_size(dup_total)} · 可一键去重 {fmt_size(auto_dup_bytes)}"
                dup_desc = (
                    f"SHA-256 指纹共发现 {len(duplicate_groups)} 组内容完全一致的文件（最大单组「{top_d['file_name']}」，共 {top_d['copies']} 份），"
                    f"其中 {len(auto_dups)} 组（{fmt_size(auto_dup_bytes)}）可安全一键去重，其余 {len(duplicate_groups) - len(auto_dups)} 组为程序/游戏运行文件或同时间戳副本，已排除在一键分组外，需人工核对。"
                )
            else:
                dup_title = f"清理 {len(duplicate_groups)} 组内容完全一致的重复大文件"
                dup_impact_lbl = f"每组仅保留 1 份即可释放 {fmt_size(dup_total)}"
                dup_desc = f"通过 SHA-256 文件指纹比对，揪出 {len(duplicate_groups)} 组字节级完全相同的文件（最大单组为「{top_d['file_name']}」，共 {top_d['copies']} 份）。"
            plans.append({
                "id": "opt_duplicates",
                "area": "重复与堆积",
                "title": dup_title,
                "impact_bytes": auto_dup_bytes if auto_dup_bytes > 0 else dup_total,
                "impact_label": dup_impact_lbl,
                "priority": "高" if auto_dup_bytes >= 2 * GB_UNIT else "中",
                "source_ids": [g["id"] for g in duplicate_groups[:10]],
                "metric_basis": "groups_sum:auto_cleanable_dups" if auto_dup_bytes > 0 else "groups_sum:all_dups",
                "description": dup_desc,
                "steps": [
                    "切换到下方「👯 重复文件」标签页，查看每组文件的全部路径、修改日期与「可一键去重 / 需人工核对」标识。",
                    "程序运行库（.dll/.pak/.exe 等）切勿跨软件删除；个人素材/安装包保留 1 份，其余副本移入废纸篓/回收站。",
                ],
            })

        if stale_bytes >= 500 * MB_UNIT and stale_count > 0:
            plans.append({
                "id": "opt_stale_files",
                "area": "重复与堆积",
                "title": f"归档或清理 {stale_count} 个超过半年未动过的吃灰大文件",
                "impact_bytes": stale_bytes,
                "impact_label": f"涉及吃灰文件共 {fmt_size(stale_bytes)}（与所在父目录存在包含关系，勿重复叠加）",
                "priority": "中",
                "source_ids": [f"stale_{i}" for i in range(1, min(stale_count, 10) + 1)],
                "metric_basis": "overlay_items:stale_files",
                "description": f"发现 {stale_count} 个超过 180 天从未修改的超大文件（已包含在所属文件夹总占用内），长期占据宝贵的本地硬盘空间。",
                "steps": [
                    "在下方总表按「按闲置天数」排序，优先审视超过 1 年未碰过的视频、压缩包和镜像文件。",
                    "仍有纪念或留档价值的转移至外接移动硬盘/网盘，确认无用的直接删除。",
                ],
            })

        # 6. 下载目录混乱度诊断（目录整理）
        dl_stats = self._inspect_clutter_dir(os.path.join(home, "Downloads"))
        dl_item = by_id.get("mac_downloads") or by_id.get("win_downloads") or by_id.get("linux_downloads")
        dl_total = dl_item["bytes"] if dl_item else dl_stats["total_loose_bytes"]
        if dl_stats["exists"] and (
            dl_stats["installers_bytes"] >= 100 * MB_UNIT
            or dl_stats["loose_files"] >= 25
            or dl_total >= 2 * GB_UNIT
        ):
            reclaim_est = dl_stats["installers_bytes"] + dl_stats["archives_bytes"] + dl_stats["old_90d_bytes"]
            reclaim_est = min(dl_total, max(reclaim_est, dl_stats["installers_bytes"]))
            desc_parts = [f"下载目录共有 {dl_stats['loose_files']} 个散落文件（总计 {fmt_size(dl_total)}）"]
            if dl_stats["installers_count"] > 0:
                desc_parts.append(f"含 {dl_stats['installers_count']} 个已用完的安装包（{fmt_size(dl_stats['installers_bytes'])}）")
            if dl_stats["archives_count"] > 0:
                desc_parts.append(f"{dl_stats['archives_count']} 个压缩包（{fmt_size(dl_stats['archives_bytes'])}）")
            if dl_stats["old_90d_count"] > 0:
                desc_parts.append(f"{dl_stats['old_90d_count']} 个超过 90 天未动的旧文件")
            plans.append({
                "id": "opt_downloads_tidy",
                "area": "目录整理",
                "title": "彻底整顿「下载」目录（清空旧安装包与散落文件）",
                "impact_bytes": reclaim_est,
                "impact_label": f"仅清理旧安装包/压缩包即可省约 {fmt_size(reclaim_est)}" if reclaim_est > 0 else "显著提升文件查找效率",
                "priority": "高" if reclaim_est >= 2 * GB_UNIT else "中",
                "source_ids": [dl_item["id"]] if dl_item else [],
                "metric_basis": f"item:{dl_item['id']}" if dl_item else "dir:Downloads",
                "description": "，".join(desc_parts) + "。",
                "steps": [
                    "在下载目录按「类型」排序，将已安装完成的 .dmg / .pkg / .exe / .msi 安装包一次性清掉。",
                    "检查 .zip / .rar / .7z 压缩包，凡是已经解压使用的原压缩包可直接删除。",
                    "把确实有用的资料移入「个人文档」或非系统盘对应项目文件夹，养成把下载目录当“中转站”的习惯。",
                ],
            })

        # 7. 桌面散落文件整理诊断（目录整理）
        desk_stats = self._inspect_clutter_dir(os.path.join(home, "Desktop"))
        desk_item = by_id.get("mac_desktop") or by_id.get("win_desktop")
        desk_total = desk_item["bytes"] if desk_item else desk_stats["total_loose_bytes"]
        if desk_stats["exists"] and (desk_stats["loose_files"] >= 15 or desk_total >= 1 * GB_UNIT):
            extra = []
            if desk_stats["screenshots_count"] >= 5:
                extra.append(f"约 {desk_stats['screenshots_count']} 张零散截图")
            if desk_stats["installers_count"] > 0:
                extra.append(f"{desk_stats['installers_count']} 个安装包")
            extra_str = f"（包含 {'、'.join(extra)}）" if extra else ""
            plans.append({
                "id": "opt_desktop_tidy",
                "area": "目录整理",
                "title": "给桌面减负并建立清晰归档结构",
                "impact_bytes": desk_stats["total_loose_bytes"] if desk_total >= 1 * GB_UNIT else 0,
                "impact_label": f"桌面当前占用 {fmt_size(desk_total)} · {desk_stats['loose_files']} 个散落文件",
                "priority": "中" if desk_total >= 2 * GB_UNIT or desk_stats["loose_files"] >= 35 else "低",
                "source_ids": [desk_item["id"]] if desk_item else [],
                "metric_basis": f"item:{desk_item['id']}" if desk_item else "dir:Desktop",
                "description": f"桌面散落着 {desk_stats['loose_files']} 个文件与 {desk_stats['subdirs']} 个文件夹{extra_str}，既占系统盘空间又影响专注与开机加载。",
                "steps": [
                    "新建 3 个归档目录：`01_进行中`、`02_临时截图与素材`、`03_待整理归档`，把桌面散落文件拖入归类。",
                    "将超过 500MB 的大视频或项目文件夹移到非系统盘或「个人文稿」，桌面仅保留当前高频文件或快捷方式。",
                ],
            })

        # 8. 多盘空间均衡建议（目录整理）
        sys_disk = next((d for d in self.disks if d["mount"] == sys_mount), None)
        if sys_disk and sys_disk["used_percent"] >= 80.0 and best_target_disk and best_target_disk["free_bytes"] >= 30 * GB_UNIT:
            plans.append({
                "id": "opt_multidrive_balance",
                "area": "目录整理",
                "title": f"平衡多盘负载：为 {sys_mount} 减压并善用 {best_target_disk['mount']}",
                "impact_bytes": 0,
                "impact_label": f"{sys_mount} 已用 {sys_disk['used_percent']}% · {best_target_disk['mount']} 空余 {fmt_size(best_target_disk['free_bytes'])}",
                "priority": "高" if sys_disk["used_percent"] >= 88.0 else "中",
                "source_ids": [],
                "metric_basis": "disks:usage_balance",
                "description": f"系统主盘 {sys_mount} 空间偏紧（剩余 {fmt_size(sys_disk['free_bytes'])}），而 {best_target_disk['label']} 空间充裕，建议把大体积影音、下载和游戏库分流过去。",
                "steps": [
                    f"将浏览器默认下载路径和网盘默认下载目录修改为 {best_target_disk['mount']} 下的专用文件夹。",
                    f"把已完成但需留存的剪辑素材、录屏与压缩包整体迁移至 {best_target_disk['mount']}。",
                    "尽量保持系统主盘留有至少 15%～20% 剩余空间，避免系统卡顿和虚拟内存告警。",
                ],
            })

        prio_order = {"高": 0, "中": 1, "低": 2}
        plans.sort(key=lambda x: (prio_order.get(x["priority"], 1), -x["impact_bytes"]))
        return plans

    def _detect_hidden_space(self, dir_items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        隐形空间黑洞探测（只读，带 3s 超时静默兜底）：
        - macOS: APFS 时间机器本地快照 (tmutil) + Docker.raw 实际物理占用 vs 逻辑上限
        - Windows: C:\\Windows.old + WSL2 / Docker 虚拟硬盘 (ext4.vhdx) + 可选 VSS 卷影存储
        """
        if self.tier < 2:
            return []

        hidden: List[Dict[str, Any]] = []
        home = str(Path.home())

        if IS_MACOS:
            # 1. APFS 本地快照
            try:
                proc = subprocess.run(
                    ["tmutil", "listlocalsnapshots", "/"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if proc.returncode == 0 and proc.stdout:
                    snaps = [
                        line.strip()
                        for line in proc.stdout.splitlines()
                        if "com.apple.TimeMachine." in line
                    ]
                    if snaps:
                        hidden.append({
                            "id": "hidden_tm_snapshots",
                            "name": f"APFS 时间机器本地快照 ({len(snaps)} 个)",
                            "category": "system",
                            "bytes": 0,
                            "detail": f"共 {len(snaps)} 个本地快照（最新：{snaps[-1]}）",
                            "risk": "caution",
                            "reason": "macOS 在未连接备份盘时会在系统盘暗中保留 APFS 本地快照，常表现为「明明删了几十 GB 文件但可用空间不涨」或系统数据异常偏大。",
                            "action_tip": "如需立刻催系统释放快照空间，可在终端运行：tmutil thinlocalsnapshots / 10000000000 4（只瘦身本地快照，绝不伤现有文件）。",
                        })
            except Exception:
                pass

            # 2. Docker.raw 物理占用校准
            docker_raw = os.path.join(home, "Library", "Containers", "com.docker.docker", "Data", "vms", "0", "data", "Docker.raw")
            if os.path.isfile(docker_raw):
                try:
                    st = os.stat(docker_raw)
                    phys_sz, _ = _physical_file_bytes(st)
                    if phys_sz >= 1 * GB_UNIT:
                        hidden.append({
                            "id": "hidden_docker_raw",
                            "name": "Docker 虚拟磁盘 (Docker.raw)",
                            "category": "dev",
                            "path": docker_raw,
                            "bytes": phys_sz,
                            "detail": f"实际物理占用 {fmt_size(phys_sz)}（逻辑上限 {fmt_size(st.st_size)}）",
                            "risk": "caution",
                            "reason": "Docker 虚拟硬盘采用稀疏文件机制，旧镜像与构建缓存会让其实际物理占用不断膨胀。",
                            "action_tip": "在终端运行 docker system prune -a 清理无用镜像和构建缓存，切勿手动直接删除 Docker.raw。",
                        })
                except OSError:
                    pass

        elif IS_WINDOWS:
            sys_drive = (os.environ.get("SystemDrive", "C:").rstrip("\\/:").upper() or "C") + ":\\"
            local_app = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))

            # 1. C:\Windows.old
            win_old = os.path.join(sys_drive, "Windows.old")
            if os.path.isdir(win_old):
                wo_norm = norm_path(win_old)
                sz, fcount, sub_items = self.scan_dir_stats(
                    win_old, collect_children=True, max_sub_items=6, exclude_claimed=True, record_stale=False, own_norm=wo_norm
                )
                if sz >= 200 * MB_UNIT:
                    self.claimed_paths.add(wo_norm)
                    hidden.append({
                        "id": "hidden_windows_old",
                        "name": "旧版 Windows 系统残留 (Windows.old)",
                        "category": "apps",
                        "path": win_old,
                        "bytes": sz,
                        "detail": f"占 {fmt_size(sz)}（系统升级后自动保留的回滚备份）",
                        "risk": "caution",
                        "reason": "Windows 大版本升级后遗留的旧系统完整备份，通常占 10~30 GB。",
                        "action_tip": "如果当前新系统运行稳定、不需要退回旧版，请打开「设置 -> 系统 -> 存储 -> 临时文件」，勾选「以前的 Windows 安装」一键安全清理。",
                    })
                    dir_items.append({
                        "id": "hidden_windows_old",
                        "name": "旧版 Windows 系统残留 (Windows.old)",
                        "path": win_old,
                        "drive": sys_drive,
                        "bytes": sz,
                        "file_count": fcount,
                        "category": "apps",
                        "category_name": CATEGORIES_META["apps"]["name"],
                        "kind": "caution_dir",
                        "kind_label": KIND_LABELS["caution_dir"],
                        "risk": "caution",
                        "risk_label": RISK_LABELS["caution"],
                        "reason": "Windows 升级后保留的旧系统备份，确认不再回滚可通过系统「存储 -> 临时文件」安全清除。",
                        "action_tip": "打开「设置 -> 系统 -> 存储 -> 临时文件」勾选「以前的 Windows 安装」清理，切勿强行手动删文件夹。",
                        "days_old": None,
                        "open_cmd": make_open_cmd(win_old, is_file=False),
                        "sub_items": [
                            {"name": s["name"], "display_name": s["name"], "path": s["path"], "bytes": s["bytes"], "note": ""}
                            for s in sub_items
                        ],
                    })

            # 2. WSL2 / Docker 虚拟硬盘 (ext4.vhdx / docker_data.vhdx)
            vhdx_patterns = [
                os.path.join(local_app, "Packages", "*", "LocalState", "ext4.vhdx"),
                os.path.join(local_app, "Docker", "wsl", "data", "ext4.vhdx"),
                os.path.join(local_app, "Docker", "wsl", "disk", "docker_data.vhdx"),
            ]
            seen_vhdx: Set[str] = set()
            vhdx_idx = 0
            for pat in vhdx_patterns:
                for vp in glob.glob(pat):
                    vn = norm_path(vp)
                    if vn in seen_vhdx:
                        continue
                    seen_vhdx.add(vn)
                    try:
                        st = os.stat(vp)
                        phys_sz, _ = _physical_file_bytes(st)
                        if phys_sz >= 1 * GB_UNIT:
                            vhdx_idx += 1
                            parent_hint = os.path.basename(os.path.dirname(os.path.dirname(vp)))
                            hid = f"hidden_wsl_vhdx_{vhdx_idx}"
                            hidden.append({
                                "id": hid,
                                "name": f"WSL2 / Docker 虚拟硬盘 ({parent_hint})",
                                "category": "dev",
                                "path": vp,
                                "bytes": phys_sz,
                                "detail": f"占 {fmt_size(phys_sz)}（只涨不缩的动态虚拟磁盘）",
                                "risk": "caution",
                                "reason": "WSL2 Linux 子系统或 Docker Desktop 的虚拟硬盘文件，内部删文件后外部体积不会自动缩小。",
                                "action_tip": "先在终端执行 wsl --shutdown，再使用 Optimize-VHD 或 diskpart compact vdisk 压缩释放空间，切勿直接删 .vhdx 文件。",
                            })
                    except OSError:
                        pass

            # 3. 可选只读 VSS 卷影存储检测（无管理员权限时静默跳过）
            try:
                proc = subprocess.run(
                    ["vssadmin", "list", "shadowstorage"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if proc.returncode == 0 and proc.stdout:
                    m = re.search(r"Used Shadow Copy Storage space:\s*([0-9.,]+)\s*(GB|MB|TB)", proc.stdout, re.IGNORECASE)
                    if m:
                        val = float(m.group(1).replace(",", ""))
                        unit = m.group(2).upper()
                        vss_bytes = int(val * (GB_UNIT * 1024 if unit == "TB" else (GB_UNIT if unit == "GB" else MB_UNIT)))
                        if vss_bytes >= 1 * GB_UNIT:
                            hidden.append({
                                "id": "hidden_win_vss",
                                "name": "Windows 系统还原点 / 卷影副本 (VSS)",
                                "category": "system",
                                "bytes": vss_bytes,
                                "detail": f"已用 {fmt_size(vss_bytes)}",
                                "risk": "caution",
                                "reason": "系统自动创建的还原点与卷影备份，长期累积可能吃掉十几个 GB。",
                                "action_tip": "可在「控制面板 -> 系统保护 -> 配置」里按需删除旧还原点或调低最大使用空间。",
                            })
            except Exception:
                pass

        return hidden

    def _build_action_groups(
        self,
        orphan_apps: List[Dict[str, Any]],
        duplicate_groups: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        构建预聚合可一键安全清理的逻辑分组（供 AI 少轮对话与 safe_clean.py --ids group_* 一步执行）。
        仅输出 count > 0 且 bytes >= 20MB 的有效分组。
        """
        groups: List[Dict[str, Any]] = []
        min_group_bytes = 20 * MB_UNIT

        # 1. 下载/桌面里的旧安装包 (.dmg/.pkg/.exe/.msi/.ipsw)
        if self.old_installers:
            inst_sorted = sorted(self.old_installers, key=lambda x: x[1], reverse=True)
            inst_bytes = sum(x[1] for x in inst_sorted)
            if inst_bytes >= min_group_bytes:
                groups.append({
                    "id": "group_old_installers",
                    "title": "下载/桌面里的旧安装包 (.dmg/.pkg/.exe/.msi)",
                    "count": len(inst_sorted),
                    "bytes": inst_bytes,
                    "risk": "caution",
                    "reason": f"共 {len(inst_sorted)} 个装完软件后遗留的安装包，移入废纸篓/回收站不影响已安装软件。",
                    "paths": [x[0] for x in inst_sorted],
                })

        # 2. 下载目录里超过 60 天未动的大压缩包 (.zip/.rar/.7z/.tar/.gz)
        if self.old_archives:
            arch_sorted = sorted(self.old_archives, key=lambda x: x[1], reverse=True)
            arch_bytes = sum(x[1] for x in arch_sorted)
            if arch_bytes >= min_group_bytes:
                groups.append({
                    "id": "group_old_archives",
                    "title": "下载目录里超过 60 天的旧压缩包 (.zip/.rar/.7z)",
                    "count": len(arch_sorted),
                    "bytes": arch_bytes,
                    "risk": "caution",
                    "reason": f"共 {len(arch_sorted)} 个超过 60 天未动过的压缩包，如已解压使用可移入废纸篓/回收站释放空间。",
                    "paths": [x[0] for x in arch_sorted],
                })

        # 3. 全部重复文件的多余副本（仅收入 auto_cleanable==True：排除程序/游戏运行文件与同时间戳副本）
        if duplicate_groups:
            dup_remove_paths: List[str] = []
            dup_reclaim = 0
            eligible_dup_groups = 0
            for g in duplicate_groups:
                if not g.get("auto_cleanable"):
                    continue
                files = g.get("files", [])
                if len(files) >= 2:
                    eligible_dup_groups += 1
                    for extra_f in files[1:]:
                        dup_remove_paths.append(extra_f["path"])
                    dup_reclaim += int(g.get("reclaimable_bytes", 0))
            if dup_remove_paths and dup_reclaim >= min_group_bytes:
                groups.append({
                    "id": "group_all_dups",
                    "title": f"可安全一键去重的重复文件副本（共 {eligible_dup_groups} 组，每组保留最新 1 份）",
                    "count": len(dup_remove_paths),
                    "bytes": dup_reclaim,
                    "risk": "caution",
                    "reason": f"SHA-256 指纹 100% 一致的 {len(dup_remove_paths)} 个较旧个人文件副本（已自动排除程序/游戏运行库及同时间戳副本，每组保留最新 1 份）。",
                    "paths": dup_remove_paths,
                })

        # 4. 高置信度（>=60天未改动且非疑似游戏存档）疑似已卸载软件残留目录
        if orphan_apps:
            eligible_orphans = [
                o for o in orphan_apps
                if int(o.get("last_modified_days", 0)) >= 60 and not o.get("is_possible_save")
            ]
            orph_bytes = sum(int(o.get("bytes", 0)) for o in eligible_orphans)
            if eligible_orphans and orph_bytes >= min_group_bytes:
                groups.append({
                    "id": "group_all_orphans",
                    "title": f"长期未动的疑似已卸载软件残留（共 {len(eligible_orphans)} 处，>=60天未动）",
                    "count": len(eligible_orphans),
                    "bytes": orph_bytes,
                    "risk": "caution",
                    "reason": "在已安装应用列表中未找到主程序、超过 60 天无变动且不含存档特征的遗留目录，确认已卸载后可一并移入废纸篓/回收站。",
                    "paths": [o["path"] for o in eligible_orphans],
                })

        groups.sort(key=lambda x: x["bytes"], reverse=True)
        return groups

    def run(self) -> Dict[str, Any]:
        self.disks = get_disks()
        self.selected_drives, self.extra_targets_from_drives = resolve_selected_drives(self.disks, self.drives_arg)
        sys_mount = get_system_mount(self.disks)
        home = str(Path.home())

        dir_items: List[Dict[str, Any]] = []
        orphan_apps: List[Dict[str, Any]] = []
        duplicate_groups: List[Dict[str, Any]] = []

        # 多盘公平时间预算分配：仅在显式设置 --timeout > 0 时启用；且每盘从实际开扫那一刻起算预算（避免排队盘瞬间超时！）
        num_selected = max(1, len(self.selected_drives))
        per_drive_budget = (
            max(12.0, self.walk_deadline_seconds / float(num_selected))
            if (self.timeout_seconds > 0 and num_selected > 1)
            else 0.0
        )

        def _scan_one_drive(mnt: str) -> List[Dict[str, Any]]:
            if per_drive_budget > 0:
                with self._lock:
                    self.drive_deadlines[mnt] = time.monotonic() + per_drive_budget
            local_orphans: List[Dict[str, Any]] = []
            if mnt == sys_mount:
                hotspots, containers = self._get_system_targets()
                self._scan_target_list(hotspots, dir_items, min_bytes=5 * MB_UNIT, drive_mount=mnt)
                if self.tier >= 2:
                    local_orphans = self._scan_orphan_apps(dir_items, drive_mount=mnt)
                self._scan_target_list(containers, dir_items, min_bytes=5 * MB_UNIT, drive_mount=mnt)
                if self.tier >= 2:
                    self._scan_home_hidden_dirs(dir_items, drive_mount=mnt)
            else:
                self._scan_non_system_drive(mnt, dir_items)
            return local_orphans

        # 1 & 2. 单盘直扫，多盘交错并发扫描（各盘均立即启动且共享公平预算）
        if len(self.selected_drives) <= 1:
            for mnt in self.selected_drives:
                res_orphans = _scan_one_drive(mnt)
                if res_orphans:
                    orphan_apps.extend(res_orphans)
        else:
            drv_workers = min(len(self.selected_drives), 4)
            with concurrent.futures.ThreadPoolExecutor(max_workers=drv_workers) as ex:
                for res_orphans in ex.map(_scan_one_drive, self.selected_drives):
                    if res_orphans:
                        orphan_apps.extend(res_orphans)

        # 3. 扫描显式指定的额外目录（来自 --extra-dir 或 --drives 中的子目录）
        all_extras = list(self.extra_targets_from_drives)
        if self.extra_dir and os.path.exists(self.extra_dir):
            all_extras.append(os.path.abspath(os.path.expanduser(self.extra_dir)))
        for idx, extra_p in enumerate(all_extras, start=1):
            if not self._walk_time_left() or not os.path.exists(extra_p):
                continue
            enorm = norm_path(extra_p)
            if enorm in self.claimed_paths:
                continue
            sz, fcount, sub_items = self.scan_dir_stats(
                extra_p,
                collect_children=True,
                max_sub_items=12,
                exclude_claimed=True,
                record_stale=True,
                collect_dups=(self.tier >= 3),
            )
            self.claimed_paths.add(enorm)
            if sz > 0:
                drive = detect_drive_for_path(extra_p, self.disks)
                dir_items.append({
                    "id": make_unique_id(f"custom_extra_{idx}", os.path.basename(extra_p.rstrip(os.sep)) or "dir", extra_p),
                    "name": f"自定义扫描目录 ({os.path.basename(extra_p.rstrip(os.sep)) or extra_p})",
                    "path": extra_p,
                    "drive": drive,
                    "bytes": sz,
                    "file_count": fcount,
                    "category": "other",
                    "category_name": CATEGORIES_META["other"]["name"],
                    "kind": "caution_dir",
                    "kind_label": KIND_LABELS["caution_dir"],
                    "risk": "caution",
                    "risk_label": RISK_LABELS["caution"],
                    "reason": "你指定重点检查的文件夹。",
                    "action_tip": "展开下方大体积子目录逐个核对后清理。",
                    "days_old": None,
                    "open_cmd": make_open_cmd(extra_p, is_file=os.path.isfile(extra_p)),
                    "sub_items": [
                        {"name": s["name"], "display_name": s["name"], "path": s["path"], "bytes": s["bytes"], "note": ""}
                        for s in sub_items
                    ],
                })

        # 4. 隐形空间黑洞检测（APFS 本地快照 / Docker.raw / Windows.old / WSL2 vhdx）
        self.hidden_space = self._detect_hidden_space(dir_items)

        # 5. Tier 3：全盘精确文件查重（同时补齐吃灰文件）
        if self.tier >= 3 and self._time_left():
            duplicate_groups = self._scan_duplicates_tier3()

        # 6. 构建预聚合可一键安全清理分组（action_groups）
        action_groups = self._build_action_groups(orphan_apps=orphan_apps, duplicate_groups=duplicate_groups)

        # 更新每个盘符的扫描完成状态与已扫大项数（保证与 meta.timed_out 100% 一致）
        any_partial = False
        for d in self.disks:
            mnt = d["mount"]
            d["scanned_items_count"] = sum(1 for it in dir_items if it.get("drive") == mnt)
            if not d.get("scanned"):
                d["scan_status"] = "not_selected"
            elif mnt in self.drive_timed_out or self.timed_out:
                d["scan_status"] = "partial_timeout"
                any_partial = True
            else:
                d["scan_status"] = "complete"
        if any_partial:
            self.timed_out = True

        # 保证 dir_items 100% ID 唯一（防任何极端冲突）
        seen_dir_ids: Set[str] = set()
        for it in dir_items:
            base_id = str(it.get("id", "item"))
            if base_id in seen_dir_ids:
                it["id"] = make_unique_id(base_id, "", str(it.get("path", "")))
                suffix_n = 2
                while it["id"] in seen_dir_ids:
                    it["id"] = f"{base_id}_{suffix_n}"
                    suffix_n += 1
            seen_dir_ids.add(it["id"])

        # 排序互斥目录项
        dir_items.sort(key=lambda x: x["bytes"], reverse=True)
        self.large_files.sort(key=lambda x: x["bytes"], reverse=True)
        self.stale_files.sort(key=lambda x: x["bytes"], reverse=True)

        # 汇总分类统计与三档安全统计（基于严格互斥的 dir_items，零重复计数）
        cat_totals: Dict[str, int] = {}
        safe_bytes = caution_bytes = protected_bytes = 0
        safe_count = caution_count = protected_count = 0

        for item in dir_items:
            b = item["bytes"]
            cat = item["category"]
            cat_totals[cat] = cat_totals.get(cat, 0) + b
            if item["risk"] == "safe":
                safe_bytes += b
                safe_count += 1
            elif item["risk"] == "protected":
                protected_bytes += b
                protected_count += 1
            else:
                caution_bytes += b
                caution_count += 1

        scanned_bytes = safe_bytes + caution_bytes + protected_bytes
        orphan_bytes = sum(o["bytes"] for o in orphan_apps)
        orphan_count = len(orphan_apps)
        duplicate_reclaimable_bytes = sum(g["reclaimable_bytes"] for g in duplicate_groups)
        duplicate_group_count = len(duplicate_groups)
        auto_cleanable_dups = [g for g in duplicate_groups if g.get("auto_cleanable") is True]
        auto_cleanable_bytes = sum(g["reclaimable_bytes"] for g in auto_cleanable_dups)
        auto_cleanable_count = len(auto_cleanable_dups)

        # 构建吃灰文件与超大单文件总表行（避免同一文件既进 stale 又进 large_file）
        top_stale = self.stale_files[:25] if self.tier >= 3 else []
        stale_norm_set = {norm_path(f["path"]) for f in top_stale}
        stale_bytes = sum(f["bytes"] for f in top_stale)
        stale_count = len(top_stale)

        max_large = 25 if self.tier == 1 else 30
        top_large = [f for f in self.large_files if norm_path(f["path"]) not in stale_norm_set][:max_large]

        # 5. Tier 3：生成全面优化与目录整理方案（含隐形空间黑洞建议）
        optimization_plan = self._build_optimization_plan(
            dir_items=dir_items,
            orphan_apps=orphan_apps,
            duplicate_groups=duplicate_groups,
            stale_bytes=stale_bytes,
            stale_count=stale_count,
        )
        if self.tier >= 3 and self.hidden_space:
            existing_opt_ids = {p["id"] for p in optimization_plan}
            for hs in self.hidden_space:
                oid = f"opt_{hs['id']}"
                if oid in existing_opt_ids:
                    continue
                optimization_plan.append({
                    "id": oid,
                    "area": "系统瘦身",
                    "title": f"排查隐形空间黑洞：{hs['name']}",
                    "impact_bytes": int(hs.get("bytes", 0)),
                    "impact_label": hs.get("detail") or (f"涉及 {fmt_size(hs['bytes'])}" if hs.get("bytes", 0) > 0 else "释放系统隐形占用"),
                    "priority": "高" if int(hs.get("bytes", 0)) >= 5 * GB_UNIT else "中",
                    "source_ids": [hs["id"]],
                    "metric_basis": f"hidden_space:{hs['id']}",
                    "description": hs["reason"],
                    "steps": [hs["action_tip"]],
                })
            prio_order = {"高": 0, "中": 1, "低": 2}
            optimization_plan.sort(key=lambda x: (prio_order.get(x["priority"], 1), -int(x.get("impact_bytes", 0))))

        # 6. 构建分类汇总（Apple 风格分段条数据源）
        categories = []
        for cid, total_b in sorted(cat_totals.items(), key=lambda kv: kv[1], reverse=True):
            meta = CATEGORIES_META[cid]
            categories.append({
                "id": cid,
                "name": meta["name"],
                "icon": meta["icon"],
                "color": meta["color"],
                "bytes": total_b,
            })

        # 7. 构建 Treemap（超过 14 个顶层节点时将尾部长尾干净收纳进“其他零碎项”）
        def _to_treemap_node(item: Dict[str, Any]) -> Dict[str, Any]:
            node_children = []
            for sub in item.get("sub_items", [])[:8]:
                if sub["bytes"] >= 10 * MB_UNIT:
                    node_children.append({
                        "name": sub.get("display_name") or sub["name"],
                        "raw_name": sub["name"],
                        "path": sub["path"],
                        "drive": item["drive"],
                        "bytes": sub["bytes"],
                        "risk": sub.get("risk") or item["risk"],
                        "category": item["category"],
                        "desc": sub.get("note") or item["reason"],
                        "open_cmd": make_open_cmd(sub["path"], is_file=False),
                    })
            return {
                "id": item["id"],
                "name": item["name"],
                "path": item["path"],
                "drive": item["drive"],
                "bytes": item["bytes"],
                "risk": item["risk"],
                "category": item["category"],
                "desc": item["reason"],
                "action_tip": item["action_tip"],
                "open_cmd": item["open_cmd"],
                "children": node_children,
            }

        treemap_children: List[Dict[str, Any]] = []
        if len(dir_items) <= 14:
            treemap_children = [_to_treemap_node(it) for it in dir_items]
        else:
            treemap_children = [_to_treemap_node(it) for it in dir_items[:13]]
            tail_items = dir_items[13:]
            tail_bytes = sum(it["bytes"] for it in tail_items)
            primary_drive = self.selected_drives[0] if self.selected_drives else sys_mount
            treemap_children.append({
                "id": "treemap_others",
                "name": f"其他零碎项 ({len(tail_items)}项)",
                "path": home if sys_mount in self.selected_drives else primary_drive,
                "drive": primary_drive,
                "bytes": tail_bytes,
                "risk": "caution",
                "category": "other",
                "desc": f"合并展示其余 {len(tail_items)} 个相对较小的已扫描目录，点击可下钻查看明细。",
                "action_tip": "可点击此区域展开明细，或在下方统一总表中按体积或安全等级筛选。",
                "open_cmd": make_open_cmd(home if sys_mount in self.selected_drives else primary_drive, is_file=False),
                "children": [
                    {
                        "id": it["id"],
                        "name": it["name"],
                        "raw_name": it["name"],
                        "path": it["path"],
                        "drive": it["drive"],
                        "bytes": it["bytes"],
                        "risk": it["risk"],
                        "category": it["category"],
                        "desc": it["reason"],
                        "action_tip": it["action_tip"],
                        "open_cmd": it["open_cmd"],
                    }
                    for it in tail_items[:20]
                ],
            })

        treemap = {
            "name": "已扫描空间全景",
            "path": home if sys_mount in self.selected_drives else (self.selected_drives[0] if self.selected_drives else "/"),
            "bytes": scanned_bytes,
            "risk": "neutral",
            "children": treemap_children,
        }

        # 8. Top 6 空间占用大户
        top_offenders = [
            {
                "id": it["id"],
                "name": it["name"],
                "path": it["path"],
                "drive": it["drive"],
                "bytes": it["bytes"],
                "risk": it["risk"],
                "risk_label": it["risk_label"],
                "category_name": it["category_name"],
                "desc": it["reason"],
                "open_cmd": it["open_cmd"],
            }
            for it in dir_items[:6]
        ]

        # 9. 构建统一总表 master_table（目录 + 残留 + 重复文件组 + 吃灰文件 + 超大单文件）
        master_table: List[Dict[str, Any]] = []
        for it in dir_items:
            master_table.append({
                "id": it["id"],
                "name": it["name"],
                "path": it["path"],
                "drive": it["drive"],
                "bytes": it["bytes"],
                "file_count": it["file_count"],
                "category": it["category"],
                "category_name": it["category_name"],
                "kind": it["kind"],
                "kind_label": it["kind_label"],
                "risk": it["risk"],
                "risk_label": it["risk_label"],
                "reason": it["reason"],
                "action_tip": it["action_tip"],
                "days_old": it["days_old"],
                "open_cmd": it["open_cmd"],
                "sub_items": [
                    {
                        "name": s["name"],
                        "display_name": s.get("display_name") or s["name"],
                        "path": s["path"],
                        "bytes": s["bytes"],
                        "note": s.get("note", ""),
                    }
                    for s in it.get("sub_items", [])
                ],
            })

        # 重复文件组作为可回收行并入总表
        for g in duplicate_groups:
            first_f = g["files"][0]
            is_same_mt = bool(g.get("same_mtime", False))
            skip_reason = str(g.get("skip_auto_reason", ""))
            sub_copies = []
            for idx_f, f in enumerate(g["files"]):
                if skip_reason == "runtime_file":
                    note = f"程序/游戏运行文件（{f['modified']}，切勿自动删除）"
                elif is_same_mt:
                    note = f"同时间戳副本（{f['modified']}，请按所在路径人工选择留哪份）"
                else:
                    note = f"最新副本（{f['modified']}，建议保留）" if idx_f == 0 else f"重复副本（{f['modified']}，可考虑清理）"
                sub_copies.append({
                    "name": os.path.basename(f["path"]),
                    "display_name": f["path"],
                    "path": f["path"],
                    "bytes": g["size_each"],
                    "note": note,
                })
            if skip_reason == "runtime_file":
                tip_text = "检测到程序或游戏运行库文件（.dll/.exe/.pak 等），不同软件可能各自依赖独立副本，切勿一键删除！"
            elif is_same_mt:
                tip_text = "各副本修改时间完全一致，请展开核对所在文件夹路径，手动决定保留哪份后再清理其余副本。"
            else:
                tip_text = "展开查看全部副本路径，保留 1 份位置最规范或最新的，其余副本可放心删除。"
            master_table.append({
                "id": g["id"],
                "name": f"重复文件：{g['file_name']}（共 {g['copies']} 份）",
                "path": first_f["path"],
                "drive": first_f["drive"],
                "bytes": g["reclaimable_bytes"],
                "file_count": g["copies"],
                "category": "other",
                "category_name": "重复文件",
                "kind": "duplicate",
                "kind_label": KIND_LABELS["duplicate"],
                "risk": "caution",
                "risk_label": RISK_LABELS["caution"],
                "reason": f"通过 SHA-256 指纹确认存在 {g['copies']} 份完全一致的副本（单份 {fmt_size(g['size_each'])}），仅留 1 份可净省 {fmt_size(g['reclaimable_bytes'])}。",
                "action_tip": tip_text,
                "days_old": max(f["days_old"] for f in g["files"]),
                "open_cmd": first_f["open_cmd"],
                "sub_items": sub_copies,
            })

        # 吃灰大文件并入总表（Tier 3）
        for idx_s, sf in enumerate(top_stale, start=1):
            master_table.append({
                "id": f"stale_{idx_s}",
                "name": f"吃灰大文件：{sf['name']}",
                "path": sf["path"],
                "drive": sf["drive"],
                "bytes": sf["bytes"],
                "file_count": 1,
                "category": "other",
                "category_name": "长期闲置",
                "kind": "stale",
                "kind_label": KIND_LABELS["stale"],
                "risk": sf["risk"],
                "risk_label": sf["risk_label"],
                "reason": f"{sf['tag']}，已约 {sf['days_old']} 天未修改（最后修改 {sf['modified']}）。",
                "action_tip": "先定位确认是否仍有归档价值；不再需要可直接删，仍需保留建议转存至冷备盘。",
                "days_old": sf["days_old"],
                "open_cmd": sf["open_cmd"],
                "sub_items": [],
            })

        # 超大单文件并入总表
        for idx_l, lf in enumerate(top_large, start=1):
            master_table.append({
                "id": f"large_{idx_l}",
                "name": f"大文件：{lf['name']}",
                "path": lf["path"],
                "drive": lf["drive"],
                "bytes": lf["bytes"],
                "file_count": 1,
                "category": "downloads" if lf["ext"] in (".dmg", ".pkg", ".exe", ".msi", ".iso") else "media",
                "category_name": "超大单文件",
                "kind": "large_file",
                "kind_label": KIND_LABELS["large_file"],
                "risk": lf["risk"],
                "risk_label": lf["risk_label"],
                "reason": f"{lf['tag']}（最后修改 {lf['modified']}）。",
                "action_tip": "点击定位原文件，确认不再使用或已完成安装/导出即可放心删除。",
                "days_old": lf["days_old"],
                "open_cmd": lf["open_cmd"],
                "sub_items": [],
            })

        master_table.sort(key=lambda x: x["bytes"], reverse=True)
        deduped_caution_bytes = _compute_deduped_caution_bytes(master_table)

        # 10. 计算健康评分（综合所有已扫描磁盘的最高使用率 + 可释放空间）
        scanned_disk_objs = [d for d in self.disks if d.get("scanned")] or self.disks
        sys_disk_obj = next((d for d in scanned_disk_objs if d["mount"] == sys_mount), scanned_disk_objs[0] if scanned_disk_objs else None)
        worst_used_pct = max((d["used_percent"] for d in scanned_disk_objs), default=50.0)
        main_used_pct = sys_disk_obj["used_percent"] if sys_disk_obj else worst_used_pct
        eff_pct = max(main_used_pct, worst_used_pct * 0.92)

        safe_gb = safe_bytes / float(GB_UNIT)
        caution_gb = caution_bytes / float(GB_UNIT)
        dup_gb = duplicate_reclaimable_bytes / float(GB_UNIT)
        orphan_gb = orphan_bytes / float(GB_UNIT)

        score = 100
        if eff_pct >= 90:
            score -= 38
        elif eff_pct >= 80:
            score -= 25
        elif eff_pct >= 70:
            score -= 14
        elif eff_pct >= 60:
            score -= 6

        score -= min(18, int(safe_gb * 0.7))
        score -= min(8, int((dup_gb + orphan_gb) * 0.8))
        if caution_gb > 80:
            score -= 5
        score = max(25, min(98, score))

        if score >= 85:
            health_level = "非常健康"
        elif score >= 70:
            health_level = "良好 · 可轻松瘦身"
        elif score >= 50:
            health_level = "偏拥挤 · 建议清理"
        else:
            health_level = "告急 · 急需大扫除"

        # 11. 自动生成清晰大白话默认 AI 体检总评（供 Step 2 AI 进一步精修覆盖）
        top_safe = [x for x in dir_items if x["risk"] == "safe"][:2]
        top_caution = [x for x in dir_items if x["risk"] == "caution" and x["kind"] != "orphan"][:2]
        drives_text = "、".join(self.selected_drives) if self.selected_drives else sys_mount

        bullets: List[str] = []
        if top_safe:
            names = "、".join(f"「{x['name']}」({fmt_size(x['bytes'])})" for x in top_safe)
            bullets.append(
                f"🟢 优先一键瘦身：已定位 {fmt_size(safe_bytes)} 放心可清理项，最大头是 {names}，清理不影响文档与聊天记录。"
            )
        else:
            bullets.append("🟢 常规缓存较干净：系统与应用临时缓存占用不高，日常维护不错。")

        if top_caution:
            names = "、".join(f"「{x['name']}」({fmt_size(x['bytes'])})" for x in top_caution)
            bullets.append(
                f"🟡 重点排查大户：{names} 体积靠前，按下方人话指引在软件内清理缓存或整理旧素材，合计有 {fmt_size(caution_bytes)} 潜力空间。"
            )

        if orphan_count > 0:
            bullets.append(
                f"👻 软件残留雷达：交叉比对已装应用，发现 {orphan_count} 处疑似已卸载软件遗留目录，共 {fmt_size(orphan_bytes)}。"
            )

        if duplicate_group_count > 0:
            bullets.append(
                f"👯 精确重复文件：通过 SHA-256 指纹揪出 {duplicate_group_count} 组完全一致的大文件，仅留 1 份可净省 {fmt_size(duplicate_reclaimable_bytes)}。"
            )
        elif top_large:
            biggest = top_large[0]
            bullets.append(
                f"🔎 超大单文件：最大单文件为「{biggest['name']}」({fmt_size(biggest['bytes'])})，可在总表一键定位核实。"
            )

        bullets.append(
            f"🛡️ 100% 只读承诺：本次按「{self.tier_name}」扫描了 {drives_text}，未改动或删除任何文件，全部清理决定权归你。"
        )

        quick_win = safe_bytes + duplicate_reclaimable_bytes
        if main_used_pct >= 85:
            headline = f"主硬盘已用 {main_used_pct}% 接近爆红！已揪出 {fmt_size(safe_bytes)} 放心可清垃圾 + {fmt_size(caution_bytes)} 可瘦身空间"
        elif self.tier == 3 and duplicate_reclaimable_bytes >= 500 * MB_UNIT:
            headline = f"全盘体检完成：发现 {fmt_size(safe_bytes)} 放心缓存 + {fmt_size(duplicate_reclaimable_bytes)} 重复大文件，累计速省 {fmt_size(quick_win)}"
        elif safe_gb >= 3:
            headline = f"发现约 {fmt_size(safe_bytes)} 可立即放心清理的缓存垃圾，另有 {fmt_size(caution_bytes)} 可按需整理释放"
        else:
            headline = f"已完成「{self.tier_name}」，覆盖 {fmt_size(scanned_bytes)} 空间，大户已全部翻译成人话并分级标注"

        elapsed = round(time.monotonic() - self.start_time, 2)
        os_name = "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system())
        os_ver = platform.mac_ver()[0] if IS_MACOS else platform.version()

        return {
            "meta": {
                "os": os_name,
                "os_version": f"{os_name} {os_ver}".strip(),
                "hostname": platform.node(),
                "username": os.environ.get("USER") or os.environ.get("USERNAME") or Path.home().name,
                "home_dir": home,
                "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "elapsed_seconds": elapsed,
                "timed_out": self.timed_out,
                "unit_base": UNIT_BASE,
                "tier": self.tier,
                "tier_name": self.tier_name,
                "drives_scanned": self.selected_drives,
                "scan_scope": f"{self.tier_name} · 已扫盘符：{drives_text}（100% 只读）",
                "skipped_permission_count": self.skipped_permission_count,
                "total_files_scanned": self.total_files_scanned,
            },
            "disks": self.disks,
            "summary": {
                "scanned_bytes": scanned_bytes,
                "safe_cleanable_bytes": safe_bytes,
                "caution_cleanable_bytes": caution_bytes,
                "deduped_caution_bytes": deduped_caution_bytes,
                "protected_bytes": protected_bytes,
                "duplicate_reclaimable_bytes": duplicate_reclaimable_bytes,
                "auto_cleanable_bytes": auto_cleanable_bytes,
                "auto_cleanable_count": auto_cleanable_count,
                "orphan_bytes": orphan_bytes,
                "stale_bytes": stale_bytes,
                "safe_count": safe_count,
                "caution_count": caution_count,
                "protected_count": protected_count,
                "orphan_count": orphan_count,
                "duplicate_group_count": duplicate_group_count,
                "stale_count": stale_count,
                "health_score": score,
                "health_level": health_level,
            },
            "ai_verdict": {
                "headline": headline,
                "bullets": bullets,
            },
            "categories": categories,
            "treemap": treemap,
            "top_offenders": top_offenders,
            "master_table": master_table,
            "orphan_apps": orphan_apps,
            "duplicate_groups": duplicate_groups,
            "optimization_plan": optimization_plan,
            "action_groups": action_groups,
            "hidden_space": self.hidden_space,
            "wechat_breakdown": self.wechat_breakdown,
        }


def build_ai_brief(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    构建超轻量 ai_brief.json（严格控制在 <= 5~6 KB），仅保留 AI 决策与对话汇报所需的精华信息，
    帮 AI 客户端省掉 85%~90% Token 消耗。
    """
    meta = data.get("meta", {})
    home_dir = str(meta.get("home_dir", ""))
    unit_base = int(meta.get("unit_base", UNIT_BASE))
    gb = float(unit_base ** 3)
    master = data.get("master_table", [])
    overlay_kinds = {"large_file", "stale", "duplicate"}

    def _short_p(p: str, max_len: int = 56) -> str:
        s = str(p)
        if home_dir and s.startswith(home_dir):
            s = "~" + s[len(home_dir):]
        if len(s) > max_len:
            return s[:22] + "..." + s[-(max_len - 25):]
        return s

    def _short_name(n: str, max_len: int = 36) -> str:
        s = str(n)
        return s if len(s) <= max_len else (s[: max_len - 1] + "…")

    part1_rows = [r for r in master if r.get("risk") == "safe" and r.get("kind") not in overlay_kinds]
    part1_rows.sort(key=lambda x: int(x.get("bytes", 0)), reverse=True)

    unknown_candidates = [
        r for r in master
        if r.get("kind") not in overlay_kinds and r.get("risk") != "protected" and r.get("kind") != "orphan"
    ]
    unknown_candidates.sort(key=lambda x: int(x.get("bytes", 0)), reverse=True)

    compact_groups = []
    for ag in data.get("action_groups", [])[:6]:
        samples = [_short_name(os.path.basename(str(p).rstrip("\\/")), 22) for p in ag.get("paths", [])[:2]]
        compact_groups.append({
            "id": ag["id"],
            "title": _short_name(ag["title"], 32),
            "count": ag["count"],
            "bytes": ag["bytes"],
            "risk": ag.get("risk", "caution"),
            "sample_names": samples,
        })

    compact_hidden = [
        {
            "id": h["id"],
            "name": _short_name(h["name"], 40),
            "bytes": int(h.get("bytes", 0)),
            "detail": _short_name(h.get("detail", ""), 48),
            "action_tip": _short_name(h.get("action_tip", ""), 72),
        }
        for h in data.get("hidden_space", [])[:5]
    ]

    compact_wechat = [
        {
            "app": w["app"],
            "total_bytes": w["total_bytes"],
            "parts": [{"name": _short_name(p["name"], 20), "bytes": p["bytes"]} for p in w.get("parts", [])[:5]],
        }
        for w in data.get("wechat_breakdown", [])[:3]
    ]

    compact_orphans = [
        {
            "id": o["id"],
            "app_name": _short_name(o["app_name"], 26),
            "path": _short_p(o["path"], 42),
            "bytes": o["bytes"],
            "last_modified_days": o.get("last_modified_days"),
            "idle_label": o.get("idle_label", ""),
            "confidence": o.get("confidence", "medium"),
        }
        for o in data.get("orphan_apps", [])[:6]
    ]

    compact_dups = []
    for g in data.get("duplicate_groups", [])[:5]:
        files = g.get("files", [])
        compact_dups.append({
            "id": g["id"],
            "file_name": _short_name(g["file_name"], 26),
            "size_each": g["size_each"],
            "copies": g["copies"],
            "reclaimable_bytes": g["reclaimable_bytes"],
            "same_mtime": bool(g.get("same_mtime", False)),
            "auto_cleanable": bool(g.get("auto_cleanable", False)),
            "skip_auto_reason": g.get("skip_auto_reason", ""),
            "keep_path": _short_p(files[0]["path"], 38) if files else "",
        })

    compact_plans = [
        {
            "id": p["id"],
            "area": p["area"],
            "title": _short_name(p["title"], 32),
            "impact_label": _short_name(p.get("impact_label", ""), 26),
            "priority": p.get("priority", "中"),
            "source_ids": p.get("source_ids", [])[:5],
            "metric_basis": p.get("metric_basis", ""),
        }
        for p in data.get("optimization_plan", [])[:5]
    ]

    return {
        "meta": {
            "os": meta.get("os"),
            "tier": meta.get("tier"),
            "tier_name": meta.get("tier_name"),
            "elapsed_seconds": meta.get("elapsed_seconds"),
            "timed_out": meta.get("timed_out"),
            "unit_base": unit_base,
            "drives_scanned": meta.get("drives_scanned", []),
            "total_files_scanned": meta.get("total_files_scanned", 0),
        },
        "disks": [
            {
                "mount": d["mount"],
                "label": d["label"],
                "total_gb": round(d["total_bytes"] / gb, 1),
                "used_gb": round(d["used_bytes"] / gb, 1),
                "free_gb": round(d["free_bytes"] / gb, 1),
                "used_percent": d["used_percent"],
                "scanned": d.get("scanned", False),
                "scan_status": d.get("scan_status", "complete" if d.get("scanned") else "not_selected"),
                "scanned_items_count": int(d.get("scanned_items_count", 0)),
            }
            for d in data.get("disks", [])
        ],
        "summary": data.get("summary", {}),
        "part1_safe_pack": {
            "total_bytes": sum(int(x.get("bytes", 0)) for x in part1_rows),
            "count": len(part1_rows),
            "items": [
                {"id": r["id"], "name": _short_name(r["name"], 28), "bytes": r["bytes"]}
                for r in part1_rows[:8]
            ],
        },
        "action_groups": compact_groups,
        "hidden_space": compact_hidden,
        "wechat_breakdown": compact_wechat,
        "top_unknown_dirs": [
            {
                "id": r["id"],
                "name": _short_name(r["name"], 24),
                "path": _short_p(r["path"], 38),
                "bytes": r["bytes"],
                "kind": r.get("kind", ""),
            }
            for r in unknown_candidates[:5]
        ],
        "top_orphans": compact_orphans,
        "top_duplicates": compact_dups,
        "optimization_plan": compact_plans,
    }


def render_html_from_data(data: Dict[str, Any], template_path: Path, html_out: Path) -> None:
    tpl = template_path.read_text(encoding="utf-8")
    if "__DISK_REPORT_DATA__" not in tpl:
        raise RuntimeError(f"模板文件缺少 __DISK_REPORT_DATA__ 占位符: {template_path}")
    payload = json.dumps(data, ensure_ascii=False).replace("</script>", "<\\/script>")
    html = tpl.replace("__DISK_REPORT_DATA__", payload)
    html_out.parent.mkdir(parents=True, exist_ok=True)
    html_out.write_text(html, encoding="utf-8")


def print_chat_breakdown(data: Dict[str, Any]) -> None:
    """输出结构化两段式对话清理清单（Part 1 无损清理项 + Part 2 编号需确认项），供 AI 助手直接格式化展示。"""
    master = data.get("master_table", [])
    overlay_kinds = {"large_file", "stale", "duplicate"}

    part1 = [
        r for r in master
        if r.get("risk") == "safe" and r.get("kind") not in overlay_kinds
    ]
    part1.sort(key=lambda x: int(x.get("bytes", 0)), reverse=True)

    # Part 2: caution 主项 + 残留 + 重复文件组 + 吃灰/大文件（按体积排序，取前 20 项保持对话精炼）
    part2 = [
        r for r in master
        if r.get("risk") == "caution" or (r.get("risk") == "safe" and r.get("kind") in overlay_kinds)
    ]
    part2.sort(key=lambda x: int(x.get("bytes", 0)), reverse=True)
    part2_top = part2[:20]

    print("")
    print("=== 第一部分：无损清理项 (risk=safe，支持 safe_clean.py --all-safe 一键移入废纸篓/回收站) ===")
    if part1:
        p1_total = sum(int(x.get("bytes", 0)) for x in part1)
        for r in part1:
            print(f"  - [{r['id']}] {r['name']} | {fmt_size(r['bytes'])} | {r['reason']}")
        print(f"  合计无损可清理: {fmt_size(p1_total)} ({len(part1)} 项)")
    else:
        print("  （暂无明显的无损缓存垃圾，系统很干净）")

    print("")
    print("=== 第二部分：需确认项 (按编号供用户决定，支持 safe_clean.py --ids 或 --paths 精准清理) ===")
    if part2_top:
        for idx, r in enumerate(part2_top, start=1):
            extra = f" | {r['days_old']}天未动" if r.get("days_old") is not None and r.get("kind") in ("stale", "orphan") else ""
            print(
                f"  {idx}. [{r['id']}] {r['name']} | {fmt_size(r['bytes'])} | {r['kind_label']}{extra} | {r['reason']}"
            )
        if len(part2) > len(part2_top):
            print(f"  （其余 {len(part2) - len(part2_top)} 项可在已打开的 HTML 仪表盘总表中查看）")
    else:
        print("  （暂无需要人工确认的大体积项目）")

    action_groups = data.get("action_groups", [])
    if action_groups:
        print("")
        print("=== 预聚合一键清理分组 (支持 safe_clean.py --ids <group_id> --yes 整组安全移入废纸篓/回收站) ===")
        for ag in action_groups:
            print(f"  - [{ag['id']}] {ag['title']} | {fmt_size(ag['bytes'])} ({ag['count']} 项)")

    hidden_space = data.get("hidden_space", [])
    if hidden_space:
        print("")
        print("=== 隐形空间黑洞提醒 (只读探测，建议在对话中向用户说明) ===")
        for hs in hidden_space:
            print(f"  - [{hs['id']}] {hs['name']} | {hs.get('detail', '')} | 建议: {hs['action_tip']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="跨平台全盘三档只读硬盘体检扫描器 v3（多线程 + 物理占用校准，零依赖）")
    parser.add_argument("--list-drives", action="store_true", help="极速探测本机所有可用硬盘/挂载卷并输出 JSON 后退出")
    parser.add_argument("--tier", type=int, choices=[1, 2, 3], default=2, help="清理体检档位：1=轻量快清(20s), 2=深度扫雷(75s), 3=终极全盘优化(180s)")
    parser.add_argument("--drives", default="ALL", help="要扫描的盘符/挂载点：ALL 或逗号分隔，如 C:\\,D:\\ 或 /,/Volumes/SSD")
    parser.add_argument("--json", dest="json_out", default="disk_scan_summary.json", help="输出完整扫描汇总 JSON 路径")
    parser.add_argument("--brief-out", dest="brief_out", default="", help="可选：输出超轻量 ai_brief.json（<=6KB，传 auto 则自动生成 <json>_brief.json）")
    parser.add_argument("--html", dest="html_out", default="", help="可选：直接一步生成离线交互式 HTML 仪表盘路径")
    parser.add_argument("--template", dest="template", default="", help="可选：自定义 HTML 模板路径（默认 ../assets/dashboard_template.html）")
    parser.add_argument("--insights", dest="insights", default="", help="可选：AI 个性化点评 JSON 路径")
    parser.add_argument("--timeout", type=float, default=0.0, help="可选最大扫描秒数（默认 0 = 不限时长完整扫描；如需限时可显式传入秒数）")
    parser.add_argument("--min-large-mb", type=int, default=100, help="超大单文件门槛（MB，默认 100）")
    parser.add_argument("--min-dup-mb", type=int, default=20, help="Tier 3 重复文件查重门槛（MB，默认 20）")
    parser.add_argument("--extra-dir", default="", help="可选：额外指定扫描的一个自定义目录")
    args = parser.parse_args()

    # 极速盘符探测模式（<0.2s）
    if args.list_drives:
        disks = get_disks()
        os_name = "macOS" if IS_MACOS else ("Windows" if IS_WINDOWS else platform.system())
        out = {
            "os": os_name,
            "unit_base": UNIT_BASE,
            "drives": [
                {
                    "mount": d["mount"],
                    "label": d["label"],
                    "total_bytes": d["total_bytes"],
                    "used_bytes": d["used_bytes"],
                    "free_bytes": d["free_bytes"],
                    "used_percent": d["used_percent"],
                }
                for d in disks
            ],
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    scanner = DiskScannerV2(
        tier=args.tier,
        drives_arg=args.drives,
        timeout_seconds=args.timeout,
        min_large_mb=args.min_large_mb,
        min_dup_mb=args.min_dup_mb,
        extra_dir=args.extra_dir or None,
    )
    data = scanner.run()

    if args.insights:
        ins_path = Path(args.insights).expanduser().resolve()
        if ins_path.exists():
            script_dir = Path(__file__).resolve().parent
            if str(script_dir) not in sys.path:
                sys.path.insert(0, str(script_dir))
            try:
                from build_dashboard import merge_ai_insights
                insights_data = json.loads(ins_path.read_text(encoding="utf-8"))
                data = merge_ai_insights(data, insights_data)
            except Exception as exc:
                print(f"警告：合并 insights 失败，已使用扫描默认结果: {exc}", file=sys.stderr)

    json_path = Path(args.json_out).expanduser().resolve()
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    brief_generated = None
    if args.brief_out:
        if args.brief_out.strip().lower() == "auto":
            brief_path = json_path.with_name(f"{json_path.stem}_brief.json")
        else:
            brief_path = Path(args.brief_out).expanduser().resolve()
        brief_path.parent.mkdir(parents=True, exist_ok=True)
        brief_data = build_ai_brief(data)
        brief_path.write_text(json.dumps(brief_data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        brief_generated = str(brief_path)

    html_generated = None
    if args.html_out:
        script_dir = Path(__file__).resolve().parent
        tpl_path = Path(args.template).expanduser().resolve() if args.template else (script_dir.parent / "assets" / "dashboard_template.html")
        html_path = Path(args.html_out).expanduser().resolve()
        render_html_from_data(data, tpl_path, html_path)
        html_generated = str(html_path)

    # 输出简短中文摘要到 stdout，方便 AI 助手与用户阅读
    meta = data["meta"]
    s = data["summary"]
    print(f"=== 硬盘只读体检完成（{meta['tier_name']}）===")
    print(f"系统: {meta['os_version']} | 耗时: {meta['elapsed_seconds']}s | 已扫文件: {meta['total_files_scanned']:,}")
    print(f"已扫盘符: {', '.join(meta['drives_scanned'])}")
    for d in data["disks"]:
        st = d.get("scan_status", "complete" if d.get("scanned") else "not_selected")
        if st == "partial_timeout":
            mark = "!"
            st_suffix = " [部分扫描/已超时]"
        elif st == "complete":
            mark = "✓"
            st_suffix = ""
        else:
            mark = "·"
            st_suffix = ""
        print(
            f"  [{mark}] {d['label']} ({d['mount']}): "
            f"已用 {fmt_size(d['used_bytes'])} / {fmt_size(d['total_bytes'])} ({d['used_percent']}%) · 剩余 {fmt_size(d['free_bytes'])}{st_suffix}"
        )
    if meta.get("timed_out"):
        partial_mounts = [d["mount"] for d in data["disks"] if d.get("scan_status") == "partial_timeout"]
        print(f"⚠️ 注意：本次扫描因达到 --timeout 限时未完全结束（部分扫描盘符：{', '.join(partial_mounts) or '见上'}），如需 100% 完整结果请不传 --timeout（默认 0 不限时）。")
    print(f"🟢 放心清理: {fmt_size(s['safe_cleanable_bytes'])} ({s['safe_count']} 项)")
    print(f"🟡 确认后清: {fmt_size(s['caution_cleanable_bytes'])} ({s['caution_count']} 项)")
    print(f"🔴 千万别动: {fmt_size(s['protected_bytes'])} ({s['protected_count']} 项)")
    if s["orphan_count"] > 0:
        print(f"👻 疑似软件残留: {fmt_size(s['orphan_bytes'])} ({s['orphan_count']} 处)")
    if s["duplicate_group_count"] > 0:
        print(f"👯 精确重复文件: 可省 {fmt_size(s['duplicate_reclaimable_bytes'])} ({s['duplicate_group_count']} 组)")
    if s["stale_count"] > 0:
        print(f"🕰️ 长期吃灰大文件: {fmt_size(s['stale_bytes'])} ({s['stale_count']} 个)")
    print(f"健康分: {s['health_score']} ({s['health_level']})")
    print(f"JSON 报告: {json_path}")
    if brief_generated:
        print(f"AI 精简简报: {brief_generated} ({os.path.getsize(brief_generated):,} B)")
    if html_generated:
        print(f"HTML 仪表盘: {html_generated}")
    print_chat_breakdown(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
