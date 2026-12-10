# -*- coding: utf-8 -*-
r"""文件仓库 —— 局域网共用的网页仓库。

跑在服务器上（0.0.0.0:8090），舍友用浏览器存取文件；
同时留着 HTTP 接口和"路牌"（带签名的直链），方便别的 agent 直接取用。

配置（同目录 配置.json）：
{
  "端口": 8090,
  "仓库目录": "",                 // 空 = 程序目录下的 仓库/
  "口令": "",                     // 空字符串 = 免登录
  "可写目录": ["共用"],            // 空数组 = 全部可写
  "单文件上限GB": 3,
  "控制台端口": 8765,
  "控制台令牌": "",
  "服务名": "文件仓库",
  "公开地址": ""                  // 留空则自动用本机 IP
}

只用标准库。文件操作对路径做了越界防护，删除一律进 _回收站。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

本文件 = os.path.abspath(__file__)
程序目录 = os.path.dirname(本文件)
版本 = "1.0.0"

默认配置 = {
    "端口": 8090,
    "仓库目录": "",
    "口令": "",
    "可写目录": ["共用"],
    "单文件上限GB": 3,
    "控制台端口": 8765,
    "控制台令牌": "",
    "服务名": "文件仓库",
    "公开地址": "",
}

配置 = dict(默认配置)
配置路径 = os.path.join(程序目录, "配置.json")
_日志锁 = threading.Lock()


# ---------------------------------------------------------------- 基础工具
def 读配置():
    global 配置
    try:
        if os.path.exists(配置路径):
            with io.open(配置路径, encoding="utf-8") as f:
                数据 = json.load(f)
            if isinstance(数据, dict):
                配置.update(数据)
    except Exception:
        pass
    os.makedirs(仓库根(), exist_ok=True)


def 存配置():
    try:
        with io.open(配置路径, "w", encoding="utf-8") as f:
            json.dump(配置, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def 仓库根() -> str:
    return os.path.abspath(配置.get("仓库目录")
                           or os.path.join(程序目录, "仓库"))


def 密钥() -> bytes:
    """直链签名用的密钥，第一次运行时生成并落到配置里。"""
    if not 配置.get("密钥"):
        配置["密钥"] = base64.b16encode(os.urandom(16)).decode().lower()
        存配置()
    return 配置["密钥"].encode()


def 写日志(文本: str):
    try:
        os.makedirs(os.path.join(程序目录), exist_ok=True)
        with io.open(os.path.join(程序目录, "仓库服务.log"), "a",
                     encoding="utf-8") as f:
            f.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), 文本))
    except Exception:
        pass


def 运行(命令, 超时: float = 10.0):
    启动 = time.perf_counter()
    try:
        结果 = subprocess.run(
            命令, capture_output=True, timeout=超时,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        出 = (结果.stdout or b"").decode("gbk", "replace").strip()
        if not 出:
            出 = (结果.stderr or b"").decode("gbk", "replace").strip()
        return 结果.returncode, 出
    except Exception as 异常:
        return -1, str(异常)


# ---------------------------------------------------------------- 路径
def 规范化(相对: str) -> str:
    """只保留一个干净的相对路径，不许跳出仓库。"""
    相对 = (相对 or "").replace("\\", "/").strip()
    段们 = []
    for 段 in 相对.split("/"):
        段 = 段.strip()
        if not 段 or 段 in (".", ".."):
            continue
        # Windows 不允许的字符
        for 坏 in '<>:"|?*':
            段 = 段.replace(坏, "_")
        段 = 段.rstrip(". ").strip()
        if 段:
            段们.append(段)
    return "/".join(段们)


def 真路径(相对: str) -> str:
    根 = 仓库根()
    全 = os.path.abspath(os.path.join(根, 规范化(相对).replace("/", os.sep)))
    if 全 != 根 and not 全.startswith(根 + os.sep):
        raise ValueError("路径越界")
    return 全


def 可写(相对: str) -> bool:
    白名单 = [规范化(x) for x in (配置.get("可写目录") or []) if x]
    if not 白名单:
        return True
    相对 = 规范化(相对)
    for 目录 in 白名单:
        if 相对 == 目录 or 相对.startswith(目录 + "/"):
            return True
    return False


def 人类(字节) -> str:
    字节 = float(字节 or 0)
    for 单位 in ("B", "KB", "MB", "GB", "TB"):
        if 字节 < 1024 or 单位 == "TB":
            return ("%d %s" % (字节, 单位)) if 单位 == "B" else ("%.1f %s" % (字节, 单位))
        字节 /= 1024.0
    return "%.1f TB" % 字节


def 时间(时间戳) -> str:
    try:
        return time.strftime("%m-%d %H:%M", time.localtime(float(时间戳)))
    except Exception:
        return ""


# ---------------------------------------------------------------- 电脑名
@lru_cache(maxsize=256)
def 电脑名(ip: str) -> str:
    """用 NetBIOS 反查对方的计算机名（局域网内一般都能查到）。"""
    if not ip or ip.startswith("127."):
        return "本机"
    try:
        码, 出 = 运行(["nbtstat", "-A", ip], 6)
        if 码 == 0:
            for 行 in 出.splitlines():
                if "<00>" in 行 and "UNIQUE" in 行.upper():
                    名 = 行.split()[0].strip()
                    if 名 and 名 != "MAC":
                        return 名
    except Exception:
        pass
    try:
        名, _, _ = socket.gethostbyaddr(ip)
        return 名.split(".")[0]
    except Exception:
        return ip


# ---------------------------------------------------------------- 操作记录
def 记录(操作: str, 路径: str = "", 大小: int = 0, 备注: str = "",
         电脑: str = "", ip: str = ""):
    记录目录 = os.path.join(仓库根(), "_记录")
    行 = {
        "时间": time.strftime("%Y-%m-%d %H:%M:%S"),
        "电脑": 电脑 or "?",
        "ip": ip or "",
        "操作": 操作,
        "路径": 路径,
        "大小": 大小,
        "备注": 备注,
    }
    with _日志锁:
        try:
            os.makedirs(记录目录, exist_ok=True)
            with io.open(os.path.join(记录目录, "操作.log"), "a",
                         encoding="utf-8") as f:
                f.write(json.dumps(行, ensure_ascii=False) + "\n")
        except Exception:
            pass


def 读记录(条数: int = 200) -> list:
    路径 = os.path.join(仓库根(), "_记录", "操作.log")
    if not os.path.exists(路径):
        return []
    try:
        with io.open(路径, encoding="utf-8") as f:
            行们 = f.readlines()[-条数:]
        结果 = []
        for 行 in 行们:
            try:
                结果.append(json.loads(行))
            except Exception:
                continue
        return list(reversed(结果))
    except Exception:
        return []


# ---------------------------------------------------------------- 直链签名
def 签名(相对: str, 过期: int) -> str:
    内容 = ("%s|%d" % (规范化(相对), int(过期))).encode()
    return hmac.new(密钥(), 内容, hashlib.sha256).hexdigest()[:32]


def 公开地址(请求主机: str = "") -> str:
    配 = (配置.get("公开地址") or "").strip().rstrip("/")
    if 配:
        return 配
    主机 = 请求主机 or ""
    if not 主机:
        主机 = 本机IP()
    return "http://%s:%d" % (主机, int(配置.get("端口") or 8090))


@lru_cache(maxsize=1)
def 本机IP() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("223.5.5.5", 80))
        地址 = s.getsockname()[0]
        s.close()
        return 地址
    except Exception:
        return "127.0.0.1"


# ---------------------------------------------------------------- 文件操作
def 列目录(相对: str) -> dict:
    路径 = 真路径(相对)
    相对 = 规范化(相对)
    if not os.path.isdir(路径):
        return {"ok": False, "错误": "目录不存在"}
    项们 = []
    try:
        with os.scandir(路径) as 迭代:
            for 项 in 迭代:
                if 项.name.startswith("."):
                    continue
                # 内部目录不给舍友看（_服务 里有令牌，_回收站/_自检 是杂项）
                if 项.name.startswith("_"):
                    continue
                try:
                    信息 = 项.stat()
                    项们.append({
                        "名称": 项.name,
                        "目录": 项.is_dir(),
                        "大小": 信息.st_size,
                        "修改": 信息.st_mtime,
                        "可写": 可写((相对 + "/" + 项.name) if 相对 else 项.name),
                    })
                except OSError:
                    continue
    except OSError as 异常:
        return {"ok": False, "错误": str(异常)}
    项们.sort(key=lambda x: (not x["目录"], x["名称"].lower()))
    总数 = sum(x["大小"] for x in 项们 if not x["目录"])
    磁盘 = 磁盘信息()
    return {"ok": True, "相对": 相对, "项们": 项们, "总大小": 总数,
            "磁盘": 磁盘, "可写这里": 可写(相对)}


def 磁盘信息() -> dict:
    try:
        import ctypes
        自由 = ctypes.c_ulonglong(0)
        总 = ctypes.c_ulonglong(0)
        路径 = 仓库根()
        ctypes.windll.kernel32.GetDiskFreeSpaceExW(
            ctypes.c_wchar_p(路径), None,
            ctypes.byref(总), ctypes.byref(自由))
        return {"总": 总.value, "可用": 自由.value}
    except Exception:
        return {}


def 建目录(相对: str, 名: str) -> dict:
    名 = 规范化(名).replace("/", "")
    if not 名:
        return {"ok": False, "错误": "名字不能为空"}
    目标相对 = (规范化(相对) + "/" + 名) if 相对 else 名
    if not 可写(目标相对):
        return {"ok": False, "错误": "这个位置不允许写"}
    路径 = 真路径(目标相对)
    if os.path.exists(路径):
        return {"ok": False, "错误": "已经有一个同名文件/文件夹了"}
    try:
        os.makedirs(路径)
        return {"ok": True, "说明": "建好了"}
    except Exception as 异常:
        return {"ok": False, "错误": str(异常)}


def 改名(相对: str, 新名: str) -> dict:
    相对 = 规范化(相对)
    if not 可写(相对):
        return {"ok": False, "错误": "这个位置不允许改"}
    新名 = 规范化(新名).replace("/", "")
    if not 新名:
        return {"ok": False, "错误": "新名字不能为空"}
    源 = 真路径(相对)
    if not os.path.exists(源):
        return {"ok": False, "错误": "文件已经不在了"}
    目的 = os.path.join(os.path.dirname(源), 新名)
    if os.path.exists(目的) and os.path.abspath(目的) != os.path.abspath(源):
        return {"ok": False, "错误": "已经有同名的了"}
    try:
        os.rename(源, 目的)
        return {"ok": True, "说明": "改好了"}
    except Exception as 异常:
        return {"ok": False, "错误": str(异常)}


def 删除(相对们: list, 电脑: str = "", ip: str = "") -> dict:
    回收 = os.path.join(仓库根(), "_回收站", time.strftime("%Y%m%d-%H%M%S"))
    成功, 失败 = 0, []
    for 相对 in 相对们:
        相对 = 规范化(相对)
        if not 可写(相对):
            失败.append("%s：不允许删" % 相对)
            continue
        try:
            源 = 真路径(相对)
        except Exception as 异常:
            失败.append("%s：%s" % (相对, 异常))
            continue
        if not os.path.exists(源):
            失败.append("%s：不在了" % 相对)
            continue
        os.makedirs(回收, exist_ok=True)
        名 = os.path.basename(源)
        目的 = os.path.join(回收, 名)
        i = 1
        while os.path.exists(目的):
            基, 扩 = os.path.splitext(名)
            目的 = os.path.join(回收, "%s(%d)%s" % (基, i, 扩))
            i += 1
        try:
            大小 = 文件大小(源)
            shutil.move(源, 目的)
            成功 += 1
            记录("删除", 相对, 大小, "进了回收站", 电脑, ip)
        except Exception as 异常:
            失败.append("%s：%s" % (相对, 异常))
    if 失败 and not 成功:
        return {"ok": False, "错误": "；".join(失败[:3])}
    return {"ok": True, "说明": "删了 %d 项（在回收站里能找回）" % 成功, "失败": 失败}


def 文件大小(路径: str) -> int:
    try:
        if os.path.isfile(路径):
            return os.path.getsize(路径)
        总 = 0
        for 根, _, 文件们 in os.walk(路径):
            for 名 in 文件们:
                try:
                    总 += os.path.getsize(os.path.join(根, 名))
                except OSError:
                    pass
        return 总
    except Exception:
        return 0


def 移动复制(来源们: list, 目标: str, 复制: bool, 电脑: str = "", ip: str = "") -> dict:
    目标 = 规范化(目标)
    成功, 失败 = 0, []
    for 来源 in 来源们:
        来源 = 规范化(来源)
        if not 可写(来源) or not 可写(目标):
            失败.append("%s：位置不允许" % 来源)
            continue
        try:
            源 = 真路径(来源)
            名 = os.path.basename(源)
            目的 = os.path.join(真路径(目标), 名)
            if not os.path.exists(源):
                失败.append("%s：不在了" % 来源)
                continue
            if os.path.abspath(源) == os.path.abspath(目的):
                失败.append("%s：就在这个目录里" % 来源)
                continue
            i = 1
            while os.path.exists(目的):
                基, 扩 = os.path.splitext(名)
                目的 = os.path.join(真路径(目标), "%s(%d)%s" % (基, i, 扩))
                i += 1
            大小 = 文件大小(源)
            if 复制:
                if os.path.isdir(源):
                    shutil.copytree(源, 目的)
                else:
                    shutil.copy2(源, 目的)
                记录("复制", 来源, 大小, "→ " + 目标, 电脑, ip)
            else:
                shutil.move(源, 目的)
                记录("剪切", 来源, 大小, "→ " + 目标, 电脑, ip)
            成功 += 1
        except Exception as 异常:
            失败.append("%s：%s" % (来源, 异常))
    if 失败 and not 成功:
        return {"ok": False, "错误": "；".join(失败[:3])}
    return {"ok": True, "说明": "%s %d 项" % ("复制" if 复制 else "剪切", 成功),
            "失败": 失败}


# ---------------------------------------------------------------- 上传
def 保存上传(相对目录: str, 文件名: str, 数据流, 长度: int,
             电脑: str = "", ip: str = "") -> dict:
    目录 = 规范化(相对目录)
    文件名 = 规范化(文件名).replace("/", "")
    if not 文件名:
        return {"ok": False, "错误": "文件名为空"}
    目标相对 = (目录 + "/" + 文件名) if 目录 else 文件名
    if not 可写(目标相对):
        return {"ok": False, "错误": "这个位置不允许上传"}
    上限 = int(float(配置.get("单文件上限GB") or 3) * 1024 ** 3)
    if 长度 > 上限:
        return {"ok": False,
                "错误": "超过 %.0f GB 的网页上传上限。大文件请用**桌面客户端**传"
                        "（走 8765 流式，没有这个限制），或者先压缩成 zip"
                        % float(配置.get("单文件上限GB") or 3),
                "大文件": True}
    剩余 = (磁盘信息() or {}).get("可用") or 0
    if 剩余 and 长度 > 剩余 * 0.9:
        return {"ok": False, "错误": "磁盘剩余空间不够了"}
    目的 = 真路径(目标相对)
    os.makedirs(os.path.dirname(目的), exist_ok=True)
    临时 = 目的 + ".part"
    已收 = 0
    try:
        with open(临时, "wb") as 出:
            while True:
                块 = 数据流(min(256 * 1024, 长度 - 已收)) if 长度 else 数据流(256 * 1024)
                if not 块:
                    break
                出.write(块)
                已收 += len(块)
                if 长度 and 已收 >= 长度:
                    break
        if 长度 and 已收 != 长度:
            os.remove(临时)
            return {"ok": False, "错误": "只收到 %d/%d 字节" % (已收, 长度)}
        os.replace(临时, 目的)
        记录("上传", 目标相对, 已收, "", 电脑, ip)
        return {"ok": True, "大小": 已收, "路径": 目标相对}
    except Exception as 异常:
        try:
            os.remove(临时)
        except Exception:
            pass
        return {"ok": False, "错误": str(异常)}


# ---------------------------------------------------------------- 目录打包
_包锁 = threading.Lock()
_包缓存 = {}


def 打包目录(相对: str) -> dict:
    """把一个目录打成 zip，返回临时文件路径。重复请求 5 分钟内复用。"""
    相对 = 规范化(相对)
    源 = 真路径(相对)
    if not os.path.isdir(源):
        return {"ok": False, "错误": "不是文件夹"}
    总 = 文件大小(源)
    if 总 > 2 * 1024 ** 3:
        return {"ok": False, "错误": "这个文件夹超过 2GB，浏览器下不动，"
                                    "建议分批或者直接拷"}
    键 = (相对, int(os.path.getmtime(源)) if os.path.exists(源) else 0, 总)
    with _包锁:
        旧 = _包缓存.get(键)
        if 旧 and os.path.exists(旧) and time.time() - os.path.getmtime(旧) < 300:
            return {"ok": True, "路径": 旧, "大小": os.path.getsize(旧), "总": 总}
        缓存 = os.path.join(程序目录, "_zip缓存")
        os.makedirs(缓存, exist_ok=True)
    import zipfile
    临时 = os.path.join(程序目录, "_zip缓存",
                       "%s_%d.zip" % (base64.b16encode(相对.encode()).decode()[:16],
                                      int(time.time())))
    try:
        with zipfile.ZipFile(临时, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as 包:
            根名 = os.path.basename(源.rstrip("\\/")) or "folder"
            for 目录, _, 文件们 in os.walk(源):
                for 名 in 文件们:
                    全 = os.path.join(目录, 名)
                    内 = os.path.join(根名, os.path.relpath(全, 源))
                    try:
                        包.write(全, 内)
                    except OSError:
                        continue
    except Exception as 异常:
        try:
            os.remove(临时)
        except Exception:
            pass
        return {"ok": False, "错误": str(异常)}
    with _包锁:
        _包缓存[键] = 临时
        # 清掉超过 10 个的旧包
        if len(_包缓存) > 10:
            for k in list(_包缓存)[:-10]:
                try:
                    os.remove(_包缓存.pop(k))
                except Exception:
                    pass
    return {"ok": True, "路径": 临时, "大小": os.path.getsize(临时), "总": 总}


# ---------------------------------------------------------------- 代理只读页面
def 代理控制台(路径: str, 超时: float = 8.0,
               方法: str = "GET", 体: dict | None = None):
    端口 = int(配置.get("控制台端口") or 8765)
    令牌 = 配置.get("控制台令牌") or ""
    if not 令牌:
        return {"ok": False, "错误": "没配控制台令牌"}
    地址 = "http://127.0.0.1:%d%s" % (端口, 路径)
    头 = {"X-Token": urllib.parse.quote(令牌, safe="")}
    数据 = None
    if 体 is not None:
        数据 = json.dumps(体, ensure_ascii=False).encode("utf-8")
        头["Content-Type"] = "application/json; charset=utf-8"
    请求 = urllib.request.Request(地址, data=数据, headers=头, method=方法)
    try:
        with urllib.request.urlopen(请求, timeout=超时) as 响应:
            return json.loads(响应.read().decode("utf-8"))
    except Exception as 异常:
        return {"ok": False, "错误": "控制台连不上：%s" % 异常}



# ---------------------------------------------------------------- 页面
_页面模板 = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0A1020">
<title>__服务名__</title>
<style>
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;padding:0;height:100%;color:#E8ECF6;
  font:15px/1.5 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;
  background:radial-gradient(120% 60% at 85% 0%,#1B2A5A 0%,#0F1730 42%,#0A1020 100%);
  background-attachment:fixed}
a{color:#7C9CFF;text-decoration:none}
.hidden{display:none!important}

/* 顶栏 */
header{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:14px;
  padding:12px 16px;backdrop-filter:blur(14px);
  background:rgba(10,16,32,.72);border-bottom:1px solid rgba(255,255,255,.06)}
.brand{font-size:16px;font-weight:700;letter-spacing:.5px;white-space:nowrap}
.brand span{color:#8FA2C8;font-weight:400;margin-left:6px;font-size:13px}
nav{display:flex;gap:4px;overflow-x:auto;flex:1;scrollbar-width:none}
nav::-webkit-scrollbar{display:none}
nav button{border:0;background:transparent;color:#9AA8C6;padding:8px 12px;
  border-radius:9px;font-size:14px;cursor:pointer;white-space:nowrap}
nav button.on{background:linear-gradient(145deg,#4F6BFF,#7C4DFF);color:#fff;
  box-shadow:0 4px 14px rgba(79,107,255,.35)}
.who{font-size:12px;color:#8FA2C8;white-space:nowrap;max-width:190px;overflow:hidden;
  text-overflow:ellipsis}

main{padding:16px;max-width:1180px;margin:0 auto}
.card{background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.07);
  border-radius:16px;padding:16px;margin-bottom:14px;
  box-shadow:0 8px 30px rgba(0,0,0,.25)}
.card h3{margin:0 0 12px;font-size:14px;font-weight:600;color:#C8D2EA}

/* 网盘 */
.crumb{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:12px;
  font-size:13px;color:#9AA8C6}
.crumb a{color:#9AA8C6;cursor:pointer}
.crumb a:hover{color:#fff}
.crumb b{color:#E8ECF6;font-weight:500}
.tools{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.btn{border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.05);
  color:#DCE4F5;padding:8px 14px;border-radius:10px;font-size:13px;cursor:pointer;
  transition:.15s;white-space:nowrap}
.btn:hover{background:rgba(255,255,255,.1)}
.btn.pri{background:linear-gradient(145deg,#4F6BFF,#7C4DFF);border-color:transparent;
  color:#fff}
.btn.warn{color:#FF8A8A;border-color:rgba(255,107,107,.3)}
.btn:disabled{opacity:.4;cursor:not-allowed}

table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-weight:500;font-size:12px;color:#7E8CAB;
  padding:8px 10px;border-bottom:1px solid rgba(255,255,255,.07)}
td{padding:9px 10px;border-bottom:1px solid rgba(255,255,255,.04)}
tr.file{cursor:default;user-select:none}
tr.file:hover{background:rgba(255,255,255,.045)}
tr.file.sel{background:rgba(79,107,255,.18)}
tr.file .nm{display:flex;align-items:center;gap:9px}
.ico{width:22px;text-align:center;font-size:15px;flex:none}
.sz,.tm{color:#8FA2C8;font-size:12.5px;white-space:nowrap}
.mono{font-family:ui-monospace,Consolas,monospace}

/* 右键菜单 */
.menu{position:fixed;z-index:60;min-width:170px;padding:6px;
  background:rgba(20,28,48,.97);border:1px solid rgba(255,255,255,.12);
  border-radius:12px;box-shadow:0 12px 40px rgba(0,0,0,.55);
  backdrop-filter:blur(12px)}
.menu div{padding:9px 12px;border-radius:8px;font-size:13.5px;cursor:pointer;
  display:flex;justify-content:space-between;gap:20px}
.menu div:hover{background:rgba(79,107,255,.28)}
.menu div.dim{color:#66738F;pointer-events:none}
.menu div.sep{height:1px;padding:0;margin:5px 8px;background:rgba(255,255,255,.08);
  pointer-events:none}
.menu small{color:#66738F;font-size:11px}

/* 遮罩 / 弹窗 */
.mask{position:fixed;inset:0;z-index:80;display:flex;align-items:center;
  justify-content:center;background:rgba(5,9,18,.78);backdrop-filter:blur(6px)}
.dialog{width:min(420px,92vw);background:#131C30;border:1px solid rgba(255,255,255,.1);
  border-radius:18px;padding:24px}
.dialog h2{margin:0 0 6px;font-size:17px}
.dialog p{margin:0 0 16px;color:#8FA2C8;font-size:13px}
input[type=text],input[type=password]{width:100%;padding:11px 13px;border-radius:10px;
  border:1px solid rgba(255,255,255,.14);background:rgba(255,255,255,.05);
  color:#fff;font-size:15px;outline:none}
input:focus{border-color:#4F6BFF}
.dialog .row{display:flex;gap:8px;margin-top:16px;justify-content:flex-end}

/* 提示 */
#toast{position:fixed;left:50%;bottom:28px;transform:translateX(-50%);z-index:90;
  display:flex;flex-direction:column;gap:8px;align-items:center;pointer-events:none}
#toast div{padding:10px 18px;border-radius:11px;font-size:13.5px;
  background:rgba(26,36,60,.96);border:1px solid rgba(255,255,255,.12);
  box-shadow:0 10px 30px rgba(0,0,0,.4);animation:up .25s}
@keyframes up{from{opacity:0;transform:translateY(10px)}}

/* 状态卡 */
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px}
.kpi{background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.07);
  border-radius:14px;padding:14px}
.kpi .k{font-size:12px;color:#8FA2C8;margin-bottom:6px}
.kpi .v{font-size:22px;font-weight:600}
.kpi .s{font-size:11.5px;color:#66738F;margin-top:4px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;
  background:#3DDC97;box-shadow:0 0 9px #3DDC97;margin-right:6px}
.dot.off{background:#FF6B6B;box-shadow:0 0 9px #FF6B6B}
.bar{height:6px;border-radius:3px;background:rgba(255,255,255,.09);overflow:hidden;
  margin-top:8px}
.bar i{display:block;height:100%;border-radius:3px;
  background:linear-gradient(90deg,#4F6BFF,#3DDC97)}

/* 上传进度 */
#prog{position:fixed;right:18px;bottom:18px;z-index:70;width:240px;display:none}
#prog .box{background:rgba(19,28,48,.97);border:1px solid rgba(255,255,255,.12);
  border-radius:13px;padding:13px;font-size:12.5px;color:#C8D2EA}
#drop{position:fixed;inset:0;z-index:75;display:none;align-items:center;
  justify-content:center;background:rgba(79,107,255,.14);
  border:3px dashed #4F6BFF;font-size:20px;color:#C8D2EA}
#drop.on{display:flex}

@media(max-width:640px){
  .who{display:none}
  main{padding:12px}
  .card{padding:13px;border-radius:14px}
  th:nth-child(2),td:nth-child(2),th:nth-child(3),td:nth-child(3){display:none}
  .brand span{display:none}
}
</style>
</head>
<body>

<div id="login" class="mask hidden">
  <div class="dialog">
    <h2>进入仓库</h2>
    <p>输入口令。舍友问我就行。</p>
    <input id="pwd" type="password" placeholder="口令" autocomplete="current-password">
    <div class="row">
      <button class="btn" onclick="document.getElementById('login').classList.add('hidden')">取消</button>
      <button class="btn pri" id="loginBtn">进去</button>
    </div>
  </div>
</div>

<header>
  <div class="brand"><span id="svcName">文件仓库</span></div>
  <nav id="nav">
    <button data-tab="disk" class="on">网盘</button>
    <button data-tab="state">服务器</button>
    <button data-tab="lan">局域网</button>
    <button data-tab="home">智能家居</button>
    <button data-tab="campus">校园网</button>
    <button data-tab="device">设备</button>
    <button data-tab="logs">记录</button>
  </nav>
  <div class="who" id="who"></div>
</header>

<main>
  <!-- 网盘 -->
  <section id="tab-disk">
    <div class="card">
      <div class="crumb" id="crumb"></div>
      <div class="tools">
        <button class="btn" id="upBtn">⬆ 上传文件</button>
        <button class="btn" id="upDirBtn">📂 上传文件夹</button>
        <button class="btn" id="upZipBtn" title="本地把文件夹压成 zip，传上来自动解压，结构和空目录都完整">
          📦 上传压缩包</button>
        <button class="btn" id="mkdirBtn">📁 新建文件夹</button>
        <button class="btn" id="refreshBtn">↻ 刷新</button>
        <span id="pasteBtnWrap" class="hidden"><button class="btn pri" id="pasteBtn">粘贴到此处</button></span>
        <button class="btn warn hidden" id="cancelPaste">取消</button>
        <input type="file" id="fileInput" multiple class="hidden">
        <input type="file" id="dirInput" webkitdirectory directory multiple class="hidden">
        <input type="file" id="zipInput" accept=".zip,application/zip" class="hidden">
      </div>
      <div style="overflow-x:auto">
        <table>
          <thead><tr><th style="width:52%">名称</th><th style="width:16%">大小</th><th style="width:32%">修改时间</th></tr></thead>
          <tbody id="list"></tbody>
        </table>
      </div>
      <div style="margin-top:12px;font-size:12px;color:#7E8CAB" id="diskInfo"></div>
    </div>
  </section>

  <!-- 服务器（只读） -->
  <section id="tab-state" class="hidden">
    <div class="card"><h3>服务器状态</h3><div class="grid" id="stateGrid"></div></div>
    <div class="card"><h3>网站 / 服务</h3><div id="stateSvc" style="font-size:13.5px;line-height:2"></div></div>
  </section>

  <!-- 局域网（只读） -->
  <section id="tab-lan" class="hidden">
    <div class="card"><h3>局域网设备 <span id="lanSum" style="color:#8FA2C8;font-weight:400"></span></h3>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>名称</th><th>IP</th><th>类型</th><th>延迟</th></tr></thead>
        <tbody id="lanList"></tbody></table></div>
    </div>
  </section>

  <!-- 智能家居 -->
  <section id="tab-home" class="hidden">
    <div class="card">
      <h3>米家设备 <span id="homeSum" style="color:#8FA2C8;font-weight:400"></span>
        <span style="float:right;font-weight:400">
          <button class="btn pri" id="homeCloud" style="padding:5px 14px;font-size:12.5px">云</button>
          <button class="btn" id="homeLocal" style="padding:5px 14px;font-size:12.5px">本地</button>
        </span>
      </h3>
      <div id="homeTip" style="font-size:12.5px;color:#7E8CAB;margin:4px 0 14px"></div>
      <div id="homeList" class="grid"></div>
    </div>
  </section>

  <!-- 校园网（管理） -->
  <section id="tab-campus" class="hidden">
    <div class="card">
      <h3>校园网自动登录</h3>
      <div id="campusStat" style="font-size:13.5px;line-height:1.9"></div>
      <div class="tools" style="margin-top:14px">
        <button class="btn pri" id="campusRun">立即登录</button>
        <button class="btn" id="campusInstall">安装计划任务</button>
        <button class="btn" id="campusRefresh">刷新状态</button>
      </div>
      <div style="margin-top:12px;font-size:12px;color:#7E8CAB">
        计划任务：每 5 分钟检查一次 + 开机跑一次。有网就直接退出，不折腾。
      </div>
    </div>

    <div class="card">
      <h3>账号
        <button class="btn" id="campusAdd" style="float:right;padding:5px 12px;font-size:12.5px">+ 添加账号</button>
      </h3>
      <div style="overflow-x:auto"><table>
        <thead><tr><th style="width:26%">名称</th><th style="width:30%">账号</th><th style="width:20%">密码</th><th style="width:24%">操作</th></tr></thead>
        <tbody id="campusList"></tbody></table></div>
      <div style="margin-top:10px;font-size:12px;color:#7E8CAB" id="campusTip">
        勾选「使用」= 下次登录用这个账号。密码只显示星号。
      </div>
    </div>

    <div class="card">
      <h3>最近日志</h3>
      <pre id="campusLog" style="margin:0;font-size:12px;color:#B8C4DC;white-space:pre-wrap;word-break:break-all">（还没跑过）</pre>
    </div>
  </section>

  <!-- 插着的盘：备份到仓库 -->
  <section id="tab-device" class="hidden">
    <div class="card">
      <h3>插着的盘 <button class="btn" id="devRefresh" style="float:right;padding:5px 10px;font-size:12px">刷新</button></h3>
      <div id="devList" style="font-size:13.5px;line-height:1.9"><span style="color:#7E8CAB">读一下…</span></div>
      <div style="margin-top:10px;font-size:12px;color:#7E8CAB">
        只列服务器的盘。卡要插在服务器上才看得到；插在别的电脑上，用那台电脑的网页传。
      </div>
    </div>

    <div class="card">
      <h3>备份到仓库</h3>
      <div class="tools">
        <select id="devType" style="padding:10px 12px;border-radius:10px;background:rgba(255,255,255,.05);
          color:#E8ECF6;border:1px solid rgba(255,255,255,.12);font-size:14px">
          <option value="全部">全部媒体</option>
          <option value="视频">只要视频</option>
          <option value="照片">只要照片</option>
        </select>
        <input id="devTarget" type="text" placeholder="目标目录，如 共用/视频仓库/2026-12-04_设备名" style="flex:1;min-width:230px">
      </div>
      <div class="tools" style="margin-top:10px">
        <button class="btn" id="devScan">扫描一下</button>
        <button class="btn pri" id="devGo">开始备份</button>
        <button class="btn warn" id="devCancel">取消</button>
        <label style="font-size:13px;color:#B8C4DC;display:flex;align-items:center;gap:6px;margin-left:4px">
          <input type="checkbox" id="devClear"> 校验通过后清空设备
        </label>
      </div>
      <div id="devInfo" style="margin-top:12px;font-size:13px;color:#B8C4DC;line-height:1.9"></div>
      <div id="devProg" class="hidden" style="margin-top:12px">
        <div class="bar"><i id="devBar" style="width:0%"></i></div>
        <div id="devProgText" style="margin-top:8px;font-size:12.5px;color:#8FA2C8"></div>
      </div>
    </div>
  </section>

  <!-- 操作记录 -->
  <section id="tab-logs" class="hidden">
    <div class="card"><h3>谁动了什么 <button class="btn" id="logRefresh" style="float:right;padding:5px 10px;font-size:12px">刷新</button></h3>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>时间</th><th>电脑</th><th>操作</th><th>文件</th><th>大小</th></tr></thead>
        <tbody id="logList"></tbody></table></div>
    </div>
  </section>
</main>

<div id="menu" class="menu hidden"></div>
<div id="toast"></div>
<div id="drop">松手就上传</div>
<div id="prog"><div class="box"><div id="progText">上传中…</div>
  <div class="bar" style="margin-top:9px"><i id="progBar" style="width:0%"></i></div></div></div>

<script>
var 当前路径 = "";
var 上传上限GB = 3;          // /api/me 会更新它
function 超限(字节){ return 字节 > 上传上限GB * 1024 * 1024 * 1024 }
var 剪贴板 = {模式:null, 项们:[]};
var 选中 = new Set();

function $(s){return document.querySelector(s)}
function el(t,c,h){var e=document.createElement(t);if(c)e.className=c;if(h!=null)e.innerHTML=h;return e}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){
  return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}

function toast(文字,类型){
  var d=el("div",null,esc(文字));
  if(类型==="err")d.style.color="#FF8A8A";
  if(类型==="ok")d.style.color="#8CF0C4";
  $("#toast").appendChild(d);
  setTimeout(function(){d.remove()},2600);
}

function api(路径,选项){
  选项=选项||{};
  return fetch(路径,选项).then(function(r){
    if(r.status===401){ $("#login").classList.remove("hidden"); throw new Error("要登录") }
    return r.json();
  });
}

// ---------- 登录 ----------
function 检查登录(){
  return api("/api/me").then(function(d){
    $("#who").textContent = (d.电脑||"") + (d.ip?(" · "+d.ip):"");
    if(d.上限GB) 上传上限GB = d.上限GB;
    if(d.要口令 && !d.登录){ $("#login").classList.remove("hidden"); return false }
    return true;
  }).catch(function(){ return false });
}
$("#loginBtn").onclick=function(){
  var 口令=$("#pwd").value;
  fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({口令:口令})}).then(function(r){return r.json()}).then(function(d){
    if(d.ok){
      document.cookie="wj="+d.令牌+"; path=/; max-age=604800";
      $("#login").classList.add("hidden");
      toast("进去了","ok");
      启动();
    } else {
      toast(d.错误||"口令不对","err");
    }
  });
};
$("#pwd").addEventListener("keydown",function(e){if(e.key==="Enter")$("#loginBtn").click()});

// ---------- 标签 ----------
$("#nav").onclick=function(e){
  var b=e.target.closest("button"); if(!b)return;
  [].forEach.call(this.querySelectorAll("button"),function(x){x.classList.toggle("on",x===b)});
  ["disk","state","lan","home","campus","device","logs"].forEach(function(t){
    $("#tab-"+t).classList.toggle("hidden",t!==b.dataset.tab);
  });
  if(b.dataset.tab==="state")加载状态();
  if(b.dataset.tab==="lan")加载局域网();
  if(b.dataset.tab==="home")加载家居();
  if(b.dataset.tab==="campus")加载校园网();
  if(b.dataset.tab==="device")加载设备();
  if(b.dataset.tab==="logs")加载记录();
};

// ---------- 插着的盘（NAS 式备份） ----------
var 选中的盘 = null;
var 设备轮询 = null;

function 设备日期(){
  var d = new Date();
  return d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
}

function 默认目标(盘){
  var 类 = $("#devType").value==="照片" ? "照片仓库" : "视频仓库";
  var 名 = String(盘.卷标||"设备").replace(/[\\/:*?"<>|]/g,"_") || "设备";
  return "共用/"+类+"/"+设备日期()+"_"+名;
}

function 加载设备(){
  api("/api/device/list").then(function(d){
    var box = $("#devList");
    if(!d.ok){ box.innerHTML = '<span style="color:#FF8A8A">'+esc(d.错误||"读不到设备")+'</span>'; return }
    var 盘们 = (d.设备||[]).filter(function(x){
      return x.类型码===2 || x.类型码===3 || x.类型码===5; });
    if(!盘们.length){ box.innerHTML = '<span style="color:#7E8CAB">现在没有可用的盘</span>'; return }
    box.innerHTML = "";
    盘们.forEach(function(盘){
      var 行 = el("div", null,
        '<label style="display:flex;gap:10px;align-items:center;padding:9px 12px;border-radius:11px;'+
        'background:rgba(255,255,255,.04);margin-bottom:7px;cursor:pointer">'+
        '<input type="radio" name="devpick">'+
        '<b style="min-width:34px">'+esc(盘.盘符)+'</b>'+
        '<span style="color:#B8C4DC">'+esc(盘.卷标||"（无卷标）")+' · '+esc(盘.文件系统||"")+' · '+esc(盘.类型)+'</span>'+
        '<span style="margin-left:auto;color:#8FA2C8;font-size:12.5px">可用 '+人类(盘.可用)+' / '+人类(盘.总)+'</span>'+
        '</label>');
      行.querySelector("input").onchange = function(){
        选中的盘 = 盘;
        if(!$("#devTarget").value.trim()) $("#devTarget").value = 默认目标(盘);
        $("#devInfo").innerHTML = "选的是 <b>"+esc(盘.盘符)+"</b>，点「扫描一下」看看里面有什么。";
      };
      box.appendChild(行);
    });
  }).catch(function(){ $("#devList").innerHTML = '<span style="color:#FF8A8A">连不上控制台</span>' });
}

$("#devRefresh").onclick = 加载设备;

$("#devScan").onclick = function(){
  if(!选中的盘){ toast("先选一个盘","err"); return }
  $("#devInfo").textContent = "扫描中…（大容量盘要等一会儿）";
  api("/api/device/scan?drive="+encodeURIComponent(选中的盘.盘符)+
      "&type="+encodeURIComponent($("#devType").value)).then(function(d){
    if(!d.ok){ $("#devInfo").innerHTML = '<span style="color:#FF8A8A">'+esc(d.错误||"扫描失败")+'</span>'; return }
    var 总 = d.汇总||{};
    $("#devInfo").innerHTML =
      '<b>'+esc(d.盘符)+'</b> 里找到 <b>'+d.总数+'</b> 个文件，共 <b>'+人类(d.总字节)+'</b><br>'+
      Object.keys(总).map(function(k){ return esc(k)+' '+总[k].数+' 个 / '+人类(总[k].字节); }).join('　')+
      (d.样本 && d.样本.length ?
        '<div style="margin-top:7px;color:#7E8CAB;font-size:12px">最大的几个：<br>'+
        d.样本.slice(0,5).map(function(x){ return esc(x.相对)+'（'+人类(x.大小)+'）'; }).join('<br>')+'</div>' : '');
    if(!$("#devTarget").value.trim()) $("#devTarget").value = 默认目标(选中的盘);
  });
};

$("#devGo").onclick = function(){
  if(!选中的盘){ toast("先选一个盘","err"); return }
  var 目标 = ($("#devTarget").value||"").trim().replace(/^\/+|\/+$/g,"");
  if(!目标){ toast("填个目标目录","err"); return }
  if($("#devClear").checked &&
     !confirm("备份完会把 "+选中的盘.盘符+" 里的文件删掉（逐个校验大小后才删）。确定？")) return;
  api("/api/device/backup", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({drive: 选中的盘.盘符, 目标: 目标,
                          清空: $("#devClear").checked, 只要: $("#devType").value})})
  .then(function(d){
    if(!d.ok){ toast(d.错误||"没开始成","err"); return }
    $("#devProg").classList.remove("hidden");
    toast("开始了","ok");
    轮询设备();
  });
};

$("#devCancel").onclick = function(){
  api("/api/device/cancel", {method:"POST", headers:{"Content-Type":"application/json"},
    body:"{}"}).then(function(d){ toast(d.说明||"已请求取消","ok"); });
};

function 轮询设备(){
  clearTimeout(设备轮询);
  api("/api/device/status").then(function(d){
    var t = d.数据 || {};
    var 跑 = ["准备中","扫描中","复制中","清理中"].indexOf(t.状态) >= 0;
    if(t.状态 !== "空闲"){
      $("#devProg").classList.remove("hidden");
      var 百 = t.总字节 ? Math.min(100, t.已字节/t.总字节*100) : 0;
      $("#devBar").style.width = 百.toFixed(1)+"%";
      var 行 = esc(t.状态)+"　"+t.已数+"/"+t.总数+" 个　"+人类(t.已字节)+" / "+人类(t.总字节);
      if(t.速度) 行 += "　"+t.速度+" MB/s";
      if(t.剩余秒 != null && t.剩余秒 > 0) 行 += "　约剩 "+Math.ceil(t.剩余秒/60)+" 分钟";
      if(t.当前) 行 += "<br>"+esc(t.当前);
      if(t.错误) 行 += '<br><span style="color:#FF8A8A">'+esc(t.错误)+'</span>';
      $("#devProgText").innerHTML = 行;
    }
    if(跑){ 设备轮询 = setTimeout(轮询设备, 1000); }
    else if(t.状态 === "完成"){
      toast("备份完成","ok");
      if(当前路径) 加载目录(当前路径);
    }
  }).catch(function(){ 设备轮询 = setTimeout(轮询设备, 2500); });
}


// ---------- 网盘 ----------
function 人类(n){
  n=+n||0; var u=["B","KB","MB","GB","TB"],i=0;
  while(n>=1024&&i<u.length-1){n/=1024;i++}
  return (i===0? Math.round(n) : n.toFixed(1))+" "+u[i];
}
function 图标(项){
  if(项.目录) return "📁";
  var n=项.名称.toLowerCase();
  if(/\.(png|jpe?g|gif|webp|bmp|svg)$/.test(n))return "🖼️";
  if(/\.(mp4|mkv|avi|mov|webm)$/.test(n))return "🎬";
  if(/\.(mp3|flac|wav|m4a|aac)$/.test(n))return "🎵";
  if(/\.(zip|rar|7z|tar|gz)$/.test(n))return "🗜️";
  if(/\.(pdf)$/.test(n))return "📕";
  if(/\.(docx?|xlsx?|pptx?)$/.test(n))return "📄";
  if(/\.(exe|msi|bat|cmd|ps1)$/.test(n))return "⚙️";
  if(/\.(py|js|ts|java|c|cpp|md|txt|json|html|css)$/.test(n))return "📝";
  return "📄";
}

function 加载目录(路径){
  当前路径=路径||""; 选中.clear();
  api("/api/list?path="+encodeURIComponent(当前路径)).then(function(d){
    if(!d.ok){toast(d.错误||"读不了这个目录","err");return}
    画面包屑(d.相对);
    var tb=$("#list"); tb.innerHTML="";
    if(!d.项们.length){
      tb.appendChild(el("tr",null,'<td colspan="3" style="color:#66738F;padding:22px;text-align:center">这个是空的</td>'));
    }
    d.项们.forEach(function(项){
      var tr=el("tr","file");
      var 全=(d.相对? d.相对+"/"+项.名称 : 项.名称);
      tr.innerHTML='<td><div class="nm"><span class="ico">'+图标(项)+'</span>'+
        '<span>'+esc(项.名称)+'</span></div></td>'+
        '<td class="sz">'+(项.目录?"—":人类(项.大小))+'</td>'+
        '<td class="tm">'+new Date(项.修改*1000).toLocaleString("zh-CN",{month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"})+'</td>';
      tr.onclick=function(e){
        if(e.detail===2){ 项.目录?加载目录(全):下载(全); return }
        if(e.ctrlKey||e.metaKey){ tr.classList.toggle("sel"); 选中.has(全)?选中.delete(全):选中.add(全); }
        else{ [].forEach.call(tb.children,function(x){x.classList.remove("sel")}); 选中.clear(); tr.classList.add("sel"); 选中.add(全); }
      };
      tr.oncontextmenu=function(e){ e.preventDefault(); 右键菜单(e,全,项) };
      tb.appendChild(tr);
    });
    var 盘=d.磁盘||{};
    $("#diskInfo").textContent = d.总大小? ("这个目录 "+人类(d.总大小)+" · 磁盘剩余 "+人类(盘.可用||0)+" / 共 "+人类(盘.总||0)) : ("磁盘剩余 "+人类(盘.可用||0));
    $("#upBtn").disabled=!d.可写这里;
    $("#mkdirBtn").disabled=!d.可写这里;
    更新粘贴按钮();
  }).catch(function(e){ if(e.message!=="要登录") toast("连不上服务","err") });
}

function 画面包屑(路径){
  var 盒=$("#crumb"); 盒.innerHTML="";
  var 根=el("a",null,"🏠 仓库"); 根.onclick=function(){加载目录("")}; 盒.appendChild(根);
  if(!路径)return;
  var 累="";
  路径.split("/").forEach(function(段){
    累=累? 累+"/"+段 : 段;
    盒.appendChild(el("span",null," / "));
    var a=el("a",null,esc(段)); var 目标=累;
    a.onclick=function(){加载目录(目标)};
    盒.appendChild(a);
  });
}

function 下载(全路径){
  var a=document.createElement("a");
  a.href="/dl/"+encodeURI(全路径)+"?exp=0&sig=";   // 会失败，走 ticket 更稳
  // 用 ticket 拿签名链接
  api("/api/ticket?path="+encodeURIComponent(全路径)).then(function(d){
    if(!d.ok){toast(d.错误||"生成链接失败","err");return}
    var a=document.createElement("a"); a.href=d.链接; a.download=""; document.body.appendChild(a); a.click(); a.remove();
    toast("开始下载（已记录）","ok");
  });
}

function 右键菜单(e,全路径,项){
  var m=$("#menu"); m.innerHTML="";
  function 项加(文字,提示,回调,暗){
    var d=el("div",暗?"dim":null, 文字+(提示?"<small>"+提示+"</small>":""));
    if(!暗) d.onclick=function(){ m.classList.add("hidden"); 回调() };
    m.appendChild(d);
  }
  function 分隔(){ m.appendChild(el("div","sep")) }

  if(!项.目录) 项加("下载", "↓", function(){ 下载(全路径) });
  项加("复制路牌", "🔗", function(){ 复制路牌(全路径) });
  分隔();
  项加("剪切", "Ctrl+X", function(){ 剪贴板={模式:"move",项们:[全路径]}; toast("已剪切，去目标目录点粘贴"); 更新粘贴按钮() });
  项加("复制", "Ctrl+C", function(){ 剪贴板={模式:"copy",项们:[全路径]}; toast("已复制，去目标目录点粘贴"); 更新粘贴按钮() });
  if(选中.size>1) 项加("批量剪切这 "+选中.size+" 项", "", function(){ 剪贴板={模式:"move",项们:[...选中]}; 更新粘贴按钮() });
  分隔();
  项加("改名", "✎", function(){ 改名(全路径, 项.名称) }, !项.可写);
  项加("删除", "⌫", function(){ 删除([全路径], 项.名称) }, !项.可写);

  m.classList.remove("hidden");
  var x=Math.min(e.clientX, innerWidth-200), y=Math.min(e.clientY, innerHeight-260);
  m.style.left=x+"px"; m.style.top=y+"px";
}

function 更新粘贴按钮(){
  var 有=剪贴板.项们.length>0;
  $("#pasteBtnWrap").classList.toggle("hidden",!有);
  $("#cancelPaste").classList.toggle("hidden",!有);
  $("#pasteBtn").textContent="粘贴到这里（"+剪贴板.项们.length+" 项）";
}

$("#pasteBtn").onclick=function(){
  var 接口=剪贴板.模式==="copy"?"/api/copy":"/api/move";
  api(接口,{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({from:剪贴板.项们,to:当前路径})}).then(function(d){
    if(d.ok){ toast(d.说明,"ok"); 剪贴板={模式:null,项们:[]}; 更新粘贴按钮(); 加载目录(当前路径) }
    else toast(d.错误||"失败","err");
  });
};
$("#cancelPaste").onclick=function(){ 剪贴板={模式:null,项们:[]}; 更新粘贴按钮() };

function 复制路牌(全路径){
  api("/api/ticket?path="+encodeURIComponent(全路径)).then(function(d){
    if(!d.ok){toast(d.错误||"生成失败","err");return}
    var 过期=new Date(d.过期*1000).toLocaleString("zh-CN");
    var 文本="【文件仓库 · 文件路牌】\n"
      +"文件："+d.路径+"\n"
      +"大小："+人类(d.大小)+"\n"
      +"下载："+d.链接+"\n"
      +"有效期：至 "+过期;
    复制文本(文本);
    toast("路牌已复制，粘给 agent 就能用","ok");
  });
}

function 复制文本(文本){
  if(navigator.clipboard && location.protocol==="https:"){
    navigator.clipboard.writeText(文本); return;
  }
  var ta=document.createElement("textarea");
  ta.value=文本; ta.style.position="fixed"; ta.style.left="-9999px";
  document.body.appendChild(ta); ta.select();
  try{ document.execCommand("copy"); }catch(e){}
  ta.remove();
}

function 改名(全路径,旧名){
  var 新名=prompt("新名字：",旧名);
  if(!新名||新名===旧名)return;
  api("/api/rename",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({path:全路径,name:新名})}).then(function(d){
    if(d.ok){toast("改好了","ok");加载目录(当前路径)} else toast(d.错误||"失败","err");
  });
}

function 删除(路径们,名字){
  if(!confirm("删除「"+名字+"」？\n会进回收站，能找回。")) return;
  api("/api/delete",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({paths:路径们})}).then(function(d){
    if(d.ok){toast(d.说明,"ok");加载目录(当前路径)} else toast(d.错误||"失败","err");
  });
}

// 上传（文件 / 文件夹）
$("#upBtn").onclick=function(){ $("#fileInput").click() };
$("#fileInput").onchange=function(){ 上传文件(this.files,false); this.value="" };
$("#upDirBtn").onclick=function(){ $("#dirInput").click() };
$("#dirInput").onchange=function(){ 上传文件(this.files,true); this.value="" };
$("#upZipBtn").onclick=function(){ $("#zipInput").click() };
$("#zipInput").onchange=function(){
  if(this.files.length) 上传压缩包(this.files[0]);
  this.value="";
};

function 上传压缩包(f){
  if(!/\.zip$/i.test(f.name)){ toast("只支持 .zip","err"); return }
  if(超限(f.size)){
    toast(f.name+" 有 "+人类(f.size)+"，超过网页版 "+上传上限GB+"GB 上限。"
          +"这么大的包请用桌面客户端传","err");
    return;
  }
  if(!confirm("解压「"+f.name+"」到这个目录？\n\n会把压缩包里的内容原样展开成一个文件夹（含空目录），\nzip 文件本身不会保留。")) return;
  $("#prog").style.display="block";
  $("#progText").textContent="上传并解压 "+f.name+"…";
  $("#progBar").style.width="0%";
  var fd=new FormData(); fd.append("file",f,f.name);
  var xhr=new XMLHttpRequest();
  xhr.open("POST","/api/upload?unzip=1&path="+encodeURIComponent(当前路径));
  xhr.upload.onprogress=function(e){
    if(e.lengthComputable){
      var p=Math.round(e.loaded/e.total*100);
      $("#progBar").style.width=p+"%";
      if(p>=100) $("#progText").textContent="正在解压…";
    }
  };
  xhr.onload=function(){
    $("#prog").style.display="none";
    var d={}; try{d=JSON.parse(xhr.responseText)}catch(e){}
    if(d.ok){ toast(d.说明||"解压好了","ok"); 加载目录(当前路径) }
    else toast(d.错误||"失败","err");
  };
  xhr.onerror=function(){ $("#prog").style.display="none"; toast("网络断了","err") };
  xhr.send(fd);
}

function 上传文件(文件们, 按相对路径){
  if(!文件们||!文件们.length)return;
  var 总=文件们.length, 完成=0, 失败=0;
  $("#prog").style.display="block";
  function 下一个(){
    if(完成>=总){
      $("#prog").style.display="none"; 加载目录(当前路径);
      toast(失败? ("传完，"+失败+" 个失败") : "传完了", 失败?"err":"ok");
      return;
    }
    var f=文件们[完成];
    // 文件夹上传时，webkitRelativePath 形如 "课设资料/图/a.png"
    var 目标=当前路径;
    if(按相对路径){
      var 相对=f.webkitRelativePath||f.name;
      var 段=相对.split("/"); 段.pop();
      目标=[当前路径].concat(段).filter(Boolean).join("/");
    }
    if(超限(f.size)){
      toast(f.name+" 有 "+人类(f.size)+"，超过网页版 "+上传上限GB+"GB 上限，"
            +"请用桌面客户端传（没有这个限制）","err");
      失败++; 完成++; 下一个(); return;
    }
    $("#progText").textContent="上传中 "+f.name+"（"+(完成+1)+"/"+总+"）";
    $("#progBar").style.width="0%";
    var fd=new FormData(); fd.append("file",f,f.name);
    var xhr=new XMLHttpRequest();
    xhr.open("POST","/api/upload?path="+encodeURIComponent(目标));
    xhr.upload.onprogress=function(e){ if(e.lengthComputable) $("#progBar").style.width=(e.loaded/e.total*100)+"%" };
    xhr.onload=function(){
      var d={}; try{d=JSON.parse(xhr.responseText)}catch(e){}
      if(!d.ok){
        var 提示 = d.错误 || "失败";
        if(d.大文件) 提示 = f.name+" 是 "+人类(f.size)+"，超过网页版上限。请用桌面客户端传";
        toast(提示, "err"); 失败++;
      }
      完成++; 下一个();
    };
    xhr.onerror=function(){ toast(f.name+"：网络断了","err"); 失败++; 完成++; 下一个() };
    xhr.send(fd);
  }
  下一个();
}

// 拖拽
var 拖计数=0;
document.addEventListener("dragenter",function(e){ e.preventDefault(); if(++拖计数===1)$("#drop").classList.add("on") });
document.addEventListener("dragover",function(e){ e.preventDefault() });
document.addEventListener("dragleave",function(e){ if(--拖计数<=0){拖计数=0;$("#drop").classList.remove("on")} });
document.addEventListener("drop",function(e){
  e.preventDefault(); 拖计数=0; $("#drop").classList.remove("on");
  // 拖文件夹请用「上传文件夹」按钮：浏览器的目录拖拽各家行为不一致，别赌
  if(e.dataTransfer.files.length) 上传文件(e.dataTransfer.files,false);
});

$("#mkdirBtn").onclick=function(){
  var 名=prompt("新文件夹名字：");
  if(!名)return;
  api("/api/mkdir",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({path:当前路径,name:名})}).then(function(d){
    if(d.ok){toast("建好了","ok");加载目录(当前路径)} else toast(d.错误||"失败","err");
  });
};

// ---------- 只读页 ----------
function 时长(秒){
  if(秒==null)return "—";
  秒=Math.round(秒);
  var 天=Math.floor(秒/86400), 时=Math.floor(秒%86400/3600), 分=Math.floor(秒%3600/60);
  return 天>0 ? (天+" 天 "+时+" 小时") : (时+" 小时 "+分+" 分");
}
function 加载状态(){
  api("/api/state").then(function(d){
    if(!d.ok){ $("#stateGrid").innerHTML='<div style="color:#FF8A8A">控制台连不上</div>'; return }
    var 性=d.性能||{}, 状=d.状态||{};
    var 内存=性.内存||{}, 网=性.网卡||{};
    var 盒=$("#stateGrid"); 盒.innerHTML="";
    function 卡(名,值,副){
      盒.appendChild(el("div","kpi",'<div class="k">'+esc(名)+'</div><div class="v">'+esc(值)+'</div>'+
        (副?'<div class="s">'+esc(副)+'</div>':'')));
    }
    卡("CPU", (性.CPU==null?"—":(+性.CPU).toFixed(1)+" %"), (性.核心数||"")+" 核");
    卡("内存", 内存.比例==null?"—":(内存.比例*100).toFixed(0)+" %",
       (内存.已用?人类(内存.已用):"—")+" / "+(内存.总?人类(内存.总):"—"));
    (性.磁盘||[]).forEach(function(p){
      卡("磁盘 "+String(p.盘符||"").replace("\\",""), 
        p.比例==null?"—":(p.比例*100).toFixed(0)+" %", "剩 "+人类(p.可用));
    });
    卡("开机", 时长(性.开机时长), (性.时间||""));
    卡("网卡", "↓ "+人类(网.下)+"/s", "↑ "+人类(网.上)+"/s");
    var 网页=状.网页||{}, 站点=状.站点||{}, 防=状.防火墙||{}, 端口=状.端口||{};
    var 端口号=端口.端口||8080, 网页通=!!网页.ok;
    $("#stateSvc").innerHTML=
      '<div><span class="dot '+(网页通?"":"off")+'"></span>网站 '+端口号+'：'+
        (网页通?"在跑（HTTP "+网页.状态码+(网页.毫秒?" · "+Math.round(网页.毫秒)+" ms":"")+'）':"不通")+'</div>'+
      '<div><span class="dot '+(d.在线?"":"off")+'"></span>控制台：'+(d.在线?"在线":"离线")+'</div>'+
      '<div><span class="dot '+(站点.存在?"":"off")+'"></span>站点：'+
        (站点.存在?esc(站点.目录)+"（"+站点.文件数+" 个文件）":"找不到")+'</div>'+
      '<div><span class="dot '+(防.存在?"":"off")+'"></span>防火墙：'+
        (防.存在?esc(防.名称)+" 已放行":"没有规则")+'</div>'+
      '<div><span class="dot"></span>主机：'+esc(状.主机||"—")+
        ' · 已开机 '+时长(状.运行时长)+'</div>';
  });
}
function 加载局域网(){
  api("/api/lan").then(function(d){
    var 设备=(d.数据&&d.数据.设备)||[];
    var 在线=设备.filter(function(x){return x.在线});
    $("#lanSum").textContent="（在线 "+在线.length+" 台）";
    var tb=$("#lanList"); tb.innerHTML="";
    在线.sort(function(a,b){return a.ip.localeCompare(b.ip)}).forEach(function(x){
      tb.appendChild(el("tr",null,
        '<td><span class="dot"></span>'+esc(x.名称||"未知设备")+'</td>'+
        '<td class="mono">'+esc(x.ip)+'</td>'+
        '<td>'+(x.米家?'<span style="color:#F5C86B">米家·</span>':'')+esc(x.类型||"")+'</td>'+
        '<td class="sz">'+(x.延迟==null?"—":Math.round(x.延迟)+" ms")+'</td>'));
    });
  });
}
// ---------------- 智能家居 ----------------
var 家居源 = "云";
var 家居控制中 = {};

function 米家接口(体, cb){
  fetch("/api/xiaomi", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify(体)}).then(function(r){
      if(r.status===401){ $("#login").classList.remove("hidden"); throw new Error("要登录") }
      return r.json();
    }).then(cb).catch(function(e){ if(e.message!=="要登录") toast("连不上服务器","err") });
}

function 加载家居(){
  var 云钮 = $("#homeCloud"), 本钮 = $("#homeLocal");
  云钮.className = "btn" + (家居源==="云" ? " pri" : "");
  本钮.className = "btn" + (家居源==="本地" ? " pri" : "");
  if (家居源 === "云") {
    米家接口({动作:"devices"}, 渲染云家居);
  } else {
    米家接口({动作:"status"}, function(s){
      $("#homeTip").textContent = s.已登录
        ? "本地模式：看不到云端设备，切回「云」才有"
        : "服务器上还没登录小米账号（桌面端扫码登录一次即可）";
    });
    api("/api/home").then(function(d){
      var 设备=d.设备||[];
      $("#homeSum").textContent="（"+设备.length+" 台，在线 "+(d.在线||0)+"）";
      var 盒=$("#homeList"); 盒.innerHTML="";
      if(!设备.length){ 盒.innerHTML='<div style="color:#66738F">没识别到米家设备</div>'; return }
      设备.forEach(function(x){
        盒.appendChild(el("div","kpi",
          '<div class="k">'+esc(x.名称||"未知")+'</div>'+
          '<div class="v" style="font-size:15px">'+(x.米家?'米家·':'')+esc(x.类型||"")+'</div>'+
          '<div class="s">'+esc(x.ip)+(x.在线?" · 在线":" · 离线")+'</div>'));
      });
    });
  }
}

function 渲染云家居(d){
  var 盒=$("#homeList"); 盒.innerHTML="";
  if(!d.ok){
    $("#homeSum").textContent="";
    $("#homeTip").innerHTML='<span style="color:#FF8A8A">云不可用：'+esc(d.错误||"未知")+'</span>';
    return;
  }
  var 设备=d.设备||[];
  当前云设备 = 设备;
  var 在线=(设备.filter(function(x){return x.在线})).length;
  $("#homeSum").textContent="（"+设备.length+" 台，在线 "+在线+"）";
  $("#homeTip").textContent="云模式：显示全部设备（含局域网里认不出的），可开关";
  if(!设备.length){ 盒.innerHTML='<div style="color:#66738F">云里没有设备</div>'; return }
  设备.forEach(function(x){
    var 能力 = x.能力 || (x.did ? "开关" : "只读");
    var 能控 = 能力 === "开关" && !!x.did && !!x.在线;
    var 忙 = !!家居控制中[x.did];
    var 卡 = el("div","kpi");
    卡.innerHTML =
      '<div class="k">'+esc(x.名称||"未命名")+
        '<span style="float:right;color:'+(x.在线?"#3DDC97":"#4A5670")+'">●</span></div>'+
      '<div class="v" style="font-size:13px;color:#8FA2C8">'+esc(x.型号||"")+'</div>'+
      '<div class="s">'+esc((x.mac||"")?("MAC "+x.mac):"")+'</div>'+
      '<div class="s" style="font-family:monospace;font-size:11px">'+
        (x.did?('did '+esc(x.did)):'没 did（只能看）')+'</div>';
    if (能力 === "传感器") {
      var 值们 = x.值 || [];
      var 段 = 值们.slice(0,3).map(function(v){
        return v.标签+" "+v.值+(v.单位||"");
      }).join("　");
      卡.innerHTML += '<div style="margin-top:8px;color:#48D6E0;font-size:12.5px">'+
        (段 || (x.在线 ? "读不到值" : "离线"))+'</div>';
    } else if (能控) {
      var 排 = el("div","");
      排.style.marginTop="8px";
      排.innerHTML = '<button class="btn pri" style="padding:4px 16px;font-size:12.5px" '+
        (忙?'disabled':'')+'>开</button> <button class="btn" style="padding:4px 16px;font-size:12.5px" '+
        (忙?'disabled':'')+'>关</button>'+(忙?' <span style="color:#FFB454;font-size:12px">下发中…</span>':'');
      var 钮们 = 排.querySelectorAll("button");
      钮们[0].onclick = function(){ 控制设备(x.did, true, x.名称) };
      钮们[1].onclick = function(){ 控制设备(x.did, false, x.名称) };
      卡.appendChild(排);
    } else if (能力 === "只读") {
      卡.innerHTML += '<div style="margin-top:8px;color:#5A6785;font-size:12px">'+
        (x.在线 ? "只读（这类设备没有开关）" : "离线")+'</div>';
    } else if (!x.在线) {
      卡.innerHTML += '<div style="margin-top:8px;color:#5A6785;font-size:12px">离线（点不亮）</div>';
    }
    盒.appendChild(卡);
  });
}

function 控制设备(did, 打开, 名称){
  家居控制中[did] = true;
  渲染云家居({ok:true, 设备:当前云设备});
  米家接口({动作:"control", did:did, 打开:打开}, function(d){
    delete 家居控制中[did];
    toast(d.ok ? (名称+" 已"+(打开?"打开":"关闭")) : ("失败："+(d.错误||"未知")),
          d.ok?"ok":"err");
    if (d.ok) 加载家居(); else 加载家居();
  });
}

var 当前云设备 = [];
$("#homeCloud").onclick = function(){ 家居源="云"; 加载家居() };
$("#homeLocal").onclick = function(){ 家居源="本地"; 加载家居() };

// ---------------- 校园网 ----------------
var 校园账号们 = [];

function 校园接口(体, cb){
  fetch("/api/campus", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify(体)}).then(function(r){
      if(r.status===401){ $("#login").classList.remove("hidden"); throw new Error("要登录") }
      return r.json();
    }).then(cb).catch(function(e){ if(e.message!=="要登录") toast("连不上","err") });
}

function 加载校园网(){
  校园接口({动作:"accounts"}, function(d){
    if(!d.ok){ toast(d.错误||"读不到账号","err"); return }
    校园账号们 = d.账号们 || [];
    渲染校园账号(d.当前);
  });
  校园接口({动作:"status"}, function(d){
    渲染校园状态(d);
  });
}

function 渲染校园状态(d){
  var 盒 = $("#campusStat");
  if(!d.ok){ 盒.innerHTML='<span style="color:#FF8A8A">控制台连不上</span>'; return }
  var 装 = d.已安装;
  盒.innerHTML =
    '<div><span class="dot '+(装?"":"off")+'"></span>计划任务：'+(装?"已安装（每 5 分钟）":"没装")+'</div>'+
    '<div><span class="dot"></span>当前账号：'+esc(d.当前名称||"")+
      (d.当前账号?('　'+esc(d.当前账号)):'')+'</div>'+
    '<div><span class="dot"></span>账号数：'+(d.账号数||0)+'</div>';
  var 日志 = d.最近日志 || "";
  $("#campusLog").textContent = 日志 || "（还没跑过）";
  // 按钮文字跟着状态走，免得以为没装
  $("#campusInstall").textContent = 装 ? "重装计划任务" : "安装计划任务";
  $("#campusInstall").title = 装
    ? "已装好，平时不用点；任务丢了/路径变了才点"
    : "装两个计划任务：每 5 分钟检查 + 开机跑一次";
}

function 渲染校园账号(当前){
  var tb = $("#campusList"); tb.innerHTML="";
  if(!校园账号们.length){
    tb.innerHTML='<tr><td colspan="4" style="color:#66738F;padding:18px;text-align:center">还没账号，点右上角添加</td></tr>';
    return;
  }
  校园账号们.forEach(function(a){
    var 选中 = (a.账号 === 当前);
    var tr = el("tr","file");
    tr.innerHTML =
      '<td><label style="cursor:pointer">'+
        '<input type="radio" name="campusUse" '+(选中?"checked":"")+' style="vertical-align:-2px;margin-right:8px">'+
        esc(a.名称||"未命名")+(选中?' <span style="color:#3DDC97;font-size:11px">当前</span>':'')+
      '</label></td>'+
      '<td class="mono">'+esc(a.账号)+'</td>'+
      '<td class="sz">'+esc(a.密码||"（空）")+'</td>'+
      '<td>'+
        '<button class="btn" style="padding:4px 10px;font-size:12px;margin-right:6px">编辑</button>'+
        '<button class="btn" style="padding:4px 10px;font-size:12px;color:#FF8A8A">删除</button>'+
      '</td>';
    var 按钮 = tr.querySelectorAll("button");
    按钮[0].onclick = function(e){ e.stopPropagation(); 编辑账号(a) };
    按钮[1].onclick = function(e){ e.stopPropagation(); 删账号(a) };
    tr.querySelector("input").onchange = function(){ 切换账号(a) };
    tb.appendChild(tr);
  });
}

function 切换账号(a){
  校园接口({动作:"use", id:a.id}, function(d){
    if(d.ok){ toast(d.说明,"ok"); 加载校园网() }
    else toast(d.错误||"失败","err");
  });
}

function 编辑账号(a){
  var 是新增 = !a;
  var 名称 = prompt("名称（比如 \"张铭珅的手机号\"）：", 是新增?"":a.名称);
  if(名称===null) return;
  var 账号 = prompt("账号（学号/工号）：", 是新增?"":a.账号);
  if(!账号) return;
  var 密码 = prompt(是新增?"密码：":"密码（留空表示不改）：", "");
  if(密码===null) return;
  校园接口({动作:"save", id:是新增?"":a.id, 名称:名称||账号, 账号:账号, 密码:密码},
    function(d){
      if(d.ok){ toast(是新增?"加好了":"改好了","ok"); 加载校园网() }
      else toast(d.错误||"失败","err");
    });
}

function 删账号(a){
  if(!confirm("删掉「"+(a.名称||a.账号)+"」？")) return;
  校园接口({动作:"delete", id:a.id}, function(d){
    if(d.ok){ toast("删了","ok"); 加载校园网() }
    else toast(d.错误||"失败","err");
  });
}

$("#campusAdd").onclick = function(){ 编辑账号(null) };
$("#campusRefresh").onclick = 加载校园网;
$("#campusRun").onclick = function(){
  toast("正在登录，可能要十几秒…","提醒");
  this.disabled = true;
  校园接口({动作:"run"}, function(d){
    $("#campusRun").disabled = false;
    toast(d.说明 || (d.ok?"跑完了":"失败"), d.ok?"ok":"err");
    加载校园网();
  });
};
$("#campusInstall").onclick = function(){
  if(!confirm("装计划任务？\n\n每 5 分钟检查一次 + 开机跑一次。\n已存在会覆盖。")) return;
  this.disabled = true;
  校园接口({动作:"install"}, function(d){
    $("#campusInstall").disabled = false;
    toast(d.ok?"装好了":(d.错误||"失败"), d.ok?"ok":"err");
    加载校园网();
  });
};

function 加载记录(){
  api("/api/logs?n=200").then(function(d){
    var tb=$("#logList"); tb.innerHTML="";
    (d.记录||[]).forEach(function(r){
      tb.appendChild(el("tr",null,
        '<td class="sz">'+esc(r.时间)+'</td>'+
        '<td>'+esc(r.电脑||"")+'</td>'+
        '<td>'+esc(r.操作)+'</td>'+
        '<td class="mono" style="font-size:12.5px">'+esc(r.路径||"")+'</td>'+
        '<td class="sz">'+(r.大小?人类(r.大小):"")+'</td>'));
    });
    if(!(d.记录||[]).length) tb.innerHTML='<tr><td colspan="5" style="color:#66738F;padding:18px;text-align:center">还没有记录</td></tr>';
  });
}
$("#logRefresh").onclick=加载记录;
$("#refreshBtn").onclick=function(){加载目录(当前路径)};

document.addEventListener("click",function(e){
  if(!e.target.closest("#menu")) $("#menu").classList.add("hidden");
});
document.addEventListener("scroll",function(){$("#menu").classList.add("hidden")},true);

// 启动
function 启动(){
  检查登录().then(function(行){
    if(!行)return;
    // 支持 ?path=共用/课设资料 直接进某个目录（也方便分享）
    var 初始="", 标签="disk";
    try{
      var 参=new URLSearchParams(location.search);
      初始=参.get("path")||"";
      标签=参.get("tab")||"disk";
    }catch(e){}
    加载目录(初始);
    加载状态();
    if(标签!=="disk"){
      var b=document.querySelector('#nav button[data-tab="'+标签+'"]');
      if(b) b.click();
    }
  });
}
启动();
setInterval(function(){ if(!$("#tab-state").classList.contains("hidden")) 加载状态() }, 10000);
</script>
</body>
</html>
"""


def 页面HTML(服务名: str) -> str:
    # 不用 % 格式化：CSS 里全是 100%、50% 这种，一格式化就炸
    return _页面模板.replace("__服务名__", 服务名 or "文件仓库")


# ---------------------------------------------------------------- multipart
def 解析multipart(体: bytes, 边界: bytes) -> list:
    """返回 [(字段名, 文件名或None, 内容)]。文件名有值的就是上传的文件。"""
    结果 = []
    段们 = 体.split(b"--" + 边界)
    for 段 in 段们:
        if not 段 or 段.startswith(b"--"):
            continue
        头部分, 分隔, 内容 = 段.partition(b"\r\n\r\n")
        if not 分隔:
            continue
        # 每一段结尾都是一个 CRLF，只去掉这一组，别把文件内容尾部的换行也吃了
        if 内容.endswith(b"\r\n"):
            内容 = 内容[:-2]
        头 = 头部分.decode("utf-8", "replace")
        名 = re.search(r'name="([^"]*)"', 头)
        文件名 = re.search(r'filename="([^"]*)"', 头)
        结果.append((名.group(1) if 名 else "",
                     文件名.group(1) if 文件名 else None,
                     内容))
    return 结果


def 取cookie(头: str, 名字: str) -> str:
    for 段 in (头 or "").split(";"):
        段 = 段.strip()
        if 段.startswith(名字 + "="):
            return 段[len(名字) + 1:]
    return ""


def 登录牌(口令: str) -> str:
    return hmac.new(密钥(), ("login|" + (口令 or "")).encode(),
                    hashlib.sha256).hexdigest()[:32]


# ---------------------------------------------------------------- HTTP
class 处理(BaseHTTPRequestHandler):
    server_version = "FileRepo/" + 版本
    协议版本 = "HTTP/1.1"

    # ---------- 小工具 ----------
    def log_message(self, 格式, *参数):
        pass

    def _头(self, 状态: int, 类型: str, 长度: int, 附加: dict | None = None):
        self.send_response(状态)
        self.send_header("Content-Type", 类型)
        self.send_header("Content-Length", str(长度))
        self.send_header("Cache-Control", "no-store")
        for k, v in (附加 or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _回(self, 数据: dict, 状态: int = 200, 额外头: dict | None = None):
        体 = json.dumps(数据, ensure_ascii=False).encode("utf-8")
        self._头(状态, "application/json; charset=utf-8", len(体), 额外头)
        self.wfile.write(体)

    def _回文(self, 文本: str, 类型: str = "text/html; charset=utf-8",
              状态: int = 200, 附加: dict | None = None):
        体 = 文本.encode("utf-8")
        self._头(状态, 类型, len(体), 附加)
        self.wfile.write(体)

    def _客户端(self) -> tuple:
        ip = self.client_address[0] if self.client_address else ""
        return ip, 电脑名(ip)

    def _已登录(self) -> bool:
        口令 = 配置.get("口令") or ""
        if not 口令:
            return True
        return 取cookie(self.headers.get("Cookie", ""), "wj") == 登录牌(口令)

    def _要登录(self):
        self._回({"ok": False, "需要登录": True, "错误": "先登录"}, 401)

    # ---------- 路由 ----------
    def do_GET(self):
        部分 = urllib.parse.urlsplit(self.path)
        路由 = urllib.parse.unquote(部分.path or "/")
        参数 = urllib.parse.parse_qs(部分.query)
        ip, 电脑 = self._客户端()
        try:
            if 路由 in ("/", "/index.html"):
                return self._回文(页面HTML(配置.get("服务名") or "文件仓库"))

            if 路由 == "/api/ping":
                return self._回({"ok": True, "版本": 版本,
                                "服务": 配置.get("服务名")})

            if 路由 == "/api/me":
                return self._回({"ok": True, "登录": self._已登录(),
                                "要口令": bool(配置.get("口令")),
                                "电脑": 电脑, "ip": ip,
                                "可写目录": 配置.get("可写目录") or [],
                                "上限GB": float(配置.get("单文件上限GB") or 3)})

            if 路由 == "/api/login":
                # 用 POST 更合适，这里只做提示
                return self._回({"ok": False, "错误": "请用 POST"})

            # ---- 只读：代理控制台 ----
            if 路由 == "/api/state":
                if not self._已登录():
                    return self._要登录()
                状态 = 代理控制台("/api/status")
                性能 = 代理控制台("/api/perf")
                return self._回({"ok": True,
                                "状态": 状态.get("数据") or {},
                                "性能": (性能.get("数据") or {}),
                                "在线": bool(状态.get("ok"))})

            if 路由 == "/api/lan":
                if not self._已登录():
                    return self._要登录()
                r = 代理控制台("/api/lan/list")
                return self._回(r)

            if 路由 == "/api/home":
                if not self._已登录():
                    return self._要登录()
                return self._回(代理控制台("/api/home/list"))

            # ---- 插着的盘（代理 agent，NAS 式备份）----
            if 路由 == "/api/device/list":
                if not self._已登录():
                    return self._要登录()
                return self._回(代理控制台("/api/device/list"))

            if 路由 == "/api/device/scan":
                if not self._已登录():
                    return self._要登录()
                查询 = urllib.parse.urlencode({
                    "drive": (参数.get("drive") or [""])[0],
                    "type": (参数.get("type") or ["全部"])[0],
                })
                return self._回(代理控制台("/api/device/scan?" + 查询, 180.0))

            if 路由 == "/api/device/status":
                if not self._已登录():
                    return self._要登录()
                return self._回(代理控制台("/api/device/status"))

            # ---- 小米云（代理 agent）----
            if 路由 == "/api/xiaomi":
                if not self._已登录():
                    return self._要登录()
                动作 = (参数.get("动作") or ["devices"])[0]
                return self._回(代理控制台("/api/xiaomi", 方法="POST",
                                        体={"动作": 动作}))

            # ---- 校园网（代理 agent）----
            if 路由 == "/api/campus":
                if not self._已登录():
                    return self._要登录()
                动作 = (参数.get("动作") or ["status"])[0]
                return self._回(代理控制台("/api/campus", 方法="POST",
                                        体={"动作": 动作}))

            # ---- 网盘 ----
            if 路由 == "/api/list":
                if not self._已登录():
                    return self._要登录()
                相对 = (参数.get("path") or [""])[0]
                return self._回(列目录(相对))

            if 路由 == "/api/logs":
                if not self._已登录():
                    return self._要登录()
                条数 = int((参数.get("n") or ["200"])[0])
                return self._回({"ok": True, "记录": 读记录(条数)})

            if 路由 == "/api/ticket":
                if not self._已登录():
                    return self._要登录()
                相对 = 规范化((参数.get("path") or [""])[0])
                小时 = int((参数.get("hours") or ["24"])[0])
                return self._回(self._生成路牌(相对, 小时, 电脑, ip))

            # ---- 目录打包下载（免登录，靠签名）----
            if 路由.startswith("/zip/"):
                相对 = 规范化(路由[5:])
                过期 = int((参数.get("exp") or ["0"])[0])
                签名值 = (参数.get("sig") or [""])[0]
                if 过期 < time.time():
                    return self._回({"ok": False, "错误": "链接过期了"}, 410)
                if not hmac.compare_digest(签名(相对, 过期), 签名值):
                    return self._回({"ok": False, "错误": "签名不对"}, 403)
                结果 = 打包目录(相对)
                if not 结果.get("ok"):
                    return self._回({"ok": False, "错误": 结果.get("错误")}, 400)
                return self._发打包(相对, 结果["路径"], 电脑, ip)

            # ---- 直链下载（免登录，靠签名）----
            if 路由.startswith("/dl/"):
                相对 = 规范化(路由[4:])
                过期 = int((参数.get("exp") or ["0"])[0])
                签名值 = (参数.get("sig") or [""])[0]
                if 过期 < time.time():
                    return self._回({"ok": False, "错误": "链接过期了"}, 410)
                if not hmac.compare_digest(签名(相对, 过期), 签名值):
                    return self._回({"ok": False, "错误": "签名不对"}, 403)
                return self._发文件(相对, 电脑, ip)

            return self._回({"ok": False, "错误": "没有这个接口"}, 404)
        except Exception:
            写日志("GET %s 出错：%s" % (路由, traceback.format_exc()))
            return self._回({"ok": False, "错误": "服务器内部错误"}, 500)

    def _生成路牌(self, 相对: str, 小时: int = 24,
                  电脑: str = "", ip: str = "") -> dict:
        相对 = 规范化(相对)
        过期 = int(time.time()) + max(1, min(168, 小时)) * 3600
        主机 = 公开地址(self.headers.get("Host", "").split(":")[0])
        真 = 真路径(相对)
        if not os.path.exists(真):
            return {"ok": False, "错误": "没了"}
        是目录 = os.path.isdir(真)
        前缀 = "/zip/" if 是目录 else "/dl/"
        链 = "%s%s%s?exp=%d&sig=%s" % (
            主机, 前缀, urllib.parse.quote(相对, safe=""), 过期,
            签名(相对, 过期))
        数 = 0
        if 是目录:
            for _, _, 文件们 in os.walk(真):
                数 += len(文件们)
        大小 = 文件大小(真)
        记录("复制路牌", 相对, 大小, "文件夹" if 是目录 else "", 电脑, ip)
        return {"ok": True, "路径": 相对, "链接": 链, "过期": 过期,
                "大小": 大小, "目录": 是目录, "文件数": 数}

    def _发文件(self, 相对: str, 电脑: str = "", ip: str = "", 下载: bool = True):
        路径 = 真路径(相对)
        if not os.path.isfile(路径):
            return self._回({"ok": False, "错误": "没有这个文件"}, 404)
        大小 = os.path.getsize(路径)
        名 = os.path.basename(路径)
        # Range 支持（断点续传 / 视频拖动）
        起点, 终点 = 0, 大小 - 1
        范围 = self.headers.get("Range", "")
        状态 = 200
        m = re.match(r"bytes=(\d*)-(\d*)", 范围 or "")
        if m and 大小 > 0:
            起, 止 = m.group(1), m.group(2)
            if 起:
                起点 = int(起)
            if 止:
                终点 = min(int(止), 大小 - 1)
            if 起点 <= 终点:
                状态 = 206
        长度 = 终点 - 起点 + 1 if 大小 else 0
        类型 = mimetypes.guess_type(名)[0] or "application/octet-stream"
        附加 = {
            "Accept-Ranges": "bytes",
            "Content-Disposition": "attachment; filename*=UTF-8''%s"
                                   % urllib.parse.quote(名),
        }
        if 状态 == 206:
            附加["Content-Range"] = "bytes %d-%d/%d" % (起点, 终点, 大小)
        self._头(状态, 类型, 长度, 附加)
        try:
            with open(路径, "rb") as f:
                f.seek(起点)
                剩 = 长度
                while 剩 > 0:
                    块 = f.read(min(256 * 1024, 剩))
                    if not 块:
                        break
                    self.wfile.write(块)
                    剩 -= len(块)
            记录("下载", 相对, 大小, "", 电脑, ip)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            写日志("发文件出错：%s" % traceback.format_exc())

    def do_POST(self):
        部分 = urllib.parse.urlsplit(self.path)
        路由 = urllib.parse.unquote(部分.path or "/")
        参数 = urllib.parse.parse_qs(部分.query)
        ip, 电脑 = self._客户端()
        try:
            if 路由 == "/api/login":
                长度 = int(self.headers.get("Content-Length") or 0)
                体 = self.rfile.read(长度) if 长度 else b"{}"
                try:
                    数据 = json.loads(体.decode("utf-8") or "{}")
                except Exception:
                    数据 = {}
                口令 = 配置.get("口令") or ""
                # 也支持 X-Pass 头：别的 agent 用 curl/PowerShell 时，
                # 中文 JSON 键常被本地编码搞坏，走 header 更省事
                给了 = str(数据.get("口令") or self.headers.get("X-Pass") or "")
                if not 口令 or hmac.compare_digest(给了, 口令):
                    令牌 = 登录牌(口令)
                    return self._回(
                        {"ok": True, "令牌": 令牌, "Cookie": "wj=" + 令牌},
                        额外头={"Set-Cookie":
                              "wj=%s; Path=/; Max-Age=604800; SameSite=Lax"
                              % 令牌})
                return self._回({"ok": False, "错误": "口令不对"}, 401)

            if not self._已登录():
                return self._要登录()

            # ---- 上传（multipart 或裸流）----
            if 路由 == "/api/upload":
                长度 = int(self.headers.get("Content-Length") or 0)
                目录 = (参数.get("path") or [""])[0]
                要解压 = (参数.get("unzip") or [""])[0] in ("1", "true", "yes")
                类型 = self.headers.get("Content-Type", "")
                if "multipart/form-data" in 类型:
                    m = re.search(r"boundary=([^;]+)", 类型)
                    if not m:
                        return self._回({"ok": False, "错误": "缺 boundary"}, 400)
                    边界 = m.group(1).strip().strip('"').encode()
                    体 = self.rfile.read(长度) if 长度 else b""
                    段们 = 解析multipart(体, 边界)
                    结果 = []
                    for 名, 文件名, 内容 in 段们:
                        if not 文件名:
                            continue
                        文件名 = urllib.parse.unquote(文件名)
                        try:
                            if 要解压 and 文件名.lower().endswith(".zip"):
                                结果.append(解压项目(目录, 文件名, 内容, 电脑, ip))
                            else:
                                结果.append(直接写文件(目录, 文件名, 内容, 电脑, ip))
                        except Exception as 异常:
                            结果.append({"ok": False, "错误": str(异常)})
                    成功 = [x for x in 结果 if x.get("ok")]
                    if not 成功:
                        错误 = (结果[0].get("错误") if 结果 else "没有文件")
                        return self._回({"ok": False, "错误": 错误}, 400)
                    # 单个结果时用它自己的说明（解压会返回"解出 N 个文件…"）
                    if len(成功) == 1 and 成功[0].get("说明"):
                        说明 = 成功[0]["说明"]
                    else:
                        说明 = "传了 %d 个" % len(成功)
                    return self._回({"ok": True, "说明": 说明, "结果": 结果})
                # 裸流：/api/upload?path=目录&name=文件名
                文件名 = (参数.get("name") or [""])[0]
                return self._回(保存上传(目录, 文件名, self.rfile.read,
                                      长度, 电脑, ip))

            # ---- 其余 JSON 接口 ----
            长度 = int(self.headers.get("Content-Length") or 0)
            体 = self.rfile.read(长度) if 长度 else b"{}"
            try:
                数据 = json.loads(体.decode("utf-8") or "{}")
            except Exception:
                数据 = {}

            if 路由 == "/api/xiaomi":
                return self._回(代理控制台("/api/xiaomi", 方法="POST", 体=数据,
                                        超时=60))

            if 路由 == "/api/device/backup":
                return self._回(代理控制台("/api/device/backup", 30.0, "POST", 数据))

            if 路由 == "/api/device/cancel":
                return self._回(代理控制台("/api/device/cancel", 15.0, "POST", {}))
            if 路由 == "/api/campus":
                动作 = str(数据.get("动作") or "status")
                return self._回(代理控制台(
                    "/api/campus", 方法="POST", 体=数据,
                    超时=200 if 动作 in ("run", "install") else 20))
            if 路由 == "/api/mkdir":
                return self._回(建目录(数据.get("path") or "",
                                    数据.get("name") or ""))
            if 路由 == "/api/rename":
                return self._回(改名(数据.get("path") or "",
                                  数据.get("name") or ""))
            if 路由 == "/api/delete":
                return self._回(删除(数据.get("paths") or [], 电脑, ip))
            if 路由 == "/api/move" or 路由 == "/api/copy":
                复制 = 路由 == "/api/copy"
                结果 = 移动复制(数据.get("from") or [], 数据.get("to") or "",
                              复制, 电脑, ip)
                return self._回(结果)
            if 路由 == "/api/ticket":
                相对 = 规范化(数据.get("path") or "")
                过期 = int(time.time()) + 24 * 3600
                链 = "%s/dl/%s?exp=%d&sig=%s" % (
                    公开地址(self.headers.get("Host", "").split(":")[0]),
                    urllib.parse.quote(相对, safe=""), 过期, 签名(相对, 过期))
                记录("复制路牌", 相对, 文件大小(真路径(相对)), "", 电脑, ip)
                return self._回({"ok": True, "路径": 相对, "链接": 链,
                                "过期": 过期, "大小": 文件大小(真路径(相对))})

            return self._回({"ok": False, "错误": "没有这个接口"}, 404)
        except Exception:
            写日志("POST %s 出错：%s" % (路由, traceback.format_exc()))
            return self._回({"ok": False, "错误": "服务器内部错误"}, 500)


    def _发打包(self, 相对: str, 包路径: str, 电脑: str = "", ip: str = ""):
        名 = (os.path.basename(相对.rstrip("/")) or "folder") + ".zip"
        大小 = os.path.getsize(包路径)
        self._头(200, "application/zip", 大小, {
            "Content-Disposition": "attachment; filename*=UTF-8''%s"
                                   % urllib.parse.quote(名),
        })
        try:
            with open(包路径, "rb") as f:
                while True:
                    块 = f.read(256 * 1024)
                    if not 块:
                        break
                    self.wfile.write(块)
            记录("下载", 相对, 大小, "文件夹打包", 电脑, ip)
        except (BrokenPipeError, ConnectionResetError):
            pass


def 解压项目(目录: str, 包名: str, 包内容: bytes, 电脑: str = "", ip: str = "") -> dict:
    """把上传的 zip 解到 <目录>/<包名去.zip>/，结构原样还原（含空目录）。"""
    import zipfile
    目录 = 规范化(目录)
    基名 = 包名[:-4] if 包名.lower().endswith(".zip") else 包名
    基名 = 规范化(基名).replace("/", "") or "项目"
    # 大多数情况下，用户是"右键文件夹→压缩"，zip 里已经带了一层文件夹名。
    # 这时候再套一层会变成 我的项目/我的项目/xxx，所以先看是不是"单根"。
    单根 = True
    try:
        with zipfile.ZipFile(io.BytesIO(包内容)) as _试:
            名们 = [n.filename.replace("\\", "/").lstrip("/")
                   for n in _试.infolist() if n.filename.strip("\\/")]
        if 名们:
            首 = 名们[0].split("/")[0]
            单根 = all(m == 首 or m.startswith(首 + "/") for m in 名们)
        else:
            单根 = False
    except Exception:
        单根 = False
    目标相对 = 目录 if 单根 else ((目录 + "/" + 基名) if 目录 else 基名)
    if not 可写(目标相对):
        return {"ok": False, "错误": "这个位置不允许上传"}
    剩余 = (磁盘信息() or {}).get("可用") or 0
    if 剩余 and len(包内容) * 4 > 剩余:
        return {"ok": False, "错误": "磁盘空间可能不够，先清理一下"}
    临时 = os.path.join(程序目录, "_zip缓存", "上传_%d.zip" % int(time.time() * 1000))
    os.makedirs(os.path.dirname(临时), exist_ok=True)
    目标 = 真路径(目标相对)
    try:
        with open(临时, "wb") as f:
            f.write(包内容)
        if not zipfile.is_zipfile(临时):
            return {"ok": False, "错误": "这不像一个 zip 文件"}
        os.makedirs(目标, exist_ok=True)
        文件数 = 0
        目录数 = 0
        跳过 = 0
        with zipfile.ZipFile(临时) as z:
            for 项 in z.infolist():
                名 = 项.filename.replace("\\", "/")
                if 名.startswith("__MACOSX/") or "/.DS_Store" in 名 or 名.endswith(".DS_Store"):
                    continue
                全 = os.path.abspath(os.path.join(目标, 名))
                # 防 zip slip：解出来的路径必须在目标目录里
                if 全 != 目标 and not 全.startswith(目标 + os.sep):
                    跳过 += 1
                    continue
                if 项.is_dir():
                    os.makedirs(全, exist_ok=True)
                    目录数 += 1
                    continue
                os.makedirs(os.path.dirname(全), exist_ok=True)
                with z.open(项) as 源, open(全, "wb") as 出:
                    while True:
                        块 = 源.read(256 * 1024)
                        if not 块:
                            break
                        出.write(块)
                文件数 += 1
        记录("解压上传", 目标相对, 文件数, "%d 个文件 %d 个目录" % (文件数, 目录数),
             电脑, ip)
        return {"ok": True, "说明": "解出 %d 个文件、%d 个目录" % (文件数, 目录数),
                "路径": 目标相对, "文件数": 文件数, "目录数": 目录数, "跳过": 跳过}
    except Exception as 异常:
        return {"ok": False, "错误": str(异常)}
    finally:
        try:
            os.remove(临时)
        except Exception:
            pass


def 直接写文件(目录: str, 文件名: str, 内容: bytes, 电脑: str, ip: str) -> dict:
    目录 = 规范化(目录)
    文件名 = 规范化(文件名).replace("/", "")
    if not 文件名:
        return {"ok": False, "错误": "文件名为空"}
    目标相对 = (目录 + "/" + 文件名) if 目录 else 文件名
    if not 可写(目标相对):
        return {"ok": False, "错误": "这个位置不允许上传"}
    上限 = int(float(配置.get("单文件上限GB") or 3) * 1024 ** 3)
    if len(内容) > 上限:
        return {"ok": False,
                "错误": "超过 %.0f GB 的网页上传上限。大文件请用桌面客户端传"
                        % float(配置.get("单文件上限GB") or 3),
                "大文件": True}
    剩余 = (磁盘信息() or {}).get("可用") or 0
    if 剩余 and len(内容) > 剩余 * 0.9:
        return {"ok": False, "错误": "磁盘剩余空间不够了"}
    目的 = 真路径(目标相对)
    os.makedirs(os.path.dirname(目的), exist_ok=True)
    临时 = 目的 + ".part"
    try:
        with open(临时, "wb") as 出:
            出.write(内容)
        os.replace(临时, 目的)
        记录("上传", 目标相对, len(内容), "", 电脑, ip)
        return {"ok": True, "大小": len(内容), "路径": 目标相对}
    except Exception as 异常:
        try:
            os.remove(临时)
        except Exception:
            pass
        return {"ok": False, "错误": str(异常)}


# ---------------------------------------------------------------- 启动
def main():
    读配置()
    if not 配置.get("控制台令牌"):
        # 尝试从 agent 的配置里借一下令牌，省得手工填
        候选列表 = [os.path.join(程序目录, "..", "_控制台", "配置.json")]
        if os.environ.get("AGENT_CONFIG"):
            候选列表.insert(0, os.environ["AGENT_CONFIG"])
        for 候选 in 候选列表:
            try:
                路径 = os.path.abspath(候选)
                if os.path.exists(路径):
                    with io.open(路径, encoding="utf-8") as f:
                        别的 = json.load(f)
                    令 = 别的.get("令牌") or 别的.get("控制台令牌")
                    if 令:
                        配置["控制台令牌"] = 令
                        存配置()
                        break
            except Exception:
                pass
    端口 = int(配置.get("端口") or 8090)
    仓库 = 仓库根()
    os.makedirs(仓库, exist_ok=True)
    print("=" * 56)
    print(" %s  v%s" % (配置.get("服务名"), 版本))
    print(" 仓库: %s" % 仓库)
    print(" 地址: http://%s:%d" % (本机IP(), 端口))
    print(" 口令: %s" % ("（无需登录）" if not 配置.get("口令") else "已设置"))
    print("=" * 56)
    写日志("服务启动，仓库 %s，端口 %d" % (仓库, 端口))
    服务 = ThreadingHTTPServer(("0.0.0.0", 端口), 处理)
    服务.daemon_threads = True
    try:
        服务.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        服务.server_close()
        写日志("服务停止")


if __name__ == "__main__":
    main()
