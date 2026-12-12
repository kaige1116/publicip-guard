"""固件自动识别：给一个地址，判断该用哪个驱动。

和 accors/dsh-home-router 一样，识别逻辑不写在函数里，而是由每个驱动的
probe / interpret 提供，这里只负责跑探针、按优先级裁决、拼出结果。
所有探针都只读、不登录，不会把用户账号探到锁定。
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from .base import AdapterError
from .openwrt import UBUS
from .zte import ZTE

# 越具体的指纹越靠前：中兴的 login_token 比 OpenWrt 通用的 ubus 更能定性
_ORDER = (ZTE, UBUS)

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"


def _norm_host(raw: str) -> str:
    """把 http://192.168.5.1:80/foo 这种粘贴进来的地址削成纯主机名。"""
    host = (raw or "").strip()
    host = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", host)
    host = host.split("/")[0]
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if host.count(":") == 1:  # 带端口的写法，端口由表单单独管
        host = host.split(":")[0]
    return host


async def _probe_web(host: str, port: int) -> dict:
    """GET 首页，取标题和 Server 头。"""
    url = f"http://{host}:{port}/"
    out: dict[str, Any] = {"url": url, "reachable": False, "title": "", "error": ""}
    try:
        async with httpx.AsyncClient(
            timeout=4, follow_redirects=True, headers={"User-Agent": _UA}
        ) as cli:
            r = await cli.get(url)
            out["reachable"] = True
            out["status_code"] = r.status_code
            out["server"] = r.headers.get("server", "")
            out["bytes"] = len(r.content)
            m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.S | re.I)
            out["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:60] if m else ""
    except httpx.TimeoutException:
        out["error"] = "连接超时"
    except httpx.ConnectError:
        out["error"] = "端口不通或被拒绝"
    except httpx.HTTPError as exc:
        out["error"] = str(exc).strip() or exc.__class__.__name__
    return out



async def detect_router(host: str, http_port: int = 80) -> dict:
    """给一个地址，判断是「中兴原厂固件」还是「OpenWrt」，本项目只支持这两类。

    判定优先级（先命中先用）：
        1. 中兴登录令牌接口返回带 logintoken 的 JSON  → zte  95
        2. POST /ubus 返回 JSON-RPC                   → ubus 90
        3. 首页标题含 中兴 / 天翼 / 智能网关          → zte  80
        4. 首页标题含 LuCI / OpenWrt / QWRT           → ubus 70
    """
    host = _norm_host(host)
    if not host:
        raise AdapterError("先填路由器地址（例如 192.168.5.1）")

    try:
        http_port = int(http_port or 80)
    except (TypeError, ValueError):
        http_port = 80

    web, *probes = await asyncio.gather(
        _probe_web(host, http_port),
        *[d.probe(host, http_port) for d in _ORDER],
    )

    title = web.get("title") or ""
    low = title.lower()
    evidence: list[str] = []
    kind: str | None = None
    conf = 0

    for definition, res in zip(_ORDER, probes):
        ok, score, why = definition.interpret(res)
        if not ok:
            continue
        if kind is None:
            kind, conf = definition.id, score
        if why:
            evidence.append(why)

    if kind is None:
        for definition in _ORDER:
            if any(k in low for k in definition.title_hints):
                kind, conf = definition.id, definition.title_score
                evidence.append(f"首页标题「{title}」")
                break

    if kind is None:
        reason = web.get("error") or "两个接口都没响应"
        raise AdapterError(
            f"{host}:{http_port} 既不是中兴原厂固件（无登录令牌接口），"
            f"也不是 OpenWrt（无 ubus）：{reason}"
        )

    definition = next(d for d in _ORDER if d.id == kind)
    detail: dict[str, Any] = {d.id: res for d, res in zip(_ORDER, probes)}
    detail["web"] = web
    return {
        "ok": True,
        "host": host,
        "type": kind,
        "label": definition.label,
        "confidence": conf,
        "title": title,
        "evidence": evidence,
        "suggest": definition.suggest(),
        "http_port": http_port,
        "detail": detail,
    }
