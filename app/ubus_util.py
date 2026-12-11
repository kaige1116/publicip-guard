"""ubus 辅助：接口名填错时，把设备上真实存在的接口列出来。

只干一件事：给「network.interface.xxx.status 返回 -32002」这种报错补上可用选项。
检测/重启的主流程仍然在 adapters.UbusAdapter 里，这里不改状态、不做写操作。
"""

from __future__ import annotations

import httpx

LOGIN_ARGS = {"username": "root"}


async def _call(url: str, sid: str, obj: str, method: str, args: dict | None = None):
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "call",
        "params": [sid, obj, method, args or {}],
    }
    async with httpx.AsyncClient(timeout=8) as cli:
        r = await cli.post(url, json=payload)
        r.raise_for_status()
        return (r.json() or {}).get("result") or []


async def list_interfaces(cfg: dict) -> list[dict]:
    """登录一次并 dump 全部逻辑接口；失败就返回空列表（错误提示本身不该再抛错）。"""
    host = cfg.get("host") or ""
    if not host:
        return []
    url = f"http://{host}:{int(cfg.get('http_port') or 80)}/ubus"
    try:
        res = await _call(
            url,
            "00000000000000000000000000000000",
            "session",
            "login",
            {
                "username": cfg.get("username") or LOGIN_ARGS["username"],
                "password": cfg.get("password") or "",
            },
        )
        if not res or res[0] != 0:
            return []
        sid = res[1]["ubus_rpc_session"]
        dump = await _call(url, sid, "network.interface", "dump")
        if not dump or dump[0] != 0 or len(dump) < 2:
            return []
        return (dump[1] or {}).get("interface") or []
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return []


def build_hint(iface: str, err: str, ifaces: list[dict]) -> str:
    names = [i.get("interface") for i in ifaces if i.get("interface")]
    if not names:
        return f"{err}（取不到接口列表：确认 rpcd 已启用、账号是 root）"
    # 真正在拨号/拿地址的口：已 up 且是 pppoe/dhcp，排除 lan/loopback
    cands = [
        i.get("interface")
        for i in ifaces
        if i.get("interface")
        and i.get("up")
        and (i.get("proto") or "").lower() in ("pppoe", "dhcp", "dhcpv6")
        and i.get("interface") not in ("lan", "loopback")
    ]
    msg = f"接口 {iface} 在该设备上不存在或未启用（{err}）。设备上可选：{', '.join(names)}"
    if cands:
        msg += f"；看起来在用的拨号口是 {' / '.join(cands)}"
    else:
        msg += "；旁路由拨号口常是 wwan，主路由直拨是 wan"
    return msg


async def explain(cfg: dict, err: str) -> str:
    """把 -32002 这种天书换成「可用接口有哪些」。其他错误原样返回。"""
    if "-32002" not in str(err):
        return err
    iface = cfg.get("iface") or "wan"
    return build_hint(iface, err, await list_interfaces(cfg))
