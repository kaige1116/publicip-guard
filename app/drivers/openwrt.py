"""OpenWrt / QWRT / 类 OpenWrt 固件驱动。

走 uhttpd 的 /ubus 接口（HTTP JSON-RPC），路由器上不需要装任何东西。
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from typing import Any

import httpx

from .base import AdapterError, DriverDefinition

log = logging.getLogger("publicip-guard.drivers.openwrt")

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"


def pick_global_ipv6(addrs: Any) -> str | None:
    """从 ubus/ifstatus 的 ipv6-address 列表里挑第一个全球地址。"""
    for item in addrs or []:
        addr = item.get("address") if isinstance(item, dict) else item
        if not addr:
            continue
        try:
            ip = ipaddress.ip_address(str(addr).split("/")[0])
        except ValueError:
            continue
        if ip.version == 6 and not ip.is_link_local and not ip.is_loopback:
            return str(ip)
    return None


def pick_ipv4(addrs: Any) -> str | None:
    for item in addrs or []:
        addr = item.get("address") if isinstance(item, dict) else item
        if not addr:
            continue
        try:
            ip = ipaddress.ip_address(str(addr).split("/")[0])
        except ValueError:
            continue
        if ip.version == 4:
            # 0.0.0.0 / 169.254 这类占位地址代表「接口还没拿到地址」，
            # 当有效地址返回会让上层把它判成 cgnat 并触发重启
            if ip.is_unspecified or ip.is_link_local or ip.is_loopback or ip.is_multicast:
                continue
            return str(ip)
    return None


class UbusAdapter:
    """通过 uhttpd 的 /ubus 接口操作 OpenWrt。"""

    def __init__(self, cfg: dict):
        self.c = cfg

    @property
    def url(self) -> str:
        port = self.c.get("http_port") or 80
        return f"http://{self.c['host']}:{port}/ubus"

    @property
    def iface(self) -> str:
        return self.c.get("iface") or "wan"

    async def _login(self) -> str:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": [
                "00000000000000000000000000000000",
                "session",
                "login",
                {
                    "username": self.c.get("username") or "root",
                    "password": self.c.get("password") or "",
                },
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=10) as cli:
                r = await cli.post(self.url, json=payload)
                r.raise_for_status()
                res = r.json().get("result")
        except httpx.TimeoutException as exc:
            raise AdapterError(
                f"连接 {self.url} 超时，检查地址是否正确、容器能否路由到路由器"
            ) from exc
        except httpx.HTTPError as exc:
            detail = str(exc).strip() or exc.__class__.__name__
            raise AdapterError(f"连不上 ubus（{self.url}）：{detail}") from exc
        except ValueError as exc:
            raise AdapterError("ubus 返回的不是 JSON，可能不是 OpenWrt 固件") from exc
        if not res or res[0] != 0:
            raise AdapterError("ubus 登录失败：检查用户名密码，或确认 rpcd 已启用")
        # 回包结构不对时给一句人话，别让 KeyError 冒到 /api/test 变成 500，
        # 更不能让它把 /api/restart 的 busy 锁留在 True 上
        body = res[1] if len(res) > 1 else None
        sid = body.get("ubus_rpc_session") if isinstance(body, dict) else None
        if not sid:
            raise AdapterError(
                "ubus 登录回包里没有 ubus_rpc_session：rpcd 未正常启用，或固件改版"
            )
        return str(sid)

    async def _call(self, sid: str, obj: str, method: str, args: dict | None = None) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": [sid, obj, method, args or {}],
        }
        try:
            async with httpx.AsyncClient(timeout=15) as cli:
                r = await cli.post(self.url, json=payload)
                r.raise_for_status()
                data = r.json()
        except httpx.HTTPError as exc:
            raise AdapterError(f"调用 {obj}.{method} 时连接失败：{exc}") from exc
        except ValueError as exc:
            raise AdapterError(f"调用 {obj}.{method} 时返回的不是 JSON") from exc
        res = data.get("result") if isinstance(data, dict) else None
        if not isinstance(res, list) or not res:
            raise AdapterError(f"{obj}.{method} 的回包结构不认识：{str(data)[:120]}")
        if res[0] != 0:
            raise AdapterError(f"{obj}.{method} 失败，返回码 {res[0]}")
        return res[1] if len(res) > 1 else None

    async def get_status(self) -> dict:
        sid = await self._login()
        st = await self._call(sid, f"network.interface.{self.iface}", "status") or {}
        return {
            "up": bool(st.get("up")),
            "wan4": pick_ipv4(st.get("ipv4-address")),
            "wan6": pick_global_ipv6(st.get("ipv6-address")),
            "raw": st,
        }

    async def redial(self) -> None:
        """重建 PPPoE 会话并盯到真的换到新会话为止（不重启设备）。

        OpenWrt 侧没有「重新拨号」按钮，正规做法是把接口 down 再 up：
        只重建 WAN 的 LCP 会话，LAN / Wi-Fi 完全不动，断网约 8~15 秒。
        和中兴一样，发完请求不等于成功——运营商复用同一会话时会拿回同一个地址，
        所以判据是「接口 uptime 回落 5 秒以上」或「IPv4 变了」。
        """
        sid = await self._login()
        obj = f"network.interface.{self.iface}"
        before = await self._call(sid, obj, "status") or {}
        before_ip = pick_ipv4(before.get("ipv4-address"))
        before_up = before.get("uptime")

        try:
            await self._call(sid, obj, "down")
        except AdapterError:
            pass  # 已经是 down 状态时可能报错，忽略
        await asyncio.sleep(3)
        await self._call(sid, obj, "up")

        deadline = time.monotonic() + 120
        relogin = 0
        while time.monotonic() < deadline:
            await asyncio.sleep(3)
            try:
                st = await self._call(sid, obj, "status") or {}
            except AdapterError:
                # 会话过期（rpcd 超时）或接口重建中间态，换一次会话再等
                if relogin < 1:
                    relogin += 1
                    try:
                        sid = await self._login()
                    except AdapterError:
                        pass
                continue
            ip = pick_ipv4(st.get("ipv4-address"))
            up = st.get("uptime")
            if isinstance(before_up, int) and isinstance(up, int) and up < before_up - 5:
                return
            if ip and before_ip and ip != before_ip:
                return
        raise AdapterError(
            f"接口 {self.iface} 已执行 down/up，但 120 秒内没有重建会话"
            f"（IPv4 仍为 {before_ip or '空'}）：确认 iface 填的是真正拨号的口"
            "（旁路由环境常是 wwan 而不是 wan）"
        )

    async def restart(self) -> str:
        """重启 OpenWrt 设备（ubus 的 system.reboot，等价于页面上点“重启”）。"""
        sid = await self._login()
        try:
            await self._call(sid, "system", "reboot")
        except (AdapterError, httpx.HTTPError) as exc:
            # 设备重启瞬间会把连接掐掉，请求拿不到完整回包属正常现象，
            # 只有“连都没连上/登录不了”才由 _login 抛出来
            log.info("system.reboot 下发后连接中断（设备大概率已在重启）：%s", exc)

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            await asyncio.sleep(2)
            try:
                async with httpx.AsyncClient(timeout=4) as cli:
                    await cli.get(f"http://{self.c['host']}:{self.c.get('http_port') or 80}/")
            except httpx.HTTPError:
                return "重启指令已受理，设备正在重启，约 1~2 分钟后恢复"
        raise AdapterError(
            "重启指令发出后 30 秒内设备仍在响应：确认账号有 root 权限、"
            "rpcd 的 system 服务可用（LuCI 上点“重启”能生效的话 ubus 这条路就不会失败）"
        )


async def _probe(host: str, port: int) -> dict:
    """POST /ubus 发一个无凭据的 session.access，能拿到 JSON-RPC 结果就说明是 OpenWrt 系。"""
    url = f"http://{host}:{port}/ubus"
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "call",
        "params": [
            "00000000000000000000000000000000",
            "session",
            "access",
            {},
        ],
    }
    out: dict[str, Any] = {"ok": False}
    try:
        async with httpx.AsyncClient(
            timeout=4, follow_redirects=True, headers={"User-Agent": _UA}
        ) as cli:
            r = await cli.post(url, json=payload)
            data = r.json()
        res = data.get("result") if isinstance(data, dict) else None
        if isinstance(res, list) and res:
            # 0=已授权 6=未授权，两者都证明 ubus 在工作
            out["ok"] = True
            out["code"] = res[0]
    except (httpx.HTTPError, ValueError):
        pass
    return out


def _interpret(res: dict) -> tuple[bool, int, str]:
    if res.get("ok"):
        return True, 90, "POST /ubus 返回 JSON-RPC"
    return False, 0, ""


UBUS = DriverDefinition(
    id="ubus",
    label="OpenWrt ubus（HTTP JSON-RPC）",
    capabilities=("status", "redial", "restart"),
    iface_default="wan",
    username_default="root",
    password_note="路由器登录密码",
    title_hints=("luci", "openwrt", "immortalwrt", "qwrt", "lede"),
    title_score=70,
    probe=_probe,
    interpret=_interpret,
    create=UbusAdapter,
)
