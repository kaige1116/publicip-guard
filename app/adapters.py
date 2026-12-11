"""路由器适配器层。

统一暴露两个能力：
    get_status() -> {"up": bool, "wan4": str|None, "wan6": str|None, "raw": Any}
    redial()     -> None

支持三种接入方式：
    ubus  OpenWrt / QWRT / 类 OpenWrt 固件，走 HTTP JSON-RPC，不需要 SSH
    ssh   任何能 SSH 登录且带 ifstatus/ifup 的 OpenWrt 系固件
    http  万能兜底，自己指定"取 WAN IP 的接口"和"触发重拨的接口"
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from typing import Any

import httpx

# paramiko 连接失败时会往 stderr 打完整 traceback，这里静音，错误由我们统一转述
logging.getLogger("paramiko").setLevel(logging.CRITICAL)


class AdapterError(RuntimeError):
    """适配器操作失败，消息直接展示给用户。"""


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
        return res[1]["ubus_rpc_session"]

    async def _call(self, sid: str, obj: str, method: str, args: dict | None = None) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": [sid, obj, method, args or {}],
        }
        async with httpx.AsyncClient(timeout=15) as cli:
            r = await cli.post(self.url, json=payload)
            r.raise_for_status()
            res = r.json().get("result")
        if not res or res[0] != 0:
            code = res[0] if res else "?"
            raise AdapterError(f"{obj}.{method} 失败，返回码 {code}")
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
        sid = await self._login()
        obj = f"network.interface.{self.iface}"
        try:
            await self._call(sid, obj, "down")
        except AdapterError:
            pass  # 已经是 down 状态时可能报错，忽略
        await asyncio.sleep(5)
        await self._call(sid, obj, "up")


class SshAdapter:
    """SSH 到路由器执行 ifstatus / ifdown / ifup。"""

    def __init__(self, cfg: dict):
        self.c = cfg

    @property
    def iface(self) -> str:
        return self.c.get("iface") or "wan"

    def _run_blocking(self, cmd: str) -> str:
        try:
            import paramiko
        except ImportError as exc:  # pragma: no cover
            raise AdapterError("缺少 paramiko 依赖，无法使用 SSH 适配器") from exc

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                self.c["host"],
                port=int(self.c.get("ssh_port") or 22),
                username=self.c.get("username") or "root",
                password=self.c.get("password") or None,
                timeout=10,
                banner_timeout=10,
                auth_timeout=10,
            )
            _, stdout, stderr = client.exec_command(cmd, timeout=25)
            out = stdout.read().decode("utf-8", "ignore")
            err = stderr.read().decode("utf-8", "ignore")
        except Exception as exc:  # paramiko 异常类型较杂，统一转换
            raise AdapterError(f"SSH 执行失败：{exc}") from exc
        finally:
            client.close()
        if not out.strip() and err.strip():
            raise AdapterError(err.strip()[:300])
        return out

    async def _shell(self, cmd: str) -> str:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._run_blocking, cmd)

    async def get_status(self) -> dict:
        out = await self._shell(f"ifstatus {self.iface}")
        try:
            st = json.loads(out)
        except json.JSONDecodeError as exc:
            raise AdapterError(f"ifstatus 输出不是 JSON：{out[:200]}") from exc
        return {
            "up": bool(st.get("up")),
            "wan4": pick_ipv4(st.get("ipv4-address")),
            "wan6": pick_global_ipv6(st.get("ipv6-address")),
            "raw": st,
        }

    async def redial(self) -> None:
        iface = self.iface
        await self._shell(f"ifdown {iface}; sleep 5; ifup {iface}")


def dig(data: Any, path: str) -> Any:
    """按 a.b.0.c 的形式取值，取不到返回 None。"""
    cur = data
    for part in (path or "").split("."):
        if part == "":
            return None
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        else:
            return None
    return cur


class HttpAdapter:
    """完全自定义：请求一个 URL 取 WAN IP，请求另一个 URL 触发重拨。"""

    def __init__(self, cfg: dict):
        self.c = cfg

    @property
    def h(self) -> dict:
        return self.c.get("http") or {}

    async def _request(self, prefix: str) -> Any:
        h = self.h
        url = h.get(f"{prefix}_url")
        if not url:
            raise AdapterError(f"HTTP 适配器未配置 {prefix}_url")
        body = h.get(f"{prefix}_body") or ""
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as cli:
            r = await cli.request(
                h.get(f"{prefix}_method") or "GET",
                url,
                headers=h.get(f"{prefix}_headers") or {},
                content=body.encode() if body else None,
            )
            if r.status_code >= 400:
                raise AdapterError(f"{prefix} 请求返回 HTTP {r.status_code}")
            text = r.text
        try:
            return json.loads(text)
        except ValueError:
            return text

    async def get_status(self) -> dict:
        data = await self._request("status")
        h = self.h
        wan4 = dig(data, h.get("wan_key") or "") if h.get("wan_key") else None
        wan6 = dig(data, h.get("wan6_key") or "") if h.get("wan6_key") else None
        return {
            "up": bool(wan4 or wan6),
            "wan4": str(wan4) if wan4 else None,
            "wan6": str(wan6) if wan6 else None,
            "raw": data,
        }

    async def redial(self) -> None:
        await self._request("redial")


def get_adapter(cfg: dict):
    kind = (cfg.get("type") or "ubus").lower()
    if kind == "ubus":
        return UbusAdapter(cfg)
    if kind == "ssh":
        return SshAdapter(cfg)
    if kind == "http":
        return HttpAdapter(cfg)
    raise AdapterError(f"未知的适配器类型：{kind}")
