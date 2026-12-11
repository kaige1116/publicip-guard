"""路由器适配器层。

统一暴露两个能力：
    get_status() -> {"up": bool, "wan4": str|None, "wan6": str|None, "raw": Any}
    redial()     -> None

支持四种接入方式：
    zte   中兴原厂固件（巡天、天翼网关等），网页登录后调 PPPONRECONNECT 重拨
    ubus  OpenWrt / QWRT / 类 OpenWrt 固件，走 HTTP JSON-RPC，不需要 SSH
    ssh   任何能 SSH 登录且带 ifstatus/ifup 的 OpenWrt 系固件
    http  万能兜底，自己指定"取 WAN IP 的接口"和"触发重拨的接口"

另外提供 detect_router()：给一个地址，自动判断该用哪种接入方式。
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import time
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


def _zte_block(text: str, tag: str) -> str | None:
    """截出 <tag>...</tag> 的第一段内容，中兴的 XML 是嵌套的，正则够了。"""
    m = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.S)
    return m.group(1) if m else None


def _zte_val(block: str, field: str) -> str:
    m = re.search(rf"<{field}>(.*?)</{field}>", block, re.S)
    return (m.group(1).strip() if m else "")


class ZteAdapter:
    """中兴原厂固件（巡天、天翼网关等）适配器，走网页接口，不需要 SSH。

    流程：
        1. GET  /?_type=loginsceneData&_tag=login_token_json  拿 logintoken
        2. POST /?_type=loginData&_tag=login_entry            Password = sha256(明文密码 + logintoken)
        3. GET  /?_type=vueData&_tag=home_internetreg_lua     读 WAN 状态（XML）
           POST 同一地址 IF_ACTION=PPPONRECONNECT&WAN_INST=wan1  触发重新拨号
    """

    TOKEN_PATH = "/?_type=loginsceneData&_tag=login_token_json"
    LOGIN_PATH = "/?_type=loginData&_tag=login_entry"
    WAN_PATH = "/?_type=vueData&_tag=home_internetreg_lua"

    def __init__(self, cfg: dict):
        self.c = cfg

    @property
    def base(self) -> str:
        port = self.c.get("http_port") or 80
        return f"http://{self.c['host']}:{port}"

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=15,
            follow_redirects=True,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                # 巡天固件对登录 POST 做 CSRF 校验：实测缺 Referer 一律回「页面过期」
                "Referer": self.base + "/",
                "Origin": self.base,
                "X-Requested-With": "XMLHttpRequest",
            },
        )

    async def _get(self, cli: httpx.AsyncClient, path: str) -> httpx.Response:
        # 时间戳直接拼进 URL：用 params 传会覆盖原有查询串，导致 _tag 丢失
        url = f"{self.base}{path}&_={int(time.time() * 1000)}"
        try:
            return await cli.get(url)
        except httpx.TimeoutException as exc:
            raise AdapterError(
                f"连接 {self.base} 超时，检查地址和端口、以及容器能否访问到路由器"
            ) from exc
        except httpx.HTTPError as exc:
            detail = str(exc).strip() or exc.__class__.__name__
            raise AdapterError(f"连不上中兴路由器（{self.base}）：{detail}") from exc

    @staticmethod
    def _looks_like_xml(text: str) -> bool:
        """判断响应是接口数据而不是登录页。

        未登录时固件回的是网页（<html> / <!DOCTYPE html>），有的版本不带 DOCTYPE，
        所以要显式排除 html，避免把登录页当成「已登录」。
        """
        head = text.lstrip()[:200].lower()
        if head.startswith("<!doctype") or head.startswith("<html") or "<head" in head:
            return False
        return head.startswith("<")

    async def _is_logged_in(self, cli: httpx.AsyncClient) -> bool:
        r = await self._get(cli, self.WAN_PATH)
        return self._looks_like_xml(r.text)

    @staticmethod
    def _login_result(resp: httpx.Response) -> tuple:
        """解析登录响应，返回 (错误类型, 等待秒数, 服务端原文)。

        巡天固件正常登录成功时返回空对象；失败时 loginErrType 区分原因：
        e_csrf_check_fail   CSRF 校验没过（缺 Referer 或 Username 为空）
        e_login_locked_tips 连续失败被锁，lockingTime 是剩余秒数
        其它（如空字符串）一般是密码错误。
        """
        try:
            data = resp.json() or {}
        except ValueError:
            return "", 0, ""
        if not isinstance(data, dict):
            return "", 0, ""
        err = str(data.get("loginErrType") or "")
        try:
            wait = int(data.get("lockingTime") or 0)
        except (TypeError, ValueError):
            wait = 0
        # 未失败时 lockingTime 是 -1 或 0，只有锁定状态才是正数
        return err, wait if wait > 0 else 0, str(data.get("loginErrMsg") or "")

    async def _login(self, cli: httpx.AsyncClient) -> None:
        user = self.c.get("username") or "admin"
        raw_pwd = self.c.get("password") or ""
        last_err = ""
        # 密码可能是 sha256(密码+token) 的十六进制，也可能是明文，两个都试一次
        for attempt in range(2):
            r = await self._get(cli, self.TOKEN_PATH)
            try:
                token = str(r.json().get("logintoken") or "")
            except ValueError as exc:
                raise AdapterError("取登录令牌失败：返回的不是 JSON，可能不是中兴固件") from exc
            if attempt == 0:
                pwd = hashlib.sha256((raw_pwd + token).encode()).hexdigest()
            else:
                pwd = raw_pwd
            resp = await cli.post(
                self.base + self.LOGIN_PATH,
                data={
                    "Username": user,
                    "Password": pwd,
                    "action": "login",
                    "Frm_Logintoken": "",
                    "captchaCode": "",
                },
            )
            err, wait, msg = self._login_result(resp)
            # 这两类错误重试只会继续刷失败次数，直接抛出
            if err == "e_csrf_check_fail":
                raise AdapterError(
                    "中兴路由器拒绝了这次登录（页面过期 / CSRF 校验失败）："
                    f"请求已带 Referer 与用户名 {user}，请确认固件版本是否不同，"
                    "或先用浏览器登录一次确认账号可用"
                )
            if err == "e_login_locked_tips":
                raise AdapterError(
                    f"中兴路由器因连续登录失败被临时锁定，需等待约 {wait or 60} 秒；"
                    "锁定期间任何登录都会失败，请稍后再点检查"
                )
            if await self._is_logged_in(cli):
                return
            last_err = msg or err
        raise AdapterError(
            f"中兴路由器登录失败：用户名或密码不对（当前用户名 {user}）。"
            f"密码要填路由器管理密码的明文；服务端提示：{last_err or '无'}"
        )

    async def _wan_xml(self, cli: httpx.AsyncClient) -> str:
        r = await self._get(cli, self.WAN_PATH)
        if not self._looks_like_xml(r.text):
            raise AdapterError("读取 WAN 状态被跳回登录页，会话失效")
        return r.text

    async def get_status(self) -> dict:
        async with self._client() as cli:
            await self._login(cli)
            text = await self._wan_xml(cli)
        block, inst = "", ""
        for tag in ("OBJ_ETHWANCPPP_ID", "OBJ_ETHWANCIP_ID"):
            found = _zte_block(text, tag)
            if found:
                block, inst = found, tag
                break
        if not block:
            raise AdapterError(
                "路由器没有返回 WAN 接口信息：可能工作在桥接模式（此时拨号在光猫上），"
                "或者上网方式未配置"
            )
        wan4 = _zte_val(block, "IPAddress") or None
        conn = _zte_val(block, "ConnStatus")
        wan6 = _zte_val(block, "GUA") or None
        return {
            "up": conn.lower() == "connected" or bool(wan4),
            "wan4": wan4,
            "wan6": wan6,
            "raw": {
                "instance": inst,
                "conn_status": conn,
                "ip": wan4,
                "gateway": _zte_val(block, "GateWay"),
                "mask": _zte_val(block, "SubnetMask"),
                "uplink_sec": _zte_val(block, "UpTime"),
                "mode": _zte_val(block, "TransType"),
                "error": _zte_val(block, "ConnError"),
            },
        }

    async def redial(self) -> None:
        inst = self.c.get("iface") or "wan1"
        async with self._client() as cli:
            await self._login(cli)
            try:
                r = await cli.post(
                    self.base + self.WAN_PATH,
                    data={"IF_ACTION": "PPPONRECONNECT", "WAN_INST": inst},
                )
            except httpx.HTTPError as exc:
                raise AdapterError(f"重拨请求发送失败：{exc}") from exc
        text = r.text.lstrip()
        if text.startswith("<!") or text[:15].lower().startswith("<html"):
            raise AdapterError("重拨被拒绝：会话失效或 WAN_INST 不对（一般填 wan1）")
        if "IF_ERRORSTR" in text and "SUCC" not in text.upper():
            err = _zte_val(text, "IF_ERRORSTR") or "未知错误"
            raise AdapterError(f"路由器返回重拨失败：{err}")


# ----------------------------------------------------------------------------
# 固件自动识别：给一个地址，判断该用哪个适配器
# ----------------------------------------------------------------------------

TYPE_LABEL = {
    "zte": "中兴原厂固件（网页接口）",
    "ubus": "OpenWrt ubus（HTTP JSON-RPC）",
    "ssh": "OpenWrt SSH",
    "http": "自定义 HTTP 接口（兜底）",
}

# 首页标题里出现这些词，基本能定性
ZTE_TITLE_HINTS = ("中兴", "zte", "天翼", "智能网关", "smart gateway")
OPENWRT_TITLE_HINTS = ("luci", "openwrt", "immortalwrt", "qwrt", "lede")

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


async def _probe_zte(host: str, port: int) -> dict:
    """中兴的登录令牌接口：能返回带 logintoken 的 JSON 就是它。"""
    url = f"http://{host}:{port}{ZteAdapter.TOKEN_PATH}&_={int(time.time() * 1000)}"
    out: dict[str, Any] = {"ok": False}
    try:
        async with httpx.AsyncClient(
            timeout=4, follow_redirects=True, headers={"User-Agent": _UA}
        ) as cli:
            r = await cli.get(url)
            data = r.json()
        if isinstance(data, dict) and ("logintoken" in data or "_sessionToken" in data):
            out["ok"] = True
            out["has_token"] = bool(data.get("logintoken"))
    except (httpx.HTTPError, ValueError):
        pass
    return out


async def _probe_ubus(host: str, port: int) -> dict:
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


async def _probe_ssh(host: str, port: int, timeout: float = 3.5) -> dict:
    """读 SSH banner，dropbear 说明是 OpenWrt 系，OpenSSH 只能说能登录。"""
    out: dict[str, Any] = {"open": False, "banner": ""}
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
        banner = await asyncio.wait_for(reader.readline(), 3)
        out["open"] = True
        out["banner"] = banner.decode("utf-8", "ignore").strip()[:80]
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
    return out


async def detect_router(host: str, http_port: int = 80, ssh_port: int = 22) -> dict:
    """并行探四条线索，按可信度排序给出推荐适配器。

    判定优先级（先命中先用）：
        1. 中兴令牌接口返回 JSON         → zte  95
        2. /ubus 返回 JSON-RPC           → ubus 90
        3. 首页标题含中兴/天翼关键词     → zte  80
        4. 标题像 LuCI 或 SSH banner 是 dropbear → ssh 70
        5. SSH 端口开着（其他固件）      → ssh 55
        6. 只有网页连得上                → http 40（兜底，需自己填接口）
    """
    host = _norm_host(host)
    if not host:
        raise AdapterError("先填路由器地址（例如 192.168.5.1）")

    try:
        http_port = int(http_port or 80)
    except (TypeError, ValueError):
        http_port = 80
    try:
        ssh_port = int(ssh_port or 22)
    except (TypeError, ValueError):
        ssh_port = 22

    web, zte, ubus, ssh = await asyncio.gather(
        _probe_web(host, http_port),
        _probe_zte(host, http_port),
        _probe_ubus(host, http_port),
        _probe_ssh(host, ssh_port),
    )

    title = web.get("title") or ""
    low = title.lower()
    evidence: list[str] = []
    kind: str | None = None
    conf = 0

    if zte.get("ok"):
        kind, conf = "zte", 95
        evidence.append("登录令牌接口返回了 JSON（logintoken）")
    if ubus.get("ok"):
        evidence.append("POST /ubus 返回 JSON-RPC")
        if kind is None:
            kind, conf = "ubus", 90
    if kind is None and any(k in low for k in ZTE_TITLE_HINTS):
        kind, conf = "zte", 80
        evidence.append(f"首页标题「{title}」")
    if kind is None and (
        any(k in low for k in OPENWRT_TITLE_HINTS)
        or "dropbear" in (ssh.get("banner") or "").lower()
    ):
        kind, conf = "ssh", 70
        evidence.append(
            "SSH banner 是 dropbear" if "dropbear" in (ssh.get("banner") or "").lower()
            else f"首页标题「{title}」"
        )
    if kind is None and ssh.get("open"):
        kind, conf = "ssh", 55
        evidence.append(f"SSH 端口 {ssh_port} 可登录（{ssh.get('banner') or '无 banner'}）")
    if kind is None and web.get("reachable"):
        kind, conf = "http", 40
        evidence.append("网页后台可达，但没有 ubus / 中兴令牌 / SSH，需要自定义接口")

    if kind is None:
        reason = web.get("error") or "端口不通"
        raise AdapterError(
            f"{host}:{http_port} 未识别到可用的接入方式（{reason}）。"
            "确认地址正确、容器所在网段能访问到路由器"
        )

    # 各固件的常见默认值，前端只在字段为空时填，不覆盖用户已输入的账号密码
    if kind == "zte":
        suggest = {"iface": "wan1", "username": "admin", "password_note": "明文管理密码"}
    elif kind == "ubus":
        suggest = {"iface": "wan", "username": "root", "password_note": "路由器登录密码"}
    elif kind == "ssh":
        suggest = {"iface": "wan", "username": "root", "password_note": "路由器登录密码"}
    else:
        suggest = {"iface": "wan", "username": "", "password_note": "自定义接口不需要账号"}

    return {
        "ok": True,
        "host": host,
        "type": kind,
        "label": TYPE_LABEL[kind],
        "confidence": conf,
        "title": title,
        "evidence": evidence,
        "suggest": suggest,
        "http_port": http_port,
        "ssh_port": ssh_port,
        "detail": {"web": web, "zte": zte, "ubus": ubus, "ssh": ssh},
    }


def get_adapter(cfg: dict):
    kind = (cfg.get("type") or "ubus").lower()
    if kind == "zte":
        return ZteAdapter(cfg)
    if kind == "ubus":
        return UbusAdapter(cfg)
    if kind == "ssh":
        return SshAdapter(cfg)
    if kind == "http":
        return HttpAdapter(cfg)
    raise AdapterError(f"未知的适配器类型：{kind}")
