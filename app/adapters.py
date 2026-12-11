"""路由器适配器层。

统一暴露两个能力：
    get_status() -> {"up": bool, "wan4": str|None, "wan6": str|None, "raw": Any}
    redial()     -> None

只支持两种接入方式：
    zte   中兴原厂固件（巡天 / 天翼网关），网页登录后调 PPPONRECONNECT 重拨
    ubus  OpenWrt / QWRT / 类 OpenWrt 固件，走 HTTP JSON-RPC，不需要装任何东西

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

log = logging.getLogger("publicip-guard.adapters")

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


def _zte_block(text: str, tag: str) -> str | None:
    """截出 <tag>...</tag> 的第一段内容。

    真机的标签常带属性（如 ``<OBJ_ETHWANCPPP_ID InstID="1">``），
    所以必须允许 \b[^>]*，写死成无属性形式会整段匹配不到、WAN 被误判成"空"。
    """
    m = re.search(rf"<{tag}\b[^>]*>(.*?)</{tag}>", text, re.S)
    return m.group(1) if m else None


def _zte_val(block: str, field: str) -> str:
    """取 <field>值</field>，允许标签带属性、值两侧有空白。"""
    m = re.search(rf"<{field}\b[^>]*>\s*([^<]*?)\s*</{field}>", block, re.S)
    return m.group(1).strip() if m else ""


def _zte_any_ipv4(text: str) -> str | None:
    """兜底：整篇里找第一个 <IPAddress>。"""
    m = re.search(r"<IPAddress\b[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</IPAddress>", text, re.S)
    return m.group(1) if m else None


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
    # 会话数超上限时先抢占一个旧会话再登录（前端点「提交」走的就是这支）
    PREEMPT_PATH = "/?_type=loginData&_tag=login_preempt"
    # 主动登出，把会话名额还回去；不登出的话每次检测都占一个，几轮就满
    LOGOUT_PATH = "/?_type=vueData&_tag=vue_logout_data"

    def __init__(self, cfg: dict):
        self.c = cfg
        # 登录响应里的 sess_token（失败时也会非空，不能拿来判成功）
        self._sess = ""
        # 令牌接口返回的 _sessionToken，也就是前端拦截器里的 g_sessionTmpToken。
        # 重拨等 POST 必须用这一颗：实测用 sess_token 会被固件忽略，
        # 固件仍回 IF_ERRORSTR=SUCC（那是页面自带字段），但 PPPoE 完全没断。
        self._tmp = ""

    @property
    def base(self) -> str:
        port = self.c.get("http_port") or 80
        return f"http://{self.c['host']}:{port}"

    @property
    def origin(self) -> str:
        """浏览器里的 window.origin 写法：80 端口不带后缀。

        实测这台固件会对 Origin 做字符串比对，写成 http://ip:80 会被判「页面过期」。
        """
        port = int(self.c.get("http_port") or 80)
        host = self.c["host"]
        return f"http://{host}" if port == 80 else f"http://{host}:{port}"

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=15,
            follow_redirects=True,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                # 巡天固件对登录 POST 做 CSRF 校验：缺 Referer / Origin 会回「页面过期」
                "Referer": self.origin + "/",
                "Origin": self.origin,
                "X-Requested-With": "XMLHttpRequest",
            },
        )

    async def _get(self, cli: httpx.AsyncClient, path: str) -> httpx.Response:
        # 绝对不能在查询串后面追加任何参数（含 &_=时间戳 这种防缓存写法）：
        # 固件按 _type + _tag 严格路由，多一个参数直接回 404，实测 2026-12-11 复现。
        url = f"{self.base}{path}"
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

    @staticmethod
    def _login_result(resp: httpx.Response) -> tuple:
        """解析登录响应，返回 (错误类型, 锁定秒数, 服务端原文, sess_token)。

        实测密码错时的原始响应：
            {"lockingTime":-1,"sess_token":"8936...","promptMsg":"",
             "loginErrMsg":"密码错误，请重新输入","loginErrType":"e_invalid_user_pwd"}

        两个踩过的坑：
        1. 失败时 sess_token 也可能非空，所以「拿到 sess_token」不等于登录成功；
           只有既没有 loginErrType、也没有 loginErrMsg 才算成功。
        2. 未锁定时 lockingTime 是 -1，锁定中才是剩余秒数（正数）。
        """
        try:
            data = resp.json() or {}
        except ValueError:
            return "e_not_json", 0, resp.text[:120], ""
        if not isinstance(data, dict):
            return "e_not_json", 0, resp.text[:120], ""
        err = str(data.get("loginErrType") or "")
        try:
            wait = int(data.get("lockingTime") or -1)
        except (TypeError, ValueError):
            wait = -1
        msg = str(data.get("loginErrMsg") or data.get("promptMsg") or "")
        return err, max(wait, 0), msg, str(data.get("sess_token") or "")

    # 固件能正常返回的登录错误码，其余一律视为固件异常
    KNOWN_LOGIN_ERR = {
        "",
        "e_csrf_check_fail",
        "e_login_locked_tips",
        "e_invalid_user_pwd",
        "e_exceed_max_user_preempt",
    }

    @staticmethod
    def _preempt_sessid(text: str, data: Any) -> str:
        """从「会话已满」的回包里抠出要抢占的 preempt_sessid。

        固件有两种回包形态：JSON 里带字段，或者整段 XML 的 <LOGIN_PREEMPT_ID> 块。
        两种都试，取到就返回，取不到返回空串。
        """
        if isinstance(data, dict):
            for key in ("preempt_sessid", "preemptSessid", "sessid", "sess_id"):
                val = data.get(key)
                if isinstance(val, (str, int)) and str(val):
                    return str(val)
            node = data.get("LOGIN_PREEMPT_ID") or data.get("login_preempt_id")
            if isinstance(node, dict):
                for key in ("preempt_sessid", "sessid"):
                    if node.get(key):
                        return str(node[key])
            if isinstance(node, list):
                for item in node:
                    if isinstance(item, dict) and item.get("preempt_sessid"):
                        return str(item["preempt_sessid"])
        for pattern in (
            r"<preempt_sessid>\s*([^<\s]+)\s*</preempt_sessid>",
            r'name="preempt_sessid"\s+value="?([^"\s/>]+)',
            r"<ParaName>preempt_sessid</ParaName>\s*<ParaValue>\s*([^<\s]+)\s*</ParaValue>",
            r"preempt_sessid[\"'\s]*[:=]\s*[\"']?([0-9A-Za-z_\-]{6,})",
        ):
            m = re.search(pattern, text, re.I)
            if m:
                return m.group(1)
        return ""

    async def _preempt(self, cli: httpx.AsyncClient, sessid: str, tmp: str) -> bool:
        """抢占指定会话。成功返回 True。"""
        try:
            r = await cli.post(
                self.base + self.PREEMPT_PATH,
                data={
                    "preempt_sessid": sessid,
                    "action": "preempt",
                    # 拦截器给所有 POST 追加的令牌
                    "_sessionTOKEN": tmp,
                },
            )
        except httpx.HTTPError:
            return False
        text = r.text or ""
        if "IF_ERRORSTR" in text and "SUCC" not in text.upper():
            return False
        # 抢占了别人的会话后，自己的登录态要重新建立，所以这里只看请求是否被受理
        return not text.lstrip().lower().startswith("<html")

    async def _logout(self, cli: httpx.AsyncClient) -> None:
        """主动登出。失败无所谓，纯粹是为了不把会话名额占满。"""
        try:
            await cli.post(
                self.base + self.LOGOUT_PATH,
                data={"IF_LogOff": "1", "_sessionTOKEN": self._tmp},
            )
        except Exception:  # noqa: BLE001 登出失败不应该影响主流程
            pass

    async def _login_once(self, cli: httpx.AsyncClient, user: str, raw_pwd: str):
        """取令牌 + 提交一次登录，返回 (错误码, 锁定秒数, 错误文案, sess_token, tmp, 响应)。"""
        r = await self._get(cli, self.TOKEN_PATH)
        try:
            info = r.json() or {}
        except ValueError as exc:
            raise AdapterError(
                f"取登录令牌失败：返回的不是 JSON（原文 {' '.join(r.text.split())[:120]}），"
                "可能不是中兴固件"
            ) from exc
        token = str(info.get("logintoken") or "")
        tmp = str(info.get("_sessionToken") or "")
        if not token:
            raise AdapterError(
                "取登录令牌失败：响应里没有 logintoken，可能不是中兴固件或固件已改版"
            )

        pwd = hashlib.sha256((raw_pwd + token).encode()).hexdigest()
        resp = await cli.post(
            self.base + self.LOGIN_PATH,
            data={
                "Username": user,
                "Password": pwd,
                "action": "login",
                "Frm_Logintoken": "",
                "captchaCode": "",
                # 官方前端给所有 POST 追加的字段，缺了会被判「页面过期」
                "_sessionTOKEN": tmp,
            },
        )
        err, wait, msg, sess = self._login_result(resp)
        try:
            data = resp.json()
        except ValueError:
            data = None
        return err, wait, msg, sess, tmp, resp, data

    async def _login(self, cli: httpx.AsyncClient) -> None:
        """登录。请求体末尾必须带 _sessionTOKEN，否则固件判「页面过期」。

        完整流程是对着官方前端 app.js 的登录函数 + 全局 axios 拦截器还原的：
            GET  /?_type=loginsceneData&_tag=login_token_json
                 → {"logintoken":"...","_sessionToken":"..."}
            POST /?_type=loginData&_tag=login_entry
                 Username=admin&Password=sha256(明文+logintoken)&action=login
                 &Frm_Logintoken=&captchaCode=&_sessionTOKEN=<_sessionToken>

        拦截器那段原文是：`t+="_sessionTOKEN="+g_sessionTmpToken`，
        对所有 POST 都生效，不只是登录。
        """
        user = self.c.get("username") or "admin"
        raw_pwd = self.c.get("password") or ""
        if not raw_pwd:
            raise AdapterError("还没填路由器管理密码（填管理后台的登录密码明文）")

        # 固件偶尔会吐一个谁也没见过的 loginErrType，那多半是它自己的 web 服务抽风
        # 而不是我们的参数错。这种情况换新令牌重试，并把原始响应打进日志便于定位。
        for attempt in (1, 2, 3):
            err, wait, msg, sess, tmp, resp, data = await self._login_once(cli, user, raw_pwd)

            # 会话数已满：先抢占一个旧会话，再重新登录（要放在「已知错误码」判断之前）
            if err == "e_exceed_max_user_preempt" or "LOGIN_PREEMPT_ID" in (resp.text or ""):
                sessid = self._preempt_sessid(resp.text or "", data)
                if not sessid:
                    raise AdapterError(
                        "中兴路由器登录被拒：同时登录的会话数已达上限"
                        "（固件回 e_exceed_max_user_preempt），且回包里没带可抢占的会话 ID。"
                        "请先在浏览器里退出路由器后台，或等旧会话超时后再试"
                    )
                log.warning("巡天会话数已满，抢占会话 %s 后重试登录", sessid)
                if await self._preempt(cli, sessid, tmp):
                    continue
                raise AdapterError(
                    "中兴路由器登录被拒：会话数已达上限，抢占旧会话失败。"
                    "请先在浏览器里退出路由器后台再试"
                )

            if err in self.KNOWN_LOGIN_ERR:
                break
            log.warning(
                "巡天登录返回未预期结果（第 %s 次）：loginErrType=%s loginErrMsg=%s 原始响应=%s",
                attempt, err, msg, resp.text[:400],
            )
            if attempt < 3:
                await asyncio.sleep(2)

        if err == "e_csrf_check_fail":
            raise AdapterError(
                "中兴路由器拒绝了这次登录（页面过期 / CSRF 校验失败）："
                "请求头或会话令牌没带上，可先用浏览器登录一次确认后台能进"
            )
        if wait > 0 or err == "e_login_locked_tips":
            raise AdapterError(
                f"中兴路由器因连续登录失败被临时锁定，需等待约 {wait or 60} 秒；"
                "锁定期间任何登录都会失败，请稍后再点检查"
            )
        if err or msg:
            detail = msg or err
            extra = ""
            if err not in self.KNOWN_LOGIN_ERR:
                # 把固件原话带出来，否则界面上只剩一个 e_xxx，等于没信息
                raw = re.sub(r"\s+", " ", resp.text)[:200]
                extra = f"（固件原始响应：{raw}）"
            raise AdapterError(
                f"中兴路由器登录失败（用户名 {user}）：{detail}{extra}。"
                "密码要填管理后台的登录密码明文，不要填 Wi-Fi 密码"
            )
        # 既无错误码也无错误文案，才算真登录成功
        self._sess = sess or tmp
        # POST 类请求（重拨）用这颗令牌，实测只有它能触发真实重拨
        self._tmp = tmp

    async def _wan_xml(self, cli: httpx.AsyncClient) -> str:
        r = await self._get(cli, self.WAN_PATH)
        if not self._looks_like_xml(r.text):
            raise AdapterError("读取 WAN 状态被跳回登录页，会话失效")
        return r.text

    async def get_status(self) -> dict:
        async with self._client() as cli:
            try:
                await self._login(cli)
                text = await self._wan_xml(cli)
            finally:
                # 巡天对同时登录的会话数有上限，不登出的话每轮检测都占一个名额，
                # 攒够了就回 e_exceed_max_user_preempt（登录直接被拒）
                await self._logout(cli)
        block, inst = "", ""
        for tag in ("OBJ_ETHWANCPPP_ID", "OBJ_ETHWANCIP_ID"):
            found = _zte_block(text, tag)
            if found:
                block, inst = found, tag
                break
        if not block:
            # 兜底：整篇里直接找 IPAddress，避免标签带属性/结构变化时把「空」当成没拨号
            fallback_ip = _zte_any_ipv4(text)
            if fallback_ip:
                return {
                    "up": True,
                    "wan4": fallback_ip,
                    "wan6": None,
                    "raw": {"instance": "fallback", "conn_status": "", "ip": fallback_ip},
                }
            raise AdapterError(
                "路由器没有返回 WAN 接口信息：可能工作在桥接模式（此时拨号在光猫上）、"
                "上网方式未配置，或固件改版换了标签名"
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
                    data={
                        "IF_ACTION": "PPPONRECONNECT",
                        "WAN_INST": inst,
                        # 必须是 _sessionToken（g_sessionTmpToken），不是 sess_token
                        "_sessionTOKEN": self._tmp,
                    },
                )
            except httpx.HTTPError as exc:
                raise AdapterError(f"重拨请求发送失败：{exc}") from exc
            finally:
                await self._logout(cli)
        text = r.text.lstrip()
        if text.startswith("<!") or text[:15].lower().startswith("<html"):
            raise AdapterError("重拨被拒绝：会话失效或 WAN_INST 不对（一般填 wan1）")
        # 重要：固件对有效和无效的重拨请求都可能回 IF_ERRORSTR=SUCC（页面自带字段），
        # 所以这里不能据此判断成功，真正的判据是重拨之后再读一次 WAN IP 有没有变。
        if "IF_ERRORSTR" in text and "SUCC" not in text.upper():
            err = _zte_val(text, "IF_ERRORSTR") or "未知错误"
            raise AdapterError(f"路由器返回重拨失败：{err}")


# ----------------------------------------------------------------------------
# 固件自动识别：给一个地址，判断该用哪个适配器
# ----------------------------------------------------------------------------

TYPE_LABEL = {
    "zte": "中兴原厂固件（网页接口）",
    "ubus": "OpenWrt ubus（HTTP JSON-RPC）",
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
    # URL 必须原样，多带 &_=时间戳 之类的参数固件直接 404，会漏判成「不是中兴」
    url = f"http://{host}:{port}{ZteAdapter.TOKEN_PATH}"
    out: dict[str, Any] = {"ok": False}
    try:
        # 带 Referer / X-Requested-With 更贴近浏览器（实测这两颗头不是必要条件，
        # 但带上不会出错，能避开部分固件版本的来源校验）
        async with httpx.AsyncClient(
            timeout=4,
            follow_redirects=True,
            headers={
                "User-Agent": _UA,
                "Referer": f"http://{host}:{port}/",
                "X-Requested-With": "XMLHttpRequest",
            },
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

    web, zte, ubus = await asyncio.gather(
        _probe_web(host, http_port),
        _probe_zte(host, http_port),
        _probe_ubus(host, http_port),
    )

    title = web.get("title") or ""
    low = title.lower()
    evidence: list[str] = []
    kind: str | None = None
    conf = 0

    if zte.get("ok"):
        kind, conf = "zte", 95
        evidence.append("中兴登录令牌接口返回了带 logintoken 的 JSON")
    if ubus.get("ok"):
        evidence.append("POST /ubus 返回 JSON-RPC")
        if kind is None:
            kind, conf = "ubus", 90
    if kind is None and any(k in low for k in ZTE_TITLE_HINTS):
        kind, conf = "zte", 80
        evidence.append(f"首页标题「{title}」")
    if kind is None and any(k in low for k in OPENWRT_TITLE_HINTS):
        kind, conf = "ubus", 70
        evidence.append(f"首页标题「{title}」")

    if kind is None:
        reason = web.get("error") or "两个接口都没响应"
        raise AdapterError(
            f"{host}:{http_port} 既不是中兴原厂固件（无登录令牌接口），"
            f"也不是 OpenWrt（无 ubus）：{reason}"
        )

    if kind == "zte":
        suggest = {"iface": "wan1", "username": "admin", "password_note": "管理后台登录密码明文"}
    else:
        suggest = {"iface": "wan", "username": "root", "password_note": "路由器登录密码"}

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
        "detail": {"web": web, "zte": zte, "ubus": ubus},
    }


def get_adapter(cfg: dict):
    kind = (cfg.get("type") or "zte").lower()
    if kind == "zte":
        return ZteAdapter(cfg)
    if kind == "ubus":
        return UbusAdapter(cfg)
    raise AdapterError(f"未知的接入方式：{kind}（只支持 zte / ubus）")
