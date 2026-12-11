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


def _zte_params(block: str) -> dict:
    """把 <ParaName>X</ParaName><ParaValue>Y</ParaValue> 解析成字典。

    这是巡天 E2631（SoftwareVer V1.0.0.8B8.8000）WAN 数据的真实形态：
    IPAddress、ConnStatus、Gua1 这些都是 ParaName 的值，不是标签名。
    早先按 <IPAddress>...</IPAddress> 去取值，必然全部读成空，
    界面就显示成「WAN IPv4 —、判定拨号未上线」，实测 2026-12-12 用真机 XML 确认。
    """
    out: dict[str, str] = {}
    for m in re.finditer(
        r"<ParaName>\s*([^<]*?)\s*</ParaName>\s*<ParaValue>\s*([^<]*?)\s*</ParaValue>",
        block,
        re.S,
    ):
        out[m.group(1)] = m.group(2)
    return out


def _zte_get(block: str, params: dict, *names: str) -> str:
    """按顺序取值：先查 ParaName 字典，再兼容老固件的直白标签写法。"""
    for name in names:
        val = params.get(name)
        if val:
            return val
        val = _zte_val(block, name)
        if val:
            return val
    return ""


def _first_global_ipv6(*values: str) -> str | None:
    """从若干候选字符串里挑第一个全球 IPv6（跳过 ::、fe80:: 这类）。"""
    for val in values:
        if not val:
            continue
        try:
            ip = ipaddress.ip_address(val.split("/")[0])
        except ValueError:
            continue
        if ip.version == 6 and not ip.is_link_local and not ip.is_loopback:
            return str(ip)
    return None


def _zte_any_ipv4(text: str) -> str | None:
    """兜底：整篇里找第一个 IPAddress（标签式或 ParaName 式都认）。"""
    m = re.search(r"<IPAddress\b[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</IPAddress>", text, re.S)
    if m:
        return m.group(1)
    m = re.search(
        r"<ParaName>\s*IPAddress\s*</ParaName>\s*<ParaValue>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</ParaValue>",
        text,
        re.S,
    )
    return m.group(1) if m else None


class ZteAdapter:
    """中兴原厂固件（巡天、天翼网关等）适配器，走网页接口，不需要 SSH。

    流程：
        1. GET  /?_type=loginsceneData&_tag=login_token_json  拿 logintoken
        2. POST /?_type=loginData&_tag=login_entry            Password = sha256(明文密码 + logintoken)
        3. GET  /?_type=hiddenData&_tag=vue_userif_data       会话体检（会话数满时这里出 LOGIN_PREEMPT_ID）
        4. GET  /?_type=vueData&_tag=home_internetreg_lua     读 WAN 状态（XML）
           POST 同一地址 IF_ACTION=PPPONRECONNECT&WAN_INST=wan1  触发重新拨号
    """

    TOKEN_PATH = "/?_type=loginsceneData&_tag=login_token_json"
    LOGIN_PATH = "/?_type=loginData&_tag=login_entry"
    WAN_PATH = "/?_type=vueData&_tag=home_internetreg_lua"
    # 会话体检：前端登录成功后紧接着读的就是这支
    USERIF_PATH = "/?_type=hiddenData&_tag=vue_userif_data"
    # 会话数超上限时抢占一个旧会话（前端点「提交」走的就是这支）
    PREEMPT_PATH = "/?_type=loginData&_tag=login_preempt"
    # 主动登出，把会话名额还回去；不登出的话每次检测都占一个，几轮就满
    LOGOUT_PATH = "/?_type=vueData&_tag=vue_logout_data"
    # 重启设备。接口名是从前端 app.js 的 getDeviceRestartLua() 里挖出来的，
    # 注意别和 vue_dereset_data 搞混 —— 那是恢复出厂设置，IF_ACTION=Reset。
    RESTART_PATH = "/?_type=vueData&_tag=vue_derestart_data"

    def __init__(self, cfg: dict):
        self.c = cfg
        # 登录响应里的 sess_token（失败时也会非空，不能拿来判成功）
        self._sess = ""
        # 令牌接口返回的 _sessionToken，只够登录那一步用
        self._tmp = ""
        # 写操作（重拨 / 抢占 / 登出）真正的令牌：vue_userif_data 回包里的
        # <LUA_SESSION_TOKEN><ParaName>sessionTmpToken</ParaName>。
        # 2026-12-12 真机定论：登录回包的 sess_token 和它是两颗不同的值，
        # 拿 sess_token 去写，固件回 IF_ERRORID=-1452「页面过期，请刷新后重试。」
        # 换 sessionTmpToken 后同一条重拨请求回 IF_ERRORSTR=SUCC，5 秒内 PPPoE 真断链、
        # UpTime 归零、IP 由 171.37.0.121 变成 171.36.228.154。
        self._wtok = ""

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

    @staticmethod
    def _login_ok(data: Any) -> bool:
        """判断登录响应是否代表「登录成功」。

        对着官方前端 app.js 的 oa() 还原：
            e.login_need_refresh ? "success" : ...
        即 login_need_refresh:true 就是成功。真机在「会话数已满」时返回的
            {"login_need_refresh":true,"sess_token":"...","loginErrType":"e_exceed_max_user_preempt"}
        也是成功（只是会话处于待抢占状态），所以绝不能把 e_exceed_max_user_preempt
        当致命错误——那样永远登不上来。
        """
        if not isinstance(data, dict):
            return False
        if data.get("login_need_refresh"):
            return True
        return not data.get("loginErrType") and not data.get("loginErrMsg")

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
        """从「会话数已满」的响应里抠出要抢占的 preempt_sessid。

        真机回包（vue_userif_data）实测长这样：
            <LOGIN_PREEMPT_ID><Instance><ParaName>preempt_sessid</ParaName>
            <ParaValue>0338e823d761...1105</ParaValue>...
        所以主路径是 ParaName 字典，其余写法只是兜底。
        """
        block = _zte_block(text or "", "LOGIN_PREEMPT_ID")
        if block:
            val = _zte_params(block).get("preempt_sessid")
            if val:
                return val
        if isinstance(data, dict):
            for key in ("preempt_sessid", "preemptSessid", "sessid", "sess_id"):
                val = data.get(key)
                if isinstance(val, (str, int)) and str(val):
                    return str(val)
        for pattern in (
            r"<preempt_sessid>\s*([^<\s]+)\s*</preempt_sessid>",
            r'name="preempt_sessid"\s+value="?([^"\s/>]+)',
            r"preempt_sessid[\"'\s]*[:=]\s*[\"']?([0-9A-Za-z_\-]{6,})",
        ):
            m = re.search(pattern, text or "", re.I)
            if m:
                return m.group(1)
        return ""

    async def _userif(self, cli: httpx.AsyncClient) -> str:
        """读会话体检接口（就是登录后前台立刻拉的那支），顺手换掉写操作用令牌。"""
        r = await self._get(cli, self.USERIF_PATH)
        if not self._looks_like_xml(r.text):
            raise AdapterError("读取会话状态被跳回登录页，登录没有真正生效")
        tok = self._parse_write_token(r.text)
        if tok:
            self._wtok = tok
        return r.text

    @staticmethod
    def _parse_write_token(text: str) -> str:
        """从 vue_userif_data 里抠写操作用令牌 sessionTmpToken。

        真机回包：
            <LUA_SESSION_TOKEN><Instance><ParaName>sessionTmpToken</ParaName>
            <ParaValue>842588959346199995512332</ParaValue></Instance></LUA_SESSION_TOKEN>
        """
        m = re.search(
            r"<LUA_SESSION_TOKEN>\s*<Instance>\s*<ParaName>\s*sessionTmpToken\s*</ParaName>\s*"
            r"<ParaValue>\s*([^<\s]+)\s*</ParaValue>",
            text or "",
        )
        return m.group(1) if m else ""

    @property
    def _write_token(self) -> str:
        """写请求用哪颗令牌：优先 userif 里的 sessionTmpToken，退化为登录令牌。"""
        return self._wtok or self._tmp

    async def _preempt(self, cli: httpx.AsyncClient, sessid: str) -> bool:
        """抢占指定会话。成功返回 True。

        真机成功回包：{"loginErrType":"","login_need_refresh":true}（45 字符），
        之后 vue_userif_data 里的 <LOGIN_PREEMPT_ID> 块消失、出现 <OBJ_USERIF_ID>。
        """
        try:
            r = await cli.post(
                self.base + self.PREEMPT_PATH,
                data={
                    "preempt_sessid": sessid,
                    "action": "preempt",
                    # 拦截器给所有 POST 追加的令牌（写操作要用 userif 里的那颗）
                    "_sessionTOKEN": self._write_token,
                },
            )
        except httpx.HTTPError:
            return False
        text = (r.text or "").strip()
        if text.lower().startswith("<html"):
            return False
        if "IF_ERRORSTR" in text and "SUCC" not in text.upper():
            return False
        return True

    async def _ensure_session(self, cli: httpx.AsyncClient) -> None:
        """确认会话真的能用了，必要时抢占一个旧会话。

        巡天对同时登录的会话数有上限。满的时候登录依然会成功返回
        login_need_refresh:true，但这场会话是「待抢占」状态，读 WAN 会被拒。
        判据只有一个：vue_userif_data 里是否出现 <LOGIN_PREEMPT_ID> 块。
        """
        for _ in range(3):
            text = await self._userif(cli)
            if "<LOGIN_PREEMPT_ID" not in text:
                return
            block = _zte_block(text, "LOGIN_PREEMPT_ID") or ""
            params = _zte_params(block)
            sessid = params.get("preempt_sessid") or self._preempt_sessid(text, None)
            if not sessid:
                raise AdapterError(
                    "中兴路由器同时登录的会话数已达上限，且回包里没有可抢占的会话 ID："
                    "请先在浏览器里退出路由器后台再试"
                )
            who = params.get("preempt_ip") or params.get("preempt_mac") or "未知设备"
            log.warning("巡天会话数已满，抢占 %s 上的旧会话后继续", who)
            if not await self._preempt(cli, sessid):
                raise AdapterError(
                    f"中兴路由器会话数已达上限，抢占 {who} 上的旧会话失败："
                    "请先在浏览器里退出路由器后台再试"
                )
        # 抢占后仍然报满，说明被别的会话反复顶掉
        raise AdapterError(
            "中兴路由器会话数一直处于占满状态，抢占三次仍未成功："
            "请先在浏览器里退出路由器后台，或调大检测间隔"
        )

    async def _logout(self, cli: httpx.AsyncClient) -> None:
        """主动登出。失败无所谓，纯粹是为了不把会话名额占满。"""
        try:
            await cli.post(
                self.base + self.LOGOUT_PATH,
                data={"IF_LogOff": "1", "_sessionTOKEN": self._write_token},
            )
        except Exception:  # noqa: BLE001 登出失败不应该影响主流程
            pass

    async def _login_once(self, cli: httpx.AsyncClient, user: str, raw_pwd: str):
        """取令牌 + 提交一次登录，返回 (错误码, 锁定秒数, 错误文案, sess_token, tmp, 响应, JSON)。"""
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

        last = None
        # 固件偶尔会吐一个谁也没见过的 loginErrType，那多半是它自己的 web 服务抽风
        # 而不是我们的参数错。这种情况换新令牌重试，并把原始响应打进日志便于定位。
        for attempt in (1, 2, 3):
            err, wait, msg, sess, tmp, resp, data = await self._login_once(cli, user, raw_pwd)
            last = (err, wait, msg, sess, tmp, resp, data)

            if self._login_ok(data):
                self._sess = sess or tmp
                # 登录那一步用的令牌，仅作为写令牌的退化兜底
                self._tmp = tmp
                # 会话数满时会话是「待抢占」状态，这里顺手抢掉，否则后面读 WAN 会被拒
                await self._ensure_session(cli)
                return

            if err == "e_csrf_check_fail":
                raise AdapterError(
                    "中兴路由器拒绝了这次登录（页面过期 / CSRF 校验失败）："
                    "请求头或会话令牌没带上，可先用浏览器登录一次确认后台能进"
                )
            if err == "e_login_locked_tips" or wait > 0:
                raise AdapterError(
                    f"中兴路由器因连续登录失败被临时锁定，需等待约 {wait or 60} 秒；"
                    "锁定期间任何登录都会失败，请稍后再点检查"
                )
            if err in self.KNOWN_LOGIN_ERR:
                break
            log.warning(
                "巡天登录返回未预期结果（第 %s 次）：loginErrType=%s loginErrMsg=%s 原始响应=%s",
                attempt, err, msg, resp.text[:400],
            )
            if attempt < 3:
                await asyncio.sleep(2)

        err, wait, msg, sess, tmp, resp, data = last
        detail = msg or err or "未知错误"
        extra = ""
        if err not in self.KNOWN_LOGIN_ERR:
            # 把固件原话带出来，否则界面上只剩一个 e_xxx，等于没信息
            raw = re.sub(r"\s+", " ", resp.text)[:200]
            extra = f"（固件原始响应：{raw}）"
        raise AdapterError(
            f"中兴路由器登录失败（用户名 {user}）：{detail}{extra}。"
            "密码要填管理后台的登录密码明文，不要填 Wi-Fi 密码"
        )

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
            if "ConnStatus" in text:
                # 拨号正在重连：PPPoE 块还没建起来，界面显示「正在重连」比报错更准确
                return {
                    "up": False,
                    "wan4": None,
                    "wan6": None,
                    "raw": {
                        "instance": "none",
                        "conn_status": "Reconnecting",
                        "note": "拨号正在重连",
                    },
                }
            raise AdapterError(
                "路由器没有返回 WAN 接口信息：可能工作在桥接模式（此时拨号在光猫上）、"
                "上网方式未配置，或固件改版换了标签名"
            )

        params = _zte_params(block)
        wan4 = _zte_get(block, params, "IPAddress") or _zte_any_ipv4(text) or None
        conn = _zte_get(block, params, "ConnStatus")
        # 巡天 IPv6 在 PPP 块里叫 Gua1（不是 GUA），另有 Pd 是下发的 PD 前缀
        wan6 = _first_global_ipv6(
            _zte_get(block, params, "Gua1"),
            _zte_get(block, params, "GUA"),
            _zte_get(block, params, "Gua2"),
            _zte_get(block, params, "Gua3"),
        )
        return {
            "up": conn.lower() == "connected" or bool(wan4),
            "wan4": wan4,
            "wan6": wan6,
            "raw": {
                "instance": _zte_get(block, params, "_InstID") or inst,
                "conn_status": conn,
                "ip": wan4,
                "gateway": _zte_get(block, params, "GateWay"),
                "mask": _zte_get(block, params, "SubnetMask"),
                "uplink_sec": _zte_get(block, params, "UpTime"),
                "mode": _zte_get(block, params, "TransType"),
                "error": _zte_get(block, params, "ConnError"),
                "prefix": _zte_get(block, params, "Pd"),
                "pppoe_user": _zte_get(block, params, "UserName"),
            },
        }

    async def redial(self) -> None:
        """触发 PPPoE 重拨，并盯到真正断链重连为止。

        2026-12-12 真机实测序列（这台巡天 E2631 / V1.0.0.8B8.8000）：
            第 5s   ip=0.0.0.0    uptime=0        <- PPPoE 已断
            第 12s  ip=171.36.228.154  uptime=3
        所以判据是「UpTime 回落 5 秒以上」或「IP 变了」，不能只看 IF_ERRORSTR。
        """
        inst = self.c.get("iface") or "wan1"
        async with self._client() as cli:
            await self._login(cli)
            try:
                before_ip, before_up = await self._wan_probe(cli)
                try:
                    r = await cli.post(
                        self.base + self.WAN_PATH,
                        data={
                            "IF_ACTION": "PPPONRECONNECT",
                            "WAN_INST": inst,
                            # 必须是 userif 里的 sessionTmpToken，用 sess_token 会被判「页面过期」
                            "_sessionTOKEN": self._write_token,
                        },
                    )
                except httpx.HTTPError as exc:
                    raise AdapterError(f"重拨请求发送失败：{exc}") from exc
                text = r.text.lstrip()
                if not self._looks_like_xml(text):
                    raise AdapterError("重拨被拒绝：会话失效或 WAN_INST 不对（一般填 wan1）")
                err = _zte_val(text, "IF_ERRORID")
                if "IF_ERRORSTR" in text and "SUCC" not in text.upper():
                    msg = _zte_val(text, "IF_ERRORSTR") or "未知错误"
                    if err == "-1452" or "页面过期" in msg:
                        raise AdapterError(
                            "重拨被固件判「页面过期」(-1452)：写操作令牌不对，"
                            "请确认 vue_userif_data 能正常返回 sessionTmpToken"
                        )
                    raise AdapterError(f"路由器返回重拨失败：{msg}")

                deadline = time.monotonic() + 120
                relogin = 0
                while time.monotonic() < deadline:
                    await asyncio.sleep(3)
                    try:
                        probe = await self._wan_probe(cli)
                    except AdapterError:
                        probe = None
                    if probe is None:
                        # 无 PPP 块或被跳回登录页：重连中，或会话掉了
                        if relogin < 3:
                            relogin += 1
                            try:
                                await self._login(cli)
                            except AdapterError:
                                pass
                        continue
                    ip, up = probe
                    if up >= 0 and before_up >= 0 and up < before_up - 5:
                        return
                    if ip and before_ip and ip != before_ip:
                        return
                raise AdapterError(
                    f"重拨请求已发出，但 120 秒内 PPPoE 没有断开重连"
                    f"（IP 仍为 {before_ip or '空'}，UpTime 仍为 {before_up or 0}s）："
                    "可能是固件忽略了这次动作，或 WAN_INST 不是 " + inst
                )
            finally:
                await self._logout(cli)

    async def _wan_probe(self, cli: httpx.AsyncClient) -> tuple[str, int] | None:
        """轻量读一次 WAN，返回 (ip, uptime秒)；读不到（重连中/登录页）返回 None。"""
        r = await self._get(cli, self.WAN_PATH)
        text = r.text
        if not self._looks_like_xml(text):
            return None
        ip = _zte_any_ipv4(text) or ""
        m = re.search(
            r"<ParaName>\s*UpTime\s*</ParaName>\s*<ParaValue>\s*(\d+)\s*</ParaValue>", text
        )
        up = int(m.group(1)) if m else -1
        if not ip and up < 0:
            return None
        return ip, up

    async def _alive(self, cli: httpx.AsyncClient) -> bool:
        """路由器还活着吗（能返回一份正常的接口 XML）。"""
        try:
            r = await self._get(cli, self.WAN_PATH)
        except AdapterError:
            return False
        return self._looks_like_xml(r.text)

    async def restart(self) -> str:
        """重启路由器（不是重拨）。返回一句给人看的结果文案。

        和重拨一样，POST 出去不等于生效：固件对写操作的校验只有一个——令牌。
        2026-12-12 实测，用登录 sess_token 发重启会被回 -1452「页面过期」，
        且会话不被踢、UpTime 继续涨，看起来像“没反应”；换成 vue_userif_data
        下发的 sessionTmpToken 才会真的重启。

        判据也只看一件事：设备在 30 秒内**停止响应**。
        重启后 IP 可能变也可能不变（取决于地址池），所以不拿 IP 变化当判据。
        """
        async with self._client() as cli:
            await self._login(cli)
            try:
                r = await cli.post(
                    self.base + self.RESTART_PATH,
                    data={"IF_ACTION": "Restart", "_sessionTOKEN": self._write_token},
                )
            except httpx.HTTPError as exc:
                # 设备已经开始重启，连接被掐断也算成功路径
                log.info("重启请求发出后连接中断（设备大概率已在重启）：%s", exc)
            else:
                text = r.text.lstrip()
                if self._looks_like_xml(text) and "IF_ERRORSTR" in text:
                    if "SUCC" not in text.upper():
                        msg = _zte_val(text, "IF_ERRORSTR") or "未知错误"
                        err = _zte_val(text, "IF_ERRORID")
                        if err == "-1452" or "页面过期" in msg:
                            raise AdapterError(
                                "重启被固件判「页面过期」(-1452)：写操作令牌不对，"
                                "请确认 vue_userif_data 能正常返回 sessionTmpToken"
                            )
                        raise AdapterError(f"路由器返回重启失败：{msg}")

            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                await asyncio.sleep(2)
                if not await self._alive(cli):
                    return "重启指令已受理，设备正在重启，约 1~2 分钟后恢复"
            raise AdapterError(
                "重启指令发出后 30 秒内路由器仍在正常响应：固件忽略了这次动作"
                "（或本机走的不是这台设备的直连，看不到它掉线的瞬间）"
            )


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