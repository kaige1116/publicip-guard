"""中兴原厂固件驱动（巡天 AX3000 / 天翼网关等）。

走网页接口，不需要 SSH：登录 → 读 WAN → PPPONRECONNECT 重拨 / vue_derestart_data 重启。
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import ipaddress
import logging
import os
import re
import time
from typing import Any

import httpx

from .base import AdapterError, DriverDefinition

log = logging.getLogger("publicip-guard.drivers.zte")

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

# 登录时 _sessionTOKEN 的几种携带方式。不同固件对 CSRF 的实现差别很大：
#   body   —— 令牌只放 POST 表单里（巡天 E2631 实测可用，默认先试这个）
#   warm   —— 先 GET 首页拿到会话 cookie 与 CSRF seed，再取令牌并登录（浏览器的真实顺序）
#   cookie —— 令牌同时放 Cookie 与表单，并把 logintoken 回填进 Frm_Logintoken
#   query  —— 令牌拼在查询串上（老固件如此；新固件按 _type/_tag 严格路由，可能 404）
# 命中一次就按 host:port 记住，后续检测不再逐个试错。
LOGIN_MODES = ("body", "warm", "cookie", "query")
_LOGIN_MODE_CACHE: dict[str, str] = {}


def _mask(val: str, keep: int = 4) -> str:
    """日志里只露令牌的头几位。令牌本身没有敏感性，但没必要整串刷屏。"""
    if not val:
        return "空"
    return f"{val[:keep]}…(len={len(val)})" if len(val) > keep else f"{val}(len={len(val)})"


def _zte_block(text: str, tag: str) -> str | None:
    """截出 <tag>...</tag> 的第一段内容。

    真机的标签常带属性（如 ``<OBJ_ETHWANCPPP_ID InstID="1">``），
    所以必须允许 \b[^>]*，写死成无属性形式会整段匹配不到、WAN 被误判成"空"。
    """
    m = re.search(rf"<{tag}\b[^>]*>(.*?)</{tag}>", text, re.S)
    return m.group(1) if m else None


def _strip_ns(text: str) -> str:
    """去掉命名空间前缀（`<soap:ParaName>` -> `<ParaName>`）。

    固件升级把 XML 换成 WebService 风格后，标签会带 `x:` 前缀，
    原来那套写死标签名的正则整段匹配不到，WAN 读成空 → 误判「拨号未上线」→ 白重启。
    """
    return re.sub(r"<(/?)([A-Za-z_][\w.-]*):", r"<\1", text)


def _zte_val(block: str, field: str) -> str:
    """取 <field>值</field>：允许名字空间前缀、标签属性、值里再套子标签。"""
    m = re.search(rf"<{field}\b[^>]*>(.*?)</{field}>", _strip_ns(block), re.S)
    if not m:
        return ""
    # 子标签包裹（<IPAddress><Value>x</Value></IPAddress>）把标签剥掉再取值
    return html.unescape(re.sub(r"<[^>]*>", "", m.group(1))).strip()


def _zte_params(block: str) -> dict:
    """把 <ParaName>X</ParaName><ParaValue>Y</ParaValue> 解析成字典。

    这是巡天 E2631（SoftwareVer V1.0.0.8B8.8000）WAN 数据的真实形态：
    IPAddress、ConnStatus、Gua1 这些都是 ParaName 的值，不是标签名。

    2026-12-13 加固：原来只认「名字在前、值在后、值里没有子标签、无前缀」这一种写法，
    实测这三种变体全部解析成 {}（随后 WAN 读空、被判成 down）：
      a) `<ParaValue><Value>x</Value></ParaValue>`  ← 固件常用的嵌套写法
      b) `<ParaValue>x</ParaValue><ParaName>IPAddress</ParaName>`  ← 顺序颠倒
      c) `<x:ParaName>x</x:ParaName><x:ParaValue>y</x:ParaValue>`  ← 命名空间前缀
    现在改成：先剥前缀，再按「标签出现顺序」流式配对，两种顺序都认，值里有子标签也能取到。
    """
    out: dict[str, str] = {}
    pending_name: str | None = None
    pending_value: str | None = None
    for m in re.finditer(r"<(ParaName|ParaValue)\b[^>]*>(.*?)</\1>", _strip_ns(block), re.S):
        tag, body = m.group(1), m.group(2)
        val = html.unescape(re.sub(r"<[^>]*>", "", body)).strip()
        if tag == "ParaName":
            if pending_name and pending_value is not None:
                out.setdefault(pending_name, pending_value)
                pending_value = None
            pending_name = val
        elif pending_name:
            out.setdefault(pending_name, val)
            pending_name = None
        else:
            pending_value = val
    if pending_name and pending_value is not None:
        out.setdefault(pending_name, pending_value)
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


def _usable_ipv4(ip: str | None) -> str | None:
    """只认真正在用的 IPv4；0.0.0.0（PPP 刚断）与 169.254（没拿到地址）返回 None。

    不清洗的话，「拨号断开」会被上层判成「运营商大内网」并触发自动重启。
    """
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if addr.version != 4:
        return None
    if addr.is_unspecified or addr.is_link_local or addr.is_loopback or addr.is_multicast:
        return None
    return str(addr)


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


def _ipv4_class(ip: str) -> int:
    """给兜底候选排队：0=公网，1=运营商大内网（100.64/10），2=其它内网/保留。"""
    addr = ipaddress.ip_address(ip)
    if addr in ipaddress.ip_network("100.64.0.0/10"):
        return 1
    if addr.is_private or addr.is_reserved:
        return 2
    return 0


def _zte_any_ipv4(text: str, exclude: tuple[str, ...] = ()) -> str | None:
    """兜底：整篇里找 IPAddress（标签式或 ParaName 式都认），但要挑对那一个。

    2026-12-13 加固：原来直接返回「整篇第一个 IPAddress」。真机模版里
    LAN_IPADDR / DefaultGateway（192.168.5.1）经常排在 WAN 块之前，
    于是一次结构性解析失败就被伪装成「up=True、WAN=192.168.5.1」——
    真正的故障（没拨上号）被这层兜底掩盖掉，页面反而显示正常。
    现在：候选全部收集 → 排掉本机后台地址及其所在网段 → 按
    「公网 > 100.64/10 > 其它内网」挑第一个；一个都不合格就返回 None，
    让上层走「拨号未上线 / 无 WAN 块」的真实判定。
    """
    text = text or ""
    flat = _strip_ns(text)
    cands: list[str] = []

    def _add(raw: str) -> None:
        ip = _usable_ipv4(re.sub(r"<[^>]*>", "", raw or ""))
        if ip and ip not in cands:
            cands.append(ip)

    for m in re.finditer(r"<IPAddress\b[^>]*>(.*?)</IPAddress>", flat, re.S):
        _add(m.group(1))
    for m in re.finditer(
        r"<ParaName>\s*IPAddress\s*</ParaName>\s*<ParaValue\b[^>]*>(.*?)</ParaValue>", flat, re.S
    ):
        _add(m.group(1))

    hosts = {str(x).strip() for x in exclude if x}
    # 后台地址所在的 /24 整段都排除：同网段不可能出现在 WAN 上
    nets = [ipaddress.ip_network(f"{h}/24", strict=False) for h in hosts if _usable_ipv4(h)]
    kept: list[str] = []
    for ip in cands:
        if ip in hosts:
            continue
        addr = ipaddress.ip_address(ip)
        if any(addr in net for net in nets):
            continue
        kept.append(ip)

    for want in (0, 1, 2):
        for ip in kept:
            if _ipv4_class(ip) == want:
                return ip
    return None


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
        # 登录响应里的 sess_token（失败时也可能非空，不能拿来判成功）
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

    def _self_hosts(self) -> tuple[str, ...]:
        """不该被当成 WAN 地址的「自己的」地址：后台登录用的那个 host。

        WAN 兜底解析时用它做排除（连同它的 /24），避免把 192.168.5.1
        这种网关/LAN 地址读成「公网已拨号」。
        """
        host = str(self.c.get("host") or "").strip()
        out = [host] if host else []
        return tuple(out)

    def _client(self) -> httpx.AsyncClient:
        # trust_env=False：不读 HTTP_PROXY / ALL_PROXY 等环境变量。
        # 容器里若挂了代理变量，对 192.168.5.1 的请求会被塞进代理，回来的是代理的
        # 登录页或错误页，固件那边看到的是另一条连接——表现就是「页面过期 / CSRF 校验失败」。
        proxied = [k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "all_proxy")
                   if os.getenv(k)]
        if proxied:
            log.info("检测到代理环境变量 %s，访问路由器时已忽略（trust_env=False）", proxied)
        return httpx.AsyncClient(
            timeout=15,
            follow_redirects=True,
            trust_env=False,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "Accept": "application/json, text/javascript, */*; q=0.01",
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

        2026-12-13 加固：原来这条是写死的整段正则（固定嵌套、固定顺序、标签不许带属性），
        是全驱动最脆的一处，而且失败得很难看——取不到令牌就退回登录令牌 _tmp，
        固件回 IF_ERRORID=-1452「页面过期，请刷新后重试」，看起来像 CSRF 问题。
        现在先走 _zte_block + _zte_params（和 WAN 解析同一套容错：允许属性、
        允许命名空间、允许 <Value> 包一层、允许 Name/Value 顺序颠倒），
        都取不到才退回宽松正则兜底。
        """
        text = text or ""
        block = _zte_block(text, "LUA_SESSION_TOKEN")
        # 外层块找不到就直接整篇配对：sessionTmpToken 写在哪个壳里都能取到
        scope = block if block else text
        val = _zte_params(scope).get("sessionTmpToken") or _zte_val(scope, "sessionTmpToken")
        if val:
            return val
        m = re.search(
            r"<LUA_SESSION_TOKEN\b[^>]*>.*?<ParaName\b[^>]*>\s*sessionTmpToken\s*</ParaName>\s*"
            r"<ParaValue\b[^>]*>\s*(?:<Value\b[^>]*>\s*)?([^<\s]+)",
            text,
            re.S,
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

    async def _login_warmup(self, cli: httpx.AsyncClient) -> None:
        """先 GET 一次首页。

        真浏览器打开后台的顺序是：GET / -> 首页 HTML（Set-Cookie 下发会话）-> 取令牌 -> POST 登录。
        有些固件的 CSRF 校验对象是「首页那条会话」，跳过首页直接取令牌就会回 e_csrf_check_fail。
        这里只作兜底手段使用（body 方式失败后才走），失败不影响后续。
        """
        try:
            r = await cli.get(self.base + "/")
            log.info("登录预热：GET %s/ -> HTTP %s，当前 cookie %d 个",
                     self.base, r.status_code, len(cli.cookies))
        except httpx.HTTPError as exc:
            log.warning("登录预热失败（忽略，继续按原方式登录）：%s", exc)

    async def _login_once(
        self, cli: httpx.AsyncClient, user: str, raw_pwd: str, mode: str = "body"
    ):
        """取令牌 + 提交一次登录，返回 (错误码, 锁定秒数, 错误文案, sess_token, tmp, 响应, JSON)。"""
        if mode == "warm":
            await self._login_warmup(cli)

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
        log.info("取登录令牌（mode=%s）：HTTP %s，logintoken=%s，_sessionToken=%s",
                 mode, r.status_code, _mask(token), _mask(tmp))
        if not token:
            raise AdapterError(
                "取登录令牌失败：响应里没有 logintoken，可能不是中兴固件或固件已改版"
            )

        pwd = hashlib.sha256((raw_pwd + token).encode()).hexdigest()
        data = {
            "Username": user,
            "Password": pwd,
            "action": "login",
            # cookie / query 方式下把登录令牌也回填上：部分固件要求两者成对出现
            "Frm_Logintoken": token if mode in ("cookie", "query") else "",
            "captchaCode": "",
            # 官方前端给所有 POST 追加的字段，缺了会被判「页面过期」
            "_sessionTOKEN": tmp,
        }
        url = self.base + self.LOGIN_PATH
        cookies = None
        if mode == "cookie":
            cookies = {"_sessionTOKEN": tmp}
        elif mode == "query":
            # 老固件把令牌只放在查询串上；新固件按 _type/_tag 严格路由，这里可能回 404，
            # 404 会在下面的日志里直接看到，属于「这条路走不通」而不是新问题。
            url = f"{url}&_sessionTOKEN={tmp}"

        resp = await cli.post(url, data=data, cookies=cookies)
        err, wait, msg, sess = self._login_result(resp)
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        log.info(
            "登录提交（mode=%s）：HTTP %s，loginErrType=%r，loginErrMsg=%r，lockingTime=%s",
            mode, resp.status_code, err, msg, wait,
        )
        if err or not self._login_ok(payload):
            # 失败时把固件原话留在日志里，界面上只显示一句人话
            log.warning("登录未通过（mode=%s）：%s", mode, " ".join(resp.text.split())[:300])
        return err, wait, msg, sess, tmp, resp, payload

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

        2026-12-13：加「多形态回退」。不同固件版本对 CSRF 的判定对象不一样，
        只按 body 一种方式送令牌时，换一台机器就可能一直回 e_csrf_check_fail
        （界面上是「中兴路由器拒绝了这次登录」）。现在按 LOGIN_MODES 依次试，
        成功的那种记在 _LOGIN_MODE_CACHE 里，后续检测不再重复试错。
        """
        user = self.c.get("username") or "admin"
        raw_pwd = self.c.get("password") or ""
        if not raw_pwd:
            raise AdapterError("还没填路由器管理密码（填管理后台的登录密码明文）")

        key = f"{self.c.get('host')}:{self.c.get('http_port') or 80}"
        cached = _LOGIN_MODE_CACHE.get(key)
        modes = ([cached] if cached else []) + [m for m in LOGIN_MODES if m != cached]
        if cached:
            log.info("沿用上次成功的登录方式 %s（%s），其余方式仅在失败时回退", cached, key)

        last: tuple | None = None
        for mode in modes:
            err, wait, msg, sess, tmp, resp, data = await self._login_once(cli, user, raw_pwd, mode)
            last = (mode, err, wait, msg, sess, tmp, resp, data)

            if self._login_ok(data):
                self._sess = sess or tmp
                # 登录那一步用的令牌，仅作为写令牌的退化兜底
                self._tmp = tmp
                if _LOGIN_MODE_CACHE.get(key) != mode:
                    _LOGIN_MODE_CACHE[key] = mode
                    log.info("登录方式定为 %s（%s），后续沿用", mode, key)
                # 会话数满时会话是「待抢占」状态，这里顺手抢掉，否则后面读 WAN 会被拒
                await self._ensure_session(cli)
                return

            if err == "e_login_locked_tips" or wait > 0:
                raise AdapterError(
                    f"中兴路由器因连续登录失败被临时锁定，需等待约 {wait or 60} 秒；"
                    "锁定期间任何登录都会失败，请稍后再点检查"
                )
            if err == "e_invalid_user_pwd":
                # 账号密码错的话换多少种令牌带法都没用，直接停手，别再撞锁定
                raw = " ".join(resp.text.split())[:200]
                raise AdapterError(
                    f"中兴路由器登录失败（用户名 {user}）：用户名或密码不对，"
                    f"固件原文：{msg or err}（{raw}）。"
                    "密码要填管理后台的登录密码明文，不要填 Wi-Fi 密码"
                )
            if err == "e_csrf_check_fail":
                log.warning("登录被 CSRF 校验拒绝（mode=%s），换下一种令牌携带方式", mode)
                continue
            # 没见过/非 JSON 的响应：也可能只是这个方式不对，继续试下一种
            log.warning("登录返回未预期结果（mode=%s），继续尝试其它方式", mode)

        mode, err, wait, msg, sess, tmp, resp, data = last
        raw = " ".join(resp.text.split())[:200]
        if err in ("", "e_csrf_check_fail"):
            raise AdapterError(
                f"中兴路由器拒绝了这次登录（CSRF 校验失败 / 页面过期）："
                f"已依次试过 {len(modes)} 种令牌携带方式（{'、'.join(modes)}）都被拒。"
                f"最后一种（{mode}）固件原文：{msg or raw or err}。"
                "常见原因是固件要求先有浏览器会话：先在浏览器里登录一次后台，再回来点检测；"
                "若仍不行，把容器日志等级设为 LOG_LEVEL=DEBUG 后重试，日志里会有每一步的请求与回包"
            )
        raise AdapterError(
            f"中兴路由器登录失败（用户名 {user}）：{msg or err or '未知错误'}"
            + ("" if err in self.KNOWN_LOGIN_ERR else f"（固件原始响应：{raw}）")
            + "。密码要填管理后台的登录密码明文，不要填 Wi-Fi 密码"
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
        log.info("读到 WAN 状态：%d 字节", len(text))
        block, inst = "", ""
        for tag in ("OBJ_ETHWANCPPP_ID", "OBJ_ETHWANCIP_ID"):
            found = _zte_block(text, tag)
            if found:
                block, inst = found, tag
                break
        if not block:
            # 兜底：整篇里直接找 IPAddress，避免标签带属性/结构变化时把「空」当成没拨号
            fallback_ip = _usable_ipv4(_zte_any_ipv4(text, self._self_hosts()))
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
        wan4 = _usable_ipv4(
            _zte_get(block, params, "IPAddress") or _zte_any_ipv4(text, self._self_hosts())
        )
        conn = _zte_get(block, params, "ConnStatus")
        log.info("重启目标 %s:%s 登录成功，WAN 块 %s，IP=%s，ConnStatus=%s",
                 self.c.get("host"), self.c.get("http_port") or 80, inst, wan4 or "空", conn or "空")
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
        ip = _zte_any_ipv4(text, self._self_hosts()) or ""
        # 0.0.0.0（PPP 刚断）/ 169.254（没拿到地址）不能当成「换到新 IP 了」，
        # 否则重拨在第 3 秒就宣布成功，而链路其实还断着
        if ip:
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_unspecified or addr.is_link_local or addr.is_loopback:
                    ip = ""
            except ValueError:
                ip = ""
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
                log.info("下发重启：POST %s（令牌已换为 sessionTmpToken）", self.RESTART_PATH)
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


async def _probe(host: str, port: int) -> dict:
    """中兴的登录令牌接口：能返回带 logintoken 的 JSON 就是它。"""
    # URL 必须原样，多带 &_=时间戳 之类的参数固件直接 404，会漏判成「不是中兴」
    url = f"http://{host}:{port}{ZteAdapter.TOKEN_PATH}"
    out: dict = {"ok": False}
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


def _interpret(res: dict) -> tuple[bool, int, str]:
    if res.get("ok"):
        return True, 95, "中兴登录令牌接口返回了带 logintoken 的 JSON"
    return False, 0, ""


ZTE = DriverDefinition(
    id="zte",
    label="中兴原厂固件（网页接口）",
    capabilities=("status", "redial", "restart"),
    iface_default="wan1",
    username_default="admin",
    password_note="管理后台登录密码明文",
    title_hints=("中兴", "zte", "天翼", "智能网关", "smart gateway"),
    title_score=80,
    probe=_probe,
    interpret=_interpret,
    create=ZteAdapter,
)
