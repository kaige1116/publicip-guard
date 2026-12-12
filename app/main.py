"""公网IP守卫 —— 检测主路由 WAN 是否为公网 IPv4，不是则自动重启路由器。

单一容器：内置调度器 + REST API + 配置页面。
"""

from __future__ import annotations

import asyncio
import copy
import ipaddress
import json
import logging
import os
import pathlib
import re
import secrets
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

import ubus_util
from adapters import AdapterError, detect_router, get_adapter

LOG_LEVEL = (os.getenv("LOG_LEVEL") or "INFO").strip().upper()


def setup_logging() -> None:
    """把所有日志汇到一条 stdio 流里，保证 `docker logs` / 1Panel 日志页能看到全部。

    之前只给 "publicip-guard" 这个 logger 单独挂了 handler，结果是：
      - 驱动层（publicip-guard.drivers.*）靠上下级关系还能出来；
      - httpx / uvicorn 自己的 logger 各自为政，跟程序日志格式不一致、还漏；
      - 日志等级写死 INFO，出问题时想看细节没法调。
    现在统一挂到 root 上，uvicorn 那几个 logger 也改成向 root 传播，
    等级用 LOG_LEVEL 环境变量控制（DEBUG 时连每个 HTTP 请求都打出来）。
    """
    level = getattr(logging, LOG_LEVEL, logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s [%(name)s] %(message)s")

    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, "_pig_handler", False):
            root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stdout)   # stdout 不带缓冲，docker logs 实时可见
    handler.setFormatter(fmt)
    handler._pig_handler = True                    # type: ignore[attr-defined]
    root.addHandler(handler)
    root.setLevel(level)

    # 本项目自己的 logger 全交给 root 统一输出，别两边各打一份
    app_log = logging.getLogger("publicip-guard")
    for handler in list(app_log.handlers):
        app_log.removeHandler(handler)
    app_log.setLevel(level)
    app_log.propagate = True

    # uvicorn 默认给自己的 logger 挂 handler 且不传播；清掉后并入 root 的格式
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers = []
        lg.propagate = True
        lg.setLevel(level)
    # uvicorn.access 的格式和下面 access_log 中间件重复（同一请求会打两行），
    # 关掉它，统一由中间件那行输出「方法 路径 -> 状态码（耗时，来源 IP）」
    logging.getLogger("uvicorn.access").disabled = True

    # 这两个在 DEBUG 下能打出每一次 HTTP 请求，排查固件交互很有用；平时压到 WARNING 免得刷屏
    noisy = logging.DEBUG if level <= logging.DEBUG else logging.WARNING
    for name in ("httpx", "httpcore", "asyncio", "multipart"):
        logging.getLogger(name).setLevel(noisy)


setup_logging()
log = logging.getLogger("publicip-guard")

DATA_DIR = pathlib.Path(os.getenv("DATA_DIR", "./data"))
CFG_PATH = DATA_DIR / "config.json"
HIST_PATH = DATA_DIR / "history.json"
STATE_PATH = DATA_DIR / "state.json"
INDEX = pathlib.Path(__file__).parent / "static" / "index.html"

WEB_USER = os.getenv("WEB_USER", "admin")
WEB_PASS = os.getenv("WEB_PASS", "admin")

# 弱口令判定：没设、设成 admin、或者还留着 compose 里的示例值，都算没设防。
# 处理方式不是拒绝启动（容器直接起不来会让人失联），而是启动日志吼一声 +
# 页面顶部挂红条，让「admin/admin 裸奔」至少不是静默状态。
WEAK_PASSWORDS = {"", "admin", "password", "123456", "change-me-please"}
WEAK_AUTH = (WEB_PASS or "").strip().lower() in WEAK_PASSWORDS
if WEAK_AUTH:
    log.warning(
        "WEB_PASS 仍是默认/示例口令（当前 %r）。这个页面能重启路由器，"
        "请设置 WEB_PASS 环境变量后重启容器。",
        "空" if not WEB_PASS else WEB_PASS,
    )

# 历史固定保留条数。原来做成配置项（retention）但代码里处处写死 5，等于死配置，删掉。
HISTORY_KEEP = 5
# 重启后等设备回来：每 10 秒探一次，最多等 240 秒（实测这台巡天 1~2 分钟起得来）。
RECOVER_INTERVAL_SEC = 10
RECOVER_TIMEOUT_SEC = 240

DEFAULT_CFG: dict[str, Any] = {
    "interval_sec": 300,
    "probe_urls": [
        # 用国内纯文本回显，且优先 http：本机若挂了代理，https 的国外站点会返回代理出口，
        # 被误判成「多层 NAT」。ipip.net 返回「当前 IP：x.x.x.x 来自于：...」，靠正则抠。
        "http://ip.3322.net",
        "http://members.3322.org/dyndns/getip",
        "https://myip.ipip.net",
    ],
    "probe_v6_urls": ["https://api6.ipify.org"],
    "check_ipv6": True,
    "adapter": {
        "type": "zte",
        "host": "192.168.5.1",
        "username": "admin",
        "password": "",
        "iface": "wan1",
        "http_port": 80,
    },
    # 自动动作现在是「重启设备」而不是 PPPoE 重拨：断网 1~2 分钟，
    # 所以最小间隔从 1800 提到 3600，避免一天被反复重启。
    "restart": {
        "enabled": True,
        "triggers": ["cgnat", "multi_nat"],
        "min_gap_sec": 3600,
        "max_per_day": 6,
        "fail_limit": 3,
    },
    "notify": {
        "webhook": "",
        "wecom": "",
        "on": ["restart_ok", "restart_fail", "circuit_break"],
    },
}

VERDICT_TEXT = {
    "public": "公网 IPv4",
    "cgnat": "运营商大内网",
    "multi_nat": "多层 NAT",
    "egress_unknown": "出口未知（回显全部失败）",
    "no_ipv4": "无 IPv4",
    "down": "拨号未上线",
    "error": "检测失败",
}

# 可触发自动重启的判定（保存时按它过滤，避免写进不存在的值后静默不生效）
TRIGGERABLE = {"cgnat", "multi_nat", "no_ipv4", "down"}
# 推送事件白名单：`notify.on` 里出现未知事件名时直接剔除并记日志，
# 而不是原样留着——留着就是「配了永远不触发」，属于最难查的一类问题。
NOTIFY_EVENTS = {"restart_ok", "restart_fail", "circuit_break"}


# ----------------------------------------------------------------------------
# 配置与状态持久化
# ----------------------------------------------------------------------------


def deep_merge(base: dict, over: dict | None) -> dict:
    """递归合并，且全程深拷贝。

    以前 `out = dict(base)` 只复制了最外层：嵌套的 adapter/restart 段仍与
    DEFAULT_CFG（或入参）共用同一个 dict 对象，调用方随手 `cfg["adapter"]["host"]=x`
    就把进程内的默认配置改掉了，后续所有 load_cfg() 都拿到被污染的值。
    这种 bug 在重启容器后自己消失，最难复现，所以这里一律 deepcopy。
    """
    out = copy.deepcopy(base)
    for key, val in (over or {}).items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = copy.deepcopy(val)
    return out


def atomic_write(path: pathlib.Path, text: str) -> None:
    """先写临时文件 + fsync，再 os.replace 原子换名。

    原来直接 `path.write_text(...)`，写到一半断电/容器被 kill，文件就是半截
    JSON，下次启动被当成「没有配置」，用户所有设置静默回默认（state.json 更糟：
    broken=true 直接变 false，等于熔断被无声解除）。副作用：同目录会短暂出现
    `<name>.tmp`，启动时会顺手清掉。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    # 上一份好文件留成 .bak：真遇上非法内容时还能退回，而不是全丢
    if path.exists():
        try:
            os.replace(path, path.with_name(path.name + ".bak"))
        except OSError:
            pass
    os.replace(tmp, path)
    try:  # 目录项也刷一次，尽力而为（某些文件系统不支持）
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _read_json(path: pathlib.Path, default):
    """读 JSON；主文件坏了就退回 .bak，都坏了才用默认值（并且要吵一声）。"""
    for candidate in (path, path.with_name(path.name + ".bak")):
        if not candidate.exists():
            continue
        try:
            return json.loads(candidate.read_text("utf-8"))
        except (ValueError, OSError) as exc:
            log.error("读取 %s 失败（%s），%s", candidate.name, exc,
                      "尝试备份" if candidate == path else "改用默认值")
    return default


def safe_int(val, default: int) -> int:
    """把配置里的数字转成 int，坏值（None / "" / "abc"）一律退回默认值。

    这个函数存在的唯一原因：配置文件是「人可以手改、API 可以写」的，
    里面出现 null 时 int(None) 会把闸门和调度器一并炸掉（见 2026-12-12 复盘），
    而这两处都在异常被吞掉的位置，现场只会看到一条莫名其妙的「检测失败」。
    """
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _migrate(raw: dict) -> dict:
    """旧配置升上来时做一次字段搬迁，否则用户原来的设置会静默失效。

    需要处理的三个历史包袱：
    1. 自动动作从「PPPoE 重拨」改成「重启设备」，段名 redial -> restart
    2. 推送事件 redial_ok / redial_fail -> restart_ok / restart_fail
    3. retention / use_quiet_hours / wait_after_up_sec 这些删掉的死配置，清掉
    """
    old = raw.pop("redial", None)
    if isinstance(old, dict):
        # 以前是「restart 不在才搬」，redial 与 restart 并存时整段 redial 被 pop 丢掉。
        # 现在改成只补 restart 里缺的键：并存时以 restart 为准，但 redial 独有的设置不丢。
        target = raw.setdefault("restart", {})
        if not isinstance(target, dict):
            target = raw["restart"] = {}
        keys = ("enabled", "triggers", "min_gap_sec", "max_per_day", "fail_limit")
        for k in keys:
            if k in old and k not in target:
                target[k] = old[k]
    notify = raw.get("notify")
    if isinstance(notify, dict) and isinstance(notify.get("on"), list):
        rename = {"redial_ok": "restart_ok", "redial_fail": "restart_fail"}
        events = [rename.get(e, e) for e in notify["on"] if isinstance(e, str)]
        unknown = sorted({e for e in events if e not in NOTIFY_EVENTS})
        if unknown:
            log.warning("配置里的推送事件 %s 不认识，已忽略（可选值：%s）",
                        unknown, sorted(NOTIFY_EVENTS))
        notify["on"] = [e for e in dict.fromkeys(events) if e in NOTIFY_EVENTS]
    for dead in ("retention", "use_quiet_hours", "quiet_start", "quiet_end", "wait_after_up_sec"):
        raw.pop(dead, None)
        if isinstance(raw.get("restart"), dict):
            raw["restart"].pop(dead, None)
    return raw


def load_cfg() -> dict:
    # 必须先迁移用户存的那份、再用默认值补缺。反过来做的话，
    # deep_merge 会先把 restart 段填满默认值，_migrate 就认不出「这是老配置」了。
    stored = _read_json(CFG_PATH, {})
    if not isinstance(stored, dict):
        stored = {}
        log.error("config.json 内容不是对象，已忽略")
    return deep_merge(DEFAULT_CFG, _migrate(stored))


def restart_target(cfg: dict) -> dict:
    """当前生效的重启目标。页面拿它显示“到底会重启哪台”，避免打错设备。"""
    ad = cfg.get("adapter") or {}
    return {
        "type": (ad.get("type") or "zte").lower(),
        "host": ad.get("host") or "",
        "port": int(ad.get("http_port") or 80),
        "iface": ad.get("iface") or "",
    }


def save_cfg(cfg: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write(CFG_PATH, json.dumps(cfg, ensure_ascii=False, indent=2))


def normalize_cfg(cfg: dict) -> tuple[dict, list[str]]:
    """把配置收敛到「后端真的会用」的范围内，并返回被改动的说明。

    存在的理由：页面 `min="600"` 只是输入框约束，接口/手改配置可以写 300，
    而 restart_guard 里是 `max(600, ...)` 硬地板——结果页面显示 300、实际按 600
    执行，谁也不解释为什么。现在保存时就钳到同一个范围，并把调整结果回给页面。
    """
    notes: list[str] = []
    cfg = deep_merge(cfg, {})

    def clamp(path: tuple[str, ...], low: int, high: int, label: str) -> None:
        node = cfg
        for key in path[:-1]:
            if not isinstance(node.get(key), dict):
                node[key] = {}
            node = node[key]
        raw = node.get(path[-1])
        val = safe_int(raw, low)
        fixed = min(max(val, low), high)
        if fixed != raw:
            node[path[-1]] = fixed
            notes.append(f"{label} {raw} 已收敛为 {fixed}（允许 {low}~{high}）")

    clamp(("interval_sec",), 60, 86400, "检测间隔")
    clamp(("adapter", "http_port"), 1, 65535, "管理端口")
    clamp(("restart", "min_gap_sec"), 600, 86400, "最小间隔")
    clamp(("restart", "max_per_day"), 1, 24, "每日上限")
    clamp(("restart", "fail_limit"), 1, 10, "熔断阈值")

    rd = cfg["restart"]
    trig = [t for t in (rd.get("triggers") or []) if t in TRIGGERABLE]
    if trig != (rd.get("triggers") or []):
        notes.append(f"触发条件已过滤为 {trig}（可选 {sorted(TRIGGERABLE)}）")
    rd["triggers"] = list(dict.fromkeys(trig))

    nt = cfg["notify"]
    on = [e for e in (nt.get("on") or []) if e in NOTIFY_EVENTS]
    if on != (nt.get("on") or []):
        notes.append(f"推送事件已过滤为 {on}（可选 {sorted(NOTIFY_EVENTS)}）")
    nt["on"] = list(dict.fromkeys(on))

    urls = cfg.get("probe_urls")
    if not isinstance(urls, list):
        urls = DEFAULT_CFG["probe_urls"]
        notes.append("回显地址不是列表，已恢复默认值")
    cfg["probe_urls"] = [u for u in urls if isinstance(u, str) and u.startswith(("http://", "https://"))]
    if not cfg["probe_urls"]:
        notes.append("回显地址为空，判定会退化成「只看 WAN 段」")

    return cfg, notes


class State:
    def __init__(self) -> None:
        self.last: dict | None = None
        self.history: list[dict] = []
        self.last_action_ts: float = 0.0
        self.day: str = ""
        self.day_count: int = 0
        self.fail_streak: int = 0
        self.broken: bool = False
        self.busy: bool = False
        self.load()

    def load(self) -> None:
        data = _read_json(STATE_PATH, {})
        if isinstance(data, dict) and data:
            self.last_action_ts = data.get("last_action_ts", data.get("last_redial_ts", 0.0))
            self.day = data.get("day", "")
            self.day_count = safe_int(data.get("day_count"), 0)
            self.fail_streak = safe_int(data.get("fail_streak"), 0)
            self.broken = bool(data.get("broken", False))
        hist = _read_json(HIST_PATH, [])
        if isinstance(hist, list):
            self.history = [h for h in hist if isinstance(h, dict)][-HISTORY_KEEP:]
            self.last = self.history[-1] if self.history else None

    def roll_day(self) -> None:
        """跨天把当日重启计数归零并落盘。

        以前这段逻辑只写在 restart_guard / _issue_restart 里，也就是「必须先命中
        一次触发条件」才会归零；第二天一整天没出事，页面就会一直挂着昨天累计的
        「今日已重启 5/6 次」。现在 /api/status 也会先调一次。
        """
        today = time.strftime("%Y-%m-%d")
        if self.day != today:
            self.day, self.day_count = today, 0
            self.save()

    def save(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        atomic_write(
            STATE_PATH,
            json.dumps(
                {
                    "last_action_ts": self.last_action_ts,
                    "day": self.day,
                    "day_count": self.day_count,
                    "fail_streak": self.fail_streak,
                    "broken": self.broken,
                },
                ensure_ascii=False,
            ),
        )

    def push(self, record: dict) -> None:
        self.history.append(record)
        self.history = self.history[-HISTORY_KEEP:]
        self.last = record
        try:
            atomic_write(HIST_PATH, json.dumps(self.history, ensure_ascii=False))
        except OSError as exc:
            log.warning("历史记录落盘失败：%s", exc)


state = State()


# ----------------------------------------------------------------------------
# 检测逻辑
# ----------------------------------------------------------------------------


def usable_ipv4(ip: str | None) -> str | None:
    """只认「能代表一条在用线路」的 IPv4；0.0.0.0 这类占位地址返回 None。

    PPPoE 断链的一瞬间固件会把 IPAddress 写成 0.0.0.0，它过得了 is_public_ipv4
    的语法检查（是合法 IPv4），于是被判成 cgnat 而不是 down —— 结果就是
    「本来正在重连，却被当成大内网去重启路由器」。所以判定前先做这一步清洗。
    """
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if addr.version != 4:
        return None
    if (
        addr.is_unspecified    # 0.0.0.0
        or addr.is_loopback    # 127.0.0.0/8
        or addr.is_link_local  # 169.254.0.0/16
        or addr.is_multicast
    ):
        return None
    return str(addr)


def is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    if addr in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def _extract(text: str, version: int) -> str | None:
    """从回显服务的响应里抠出 IP。

    不能直接按空格切分——myip.ipip.net 这类服务返回的是
    「当前 IP：1.2.3.4  来自于：中国 广西 南宁  联通」，
    切出来的 token 带中文前缀，ipaddress 一定解析失败。
    """
    if not text:
        return None
    if version == 4:
        for match in IPV4_RE.finditer(text):
            try:
                ip = ipaddress.ip_address(match.group(1))
            except ValueError:
                continue
            return str(ip)
        return None
    for token in re.split(r"[\s,;\"'<>()\[\]]+", text):
        try:
            ip = ipaddress.ip_address(token.strip())
        except ValueError:
            continue
        if ip.version == 6 and not ip.is_link_local:
            return str(ip)
    return None


async def fetch_egress(urls: list[str], version: int = 4) -> str | None:
    """问外部回显服务，拿到当前真实的出口 IP。"""
    async with httpx.AsyncClient(timeout=8, follow_redirects=True) as cli:
        for url in urls or []:
            try:
                text = (await cli.get(url)).text
            except Exception:
                continue
            ip = _extract(text, version)
            if ip:
                return ip
    return None


def classify(wan4: str | None, wan6: str | None, egress4: str | None,
             egress_probed: bool = True) -> str:
    """五+1 类判定。

    `egress_probed=False` 表示「压根没有回显地址可问」（用户清空了 probe_urls），
    此时只能退回「只看 WAN 段」的老判定，不再声称出口一致。

    2026-12-13 修正：以前 egress4 为 None（三个回显全挂）也直接返回 public，
    这和 README 写的「public = WAN 是公网段且与出口一致」不符，还会把
    「光猫拨号 + 二级路由再拨」的多层 NAT 掩盖成正常公网，自动重启永不触发。
    现在单独给出 egress_unknown，既不谎报公网，也不因此误判成故障去重启。
    """
    # 先清洗占位地址：0.0.0.0 是「链路正在断」的意思，不是「内网地址」
    wan4 = usable_ipv4(wan4)
    egress4 = usable_ipv4(egress4)
    if not wan4 and not wan6:
        return "down"
    if not wan4:
        return "no_ipv4"
    if not is_public_ipv4(wan4):
        return "cgnat"
    if egress4 and egress4 != wan4:
        return "multi_nat"
    if not egress4 and egress_probed:
        return "egress_unknown"
    return "public"


# 同一时刻只允许一次检测：中兴同时登录的会话数有上限，
# 定时任务和你手点「立即检测」撞在一起时，两路同时登录会互相抢占、双双失败。
CHECK_LOCK = asyncio.Lock()


async def run_check(cfg: dict) -> dict:
    """检测入口（串行化）。真正的逻辑在 _check_once。"""
    async with CHECK_LOCK:
        return await _check_once(cfg)


async def _check_once(cfg: dict) -> dict:
    adapter_cfg = cfg["adapter"]
    record: dict[str, Any] = {"ts": int(time.time())}
    try:
        adapter = get_adapter(adapter_cfg)
        status = await adapter.get_status()
    except AdapterError as exc:
        msg = str(exc)
        # ubus 报 -32002 通常是 WAN 接口名写错（旁路由是 wwan），把可用接口列出来
        if (adapter_cfg.get("type") or "").lower() == "ubus":
            msg = await ubus_util.explain(adapter_cfg, msg)
        record.update(verdict="error", error=msg, wan4=None, wan6=None, egress4=None)
        return record
    except Exception as exc:  # noqa: BLE001
        # 驱动里冒出来的裸异常（KeyError / TypeError / 解析异常）也要变成一条
        # 可读的 error 记录，不能让它穿透到调度器或 HTTP 处理里
        log.exception("检测时驱动抛出未预期异常")
        record.update(
            verdict="error",
            error=f"驱动异常（{exc.__class__.__name__}）：{exc}",
            wan4=None,
            wan6=None,
            egress4=None,
        )
        return record

    probe_urls = [u for u in (cfg.get("probe_urls") or []) if isinstance(u, str) and u]
    egress4 = await fetch_egress(probe_urls, 4) if probe_urls else None
    egress6 = None
    if cfg.get("check_ipv6"):
        egress6 = await fetch_egress(cfg.get("probe_v6_urls") or [], 6)

    verdict = classify(status.get("wan4"), status.get("wan6"), egress4, bool(probe_urls))
    if verdict == "egress_unknown":
        log.warning("WAN 是公网段，但 %d 个回显地址全部失败，出口 IP 未知", len(probe_urls))
    record.update(
        verdict=verdict,
        wan4=status.get("wan4"),
        wan6=status.get("wan6"),
        egress4=egress4,
        egress6=egress6,
        up=status.get("up"),
    )
    return record


# ----------------------------------------------------------------------------
# 通知
# ----------------------------------------------------------------------------


def _hook_payload(url: str, event: str, record: dict, text: str) -> dict:
    """按 webhook 域名挑报文格式。

    飞书要 msg_type/content，钉钉要 msgtype/text.content，企业微信要 msgtype/text.content，
    其余按自定义 JSON 发。以前一律发 {event, record, text}，除了企业微信之外
    贴哪个地址都不会有消息，而发送失败又被 except: pass 吞掉，等于静默失效。
    """
    low = (url or "").lower()
    if "open.feishu.cn" in low or "larksuite" in low:
        return {"msg_type": "text", "content": {"text": text}}
    if "dingtalk" in low:
        return {"msgtype": "text", "text": {"content": text}}
    if "qyapi.weixin" in low:
        return {"msgtype": "text", "text": {"content": text}}
    return {"event": event, "record": record, "text": text}


async def notify(cfg: dict, event: str, record: dict) -> None:
    conf = cfg.get("notify") or {}
    if event not in (conf.get("on") or []):
        return
    text = (
        f"[公网IP守卫] {event}\n"
        f"判定：{VERDICT_TEXT.get(record.get('verdict', ''), record.get('verdict'))}\n"
        f"WAN：{record.get('wan4') or '无'}\n"
        f"出口：{record.get('egress4') or '无'}\n"
        f"时间：{datetime.fromtimestamp(record.get('ts', time.time())):%Y-%m-%d %H:%M:%S}"
    )
    if record.get("error"):
        text += f"\n错误：{record['error']}"

    urls = [u for u in (conf.get("webhook"), conf.get("wecom")) if u]
    if not urls:
        return
    async with httpx.AsyncClient(timeout=8) as cli:
        for url in urls:
            try:
                r = await cli.post(url, json=_hook_payload(url, event, record, text))
                if r.status_code >= 300:
                    # 把失败写进日志：告警通道坏了必须能被发现，不能静默
                    log.warning("推送失败 %s -> HTTP %s：%s", event, r.status_code, r.text[:200])
            except Exception as exc:  # noqa: BLE001
                log.warning("推送失败 %s -> %s：%s", event, url, exc)


# ----------------------------------------------------------------------------
# 自动重启调度
# ----------------------------------------------------------------------------


def restart_guard(cfg: dict, verdict: str) -> str | None:
    """返回 None 表示允许自动重启，否则返回拒绝原因。"""
    rd = cfg["restart"]
    if not rd.get("enabled"):
        return "自动重启已关闭"
    if state.broken:
        return "熔断中，需手动恢复"
    if verdict not in (rd.get("triggers") or []):
        return f"当前判定 {verdict} 不在触发列表内"

    now = time.time()
    gap = max(600, safe_int(rd.get("min_gap_sec"), 3600))
    if now - state.last_action_ts < gap:
        left = int(gap - (now - state.last_action_ts))
        return f"距上次重启不足最小间隔，还需 {left}s"

    state.roll_day()
    max_per_day = safe_int(rd.get("max_per_day"), 6)
    if state.day_count >= max_per_day:
        return f"今日重启已达上限 {max_per_day} 次"
    return None


async def wait_device_back(cfg: dict) -> dict | None:
    """重启后盯设备回来：每 10 秒读一次 WAN，读到正常结果就返回该次检测记录。"""
    deadline = time.monotonic() + RECOVER_TIMEOUT_SEC
    while time.monotonic() < deadline:
        await asyncio.sleep(RECOVER_INTERVAL_SEC)
        record = await run_check(cfg)  # 设备没起来时这里会返回 verdict=error
        if record.get("verdict") != "error":
            return record
    return None


async def _issue_restart(cfg: dict, count: bool) -> tuple[int, str]:
    """只负责下发重启并把配额记上，不等设备回来。"""
    adapter = get_adapter(cfg["adapter"])
    started = int(time.time())
    msg = await adapter.restart()  # 失败抛 AdapterError，由调用方处理
    # 不管手动还是自动都算一次动作：手动重启后也必须压住最小间隔，
    # 否则定时器下一轮看到还是内网就立刻再重启一次，等于连着重启两遍。
    state.last_action_ts = time.time()
    if count:
        state.roll_day()
        state.day_count += 1
    state.save()
    return started, msg


async def _finish_restart(cfg: dict, started: int, msg: str) -> dict:
    """等设备回来 → 复检 → 通知 → 落历史。断网期间网页这边照旧能刷新。"""
    limit = max(1, safe_int(cfg["restart"].get("fail_limit"), 3))
    record = await wait_device_back(cfg)
    if record is None:
        record = {
            "ts": int(time.time()),
            "verdict": "error",
            "error": f"重启后 {RECOVER_TIMEOUT_SEC} 秒内设备没有恢复响应",
        }
    record["restarted"] = True
    record["restart_at"] = started
    record["restart_msg"] = msg

    if record["verdict"] == "public":
        state.fail_streak = 0
        # 熔断不再自动解除。README（和这个功能的实际意义）都写的是「需人工在页面解除」：
        # 一次侥幸成功就自动 reset，连续失败计数永远攒不到阈值，
        # 「重启—失败—再重启」的循环根本挡不住。
        if state.broken:
            record["note"] = "重启后已恢复公网判定，但熔断仍保持，需在页面点「解除熔断」"
            log.warning("重启后恢复公网，但处于熔断状态，保持熔断（需人工解除）")
        await notify(cfg, "restart_ok", record)
        ok = True
    else:
        state.fail_streak += 1
        if state.fail_streak >= limit:
            state.broken = True
            await notify(cfg, "circuit_break", record)
        else:
            await notify(cfg, "restart_fail", record)
        ok = False

    state.save()
    state.push(record)
    return {"ok": ok, "record": record, "fail_streak": state.fail_streak, "broken": state.broken}


async def do_restart(cfg: dict) -> dict:
    """自动策略用：下发 + 等恢复走完整一轮（调度器本来就是后台跑，不怕慢）。"""
    limit = max(1, safe_int(cfg["restart"].get("fail_limit"), 3))
    try:
        started, msg = await _issue_restart(cfg, count=True)
    except AdapterError as exc:
        record = {"ts": int(time.time()), "verdict": "error", "error": f"重启失败：{exc}"}
        state.fail_streak += 1
        # 指令都发不出去时也必须计数，否则配置写错会一直重试到天亮
        if state.fail_streak >= limit:
            state.broken = True
            await notify(cfg, "circuit_break", record)
        else:
            await notify(cfg, "restart_fail", record)
        state.save()
        state.push(record)
        return {"ok": False, "error": str(exc), "record": record}
    return await _finish_restart(cfg, started, msg)


async def scheduler() -> None:
    while True:
        delay = 300
        try:
            cfg = load_cfg()
            delay = max(60, safe_int(cfg.get("interval_sec"), 300))
            if not state.busy:
                record = await run_check(cfg)
                state.push(record)
                # 每轮结果都进日志：出问题时不用翻页面历史，直接 docker logs 就能对上时间线
                log.info(
                    "检测结果：判定=%s WAN=%s 出口=%s%s",
                    VERDICT_TEXT.get(record.get("verdict", ""), record.get("verdict")),
                    record.get("wan4") or "空",
                    record.get("egress4") or "空",
                    f" 错误={record['error']}" if record.get("error") else "",
                )
                if record["verdict"] in (cfg["restart"].get("triggers") or []):
                    reason = restart_guard(cfg, record["verdict"])
                    if reason is None:
                        log.info("判定 %s，开始自动重启", record["verdict"])
                        state.busy = True
                        try:
                            await do_restart(cfg)
                        finally:
                            state.busy = False
                    else:
                        log.info("判定 %s 命中触发条件，但闸门拒绝自动重启：%s",
                                 record["verdict"], reason)
        except Exception as exc:  # 调度器不允许被单次异常打死
            # 注意：sleep 也必须在 try 之内。以前 int(interval_sec) 写在 try 外面，
            # 配置里出现 null 时协程会直接退出，而 create_task 没人管返回值，
            # 结果是「日志无异常、健康检查照绿、实际再也不检测」。
            log.exception("调度器本轮异常（已跳过，下一轮继续）：%s", exc)
            try:
                state.push({"ts": int(time.time()), "verdict": "error",
                            "error": f"调度器异常：{exc.__class__.__name__}: {exc}"})
            except Exception:  # noqa: BLE001 落盘失败不能再抛
                pass
        await asyncio.sleep(delay)


# ----------------------------------------------------------------------------
# Web 服务
# ----------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(_: FastAPI):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    # 上次写到一半就挂了的话会留下 .tmp，启动时顺手清掉（原子写法的副产物）
    for stray in DATA_DIR.glob("*.tmp"):
        try:
            stray.unlink()
        except OSError:
            pass
    if not CFG_PATH.exists():
        save_cfg(normalize_cfg(load_cfg())[0])
    cfg = load_cfg()
    tgt = restart_target(cfg)
    # 启动横幅：容器日志第一屏就能确认「到底连哪台、多久检测一次、口令有没有设」
    log.info(
        "启动完成：日志等级=%s 数据目录=%s 检测间隔=%ss 重启目标=%s %s:%s(iface=%s) "
        "自动重启=%s 触发=%s 弱口令=%s",
        LOG_LEVEL, DATA_DIR, cfg.get("interval_sec"), tgt["type"], tgt["host"], tgt["port"],
        tgt["iface"] or "-", "开" if cfg["restart"].get("enabled") else "关",
        cfg["restart"].get("triggers"), "是" if WEAK_AUTH else "否",
    )
    log.info("调度器已启动：启动即做一轮检测，之后每 %ss 一轮", safe_int(cfg.get("interval_sec"), 300))
    task = asyncio.create_task(scheduler())

    def _scheduler_done(t: asyncio.Task) -> None:
        """调度器是 create_task 出来的，死了没人知道——这里至少要吼一声。"""
        if t.cancelled():
            return
        exc = t.exception()
        if exc is not None:
            log.error("调度器协程意外退出：%r", exc)

    task.add_done_callback(_scheduler_done)
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="公网IP守卫", docs_url=None, redoc_url=None, lifespan=lifespan)
security = HTTPBasic()


@app.middleware("http")
async def access_log(request: Request, call_next):
    """每个请求一行日志（含状态码与耗时），1Panel / docker logs 能看到完整访问轨迹。

    /api/status 会被页面每 15 秒轮询一次，INFO 级别下太吵，压到 DEBUG；
    其余请求（配置保存、检测、重启）一律 INFO，方便事后对时间线。
    """
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        log.exception("请求处理异常：%s %s", request.method, request.url.path)
        raise
    cost_ms = (time.perf_counter() - start) * 1000
    path = request.url.path
    quiet = path == "/api/status"
    client = request.client.host if request.client else "-"
    log.log(
        logging.DEBUG if quiet else logging.INFO,
        "%s %s -> %s（%.0f ms，%s）",
        request.method, path, response.status_code, cost_ms, client,
    )
    return response


def auth(cred: HTTPBasicCredentials = Depends(security)) -> str:
    ok = secrets.compare_digest(cred.username, WEB_USER) and secrets.compare_digest(
        cred.password, WEB_PASS
    )
    if not ok:
        raise HTTPException(
            status_code=401, detail="认证失败", headers={"WWW-Authenticate": "Basic"}
        )
    return cred.username


@app.get("/")
async def index(_: str = Depends(auth)):
    return FileResponse(INDEX)


@app.get("/api/status")
async def api_status(_: str = Depends(auth)):
    cfg = load_cfg()
    state.roll_day()   # 跨天先把「今日已重启」归零，否则页面会挂着昨天的数字
    return {
        "last": state.last,
        "history": state.history[-HISTORY_KEEP:],
        "broken": state.broken,
        "busy": state.busy,
        "fail_streak": state.fail_streak,
        "day_count": state.day_count,
        "max_per_day": safe_int(cfg["restart"].get("max_per_day"), 6),
        "last_action_ts": int(state.last_action_ts),
        "target": restart_target(cfg),
        "interval_sec": cfg.get("interval_sec"),
        "verdict_text": VERDICT_TEXT,
        "weak_auth": WEAK_AUTH,
    }


@app.get("/api/config")
async def api_get_config(_: str = Depends(auth)):
    return load_cfg()


@app.post("/api/config")
async def api_set_config(body: dict, _: str = Depends(auth)):
    cfg, notes = normalize_cfg(deep_merge(load_cfg(), body))
    for note in notes:
        log.info("配置已调整：%s", note)
    save_cfg(cfg)
    tgt = restart_target(cfg)
    ad = cfg.get("adapter") or {}
    # 口令只报「有没有填」，绝不把密码写进日志
    log.info(
        "配置已保存：接入=%s %s:%s(iface=%s) 用户名=%s 密码=%s 检测间隔=%ss "
        "自动重启=%s 触发=%s 最小间隔=%ss 每日上限=%s 熔断阈值=%s",
        tgt["type"], tgt["host"], tgt["port"], tgt["iface"] or "-",
        ad.get("username") or "-", "已填" if ad.get("password") else "空",
        cfg.get("interval_sec"), "开" if cfg["restart"].get("enabled") else "关",
        cfg["restart"].get("triggers"), cfg["restart"].get("min_gap_sec"),
        cfg["restart"].get("max_per_day"), cfg["restart"].get("fail_limit"),
    )
    return {"ok": True, "config": cfg, "notes": notes}


@app.post("/api/check")
async def api_check(_: str = Depends(auth)):
    if state.busy:
        # 重启期间设备本来就连不上，这时再登一次只会跟后台复检抢会话
        raise HTTPException(409, "正在重启并等待设备恢复，请稍后")
    cfg = load_cfg()
    record = await run_check(cfg)
    state.push(record)
    return record


@app.post("/api/probe")
async def api_probe(body: dict | None = None, _: str = Depends(auth)):
    """按地址探固件类型，供页面自动选择接入方式。不要求先保存配置。"""
    ad = load_cfg()["adapter"]
    payload = body or {}
    host = payload.get("host") or ad.get("host") or ""
    port = payload.get("http_port") or ad.get("http_port") or 80
    log.info("开始识别固件类型：%s:%s", host, port)
    try:
        result = await detect_router(host, port)
    except AdapterError as exc:
        log.warning("识别失败 %s:%s：%s", host, port, exc)
        return {"ok": False, "error": str(exc)}
    log.info(
        "识别结果：%s:%s -> %s（置信度 %s，标题「%s」，依据 %s）",
        host, port, result.get("type"), result.get("confidence"),
        result.get("title") or "", result.get("evidence") or [],
    )
    return result


@app.post("/api/test")
async def api_test(_: str = Depends(auth)):
    cfg = load_cfg()
    try:
        adapter = get_adapter(cfg["adapter"])
        status = await adapter.get_status()
    except AdapterError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"驱动异常（{exc.__class__.__name__}）：{exc}"}
    probe_urls = [u for u in (cfg.get("probe_urls") or []) if isinstance(u, str) and u]
    egress = await fetch_egress(probe_urls, 4) if probe_urls else None
    egress6 = None
    if cfg.get("check_ipv6"):
        egress6 = await fetch_egress(cfg.get("probe_v6_urls") or [], 6)
    return {
        "ok": True,
        "status": {k: status[k] for k in ("up", "wan4", "wan6")},
        "egress4": egress,
        "egress6": egress6,
        "verdict": classify(status.get("wan4"), status.get("wan6"), egress, bool(probe_urls)),
    }


@app.post("/api/redial")
async def api_redial(_: str = Depends(auth)):
    """轻量重连：只重建 PPPoE 会话，不重启设备（页面不再暴露，留给脚本调）。"""
    log.info("收到手动重拨（轻量重连）请求")
    if state.busy:
        raise HTTPException(409, "已有任务在执行")
    cfg = load_cfg()
    state.busy = True
    try:
        adapter = get_adapter(cfg["adapter"])
        await adapter.redial()
        record = await run_check(cfg)
        state.push(record)
        return {"ok": record.get("verdict") == "public", "record": record}
    except AdapterError as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        state.busy = False


@app.post("/api/restart")
async def api_restart(_: str = Depends(auth)):
    """重启路由器。比重拨更彻底，但断网时间也长得多（约 1~2 分钟）。"""
    log.info("收到手动重启请求")
    if state.busy:
        raise HTTPException(409, "已有任务在执行")
    # 注意：这里读的是「已保存」的配置，不是页面上还没保存的表单。
    # 页面改了下拉框却没点保存就来重启，会打到上一次保存的设备上——前端现在会先保存。
    cfg = load_cfg()
    tgt = restart_target(cfg)
    log.info("重启目标：%s %s:%s（iface=%s）", tgt["type"], tgt["host"], tgt["port"], tgt["iface"])
    state.busy = True
    try:
        # 手动重启不占每日自动重启配额（count=False）
        started, msg = await _issue_restart(cfg, count=False)
    except AdapterError as exc:
        state.busy = False
        log.warning("重启失败（目标 %s %s）：%s", tgt["type"], tgt["host"], exc)
        return {"ok": False, "error": str(exc), "target": tgt}
    except Exception as exc:  # noqa: BLE001
        # 任何非 AdapterError 的异常都必须在这里接住并放开 busy，
        # 否则锁会永远停在 True，之后所有检测/重启都回 409，只能重启容器。
        state.busy = False
        log.exception("重启请求异常（目标 %s %s）", tgt["type"], tgt["host"])
        return {"ok": False, "error": f"重启请求异常（{exc.__class__.__name__}）：{exc}",
                "target": tgt}
    log.info("重启指令已受理（目标 %s %s）：%s", tgt["type"], tgt["host"], msg)
    # 立刻返回，别让浏览器干等 1~2 分钟（反代多半先超时）。
    # 等设备回来的事交给后台任务，页面靠轮询 /api/status 里 busy 转 false 得知结果。
    asyncio.create_task(_manual_recover(cfg, started, msg))
    return {"ok": True, "msg": msg, "busy": True, "target": tgt}


async def _manual_recover(cfg: dict, started: int, msg: str) -> None:
    """手动重启的后台收尾。异常必须自己兜住，否则没人看得到。"""
    try:
        await _finish_restart(cfg, started, msg)
    except Exception as exc:  # noqa: BLE001
        log.exception("手动重启后复检异常：%s", exc)
        state.push({"ts": int(time.time()), "verdict": "error", "error": f"重启后复检异常：{exc}",
                    "restarted": True, "restart_at": started})
    finally:
        state.busy = False


@app.post("/api/reset-breaker")
async def api_reset(_: str = Depends(auth)):
    state.broken = False
    state.fail_streak = 0
    state.save()
    return {"ok": True}
