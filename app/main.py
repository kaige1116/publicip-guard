"""公网IP守卫 —— 检测主路由 WAN 是否为公网 IPv4，不是则自动重启路由器。

单一容器：内置调度器 + REST API + 配置页面。
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import pathlib
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

import ubus_util
from adapters import AdapterError, detect_router, get_adapter

log = logging.getLogger("publicip-guard")
if not log.handlers:
    # 自己挂一个 handler：uvicorn 的日志配置只管它自己那几个 logger，
    # 不自挂的话 INFO 会被丢进 root 的兜底 handler（只放行 WARNING），
    # 结果就是“点了按钮容器日志里什么都没有”。
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)
    log.propagate = False

DATA_DIR = pathlib.Path(os.getenv("DATA_DIR", "./data"))
CFG_PATH = DATA_DIR / "config.json"
HIST_PATH = DATA_DIR / "history.json"
STATE_PATH = DATA_DIR / "state.json"
INDEX = pathlib.Path(__file__).parent / "static" / "index.html"

WEB_USER = os.getenv("WEB_USER", "admin")
WEB_PASS = os.getenv("WEB_PASS", "admin")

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
    "no_ipv4": "无 IPv4",
    "down": "拨号未上线",
    "error": "检测失败",
}


# ----------------------------------------------------------------------------
# 配置与状态持久化
# ----------------------------------------------------------------------------


def deep_merge(base: dict, over: dict | None) -> dict:
    out = dict(base)
    for key, val in (over or {}).items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = val
    return out


def _migrate(raw: dict) -> dict:
    """旧配置升上来时做一次字段搬迁，否则用户原来的设置会静默失效。

    需要处理的三个历史包袱：
    1. 自动动作从「PPPoE 重拨」改成「重启设备」，段名 redial -> restart
    2. 推送事件 redial_ok / redial_fail -> restart_ok / restart_fail
    3. retention / use_quiet_hours / wait_after_up_sec 这些删掉的死配置，清掉
    """
    old = raw.pop("redial", None)
    if isinstance(old, dict) and "restart" not in raw:
        keys = ("enabled", "triggers", "min_gap_sec", "max_per_day", "fail_limit")
        raw["restart"] = {k: old[k] for k in keys if k in old}
    notify = raw.get("notify")
    if isinstance(notify, dict) and isinstance(notify.get("on"), list):
        rename = {"redial_ok": "restart_ok", "redial_fail": "restart_fail"}
        notify["on"] = [rename.get(e, e) for e in notify["on"]]
    for dead in ("retention", "use_quiet_hours", "quiet_start", "quiet_end", "wait_after_up_sec"):
        raw.pop(dead, None)
        if isinstance(raw.get("restart"), dict):
            raw["restart"].pop(dead, None)
    return raw


def load_cfg() -> dict:
    # 必须先迁移用户存的那份、再用默认值补缺。反过来做的话，
    # deep_merge 会先把 restart 段填满默认值，_migrate 就认不出「这是老配置」了。
    stored: dict = {}
    if CFG_PATH.exists():
        try:
            stored = json.loads(CFG_PATH.read_text("utf-8"))
        except (ValueError, OSError):
            stored = {}
    if not isinstance(stored, dict):
        stored = {}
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
    CFG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), "utf-8")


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
        if STATE_PATH.exists():
            try:
                data = json.loads(STATE_PATH.read_text("utf-8"))
                self.last_action_ts = data.get("last_action_ts", data.get("last_redial_ts", 0.0))
                self.day = data.get("day", "")
                self.day_count = data.get("day_count", 0)
                self.fail_streak = data.get("fail_streak", 0)
                self.broken = data.get("broken", False)
            except (ValueError, OSError):
                pass
        if HIST_PATH.exists():
            try:
                self.history = json.loads(HIST_PATH.read_text("utf-8"))[-HISTORY_KEEP:]
                self.last = self.history[-1] if self.history else None
            except (ValueError, OSError):
                self.history = []

    def save(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        STATE_PATH.write_text(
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
            "utf-8",
        )

    def push(self, record: dict) -> None:
        self.history.append(record)
        self.history = self.history[-HISTORY_KEEP:]
        self.last = record
        try:
            HIST_PATH.write_text(
                json.dumps(self.history, ensure_ascii=False), "utf-8"
            )
        except OSError:
            pass


state = State()


# ----------------------------------------------------------------------------
# 检测逻辑
# ----------------------------------------------------------------------------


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


def classify(wan4: str | None, wan6: str | None, egress4: str | None) -> str:
    if not wan4 and not wan6:
        return "down"
    if not wan4:
        return "no_ipv4"
    if not is_public_ipv4(wan4):
        return "cgnat"
    if egress4 and egress4 != wan4:
        return "multi_nat"
    return "public"


async def run_check(cfg: dict) -> dict:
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

    egress4 = await fetch_egress(cfg["probe_urls"], 4)
    egress6 = None
    if cfg.get("check_ipv6"):
        egress6 = await fetch_egress(cfg.get("probe_v6_urls") or [], 6)

    verdict = classify(status.get("wan4"), status.get("wan6"), egress4)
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

    hooks = []
    if conf.get("webhook"):
        hooks.append((conf["webhook"], {"event": event, "record": record, "text": text}))
    if conf.get("wecom"):
        hooks.append(
            (conf["wecom"], {"msgtype": "text", "text": {"content": text}})
        )
    async with httpx.AsyncClient(timeout=8) as cli:
        for url, payload in hooks:
            try:
                await cli.post(url, json=payload)
            except Exception:
                pass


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
    gap = max(600, int(rd.get("min_gap_sec", 3600)))
    if now - state.last_action_ts < gap:
        left = int(gap - (now - state.last_action_ts))
        return f"距上次重启不足最小间隔，还需 {left}s"

    today = time.strftime("%Y-%m-%d")
    if state.day != today:
        state.day, state.day_count = today, 0
    if state.day_count >= int(rd.get("max_per_day", 6)):
        return f"今日重启已达上限 {rd.get('max_per_day')} 次"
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
        today = time.strftime("%Y-%m-%d")
        if state.day != today:
            state.day, state.day_count = today, 0
        state.day_count += 1
    state.save()
    return started, msg


async def _finish_restart(cfg: dict, started: int, msg: str) -> dict:
    """等设备回来 → 复检 → 通知 → 落历史。断网期间网页这边照旧能刷新。"""
    limit = int(cfg["restart"].get("fail_limit", 3))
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
        state.broken = False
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
    limit = int(cfg["restart"].get("fail_limit", 3))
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
        cfg = load_cfg()
        try:
            if not state.busy:
                record = await run_check(cfg)
                state.push(record)
                if record["verdict"] in (cfg["restart"].get("triggers") or []):
                    reason = restart_guard(cfg, record["verdict"])
                    if reason is None:
                        log.info("判定 %s，开始自动重启：%s", record["verdict"], reason or "通过闸门")
                        state.busy = True
                        try:
                            await do_restart(cfg)
                        finally:
                            state.busy = False
        except Exception as exc:  # 调度器不允许被单次异常打死
            state.push({"ts": int(time.time()), "verdict": "error", "error": str(exc)})
        await asyncio.sleep(max(60, int(cfg.get("interval_sec", 300))))


# ----------------------------------------------------------------------------
# Web 服务
# ----------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(_: FastAPI):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not CFG_PATH.exists():
        save_cfg(load_cfg())
    task = asyncio.create_task(scheduler())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="公网IP守卫", docs_url=None, redoc_url=None, lifespan=lifespan)
security = HTTPBasic()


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
    return {
        "last": state.last,
        "history": state.history[-40:],
        "broken": state.broken,
        "busy": state.busy,
        "fail_streak": state.fail_streak,
        "day_count": state.day_count,
        "max_per_day": cfg["restart"].get("max_per_day"),
        "last_action_ts": int(state.last_action_ts),
        "target": restart_target(cfg),
        "interval_sec": cfg.get("interval_sec"),
        "verdict_text": VERDICT_TEXT,
    }


@app.get("/api/config")
async def api_get_config(_: str = Depends(auth)):
    return load_cfg()


@app.post("/api/config")
async def api_set_config(body: dict, _: str = Depends(auth)):
    cfg = deep_merge(load_cfg(), body)
    save_cfg(cfg)
    return {"ok": True, "config": cfg}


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
    try:
        return await detect_router(
            host,
            payload.get("http_port") or ad.get("http_port") or 80,
        )
    except AdapterError as exc:
        return {"ok": False, "error": str(exc)}


@app.post("/api/test")
async def api_test(_: str = Depends(auth)):
    cfg = load_cfg()
    try:
        adapter = get_adapter(cfg["adapter"])
        status = await adapter.get_status()
    except AdapterError as exc:
        return {"ok": False, "error": str(exc)}
    egress = await fetch_egress(cfg["probe_urls"], 4)
    return {
        "ok": True,
        "status": {k: status[k] for k in ("up", "wan4", "wan6")},
        "egress4": egress,
        "verdict": classify(status.get("wan4"), status.get("wan6"), egress),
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