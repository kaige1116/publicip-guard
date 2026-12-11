"""公网IP守卫 —— 检测主路由 WAN 是否为公网 IPv4，不是则自动重拨。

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
    "redial": {
        "enabled": True,
        "triggers": ["cgnat", "multi_nat"],
        "min_gap_sec": 1800,
        "max_per_day": 6,
        "wait_after_up_sec": 25,
        "fail_limit": 3,
        "use_quiet_hours": False,
        "quiet_start": "02:00",
        "quiet_end": "06:00",
    },
    "notify": {
        "webhook": "",
        "wecom": "",
        "on": ["redial_ok", "redial_fail", "circuit_break"],
    },
    # 历史只留最近 5 条，够看最近情况又不至于让页面和 history.json 越滚越大
    "retention": 5,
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


def load_cfg() -> dict:
    if CFG_PATH.exists():
        try:
            return deep_merge(DEFAULT_CFG, json.loads(CFG_PATH.read_text("utf-8")))
        except (ValueError, OSError):
            pass
    return deep_merge(DEFAULT_CFG, {})


def save_cfg(cfg: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CFG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), "utf-8")


class State:
    def __init__(self) -> None:
        self.last: dict | None = None
        self.history: list[dict] = []
        self.last_redial_ts: float = 0.0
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
                self.last_redial_ts = data.get("last_redial_ts", 0.0)
                self.day = data.get("day", "")
                self.day_count = data.get("day_count", 0)
                self.fail_streak = data.get("fail_streak", 0)
                self.broken = data.get("broken", False)
            except (ValueError, OSError):
                pass
        if HIST_PATH.exists():
            try:
                self.history = json.loads(HIST_PATH.read_text("utf-8"))[-5:]
                self.last = self.history[-1] if self.history else None
            except (ValueError, OSError):
                self.history = []

    def save(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        STATE_PATH.write_text(
            json.dumps(
                {
                    "last_redial_ts": self.last_redial_ts,
                    "day": self.day,
                    "day_count": self.day_count,
                    "fail_streak": self.fail_streak,
                    "broken": self.broken,
                },
                ensure_ascii=False,
            ),
            "utf-8",
        )

    def push(self, record: dict, retention: int = 5) -> None:
        self.history.append(record)
        self.history = self.history[-retention:]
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
        record.update(verdict="error", error=str(exc), wan4=None, wan6=None, egress4=None)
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
# 重拨调度
# ----------------------------------------------------------------------------


def in_quiet_window(start: str, end: str, now: datetime | None = None) -> bool:
    now = now or datetime.now()
    try:
        sh, sm = (int(x) for x in start.split(":"))
        eh, em = (int(x) for x in end.split(":"))
    except (ValueError, AttributeError):
        return True
    cur = now.hour * 60 + now.minute
    lo, hi = sh * 60 + sm, eh * 60 + em
    if lo <= hi:
        return lo <= cur < hi
    return cur >= lo or cur < hi


def redial_guard(cfg: dict, verdict: str) -> str | None:
    """返回 None 表示允许重拨，否则返回拒绝原因。"""
    rd = cfg["redial"]
    if not rd.get("enabled"):
        return "自动重拨已关闭"
    if state.broken:
        return "熔断中，需手动恢复"
    if verdict not in (rd.get("triggers") or []):
        return f"当前判定 {verdict} 不在触发列表内"

    now = time.time()
    gap = max(60, int(rd.get("min_gap_sec", 1800)))
    if now - state.last_redial_ts < gap:
        left = int(gap - (now - state.last_redial_ts))
        return f"距上次重拨不足最小间隔，还需 {left}s"

    today = time.strftime("%Y-%m-%d")
    if state.day != today:
        state.day, state.day_count = today, 0
    if state.day_count >= int(rd.get("max_per_day", 6)):
        return f"今日重拨已达上限 {rd.get('max_per_day')} 次"

    if rd.get("use_quiet_hours") and not in_quiet_window(
        rd.get("quiet_start", "02:00"), rd.get("quiet_end", "06:00")
    ):
        return "当前不在允许重拨的时间段内"
    return None


async def do_redial(cfg: dict) -> dict:
    """执行一次完整重拨：断线 -> 重连 -> 等待 -> 复检。"""
    adapter = get_adapter(cfg["adapter"])
    started = int(time.time())
    state.last_redial_ts = time.time()
    today = time.strftime("%Y-%m-%d")
    if state.day != today:
        state.day, state.day_count = today, 0
    state.day_count += 1
    state.save()

    try:
        await adapter.redial()
    except AdapterError as exc:
        record = {"ts": int(time.time()), "verdict": "error", "error": f"重拨失败：{exc}"}
        state.fail_streak += 1
        # 重拨指令本身就执行不了时也必须计数，否则配置写错会一直重试到天亮
        if state.fail_streak >= int(cfg["redial"].get("fail_limit", 3)):
            state.broken = True
            await notify(cfg, "circuit_break", record)
        else:
            await notify(cfg, "redial_fail", record)
        state.save()
        return {"ok": False, "error": str(exc), "record": record}

    await asyncio.sleep(int(cfg["redial"].get("wait_after_up_sec", 25)))
    record = await run_check(cfg)
    record["redialed"] = True
    record["redial_at"] = started

    if record["verdict"] == "public":
        state.fail_streak = 0
        state.broken = False
        await notify(cfg, "redial_ok", record)
        ok = True
    else:
        state.fail_streak += 1
        if state.fail_streak >= int(cfg["redial"].get("fail_limit", 3)):
            state.broken = True
            await notify(cfg, "circuit_break", record)
        else:
            await notify(cfg, "redial_fail", record)
        ok = record["verdict"] == "public"

    state.save()
    state.push(record, 5)  # 固定只留最近 5 条，忽略旧配置里的 retention
    return {"ok": ok, "record": record, "fail_streak": state.fail_streak, "broken": state.broken}


async def scheduler() -> None:
    while True:
        cfg = load_cfg()
        try:
            if not state.busy:
                record = await run_check(cfg)
                state.push(record, 5)  # 固定只留最近 5 条，忽略旧配置里的 retention
                if record["verdict"] in (cfg["redial"].get("triggers") or []):
                    reason = redial_guard(cfg, record["verdict"])
                    if reason is None:
                        state.busy = True
                        try:
                            await do_redial(cfg)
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
        "max_per_day": cfg["redial"].get("max_per_day"),
        "last_redial_ts": int(state.last_redial_ts),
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
    cfg = load_cfg()
    record = await run_check(cfg)
    state.push(record, 5)  # 固定只留最近 5 条，忽略旧配置里的 retention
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
    # 打一条进容器日志：页面点了没动静时，先看这条有没有出现，
    # 有 = 后端收到了（问题在重拨逻辑），没有 = 请求根本没到后端（前端/反代/浏览器）。
    log.info("收到手动重拨请求")
    if state.busy:
        raise HTTPException(409, "已有任务在执行")
    cfg = load_cfg()
    state.busy = True
    try:
        return await do_redial(cfg)
    finally:
        state.busy = False


@app.post("/api/restart")
async def api_restart(_: str = Depends(auth)):
    """重启路由器。比重拨更彻底，但断网时间也长得多（约 1~2 分钟）。"""
    log.info("收到手动重启请求")
    if state.busy:
        raise HTTPException(409, "已有任务在执行")
    cfg = load_cfg()
    ad = cfg["adapter"]
    log.info("重启目标：%s %s（%s）", ad.get("type"), ad.get("host"), ad.get("iface"))
    state.busy = True
    try:
        adapter = get_adapter(ad)
        msg = await adapter.restart()
    except AdapterError as exc:
        log.warning("重启失败：%s", exc)
        return {"ok": False, "error": str(exc)}
    finally:
        state.busy = False
    log.info("重启指令已受理：%s", msg)
    return {"ok": True, "msg": msg}


@app.post("/api/reset-breaker")
async def api_reset(_: str = Depends(auth)):
    state.broken = False
    state.fail_streak = 0
    state.save()
    return {"ok": True}