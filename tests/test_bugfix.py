"""2026-12-12 逻辑复盘里那些坑的回归测试（不发真实网络请求）。

跑法：  python3 tests/test_bugfix.py

覆盖：
  1. 配置里出现 null / 字符串时，闸门和调度器不能炸（safe_int）
  2. 0.0.0.0 必须判成「拨号未上线」，不能判成「运营商大内网」再去重启
  3. /api/restart 遇到非 AdapterError 必须放开 busy，不能永久 409
  4. ubus 回包缺 ubus_rpc_session 要变成 AdapterError，不是 KeyError
  5. 「今日已重启」跨天要归零，历史条数按 HISTORY_KEEP 截断
  6. webhook 报文按域名分工种（飞书 / 钉钉 / 企业微信 / 自定义）
"""

import asyncio
import os
import sys
import tempfile
import time

os.environ["DATA_DIR"] = tempfile.mkdtemp()

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import main  # noqa: E402
from drivers import openwrt  # noqa: E402

PASS, FAIL = [], []


def ok(name):
    PASS.append(name)
    print(f"  PASS  {name}")


def bad(name, why):
    FAIL.append(name)
    print(f"  FAIL  {name}: {why}")


def check(name, cond, why=""):
    ok(name) if cond else bad(name, why)


# ---------------------------------------------------------------------------
print("=== 1. 坏配置不能让闸门 / 调度器炸 ===")
check("safe_int(None) 退回默认", main.safe_int(None, 300) == 300)
check("safe_int('abc') 退回默认", main.safe_int("abc", 300) == 300)
check("safe_int('600') 正常转换", main.safe_int("600", 300) == 600)

cfg_null = {"restart": {"enabled": True, "triggers": ["cgnat"],
                        "min_gap_sec": None, "max_per_day": None, "fail_limit": None}}
main.state.last_action_ts = 0.0
main.state.day, main.state.day_count = time.strftime("%Y-%m-%d"), 0
main.state.broken = False
try:
    reason = main.restart_guard(cfg_null, "cgnat")
    check("min_gap_sec=null 时闸门不抛异常", True)
    check("null 的最小间隔按 3600 兜底", reason is None, str(reason))
except Exception as exc:  # noqa: BLE001
    check("min_gap_sec=null 时闸门不抛异常", False, f"{type(exc).__name__}: {exc}")

main.state.day_count = 6
reason = main.restart_guard(cfg_null, "cgnat")
check("max_per_day=null 时按 6 兜底拦截", reason is not None and "上限" in reason, str(reason))

# 调度器：interval_sec 是字符串时，以前 sleep() 那行在 try 外面，协程直接死
sleeps = []


async def fake_sleep(sec):
    sleeps.append(sec)
    if len(sleeps) >= 2:
        raise SystemExit  # 跳出无限循环


async def one_loop():
    real_sleep = main.asyncio.sleep
    real_check = main.run_check

    async def quiet_check(cfg):
        return {"ts": int(time.time()), "verdict": "public", "wan4": "1.2.3.4"}

    main.asyncio.sleep = fake_sleep
    main.run_check = quiet_check
    try:
        await main.scheduler()
    except SystemExit:
        pass
    finally:
        main.asyncio.sleep = real_sleep
        main.run_check = real_check


orig_load = main.load_cfg
bad_cfg = dict(main.DEFAULT_CFG)
bad_cfg["interval_sec"] = "abc"
main.load_cfg = lambda: bad_cfg
main.state.busy = False
try:
    asyncio.run(one_loop())
    check("interval_sec='abc' 时调度器仍活着", len(sleeps) >= 1, str(sleeps))
    check("坏 interval 退回 300 秒", sleeps and sleeps[0] == 300, str(sleeps[:1]))
except Exception as exc:  # noqa: BLE001
    check("interval_sec='abc' 时调度器仍活着", False, f"{type(exc).__name__}: {exc}")
finally:
    main.load_cfg = orig_load

# ---------------------------------------------------------------------------
print("\n=== 2. 0.0.0.0 不能判成 cgnat ===")
check("0.0.0.0 -> down", main.classify("0.0.0.0", None, "1.2.3.4") == "down",
      main.classify("0.0.0.0", None, "1.2.3.4"))
check("0.0.0.0 + v6 -> down（无 v4 才是 no_ipv4）",
      main.classify("0.0.0.0", "2408::1", "1.2.3.4") == "no_ipv4",
      main.classify("0.0.0.0", "2408::1", "1.2.3.4"))
check("出口是 0.0.0.0 时忽略它，不误判 multi_nat",
      main.classify("171.36.228.154", None, "0.0.0.0") == "egress_unknown",
      main.classify("171.36.228.154", None, "0.0.0.0"))
check("没配回显地址时退回只看 WAN 段（不谎报出口未知）",
      main.classify("171.36.228.154", None, None, False) == "public",
      main.classify("171.36.228.154", None, None, False))
check("169.254 链路本地不作为 WAN", main.usable_ipv4("169.254.1.1") is None)
check("正常公网地址原样返回", main.usable_ipv4("171.36.228.154") == "171.36.228.154")
check("ubus pick_ipv4 跳过 0.0.0.0", openwrt.pick_ipv4([{"address": "0.0.0.0"}]) is None)
check("ubus pick_ipv4 仍能取到真地址",
      openwrt.pick_ipv4([{"address": "0.0.0.0"}, {"address": "10.0.0.2/24"}]) == "10.0.0.2")
from drivers.zte import _usable_ipv4  # noqa: E402

check("zte _usable_ipv4 过滤 0.0.0.0", _usable_ipv4("0.0.0.0") is None)

# ---------------------------------------------------------------------------
print("\n=== 3. /api/restart 遇非 AdapterError 也要放开 busy ===")


class BoomAdapter:
    async def restart(self):
        raise KeyError("ubus_rpc_session")


main.state.busy = False
orig_get_adapter = main.get_adapter
main.get_adapter = lambda cfg: BoomAdapter()
try:
    res = asyncio.run(main.api_restart("tester"))
    check("返回 ok=False", res.get("ok") is False, str(res))
    check("错误里点明异常类型", "KeyError" in str(res.get("error")), str(res.get("error")))
    check("busy 已复位（不会永久 409）", main.state.busy is False, str(main.state.busy))
finally:
    main.get_adapter = orig_get_adapter
    main.state.busy = False

# ---------------------------------------------------------------------------
print("\n=== 4. ubus 回包异常要变成 AdapterError ===")


class _FakeResp:
    def __init__(self, data):
        self._d = data
        self.status_code = 200
        self.text = ""

    def json(self):
        return self._d

    def raise_for_status(self):
        return None


class _FakeCli:
    result = [0, {}]

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, json=None):
        return _FakeResp({"jsonrpc": "2.0", "result": type(self).result})


real_cli = openwrt.httpx.AsyncClient
openwrt.httpx.AsyncClient = _FakeCli
try:
    _FakeCli.result = [0, {}]
    adp = openwrt.UbusAdapter({"host": "192.168.5.5", "username": "root", "password": "x"})
    try:
        asyncio.run(adp._login())
        check("缺 ubus_rpc_session 抛 AdapterError", False, "没有抛异常")
    except main.AdapterError as exc:
        check("缺 ubus_rpc_session 抛 AdapterError", "ubus_rpc_session" in str(exc), str(exc))
    except Exception as exc:  # noqa: BLE001
        check("缺 ubus_rpc_session 抛 AdapterError", False, f"{type(exc).__name__}: {exc}")

    _FakeCli.result = [0, {"ubus_rpc_session": "sid-123"}]
    adp = openwrt.UbusAdapter({"host": "192.168.5.5", "username": "root", "password": "x"})
    check("正常回包仍能拿到会话", asyncio.run(adp._login()) == "sid-123")
finally:
    openwrt.httpx.AsyncClient = real_cli

# ---------------------------------------------------------------------------
print("\n=== 5. 跨天计数与历史长度 ===")
main.state.day, main.state.day_count = "2020-01-01", 6
st = asyncio.run(main.api_status("tester"))
check("status 里 day_count 已按天归零", st["day_count"] == 0, str(st["day_count"]))
check("max_per_day 是数字", isinstance(st["max_per_day"], int), str(st["max_per_day"]))

main.state.history = []
for i in range(8):
    main.state.push({"ts": int(time.time()) + i, "verdict": "public", "wan4": f"1.2.3.{i}"})
check("历史只保留 HISTORY_KEEP 条", len(main.state.history) == main.HISTORY_KEEP,
      str(len(main.state.history)))
st = asyncio.run(main.api_status("tester"))
check("/api/status 不再返回超量历史", len(st["history"]) == main.HISTORY_KEEP,
      str(len(st["history"])))

# ---------------------------------------------------------------------------
print("\n=== 6. webhook 报文按域名分工种 ===")
rec = {"verdict": "cgnat", "ts": int(time.time())}
p = main._hook_payload("https://open.feishu.cn/open-apis/bot/v2/hook/xxx", "restart_ok", rec, "hi")
check("飞书用 msg_type/content", p.get("msg_type") == "text" and p["content"]["text"] == "hi", str(p))
p = main._hook_payload("https://oapi.dingtalk.com/robot/send?access_token=x", "restart_ok", rec, "hi")
check("钉钉用 msgtype/text.content", p.get("msgtype") == "text" and p["text"]["content"] == "hi", str(p))
p = main._hook_payload("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x", "restart_ok", rec, "hi")
check("企业微信用 msgtype/text.content", p.get("msgtype") == "text", str(p))
p = main._hook_payload("http://192.168.5.9:9000/hook", "restart_ok", rec, "hi")
check("自定义地址仍发结构化 JSON", p.get("event") == "restart_ok" and p.get("text") == "hi", str(p))

# ---------------------------------------------------------------------------
print()
total = len(PASS) + len(FAIL)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项（共 {total} 项）")
if FAIL:
    for name in FAIL:
        print(f"  - {name}")
    sys.exit(1)
