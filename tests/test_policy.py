"""闸门与配置迁移的单元测试（不发网络请求）。

跑法：  python3 tests/test_policy.py
覆盖 2026-12-12 自动策略从「PPPoE 重拨」改成「重启设备」带来的两处风险：
  1. 旧 config.json 里的 redial 段、redial_ok/redial_fail 事件不能静默失效
  2. 重启断网 1~2 分钟，闸门（间隔 / 每日上限 / 熔断 / 触发判定）必须照旧拦住
"""

import os
import sys
import tempfile
import time

os.environ["DATA_DIR"] = tempfile.mkdtemp()

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import main  # noqa: E402

REAL_RUN_CHECK = main.run_check   # 第 3 节会把它换成假检测，第 5 节要换回来

PASS, FAIL = [], []


def ok(name):
    PASS.append(name)
    print(f"  PASS  {name}")


def bad(name, why):
    FAIL.append(name)
    print(f"  FAIL  {name}: {why}")


def check(name, cond, why=""):
    ok(name) if cond else bad(name, why)


print("=== 1. 旧配置迁移 ===")
old = {
    "interval_sec": 120,
    "adapter": {"type": "zte", "host": "192.168.5.1", "password": "x"},
    "redial": {
        "enabled": False,
        "triggers": ["cgnat"],
        "min_gap_sec": 1800,
        "max_per_day": 3,
        "fail_limit": 5,
        "wait_after_up_sec": 25,
        "use_quiet_hours": True,
        "quiet_start": "02:00",
        "quiet_end": "06:00",
    },
    "notify": {"on": ["redial_ok", "circuit_break"]},
    "retention": 5,
}
mig = main._migrate(dict(old))
check("redial 段搬成 restart", "restart" in mig and "redial" not in mig, str(mig.keys()))
check("开关与闸门数值全部保留",
      mig["restart"] == {"enabled": False, "triggers": ["cgnat"], "min_gap_sec": 1800,
                         "max_per_day": 3, "fail_limit": 5},
      str(mig.get("restart")))
check("死配置已清掉",
      "retention" not in mig and "use_quiet_hours" not in mig["restart"]
      and "wait_after_up_sec" not in mig["restart"])
check("事件名改成 restart_ok",
      mig["notify"]["on"] == ["restart_ok", "circuit_break"], str(mig["notify"]["on"]))

# 落盘 → 重新读，确认迁移后还能被 load_cfg 认出来
main.CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
import json  # noqa: E402

main.CFG_PATH.write_text(json.dumps(old), "utf-8")
cfg = main.load_cfg()
check("load_cfg 读旧文件也能拿到 restart 段", cfg["restart"]["min_gap_sec"] == 1800,
      str(cfg.get("restart")))
check("默认值补全新字段", cfg["restart"]["enabled"] is False)
main.CFG_PATH.unlink()

print("=== 2. 自动重启闸门 ===")
base = {
    "restart": {
        "enabled": True,
        "triggers": ["cgnat", "down"],
        "min_gap_sec": 3600,
        "max_per_day": 2,
        "fail_limit": 3,
    }
}

main.state.broken = False
main.state.last_action_ts = 0.0
main.state.day = ""
main.state.day_count = 0

check("判定命中且无限制时放行", main.restart_guard(base, "cgnat") is None,
      str(main.restart_guard(base, "cgnat")))

r = main.restart_guard(base, "multi_nat")
check("判定不在触发列表内则拒绝", r is not None and "不在触发列表" in r, str(r))

r = main.restart_guard({**base, "restart": {**base["restart"], "enabled": False}}, "cgnat")
check("总开关关闭则拒绝", r is not None and "已关闭" in r, str(r))

main.state.broken = True
r = main.restart_guard(base, "cgnat")
check("熔断中则拒绝", r is not None and "熔断" in r, str(r))
main.state.broken = False

main.state.last_action_ts = time.time() - 60
r = main.restart_guard(base, "cgnat")
check("距上次重启不足间隔则拒绝", r is not None and "最小间隔" in r, str(r))
main.state.last_action_ts = time.time() - 7200

main.state.day = time.strftime("%Y-%m-%d")
main.state.day_count = 2
r = main.restart_guard(base, "cgnat")
check("当日次数用尽则拒绝", r is not None and "上限" in r, str(r))

main.state.day_count = 0
check("跨天后重新放行", main.restart_guard(base, "cgnat") is None)

print("=== 3. do_restart 端到端（假适配器 + 假检测）===")
import asyncio  # noqa: E402

main.RECOVER_INTERVAL_SEC = 0.01   # 真跑 10 秒，测试里压到 10 毫秒
main.RECOVER_TIMEOUT_SEC = 0.05
EVENTS = []


class FakeAdapter:
    def __init__(self, boom=False):
        self.boom = boom

    async def restart(self):
        if self.boom:
            raise main.AdapterError("固件拒绝重启")
        return "设备正在重启"


async def _notify(cfg, event, record):
    EVENTS.append(event)


main.notify = _notify
cfg2 = json.loads(json.dumps(main.DEFAULT_CFG))


def reset():
    main.state.broken = False
    main.state.fail_streak = 0
    main.state.last_action_ts = 0.0
    main.state.day = ""
    main.state.day_count = 0
    main.state.history.clear()
    EVENTS.clear()


# 3a 重启后恢复成公网 -> 成功、计数 +1、事件 restart_ok
reset()
main.get_adapter = lambda ad: FakeAdapter()


async def check_ok(cfg):
    return {"ts": int(time.time()), "verdict": "public", "wan4": "171.36.228.154"}


main.run_check = check_ok
res = asyncio.run(main.do_restart(cfg2))
check("重启后拿到公网判成功", res["ok"] is True, str(res))
check("成功推送 restart_ok", EVENTS == ["restart_ok"], str(EVENTS))
check("配额记数 +1", main.state.day_count == 1, str(main.state.day_count))
check("历史记录标了已重启", main.state.history[-1].get("restarted") is True,
      str(main.state.history[-1]))


# 3b 重启后仍是内网 -> 失败计数、事件 restart_fail
reset()


async def check_cgnat(cfg):
    return {"ts": int(time.time()), "verdict": "cgnat", "wan4": "100.64.3.2"}


main.run_check = check_cgnat
res = asyncio.run(main.do_restart(cfg2))
check("重启后仍是内网判失败", res["ok"] is False, str(res))
check("失败计数 +1", main.state.fail_streak == 1, str(main.state.fail_streak))
check("失败推送 restart_fail", EVENTS == ["restart_fail"], str(EVENTS))


# 3c 连续失败到阈值 -> 熔断
main.state.fail_streak = 2
EVENTS.clear()
asyncio.run(main.do_restart(cfg2))
check("连续失败达到阈值则熔断", main.state.broken is True, str(main.state.broken))
check("熔断推送 circuit_break", EVENTS == ["circuit_break"], str(EVENTS))


# 3d 重启指令本身失败 -> 报错也要计数
reset()
main.get_adapter = lambda ad: FakeAdapter(boom=True)
res = asyncio.run(main.do_restart(cfg2))
check("下发失败返回 ok=False", res["ok"] is False, str(res))
check("下发失败也计入失败数", main.state.fail_streak == 1, str(main.state.fail_streak))
check("下发失败不白跑一轮等待", res["record"]["verdict"] == "error", str(res["record"]))


# 3e 设备一直不回来 -> 超时写一条 error 记录，不静默
reset()
main.get_adapter = lambda ad: FakeAdapter()


async def check_dead(cfg):
    return {"ts": int(time.time()), "verdict": "error", "error": "连不上"}


main.run_check = check_dead
res = asyncio.run(main.do_restart(cfg2))
rec = res["record"]
check("恢复超时留下 error 记录", rec["verdict"] == "error" and "没有恢复响应" in rec["error"],
      str(rec))


# 3f 手动重启：不占每日配额，但必须刷新「上次动作时间」，否则自动策略立刻再重启一次
reset()
main.get_adapter = lambda ad: FakeAdapter()
asyncio.run(main._issue_restart(cfg2, count=False))
check("手动重启不占每日配额", main.state.day_count == 0, str(main.state.day_count))
check("手动重启会压住最小间隔", main.state.last_action_ts > 0, str(main.state.last_action_ts))
r = main.restart_guard(cfg2, "cgnat")
check("手动重启后自动策略被间隔拦住", r is not None and "最小间隔" in r, str(r))

print("=== 4. 重启打到哪台设备（防打错）===")
# 前面几节把 main.get_adapter 换成了假适配器，这里换回真的
from adapters import UbusAdapter, ZteAdapter, get_adapter as real_get_adapter  # noqa: E402

main.get_adapter = real_get_adapter
# 4a 适配器工厂按 type 分发，不能“看地址猜”
ubus_ad = {"type": "ubus", "host": "192.168.5.5", "username": "root",
           "password": "x", "iface": "wan", "http_port": 80}
zte_ad = {"type": "zte", "host": "192.168.5.1", "username": "admin",
          "password": "x", "iface": "wan1", "http_port": 80}
check("type=ubus 走 UbusAdapter",
      isinstance(main.get_adapter(ubus_ad), UbusAdapter), type(main.get_adapter(ubus_ad)).__name__)
check("type=zte 走 ZteAdapter",
      isinstance(main.get_adapter(zte_ad), ZteAdapter), type(main.get_adapter(zte_ad)).__name__)

# 4b 重启目标取的是「已保存的配置」，页面没保存就改下拉不会影响后端
main.CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
main.CFG_PATH.write_text(json.dumps({"adapter": ubus_ad}), "utf-8")
tgt = main.restart_target(main.load_cfg())
check("保存成 OpenWrt 后目标是 .5", tgt["host"] == "192.168.5.5" and tgt["type"] == "ubus", str(tgt))
main.CFG_PATH.write_text(json.dumps({"adapter": zte_ad}), "utf-8")
tgt = main.restart_target(main.load_cfg())
check("换成中兴后目标是 .1", tgt["host"] == "192.168.5.1" and tgt["type"] == "zte", str(tgt))
main.CFG_PATH.unlink()

# 4c /api/status 要带 target，页面靠它显示“到底会重启哪台”
st = asyncio.run(main.api_status("admin"))
check("/api/status 返回重启目标", st.get("target", {}).get("host") == "192.168.5.1",
      str(st.get("target")))

print("=== 5. ubus 接口名填错时给出可用列表 ===")
import ubus_util  # noqa: E402

IFS = [
    {"interface": "loopback", "up": True, "proto": "static"},
    {"interface": "lan", "up": True, "proto": "static"},
    {"interface": "wan6", "up": False, "proto": "dhcpv6"},
    {"interface": "wwan", "up": True, "proto": "dhcp"},
]
hint = ubus_util.build_hint("wan", "network.interface.wan.status 失败，返回码 -32002", IFS)
check("提示里列出设备上的接口", "loopback, lan, wan6, wwan" in hint, hint)
check("提示里指出真正在用的拨号口", "wwan" in hint.split("拨号口是")[-1], hint)

hint2 = ubus_util.build_hint("wan", "返回码 -32002", [{"interface": "lan", "up": True,
                                                       "proto": "static"}])
check("没有候选口时给出口语提示", "旁路由拨号口常是 wwan" in hint2, hint2)
check("拿不到接口列表也不崩", "取不到接口列表" in ubus_util.build_hint("wan", "x", []), "")


# 走一遍 run_check：类型是 ubus 时才做解释，其他错误原样透传
class BoomAdapter:
    def __init__(self, msg):
        self.msg = msg

    async def get_status(self):
        raise main.AdapterError(self.msg)


async def _fake_list(cfg):
    return IFS


ubus_util.list_interfaces = _fake_list
main.run_check = REAL_RUN_CHECK
main.get_adapter = lambda ad: BoomAdapter("network.interface.wan.status 失败，返回码 -32002")
rec = asyncio.run(main.run_check({"adapter": {"type": "ubus", "host": "192.168.5.5", "iface": "wan"},
                                  "probe_urls": [], "check_ipv6": False}))
check("run_check 的报错带上接口列表", "设备上可选" in rec["error"], rec["error"])

main.get_adapter = lambda ad: BoomAdapter("访问被拒绝")
rec = asyncio.run(main.run_check({"adapter": {"type": "ubus", "host": "192.168.5.5", "iface": "wan"},
                                  "probe_urls": [], "check_ipv6": False}))
check("非 -32002 的错误不加料", rec["error"] == "访问被拒绝", rec["error"])

print()
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
sys.exit(0 if not FAIL else 1)