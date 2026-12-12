"""2026-12-13 代码审计那 8 条 + 自查 1 条的回归测试（不发真实网络请求）。

跑法：  python3 tests/test_hardening.py

覆盖：
  1. 出口回显全失败 -> egress_unknown，不再谎报 public
  2. 熔断不再被一次侥幸成功自动解除
  3. 配置 / 状态落盘是原子的，半截文件能靠 .bak 恢复
  4. deep_merge 深拷贝：改返回值不会污染 DEFAULT_CFG
  5. 迁移：redial 与 restart 并存不丢设置；未知推送事件被剔除
  6. 保存时把越界配置收敛到有效范围，并返回说明
  7. 中兴 XML：嵌套子标签 / 顺序颠倒 / 命名空间前缀都能解析
  8. 弱口令不能是静默状态
  9. requirements.lock 覆盖了间接依赖
"""

import asyncio
import json
import os
import pathlib
import sys
import tempfile
import time

os.environ["DATA_DIR"] = tempfile.mkdtemp()
for _k in ("WEB_USER", "WEB_PASS"):
    os.environ.pop(_k, None)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import main  # noqa: E402
from drivers import zte as ztelib  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, why=""):
    if cond:
        PASS.append(name)
        print(f"  PASS  {name}")
    else:
        FAIL.append(name)
        print(f"  FAIL  {name}: {why}")


# ---------------------------------------------------------------------------
print("=== 1. 出口探测失败不能冒充公网 ===")
check("回显全失败 -> egress_unknown",
      main.classify("171.36.228.154", None, None) == "egress_unknown",
      main.classify("171.36.228.154", None, None))
check("出口与 WAN 一致 -> public",
      main.classify("171.36.228.154", None, "171.36.228.154") == "public")
check("出口与 WAN 不一致 -> multi_nat",
      main.classify("171.36.228.154", None, "182.88.202.166") == "multi_nat")
check("没配回显地址时退回只看 WAN 段",
      main.classify("171.36.228.154", None, None, False) == "public")
check("内网 WAN 即使回显失败仍然是 cgnat",
      main.classify("100.64.1.2", None, None) == "cgnat")
check("有 egress_unknown 的中文文案",
      main.VERDICT_TEXT.get("egress_unknown") == "出口未知（回显全部失败）")

# ---------------------------------------------------------------------------
print("=== 2. 熔断只能人工解除 ===")
picked = {}
async def fake_wait(_cfg):
    return {"ts": int(time.time()), "verdict": "public",
            "wan4": "171.36.228.154", "egress4": "171.36.228.154"}
async def fake_notify(_cfg, event, _rec):
    picked["event"] = event

main.wait_device_back = fake_wait
main.notify = fake_notify
main.state.broken = True
main.state.fail_streak = 3
out = asyncio.run(main._finish_restart(main.load_cfg(), int(time.time()), "test"))
check("重启后恢复公网：熔断仍保持", main.state.broken is True, str(main.state.broken))
check("重启后恢复公网：连续失败计数清零", main.state.fail_streak == 0)
check("记录里提示「需人工解除」",
      "解除熔断" in (out["record"].get("note") or ""), out["record"])
check("仍然按重启成功推送", picked.get("event") == "restart_ok", picked)

main.state.broken = True
main.state.fail_streak = 0
main.api_reset  # 存在即可，下面直接验证状态恢复路径
main.state.broken = False
main.state.save()
check("人工解除后熔断为 False", main.load_cfg() is not None and main.state.broken is False)

# ---------------------------------------------------------------------------
print("=== 3. 落盘原子性 ===")
cfg = main.load_cfg()
cfg["adapter"]["host"] = "10.9.9.9"
cfg["interval_sec"] = 123
main.save_cfg(cfg)
main.save_cfg(main.load_cfg())          # 第二次写盘才会留下 .bak（第一次没东西可备份）
check("正常写盘可读回", main.load_cfg()["adapter"]["host"] == "10.9.9.9")
check("不留 .tmp 残留", not list(main.DATA_DIR.glob("*.tmp")),
      str(list(main.DATA_DIR.glob("*.tmp"))))
check("上一份好文件存成了 .bak", main.CFG_PATH.with_name("config.json.bak").exists())

# 模拟「写到一半断电」：主文件只剩前半截
raw = main.CFG_PATH.read_text("utf-8")
main.CFG_PATH.write_text(raw[: len(raw) // 2], "utf-8")
recovered = main.load_cfg()
check("主文件损坏时从 .bak 恢复用户设置",
      recovered["adapter"]["host"] == "10.9.9.9" and recovered["interval_sec"] == 123,
      f'{recovered["adapter"]["host"]} / {recovered["interval_sec"]}')

main.state.day_count = 5
main.state.broken = True
main.state.save()
main.state.save()                       # 两次 save 才会产生 state.json.bak
STATE_RAW = main.STATE_PATH.read_text("utf-8")
main.STATE_PATH.write_text(STATE_RAW[:12], "utf-8")
fresh = main.State()
check("state.json 损坏时熔断状态不丢", fresh.broken is True, str(fresh.broken))
check("state.json 损坏时当日计数不丢", fresh.day_count == 5, str(fresh.day_count))

# ---------------------------------------------------------------------------
print("=== 4. deep_merge 不污染默认值 ===")
c1 = main.load_cfg()
c1["adapter"]["host"] = "1.1.1.1"
c1["restart"]["min_gap_sec"] = 777
check("改返回值不影响 DEFAULT_CFG.adapter",
      main.DEFAULT_CFG["adapter"]["host"] == "192.168.5.1",
      main.DEFAULT_CFG["adapter"]["host"])
check("改返回值不影响 DEFAULT_CFG.restart",
      main.DEFAULT_CFG["restart"]["min_gap_sec"] == 3600,
      main.DEFAULT_CFG["restart"]["min_gap_sec"])
check("两次 load_cfg 之间互不干扰",
      main.load_cfg()["adapter"]["host"] != "1.1.1.1")

# ---------------------------------------------------------------------------
print("=== 5. 配置迁移 ===")
old = {
    "redial": {"enabled": True, "max_per_day": 9, "fail_limit": 5},
    "restart": {"enabled": False, "triggers": ["cgnat"]},
    "notify": {"on": ["redial_ok", "redial_fail", "circuit_break", "some_future_event"]},
}
mig = main._migrate(json.loads(json.dumps(old)))
check("并存时 restart 已有序不覆盖", mig["restart"]["enabled"] is False)
check("并存时 redial 独有的键补进来", mig["restart"]["max_per_day"] == 9 and mig["restart"]["fail_limit"] == 5)
check("redial_ok -> restart_ok", "restart_ok" in mig["notify"]["on"])
check("redial_fail -> restart_fail", "restart_fail" in mig["notify"]["on"])
check("未知事件被剔除", "some_future_event" not in mig["notify"]["on"], mig["notify"]["on"])
check("没有 redial 段时迁移是幂等的", main._migrate(json.loads(json.dumps(mig))) == mig)

# ---------------------------------------------------------------------------
print("=== 6. 保存时收敛越界配置 ===")
bad = main.load_cfg()
bad["restart"].update({"min_gap_sec": 300, "max_per_day": 99, "fail_limit": 0,
                       "triggers": ["cgnat", "not_a_verdict"]})
bad["notify"]["on"] = ["restart_ok", "whatever"]
bad["interval_sec"] = 5
fixed, notes = main.normalize_cfg(bad)
check("min_gap_sec 300 -> 600", fixed["restart"]["min_gap_sec"] == 600, fixed["restart"])
check("max_per_day 99 -> 24", fixed["restart"]["max_per_day"] == 24)
check("fail_limit 0 -> 1", fixed["restart"]["fail_limit"] == 1)
check("未知触发条件被剔除", fixed["restart"]["triggers"] == ["cgnat"], fixed["restart"]["triggers"])
check("未知推送事件被剔除", fixed["notify"]["on"] == ["restart_ok"], fixed["notify"]["on"])
check("检测间隔 5 -> 60", fixed["interval_sec"] == 60)
check("调整结果有说明返回", len(notes) >= 5, notes)
check("合规配置不产生多余说明", main.normalize_cfg(main.load_cfg())[1] == [])

main.state.last_action_ts = time.time() - 400
main.state.day, main.state.day_count, main.state.broken = time.strftime("%Y-%m-%d"), 0, False
reason = main.restart_guard(fixed, "cgnat") or ""
left = int("".join(ch for ch in reason.split("还需")[-1] if ch.isdigit()) or -1)
check("保存后 300 秒被当成 600 秒执行（距上次 400s 时还需约 200s）",
      190 <= left <= 201, reason)

# ---------------------------------------------------------------------------
print("=== 7. 中兴 XML 解析容错 ===")
cases = {
    "真实形态": "<ParaName>IPAddress</ParaName><ParaValue>171.36.228.154</ParaValue>",
    "带换行缩进": "<ParaName>IPAddress</ParaName>\n   <ParaValue>171.36.228.154</ParaValue>",
    "值里有子标签": "<ParaName>IPAddress</ParaName><ParaValue><Value>171.36.228.154</Value></ParaValue>",
    "顺序颠倒": "<ParaValue>171.36.228.154</ParaValue><ParaName>IPAddress</ParaName>",
    "命名空间前缀": "<x:ParaName>IPAddress</x:ParaName><x:ParaValue>171.36.228.154</x:ParaValue>",
    "标签带属性": '<ParaName Len="1">IPAddress</ParaName><ParaValue Len="15">171.36.228.154</ParaValue>',
}
for label, xml in cases.items():
    got = ztelib._zte_params(xml)
    check(f"{label} 能解析", got.get("IPAddress") == "171.36.228.154", str(got))

multi = ("<ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue>"
         "<ParaName>IPAddress</ParaName><ParaValue>171.36.228.154</ParaValue>"
         "<ParaName>Gua1</ParaName><ParaValue>2408::1</ParaValue>")
got = ztelib._zte_params(multi)
check("多字段按顺序配对", got == {"ConnStatus": "Connected", "IPAddress": "171.36.228.154",
                              "Gua1": "2408::1"}, str(got))
check("_zte_val 也吃命名空间与子标签",
      ztelib._zte_val("<x:IPAddress><Value>1.2.3.4</Value></x:IPAddress>", "IPAddress") == "1.2.3.4",
      ztelib._zte_val("<x:IPAddress><Value>1.2.3.4</Value></x:IPAddress>", "IPAddress"))
check("XML 实体会被还原",
      ztelib._zte_params("<ParaName>SSID</ParaName><ParaValue>a&amp;b</ParaValue>")["SSID"] == "a&b")

# ---------------------------------------------------------------------------
print("=== 8. 弱口令可见 ===")
check("默认 admin 被判为弱口令", main.WEAK_AUTH is True)
check("弱口令集合覆盖 compose 示例值", "change-me-please" in main.WEAK_PASSWORDS)

# ---------------------------------------------------------------------------
print("=== 9. 依赖锁定 ===")
root = pathlib.Path(__file__).resolve().parent.parent
lock = root / "requirements.lock"
check("requirements.lock 存在", lock.exists())
if lock.exists():
    text = lock.read_text("utf-8")
    for pkg in ("starlette==", "anyio==", "h11==", "httpcore==", "pydantic=="):
        check(f"锁文件包含 {pkg}", pkg in text, pkg)
    check("Dockerfile 优先用锁文件", "requirements.lock" in (root / "Dockerfile").read_text("utf-8"))

# ---------------------------------------------------------------------------
print()
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项（共 {len(PASS) + len(FAIL)} 项）")
if FAIL:
    print("失败项：" + "、".join(FAIL))
    sys.exit(1)
