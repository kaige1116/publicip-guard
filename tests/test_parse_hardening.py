"""中兴解析层两处单点故障的回归测试（不发真实网络请求）。

跑法：  python3 tests/test_parse_hardening.py

覆盖：
  1. _parse_write_token：属性 / 命名空间 / <Value> 包一层 / 顺序颠倒 都能取到 sessionTmpToken
  2. _parse_write_token：取不到时返回空串（上层会退回登录令牌，属已知降级路径）
  3. _zte_any_ipv4：模版里网关地址排在前面时，不能把 192.168.5.1 当成 WAN
  4. _zte_any_ipv4：排除本机后台地址所在网段
  5. _zte_any_ipv4：公网 > 100.64/10 > 其它内网的挑选顺序
  6. _zte_any_ipv4：只有本机网段地址时返回 None（让上层走「未拨号」判定，而不是伪装成正常）
"""

import os
import sys
import tempfile

os.environ["DATA_DIR"] = tempfile.mkdtemp()
for _k in ("WEB_USER", "WEB_PASS"):
    os.environ.pop(_k, None)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
from drivers import zte as ztelib  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, why=""):
    if cond:
        PASS.append(name)
        print(f"  PASS  {name}")
    else:
        FAIL.append(name)
        print(f"  FAIL  {name}: {why}")


TOK = "842588959346199995512332"

# ---------------------------------------------------------------------------
print("=== 1. 写令牌 sessionTmpToken 的几种固件写法 ===")
check(
    "原样（真机回包形态）",
    ztelib.ZteAdapter._parse_write_token(
        f"<LUA_SESSION_TOKEN><Instance><ParaName>sessionTmpToken</ParaName>"
        f"<ParaValue>{TOK}</ParaValue></Instance></LUA_SESSION_TOKEN>"
    ) == TOK,
)

check(
    "标签带属性",
    ztelib.ZteAdapter._parse_write_token(
        f'<LUA_SESSION_TOKEN ID="1"><Instance InstID="2">'
        f'<ParaName v="1">sessionTmpToken</ParaName><ParaValue v="2">{TOK}</ParaValue>'
        f"</Instance></LUA_SESSION_TOKEN>"
    ) == TOK,
)

check(
    "命名空间前缀",
    ztelib.ZteAdapter._parse_write_token(
        f"<soap:LUA_SESSION_TOKEN><soap:Instance><soap:ParaName>sessionTmpToken</soap:ParaName>"
        f"<soap:ParaValue>{TOK}</soap:ParaValue></soap:Instance></soap:LUA_SESSION_TOKEN>"
    ) == TOK,
)

check(
    "值被 <Value> 包一层",
    ztelib.ZteAdapter._parse_write_token(
        f"<LUA_SESSION_TOKEN><Instance><ParaName>sessionTmpToken</ParaName>"
        f"<ParaValue><Value>{TOK}</Value></ParaValue></Instance></LUA_SESSION_TOKEN>"
    ) == TOK,
)

check(
    "值在前、名字在后",
    ztelib.ZteAdapter._parse_write_token(
        f"<LUA_SESSION_TOKEN><Instance><ParaValue>{TOK}</ParaValue>"
        f"<ParaName>sessionTmpToken</ParaName></Instance></LUA_SESSION_TOKEN>"
    ) == TOK,
)

check(
    "没有外层块、直接给 Instance",
    ztelib.ZteAdapter._parse_write_token(
        f"<OBJ_USERIF_ID><Instance><ParaName>sessionTmpToken</ParaName>"
        f"<ParaValue>{TOK}</ParaValue></Instance></OBJ_USERIF_ID>"
    ) == TOK,
)

# ---------------------------------------------------------------------------
print()
print("=== 2. 取不到令牌时的行为 ===")
check(
    "登录页 HTML 里没有令牌 -> 空串",
    ztelib.ZteAdapter._parse_write_token("<html><body>login</body></html>") == "",
)
check(
    "空响应 -> 空串",
    ztelib.ZteAdapter._parse_write_token("") == "",
)
check(
    "只有别的 ParaName 时不误取",
    ztelib.ZteAdapter._parse_write_token(
        "<LUA_SESSION_TOKEN><Instance><ParaName>otherToken</ParaName>"
        "<ParaValue>abc</ParaValue></Instance></LUA_SESSION_TOKEN>"
    ) == "",
)

# ---------------------------------------------------------------------------
print()
print("=== 3. WAN 兜底解析不能抓到网关/LAN 地址 ===")
GATEWAY = "192.168.5.1"
PUB = "171.36.228.154"

# 真机模版的顺序问题：LAN / Gateway 往往排在 WAN 块之前
DOC_LAN_FIRST = f"""<?xml version="1.0"?>
<ajax_response>
  <OBJ_LAN_ID><Instance>
    <ParaName>IPAddress</ParaName><ParaValue>{GATEWAY}</ParaValue>
    <ParaName>SubnetMask</ParaName><ParaValue>255.255.255.0</ParaValue>
  </Instance></OBJ_LAN_ID>
  <OBJ_ETHWANCPPP5_ID><Instance>
    <ParaName>IPAddress</ParaName><ParaValue>{PUB}</ParaValue>
    <ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue>
  </Instance></OBJ_ETHWANCPPP5_ID>
</ajax_response>"""

check(
    "网关排在前面时仍取到公网 IP",
    ztelib._zte_any_ipv4(DOC_LAN_FIRST, (GATEWAY,)) == PUB,
    ztelib._zte_any_ipv4(DOC_LAN_FIRST, (GATEWAY,)),
)
check(
    "标签式的网关地址被排除",
    ztelib._zte_any_ipv4(
        f"<LAN><IPAddress>{GATEWAY}</IPAddress></LAN>"
        f"<WAN><IPAddress>{PUB}</IPAddress></WAN>",
        (GATEWAY,),
    )
    == PUB,
)
check(
    "同网段其它地址（192.168.5.254）也算自己",
    ztelib._zte_any_ipv4(
        f"<A><IPAddress>192.168.5.254</IPAddress></A><B><IPAddress>{PUB}</IPAddress></B>",
        (GATEWAY,),
    )
    == PUB,
)

# ---------------------------------------------------------------------------
print()
print("=== 4. 挑选顺序：公网 > 100.64/10 > 其它内网 ===")
check(
    "公网优先于运营商大内网",
    ztelib._zte_any_ipv4(
        "<A><IPAddress>100.64.3.7</IPAddress></A><B><IPAddress>171.36.228.154</IPAddress></B>"
    )
    == "171.36.228.154",
)
check(
    "没有公网时退到 100.64/10（真实 WAN，应被判 cgnat 而不是无 IP）",
    ztelib._zte_any_ipv4(
        "<A><IPAddress>192.168.5.9</IPAddress></A><B><IPAddress>100.64.3.7</IPAddress></B>"
    )
    == "100.64.3.7",
)
check(
    "只有私有段时才会返回私有地址（最后兜底）",
    ztelib._zte_any_ipv4("<A><IPAddress>10.8.0.2</IPAddress></A>") == "10.8.0.2",
)

# ---------------------------------------------------------------------------
print()
print("=== 5. 只有本机地址时必须返回 None（不能伪装成正常） ===")
check(
    "只有 192.168.5.1 且被排除 -> None",
    ztelib._zte_any_ipv4(f"<A><IPAddress>{GATEWAY}</IPAddress></A>", (GATEWAY,)) is None,
)
check(
    "只有同网段地址 -> None",
    ztelib._zte_any_ipv4("<A><IPAddress>192.168.5.100</IPAddress></A>", (GATEWAY,)) is None,
)
check("整篇没有 IPAddress -> None", ztelib._zte_any_ipv4("<ajax_response></ajax_response>") is None)
check("0.0.0.0 不算候选", ztelib._zte_any_ipv4("<A><IPAddress>0.0.0.0</IPAddress></A>") is None)

# ---------------------------------------------------------------------------
print()
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项（共 {len(PASS) + len(FAIL)} 项）")
if FAIL:
    print("失败项：" + "、".join(FAIL))
    sys.exit(1)
