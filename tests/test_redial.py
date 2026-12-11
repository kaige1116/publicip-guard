"""重拨 / 重启回归测试（假固件，不需要真路由器）。

跑法：  python3 tests/test_redial.py
覆盖三个 2026-12-12 真机踩到的关键点：
  1. 巡天写操作必须用 vue_userif_data 里的 sessionTmpToken，用登录 sess_token 会被判 -1452「页面过期」
  2. 重拨必须「请求发出 + 观察 UpTime 回落 / IP 变化」才算成功，不能只看回包
  3. 重启走 vue_derestart_data，判据是设备真的掉线（而不是把它当成重拨）
"""

import asyncio
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
from adapters import AdapterError, UbusAdapter, ZteAdapter  # noqa: E402

PASS, FAIL = [], []


def ok(name: str) -> None:
    PASS.append(name)
    print(f"  PASS  {name}")


def bad(name: str, why: str) -> None:
    FAIL.append(name)
    print(f"  FAIL  {name}: {why}")


# --------------------------------------------------------------------------
# 假巡天固件
# --------------------------------------------------------------------------
class FakeZte:
    def __init__(self):
        self.sess = "sess-AAA-111"
        self.wtok = "wtok-BBB-222"      # userif 里下发的写操作令牌
        self.redial_calls = 0
        self.restart_calls = 0
        self.bad_token_calls = 0
        self.phase = "before"           # before -> reconnecting -> after / dead

    def wan_xml(self):
        if self.phase == "before":
            ip, up = "171.37.0.121", 5000
        elif self.phase == "reconnecting":
            ip, up = "0.0.0.0", 0
        else:
            ip, up = "171.36.228.154", 3
        return (
            "<ajax_response_xml_root><OBJ_ETHWANCPPP_ID InstID='1'><Instance>"
            f"<ParaName>IPAddress</ParaName><ParaValue>{ip}</ParaValue>"
            "<ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue>"
            f"<ParaName>UpTime</ParaName><ParaValue>{up}</ParaValue>"
            "<ParaName>GateWay</ParaName><ParaValue>171.37.0.1</ParaValue>"
            "</Instance></OBJ_ETHWANCPPP_ID></ajax_response_xml_root>"
        )


def make_zte_handler(f: FakeZte):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, body, ctype="text/plain; charset=utf-8"):
            raw = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if "login_token_json" in self.path:
                self._send(json.dumps({"logintoken": "11110000", "_sessionToken": "ltok-1"}))
            elif "vue_userif_data" in self.path:
                self._send(
                    "<ajax_response_xml_root><LUA_SESSION_TOKEN><Instance>"
                    "<ParaName>sessionTmpToken</ParaName>"
                    f"<ParaValue>{f.wtok}</ParaValue>"
                    "</Instance></LUA_SESSION_TOKEN></ajax_response_xml_root>"
                )
            elif "home_internetreg_lua" in self.path:
                if f.phase == "dead":
                    # 重启中：接口只能返回登录页/网页，不是正常 XML
                    self._send("<html><head><title>重启中</title></head></html>")
                else:
                    self._send(f.wan_xml())
            else:
                self._send("<html>404</html>")

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode()
            if "login_entry" in self.path:
                self._send(
                    json.dumps({"login_need_refresh": True, "sess_token": f.sess, "loginErrType": ""})
                )
            elif "vue_userif_data" in self.path or "home_internetreg_lua" in self.path:
                if "PPPONRECONNECT" in body:
                    tok = body.split("_sessionTOKEN=")[-1]
                    if tok != f.wtok:
                        f.bad_token_calls += 1
                        self._send(
                            "<ajax_response_xml_root><IF_ERRORSTR>页面过期 ，请刷新后重试。"
                            "</IF_ERRORSTR><IF_ERRORID>-1452</IF_ERRORID></ajax_response_xml_root>"
                        )
                        return
                    f.redial_calls += 1
                    f.phase = "reconnecting"
                    self._send(
                        "<ajax_response_xml_root><IF_ERRORSTR>SUCC</IF_ERRORSTR>"
                        "<IF_ERRORID>0</IF_ERRORID></ajax_response_xml_root>"
                    )
                else:
                    self._send(f.wan_xml())
            elif "vue_logout_data" in self.path:
                self._send("<ajax_response_xml_root><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>")
            elif "vue_derestart_data" in self.path:
                # 重启：令牌错同样回 -1452；令牌对则受理，并把设备切成“重启中”
                if "IF_ACTION=Restart" not in body:
                    self._send("<ajax_response_xml_root><IF_ERRORSTR>ERR_ACTION</IF_ERRORSTR></ajax_response_xml_root>")
                    return
                if f.wtok not in body:
                    f.bad_token_calls += 1
                    self._send(
                        "<ajax_response_xml_root><IF_ERRORSTR>页面过期 ，请刷新后重试。"
                        "</IF_ERRORSTR><IF_ERRORID>-1452</IF_ERRORID></ajax_response_xml_root>"
                    )
                    return
                f.restart_calls += 1
                f.phase = "dead"
                self._send(
                    "<ajax_response_xml_root><IF_ERRORSTR>SUCC</IF_ERRORSTR>"
                    "<IF_ERRORID>0</IF_ERRORID></ajax_response_xml_root>"
                )
            else:
                self._send("<html>404</html>")

    return H


# --------------------------------------------------------------------------
# 假 OpenWrt ubus
# --------------------------------------------------------------------------
class FakeUbus:
    def __init__(self):
        self.iface_up = True
        self.up_events = 0


def make_ubus_handler(f: FakeUbus):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            p = req.get("params") or []
            sid, obj, method = (p + ["", "", ""])[:3]
            if obj == "session" and method == "login":
                res = [0, {"ubus_rpc_session": "sid-1"}]
            elif method == "down":
                f.iface_up = False
                res = [0, {}]
            elif method == "up":
                f.iface_up = True
                f.up_events += 1
                res = [0, {}]
            elif method == "status":
                if f.up_events == 0:
                    res = [0, {"up": True, "uptime": 9000, "ipv4-address": [{"address": "10.0.0.1"}]}]
                else:
                    res = [0, {"up": True, "uptime": 2, "ipv4-address": [{"address": "10.0.0.99"}]}]
            else:
                res = [4, {}]
            raw = json.dumps({"jsonrpc": "2.0", "id": 1, "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return H


def serve(handler, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


async def main():
    print("=== 1. 巡天：写操作必须用 sessionTmpToken ===")
    fz = FakeZte()
    srv = serve(make_zte_handler(fz), 18301)
    ad = ZteAdapter({"host": "127.0.0.1", "http_port": 18301, "username": "admin", "password": "x", "iface": "wan1"})
    try:
        # 先模拟真实的阶段推进：redial 之后固件先回 0.0.0.0，几秒后给新 IP
        async def flip():
            for _ in range(40):
                await asyncio.sleep(0.5)
                if fz.phase == "reconnecting":
                    fz.phase = "after"
                    return

        t = asyncio.create_task(flip())
        try:
            await ad.redial()
            ok("redial() 正常返回")
        except AdapterError as exc:
            bad("redial() 正常返回", str(exc))
        await t
        if fz.redial_calls == 1:
            ok("重拨请求被固件受理（IF_ERRORSTR=SUCC）")
        else:
            bad("重拨请求被固件受理", f"calls={fz.redial_calls}")
        if fz.bad_token_calls == 0:
            ok("全程没有触发 -1452 页面过期")
        else:
            bad("全程没有触发 -1452 页面过期", f"bad={fz.bad_token_calls}")
        if ad._wtok == fz.wtok:
            ok("写令牌取自 vue_userif_data")
        else:
            bad("写令牌取自 vue_userif_data", f"_wtok={ad._wtok!r}")
    finally:
        srv.shutdown()

    print("=== 2. 巡天：令牌错时必须报错而不是假成功 ===")
    fz2 = FakeZte()
    srv = serve(make_zte_handler(fz2), 18302)
    ad2 = ZteAdapter({"host": "127.0.0.1", "http_port": 18302, "username": "admin", "password": "x", "iface": "wan1"})

    async def no_wtok(cli):
        # 模拟固件不再下发 sessionTmpToken 的固件版本
        r = await ad2._get(cli, ad2.USERIF_PATH)
        ad2._wtok = ad2._tmp
        return r.text

    ad2._userif = no_wtok  # type: ignore[assignment]
    try:
        await ad2.redial()
        bad("旧令牌被拒时报错", "竟然返回成功")
    except AdapterError as exc:
        if "-1452" in str(exc) or "页面过期" in str(exc):
            ok("旧令牌被拒时报错（-1452 已翻译成人话）")
        else:
            bad("旧令牌被拒时报错", f"错误文案不对: {exc}")
    finally:
        srv.shutdown()

    print("=== 3. OpenWrt：down/up 后靠 uptime 回落判定成功 ===")
    fu = FakeUbus()
    srv = serve(make_ubus_handler(fu), 18303)
    ub = UbusAdapter({"host": "127.0.0.1", "http_port": 18303, "username": "root", "password": "x", "iface": "wan"})
    try:
        try:
            await ub.redial()
            ok("UbusAdapter.redial() 正常返回")
        except AdapterError as exc:
            bad("UbusAdapter.redial() 正常返回", str(exc))
        if fu.up_events == 1:
            ok("调用了 interface.up（down 后重建会话）")
        else:
            bad("调用了 interface.up", f"up_events={fu.up_events}")
    finally:
        srv.shutdown()

    print("=== 4. 巡天：重启走 vue_derestart_data，靠设备掉线判成功 ===")
    fz3 = FakeZte()
    srv = serve(make_zte_handler(fz3), 18304)
    ad3 = ZteAdapter({"host": "127.0.0.1", "http_port": 18304, "username": "admin", "password": "x", "iface": "wan1"})
    try:
        try:
            msg = await ad3.restart()
            if "重启" in msg:
                ok("restart() 返回受理文案")
            else:
                bad("restart() 返回受理文案", f"文案不对: {msg}")
        except AdapterError as exc:
            bad("restart() 返回受理文案", str(exc))
        if fz3.restart_calls == 1:
            ok("重启请求走 vue_derestart_data 且被受理")
        else:
            bad("重启请求走 vue_derestart_data", f"calls={fz3.restart_calls}")
        if fz3.bad_token_calls == 0:
            ok("重启同样使用 sessionTmpToken（没触发 -1452）")
        else:
            bad("重启同样使用 sessionTmpToken", f"bad={fz3.bad_token_calls}")
    finally:
        srv.shutdown()

    print()
    print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))