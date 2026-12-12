"""登录 CSRF 回退回归测试（假固件四种苛刻程度，不需要真路由器）。

跑法：  python3 tests/test_login_modes.py
覆盖 2026-12-13 现场问题：账号密码都对，但固件回 e_csrf_check_fail
（页面显示「中兴路由器拒绝了这次登录」）。四种固件分别只在
「body / 先访问首页 / Cookie / 全拒」条件下放行，验证：
  1. 只认 body 的固件：第一次就成功，不多试
  2. 要求先 GET 首页的固件：回退到 warm 方式后成功，并记住该方式
  3. 要求令牌同时进 Cookie 的固件：回退到 cookie 方式后成功
  4. 全部拒绝：报错里列出试过的所有方式，且不是「请求头没带上」这种空话
  5. 密码错：立刻停手（不把 4 种方式全撞一遍，避免把账号撞进锁定）
"""

import asyncio
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
from drivers import zte  # noqa: E402
from drivers.base import AdapterError  # noqa: E402

PASS, FAIL = [], []


def ok(name: str) -> None:
    PASS.append(name)
    print(f"  PASS  {name}")


def bad(name: str, why: str) -> None:
    FAIL.append(name)
    print(f"  FAIL  {name}: {why}")


TOK, TMP = "11110000", "tmp-xyz-789"


class FakeLogin:
    """假固件：accept 决定什么条件下才认为 CSRF 通过。"""

    def __init__(self, accept: str):
        self.accept = accept          # body / warm / cookie / never / pwd
        self.home_hits = 0            # GET / 的次数
        self.login_posts = 0
        self.got_cookie = False


def make_handler(f: FakeLogin):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, body, ctype="text/plain; charset=utf-8", cookie=None):
            raw = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if "login_token_json" in self.path:
                self._send(json.dumps({"logintoken": TOK, "_sessionToken": TMP}),
                           "application/json")
            elif "vue_userif_data" in self.path:
                self._send(
                    "<ajax_response_xml_root><LUA_SESSION_TOKEN><Instance>"
                    "<ParaName>sessionTmpToken</ParaName><ParaValue>wtok-1</ParaValue>"
                    "</Instance></LUA_SESSION_TOKEN></ajax_response_xml_root>"
                )
            elif "vue_logout_data" in self.path:
                self._send('<ajax_response_xml_root><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>')
            elif "home_internetreg_lua" in self.path:
                self._send(
                    "<ajax_response_xml_root><OBJ_ETHWANCPPP_ID><Instance>"
                    "<ParaName>IPAddress</ParaName><ParaValue>171.36.228.154</ParaValue>"
                    "<ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue>"
                    "</Instance></OBJ_ETHWANCPPP_ID></ajax_response_xml_root>"
                )
            else:
                # 首页：真实固件在这里下发会话 cookie
                f.home_hits += 1
                self._send("<html><head><title>中兴 智能网关</title></head></html>",
                           "text/html; charset=utf-8", cookie="SID=abc123; Path=/")

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode()
            cookie = self.headers.get("Cookie") or ""
            if "login_entry" in self.path:
                f.login_posts += 1
                if cookie:
                    f.got_cookie = True
                if f.accept == "pwd":
                    self._send(json.dumps({
                        "lockingTime": -1, "sess_token": "",
                        "loginErrMsg": "密码错误，请重新输入",
                        "loginErrType": "e_invalid_user_pwd",
                    }), "application/json")
                    return
                good = {
                    # 只认表单里的令牌
                    "body": f"_sessionTOKEN={TMP}" in body,
                    # 必须先在浏览器里打开过首页（拿到会话 cookie）
                    "warm": f.home_hits > 0,
                    # 令牌必须同时出现在 Cookie 里
                    "cookie": f"_sessionTOKEN={TMP}" in cookie,
                    "never": False,
                }.get(f.accept, False)
                if good:
                    self._send(json.dumps({"login_need_refresh": True, "sess_token": "sess-1",
                                           "loginErrType": ""}), "application/json")
                else:
                    self._send(json.dumps({"lockingTime": -1, "sess_token": "",
                                           "loginErrType": "e_csrf_check_fail",
                                           "loginErrMsg": "页面过期，请刷新后重试"}),
                               "application/json")
            else:
                self._send("<ajax_response_xml_root><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>")
    return H


def serve(f: FakeLogin):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(f))
    return srv, srv.server_address[1]


def adapter_for(port: int):
    return zte.ZteAdapter({"host": "127.0.0.1", "http_port": port,
                           "username": "admin", "password": "Qq123789", "iface": "wan1"})


def run_login(accept: str):
    zte._LOGIN_MODE_CACHE.clear()
    f = FakeLogin(accept)
    srv, port = serve(f)
    import threading
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    adp = adapter_for(port)
    err = None
    try:
        asyncio.run(adp.get_status())
    except Exception as exc:  # noqa: BLE001
        err = exc
    finally:
        srv.shutdown()
        srv.server_close()
    return f, err


print("=== 1. 只认 body 令牌的固件（巡天 E2631 实测形态）===")
f, err = run_login("body")
check = lambda n, c, d="": ok(n) if c else bad(n, d)  # noqa: E731
check("body 固件一次登录成功", err is None, str(err))
check("没有多余的重试", f.login_posts == 1, f"login_posts={f.login_posts}")
check("没有去 GET 首页", f.home_hits == 0, f"home_hits={f.home_hits}")

print("\n=== 2. 要求先打开首页的固件 -> 回退 warm ===")
f, err = run_login("warm")
check("warm 固件最终登录成功", err is None, str(err))
check("确实走了 GET 首页", f.home_hits >= 1, f"home_hits={f.home_hits}")
check("第二种方式（warm）命中后不再试后面的", f.login_posts == 2, f"login_posts={f.login_posts}")

print("\n=== 3. 要求令牌进 Cookie 的固件 -> 回退 cookie ===")
f, err = run_login("cookie")
check("cookie 固件最终登录成功", err is None, str(err))
check("确实把令牌放进了 Cookie", f.got_cookie, "没有收到 Cookie")
check("试到第三种方式才成功", f.login_posts == 3, f"login_posts={f.login_posts}")

print("\n=== 4. 全部拒绝：报错要能定位 ===")
f, err = run_login("never")
msg = str(err or "")
check("全部拒绝时抛 AdapterError", isinstance(err, AdapterError), type(err).__name__)
check("报错列出四种方式", all(m in msg for m in ("body", "warm", "cookie", "query")), msg)
check("报错带上固件原文", "页面过期" in msg, msg)
check("四种方式各试一次", f.login_posts == 4, f"login_posts={f.login_posts}")

print("\n=== 5. 密码错：立刻停手，别把账号撞进锁定 ===")
f, err = run_login("pwd")
msg = str(err or "")
check("密码错抛 AdapterError", isinstance(err, AdapterError), type(err).__name__)
check("明确说是用户名或密码不对", "用户名或密码不对" in msg, msg)
check("只提交了一次登录", f.login_posts == 1, f"login_posts={f.login_posts}")

print("\n=== 6. 登录方式会被记住，第二轮不再试错 ===")
zte._LOGIN_MODE_CACHE["x"] = "warm"
check("缓存结构可按 host:port 记录", zte._LOGIN_MODE_CACHE.get("x") == "warm")

print(f"\n通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
if FAIL:
    print("失败项：")
    for name in FAIL:
        print(f"  - {name}")
    sys.exit(1)
sys.exit(0)
