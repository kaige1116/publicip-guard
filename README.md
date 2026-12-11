# 公网IP守卫

定时检测主路由 WAN 口是否为公网 IPv4，不是则自动重拨 PPPoE，并把每次结果记录下来、在需要时推送告警。一个容器，自带配置网页。

## 它到底怎么判断"是不是公网"

单看 WAN IP 落在 `100.64.0.0/10` 只是其中一环，实际判定链是三条：

| 判定 | 含义 | 触发条件 |
|---|---|---|
| `public` | 真公网 IPv4 | WAN 是公网段，且与外部回显服务看到的出口 IP 一致 |
| `cgnat` | 运营商大内网 | WAN 落在 `10/8`、`172.16/12`、`192.168/16`、`100.64/10` |
| `multi_nat` | 多层 NAT | WAN 是公网段，但和出口 IP 不一致（常见于光猫拨号 + 二级路由再拨） |
| `no_ipv4` | 只有 IPv6 | 有公网 IPv6、没有 IPv4 |
| `down` | 拨号未上线 | WAN 口没拿到任何地址 |

`multi_nat` 重拨是没用的，得改桥接。程序把它单独归类，就是为了避免无谓重拨。

## 用 GitHub Actions 自动构建（推荐）

仓库里的 `.github/workflows/docker-publish.yml` 会在推送后自动构建 **amd64 + arm64 双架构**镜像并推到 GHCR：

| 触发 | 产物标签 |
|---|---|
| push 到 `main` | `latest`、`main`、`sha-1a2b3c4` |
| 打 tag `v1.2.3` | `1.2.3`、`1.2`、`latest` |
| Pull Request | 只构建验证，不推送 |
| 手动 workflow_dispatch | 同 main |

镜像名是 `ghcr.io/<用户名>/<仓库名>`，用仓库内置的 `GITHUB_TOKEN` 登录，不需要自己配 secret。

首次构建完成后，去仓库右侧 **Packages** 里把该包的可见性改成 **Public**。不改的话设备上拉取必须先登录：

```bash
echo "<你的PAT，需 read:packages 权限>" | docker login ghcr.io -u <用户名> --password-stdin
```

设备端部署（不在 NAS 上编译，只拉现成镜像）：

```bash
cp .env.example .env      # 填 GHCR_OWNER、WEB_PASS
docker compose -f docker-compose.prod.yml pull
docker compose -f docker-compose.prod.yml up -d
```

后续升级就两行：`pull` 拉新镜像、`up -d` 重建容器，`./data` 里的配置和熔断计数不受影响。

> 国内拉取 GHCR：`ghcr.io` 直连不行时，可将镜像名换成南大镜像站前缀 `ghcr.nju.edu.cn/<用户名>/<仓库名>:latest`（实测与官方同一 digest）。注意 `https://` 开头或 `gh-proxy.com/ghcr.io/...` 都是错的：镜像引用不写协议头，gh-proxy 不代理 Registry v2 协议。

## 本地构建部署

```bash
cd publicip-guard
docker compose up -d --build
```

浏览器打开 `http://宿主机IP:8080`，默认账号 `admin` / `change-me-please`（在 compose 里改）。

进页面后按顺序做三件事：

1. 选接入方式，填路由器地址和密码
2. 点 **测试连接** —— 这一步会真的去登录路由器读一次 WAN 状态，返回失败原因会比等定时任务报错快得多
3. 确认无误后点 **保存配置**

保存后可 F5 刷新一次：如果刚填的值还在、没被打回默认值，说明确实写进 `data/config.json` 了。

## 针对「联通家宽 + 中兴巡天拨号」的上线步骤

先弄清到底哪台在拨号。典型家庭拓扑会有一层二级 NAT：

```
终端 192.168.5.93 → 192.168.5.5（二级 NAT，OpenWrt）→ 192.168.5.1（巡天，PPPoE）→ 公网
```

这种情况下终端的默认网关是 `192.168.5.5`，但**重拨必须打 `192.168.5.1`**，因为它才是 PPPoE 发起方。判断办法看路由跳数：

```bash
tracert -d -h 3 223.5.5.5      # Windows
# 1  *  *  *  Request timed out.
# 2  192.168.5.1          ← 最后一个内网跳，就是它在拨号
# 3  171.37.4.1           ← 已经是公网
```

确认设备身份与接口形态：

```bash
# 是谁在提供网页后台（看页面标题）
curl -s http://192.168.5.1/ | grep -o '<title>[^<]*'

# 中兴原厂固件：取登录令牌应该返回 JSON
# 关键：URL 里除 _type 和 _tag 之外，不要再加任何参数
curl -s "http://192.168.5.1/?_type=loginsceneData&_tag=login_token_json" \
  -H "Referer: http://192.168.5.1/" -H "X-Requested-With: XMLHttpRequest"
```

第一条返回 `中兴智能路由器`、第二条返回 `{"_sessionToken":"...","logintoken":"..."}`，就走 `zte` 适配器；若返回 LuCI 页面、`POST /ubus` 能返回 JSON，则是 OpenWrt 系，走 `ubus` 适配器。

联通这边要注意的是：广西联通多数片区默认给真公网 IPv4，如果程序一直判成 `cgnat` 且拿到了 `100.64.x.x`，那不是重拨能解决的，属于账号被纳入了 CGNAT 池，打 10010 要求开通公网 IP 才是正路。

## 自动识别固件类型

填好「路由器地址」之后页面会自动探一次（停止输入 `800ms` 触发），也可以点地址右边的「识别」按钮手动触发。背后是三条并行的短探测，每条 4 秒超时：

| 线索 | 怎么探 | 命中结论 |
| --- | --- | --- |
| 中兴令牌接口 | `GET /?_type=loginsceneData&_tag=login_token_json` 是否返回带 `logintoken` 的 JSON | `zte`（置信度 95） |
| ubus | `POST /ubus` 发不带凭据的 `session.access`，能否拿到 JSON-RPC 结果 | `ubus`（90） |
| 首页标题 | `<title>` 里是否含 中兴 / 天翼 / LuCI / OpenWrt 等词 | `zte` 80、`ubus` 70 |

两条都不中会直接报错，不再兜底到「自定义接口」。判定优先级就是上表顺序，先命中先用。

识别只做两件事：切好「接入方式」下拉，以及在字段为空、或字段还停在另一类固件默认值时补 WAN 名（`wan1`/`wan`）和常用账号（`admin`/`root`）。**已输入的密码永远不会被覆盖**，识别完仍要点「保存配置」才生效。

识别只证明"这台是不是这种固件"，不验证账号密码对不对 —— 登录验证仍然要点「测试连接」。命令行里等价于：

```bash
curl -s -u admin:你的网页密码 -X POST http://<守卫地址>:8080/api/probe \
  -H 'Content-Type: application/json' \
  -d '{"host":"192.168.5.1","http_port":80}'
```

返回里 `type` 是推荐适配器，`confidence` 是置信度，`evidence` 是人话解释，`detail` 是三条原始探测结果（排错时看这个）。

## 两种接入方式

### 中兴原厂固件（巡天 / 天翼网关）

中兴自带的「中兴智能路由器」网页不是 OpenWrt 的 LuCI，`/ubus` 和 SSH 都用不了，必须走它自己的网页接口。程序内置了 `zte` 适配器，抓的是官方前端 `app.js` 里真实调用的那几支接口：

| 步骤 | 接口 | 参数 |
| --- | --- | --- |
| 取令牌 | `GET /?_type=loginsceneData&_tag=login_token_json` | 返回 `logintoken` |
| 登录 | `POST /?_type=loginData&_tag=login_entry` | `Username` / `Password`=`sha256(明文密码+logintoken)` / `action=login` / `_sessionTOKEN`=上一步的 `_sessionToken` |
| 读状态 | `GET /?_type=vueData&_tag=home_internetreg_lua` | 返回 XML，取 `OBJ_ETHWANCPPP_ID` 里的 `IPAddress`、`ConnStatus` |
| 重拨 | `POST /?_type=vueData&_tag=home_internetreg_lua` | `IF_ACTION=PPPONRECONNECT` / `WAN_INST=wan1` / `_sessionTOKEN`=**令牌接口的 `_sessionToken`** |

配置填法：

- 适配器：`中兴原厂固件（巡天 / 天翼网关）`
- 路由器地址：`192.168.5.1`（巡天默认网关，以你实际管理地址为准）
- 端口：`80`
- 用户名：`admin`（**不能留空**，留空程序会自动补成 `admin`）
- 密码：**路由器管理密码的明文**，程序自己算 SHA256
- WAN 实例：`wan1`（双 WAN 的第二条是 `wan2`）

登录细节是从官方前端 `app.js` 的登录函数 + 全局 axios 请求拦截器里逐字对出来的，**实测跑通**：

```
GET  /?_type=loginsceneData&_tag=login_token_json
     → {"logintoken":"14225288","_sessionToken":"206093102018024121972581"}

POST /?_type=loginData&_tag=login_entry
     Username=admin&Password=sha256(明文密码+logintoken)&action=login
     &Frm_Logintoken=&captchaCode=&_sessionTOKEN=<_sessionToken>
```

五个实测过的坑，前两个是真正导致「明明密码对却登不上」的原因：

- **请求体末尾必须带 `_sessionTOKEN`**。拦截器原文是 `t+="_sessionTOKEN="+g_sessionTmpToken`，对所有 POST 生效。缺了它固件直接判 `e_csrf_check_fail`（页面过期），跟密码对不对无关。
- **重拨用的令牌是「令牌接口的 `_sessionToken`」，不是登录响应里的 `sess_token`**。这一点是真机实测出来的：拿 `sess_token` 调 `PPPONRECONNECT`，固件回 `IF_ERRORSTR=SUCC`（那是页面自带字段，看着像成功），但 PPPoE 完全没断——用 UPnP 的 `GetStatusInfo` 看 `Uptime` 一直在涨。换成 `_sessionToken` 后同一条请求立刻生效，`Uptime` 归零、IP 从 `171.37.6.24` 变成 `182.88.202.166`。所以**不能用 `IF_ERRORSTR` 判断重拨成功，要重读一次 WAN IP**。
- **失败时 `sess_token` 也是非空的**。密码错时固件回的是 `{"lockingTime":-1,"sess_token":"8936...","loginErrMsg":"密码错误，请重新输入","loginErrType":"e_invalid_user_pwd"}`，所以「拿到 sess_token」不能当成功标志；只有既没有 `loginErrType`、也没有 `loginErrMsg` 才算登录成功。
- **URL 里不能追加任何参数**。固件按 `_type` + `_tag` 严格路由，多带一个 `&_=1688888888888`（常见的防缓存写法）就直接回 **404**，自动识别会把中兴判成「不是中兴」，读 WAN 和重拨也会一起失败。实测：原样 URL 无论带不带请求头都返回 `{"_sessionToken":"...","logintoken":"..."}`，加了时间戳立刻 404。
- **`Referer` / `Origin` 要带**（`Origin` 不能带 `:80` 端口）。固件对整串做比对，写成 `http://ip:80` 会被判「页面过期」。请求头不是必要条件，但带上更贴近浏览器，能避开部分固件版本的来源校验。

账号一栏虽然网页上只有一个密码框，但接口层 `Username` 不能为空（空串判 `e_csrf_check_fail`），适配器在为空时自动补 `admin`。

登录遇到固件不能解释的错误码（如 `e_exception`）时会自动换新令牌重试一次，仍失败则把固件原始响应写进报错和容器日志，便于定位。

失败时按服务端返回分四类：

| 服务端返回 | 界面提示 | 含义 |
| --- | --- | --- |
| `e_csrf_check_fail` | 拒绝了这次登录（页面过期 / CSRF 校验失败） | `_sessionTOKEN` / 请求头没带上，与密码无关 |
| `e_login_locked_tips`（`lockingTime>0`） | 因连续登录失败被临时锁定，等待约 N 秒 | 已进入锁定窗口，再试只会继续失败 |
| `e_invalid_user_pwd` | 登录失败，附「密码错误，请重新输入」 | 密码不对，或填的是 Wi-Fi 密码而非后台密码 |
| 非 JSON / 其它 | 登录失败，附服务端原文 | 固件改版或填错了地址 |

连续输错会触发锁定（实测封 `60` 秒级窗口），锁定期间连浏览器也登不进去，所以别在密码不确定时反复点「测试连接」。

### ubus

适用于 OpenWrt / QWRT / 大部分刷机固件。走 uhttpd 的 `/ubus` JSON-RPC 接口，不需要开 SSH，不用装任何东西。

前提是路由器启用了 `rpcd`（OpenWrt 默认开启），用 root 账号登录。如果页面提示「ubus 登录失败」，去路由器上确认：

```bash
# 路由器上执行
/etc/init.d/rpcd status
ubus list | grep network.interface
```

## 重拨策略的几个护栏

页面上这几项不是凑数的，是防止把账号拨废的：

- **最小间隔**（默认 1800 秒）：两次重拨之间的硬性间隔，绕不过去
- **每日上限**（默认 6 次）：跨天自动清零，计数落盘，重启容器不会重置
- **连续失败熔断**（默认 3 次）：连续三次重拨后仍不是公网，直接停机并推送告警。**这一条对着 CGNAT 用户是救命的**——没有它程序会一天拨几百次，轻则被限速，重则被运营商锁号
- **限定时间段**：可以只在凌晨 2 点到 6 点之间重拨，避免白天突然断网影响办公和监控
- **重连后等待**（默认 25 秒）：PPPoE 重连完成后等一会儿再复检，等太短会误判成还是旧的

触发条件默认是 `cgnat` + `multi_nat`，`multi_nat` 建议去掉（重拨救不了它）。

## 历史记录

只保留最近 **5** 条（`history.json` 固定按 5 条滚动，旧配置里的 `retention` 不再生效），页面上一眼就能看完最近几次检测。

## 数据落在哪

`./data` 目录下三个文件：

| 文件 | 内容 |
|---|---|
| `config.json` | 全部配置，网页改的就是它，可以直接编辑后重启 |
| `history.json` | 最近 5 条检测记录 |
| `state.json` | 当日重拨计数、熔断状态、上次重拨时间 |

删掉 `data` 目录等于恢复出厂设置。配置文件里存的是路由器管理密码明文，注意目录权限，别放到公网可读的位置。

## 上手前必须知道的四件事

**1. 移动宽带基本无解。** 中国移动/广电大面积 CGNAT，重拨一万次也还是 `100.64.x.x`，这是运营商策略不是路由器问题。程序跑起来后如果一直是 `cgnat` 且熔断了，说明就是这种情况，改走 IPv6 更实际。

**2. 重拨不一定换 IP。** 部分地区 PPPoE 断开重连会分回同一个 IP，尤其是短时间内。所以"重拨到公网"的成功率取决于当地地址池策略，程序控制不了。

**3. 有公网 IP ≠ 能被访问。** 家宽的 80/443 通常被封，程序只判断地址归属，不判断端口可达。要验证真能连，得从外网实际测一次。

**4. 这个页面的权限等于半个路由器后台。** 它能控制你家长断网。只在内网用，别做端口映射，密码别用默认值。

## 无 Docker 直接跑

```bash
pip install -r requirements.txt
DATA_DIR=./data WEB_USER=admin WEB_PASS=你的密码 \
  uvicorn main:app --host 0.0.0.0 --port 8080 --app-dir app
```
