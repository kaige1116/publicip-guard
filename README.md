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
curl -s "http://192.168.5.1/?_type=loginsceneData&_tag=login_token_json&_=$(date +%s%3N)"
```

第一条返回 `中兴智能路由器`、第二条返回 `{"_sessionToken":"...","logintoken":"..."}`，就走 `zte` 适配器；若返回 LuCI 页面、`POST /ubus` 能返回 JSON，则是 OpenWrt 系，走 `ubus` 适配器。

联通这边要注意的是：广西联通多数片区默认给真公网 IPv4，如果程序一直判成 `cgnat` 且拿到了 `100.64.x.x`，那不是重拨能解决的，属于账号被纳入了 CGNAT 池，打 10010 要求开通公网 IP 才是正路。

## 自动识别固件类型

填好「路由器地址」之后页面会自动探一次（停止输入 `800ms` 触发），也可以点地址右边的「识别」按钮手动触发。背后是四条并行的短探测，每条 4 秒超时：

| 线索 | 怎么探 | 命中结论 |
| --- | --- | --- |
| 中兴令牌接口 | `GET /?_type=loginsceneData&_tag=login_token_json` 是否返回带 `logintoken` 的 JSON | `zte`（置信度 95） |
| ubus | `POST /ubus` 发不带凭据的 `session.access`，能否拿到 JSON-RPC 结果 | `ubus`（90） |
| 首页标题 | `<title>` 里是否含 中兴 / 天翼 / LuCI / OpenWrt 等词 | `zte` 80、`ssh` 70 |
| SSH banner | 连 SSH 端口读首行，`SSH-2.0-dropbear` 即 OpenWrt 系 | `ssh` 70 |

四条都不中、只有网页打得开 → 兜底到 `http`（置信度 40），需要自己填状态接口和重拨接口。判定优先级就是上表顺序，先命中先用。

识别只做两件事：切好「接入方式」下拉，以及在字段为空、或字段还停在另一类固件默认值时补 WAN 名（`wan1`/`wan`）和常用账号（`admin`/`root`）。**已输入的密码永远不会被覆盖**，识别完仍要点「保存配置」才生效。

识别只证明"这台是不是这种固件"，不验证账号密码对不对 —— 登录验证仍然要点「测试连接」。命令行里等价于：

```bash
curl -s -u admin:你的网页密码 -X POST http://<守卫地址>:8080/api/probe \
  -H 'Content-Type: application/json' \
  -d '{"host":"192.168.5.1","http_port":80,"ssh_port":22}'
```

返回里 `type` 是推荐适配器，`confidence` 是置信度，`evidence` 是人话解释，`detail` 是四条原始探测结果（排错时看这个）。

## 四种接入方式怎么选

### 中兴原厂固件（巡天 / 天翼网关）

中兴自带的「中兴智能路由器」网页不是 OpenWrt 的 LuCI，`/ubus` 和 SSH 都用不了，必须走它自己的网页接口。程序内置了 `zte` 适配器，抓的是官方前端 `app.js` 里真实调用的那几支接口：

| 步骤 | 接口 | 参数 |
| --- | --- | --- |
| 取令牌 | `GET /?_type=loginsceneData&_tag=login_token_json` | 返回 `logintoken` |
| 登录 | `POST /?_type=loginData&_tag=login_entry` | `Username` / `Password`=`sha256(明文密码+logintoken)` / `action=login` |
| 读状态 | `GET /?_type=vueData&_tag=home_internetreg_lua` | 返回 XML，取 `OBJ_ETHWANCPPP_ID` 里的 `IPAddress`、`ConnStatus` |
| 重拨 | `POST /?_type=vueData&_tag=home_internetreg_lua` | `IF_ACTION=PPPONRECONNECT` / `WAN_INST=wan1` |

配置填法：

- 适配器：`中兴原厂固件（巡天 / 天翼网关）`
- 路由器地址：`192.168.5.1`（巡天默认网关，以你实际管理地址为准）
- 端口：`80`
- 用户名：`admin`（**不能留空**，留空程序会自动补成 `admin`）
- 密码：**路由器管理密码的明文**，程序自己算 SHA256
- WAN 实例：`wan1`（双 WAN 的第二条是 `wan2`）

巡天的网页登录页只有一个密码框，但接口层实测**账号不能为空**：`Username` 传空串会被固件判成 `e_csrf_check_fail`（页面过期），随便填 `admin` 就能通过；同时登录 `POST` 必须带 `Referer: http://<路由器IP>:<端口>/`，否则不论密码对错都是「页面过期」。适配器已经把这两个头带上了，所以界面上填 `admin` + 明文密码即可。

登录失败时适配器会区分三种情况，方便定位：

| 服务端返回 | 界面提示 | 含义 |
| --- | --- | --- |
| `e_csrf_check_fail` | 拒绝了这次登录（页面过期 / CSRF 校验失败） | 请求头或用户名为空，和密码无关，不重试 |
| `e_login_locked_tips` | 因连续登录失败被临时锁定，等待约 N 秒 | 已进入锁定窗口，锁定期间再试只会继续失败 |
| 其它 | 用户名或密码不对 | 密码错；程序会先试 SHA256、再试明文 |

注意连续输错会触发锁定（巡天实测封 `60` 秒级窗口，累计 5 次左右开始），锁定期间连浏览器也登不进去，所以别在密码不确定时反复点「测试连接」。

### ubus

适用于 OpenWrt / QWRT / 大部分刷机固件。走 uhttpd 的 `/ubus` JSON-RPC 接口，不需要开 SSH，不用装任何东西。

前提是路由器启用了 `rpcd`（OpenWrt 默认开启），用 root 账号登录。如果页面提示「ubus 登录失败」，去路由器上确认：

```bash
# 路由器上执行
/etc/init.d/rpcd status
ubus list | grep network.interface
```

### SSH

适用于能开 SSH 的 OpenWrt 系固件，但 ubus 因为权限配置不通的情况。用的是 `ifstatus wan` / `ifdown` / `ifup`。

需要路由器 SSH 允许密码登录，或者后续可以给容器挂 SSH 私钥（当前版本用密码）。

### 自定义 HTTP

既没有 ubus、也不支持 zte、又不能 SSH 的设备（华为、小米、部分光猫）走这条。原理是你提供两个 URL：

- **状态接口**：返回 JSON，用字段路径告诉程序从哪里取 WAN IP，比如 `data.wan.ip`
- **重拨接口**：调一次就触发重拨的 URL，可以是 GET 也可以是 POST，能带请求体

字段路径支持数组下标，比如 `ipv4-address.0.address`。

## 重拨策略的几个护栏

页面上这几项不是凑数的，是防止把账号拨废的：

- **最小间隔**（默认 1800 秒）：两次重拨之间的硬性间隔，绕不过去
- **每日上限**（默认 6 次）：跨天自动清零，计数落盘，重启容器不会重置
- **连续失败熔断**（默认 3 次）：连续三次重拨后仍不是公网，直接停机并推送告警。**这一条对着 CGNAT 用户是救命的**——没有它程序会一天拨几百次，轻则被限速，重则被运营商锁号
- **限定时间段**：可以只在凌晨 2 点到 6 点之间重拨，避免白天突然断网影响办公和监控
- **重连后等待**（默认 25 秒）：PPPoE 重连完成后等一会儿再复检，等太短会误判成还是旧的

触发条件默认是 `cgnat` + `multi_nat`，`multi_nat` 建议去掉（重拨救不了它）。

## 数据落在哪

`./data` 目录下三个文件：

| 文件 | 内容 |
|---|---|
| `config.json` | 全部配置，网页改的就是它，可以直接编辑后重启 |
| `history.json` | 最近 500 条检测记录 |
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
