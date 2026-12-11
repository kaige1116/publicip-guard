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

## 针对「联通家宽 + 192.168.5.5 拨号」的上线步骤

配置里 `adapter.host` 已经预填 `192.168.5.5`，宿主机和它在同一个 `192.168.5.0/24` 网段，直接按下面走：

```bash
# 1. 确认宿主机确实能路由到路由器（不是同网段会直接超时）
ip route get 192.168.5.5

# 2. 确认它是 OpenWrt 系固件（返回 JSON 带 ubus_rpc_session 就是）
curl -s -X POST http://192.168.5.5/ubus -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"call","params":["00000000000000000000000000000000","session","login",{"username":"root","password":"你的密码"}]}'

# 3. 起来
docker compose up -d --build
```

`ip route get` 显示 `via 192.168.5.x` 或直接 `dev eth0` 就没问题。第 2 步返回 404 说明不是 OpenWrt 系，改用 SSH 接入（先 `nc -zv 192.168.5.5 22` 确认端口），两个都不通才走自定义 HTTP。

进页面后的顺序是：**选接入方式 → 点「测试连接」→ 成功后保存配置**。测试连接会真的登录一次路由器读 WAN 状态，比等定时任务报错快得多。

联通这边要注意的是：广西联通多数片区默认给真公网 IPv4，如果程序一直判成 `cgnat` 且拿到了 `100.64.x.x`，那不是重拨能解决的，属于账号被纳入了 CGNAT 池，打 10010 要求开通公网 IP 才是正路。

## 三种接入方式怎么选

### ubus（推荐）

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

原厂固件（中兴、华为、小米）或者光猫只能走这条。原理是你提供两个 URL：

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

删掉 `data` 目录等于恢复出厂设置。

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
