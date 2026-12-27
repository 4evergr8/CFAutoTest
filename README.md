# CFAutoTest

批量筛选 Cloudflare 优选资源，结果自动上传到 GitHub Release。项目包含两个脚本，流程统一为「先获取 IP → 用环境变量 `SNI` 做 TLS 握手测延迟 → 按延迟排序取前 N」，均不测下载速度：

| 脚本 | 获取 IP 的方式 | 上传 txt | 本地 csv |
|---|---|---|---|
| `cf_node_speedtest.py` | 下载节点列表（`ip:port#国家码`） | `proxy_ip.txt` | `proxy_ip.csv` |
| `cf_domain_ping.py` | 下载域名列表，DoT 解析 A 记录并只保留 CF 网段 | `cf_domain.txt` / `cf_ip.txt` | `cf_domain.csv` / `cf_ip.csv` |

三个上传的 txt（`cf_domain.txt`、`cf_ip.txt`、`proxy_ip.txt`）各有同名 csv 留在本地；**csv 不上传**。两个脚本的 TLS 握手都用 `server_hostname=SNI`（来自环境变量 `SNI`，**必填，留空直接报错退出**），不使用写死的域名或域名自身，也不做裸 IP / 裸 TCP 探测。

## 工作原理

```
获取 IP 列表  →  并发 TLS 握手(SNI=环境变量)  →  按延迟筛选排序  →  写 txt(上传) + 同名 csv(本地)  →  上传 GitHub Release
```

关键点：

- **延迟阶段做完整 TLS 握手**（携带 `server_hostname=SNI`），而不是裸 TCP 连接。这样能提前淘汰「端口通但不认这个域名」的假节点。
- **统一测延迟，不测速**：两个脚本都只比较 TLS 握手耗时，按延迟升序取前 N 个。

## 环境变量

| 名称 | 必填 | 说明 |
|---|---|---|
| `SNI` | **是** | TLS 握手用的 SNI 域名，两个脚本统一读取，留空报错退出 |
| `GITHUB_REPO` | 否 | `owner/repo`，如 `4evergr8/CFAutoTest`。不填则跳过上传 |
| `GITHUB_TOKEN` | 否 | 有仓库 Contents 读写权限的 PAT |
| `RELEASE_TAG` | 否 | Release 标签，默认 `latest` |
| `RELEASE_NAME` | 否 | Release 标题 |
| `PROXY` | 否 | 下载/上传用的代理，格式 `192.168.123.100:7890`（先走代理，失败再直连） |

上传使用固定 tag，所以下载地址永久不变，内容每次覆盖：

```
https://github.com/4evergr8/CFAutoTest/releases/download/latest/<输出文件名>
```

## 各脚本配置与输出

参数均在脚本顶部「可配置参数」区。公共参数：`PORT`（443）、`LATENCY_MAX_MS`（延迟上限）、`PING_TIMEOUT_MS`（单次握手超时）、`PING_ATTEMPTS`（每个 IP 握手次数）、`PING_CONCURRENCY`（并发数）。

### cf_node_speedtest.py（反代节点）

按国家分组，每国按延迟升序取前 `PER_COUNTRY_N` 个；`MIN_TOTAL` 为总数下限，不足则不更新 Release。`COUNTRIES` 默认 `["JP","HK","SG"]`，`LATENCY_MAX_MS=800`。

- `proxy_ip.txt`（上传）：每行 `ip:port#国家码 ip 延迟(ms)`
- `proxy_ip.csv`（本地）：列 `ip / port / tag / ping_ms / selected`（`selected=Y` 为入选）

### cf_domain_ping.py（优选域名）

DoT 解析固定用写死的 `tls://223.5.5.5`（`DNS`），`DNS_SNI=dns.alidns.com` 仅用于该 DoT 连接的证书校验；A 记录只保留 CF 官方网段。解析出的 CF IP 数量超过 `MAX_IPS_PER_DOMAIN`（默认 5）的域名直接淘汰。每个 IP 测 `PING_ATTEMPTS` 次须全部成功、取平均，域名取各 IP 最小值，再按 `LATENCY_MAX_MS`（1000）过滤取前 `TOP_N`（15）个；同时汇总全部 IP 成绩（同名 IP 取最小），按延迟升序取前 `TOP_N` 个。入选少于 `MIN_UPLOAD` 时不推送云端。

- `cf_domain.txt`（上传）：延迟最低域名，每行 `域名#域名 延迟(ms)`
- `cf_ip.txt`（上传）：延迟最低 IP，每行 `ip:port#ip 延迟(ms)`
- `cf_domain.csv`（本地）：列 `domain / ip / ping_ms / status / selected`
- `cf_ip.csv`（本地）：列 `ip / ping_ms / selected`

## 本地运行

只依赖 Python 标准库，Python 3.8+ 均可，无需安装任何第三方包。

```bash
set SNI=your.domain.com
python cf_node_speedtest.py
python cf_domain_ping.py
```

## 青龙部署

1. 脚本上传到 `/ql/data/scripts/`，与青龙的 `notify.py` 放在同一目录
2. 环境变量里加上必填的 `SNI`，以及 `GITHUB_REPO`、`GITHUB_TOKEN`（可选 `PROXY`）
3. 新建任务，命令 `task cf_node_speedtest.py` 等；定时规则见各脚本头部 `cron`（`cf_node_speedtest.py` 每 5 小时、`cf_domain_ping.py` 每两天）

用「订阅」方式添加仓库时会自动建任务，前提是面板里开了 `AutoAddCron`。

## 通知

整个流程包在一个 `try` 里，**只有出错时才推送**，成功不打扰。推送走青龙的 `notify.py`（`from notify import send`），渠道在 `/ql/data/config/config.sh` 里配。脚本出错会 `sys.exit(1)`，青龙会判定任务失败，即使不配 `config.sh` 也能收到「任务失败」的系统通知。

## 已知限制

- 节点列表每次都会轮换，反代 IP 存活周期短，不能缓存结果
- 列表源站速度不稳定，偶尔会下载失败（脚本会先代理后直连各试一次）
- `cf_domain_ping.py` 测的是 CF CDN 域名入口，用于 CDN 加速；不测 Clash 代理节点，不能用来筛选代理出口
