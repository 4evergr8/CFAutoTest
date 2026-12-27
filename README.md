# CFAutoTest

批量筛选 Cloudflare 优选资源，结果自动上传到 GitHub Release。项目包含两个脚本，流程统一为「先获取 IP → 用环境变量 `SNI` 做 ECH(TLS1.3 Encrypted ClientHello) 握手并在其上发 HTTP GET 校验返回 200 → 按延迟排序取前 N」，均不测下载速度：

| 脚本 | 获取 IP 的方式 | 上传 txt | 本地 csv |
|---|---|---|---|
| `cf_node_speedtest.py` | 下载节点列表（`ip:port#国家码`） | `proxy_ip.txt` | `proxy_ip.csv` |
| `cf_domain_ping.py` | 下载域名列表，DoT 解析 A 记录并只保留 CF 网段 | `cf_domain.txt` / `cf_ip.txt` | `cf_domain.csv` / `cf_ip.csv` |

三个上传的 txt（`cf_domain.txt`、`cf_ip.txt`、`proxy_ip.txt`）各有同名 csv 留在本地；**csv 不上传**。`cf_domain_ping.py` 的探测走 `ech_probe.py`（自实现 RFC 9849 ECH + TLS1.3 最小客户端，需 `cryptography`），外层 SNI 为 `cloudflare-ech.com`、内层真实 SNI 为环境变量 `SNI`，与 mihomo 开 ECH 时的真实链路一致；`cf_node_speedtest.py` 目前仍是普通 TLS 握手。

## 工作原理

```
获取 IP 列表  →  并发 ECH TLS1.3 握手(外层 SNI=public_name, 内层真实 SNI=环境变量) + HTTP 校验  →  按延迟筛选排序  →  写 txt(上传) + 同名 csv(本地)  →  上传 GitHub Release
```

关键点：

- **探测走完整 ECH 链路 + HTTP 校验**（`GET /` 须返回 200）。只测 TLS 会放进两类假节点：①「握手能过但边缘 IP 受限」的 IP，访问该域名会被 Cloudflare 返回 `403 error code: 1034`（Edge IP Restricted），TLS 层看不出来，HTTP 层才暴露；②被运营商随机丢包（TCP SYN 超时）的 IP，这类失败是逐连接独立的随机事件、且随时间漂移，只能靠 `PING_ATTEMPTS` 次全部成功来淘汰。
- **ECH 的必要性**：运营商看到的只有外层 `cloudflare-ech.com`，测到的放行/屏蔽情况才与 Clash 实际使用一致。
- **统一测延迟，不测速**：两个脚本都只比较延迟，按延迟升序取前 N 个。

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

参数均在脚本顶部「可配置参数」区。公共参数：`PORT`（当前 2053，CF 非 443 HTTPS 端口，避开针对 443 的干扰）、`LATENCY_MAX_MS`（延迟上限）、`PING_TIMEOUT_MS`（单次探测超时）、`PING_ATTEMPTS`（每个 IP 探测次数）、`PING_CONCURRENCY`（并发数）。`cf_domain_ping.py` 另有 `HTTP_CHECK_PATH`（默认 `/`）、`HTTP_EXPECT_STATUS`（默认 200）、`ECH_QUERY_NAME`（默认 `cloudflare-ech.com`）：ECH 握手后发一次 `GET`，状态码不符即淘汰（ECH 被拒也淘汰）。

### cf_node_speedtest.py（反代节点）

按国家分组，每国按延迟升序取前 `PER_COUNTRY_N` 个；`MIN_TOTAL` 为总数下限，不足则不更新 Release。`COUNTRIES` 默认 `["JP","HK","SG"]`，`LATENCY_MAX_MS=800`。

- `proxy_ip.txt`（上传）：每行 `ip:port#国家码 ip 延迟(ms)`
- `proxy_ip.csv`（本地）：列 `ip / port / tag / ping_ms / selected`（`selected=Y` 为入选）

### cf_domain_ping.py（优选域名）

DoT 解析固定用写死的 `tls://223.5.5.5`（`DNS`），`DNS_SNI=dns.alidns.com` 仅用于该 DoT 连接的证书校验；A 记录只保留 CF 官方网段。解析出的 CF IP 数量超过 `MAX_IPS_PER_DOMAIN`（默认 5）的域名直接淘汰。每个 IP 测 `PING_ATTEMPTS` 次须全部成功（ECH TLS1.3 握手后 `GET /` 返回 200，403/1034、ECH 被拒、超时都会被淘汰）、取平均，域名取各 IP 最小值，再按 `LATENCY_MAX_MS`（2000）过滤取前 `TOP_N`（15）个；同时汇总全部 IP 成绩（同名 IP 取最小），按延迟升序取前 `TOP_N` 个。入选少于 `MIN_UPLOAD` 时不推送云端。启动时先通过 DoT 查 `ECH_QUERY_NAME` 的 HTTPS(65) 记录取 ECHConfig。

- `cf_domain.txt`（上传）：延迟最低域名，每行 `域名#域名 延迟(ms)`
- `cf_ip.txt`（上传）：延迟最低 IP，每行 `ip:port#ip 延迟(ms)`
- `cf_domain.csv`（本地）：列 `domain / ip / ping_ms / status / selected`
- `cf_ip.csv`（本地）：列 `ip / ping_ms / selected`

## 本地运行

`cf_node_speedtest.py` 只依赖 Python 标准库；`cf_domain_ping.py` 额外依赖 `cryptography`（ECH 的 X25519/HKDF/AES-GCM）与同目录的 `ech_probe.py`，Python 3.8+。`cf_domain_ping.py` 的延迟口径是「ECH TLS1.3 完整握手 + HTTP 首包」，比纯 TLS 握手大约多一倍，所以 `LATENCY_MAX_MS` 与 `PING_TIMEOUT_MS` 相应调大（2000 / 3000）。

```bash
pip install cryptography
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
