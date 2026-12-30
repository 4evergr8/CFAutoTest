# -*- coding: utf-8 -*-
"""
cron: 0 30 * * * *
new Env('CF 域名优选')

CF 优选域名延迟筛选

流程: 下载域名列表 -> 所有域名统一并发 DoT 解析 IPv4 -> 域名下任一 IP 非 CF 即整个域名丢弃 -> 剔除解析 IP 超限的域名
      -> 得到 IP 大列表 -> 分多轮整体平铺探测(ECH TLS1.3 握手 + HTTP GET 校验 200),
         每轮某 IP 失败/超时立即淘汰, 不进入后续轮次, 全部轮次全过取平均延迟
      -> 按延迟取前 N 个 IP, 再按 IP 顺序补足 N 个域名 -> 写两个 txt(上传) + 两个 csv(本地) -> 上传 GitHub Release

环境变量(仅这四个, 均必填):
    SNI           TLS 握手用的 SNI 域名
    PROXY         代理, 例 127.0.0.1:7890
    GITHUB_REPO   owner/repo, 例 4evergr8/CFAutoTest
    GITHUB_TOKEN  有 repo 权限的 PAT
"""
import asyncio
import csv
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import time
import traceback
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import ech_probe

# ============================================================
#                      可配置参数
# ============================================================

SOURCE_URL = "https://raw.githubusercontent.com/cmliu/CF-Pages-BestCF/main/cf_domains.txt"
# 列表下载源: 源站 + 反代/镜像, 按顺序挨个尝试(每个都先代理后直连), 成功即停, 全失败从头循环
DOWNLOAD_URLS = [
    SOURCE_URL,
    f"https://ghproxy.net/{SOURCE_URL}",
    f"https://gh-proxy.com/{SOURCE_URL}",
    "https://cdn.jsdelivr.net/gh/cmliu/CF-Pages-BestCF@main/cf_domains.txt",
    "https://fastly.jsdelivr.net/gh/cmliu/CF-Pages-BestCF@main/cf_domains.txt",
    "https://gcore.jsdelivr.net/gh/cmliu/CF-Pages-BestCF@main/cf_domains.txt",
]
PORT = 2053                    # CF 非 443 HTTPS 端口, 避开针对 443 的干扰

# 域名解析走 DoT (tls://host:port, 端口默认 853)
DNS = "tls://223.5.5.5"
DNS_SNI = "dns.alidns.com"    # 证书校验用的 SNI, 留空则用 DNS 里的主机名
DNS_TIMEOUT = 5.0             # 单次查询超时(秒)
DNS_CONCURRENCY = 10          # 查询并发, 每次新建 TLS 连接, 太高会被限流

PING_ATTEMPTS = 6             # 每个 IP 测几次, 取平均值作为该 IP 成绩
PING_TIMEOUT_MS = 2000        # 单次探测超时(含完整 ECH TLS1.3 握手 + HTTP 首包, 别设太小)
PING_CONCURRENCY = 50         # 并发数(TLS 握手吃 CPU, 太高会虚高)
HTTP_CHECK_PATH = "/"         # ECH 握手后再发一次 HTTPS 请求, 校验 HTTP 层是否真能访问
HTTP_EXPECT_STATUS = 200      # 期望状态码, 不符即淘汰(边缘受限 IP 会返回 403 error code 1034)
ECH_QUERY_NAME = "cloudflare-ech.com"   # 查 HTTPS(65) 记录拿 ECH 配置(public_name 同此名)

MAX_IPS_PER_DOMAIN = 5        # 解析出的 CF IP 超过此数量的域名直接淘汰
TOP_N = 15                   # 最终取前几个
MIN_UPLOAD_DOMAIN = 5        # 域名入选少于此数量时不推送域名榜
MIN_UPLOAD_IP = 5            # IP 入选少于此数量时不推送 IP 榜

# 只测落在这些网段里的 A 记录(Cloudflare 官方 ips-v4)
CF_CIDRS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

OUT_DIR = "."                 # 输出目录(相对脚本所在目录)
OUT_TXT = "cf_domain.txt"              # 延迟最低域名
OUT_IP_TXT = "cf_ip.txt"               # 延迟最低 IP
OUT_CSV = "cf_domain.csv"              # 域名明细(本地, 不上传)
OUT_IP_CSV = "cf_ip.csv"               # IP 明细(本地, 不上传)
LIST_FILE = "cf_domains.txt"

PROXY = os.environ["PROXY"]            # 代理, 例 127.0.0.1:7890
PROXY_URL = f"http://{PROXY}"
SNI = os.environ["SNI"]                # 握手用的 SNI(节点域名)
NET_TIMEOUT = 15.0

GITHUB_REPO = os.environ["GITHUB_REPO"]       # owner/repo, 例 4evergr8/CFAutoTest
GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]     # 有 repo 权限的 PAT
RELEASE_TAG = "latest"                        # 固定 tag, 每次覆盖里面的附件
RELEASE_NAME = "CFAutoTest Results"
API_TIMEOUT = 3.0
API_RETRY = 1.0

# ============================================================

BASE = Path(__file__).resolve().parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

TLS_CTX = ssl.create_default_context()
CF_NETS = [ipaddress.ip_network(c) for c in CF_CIDRS]
ECH_LIST = None               # 启动时通过 DoT 查询 ECH_QUERY_NAME 的 HTTPS 记录得到
PROBE_EXECUTOR = None         # ECH 探测用线程池, 大小 = PING_CONCURRENCY

_u = urlparse(DNS)
if _u.scheme != "tls":
    raise SystemExit(f"DNS 只支持 tls:// 形式, 当前: {DNS}")
DNS_HOST = _u.hostname
DNS_PORT = _u.port or 853
DNS_SNI = DNS_SNI or DNS_HOST


def skip_name(b, i):
    """跳过 DNS 报文里的域名(含压缩指针)"""
    while True:
        n = b[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n


def dns_a(dom):
    """DoT 查询 A 记录, 返回 IP 列表"""
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for p in dom.rstrip(".").split("."):
        q += bytes([len(p)]) + p.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)

    with socket.create_connection((DNS_HOST, DNS_PORT), DNS_TIMEOUT) as s:
        with TLS_CTX.wrap_socket(s, server_hostname=DNS_SNI) as ss:
            ss.sendall(struct.pack(">H", len(q)) + q)
            n = struct.unpack(">H", ss.recv(2))[0]
            buf = b""
            while len(buf) < n:
                chunk = ss.recv(n - len(buf))
                if not chunk:
                    raise ConnectionError("DoT 响应不完整")
                buf += chunk

    qd, an = struct.unpack(">HH", buf[4:8])
    i = 12
    for _ in range(qd):
        i = skip_name(buf, i) + 4
    ips = []
    for _ in range(an):
        i = skip_name(buf, i)
        typ, _, _, rdlen = struct.unpack(">HHIH", buf[i:i + 10])
        i += 10
        if typ == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(buf[i:i + 4]))
        i += rdlen
    return ips


def is_cf(ip):
    a = ipaddress.ip_address(ip)
    return any(a in n for n in CF_NETS)


def download():
    """挨个尝试下载源(每个先代理后直连), 成功即返回; 全失败从头循环"""
    while True:
        for url in DOWNLOAD_URLS:
            for use_proxy in (True, False):
                mode = "代理" if use_proxy else "直连"
                try:
                    op = urllib.request.build_opener(urllib.request.ProxyHandler(
                        {"http": PROXY_URL, "https": PROXY_URL} if use_proxy else {}))
                    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
                    with op.open(req, timeout=NET_TIMEOUT) as r:
                        data = r.read()
                    print(f"[下载] 成功: {url} ({mode}), {len(data)} 字节")
                    return data
                except Exception as e:
                    print(f"[下载] 失败: {url} ({mode}): {type(e).__name__}: {e}", flush=True)
        print("[下载] 全部失败, 从头重试", flush=True)


def fetch(req, timeout=NET_TIMEOUT):
    """GitHub API 直连请求。返回 (status, body, err)"""
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read(), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(), None
    except Exception as e:
        return None, b"", e


async def http_probe(ip, sem):
    """单次 ECH 握手 + HTTP GET 校验状态码; 超时/失败返回 None, 成功返回耗时(ms)"""
    async with sem:
        try:
            loop = asyncio.get_running_loop()
            r = await asyncio.wait_for(
                loop.run_in_executor(PROBE_EXECUTOR, lambda: ech_probe.ech_http_get(
                    ip, SNI, HTTP_CHECK_PATH, PORT, PING_TIMEOUT_MS / 1000,
                    ECH_LIST, SNI, HTTP_EXPECT_STATUS)),
                PING_TIMEOUT_MS / 1000)
            return r["elapsed"] if r["ok"] else None
        except Exception:
            return None


async def resolve(dom, dns_sem):
    """DoT 解析域名, 只留 CF 网段 IP; 解析 IP 数超过 MAX_IPS_PER_DOMAIN 的域名剔除"""
    async with dns_sem:
        try:
            loop = asyncio.get_running_loop()
            ips = await asyncio.wait_for(
                loop.run_in_executor(None, dns_a, dom), DNS_TIMEOUT * 3)
        except Exception as e:
            return {"domain": dom, "ips": [], "status": f"dns_{type(e).__name__}"}
    if not ips or not all(is_cf(ip) for ip in ips):
        return {"domain": dom, "ips": [], "status": "not_cf"}
    if len(ips) > MAX_IPS_PER_DOMAIN:
        return {"domain": dom, "ips": [], "status": f"too_many_ips({len(ips)})"}
    return {"domain": dom, "ips": ips, "status": "ok"}


async def resolve_all(domains):
    """所有域名统一并发 DNS 解析"""
    dns_sem = asyncio.Semaphore(DNS_CONCURRENCY)
    results = await asyncio.gather(*(resolve(d, dns_sem) for d in domains))
    for i, r in enumerate(results, 1):
        print(f"[解析 {i:>3}/{len(domains)}] {r['domain']:<36}{r['status']}", flush=True)
    return results


async def run_rounds(ips):
    """多轮平铺探测: 每轮所有存活 IP 同时探一次, 失败/超时立即淘汰不进下一轮.
    返回 {ip: [每轮耗时...]}, 只含全部轮次全过的 IP"""
    times = {ip: [] for ip in ips}
    alive = list(ips)
    for rnd in range(1, PING_ATTEMPTS + 1):
        sem = asyncio.Semaphore(PING_CONCURRENCY)
        vals = await asyncio.gather(*(http_probe(ip, sem) for ip in alive))
        passed = []
        for ip, ms in zip(alive, vals):
            if ms is None:
                continue
            times[ip].append(ms)
            passed.append(ip)
        print(f"[延迟] 第 {rnd}/{PING_ATTEMPTS} 轮: 参与 {len(alive)} -> 通过 {len(passed)} "
              f"-> 淘汰 {len(alive) - len(passed)}", flush=True)
        alive = passed
        if not alive:
            break
    return {ip: times[ip] for ip in alive}


def main():
    try:
        stage = "启动"
        t0 = time.perf_counter()

        print("=" * 68)
        print("CF 优选域名延迟筛选")
        print(f"  列表来源  : {len(DOWNLOAD_URLS)} 个 (源站+镜像, 挨个尝试 代理/直连, 全失败循环重试)")
        print(f"  DNS 解析  : {DNS} (DoT, SNI {DNS_SNI})")
        print(f"  入选条件  : 域名下全部 IP 均在 CF 网段 且 CF IP 数 <= {MAX_IPS_PER_DOMAIN} 且 ECH TLS+HTTP({HTTP_EXPECT_STATUS}) {PING_ATTEMPTS} 轮全过 <= {PING_TIMEOUT_MS} ms, 取前 {TOP_N} 个 IP / {TOP_N} 个域名")
        print(f"  测试方式  : 所有域名并发解析 -> IP 大列表分 {PING_ATTEMPTS} 轮整体平铺探测(单次 ECH TLS1.3 握手 + GET {HTTP_CHECK_PATH} 返回 {HTTP_EXPECT_STATUS}), 任一轮失败/超时立即淘汰不进后续轮次, {PING_ATTEMPTS} 轮全过取平均; 并发 {PING_CONCURRENCY}")
        print(f"  上传 txt  : {OUT_TXT} (延迟最低域名), {OUT_IP_TXT} (延迟最低 IP)")
        print(f"  本地 csv  : {OUT_CSV}, {OUT_IP_CSV}")
        print(f"  握手 SNI  : {SNI} (ECH 外层 public_name: {ECH_QUERY_NAME})")
        print(f"  单次超时  : {PING_TIMEOUT_MS} ms")
        print(f"  网络代理  : {PROXY_URL}")
        print(f"  Release   : {GITHUB_REPO} @ {RELEASE_TAG}")
        print("=" * 68 + "\n")

        # ---- 1. 下载列表 ----
        stage = "获取 ECH 配置"
        global ECH_LIST, PROBE_EXECUTOR
        ECH_LIST = ech_probe.fetch_ech_config(ECH_QUERY_NAME)
        PROBE_EXECUTOR = ThreadPoolExecutor(max_workers=PING_CONCURRENCY * 2)
        print(f"[ECH] 已获取 {ECH_QUERY_NAME} 的 ECHConfig ({len(ECH_LIST)} 字节)\n")

        stage = "下载列表"
        list_path = BASE / LIST_FILE
        data = download()
        list_path.write_bytes(data)
        print()

        # ---- 2. 解析去重 ----
        stage = "解析列表"
        domains = []
        for line in data.decode("utf-8", "ignore").splitlines():
            d = line.strip()
            if d and not d.startswith("#") and d not in domains:
                domains.append(d)
        if not domains:
            raise RuntimeError("列表里没有任何域名")
        print(f"[解析] 待测 {len(domains)} 个域名\n")

        # ---- 3. 所有域名统一并发 DNS 解析 ----
        stage = "DNS 解析"
        dns_results = asyncio.run(resolve_all(domains))
        n_ok = sum(1 for r in dns_results if r["status"] == "ok")
        n_dns_fail = sum(1 for r in dns_results if r["status"].startswith("dns_"))
        n_not_cf = sum(1 for r in dns_results if r["status"] == "not_cf")
        n_too_many = sum(1 for r in dns_results if r["status"].startswith("too_many_ips"))
        ip_domains = {}                      # ip -> 解析到它的域名列表
        for r in dns_results:
            for ip in r["ips"]:
                ip_domains.setdefault(ip, []).append(r["domain"])
        print(f"\n[DNS] 域名 {len(domains)} 个 | 解析可用 {n_ok} | dns 失败 {n_dns_fail} | "
              f"非 CF {n_not_cf} | IP 超限 {n_too_many} | IP 去重后 {len(ip_domains)} 个\n")

        # ---- 4. IP 大列表多轮平铺探测, 失败即淘汰 ----
        stage = "测延迟"
        rounds = asyncio.run(run_rounds(list(ip_domains)))
        ping_of = {ip: sum(v) / len(v) for ip, v in rounds.items()}
        ip_ranked = sorted(ping_of, key=lambda ip: ping_of[ip])
        ip_picked = [(ip, ping_of[ip]) for ip in ip_ranked[:TOP_N]]

        # 域名榜: 按 IP 延迟顺序取其域名, 去重, 凑够 TOP_N 个(不够就有多少算多少)
        dom_picked, seen_dom = [], set()
        for ip in ip_ranked:
            for dom in ip_domains[ip]:
                if dom in seen_dom:
                    continue
                seen_dom.add(dom)
                dom_picked.append((dom, ping_of[ip]))
                if len(dom_picked) >= TOP_N:
                    break
            if len(dom_picked) >= TOP_N:
                break
        dom_selected = {d for d, _ in dom_picked}
        print(f"[筛选] {PING_ATTEMPTS} 轮全过 IP: {len(ip_ranked)} 个, 取前 {len(ip_picked)} 个; "
              f"域名补足 {len(dom_picked)} 个\n")

        # 每个域名的最佳通过 IP(用于 csv 明细)
        dom_best = {}
        for r in dns_results:
            passed = [ip for ip in r["ips"] if ip in ping_of]
            if passed:
                bip = min(passed, key=lambda ip: ping_of[ip])
                dom_best[r["domain"]] = (bip, ping_of[bip])

        # ---- 5. 写文件 ----
        stage = "写文件"
        out_dir = BASE / OUT_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        txt_path = out_dir / OUT_TXT
        ip_txt_path = out_dir / OUT_IP_TXT
        csv_path = out_dir / OUT_CSV
        ip_csv_path = out_dir / OUT_IP_CSV

        with txt_path.open("w", encoding="utf-8") as f:
            for dom, ms in dom_picked:
                f.write(f"{dom}#{dom} {ms:.1f}\n")

        with ip_txt_path.open("w", encoding="utf-8") as f:
            for ip, ms in ip_picked:
                f.write(f"{ip}:{PORT}#{ip} {ms:.1f}\n")

        with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["domain", "ip", "ping_ms", "status", "selected"])
            for r in dns_results:
                bip, bms = dom_best.get(r["domain"], ("", None))
                status = "ok" if bms is not None else (
                    r["status"] if r["status"] != "ok" else "fail")
                w.writerow([r["domain"], bip,
                            f"{bms:.1f}" if bms is not None else "",
                            status, "Y" if r["domain"] in dom_selected else "N"])

        ip_selected = {ip for ip, _ in ip_picked}
        with ip_csv_path.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ip", "ping_ms", "selected"])
            for ip in ip_ranked:
                w.writerow([ip, f"{ping_of[ip]:.1f}",
                            "Y" if ip in ip_selected else "N"])

        print(f"{'=' * 68}")
        print("延迟最低域名:")
        for i, (dom, ms) in enumerate(dom_picked, 1):
            print(f"  {i:>2}. {dom:<36}{ms:>7.1f} ms")
        print("延迟最低 IP:")
        for i, (ip, ms) in enumerate(ip_picked, 1):
            print(f"  {i:>2}. {ip:<16}{ms:>7.1f} ms")
        print(f"{'=' * 68}")
        print(f"完成 | 耗时 {time.perf_counter() - t0:.1f}s | "
              f"共测 {len(domains)} 个域名 / {len(ip_domains)} 个 IP | "
              f"域名入选 {len(dom_picked)} 个 | IP 入选 {len(ip_picked)} 个")
        print(f"txt: {txt_path}")
        print(f"txt: {ip_txt_path}")
        print(f"csv(本地): {csv_path}")
        print(f"csv(本地): {ip_csv_path}")

        # ---- 6. 上传到 GitHub Release ----
        stage = "上传 Release"
        up_dom = len(dom_picked) >= MIN_UPLOAD_DOMAIN
        up_ip = len(ip_picked) >= MIN_UPLOAD_IP
        if not up_dom and not up_ip:
            print(f"\n[release] 域名入选 {len(dom_picked)} 个 (< {MIN_UPLOAD_DOMAIN}) / "
                  f"IP 入选 {len(ip_picked)} 个 (< {MIN_UPLOAD_IP}), 都不足, 跳过推送云端")
            return
        if not up_dom:
            print(f"\n[release] 域名入选 {len(dom_picked)} 个 < {MIN_UPLOAD_DOMAIN} 个, 不上传 {OUT_TXT}")
        if not up_ip:
            print(f"\n[release] IP 入选 {len(ip_picked)} 个 < {MIN_UPLOAD_IP} 个, 不上传 {OUT_IP_TXT}")

        lines = [
            f"耗时 {time.perf_counter() - t0:.1f}s | 共测 {len(domains)} 个域名 / {len(ip_domains)} 个 IP | "
            f"域名入选 {len(dom_picked)} 个 / IP 入选 {len(ip_picked)} 个 "
            f"(ECH TLS+HTTP {HTTP_EXPECT_STATUS} x{PING_ATTEMPTS} 轮全过 <= {PING_TIMEOUT_MS}ms, "
            f"仅 CF 网段, 每域名 CF IP <= {MAX_IPS_PER_DOMAIN})",
        ]
        if up_dom:
            lines.append("")
            lines.append("## 延迟最低域名")
            for dom, ms in dom_picked:
                lines.append(f"`{dom}` {ms:.1f} ms")
        if up_ip:
            lines.append("")
            lines.append("## 延迟最低 IP")
            for ip, ms in ip_picked:
                lines.append(f"`{ip}:{PORT}` {ms:.1f} ms")
        summary = "\n".join(lines)

        api = f"https://api.github.com/repos/{GITHUB_REPO}"
        hdr = {
            "Authorization": f"Bearer {GITHUB_TOKEN}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": UA,
        }

        def gh(path, method="GET", payload=None, raw=None, ctype=None):
            url = path if path.startswith("http") else api + path
            data = raw if raw is not None else (
                json.dumps(payload).encode() if payload is not None else None)
            rq = urllib.request.Request(url, data=data, method=method)
            for k, v in hdr.items():
                rq.add_header(k, v)
            if ctype:
                rq.add_header("Content-Type", ctype)
            while True:
                st, body, err = fetch(rq, timeout=API_TIMEOUT)
                if st is not None:
                    return st, body
                time.sleep(API_RETRY)

        # 取或建 release
        st, rb = gh(f"/releases/tags/{RELEASE_TAG}")
        if st == 200:
            rel_id = json.loads(rb)["id"]
            gh(f"/releases/{rel_id}", "PATCH", {"name": RELEASE_NAME, "body": summary})
            print(f"\n[release] 复用已有 release: {RELEASE_TAG}")
        else:
            st, rb = gh("/releases", "POST", {
                "tag_name": RELEASE_TAG,
                "name": RELEASE_NAME,
                "body": summary,
                "draft": False,
                "prerelease": False,
            })
            if st not in (200, 201):
                raise RuntimeError(f"创建 release 失败 HTTP {st}: {rb[:200]}")
            rel_id = json.loads(rb)["id"]
            print(f"\n[release] 已创建 release: {RELEASE_TAG}")

        # 删掉同名旧附件(只删本次要上传的)
        upload_files = []
        if up_dom:
            upload_files.append((txt_path, OUT_TXT))
        if up_ip:
            upload_files.append((ip_txt_path, OUT_IP_TXT))
        upload_names = {name for _, name in upload_files}
        st, rb = gh(f"/releases/{rel_id}/assets")
        if st == 200:
            for a in json.loads(rb):
                if a["name"] in upload_names:
                    gh(f"/releases/assets/{a['id']}", "DELETE")
                    print(f"[release] 删除旧附件 {a['name']}")

        # 上传新附件(仅 txt, csv 只留本地)
        for fp, _ in upload_files:
            st, rb = gh(
                f"https://uploads.github.com/repos/{GITHUB_REPO}"
                f"/releases/{rel_id}/assets?name={fp.name}",
                "POST", raw=fp.read_bytes(), ctype="application/octet-stream")
            if st not in (200, 201):
                raise RuntimeError(f"上传 {fp.name} 失败 HTTP {st}: {rb[:200]}")
            print(f"[release] 已上传 {fp.name} ({fp.stat().st_size} 字节)")

        for _, name in upload_files:
            print(f"[release] 下载地址: "
                  f"https://github.com/{GITHUB_REPO}/releases/download/{RELEASE_TAG}/{name}")
        print(f"\n全部完成, 用时 {time.perf_counter() - t0:.1f}s")

    except Exception as e:
        # ---- 通知: 已注释 ----
        stage = locals().get("stage", "启动")
        title = f"CF 域名优选失败 [{stage}]"
        body = f"{type(e).__name__}: {e}\n\n{traceback.format_exc()[-800:]}"
        print(f"\n[异常] {title}")
        print(body)
        # from notify import send
        # send(title, body)
        # print("[通知] 已推送")
        sys.exit(1)


if __name__ == "__main__":
    main()
