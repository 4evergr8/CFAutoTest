# -*- coding: utf-8 -*-
"""
cron: 15 */8 * * *
new Env('CF 反代优选')

节点延迟批量筛选

流程: 下载列表 -> 解析去重 -> 并发 ECH TLS1.3 握手 + HTTP GET 校验 200 x3 全过(<=2000ms)
      -> 按国家分组按延迟升序 -> 逐个走 trojan 隧道测速, >7MB/s 收集, 每国满 5 个停
      -> 入选 >= 5 才写 txt/csv 并上传 GitHub Release, 否则不覆盖已有结果

不发送任何通知。

环境变量:
    SNI           TLS 握手用的 SNI 域名, 必填
    GITHUB_REPO   owner/repo, 例 4evergr8/CFAutoTest
    GITHUB_TOKEN  有 repo 权限的 PAT
    RELEASE_TAG   Release 标签, 默认 latest(固定, 每次覆盖附件)
    RELEASE_NAME  Release 标题, 可选
    PROXY         下载/上传用的代理, 例 192.168.123.100:7890 (先走代理, 失败再直连)
"""
import asyncio
import csv
import json
import os
import re
import sys
import time
import traceback
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import ech_probe

# ============================================================
#                      可配置参数
# ============================================================

SOURCE_URL = "https://zip.cm.edu.kg/all.txt"
COUNTRIES = ["JP", "HK", "SG"]
PORT = 443
TROJAN_PASSWORD = "3156d0d4-8211-43e9-8702-255e6b648a09"   # 测速走 trojan 隧道要用
WS_PATH = "/?ed=2560"

PING_ATTEMPTS = 3             # 每个节点测几次, 须全部成功, 取平均
PING_TIMEOUT_MS = 3000        # 单次探测超时(含完整 ECH TLS1.3 握手 + HTTP 首包, 别设太小)
PING_CONCURRENCY = 50         # 并发数(ECH 握手吃 CPU, 太高会虚高)
LATENCY_MAX_MS = 2000         # 延迟上限, 超过的不入选(ECH TLS1.3 握手 + HTTP 耗时约 0.8-1.5s)
HTTP_CHECK_PATH = "/"         # ECH 握手后再发一次 GET, 校验 HTTP 层是否真能访问
HTTP_EXPECT_STATUS = 200      # 期望状态码, 不符即淘汰
PER_COUNTRY_N = 5             # 每个国家最终取速率前 N 个
MIN_TOTAL = 5                 # 入选少于该值时不覆盖已有结果(也不上传)
ECH_QUERY_NAME = "cloudflare-ech.com"  # ECH 域名, 写死; 运行时 DoT 查它的 HTTPS 记录取 ECHConfig

SPEED_MIN_MB_S = 7.0          # 速率下限, 大于该值才收集
SPEED_TARGET_HOST = "hnd-jp-ping.vultr.com"
SPEED_TARGET_PORT = 80
SPEED_TARGET_PATH = "/vultr.com.100MB.bin"
SPEED_DURATION_S = 5          # 单次测速时间窗(秒)
SPEED_MAX_MB = 20             # 单次最多下载 MB
SPEED_TIMEOUT_S = 10          # 建链 + 等 101 的超时

OUT_DIR = "."                 # 输出目录(相对脚本所在目录), "." 表示与脚本同目录
OUT_TXT = "proxy_ip.txt"              # 上传: 反代节点榜
OUT_CSV = "proxy_ip.csv"              # 本地, 不上传
LIST_FILE = "all.txt"

SNI = os.environ.get("SNI", "").strip()            # TLS 握手用的 SNI, 必填
GITHUB_REPO = os.environ.get("GITHUB_REPO", "")    # 例: 4evergr8/CFAutoTest
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")  # 需要 repo 权限的 PAT
RELEASE_TAG = os.environ.get("RELEASE_TAG", "latest")
RELEASE_NAME = os.environ.get("RELEASE_NAME", "SpeedTest Results")

PROXY = os.environ.get("PROXY", "").strip()        # 例: 192.168.123.100:7890
PROXY_URL = f"http://{PROXY}" if PROXY else ""
NET_TIMEOUT = 5.0             # 下载列表的单次超时(秒)
API_TIMEOUT = 15.0            # 调用 GitHub API 的超时(秒), 上传附件留些余量

# ============================================================

BASE = Path(__file__).resolve().parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

if not SNI:
    raise SystemExit("环境变量 SNI 未设置")

PAT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)#(.*)$")

ECH_LIST = None               # 启动时通过 DoT 查询 ECH_QUERY_NAME 的 HTTPS 记录得到
PROBE_EXECUTOR = None         # ECH 探测用线程池, 大小 = PING_CONCURRENCY


def fmt_dur(sec):
    if sec < 60:
        return f"{sec:.0f}s"
    if sec < 3600:
        return f"{sec / 60:.1f}min"
    return f"{sec / 3600:.1f}h"


def fetch(req, timeout=NET_TIMEOUT):
    """先走代理, 失败再直连, 各尝试一次。返回 (status, body, err)"""
    plans = []
    if PROXY_URL:
        plans.append(({"http": PROXY_URL, "https": PROXY_URL}, "代理"))
    plans.append(({}, "直连"))

    def clone():
        # 每次尝试都用全新的 Request, 复用同一对象会残留上一次的代理状态
        r = urllib.request.Request(req.full_url, data=req.data, method=req.get_method())
        for k, v in req.header_items():
            r.add_header(k, v)
        for k, v in getattr(req, "unredirected_hdrs", {}).items():
            r.add_unredirected_header(k, v)
        return r

    last = None
    for proxies, name in plans:
        op = urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
        try:
            with op.open(clone(), timeout=timeout) as r:
                return r.status, r.read(), None
        except urllib.error.HTTPError as e:
            # 能拿到 HTTP 响应说明链路是通的, 不再换路径
            return e.code, e.read(), None
        except Exception as e:
            last = e
            print(f"[网络] {name}失败: {type(e).__name__}: {e}")
    return None, b"", last


# ---------------- 并发 ECH 探测 ----------------
async def http_probe_ms(ip, port):
    """ECH TLS1.3 握手 + GET 校验状态码, 返回耗时(毫秒); 不合格抛异常"""
    loop = asyncio.get_running_loop()
    r = await loop.run_in_executor(PROBE_EXECUTOR, lambda: ech_probe.ech_http_get(
        ip, SNI, HTTP_CHECK_PATH, port, PING_TIMEOUT_MS / 1000,
        ECH_LIST, SNI, HTTP_EXPECT_STATUS))
    if not r["ok"]:
        raise ConnectionError(r["err"] or "fail")
    return r["elapsed"]


async def tls_rtt(ip, port, sem):
    async with sem:
        vals = []
        for _ in range(PING_ATTEMPTS):
            try:
                vals.append(await asyncio.wait_for(
                    http_probe_ms(ip, port), PING_TIMEOUT_MS / 1000))
            except Exception:
                pass
        # 测试阶段直接淘汰不稳定节点: 必须每次都成功
        if len(vals) < PING_ATTEMPTS:
            return None
        return sum(vals) / len(vals)


# ---------------- 隧道测速 ----------------
def speed_one(r):
    """对单个节点走 trojan 隧道下载测速, 写入 r["mb_s"] (失败为 None)"""
    res = ech_probe.ech_speed_probe(
        r["ip"], SNI, TROJAN_PASSWORD, WS_PATH, r["port"], SPEED_TIMEOUT_S, ECH_LIST,
        SPEED_TARGET_HOST, SPEED_TARGET_PORT, SPEED_DURATION_S,
        SPEED_MAX_MB * 1024 * 1024, SPEED_TARGET_PATH)
    r["mb_s"] = res["mb_s"] if res["ok"] else None
    r["speed_err"] = "" if res["ok"] else (res["err"] or "fail")


# ---------------- 主流程 ----------------
def main():
    try:
        stage = "启动"
        t0 = time.perf_counter()

        print("=" * 68)
        print("节点筛选 + 测速")
        print(f"  列表来源  : {SOURCE_URL}")
        print(f"  握手 SNI  : {SNI}")
        print(f"  国家/地区 : {', '.join(COUNTRIES)}")
        print(f"  端口      : {PORT}")
        print(f"  延迟上限  : <= {LATENCY_MAX_MS} ms (ECH 握手 + GET {HTTP_CHECK_PATH} 返回 "
              f"{HTTP_EXPECT_STATUS} 测 {PING_ATTEMPTS} 次全成功取平均, "
              f"单次超时 {PING_TIMEOUT_MS} ms, 并发 {PING_CONCURRENCY})")
        print(f"  测速      : 每国按延迟升序逐个走 trojan 隧道下载 "
              f"{SPEED_TARGET_HOST}{SPEED_TARGET_PATH} {SPEED_DURATION_S}s, "
              f"> {SPEED_MIN_MB_S} MB/s 收集, 满 {PER_COUNTRY_N} 个即停")
        print(f"  每国入选  : 至多 {PER_COUNTRY_N} 个, 全测完无达标则该国为空")
        print(f"  输出目录  : {BASE / OUT_DIR} ({OUT_TXT} / {OUT_CSV})")
        if GITHUB_REPO and GITHUB_TOKEN:
            print(f"  Release   : {GITHUB_REPO} @ {RELEASE_TAG}")
        else:
            print(f"  Release   : 未配置 (需 GITHUB_REPO / GITHUB_TOKEN)")
        print(f"  网络代理  : {PROXY_URL or '未配置 (直连)'}")
        print("=" * 68 + "\n")

        # ---- 1. 下载列表(先代理, 失败再直连, 各一次) ----
        stage = "获取 ECH 配置"
        global ECH_LIST, PROBE_EXECUTOR
        ECH_LIST = ech_probe.fetch_ech_config(ECH_QUERY_NAME)
        PROBE_EXECUTOR = ThreadPoolExecutor(max_workers=PING_CONCURRENCY)
        print(f"[ECH] 已获取 {ECH_QUERY_NAME} 的 ECHConfig ({len(ECH_LIST)} 字节)\n")

        stage = "下载列表"
        list_path = BASE / LIST_FILE
        req = urllib.request.Request(
            SOURCE_URL, headers={"User-Agent": UA, "Accept": "*/*"})
        st, data, err = fetch(req, timeout=NET_TIMEOUT)
        if st != 200 or not data:
            raise RuntimeError(f"列表下载失败: {err or f'HTTP {st}'}")
        list_path.write_bytes(data)
        print(f"[下载] 成功, {len(data)} 字节\n")

        # ---- 2. 解析去重 ----
        stage = "解析列表"
        seen, rows = set(), []
        with list_path.open(encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = PAT.match(line.strip())
                if not m:
                    continue
                ip, port, tag = m.group(1), int(m.group(2)), m.group(3).strip().upper()
                if port != PORT or tag not in COUNTRIES:
                    continue
                if (ip, port) in seen:
                    continue
                seen.add((ip, port))
                rows.append({"ip": ip, "port": port, "tag": tag})
        if not rows:
            raise RuntimeError("没有匹配到任何节点")
        print(f"[解析] 待测 {len(rows)} 个节点 (已按 ip:port 去重)\n")

        # ---- 3. 并发 ECH 探测 ----
        stage = "延迟测试"
        async def _ping():
            sem = asyncio.Semaphore(PING_CONCURRENCY)
            results = await asyncio.gather(
                *(tls_rtt(r["ip"], r["port"], sem) for r in rows))
            for r, rtt in zip(rows, results):
                r["ping_ms"] = rtt

        t_ping = time.perf_counter()
        asyncio.run(_ping())
        lat = sorted(r["ping_ms"] for r in rows if r["ping_ms"] is not None)
        reachable = len(lat)
        print(f"[延迟] 完成 {len(rows)} 个 | ECH 探测成功 {reachable} 个 "
              f"({reachable / len(rows) * 100:.1f}%) | 失败 {len(rows) - reachable} 个 "
              f"| 耗时 {time.perf_counter() - t_ping:.1f}s")
        if lat:
            print(f"[延迟] 分布 min {lat[0]:.1f} / 中位 {lat[len(lat) // 2]:.1f} / "
                  f"p90 {lat[int(len(lat) * 0.9) - 1]:.1f} ms")

        # ---- 4. 按国家分组: 延迟升序逐个测速, > SPEED_MIN_MB_S 收集, 满 N 个即跳过 ----
        stage = "筛选+测速"
        picked = []
        for tag in COUNTRIES:
            group = [r for r in rows if r["tag"] == tag
                     and r["ping_ms"] is not None and r["ping_ms"] <= LATENCY_MAX_MS]
            group.sort(key=lambda x: x["ping_ms"])
            top = []
            for r in group:
                speed_one(r)
                if r["mb_s"] is not None and r["mb_s"] > SPEED_MIN_MB_S:
                    top.append(r)
                    if len(top) >= PER_COUNTRY_N:
                        break
            for r in top:
                r["selected"] = True
            picked.extend(top)
            n_all = sum(1 for r in rows if r["tag"] == tag)
            n_tested = sum(1 for r in group if "mb_s" in r)
            print(f"         {tag}: 候选 {n_all} -> 握手通过 {len(group)} -> 测速 {n_tested} "
                  f"-> >{SPEED_MIN_MB_S} 入选 {len(top)}")
        print()

        # 不足 MIN_TOTAL 个: 不覆盖已有结果, 直接结束
        if len(picked) < MIN_TOTAL:
            print(f"入选 {len(picked)} 个 (< {MIN_TOTAL}), 不覆盖已有结果, 结束")
            return

        # ---- 5. 写文件 ----
        stage = "写文件"
        out_dir = BASE / OUT_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        txt_path = out_dir / OUT_TXT
        csv_path = out_dir / OUT_CSV

        with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ip", "port", "tag", "ping_ms", "mb_s", "selected"])
            for r in rows:
                w.writerow([r["ip"], r["port"], r["tag"],
                            f"{r['ping_ms']:.1f}" if r["ping_ms"] is not None else "",
                            f"{r['mb_s']:.2f}" if r.get("mb_s") is not None else "",
                            "Y" if r.get("selected") else "N"])

        with txt_path.open("w", encoding="utf-8") as f:
            for r in picked:
                f.write(f"{r['ip']}:{r['port']}#{r['tag']} {r['ip']} "
                        f"{r['ping_ms']:.1f} {r['mb_s']:.1f}\n")

        print(f"{'=' * 68}")
        for i, r in enumerate(picked, 1):
            print(f"  {i:>2}. {r['ip']}:{r['port']}#{r['tag']} "
                  f"{r['ping_ms']:>7.1f} ms  {r['mb_s']:>5.2f} MB/s [{r['tag']}]")
        print(f"{'=' * 68}")
        print(f"完成 | 总耗时 {fmt_dur(time.perf_counter() - t0)} | "
              f"共测 {len(rows)} 个 | 入选 {len(picked)} 个")
        print(f"txt: {txt_path}")
        print(f"csv(本地): {csv_path}")

        # ---- 6. 上传到 GitHub Release ----
        stage = "上传 Release"
        if not (GITHUB_REPO and GITHUB_TOKEN):
            print("\n[release] 未配置 GITHUB_REPO / GITHUB_TOKEN, 跳过上传")
        else:
            lines = [
                f"耗时 {fmt_dur(time.perf_counter() - t0)} | 共测 {len(rows)} 个 | "
                f"入选 {len(picked)} 个 (ECH+GET {HTTP_CHECK_PATH} 返回 {HTTP_EXPECT_STATUS} "
                f"x{PING_ATTEMPTS} 全过 <= {LATENCY_MAX_MS}ms, "
                f"SNI {SNI}, 测速 {SPEED_TARGET_HOST}{SPEED_TARGET_PATH})",
                "",
            ]
            for tag in COUNTRIES:
                qs = [r for r in picked if r["tag"] == tag]
                lines.append(f"- {tag}: {len(qs)} 个")
            if picked:
                lines.append("")
                for r in picked:
                    lines.append(f"`{r['ip']}:{r['port']}` {r['ping_ms']:.1f} ms "
                                 f"{r['mb_s']:.2f} MB/s [{r['tag']}]")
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
                data_ = raw if raw is not None else (
                    json.dumps(payload).encode() if payload is not None else None)
                rq = urllib.request.Request(url, data=data_, method=method)
                for k, v in hdr.items():
                    rq.add_header(k, v)
                if ctype:
                    rq.add_header("Content-Type", ctype)
                st_, body, err = fetch(rq, timeout=API_TIMEOUT)
                if st_ is None:
                    raise RuntimeError(f"请求 {path} 失败: {err}")
                return st_, body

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

            # 删掉同名旧附件
            st, rb = gh(f"/releases/{rel_id}/assets")
            if st == 200:
                for a in json.loads(rb):
                    if a["name"] == OUT_TXT:
                        gh(f"/releases/assets/{a['id']}", "DELETE")
                        print(f"[release] 删除旧附件 {a['name']}")

            # 上传新附件(仅 txt, csv 只留本地)
            for fp in (txt_path,):
                st, rb = gh(
                    f"https://uploads.github.com/repos/{GITHUB_REPO}"
                    f"/releases/{rel_id}/assets?name={fp.name}",
                    "POST", raw=fp.read_bytes(), ctype="application/octet-stream")
                if st not in (200, 201):
                    raise RuntimeError(f"上传 {fp.name} 失败 HTTP {st}: {rb[:200]}")
                print(f"[release] 已上传 {fp.name} ({fp.stat().st_size} 字节)")

            print(f"[release] 下载地址: "
                  f"https://github.com/{GITHUB_REPO}/releases/download/{RELEASE_TAG}/{OUT_TXT}")

        print(f"\n全部完成, 用时 {fmt_dur(time.perf_counter() - t0)}")

    except Exception as e:
        stage = locals().get("stage", "启动")
        print(f"\n[异常] 节点测速失败 [{stage}]")
        print(f"{type(e).__name__}: {e}")
        print(traceback.format_exc()[-800:])
        sys.exit(1)


if __name__ == "__main__":
    main()
