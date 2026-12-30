# -*- coding: utf-8 -*-
"""
cron: 15 */8 * * *
new Env('CF 反代优选')

节点延迟批量筛选

流程: 下载列表 -> 解析去重 -> 全部节点分 3 轮平铺探测(ECH TLS1.3 握手 + HTTP GET 校验 200):
      每轮失败/超时立即淘汰, 不进入后续轮次; 3 轮全过取平均延迟
      -> 按国家分组按延迟升序 -> 逐个直连节点反代 HTTPS 下载测速, >7MB/s 收集, 每国满 5 个停
      -> 入选 >= 5 才写 txt/csv 并上传 GitHub Release, 否则不覆盖已有结果

不发送任何通知。

环境变量(仅这四个, 均必填):
    SNI           TLS 握手用的 SNI 域名
    PROXY         代理, 例 127.0.0.1:7890
    GITHUB_REPO   owner/repo, 例 4evergr8/CFAutoTest
    GITHUB_TOKEN  有 repo 权限的 PAT
"""
import asyncio
import csv
import json
import os
import re
import socket
import ssl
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

PING_ATTEMPTS = 3             # 每个节点测几次, 须全部成功, 取平均
PING_TIMEOUT_MS = 2000        # 单次探测超时(含完整 ECH TLS1.3 握手 + HTTP 首包), 也直接作延迟上限
PING_CONCURRENCY = 50         # 并发数(ECH 握手吃 CPU, 太高会虚高)
HTTP_CHECK_PATH = "/"         # ECH 握手后再发一次 GET, 校验 HTTP 层是否真能访问
HTTP_EXPECT_STATUS = 200      # 期望状态码, 不符即淘汰
PER_COUNTRY_N = 5             # 每个国家最终取速率前 N 个
MIN_TOTAL = 5                 # 入选少于该值时不覆盖已有结果(也不上传)
ECH_QUERY_NAME = "cloudflare-ech.com"  # ECH 域名, 写死; 运行时 DoT 查它的 HTTPS 记录取 ECHConfig

SPEED_MIN_MB_S = 7.0          # 速率下限, 大于该值才收集
SPEED_URL_HOST = "4evergr8.ccwu.cc"   # 测速源, 经节点反代按该域名 SNI 直连 HTTPS 下载
SPEED_URL_PORT = 443
SPEED_URL_PATH = "/00000.zip"
SPEED_DURATION_S = 5          # 单次测速时间窗(秒)
SPEED_MAX_MB = 20             # 单次最多下载 MB
SPEED_TIMEOUT_S = 10          # 建链 / 首包超时

OUT_DIR = "."                 # 输出目录(相对脚本所在目录), "." 表示与脚本同目录
OUT_TXT = "proxy_ip.txt"              # 上传: 反代节点榜
OUT_CSV = "proxy_ip.csv"              # 本地, 不上传
LIST_FILE = "all.txt"

SNI = os.environ["SNI"]                 # 握手用的 SNI(节点域名)
PROXY = os.environ["PROXY"]             # 代理, 例 127.0.0.1:7890
PROXY_URL = f"http://{PROXY}"
GITHUB_REPO = os.environ["GITHUB_REPO"]       # owner/repo, 例 4evergr8/CFAutoTest
GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]     # 有 repo 权限的 PAT
RELEASE_TAG = "latest"                        # 固定 tag, 每次覆盖里面的附件
RELEASE_NAME = "CFAutoTest Results"
NET_TIMEOUT = 5.0             # 下载列表的单次超时(秒)
API_TIMEOUT = 3.0             # 调用 GitHub API 的超时(秒)
API_RETRY = 1.0               # GitHub API 失败重试间隔(秒)

# ============================================================

BASE = Path(__file__).resolve().parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

PAT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)#(.*)$")
SSL_CTX = ssl.create_default_context()

ECH_LIST = None               # 启动时通过 DoT 查询 ECH_QUERY_NAME 的 HTTPS 记录得到
PROBE_EXECUTOR = None         # ECH 探测用线程池, 大小 = PING_CONCURRENCY


def fmt_dur(sec):
    if sec < 60:
        return f"{sec:.0f}s"
    if sec < 3600:
        return f"{sec / 60:.1f}min"
    return f"{sec / 3600:.1f}h"


def fetch(req, timeout=NET_TIMEOUT, use_proxy=True):
    """请求。返回 (status, body, err)"""
    op = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": PROXY_URL, "https": PROXY_URL} if use_proxy else {}))
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read(), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(), None
    except Exception as e:
        return None, b"", e


# ---------------- 并发 ECH 探测 ----------------
async def probe_once(ip, port, sem):
    """单次 ECH TLS1.3 握手 + GET 校验状态码; 超时/失败返回 None, 成功返回耗时(ms)"""
    async with sem:
        try:
            loop = asyncio.get_running_loop()
            r = await asyncio.wait_for(
                loop.run_in_executor(PROBE_EXECUTOR, lambda: ech_probe.ech_http_get(
                    ip, SNI, HTTP_CHECK_PATH, port, PING_TIMEOUT_MS / 1000,
                    ECH_LIST, SNI, HTTP_EXPECT_STATUS)),
                PING_TIMEOUT_MS / 1000)
            return r["elapsed"] if r["ok"] else None
        except Exception:
            return None


# ---------------- 直连反代下载测速 ----------------
def speed_one(r):
    """连节点(反代 IP)按 SPEED_URL_HOST 做 TLS 握手直连下载, 写 r['mb_s']; 失败置 None"""
    s = None
    try:
        s = SSL_CTX.wrap_socket(
            socket.create_connection((r["ip"], r["port"]), SPEED_TIMEOUT_S),
            server_hostname=SPEED_URL_HOST)
        s.settimeout(SPEED_TIMEOUT_S)
        s.sendall((f"GET {SPEED_URL_PATH} HTTP/1.1\r\nHost: {SPEED_URL_HOST}\r\n"
                   f"Range: bytes=0-{SPEED_MAX_MB * 1048576 - 1}\r\n"
                   f"User-Agent: {UA}\r\nConnection: close\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                raise ConnectionError("closed before header")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
        if " 200 " not in line + " " and " 206 " not in line + " ":
            raise ConnectionError(line)
        got, start = len(rest), time.perf_counter()
        limit = SPEED_MAX_MB * 1048576
        while got < limit and time.perf_counter() - start < SPEED_DURATION_S:
            chunk = s.recv(65536)
            if not chunk:
                break
            got += len(chunk)
        r["mb_s"] = round(got / 1048576 / (time.perf_counter() - start), 2)
    except Exception:
        r["mb_s"] = None
    finally:
        if s:
            s.close()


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
        print(f"  延迟条件  : {PING_ATTEMPTS} 轮平铺 ECH 握手 + GET {HTTP_CHECK_PATH} 返回 {HTTP_EXPECT_STATUS}, "
              f"每轮失败/超时立即淘汰, 3 轮全过取平均 <= {PING_TIMEOUT_MS} ms, "
              f"单次超时 {PING_TIMEOUT_MS} ms, 并发 {PING_CONCURRENCY}")
        print(f"  测速      : 每国按延迟升序逐个直连节点反代下载 "
              f"https://{SPEED_URL_HOST}{SPEED_URL_PATH} {SPEED_DURATION_S}s, "
              f"> {SPEED_MIN_MB_S} MB/s 收集, 满 {PER_COUNTRY_N} 个即停")
        print(f"  每国入选  : 至多 {PER_COUNTRY_N} 个, 全测完无达标则该国为空")
        print(f"  输出目录  : {BASE / OUT_DIR} ({OUT_TXT} / {OUT_CSV})")
        print(f"  Release   : {GITHUB_REPO} @ {RELEASE_TAG}")
        print(f"  网络代理  : {PROXY_URL}")
        print("=" * 68 + "\n")

        # ---- 1. 下载列表 ----
        stage = "获取 ECH 配置"
        global ECH_LIST, PROBE_EXECUTOR
        ECH_LIST = ech_probe.fetch_ech_config(ECH_QUERY_NAME)
        PROBE_EXECUTOR = ThreadPoolExecutor(max_workers=PING_CONCURRENCY * 2)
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

        # ---- 3. 3 轮平铺 ECH 探测: 每轮失败即淘汰, 不进后续轮次 ----
        stage = "延迟测试"
        t_ping = time.perf_counter()

        async def _ping():
            for r in rows:
                r["ping_ms"] = None
                r["_vals"] = []
            alive = list(rows)
            for rnd in range(1, PING_ATTEMPTS + 1):
                sem = asyncio.Semaphore(PING_CONCURRENCY)
                vals = await asyncio.gather(
                    *(probe_once(r["ip"], r["port"], sem) for r in alive))
                passed = []
                for r, ms in zip(alive, vals):
                    if ms is None:
                        continue
                    r["_vals"].append(ms)
                    passed.append(r)
                print(f"[延迟] 第 {rnd}/{PING_ATTEMPTS} 轮: 参与 {len(alive)} -> 通过 {len(passed)} "
                      f"-> 淘汰 {len(alive) - len(passed)}", flush=True)
                alive = passed
                if not alive:
                    break
            for r in alive:
                r["ping_ms"] = sum(r["_vals"]) / len(r["_vals"])

        asyncio.run(_ping())
        lat = sorted(r["ping_ms"] for r in rows if r["ping_ms"] is not None)
        reachable = len(lat)
        print(f"[延迟] 完成 {len(rows)} 个 | 3 轮全过 {reachable} 个 "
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
                     and r["ping_ms"] is not None and r["ping_ms"] <= PING_TIMEOUT_MS]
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
        lines = [
            f"耗时 {fmt_dur(time.perf_counter() - t0)} | 共测 {len(rows)} 个 | "
            f"入选 {len(picked)} 个 (ECH+GET {HTTP_CHECK_PATH} 返回 {HTTP_EXPECT_STATUS} "
            f"x{PING_ATTEMPTS} 全过 <= {PING_TIMEOUT_MS}ms, "
            f"SNI {SNI}, 测速 https://{SPEED_URL_HOST}{SPEED_URL_PATH})",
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
            while True:
                st_, body, err = fetch(rq, timeout=API_TIMEOUT, use_proxy=False)
                if st_ is not None:
                    return st_, body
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
