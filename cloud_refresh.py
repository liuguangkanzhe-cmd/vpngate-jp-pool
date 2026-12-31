#!/usr/bin/env python3
"""Cloud refresh pipeline for zero-secret JP residential VPN Gate pool.

Runs on GitHub Actions (Linux) or locally (Windows/Linux):
1. Exports whitelist.txt to Mihomo domain rule-provider YAML (whitelist-rules.yaml).
2. Runs scripts/build_clash.py to fetch JP VPN Gate TCP candidates (with mirror fallback).
3. Spawns an isolated Mihomo instance (DIRECT, no airport required) to live-probe
   every candidate via https://my.ippure.com/v1/info (ip-api HTTP-error fallback).
4. Grades and renames nodes (极净 <=15% / 低险 <=30% / 备选), writes:
   - jp-nodes.yaml (with dialer-proxy: 前置)
   - whitelist-rules.yaml
   - report.json
5. Validates the generated outputs with `<mihomo> -t`.

Pure Python 3 standard library. Contains zero secrets.
"""
import argparse
import concurrent.futures
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent
BUILD_SCRIPT = BASE_DIR / "scripts" / "build_clash.py"
WHITELIST_FILE = BASE_DIR / "whitelist.txt"

PROBE_MIXED_PORT = 17892
PROBE_API_PORT = 19092
PROBE_LISTENER_BASE = 18200
GROUP_FRONT = "前置"

IPPURE_URL = "https://my.ippure.com/v1/info"
IPAPI_FALLBACK_URL = (
    "http://ip-api.com/json/?fields=status,countryCode,isp,org,city,proxy,hosting,query"
)
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def log(msg: str) -> None:
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{ts}] {msg}", flush=True)


def _strip_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        inner = val[1:-1]
        if val[0] == "'":
            return inner.replace("''", "'")
        return inner.replace('\\"', '"')
    return val


def yaml_quote(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def _read_text_safe(path: Path) -> str:
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gb18030", errors="replace")


def _normalize_domain(raw: str) -> str:
    s = raw.strip()
    if "://" in s:
        host = (urlsplit(s).hostname or "").strip()
    else:
        host = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
        if ":" in host and not host.startswith("["):
            host = host.split(":", 1)[0].strip()
    host = host.lstrip("*.").rstrip(".").lower()
    if not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+",
        host,
    ):
        return ""
    return host


def load_whitelist_payload() -> list[str]:
    """Parse whitelist.txt into Mihomo behavior=domain payload items."""
    default_domains = ["ippure.com", "ip-api.com", "ping0.cc", "ip.sb", "ipify.org"]
    if WHITELIST_FILE.is_file():
        raw_lines = WHITELIST_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    else:
        raw_lines = default_domains

    payload: list[str] = []
    seen: set[str] = set()
    for raw in raw_lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        upper = line.upper()
        if upper.startswith("DOMAIN-KEYWORD,"):
            log(f"WARN: skipping DOMAIN-KEYWORD entry not supported in domain rule-set: {line}")
            continue
        if upper.startswith("DOMAIN,"):
            val = _normalize_domain(line.split(",", 1)[1])
            item = val
        elif upper.startswith("DOMAIN-SUFFIX,"):
            val = _normalize_domain(line.split(",", 1)[1])
            item = f"+.{val}" if val else ""
        else:
            val = _normalize_domain(line)
            item = f"+.{val}" if val else ""
        if not item:
            log(f"WARN: skipping invalid whitelist entry: {raw.strip()}")
            continue
        if item not in seen:
            seen.add(item)
            payload.append(item)
    return payload


def render_whitelist_yaml(payload: list[str]) -> str:
    lines = ["payload:"]
    for item in payload:
        lines.append(f"  - '{item}'")
    return "\n".join(lines) + "\n"


def parse_proxy_blocks(pool_yaml: str) -> list[tuple[str, str]]:
    """Extract block-style entries under top-level `proxies:` and strip any dialer-proxy."""
    lines = pool_yaml.splitlines()
    in_proxies = False
    section_lines: list[str] = []
    for line in lines:
        if re.match(r"^proxies:\s*$", line):
            in_proxies = True
            continue
        if in_proxies:
            if line and not line[0].isspace() and re.match(r"^[A-Za-z0-9_-]+:", line):
                break
            section_lines.append(line)

    entries_raw: list[list[str]] = []
    cur: list[str] | None = None
    for line in section_lines:
        if re.match(r"^ *- name:\s*", line):
            if cur is not None:
                entries_raw.append(cur)
            cur = [line]
        elif cur is not None:
            cur.append(line)
    if cur is not None:
        entries_raw.append(cur)

    parsed: list[tuple[str, str]] = []
    for raw_entry in entries_raw:
        while raw_entry and raw_entry[-1] == "":
            raw_entry.pop()
        if not raw_entry:
            continue
        lead_match = re.match(r"^( *)- ", raw_entry[0])
        lead_len = len(lead_match.group(1)) if lead_match else 0
        norm_lines: list[str] = []
        for line in raw_entry:
            if line == "":
                norm_lines.append("")
            elif lead_len > 0 and line.startswith(" " * lead_len):
                norm_lines.append(line[lead_len:])
            else:
                norm_lines.append(line)
        m_name = re.match(r"^- name:\s*(.+?)\s*$", norm_lines[0])
        if not m_name:
            continue
        name = _strip_quotes(m_name.group(1))
        norm_lines = [l for l in norm_lines if not re.match(r"^  dialer-proxy:\s*", l)]
        parsed.append((name, "\n".join(norm_lines)))
    return parsed


def rename_and_add_front(block: str, new_name: str) -> str:
    lines = block.splitlines()
    if not lines:
        return block
    lines[0] = f"- name: {yaml_quote(new_name)}"
    lines = [l for l in lines if not re.match(r"^  dialer-proxy:\s*", l)]
    lines.append(f"  dialer-proxy: {GROUP_FRONT}")
    return "\n".join(lines)


def _short_isp(org: str) -> str:
    low = (org or "").lower()
    mapping = [
        ("optage", "OPTAGE"),
        ("kddi", "KDDI"),
        ("softbank", "SoftBank"),
        ("asahi net", "AsahiNet"),
        ("asahi-net", "AsahiNet"),
        ("ntt", "NTT"),
        ("ocn", "OCN"),
        ("jcom", "JCOM"),
        ("j:com", "JCOM"),
        ("shonan", "SHONAN"),
        ("arteria", "ARTERIA"),
        ("rakuten", "Rakuten"),
        ("so-net", "So-net"),
        ("sony network", "So-net"),
        ("nifty", "Nifty"),
        ("biglobe", "BIGLOBE"),
        ("tokai", "TOKAI"),
        ("chubu", "Chubu"),
        ("commufa", "Commufa"),
        ("asahikawa", "Asahikawa"),
        ("iij", "IIJ"),
        ("vectant", "Vectant"),
        ("dti", "DTI"),
    ]
    for needle, label in mapping:
        if needle in low:
            return label
    cleaned = re.sub(r"[^A-Za-z0-9-]+", "", (org or "").replace(" ", ""))
    return cleaned[:14] if cleaned else "JP-ISP"


def _short_host(orig_name: str) -> str:
    m = re.search(r"(vpn\d+)", orig_name, re.IGNORECASE)
    if m:
        return m.group(1).lower()
    cleaned = re.sub(r"^JP-\d+-", "", orig_name)
    cleaned = re.sub(r"-[0-9a-f]{4}$", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "", cleaned)
    return cleaned[:14] if cleaned else "node"


def _fetch_candidates(pool_file: Path, top_n: int) -> dict:
    cmd = [
        sys.executable,
        "-X", "utf8",
        str(BUILD_SCRIPT),
        "--country", "JP",
        "--quality", "balanced",
        "--tcp-only",
        "--top-n", str(top_n),
        "--no-ur",
        "--out", str(pool_file),
    ]
    base_env = os.environ.copy()
    base_env["PYTHONUTF8"] = "1"
    base_env["PYTHONIOENCODING"] = "utf-8"

    stages = [
        ("official", {**base_env, "VPNGATE_USE_MIRROR": "0"}),
        ("official-retry", {**base_env, "VPNGATE_USE_MIRROR": "0"}),
        ("mirror-fallback", {**base_env, "VPNGATE_USE_MIRROR": "1"}),
    ]
    for idx, (label, stage_env) in enumerate(stages, start=1):
        if idx == 2:
            time.sleep(2)
        elif idx > 2:
            time.sleep(1)
        log(f"Running build_clash.py (stage '{label}' {idx}/{len(stages)})...")
        proc = subprocess.run(
            cmd,
            cwd=str(BASE_DIR),
            env=stage_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        if proc.returncode == 0:
            summary = json.loads(proc.stdout.strip().splitlines()[-1])
            return summary
        err_tail = (proc.stderr or proc.stdout or "").strip()[-800:]
        log(f"WARN: stage '{label}' failed (rc={proc.returncode}): {err_tail}")
    raise RuntimeError("build_clash.py failed across all 3 fetch stages")


def _build_probe_yaml(proxies: list[tuple[str, str]]) -> str:
    head = (
        f"mixed-port: {PROBE_MIXED_PORT}\n"
        f"external-controller: 127.0.0.1:{PROBE_API_PORT}\n"
        "allow-lan: false\n"
        "mode: rule\n"
        "log-level: warning\n"
        "ipv6: false\n"
        "unified-delay: true\n"
        "tcp-concurrent: true\n"
        "dns:\n"
        "  enable: true\n"
        "  ipv6: false\n"
        "  nameserver:\n"
        "    - 1.1.1.1\n"
        "    - 8.8.8.8\n"
    )
    listeners = ["listeners:"]
    for idx, (orig_name, _blk) in enumerate(proxies):
        port = PROBE_LISTENER_BASE + idx
        listeners.append(
            f"- name: probe-{idx}\n"
            f"  type: mixed\n"
            f"  listen: 127.0.0.1\n"
            f"  port: {port}\n"
            f"  proxy: {yaml_quote(orig_name)}"
        )
    proxies_yaml = "\n".join(blk for _, blk in proxies)
    return (
        head
        + "\n".join(listeners)
        + "\nproxies:\n"
        + proxies_yaml
        + "\nrules:\n- MATCH,DIRECT\n"
    )


def _probe_single_listener(idx: int, orig_name: str, block: str) -> dict | None:
    port = PROBE_LISTENER_BASE + idx
    proxy_url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    ippure_http_err = False
    for attempt in range(2):
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(
                IPPURE_URL,
                headers={"User-Agent": BROWSER_UA, "Accept": "application/json"},
            )
            with opener.open(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            rtt_ms = int((time.monotonic() - t0) * 1000)
            cc = str(data.get("countryCode") or "").upper()
            fraud = data.get("fraudScore")
            if cc != "JP" or not isinstance(fraud, (int, float)) or isinstance(fraud, bool):
                return None
            return {
                "orig_name": orig_name,
                "block": block,
                "ip": str(data.get("ip") or ""),
                "fraudScore": int(round(fraud)),
                "isResidential": bool(data.get("isResidential", False)),
                "isBroadcast": bool(data.get("isBroadcast", False)),
                "org": str(data.get("asOrganization") or ""),
                "city": str(data.get("city") or ""),
                "rtt_ms": rtt_ms,
            }
        except urllib.error.HTTPError:
            ippure_http_err = True
            if attempt == 0:
                time.sleep(0.5)
        except Exception:
            if attempt == 0:
                time.sleep(0.5)

    if ippure_http_err:
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(
                IPAPI_FALLBACK_URL,
                headers={"User-Agent": BROWSER_UA, "Accept": "application/json"},
            )
            with opener.open(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            rtt_ms = int((time.monotonic() - t0) * 1000)
            if str(data.get("countryCode") or "").upper() != "JP":
                return None
            hosting = bool(data.get("hosting", False))
            proxy_flag = bool(data.get("proxy", False))
            est_score = 45 if hosting else (25 if proxy_flag else 18)
            return {
                "orig_name": orig_name,
                "block": block,
                "ip": str(data.get("query") or ""),
                "fraudScore": est_score,
                "isResidential": not hosting,
                "isBroadcast": False,
                "org": str(data.get("isp") or data.get("org") or ""),
                "city": str(data.get("city") or ""),
                "rtt_ms": rtt_ms,
            }
        except Exception:
            return None
    return None


def _probe_nodes(
    mihomo_exe: Path,
    work_dir: Path,
    proxies: list[tuple[str, str]],
    max_workers: int,
) -> list[dict]:
    probe_cfg = work_dir / "probe.yaml"
    probe_log = work_dir / "probe.log"
    probe_err = work_dir / "probe.err.log"
    probe_cfg.write_text(_build_probe_yaml(proxies), encoding="utf-8", newline="\n")

    val = subprocess.run(
        [str(mihomo_exe), "-t", "-d", str(work_dir), "-f", str(probe_cfg)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    if val.returncode != 0:
        detail = (val.stderr or val.stdout or "").strip()[-800:]
        raise RuntimeError(f"probe.yaml validation failed: {detail}")

    proc = None
    try:
        with probe_log.open("w", encoding="utf-8") as fout, probe_err.open("w", encoding="utf-8") as ferr:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.Popen(
                [str(mihomo_exe), "-d", str(work_dir), "-f", str(probe_cfg)],
                stdout=fout,
                stderr=ferr,
                creationflags=creationflags,
            )

        local_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        ready = False
        for _ in range(15):
            time.sleep(1)
            if proc.poll() is not None:
                err_txt = probe_err.read_text(encoding="utf-8", errors="replace")[-600:]
                log_txt = probe_log.read_text(encoding="utf-8", errors="replace")[-600:]
                raise RuntimeError(f"probe Mihomo exited early: {err_txt or log_txt}")
            try:
                with local_opener.open(f"http://127.0.0.1:{PROBE_API_PORT}/version", timeout=3) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                pass
        if not ready:
            raise RuntimeError("probe Mihomo API did not become ready within 15s")

        log(f"Probing {len(proxies)} JP candidates via {IPPURE_URL} (max_workers={max_workers})...")
        results: list[dict] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [
                ex.submit(_probe_single_listener, idx, name, blk)
                for idx, (name, blk) in enumerate(proxies)
            ]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                if res is not None:
                    results.append(res)
        return results
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def _extract_server_port(block: str) -> tuple[str, str]:
    srv = ""
    port = ""
    for line in block.splitlines():
        m_s = re.match(r"^\s*server:\s*(.+?)\s*$", line)
        if m_s and not srv:
            srv = _strip_quotes(m_s.group(1)).lower()
        m_p = re.match(r"^\s*port:\s*(\d+)\s*$", line)
        if m_p and not port:
            port = m_p.group(1)
        if srv and port:
            break
    return srv, port


def _grade_and_rename(results: list[dict]) -> tuple[list[dict], int, int]:
    res_only = [r for r in results if r["isResidential"]]
    pool = res_only if res_only else list(results)

    # Prune sluggish crawlers (>3.8s RTT) when enough faster nodes are available
    fast_pool = [r for r in pool if r["rtt_ms"] <= 3800]
    if len(fast_pool) >= 6:
        pool = fast_pool

    def _sort_key(r: dict) -> tuple:
        is_native = not r["isBroadcast"]
        fs = r["fraudScore"]
        if is_native and r["isResidential"] and fs <= 15:
            tier = 0
        elif fs <= 30:
            tier = 1
        else:
            tier = 2
        return (tier, r["isBroadcast"], r["rtt_ms"] // 450, fs, r["rtt_ms"])

    pool.sort(key=_sort_key)

    under_50 = [r for r in pool if r["fraudScore"] <= 50]
    selected = under_50 if len(under_50) >= 5 else pool
    selected = selected[:15]

    used_names: set[str] = set()
    graded: list[dict] = []
    ultra_clean = 0
    low_risk = 0

    for idx, r in enumerate(selected, start=1):
        fs = r["fraudScore"]
        is_native = not r["isBroadcast"]
        if is_native and r["isResidential"] and fs <= 15:
            tier_tag = "极净"
        elif fs <= 30:
            tier_tag = "低险"
        else:
            tier_tag = "备选"
        isp = _short_isp(r["org"])
        host_short = _short_host(r["orig_name"])
        base_name = f"🇯🇵 {fs:02d}%-{tier_tag} | {isp} | {host_short}"
        new_name = base_name
        if new_name in used_names:
            new_name = f"{base_name}-{idx}"
        used_names.add(new_name)

        entry = dict(r)
        entry["name"] = new_name
        entry["renamed_block"] = rename_and_add_front(r["block"], new_name)
        entry["tier_tag"] = tier_tag
        graded.append(entry)

        if is_native and r["isResidential"] and fs <= 15:
            ultra_clean += 1
        if r["isResidential"] and fs <= 30:
            low_risk += 1

    return graded, ultra_clean, low_risk


def _validate_outputs(mihomo_exe: Path, out_dir: Path, work_dir: Path) -> None:
    jp_path = out_dir / "jp-nodes.yaml"
    wl_path = out_dir / "whitelist-rules.yaml"
    val_cfg = work_dir / "validate-outputs.yaml"
    shutil.copy2(jp_path, work_dir / "jp-nodes.yaml")
    shutil.copy2(wl_path, work_dir / "whitelist-rules.yaml")
    cfg_text = (
        "mixed-port: 17899\n"
        "mode: rule\n"
        "dns:\n"
        "  enable: true\n"
        "  enhanced-mode: fake-ip\n"
        "  default-nameserver: [223.5.5.5]\n"
        "  nameserver-policy:\n"
        '    "rule-set:jp_whitelist":\n'
        "      - https://8.8.8.8/dns-query#JP_EXIT\n"
        "  nameserver:\n"
        "    - 1.1.1.1\n"
        "proxies:\n"
        "  - name: dummy-front\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: 1080\n"
        "proxy-providers:\n"
        "  jp_residential:\n"
        "    type: file\n"
        "    path: ./jp-nodes.yaml\n"
        "    override:\n"
        f"      dialer-proxy: {GROUP_FRONT}\n"
        "rule-providers:\n"
        "  jp_whitelist:\n"
        "    type: file\n"
        "    behavior: domain\n"
        "    format: yaml\n"
        "    path: ./whitelist-rules.yaml\n"
        "proxy-groups:\n"
        f"  - name: {GROUP_FRONT}\n"
        "    type: select\n"
        "    proxies: [dummy-front]\n"
        "  - name: JP_EXIT\n"
        "    type: select\n"
        "    use: [jp_residential]\n"
        "rules:\n"
        "  - RULE-SET,jp_whitelist,JP_EXIT\n"
        "  - MATCH,DIRECT\n"
    )
    val_cfg.write_text(cfg_text, encoding="utf-8", newline="\n")
    res = subprocess.run(
        [str(mihomo_exe), "-t", "-d", str(work_dir), "-f", str(val_cfg)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()[-800:]
        raise RuntimeError(f"Output validation with Mihomo failed: {detail}")
    log("Mihomo -t validation PASSED for jp-nodes.yaml and whitelist-rules.yaml")


def _try_fallback_prev_pool(
    mihomo_exe: Path,
    out_dir: Path,
    work_dir: Path,
    prev_dir: Path | None,
    wl_payload: list[str],
    reason: str,
) -> bool:
    if prev_dir is None or not prev_dir.is_dir():
        return False
    prev_jp = prev_dir / "jp-nodes.yaml"
    if not prev_jp.is_file():
        return False
    txt = _read_text_safe(prev_jp)
    if "proxies:" not in txt:
        return False
    prev_blocks = parse_proxy_blocks(txt)
    if not prev_blocks:
        return False

    log(f"WARN: {reason}; falling back to previous pool ({len(prev_blocks)} nodes) and updating whitelist only")
    (out_dir / "jp-nodes.yaml").write_text(txt if txt.endswith("\n") else txt + "\n", encoding="utf-8", newline="\n")
    (out_dir / "whitelist-rules.yaml").write_text(render_whitelist_yaml(wl_payload), encoding="utf-8", newline="\n")

    prev_report: dict = {}
    prev_report_path = prev_dir / "report.json"
    if prev_report_path.is_file():
        try:
            prev_report = json.loads(prev_report_path.read_text(encoding="utf-8"))
        except Exception:
            prev_report = {}

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    now_cst = now_utc + datetime.timedelta(hours=8)
    counts = dict(prev_report.get("counts", {}))
    counts["whitelist_rules"] = len(wl_payload)
    counts.setdefault("kept", len(prev_blocks))
    report = {
        "updated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated_at_cst": now_cst.strftime("%Y-%m-%dT%H:%M:%S+08:00"),
        "fallback_reused_prev_pool": True,
        "fallback_reason": reason,
        "counts": counts,
        "nodes": prev_report.get("nodes", []),
    }
    (out_dir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    _validate_outputs(mihomo_exe, out_dir, work_dir)
    log("SUCCESS (fallback): preserved previous jp-nodes.yaml and validated fresh whitelist-rules.yaml")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="Cloud refresh for JP residential VPN Gate pool")
    ap.add_argument("--mihomo", required=True, help="Path to Mihomo binary")
    ap.add_argument("--out-dir", default="./out", help="Output directory")
    ap.add_argument("--prev-pool-dir", default="", help="Optional dir with previous jp-nodes.yaml/report.json")
    ap.add_argument("--top-n", type=int, default=32, help="Candidate count")
    ap.add_argument("--max-workers", type=int, default=8, help="Concurrent probe workers")
    args = ap.parse_args()

    mihomo_exe = Path(args.mihomo)
    if not mihomo_exe.is_file():
        log(f"ERROR: Mihomo binary not found: {mihomo_exe}")
        return 1

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    prev_dir = Path(args.prev_pool_dir) if args.prev_pool_dir else None

    wl_payload = load_whitelist_payload()
    log(f"Loaded whitelist.txt: {len(wl_payload)} domain rule entries")

    with tempfile.TemporaryDirectory(prefix="vpngate-jp-cloud-") as tmp:
        work_dir = Path(tmp)
        pool_file = work_dir / "pool-jp.yaml"
        proxies: list[tuple[str, str]] = []
        try:
            summary = _fetch_candidates(pool_file, args.top_n)
            pool_info = summary.get("pool", {})
            log(
                f"build_clash.py OK: candidates={pool_info.get('total')}, "
                f"main={pool_info.get('main')}, spare={pool_info.get('spare_topped_up')}"
            )
            proxies = parse_proxy_blocks(_read_text_safe(pool_file))
        except Exception as exc:
            if _try_fallback_prev_pool(mihomo_exe, out_dir, work_dir, prev_dir, wl_payload, f"candidate fetch failed: {exc}"):
                return 0
            log(f"ERROR: candidate fetch failed and no previous pool available: {exc}")
            return 1

        # Carry forward up to 12 previous nodes not already in candidates
        if prev_dir is not None and (prev_dir / "jp-nodes.yaml").is_file():
            try:
                prev_blocks = parse_proxy_blocks(_read_text_safe(prev_dir / "jp-nodes.yaml"))
                seen_sp = {_extract_server_port(blk) for _, blk in proxies}
                carried = 0
                for name, blk in prev_blocks:
                    sp = _extract_server_port(blk)
                    if not sp[0] or not sp[1] or sp in seen_sp:
                        continue
                    seen_sp.add(sp)
                    proxies.append((name, blk))
                    carried += 1
                    if carried >= 12:
                        break
                if carried:
                    log(f"Carried forward {carried} previous nodes for re-probe (total candidates={len(proxies)})")
            except Exception as exc:
                log(f"WARN: failed to read previous pool for carry-forward: {exc}")

        if not proxies:
            if _try_fallback_prev_pool(mihomo_exe, out_dir, work_dir, prev_dir, wl_payload, "no proxy entries extracted"):
                return 0
            log("ERROR: no proxy entries extracted from pool-jp.yaml")
            return 1

        try:
            live_results = _probe_nodes(mihomo_exe, work_dir, proxies, args.max_workers)
        except Exception as exc:
            if _try_fallback_prev_pool(mihomo_exe, out_dir, work_dir, prev_dir, wl_payload, f"probe failed: {exc}"):
                return 0
            log(f"ERROR: probe failed and no previous pool available: {exc}")
            return 1

        if not live_results:
            if _try_fallback_prev_pool(mihomo_exe, out_dir, work_dir, prev_dir, wl_payload, "0 live JP nodes responded via IPPure"):
                return 0
            log("ERROR: 0 live JP nodes responded via IPPure")
            return 1

        graded, ultra_clean, low_risk = _grade_and_rename(live_results)
        best_score = graded[0]["fraudScore"] if graded else None
        log(
            f"IPPure grading OK: live_jp={len(live_results)}, kept={len(graded)}, "
            f"ultra_clean(<=15%)={ultra_clean}, low_risk(<=30%)={low_risk}, best={best_score}%"
        )

        jp_nodes_yaml = "proxies:\n" + "\n".join(item["renamed_block"] for item in graded) + "\n"
        wl_yaml = render_whitelist_yaml(wl_payload)

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        now_cst = now_utc + datetime.timedelta(hours=8)
        report = {
            "updated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "updated_at_cst": now_cst.strftime("%Y-%m-%dT%H:%M:%S+08:00"),
            "counts": {
                "candidates": len(proxies),
                "live_jp": len(live_results),
                "kept": len(graded),
                "ultra_clean": ultra_clean,
                "low_risk": low_risk,
                "best_score": best_score,
                "whitelist_rules": len(wl_payload),
            },
            "nodes": [
                {
                    "name": item["name"],
                    "ip": item["ip"],
                    "ippure_score": item["fraudScore"],
                    "ippure_org": item["org"],
                    "ippure_city": item["city"],
                    "ippure_residential": item["isResidential"],
                    "ippure_broadcast": item["isBroadcast"],
                    "rtt_ms": item["rtt_ms"],
                    "tier_tag": item["tier_tag"],
                }
                for item in graded
            ],
        }

        (out_dir / "jp-nodes.yaml").write_text(jp_nodes_yaml, encoding="utf-8", newline="\n")
        (out_dir / "whitelist-rules.yaml").write_text(wl_yaml, encoding="utf-8", newline="\n")
        (out_dir / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        _validate_outputs(mihomo_exe, out_dir, work_dir)
        log("SUCCESS: generated and validated jp-nodes.yaml, whitelist-rules.yaml, report.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
