#!/usr/bin/env python3
"""
Time-Based Blind SQLi Detector & Data Reconstructor
====================================================
Fokus HANYA pada time-based blind SQL injection.

Cara kerja:
1. Auto-detect port HTTP di PCAPNG
2. Extract semua request/response + timestamp sekaligus (bulk)
3. Identifikasi time-based pattern (SLEEP, pg_sleep, WAITFOR, dll)
4. Klasifikasi response berdasarkan delay (lambat = TRUE, cepat = FALSE)
5. Parse setiap payload: posisi karakter + karakter yang dites
6. Reconstruct data yang berhasil di-extract attacker

Hanya butuh ~3-4x tshark call, bukan ribuan.
"""

import subprocess
import sys
import os
import re
import json
import shutil
import statistics
from collections import defaultdict, Counter
from urllib.parse import unquote, unquote_plus, urlparse

# ─── Colors ─────────────────────────────────────────────────────────────────

class C:
    CY = '\033[96m'; G = '\033[92m'; Y = '\033[93m'; R = '\033[91m'
    E = '\033[0m'; BO = '\033[1m'; D = '\033[2m'

FLAG_PAT = re.compile(r'(?:LKS|FGTE|picoCTF|flag|FLAG|CTF)\{[^}]+\}')


# ─── Shell helper ───────────────────────────────────────────────────────────

def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout
    except:
        return ""


def check_deps():
    """Validate required tools are installed."""
    if not shutil.which("tshark"):
        print(f"{C.R}[!] tshark not found. Install: sudo apt install tshark{C.E}")
        sys.exit(1)
    if not shutil.which("strings"):
        print(f"{C.Y}[!] 'strings' not found. Install: sudo apt install binutils{C.E}")


def tshark(pcap, args, ports=None, timeout=60):
    d = " ".join(f"-d tcp.port={p},http" for p in (ports or []))
    return run(f"tshark -r '{pcap}' {d} {args} 2>/dev/null", timeout)


def decode(s):
    """Triple URL-decode: unquote_plus handles + as space, then unquote for %XX."""
    if not s:
        return s
    try:
        return unquote(unquote(unquote_plus(s)))
    except:
        return s


def find_flags(text):
    return FLAG_PAT.findall(text or "")


# ─── Step 1: Detect HTTP port ──────────────────────────────────────────────

def find_http_port(pcap):
    """Find HTTP server port using dstport frequency analysis (supports 1-65535)."""
    out = tshark(pcap, '-Y "tcp" -T fields -e tcp.dstport -E separator="|"')
    if not out.strip():
        return None

    dst_counts = Counter()
    for line in out.strip().split('\n'):
        for p in line.split('|'):
            p = p.strip()
            if p.isdigit():
                dst_counts[int(p)] += 1

    min_hits = 5
    candidates = [(port, cnt) for port, cnt in dst_counts.items()
                  if cnt >= min_hits and 1 <= port <= 65535]
    candidates.sort(key=lambda x: -x[1])

    for port, _ in candidates[:12]:
        test = tshark(pcap,
            f'-d tcp.port={port},http -Y "http.request" -T fields -e frame.number',
            timeout=30)
        if test.strip():
            return port
    return None


# ─── Step 2: Bulk extract all HTTP data with timing ─────────────────────────

def bulk_extract(pcap, port):
    """
    Extract ALL request+response data with timing in 2 tshark calls.
    Returns list of dicts with frame, method, uri, resp_status, resp_size,
    req_time, resp_time, and computed response_time (delta).
    """
    # Call 1: All requests with timestamps
    req_out = tshark(pcap,
        '-Y "http.request" -T fields '
        '-e frame.number -e http.request.method -e http.host '
        '-e http.request.uri -e http.request.full_uri '
        '-e frame.time_relative '
        '-E separator="|" -E quote=n',
        ports=[port])

    # Call 2: All responses with timestamps
    resp_out = tshark(pcap,
        '-Y "http.response" -T fields '
        '-e frame.number -e http.response.code '
        '-e http.content_length -e http.request_in '
        '-e frame.time_relative '
        '-E separator="|" -E quote=n',
        ports=[port])

    # Build request map
    reqs = {}
    for line in (req_out or "").strip().split('\n'):
        p = line.split('|')
        if len(p) < 5:
            continue
        frame = p[0].strip()
        req_time = 0.0
        try:
            req_time = float(p[5].strip()) if len(p) > 5 and p[5].strip() else 0.0
        except ValueError:
            pass
        reqs[frame] = {
            "frame": frame,
            "method": p[1].strip(),
            "host": p[2].strip(),
            "uri": p[3].strip(),
            "full_uri": p[4].strip() if len(p) > 4 else "",
            "req_time": req_time,
            "resp_status": "",
            "resp_size": 0,
            "resp_frame": "",
            "resp_time": 0.0,
            "response_time": 0.0,
        }

    # Match responses
    for line in (resp_out or "").strip().split('\n'):
        p = line.split('|')
        if len(p) < 4:
            continue
        resp_frame = p[0].strip()
        status = p[1].strip()
        clen = p[2].strip()
        req_in = p[3].strip()
        resp_time = 0.0
        try:
            resp_time = float(p[4].strip()) if len(p) > 4 and p[4].strip() else 0.0
        except ValueError:
            pass

        if req_in in reqs:
            reqs[req_in]["resp_frame"] = resp_frame
            reqs[req_in]["resp_status"] = status
            reqs[req_in]["resp_time"] = resp_time
            try:
                reqs[req_in]["resp_size"] = int(clen) if clen else 0
            except ValueError:
                reqs[req_in]["resp_size"] = 0
            # Compute delta
            if resp_time > 0 and reqs[req_in]["req_time"] > 0:
                reqs[req_in]["response_time"] = round(resp_time - reqs[req_in]["req_time"], 4)

    return list(reqs.values())


# ─── Step 3: Delay-based response classification ────────────────────────────

def classify_by_delay(reqs):
    """
    Classify requests as TRUE (delayed) or FALSE (fast) based on response time.

    Strategy:
      1. Compute response times for all requests
      2. If bimodal distribution detected (2 clusters), the slow cluster = TRUE
      3. Uses gap-based clustering: sort times, find biggest gap, split there

    Returns (true_reqs, false_reqs, unknown_reqs, delay_info_dict).
    """
    timed = [(r, r["response_time"]) for r in reqs if r["response_time"] > 0]
    if not timed:
        return [], [], list(reqs), {"method": "none", "times": []}

    times = sorted([t for _, t in timed])

    # Find biggest gap (bimodal split)
    max_gap = 0
    gap_idx = 0
    for i in range(1, len(times)):
        gap = times[i] - times[i - 1]
        if gap > max_gap:
            max_gap = gap
            gap_idx = i

    # If no significant gap, try statistical approach
    if max_gap < 0.5 and len(times) >= 4:
        median_t = statistics.median(times)
        # Split at median
        fast = [t for t in times if t <= median_t]
        slow = [t for t in times if t > median_t]
        if fast and slow and (statistics.mean(slow) - statistics.mean(fast)) > 0.3:
            threshold = (max(fast) + min(slow)) / 2
        else:
            threshold = median_t
    else:
        # Gap-based threshold: midpoint of the biggest gap
        threshold = (times[gap_idx - 1] + times[gap_idx]) / 2

    # Classify
    true_reqs = []
    false_reqs = []
    unknown_reqs = []

    for r in reqs:
        rt = r["response_time"]
        if rt <= 0:
            unknown_reqs.append(r)
        elif rt >= threshold:
            true_reqs.append(r)  # delayed = TRUE (condition matched → SLEEP triggered)
        else:
            false_reqs.append(r)  # fast = FALSE (no delay)

    # Build info dict
    all_times = [r["response_time"] for r in reqs if r["response_time"] > 0]
    fast_times = [r["response_time"] for r in false_reqs if r["response_time"] > 0]
    slow_times = [r["response_time"] for r in true_reqs if r["response_time"] > 0]

    info = {
        "method": "gap-based clustering" if max_gap >= 0.5 else "statistical (median split)",
        "threshold": round(threshold, 3),
        "max_gap": round(max_gap, 3),
        "fast_avg": round(statistics.mean(fast_times), 3) if fast_times else 0,
        "fast_max": round(max(fast_times), 3) if fast_times else 0,
        "slow_avg": round(statistics.mean(slow_times), 3) if slow_times else 0,
        "slow_min": round(min(slow_times), 3) if slow_times else 0,
    }

    return true_reqs, false_reqs, unknown_reqs, info


# ─── Step 4: Parse time-based blind payloads ─────────────────────────────

# === Helper regex ===
RE_FROM_TABLE = re.compile(r'FROM\s+(\w+)', re.IGNORECASE)
RE_OFFSET = re.compile(r'OFFSET\s+(\d+)', re.IGNORECASE)
RE_LIMIT = re.compile(r'LIMIT\s+(\d+)', re.IGNORECASE)
RE_WHERE = re.compile(r"WHERE\s+(.+?)(?:\s+ORDER|\s+LIMIT|\s+GROUP|\)\s*,|\)\s*THEN)", re.IGNORECASE)

# Character comparison: ='CHAR' followed by comment markers or end
RE_CHAR_EQ = re.compile(r"=\s*'(.+?)'(?:\s*(?:--+|#|/\*|--)|\s*$)", re.IGNORECASE)
RE_CHAR_EQ2 = re.compile(r"=\s*'([^']+)'(?:\s*(?:--+|#|/\*|--)|\s*$)", re.IGNORECASE)

# === Detection patterns ===

# Detect any SLEEP/delay function (generic detector)
RE_ANY_DELAY = re.compile(
    r'(?:SLEEP\s*\(\s*\d+\s*\)'
    r'|BENCHMARK\s*\(\s*\d+'
    r'|pg_sleep\s*\(\s*\d+\s*\)'
    r'|WAITFOR\s+DELAY'
    r'|RANDOMBLOB\s*\(\s*\d+\s*\)'
    r'|dbms_pipe\.receive_message'
    r'|UTL_INADDR\.GET_HOST_ADDRESS'
    r')',
    re.IGNORECASE
)

# Pattern A: IF(condition, SLEEP(N), 0) — MySQL conditional delay
RE_IF_SLEEP = re.compile(
    r'IF\s*\(\s*(.+?)\s*,\s*SLEEP\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE | re.DOTALL
)

# Pattern B: CASE WHEN condition THEN SLEEP(N) END
RE_CASE_SLEEP = re.compile(
    r'CASE\s+WHEN\s+(.+?)\s+THEN\s+SLEEP\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE | re.DOTALL
)

# Pattern C: AND SLEEP(N) (simple AND-based, no condition wrapper)
RE_AND_SLEEP = re.compile(
    r'AND\s+SLEEP\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE
)

# Pattern D: OR SLEEP(N)
RE_OR_SLEEP = re.compile(
    r'OR\s+SLEEP\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE
)

# Pattern E: pg_sleep(N)
RE_PG_SLEEP = re.compile(
    r'pg_sleep\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE
)

# Pattern F: WAITFOR DELAY 'time'
RE_WAITFOR = re.compile(
    r"WAITFOR\s+DELAY\s+'([^']+)'",
    re.IGNORECASE
)

# Pattern G: AND IF(substr(...)='c', SLEEP(N), 0) — explicit char comparison + sleep
RE_IF_CHAR_SLEEP = re.compile(
    r'IF\s*\(\s*'
    r'(?:substr(?:ing)?|mid)\s*\(\s*(?:\(\s*SELECT\s+(?:\w+\.)?(\w+)\s+FROM\s+(\w+)'
    r'(.*?)\)|'
    r'(?:\w+\.)?(\w+))\s*,\s*(\d+)\s*,\s*1\s*\)'
    r"\s*=\s*'([^']+)'"
    r'\s*,\s*(?:SLEEP|RANDOMBLOB|pg_sleep|BENCHMARK)\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE | re.DOTALL
)

# Pattern H: AND IF(unicode(substr(...))>=N, SLEEP(M), 0) — binary search + sleep
RE_IF_BINARY_SLEEP = re.compile(
    r'IF\s*\(\s*'
    r'(?:unicode|ascii|ord)\s*\(\s*(?:substr(?:ing)?|mid)\s*\(\s*'
    r'(?:\(\s*SELECT\s+(?:\w+\.)?(\w+)\s+FROM\s+(\w+)'
    r'([^)]*(?:\([^)]*\))*[^)]*)\)|'
    r'(?:\w+\.)?(\w+))'
    r'\s*,\s*(\d+)\s*,\s*1\s*\)\s*\)'
    r'\s*>=\s*(\d+)'
    r'\s*,\s*(?:SLEEP|RANDOMBLOB|pg_sleep|BENCHMARK)\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE | re.DOTALL
)

# Pattern I: IF(length((SELECT...))=N, SLEEP(M), 0) — length enum + sleep
RE_IF_LENGTH_SLEEP = re.compile(
    r'IF\s*\(\s*'
    r'length\s*\(\s*(?:\(\s*SELECT\s+(?:\w+\.)?(\w+)\s+FROM\s+(\w+)'
    r'(.*?)\)|'
    r'(?:\w+\.)?(\w+))\s*\)\s*=\s*(\d+)'
    r'\s*,\s*(?:SLEEP|RANDOMBLOB|pg_sleep|BENCHMARK)\s*\(\s*(\d+)\s*\)',
    re.IGNORECASE | re.DOTALL
)


def get_extraction_context(uri):
    """Determine context: schema, schema_columns, or table name."""
    low = uri.lower()
    if 'sqlite_master' in low:
        return 'schema'
    if 'pragma_table_info' in low:
        return 'schema_columns'
    if 'information_schema' in low:
        return 'schema'
    m = RE_FROM_TABLE.search(uri)
    return m.group(1) if m else 'unknown'


def get_where_context(uri):
    """Extract WHERE clause, cleaned of payload artifacts."""
    m = RE_WHERE.search(uri)
    if not m:
        return ""
    clause = m.group(1).strip()
    clause = re.sub(r'\s*--\+?.*$', '', clause)
    clause = re.sub(r"\s*'\s*$", '', clause)
    return clause


def parse_time_payload(url_decoded):
    """
    Parse a time-based blind SQLi URL. Supports:
      1. char_compare:  IF(substr(col,pos,1)='c', SLEEP(N), 0)
      2. binary_search: IF(unicode(substr(col,pos,1))>=N, SLEEP(M), 0)
      3. length_enum:   IF(length(col)=N, SLEEP(M), 0)
    Returns dict or None.
    """
    info = {}

    # ── Try: IF(unicode(substr(...))>=N, SLEEP(M), 0) — binary search + sleep ──
    m = RE_IF_BINARY_SLEEP.search(url_decoded)
    if m:
        info["type"] = "binary_search"
        # Groups: (1)=nested_col, (2)=nested_tbl, (3)=nested_rest, (4)=direct_col, (5)=pos, (6)=threshold, (7)=sleep_sec
        if m.group(1):  # nested subquery
            info["column"] = m.group(1)
            info["table"] = m.group(2)
            sub_body = m.group(3)
            off_m = RE_OFFSET.search(sub_body)
            info["offset"] = int(off_m.group(1)) if off_m else 0
            info["where"] = get_where_context(sub_body) if 'WHERE' in sub_body.upper() else ""
        else:  # direct column
            info["column"] = m.group(4)
            fm = RE_FROM_TABLE.search(url_decoded)
            info["table"] = fm.group(1) if fm else "?"
            om = RE_OFFSET.search(url_decoded)
            info["offset"] = int(om.group(1)) if om else 0
            info["where"] = get_where_context(url_decoded)
        info["position"] = int(m.group(5))
        info["threshold"] = int(m.group(6))
        info["sleep_sec"] = int(m.group(7))
        info["context"] = get_extraction_context(url_decoded)
        return info

    # ── Try: IF(length((SELECT...))=N, SLEEP(M), 0) — length enum + sleep ──
    m = RE_IF_LENGTH_SLEEP.search(url_decoded)
    if m:
        info["type"] = "length_enum"
        if m.group(1):  # nested
            info["column"] = m.group(1)
            info["table"] = m.group(2)
            sub_body = m.group(3)
            off_m = RE_OFFSET.search(sub_body)
            info["offset"] = int(off_m.group(1)) if off_m else 0
            info["where"] = get_where_context(sub_body) if 'WHERE' in sub_body.upper() else ""
        else:
            info["column"] = m.group(4)
            fm = RE_FROM_TABLE.search(url_decoded)
            info["table"] = fm.group(1) if fm else "?"
            om = RE_OFFSET.search(url_decoded)
            info["offset"] = int(om.group(1)) if om else 0
            info["where"] = get_where_context(url_decoded)
        info["length_guess"] = int(m.group(5))
        info["sleep_sec"] = int(m.group(6))
        info["position"] = 0
        info["context"] = get_extraction_context(url_decoded)
        return info

    # ── Try: IF(substr(col,pos,1)='c', SLEEP(N), 0) — char compare + sleep ──
    m = RE_IF_CHAR_SLEEP.search(url_decoded)
    if m:
        info["type"] = "char_compare"
        if m.group(1):  # nested
            info["column"] = m.group(1)
            info["table"] = m.group(2)
            sub_body = m.group(3)
            off_m = RE_OFFSET.search(sub_body)
            info["offset"] = int(off_m.group(1)) if off_m else 0
            info["where"] = get_where_context(sub_body) if 'WHERE' in sub_body.upper() else ""
        else:
            info["column"] = m.group(4)
            fm = RE_FROM_TABLE.search(url_decoded)
            info["table"] = fm.group(1) if fm else "?"
            om = RE_OFFSET.search(url_decoded)
            info["offset"] = int(om.group(1)) if om else 0
            info["where"] = get_where_context(url_decoded)
        info["position"] = int(m.group(5))
        info["char"] = m.group(6)
        info["sleep_sec"] = int(m.group(7))
        info["context"] = get_extraction_context(url_decoded)
        return info

    # ── Fallback: detect raw SLEEP/pg_sleep/WAITFOR + try to parse context ──
    if not RE_ANY_DELAY.search(url_decoded):
        return None

    # Try to extract substr pattern from the condition
    RE_SUBSTR_COND = re.compile(
        r'(?:substr(?:ing)?|mid)\s*\(\s*(?:\(\s*SELECT\s+(?:\w+\.)?(\w+)\s+FROM\s+(\w+)'
        r'(.*?)\)|'
        r'(?:\w+\.)?(\w+))\s*,\s*(\d+)\s*,\s*1\s*\)',
        re.IGNORECASE | re.DOTALL
    )
    sm = RE_SUBSTR_COND.search(url_decoded)
    cm = RE_CHAR_EQ.search(url_decoded) or RE_CHAR_EQ2.search(url_decoded)

    if sm and cm:
        info["type"] = "char_compare"
        if sm.group(1):  # nested
            info["column"] = sm.group(1)
            info["table"] = sm.group(2)
            sub_body = sm.group(3)
            off_m = RE_OFFSET.search(sub_body)
            info["offset"] = int(off_m.group(1)) if off_m else 0
            info["where"] = get_where_context(sub_body) if 'WHERE' in sub_body.upper() else ""
        else:
            info["column"] = sm.group(4)
            fm = RE_FROM_TABLE.search(url_decoded)
            info["table"] = fm.group(1) if fm else "?"
            om = RE_OFFSET.search(url_decoded)
            info["offset"] = int(om.group(1)) if om else 0
            info["where"] = get_where_context(url_decoded)
        info["position"] = int(sm.group(5))
        info["char"] = cm.group(1)
        info["context"] = get_extraction_context(url_decoded)
        # Extract delay duration (SLEEP/RANDOMBLOB/pg_sleep/BENCHMARK)
        delay_m = re.search(r'(?:SLEEP|RANDOMBLOB|pg_sleep|BENCHMARK)\s*\(\s*(\d+)\s*\)', url_decoded, re.IGNORECASE)
        info["sleep_sec"] = int(delay_m.group(1)) if delay_m else 0
        return info

    # Try binary search pattern from condition
    RE_BIN_COND = re.compile(
        r'(?:unicode|ascii|ord)\s*\(\s*(?:substr(?:ing)?|mid)\s*\(\s*'
        r'(?:\(\s*SELECT\s+(?:\w+\.)?(\w+)\s+FROM\s+(\w+)'
        r'([^)]*(?:\([^)]*\))*[^)]*)\)|'
        r'(?:\w+\.)?(\w+))'
        r'\s*,\s*(\d+)\s*,\s*1\s*\)\s*\)\s*\)'
        r'\s*>=\s*(\d+)',
        re.IGNORECASE | re.DOTALL
    )
    bm = RE_BIN_COND.search(url_decoded)
    if bm:
        info["type"] = "binary_search"
        if bm.group(1):
            info["column"] = bm.group(1)
            info["table"] = bm.group(2)
            sub_body = bm.group(3)
            off_m = RE_OFFSET.search(sub_body)
            info["offset"] = int(off_m.group(1)) if off_m else 0
            info["where"] = get_where_context(sub_body) if 'WHERE' in sub_body.upper() else ""
        else:
            info["column"] = bm.group(4)
            fm = RE_FROM_TABLE.search(url_decoded)
            info["table"] = fm.group(1) if fm else "?"
            om = RE_OFFSET.search(url_decoded)
            info["offset"] = int(om.group(1)) if om else 0
            info["where"] = get_where_context(url_decoded)
        info["position"] = int(bm.group(5))
        info["threshold"] = int(bm.group(6))
        info["context"] = get_extraction_context(url_decoded)
        delay_m = re.search(r'(?:SLEEP|RANDOMBLOB|pg_sleep|BENCHMARK)\s*\(\s*(\d+)\s*\)', url_decoded, re.IGNORECASE)
        info["sleep_sec"] = int(delay_m.group(1)) if delay_m else 0
        return info

    # Try length pattern
    RE_LEN_COND = re.compile(
        r'length\s*\(\s*(?:\(\s*SELECT\s+(?:\w+\.)?(\w+)\s+FROM\s+(\w+)'
        r'(.*?)\)|'
        r'(?:\w+\.)?(\w+))\s*\)\s*=\s*(\d+)',
        re.IGNORECASE | re.DOTALL
    )
    lm = RE_LEN_COND.search(url_decoded)
    if lm:
        info["type"] = "length_enum"
        if lm.group(1):
            info["column"] = lm.group(1)
            info["table"] = lm.group(2)
            sub_body = lm.group(3)
            off_m = RE_OFFSET.search(sub_body)
            info["offset"] = int(off_m.group(1)) if off_m else 0
            info["where"] = get_where_context(sub_body) if 'WHERE' in sub_body.upper() else ""
        else:
            info["column"] = lm.group(4)
            fm = RE_FROM_TABLE.search(url_decoded)
            info["table"] = fm.group(1) if fm else "?"
            om = RE_OFFSET.search(url_decoded)
            info["offset"] = int(om.group(1)) if om else 0
            info["where"] = get_where_context(url_decoded)
        info["length_guess"] = int(lm.group(5))
        info["position"] = 0
        info["context"] = get_extraction_context(url_decoded)
        delay_m = re.search(r'(?:SLEEP|RANDOMBLOB|pg_sleep|BENCHMARK)\s*\(\s*(\d+)\s*\)', url_decoded, re.IGNORECASE)
        info["sleep_sec"] = int(delay_m.group(1)) if delay_m else 0
        return info

    return None


# ─── Step 5: Reconstruct extracted data ─────────────────────────────────────

def reconstruct_data(extraction_entries):
    """
    Reconstruct data character by character from char_compare entries.
    Groups by (offset, column, table).
    """
    groups = defaultdict(dict)
    for entry in extraction_entries:
        if not entry.get("is_true"):
            continue
        key = (entry.get("offset", 0), entry.get("column", "?"), entry.get("table", "?"))
        pos = entry["position"]
        char = entry["char"]
        if pos not in groups[key]:
            groups[key][pos] = char

    results = {}
    for key, pos_map in groups.items():
        if not pos_map:
            continue
        offset, col, table = key
        max_pos = max(pos_map.keys())
        chars = []
        for i in range(1, max_pos + 1):
            chars.append(pos_map.get(i, '?'))
        results[key] = ''.join(chars)
    return results


def reconstruct_binary_search(entries):
    """
    Reconstruct data from binary search (unicode >= N) queries.
    For each position: the highest TRUE threshold = the actual ASCII value.
    """
    pos_data = defaultdict(list)
    for e in entries:
        if e.get("type") != "binary_search":
            continue
        pos_data[e["position"]].append((e["threshold"], e["is_true"]))

    result = {}
    for pos, tests in pos_data.items():
        true_thresholds = [t for t, is_t in tests if is_t]
        if true_thresholds:
            ascii_val = max(true_thresholds)
            result[pos] = chr(ascii_val)
    return result


def get_string_lengths(entries):
    """Extract confirmed string lengths from length_enum queries."""
    lengths = {}
    for e in entries:
        if e.get("type") == "length_enum" and e.get("is_true"):
            key = (e.get("offset", 0), e.get("column", "?"), e.get("table", "?"))
            lengths[key] = e["length_guess"]
    return lengths


# ─── Main Analysis ──────────────────────────────────────────────────────────

def analyze(pcap):
    """Full time-based blind SQLi analysis."""

    # ── Detect port ──
    print(f"{C.CY}[*] Scanning for HTTP port...{C.E}", end=" ")
    port = find_http_port(pcap)
    if not port:
        print(f"\n{C.R}[!] No HTTP traffic found.{C.E}")
        return
    print(f"{C.G}{port}{C.E}")

    # ── Bulk extract with timing ──
    print(f"{C.CY}[*] Extracting HTTP traffic with timing (bulk)...{C.E}", end=" ")
    all_reqs = bulk_extract(pcap, port)
    print(f"{C.G}{len(all_reqs)} requests{C.E}")

    if not all_reqs:
        print(f"{C.R}[!] No HTTP requests found.{C.E}")
        return

    # ── Find time-based blind payloads ──
    print(f"{C.CY}[*] Scanning for time-based blind SQLi...{C.E}")

    blind_reqs = []
    for req in all_reqs:
        raw_uri = req.get("full_uri") or req["uri"]
        decoded_uri = decode(raw_uri)
        parsed = parse_time_payload(decoded_uri)
        if parsed:
            req["blind"] = parsed
            req["decoded_uri"] = decoded_uri
            blind_reqs.append(req)

    if not blind_reqs:
        print(f"{C.Y}[!] No time-based blind SQLi detected.{C.E}")
        print(f"{C.D}    Tool ini hanya mendeteksi time-based blind SQLi.{C.E}")
        print(f"{C.D}    Pattern: SLEEP(N), pg_sleep(N), WAITFOR DELAY + delayed response{C.E}")
        return

    # ── Group by endpoint ──
    groups = defaultdict(list)
    for req in blind_reqs:
        path = urlparse(req.get("full_uri") or req["uri"]).path
        groups[path].append(req)

    all_true_frames = set()
    all_false_frames = set()
    all_classified_reqs = []
    all_targets = {}
    host = "unknown"

    for endpoint, reqs in groups.items():
        print(f"\n{C.BO}{'═'*65}")
        print(f"  TIME-BASED BLIND SQLi DETECTED")
        print(f"{'═'*65}{C.E}\n")

        host = reqs[0].get("host", "?")
        print(f"  {C.R}Target  : {host}{endpoint}{C.E}")
        print(f"  {C.R}Payloads: {len(reqs)} blind requests{C.E}")

        # Show sample payload
        sample = reqs[0].get("decoded_uri", "")
        print(f"\n  {C.D}Sample payload:{C.E}")
        print(f"  {C.D}{sample[:150]}{C.E}")

        # ── Timing analysis ──
        print(f"\n{C.BO}  ┌─ Timing Analysis ──────────────────────────────────┐{C.E}")

        # Show response time distribution
        times = [r["response_time"] for r in reqs if r["response_time"] > 0]
        if times:
            print(f"  {C.CY}  Response time distribution:{C.E}")
            print(f"    Min    : {min(times):.3f}s")
            print(f"    Max    : {max(times):.3f}s")
            print(f"    Median : {statistics.median(times):.3f}s")
            print(f"    Mean   : {statistics.mean(times):.3f}s")

            # Bucket into ranges
            buckets = defaultdict(int)
            for t in times:
                bucket = int(t)  # floor to integer second
                buckets[bucket] += 1
            print(f"\n  {C.CY}  Time buckets:{C.E}")
            for b in sorted(buckets.keys()):
                cnt = buckets[b]
                pct = cnt / len(times) * 100
                bar = '█' * int(pct / 2)
                print(f"    {b:>3}-{b+1}s  →  {cnt:>5} ({pct:>5.1f}%) {C.D}{bar}{C.E}")

        # Classify by delay
        true_reqs, false_reqs, unknown_reqs, delay_info = classify_by_delay(reqs)

        print(f"\n  {C.D}  Classification method: {delay_info.get('method', 'unknown')}{C.E}")
        print(f"  {C.D}  Threshold: {delay_info.get('threshold', '?')}s{C.E}")

        if delay_info.get("fast_avg") is not None and delay_info["fast_avg"] > 0:
            print(f"\n  {C.R}  FAST  (FALSE) : avg {delay_info['fast_avg']}s (max {delay_info['fast_max']}s){C.E}")
        if delay_info.get("slow_avg") is not None and delay_info["slow_avg"] > 0:
            print(f"  {C.G}  SLOW  (TRUE)  : avg {delay_info['slow_avg']}s (min {delay_info['slow_min']}s){C.E}")

        slow_avg = delay_info.get("slow_avg", 0) or 0
        if 0 < slow_avg < 0.8:
            print(f"\n  {C.Y}  [!] Warning: slow avg hanya {slow_avg}s — threshold mungkin terlalu rendah{C.E}")

        if unknown_reqs:
            print(f"\n  {C.Y}  [!] {len(unknown_reqs)} requests had no timing data{C.E}")

        print(f"\n  {C.G}  TRUE  (delayed) : {len(true_reqs)} (condition matched → SLEEP){C.E}")
        print(f"  {C.R}  FALSE (fast)    : {len(false_reqs)} (no delay){C.E}")
        if unknown_reqs:
            print(f"  {C.Y}  UNKNOWN         : {len(unknown_reqs)}{C.E}")
        print(f"{C.BO}  └{'─'*55}┘{C.E}")

        # ── Build entries ──
        print(f"\n{C.BO}  ┌─ Data Extraction ───────────────────────────────────┐{C.E}")

        true_frames = {r["frame"] for r in true_reqs}
        false_frames_ep = {r["frame"] for r in false_reqs}
        all_true_frames.update(true_frames)
        all_false_frames.update(false_frames_ep)

        entries = []
        for req in reqs:
            info = req["blind"]
            is_true = req["frame"] in true_frames
            all_classified_reqs.append((req, is_true))
            entry = {
                "type": info.get("type", "char_compare"),
                "position": info.get("position", 0),
                "is_true": is_true,
                "column": info.get("column", "?"),
                "table": info.get("table", "?"),
                "offset": info.get("offset", 0),
                "where": info.get("where", ""),
                "context": info.get("context", ""),
                "delay": req.get("response_time", 0),
            }
            if entry["type"] == "char_compare":
                entry["char"] = info.get("char", "?")
            elif entry["type"] == "binary_search":
                entry["threshold"] = info.get("threshold", 0)
                entry["sleep_sec"] = info.get("sleep_sec", 0)
            elif entry["type"] == "length_enum":
                entry["length_guess"] = info.get("length_guess", 0)
                entry["sleep_sec"] = info.get("sleep_sec", 0)
            entries.append(entry)

        # Group by (column, table, where)
        table_groups = defaultdict(list)
        for e in entries:
            key = (e["column"], e["table"], e["where"])
            table_groups[key].append(e)

        for (column, table, where), group_entries in table_groups.items():
            where_short = where[:50] if where else "N/A"
            ctx = group_entries[0].get("context", "")
            ctx_label = f" [{ctx}]" if ctx else ""

            types = set(e["type"] for e in group_entries)
            type_label = ", ".join(types)

            print(f"\n  {C.CY}  ┌─ {table}.{column}{ctx_label} ({type_label}){C.E}")
            print(f"  {C.D}  │  WHERE: {where_short}{C.E}")

            offset_groups = defaultdict(list)
            for e in group_entries:
                offset_groups[e["offset"]].append(e)

            string_lengths = get_string_lengths(group_entries)

            reconstructed_rows = {}
            for offset in sorted(offset_groups.keys()):
                off_entries = offset_groups[offset]
                n_tests = len(off_entries)
                n_true = sum(1 for e in off_entries if e["is_true"])

                char_entries = [e for e in off_entries if e["type"] == "char_compare"]
                bin_entries = [e for e in off_entries if e["type"] == "binary_search"]
                len_entries = [e for e in off_entries if e["type"] == "length_enum"]

                data = ""
                if char_entries:
                    result = reconstruct_data(char_entries)
                    for key, d in result.items():
                        data = d

                if bin_entries:
                    bs_result = reconstruct_binary_search(bin_entries)
                    if bs_result:
                        max_pos = max(bs_result.keys())
                        chars = []
                        for i in range(1, max_pos + 1):
                            chars.append(bs_result.get(i, '?'))
                        data = ''.join(chars)

                if data:
                    reconstructed_rows[offset] = data

                # Show detail line
                if bin_entries:
                    pos_details = defaultdict(list)
                    for e in bin_entries:
                        pos_details[e["position"]].append((e["threshold"], e["is_true"]))
                    pos_summary = []
                    for pos in sorted(pos_details.keys()):
                        tests = pos_details[pos]
                        true_vals = [t for t, ok in tests if ok]
                        if true_vals:
                            ch = chr(max(true_vals))
                            pos_summary.append(f"{C.G}{pos}:{ch}{C.E}")
                        else:
                            pos_summary.append(f"{C.R}{pos}:?{C.E}")
                    detail = " ".join(pos_summary)
                    print(f"  {C.D}  │  [row {offset}] {n_true}/{n_tests} TRUE | binary search: {detail}{C.E}")
                elif char_entries:
                    true_chars = sorted(
                        [(e["position"], e["char"]) for e in char_entries if e["is_true"]],
                        key=lambda x: x[0]
                    )
                    unique_chars = {}
                    for pos, ch in true_chars:
                        if pos not in unique_chars:
                            unique_chars[pos] = ch
                    char_detail = " ".join(
                        f"{C.G}{pos}:{repr(ch) if ch in (' ', '\t') else ch}{C.E}"
                        for pos, ch in sorted(unique_chars.items())
                    )
                    print(f"  {C.D}  │  [row {offset}] {n_true}/{n_tests} TRUE | chars: {char_detail}{C.E}")
                elif len_entries:
                    true_lens = [e["length_guess"] for e in len_entries if e["is_true"]]
                    len_str = str(true_lens[0]) if true_lens else "?"
                    print(f"  {C.D}  │  [row {offset}] length={len_str} ({n_true}/{n_tests} TRUE){C.E}")

            # Show reconstructed data
            print(f"  {C.CY}  ├─ Reconstructed ────────────────────────────────────{C.E}")
            for offset in sorted(reconstructed_rows.keys()):
                data = reconstructed_rows[offset]
                flags = find_flags(data)
                flag_marker = f"  {C.G}{C.BO}🚩 FLAG!{C.E}" if flags else ""
                print(f"  {C.G}{C.BO}  │  [row {offset}] → \"{data}\"{C.E}{flag_marker}")

            if string_lengths:
                len_info = {f"row {k[0]}": v for k, v in string_lengths.items()}
                print(f"  {C.D}  ├─ String lengths: {len_info}{C.E}")

            print(f"  {C.CY}  └{'─'*55}{C.E}")
            all_targets[(column, table, where)] = reconstructed_rows

        print(f"\n{C.BO}  └{'─'*55}┘{C.E}")

    # ── Flag search in raw strings ──
    print(f"\n{C.CY}[*] Scanning raw pcapng for flags...{C.E}", end=" ")
    raw = run(f"strings '{pcap}'", timeout=15)
    raw_flags = find_flags(raw)
    if raw_flags:
        unique = list(set(raw_flags))
        print(f"{C.G}{len(unique)} found{C.E}")
        for f in unique:
            print(f"  {C.G}{C.BO}🚩 {f}{C.E}")
    else:
        print(f"{C.Y}none{C.E}")

    # ── Summary ──
    print(f"\n{C.BO}{C.CY}{'═'*65}")
    print(f"  SUMMARY")
    print(f"{'═'*65}{C.E}")
    print(f"  HTTP port            : {port}")
    print(f"  Total HTTP requests  : {len(all_reqs)}")
    print(f"  Time-based SQLi reqs : {len(blind_reqs)}")
    print(f"  Extraction targets   : {len(all_targets)}")
    print(f"{'═'*65}{C.E}")

    # ── Interactive parameter export ──
    interactive_export(pcap, host, port, blind_reqs, all_classified_reqs, all_true_frames)


# ─── Interactive Export ─────────────────────────────────────────────────────

def interactive_export(pcap, host, port, blind_reqs, classified_reqs, true_frames):
    """Interactive parameter selection and JSON export."""
    if not classified_reqs:
        print(f"{C.D}  Done. Happy hunting! \U0001f6a9{C.E}\n")
        return

    targets = []
    target_map = defaultdict(list)
    seen = {}
    for req, is_true in classified_reqs:
        info = req["blind"]
        col = info.get("column", "?")
        tbl = info.get("table", "?")
        offset = info.get("offset", 0)
        typ = info.get("type", "char_compare")
        key = f"{col}@{tbl} (offset {offset})"
        if key not in seen:
            seen[key] = len(targets)
            targets.append({"key": key, "col": col, "table": tbl, "offset": offset, "type": typ})
        target_map[seen[key]].append((req, is_true))

    if not targets:
        print(f"{C.D}  Done. Happy hunting! \U0001f6a9{C.E}\n")
        return

    print(f"\n{C.BO}{C.CY}[Parameter Export]{C.E}")
    print(f"  {C.CY}Select parameter to export:{C.E}")
    for i, t in enumerate(targets):
        print(f"    {C.G}[{i+1}]{C.E} {t['key']}  {C.D}({t['type']}){C.E}")
    print(f"    {C.G}[0]{C.E} Skip (no export)")

    try:
        choice = input(f"\n  {C.CY}[?] Pick number [0-{len(targets)}]: {C.E}").strip()
        idx = int(choice) - 1
    except (ValueError, KeyboardInterrupt):
        print(f"\n{C.D}  Skipped.{C.E}")
        print(f"{C.D}  Done. Happy hunting! \U0001f6a9{C.E}\n")
        return

    if idx < 0 or idx >= len(targets):
        print(f"  {C.D}Skipped.{C.E}")
        print(f"{C.D}  Done. Happy hunting! \U0001f6a9{C.E}\n")
        return

    try:
        filt = input(f"  {C.CY}[?] Filter: [1] TRUE  [2] FALSE  [3] Both → {C.E}").strip()
        filt_map = {"1": "true", "2": "false", "3": "both"}
        filter_choice = filt_map.get(filt, "both")
    except (KeyboardInterrupt, EOFError):
        filter_choice = "both"

    selected = target_map[idx]
    params = []
    for req, is_true in selected:
        result = "true" if is_true else "false"
        if filter_choice == "true" and not is_true:
            continue
        if filter_choice == "false" and is_true:
            continue
        raw_uri = req.get("decoded_uri", req["uri"])
        parsed = urlparse(raw_uri)
        uri_path = parsed.path + ("?" + parsed.query if parsed.query else "")
        params.append({
            "frame":           str(req["frame"]),
            "method":          req["method"],
            "uri":             uri_path,
            "response_status": str(req.get("resp_status", "")),
            "response_size":   req["resp_size"],
            "response_time":   req.get("response_time", 0),
            "result":          result,
        })

    params.sort(key=lambda x: int(x["frame"]))

    target_info = targets[idx]
    output = {
        "target":     f"{host}{urlparse(blind_reqs[0].get('full_uri', blind_reqs[0]['uri'])).path if blind_reqs else ''}",
        "parameter":  target_info["key"],
        "filter":     filter_choice,
        "total":      len(params),
        "parameters": params,
    }

    basename = os.path.splitext(os.path.basename(pcap))[0]
    fname = f"{basename}_export_{target_info['col']}_offset{target_info['offset']}.json"
    with open(fname, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\n  {C.G}[✓] Exported {len(params)} requests → {fname}{C.E}")
    print(f"{C.D}  Done. Happy hunting! \U0001f6a9{C.E}\n")


# ─── Entry Point ────────────────────────────────────────────────────────────

def main():
    print(f"""
{C.CY}{C.BO}╔══════════════════════════════════════════════════════════════╗
║     Time-Based Blind SQLi — PCAPNG Reconstructor             ║
║     Extract data by response delay from capture files       ║
╚══════════════════════════════════════════════════════════════╝{C.E}
""")

    check_deps()

    if len(sys.argv) < 2:
        pcap = input(f"{C.CY}[?] Path to PCAPNG: {C.E}").strip()
    else:
        pcap = sys.argv[1]

    if not os.path.exists(pcap):
        print(f"{C.R}[!] File not found: {pcap}{C.E}")
        sys.exit(1)

    if os.path.getsize(pcap) == 0:
        print(f"{C.R}[!] File is empty: {pcap}{C.E}")
        sys.exit(1)

    ext = os.path.splitext(pcap)[1].lower()
    if ext not in ('.pcap', '.pcapng', '.cap'):
        print(f"{C.Y}[!] Warning: '{ext}' may not be a valid capture file.{C.E}")

    mb = os.path.getsize(pcap) / (1024 * 1024)
    print(f"{C.G}[✓] Loaded: {pcap} ({mb:.2f} MB){C.E}\n")

    analyze(pcap)


if __name__ == "__main__":
    main()
