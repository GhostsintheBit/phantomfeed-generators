"""
Phantom Feed Synthetic Traffic Generator
========================================
This script builds the synthetic HTTP log datasets the investigation
scenarios use. The goal is not realism in the photorealistic sense, it
is realism in the signal sense: the same patterns you'd actually have
to read through in production logs.

A few notes on how it's built:

- Every "user" of the system has a persona with its own behavioral
  model. Real users do not pick endpoints uniformly at random and
  neither do the personas in here.
- Signal coverage is intentional. JA4 strings, User-Agent strings, ASN
  distributions, cookie patterns, header order — all pulled from
  populations that match what you'd see in real production traffic.
- Scenarios are config-driven (YAML or JSON) so I can describe what a
  scenario should look like declaratively and let the generator handle
  the per-row work.
- RNG is seeded so the same config produces the same dataset every
  time. Useful for reproducibility and for sharing scenarios.
- Whatever ground-truth labels the scenario has get written to a
  separate JSON file rather than mixed into the dataset itself, so the
  investigation data stays clean.

Usage:
    python3 generate.py --scenario configs/01_logged_out_scrape.yaml \\
                        --out ./build/scenario.db

Dependencies (pip): pyyaml (only needed if you use YAML configs)
"""

from __future__ import annotations
import argparse
import gzip
import json
import os
import random
import shutil
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any


# ---------------------------------------------------------------------------
# Reference data — JA4, User-Agent, and ASN pools
# ---------------------------------------------------------------------------

# Real-world JA4 strings paired with the User-Agent strings they actually
# show up with in production. The pairing matters: a Chrome JA4 with a
# Safari UA would be a giveaway that something is fabricating its
# fingerprint, so I keep the pairs realistic. If you want production-grade
# realism beyond this, swap in JA4 captures from your own traffic.
CLIENT_PROFILES: Dict[str, Dict[str, Any]] = {
    "chrome_win_desktop": {
        "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "cookies": ["_fbp", "ab_test_bucket", "csrftoken", "session_id", "lang"],
        "header_order": ["host", "accept", "accept-language", "accept-encoding",
                         "user-agent", "referer", "cookie", "sec-ch-ua",
                         "sec-ch-ua-mobile", "sec-ch-ua-platform"],
    },
    "chrome_android_mobile": {
        "ja4": "t13d1516h2_8daaf6152771_e7c285222651",
        "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
        "cookies": ["_fbp", "ab_test_bucket", "csrftoken", "session_id"],
        "header_order": ["host", "accept", "accept-language", "accept-encoding",
                         "user-agent", "referer", "cookie", "sec-ch-ua",
                         "sec-ch-ua-mobile", "sec-ch-ua-platform"],
    },
    "safari_ios_mobile": {
        "ja4": "t13d1715h2_5b57614c22b0_8aab2f43b03e",
        "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
                      "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 "
                      "Mobile/15E148 Safari/604.1",
        "cookies": ["_fbp", "ab_test_bucket", "csrftoken", "session_id"],
        "header_order": ["host", "cookie", "accept-encoding", "accept", "user-agent",
                         "accept-language", "referer"],
    },
    "safari_mac_desktop": {
        "ja4": "t13d1715h2_5b57614c22b0_3a14a5d6f25b",
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                      "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        "cookies": ["_fbp", "ab_test_bucket", "csrftoken", "session_id"],
        "header_order": ["host", "cookie", "accept-encoding", "accept", "user-agent",
                         "accept-language", "referer"],
    },
    "firefox_desktop": {
        "ja4": "t13d1717h2_5b57614c22b0_93c746dc12af",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) "
                      "Gecko/20100101 Firefox/125.0",
        "cookies": ["_fbp", "ab_test_bucket", "csrftoken", "session_id"],
        "header_order": ["host", "user-agent", "accept", "accept-language",
                         "accept-encoding", "referer", "cookie"],
    },
    # Scraper-like profiles
    "python_requests": {
        "ja4": "t12d460900_b73c8bf75bb1_46e7e9700aaf",
        "user_agent": "python-requests/2.31.0",
        "cookies": [],
        "header_order": ["user-agent", "accept-encoding", "accept", "connection", "host"],
    },
    "go_http": {
        "ja4": "t13d2014h2_a09f3c656075_14788d8d241b",
        "user_agent": "Go-http-client/2.0",
        "cookies": [],
        "header_order": ["host", "user-agent", "accept-encoding"],
    },
    "headless_chrome_puppeteer": {
        "ja4": "t13d1516h2_8daaf6152771_d834f4f47cd2",  # close to real Chrome but not identical
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36",
        "cookies": [],
        "header_order": ["host", "accept", "accept-language", "accept-encoding",
                         "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"],
    },
    "curl_impersonate_chrome": {
        # Mimics Chrome JA4 but missing some headers; tell is JA4 reuse across IPs
        "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "cookies": [],
        "header_order": ["host", "accept", "accept-encoding", "user-agent"],
    },
}

# Realistic ASN pool. I bias toward consumer ISPs for traffic that's
# supposed to look like real people on home internet connections.
RESIDENTIAL_ASNS = [
    ("AS7922", "Comcast", "US"),
    ("AS7018", "AT&T", "US"),
    ("AS20057", "AT&T Mobility", "US"),
    ("AS22394", "Verizon Wireless", "US"),
    ("AS21928", "T-Mobile US", "US"),
    ("AS33363", "Bright House", "US"),
    ("AS701", "Verizon", "US"),
    ("AS5089", "Virgin Media", "GB"),
    ("AS3320", "Deutsche Telekom", "DE"),
    ("AS2516", "KDDI", "JP"),
    ("AS3215", "Orange", "FR"),
]

DATACENTER_ASNS = [
    ("AS14618", "Amazon AWS", "US"),
    ("AS16509", "Amazon AWS", "US"),
    ("AS15169", "Google Cloud", "US"),
    ("AS8075", "Microsoft Azure", "US"),
    ("AS14061", "DigitalOcean", "US"),
    ("AS16276", "OVH", "FR"),
    ("AS24940", "Hetzner", "DE"),
    ("AS396982", "Google Cloud", "US"),
    ("AS63949", "Linode", "US"),
    ("AS20473", "Choopa/Vultr", "US"),
]

# ASNs belonging to commercial residential-proxy services. These show up
# in real traffic too (they often look like mobile or small consumer ISPs
# at first glance), but their concentration in your logs is itself a
# signal worth paying attention to.
RESIDENTIAL_PROXY_ASNS = [
    ("AS398823", "Bright Data exit", "US"),
    ("AS62041", "Soax exit", "US"),
    ("AS49544", "iRoyal exit", "GB"),
    ("AS208861", "Oxylabs exit", "DE"),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def fake_ip(rng: random.Random, asn_kind: str = "residential") -> str:
    """Return a non-routable, clearly-fake-looking IP for safety.
    We prefix with extra digits so accidental copy-paste does not hit a real host."""
    if asn_kind == "datacenter":
        # 5xxx.xxx style
        return f"5{rng.randint(100,255)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
    elif asn_kind == "proxy":
        return f"7{rng.randint(100,255)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
    else:
        return f"1{rng.randint(100,255)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"


def build_headers(profile: Dict[str, Any], host: str, referer: Optional[str], cookies: List[str]) -> str:
    """Build a JSON-serialized header dict that preserves insertion order from the profile."""
    headers = {}
    for h in profile["header_order"]:
        if h == "host":
            headers["Host"] = host
        elif h == "user-agent":
            headers["User-Agent"] = profile["user_agent"]
        elif h == "accept":
            headers["Accept"] = "text/html,application/json;q=0.9,*/*;q=0.8"
        elif h == "accept-language":
            headers["Accept-Language"] = "en-US,en;q=0.9"
        elif h == "accept-encoding":
            headers["Accept-Encoding"] = "gzip, deflate, br"
        elif h == "referer" and referer:
            headers["Referer"] = referer
        elif h == "cookie" and cookies:
            headers["Cookie"] = "; ".join(f"{c}=v" for c in cookies)
        elif h == "connection":
            headers["Connection"] = "keep-alive"
        elif h == "sec-ch-ua":
            headers["Sec-Ch-Ua"] = '"Chromium";v="124", "Not-A.Brand";v="99"'
        elif h == "sec-ch-ua-mobile":
            headers["Sec-Ch-Ua-Mobile"] = "?0"
        elif h == "sec-ch-ua-platform":
            headers["Sec-Ch-Ua-Platform"] = '"Windows"'
    return json.dumps(headers)


# ---------------------------------------------------------------------------
# Personas
# ---------------------------------------------------------------------------

@dataclass
class GeneratedRequest:
    timestamp: str
    uri: str
    user_id: str
    ip: str
    asn: str
    request_headers: str
    request_cookie_names: str
    ja4: str
    user_agent: str
    parameters: str
    response_code: int
    response_content_size: int


def gen_casual_human(rng: random.Random, cfg: Dict[str, Any]) -> List[GeneratedRequest]:
    """Casual web/mobile user. 1-5 short browsing sessions per day, modest depth."""
    requests: List[GeneratedRequest] = []
    profile_key = rng.choices(
        ["chrome_android_mobile", "safari_ios_mobile", "chrome_win_desktop",
         "safari_mac_desktop", "firefox_desktop"],
        weights=[3, 3, 2, 1, 1], k=1
    )[0]
    profile = CLIENT_PROFILES[profile_key]
    asn_tuple = rng.choice(RESIDENTIAL_ASNS)
    asn = asn_tuple[0]
    user_id = cfg.get("user_id", f"user_{rng.randint(1, 50000)}")
    base_date = cfg["base_date"]
    host = cfg.get("host", "web.phantomfeed.io")

    session_count = rng.randint(1, 5)
    for _ in range(session_count):
        # Each session: 3-25 requests over 2-15 minutes
        session_start = base_date + timedelta(
            seconds=rng.randint(0, 86400)
        )
        ip = fake_ip(rng, "residential")
        n_requests = rng.randint(3, 25)
        t = session_start
        last_uri = None
        for i in range(n_requests):
            t = t + timedelta(seconds=rng.randint(2, 60))
            if t > base_date + timedelta(days=1):
                break
            uri_template = rng.choices(
                [
                    "/feed", "/feed?cursor={cursor}",
                    "/u/{u}", "/u/{u}/posts", "/u/{u}/followers",
                    "/p/{p}", "/p/{p}/comments",
                    "/groups/{g}", "/groups/{g}/posts",
                    "/notifications", "/messages", "/search?q={q}",
                ],
                weights=[10, 6, 5, 3, 1, 7, 4, 2, 2, 2, 2, 1], k=1
            )[0]
            uri = uri_template.format(
                cursor=rng.randint(0, 50),
                u=f"user_{rng.randint(1, 50000)}",
                p=f"post_{rng.randint(1, 200000)}",
                g=f"group_{rng.randint(1, 1500)}",
                q=rng.choice(["news", "music", "gaming", "tech", "art"])
            )
            full_uri = f"https://{host}{uri}"
            headers = build_headers(profile, host, last_uri, profile["cookies"])
            requests.append(GeneratedRequest(
                timestamp=t.isoformat(),
                uri=full_uri,
                user_id=user_id,
                ip=ip,
                asn=asn,
                request_headers=headers,
                request_cookie_names=",".join(profile["cookies"]),
                ja4=profile["ja4"],
                user_agent=profile["user_agent"],
                parameters="",
                response_code=200 if rng.random() > 0.03 else rng.choice([302, 304, 404]),
                response_content_size=rng.randint(800, 18000)
            ))
            last_uri = full_uri
    return requests


def gen_power_user(rng: random.Random, cfg: Dict[str, Any]) -> List[GeneratedRequest]:
    """Heavy user: longer sessions, more requests, may use multiple devices.
       This is the FALSE POSITIVE TRAP — looks scraper-ish on raw volume."""
    requests: List[GeneratedRequest] = []
    user_id = cfg.get("user_id", f"user_{rng.randint(1, 50000)}")
    base_date = cfg["base_date"]
    host = cfg.get("host", "web.phantomfeed.io")
    # Two devices: mobile + desktop
    devices = [
        (CLIENT_PROFILES["chrome_android_mobile"], rng.choice(RESIDENTIAL_ASNS)),
        (CLIENT_PROFILES["chrome_win_desktop"], rng.choice(RESIDENTIAL_ASNS)),
    ]
    for profile, asn_tuple in devices:
        asn = asn_tuple[0]
        ip = fake_ip(rng, "residential")
        # 4-8 long sessions
        for _ in range(rng.randint(4, 8)):
            session_start = base_date + timedelta(seconds=rng.randint(0, 86400))
            n_requests = rng.randint(40, 150)
            t = session_start
            last_uri = None
            for _ in range(n_requests):
                t = t + timedelta(seconds=rng.randint(1, 20))
                if t > base_date + timedelta(days=1):
                    break
                uri_template = rng.choice([
                    "/feed", "/feed?cursor={cursor}",
                    "/u/{u}", "/u/{u}/posts", "/p/{p}/comments",
                    "/groups/{g}", "/groups/{g}/posts", "/notifications",
                    "/messages", "/search?q={q}", "/explore"
                ])
                uri = uri_template.format(
                    cursor=rng.randint(0, 200),
                    u=f"user_{rng.randint(1, 50000)}",
                    p=f"post_{rng.randint(1, 200000)}",
                    g=f"group_{rng.randint(1, 1500)}",
                    q=rng.choice(["news", "music", "gaming"])
                )
                full_uri = f"https://{host}{uri}"
                headers = build_headers(profile, host, last_uri, profile["cookies"])
                requests.append(GeneratedRequest(
                    timestamp=t.isoformat(), uri=full_uri, user_id=user_id, ip=ip, asn=asn,
                    request_headers=headers, request_cookie_names=",".join(profile["cookies"]),
                    ja4=profile["ja4"], user_agent=profile["user_agent"], parameters="",
                    response_code=200 if rng.random() > 0.04 else rng.choice([302, 304, 404]),
                    response_content_size=rng.randint(800, 18000)
                ))
                last_uri = full_uri
    return requests


def gen_partner_api(rng: random.Random, cfg: Dict[str, Any]) -> List[GeneratedRequest]:
    """Sanctioned partner: high volume, narrow endpoints, but consistent and labeled
       with partner cookies. Distinguishable from scraper by header/cookie state."""
    requests: List[GeneratedRequest] = []
    base_date = cfg["base_date"]
    host = cfg.get("host", "web.phantomfeed.io")
    # Partner integrations have a dedicated User-Agent and a labeled
    # header set. Real partners declare themselves, which is how you
    # distinguish them from clients that are pretending to be partners.
    profile = {
        "ja4": "t13d2014h2_b73c8bf75bb1_a14b5e2c8d99",
        "user_agent": cfg.get("user_agent", "PhantomFeedPartner/2.4 (+partners.phantomfeed.io)"),
        "cookies": ["partner_id", "partner_session"],
        "header_order": ["host", "user-agent", "accept", "accept-encoding",
                         "cookie", "authorization"],
    }
    asn = cfg.get("asn", "AS14618")
    ip = cfg.get("ip", fake_ip(rng, "datacenter"))
    partner_id = cfg.get("partner_id", "partner_acme")
    # Mid-volume rate, ~3000 requests/day
    n_requests = cfg.get("daily_requests", rng.randint(2500, 4000))
    for i in range(n_requests):
        offset = (86400 / n_requests) * i + rng.uniform(-5, 5)
        t = base_date + timedelta(seconds=max(0, offset))
        # Partners typically hit specific allowed endpoints
        uri = rng.choice([
            f"/api/partner/v2/feed?limit=50",
            f"/api/partner/v2/users/lookup?id=user_{rng.randint(1,50000)}",
            f"/api/partner/v2/analytics/daily",
        ])
        full_uri = f"https://{host}{uri}"
        headers = build_headers(profile, host, None, profile["cookies"])
        requests.append(GeneratedRequest(
            timestamp=t.isoformat(), uri=full_uri,
            user_id="0",  # partner API isn't user-authenticated in this model
            ip=ip, asn=asn,
            request_headers=headers,
            request_cookie_names=",".join(profile["cookies"]),
            ja4=profile["ja4"], user_agent=profile["user_agent"],
            parameters=uri.split("?", 1)[1] if "?" in uri else "",
            response_code=200 if rng.random() > 0.01 else rng.choice([429, 503]),
            response_content_size=rng.randint(5000, 60000)
        ))
    return requests


def gen_distributed_scraper(rng: random.Random, cfg: Dict[str, Any]) -> List[GeneratedRequest]:
    """One of the persona generators. Walks an endpoint template across a
    rotating IP pool. The other fields (JA4, UA, header order) stay
    consistent across the rotation — which is part of what the persona
    is supposed to look like in the data."""
    requests: List[GeneratedRequest] = []
    base_date = cfg["base_date"]
    host = cfg.get("host", "web.phantomfeed.io")
    profile_key = cfg.get("profile", "curl_impersonate_chrome")
    profile = CLIENT_PROFILES[profile_key]
    asn_pool = cfg.get("asn_pool", "proxy")
    asn_sources = RESIDENTIAL_PROXY_ASNS if asn_pool == "proxy" else DATACENTER_ASNS
    proxy_pool_size = cfg.get("proxy_pool_size", 600)
    target_pattern = cfg.get("target_pattern", "/u/{u}")
    enumeration_range = cfg.get("enumeration_range", (1, 80000))
    requests_per_minute = cfg.get("rate_per_minute", 35)
    duration_minutes = cfg.get("duration_minutes", 1200)  # 20 hours

    # Pre-allocate IPs in the proxy pool
    proxy_ips = [(fake_ip(rng, "proxy"), rng.choice(asn_sources)[0]) for _ in range(proxy_pool_size)]

    start = base_date + timedelta(seconds=rng.randint(0, 3600))
    total_requests = requests_per_minute * duration_minutes
    enum_start, enum_end = enumeration_range

    for i in range(total_requests):
        t = start + timedelta(seconds=(60.0 / requests_per_minute) * i + rng.uniform(-0.5, 0.5))
        if t > base_date + timedelta(days=1):
            break
        ip, asn = rng.choice(proxy_ips)
        enum_val = enum_start + (i % (enum_end - enum_start))  # sequential walk
        uri = target_pattern.format(u=f"user_{enum_val}", p=f"post_{enum_val}", g=f"group_{enum_val}")
        full_uri = f"https://{host}{uri}"
        headers = build_headers(profile, host, None, profile["cookies"])
        requests.append(GeneratedRequest(
            timestamp=t.isoformat(), uri=full_uri,
            user_id="0",
            ip=ip, asn=asn,
            request_headers=headers,
            request_cookie_names=",".join(profile["cookies"]),
            ja4=profile["ja4"], user_agent=profile["user_agent"],
            parameters="",
            response_code=200 if rng.random() > 0.02 else rng.choice([404, 429]),
            response_content_size=rng.randint(2400, 5200)  # consistent = same template
        ))
    return requests


# ---------------------------------------------------------------------------
# Scenario driver
# ---------------------------------------------------------------------------

def build_scenario(config: Dict[str, Any], out_db_path: str, answers_path: str) -> Dict[str, Any]:
    seed = config.get("seed", 1337)
    rng = random.Random(seed)
    base_date = datetime.fromisoformat(config.get("base_date", "2025-11-03T00:00:00"))
    table_name = config["table_name"]
    schema_columns = config["columns"]
    host = config.get("host", "web.phantomfeed.io")

    all_requests: List[GeneratedRequest] = []
    ground_truth: Dict[str, Any] = {"campaign": [], "noise_personas": []}

    for persona_cfg in config["personas"]:
        kind = persona_cfg["kind"]
        count = persona_cfg.get("count", 1)
        gen_cfg_base = dict(persona_cfg.get("config", {}))
        gen_cfg_base.setdefault("base_date", base_date)
        gen_cfg_base.setdefault("host", host)

        for i in range(count):
            cfg_i = dict(gen_cfg_base)
            cfg_i.setdefault("user_id", f"user_{rng.randint(1, 50000)}")
            if kind == "casual_human":
                all_requests.extend(gen_casual_human(rng, cfg_i))
            elif kind == "power_user":
                all_requests.extend(gen_power_user(rng, cfg_i))
            elif kind == "partner_api":
                all_requests.extend(gen_partner_api(rng, cfg_i))
            elif kind == "distributed_scraper":
                all_requests.extend(gen_distributed_scraper(rng, cfg_i))
                ground_truth["campaign"].append({
                    "kind": kind,
                    "config": {k: v for k, v in cfg_i.items() if k != "base_date"},
                    "signals": [
                        "JA4 fingerprint identical across hundreds of IPs",
                        "Sequential enumeration of an ID space",
                        "Missing session cookies (no _fbp, csrftoken, session_id)",
                        "No referer chain",
                        "Consistent response sizes (template pages)",
                    ],
                })
            else:
                raise ValueError(f"Unknown persona kind: {kind}")
        if kind != "distributed_scraper":
            ground_truth["noise_personas"].append({"kind": kind, "count": count})

    print(f"Generated {len(all_requests):,} requests total.")

    # Shuffle to interleave personas
    rng.shuffle(all_requests)

    # Write SQLite
    if os.path.exists(out_db_path):
        os.remove(out_db_path)
    con = sqlite3.connect(out_db_path)
    cur = con.cursor()
    col_defs = ", ".join(f'"{c["name"]}" {c["type"]}' for c in schema_columns)
    cur.execute(f"CREATE TABLE {table_name} ({col_defs})")
    col_names = [c["name"] for c in schema_columns]
    placeholders = ",".join("?" for _ in col_names)
    insert_sql = f"INSERT INTO {table_name} ({','.join(col_names)}) VALUES ({placeholders})"

    rows_to_insert = []
    for r in all_requests:
        row = {
            "timestamp": r.timestamp, "uri": r.uri, "userID": r.user_id, "IP": r.ip,
            "ASN": r.asn, "requestHeaders": r.request_headers,
            "requestCookieNames": r.request_cookie_names, "JA4": r.ja4,
            "userAgent": r.user_agent, "parameters": r.parameters,
            "responseCode": r.response_code, "responseContentSize": r.response_content_size,
            # Optional columns
            "endpointKey": r.uri.split("?")[0].split("//", 1)[-1].split("/", 1)[-1] if "//" in r.uri else r.uri,
            "authStatus": "logged_in" if r.user_id and r.user_id != "0" else "logged_out",
            "serverLocal": "iad1",
        }
        rows_to_insert.append(tuple(row[c] for c in col_names))

    cur.executemany(insert_sql, rows_to_insert)
    con.commit()
    cur.execute("VACUUM")
    con.close()

    # Write the ground-truth labels to a separate JSON file. Keeping
    # these out of the dataset itself means investigators looking at the
    # data don't accidentally see the answers.
    with open(answers_path, "w") as f:
        json.dump({
            "scenario_id": config.get("id"),
            "seed": seed,
            "row_count": len(all_requests),
            "base_date": base_date.isoformat(),
            "ground_truth": ground_truth,
        }, f, indent=2, default=str)

    return {"rows": len(all_requests), "ground_truth": ground_truth}


# ---------------------------------------------------------------------------
# Built-in scenario configurations
# ---------------------------------------------------------------------------

LOGGED_OUT_SCENARIO = {
    "id": "01-logged-out-scrape",
    "seed": 20260101,
    "base_date": "2026-03-15T00:00:00",
    "host": "web.phantomfeed.io",
    "table_name": "phantomfeed_logs_logged_out",
    "columns": [
        {"name": "timestamp", "type": "TEXT"},
        {"name": "uri", "type": "TEXT"},
        {"name": "userID", "type": "TEXT"},
        {"name": "IP", "type": "TEXT"},
        {"name": "ASN", "type": "TEXT"},
        {"name": "requestHeaders", "type": "TEXT"},
        {"name": "requestCookieNames", "type": "TEXT"},
        {"name": "JA4", "type": "TEXT"},
        {"name": "userAgent", "type": "TEXT"},
        {"name": "parameters", "type": "TEXT"},
        {"name": "responseCode", "type": "INTEGER"},
        {"name": "responseContentSize", "type": "INTEGER"},
        {"name": "endpointKey", "type": "TEXT"},
        {"name": "authStatus", "type": "TEXT"},
        {"name": "serverLocal", "type": "TEXT"},
    ],
    "personas": [
        # Noise: casual humans (most traffic)
        {"kind": "casual_human", "count": 2500},
        # Noise: a few power users — heavy but legitimate
        {"kind": "power_user", "count": 25},
        # Noise: legitimate partner integration — looks high-volume but is fine
        {
            "kind": "partner_api",
            "count": 1,
            "config": {
                "partner_id": "partner_acme",
                "ip": "5198.51.100.10",
                "asn": "AS14618",
                "daily_requests": 3200,
                "user_agent": "PhantomFeedPartner/2.4 (+partners.phantomfeed.io)",
            },
        },
        # Distributed-scraper persona — config-driven persona, see the
        # gen_distributed_scraper function for what this actually generates.
        {
            "kind": "distributed_scraper",
            "count": 1,
            "config": {
                "profile": "curl_impersonate_chrome",
                "proxy_pool_size": 600,
                "asn_pool": "proxy",
                "target_pattern": "/u/{u}",
                "enumeration_range": (1, 50000),
                "rate_per_minute": 30,
                "duration_minutes": 1200,
            },
        },
    ],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", help="Built-in scenario id, or path to config JSON",
                    default="01-logged-out-scrape")
    ap.add_argument("--out", default="data.db", help="Output SQLite path")
    ap.add_argument("--gzip", action="store_true", help="Also write .db.gz alongside")
    ap.add_argument("--answers", help="Path for ground-truth JSON",
                    default=None)
    args = ap.parse_args()

    if args.scenario == "01-logged-out-scrape":
        cfg = LOGGED_OUT_SCENARIO
    else:
        with open(args.scenario) as f:
            cfg = json.load(f)

    answers_path = args.answers or args.out.replace(".db", "") + ".answers.json"
    result = build_scenario(cfg, args.out, answers_path)
    print(f"Wrote DB: {args.out} ({os.path.getsize(args.out)/1024/1024:.1f} MB)")
    print(f"Wrote ground truth: {answers_path}")

    if args.gzip:
        gz_path = args.out + ".gz"
        with open(args.out, "rb") as f_in, gzip.open(gz_path, "wb", compresslevel=9) as f_out:
            shutil.copyfileobj(f_in, f_out)
        print(f"Wrote gzipped: {gz_path} ({os.path.getsize(gz_path)/1024/1024:.1f} MB)")

    return result


if __name__ == "__main__":
    main()
