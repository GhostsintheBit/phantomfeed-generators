"""
Living Investigation Scenario Generator (Scenario 04)
======================================================
Builds the 30-day dataset for the Living Investigation scenario. The
data covers a multi-week window in which several things change over
time — defenses come online, traffic patterns shift, some endpoints
behave differently in some weeks than others. Investigators are meant
to reconstruct what happened from the logs alone.

The interesting part of this scenario is not "find the bad actor."
It's "reconstruct the timeline of what defenders did, what attackers
did in response, and which moves cost the attacker the most." So the
data is structured as a phased timeline where each phase has its own
shape, and the boundaries between phases are visible if you look at
the right aggregates.

A steady stream of background traffic from real-looking users and
partner integrations runs across the full 30 days, so the
interesting traffic has noise to hide in.

Ground-truth labels (which days correspond to which phases, etc.) are
written to a separate JSON file at generation time and are not bundled
into the public dataset.

Dependencies: stdlib only.
"""

from __future__ import annotations
import argparse, gzip, json, os, random, shutil, sqlite3
from datetime import datetime, timedelta
from typing import List, Tuple


# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

CLIENT_PROFILES = {
    "chrome_win": {
        "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
        "ua":  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    },
    "chrome_android": {
        "ja4": "t13d1516h2_8daaf6152771_e7c285222651",
        "ua":  "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    },
    "safari_ios": {
        "ja4": "t13d1715h2_5b57614c22b0_8aab2f43b03e",
        "ua":  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    },
    "safari_mac": {
        "ja4": "t13d1715h2_5b57614c22b0_3a14a5d6f25b",
        "ua":  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    },
    "firefox": {
        "ja4": "t13d1717h2_5b57614c22b0_93c746dc12af",
        "ua":  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    },
    "python_requests": {
        "ja4": "t12d460900_b73c8bf75bb1_46e7e9700aaf",
        "ua":  "python-requests/2.31.0",
    },
    "curl_impersonate_chrome": {
        # Same JA4 as real Chrome
        "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
        "ua":  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    },
}

RESIDENTIAL_ASNS = [
    ("AS7922", "Comcast"), ("AS7018", "AT&T"), ("AS22394", "Verizon Wireless"),
    ("AS21928", "T-Mobile US"), ("AS20057", "AT&T Mobility"), ("AS33363", "Bright House"),
    ("AS5089", "Virgin Media"), ("AS3320", "Deutsche Telekom"), ("AS2516", "KDDI"),
    ("AS3215", "Orange FR"),
]
DATACENTER_ASNS = [
    ("AS14618", "Amazon"), ("AS16509", "Amazon"), ("AS15169", "Google"),
    ("AS8075", "Microsoft"), ("AS14061", "DigitalOcean"), ("AS16276", "OVH"),
    ("AS24940", "Hetzner"),
]
RESIDENTIAL_PROXY_ASNS = [
    ("AS398823", "Bright Data exit"), ("AS62041", "Soax exit"),
    ("AS49544", "iRoyal exit"), ("AS208861", "Oxylabs exit"),
]


def fake_ip(rng: random.Random, kind: str) -> str:
    if kind == "datacenter":
        return f"5{rng.randint(100,255)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
    elif kind == "proxy":
        return f"7{rng.randint(100,255)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
    return f"1{rng.randint(100,255)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

COLUMNS = [
    ("timestamp", "TEXT"),
    ("uri", "TEXT"),
    ("userID", "TEXT"),
    ("IP", "TEXT"),
    ("ASN", "TEXT"),
    ("ja4", "TEXT"),
    ("userAgent", "TEXT"),
    ("requestCookieNames", "TEXT"),
    ("responseCode", "INTEGER"),
    ("responseBytes", "INTEGER"),
    ("endpointCategory", "TEXT"),
    ("phaseTag", "TEXT"),
]

PRIMARY_TABLE = "access_logs"


# ---------------------------------------------------------------------------
# Background traffic
# ---------------------------------------------------------------------------

def gen_background_day(rng: random.Random, day: int, base_date: datetime) -> List[tuple]:
    """Realistic background user traffic: ~3000 requests/day across many users."""
    rows = []
    n_sessions = rng.randint(180, 280)
    for _ in range(n_sessions):
        profile_key = rng.choices(
            ["chrome_android", "safari_ios", "chrome_win", "safari_mac", "firefox"],
            weights=[3, 3, 2, 1, 1], k=1
        )[0]
        p = CLIENT_PROFILES[profile_key]
        asn = rng.choice(RESIDENTIAL_ASNS)[0]
        ip = fake_ip(rng, "residential")
        user_id = f"user_{rng.randint(1, 80000)}"
        cookies = "_fbp,ab_test_bucket,csrftoken,session_id"
        session_start = base_date + timedelta(days=day, seconds=rng.randint(0, 86400))
        n_requests = rng.randint(3, 18)
        for i in range(n_requests):
            t = session_start + timedelta(seconds=i * rng.randint(3, 45))
            uri = rng.choice([
                "/feed", "/feed?cursor=20", "/u/me", "/u/me/posts",
                f"/u/user_{rng.randint(1,80000)}", f"/p/post_{rng.randint(1,200000)}",
                "/notifications", "/messages", "/explore",
                f"/api/v1/profiles/user_{rng.randint(1,80000)}",
            ])
            full_uri = f"https://api.phantomfeed.io{uri}"
            rows.append((
                t.isoformat(), full_uri, user_id, ip, asn,
                p["ja4"], p["ua"], cookies,
                200 if rng.random() > 0.03 else rng.choice([302, 304, 404]),
                rng.randint(1500, 18000),
                "user_browse",
                "background",
            ))
    return rows


# ---------------------------------------------------------------------------
# Phase-driven traffic generation
# ---------------------------------------------------------------------------
# Each "phase" represents a window in the timeline with its own
# behavioral model — different client profile, different IP space,
# different endpoint shapes, different reaction to whatever defense
# is in place for that window. The function below dispatches on phase
# name and returns the rows for one day in that phase.

def gen_phase_rows(rng: random.Random, day: int, base_date: datetime,
                   phase: str, defense: str, attacker_state: dict) -> List[tuple]:
    """Generate one day of traffic for whichever phase we're in."""
    rows = []
    target_template = "/api/v1/profiles/user_{n}"
    day_start = base_date + timedelta(days=day)

    if phase == "p1_naive_scrape":
        # Phase 1 traffic shape.
        p = CLIENT_PROFILES["python_requests"]
        asn = "AS14061"  # DigitalOcean
        ip = "5198.51.100.10"
        # 1500 requests per day
        n = 1500
        for i in range(n):
            t = day_start + timedelta(seconds=int(86400 * i / n) + rng.uniform(-1, 1))
            n_val = (day * 1000) + i  # sequential walk
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            # Defense: from minute 0 of day 1, per-IP rate limit triggers at 50/min
            # We'll approximate by saying 80% get 429 after the first ~500 requests of the day
            code = 200
            if defense in ("per_ip_ratelimit",):
                if i > 400 and rng.random() < 0.80:
                    code = 429
            rows.append((
                t.isoformat(), uri, "0", ip, asn,
                p["ja4"], p["ua"], "",  # no cookies
                code,
                rng.randint(800, 2400) if code == 200 else rng.randint(120, 400),
                "api_profile_lookup",
                "p1_naive",
            ))

    elif phase == "p2_proxy_pivot":
        # Phase 2 traffic shape.
        p = CLIENT_PROFILES["python_requests"]
        if "proxy_ips_p2" not in attacker_state:
            attacker_state["proxy_ips_p2"] = [
                (fake_ip(rng, "proxy"), rng.choice(RESIDENTIAL_PROXY_ASNS)[0])
                for _ in range(400)
            ]
        ips = attacker_state["proxy_ips_p2"]
        n = 2200
        for i in range(n):
            t = day_start + timedelta(seconds=int(86400 * i / n) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            n_val = (day * 1100) + i
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            # Per-IP rate limit no longer effective at distributed scale
            code = 200 if rng.random() > 0.02 else 404
            rows.append((
                t.isoformat(), uri, "0", ip, asn,
                p["ja4"], p["ua"], "",
                code,
                rng.randint(800, 2400) if code == 200 else rng.randint(120, 400),
                "api_profile_lookup",
                "p2_proxy_pivot",
            ))

    elif phase == "p3_ja4_blocked":
        # Phase 3 traffic shape.
        p = CLIENT_PROFILES["python_requests"]
        if "proxy_ips_p2" not in attacker_state:
            attacker_state["proxy_ips_p2"] = [
                (fake_ip(rng, "proxy"), rng.choice(RESIDENTIAL_PROXY_ASNS)[0])
                for _ in range(400)
            ]
        ips = attacker_state["proxy_ips_p2"]
        # Day 7: still trying, all 403. Day 8: same. Day 9: rare retries, give up.
        n = 1800 if day == 7 else 1200 if day == 8 else 200
        for i in range(n):
            t = day_start + timedelta(seconds=int(86400 * i / max(n,1)) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            n_val = (day * 1000) + i
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            # JA4 blocked: 403
            rows.append((
                t.isoformat(), uri, "0", ip, asn,
                p["ja4"], p["ua"], "",
                403,
                240,
                "api_profile_lookup",
                "p3_ja4_blocked",
            ))

    elif phase == "p4_impersonate":
        # Phase 4 traffic shape.
        p = CLIENT_PROFILES["curl_impersonate_chrome"]
        if "proxy_ips_p4" not in attacker_state:
            attacker_state["proxy_ips_p4"] = [
                (fake_ip(rng, "proxy"), rng.choice(RESIDENTIAL_PROXY_ASNS)[0])
                for _ in range(600)
            ]
        ips = attacker_state["proxy_ips_p4"]
        n = 3500  # ramp higher than ever
        for i in range(n):
            t = day_start + timedelta(seconds=int(86400 * i / n) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            n_val = (day * 1300) + i
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            code = 200 if rng.random() > 0.02 else rng.choice([404, 503])
            rows.append((
                t.isoformat(), uri, "0", ip, asn,
                p["ja4"], p["ua"], "",
                code,
                rng.randint(800, 2400) if code == 200 else rng.randint(120, 400),
                "api_profile_lookup",
                "p4_impersonate",
            ))

    elif phase == "p5_cookie_required":
        # Phase 5 traffic shape.
        p = CLIENT_PROFILES["curl_impersonate_chrome"]
        if "proxy_ips_p4" not in attacker_state:
            attacker_state["proxy_ips_p4"] = [
                (fake_ip(rng, "proxy"), rng.choice(RESIDENTIAL_PROXY_ASNS)[0])
                for _ in range(600)
            ]
        ips = attacker_state["proxy_ips_p4"]
        # Day 14-15: still trying. Day 16-17: tapering off, regrouping.
        n = 2400 if day in (14, 15) else 700 if day == 16 else 200
        for i in range(n):
            t = day_start + timedelta(seconds=int(86400 * i / max(n,1)) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            n_val = (day * 1200) + i
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            # Cookie required → 403 for cookie-less traffic
            rows.append((
                t.isoformat(), uri, "0", ip, asn,
                p["ja4"], p["ua"], "",
                403,
                240,
                "api_profile_lookup",
                "p5_cookie_required",
            ))

    elif phase == "p6_account_walk":
        # Phase 6 traffic shape.
        p = CLIENT_PROFILES["curl_impersonate_chrome"]
        if "proxy_ips_p6" not in attacker_state:
            attacker_state["proxy_ips_p6"] = [
                (fake_ip(rng, "proxy"), rng.choice(RESIDENTIAL_PROXY_ASNS)[0])
                for _ in range(800)
            ]
            attacker_state["fake_accounts"] = [
                f"user_{900000 + i}" for i in range(2000)
            ]
        ips = attacker_state["proxy_ips_p6"]
        accounts = attacker_state["fake_accounts"]

        # First, account creation traffic on day 18 (ramp), 19 (peak), 20 (tail), 21 (sparse)
        creation_count = 1200 if day == 18 else 600 if day == 19 else 150 if day == 20 else 30
        for i in range(creation_count):
            t = day_start + timedelta(seconds=int(86400 * i / max(creation_count,1)) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            rows.append((
                t.isoformat(),
                "https://api.phantomfeed.io/api/v1/accounts/register",
                "0", ip, asn,
                p["ja4"], p["ua"], "",  # no cookies on register itself
                201,  # created
                420,
                "account_register",
                "p6_account_walk",
            ))
        # Then login + endpoint walks using those accounts
        n = 2800 if day == 18 else 3400 if day == 19 else 3200 if day == 20 else 2400
        # Uniform low cookie set — every fake account has the same 2 cookies, missing the
        # _fbp tracker that real browsers always have.
        anomalous_cookies = "csrftoken,session_id"
        for i in range(n):
            t = day_start + timedelta(seconds=int(86400 * i / n) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            user_id = rng.choice(accounts)
            n_val = (day * 1500) + i
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            code = 200 if rng.random() > 0.02 else 404
            rows.append((
                t.isoformat(), uri, user_id, ip, asn,
                p["ja4"], p["ua"], anomalous_cookies,
                code,
                rng.randint(800, 2400) if code == 200 else rng.randint(120, 400),
                "api_profile_lookup",
                "p6_account_walk",
            ))

    elif phase == "p7_captcha_wall":
        # Phase 7 traffic shape.
        # Existing accounts being suspended → their requests return 401.
        p = CLIENT_PROFILES["curl_impersonate_chrome"]
        if "proxy_ips_p6" not in attacker_state:
            attacker_state["proxy_ips_p6"] = [
                (fake_ip(rng, "proxy"), rng.choice(RESIDENTIAL_PROXY_ASNS)[0])
                for _ in range(800)
            ]
        if "fake_accounts" not in attacker_state:
            attacker_state["fake_accounts"] = [f"user_{900000 + i}" for i in range(2000)]
        ips = attacker_state["proxy_ips_p6"]
        accounts = attacker_state["fake_accounts"]

        # Account registration attempts that get hit by captcha (403)
        cap_count = 800 if day == 22 else 400 if day == 23 else 150
        for i in range(cap_count):
            t = day_start + timedelta(seconds=int(86400 * i / max(cap_count,1)) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            rows.append((
                t.isoformat(),
                "https://api.phantomfeed.io/api/v1/accounts/register",
                "0", ip, asn,
                p["ja4"], p["ua"], "",
                403,  # captcha
                380,
                "account_register",
                "p7_captcha_wall",
            ))

        # Existing accounts being suspended — 401s
        susp_count = 1800 if day == 22 else 1000 if day == 23 else 400 if day == 24 else 120
        anomalous_cookies = "csrftoken,session_id"
        for i in range(susp_count):
            t = day_start + timedelta(seconds=int(86400 * i / max(susp_count,1)) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            user_id = rng.choice(accounts)
            n_val = (day * 1500) + i
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            rows.append((
                t.isoformat(), uri, user_id, ip, asn,
                p["ja4"], p["ua"], anomalous_cookies,
                401,  # session invalidated
                280,
                "api_profile_lookup",
                "p7_captcha_wall",
            ))

    elif phase == "p8_captcha_solve":
        # Phase 8 traffic shape.
        # Volume drops to ~10% of peak.
        p = CLIENT_PROFILES["curl_impersonate_chrome"]
        if "proxy_ips_p8" not in attacker_state:
            attacker_state["proxy_ips_p8"] = [
                (fake_ip(rng, "proxy"), rng.choice(RESIDENTIAL_PROXY_ASNS)[0])
                for _ in range(600)
            ]
            attacker_state["new_accounts_p8"] = []
        ips = attacker_state["proxy_ips_p8"]

        # New accounts created via captcha solver, sparse
        new_creation = 30 if day == 26 else 40 if day == 27 else 60 if day == 28 else 80
        for i in range(new_creation):
            t = day_start + timedelta(seconds=int(86400 * i / max(new_creation,1)) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            new_acct = f"user_{950000 + len(attacker_state['new_accounts_p8'])}"
            attacker_state["new_accounts_p8"].append(new_acct)
            rows.append((
                t.isoformat(),
                "https://api.phantomfeed.io/api/v1/accounts/register",
                "0", ip, asn,
                p["ja4"], p["ua"], "",
                201,
                420,
                "account_register",
                "p8_captcha_solve",
            ))
        # Endpoint walks at ~10% of peak
        n = 350 if day == 26 else 500 if day == 27 else 700 if day == 28 else 900
        accounts = attacker_state["new_accounts_p8"] or ["user_950000"]
        anomalous_cookies = "csrftoken,session_id"
        for i in range(n):
            t = day_start + timedelta(seconds=int(86400 * i / n) + rng.uniform(-2, 2))
            ip, asn = rng.choice(ips)
            user_id = rng.choice(accounts)
            n_val = (day * 1800) + i
            uri = f"https://api.phantomfeed.io{target_template.format(n=n_val)}"
            code = 200 if rng.random() > 0.02 else 404
            rows.append((
                t.isoformat(), uri, user_id, ip, asn,
                p["ja4"], p["ua"], anomalous_cookies,
                code,
                rng.randint(800, 2400) if code == 200 else rng.randint(120, 400),
                "api_profile_lookup",
                "p8_captcha_solve",
            ))

    return rows


# Day-by-day phase and defense configuration. Each entry says which
# behavioral model is active on that day and which defense (if any) is
# currently deployed. Investigators don't see this table directly — they
# infer it from the data. The phase tags do appear in the access_logs
# table as a label column for verification purposes, so investigators
# can sanity-check their reconstructed timeline against the labels once
# they're done.
DAY_TIMELINE = [
    # (day_index_0based, phase_name, defense_state)
    (0,  "p1_naive_scrape", "none"),
    (1,  "p1_naive_scrape", "per_ip_ratelimit"),
    (2,  "p1_naive_scrape", "per_ip_ratelimit"),
    (3,  "p2_proxy_pivot",  "per_ip_ratelimit"),
    (4,  "p2_proxy_pivot",  "per_ip_ratelimit"),
    (5,  "p2_proxy_pivot",  "per_ip_ratelimit"),
    (6,  "p3_ja4_blocked",  "ja4_block"),
    (7,  "p3_ja4_blocked",  "ja4_block"),
    (8,  "p3_ja4_blocked",  "ja4_block"),
    (9,  "p4_impersonate",  "ja4_block"),
    (10, "p4_impersonate",  "ja4_block"),
    (11, "p4_impersonate",  "ja4_block"),
    (12, "p4_impersonate",  "ja4_block"),
    (13, "p5_cookie_required", "cookie_required"),
    (14, "p5_cookie_required", "cookie_required"),
    (15, "p5_cookie_required", "cookie_required"),
    (16, "p5_cookie_required", "cookie_required"),
    (17, "p6_account_walk",  "cookie_required"),
    (18, "p6_account_walk",  "cookie_required"),
    (19, "p6_account_walk",  "cookie_required"),
    (20, "p6_account_walk",  "cookie_required"),
    (21, "p7_captcha_wall",  "captcha_register"),
    (22, "p7_captcha_wall",  "captcha_register"),
    (23, "p7_captcha_wall",  "captcha_register"),
    (24, "p7_captcha_wall",  "captcha_register"),
    (25, "p8_captcha_solve", "captcha_register"),
    (26, "p8_captcha_solve", "captcha_register"),
    (27, "p8_captcha_solve", "captcha_register"),
    (28, "p8_captcha_solve", "captcha_register"),
    (29, "p8_captcha_solve", "captcha_register"),
]


def build(out_db_path: str, answers_path: str, seed: int = 20260401):
    rng = random.Random(seed)
    base_date = datetime(2026, 4, 1, 0, 0, 0)

    all_rows: List[tuple] = []
    attacker_state: dict = {}

    for day_idx, phase, defense in DAY_TIMELINE:
        # Always lay down background traffic first so the phase traffic
        # has noise around it.
        all_rows.extend(gen_background_day(rng, day_idx, base_date))
        # Then the phase-specific traffic for the day.
        all_rows.extend(gen_phase_rows(rng, day_idx, base_date, phase, defense, attacker_state))

    print(f"Generated {len(all_rows):,} rows across {len(DAY_TIMELINE)} days.")

    # Shuffle so the rows aren't ordered by phase; investigators have to
    # sort by timestamp themselves.
    rng.shuffle(all_rows)

    # Write SQLite
    if os.path.exists(out_db_path):
        os.remove(out_db_path)
    con = sqlite3.connect(out_db_path)
    cur = con.cursor()

    col_defs = ", ".join(f'"{n}" {t}' for n, t in COLUMNS)
    cur.execute(f"CREATE TABLE {PRIMARY_TABLE} ({col_defs})")
    placeholders = ",".join("?" for _ in COLUMNS)
    cur.executemany(
        f"INSERT INTO {PRIMARY_TABLE} VALUES ({placeholders})",
        all_rows,
    )
    con.commit()
    cur.execute("VACUUM")
    con.close()

    print(f"Wrote DB: {out_db_path} ({os.path.getsize(out_db_path)/1024/1024:.1f} MB)")

    # ---------- Ground-truth labels ----------
    # The day-by-day phase reference for the scenario. Written to a
    # separate file at generation time, not embedded in the dataset.
    answers = {
        "scenario_id": "04-living-investigation",
        "seed": seed,
        "base_date": base_date.isoformat(),
        "n_days": len(DAY_TIMELINE),
        "phases": [
            {"days": "1-3",   "phase": "p1_naive_scrape",   "defense": "per-IP rate limit",
             "attacker_signal": "Single datacenter IP (5198.51.100.10), python-requests JA4, no cookies, sequential /api/v1/profiles/user_<N>.",
             "defense_signal": "429 responses begin to dominate after ~400 hits per day."},
            {"days": "4-6",   "phase": "p2_proxy_pivot",    "defense": "per-IP rate limit",
             "attacker_signal": "~400 residential-proxy IPs across 4 known proxy ASNs. Same python-requests JA4. Per-IP rates now below limit.",
             "defense_signal": "200 responses again. Defense ineffective."},
            {"days": "7-9",   "phase": "p3_ja4_blocked",    "defense": "JA4 fingerprint block deployed",
             "attacker_signal": "Attacker keeps trying python-requests JA4 against the proxy pool.",
             "defense_signal": "403 responses on every request bearing the python-requests JA4. Day 9 attacker activity tapers to near-zero — regrouping."},
            {"days": "10-13", "phase": "p4_impersonate",    "defense": "JA4 block (now ineffective)",
             "attacker_signal": "Attacker switches to curl-impersonate-chrome. JA4 now matches real Chrome. Volume ramps to 3500/day.",
             "defense_signal": "Highest volume of the campaign. Defense blind."},
            {"days": "14-17", "phase": "p5_cookie_required", "defense": "Cookie presence required on /api/v1/profiles/*",
             "attacker_signal": "Still curl-impersonate-chrome, still no cookies. Volume ramps then collapses as attacker realizes the new defense.",
             "defense_signal": "403 spike for cookie-less requests. By day 16 attacker activity collapses to ~700, day 17 to ~200."},
            {"days": "18-21", "phase": "p6_account_walk",   "defense": "Cookie required (now bypassed by registering accounts)",
             "attacker_signal": "Account registrations spike on day 18 (~1200). 2000 fake accounts. Login + walk traffic carries the anomalous cookie set 'csrftoken,session_id' (missing _fbp, missing ab_test_bucket).",
             "defense_signal": "Defense effective against cookie-less traffic but the attacker has cookies now. New signal: uniform low-cookie-set across all new accounts."},
            {"days": "22-25", "phase": "p7_captcha_wall",   "defense": "Account suspension + CAPTCHA on registration",
             "attacker_signal": "401s spike as suspended accounts continue to be used. 403s on /accounts/register as captcha blocks.",
             "defense_signal": "Bulk account suspension visible as 401s with the fake-account user IDs."},
            {"days": "26-30", "phase": "p8_captcha_solve",  "defense": "Captcha (now partially bypassed by solver service)",
             "attacker_signal": "Sparse new account creation (~30-80/day) via captcha-solving service. Endpoint walks at ~10% of peak.",
             "defense_signal": "Volume way down but persistent. Long tail."},
        ],
        "target_endpoint": "/api/v1/profiles/user_<N>",
        "target_template": "/api/v1/profiles/user_*",
        "background_user_count_approx": 80000,
        "key_queries_for_solving": [
            "Daily volume per phaseTag — shows the phase boundaries clearly.",
            "Daily count of responseCode by day — shows when each defense was deployed.",
            "Distinct (ja4, userAgent) pairs over time — shows attacker tool switches.",
            "Cookie state distribution per day — shows the cookie defense and the account-walk bypass.",
            "Account creation rate per day — shows the registration spike and the captcha cliff.",
        ],
    }
    with open(answers_path, "w") as f:
        json.dump(answers, f, indent=2)
    print(f"Wrote ground truth: {answers_path}")

    return all_rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data.db")
    ap.add_argument("--gzip", action="store_true")
    ap.add_argument("--answers", default=None)
    args = ap.parse_args()

    answers_path = args.answers or args.out.replace(".db", "") + ".answers.json"
    build(args.out, answers_path)

    if args.gzip:
        gz_path = args.out + ".gz"
        with open(args.out, "rb") as fin, gzip.open(gz_path, "wb", compresslevel=9) as fout:
            shutil.copyfileobj(fin, fout)
        print(f"Wrote gzipped: {gz_path} ({os.path.getsize(gz_path)/1024/1024:.1f} MB)")


if __name__ == "__main__":
    main()
