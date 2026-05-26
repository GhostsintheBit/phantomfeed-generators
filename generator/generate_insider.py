"""
Insider Investigation Scenario Generator (Scenario 03)
======================================================
Builds the multi-table SQLite database used in the credentialed
data-handling investigation. The story is intentionally not spelled out
here — that's what the scenario is for — but at a high level the data
covers a population of authenticated users over a multi-week window,
with the kind of behavioral variation real workplaces have.

Tables produced:
  - employees                Personnel directory (small company size)
  - endpoints                Internal endpoint catalog
  - data_classification      Endpoint → sensitivity label map
  - access_logs              Multi-week authenticated HTTP traffic
  - query_audit              Sampled per-query metadata

The thing investigators are looking for is in there. Whether it pops out
on the first query or the tenth depends on which signals you stack and
how patient you are with the per-actor comparisons. The data is
designed so that more than one row looks suspicious if you only glance
at it. Some of those leads are real and some are not, and figuring out
which is which is the investigation.

Ground-truth labels for the scenario are written to a separate JSON
file at generation time and are not bundled into the public dataset.

Dependencies: stdlib only.
"""

from __future__ import annotations
import argparse, gzip, json, os, random, shutil, sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Optional


# ---------------------------------------------------------------------------
# Static reference data
# ---------------------------------------------------------------------------

EMPLOYEES = [
    # (emp_id, name, team, role, hired_days_ago, status_changes)
    # status_changes: list of (day, event, detail)
    ("emp_001", "Alex Chen", "data_science", "senior_engineer", 720, []),
    ("emp_002", "Bria Patel", "data_science", "senior_engineer", 540, []),
    ("emp_003", "Carlos Reyes", "data_science", "manager", 1100, []),
    ("emp_004", "Diana Wu", "data_science", "engineer", 400, []),
    ("emp_005", "Ethan Brooks", "data_science", "engineer", 380, []),
    ("emp_006", "Farah Mahmood", "data_science", "engineer", 250, []),
    ("emp_007", "Gabriel Lopez", "data_science", "engineer", 200, []),
    ("emp_008", "Hana Tanaka", "data_science", "engineer", 800, []),
    ("emp_009", "Ivan Kuznetsov", "data_science", "intern", 90, []),
    ("emp_010", "Julie Anderson", "data_science", "intern", 80, []),

    ("emp_011", "Kai Mendoza", "trust_safety", "engineer", 600,
     [(38, "team_change", "moved from data_science → trust_safety")]),
    ("emp_012", "Lena Schmidt", "trust_safety", "senior_engineer", 1200, []),
    ("emp_013", "Marcus Webb", "trust_safety", "manager", 1500, []),
    ("emp_014", "Naomi Park", "trust_safety", "engineer", 700, []),
    ("emp_015", "Omar Hassan", "trust_safety", "engineer", 320, []),

    ("emp_016", "Priya Iyer", "ml_platform", "senior_engineer", 950, []),
    ("emp_017", "Quentin Ross", "ml_platform", "engineer", 480, []),
    ("emp_018", "Rachel Gold", "ml_platform", "engineer", 460, []),
    ("emp_019", "Sam Olson", "ml_platform", "manager", 1400, []),
    ("emp_020", "Tara Vance", "ml_platform", "engineer", 240, []),
    ("emp_021", "Uri Goldberg", "ml_platform", "engineer", 660, []),

    ("emp_022", "Victoria Liu", "data_science", "senior_engineer", 1000,
     [(35, "pto_start", "10-day vacation"),
      (45, "pto_end", "returned to work")]),

    ("emp_023", "William Carter", "engineering", "engineer", 700, []),
    ("emp_024", "Xena Bell", "engineering", "engineer", 540, []),
    ("emp_025", "Yusuf Khan", "engineering", "manager", 1300, []),
    ("emp_026", "Zara Mitchell", "engineering", "engineer", 200, []),
    ("emp_027", "Aaron Singh", "engineering", "engineer", 380, []),
    ("emp_028", "Beth Nakamura", "engineering", "senior_engineer", 900, []),
    ("emp_029", "Caleb Foster", "engineering", "engineer", 420, []),
    ("emp_030", "Dana Riedel", "engineering", "engineer", 280, []),

    ("emp_031", "Eli Marquez", "finance", "analyst", 600, []),
    ("emp_032", "Faye Bennett", "finance", "analyst", 320, []),
    ("emp_033", "George Tate", "finance", "manager", 1800, []),

    ("emp_034", "Hannah Vora", "data_science", "senior_engineer", 1100, []),

    ("emp_035", "Isaac Park", "sales", "rep", 450, []),
    ("emp_036", "Jamila Cole", "sales", "rep", 380, []),
    ("emp_037", "Kevin Yamamoto", "sales", "rep", 200, []),
    ("emp_038", "Lia Brennan", "sales", "manager", 1700, []),

    ("emp_039", "Mark Tate", "support", "rep", 600, []),
    ("emp_040", "Nina Park", "support", "rep", 400, []),
    ("emp_041", "Oscar Reid", "support", "manager", 1100, []),

    ("emp_042", "Priya Tomar", "hr", "manager", 1500, []),
    ("emp_043", "Quinn Davies", "hr", "analyst", 700, []),

    ("emp_044", "Rita Gomez", "legal", "counsel", 1900, []),
    ("emp_045", "Sami Patel", "legal", "paralegal", 800, []),

    ("emp_046", "Tom Riley", "exec", "vp_data", 2500, []),
    ("emp_047", "Uma Reddy", "exec", "vp_eng", 2400, []),

    ("emp_048", "Violet Sun", "security", "engineer", 700, []),
    ("emp_049", "Wes Chambers", "security", "senior_engineer", 1200, []),
    ("emp_050", "Xavier Diaz", "security", "manager", 1800, []),
]

# Endpoint catalog with classification
# (path, category, sensitivity, typical_response_size_bytes, allowed_teams)
ENDPOINTS = [
    # Data-science dashboards (low/medium sensitivity, small responses)
    ("/internal/ds/dashboard/sentiment",   "dashboard", "internal",     45000,  ["data_science", "ml_platform", "trust_safety"]),
    ("/internal/ds/dashboard/engagement",  "dashboard", "internal",     52000,  ["data_science", "ml_platform"]),
    ("/internal/ds/dashboard/retention",   "dashboard", "internal",     48000,  ["data_science", "ml_platform"]),
    ("/internal/ds/dashboard/cohort",      "dashboard", "internal",     61000,  ["data_science", "ml_platform"]),
    ("/internal/ds/dashboard/funnel",      "dashboard", "internal",     58000,  ["data_science"]),

    # Query-builder endpoints (medium sensitivity, mid responses)
    ("/internal/ds/query/sample",          "query",     "internal",     120000, ["data_science", "ml_platform"]),
    ("/internal/ds/query/run",             "query",     "internal",     350000, ["data_science", "ml_platform"]),
    ("/internal/ds/query/save",            "query",     "internal",     1800,   ["data_science", "ml_platform"]),

    # Bulk export endpoints (HIGH sensitivity, LARGE responses)
    ("/internal/ds/export/users-pii",      "export",    "restricted",   8500000, ["data_science"]),
    ("/internal/ds/export/posts-content",  "export",    "confidential", 6200000, ["data_science", "ml_platform"]),
    ("/internal/ds/export/payments",       "export",    "restricted",   4100000, ["finance", "data_science"]),
    ("/internal/ds/export/dms-content",    "export",    "restricted",   12500000, ["trust_safety"]),
    ("/internal/ds/export/ad-targeting",   "export",    "confidential", 5500000, ["data_science"]),

    # ML platform
    ("/internal/ml/feature-store/read",    "ml",        "internal",     85000,  ["ml_platform", "data_science"]),
    ("/internal/ml/model/predict",         "ml",        "internal",     4200,   ["ml_platform", "data_science"]),
    ("/internal/ml/training-set/list",     "ml",        "internal",     28000,  ["ml_platform"]),

    # Trust & safety
    ("/internal/ts/reports/queue",         "ts",        "confidential", 95000,  ["trust_safety"]),
    ("/internal/ts/reports/resolve",       "ts",        "confidential", 2400,   ["trust_safety"]),
    ("/internal/ts/user/lookup",           "ts",        "restricted",   12000,  ["trust_safety", "security"]),

    # Engineering — service health
    ("/internal/eng/services/health",      "ops",       "internal",     8000,   ["engineering", "security"]),
    ("/internal/eng/deploys/list",         "ops",       "internal",     22000,  ["engineering"]),
    ("/internal/eng/logs/search",          "ops",       "internal",     180000, ["engineering", "security"]),

    # Finance
    ("/internal/fin/revenue/daily",        "fin",       "confidential", 18000,  ["finance", "exec"]),
    ("/internal/fin/cohort/payments",      "fin",       "confidential", 145000, ["finance"]),

    # HR
    ("/internal/hr/directory",             "hr",        "internal",     32000,  ["hr", "exec"]),
    ("/internal/hr/compensation",          "hr",        "restricted",   85000,  ["hr", "exec"]),

    # Generic auth/UI plumbing every user hits
    ("/internal/auth/whoami",              "auth",      "public",       1800,   None),
    ("/internal/ui/preferences",           "ui",        "public",       3200,   None),
    ("/internal/ui/notifications",         "ui",        "public",       9000,   None),
]

# Two normal client signatures used by the company
CLIENT_BROWSER = {
    "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "client_kind": "admin_ui",
}
CLIENT_INTERNAL_CLI = {
    "ja4": "t13d2014h2_a09f3c656075_14788d8d241b",
    "user_agent": "phantomfeed-cli/2.3 (python; team=data_science)",
    "client_kind": "internal_cli",
}
# A plain curl client. Notable because it's not the sanctioned internal
# CLI — anyone using this against internal endpoints is bypassing the
# normal tooling, which may or may not be benign.
CLIENT_RAW_CURL = {
    "ja4": "t12d460900_b73c8bf75bb1_46e7e9700aaf",
    "user_agent": "curl/8.4.0",
    "client_kind": "curl",
}

# Corporate IP space
CORPORATE_IP_POOL = [f"10.42.{i}.{j}" for i in range(5, 25) for j in range(10, 80)]
VPN_IP_POOL = [f"10.99.{i}.{j}" for i in range(1, 5) for j in range(20, 240)]


# ---------------------------------------------------------------------------
# Behavioral models
# ---------------------------------------------------------------------------

@dataclass
class EmployeeProfile:
    emp_id: str
    name: str
    team: str
    role: str
    hired_days_ago: int
    home_ip: str
    typical_endpoints: List[str]
    typical_hours: tuple  # (start_hour, end_hour) e.g. (9, 18)
    daily_request_count: tuple  # (min, max)
    status_changes: List[tuple]


def build_profiles(rng: random.Random) -> Dict[str, EmployeeProfile]:
    profiles: Dict[str, EmployeeProfile] = {}
    for emp_id, name, team, role, hired, changes in EMPLOYEES:
        # Pick endpoints typical for this team
        team_endpoints = [e[0] for e in ENDPOINTS if e[4] is None or team in e[4]]

        # Strip bulk-export endpoints from baseline behavior. Real users rarely
        # touch these — they're audit-heavy and only run by a small subset of
        # senior folks for occasional reporting. We'll occasionally inject
        # baseline export traffic for managers below to keep realism.
        export_eps = [e[0] for e in ENDPOINTS if e[1] == "export"]
        non_export = [e for e in team_endpoints if e not in export_eps]

        # Each employee uses a subset
        if role in ("manager", "vp_data", "vp_eng"):
            n = min(10, len(non_export))
        elif role in ("senior_engineer", "senior_analyst"):
            n = min(7, len(non_export))
        elif role == "intern":
            n = min(4, len(non_export))
        else:
            n = min(6, len(non_export))
        typical = rng.sample(non_export, n) if non_export else []

        # Managers and senior folks legitimately touch ONE export endpoint
        # occasionally (a quarterly report). Add one allowed export with low
        # frequency representation (1 entry vs many for normal endpoints).
        if role in ("manager", "vp_data", "vp_eng", "senior_engineer"):
            allowed_exports = [e[0] for e in ENDPOINTS if e[1] == "export" and (e[4] is None or team in e[4])]
            if allowed_exports and rng.random() < 0.5:
                # Add one — but the daily-pick weighting below will make this rare
                # since typical_endpoints is sampled uniformly. We'll bias around
                # this in the request loop instead.
                pass  # left intentionally empty; export usage is handled separately

        # Always include the auth/UI endpoints (every user)
        ui_endpoints = ["/internal/auth/whoami", "/internal/ui/preferences", "/internal/ui/notifications"]
        for ep in ui_endpoints:
            if ep not in typical:
                typical.append(ep)

        # Daily request count varies by role
        if role == "manager":
            daily = (40, 90)
        elif role in ("senior_engineer", "senior_analyst", "counsel", "vp_data", "vp_eng"):
            daily = (80, 200)
        elif role == "intern":
            daily = (20, 60)
        else:
            daily = (50, 150)

        # Time-of-day window (most people work business hours)
        if role in ("vp_data", "vp_eng", "manager"):
            hours = (8, 19)  # early/late
        else:
            hours = (9, 18)

        profiles[emp_id] = EmployeeProfile(
            emp_id=emp_id, name=name, team=team, role=role,
            hired_days_ago=hired,
            home_ip=rng.choice(CORPORATE_IP_POOL),
            typical_endpoints=typical,
            typical_hours=hours,
            daily_request_count=daily,
            status_changes=changes,
        )
    return profiles


# ---------------------------------------------------------------------------
# Request generation
# ---------------------------------------------------------------------------

def gen_request_row(
    rng: random.Random,
    profile: EmployeeProfile,
    day: int,
    base_date: datetime,
    client: Dict[str, str],
    endpoint: Optional[str] = None,
    ip_override: Optional[str] = None,
    time_window_override: Optional[tuple] = None,
    response_size_override: Optional[int] = None,
) -> tuple:
    """Generate one access_logs row."""
    if endpoint is None:
        endpoint = rng.choice(profile.typical_endpoints)

    # Find the endpoint definition
    ep_def = next((e for e in ENDPOINTS if e[0] == endpoint), None)
    if ep_def:
        path, category, sensitivity, base_size, _ = ep_def
    else:
        category, sensitivity, base_size = "unknown", "internal", 5000

    # Response size variance
    if response_size_override is not None:
        size = response_size_override
    else:
        size = int(base_size * rng.uniform(0.85, 1.15))

    # Time within day
    sh, eh = time_window_override or profile.typical_hours
    hour = rng.uniform(sh, eh)
    minute = rng.uniform(0, 60)
    second = rng.uniform(0, 60)
    ts = base_date + timedelta(days=day, hours=hour, minutes=minute, seconds=second)

    # Method depends on endpoint kind
    if endpoint.endswith("/save") or endpoint.endswith("/run") or endpoint.endswith("/resolve"):
        method = "POST"
    elif endpoint.endswith("/predict"):
        method = "POST"
    else:
        method = "GET"

    ip = ip_override or profile.home_ip
    response_code = 200 if rng.random() > 0.02 else rng.choice([302, 304, 401, 403, 500])

    return (
        ts.isoformat(),
        method,
        endpoint,
        profile.emp_id,
        ip,
        client["ja4"],
        client["user_agent"],
        client["client_kind"],
        response_code,
        size,
        category,
        sensitivity,
    )


def gen_query_audit_row(rng: random.Random, log_row: tuple, db_id: int) -> Optional[tuple]:
    """Sample some access_logs rows into query_audit with parameter detail."""
    # Only audit query/export endpoints
    endpoint = log_row[2]
    if not (endpoint.startswith("/internal/ds/query") or endpoint.startswith("/internal/ds/export")):
        return None
    # Audit ~30% of these
    if rng.random() > 0.3:
        return None

    if endpoint.startswith("/internal/ds/query"):
        # Synthetic query metadata
        tables_touched = rng.choice([
            "users", "users,posts", "posts,comments", "users,sessions",
            "users,payments", "ad_targeting,users", "dms,users"
        ])
        rows_returned = rng.randint(50, 5000)
        query_id = f"q_{db_id:08d}"
        return (
            log_row[0],  # timestamp
            log_row[3],  # emp_id
            query_id,
            tables_touched,
            rows_returned,
            log_row[9],  # response size
        )
    else:  # export
        export_target = endpoint.split("/")[-1]
        rows_returned = rng.randint(10000, 2000000)
        query_id = f"x_{db_id:08d}"
        return (
            log_row[0],
            log_row[3],
            query_id,
            f"export:{export_target}",
            rows_returned,
            log_row[9],
        )


# ---------------------------------------------------------------------------
# Main generation
# ---------------------------------------------------------------------------

def build(out_db_path: str, answers_path: str, seed: int = 20260301):
    rng = random.Random(seed)
    base_date = datetime(2026, 1, 1, 0, 0, 0)
    n_days = 60

    profiles = build_profiles(rng)
    all_rows: List[tuple] = []

    for day in range(n_days):
        for emp_id, profile in profiles.items():
            # Day-of-week effect: weekends much lighter
            day_of_week = (base_date + timedelta(days=day)).weekday()
            is_weekend = day_of_week >= 5
            base_count = rng.randint(*profile.daily_request_count)
            if is_weekend:
                base_count = int(base_count * rng.uniform(0.05, 0.20))

            # Handle status changes for this employee
            client = CLIENT_BROWSER
            ip_override = None
            time_override = None
            endpoint_pool = profile.typical_endpoints

            # Per-employee behavioral overrides. Some employees have
            # status changes (role changes, PTO, etc.) that affect what
            # endpoints they hit on which days, and a small number have
            # tool/network/timing changes during the window. These are
            # data-driven via the employee list at the top of the file —
            # this block just dispatches based on emp_id and day.

            if emp_id == "emp_011" and day >= 38:
                new_team_eps = [e[0] for e in ENDPOINTS if e[4] is None or "trust_safety" in e[4]]
                endpoint_pool = list(set(profile.typical_endpoints[:3] + new_team_eps[:8]))

            if emp_id == "emp_022":
                if 35 <= day < 45:
                    base_count = 0
                elif 45 <= day < 51:
                    base_count = int(base_count * 1.8)

            # Senior folks and managers occasionally run exports as part
            # of normal work. Baking this in keeps the baseline realistic
            # so that occasional export use doesn't itself trigger a
            # false positive.
            legitimate_export_count = 0
            if profile.role in ("manager", "vp_data", "vp_eng", "senior_engineer"):
                if rng.random() < 0.20:
                    legitimate_export_count = rng.randint(1, 3)

            if emp_id == "emp_034" and day >= 46:
                base_count = int(base_count * rng.uniform(0.7, 1.3))
                client = CLIENT_RAW_CURL
                ip_override = rng.choice(VPN_IP_POOL)
                time_override = (23, 26)
                export_eps = [e[0] for e in ENDPOINTS
                              if e[1] == "export" and (e[4] is None or "data_science" in e[4])]
                routine_eps = profile.typical_endpoints[:3]
                endpoint_pool = export_eps * 7 + routine_eps * 3

            for _ in range(base_count):
                ep = rng.choice(endpoint_pool)
                tw = time_override
                if tw and tw[0] >= 24:
                    tw = (tw[0] % 24, tw[1] % 24)
                elif tw and tw[1] > 24:
                    if rng.random() < 0.4:
                        tw = (23, 24)
                    else:
                        tw = (0, 2)

                size_override = None
                if emp_id == "emp_034" and day >= 46 and "/export/" in ep:
                    pass

                row = gen_request_row(
                    rng, profile, day, base_date, client,
                    endpoint=ep,
                    ip_override=ip_override,
                    time_window_override=tw,
                    response_size_override=size_override,
                )
                all_rows.append(row)

            # Add legitimate-export traffic for managers/seniors (sparse)
            for _ in range(legitimate_export_count):
                allowed_exports = [e[0] for e in ENDPOINTS
                                   if e[1] == "export" and (e[4] is None or profile.team in e[4])]
                if not allowed_exports:
                    continue
                ep = rng.choice(allowed_exports)
                row = gen_request_row(
                    rng, profile, day, base_date, client,
                    endpoint=ep,
                )
                all_rows.append(row)

    # Shuffle to avoid ordering bias
    rng.shuffle(all_rows)

    print(f"Generated {len(all_rows):,} access log rows across {n_days} days.")

    # Build query_audit
    audit_rows = []
    for i, row in enumerate(all_rows):
        a = gen_query_audit_row(rng, row, i)
        if a is not None:
            audit_rows.append(a)
    print(f"Generated {len(audit_rows):,} query_audit rows.")

    # ---------- Write SQLite ----------
    if os.path.exists(out_db_path):
        os.remove(out_db_path)
    con = sqlite3.connect(out_db_path)
    cur = con.cursor()

    cur.execute("""
        CREATE TABLE employees (
            emp_id TEXT PRIMARY KEY,
            name TEXT,
            team TEXT,
            role TEXT,
            hired_date TEXT,
            status_notes TEXT
        )
    """)
    for emp_id, name, team, role, hired, changes in EMPLOYEES:
        hired_date = (base_date - timedelta(days=hired)).date().isoformat()
        status_notes = "; ".join(f"day {d}: {ev} ({det})" for d, ev, det in changes) or None
        cur.execute(
            "INSERT INTO employees VALUES (?,?,?,?,?,?)",
            (emp_id, name, team, role, hired_date, status_notes),
        )

    cur.execute("""
        CREATE TABLE endpoints (
            path TEXT PRIMARY KEY,
            category TEXT,
            typical_response_size INTEGER,
            allowed_teams TEXT
        )
    """)
    for path, category, _sens, base_size, allowed in ENDPOINTS:
        cur.execute(
            "INSERT INTO endpoints VALUES (?,?,?,?)",
            (path, category, base_size, ",".join(allowed) if allowed else "*"),
        )

    cur.execute("""
        CREATE TABLE data_classification (
            endpoint_path TEXT PRIMARY KEY,
            sensitivity TEXT,
            description TEXT
        )
    """)
    SENS_DESCRIPTIONS = {
        "public":       "Public information; no special handling required.",
        "internal":     "Internal-only; should not be shared externally.",
        "confidential": "Confidential business data; restricted to team.",
        "restricted":   "Restricted PII or financial data; access logged and audited.",
    }
    for path, _cat, sensitivity, _sz, _allowed in ENDPOINTS:
        cur.execute(
            "INSERT INTO data_classification VALUES (?,?,?)",
            (path, sensitivity, SENS_DESCRIPTIONS[sensitivity]),
        )

    cur.execute("""
        CREATE TABLE access_logs (
            timestamp TEXT,
            method TEXT,
            endpoint_path TEXT,
            emp_id TEXT,
            ip TEXT,
            ja4 TEXT,
            user_agent TEXT,
            client_kind TEXT,
            response_code INTEGER,
            response_bytes INTEGER,
            endpoint_category TEXT,
            sensitivity TEXT
        )
    """)
    cur.executemany(
        "INSERT INTO access_logs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        all_rows,
    )

    cur.execute("""
        CREATE TABLE query_audit (
            timestamp TEXT,
            emp_id TEXT,
            query_id TEXT PRIMARY KEY,
            target TEXT,
            rows_returned INTEGER,
            response_bytes INTEGER
        )
    """)
    cur.executemany(
        "INSERT INTO query_audit VALUES (?,?,?,?,?,?)",
        audit_rows,
    )

    con.commit()
    cur.execute("VACUUM")
    con.close()

    print(f"Wrote DB: {out_db_path} ({os.path.getsize(out_db_path)/1024/1024:.1f} MB)")

    # ---------- Ground-truth labels ----------
    # Anything investigators are supposed to find lives here. Written
    # to a separate file at generation time, not bundled into the
    # dataset, so the dataset itself stays clean.
    answers = {
        "scenario_id": "03-insider-exfil",
        "seed": seed,
        "base_date": base_date.isoformat(),
        "n_days": n_days,
        "primary_finding": {
            "emp_id": "emp_034",
            "name": "Hannah Vora",
            "behavior_change_start_day": 46,
            "signals": [
                "Client kind switched from admin_ui to curl on day 46 — JA4 + UA change visible in access_logs.",
                "IP space shifted from corporate (10.42.x.x) to VPN (10.99.x.x).",
                "Time-of-day shifted from business hours (9-18) to nights (23-02).",
                "Endpoint mix shifted from dashboards (~50KB responses) to /internal/ds/export/* (~6-12 MB responses).",
                "Volume only slightly changed, but the content of those requests changed substantially.",
            ],
            "estimated_volume_metric": "Sum response_bytes for emp_034 days 46+ where endpoint starts with /internal/ds/export/",
        },
        "documented_anomalies": [
            {
                "emp_id": "emp_011",
                "what": "Documented team change on day 38 from data_science → trust_safety. New endpoints accessed, but the role change is in employees.status_notes.",
            },
            {
                "emp_id": "emp_022",
                "what": "Documented PTO days 35-44 (zero traffic), followed by catch-up activity days 45-50. Status changes in employees.status_notes.",
            },
        ],
        "suggested_starting_queries": [
            "Per-employee mean response_bytes by week — look for an order-of-magnitude jump",
            "JOIN access_logs to employees and data_classification to ground signals in business context",
            "Compare client_kind distribution within each employee across the full window",
            "Per-employee time-of-day distribution: HOUR(timestamp) clustering",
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
