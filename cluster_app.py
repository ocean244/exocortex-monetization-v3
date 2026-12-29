#!/usr/bin/env python3
"""
Exocortex Monetization Cluster v3.2 (Production Runtime - Pure Python 3 stdlib).
Zmiany v3.2:
  - Natywny odczyt konfiguracji z obu zrodel Render: Environment Variables ORAZ Secret Files
    (/etc/secrets/<nazwa> oraz <APP_ROOT>/<nazwa>) w formacie surowej wartosci lub KLUCZ=WARTOSC.
  - 3-krotny retry weryfikacji prywatnego skarbca + bezpieczna diagnostyka vault_diag.
"""
import base64
import collections
import datetime
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

APP_ROOT = Path(__file__).resolve().parent
SECRETS_DIR = Path(os.environ.get("SECRETS_DIR", "/etc/secrets"))
DATA_DIR = Path(os.environ.get("DATA_DIR", str(APP_ROOT / "runtime_data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "monetization_cluster.db"
NICHES_PATH = APP_ROOT / "niches_config.json"

SERVICE_ID = "exocortex_monetization_cluster_v3"
BUILD_REV = "v3.2"

KNOWN_SECRET_KEYS = {
    "ADMIN_TOKEN",
    "GH_VAULT_REPO",
    "GH_BACKUP_REPO",
    "GH_VAULT_TOKEN",
    "GH_BACKUP_TOKEN",
    "ALERT_WEBHOOK_URL",
    "LEMON_WEBHOOK_SECRET",
    "PADDLE_WEBHOOK_SECRET",
    "STRIPE_WEBHOOK_SECRET",
    "CHECKOUT_ECOM_PRIMARY",
    "CHECKOUT_ECOM_BACKUP",
    "CHECKOUT_DEVOPS_PRIMARY",
    "CHECKOUT_DEVOPS_BACKUP",
    "CHECKOUT_AUDYT_PRIMARY",
    "CHECKOUT_AUDYT_BACKUP",
}


def clean_val(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        val = val[1:-1].strip()
    return val.replace("\r", "").replace("\n", "").strip()


def load_render_secret_files() -> Tuple[Dict[str, str], List[str]]:
    """Odczytuje pliki z /etc/secrets oraz APP_ROOT (Render Secret Files)."""
    loaded: Dict[str, str] = {}
    detected_files: List[str] = []

    for base_dir in (SECRETS_DIR, APP_ROOT):
        if not base_dir.exists() or not base_dir.is_dir():
            continue
        try:
            entries = sorted(base_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue

        for p in entries:
            if not p.is_file():
                continue
            fname = p.name.strip()
            uname = fname.upper()
            is_etc = base_dir == SECRETS_DIR
            if not is_etc and uname not in KNOWN_SECRET_KEYS and not fname.endswith(".env"):
                continue

            if is_etc:
                detected_files.append(fname)

            try:
                raw_text = p.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                continue
            if not raw_text:
                continue

            # 1) Plik nazwany dokladnie jak klucz (np. /etc/secrets/GH_VAULT_TOKEN)
            if uname in KNOWN_SECRET_KEYS:
                val = clean_val(raw_text)
                if "=" in val and val.split("=", 1)[0].strip().upper() == uname:
                    val = clean_val(val.split("=", 1)[1])
                if val and uname not in loaded:
                    loaded[uname] = val

            # 2) Plik wieloliniowy lub z liniami KLUCZ=WARTOSC (np. .env)
            for line in raw_text.splitlines():
                sline = line.strip()
                if not sline or sline.startswith("#") or "=" not in sline:
                    continue
                k, v = sline.split("=", 1)
                ku = k.strip().upper()
                vc = clean_val(v)
                if ku in KNOWN_SECRET_KEYS and vc and ku not in loaded:
                    loaded[ku] = vc

    return loaded, detected_files


SECRET_FILE_VALUES, SECRET_FILES_DETECTED = load_render_secret_files()


def read_cfg_any(names: List[str], default: str = "") -> Tuple[str, str, str]:
    """Zwraca (wartosc, dopasowany_klucz, zrodlo: ENV|SECRET_FILE|DEFAULT)."""
    norm_env = {k.strip().upper(): v for k, v in os.environ.items()}
    for name in names:
        v = clean_val(norm_env.get(name.upper(), ""))
        if v:
            return v, name, "ENV"
    for name in names:
        v = clean_val(SECRET_FILE_VALUES.get(name.upper(), ""))
        if v:
            return v, name, "SECRET_FILE"
    return default, "", "DEFAULT"


def normalize_repo_slug(raw_repo: str) -> str:
    val = clean_val(raw_repo)
    for prefix in ("https://github.com/", "http://github.com/", "github.com/"):
        if val.lower().startswith(prefix):
            val = val[len(prefix):]
            break
    if val.endswith(".git"):
        val = val[:-4]
    return val.strip("/")


HOST = clean_val(os.environ.get("HOST", "0.0.0.0")) or "0.0.0.0"
PORT = int(clean_val(os.environ.get("PORT", "8090")) or "8090")
ADMIN_TOKEN, _, _ = read_cfg_any(["ADMIN_TOKEN"])
if not ADMIN_TOKEN:
    ADMIN_TOKEN = secrets.token_urlsafe(24)

LEMON_WEBHOOK_SECRET, _, _ = read_cfg_any(["LEMON_WEBHOOK_SECRET"])
PADDLE_WEBHOOK_SECRET, _, _ = read_cfg_any(["PADDLE_WEBHOOK_SECRET"])
STRIPE_WEBHOOK_SECRET, _, _ = read_cfg_any(["STRIPE_WEBHOOK_SECRET"])

_raw_vault_repo, GH_VAULT_REPO_KEY, GH_VAULT_REPO_SRC = read_cfg_any(["GH_VAULT_REPO", "GH_BACKUP_REPO"])
GH_VAULT_REPO = normalize_repo_slug(_raw_vault_repo)
GH_VAULT_TOKEN, GH_VAULT_TOKEN_KEY, GH_VAULT_TOKEN_SRC = read_cfg_any(["GH_VAULT_TOKEN", "GH_BACKUP_TOKEN"])
ALERT_WEBHOOK_URL, _, ALERT_WEBHOOK_SRC = read_cfg_any(["ALERT_WEBHOOK_URL"])

MAX_DAILY_API_USD = float(clean_val(os.environ.get("MAX_DAILY_API_USD", "2.00")) or "2.00")
MAX_MONTHLY_API_USD = float(clean_val(os.environ.get("MAX_MONTHLY_API_USD", "20.00")) or "20.00")
FIXED_MONTHLY_INFRA_USD = float(clean_val(os.environ.get("FIXED_MONTHLY_INFRA_USD", "0.00")) or "0.00")
RATE_LIMIT_POST_PER_MIN = int(clean_val(os.environ.get("RATE_LIMIT_POST_PER_MIN", "15")) or "15")

WRITE_LOCK = threading.Lock()
RATE_LOCK = threading.Lock()
RATE_BUCKETS: Dict[str, collections.deque] = {}

VAULT_VERIFIED_PRIVATE = False
VAULT_LAST_STATUS = "NOT_CHECKED"
VAULT_LAST_ERROR = ""
VAULT_LAST_CHECK_UTC = ""


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def load_niches() -> Dict[str, Dict[str, Any]]:
    return json.loads(NICHES_PATH.read_text(encoding="utf-8"))


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    return conn


def init_db() -> None:
    with WRITE_LOCK, get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS leads (
                lead_uid TEXT PRIMARY KEY,
                niche_slug TEXT NOT NULL,
                niche_id INTEGER NOT NULL,
                contact_alias TEXT NOT NULL,
                wtp_pln REAL NOT NULL DEFAULT 0.0,
                pre_sale_committed INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL,
                utm_source TEXT DEFAULT '',
                utm_medium TEXT DEFAULT '',
                utm_campaign TEXT DEFAULT '',
                ref_code TEXT DEFAULT '',
                remote_ip_hash TEXT DEFAULT '',
                recorded_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS click_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                niche_slug TEXT NOT NULL,
                utm_source TEXT DEFAULT '',
                utm_campaign TEXT DEFAULT '',
                ref_code TEXT DEFAULT '',
                remote_ip_hash TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS revenue_ledger (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                provider TEXT NOT NULL,
                event_type TEXT NOT NULL,
                niche_slug TEXT DEFAULT '',
                customer_email_hash TEXT DEFAULT '',
                gross_cents INTEGER NOT NULL,
                fee_cents INTEGER NOT NULL,
                net_cents INTEGER NOT NULL,
                currency TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                settled_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS api_cost_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                day_utc TEXT NOT NULL,
                month_utc TEXT NOT NULL,
                model_name TEXT NOT NULL,
                tokens_in INTEGER NOT NULL,
                tokens_out INTEGER NOT NULL,
                cost_usd REAL NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )


def hash_pii(value: str) -> str:
    if not value:
        return ""
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()[:16]


def compute_ledger_hash(
    prev_hash: str,
    event_id: str,
    provider: str,
    event_type: str,
    gross_cents: int,
    fee_cents: int,
    net_cents: int,
    currency: str,
    settled_at: str,
) -> str:
    canonical = (
        f"{prev_hash}|{event_id}|{provider}|{event_type}|"
        f"{gross_cents}|{fee_cents}|{net_cents}|{currency}|{settled_at}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_ledger_chain() -> Tuple[bool, int, str]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM revenue_ledger ORDER BY seq ASC").fetchall()
    prev = "GENESIS"
    for r in rows:
        expected = compute_ledger_hash(
            prev,
            r["event_id"],
            r["provider"],
            r["event_type"],
            int(r["gross_cents"]),
            int(r["fee_cents"]),
            int(r["net_cents"]),
            r["currency"],
            r["settled_at"],
        )
        if r["prev_hash"] != prev or not hmac.compare_digest(r["entry_hash"], expected):
            return False, len(rows), f"CHAIN_BROKEN_AT_SEQ_{r['seq']}"
        prev = r["entry_hash"]
    return True, len(rows), "OK"


def check_rate_limit(ip: str) -> bool:
    now = time.monotonic()
    with RATE_LOCK:
        dq = RATE_BUCKETS.setdefault(ip, collections.deque())
        while dq and (now - dq[0]) > 60.0:
            dq.popleft()
        if len(dq) >= RATE_LIMIT_POST_PER_MIN:
            return False
        dq.append(now)
        return True


def get_vault_diag() -> Dict[str, Any]:
    tok_prefix = GH_VAULT_TOKEN[:11] if len(GH_VAULT_TOKEN) >= 11 else ("SET_SHORT" if GH_VAULT_TOKEN else "")
    return {
        "build_rev": BUILD_REV,
        "vault_private_active": VAULT_VERIFIED_PRIVATE,
        "vault_last_status": VAULT_LAST_STATUS,
        "vault_last_error": VAULT_LAST_ERROR,
        "vault_last_check_utc": VAULT_LAST_CHECK_UTC,
        "repo_source": GH_VAULT_REPO_SRC,
        "repo_key_matched": GH_VAULT_REPO_KEY,
        "repo_value_normalized": GH_VAULT_REPO,
        "token_source": GH_VAULT_TOKEN_SRC,
        "token_key_matched": GH_VAULT_TOKEN_KEY,
        "token_present": bool(GH_VAULT_TOKEN),
        "token_length": len(GH_VAULT_TOKEN),
        "token_prefix": tok_prefix,
        "alert_webhook_source": ALERT_WEBHOOK_SRC,
        "alert_webhook_present": bool(ALERT_WEBHOOK_URL),
        "secret_files_detected": SECRET_FILES_DETECTED,
    }


def verify_vault_is_private(retries: int = 3) -> bool:
    global VAULT_VERIFIED_PRIVATE, VAULT_LAST_STATUS, VAULT_LAST_ERROR, VAULT_LAST_CHECK_UTC
    VAULT_LAST_CHECK_UTC = utc_now()

    if not GH_VAULT_REPO and not GH_VAULT_TOKEN:
        VAULT_VERIFIED_PRIVATE = False
        VAULT_LAST_STATUS = "MISSING_BOTH"
        VAULT_LAST_ERROR = "Brak GH_VAULT_REPO i GH_VAULT_TOKEN w ENV oraz /etc/secrets"
        return False
    if not GH_VAULT_REPO:
        VAULT_VERIFIED_PRIVATE = False
        VAULT_LAST_STATUS = "MISSING_REPO"
        VAULT_LAST_ERROR = "Brak GH_VAULT_REPO w ENV oraz /etc/secrets"
        return False
    if not GH_VAULT_TOKEN:
        VAULT_VERIFIED_PRIVATE = False
        VAULT_LAST_STATUS = "MISSING_TOKEN"
        VAULT_LAST_ERROR = "Brak GH_VAULT_TOKEN w ENV oraz /etc/secrets"
        return False

    url = f"https://api.github.com/repos/{GH_VAULT_REPO}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {GH_VAULT_TOKEN}",
            "Accept": "application/vnd.github+json",
            "User-Agent": f"{SERVICE_ID}/{BUILD_REV}",
        },
    )
    last_err = ""
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=12) as r:
                meta = json.loads(r.read().decode("utf-8"))
            if meta.get("private") is True:
                can_push = bool((meta.get("permissions") or {}).get("push", True))
                if not can_push:
                    VAULT_VERIFIED_PRIVATE = False
                    VAULT_LAST_STATUS = "NO_WRITE_PERMISSION"
                    VAULT_LAST_ERROR = "Token PAT nie ma uprawnienia Contents: Read and write"
                    return False
                VAULT_VERIFIED_PRIVATE = True
                VAULT_LAST_STATUS = "VERIFIED_PRIVATE_OK"
                VAULT_LAST_ERROR = ""
                sys.stdout.write(
                    f"[VAULT] OK -> {GH_VAULT_REPO} (src={GH_VAULT_REPO_SRC}/{GH_VAULT_TOKEN_SRC}, proba {attempt})\n"
                )
                sys.stdout.flush()
                return True
            else:
                VAULT_VERIFIED_PRIVATE = False
                VAULT_LAST_STATUS = "SECURITY_BLOCK_PUBLIC_REPO"
                VAULT_LAST_ERROR = f"Repozytorium {GH_VAULT_REPO} jest PUBLICZNE"
                sys.stderr.write(f"[SECURITY-BLOCK] {VAULT_LAST_ERROR}\n")
                sys.stderr.flush()
                return False
        except urllib.error.HTTPError as exc:
            body_snip = ""
            try:
                body_snip = exc.read().decode("utf-8", errors="replace")[:180]
            except Exception:
                pass
            last_err = f"HTTP_{exc.code}: {body_snip}"
            VAULT_LAST_STATUS = f"GITHUB_HTTP_{exc.code}"
            if exc.code in (401, 403, 404):
                break
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            VAULT_LAST_STATUS = f"NET_ERR_{type(exc).__name__}"
        if attempt < retries:
            time.sleep(1.5 * attempt)

    VAULT_VERIFIED_PRIVATE = False
    VAULT_LAST_ERROR = last_err
    sys.stderr.write(f"[VAULT] Weryfikacja nieudana ({VAULT_LAST_STATUS}): {last_err}\n")
    sys.stderr.flush()
    return False


def vault_put_json(rel_path: str, payload: Dict[str, Any], commit_msg: str) -> None:
    if not VAULT_VERIFIED_PRIVATE:
        return
    api_url = f"https://api.github.com/repos/{GH_VAULT_REPO}/contents/{rel_path}"
    content_b64 = base64.b64encode(
        (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    ).decode("ascii")
    body = json.dumps({"message": commit_msg, "content": content_b64}).encode("utf-8")
    req = urllib.request.Request(
        api_url,
        data=body,
        method="PUT",
        headers={
            "Authorization": f"Bearer {GH_VAULT_TOKEN}",
            "Accept": "application/vnd.github+json",
            "User-Agent": f"{SERVICE_ID}/{BUILD_REV}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=12):
            sys.stdout.write(f"[VAULT-PUT] OK -> {rel_path}\n")
    except Exception as exc:
        sys.stderr.write(f"[VAULT-PUT] ERR ({rel_path}): {exc}\n")
    sys.stdout.flush()


def vault_list_and_rehydrate() -> None:
    if not verify_vault_is_private():
        return
    headers = {
        "Authorization": f"Bearer {GH_VAULT_TOKEN}",
        "Accept": "application/vnd.github+json",
        "User-Agent": f"{SERVICE_ID}/{BUILD_REV}",
    }
    restored_leads = 0
    restored_ledger = 0

    def fetch_dir(subpath: str) -> List[Dict[str, Any]]:
        url = f"https://api.github.com/repos/{GH_VAULT_REPO}/contents/{subpath}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=12) as r:
                items = json.loads(r.read().decode("utf-8"))
            if not isinstance(items, list):
                return []
            out = []
            for item in sorted(items, key=lambda x: x.get("name", "")):
                if item.get("type") == "file" and item.get("name", "").endswith(".json"):
                    dl = item.get("download_url")
                    if dl:
                        with urllib.request.urlopen(urllib.request.Request(dl, headers=headers), timeout=12) as fr:
                            out.append(json.loads(fr.read().decode("utf-8")))
            return out
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return []
            sys.stderr.write(f"[VAULT-REHYDRATE] HTTP {e.code} dla {subpath}\n")
            return []
        except Exception as exc:
            sys.stderr.write(f"[VAULT-REHYDRATE] ERR dla {subpath}: {exc}\n")
            return []

    leads = fetch_dir("vault/leads")
    ledger_items = fetch_dir("vault/ledger")

    with WRITE_LOCK, get_conn() as conn:
        for lead in leads:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO leads
                (lead_uid, niche_slug, niche_id, contact_alias, wtp_pln, pre_sale_committed,
                 summary, utm_source, utm_medium, utm_campaign, ref_code, remote_ip_hash, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lead["lead_uid"],
                    lead["niche_slug"],
                    int(lead["niche_id"]),
                    lead["contact_alias"],
                    float(lead["wtp_pln"]),
                    int(lead["pre_sale_committed"]),
                    lead["summary"],
                    lead.get("utm_source", ""),
                    lead.get("utm_medium", ""),
                    lead.get("utm_campaign", ""),
                    lead.get("ref_code", ""),
                    lead.get("remote_ip_hash", ""),
                    lead["recorded_at"],
                ),
            )
            if cur.rowcount:
                restored_leads += 1

        for entry in ledger_items:
            exists = conn.execute(
                "SELECT 1 FROM revenue_ledger WHERE event_id=?", (entry["event_id"],)
            ).fetchone()
            if not exists:
                last = conn.execute("SELECT entry_hash FROM revenue_ledger ORDER BY seq DESC LIMIT 1").fetchone()
                prev_hash = last["entry_hash"] if last else "GENESIS"
                ehash = compute_ledger_hash(
                    prev_hash,
                    entry["event_id"],
                    entry["provider"],
                    entry["event_type"],
                    int(entry["gross_cents"]),
                    int(entry["fee_cents"]),
                    int(entry["net_cents"]),
                    entry["currency"],
                    entry["settled_at"],
                )
                conn.execute(
                    """
                    INSERT INTO revenue_ledger
                    (event_id, provider, event_type, niche_slug, customer_email_hash,
                     gross_cents, fee_cents, net_cents, currency, prev_hash, entry_hash, settled_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry["event_id"],
                        entry["provider"],
                        entry["event_type"],
                        entry.get("niche_slug", ""),
                        entry.get("customer_email_hash", ""),
                        int(entry["gross_cents"]),
                        int(entry["fee_cents"]),
                        int(entry["net_cents"]),
                        entry["currency"],
                        prev_hash,
                        ehash,
                        entry["settled_at"],
                    ),
                )
                restored_ledger += 1

    sys.stdout.write(f"[VAULT-REHYDRATE] Odtworzono: leads={restored_leads}, ledger={restored_ledger}\n")
    sys.stdout.flush()


def push_alert(title: str, message: str) -> None:
    if not ALERT_WEBHOOK_URL:
        return
    try:
        if "ntfy.sh" in ALERT_WEBHOOK_URL:
            req = urllib.request.Request(
                ALERT_WEBHOOK_URL,
                data=message.encode("utf-8"),
                method="POST",
                headers={"Title": title, "Priority": "4"},
            )
        else:
            req = urllib.request.Request(
                ALERT_WEBHOOK_URL,
                data=json.dumps({"content": f"**{title}**\n{message}", "text": f"{title}: {message}"}).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "User-Agent": f"{SERVICE_ID}/{BUILD_REV}"},
            )
        with urllib.request.urlopen(req, timeout=6):
            pass
    except Exception as exc:
        sys.stderr.write(f"[ALERT] ERR: {exc}\n")
        sys.stderr.flush()


def get_risk_status() -> Dict[str, Any]:
    now = datetime.datetime.now(datetime.timezone.utc)
    day_key = now.strftime("%Y-%m-%d")
    month_key = now.strftime("%Y-%m")
    with get_conn() as conn:
        day_api = float(
            conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS s FROM api_cost_ledger WHERE day_utc=?",
                (day_key,),
            ).fetchone()["s"]
        )
        month_api = float(
            conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS s FROM api_cost_ledger WHERE month_utc=?",
                (month_key,),
            ).fetchone()["s"]
        )
        rev_rows = conn.execute(
            "SELECT currency, COALESCE(SUM(gross_cents),0) AS g, COALESCE(SUM(fee_cents),0) AS f, "
            "COALESCE(SUM(net_cents),0) AS n, COUNT(*) AS tx FROM revenue_ledger GROUP BY currency"
        ).fetchall()
    circuit_open = (day_api >= MAX_DAILY_API_USD) or (month_api >= MAX_MONTHLY_API_USD)
    chain_ok, ledger_count, chain_status = verify_ledger_chain()
    return {
        "service": SERVICE_ID,
        "build_rev": BUILD_REV,
        "day_utc": day_key,
        "api_spend_day_usd": round(day_api, 4),
        "api_cap_day_usd": MAX_DAILY_API_USD,
        "api_spend_month_usd": round(month_api, 4),
        "api_cap_month_usd": MAX_MONTHLY_API_USD,
        "fixed_infra_month_usd": FIXED_MONTHLY_INFRA_USD,
        "circuit_breaker": "OPEN_BLOCKED" if circuit_open else "CLOSED_OK",
        "ledger_chain_valid": chain_ok,
        "ledger_entries": ledger_count,
        "ledger_status": chain_status,
        "settled_revenue_by_currency": [
            {
                "currency": r["currency"],
                "tx_count": int(r["tx"]),
                "gross": round(int(r["g"]) / 100.0, 2),
                "fees": round(int(r["f"]) / 100.0, 2),
                "net": round(int(r["n"]) / 100.0, 2),
            }
            for r in rev_rows
        ],
    }


def get_funnel_stats() -> Dict[str, Any]:
    with get_conn() as conn:
        leads_row = conn.execute(
            """
            SELECT COUNT(*) AS total_leads,
                   COALESCE(SUM(pre_sale_committed), 0) AS committed,
                   COALESCE(AVG(NULLIF(wtp_pln, 0)), 0) AS avg_wtp
            FROM leads
            """
        ).fetchone()
        views = conn.execute("SELECT COUNT(*) AS c FROM click_events WHERE event_type='VIEW'").fetchone()["c"]
        checkout_clicks = conn.execute(
            "SELECT COUNT(*) AS c FROM click_events WHERE event_type='CHECKOUT_CLICK'"
        ).fetchone()["c"]
        paid_tx = conn.execute("SELECT COUNT(*) AS c FROM revenue_ledger WHERE net_cents > 0").fetchone()["c"]
        per_niche = [
            dict(r)
            for r in conn.execute(
                """
                SELECT niche_slug,
                       COUNT(*) AS leads,
                       COALESCE(SUM(pre_sale_committed), 0) AS committed,
                       ROUND(COALESCE(AVG(NULLIF(wtp_pln, 0)), 0), 2) AS avg_wtp_pln
                FROM leads GROUP BY niche_slug
                """
            ).fetchall()
        ]
    total_leads = int(leads_row["total_leads"])
    committed = int(leads_row["committed"])
    return {
        "service": SERVICE_ID,
        "build_rev": BUILD_REV,
        "vault_private_active": VAULT_VERIFIED_PRIVATE,
        "vault_status": VAULT_LAST_STATUS,
        "views": int(views),
        "checkout_clicks": int(checkout_clicks),
        "total_leads": total_leads,
        "pre_sale_committed": committed,
        "paid_transactions": int(paid_tx),
        "avg_wtp_pln": round(float(leads_row["avg_wtp"]), 2),
        "gate_2b_ready": total_leads >= 5 and committed >= 3,
        "per_niche": per_niche,
        "webhooks_configured": {
            "lemonsqueezy": bool(LEMON_WEBHOOK_SECRET),
            "paddle": bool(PADDLE_WEBHOOK_SECRET),
            "stripe": bool(STRIPE_WEBHOOK_SECRET),
        },
    }


def resolve_checkout_url(niche: Dict[str, Any]) -> Tuple[str, str]:
    primary, _, _ = read_cfg_any([niche["checkout_primary_env"]])
    backup, _, _ = read_cfg_any([niche["checkout_backup_env"]])
    if primary:
        return primary, "PRIMARY_MOR"
    if backup:
        return backup, "BACKUP_MOR"
    return "", "UNCONFIGURED"


def record_settled_payment(
    event_id: str,
    provider: str,
    event_type: str,
    niche_slug: str,
    customer_email: str,
    gross_cents: int,
    fee_cents: int,
    currency: str,
) -> Tuple[bool, Dict[str, Any]]:
    net_cents = gross_cents - fee_cents
    now = utc_now()
    email_hash = hash_pii(customer_email)

    with WRITE_LOCK, get_conn() as conn:
        exists = conn.execute("SELECT seq FROM revenue_ledger WHERE event_id=?", (event_id,)).fetchone()
        if exists:
            return False, {"duplicate": True, "event_id": event_id}
        last = conn.execute("SELECT entry_hash FROM revenue_ledger ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last["entry_hash"] if last else "GENESIS"
        entry_hash = compute_ledger_hash(
            prev_hash,
            event_id,
            provider,
            event_type,
            gross_cents,
            fee_cents,
            net_cents,
            currency.upper(),
            now,
        )
        conn.execute(
            """
            INSERT INTO revenue_ledger
            (event_id, provider, event_type, niche_slug, customer_email_hash,
             gross_cents, fee_cents, net_cents, currency, prev_hash, entry_hash, settled_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                provider,
                event_type,
                niche_slug,
                email_hash,
                gross_cents,
                fee_cents,
                net_cents,
                currency.upper(),
                prev_hash,
                entry_hash,
                now,
            ),
        )

    record = {
        "event_id": event_id,
        "provider": provider,
        "event_type": event_type,
        "niche_slug": niche_slug,
        "customer_email_hash": email_hash,
        "gross_cents": gross_cents,
        "fee_cents": fee_cents,
        "net_cents": net_cents,
        "currency": currency.upper(),
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "settled_at": now,
    }
    safe_id = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in event_id)[:80]
    threading.Thread(
        target=vault_put_json,
        args=(f"vault/ledger/{now[:10]}_{safe_id}.json", record, f"ledger({provider}): {event_id}"),
        daemon=True,
    ).start()
    threading.Thread(
        target=push_alert,
        args=(
            f"WPLYW FINANSOWY ({provider.upper()})",
            f"Netto: {net_cents/100:.2f} {currency.upper()} | Brutto: {gross_cents/100:.2f} | Event: {event_id}",
        ),
        daemon=True,
    ).start()
    return True, record


def verify_lemon_signature(raw_body: bytes, sig_header: str) -> bool:
    if not LEMON_WEBHOOK_SECRET or not sig_header:
        return False
    expected = hmac.new(LEMON_WEBHOOK_SECRET.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header.strip().lower())


def verify_stripe_signature(raw_body: bytes, sig_header: str, tolerance_sec: int = 300) -> bool:
    if not STRIPE_WEBHOOK_SECRET or not sig_header:
        return False
    parts: Dict[str, List[str]] = {}
    for seg in sig_header.split(","):
        if "=" in seg:
            k, v = seg.strip().split("=", 1)
            parts.setdefault(k, []).append(v)
    ts_list = parts.get("t", [])
    v1_list = parts.get("v1", [])
    if not ts_list or not v1_list:
        return False
    try:
        ts_val = int(ts_list[0])
    except ValueError:
        return False
    if abs(int(time.time()) - ts_val) > tolerance_sec:
        return False
    signed = f"{ts_val}.".encode("utf-8") + raw_body
    expected = hmac.new(STRIPE_WEBHOOK_SECRET.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, cand.strip().lower()) for cand in v1_list)


def verify_paddle_signature(raw_body: bytes, sig_header: str, tolerance_sec: int = 300) -> bool:
    if not PADDLE_WEBHOOK_SECRET or not sig_header:
        return False
    kv: Dict[str, str] = {}
    for seg in sig_header.split(";"):
        if "=" in seg:
            k, v = seg.strip().split("=", 1)
            kv[k] = v
    if "ts" not in kv or "h1" not in kv:
        return False
    try:
        ts_val = int(kv["ts"])
    except ValueError:
        return False
    if abs(int(time.time()) - ts_val) > tolerance_sec:
        return False
    signed = f"{ts_val}:".encode("utf-8") + raw_body
    expected = hmac.new(PADDLE_WEBHOOK_SECRET.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, kv["h1"].strip().lower())


def render_niche_page(niche: Dict[str, Any], utm: Dict[str, str], flash_msg: str = "") -> bytes:
    checkout_url, _ = resolve_checkout_url(niche)
    slug = html.escape(niche["slug"])
    if checkout_url:
        q_str = urllib.parse.urlencode({k: v for k, v in utm.items() if v})
        go_href = f"/go/{slug}" + (f"?{q_str}" if q_str else "")
        checkout_cta = (
            f'<div class="cta-box">'
            f'<div class="price-row"><span>Cena Founders (Pre-Order): <b>{niche["preorder_price_pln"]} PLN/mies</b></span>'
            f'<span class="strike">{niche["regular_price_pln"]} PLN</span></div>'
            f'<a class="btn-pay" href="{html.escape(go_href)}">Zarezerwuj dostep Founders teraz (Bezpieczna platnosc MoR)</a>'
            f'<div class="hint">Faktura VAT/UE wystawiana automatycznie. Pelny zwrot w 14 dni, jesli narzedzie nie obetnie czasu pracy.</div>'
            f"</div>"
        )
    else:
        checkout_cta = (
            f'<div class="cta-box muted-box">'
            f'<div class="price-row"><span>Planowany prog Founders: <b>{niche["preorder_price_pln"]} PLN netto/mies</b></span>'
            f'<span class="strike">{niche["regular_price_pln"]} PLN</span></div>'
            f'<div class="hint">Zostaw opis swojego przypadku ponizej — wyslemy indywidualny link wdrozeniowy i demo na Twoich danych.</div>'
            f"</div>"
        )

    flash_html = f'<div class="alert">{html.escape(flash_msg)}</div>' if flash_msg else ""
    doc = f"""<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(niche["title"])}</title>
<style>
  :root {{ --bg:#090d12; --card:#121821; --fg:#e8edf2; --muted:#93a0ae; --ok:#1f883d; --acc:#2f81f7; --border:#26303d; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.55; }}
  .wrap {{ max-width:740px; margin:28px auto; padding:0 16px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:24px; margin-bottom:16px; }}
  h1 {{ margin:0 0 10px 0; font-size:1.55rem; line-height:1.25; }}
  p.sub {{ color:var(--muted); margin:0 0 16px 0; }}
  ul.roi {{ margin:0 0 18px 0; padding-left:20px; }}
  ul.roi li {{ margin-bottom:6px; }}
  .cta-box {{ background:#0d1520; border:1px solid #1f6feb; border-radius:8px; padding:16px; margin-bottom:18px; }}
  .muted-box {{ border-color:var(--border); }}
  .price-row {{ display:flex; align-items:baseline; gap:12px; margin-bottom:10px; }}
  .strike {{ color:var(--muted); text-decoration:line-through; font-size:0.9rem; }}
  .btn-pay {{ display:block; text-align:center; padding:13px; background:var(--acc); color:#fff; text-decoration:none; border-radius:6px; font-weight:700; }}
  .hint {{ color:var(--muted); font-size:0.84rem; margin-top:8px; }}
  label {{ display:block; font-size:0.9rem; font-weight:600; margin:12px 0 6px; }}
  input, textarea {{ width:100%; padding:10px 12px; border-radius:6px; border:1px solid var(--border); background:#090d12; color:var(--fg); font-size:0.95rem; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:12px; }}
  @media (max-width:600px) {{ .grid {{ grid-template-columns:1fr; }} }}
  .check {{ display:flex; align-items:flex-start; gap:10px; margin-top:14px; font-size:0.92rem; }}
  .check input {{ width:auto; margin-top:4px; transform:scale(1.2); }}
  .hp {{ position:absolute; left:-9999px; width:1px; height:1px; overflow:hidden; }}
  button {{ margin-top:16px; width:100%; padding:13px; background:var(--ok); color:#fff; border:none; border-radius:6px; font-size:1rem; font-weight:700; cursor:pointer; }}
  .alert {{ background:#11291a; border:1px solid #2ea043; color:#7ee787; padding:12px 14px; border-radius:6px; margin-bottom:16px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>{html.escape(niche["headline"])}</h1>
    <p class="sub">{html.escape(niche["subheadline"])}</p>
    <ul class="roi">
      <li>{html.escape(niche["roi_bullet_1"])}</li>
      <li>{html.escape(niche["roi_bullet_2"])}</li>
      <li>{html.escape(niche["roi_bullet_3"])}</li>
    </ul>
    {checkout_cta}
    {flash_html}
    <form method="POST" action="/commit/{slug}">
      <input type="hidden" name="utm_source" value="{html.escape(utm.get('utm_source', ''))}">
      <input type="hidden" name="utm_medium" value="{html.escape(utm.get('utm_medium', ''))}">
      <input type="hidden" name="utm_campaign" value="{html.escape(utm.get('utm_campaign', ''))}">
      <input type="hidden" name="ref" value="{html.escape(utm.get('ref', ''))}">
      <div class="hp"><input name="company_website_url" type="text" tabindex="-1" autocomplete="off"></div>
      <div class="grid">
        <div>
          <label for="contact_alias">Email sluzbowy lub telefon/LinkedIn</label>
          <input id="contact_alias" name="contact_alias" type="text" required placeholder="jan@firma.pl">
        </div>
        <div>
          <label for="wtp_pln">Akceptowalny budzet (PLN netto/mies)</label>
          <input id="wtp_pln" name="wtp_pln" type="number" min="0" step="10" value="{int(niche['preorder_price_pln'])}" required>
        </div>
      </div>
      <label for="summary">Opisz krotko swoj przypadek / wolumen danych</label>
      <textarea id="summary" name="summary" rows="3" required placeholder="{html.escape(niche['placeholder_pain'])}"></textarea>
      <label class="check">
        <input type="checkbox" name="pre_sale_committed" value="1" checked>
        <span>Jestem gotowy/a przejsc na platny dostep Founders ({int(niche["preorder_price_pln"])} PLN/mies) po potwierdzeniu dzialania na moim pliku/procesie.</span>
      </label>
      <button type="submit">Zamow test na moich danych / Wczesny dostep</button>
    </form>
  </div>
</div>
</body>
</html>"""
    return doc.encode("utf-8")


def render_index_page(niches: Dict[str, Dict[str, Any]]) -> bytes:
    links = "\n".join(
        f'<li><a href="/n/{html.escape(slug)}"><b>{html.escape(cfg["title"])}</b></a> — {html.escape(cfg["headline"])}</li>'
        for slug, cfg in niches.items()
    )
    doc = f"""<!DOCTYPE html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exocortex B2B Automation</title>
<style>body{{background:#090d12;color:#e8edf2;font-family:system-ui,sans-serif;max-width:740px;margin:40px auto;padding:0 16px;}}
a{{color:#58a6ff;}} li{{margin:14px 0;line-height:1.5;}}</style></head>
<body><h1>Rozwiazania Automatyzacji B2B (Web / API)</h1><ul>{links}</ul></body></html>"""
    return doc.encode("utf-8")


class ClusterHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stdout.write(f"[CLUSTER-HTTP] {self.address_string()} - {fmt % args}\n")
        sys.stdout.flush()

    def _client_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return fwd or self.client_address[0]

    def _send(self, code: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Exocortex-Service", f"{SERVICE_ID}/{BUILD_REV}")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _is_admin(self, query: Dict[str, List[str]]) -> bool:
        tok = self.headers.get("X-Admin-Token", "").strip() or query.get("token", [""])[0].strip()
        return bool(tok) and hmac.compare_digest(tok, ADMIN_TOKEN)

    def do_HEAD(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/healthz", "/api/stats", "/api/risk-status") or parsed.path.startswith("/n/"):
            self.send_response(200)
            self.send_header("X-Exocortex-Service", f"{SERVICE_ID}/{BUILD_REV}")
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query)
        niches = load_niches()

        if parsed.path == "/healthz":
            self._send(
                200,
                json.dumps({"status": "ok", "service": SERVICE_ID, "build_rev": BUILD_REV}).encode("utf-8"),
                "application/json",
            )
            return

        if parsed.path == "/api/stats":
            self._send(200, json.dumps(get_funnel_stats(), ensure_ascii=False).encode("utf-8"), "application/json")
            return

        if parsed.path == "/api/risk-status":
            self._send(200, json.dumps(get_risk_status(), ensure_ascii=False).encode("utf-8"), "application/json")
            return

        if parsed.path == "/admin/export":
            if not self._is_admin(q):
                self._send(403, b'{"error":"forbidden"}', "application/json")
                return
            with get_conn() as conn:
                leads = [dict(r) for r in conn.execute("SELECT * FROM leads ORDER BY recorded_at ASC")]
                ledger = [dict(r) for r in conn.execute("SELECT * FROM revenue_ledger ORDER BY seq ASC")]
            payload = {
                "service": SERVICE_ID,
                "build_rev": BUILD_REV,
                "vault_diag": get_vault_diag(),
                "funnel": get_funnel_stats(),
                "risk": get_risk_status(),
                "leads": leads,
                "revenue_ledger": ledger,
            }
            self._send(200, json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"), "application/json")
            return

        if parsed.path == "/":
            self._send(200, render_index_page(niches), "text/html; charset=utf-8")
            return

        if parsed.path.startswith("/n/"):
            slug = parsed.path[3:].strip("/")
            if slug not in niches:
                self._send(404, b"Unknown niche", "text/plain; charset=utf-8")
                return
            utm = {
                "utm_source": q.get("utm_source", [""])[0][:80],
                "utm_medium": q.get("utm_medium", [""])[0][:80],
                "utm_campaign": q.get("utm_campaign", [""])[0][:80],
                "ref": q.get("ref", [""])[0][:80],
            }
            with WRITE_LOCK, get_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO click_events (event_type, niche_slug, utm_source, utm_campaign, ref_code, remote_ip_hash, created_at)
                    VALUES ('VIEW', ?, ?, ?, ?, ?, ?)
                    """,
                    (slug, utm["utm_source"], utm["utm_campaign"], utm["ref"], hash_pii(self._client_ip()), utc_now()),
                )
            self._send(200, render_niche_page(niches[slug], utm), "text/html; charset=utf-8")
            return

        if parsed.path.startswith("/go/"):
            slug = parsed.path[4:].strip("/")
            if slug not in niches:
                self._send(404, b"Unknown niche", "text/plain; charset=utf-8")
                return
            target, _ = resolve_checkout_url(niches[slug])
            if not target:
                self._send(302, b"", "text/plain", extra_headers={"Location": f"/n/{slug}"})
                return
            with WRITE_LOCK, get_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO click_events (event_type, niche_slug, utm_source, utm_campaign, ref_code, remote_ip_hash, created_at)
                    VALUES ('CHECKOUT_CLICK', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        slug,
                        q.get("utm_source", [""])[0][:80],
                        q.get("utm_campaign", [""])[0][:80],
                        q.get("ref", [""])[0][:80],
                        hash_pii(self._client_ip()),
                        utc_now(),
                    ),
                )
            self._send(302, b"", "text/plain", extra_headers={"Location": target})
            return

        self._send(404, b"Not Found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/admin/reverify-vault":
            if not self._is_admin(q):
                self._send(403, b'{"error":"forbidden"}', "application/json")
                return
            vault_list_and_rehydrate()
            self._send(200, json.dumps(get_vault_diag(), ensure_ascii=False).encode("utf-8"), "application/json")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, b'{"error":"bad_content_length"}', "application/json")
            return
        if length <= 0 or length > 65536:
            self._send(400, b'{"error":"invalid_payload_size"}', "application/json")
            return
        raw_bytes = self.rfile.read(length)

        if parsed.path == "/webhooks/lemonsqueezy":
            if not verify_lemon_signature(raw_bytes, self.headers.get("X-Signature", "")):
                self._send(401, b'{"error":"invalid_signature"}', "application/json")
                return
            payload = json.loads(raw_bytes.decode("utf-8"))
            meta = payload.get("meta", {})
            data_obj = payload.get("data", {})
            attrs = data_obj.get("attributes", {})
            event_name = str(meta.get("event_name", "order_created"))
            event_id = f"ls_{event_name}_{data_obj.get('id', uuid.uuid4().hex)}"
            gross = int(attrs.get("total", 0))
            fee = int(attrs.get("tax", 0)) + int(round(gross * 0.05)) + 50
            currency = str(attrs.get("currency", "USD"))
            email = str(attrs.get("user_email", ""))
            slug = str((meta.get("custom_data") or {}).get("niche_slug", "ecom"))
            created, rec = record_settled_payment(event_id, "lemonsqueezy", event_name, slug, email, gross, fee, currency)
            self._send(200, json.dumps({"ok": True, "recorded": created, "entry": rec}).encode("utf-8"), "application/json")
            return

        if parsed.path == "/webhooks/stripe":
            if not verify_stripe_signature(raw_bytes, self.headers.get("Stripe-Signature", "")):
                self._send(401, b'{"error":"invalid_signature"}', "application/json")
                return
            payload = json.loads(raw_bytes.decode("utf-8"))
            obj = (payload.get("data") or {}).get("object") or {}
            event_id = f"st_{payload.get('id', uuid.uuid4().hex)}"
            event_type = str(payload.get("type", "checkout.session.completed"))
            gross = int(obj.get("amount_total", obj.get("amount_received", 0)))
            fee = int(round(gross * 0.029)) + 30
            currency = str(obj.get("currency", "pln")).upper()
            email = str((obj.get("customer_details") or {}).get("email", obj.get("receipt_email", "")))
            slug = str((obj.get("metadata") or {}).get("niche_slug", "ecom"))
            created, rec = record_settled_payment(event_id, "stripe", event_type, slug, email, gross, fee, currency)
            self._send(200, json.dumps({"ok": True, "recorded": created, "entry": rec}).encode("utf-8"), "application/json")
            return

        if parsed.path == "/webhooks/paddle":
            if not verify_paddle_signature(raw_bytes, self.headers.get("Paddle-Signature", "")):
                self._send(401, b'{"error":"invalid_signature"}', "application/json")
                return
            payload = json.loads(raw_bytes.decode("utf-8"))
            data_obj = payload.get("data", {})
            totals = ((data_obj.get("details") or {}).get("totals")) or {}
            event_id = f"pd_{payload.get('event_id', uuid.uuid4().hex)}"
            event_type = str(payload.get("event_type", "transaction.completed"))
            gross = int(totals.get("grand_total", totals.get("total", 0)))
            fee = int(totals.get("fee", int(round(gross * 0.05)) + 50))
            currency = str(data_obj.get("currency_code", "USD")).upper()
            slug = str((data_obj.get("custom_data") or {}).get("niche_slug", "ecom"))
            created, rec = record_settled_payment(event_id, "paddle", event_type, slug, "", gross, fee, currency)
            self._send(200, json.dumps({"ok": True, "recorded": created, "entry": rec}).encode("utf-8"), "application/json")
            return

        if parsed.path == "/admin/record-api-cost":
            if not self._is_admin(q):
                self._send(403, b'{"error":"forbidden"}', "application/json")
                return
            data = json.loads(raw_bytes.decode("utf-8"))
            now = datetime.datetime.now(datetime.timezone.utc)
            with WRITE_LOCK, get_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO api_cost_ledger (day_utc, month_utc, model_name, tokens_in, tokens_out, cost_usd, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now.strftime("%Y-%m-%d"),
                        now.strftime("%Y-%m"),
                        str(data.get("model", "unknown"))[:80],
                        int(data.get("tokens_in", 0)),
                        int(data.get("tokens_out", 0)),
                        float(data.get("cost_usd", 0.0)),
                        now.isoformat(),
                    ),
                )
            risk = get_risk_status()
            code = 429 if risk["circuit_breaker"] == "OPEN_BLOCKED" else 200
            self._send(code, json.dumps(risk).encode("utf-8"), "application/json")
            return

        if parsed.path.startswith("/commit/") or parsed.path.startswith("/api/commit/"):
            ip = self._client_ip()
            if not check_rate_limit(ip):
                self._send(429, b'{"error":"rate_limited"}', "application/json")
                return

            is_api = parsed.path.startswith("/api/commit/")
            slug = parsed.path.split("/")[-1].strip()
            niches = load_niches()
            if slug not in niches:
                self._send(404, b'{"error":"unknown_niche"}', "application/json")
                return

            raw_text = raw_bytes.decode("utf-8", errors="replace")
            ctype = self.headers.get("Content-Type", "")
            try:
                if "application/json" in ctype:
                    data = json.loads(raw_text)
                else:
                    form = urllib.parse.parse_qs(raw_text)
                    data = {k: v[0] for k, v in form.items()}
            except Exception:
                self._send(400, b'{"error":"malformed_payload"}', "application/json")
                return

            if str(data.get("company_website_url", "")).strip():
                self._send(200, b'{"ok":true}', "application/json")
                return

            contact = str(data.get("contact_alias", "")).strip()[:200]
            summary = str(data.get("summary", "")).strip()[:1200]
            try:
                wtp_pln = max(0.0, float(data.get("wtp_pln", 0.0)))
            except ValueError:
                wtp_pln = 0.0
            committed = 1 if str(data.get("pre_sale_committed", "0")) in ("1", "true", "True", "on") else 0

            if not contact or not summary:
                self._send(400, b"Wymagane pola: contact_alias oraz summary", "text/plain; charset=utf-8")
                return

            lead_uid = f"ld_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:8]}"
            now = utc_now()
            utm = {
                "utm_source": str(data.get("utm_source", ""))[:80],
                "utm_medium": str(data.get("utm_medium", ""))[:80],
                "utm_campaign": str(data.get("utm_campaign", ""))[:80],
                "ref": str(data.get("ref", ""))[:80],
            }
            lead_record = {
                "lead_uid": lead_uid,
                "niche_slug": slug,
                "niche_id": int(niches[slug]["id"]),
                "contact_alias": contact,
                "wtp_pln": wtp_pln,
                "pre_sale_committed": committed,
                "summary": summary,
                "utm_source": utm["utm_source"],
                "utm_medium": utm["utm_medium"],
                "utm_campaign": utm["utm_campaign"],
                "ref_code": utm["ref"],
                "remote_ip_hash": hash_pii(ip),
                "recorded_at": now,
            }

            with WRITE_LOCK, get_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO leads
                    (lead_uid, niche_slug, niche_id, contact_alias, wtp_pln, pre_sale_committed,
                     summary, utm_source, utm_medium, utm_campaign, ref_code, remote_ip_hash, recorded_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        lead_record["lead_uid"],
                        lead_record["niche_slug"],
                        lead_record["niche_id"],
                        lead_record["contact_alias"],
                        lead_record["wtp_pln"],
                        lead_record["pre_sale_committed"],
                        lead_record["summary"],
                        lead_record["utm_source"],
                        lead_record["utm_medium"],
                        lead_record["utm_campaign"],
                        lead_record["ref_code"],
                        lead_record["remote_ip_hash"],
                        lead_record["recorded_at"],
                    ),
                )

            threading.Thread(
                target=vault_put_json,
                args=(f"vault/leads/{lead_uid}.json", lead_record, f"lead({slug}): {lead_uid}"),
                daemon=True,
            ).start()
            threading.Thread(
                target=push_alert,
                args=(
                    f"NOWY LEAD [{slug.upper()}]",
                    f"WTP: {wtp_pln} PLN | Pre-sale: {committed} | Ref: {utm['ref'] or 'direct'} | Kontakt: {contact}",
                ),
                daemon=True,
            ).start()

            if is_api:
                self._send(
                    201,
                    json.dumps({"ok": True, "lead_uid": lead_uid, "stats": get_funnel_stats()}).encode("utf-8"),
                    "application/json",
                )
            else:
                self._send(
                    200,
                    render_niche_page(
                        niches[slug],
                        utm,
                        flash_msg=f"Zgloszenie {lead_uid} zapisane. Odezwiemy sie bezposrednio w ciagu 24h.",
                    ),
                    "text/html; charset=utf-8",
                )
            return

        self._send(404, b'{"error":"not_found"}', "application/json")


def main() -> None:
    init_db()
    vault_list_and_rehydrate()
    server = ReusableThreadingHTTPServer((HOST, PORT), ClusterHandler)
    sys.stdout.write(f"[CLUSTER-{BUILD_REV}] {SERVICE_ID} listening on http://{HOST}:{PORT}\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
