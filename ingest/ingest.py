"""Bronze ingestion for the threat-intel pipeline.

Pulls three public sources and lands them, untouched, as gzipped JSON in data/bronze/:
  - CISA KEV catalog   (full snapshot, only saved when the catalog version changes)
  - NVD CVE API 2.0    (incremental: only KEV CVEs modified since the last watermark)
  - FIRST EPSS scores  (daily snapshot for every CVE in KEV)

State (watermarks, catalog version, last EPSS date) lives in data/state.json so each run
only fetches what changed. A run log is appended to data/runs.jsonl for monitoring.
"""
import gzip
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
BRONZE = ROOT / "data" / "bronze"
STATE_FILE = ROOT / "data" / "state.json"
RUN_LOG = ROOT / "data" / "runs.jsonl"

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
HEADERS = {"User-Agent": "threat-intel-pipeline (github.com/seanlanning)"}
NVD_HEADERS = {**HEADERS, **({"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {})}
NVD_SLEEP = 1 if os.environ.get("NVD_API_KEY") else 6  # NVD asks for ~6s between unauthenticated calls


def now_utc():
    return datetime.now(timezone.utc)


def load_state():
    return json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {}


def save_json_gz(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        json.dump(obj, f)


def get_json(url, params=None, headers=HEADERS, tries=4):
    for attempt in range(1, tries + 1):
        try:
            r = requests.get(url, params=params, headers=headers, timeout=60)
            if r.status_code in (403, 429, 500, 502, 503, 504):
                raise requests.HTTPError(f"HTTP {r.status_code}")
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError) as e:
            if attempt == tries:
                raise
            wait = 10 * attempt
            print(f"  retry {attempt}/{tries - 1} after error: {e} (waiting {wait}s)")
            time.sleep(wait)


def ingest_kev(state, stamp):
    last_err = None
    for url in KEV_URLS:
        try:
            kev = get_json(url, tries=2)
            break
        except Exception as e:  # try the GitHub mirror next
            last_err = e
            print(f"  KEV source failed: {url} ({e})")
    else:
        raise RuntimeError(f"All KEV sources failed: {last_err}")

    version = kev.get("catalogVersion")
    rows = len(kev.get("vulnerabilities", []))
    if version == state.get("kev_catalog_version"):
        print(f"  KEV unchanged (version {version}), nothing landed")
        return {"rows": 0, "status": "unchanged", "version": version}, [v["cveID"] for v in kev["vulnerabilities"]]

    save_json_gz(BRONZE / "kev" / "kev_latest.json.gz", kev)
    save_json_gz(BRONZE / "kev" / "history" / f"kev_{version}.json.gz", {
        "catalogVersion": version,
        "dateReleased": kev.get("dateReleased"),
        "cveIDs": [v["cveID"] for v in kev["vulnerabilities"]],
    })
    state["kev_catalog_version"] = version
    print(f"  KEV landed: version {version}, {rows} vulnerabilities")
    return {"rows": rows, "status": "loaded", "version": version}, [v["cveID"] for v in kev["vulnerabilities"]]


def nvd_window(start, end):
    """All KEV CVEs modified between start and end (NVD allows max 120 days per call)."""
    out, idx = [], 0
    while True:
        # hasKev is a flag with no value, so it goes straight into the URL
        url = (f"{NVD_URL}?hasKev&resultsPerPage=2000&startIndex={idx}"
               f"&lastModStartDate={start.strftime('%Y-%m-%dT%H:%M:%S.000Z')}"
               f"&lastModEndDate={end.strftime('%Y-%m-%dT%H:%M:%S.000Z')}")
        page = get_json(url, headers=NVD_HEADERS)
        out.extend(page.get("vulnerabilities", []))
        idx += page.get("resultsPerPage", 0)
        time.sleep(NVD_SLEEP)
        if idx >= page.get("totalResults", 0) or page.get("resultsPerPage", 0) == 0:
            return out


def nvd_full():
    """First run: every CVE in KEV, paged."""
    out, idx = [], 0
    while True:
        page = get_json(f"{NVD_URL}?hasKev&resultsPerPage=2000&startIndex={idx}", headers=NVD_HEADERS)
        out.extend(page.get("vulnerabilities", []))
        idx += page.get("resultsPerPage", 0)
        time.sleep(NVD_SLEEP)
        if idx >= page.get("totalResults", 0) or page.get("resultsPerPage", 0) == 0:
            return out


def ingest_nvd(state, stamp):
    end = now_utc()
    wm = state.get("nvd_watermark")
    if wm is None:
        print("  NVD: first run, backfilling every KEV CVE")
        records = nvd_full()
    else:
        start = datetime.fromisoformat(wm) - timedelta(minutes=5)  # small overlap, deduped in Silver
        records = []
        while start < end:
            chunk_end = min(start + timedelta(days=119), end)
            records.extend(nvd_window(start, chunk_end))
            start = chunk_end
    if records:
        save_json_gz(BRONZE / "nvd" / f"nvd_{stamp}.json.gz", {"fetched_at": end.isoformat(), "vulnerabilities": records})
    state["nvd_watermark"] = end.isoformat()
    print(f"  NVD landed: {len(records)} records")
    return {"rows": len(records), "status": "loaded" if records else "no changes"}


def ingest_epss(state, stamp, cves):
    today = now_utc().date().isoformat()
    if state.get("epss_date") == today:
        print(f"  EPSS already pulled for {today}")
        return {"rows": 0, "status": "unchanged"}
    rows = []
    for i in range(0, len(cves), 100):
        batch = cves[i:i + 100]
        page = get_json(EPSS_URL, params={"cve": ",".join(batch), "limit": 100})
        rows.extend(page.get("data", []))
        time.sleep(0.5)
    score_date = rows[0]["date"] if rows else today
    save_json_gz(BRONZE / "epss" / f"epss_{score_date}.json.gz", {"fetched_at": now_utc().isoformat(), "data": rows})
    state["epss_date"] = today
    print(f"  EPSS landed: {len(rows)} scores for {score_date}")
    return {"rows": len(rows), "status": "loaded", "score_date": score_date}


def ensure_placeholders():
    # dbt reads every file in these folders; an empty file keeps the first build working even if an API was down
    for folder, key in (("nvd", "vulnerabilities"), ("epss", "data")):
        d = BRONZE / folder
        if not any(d.glob("*.json.gz")):
            save_json_gz(d / f"{folder}_0000_empty.json.gz", {"fetched_at": None, key: []})


def main():
    started = now_utc()
    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    state = load_state()
    run = {"run_at": started.isoformat(), "sources": {}}
    failed = False

    print("CISA KEV")
    kev_result, cves = ingest_kev(state, stamp)  # KEV failing is fatal: everything depends on it
    run["sources"]["kev"] = kev_result

    for name, fn in (("nvd", lambda: ingest_nvd(state, stamp)), ("epss", lambda: ingest_epss(state, stamp, cves))):
        print(name.upper())
        try:
            run["sources"][name] = fn()
        except Exception as e:  # one flaky API shouldn't stop the dashboard from updating
            failed = True
            run["sources"][name] = {"rows": 0, "status": f"failed: {e}"[:200]}
            print(f"  {name} FAILED: {e}")

    ensure_placeholders()
    run["seconds"] = round((now_utc() - started).total_seconds(), 1)
    STATE_FILE.write_text(json.dumps(state, indent=2))
    with RUN_LOG.open("a") as f:
        f.write(json.dumps(run) + "\n")
    print(json.dumps(run, indent=2))
    return 0 if not failed or os.environ.get("ALLOW_PARTIAL", "1") == "1" else 1


if __name__ == "__main__":
    sys.exit(main())
