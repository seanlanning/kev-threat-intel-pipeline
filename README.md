# KEV Threat Watch: a self-updating threat-intel pipeline

A scheduled ELT pipeline that tracks the vulnerabilities attackers are **actively exploiting right now**. Every 6 hours it pulls CISA's Known Exploited Vulnerabilities (KEV) catalog, adds NVD severity scores and FIRST EPSS exploit probabilities, models the data with dbt, runs data quality tests, and redeploys a live dashboard. No servers, no cost.

**Live dashboard:** https://seanlanning.github.io/kev-threat-intel-pipeline

## Architecture
```
GitHub Actions (cron, every 6h)
   │
   ├─ Bronze   ingest/ingest.py ──► raw JSON in data/bronze/  (committed, auditable)
   │             • CISA KEV   full snapshot, saved only when the catalog version changes
   │             • NVD API    incremental: only KEV CVEs modified since the last watermark
   │             • EPSS       one score snapshot per day for every KEV CVE
   │
   ├─ Silver   dbt + DuckDB   parse JSON, type dates, dedupe NVD to the latest record per CVE
   ├─ Gold     dbt models     fct_kev, mart_weekly_additions, mart_vendor_risk
   ├─ Tests    dbt tests      uniqueness, not-null, accepted values, EPSS range, due-date logic,
   │                          freshness and coverage warnings
   └─ Publish  export/export.py ──► site/data.json ──► GitHub Pages
```

## Engineering decisions
- **Incremental ingestion.** NVD is queried by `lastModStartDate` from a stored watermark (`data/state.json`), with a 5-minute overlap that Silver dedupes. KEV is only landed when `catalogVersion` changes, and EPSS once per day.
- **Idempotent transforms.** Bronze is the source of truth. The DuckDB warehouse is rebuilt from Bronze on every run, so a bad run never corrupts history.
- **Resilient sources.** KEV falls back to CISA's official GitHub mirror. If NVD or EPSS fails, the run still publishes, logs the failure, and catches up next run because the watermark only moves on success.
- **Observability.** Every run appends to `data/runs.jsonl`, and dbt test results are exported. The dashboard shows run history, rows loaded per source and tests passed.

## Stack
Python · DuckDB · dbt (dbt-duckdb) · SQL · GitHub Actions · GitHub Pages

## Run it locally
```bash
pip install -r requirements.txt
python ingest/ingest.py
cd dbt && dbt build --profiles-dir . && cd ..
python export/export.py
python -m http.server -d site 8000   # open http://localhost:8000
```

## Data sources
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities). This product uses the NVD API but is not endorsed or certified by the NVD.
- [FIRST EPSS API](https://www.first.org/epss/api)

---
Built by Sean Lanning · [LinkedIn](https://www.linkedin.com/in/seanlanning) · [Honeypot Attack Map](https://seanlanning.github.io/honeypot-attack-map)
