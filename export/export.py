"""Export Gold tables + pipeline health to site/data.json for the dashboard."""
import json
import os
from datetime import date, datetime, timezone
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[1]
DB = os.environ.get("DUCKDB_PATH", str(ROOT / "warehouse.duckdb"))
OUT = ROOT / "site" / "data.json"


def rows(con, sql):
    cur = con.execute(sql)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def one(con, sql):
    return rows(con, sql)[0]


def default(o):
    if isinstance(o, (date, datetime)):
        return o.isoformat()
    raise TypeError(type(o))


def dbt_summary():
    p = ROOT / "dbt" / "target" / "run_results.json"
    if not p.exists():
        return None
    res = json.loads(p.read_text())["results"]
    tests = [r for r in res if r["unique_id"].startswith("test.")]
    models = [r for r in res if r["unique_id"].startswith("model.")]
    return {
        "models_built": sum(r["status"] == "success" for r in models),
        "tests_total": len(tests),
        "tests_passed": sum(r["status"] == "pass" for r in tests),
        "tests_warned": sum(r["status"] == "warn" for r in tests),
        "tests_failed": sum(r["status"] in ("fail", "error") for r in tests),
    }


def run_history(n=28):
    p = ROOT / "data" / "runs.jsonl"
    if not p.exists():
        return []
    lines = [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
    return lines[-n:]


def main():
    con = duckdb.connect(DB, read_only=True)
    f = "gold.fct_kev"
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "catalog": one(con, f"select max(catalog_version) as version, max(date_added) as newest_added from {f}"),
        "kpis": one(con, f"""
            select count(*) as total,
                   count(*) filter (where date_added >= current_date - 7)   as last_7d,
                   count(*) filter (where date_added >= current_date - 30)  as last_30d,
                   count(*) filter (where date_added >= current_date - 365) as last_365d,
                   count(*) filter (where date_added >= current_date - 60 and date_added < current_date - 30) as prior_30d,
                   count(*) filter (where ransomware_known) as ransomware,
                   count(*) filter (where severity = 'Critical') as critical,
                   count(*) filter (where cvss_score is not null) as scored,
                   median(days_to_remediate) as median_days_to_due,
                   median(days_disclosure_to_kev) filter (where date_added >= current_date - 365) as median_days_disclosure_to_kev_365d,
                   count(distinct vendor) as vendors
            from {f}"""),
        "weekly": rows(con, "select week_start, added, ransomware_added from gold.mart_weekly_additions order by week_start"),
        "vendors_365d": rows(con, """select vendor, kev_last_365d as n, ransomware_linked, avg_cvss
                                     from gold.mart_vendor_risk where kev_last_365d > 0
                                     order by kev_last_365d desc, vendor limit 10"""),
        "vendors_all": rows(con, """select vendor, kev_total as n, ransomware_linked
                                    from gold.mart_vendor_risk order by kev_total desc, vendor limit 10"""),
        "severity": rows(con, f"""select severity, count(*) as n from {f}
                                  where date_added >= current_date - 365 group by severity"""),
        "latest": rows(con, f"""select cve_id, vendor, product, vulnerability_name, date_added, due_date,
                                       ransomware_known, cvss_score, severity, round(epss, 4) as epss
                                from {f} order by date_added desc, cve_id desc limit 30"""),
        "top_epss": rows(con, f"""select cve_id, vendor, product, round(epss, 4) as epss, epss_percentile,
                                         date_added, ransomware_known
                                  from {f} where epss is not null and date_added >= current_date - 365
                                  order by epss desc, date_added desc limit 10"""),
        "epss_movers": rows(con, f"""select cve_id, vendor, product, round(epss, 4) as epss,
                                            round(epss_change_7d, 4) as change
                                     from {f} where epss_change_7d is not null and abs(epss_change_7d) >= 0.01
                                     order by abs(epss_change_7d) desc limit 8"""),
        "cwes": rows(con, f"""select cwe, count(*) as n from (select unnest(cwes) as cwe from {f}
                              where date_added >= current_date - 365) where cwe like 'CWE-%'
                              group by cwe order by n desc limit 8"""),
        "dbt": dbt_summary(),
        "runs": run_history(),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, default=default, separators=(",", ":")))
    print(f"Wrote {OUT} ({OUT.stat().st_size / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
