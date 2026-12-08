-- Gold: every KEV entry enriched with NVD severity and its latest EPSS score (plus 7-day change)
with epss_latest as (
    select * from (
        select *, row_number() over (partition by cve_id order by score_date desc) as rn
        from {{ ref('stg_epss') }}
    ) where rn = 1
),
epss_prior as (
    -- the oldest score we hold from the last 7 days before the latest date, for a week-over-week delta
    select e.cve_id, arg_min(e.epss, e.score_date) as epss_prior, min(e.score_date) as prior_date
    from {{ ref('stg_epss') }} e
    join epss_latest l using (cve_id)
    where e.score_date >= l.score_date - interval 7 day and e.score_date < l.score_date
    group by e.cve_id
)
select
    k.cve_id,
    k.vendor,
    k.product,
    k.vulnerability_name,
    k.date_added,
    k.due_date,
    k.due_date - k.date_added                       as days_to_remediate,
    k.ransomware_known,
    k.cwes,
    n.published_at,
    n.cvss_score,
    n.cvss_version,
    case
        when n.cvss_score >= 9.0 then 'Critical'
        when n.cvss_score >= 7.0 then 'High'
        when n.cvss_score >= 4.0 then 'Medium'
        when n.cvss_score >  0   then 'Low'
        else 'Not scored'
    end                                             as severity,
    case when n.published_at is not null
         then date_diff('day', cast(n.published_at as date), k.date_added) end as days_disclosure_to_kev,
    l.epss,
    l.epss_percentile,
    l.score_date                                    as epss_date,
    l.epss - p.epss_prior                           as epss_change_7d,
    k.catalog_version
from {{ ref('stg_kev') }} k
left join {{ ref('stg_nvd') }} n using (cve_id)
left join epss_latest l using (cve_id)
left join epss_prior p using (cve_id)
