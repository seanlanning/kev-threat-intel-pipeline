-- Gold: vendor scorecard across the whole catalog and the last 365 days
select
    vendor,
    count(*)                                                        as kev_total,
    count(*) filter (where date_added >= current_date - 365)        as kev_last_365d,
    count(*) filter (where date_added >= current_date - 90)         as kev_last_90d,
    count(*) filter (where ransomware_known)                        as ransomware_linked,
    round(avg(cvss_score), 1)                                       as avg_cvss,
    round(max(epss), 4)                                             as max_epss,
    max(date_added)                                                 as last_added
from {{ ref('fct_kev') }}
group by vendor
