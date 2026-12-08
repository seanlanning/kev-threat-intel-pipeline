-- Gold: KEV additions per week, last 104 weeks, with zero-filled gaps
with weeks as (
    select cast(w as date) as week_start
    from range(date_trunc('week', current_date) - interval 103 week,
               date_trunc('week', current_date) + interval 1 week,
               interval 1 week) t(w)
)
select
    w.week_start,
    count(f.cve_id)                                 as added,
    count(f.cve_id) filter (where f.ransomware_known) as ransomware_added
from weeks w
left join {{ ref('fct_kev') }} f
    on date_trunc('week', f.date_added) = w.week_start
group by w.week_start
order by w.week_start
