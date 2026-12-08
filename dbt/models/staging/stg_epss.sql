-- Silver: EPSS score history, one row per CVE per score date
with raw as (
    select unnest(data) as d
    from read_json('{{ var("bronze") }}/epss/*.json.gz',
                   columns = {fetched_at: 'VARCHAR', data: 'JSON[]'})
)
select distinct
    upper(d ->> 'cve')                  as cve_id,
    cast(d ->> 'date' as date)          as score_date,
    cast(d ->> 'epss' as double)        as epss,
    cast(d ->> 'percentile' as double)  as epss_percentile
from raw
where d ->> 'cve' is not null
