-- Silver: latest NVD record per CVE across every incremental Bronze file (deduped on lastModified)
with raw as (
    select fetched_at, unnest(vulnerabilities) as v
        from read_json('{{ var("bronze") }}/nvd/*.json.gz',
                   columns = {fetched_at: 'VARCHAR', vulnerabilities: 'JSON[]'},
                   maximum_object_size = 536870912)
),
parsed as (
    select
        upper(v ->> '$.cve.id')                                        as cve_id,
        cast(v ->> '$.cve.published' as timestamp)                     as published_at,
        cast(v ->> '$.cve.lastModified' as timestamp)                  as last_modified_at,
        v ->> '$.cve.vulnStatus'                                       as vuln_status,
        coalesce(
            cast(v ->> '$.cve.metrics.cvssMetricV31[0].cvssData.baseScore' as double),
            cast(v ->> '$.cve.metrics.cvssMetricV30[0].cvssData.baseScore' as double),
            cast(v ->> '$.cve.metrics.cvssMetricV40[0].cvssData.baseScore' as double),
            cast(v ->> '$.cve.metrics.cvssMetricV2[0].cvssData.baseScore' as double)
        )                                                              as cvss_score,
        case
            when v ->> '$.cve.metrics.cvssMetricV31[0].cvssData.baseScore' is not null then '3.1'
            when v ->> '$.cve.metrics.cvssMetricV30[0].cvssData.baseScore' is not null then '3.0'
            when v ->> '$.cve.metrics.cvssMetricV40[0].cvssData.baseScore' is not null then '4.0'
            when v ->> '$.cve.metrics.cvssMetricV2[0].cvssData.baseScore'  is not null then '2.0'
        end                                                            as cvss_version,
        cast(fetched_at as timestamp)                                  as fetched_at
    from raw
)
select * exclude (rn) from (
    select *, row_number() over (partition by cve_id order by last_modified_at desc, fetched_at desc) as rn
    from parsed
    where cve_id is not null
)
where rn = 1
