-- Silver: one row per CVE in the latest CISA KEV catalog snapshot
with raw as (
    select catalogVersion as catalog_version, dateReleased as date_released, unnest(vulnerabilities) as v
    from read_json('{{ var("bronze") }}/kev/kev_latest.json.gz',
                   columns = {catalogVersion: 'VARCHAR', dateReleased: 'VARCHAR', vulnerabilities: 'JSON[]'})
)
select
    upper(trim(v ->> 'cveID'))                         as cve_id,
    trim(v ->> 'vendorProject')                        as vendor,
    trim(v ->> 'product')                              as product,
    v ->> 'vulnerabilityName'                          as vulnerability_name,
    cast(v ->> 'dateAdded' as date)                    as date_added,
    cast(v ->> 'dueDate' as date)                      as due_date,
    (v ->> 'knownRansomwareCampaignUse') = 'Known'     as ransomware_known,
    v ->> 'shortDescription'                           as short_description,
    v ->> 'requiredAction'                             as required_action,
    cast(v -> 'cwes' as varchar[])                     as cwes,
    catalog_version,
    cast(date_released as timestamp)                   as catalog_released_at
from raw
