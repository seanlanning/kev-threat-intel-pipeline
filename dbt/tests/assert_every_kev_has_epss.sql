-- Coverage check: warn if more than 5% of KEV CVEs are missing an EPSS score
{{ config(severity='warn') }}
select count(*) filter (where epss is null) as missing, count(*) as total
from {{ ref('fct_kev') }}
having count(*) filter (where epss is null) > 0.05 * count(*)
