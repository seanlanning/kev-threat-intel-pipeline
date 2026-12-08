-- Freshness check: CISA adds to KEV most weeks. No additions in 21 days suggests a stale feed.
{{ config(severity='warn') }}
select max(date_added) as newest from {{ ref('stg_kev') }}
having max(date_added) < current_date - 21
