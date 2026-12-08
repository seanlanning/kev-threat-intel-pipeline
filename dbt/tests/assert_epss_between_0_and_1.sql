-- EPSS is a probability: anything outside 0..1 means the source or parsing broke
select * from {{ ref('stg_epss') }} where epss < 0 or epss > 1
