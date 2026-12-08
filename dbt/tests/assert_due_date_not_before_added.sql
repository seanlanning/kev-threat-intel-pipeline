-- CISA always sets the remediation due date on or after the date a CVE is added
select cve_id, date_added, due_date from {{ ref('stg_kev') }} where due_date < date_added
