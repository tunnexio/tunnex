-- OBS-ALERT-1: AI Gateway signals (workload API key expiring, daily cost limit reached, model without a
-- price) are recorded in the alert centre and name the workload, user group or agent group they are about.
ALTER TABLE alert_occurrences DROP CONSTRAINT alert_occurrences_resource_type_check;
ALTER TABLE alert_occurrences ADD CONSTRAINT alert_occurrences_resource_type_check CHECK (resource_type IN ('','agent','gateway','site','device','kubernetes_cluster','kubernetes_service','ipsec_connection','ai_workload','user_group','agent_group'));
