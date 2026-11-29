-- The earlier schema cannot hold these rows; they are alert-centre history, not configuration.
DELETE FROM alert_occurrences WHERE resource_type IN ('ai_workload','user_group','agent_group');
ALTER TABLE alert_occurrences DROP CONSTRAINT alert_occurrences_resource_type_check;
ALTER TABLE alert_occurrences ADD CONSTRAINT alert_occurrences_resource_type_check CHECK (resource_type IN ('','agent','gateway','site','device','kubernetes_cluster','kubernetes_service','ipsec_connection'));
