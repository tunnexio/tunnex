-- Archived resources are history. Rolling back would either delete them or
-- make two rows claim one hostname, so the rollback refuses while any exist.
LOCK TABLE fqdn_resources, fqdn_resource_answer_generations, fqdn_resolver_context_configs, fqdn_gateway_dns_requests IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM fqdn_resources WHERE archived_at IS NOT NULL)
       OR EXISTS (SELECT 1 FROM fqdn_resource_answer_generations WHERE cardinality(dropped_addresses) > 0) THEN
        RAISE EXCEPTION 'refusing to roll back 0263: archived FQDN resources or dropped-answer history exist';
    END IF;
    IF EXISTS (SELECT 1 FROM fqdn_resource_answer_generations g WHERE NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = g.resolver_node_id AND n.org_id = g.org_id) OR NOT EXISTS (SELECT 1 FROM sites s WHERE s.id = g.resolver_site_id))
       OR EXISTS (SELECT 1 FROM fqdn_resolver_context_configs c WHERE NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = c.gateway_id AND n.org_id = c.org_id) OR NOT EXISTS (SELECT 1 FROM sites s WHERE s.id = c.site_id))
       OR EXISTS (SELECT 1 FROM fqdn_gateway_dns_requests q WHERE NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = q.gateway_id) OR NOT EXISTS (SELECT 1 FROM sites s WHERE s.id = q.site_id)) THEN
        RAISE EXCEPTION 'refusing to roll back 0263: FQDN history of a deleted gateway or site exists';
    END IF;
END;
$$;

DROP TRIGGER fqdn_detach_before_site_delete ON sites;
DROP TRIGGER fqdn_detach_before_gateway_delete ON nodes;
DROP FUNCTION fqdn_detach_before_gateway_or_site_delete();
ALTER TABLE fqdn_gateway_dns_requests
    ADD CONSTRAINT fqdn_gateway_dns_requests_gateway_id_fkey FOREIGN KEY (gateway_id) REFERENCES nodes(id) ON DELETE RESTRICT,
    ADD CONSTRAINT fqdn_gateway_dns_requests_site_id_fkey FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE RESTRICT;
ALTER TABLE fqdn_resolver_context_configs
    ADD CONSTRAINT fqdn_resolver_context_configs_org_id_gateway_id_fkey FOREIGN KEY (org_id, gateway_id) REFERENCES nodes(org_id, id) ON DELETE RESTRICT,
    ADD CONSTRAINT fqdn_resolver_context_configs_site_id_fkey FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE RESTRICT;
ALTER TABLE fqdn_resource_answer_generations
    ADD CONSTRAINT fqdn_resource_answer_generations_org_id_resolver_node_id_fkey FOREIGN KEY (org_id, resolver_node_id) REFERENCES nodes(org_id, id) ON DELETE RESTRICT,
    ADD CONSTRAINT fqdn_resource_answer_generations_resolver_site_id_fkey FOREIGN KEY (resolver_site_id) REFERENCES sites(id) ON DELETE RESTRICT;

ALTER TABLE fqdn_resource_answer_generations DROP COLUMN dropped_addresses;

DROP TRIGGER fqdn_policy_destination_not_archived_before_write ON policy_rules;
DROP FUNCTION fqdn_policy_destination_not_archived();
DROP TRIGGER fqdn_resource_archive_before_update ON fqdn_resources;
DROP FUNCTION fqdn_resource_archive_one_way();

DROP INDEX fqdn_resources_org_name_live_key;
CREATE UNIQUE INDEX fqdn_resources_org_name_key
    ON fqdn_resources (org_id, lower(name));
DROP INDEX fqdn_resources_org_fqdn_live_key;
ALTER TABLE fqdn_resources
    ADD CONSTRAINT fqdn_resources_org_id_fqdn_key UNIQUE (org_id, fqdn);

ALTER TABLE fqdn_resources DROP CONSTRAINT fqdn_resources_archived_unbound;
ALTER TABLE fqdn_resources DROP COLUMN archived_at;
