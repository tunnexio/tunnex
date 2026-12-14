-- FQDN-UX-1 D3/D1: archive instead of delete, and record answers that were
-- dropped because they fell outside the site's approved ranges.
--
-- Self-contained on purpose: this file is renumbered when the branch is
-- rebased, so it depends on nothing newer than the FQDN schema (0110-0232).
--
-- D3 (F1). A resource with resolver history cannot be deleted (its generations,
-- answers and gateway DNS requests are immutable history and RESTRICT the
-- row). Archiving keeps the row and that history, clears the resolver binding
-- in the same service transaction (so the scheduler, mailbox and policy
-- snapshot, which all join on the binding, stop at once) and frees the
-- hostname and name for a new resource: both stay unique only among
-- non-archived rows.

ALTER TABLE fqdn_resources
    ADD COLUMN archived_at timestamptz NULL;

-- An archived resource is never bound: it cannot resolve or compile.
ALTER TABLE fqdn_resources
    ADD CONSTRAINT fqdn_resources_archived_unbound
    CHECK (archived_at IS NULL OR (resolver_site_id IS NULL AND resolver_node_id IS NULL AND application_ipsec_connection_id IS NULL));

ALTER TABLE fqdn_resources
    DROP CONSTRAINT fqdn_resources_org_id_fqdn_key;
CREATE UNIQUE INDEX fqdn_resources_org_fqdn_live_key
    ON fqdn_resources (org_id, fqdn)
    WHERE archived_at IS NULL;

DROP INDEX fqdn_resources_org_name_key;
CREATE UNIQUE INDEX fqdn_resources_org_name_live_key
    ON fqdn_resources (org_id, lower(name))
    WHERE archived_at IS NULL;

-- Archiving is one way: a restored row could collide with the live hostname
-- that replaced it. A new resource is created instead.
CREATE FUNCTION fqdn_resource_archive_one_way() RETURNS trigger AS $$
BEGIN
    IF OLD.archived_at IS NOT NULL THEN
        RAISE EXCEPTION 'an archived FQDN resource cannot be changed';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER fqdn_resource_archive_before_update
    BEFORE UPDATE ON fqdn_resources
    FOR EACH ROW EXECUTE FUNCTION fqdn_resource_archive_one_way();

-- A rule can never name an archived resource, whichever writer inserts it.
CREATE FUNCTION fqdn_policy_destination_not_archived() RETURNS trigger AS $$
BEGIN
    IF NEW.dst_fqdn_resource_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM fqdn_resources r
        WHERE r.id = NEW.dst_fqdn_resource_id AND r.org_id = NEW.org_id AND r.archived_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'an archived FQDN resource cannot be a rule destination';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER fqdn_policy_destination_not_archived_before_write
    BEFORE INSERT OR UPDATE OF dst_fqdn_resource_id ON policy_rules
    FOR EACH ROW WHEN (NEW.dst_fqdn_resource_id IS NOT NULL)
    EXECUTE FUNCTION fqdn_policy_destination_not_archived();

-- D1 (F4). The resolver records the answers it refused (outside the approved
-- routed ranges, or a Tunnex-owned address) on the generation that recorded
-- the outcome, so the console can say which addresses were dropped. Bounded
-- like the accepted answer set; host addresses only.
ALTER TABLE fqdn_resource_answer_generations
    ADD COLUMN dropped_addresses inet[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(dropped_addresses) <= 32);

-- D5: decommissioning a gateway or site that once resolved FQDN DNS.
--
-- Resolver history (generations, resolver configuration revisions, gateway
-- DNS requests) used to RESTRICT the gateway and site forever. It now keeps
-- the gateway and site ids as plain historical values: the insert-time
-- triggers (fqdn_resolver_context_is_selected,
-- fqdn_resolver_config_context_is_selected) still prove the pair was an
-- active gateway of that site in this organization when the row was written,
-- and every reader joins nodes/sites, so a detached row matches nothing and
-- compiles nothing. Published generations are immutable, so detaching by id
-- (not SET NULL) is the only way that keeps them byte-for-byte.
ALTER TABLE fqdn_resource_answer_generations
    DROP CONSTRAINT fqdn_resource_answer_generations_org_id_resolver_node_id_fkey,
    DROP CONSTRAINT fqdn_resource_answer_generations_resolver_site_id_fkey;
ALTER TABLE fqdn_resolver_context_configs
    DROP CONSTRAINT fqdn_resolver_context_configs_org_id_gateway_id_fkey,
    DROP CONSTRAINT fqdn_resolver_context_configs_site_id_fkey;
ALTER TABLE fqdn_gateway_dns_requests
    DROP CONSTRAINT fqdn_gateway_dns_requests_gateway_id_fkey,
    DROP CONSTRAINT fqdn_gateway_dns_requests_site_id_fkey;

-- Live use still refuses, with the hostnames named (the API maps the
-- 'fqdn_in_use|<gateway|site>|<hostnames>' message to a plain sentence).
-- Otherwise the gateway's or site's live FQDN state is ended first: active
-- generations withdrawn, pending DNS requests expired, the active resolver
-- configuration retired. Bound resources (fqdn_resources) keep their
-- RESTRICT foreign keys as the last line of defence.
CREATE FUNCTION fqdn_detach_before_gateway_or_site_delete() RETURNS trigger AS $$
DECLARE
    kind text := CASE TG_TABLE_NAME WHEN 'nodes' THEN 'gateway' ELSE 'site' END;
    hostnames text;
    in_use integer;
BEGIN
    SELECT count(*), string_agg(fqdn, ', ' ORDER BY fqdn) FILTER (WHERE rn <= 5)
      INTO in_use, hostnames
      FROM (SELECT r.fqdn, row_number() OVER (ORDER BY r.fqdn) AS rn
              FROM fqdn_resources r
             WHERE r.org_id = OLD.org_id AND r.archived_at IS NULL
               AND ((kind = 'gateway' AND r.resolver_node_id = OLD.id)
                 OR (kind = 'site' AND r.resolver_site_id = OLD.id))) bound;
    IF in_use > 0 THEN
        IF in_use > 5 THEN
            hostnames := hostnames || ' and ' || (in_use - 5) || ' more';
        END IF;
        RAISE EXCEPTION 'fqdn_in_use|%|%', kind, hostnames;
    END IF;
    UPDATE fqdn_resource_answer_generations
       SET state = 'withdrawn', ended_at = clock_timestamp(), failure_code = 'gateway_removed'
     WHERE org_id = OLD.org_id AND state = 'active'
       AND ((kind = 'gateway' AND resolver_node_id = OLD.id) OR (kind = 'site' AND resolver_site_id = OLD.id));
    UPDATE fqdn_gateway_dns_requests
       SET state = 'expired', expired_at = now()
     WHERE org_id = OLD.org_id AND state = 'pending'
       AND ((kind = 'gateway' AND gateway_id = OLD.id) OR (kind = 'site' AND site_id = OLD.id));
    UPDATE fqdn_resolver_context_configs
       SET state = 'retired', retired_at = now()
     WHERE org_id = OLD.org_id AND state = 'active'
       AND ((kind = 'gateway' AND gateway_id = OLD.id) OR (kind = 'site' AND site_id = OLD.id));
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER fqdn_detach_before_gateway_delete
    BEFORE DELETE ON nodes
    FOR EACH ROW EXECUTE FUNCTION fqdn_detach_before_gateway_or_site_delete();
CREATE TRIGGER fqdn_detach_before_site_delete
    BEFORE DELETE ON sites
    FOR EACH ROW EXECUTE FUNCTION fqdn_detach_before_gateway_or_site_delete();
