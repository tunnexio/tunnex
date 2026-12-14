// Package ipsecguard maps the IPsec ownership boundary without coupling existing
// site and gateway services to the connection store.
package ipsecguard

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresources"
)

// ResourceConflict recognizes only schema 158's live resource references. The
// database enforces this boundary atomically against concurrent connection writes.
// FQDN hostnames that still resolve through the gateway or site (FQDN-UX-1
// D5) are explained by fqdnresources.DeleteConflict. Other errors retain
// their existing classification; no driver details escape.
func ResourceConflict(err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23503" {
		return fqdnresources.DeleteConflict(err)
	}
	switch pg.ConstraintName {
	case "ipsec_connections_site_id_org_id_fkey", "ipsec_connections_gateway_node_id_org_id_site_id_fkey":
		return apierr.Conflict("ipsec_connection_in_use", "Delete the IPsec connection before removing its site or gateway.")
	default:
		return fqdnresources.DeleteConflict(err)
	}
}
