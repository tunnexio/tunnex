package serveraccess

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	secret "github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// SMOKE-FIX-1 F18: a terminal whose gateway could not reach the server's Tunnex SSH listener withdraws the
// account's "Connection checked" and stores the reason on the server and the session, replacing the
// neutral reason the browser side recorded first.
func TestUnreachableListenerWithdrawsReadiness(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	redis := miniredis.RunT(t)
	parents, err := session.New("redis://"+redis.Addr(), time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer parents.Client().Close()
	sealer, err := secret.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	org, user, gateway, server, grant, id := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed(`INSERT INTO organizations(id,name,slug,pool_cidr) VALUES($1,'Listener fixture',$2,'10.96.0.0/24')`, org, "lst-"+org.String())
	seed(`INSERT INTO users(id,email,status,email_verified_at,app_auth_epoch) VALUES($1,$2,'active',now(),1)`, user, user.String()+"@example.invalid")
	seed(`INSERT INTO memberships(org_id,user_id,roles) VALUES($1,$2,ARRAY['owner'])`, org, user)
	seed(`INSERT INTO nodes(id,org_id,name,cert_serial,wg_public_key,endpoint,status,enrolled_kind,last_seen_at,cert_not_after) VALUES($1,$2,'RDP gateway','rdp-test-cert','rdp-test-key','gateway.invalid:51820','active','gateway',now(),now()+interval '1 hour')`, gateway, org)
	seed(`INSERT INTO server_access_settings(org_id,enabled,ca_private_sealed,ca_public) VALUES($1,true,'unused','unused')`, org)
	seed(`INSERT INTO server_access_servers(id,org_id,gateway_id,name,private_ip,ssh_port,host_fingerprint,accounts,ready_accounts,enabled,os) VALUES($1,$2,$3,'gcp-app','10.1.2.3',2222,'SHA256:fixture',ARRAY['ubuntu'],ARRAY['ubuntu'],true,'linux')`, server, org, gateway)
	seed(`INSERT INTO server_access_grants(id,org_id,server_id,account,user_id,starts_at,expires_at,created_by) VALUES($1,$2,$3,'ubuntu',$4,now(),now()+interval '1 hour',$4)`, grant, org, server, user)
	parent, err := parents.CreateWithMFAAuthority(ctx, user, "local_password", 1, time.Now(), session.MFAAssuranceLocalTOTP)
	if err != nil {
		t.Fatal(err)
	}
	defer parents.Delete(context.Background(), parent.ID)
	svc := New(pool, parents, sealer, true)
	registered, err := svc.Server(ctx, org, server)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(parentBinding{Org: org, User: user, Token: parent.ID, AuthorityHash: serverAuthorityHash(registered)})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealer.Seal(raw)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(parent.ID))
	seed(`INSERT INTO server_access_sessions(id,org_id,server_id,gateway_id,user_id,parent_sealed,parent_hash,parent_epoch,grant_id,account,revision,gateway_serial,kind,status,expires_at,idle_deadline,recording_enabled,browser_claimed_at) VALUES($1,$2,$3,$4,$5,$6,$7,1,$8,'ubuntu',1,'rdp-test-cert','terminal','connecting',now()+interval '5 minutes',now()+interval '5 minutes',false,now())`, id, org, server, gateway, user, []byte(sealed), hash[:], grant)

	// The browser side saw the stream end first and recorded the neutral reason.
	seed(`UPDATE server_access_sessions SET status='ended',reason=$2,ended_at=now() WHERE id=$1`, id, ServerSessionEnded)
	if err := svc.Complete(ctx, org, gateway, id, "rdp-test-cert", "ssh_unreachable"); err != nil {
		t.Fatal(err)
	}
	var reason, lastError string
	var ready []string
	if err := pool.QueryRow(ctx, `SELECT reason FROM server_access_sessions WHERE id=$1`, id).Scan(&reason); err != nil || reason != "ssh_unreachable" {
		t.Fatalf("session reason = %q (%v)", reason, err)
	}
	if err := pool.QueryRow(ctx, `SELECT ready_accounts,last_error FROM server_access_servers WHERE id=$1`, server).Scan(&ready, &lastError); err != nil || len(ready) != 0 || lastError != "ssh_unreachable" {
		t.Fatalf("server ready=%v last_error=%q (%v)", ready, lastError, err)
	}
}
