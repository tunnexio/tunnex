package http

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/sandboxproduct"
	"github.com/tunnexio/tunnex/apps/api/internal/tenancy"
)

// minimal valid bodies so a gated POST/PATCH passes spec validation and reaches
// the handler's authorization check (which is what we're asserting fails closed).
// keyed by lower(operationId) so a valid body accompanies gated POST/PATCH ops
// (otherwise the validator 400s on the missing body before auth is checked).
var walkBodies = map[string]string{
	"createsandbox":            `{"template_id":"00000000-0000-4000-8000-000000000001","name":"walk","requested_scope":[],"ttl_seconds":300,"ssh_public_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"]}`,
	"sandboxaction":            `{"generation":1,"desired_state":"stopped"}`,
	"createcustomsandboxskill": `{"document":"walk"}`,
	"editcustomsandboxskill":   `{"document":"walk","generation":1}`,

	"updateappaccessmanagement":   `{"expected_version":1,"catalog_visible":false,"app_admin_user_id":null}`,
	"createappaccessrequest":      `{}`,
	"decideappaccessrequest":      `{"expected_version":1,"decision":"approved","expires_at":null}`,
	"createmanagedappaccessgrant": `{"app_id":"00000000-0000-4000-8000-000000000001","subject_kind":"user","subject_id":"00000000-0000-4000-8000-000000000002","enabled":true,"starts_at":null,"expires_at":null}`,
	"updatemanagedappaccessgrant": `{"enabled":false,"starts_at":null,"expires_at":null,"expected_version":1}`,
	"revokemanagedappaccessgrant": `{"expected_version":1}`,

	"updateappaccessmfapolicy":            `{"require_mfa":true,"expected_version":1}`,
	"mfastepup":                           `{"code":"123456"}`,
	"updateappaccessdomains":              `{"portal_url":"https://internal.tunnex.app","app_base_domain":"internal.tunnex.app","expected_version":0}`,
	"updateserveraccessinstallation":      `{"enabled":true,"expected_version":0}`,
	"rerunhostupgrade":                    `{}`,
	"requesthostupgrade":                  `{}`,
	"createappaccesspublicationoperation": `{"expected_version":1,"revision":1,"digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","check_id":"00000000-0000-4000-8000-000000000001","idempotency_key":"00000000-0000-4000-8000-000000000002"}`,
	"cancelappaccesspublicationoperation": `{"expected_operation_version":1}`,
	"disableappaccesspublication":         `{"expected_application_version":1,"expected_authority_version":0}`,
	"rollbackappaccessdraft":              `{"expected_version":1,"revision":1}`,
	"launchmyappaccessapp":                `{"nonce_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","relative_target":"/"}`,
	"requestappaccesscheck":               `{"expected_version":1}`,
	"createappaccessgrant":                `{"app_id":"00000000-0000-4000-8000-000000000001","subject_kind":"user","subject_id":"00000000-0000-4000-8000-000000000002","enabled":true,"starts_at":null,"expires_at":null}`,
	"updateappaccessgrant":                `{"enabled":false,"starts_at":null,"expires_at":null,"expected_version":1}`,
	"revokeappaccessgrant":                `{"expected_version":1}`,
	"previewappaccesseffectiveaccess":     `{"user_id":"00000000-0000-4000-8000-000000000002"}`,
	// AA-1 inert draft metadata reaches authentication without publishing access.
	"updateappaccesssettings":       `{"enabled":false,"expected_version":1}`,
	"createappaccessapplication":    `{"name":"Walk","description":"","icon":"app","origin_url":"https://origin.example.test","gateway_id":"00000000-0000-4000-8000-000000000001","public_hostname":"walk.apps.example.test","idle_timeout_seconds":1800,"absolute_timeout_seconds":28800}`,
	"updateappaccessapplication":    `{"name":"Walk","description":"","icon":"app","origin_url":"https://origin.example.test","gateway_id":"00000000-0000-4000-8000-000000000001","public_hostname":"walk.apps.example.test","idle_timeout_seconds":1800,"absolute_timeout_seconds":28800,"expected_version":1}`,
	"setcrossgatewayclientsenabled": `{"enabled":true}`,
	"updateaitransportsettings":     `{"allow_http":false,"allow_vpn_http":true,"revision":1}`,
	"updateserveremailsettings":     `{"enabled":false,"host":"","port":587,"from":"","username":"","revision":0,"password_action":"keep"}`,
	"updateserverpasswordpolicy":    `{"min_length":12,"require_letters_and_numbers":false,"revision":0}`,
	"testserveremailsettings":       `{"enabled":true,"host":"smtp.example.test","port":587,"from":"test@example.test","username":"","revision":0,"password_action":"keep"}`,
	"createipsecproviderconnection": providerWireBody(),
	"checkipsecconfiguration":       configurationCheckFixture,
	"setipsecconnectionintent":      `{"intent":"disabled"}`,
	"setipsecsettings":              `{"enabled":false,"expected_revision":0}`,
	"putaiusermodelgrant":           `{"group_id":"00000000-0000-4000-8000-000000000001","connection_id":"00000000-0000-4000-8000-000000000002","model":"openrouter/test","enabled":true,"expected_revision":0}`,
	"putaiusergroupcostlimit":       `{"daily_usd_threshold":5,"expected_revision":0}`,
	"putaimodelprice":               `{"model":"openrouter/walk","input_cost_per_token":0.0000001,"output_cost_per_token":0.0000002,"expected_revision":0}`,
	"putaicostsettings":             `{"unknown_price_policy":"block","request_log_retention_days":30,"expected_revision":0}`,
	"savessoconnection":             `{"name":"Walk","provider":"okta","issuer_url":"https://company.okta.com","client_id":"walk"}`,
	"activatessoconnection":         `{"enabled":false,"revision":1}`,
	"testssoconnection":             `{"link_account":false}`,
	"configureconnectivityprofile":  `{"enabled":false,"relay_url":"","expected_revision":0}`,
	"publishconnectivitysnapshot":   `{"sequence":1,"payload":"{}"}`,
	// ⚠ A body is required so the 401 is about AUTHENTICATION, not about a missing field. Without one the
	// spec validator answers 400 first and the walk cannot tell "you are not signed in" from "your JSON is
	// wrong" — which is exactly the confusion the walk exists to rule out.
	"installlicense": `{"key":"tnxl_walk-probe"}`,
	// ⛔ The forced-password-change escape hatch. It is the ONE authenticated route not blocked by a
	// forced change — without a body the validator 400s first and the walk cannot prove it still 401s.
	"changepassword": `{"current_password":"walk-probe-current","new_password":"walk-probe-new-password"}`,
	// ⛔ THE CROSS-TENANT SURFACE (S12.11). The walk CAUGHT these: both routes answered 400 to a sessionless
	// caller, so an unauthenticated stranger was being told about request-body validation on the one surface
	// that edits privileges in organizations the caller is not in.
	"adminsetorgrole":                   `{"role":"member"}`,
	"adminsetcpadmin":                   `{"granted":true}`,
	"updategatewayendpoint":             `{"url":"https://agent.example.com:8443"}`,
	"updatehostbackupschedule":          `{"schedule":"daily","keep":7}`,
	"updatehostbackuprestoretest":       `{"restore_test":"weekly"}`,
	"updatehostbackupalertorganization": `{"organization_id":"00000000-0000-4000-8000-000000000001"}`,
	// BKP-UX-2: "none" is a valid body that names no destination and reaches nothing.
	"updatehostbackupdestination": `{"provider":"none"}`,
	"testhostbackupdestination":   `{"provider":"none"}`,
	"createorganization":          `{"name":"Walk","slug":"walk-test"}`,
	"updateorganization":          `{"name":"Walk"}`,
	"setssoconfig":                `{"client_id":"x","client_secret":"y","enabled":true}`,
	"createinvitation":            `{"email":"walk@example.com","role":"member"}`,
	"changememberroles":           `{"roles":["member","ai-admin"]}`,
	"changememberrole":            `{"role":"member"}`,
	"resizepool":                  `{"cidr":"10.0.0.0/24"}`,
	"resendinvitation":            `{"email":"walk@example.com"}`,
	"revokeinvitation":            `{"email":"walk@example.com"}`,
	"issuejointoken":              `{"node_name":"walk-node"}`,
	"issueagentbootstraptoken":    `{"name":"walk-agent","gateway_id":"00000000-0000-0000-0000-000000000000"}`,
	"updateagentprofile":          `{"environment":"walk"}`,
	"createdevice":                `{"name":"walk-device","node_id":"00000000-0000-0000-0000-000000000000"}`,
	"exportovpnprofile":           `{"name":"walk-ovpn","node_id":"00000000-0000-0000-0000-000000000000"}`,
	"setovpnenabled":              `{"enabled":true}`,
	// S13.1 Slice 7: the operator restore is device:restore-gated and still 401s sessionless.
	"restorenodedevices":  `{"target_node_id":"00000000-0000-0000-0000-000000000000"}`,
	"transfernodedevices": `{"target_node_id":"00000000-0000-0000-0000-000000000000"}`,
	"updatenode":          `{"name":"gw"}`,
	// S5.1 CLI-auth gated ops (cliToken/cliDeviceStart/cliDeviceToken are public).
	"cliauthorize":     `{"redirect_uri":"http://127.0.0.1:1/callback","code_challenge":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"walk"}`,
	"clideviceapprove": `{"user_code":"WALK-CODE"}`,
	// S7.5.5 MFA: enroll/confirm is session-gated (mfaVerify is public; enroll-start/disenroll have no body).
	"mfaenrollconfirm": `{"code":"123456"}`,
	"setmfaenforce":    `{"enforce":false}`,
	// S7.5.1 access-event retention: inert, structurally valid requests keep
	// the spec walk focused on authentication rather than body validation.
	"updateaccesseventretention": `{"retention_days":30,"cleanup_interval_minutes":60,"expected_revision":0}`,
	"runaccesseventprune":        `{"idempotency_key":"walk-prune"}`,
	// S10.2 machine credentials (machine:manage-gated; a valid body so the POST reaches auth, not the validator).
	"mintmachinecredential": `{"name":"walk-op"}`,
	// S15.1 owner assignment (machine:manage-gated). ⛔ WITHOUT THIS THE WALK CAUGHT A REAL NO-ORACLE
	// DEFECT: the required body made the request validator answer 400 BEFORE auth ran, so a sessionless
	// caller learned the endpoint exists and what it expects. A valid body pushes the request past the
	// validator so the 401 is the AUTH layer's answer, which is the thing under test.
	"assignmachinecredentialowner": `{"user_id":"11111111-1111-1111-1111-111111111111"}`,
	// S7.1 Zero Trust policy gated ops (all enterprise; each still 401s sessionless).
	"creategroup":          `{"name":"Walk"}`,
	"updategroup":          `{"name":"Walk"}`,
	"addgroupmember":       `{"user_id":"00000000-0000-0000-0000-000000000000"}`,
	"createresource":       `{"name":"Walk","cidr":"10.0.0.0/24","protocol":"any"}`,
	"updateresource":       `{"name":"Walk","cidr":"10.0.0.0/24","protocol":"any"}`,
	"createpolicyrule":     `{"src_group_id":"00000000-0000-0000-0000-000000000000","dst_kind":"group","dst_group_id":"00000000-0000-0000-0000-000000000000"}`,
	"extendgrant":          `{"expires_at":"2099-01-01T00:00:00Z"}`,
	"setpolicyruleenabled": `{"enabled":false}`,
	// S8.1 site-to-site gated ops (site:manage; each still 401s sessionless. approveSiteSubnet + listPending have no body).
	"registersite":       `{"name":"Walk"}`,
	"routelan":           `{"node_id":"00000000-0000-0000-0000-000000000000","cidr":"10.20.0.0/24"}`,
	"checkroutelanrange": `{"cidr":"10.20.0.0/24"}`,
	"sethubpriority":     `{"priority":1}`,
	"setsitelanegress":   `{"lan_egress":"gateway_address"}`,
	"addsitesubnet":      `{"cidr":"10.20.0.0/24"}`,
	"setsitednsforward":  `{"domain":"corp.local","resolver_ip":"10.20.0.53"}`,
	"bindsitenode":       `{"node_id":"00000000-0000-0000-0000-000000000000"}`,
	"setzerotrustmode":   `{"mode":"off"}`,
	// S21 resolver configuration is management-gated before endpoint validation.
	"setfqdnresolvercontextconfig": `{"endpoints":[{"address":"10.20.0.53","port":53,"transport":"udp"}]}`,
	// S10.3 Kubernetes gated ops (k8s:manage; each still 401s sessionless. deregister/unexpose have no body).
	"registerk8scluster":                `{"site_id":"00000000-0000-0000-0000-000000000000","name":"walk","vip_range":"100.64.0.0/16","service_cidr":"10.96.0.0/12","dns_zone":"k8s.example.com"}`,
	"setk8sclusterconnector":            `{"node_id":"00000000-0000-0000-0000-000000000000"}`,
	"configurek8sconnectorpool":         `{"members":[{"node_id":"00000000-0000-0000-0000-000000000000","admin_priority":100}]}`,
	"exposek8sservice":                  `{"name":"api","namespace":"prod"}`,
	"setk8sclusterprovidermetadata":     `{"provider":"aws","platform":"eks"}`,
	"setk8shasettings":                  `{"enabled":false,"expected_revision":0}`,
	"setk8sconnectorpoolhamode":         `{"requested_mode":"legacy","expected_transition_revision":0}`,
	"setk8sclusterscopesettings":        `{"enabled":false,"expected_revision":0}`,
	"createk8sclusterscope":             `{"cluster_id":"00000000-0000-0000-0000-000000000000","source":{"kind":"group","id":"00000000-0000-0000-0000-000000000000"},"initial_service_child_ids":[]}`,
	"setk8sclusterscopeactive":          `{"active":false,"expected_revision":1}`,
	"decidek8sclusterscopemembership":   `{"decision":"rejected"}`,
	"exposek8sinventoryservice":         `{"port_refs":["00000000-0000-0000-0000-000000000000"]}`,
	"createk8snamespacerule":            `{"namespace":"shop"}`,
	"updatek8snamespacerule":            `{"excluded_services":["web"]}`,
	"setk8sclusterapiaccess":            `{"enabled":true}`,
	"remintnodelifecycleclaim":          `{"node_name":"walk-gateway","expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001"}`,
	"acknowledgenodelifecycleclaim":     `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001"}`,
	"abortnodelifecycleclaim":           `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001"}`,
	"beginnodelifecycleinstall":         `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001","operation_id":"00000000-0000-4000-8000-000000000002","release_namespace":"tunnex","release_name":"tunnex-gateway","install_intent_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","requested_duration_seconds":120}`,
	"heartbeatnodelifecycleinstall":     `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001","expected_epoch":1}`,
	"cancelnodelifecycleinstall":        `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001","expected_epoch":1}`,
	"requestnodelifecycleinstallabort":  `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001","expected_epoch":1}`,
	"completenodelifecycleinstall":      `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001","expected_epoch":1,"release_ready":true}`,
	"finalizenodelifecycleinstallabort": `{"expected_generation":1,"request_id":"00000000-0000-4000-8000-000000000001","expected_epoch":1,"release_absent":true}`,
	"setdeviceapproval":                 `{"mode":"off"}`,
	// S7.5.2 IdP-group sync gated ops (enterprise; each still 401s sessionless).
	"putidpsyncconfig": `{"client_id":"x","client_secret":"y"}`,
	"mapidpgroup":      `{"idp_group_id":"grp-walk"}`,
	// S7.5.3 device health gated ops (enterprise; each still 401s sessionless).
	"puthealthcheck":     `{"mode":"warn"}`,
	"reportdevicehealth": `{"platform":"macos","os_version":"14.0","disk_encrypted":true}`,
	// F09 reusable agent policy templates. Valid inert bodies ensure the walk reaches authentication.
	"setorganizationagentpolicytemplatesenabled": `{"enabled":true}`,
	"createagentgroup":                           `{"name":"Walk"}`,
	"updateagentgroup":                           `{"name":"Walk"}`,
	"addagentgroupmember":                        `{"device_id":"00000000-0000-0000-0000-000000000000"}`,
	"createagentpolicytemplate":                  `{"name":"Walk"}`,
	"updateagentpolicytemplate":                  `{"name":"Walk"}`,
	"createagentpolicytemplateversion":           `{"items":[{"destination_kind":"resource","destination_id":"00000000-0000-0000-0000-000000000000"}]}`,
	"previewagentpolicytemplate":                 `{"group_id":"00000000-0000-0000-0000-000000000000","template_version_id":"00000000-0000-0000-0000-000000000000"}`,
	"applyagentpolicytemplate":                   `{"group_id":"00000000-0000-0000-0000-000000000000","template_version_id":"00000000-0000-0000-0000-000000000000","preview_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","idempotency_key":"walk"}`,
	"createagentmcpprofile":                      `{"name":"Walk MCP","endpoint":"https://mcp.example.test/mcp"}`,
	"assignagentmcpprofile":                      `{"group_id":"00000000-0000-0000-0000-000000000000"}`,
	"replaceagentgroupmcpprofile":                `{"profile_id":"00000000-0000-0000-0000-000000000000"}`,
	"previewagentgroupmcpprofileimpact":          `{}`,
	"acceptagentmcptooldefinition":               `{"endpoint":"https://mcp.example.test/mcp","tool_name":"walk","tool_definition_hash":"0000000000000000000000000000000000000000000000000000000000000000"}`,
	// AI-UX-1 contract operations.
	"setorganizationmcpenabled":       `{"enabled":true}`,
	"startmcpconnectionpreview":       `{"endpoint":"https://mcp.example.test/mcp","via_device_id":"00000000-0000-4000-8000-000000000001"}`,
	"connectmcpserver":                `{"target":{"device_id":"00000000-0000-4000-8000-000000000001"},"name":"Walk MCP","endpoint":"https://mcp.example.test/mcp","tools":[]}`,
	"replaceagentgroupmcptoolpolicy":  `{"tools":[]}`,
	"createagentrulesfromowneraccess": `{"keys":["walk"]}`,
	// F10 JIT agent access. Keep these structurally valid so the spec-driven
	// walk measures authentication rather than request validation.
	"setorganizationagentjitaccessenabled": `{"enabled":true}`,
	"createagentaccessrequest":             `{"device_id":"00000000-0000-0000-0000-000000000000","destination_kind":"resource","destination_id":"00000000-0000-0000-0000-000000000000","duration_seconds":300,"reason":"walk","idempotency_key":"walk-create"}`,
	"approveagentaccessrequest":            `{"idempotency_key":"walk-approve"}`,
	"rejectagentaccessrequest":             `{"reason":"walk","idempotency_key":"walk-reject"}`,
	"cancelagentaccessrequest":             `{"idempotency_key":"walk-cancel"}`,
	"revokeagentaccessrequest":             `{"idempotency_key":"walk-revoke"}`,
	// RBAC-1 role walk: structurally valid bodies so an authenticated walker reaches the permission gate
	// rather than the request validator (a 400 there proves nothing about authorization).
	"createaiworkload":                   `{"name":"walk","enabled":false,"models":[],"expected_revision":0}`,
	"updateaiworkload":                   `{"name":"walk","enabled":false,"models":[],"expected_revision":0}`,
	"createaiworkloadkey":                `{"name":"walk","reusable":false,"ephemeral":false,"expires_at":"2099-01-01T00:00:00Z","max_uses":1}`,
	"createaiworkloadstatickey":          `{"name":"walk","scope":"internal","expires_at":"2099-01-01T00:00:00Z"}`,
	"updateaiworkloadstatickey":          `{"name":"walk","expected_updated_at":"2099-01-01T00:00:00Z"}`,
	"rotateaiworkloadstatickey":          `{"expires_at":"2099-01-01T00:00:00Z"}`,
	"setaistatickeysettings":             `{"public_static_keys_allowed":false}`,
	"putaiinternalendpoint":              `{"enabled":false,"listen_addresses":["10.0.0.1"],"port":9443,"source_cidrs":["10.0.0.0/8"],"tls_mode":"tunnex_ca","expected_revision":0}`,
	"revokeaiworkloadkey":                `{"revoke_instances":false}`,
	"putaiteampolicy":                    `{"models":[],"key_ids":["walk"],"expected_revision":0}`,
	"putaiassignment":                    `{"team_id":"00000000-0000-4000-8000-000000000001","enabled":false,"models_override":[],"expected_revision":0}`,
	"setaigatewaysettings":               `{"enabled":false}`,
	"replaceagentmcptoolpolicy":          `{"rules":[]}`,
	"startagentmcpoauthconnection":       `{"endpoint":"https://mcp.example.test/mcp","protected_resource":"https://mcp.example.test/mcp","issuer":"https://issuer.example.test","scopes":["walk"],"client_id":"walk"}`,
	"updateauditlogretention":            `{"retention_days":30,"cleanup_interval_minutes":60,"expected_revision":0}`,
	"runauditlogprune":                   `{"idempotency_key":"walk-prune"}`,
	"createfqdnresource":                 `{"name":"walk","fqdn":"walk.example.test","protocol":"any"}`,
	"updatefqdnresource":                 `{"name":"walk","fqdn":"walk.example.test","protocol":"any"}`,
	"previewfqdnresourceimpact":          `{"name":"walk","fqdn":"walk.example.test","protocol":"any"}`,
	"setfqdnresourceenabled":             `{"enabled":false}`,
	"setorganizationagentquota":          `{"max_agent_identities":1}`,
	"setorganizationagentruntimeenabled": `{"enabled":false}`,
	"setorganizationalertingenabled":     `{"enabled":false}`,
	"createalertdestination":             `{"kind":"webhook","name":"walk","endpoint":"https://hooks.example.test/walk"}`,
	"addalertdestinationsubscription":    `{"event_key":"gateway.offline"}`,
}

// Required query tuples serve the same purpose as walkBodies: make the request
// structurally valid so this walk measures authentication rather than the
// generated parameter validator. Keep values inert and non-secret.
var walkQueries = map[string]string{
	"deleteaimodelprice":                      "?model=openrouter/walk&expected_revision=1",
	"deletecustomsandboxskill":                "?generation=1",
	"listappaccessgrantsubjects":              "?kind=user",
	"archiveappaccessapplication":             "?expected_version=1",
	"getipseceligibility":                     "?site_id=00000000-0000-4000-8000-000000000001&gateway_node_id=00000000-0000-4000-8000-000000000002",
	"getconnectivitysession":                  "?generation=1",
	"publishconnectivitysnapshot":             "?generation=1",
	"closeconnectivitysession":                "?generation=1",
	"testagentaccess":                         "?destination=192.0.2.10&protocol=tcp&port=443",
	"removeagentmcptoolpolicyoverride":        "?endpoint=https%3A%2F%2Fmcp.example.test%2Fmcp",
	"testdeviceaccess":                        "?destination=192.0.2.10&protocol=tcp&port=443",
	"getagentpolicytemplatedestinationimpact": "?destination_kind=resource&destination_id=00000000-0000-0000-0000-000000000000",
	"deletek8sclusterscope":                   "?expected_revision=1",
	"deletek8snamespacerule":                  "?exposures=keep",
}

// TestSessionlessMutationsAre401 walks EVERY operation in the OpenAPI spec and
// asserts that operations requiring auth reject a sessionless request with 401.
// It is spec-driven, so any endpoint a future story adds is covered automatically
// — unless it opts out via `security: []` (the documented public allowlist).
func TestSessionlessRequestsAre401(t *testing.T) {
	swagger, err := api.GetSwagger()
	if err != nil {
		t.Fatalf("GetSwagger: %v", err)
	}
	// No AuthFn => no principal is ever attached => every gated op must 401.
	router, err := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), Deps{Orgs: tenancy.NewService(nil)})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	srv := httptest.NewTLSServer(router) // HTTPS isolates authentication from the HTTP transport opt-in.
	defer srv.Close()

	checked := 0
	for path, item := range swagger.Paths.Map() {
		for method, op := range item.Operations() {
			public := op.Security != nil && len(*op.Security) == 0
			if public {
				continue
			}
			reqPath := walkPath(path, uuid.New())

			var body io.Reader
			if b, ok := walkBodies[strings.ToLower(op.OperationID)]; ok {
				body = bytes.NewBufferString(b)
			}
			if query, ok := walkQueries[strings.ToLower(op.OperationID)]; ok {
				reqPath += query
			}
			req, err := http.NewRequest(method, srv.URL+reqPath, body)
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			if strings.EqualFold(op.OperationID, "deleteIPsecConnection") || strings.EqualFold(op.OperationID, "setIPsecConnectionIntent") {
				req.Header.Set("If-Match", `"1"`)
			}
			if strings.EqualFold(op.OperationID, "CreateSandbox") || strings.EqualFold(op.OperationID, "CreateCustomSandboxSkill") {
				req.Header.Set("Idempotency-Key", "sessionless-walk")
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			rb, _ := io.ReadAll(resp.Body)
			resp.Body.Close()

			want := http.StatusUnauthorized
			if sandboxproduct.Shelved && isSandboxProductPath(reqPath) {
				want = http.StatusNotFound
			}
			if resp.StatusCode != want {
				t.Errorf("%s %s (op %s): sessionless status = %d, want %d — body: %s",
					method, path, op.OperationID, resp.StatusCode, want, string(rb))
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no gated operations checked — walk is vacuous")
	}
	t.Logf("verified %d gated operations reject sessionless requests; shelved routes remain 404", checked)
}

// walkPath fills every path parameter with an inert value so a walk request
// reaches the router's handler. orgID is the organization the caller is asked
// about (a random one for the sessionless walk, the walker's own org for the
// role walk).
func walkPath(path string, orgID uuid.UUID) string {
	reqPath := strings.ReplaceAll(path, "{orgId}", orgID.String())
	reqPath = strings.ReplaceAll(reqPath, "{appId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{checkId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{grantId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{revision}", "1")
	reqPath = strings.ReplaceAll(reqPath, "{connectionId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{sandboxId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{skillId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{provider}", "google")
	reqPath = strings.ReplaceAll(reqPath, "{userId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{nodeId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{gatewayId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{deviceId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{sessionId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{credentialId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{groupId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{resourceId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{ruleId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{siteId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{subnetId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{clusterId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{serviceId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{poolId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{inventoryRef}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{serviceChildId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{claim}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{operationId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{idempotencyKey}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{checkKind}", "disk_encryption")
	reqPath = strings.ReplaceAll(reqPath, "{templateId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{profileId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{assignmentId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{requestId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{tokenId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{previewId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{connectionId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{destinationId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{workloadId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{keyId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{instanceId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{teamId}", uuid.NewString())
	reqPath = strings.ReplaceAll(reqPath, "{eventKey}", "gateway.offline")
	return reqPath
}
