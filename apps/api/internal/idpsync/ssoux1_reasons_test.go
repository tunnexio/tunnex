package idpsync

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// SSO-UX-1 D9, after a walk against a real Okta organization: one sentence for three different causes
// sent the administrator to the wrong place. The cause is read from the directory's own error code and
// the HTTP status. Nothing of the answer is in the sentence.

// ssoUX1NoLeak fails when any of the directory's words are in the error's text.
func ssoUX1NoLeak(t *testing.T, err error, words ...string) {
	t.Helper()
	for _, word := range words {
		if strings.Contains(err.Error(), word) {
			t.Fatalf("the directory's answer %q is in the error text: %q", word, err.Error())
		}
	}
}

// The bodies of cases 1 to 3 are the ones a real Okta organization answered with on 2026-12-13.
func TestSSOUX1OktaReasonsFromTheRealAnswers(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		tokenStatus, groupStatus int
		tokenBody, groupBody     string
		want                     string
	}{
		{"no key registered on the application", 401, 200,
			`{"error":"invalid_client","error_description":"The client does not have a JWKSet configured, but the client_assertion requires one."}`, "",
			ReasonOktaRefused},
		{"wrong key or client ID", 401, 200,
			`{"error":"invalid_client","error_description":"Client authentication failed. Either the client or the client credentials are invalid."}`, "",
			ReasonOktaRefused},
		{"scopes not granted", 400, 200,
			`{"error":"consent_required","error_description":"You are not allowed any of the requested scopes."}`, "",
			ReasonOktaScopesNotGranted},
		{"a requested scope is unknown to the application", 400, 200,
			`{"error":"invalid_scope","error_description":"One or more scopes are not configured for the authorization server resource."}`, "",
			ReasonOktaScopesNotGranted},
		{"scopes granted, no administrator role", 200, 403, "",
			`{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action","errorLink":"E0000006","errorId":"oaeXYZ","errorCauses":[]}`,
			ReasonOktaNoAdminRole},
		// Not seen live. From Okta's documented OAuth error codes for an application that requires DPoP.
		{"DPoP required, from Okta's documentation: invalid_dpop_proof", 400, 200,
			`{"error":"invalid_dpop_proof","error_description":"The DPoP proof JWT header is missing."}`, "",
			ReasonOktaDPoPRequired},
		{"DPoP required, from Okta's documentation: use_dpop_nonce", 400, 200,
			`{"error":"use_dpop_nonce","error_description":"Authorization server requires nonce in DPoP proof."}`, "",
			ReasonOktaDPoPRequired},
		// Anything else stays as it was.
		{"another refusal of the token request", 400, 200, `{"error":"invalid_request","error_description":"x"}`, "", ReasonOktaRefused},
		{"a refusal with no readable body", 401, 200, `<html>Unauthorized</html>`, "", ReasonOktaRefused},
		{"token not accepted at the read", 200, 401, "", `{"errorCode":"E0000011","errorSummary":"Invalid token provided"}`, ReasonOktaRefused},
		{"another 403 at the read", 200, 403, "", `{"errorCode":"E0000022","errorSummary":"x"}`, ReasonOktaRefused},
		{"a 403 with no readable body", 200, 403, "", `Forbidden`, ReasonOktaRefused},
		{"throttled with an error code", 429, 200, `{"error":"consent_required"}`, "", ReasonDirectoryUnreachable},
		{"server error with an error code", 200, 500, "", `{"errorCode":"E0000006"}`, ReasonDirectoryUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for call, run := range map[string]func(p *OktaProvider) error{
				"check":   func(p *OktaProvider) error { return p.CheckCredential(context.Background()) },
				"listing": func(p *OktaProvider) error { _, e := p.ListGroups(context.Background(), "Eng"); return e },
			} {
				o := newSSOUX1Okta(t)
				o.tokenStatus, o.groupStatus, o.tokenBody, o.groupBody = tc.tokenStatus, tc.groupStatus, tc.tokenBody, tc.groupBody
				err := run(o.provider(t))
				var de *DirectoryError
				if !errors.As(err, &de) || de.Reason != tc.want {
					t.Fatalf("%s: want %q, got %v", call, tc.want, err)
				}
				ssoUX1NoLeak(t, err, "JWKSet", "client_assertion", "not allowed any", "requested action", "oaeXYZ", "DPoP proof JWT", "E0000")
				if !IsCredentialCheckReason(de.Reason) {
					t.Fatalf("%s: %q is not a credential-check reason", call, de.Reason)
				}
			}
		})
	}
}

// Google, split only where Google's documented `error` and `reason` values tell the cases apart.
const ssoUX1GoogleAdminSDKOffMessage = "Admin SDK API has not been used in project 123456 before or it is disabled. Enable it by visiting https://console.developers.google.com/apis/api/admin.googleapis.com/overview?project=123456 then retry. If you enabled this API recently, wait a few minutes for the action to propagate to our systems and retry."

var ssoUX1GoogleAdminSDKOffAnswer = `{
  "error": {
    "code": 403,
    "message": "` + ssoUX1GoogleAdminSDKOffMessage + `",
    "errors": [
      {
        "message": "` + ssoUX1GoogleAdminSDKOffMessage + `",
        "domain": "usageLimits",
        "reason": "accessNotConfigured",
        "extendedHelp": "https://console.developers.google.com"
      }
    ],
    "status": "PERMISSION_DENIED",
    "details": [
      {
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "reason": "SERVICE_DISABLED",
        "domain": "googleapis.com",
        "metadata": {
          "serviceTitle": "Admin SDK API",
          "activationUrl": "https://console.developers.google.com/apis/api/admin.googleapis.com/overview?project=123456",
          "consumer": "projects/123456",
          "service": "admin.googleapis.com",
          "containerInfo": "123456"
        }
      },
      {
        "@type": "type.googleapis.com/google.rpc.LocalizedMessage",
        "locale": "en-US",
        "message": "` + ssoUX1GoogleAdminSDKOffMessage + `"
      },
      {
        "@type": "type.googleapis.com/google.rpc.Help",
        "links": [
          {
            "description": "Google developers console API activation",
            "url": "https://console.developers.google.com/apis/api/admin.googleapis.com/overview?project=123456"
          }
        ]
      }
    ]
  }
}`

// The body kept for the server log stays bounded even though the codes are read from the whole body.
func TestSSOUX1UpstreamLogBodyStaysBounded(t *testing.T) {
	if len(ssoUX1GoogleAdminSDKOffAnswer) <= 2048 {
		t.Fatalf("the real answer is %d bytes; this test needs one longer than the logged part", len(ssoUX1GoogleAdminSDKOffAnswer))
	}
	up := &upstreamError{msg: "google list groups: status 403", status: 403, body: upstreamBody(strings.NewReader(ssoUX1GoogleAdminSDKOffAnswer + strings.Repeat(" ", 1<<20)))}
	if got := len(up.detail()); got > len(up.msg)+2+2048 {
		t.Fatalf("detail is %d bytes, want the body bounded to 2048", got)
	}
	if !hasCode(upstreamCodes(up.body), "SERVICE_DISABLED") {
		t.Fatal("the codes of the long answer were not read")
	}
}

func TestSSOUX1GoogleReasonsFromDocumentedCodes(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		tokenStatus, groupStatus int
		tokenBody, groupBody     string
		want                     string
	}{
		// Token request (OAuth `error`): the delegation. Both codes are corrected in the same two places.
		{"client ID not authorised for the scopes: unauthorized_client", 401, 200,
			`{"error":"unauthorized_client","error_description":"Client is unauthorized to retrieve access tokens using this method, or client not authorized for any of the scopes requested."}`, "",
			ReasonGoogleDelegationRefused},
		{"delegated address is not a user: invalid_grant", 400, 200,
			`{"error":"invalid_grant","error_description":"Invalid email or User ID"}`, "",
			ReasonGoogleDelegationRefused},
		// Groups read, HTTP 403, errors[].reason "forbidden": the delegated user is not an administrator.
		{"delegated user is not an administrator: reason forbidden", 200, 403, "",
			`{"error":{"code":403,"message":"Not Authorized to access this resource/api","errors":[{"message":"Not Authorized to access this resource/api","domain":"global","reason":"forbidden"}]}}`,
			ReasonGoogleNotAdministrator},
		// Groups read, HTTP 403, errors[].reason "accessNotConfigured" or details[].reason "SERVICE_DISABLED".
		{"Admin SDK API not enabled: accessNotConfigured and SERVICE_DISABLED", 200, 403, "",
			`{"error":{"code":403,"message":"Admin SDK API has not been used in project 123456 before or it is disabled.","errors":[{"message":"x","domain":"usageLimits","reason":"accessNotConfigured","extendedHelp":"https://console.developers.google.com"}],"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","domain":"googleapis.com","metadata":{"service":"admin.googleapis.com","consumer":"projects/123456"}}]}}`,
			ReasonGoogleAdminSDKDisabled},
		// The answer Google really gave on 2026-12-13 with the Admin SDK API turned off (project number
		// replaced). It is about 3 KB: longer than the part kept for the server log, so the codes have to
		// be read from the whole body.
		{"Admin SDK API not enabled: the real, long answer", 200, 403, "", ssoUX1GoogleAdminSDKOffAnswer,
			ReasonGoogleAdminSDKDisabled},
		{"Admin SDK API not enabled: only SERVICE_DISABLED", 200, 403, "",
			`{"error":{"code":403,"message":"x","status":"PERMISSION_DENIED","details":[{"reason":"SERVICE_DISABLED"}]}}`,
			ReasonGoogleAdminSDKDisabled},
		{"Admin SDK API not enabled: only accessNotConfigured", 200, 403, "",
			`{"error":{"code":403,"message":"x","errors":[{"reason":"accessNotConfigured"}]}}`,
			ReasonGoogleAdminSDKDisabled},
		// Everything that is not one of those codes stays the delegation sentence, as before.
		{"token scope insufficient at the read", 200, 403, "",
			`{"error":{"code":403,"message":"Request had insufficient authentication scopes.","errors":[{"reason":"insufficientPermissions"}],"status":"PERMISSION_DENIED"}}`,
			ReasonGoogleDelegationRefused},
		{"a 403 with no reason", 200, 403, "", `{"error":{"code":403,"message":"x"}}`, ReasonGoogleDelegationRefused},
		{"a 403 with no readable body", 200, 403, "", `Forbidden`, ReasonGoogleDelegationRefused},
		{"token not accepted at the read", 200, 401, "", `{"error":{"code":401,"errors":[{"reason":"authError"}]}}`, ReasonGoogleDelegationRefused},
		{"another refusal of the token request", 400, 200, `{"error":"invalid_request"}`, "", ReasonGoogleDelegationRefused},
		{"server error with a reason", 200, 500, "", `{"error":{"errors":[{"reason":"forbidden"}]}}`, ReasonDirectoryUnreachable},
		{"throttled with a reason", 200, 429, "", `{"error":{"errors":[{"reason":"accessNotConfigured"}]}}`, ReasonDirectoryUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for call, run := range map[string]func(p *GoogleWorkspaceProvider) error{
				"check":   func(p *GoogleWorkspaceProvider) error { return p.CheckCredential(context.Background()) },
				"listing": func(p *GoogleWorkspaceProvider) error { _, e := p.ListGroups(context.Background(), "Eng"); return e },
			} {
				g := newSSOUX1Google(t)
				g.tokenStatus, g.groupStatus, g.tokenBody, g.groupBody = tc.tokenStatus, tc.groupStatus, tc.tokenBody, tc.groupBody
				err := run(g.provider(t))
				var de *DirectoryError
				if !errors.As(err, &de) || de.Reason != tc.want {
					t.Fatalf("%s: want %q, got %v", call, tc.want, err)
				}
				ssoUX1NoLeak(t, err, "Not Authorized", "project 123456", "Invalid email", "unauthorized to retrieve", "console.developers")
				if !IsCredentialCheckReason(de.Reason) {
					t.Fatalf("%s: %q is not a credential-check reason", call, de.Reason)
				}
			}
		})
	}
}

// The codes are read from a bounded body that may be anything. A body that is not the expected JSON
// yields no code; it never fails the classification.
func TestSSOUX1UpstreamCodesTolerateAnyBody(t *testing.T) {
	for body, want := range map[string]string{
		``:                                "",
		`not json`:                        "",
		`[]`:                              "",
		`{"error":7}`:                     "",
		`{"error":null,"errorCode":null}`: "",
		`{"error":"consent_required"}`:    "consent_required",
		`{"errorCode":"E0000006"}`:        "E0000006",
		`{"error":{"status":"PERMISSION_DENIED","errors":[{"reason":"forbidden"},{"reason":7},"x"],"details":[{"reason":"SERVICE_DISABLED"},null]}}`: "PERMISSION_DENIED,forbidden,SERVICE_DISABLED",
		`{"error":"consent_required"` + strings.Repeat(" ", 4096):                                                                                    "",
	} {
		if got := strings.Join(upstreamCodes(body), ","); got != want {
			t.Errorf("codes of %.60q are %q, want %q", body, got, want)
		}
	}
}
