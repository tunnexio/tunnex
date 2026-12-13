package idpsync

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// SSO-UX-1 D17: Google directory sync reads every page of a group's members.

// ssoUX1Members serves a Google group's members in pages. pages[i] is the JSON array of page i; the
// page token of page i is "t<i>". failAt, when >= 0, answers that page with failStatus.
type ssoUX1Members struct {
	server     *httptest.Server
	pages      []string
	failAt     int
	failStatus int
	endless    bool // every page names a next page
	requests   []string
}

func newSSOUX1Members(t *testing.T, pages ...string) *ssoUX1Members {
	t.Helper()
	m := &ssoUX1Members{pages: pages, failAt: -1}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.URL.Path == "/admin/directory/v1/groups" { // the credential check
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if r.URL.Path != "/admin/directory/v1/groups/grp-1/members" {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(500)
			return
		}
		q := r.URL.Query()
		if q.Get("maxResults") != "200" || q.Get("roles") != "MEMBER" || q.Get("includeDerivedMembership") != "true" {
			t.Errorf("members request lost its parameters: %s", r.URL.RawQuery)
		}
		m.requests = append(m.requests, q.Get("pageToken"))
		index := 0
		if token := q.Get("pageToken"); token != "" {
			if _, err := fmt.Sscanf(token, "t%d", &index); err != nil {
				t.Errorf("unknown page token %q", token)
			}
		}
		if index == m.failAt {
			w.WriteHeader(m.failStatus)
			_, _ = w.Write([]byte(`{"error":{"message":"` + ssoUX1Sensitive + `"}}`))
			return
		}
		if m.endless {
			_, _ = fmt.Fprintf(w, `{"members":[{"id":"u-%d","email":"u%d@example.com","status":"ACTIVE"}],"nextPageToken":"t%d"}`, index, index, index+1)
			return
		}
		next := ""
		if index+1 < len(m.pages) {
			next = fmt.Sprintf(`,"nextPageToken":"t%d"`, index+1)
		}
		_, _ = fmt.Fprintf(w, `{"members":%s%s}`, m.pages[index], next)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *ssoUX1Members) provider(t *testing.T) *GoogleWorkspaceProvider {
	t.Helper()
	p, err := NewGoogleWorkspaceProvider(ssoUX1ServiceAccount(t, m.server.URL+"/token"), "admin@example.com", m.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	p.adminBase = m.server.URL + "/admin/directory/v1"
	return p
}

func TestSSOUX1GoogleMembersReadsEveryPage(t *testing.T) {
	m := newSSOUX1Members(t,
		`[{"id":"u-1","email":"Alice@acme.com","status":"ACTIVE"},{"id":"u-2","email":"bob@acme.com","status":"ACTIVE"}]`,
		`[{"id":"u-3","email":"carol@acme.com","status":"SUSPENDED"}]`,
		`[{"id":"u-4","email":"dan@acme.com","status":"ACTIVE"}]`,
	)
	members, err := m.provider(t).ListGroupMembers(context.Background(), "grp-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 4 || members[0].Email != "alice@acme.com" || members[2].Status != StatusDisabled || members[3].ExternalID != "u-4" {
		t.Fatalf("members %+v", members)
	}
	// Three requests: the first without a token, then each page's token, in order.
	if strings.Join(m.requests, ",") != ",t1,t2" {
		t.Fatalf("page requests %q", m.requests)
	}
	// A group of one page is one request, as before.
	m = newSSOUX1Members(t, `[{"id":"u-1","email":"alice@acme.com","status":"ACTIVE"}]`)
	if members, err = m.provider(t).ListGroupMembers(context.Background(), "grp-1"); err != nil || len(members) != 1 || len(m.requests) != 1 {
		t.Fatalf("single page: %+v %v (%d requests)", members, err, len(m.requests))
	}
	// An empty group has no members key at all.
	m = newSSOUX1Members(t, `null`)
	if members, err = m.provider(t).ListGroupMembers(context.Background(), "grp-1"); err != nil || len(members) != 0 {
		t.Fatalf("empty group: %+v %v", members, err)
	}
}

// A page that fails makes the whole read fail. Nothing of the pages already read is returned, and a 404
// on a later page is not "the group is gone".
func TestSSOUX1GoogleMembersFailedPageFailsTheRead(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500} {
		m := newSSOUX1Members(t,
			`[{"id":"u-1","email":"alice@acme.com","status":"ACTIVE"}]`,
			`[{"id":"u-2","email":"bob@acme.com","status":"ACTIVE"}]`,
			`[{"id":"u-3","email":"carol@acme.com","status":"ACTIVE"}]`,
		)
		m.failAt, m.failStatus = 1, status
		members, err := m.provider(t).ListGroupMembers(context.Background(), "grp-1")
		if err == nil || members != nil {
			t.Fatalf("%d on page two: returned %d members and %v", status, len(members), err)
		}
		if errors.Is(err, ErrGroupGone) {
			t.Fatalf("%d on page two was read as group gone", status)
		}
		if strings.Contains(err.Error(), "AADSTS") || strings.Contains(err.Error(), "contoso") {
			t.Fatalf("the directory's answer is in the error text: %v", err)
		}
		if len(m.requests) != 2 {
			t.Fatalf("%d on page two: %d requests, want the read to stop there", status, len(m.requests))
		}
	}
	// A 404 on the FIRST page is still the group being gone.
	m := newSSOUX1Members(t, `[]`)
	m.failAt, m.failStatus = 0, 404
	if _, err := m.provider(t).ListGroupMembers(context.Background(), "grp-1"); !errors.Is(err, ErrGroupGone) {
		t.Fatalf("404 on the first page: %v", err)
	}
}

// ⛔ Through the reconciler: a group of three pages whose second page fails keeps every member it had,
// including the ones that only the pages after the failure would have listed.
func TestSSOUX1GoogleFailedPageKeepsMembership(t *testing.T) {
	m := newSSOUX1Members(t,
		`[{"id":"x1","email":"alice@acme.com","status":"ACTIVE"}]`,
		`[{"id":"x2","email":"bob@acme.com","status":"ACTIVE"}]`,
		`[{"id":"x3","email":"carol@acme.com","status":"ACTIVE"}]`,
	)
	m.failAt, m.failStatus = 1, 503
	s := baseStore()
	s.groups = []SyncGroup{{ID: grp, IdpGroupID: "grp-1"}}
	s.current[grp] = []uuid.UUID{uAli, uBob, uCar}
	s.ext = map[uuid.UUID]string{uAli: "x1", uBob: "x2", uCar: "x3"}
	d := &fakeDeprov{}
	if err := ssoUX1Reconcile(m.provider(t), s, d); err == nil {
		t.Fatal("a failed page was a good sync")
	}
	if len(s.removed) != 0 || len(s.added) != 0 || len(d.attempted) != 0 || s.pushes != 0 {
		t.Fatalf("membership changed after a failed page: removed %v added %v deprovisioned %v", s.removed, s.added, d.attempted)
	}
	if len(s.records) != 1 || s.records[0].ok || s.records[0].advance {
		t.Fatalf("recorded %+v, want one failed sync with the clock frozen", s.records)
	}
	// The same directory answering every page: all three are members, nobody is removed.
	m.failAt = -1
	s = baseStore()
	s.groups = []SyncGroup{{ID: grp, IdpGroupID: "grp-1"}}
	s.current[grp] = []uuid.UUID{uAli, uBob, uCar}
	s.ext = map[uuid.UUID]string{uAli: "x1", uBob: "x2", uCar: "x3"}
	if err := ssoUX1Reconcile(m.provider(t), s, &fakeDeprov{}); err != nil {
		t.Fatal(err)
	}
	if len(s.removed) != 0 || len(s.records) != 1 || !s.records[0].ok {
		t.Fatalf("a full read removed %v (records %+v)", s.removed, s.records)
	}
}

// The ceiling: a directory that never stops naming a next page, or names the same one twice, fails the
// read. It is never a truncated success.
func TestSSOUX1GoogleMembersPageCeiling(t *testing.T) {
	if googleMemberPageCeiling != 500 {
		t.Fatalf("the ceiling is %d pages, want 500 (100,000 members)", googleMemberPageCeiling)
	}
	m := newSSOUX1Members(t)
	m.endless = true
	p := m.provider(t)
	p.memberPageCeiling = 5
	members, err := p.ListGroupMembers(context.Background(), "grp-1")
	if err == nil || members != nil || errors.Is(err, ErrGroupGone) {
		t.Fatalf("an endless listing returned %d members and %v", len(members), err)
	}
	if len(m.requests) != 5 {
		t.Fatalf("%d pages were read, want the ceiling of 5", len(m.requests))
	}
	// Exactly the ceiling, ending there, is a full read.
	pages := make([]string, 5)
	for i := range pages {
		pages[i] = fmt.Sprintf(`[{"id":"u-%d","email":"u%d@example.com","status":"ACTIVE"}]`, i, i)
	}
	m = newSSOUX1Members(t, pages...)
	p = m.provider(t)
	p.memberPageCeiling = 5
	if members, err = p.ListGroupMembers(context.Background(), "grp-1"); err != nil || len(members) != 5 {
		t.Fatalf("a listing of exactly the ceiling: %d members, %v", len(members), err)
	}
}
