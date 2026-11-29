package accountaudit

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

type fakeStore struct {
	rows []sqlc.InsertAccountAuditLogParams
}

func (s *fakeStore) InsertAccountAuditLog(_ context.Context, p sqlc.InsertAccountAuditLogParams) (int64, error) {
	s.rows = append(s.rows, p)
	return 1, nil
}

func meta(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignedInNamesThePersonTheMethodAndTheAddress(t *testing.T) {
	store, user := &fakeStore{}, uuid.New()
	ctx := WithClientAddr(context.Background(), netip.MustParseAddr("203.0.113.9"))
	if err := SignedIn(ctx, store, user, MethodPasswordTOTP); err != nil {
		t.Fatal(err)
	}
	row := store.rows[0]
	if !row.ActorUserID.Valid || uuid.UUID(row.ActorUserID.Bytes) != user || row.ActorSystem != nil || row.UserID != user || row.Action != ActionSignedIn {
		t.Fatalf("row %+v", row)
	}
	m := meta(t, row.Metadata)
	if m["method"] != MethodPasswordTOTP || m["client_address"] != "203.0.113.9" {
		t.Fatalf("details %v", m)
	}
}

func TestNoAddressIsRecordedWhenItIsUnknown(t *testing.T) {
	store := &fakeStore{}
	if err := SignedOut(WithClientAddr(context.Background(), netip.Addr{}), store, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, ok := meta(t, store.rows[0].Metadata)["client_address"]; ok {
		t.Fatal("an unknown address was recorded")
	}
}

func TestPasswordResetIsASystemRow(t *testing.T) {
	store, user := &fakeStore{}, uuid.New()
	if err := PasswordReset(context.Background(), store, user); err != nil {
		t.Fatal(err)
	}
	row := store.rows[0]
	if row.ActorUserID.Valid || row.ActorSystem == nil || *row.ActorSystem != System || row.UserID != user {
		t.Fatalf("row %+v", row)
	}
}

func TestFailedSignInsAreOnePerAccountPerMinute(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	saved := recent
	recent = &failures{last: map[uuid.UUID]time.Time{}, now: func() time.Time { return now }}
	t.Cleanup(func() { recent = saved })
	store, a, b := &fakeStore{}, uuid.New(), uuid.New()
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		wrote, err := SignInFailed(ctx, store, a, ReasonWrongPassword)
		if err != nil || wrote != (i == 0) {
			t.Fatalf("attempt %d wrote=%v err=%v", i, wrote, err)
		}
	}
	if wrote, _ := SignInFailed(ctx, store, b, ReasonWrongCode); !wrote {
		t.Fatal("another account was held back")
	}
	now = now.Add(failureWindow)
	if wrote, _ := SignInFailed(ctx, store, a, ReasonWrongPassword); !wrote {
		t.Fatal("the next minute wrote nothing")
	}
	if len(store.rows) != 3 {
		t.Fatalf("%d rows", len(store.rows))
	}
	m := meta(t, store.rows[0].Metadata)
	if m["reason"] != ReasonWrongPassword || m["note"] == nil || store.rows[0].ActorSystem == nil {
		t.Fatalf("row %+v %v", store.rows[0], m)
	}
}

func TestFailureMemoryIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &failures{last: map[uuid.UUID]time.Time{}, now: func() time.Time { return now }}
	for i := 0; i < failureCap; i++ {
		if !f.admit(uuid.New()) {
			t.Fatalf("account %d refused below the cap", i)
		}
	}
	if f.admit(uuid.New()) || len(f.last) != failureCap {
		t.Fatalf("the cap did not hold: %d", len(f.last))
	}
	now = now.Add(failureWindow)
	if !f.admit(uuid.New()) || len(f.last) != 1 {
		t.Fatalf("expired entries were kept: %d", len(f.last))
	}
}
