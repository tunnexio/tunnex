// Package passwordpolicy stores the deployment-wide password policy (PWD-POL-1 D1).
// The rules themselves live in package password; this package only reads and saves
// the administrator's choices.
package passwordpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/password"
)

// Getter is the one query a password-setting flow needs. *sqlc.Queries has it,
// inside or outside a transaction.
type Getter interface {
	GetPasswordPolicy(ctx context.Context) (sqlc.GetPasswordPolicyRow, error)
}

// View is the policy as the API shows it. Revision 0 means nothing was saved
// and the defaults apply.
type View struct {
	MinLength                int
	MaxLength                int
	RequireLettersAndNumbers bool
	Revision                 int64
	UpdatedAt                *time.Time
}

// Update is an administrator's save. Revision is the one the form was loaded with.
type Update struct {
	MinLength                int
	RequireLettersAndNumbers bool
	Revision                 int64
}

func (v View) Policy() password.Policy {
	return password.Policy{MinLength: v.MinLength, RequireLettersAndNumbers: v.RequireLettersAndNumbers}
}

func defaultView() View {
	return View{MinLength: password.DefaultPolicy.MinLength, MaxLength: password.MaxPasswordLen, RequireLettersAndNumbers: password.DefaultPolicy.RequireLettersAndNumbers}
}

// Read returns the saved policy, or the defaults when none was saved. Any other
// read error is returned: a password is never checked against a guess.
func Read(ctx context.Context, q Getter) (View, error) {
	row, err := q.GetPasswordPolicy(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return defaultView(), nil
	}
	if err != nil {
		return View{}, err
	}
	v := View{MinLength: int(row.MinLength), MaxLength: password.MaxPasswordLen, RequireLettersAndNumbers: row.RequireLettersAndNumbers, Revision: row.Revision}
	at := row.UpdatedAt
	v.UpdatedAt = &at
	return v, nil
}

// Load is Read reduced to what the validator needs.
func Load(ctx context.Context, q Getter) (password.Policy, error) {
	v, err := Read(ctx, q)
	if err != nil {
		return password.Policy{}, err
	}
	return v.Policy(), nil
}

// Service saves the policy. Reads go through Read with any Getter.
type Service struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

func (s *Service) Get(ctx context.Context) (View, error) {
	return Read(ctx, sqlc.New(s.pool))
}

// Save writes the policy if the form's revision is still current, and audits
// the change in the same transaction.
func (s *Service) Save(ctx context.Context, actor uuid.UUID, in Update) (View, error) {
	next := password.Policy{MinLength: in.MinLength, RequireLettersAndNumbers: in.RequireLettersAndNumbers}
	if !next.Valid() {
		return View{}, apierr.BadRequest("password_policy_invalid", "The minimum length must be between 12 and 64 characters.")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return View{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	// Serializes the first save, when there is no row to lock yet.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(266092301)"); err != nil {
		return View{}, err
	}
	current, err := Read(ctx, sqlc.New(tx))
	if err != nil {
		return View{}, err
	}
	if current.Revision != in.Revision {
		return View{}, apierr.Conflict("password_policy_changed", "The password policy was changed by someone else. Reload it before saving.")
	}
	rev := current.Revision + 1
	var at time.Time
	err = tx.QueryRow(ctx, `INSERT INTO password_policy(singleton,revision,min_length,require_letters_and_numbers,updated_by) VALUES(true,$1,$2,$3,$4)
 ON CONFLICT(singleton) DO UPDATE SET revision=EXCLUDED.revision,min_length=EXCLUDED.min_length,require_letters_and_numbers=EXCLUDED.require_letters_and_numbers,updated_by=EXCLUDED.updated_by
 RETURNING updated_at`, rev, next.MinLength, next.RequireLettersAndNumbers, actor).Scan(&at)
	if err != nil {
		return View{}, err
	}
	raw, err := json.Marshal(map[string]any{
		"revision": rev,
		"from":     map[string]any{"min_length": current.MinLength, "require_letters_and_numbers": current.RequireLettersAndNumbers},
		"to":       map[string]any{"min_length": next.MinLength, "require_letters_and_numbers": next.RequireLettersAndNumbers},
	})
	if err != nil {
		return View{}, err
	}
	targetType, targetID := "password_policy", "deployment"
	if _, err = sqlc.New(tx).InsertAuditLog(ctx, sqlc.InsertAuditLogParams{ActorUserID: pgtype.UUID{Bytes: actor, Valid: true}, Action: "server.password_policy_updated", TargetType: &targetType, TargetID: &targetID, Metadata: raw}); err != nil {
		return View{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return View{}, err
	}
	return View{MinLength: next.MinLength, MaxLength: password.MaxPasswordLen, RequireLettersAndNumbers: next.RequireLettersAndNumbers, Revision: rev, UpdatedAt: &at}, nil
}
