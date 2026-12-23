// Package invites implements admin-driven user invitations: create, accept,
// resend, revoke. It reuses the S1.1 invitations table (token hashed at rest,
// expiring, single-use) and the S0.3 mailer.
package invites

import (
	"context"

	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/tunnexio/tunnex/apps/api/internal/publicurl"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/mail"
	"github.com/tunnexio/tunnex/apps/api/internal/password"
	"github.com/tunnexio/tunnex/apps/api/internal/passwordpolicy"
	"github.com/tunnexio/tunnex/apps/api/internal/pgerr"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
)

const inviteTTL = 7 * 24 * time.Hour

// AcceptAction is the reconciliation decision when an invite is accepted.
type AcceptAction int

const (
	// AcceptCreate: no local account — provision one.
	AcceptCreate AcceptAction = iota
	// AcceptAttach: a local account exists — attach the membership.
	AcceptAttach
)

func (a AcceptAction) String() string {
	if a == AcceptCreate {
		return "create"
	}
	return "attach"
}

// DecideAccept is the invite-accept policy. Unlike SSO's DecideLink there is no
// reject branch: possession of the invite token proves control of the invited
// inbox, so linking is always safe — AND accepting verifies the email (same
// evidence as a verification link). Verification is applied by the caller
// regardless of the prior state.
func DecideAccept(localExists bool) AcceptAction {
	if localExists {
		return AcceptAttach
	}
	return AcceptCreate
}

// Service provides invitation operations.
type Service struct {
	pool    *pgxpool.Pool
	q       *sqlc.Queries
	mailer  mail.Mailer
	baseURL string
	logger  *slog.Logger
}

// NewService builds the invites service.
func NewService(pool *pgxpool.Pool, mailer mail.Mailer, baseURL string, logger *slog.Logger) *Service {
	return &Service{pool: pool, q: sqlc.New(pool), mailer: mailer, baseURL: strings.TrimRight(baseURL, "/"), logger: logger}
}

func (s *Service) withTx(ctx context.Context, fn func(*sqlc.Queries) error) error {
	if s.pool == nil {
		return fn(s.q)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := fn(sqlc.New(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Create issues an invitation and emails the link.
// Create mints an invitation and returns the RAW accept token. The caller surfaces
// it to the inviting admin (the dashboard builds a copyable accept link — the
// primary delivery for SMTP-less self-hosts); the email is best-effort on top.
// StepUp confirms that the administrator is present (RBAC-2 D2). Create and Resend run it after their
// relational checks, and only when the invited role is admin-grade: an invitation is a way to make an
// administrator, so it carries the same step-up as changing someone's roles.
type StepUp func(context.Context) error

func adminGradeStepUp(ctx context.Context, role string, stepUp []StepUp) error {
	if !rbac.IsAdminGrade([]string{role}) {
		return nil
	}
	for _, check := range stepUp {
		if check == nil {
			continue
		}
		if err := check(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) Create(ctx context.Context, actor, orgID uuid.UUID, email, role string, stepUp ...StepUp) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if _, err := rbac.NormalizeHumanRoles([]string{role}); err != nil {
		return "", apierr.BadRequest("invalid_role", "unknown role: "+role)
	}
	raw, hash, err := newToken()
	if err != nil {
		return "", err
	}
	err = s.withTx(ctx, func(q *sqlc.Queries) error {
		if e := authorizeInvitationRole(ctx, q, actor, orgID, role); e != nil {
			return e
		}
		if e := refuseExistingMember(ctx, q, orgID, email); e != nil {
			return e
		}
		if e := adminGradeStepUp(ctx, role, stepUp); e != nil {
			return e
		}
		if _, e := q.CreateInvitation(ctx, sqlc.CreateInvitationParams{
			OrgID: orgID, Email: email, Role: role, TokenHash: hash,
			ExpiresAt: time.Now().Add(inviteTTL), InvitedByUserID: pgUUID(actor),
		}); e != nil {
			if pgerr.IsUnique(e) {
				return apierr.Conflict("invite_pending", "an invitation is already pending for this email; resend or revoke it")
			}
			return e
		}
		return writeAudit(ctx, q, orgID, &actor, "invite.created", email, map[string]any{"role": role})
	})
	if err != nil {
		return "", err
	}
	// ⭐ THE INVITE SURVIVES A DELIVERY FAILURE, and the caller is told. The row is real and the link is
	// valid; destroying it because mail is down would throw away the one thing the operator can still hand
	// over by another route.
	if err := s.send(ctx, mail.InviteMessage(email, publicurl.From(ctx, s.baseURL)+"/accept-invite?token="+raw, "")); err != nil {
		return raw, ErrNotDelivered
	}
	return raw, nil
}

// ErrNotDelivered means the invitation EXISTS and the email did not leave.
//
// ⛔ TWO FACTS, BOTH TRUE, AND THE CALLER MUST BE ABLE TO SAY BOTH. Returning success hid the second;
// returning a plain error would hide the first and invite a retry that creates nothing new.
var ErrNotDelivered = errors.New("the invitation was created but the email could not be sent")

// Accept consumes an invite token, provisions/links the user (verifying the
// email — the token proves inbox control), and adds the membership.
//
// ⛔ RBAC-0 D1. Two rules close "an admin demotes the sole owner by inviting the owner's address":
//   - an EXISTING account is attached only when the request is signed in AS that account (signedIn); the
//     token alone proves nothing about who is holding it when the inviter has seen the link;
//   - the membership is INSERTED IF ABSENT, never upserted: an accept can add a person, never change the
//     roles of someone already in the organization (active or deactivated).
//
// signedIn is the caller's user id, or uuid.Nil when the request carries no session.
func (s *Service) Accept(ctx context.Context, token, name, pw string, signedIn uuid.UUID) (uuid.UUID, uuid.UUID, error) {
	var userID, orgID uuid.UUID
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		inv, e := q.GetInvitationByTokenHash(ctx, hashToken(token))
		if errors.Is(e, pgx.ErrNoRows) {
			return apierr.BadRequest("invalid_invite", "this invitation is invalid or has expired")
		}
		if e != nil {
			return e
		}
		// A consumed, revoked or expired invitation is invalid before anything else is said about it.
		if inv.AcceptedAt.Valid || inv.RevokedAt.Valid || !inv.ExpiresAt.After(time.Now()) {
			return apierr.BadRequest("invalid_invite", "this invitation is invalid or has expired")
		}
		// RBAC-0 D1: an EXISTING account is attached only for a request signed in as it. Checked BEFORE the
		// single-use transition, so a refused attempt never consumes the invitation.
		if existing, ue := q.GetUserByEmail(ctx, inv.Email); ue == nil && existing.Status == "active" {
			if signedIn == uuid.Nil {
				return apierr.New(401, "sign_in_required", "An account already exists for "+inv.Email+". Sign in as "+inv.Email+", then open this invitation link again.")
			}
			if signedIn != existing.ID {
				return apierr.Forbidden("invite_account_mismatch", "This invitation is for "+inv.Email+", but you are signed in as a different account. Sign out, sign in as "+inv.Email+", then open this invitation link again.")
			}
		} else if ue != nil && !errors.Is(ue, pgx.ErrNoRows) {
			return ue
		}
		// AcceptInvitation only transitions a pending, unexpired invite (single-use).
		accepted, e := q.AcceptInvitation(ctx, inv.ID)
		if errors.Is(e, pgx.ErrNoRows) {
			return apierr.BadRequest("invalid_invite", "this invitation is invalid or has expired")
		}
		if e != nil {
			return e
		}
		orgID = accepted.OrgID

		local, e := q.GetUserByEmail(ctx, accepted.Email)
		switch {
		case errors.Is(e, pgx.ErrNoRows): // AcceptCreate
			var ph *string
			if pw != "" {
				// PWD-POL-1 D6: inside the transaction, so a refusal rolls back
				// AcceptInvitation and the invitation can be used again.
				policy, perr := passwordpolicy.Load(ctx, q)
				if perr != nil {
					return perr
				}
				if perr := password.Check(pw, policy, password.Context{Email: accepted.Email, Name: name}); perr != nil {
					return perr
				}
				h, herr := password.Hash(pw)
				if herr != nil {
					return herr
				}
				ph = &h
			}
			created, ce := q.CreateUser(ctx, sqlc.CreateUserParams{Email: accepted.Email, Name: name, PasswordHash: ph})
			if ce != nil {
				return ce
			}
			userID = created.ID
		case e != nil:
			return e
		default: // AcceptAttach
			// Never resurrect a frozen account into a new membership.
			if local.Status != "active" {
				return apierr.New(403, "account_deactivated", "this account is deactivated; contact an administrator")
			}
			if signedIn != local.ID { // re-checked on the row the transition returned
				return apierr.New(401, "sign_in_required", "Sign in as "+accepted.Email+", then open this invitation link again.")
			}
			userID = local.ID
		}

		// Accepting an invite verifies the email (token proves inbox control).
		if e := q.MarkEmailVerified(ctx, userID); e != nil {
			return e
		}
		if _, e := q.InsertMembershipIfAbsent(ctx, sqlc.InsertMembershipIfAbsentParams{OrgID: orgID, UserID: userID, Role: accepted.Role}); e != nil {
			if errors.Is(e, pgx.ErrNoRows) {
				// The transaction rolls back, so the invitation stays pending and the roles stay as they are.
				return errAlreadyMember(accepted.Email, false)
			}
			return e
		}
		return writeAudit(ctx, q, orgID, &userID, "invite.accepted", accepted.Email, map[string]any{"role": accepted.Role})
	})
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return userID, orgID, nil
}

// Resend invalidates any pending invite for the email and issues a fresh one —
// the old token stops working; the same live token is never re-mailed.
// List returns every invitation for the org, newest first.
//
// ⛔ THE GAP THIS CLOSES, and it is the only write-only state in the product that IS an access grant.
// `Resend` and `Revoke` are keyed by EMAIL, and until now nothing could tell an operator WHICH addresses
// were outstanding — so an invitation could be created and then never seen, resent or revoked unless
// someone remembered the exact string they typed. A mistyped invite was, in practice, unrevokable, while
// still being redeemable into a membership.
//
// The query already existed (`ListInvitations`, db/queries/invitations.sql) and had no HTTP consumer —
// the same shape as `ListDomainClaims` at S14.13. This is the endpoint over it, not new machinery.
//
// ⚠ THE TOKEN IS NEVER RETURNED. `token_hash` is not selected into the view and the raw token exists only
// in `Create`'s return value. A list endpoint that leaked it would turn "read who is invited" into "join
// as any of them".
func (s *Service) List(ctx context.Context, orgID uuid.UUID) ([]sqlc.ListInvitationsRow, error) {
	return s.q.ListInvitations(ctx, orgID)
}

func (s *Service) Resend(ctx context.Context, actor, orgID uuid.UUID, email string, stepUp ...StepUp) error {
	email = strings.ToLower(strings.TrimSpace(email))
	raw, hash, err := newToken()
	if err != nil {
		return err
	}
	err = s.withTx(ctx, func(q *sqlc.Queries) error {
		pending, e := q.GetPendingInvitationForResend(ctx, sqlc.GetPendingInvitationForResendParams{OrgID: orgID, Email: email})
		if errors.Is(e, pgx.ErrNoRows) {
			return apierr.NotFound("invite_not_pending", "no pending invitation for this email")
		}
		if e != nil {
			return e
		}
		if e := authorizeInvitationRole(ctx, q, actor, orgID, pending.Role); e != nil {
			return e
		}
		if e := refuseExistingMember(ctx, q, orgID, email); e != nil {
			return e
		}
		if e := adminGradeStepUp(ctx, pending.Role, stepUp); e != nil {
			return e
		}
		if _, e := q.RevokeInvitationByOrgEmail(ctx, sqlc.RevokeInvitationByOrgEmailParams{OrgID: orgID, Email: email}); e != nil {
			return e
		}
		if _, e := q.CreateInvitation(ctx, sqlc.CreateInvitationParams{
			OrgID: orgID, Email: email, Role: pending.Role, TokenHash: hash,
			ExpiresAt: time.Now().Add(inviteTTL), InvitedByUserID: pgUUID(actor),
		}); e != nil {
			return e
		}
		return writeAudit(ctx, q, orgID, &actor, "invite.resent", email, map[string]any{"role": pending.Role})
	})
	if err != nil {
		return err
	}
	if err := s.send(ctx, mail.ResendInviteMessage(email, publicurl.From(ctx, s.baseURL)+"/accept-invite?token="+raw, "")); err != nil {
		return ErrNotDelivered // the token was re-minted; only the delivery failed
	}
	return nil
}

// refuseExistingMember (RBAC-0 D1): an address that already has a membership in this organization is
// never invited — the invitation would be a way to change their roles that skips every role-change rule.
func refuseExistingMember(ctx context.Context, q *sqlc.Queries, orgID uuid.UUID, email string) error {
	u, err := q.GetUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	m, err := q.GetMembershipIncludingRevoked(ctx, sqlc.GetMembershipIncludingRevokedParams{OrgID: orgID, UserID: u.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return errAlreadyMember(email, m.AccessRevokedAt.Valid || u.Status != "active")
}

func errAlreadyMember(email string, deactivated bool) error {
	if deactivated {
		return apierr.Conflict("already_member", email+" is already a member of this organization, but deactivated. Reactivate them on the Users page instead of inviting them.")
	}
	return apierr.Conflict("already_member", email+" is already a member of this organization. Change their roles on the Users page instead.")
}

func authorizeInvitationRole(ctx context.Context, q *sqlc.Queries, actor, orgID uuid.UUID, role string) error {
	member, err := q.GetMembership(ctx, sqlc.GetMembershipParams{OrgID: orgID, UserID: actor})
	if errors.Is(err, pgx.ErrNoRows) {
		return apierr.Forbidden("forbidden", "you cannot invite users to this organization")
	}
	if err != nil {
		return err
	}
	if !rbac.CanManageMembership(member.Role, "", role) {
		return apierr.Forbidden("forbidden", "you cannot grant this invitation role")
	}
	return nil
}

// Revoke cancels a pending invite. Revoking an already-accepted (or absent)
// invite is a clean error — never a membership removal.
func (s *Service) Revoke(ctx context.Context, actor, orgID uuid.UUID, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	return s.withTx(ctx, func(q *sqlc.Queries) error {
		n, e := q.RevokeInvitationByOrgEmail(ctx, sqlc.RevokeInvitationByOrgEmailParams{OrgID: orgID, Email: email})
		if e != nil {
			return e
		}
		if n == 0 {
			return apierr.NotFound("invite_not_pending", "no pending invitation for this email")
		}
		return writeAudit(ctx, q, orgID, &actor, "invite.revoked", email, nil)
	})
}

// mail sends and RETURNS whether it left.
//
// ⛔ IT USED TO SWALLOW THE ERROR, and that is the worst defect of the three this story fixes. The
// invitation was created, the send failed, the API answered 202 and the screen said "Invitation sent" —
// while nothing had been sent. Invitations are now the ONLY way anyone joins a deployment, so a silently
// dropped one is a person who never gets in and an operator with no reason to look.
//
// ⭐ "INVITE CREATED, DELIVERY FAILED" IS TWO FACTS AND BOTH ARE TRUE. The row is real and the link is
// valid — it can be sent another way — so the invitation is kept and the RESPONSE stops claiming it was
// delivered.
// send delivers a rendered message. There is nothing deployment-specific to stamp into it: the branded
// template's logo rides in the message as a cid: part, so a rendered Message is complete as it stands.
func (s *Service) send(ctx context.Context, msg mail.Message) error {
	if err := s.mailer.Send(ctx, msg); err != nil {
		s.logger.Error("invite_email_failed", slog.String("error", err.Error()))
		return err
	}
	return nil
}

func newToken() (raw string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, hashToken(raw), nil
}

func hashToken(raw string) []byte { h := sha256.Sum256([]byte(raw)); return h[:] }

func pgUUID(id uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: [16]byte(id), Valid: true} }

func writeAudit(ctx context.Context, q *sqlc.Queries, orgID uuid.UUID, actor *uuid.UUID, action, targetID string, meta map[string]any) error {
	b := []byte("{}")
	if meta != nil {
		b, _ = json.Marshal(meta)
	}
	tt := "invitation"
	_, err := q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{
		OrgID: pgUUID(orgID), ActorUserID: pgUUID(*actor), Action: action,
		TargetType: &tt, TargetID: &targetID, Metadata: b,
	})
	return err
}
