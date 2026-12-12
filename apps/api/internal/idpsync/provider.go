// Package idpsync (S7.5.2) syncs IdP directory groups into Tunnex user_groups so the S7.2
// compiler grants access to their members' devices. This file is the PROVIDER-AGNOSTIC seam:
// the reconciler (slice 3) talks ONLY to DirectoryProvider, so Google is a second implementation,
// not a refactor (the S8.1 transport-enum discipline). Every provider-specific detail — Graph
// pagination, app-credential token minting, the accountEnabled/suspended → status mapping — lives
// BEHIND an implementation (entra.go) and never leaks through these types.
package idpsync

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
)

// UserStatus is the provider-agnostic lifecycle of a directory user — the deprovision signal (D3).
type UserStatus int

const (
	StatusActive   UserStatus = iota // exists + enabled in the directory
	StatusDisabled                   // exists but disabled/blocked upstream (Entra accountEnabled=false)
	StatusGone                       // no longer in the directory (deleted upstream)
)

func (s UserStatus) String() string {
	switch s {
	case StatusActive:
		return "active"
	case StatusDisabled:
		return "disabled"
	case StatusGone:
		return "gone"
	default:
		return "unknown"
	}
}

// DirectoryMember is one member of an IdP group, provider-agnostic. Email is the join key to
// Tunnex users (matched to users.email); ExternalID is the provider's stable user id (durable
// across email changes — used for logs/audit and the ResolveUserStatus lookup).
type DirectoryMember struct {
	ExternalID string
	Email      string
	Status     UserStatus // a group can list a DISABLED member; the reconciler routes it to deprovision
}

// ErrGroupGone means the mapped IdP group no longer exists upstream (deleted). The reconciler
// treats it as an empty membership (0 grants) + surfaces "source group gone" on sync health —
// distinct from a transient fetch error (which keeps the last-known membership, D2 fail-static).
var ErrGroupGone = errors.New("idp group not found (deleted upstream)")

// DirectoryGroup is one group of the directory as the mapping form lists it (SSO-UX-1 D10): the ID a
// mapping stores, and the directory's name for it.
type DirectoryGroup struct {
	ID   string
	Name string
}

// MaxDirectoryGroups is how many groups one listing asks the directory for, and returns at most.
const MaxDirectoryGroups = 100

// The reasons a directory credential does not work (SSO-UX-1 D9). They are whole sentences for an
// administrator and the ONLY text about a failed credential check or a failed listing that leaves the
// server: recorded as last_sync_error, and the message of 502 directory_unavailable. What the directory
// actually answered goes to the server log.
const (
	ReasonEntraRefused                   = "Microsoft Entra refused the client ID or secret."
	ReasonEntraNoPermission              = "The application has no permission to read groups. Grant GroupMember.Read.All and User.Read.All (Application) and admin consent."
	ReasonGoogleServiceAccountUnreadable = "The service-account JSON could not be read."
	ReasonGoogleDelegationRefused        = "Google refused the delegation. Authorise the service account's client ID for the two read-only scopes."
	ReasonOktaRefused                    = "Okta refused the client ID or key."
	ReasonDirectoryUnreachable           = "The directory could not be reached. It is tried again at the next sync."
)

// ReasonDirectoryListTimeout is the seventh sentence, used only by the listing of a directory's groups
// (SSO-UX-1 D10) when the directory did not answer within the listing's bound. It is never recorded on a
// sync: a check that times out is ReasonDirectoryUnreachable.
const ReasonDirectoryListTimeout = "The directory did not answer in time. Try again."

// CredentialCheckReasons is every sentence a failed credential check records as last_sync_error. It is
// the one statement of that set: the reconciler records nothing else for a failed check, and the health
// derives credential_check_failed from membership in it. No other failed sync records one of these
// sentences on its own: a failed group read is prefixed with the group, and a gone group has its own text.
var CredentialCheckReasons = []string{
	ReasonEntraRefused,
	ReasonEntraNoPermission,
	ReasonGoogleServiceAccountUnreadable,
	ReasonGoogleDelegationRefused,
	ReasonOktaRefused,
	ReasonDirectoryUnreachable,
}

// IsCredentialCheckReason reports whether text is one of CredentialCheckReasons.
func IsCredentialCheckReason(text string) bool {
	return slices.Contains(CredentialCheckReasons, text)
}

// DirectoryError is a credential check or a group listing that failed. Error() is the Reason and nothing
// else, so the text is safe wherever an error's text ends up. Detail is what the directory answered (the
// HTTP status and a bounded part of the body, or the transport error) and is for the server log only.
type DirectoryError struct {
	Reason string
	Detail string
}

func (e *DirectoryError) Error() string { return e.Reason }

// asDirectoryError returns err as a DirectoryError. Anything a directory client returned that it did not
// classify itself is "could not be reached", with its own text kept as the detail for the log.
func asDirectoryError(err error) *DirectoryError {
	var de *DirectoryError
	if errors.As(err, &de) {
		return de
	}
	return &DirectoryError{Reason: ReasonDirectoryUnreachable, Detail: err.Error()}
}

// upstreamError is one directory HTTP request that did not succeed. Its text is what these clients have
// always returned (the operation and the status, never the body): ListGroupMembers and
// ResolveUserStatus failures are recorded as they were. The body is carried apart, for the log.
type upstreamError struct {
	msg    string // "entra token: status 401"
	token  bool   // the token request failed, not a directory read
	status int    // 0 when no answer arrived
	body   string // bounded; server log only
	cause  error
}

func (e *upstreamError) Error() string { return e.msg }
func (e *upstreamError) Unwrap() error { return e.cause }

// detail is the log line for an upstream failure.
func (e *upstreamError) detail() string {
	switch {
	case e.body != "":
		return e.msg + ": " + e.body
	case e.cause != nil && e.cause.Error() != e.msg:
		return e.msg + ": " + e.cause.Error()
	}
	return e.msg
}

// refusedStatus reports whether the directory answered and said no: a 4xx that is not "try again later".
// A timeout, a throttle and every 5xx are the directory not being reachable.
func refusedStatus(status int) bool {
	return status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

// classifyDirectoryError turns a failed token request or group read into a DirectoryError. tokenRefused
// and readRefused are the provider's sentences for a refusing answer at each step; everything else,
// including an answer that could not be parsed, is ReasonDirectoryUnreachable.
func classifyDirectoryError(err error, tokenRefused, readRefused string) *DirectoryError {
	var de *DirectoryError
	if errors.As(err, &de) {
		return de
	}
	var up *upstreamError
	if !errors.As(err, &up) {
		return &DirectoryError{Reason: ReasonDirectoryUnreachable, Detail: err.Error()}
	}
	reason := ReasonDirectoryUnreachable
	switch {
	case up.token && refusedStatus(up.status):
		reason = tokenRefused
	case !up.token && (up.status == http.StatusUnauthorized || up.status == http.StatusForbidden):
		reason = readRefused
	}
	return &DirectoryError{Reason: reason, Detail: up.detail()}
}

// upstreamBody reads a bounded part of a refusing response for the server log.
func upstreamBody(r io.Reader) string {
	raw, _ := io.ReadAll(io.LimitReader(r, 2048))
	return strings.TrimSpace(string(raw))
}

// DirectoryProvider is the seam every IdP directory client implements. Provider-agnostic by
// construction: the calls the reconciler and the mapping form need, in provider-neutral terms.
type DirectoryProvider interface {
	// CheckCredential asks the directory for an access token and reads one page of groups, which is
	// what a sync needs to be allowed to do (SSO-UX-1 D9). The reconciler runs it before every sync,
	// also when no group is mapped, so a wrong secret or a missing permission is seen at once. A
	// failure is a *DirectoryError. ⛔ It is never ErrGroupGone: a credential that does not work says
	// nothing about any group, and the reconciler keeps every member (fail-static).
	CheckCredential(ctx context.Context) error

	// ListGroups returns up to MaxDirectoryGroups groups whose name starts with prefix (all groups
	// when prefix is empty), in the directory's order (SSO-UX-1 D10). A failure is a *DirectoryError.
	ListGroups(ctx context.Context, prefix string) ([]DirectoryGroup, error)

	// ListGroupMembers returns the current members of one IdP group (the implementation paginates
	// internally; the caller gets the full flat set). A disabled member IS returned (with
	// StatusDisabled) so the reconciler can deprovision it; a deleted user is simply absent.
	// A deleted GROUP returns ErrGroupGone.
	ListGroupMembers(ctx context.Context, groupID string) ([]DirectoryMember, error)

	// ResolveUserStatus reports whether a directory user (by external id) is active / disabled /
	// gone — used when a synced member drops out of all our groups, to tell "moved groups (still
	// active)" from "deprovisioned (disable/delete → the full DeactivateMember sweep)".
	ResolveUserStatus(ctx context.Context, externalID string) (UserStatus, error)
}
