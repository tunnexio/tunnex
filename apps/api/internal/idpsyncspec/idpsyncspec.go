// Package idpsyncspec holds the build-tag-neutral DTOs for the IdP-group-sync port (S7.5.2), so
// the open build's HTTP handlers can reference the port's inputs/outputs without importing the
// enterprise idpsync package (which is //go:build enterprise). Mirrors policyspec.
package idpsyncspec

import (
	"time"

	"github.com/google/uuid"
)

// ConfigInput is a provider-credential upsert (the client_secret is sealed before storage).
type ConfigInput struct {
	OktaOrgURL          string
	PrivateJWK          string
	SSOConnectionID     *uuid.UUID
	ClientID            string
	ClientSecret        string
	TenantID            string // Entra tenant; empty for google
	DelegatedAdminEmail string // Google Workspace DWD subject
	ServiceAccountJSON  string // Google service-account JSON; sealed at rest
	Enabled             bool
}

// ConfigView is a stored config for display — NEVER carries the secret, only its fingerprint.
type ConfigView struct {
	OktaOrgURL          string
	SSOConnectionID     *uuid.UUID
	Provider            string
	ClientID            string
	SecretFingerprint   string // keyed 12-hex proof-of-secret (S4.5); never the secret itself
	TenantID            string
	DelegatedAdminEmail string
	Enabled             bool
	LastSyncAt          *time.Time
	LastSyncOk          bool
	LastSyncError       string
	SyncHealth          string // ok | degraded | escalated (derived, D2)
}

// HealthView is the two-tier sync-health snapshot.
type HealthView struct {
	Enabled             bool
	ClientID            string
	OktaOrgURL          string
	SSOConnectionID     *uuid.UUID
	ProvisioningAllowed bool
	Provider            string
	SyncHealth          string // ok | degraded | escalated
	LastSyncOk          bool
	LastSyncAt          *time.Time
	LastSyncError       string
	// CredentialCheckFailed is true when the most recent sync stopped at the credential check
	// (SSO-UX-1 D9): the directory refused the credential or could not be reached.
	CredentialCheckFailed bool
}

// MapInput maps a directory group to a Tunnex group. Exactly one of Name (create a new idp_sync
// group) or GroupID (bind an existing EMPTY manual group) is set; neither → name defaults to the
// idp group id.
type MapInput struct {
	IdpGroupID string
	Name       string
	GroupID    *uuid.UUID
}

// DirectoryGroup is one group of the organization's directory as the mapping form lists it (SSO-UX-1
// D10). Mapped is true when this organization has already mapped that directory group.
type DirectoryGroup struct {
	ID     string
	Name   string
	Mapped bool
}
