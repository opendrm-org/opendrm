// Package entitlement checks Enterprise license files.
//
// A license file is a JSON document signed with ed25519 by Shipscale's
// license issuer. openDRM verifies it offline against the public keys
// embedded in the binary; it never phones home. Without a valid file the
// deployment runs as Community: everything that protects video works, and
// it serves one tenant.
//
// When a license expires, playback is never affected. For GracePeriod the
// Enterprise features keep working read-only (nothing new can be added),
// then the deployment falls back to Community limits.
package entitlement

import (
	"crypto/ed25519"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// GracePeriod follows expiry before Enterprise features switch off.
const GracePeriod = 30 * 24 * time.Hour

// Editions.
const (
	Community  = "community"
	Enterprise = "enterprise"
)

// Features a license can unlock.
const (
	FeatureMultiTenant  = "multi_tenant"
	FeatureSSO          = "sso"
	FeatureSCIM         = "scim"
	FeatureCustomRoles  = "custom_roles"
	FeatureAuditExport  = "audit_export"
	FeatureEnvironments = "environments"
	FeatureWatermarking = "watermarking"
	FeatureAnalytics    = "analytics"
	FeatureSupportSLA   = "support_sla"
)

// License is the signed payload.
type License struct {
	ID       string `json:"id"`
	Licensee string `json:"licensee"`
	Edition  string `json:"edition"`
	// MaxTenants 0 means no limit.
	MaxTenants int      `json:"max_tenants"`
	Features   []string `json:"features"`
	// InstanceID binds the license to one deployment. Empty means any.
	InstanceID string    `json:"instance_id,omitempty"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// File is the on-disk form: the payload as signed, the key that signed it,
// and the signature.
type File struct {
	Format    string `json:"format"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`   // base64 of the license JSON
	Signature string `json:"signature"` // base64 ed25519 signature of the decoded payload
}

const fileFormat = "opendrm-license-v1"

// Errors.
var (
	ErrMalformed    = errors.New("not an openDRM license file")
	ErrUnknownKey   = errors.New("license is signed by a key this version does not know")
	ErrBadSignature = errors.New("license signature does not verify")
	ErrWrongInstall = errors.New("license is for a different instance")
	ErrLimit        = errors.New("edition limit")
)

// Sign produces a license file. It is used by the license issuer and tests;
// the private key never ships with openDRM.
func Sign(priv ed25519.PrivateKey, keyID string, l License) ([]byte, error) {
	payload, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	f := File{
		Format:    fileFormat,
		KeyID:     keyID,
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)),
	}
	return json.MarshalIndent(f, "", "  ")
}

// Verifier knows the public keys licenses may be signed with.
type Verifier struct {
	Keys map[string]ed25519.PublicKey
}

//go:embed keys
var keysFS embed.FS

// Embedded returns the verifier built into this binary.
func Embedded() (Verifier, error) {
	v := Verifier{Keys: map[string]ed25519.PublicKey{}}
	err := fs.WalkDir(keysFS, "keys", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".pub") {
			return err
		}
		raw, err := keysFS.ReadFile(p)
		if err != nil {
			return err
		}
		pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("embedded license key %s is not a base64 ed25519 public key", p)
		}
		v.Keys[strings.TrimSuffix(path.Base(p), ".pub")] = pub
		return nil
	})
	return v, err
}

// Parse verifies raw and returns the license. instanceID is this
// deployment's id, checked when the license names one.
func (v Verifier) Parse(raw []byte, instanceID string) (License, error) {
	var f File
	if err := json.Unmarshal(raw, &f); err != nil || f.Format != fileFormat {
		return License{}, ErrMalformed
	}
	pub, ok := v.Keys[f.KeyID]
	if !ok {
		return License{}, fmt.Errorf("%w (%q)", ErrUnknownKey, f.KeyID)
	}
	payload, err1 := base64.StdEncoding.DecodeString(f.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(f.Signature)
	if err1 != nil || err2 != nil {
		return License{}, ErrMalformed
	}
	if !ed25519.Verify(pub, payload, sig) {
		return License{}, ErrBadSignature
	}
	var l License
	if err := json.Unmarshal(payload, &l); err != nil {
		return License{}, ErrMalformed
	}
	if l.ID == "" || l.Edition != Enterprise || l.ExpiresAt.IsZero() {
		return License{}, fmt.Errorf("%w: missing id, edition or expiry", ErrMalformed)
	}
	if l.InstanceID != "" && l.InstanceID != instanceID {
		return License{}, fmt.Errorf("%w: issued for %s, this is %s", ErrWrongInstall, l.InstanceID, instanceID)
	}
	return l, nil
}

// Phase of a license over time.
type Phase string

const (
	PhaseNone    Phase = "none"    // no license: Community
	PhaseActive  Phase = "active"  // Enterprise
	PhaseGrace   Phase = "grace"   // expired, Enterprise read-only
	PhaseExpired Phase = "expired" // past grace: Community limits
)

// State is what the deployment may do right now.
type State struct {
	Edition string   `json:"edition"`
	Phase   Phase    `json:"phase"`
	License *License `json:"license,omitempty"`
	// GraceEnds is set once the license has expired.
	GraceEnds *time.Time `json:"grace_ends,omitempty"`
}

// Evaluate computes the state of l (nil: no license) at now.
func Evaluate(l *License, now time.Time) State {
	if l == nil {
		return State{Edition: Community, Phase: PhaseNone}
	}
	s := State{Edition: Enterprise, Phase: PhaseActive, License: l}
	if !now.Before(l.ExpiresAt) {
		ends := l.ExpiresAt.Add(GracePeriod)
		s.GraceEnds = &ends
		s.Phase = PhaseGrace
		if !now.Before(ends) {
			s.Phase = PhaseExpired
			s.Edition = Community
		}
	}
	return s
}

// Has reports whether a feature is usable (read-only during grace).
func (s State) Has(feature string) bool {
	return (s.Phase == PhaseActive || s.Phase == PhaseGrace) && slices.Contains(s.License.Features, feature)
}

// CanCreateTenant implements tenant.Limiter.
func (s State) CanCreateTenant(existing int) error {
	switch s.Phase {
	case PhaseActive:
		if !slices.Contains(s.License.Features, FeatureMultiTenant) {
			if existing >= 1 {
				return fmt.Errorf("%w: license %s does not include multi-tenancy", ErrLimit, s.License.ID)
			}
			return nil
		}
		if s.License.MaxTenants > 0 && existing >= s.License.MaxTenants {
			return fmt.Errorf("%w: license %s allows %d tenants", ErrLimit, s.License.ID, s.License.MaxTenants)
		}
		return nil
	case PhaseGrace:
		return fmt.Errorf("%w: license %s expired on %s; renew it to add tenants (playback is not affected)",
			ErrLimit, s.License.ID, s.License.ExpiresAt.Format("2 Jan 2006"))
	default:
		if existing >= 1 {
			return fmt.Errorf("%w: Community serves one tenant; an Enterprise license adds more", ErrLimit)
		}
		return nil
	}
}

// Manager holds the current license and evaluates it on demand, so expiry
// takes effect without a restart.
type Manager struct {
	Verifier   Verifier
	InstanceID string
	Now        func() time.Time

	mu  sync.RWMutex
	lic *License
}

// Load verifies raw and makes it the current license.
func (m *Manager) Load(raw []byte) (License, error) {
	l, err := m.Verifier.Parse(raw, m.InstanceID)
	if err != nil {
		return l, err
	}
	m.mu.Lock()
	m.lic = &l
	m.mu.Unlock()
	return l, nil
}

// State evaluates the current license now.
func (m *Manager) State() State {
	m.mu.RLock()
	l := m.lic
	m.mu.RUnlock()
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	return Evaluate(l, now())
}

// CanCreateTenant implements tenant.Limiter.
func (m *Manager) CanCreateTenant(existing int) error { return m.State().CanCreateTenant(existing) }
