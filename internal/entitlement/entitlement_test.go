package entitlement

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func testKey(t *testing.T) (Verifier, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Verifier{Keys: map[string]ed25519.PublicKey{"test-2026": pub}}, priv
}

var lic = License{
	ID: "lic_2027_0041", Licensee: "Happy Thoughts", Edition: Enterprise, MaxTenants: 3,
	Features:  []string{FeatureMultiTenant, FeatureSSO},
	IssuedAt:  time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
	ExpiresAt: time.Date(2028, 3, 31, 0, 0, 0, 0, time.UTC),
}

func TestRoundTrip(t *testing.T) {
	v, priv := testKey(t)
	raw, err := Sign(priv, "test-2026", lic)
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Parse(raw, "inst_x")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != lic.ID || got.MaxTenants != 3 || !got.ExpiresAt.Equal(lic.ExpiresAt) {
		t.Fatalf("got %+v", got)
	}
}

func TestTamperingIsRejected(t *testing.T) {
	v, priv := testKey(t)
	raw, _ := Sign(priv, "test-2026", lic)
	var f File
	json.Unmarshal(raw, &f)

	// Raise the tenant limit without re-signing.
	payload, _ := base64.StdEncoding.DecodeString(f.Payload)
	var l License
	json.Unmarshal(payload, &l)
	l.MaxTenants = 0
	payload, _ = json.Marshal(l)
	f.Payload = base64.StdEncoding.EncodeToString(payload)
	tampered, _ := json.Marshal(f)
	if _, err := v.Parse(tampered, ""); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered payload: %v", err)
	}

	// Signed by someone else.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged, _ := Sign(other, "test-2026", lic)
	if _, err := v.Parse(forged, ""); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged: %v", err)
	}
	unknown, _ := Sign(priv, "nope", lic)
	if _, err := v.Parse(unknown, ""); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := v.Parse([]byte("garbage"), ""); !errors.Is(err, ErrMalformed) {
		t.Fatalf("garbage: %v", err)
	}
}

func TestInstanceBinding(t *testing.T) {
	v, priv := testKey(t)
	bound := lic
	bound.InstanceID = "inst_aaaa"
	raw, _ := Sign(priv, "test-2026", bound)
	if _, err := v.Parse(raw, "inst_bbbb"); !errors.Is(err, ErrWrongInstall) {
		t.Fatalf("other instance: %v", err)
	}
	if _, err := v.Parse(raw, "inst_aaaa"); err != nil {
		t.Fatal(err)
	}
}

func TestPhasesAndTenantLimits(t *testing.T) {
	l := lic
	cases := []struct {
		name     string
		lic      *License
		at       time.Time
		phase    Phase
		existing int
		ok       bool
	}{
		{"community first tenant", nil, lic.IssuedAt, PhaseNone, 0, true},
		{"community second tenant", nil, lic.IssuedAt, PhaseNone, 1, false},
		{"enterprise under limit", &l, lic.IssuedAt, PhaseActive, 2, true},
		{"enterprise at limit", &l, lic.IssuedAt, PhaseActive, 3, false},
		{"grace blocks new tenants", &l, lic.ExpiresAt.Add(24 * time.Hour), PhaseGrace, 1, false},
		{"after grace, community", &l, lic.ExpiresAt.Add(GracePeriod), PhaseExpired, 0, true},
	}
	for _, c := range cases {
		s := Evaluate(c.lic, c.at)
		if s.Phase != c.phase {
			t.Errorf("%s: phase %s, want %s", c.name, s.Phase, c.phase)
		}
		err := s.CanCreateTenant(c.existing)
		if (err == nil) != c.ok {
			t.Errorf("%s: CanCreateTenant(%d) = %v", c.name, c.existing, err)
		}
	}
	if !Evaluate(&l, lic.ExpiresAt.Add(time.Hour)).Has(FeatureSSO) {
		t.Error("SSO should keep working (read-only) during grace")
	}
	if Evaluate(&l, lic.ExpiresAt.Add(GracePeriod)).Has(FeatureSSO) {
		t.Error("SSO should be off after grace")
	}
	noMT := l
	noMT.Features = []string{FeatureSSO}
	if err := Evaluate(&noMT, lic.IssuedAt).CanCreateTenant(1); err == nil {
		t.Error("license without multi_tenant allowed a second tenant")
	}
}

func TestEmbeddedKeysLoad(t *testing.T) {
	if _, err := Embedded(); err != nil {
		t.Fatal(err)
	}
}
