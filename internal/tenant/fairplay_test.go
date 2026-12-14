package tenant_test

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/fairplay/fairplaytest"
	"github.com/opendrm-org/opendrm/internal/tenant"
)

func TestFairPlayCredentials(t *testing.T) {
	s, pool, c := newStore(t)
	ctx := context.Background()
	for _, id := range []string{"kathaa", "other"} {
		if _, _, err := s.Create(ctx, tenant.CreateParams{ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.FairPlayInfo(ctx, "kathaa"); !errors.Is(err, fairplay.ErrNotConfigured) {
		t.Fatalf("before upload: %v", err)
	}
	creds := fairplaytest.Credentials(t)
	creds.EncryptionScheme = "cbc-ts"
	info, err := s.PutFairPlay(ctx, "kathaa", *creds)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.FairPlayInfo(ctx, "kathaa")
	if err != nil || got.CertificateSHA1 != info.CertificateSHA1 || got.EncryptionScheme != "cbc-ts" {
		t.Fatalf("info %+v %v", got, err)
	}

	// Private keys are stored wrapped, never in the clear.
	var raw []byte
	pool.QueryRow(ctx, "SELECT wrapped_secrets FROM fairplay_credentials WHERE tenant_id = 'kathaa'").Scan(&raw)
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, creds.ProvisioningData) {
		t.Fatal("FairPlay secrets stored in the clear")
	}

	// Bad credentials are refused as invalid.
	bad := *fairplaytest.Credentials(t)
	bad.PrivateKey1024 = creds.PrivateKey1024
	if _, err := s.PutFairPlay(ctx, "other", bad); !errors.Is(err, tenant.ErrInvalid) {
		t.Fatalf("mismatched key: %v", err)
	}

	// The resolver hands the license service the tenant's credentials.
	if err := s.AddHost(ctx, "kathaa", "drm.kathaa.tv"); err != nil {
		t.Fatal(err)
	}
	s.AddHost(ctx, "other", "drm.other.tv")
	r := &tenant.Resolver{Store: s, MultiTenant: true, Now: c.now}
	resolve := func(host string) (*fairplay.Credentials, error) {
		req := httptest.NewRequest("POST", "/v1/license/fairplay", nil)
		req.Host = host
		lt, err := r.Resolve(req)
		if err != nil {
			t.Fatal(err)
		}
		return lt.FairPlay.FairPlayCredentials(ctx)
	}
	fp, err := resolve("drm.kathaa.tv")
	if err != nil || !bytes.Equal(fp.PrivateKey1024, creds.PrivateKey1024) || fp.EncryptionScheme != "cbc-ts" {
		t.Fatalf("resolved: %v", err)
	}
	if _, err := resolve("drm.other.tv"); !errors.Is(err, fairplay.ErrNotConfigured) {
		t.Fatalf("other tenant got credentials: %v", err)
	}

	// Moving the row to another tenant must not make it readable there.
	if _, err := pool.Exec(ctx, "INSERT INTO fairplay_credentials SELECT 'other', certificate, wrapped_secrets, encryption_scheme, subject, not_after, uploaded_at FROM fairplay_credentials WHERE tenant_id = 'kathaa'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FairPlayInfo(ctx, "other"); err == nil {
		t.Fatal("tenant other unwrapped kathaa's FairPlay keys")
	}

	if err := s.DeleteFairPlay(ctx, "kathaa"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFairPlay(ctx, "kathaa"); !errors.Is(err, fairplay.ErrNotConfigured) {
		t.Fatalf("second delete: %v", err)
	}
	r.Forget("kathaa")
	if _, err := resolve("drm.kathaa.tv"); !errors.Is(err, fairplay.ErrNotConfigured) {
		t.Fatalf("after delete: %v", err)
	}
	var fpEvents []string
	for _, e := range eventTypes(t, pool, "kathaa") {
		if e == events.FairPlaySet || e == events.FairPlayRemoved {
			fpEvents = append(fpEvents, e)
		}
	}
	if len(fpEvents) != 2 || fpEvents[0] != events.FairPlaySet || fpEvents[1] != events.FairPlayRemoved {
		t.Fatalf("events %v", fpEvents)
	}

	// Deleted tenants can't take credentials.
	s.Delete(ctx, "other")
	if _, err := s.PutFairPlay(ctx, "other", *fairplaytest.Credentials(t)); !errors.Is(err, tenant.ErrDeleted) {
		t.Fatalf("deleted tenant: %v", err)
	}
}
