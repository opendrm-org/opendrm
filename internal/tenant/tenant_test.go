package tenant_test

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/opendrm-org/opendrm/internal/dbtest"
	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/license"
	"github.com/opendrm-org/opendrm/internal/policy"
	"github.com/opendrm-org/opendrm/internal/tenant"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newStore(t *testing.T) (*tenant.Store, *pgxpool.Pool, *clock) {
	t.Helper()
	pool := dbtest.New(t)
	mk, err := keystore.NewLocalMasterKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	return &tenant.Store{Pool: pool, Master: mk, Outbox: &events.Outbox{}, Now: c.now}, pool, c
}

func eventTypes(t *testing.T, pool *pgxpool.Pool, tenantID string) []string {
	t.Helper()
	evs, err := events.List(context.Background(), pool, tenantID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range evs {
		out = append(out, e.Type)
	}
	return out
}

func TestCreateReturnsSecretOnceAndEmitsEvent(t *testing.T) {
	s, pool, _ := newStore(t)
	ctx := context.Background()
	tn, secret, err := s.Create(ctx, tenant.CreateParams{ID: "kathaa", Name: "Kathaa Studios", Plan: "growth"})
	if err != nil {
		t.Fatal(err)
	}
	if tn.Status != tenant.Active || len(secret) != 64 {
		t.Fatalf("tenant %+v secret len %d", tn, len(secret))
	}
	sec, err := s.Secrets(ctx, "kathaa")
	if err != nil {
		t.Fatal(err)
	}
	if string(sec.TokenSecret) != secret {
		t.Fatal("stored secret does not match the one returned")
	}
	if _, _, err := s.Create(ctx, tenant.CreateParams{ID: "kathaa", Name: "again"}); !errors.Is(err, tenant.ErrExists) {
		t.Fatalf("duplicate create: %v", err)
	}
	if _, _, err := s.Create(ctx, tenant.CreateParams{ID: "Bad ID", Name: "x"}); !errors.Is(err, tenant.ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
	if got := eventTypes(t, pool, "kathaa"); len(got) != 1 || got[0] != events.TenantCreated {
		t.Fatalf("events %v", got)
	}

	// The secret is stored wrapped, never in the clear.
	var raw []byte
	pool.QueryRow(ctx, "SELECT wrapped_token_secret FROM tenants WHERE id = 'kathaa'").Scan(&raw)
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("token secret stored in the clear")
	}
}

type limit int

func (l limit) CanCreateTenant(existing int) error {
	if existing >= int(l) {
		return errors.New("limit reached")
	}
	return nil
}

func TestLimitCountsOnlyLiveTenants(t *testing.T) {
	s, _, _ := newStore(t)
	s.Limits = limit(1)
	ctx := context.Background()
	if _, _, err := s.Create(ctx, tenant.CreateParams{ID: "a", Name: "A"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Create(ctx, tenant.CreateParams{ID: "b", Name: "B"}); err == nil {
		t.Fatal("second tenant allowed past the limit")
	}
	if _, err := s.Delete(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Create(ctx, tenant.CreateParams{ID: "b", Name: "B"}); err != nil {
		t.Fatalf("deleted tenant still counted: %v", err)
	}
}

func TestKeysAreIsolatedPerTenant(t *testing.T) {
	s, pool, _ := newStore(t)
	ctx := context.Background()
	for _, id := range []string{"one", "two"} {
		if _, _, err := s.Create(ctx, tenant.CreateParams{ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
	}
	ks1, _ := s.Keys(ctx, "one")
	ks2, _ := s.Keys(ctx, "two")
	ck, err := ks1.Generate("ip-c3", "1080p", "paid", true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ks1.Get(ck.KID)
	if err != nil || got.Key != ck.Key || !got.RequiresHardware || got.Title != "ip-c3" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := ks2.Get(ck.KID); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("tenant two read tenant one's key: %v", err)
	}
	if err := ks1.Put(ck); !errors.Is(err, tenant.ErrInvalid) {
		t.Fatalf("overwrite allowed: %v", err)
	}
	list, _ := ks1.List()
	if len(list) != 1 {
		t.Fatalf("list %d", len(list))
	}
	if got := eventTypes(t, pool, "one"); got[len(got)-1] != events.KeyCreated {
		t.Fatalf("events %v", got)
	}

	// Moving a wrapped key row to another tenant must not make it readable there.
	if _, err := pool.Exec(ctx, "UPDATE content_keys SET tenant_id = 'two'"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks2.Get(ck.KID); err == nil {
		t.Fatal("tenant two unwrapped a key wrapped for tenant one")
	}
}

func TestDeleteRestoreAndPurge(t *testing.T) {
	s, pool, c := newStore(t)
	ctx := context.Background()
	s.Create(ctx, tenant.CreateParams{ID: "gone", Name: "Gone"})
	ks, _ := s.Keys(ctx, "gone")
	ks.Generate("t", "sd", "p", false)

	if _, err := s.Delete(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Suspend(ctx, "gone"); !errors.Is(err, tenant.ErrDeleted) {
		t.Fatalf("suspend deleted: %v", err)
	}
	c.t = c.t.Add(6 * 24 * time.Hour)
	if ids, _ := s.Purge(ctx); len(ids) != 0 {
		t.Fatalf("purged inside the window: %v", ids)
	}
	tn, err := s.Restore(ctx, "gone")
	if err != nil || tn.Status != tenant.Active {
		t.Fatalf("restore: %+v %v", tn, err)
	}

	s.Delete(ctx, "gone")
	c.t = c.t.Add(tenant.RestoreWindow + time.Minute)
	if _, err := s.Restore(ctx, "gone"); !errors.Is(err, tenant.ErrRestoreGone) {
		t.Fatalf("restore after window: %v", err)
	}
	ids, err := s.Purge(ctx)
	if err != nil || len(ids) != 1 || ids[0] != "gone" {
		t.Fatalf("purge: %v %v", ids, err)
	}
	var keys int
	pool.QueryRow(ctx, "SELECT count(*) FROM content_keys").Scan(&keys)
	if keys != 0 {
		t.Fatal("content keys survived the purge")
	}
	if _, err := s.Get(ctx, "gone"); !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("get purged: %v", err)
	}
	got := eventTypes(t, pool, "gone")
	want := []string{events.TenantCreated, events.KeyCreated, events.TenantDeleted, events.TenantRestored, events.TenantDeleted, events.TenantPurged}
	if len(got) != len(want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events %v, want %v", got, want)
		}
	}
}

func TestHostsAndResolver(t *testing.T) {
	s, _, c := newStore(t)
	ctx := context.Background()
	s.Create(ctx, tenant.CreateParams{ID: tenant.DefaultID, Name: "Default", EnvSecret: true})
	s.Create(ctx, tenant.CreateParams{ID: "kathaa", Name: "Kathaa"})
	s.Create(ctx, tenant.CreateParams{ID: "other", Name: "Other"})
	if err := s.AddHost(ctx, "kathaa", "DRM.Kathaa.tv:443"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddHost(ctx, "other", "drm.kathaa.tv"); !errors.Is(err, tenant.ErrHostTaken) {
		t.Fatalf("host taken twice: %v", err)
	}
	if err := s.AddHost(ctx, "other", "not a host"); !errors.Is(err, tenant.ErrInvalid) {
		t.Fatalf("bad host: %v", err)
	}
	if err := s.PutPolicy(ctx, "kathaa", policy.Policy{Name: "paid", MaxStreams: 2}); err != nil {
		t.Fatal(err)
	}

	r := &tenant.Resolver{Store: s, DefaultSecret: []byte("env-secret-env-secret-env-secret!"),
		DefaultPolicies: map[string]policy.Policy{"members": {Name: "members"}}, Now: c.now}
	resolve := func(host string) (*license.Tenant, error) {
		req := httptest.NewRequest("POST", "/v1/license/clearkey", nil)
		req.Host = host
		return r.Resolve(req)
	}
	tn, err := resolve("drm.kathaa.tv")
	if err != nil || tn.ID != "kathaa" || tn.Policies["paid"].MaxStreams != 2 || len(tn.TokenSecret) != 64 {
		t.Fatalf("kathaa: %+v %v", tn, err)
	}
	tn, err = resolve("localhost:8080")
	if err != nil || tn.ID != tenant.DefaultID || string(tn.TokenSecret) != "env-secret-env-secret-env-secret!" {
		t.Fatalf("default: %+v %v", tn, err)
	}
	if _, ok := tn.Policies["members"]; !ok {
		t.Fatal("default tenant lost the opendrm.json policies")
	}

	s.Suspend(ctx, "kathaa")
	r.Forget("kathaa")
	if _, err := resolve("drm.kathaa.tv"); !errors.Is(err, license.ErrTenantSuspended) {
		t.Fatalf("suspended: %v", err)
	}

	r.MultiTenant = true
	r.Forget("")
	if _, err := resolve("unknown.example"); !errors.Is(err, license.ErrUnknownTenant) {
		t.Fatalf("multi-tenant unknown host: %v", err)
	}
}

func TestRotateTokenSecret(t *testing.T) {
	s, _, _ := newStore(t)
	ctx := context.Background()
	_, first, _ := s.Create(ctx, tenant.CreateParams{ID: "k", Name: "K"})
	second, err := s.RotateTokenSecret(ctx, "k")
	if err != nil || second == first {
		t.Fatalf("rotate: %v", err)
	}
	sec, _ := s.Secrets(ctx, "k")
	if string(sec.TokenSecret) != second {
		t.Fatal("rotation not stored")
	}
	s.Create(ctx, tenant.CreateParams{ID: tenant.DefaultID, Name: "D", EnvSecret: true})
	if _, err := s.RotateTokenSecret(ctx, tenant.DefaultID); !errors.Is(err, tenant.ErrNoSecret) {
		t.Fatalf("rotate env secret: %v", err)
	}
}
