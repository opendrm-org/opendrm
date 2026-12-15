package admin_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opendrm-org/opendrm/internal/admin"
	"github.com/opendrm-org/opendrm/internal/db"
	"github.com/opendrm-org/opendrm/internal/dbtest"
	"github.com/opendrm-org/opendrm/internal/entitlement"
	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/policy"
	"github.com/opendrm-org/opendrm/internal/tenant"
)

const token = "admin-token-admin-token-admin-token-0001"

type env struct {
	t    *testing.T
	srv  *httptest.Server
	priv ed25519.PrivateKey
	inst string
	now  time.Time
}

func newEnv(t *testing.T) *env {
	pool := dbtest.New(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	inst, err := db.InstanceID(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, priv: priv, inst: inst, now: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	lic := &entitlement.Manager{Verifier: entitlement.Verifier{Keys: map[string]ed25519.PublicKey{"k1": pub}},
		InstanceID: inst, Now: func() time.Time { return e.now }}
	mk, _ := keystore.NewLocalMasterKey(bytes.Repeat([]byte{3}, 32))
	ob := &events.Outbox{}
	store := &tenant.Store{Pool: pool, Master: mk, Outbox: ob, Limits: lic}
	api := &admin.API{Pool: pool, Tenants: store, License: lic, Outbox: ob, Token: token, Version: "test",
		MultiTenant: true, FilePolicies: map[string]policy.Policy{"members": {Name: "members"}},
		Now: func() time.Time { return e.now }}
	e.srv = httptest.NewServer(api.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(method, path string, body any, wantStatus int) map[string]any {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != wantStatus {
		e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.StatusCode, wantStatus, raw)
	}
	out := map[string]any{}
	json.Unmarshal(raw, &out)
	return out
}

func errCode(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func TestAuth(t *testing.T) {
	e := newEnv(t)
	for _, h := range []string{"", "Bearer wrong", "Basic " + token, token} {
		req, _ := http.NewRequest("GET", e.srv.URL+"/admin/v1/instance", nil)
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		res, _ := http.DefaultClient.Do(req)
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("Authorization %q: %d", h, res.StatusCode)
		}
	}
	inst := e.do("GET", "/admin/v1/instance", nil, 200)
	if inst["instance_id"] != e.inst || inst["edition"] != entitlement.Community {
		t.Fatalf("instance %v", inst)
	}
}

func TestTenantLifecycleAndLicense(t *testing.T) {
	e := newEnv(t)
	created := e.do("POST", "/admin/v1/tenants", map[string]any{"id": "kathaa", "name": "Kathaa", "plan": "growth",
		"hosts": []string{"drm.kathaa.tv"}}, 201)
	if s, _ := created["token_secret"].(string); len(s) != 64 {
		t.Fatalf("create %v", created)
	}

	// Community serves one tenant.
	res := e.do("POST", "/admin/v1/tenants", map[string]any{"id": "two", "name": "Two"}, 403)
	if errCode(res) != "edition_limit" {
		t.Fatalf("limit %v", res)
	}

	// A forged license is refused; a signed one lifts the limit.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	l := entitlement.License{ID: "lic_1", Licensee: "Test", Edition: entitlement.Enterprise, MaxTenants: 2,
		Features: []string{entitlement.FeatureMultiTenant}, IssuedAt: e.now, ExpiresAt: e.now.AddDate(1, 0, 0),
		InstanceID: e.inst}
	forged, _ := entitlement.Sign(other, "k1", l)
	if errCode(e.do("PUT", "/admin/v1/license", forged, 400)) != "license_bad_signature" {
		t.Fatal("forged license accepted")
	}
	good, _ := entitlement.Sign(e.priv, "k1", l)
	if st := e.do("PUT", "/admin/v1/license", good, 200); st["phase"] != "active" {
		t.Fatalf("license %v", st)
	}
	e.do("POST", "/admin/v1/tenants", map[string]any{"id": "two", "name": "Two"}, 201)
	e.do("POST", "/admin/v1/tenants", map[string]any{"id": "three", "name": "Three"}, 403)

	// Expired: playback is untouched, but no new tenants.
	e.now = l.ExpiresAt.Add(time.Hour)
	if st := e.do("GET", "/admin/v1/license", nil, 200); st["phase"] != "grace" {
		t.Fatalf("after expiry %v", st)
	}
	e.do("DELETE", "/admin/v1/tenants/two", nil, 200)
	e.do("POST", "/admin/v1/tenants", map[string]any{"id": "three", "name": "Three"}, 403)
	e.now = l.IssuedAt

	// Hosts.
	if errCode(e.do("POST", "/admin/v1/tenants/two/hosts", map[string]any{"host": "drm.kathaa.tv"}, 409)) != "tenant_deleted" {
		t.Fatal("host on deleted tenant")
	}
	e.do("POST", "/admin/v1/tenants/two/restore", nil, 200)
	if errCode(e.do("POST", "/admin/v1/tenants/two/hosts", map[string]any{"host": "drm.kathaa.tv"}, 409)) != "host_taken" {
		t.Fatal("host taken twice")
	}
	tn := e.do("POST", "/admin/v1/tenants/kathaa/hosts", map[string]any{"host": "Keys.Kathaa.tv"}, 200)
	if hosts := tn["hosts"].([]any); len(hosts) != 2 || hosts[1] != "keys.kathaa.tv" {
		t.Fatalf("hosts %v", tn["hosts"])
	}
	e.do("DELETE", "/admin/v1/tenants/kathaa/hosts/keys.kathaa.tv", nil, 200)

	// Policies and keys.
	e.do("PUT", "/admin/v1/tenants/kathaa/policies/paid", map[string]any{"max_streams": 2, "require_claims": map[string]string{"plan": "paid"}}, 200)
	e.do("PUT", "/admin/v1/tenants/kathaa/policies/paid", map[string]any{"name": "other"}, 400)
	e.do("PUT", "/admin/v1/tenants/kathaa/policies/bad", map[string]any{"max_streams": -1}, 400)
	if errCode(e.do("POST", "/admin/v1/tenants/kathaa/keys", map[string]any{"title": "ip-c3", "policy": "nope"}, 400)) != "unknown_policy" {
		t.Fatal("key with unknown policy")
	}
	k := e.do("POST", "/admin/v1/tenants/kathaa/keys", map[string]any{"title": "ip-c3", "track": "1080p", "policy": "paid", "requires_hardware": true}, 201)
	if k["kid"] == "" || k["requires_hardware"] != true {
		t.Fatalf("key %v", k)
	}
	raw, _ := json.Marshal(e.do("GET", "/admin/v1/tenants/kathaa/keys", nil, 200))
	if strings.Contains(string(raw), `"key"`) || !strings.Contains(string(raw), k["kid"].(string)) {
		t.Fatalf("keys listing %s", raw)
	}
	if n := len(e.do("GET", "/admin/v1/tenants/two/keys", nil, 200)["keys"].([]any)); n != 0 {
		t.Fatalf("tenant two sees %d keys", n)
	}

	// Rotation returns a new secret.
	rot := e.do("POST", "/admin/v1/tenants/kathaa/token-secret/rotate", nil, 200)
	if rot["token_secret"] == created["token_secret"] {
		t.Fatal("secret not rotated")
	}

	// Suspend, resume, not found.
	if e.do("POST", "/admin/v1/tenants/kathaa/suspend", nil, 200)["status"] != "suspended" {
		t.Fatal("suspend")
	}
	e.do("POST", "/admin/v1/tenants/kathaa/resume", nil, 200)
	if errCode(e.do("GET", "/admin/v1/tenants/ghost", nil, 404)) != "tenant_not_found" {
		t.Fatal("not found")
	}

	// The feed pages in order and resumes from next_after.
	page := e.do("GET", "/admin/v1/events?limit=3", nil, 200)
	evs := page["events"].([]any)
	if len(evs) != 3 || evs[0].(map[string]any)["type"] != events.TenantCreated ||
		evs[1].(map[string]any)["type"] != events.HostAdded || evs[2].(map[string]any)["type"] != events.LicenseUploaded {
		t.Fatalf("first page %v", evs)
	}
	next := int64(page["next_after"].(float64))
	rest := e.do("GET", "/admin/v1/events?limit=1000&after="+itoa(next), nil, 200)["events"].([]any)
	var types []string
	for _, ev := range rest {
		types = append(types, ev.(map[string]any)["type"].(string))
	}
	want := []string{events.TenantCreated, events.TenantDeleted, events.TenantRestored,
		events.HostAdded, events.HostRemoved, events.PolicyUpdated, events.KeyCreated, events.TokenRotated,
		events.TenantSuspended, events.TenantResumed}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("events after %d:\n got %v\nwant %v", next, types, want)
	}
	kathaaOnly := e.do("GET", "/admin/v1/events?tenant=two", nil, 200)["events"].([]any)
	for _, ev := range kathaaOnly {
		if ev.(map[string]any)["tenant_id"] != "two" {
			t.Fatalf("tenant filter leaked %v", ev)
		}
	}
	if u := e.do("GET", "/admin/v1/tenants/kathaa/usage?from=2026-12-01&to=2026-12-05", nil, 200); u["from"] != "2026-12-01" {
		t.Fatalf("usage %v", u)
	}
	e.do("GET", "/admin/v1/usage?from=bad", nil, 400)
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
