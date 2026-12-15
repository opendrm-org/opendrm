package license

import (
	"net/http"
	"sync"
	"testing"
)

type resolverFunc func(*http.Request) (*Tenant, error)

func (f resolverFunc) Resolve(r *http.Request) (*Tenant, error) { return f(r) }

type countUsage struct {
	mu              sync.Mutex
	granted, denied map[string]int
}

func (u *countUsage) Licensed(id string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ok {
		u.granted[id]++
	} else {
		u.denied[id]++
	}
}

func TestUnknownAndSuspendedTenants(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		err    error
		status int
		reason string
	}{
		{ErrUnknownTenant, http.StatusNotFound, "unknown_service"},
		{ErrTenantSuspended, http.StatusForbidden, "service_suspended"},
	} {
		f.svc.Tenants = resolverFunc(func(*http.Request) (*Tenant, error) { return nil, c.err })
		status, res := f.clearKey(t, f.token(t, nil), nil, f.sd.KID)
		if status != c.status || res.Reason != c.reason || res.Message == "" {
			t.Errorf("%v: got %d %+v", c.err, status, res)
		}
	}
}

func TestUsageIsCountedPerTenant(t *testing.T) {
	f := newFixture(t)
	u := &countUsage{granted: map[string]int{}, denied: map[string]int{}}
	f.svc.Usage = u
	f.clearKey(t, f.token(t, nil), nil, f.sd.KID)
	f.clearKey(t, f.token(t, map[string]any{"plan": "free"}), nil, f.sd.KID)
	f.clearKey(t, "not-a-token", nil, f.sd.KID)
	if u.granted["default"] != 1 || u.denied["default"] != 2 {
		t.Fatalf("granted %v denied %v", u.granted, u.denied)
	}
}
