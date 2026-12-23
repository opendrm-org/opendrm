package tenant

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/license"
	"github.com/opendrm-org/opendrm/internal/policy"
	"github.com/opendrm-org/opendrm/internal/session"
)

// Resolver maps license requests to tenants by Host header. Tenant settings
// are cached for CacheTTL, so a suspension made on another replica takes
// effect within that time (on this replica, Forget applies it at once).
type Resolver struct {
	Store *Store
	// MultiTenant false sends requests for unknown hosts to the default
	// tenant, which is what a Community deployment wants.
	MultiTenant bool
	// DefaultPolicies (from opendrm.json) apply to the default tenant on top
	// of any stored in the database.
	DefaultPolicies map[string]policy.Policy
	// DefaultSecret is the default tenant's token secret (from the environment).
	DefaultSecret []byte
	// DefaultFairPlay (from opendrm.json) is used by the default tenant when
	// no FairPlay credentials were uploaded for it.
	DefaultFairPlay *fairplay.Credentials
	StreamLease     time.Duration
	CacheTTL        time.Duration
	Now             func() time.Time

	mu       sync.Mutex
	hosts    map[string]hostEntry
	tenants  map[string]*runtime
	sessions map[string]*sessions
}

type hostEntry struct {
	tenantID string // "" means no tenant
	expires  time.Time
}

type runtime struct {
	status   Status
	policies map[string]policy.Policy
	secret   []byte
	dk       *keystore.LocalMasterKey
	fairplay *fairplay.Credentials
	expires  time.Time
}

type sessions struct {
	streams *session.Tracker
	revoked *session.Revocations
}

var _ license.Resolver = (*Resolver)(nil)

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Resolver) ttl() time.Duration {
	if r.CacheTTL > 0 {
		return r.CacheTTL
	}
	return 5 * time.Second
}

// Resolve implements license.Resolver.
func (r *Resolver) Resolve(req *http.Request) (*license.Tenant, error) {
	ctx := req.Context()
	id, err := r.tenantForHost(ctx, NormalizeHost(req.Host))
	if err != nil {
		return nil, err
	}
	rt, err := r.runtime(ctx, id)
	if err != nil {
		return nil, err
	}
	switch rt.status {
	case Deleted:
		return nil, license.ErrUnknownTenant
	case Suspended:
		return nil, license.ErrTenantSuspended
	}
	ss := r.Sessions(id)
	return &license.Tenant{
		ID:          id,
		Keys:        &KeyStore{ctx: ctx, pool: r.Store.Pool, tenantID: id, dk: rt.dk, outbox: r.Store.Outbox},
		Policies:    rt.policies,
		TokenSecret: rt.secret,
		Streams:     ss.streams,
		Revoked:     ss.revoked,
		FairPlay:    fairplay.Static{Credentials: rt.fairplay},
	}, nil
}

func (r *Resolver) tenantForHost(ctx context.Context, host string) (string, error) {
	now := r.now()
	r.mu.Lock()
	e, ok := r.hosts[host]
	r.mu.Unlock()
	if !ok || now.After(e.expires) {
		var id string
		err := r.Store.Pool.QueryRow(ctx, "SELECT tenant_id FROM tenant_hosts WHERE host = $1", host).Scan(&id)
		if err != nil && !isNoRows(err) {
			return "", err
		}
		e = hostEntry{tenantID: id, expires: now.Add(r.ttl())}
		r.mu.Lock()
		if r.hosts == nil {
			r.hosts = map[string]hostEntry{}
		}
		r.hosts[host] = e
		r.mu.Unlock()
	}
	if e.tenantID != "" {
		return e.tenantID, nil
	}
	if !r.MultiTenant {
		return DefaultID, nil
	}
	return "", license.ErrUnknownTenant
}

func (r *Resolver) runtime(ctx context.Context, id string) (*runtime, error) {
	now := r.now()
	r.mu.Lock()
	rt, ok := r.tenants[id]
	r.mu.Unlock()
	if ok && now.Before(rt.expires) {
		return rt, nil
	}
	sec, err := r.Store.Secrets(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return nil, license.ErrUnknownTenant
	}
	if err != nil {
		return nil, err
	}
	pols, err := r.Store.Policies(ctx, id)
	if err != nil {
		return nil, err
	}
	rt = &runtime{status: sec.Status, policies: pols, secret: sec.TokenSecret, dk: sec.DataKey, expires: now.Add(r.ttl())}
	if sec.Status != Deleted {
		fp, err := r.Store.loadFairPlay(ctx, id, sec.DataKey)
		if err != nil && !errors.Is(err, fairplay.ErrNotConfigured) {
			return nil, err
		}
		rt.fairplay = fp
	}
	if id == DefaultID {
		if rt.fairplay == nil {
			rt.fairplay = r.DefaultFairPlay
		}
		for name, p := range r.DefaultPolicies {
			rt.policies[name] = p
		}
		if rt.secret == nil {
			rt.secret = r.DefaultSecret
		}
	}
	if len(rt.secret) == 0 {
		return nil, fmt.Errorf("tenant %s has no token secret", id)
	}
	r.mu.Lock()
	if r.tenants == nil {
		r.tenants = map[string]*runtime{}
	}
	r.tenants[id] = rt
	r.mu.Unlock()
	return rt, nil
}

// Sessions returns the stream tracker and revocation list for a tenant.
func (r *Resolver) Sessions(id string) *sessions {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions == nil {
		r.sessions = map[string]*sessions{}
	}
	ss := r.sessions[id]
	if ss == nil {
		lease := r.StreamLease
		if lease <= 0 {
			lease = 10 * time.Minute
		}
		ss = &sessions{streams: session.NewTracker(lease), revoked: session.NewRevocations()}
		r.sessions[id] = ss
	}
	return ss
}

// Forget drops cached settings for a tenant and every host, so the next
// request reads them again.
func (r *Resolver) Forget(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.tenants, id)
	r.hosts = nil
}

// StreamCounts returns live streams per tenant on this replica.
func (r *Resolver) StreamCounts() map[string]int {
	now := r.now()
	r.mu.Lock()
	ids := make(map[string]*session.Tracker, len(r.sessions))
	for id, ss := range r.sessions {
		ids[id] = ss.streams
	}
	r.mu.Unlock()
	out := make(map[string]int, len(ids))
	for id, tr := range ids {
		out[id] = tr.Count(now)
	}
	return out
}
