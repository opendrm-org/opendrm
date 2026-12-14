// Package admin is openDRM's admin HTTP API. It manages tenants, their
// hosts, policies, content keys and token secrets, the Enterprise license
// file, and serves usage and the event feed.
//
// It listens on its own address (127.0.0.1:8081 by default), apart from
// the license endpoints players reach, and every request needs
// "Authorization: Bearer <OPENDRM_ADMIN_TOKEN>". The openDRM console and the
// openDRM Cloud portal use only this API; nothing reads openDRM's database
// directly.
package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/opendrm-org/opendrm/internal/db"
	"github.com/opendrm-org/opendrm/internal/entitlement"
	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/policy"
	"github.com/opendrm-org/opendrm/internal/tenant"
	"github.com/opendrm-org/opendrm/internal/usage"
)

// MinTokenLength is the shortest admin token accepted.
const MinTokenLength = 32

// API serves /admin/v1.
type API struct {
	Pool        *pgxpool.Pool
	Tenants     *tenant.Store
	License     *entitlement.Manager
	Outbox      *events.Outbox
	Token       string
	Version     string
	MultiTenant bool
	// Forget drops cached tenant settings after a change (tenant.Resolver.Forget).
	Forget func(id string)
	// FilePolicies are the opendrm.json policies the default tenant also has.
	FilePolicies map[string]policy.Policy
	Now          func() time.Time
	Log          *slog.Logger
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *API) forget(id string) {
	if a.Forget != nil {
		a.Forget(id)
	}
}

// Handler returns the routes, wrapped in bearer-token authentication.
func (a *API) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /admin/v1/instance", a.instance)
	m.HandleFunc("GET /admin/v1/license", a.getLicense)
	m.HandleFunc("PUT /admin/v1/license", a.putLicense)

	m.HandleFunc("GET /admin/v1/tenants", a.listTenants)
	m.HandleFunc("POST /admin/v1/tenants", a.createTenant)
	m.HandleFunc("GET /admin/v1/tenants/{id}", a.getTenant)
	m.HandleFunc("DELETE /admin/v1/tenants/{id}", a.transition((*tenant.Store).Delete))
	m.HandleFunc("POST /admin/v1/tenants/{id}/suspend", a.transition((*tenant.Store).Suspend))
	m.HandleFunc("POST /admin/v1/tenants/{id}/resume", a.transition((*tenant.Store).Resume))
	m.HandleFunc("POST /admin/v1/tenants/{id}/restore", a.transition((*tenant.Store).Restore))
	m.HandleFunc("POST /admin/v1/tenants/{id}/token-secret/rotate", a.rotateSecret)

	m.HandleFunc("POST /admin/v1/tenants/{id}/hosts", a.addHost)
	m.HandleFunc("DELETE /admin/v1/tenants/{id}/hosts/{host}", a.removeHost)

	m.HandleFunc("GET /admin/v1/tenants/{id}/policies", a.listPolicies)
	m.HandleFunc("PUT /admin/v1/tenants/{id}/policies/{name}", a.putPolicy)
	m.HandleFunc("DELETE /admin/v1/tenants/{id}/policies/{name}", a.deletePolicy)

	m.HandleFunc("GET /admin/v1/tenants/{id}/keys", a.listKeys)
	m.HandleFunc("POST /admin/v1/tenants/{id}/keys", a.createKey)

	m.HandleFunc("GET /admin/v1/tenants/{id}/fairplay", a.getFairPlay)
	m.HandleFunc("PUT /admin/v1/tenants/{id}/fairplay", a.putFairPlay)
	m.HandleFunc("DELETE /admin/v1/tenants/{id}/fairplay", a.deleteFairPlay)

	m.HandleFunc("GET /admin/v1/tenants/{id}/usage", a.tenantUsage)
	m.HandleFunc("GET /admin/v1/usage", a.allUsage)
	m.HandleFunc("GET /admin/v1/events", a.listEvents)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusNotFound, "not_found", "no such admin endpoint")
	})
	return a.auth(m)
}

func (a *API) auth(next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(a.Token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(got))
		if !ok || len(a.Token) < MinTokenLength || subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="opendrm-admin"`)
			fail(w, http.StatusUnauthorized, "unauthorized", "missing or wrong admin token")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// ---- responses

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	var b errorBody
	b.Error.Code, b.Error.Message = code, msg
	reply(w, status, b)
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

// failErr maps store errors to HTTP answers.
func (a *API) failErr(w http.ResponseWriter, r *http.Request, err error) {
	type mapping struct {
		target error
		status int
		code   string
	}
	for _, m := range []mapping{
		{tenant.ErrNotFound, http.StatusNotFound, "tenant_not_found"},
		{keystore.ErrNotFound, http.StatusNotFound, "key_not_found"},
		{events.ErrNotFound, http.StatusNotFound, "event_not_found"},
		{tenant.ErrExists, http.StatusConflict, "tenant_exists"},
		{tenant.ErrInvalid, http.StatusBadRequest, "invalid"},
		{tenant.ErrDeleted, http.StatusConflict, "tenant_deleted"},
		{tenant.ErrNotDeleted, http.StatusConflict, "tenant_not_deleted"},
		{tenant.ErrRestoreGone, http.StatusGone, "restore_window_passed"},
		{tenant.ErrHostTaken, http.StatusConflict, "host_taken"},
		{tenant.ErrNoSecret, http.StatusConflict, "secret_from_environment"},
		{fairplay.ErrNotConfigured, http.StatusNotFound, "fairplay_not_configured"},
		{entitlement.ErrLimit, http.StatusForbidden, "edition_limit"},
		{entitlement.ErrMalformed, http.StatusBadRequest, "license_malformed"},
		{entitlement.ErrUnknownKey, http.StatusBadRequest, "license_unknown_key"},
		{entitlement.ErrBadSignature, http.StatusBadRequest, "license_bad_signature"},
		{entitlement.ErrWrongInstall, http.StatusBadRequest, "license_wrong_instance"},
	} {
		if errors.Is(err, m.target) {
			fail(w, m.status, m.code, err.Error())
			return
		}
	}
	if a.Log != nil {
		a.Log.Error("admin request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	}
	fail(w, http.StatusInternalServerError, "internal", "something went wrong; see the server log")
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_json", err.Error())
		return false
	}
	return true
}

// ---- instance and license

func (a *API) instance(w http.ResponseWriter, r *http.Request) {
	id, err := db.InstanceID(r.Context(), a.Pool)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	n, err := a.Tenants.Count(r.Context())
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	st := a.License.State()
	reply(w, http.StatusOK, map[string]any{
		"instance_id":  id,
		"version":      a.Version,
		"multi_tenant": a.MultiTenant,
		"edition":      st.Edition,
		"license":      st,
		"tenants":      n,
	})
}

func (a *API) getLicense(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, a.License.State())
}

func (a *API) putLicense(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_body", err.Error())
		return
	}
	l, err := a.License.Verifier.Parse(raw, a.License.InstanceID)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	err = pgx.BeginFunc(r.Context(), a.Pool, func(tx pgx.Tx) error {
		if err := entitlement.Save(r.Context(), tx, raw, a.now()); err != nil {
			return err
		}
		_, err := a.Outbox.Emit(r.Context(), tx, "", events.LicenseUploaded, l.ID, map[string]any{
			"license_id": l.ID, "licensee": l.Licensee, "max_tenants": l.MaxTenants,
			"features": l.Features, "expires_at": l.ExpiresAt,
		})
		return err
	})
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	a.License.Load(raw)
	reply(w, http.StatusOK, a.License.State())
}

// ---- tenants

func (a *API) listTenants(w http.ResponseWriter, r *http.Request) {
	list, err := a.Tenants.List(r.Context(), r.URL.Query().Get("include_deleted") == "true")
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"tenants": list})
}

type createTenantReq struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Plan  string   `json:"plan"`
	Hosts []string `json:"hosts"`
}

func (a *API) createTenant(w http.ResponseWriter, r *http.Request) {
	var req createTenantReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	t, secret, err := a.Tenants.Create(ctx, tenant.CreateParams{ID: req.ID, Name: req.Name, Plan: req.Plan})
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	for _, h := range req.Hosts {
		if err := a.Tenants.AddHost(ctx, t.ID, h); err != nil {
			// The tenant exists; report the host problem and let the caller retry the host.
			a.forget(t.ID)
			a.failErr(w, r, err)
			return
		}
	}
	a.forget(t.ID)
	if t, err = a.Tenants.Get(ctx, t.ID); err != nil {
		a.failErr(w, r, err)
		return
	}
	reply(w, http.StatusCreated, map[string]any{"tenant": t, "token_secret": secret})
}

func (a *API) getTenant(w http.ResponseWriter, r *http.Request) {
	t, err := a.Tenants.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	reply(w, http.StatusOK, t)
}

func (a *API) transition(op func(*tenant.Store, contextT, string) (tenant.Tenant, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		t, err := op(a.Tenants, r.Context(), id)
		if err != nil {
			a.failErr(w, r, err)
			return
		}
		a.forget(id)
		reply(w, http.StatusOK, t)
	}
}

func (a *API) rotateSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	secret, err := a.Tenants.RotateTokenSecret(r.Context(), id)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	a.forget(id)
	reply(w, http.StatusOK, map[string]string{"token_secret": secret})
}

// ---- hosts

func (a *API) addHost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
	}
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if err := a.Tenants.AddHost(r.Context(), id, req.Host); err != nil {
		a.failErr(w, r, err)
		return
	}
	a.forget(id)
	a.getTenant(w, r)
}

func (a *API) removeHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.Tenants.RemoveHost(r.Context(), id, r.PathValue("host")); err != nil {
		a.failErr(w, r, err)
		return
	}
	a.forget(id)
	a.getTenant(w, r)
}

// ---- policies

func (a *API) listPolicies(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.Tenants.Get(r.Context(), id); err != nil {
		a.failErr(w, r, err)
		return
	}
	stored, err := a.Tenants.Policies(r.Context(), id)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	type entry struct {
		policy.Policy
		Source string `json:"source"` // "api" or "config"
	}
	out := []entry{}
	for _, p := range stored {
		out = append(out, entry{p, "api"})
	}
	if id == tenant.DefaultID {
		for name, p := range a.FilePolicies {
			if _, ok := stored[name]; !ok {
				out = append(out, entry{p, "config"})
			}
		}
	}
	sortBy(out, func(e entry) string { return e.Name })
	reply(w, http.StatusOK, map[string]any{"policies": out})
}

func (a *API) putPolicy(w http.ResponseWriter, r *http.Request) {
	var p policy.Policy
	if !decode(w, r, &p) {
		return
	}
	name := r.PathValue("name")
	if p.Name == "" {
		p.Name = name
	}
	if p.Name != name {
		fail(w, http.StatusBadRequest, "invalid", "policy name in the body does not match the URL")
		return
	}
	id := r.PathValue("id")
	if err := a.Tenants.PutPolicy(r.Context(), id, p); err != nil {
		a.failErr(w, r, err)
		return
	}
	a.forget(id)
	reply(w, http.StatusOK, p)
}

func (a *API) deletePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.Tenants.DeletePolicy(r.Context(), id, r.PathValue("name")); err != nil {
		a.failErr(w, r, err)
		return
	}
	a.forget(id)
	w.WriteHeader(http.StatusNoContent)
}

// ---- keys (metadata only: key material never leaves through the API)

type keyView struct {
	KID              string    `json:"kid"`
	Title            string    `json:"title"`
	Track            string    `json:"track"`
	Policy           string    `json:"policy"`
	RequiresHardware bool      `json:"requires_hardware"`
	CreatedAt        time.Time `json:"created_at"`
}

func view(ck keystore.ContentKey) keyView {
	return keyView{ck.KID.String(), ck.Title, ck.Track, ck.Policy, ck.RequiresHardware, ck.CreatedAt}
}

func (a *API) keyStore(w http.ResponseWriter, r *http.Request) (*tenant.KeyStore, bool) {
	ks, err := a.Tenants.Keys(r.Context(), r.PathValue("id"))
	if err != nil {
		a.failErr(w, r, err)
		return nil, false
	}
	return ks, true
}

func (a *API) listKeys(w http.ResponseWriter, r *http.Request) {
	ks, ok := a.keyStore(w, r)
	if !ok {
		return
	}
	list, err := ks.List()
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	title := r.URL.Query().Get("title")
	out := []keyView{}
	for _, ck := range list {
		if title == "" || ck.Title == title {
			out = append(out, view(ck))
		}
	}
	reply(w, http.StatusOK, map[string]any{"keys": out})
}

func (a *API) createKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title            string `json:"title"`
		Track            string `json:"track"`
		Policy           string `json:"policy"`
		RequiresHardware bool   `json:"requires_hardware"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Track == "" {
		req.Track = "all"
	}
	id := r.PathValue("id")
	pols, err := a.Tenants.Policies(r.Context(), id)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	_, inFile := a.FilePolicies[req.Policy]
	if _, ok := pols[req.Policy]; !ok && !(id == tenant.DefaultID && inFile) {
		fail(w, http.StatusBadRequest, "unknown_policy", "tenant "+id+" has no policy named "+strconv.Quote(req.Policy))
		return
	}
	ks, ok := a.keyStore(w, r)
	if !ok {
		return
	}
	ck, err := ks.Generate(req.Title, req.Track, req.Policy, req.RequiresHardware)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	reply(w, http.StatusCreated, view(ck))
}

// ---- usage and events

func dateRange(r *http.Request, now time.Time) (time.Time, time.Time, error) {
	parse := func(name string, def time.Time) (time.Time, error) {
		v := r.URL.Query().Get(name)
		if v == "" {
			return def, nil
		}
		return time.Parse(time.DateOnly, v)
	}
	to, err := parse("to", now)
	if err != nil {
		return to, to, err
	}
	from, err := parse("from", to.AddDate(0, 0, -29))
	return from, to, err
}

func (a *API) usage(w http.ResponseWriter, r *http.Request, tenantID string) {
	from, to, err := dateRange(r, a.now())
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_date", "from and to are YYYY-MM-DD")
		return
	}
	days, err := usage.Days(r.Context(), a.Pool, tenantID, from, to)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if days == nil {
		days = []usage.Day{}
	}
	reply(w, http.StatusOK, map[string]any{"from": from.Format(time.DateOnly), "to": to.Format(time.DateOnly), "days": days})
}

func (a *API) tenantUsage(w http.ResponseWriter, r *http.Request) {
	a.usage(w, r, r.PathValue("id"))
}

func (a *API) allUsage(w http.ResponseWriter, r *http.Request) {
	a.usage(w, r, r.URL.Query().Get("tenant"))
}

// listEvents is the polling feed: GET /admin/v1/events?after=<seq>&limit=<n>
// returns events with seq > after, oldest first, and next_after to resume.
func (a *API) listEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	list, err := events.List(r.Context(), a.Pool, q.Get("tenant"), after, limit)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	next := after
	if len(list) > 0 {
		next = list[len(list)-1].ID
	}
	if list == nil {
		list = []events.Event{}
	}
	reply(w, http.StatusOK, map[string]any{"events": list, "next_after": next})
}
