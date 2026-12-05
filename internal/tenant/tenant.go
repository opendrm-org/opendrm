// Package tenant stores tenants (operators) in Postgres.
//
// Each tenant has its own data key: 32 random bytes, wrapped by the
// deployment's master key with "tenant:<id>" as associated data. The tenant's
// content keys and playback-token secret are wrapped with that data key, so
// purging a tenant (which deletes its data key) makes every leftover copy of
// its keys, in backups included, unreadable.
package tenant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/policy"
)

// DefaultID is the tenant a Community deployment serves.
const DefaultID = "default"

// RestoreWindow is how long a deleted tenant can be restored before it is purged.
const RestoreWindow = 7 * 24 * time.Hour

// Status of a tenant.
type Status string

const (
	Active    Status = "active"
	Suspended Status = "suspended"
	Deleted   Status = "deleted"
)

// Tenant is one operator served by this deployment.
type Tenant struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Plan        string     `json:"plan,omitempty"`
	Status      Status     `json:"status"`
	Hosts       []string   `json:"hosts"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	SuspendedAt *time.Time `json:"suspended_at,omitempty"`
	DeletedAt   *time.Time `json:"deleted_at,omitempty"`
	// PurgeAfter is when a deleted tenant is destroyed for good.
	PurgeAfter *time.Time `json:"purge_after,omitempty"`
}

// Errors.
var (
	ErrNotFound    = errors.New("tenant not found")
	ErrExists      = errors.New("a tenant with this id already exists")
	ErrInvalid     = errors.New("invalid tenant")
	ErrDeleted     = errors.New("tenant is deleted")
	ErrNotDeleted  = errors.New("tenant is not deleted")
	ErrRestoreGone = errors.New("the restore window has passed")
	ErrHostTaken   = errors.New("host is already used by a tenant")
	ErrNoSecret    = errors.New("this tenant reads its token secret from the environment")
)

// Limiter decides whether another tenant may be created (the edition check).
type Limiter interface {
	CanCreateTenant(existing int) error
}

// Store reads and writes tenants.
type Store struct {
	Pool   *pgxpool.Pool
	Master keystore.MasterKey
	Outbox *events.Outbox
	// Limits is consulted on Create. Nil allows any number.
	Limits Limiter
	Now    func() time.Time
}

var idPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)

// ValidID reports whether id can name a tenant.
func ValidID(id string) bool { return idPattern.MatchString(id) }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// CreateParams describes a new tenant.
type CreateParams struct {
	ID   string
	Name string
	Plan string
	// EnvSecret makes the tenant read its token secret from the environment
	// instead of generating one. Used for the default tenant.
	EnvSecret bool
}

// Create adds a tenant. For tenants with a generated token secret, the secret
// is returned once; afterwards it can only be rotated, not read.
func (s *Store) Create(ctx context.Context, p CreateParams) (Tenant, string, error) {
	p.Name = strings.TrimSpace(p.Name)
	if !ValidID(p.ID) {
		return Tenant{}, "", fmt.Errorf("%w: id %q must be 1-40 lowercase letters, digits or dashes, not starting or ending with a dash", ErrInvalid, p.ID)
	}
	if p.Name == "" || len(p.Name) > 200 {
		return Tenant{}, "", fmt.Errorf("%w: name must be 1-200 characters", ErrInvalid)
	}

	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return Tenant{}, "", err
	}
	wrapped, err := s.Master.Wrap(dataKey, tenantAAD(p.ID))
	if err != nil {
		return Tenant{}, "", err
	}
	var secret string
	var wrappedSecret []byte
	if !p.EnvSecret {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return Tenant{}, "", err
		}
		secret = hex.EncodeToString(raw)
		dk, err := keystore.NewLocalMasterKey(dataKey)
		if err != nil {
			return Tenant{}, "", err
		}
		if wrappedSecret, err = dk.Wrap([]byte(secret), secretAAD); err != nil {
			return Tenant{}, "", err
		}
	}

	var t Tenant
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		// Serialise creations so the edition limit cannot be raced.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", createLock); err != nil {
			return err
		}
		var existing int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM tenants WHERE status <> 'deleted'").Scan(&existing); err != nil {
			return err
		}
		if s.Limits != nil {
			if err := s.Limits.CanCreateTenant(existing); err != nil {
				return err
			}
		}
		now := s.now()
		_, err := tx.Exec(ctx,
			`INSERT INTO tenants (id, name, plan, wrapped_key, master_key_id, wrapped_token_secret, created_at, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`,
			p.ID, p.Name, p.Plan, wrapped, s.Master.ID(), wrappedSecret, now)
		if isUniqueViolation(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		t = Tenant{ID: p.ID, Name: p.Name, Plan: p.Plan, Status: Active, Hosts: []string{}, CreatedAt: now, UpdatedAt: now}
		_, err = s.Outbox.Emit(ctx, tx, p.ID, events.TenantCreated, p.ID, map[string]any{"id": p.ID, "name": p.Name, "plan": p.Plan})
		return err
	})
	if err != nil {
		return Tenant{}, "", err
	}
	return t, secret, nil
}

// createLock is the advisory lock key serialising tenant creation ("odtc").
const createLock = 0x6f647463

func tenantAAD(id string) []byte { return []byte("tenant:" + id) }

var secretAAD = []byte("token-secret")

// Count returns how many tenants are not deleted.
func (s *Store) Count(ctx context.Context) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM tenants WHERE status <> 'deleted'").Scan(&n)
	return n, err
}

const tenantCols = `id, name, plan, status, created_at, updated_at, suspended_at, deleted_at,
	coalesce((SELECT array_agg(host ORDER BY host) FROM tenant_hosts h WHERE h.tenant_id = tenants.id), '{}')`

func scanTenant(row pgx.Row) (Tenant, error) {
	var t Tenant
	var status string
	err := row.Scan(&t.ID, &t.Name, &t.Plan, &status, &t.CreatedAt, &t.UpdatedAt, &t.SuspendedAt, &t.DeletedAt, &t.Hosts)
	t.Status = Status(status)
	if t.DeletedAt != nil {
		purge := t.DeletedAt.Add(RestoreWindow)
		t.PurgeAfter = &purge
	}
	return t, err
}

// Get loads a tenant, deleted ones included.
func (s *Store) Get(ctx context.Context, id string) (Tenant, error) {
	t, err := scanTenant(s.Pool.QueryRow(ctx, "SELECT "+tenantCols+" FROM tenants WHERE id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

// List returns tenants ordered by id.
func (s *Store) List(ctx context.Context, includeDeleted bool) ([]Tenant, error) {
	rows, err := s.Pool.Query(ctx, "SELECT "+tenantCols+" FROM tenants WHERE $1 OR status <> 'deleted' ORDER BY id", includeDeleted)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Tenant, error) { return scanTenant(r) })
}

// Suspend stops a tenant's license requests. Keys and settings stay.
func (s *Store) Suspend(ctx context.Context, id string) (Tenant, error) {
	return s.transition(ctx, id, events.TenantSuspended, func(t Tenant) (string, error) {
		switch t.Status {
		case Deleted:
			return "", ErrDeleted
		case Suspended:
			return "", nil
		}
		return `UPDATE tenants SET status = 'suspended', suspended_at = $2, updated_at = $2 WHERE id = $1`, nil
	})
}

// Resume undoes Suspend.
func (s *Store) Resume(ctx context.Context, id string) (Tenant, error) {
	return s.transition(ctx, id, events.TenantResumed, func(t Tenant) (string, error) {
		switch t.Status {
		case Deleted:
			return "", ErrDeleted
		case Active:
			return "", nil
		}
		return `UPDATE tenants SET status = 'active', suspended_at = NULL, updated_at = $2 WHERE id = $1`, nil
	})
}

// Delete stops the tenant at once and schedules it for purging after
// RestoreWindow. Until then Restore brings it back unchanged.
func (s *Store) Delete(ctx context.Context, id string) (Tenant, error) {
	return s.transition(ctx, id, events.TenantDeleted, func(t Tenant) (string, error) {
		if t.Status == Deleted {
			return "", nil
		}
		return `UPDATE tenants SET status = 'deleted', deleted_at = $2, updated_at = $2 WHERE id = $1`, nil
	})
}

// Restore brings a deleted tenant back as active, within RestoreWindow.
func (s *Store) Restore(ctx context.Context, id string) (Tenant, error) {
	return s.transition(ctx, id, events.TenantRestored, func(t Tenant) (string, error) {
		if t.Status != Deleted {
			return "", ErrNotDeleted
		}
		if s.now().After(t.DeletedAt.Add(RestoreWindow)) {
			return "", ErrRestoreGone
		}
		return `UPDATE tenants SET status = 'active', deleted_at = NULL, suspended_at = NULL, updated_at = $2 WHERE id = $1`, nil
	})
}

// transition locks the tenant row, asks decide for the UPDATE to run ("" means
// nothing to do), runs it and emits typ.
func (s *Store) transition(ctx context.Context, id, typ string, decide func(Tenant) (string, error)) (Tenant, error) {
	var out Tenant
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		t, err := scanTenant(tx.QueryRow(ctx, "SELECT "+tenantCols+" FROM tenants WHERE id = $1 FOR UPDATE", id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		sql, err := decide(t)
		if err != nil {
			return err
		}
		if sql == "" {
			out = t
			return nil
		}
		if _, err := tx.Exec(ctx, sql, id, s.now()); err != nil {
			return err
		}
		if _, err := s.Outbox.Emit(ctx, tx, id, typ, id, map[string]any{"id": id}); err != nil {
			return err
		}
		out, err = scanTenant(tx.QueryRow(ctx, "SELECT "+tenantCols+" FROM tenants WHERE id = $1", id))
		return err
	})
	return out, err
}

// Purge destroys tenants deleted more than RestoreWindow ago: their keys,
// policies, hosts and data key. Events and usage rows are kept. It returns
// the purged ids.
func (s *Store) Purge(ctx context.Context) ([]string, error) {
	var ids []string
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`DELETE FROM tenants WHERE status = 'deleted' AND deleted_at < $1 RETURNING id`,
			s.now().Add(-RestoreWindow))
		if err != nil {
			return err
		}
		if ids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		sort.Strings(ids)
		for _, id := range ids {
			if _, err := s.Outbox.Emit(ctx, tx, id, events.TenantPurged, id, map[string]any{"id": id}); err != nil {
				return err
			}
		}
		return nil
	})
	return ids, err
}

// NormalizeHost lowercases host and strips a port.
func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, ok := strings.Cut(host, ":"); ok && !strings.Contains(host, "]") {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// AddHost routes license requests for host to the tenant.
func (s *Store) AddHost(ctx context.Context, id, host string) error {
	host = NormalizeHost(host)
	if len(host) > 253 || !hostPattern.MatchString(host) {
		return fmt.Errorf("%w: %q is not a hostname", ErrInvalid, host)
	}
	return s.inTenant(ctx, id, func(tx pgx.Tx) error {
		var owner string
		err := tx.QueryRow(ctx, "SELECT tenant_id FROM tenant_hosts WHERE host = $1", host).Scan(&owner)
		if err == nil {
			if owner == id {
				return nil
			}
			return ErrHostTaken
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO tenant_hosts (host, tenant_id) VALUES ($1, $2)", host, id)
		if isUniqueViolation(err) {
			return ErrHostTaken
		}
		if err != nil {
			return err
		}
		_, err = s.Outbox.Emit(ctx, tx, id, events.HostAdded, host, map[string]any{"host": host})
		return err
	})
}

// RemoveHost stops routing host to the tenant.
func (s *Store) RemoveHost(ctx context.Context, id, host string) error {
	host = NormalizeHost(host)
	return s.inTenant(ctx, id, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM tenant_hosts WHERE host = $1 AND tenant_id = $2", host, id)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = s.Outbox.Emit(ctx, tx, id, events.HostRemoved, host, map[string]any{"host": host})
		return err
	})
}

// PutPolicy creates or replaces a policy.
func (s *Store) PutPolicy(ctx context.Context, id string, p policy.Policy) error {
	if err := p.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	spec, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.inTenant(ctx, id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO policies (tenant_id, name, spec, updated_at) VALUES ($1, $2, $3, now())
			 ON CONFLICT (tenant_id, name) DO UPDATE SET spec = excluded.spec, updated_at = now()`,
			id, p.Name, spec)
		if err != nil {
			return err
		}
		_, err = s.Outbox.Emit(ctx, tx, id, events.PolicyUpdated, p.Name, p)
		return err
	})
}

// DeletePolicy removes a policy. Keys still naming it are refused until it
// is recreated.
func (s *Store) DeletePolicy(ctx context.Context, id, name string) error {
	return s.inTenant(ctx, id, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM policies WHERE tenant_id = $1 AND name = $2", id, name)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = s.Outbox.Emit(ctx, tx, id, events.PolicyDeleted, name, map[string]any{"name": name})
		return err
	})
}

// Policies returns a tenant's stored policies by name.
func (s *Store) Policies(ctx context.Context, id string) (map[string]policy.Policy, error) {
	rows, err := s.Pool.Query(ctx, "SELECT spec FROM policies WHERE tenant_id = $1", id)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (policy.Policy, error) {
		var p policy.Policy
		var raw []byte
		if err := r.Scan(&raw); err != nil {
			return p, err
		}
		return p, json.Unmarshal(raw, &p)
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]policy.Policy, len(list))
	for _, p := range list {
		out[p.Name] = p
	}
	return out, nil
}

// RotateTokenSecret replaces the tenant's playback-token secret and returns
// the new one. Tokens signed with the old secret stop working at once.
func (s *Store) RotateTokenSecret(ctx context.Context, id string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(raw)
	err := s.inTenant(ctx, id, func(tx pgx.Tx) error {
		var wrappedKey, wrappedSecret []byte
		var mkID string
		if err := tx.QueryRow(ctx, "SELECT wrapped_key, master_key_id, wrapped_token_secret FROM tenants WHERE id = $1", id).
			Scan(&wrappedKey, &mkID, &wrappedSecret); err != nil {
			return err
		}
		if wrappedSecret == nil {
			return ErrNoSecret
		}
		dk, err := s.unwrapDataKey(id, wrappedKey, mkID)
		if err != nil {
			return err
		}
		ws, err := dk.Wrap([]byte(secret), secretAAD)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE tenants SET wrapped_token_secret = $2, updated_at = now() WHERE id = $1", id, ws); err != nil {
			return err
		}
		_, err = s.Outbox.Emit(ctx, tx, id, events.TokenRotated, id, map[string]any{"id": id})
		return err
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

// inTenant runs fn in a transaction after locking a tenant that is not deleted.
func (s *Store) inTenant(ctx context.Context, id string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, "SELECT status FROM tenants WHERE id = $1 FOR UPDATE", id).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if Status(status) == Deleted {
			return ErrDeleted
		}
		return fn(tx)
	})
}

// Secrets is a tenant's unwrapped key material.
type Secrets struct {
	DataKey *keystore.LocalMasterKey
	// TokenSecret is nil for tenants that read it from the environment.
	TokenSecret []byte
	Status      Status
}

// Secrets unwraps a tenant's data key and token secret.
func (s *Store) Secrets(ctx context.Context, id string) (Secrets, error) {
	var wrappedKey, wrappedSecret []byte
	var mkID, status string
	err := s.Pool.QueryRow(ctx, "SELECT wrapped_key, master_key_id, wrapped_token_secret, status FROM tenants WHERE id = $1", id).
		Scan(&wrappedKey, &mkID, &wrappedSecret, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Secrets{}, ErrNotFound
	}
	if err != nil {
		return Secrets{}, err
	}
	dk, err := s.unwrapDataKey(id, wrappedKey, mkID)
	if err != nil {
		return Secrets{}, err
	}
	out := Secrets{DataKey: dk, Status: Status(status)}
	if wrappedSecret != nil {
		if out.TokenSecret, err = dk.Unwrap(wrappedSecret, secretAAD); err != nil {
			return Secrets{}, fmt.Errorf("tenant %s: unwrap token secret: %w", id, err)
		}
	}
	return out, nil
}

func (s *Store) unwrapDataKey(id string, wrapped []byte, mkID string) (*keystore.LocalMasterKey, error) {
	if mkID != s.Master.ID() {
		return nil, fmt.Errorf("tenant %s: data key was wrapped by master key %s, loaded %s", id, mkID, s.Master.ID())
	}
	raw, err := s.Master.Unwrap(wrapped, tenantAAD(id))
	if err != nil {
		return nil, fmt.Errorf("tenant %s: unwrap data key: %w", id, err)
	}
	return keystore.NewLocalMasterKey(raw)
}

// Keys returns the tenant's content key store, bound to ctx.
func (s *Store) Keys(ctx context.Context, id string) (*KeyStore, error) {
	sec, err := s.Secrets(ctx, id)
	if err != nil {
		return nil, err
	}
	if sec.Status == Deleted {
		return nil, ErrDeleted
	}
	return &KeyStore{ctx: ctx, pool: s.Pool, tenantID: id, dk: sec.DataKey, outbox: s.Outbox}, nil
}

func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func isNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
