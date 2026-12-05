package tenant

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/keystore"
)

// KeyStore holds one tenant's content keys in Postgres, wrapped with the
// tenant's data key. It implements keystore.Store for the context it was
// created with (normally one request).
type KeyStore struct {
	ctx      context.Context
	pool     *pgxpool.Pool
	tenantID string
	dk       *keystore.LocalMasterKey
	outbox   *events.Outbox
}

var _ keystore.Store = (*KeyStore)(nil)

// TenantID is the tenant whose keys these are.
func (ks *KeyStore) TenantID() string { return ks.tenantID }

// Generate creates a random content key, stores it and returns it.
func (ks *KeyStore) Generate(title, track, policyName string, requiresHardware bool) (keystore.ContentKey, error) {
	ck := keystore.ContentKey{
		Title:            title,
		Track:            track,
		Policy:           policyName,
		RequiresHardware: requiresHardware,
		CreatedAt:        time.Now().UTC().Truncate(time.Microsecond),
	}
	if title == "" || track == "" || policyName == "" {
		return ck, fmt.Errorf("%w: a content key needs a title, a track and a policy", ErrInvalid)
	}
	if _, err := rand.Read(ck.KID[:]); err != nil {
		return ck, err
	}
	if _, err := rand.Read(ck.Key[:]); err != nil {
		return ck, err
	}
	return ck, ks.Put(ck)
}

// Put stores ck. A KID that already exists for the tenant is refused, so a
// key can never be silently replaced.
func (ks *KeyStore) Put(ck keystore.ContentKey) error {
	wrapped, err := ks.dk.Wrap(ck.Key[:], ck.KID[:])
	if err != nil {
		return err
	}
	if ck.CreatedAt.IsZero() {
		ck.CreatedAt = time.Now().UTC()
	}
	return pgx.BeginFunc(ks.ctx, ks.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ks.ctx,
			`INSERT INTO content_keys (tenant_id, kid, wrapped_key, title, track, policy, requires_hardware, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			ks.tenantID, pgtype.UUID{Bytes: ck.KID, Valid: true}, wrapped, ck.Title, ck.Track, ck.Policy, ck.RequiresHardware, ck.CreatedAt)
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: key %s already exists", ErrInvalid, ck.KID)
		}
		if err != nil {
			return err
		}
		_, err = ks.outbox.Emit(ks.ctx, tx, ks.tenantID, events.KeyCreated, ck.KID.String(), map[string]any{
			"kid": ck.KID.String(), "title": ck.Title, "track": ck.Track, "policy": ck.Policy,
			"requires_hardware": ck.RequiresHardware,
		})
		return err
	})
}

const keyCols = "kid, wrapped_key, title, track, policy, requires_hardware, created_at"

func (ks *KeyStore) scan(row pgx.Row) (keystore.ContentKey, error) {
	var ck keystore.ContentKey
	var kid pgtype.UUID
	var wrapped []byte
	if err := row.Scan(&kid, &wrapped, &ck.Title, &ck.Track, &ck.Policy, &ck.RequiresHardware, &ck.CreatedAt); err != nil {
		return ck, err
	}
	ck.KID = kid.Bytes
	plain, err := ks.dk.Unwrap(wrapped, ck.KID[:])
	if err != nil {
		return ck, fmt.Errorf("unwrap key %s: %w", ck.KID, err)
	}
	copy(ck.Key[:], plain)
	return ck, nil
}

// Get returns the key with this KID, or keystore.ErrNotFound.
func (ks *KeyStore) Get(kid keystore.KeyID) (keystore.ContentKey, error) {
	ck, err := ks.scan(ks.pool.QueryRow(ks.ctx,
		"SELECT "+keyCols+" FROM content_keys WHERE tenant_id = $1 AND kid = $2",
		ks.tenantID, pgtype.UUID{Bytes: kid, Valid: true}))
	if errors.Is(err, pgx.ErrNoRows) {
		return ck, keystore.ErrNotFound
	}
	return ck, err
}

// List returns every key, oldest first.
func (ks *KeyStore) List() ([]keystore.ContentKey, error) {
	rows, err := ks.pool.Query(ks.ctx,
		"SELECT "+keyCols+" FROM content_keys WHERE tenant_id = $1 ORDER BY created_at, kid", ks.tenantID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (keystore.ContentKey, error) { return ks.scan(r) })
}
