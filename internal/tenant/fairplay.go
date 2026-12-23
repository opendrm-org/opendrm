package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/keystore"
)

func fairPlayAAD(id string) []byte { return []byte("fairplay:" + id) }

// fairPlaySecrets is the wrapped part of a tenant's FairPlay credentials.
type fairPlaySecrets struct {
	PrivateKey1024   []byte `json:"k1024"`
	PrivateKey2048   []byte `json:"k2048,omitempty"`
	ProvisioningData []byte `json:"prov,omitempty"`
	ASK              []byte `json:"ask,omitempty"`
}

// PutFairPlay validates and stores a tenant's FairPlay credentials,
// replacing any it had.
func (s *Store) PutFairPlay(ctx context.Context, id string, c fairplay.Credentials) (fairplay.Info, error) {
	info, err := c.Validate()
	if err != nil {
		return fairplay.Info{}, fmt.Errorf("%w: %s", ErrInvalid, errors.Unwrap(err))
	}
	secret, err := json.Marshal(fairPlaySecrets{PrivateKey1024: c.PrivateKey1024, PrivateKey2048: c.PrivateKey2048,
		ProvisioningData: c.ProvisioningData, ASK: c.ASK})
	if err != nil {
		return fairplay.Info{}, err
	}
	err = s.inTenant(ctx, id, func(tx pgx.Tx) error {
		dk, err := s.txDataKey(ctx, tx, id)
		if err != nil {
			return err
		}
		wrapped, err := dk.Wrap(secret, fairPlayAAD(id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO fairplay_credentials (tenant_id, certificate, wrapped_secrets, encryption_scheme, subject, not_after, uploaded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id) DO UPDATE SET certificate = $2, wrapped_secrets = $3, encryption_scheme = $4,
				subject = $5, not_after = $6, uploaded_at = $7`,
			id, c.Certificate, wrapped, c.EncryptionScheme, info.Subject, info.NotAfter, s.now()); err != nil {
			return err
		}
		_, err = s.Outbox.Emit(ctx, tx, id, events.FairPlaySet, id, map[string]any{
			"subject": info.Subject, "not_after": info.NotAfter, "certificate_sha1": info.CertificateSHA1})
		return err
	})
	return info, err
}

// DeleteFairPlay removes a tenant's FairPlay credentials.
func (s *Store) DeleteFairPlay(ctx context.Context, id string) error {
	return s.inTenant(ctx, id, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM fairplay_credentials WHERE tenant_id = $1", id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fairplay.ErrNotConfigured
		}
		_, err = s.Outbox.Emit(ctx, tx, id, events.FairPlayRemoved, id, map[string]any{"id": id})
		return err
	})
}

// FairPlayInfo describes a tenant's FairPlay credentials without secrets.
func (s *Store) FairPlayInfo(ctx context.Context, id string) (fairplay.Info, error) {
	sec, err := s.Secrets(ctx, id)
	if err != nil {
		return fairplay.Info{}, err
	}
	c, err := s.loadFairPlay(ctx, id, sec.DataKey)
	if err != nil {
		return fairplay.Info{}, err
	}
	return c.Validate()
}

// loadFairPlay reads and unwraps a tenant's credentials.
func (s *Store) loadFairPlay(ctx context.Context, id string, dk *keystore.LocalMasterKey) (*fairplay.Credentials, error) {
	var cert, wrapped []byte
	var scheme string
	err := s.Pool.QueryRow(ctx,
		"SELECT certificate, wrapped_secrets, encryption_scheme FROM fairplay_credentials WHERE tenant_id = $1", id).
		Scan(&cert, &wrapped, &scheme)
	if isNoRows(err) {
		return nil, fairplay.ErrNotConfigured
	}
	if err != nil {
		return nil, err
	}
	raw, err := dk.Unwrap(wrapped, fairPlayAAD(id))
	if err != nil {
		return nil, fmt.Errorf("tenant %s: unwrap FairPlay credentials: %w", id, err)
	}
	var sec fairPlaySecrets
	if err := json.Unmarshal(raw, &sec); err != nil {
		return nil, err
	}
	return &fairplay.Credentials{Certificate: cert, PrivateKey1024: sec.PrivateKey1024, PrivateKey2048: sec.PrivateKey2048,
		ProvisioningData: sec.ProvisioningData, ASK: sec.ASK, EncryptionScheme: scheme}, nil
}

func (s *Store) txDataKey(ctx context.Context, tx pgx.Tx, id string) (*keystore.LocalMasterKey, error) {
	var wrappedKey []byte
	var mkID string
	if err := tx.QueryRow(ctx, "SELECT wrapped_key, master_key_id FROM tenants WHERE id = $1", id).Scan(&wrappedKey, &mkID); err != nil {
		return nil, err
	}
	return s.unwrapDataKey(id, wrappedKey, mkID)
}
