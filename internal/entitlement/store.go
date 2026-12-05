package entitlement

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
)

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Stored returns the license file uploaded through the admin API, if any.
func Stored(ctx context.Context, q queryRower) ([]byte, error) {
	var raw string
	err := q.QueryRow(ctx, "SELECT raw FROM license_file").Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return []byte(raw), err
}

// Save stores raw as the uploaded license file, replacing any earlier one.
func Save(ctx context.Context, tx pgx.Tx, raw []byte, now time.Time) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO license_file (raw, uploaded_at) VALUES ($1, $2)
		 ON CONFLICT (singleton) DO UPDATE SET raw = excluded.raw, uploaded_at = excluded.uploaded_at`,
		string(raw), now)
	return err
}

// LoadBest loads whichever of the candidate files is valid and expires
// last: a renewal wins whether it was uploaded or put on disk. Invalid
// candidates are reported in errs but do not stop the others.
func (m *Manager) LoadBest(candidates ...[]byte) (loaded bool, errs []error) {
	var best *License
	var bestRaw []byte
	for _, raw := range candidates {
		if len(raw) == 0 {
			continue
		}
		l, err := m.Verifier.Parse(raw, m.InstanceID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if best == nil || l.ExpiresAt.After(best.ExpiresAt) {
			best, bestRaw = &l, raw
		}
	}
	if best == nil {
		return false, errs
	}
	_, err := m.Load(bestRaw)
	return err == nil, errs
}

// ReadFile reads a license file from disk; a missing path yields nil.
func ReadFile(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}
