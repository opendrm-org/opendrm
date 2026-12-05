// Package usage counts licenses per tenant per day and records the peak
// number of streams, for the console and for openDRM Cloud's usage page.
// Counts are kept in memory and flushed to usage_daily every minute, so a
// license request never waits on a usage write.
package usage

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Recorder implements license.Usage.
type Recorder struct {
	Pool *pgxpool.Pool
	// Streams samples live streams per tenant (tenant.Resolver.StreamCounts).
	Streams func() map[string]int
	Now     func() time.Time
	Log     *slog.Logger

	mu     sync.Mutex
	counts map[key]*counter
}

type key struct {
	tenant string
	day    time.Time
}

type counter struct{ granted, denied, peak int64 }

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func day(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func (r *Recorder) bucket(tenantID string, now time.Time) *counter {
	if r.counts == nil {
		r.counts = map[key]*counter{}
	}
	k := key{tenantID, day(now)}
	c := r.counts[k]
	if c == nil {
		c = &counter{}
		r.counts[k] = c
	}
	return c
}

// Licensed records one license decision.
func (r *Recorder) Licensed(tenantID string, granted bool) {
	now := r.now()
	r.mu.Lock()
	c := r.bucket(tenantID, now)
	if granted {
		c.granted++
	} else {
		c.denied++
	}
	r.mu.Unlock()
}

// Sample records the current stream counts as candidates for today's peak.
func (r *Recorder) Sample() {
	if r.Streams == nil {
		return
	}
	now := r.now()
	counts := r.Streams()
	r.mu.Lock()
	for id, n := range counts {
		if n == 0 {
			continue
		}
		c := r.bucket(id, now)
		if int64(n) > c.peak {
			c.peak = int64(n)
		}
	}
	r.mu.Unlock()
}

// Flush writes pending counts. On failure they are kept for the next try.
// The peak is the highest seen by any one replica.
func (r *Recorder) Flush(ctx context.Context) error {
	r.mu.Lock()
	pending := r.counts
	r.counts = nil
	r.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for k, c := range pending {
		batch.Queue(`INSERT INTO usage_daily (tenant_id, day, licenses_granted, licenses_denied, peak_streams)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, day) DO UPDATE SET
			  licenses_granted = usage_daily.licenses_granted + EXCLUDED.licenses_granted,
			  licenses_denied  = usage_daily.licenses_denied + EXCLUDED.licenses_denied,
			  peak_streams     = GREATEST(usage_daily.peak_streams, EXCLUDED.peak_streams)`,
			k.tenant, k.day, c.granted, c.denied, c.peak)
	}
	err := r.Pool.SendBatch(ctx, batch).Close()
	if err != nil {
		r.mu.Lock()
		for k, c := range pending {
			cur := r.bucket(k.tenant, k.day)
			cur.granted += c.granted
			cur.denied += c.denied
			cur.peak = max(cur.peak, c.peak)
		}
		r.mu.Unlock()
	}
	return err
}

// Run samples streams every 10 seconds and flushes every interval until ctx
// ends, then flushes once more.
func (r *Recorder) Run(ctx context.Context, interval time.Duration) {
	sample := time.NewTicker(10 * time.Second)
	flush := time.NewTicker(interval)
	defer sample.Stop()
	defer flush.Stop()
	for {
		select {
		case <-sample.C:
			r.Sample()
		case <-flush.C:
			r.Sample()
			if err := r.Flush(ctx); err != nil && r.Log != nil {
				r.Log.Warn("usage flush failed; will retry", "err", err)
			}
		case <-ctx.Done():
			r.Sample()
			final, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			r.Flush(final)
			cancel()
			return
		}
	}
}

// Day is one row of usage.
type Day struct {
	TenantID        string    `json:"tenant_id"`
	Day             time.Time `json:"day"`
	LicensesGranted int64     `json:"licenses_granted"`
	LicensesDenied  int64     `json:"licenses_denied"`
	PeakStreams     int64     `json:"peak_streams"`
}

// Querier is the part of pgx used to read usage.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Days returns usage between from and to (inclusive days), oldest first.
// An empty tenantID returns every tenant.
func Days(ctx context.Context, q Querier, tenantID string, from, to time.Time) ([]Day, error) {
	rows, err := q.Query(ctx,
		`SELECT tenant_id, day, licenses_granted, licenses_denied, peak_streams FROM usage_daily
		 WHERE ($1 = '' OR tenant_id = $1) AND day BETWEEN $2 AND $3 ORDER BY day, tenant_id`,
		tenantID, day(from), day(to))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Day, error) {
		var d Day
		err := row.Scan(&d.TenantID, &d.Day, &d.LicensesGranted, &d.LicensesDenied, &d.PeakStreams)
		return d, err
	})
}
