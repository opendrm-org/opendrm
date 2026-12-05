// Package jobs runs openDRM's background work on River, inside the same
// Postgres as everything else: webhook deliveries from the outbox and the
// hourly purge of tenants past their restore window.
package jobs

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/tenant"
)

// PurgeArgs is the periodic job that hard-deletes tenants deleted more than
// tenant.RestoreWindow ago.
type PurgeArgs struct{}

func (PurgeArgs) Kind() string { return "opendrm_purge_tenants" }

// PurgeWorker calls Store.Purge and tells Forget about each purged tenant.
type PurgeWorker struct {
	river.WorkerDefaults[PurgeArgs]
	Store  *tenant.Store
	Forget func(id string)
	Log    *slog.Logger
}

func (w *PurgeWorker) Work(ctx context.Context, _ *river.Job[PurgeArgs]) error {
	ids, err := w.Store.Purge(ctx)
	for _, id := range ids {
		if w.Forget != nil {
			w.Forget(id)
		}
		if w.Log != nil {
			w.Log.Info("tenant purged", "tenant", id)
		}
	}
	return err
}

// Config wires the workers.
type Config struct {
	Pool    *pgxpool.Pool
	Store   *tenant.Store
	Deliver *events.DeliverWorker
	Forget  func(id string)
	Log     *slog.Logger
	// Workers is how many jobs run at once. Default 10.
	Workers int
}

// New builds a River client. Call Start to work jobs; a client that is never
// started can still insert them (the CLI does that).
func New(c Config) (*river.Client[pgx.Tx], error) {
	workers := river.NewWorkers()
	if c.Deliver != nil {
		river.AddWorker(workers, c.Deliver)
	}
	river.AddWorker(workers, &PurgeWorker{Store: c.Store, Forget: c.Forget, Log: c.Log})
	n := c.Workers
	if n <= 0 {
		n = 10
	}
	cfg := &river.Config{
		Queues:  map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: n}},
		Workers: workers,
		PeriodicJobs: []*river.PeriodicJob{
			river.NewPeriodicJob(river.PeriodicInterval(time.Hour),
				func() (river.JobArgs, *river.InsertOpts) { return PurgeArgs{}, nil },
				&river.PeriodicJobOpts{RunOnStart: true}),
		},
		Logger: c.Log,
	}
	if c.Deliver == nil {
		// Deliveries may already be queued by another replica; leave them to it.
		cfg.SkipUnknownJobCheck = true
	}
	return river.NewClient(riverpgxv5.New(c.Pool), cfg)
}
