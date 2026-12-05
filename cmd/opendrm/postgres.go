package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/opendrm-org/opendrm/internal/config"
	"github.com/opendrm-org/opendrm/internal/db"
	"github.com/opendrm-org/opendrm/internal/entitlement"
	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/jobs"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/policy"
	"github.com/opendrm-org/opendrm/internal/tenant"
)

// pgApp is everything Postgres mode needs, shared by serve and the CLI.
type pgApp struct {
	cfg        *config.Config
	pool       *pgxpool.Pool
	instanceID string
	license    *entitlement.Manager
	outbox     *events.Outbox
	store      *tenant.Store
	resolver   *tenant.Resolver
	jobs       *river.Client[pgx.Tx]
	deliver    *events.DeliverWorker
}

func (a *pgApp) Close() { a.pool.Close() }

// openPostgres connects, migrates, loads the license and wires the stores.
// Background work is not started; serve starts it.
func openPostgres(ctx context.Context, cfg *config.Config, log *slog.Logger) (*pgApp, error) {
	pool, err := db.Open(ctx, cfg.DatabaseURL())
	if err != nil {
		return nil, err
	}
	a := &pgApp{cfg: cfg, pool: pool}
	if err := a.init(ctx, log); err != nil {
		pool.Close()
		return nil, err
	}
	return a, nil
}

func (a *pgApp) init(ctx context.Context, log *slog.Logger) error {
	cfg := a.cfg
	if _, err := db.Migrate(ctx, a.pool); err != nil {
		return err
	}
	var err error
	if a.instanceID, err = db.InstanceID(ctx, a.pool); err != nil {
		return err
	}

	verifier, err := entitlement.Embedded()
	if err != nil {
		return err
	}
	a.license = &entitlement.Manager{Verifier: verifier, InstanceID: a.instanceID}
	stored, err := entitlement.Stored(ctx, a.pool)
	if err != nil {
		return err
	}
	onDisk, err := entitlement.ReadFile(cfg.LicenseFile)
	if err != nil {
		return err
	}
	if _, errs := a.license.LoadBest(stored, onDisk); len(errs) > 0 {
		for _, e := range errs {
			log.Warn("ignoring license file", "err", e)
		}
	}

	mk, created, err := keystore.LoadOrCreateLocalMasterKey(cfg.MasterKeyFile)
	if err != nil {
		return err
	}
	if created {
		log.Warn("created master key; back it up, without it no content key can be recovered", "id", mk.ID(), "path", cfg.MasterKeyFile)
	}

	secrets, err := cfg.WebhookSecrets()
	if err != nil {
		return err
	}
	var endpoints []events.Endpoint
	for i, w := range cfg.Webhooks {
		endpoints = append(endpoints, events.Endpoint{URL: w.URL, Secret: secrets[i]})
	}
	a.outbox = &events.Outbox{Endpoints: endpoints}
	a.store = &tenant.Store{Pool: a.pool, Master: mk, Outbox: a.outbox, Limits: a.license}

	var defaultSecret []byte
	if !cfg.MultiTenant {
		if defaultSecret, err = cfg.TokenSecret(); err != nil {
			return err
		}
	}
	a.resolver = &tenant.Resolver{
		Store:           a.store,
		MultiTenant:     cfg.MultiTenant,
		DefaultPolicies: cfg.PolicyMap(),
		DefaultSecret:   defaultSecret,
		StreamLease:     seconds(cfg.StreamLeaseSeconds),
	}

	source := cfg.PublicURL
	if source == "" {
		source = "urn:opendrm:" + a.instanceID
	}
	a.deliver = &events.DeliverWorker{DB: a.pool, Endpoints: endpoints, Source: source, Log: log}
	a.jobs, err = jobs.New(jobs.Config{Pool: a.pool, Store: a.store, Deliver: a.deliver, Forget: a.resolver.Forget, Log: log})
	if err != nil {
		return err
	}
	a.outbox.Jobs = a.jobs

	if !cfg.MultiTenant {
		return a.ensureDefault(ctx, log)
	}
	return nil
}

// ensureDefault creates the default tenant a single-tenant deployment serves.
func (a *pgApp) ensureDefault(ctx context.Context, log *slog.Logger) error {
	_, err := a.store.Get(ctx, tenant.DefaultID)
	if !errors.Is(err, tenant.ErrNotFound) {
		return err
	}
	_, _, err = a.store.Create(ctx, tenant.CreateParams{ID: tenant.DefaultID, Name: "Default", EnvSecret: true})
	if err != nil {
		return fmt.Errorf("create the default tenant: %w", err)
	}
	log.Info("created the default tenant")
	return nil
}

// policies returns what a tenant's keys may name: stored policies, plus the
// opendrm.json ones for the default tenant.
func (a *pgApp) policies(ctx context.Context, id string) (map[string]policy.Policy, error) {
	pols, err := a.store.Policies(ctx, id)
	if err != nil {
		return nil, err
	}
	if id == tenant.DefaultID {
		for n, p := range a.cfg.PolicyMap() {
			pols[n] = p
		}
	}
	return pols, nil
}
