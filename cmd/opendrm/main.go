// Command opendrm is the opendrm server and CLI.
//
//	opendrm serve   -config opendrm.json
//	opendrm migrate -config opendrm.json
//	opendrm keys create -config opendrm.json -title ip-c3 -track 1080p -policy paid-members -hardware
//	opendrm keys list   -config opendrm.json
//	opendrm keys import -config opendrm.json -from data/keys.json
//	opendrm token   -config opendrm.json -user user_8812 -title ip-c3 -claim plan=paid
//	opendrm version
//
// With OPENDRM_DATABASE_URL set, openDRM runs in Postgres mode: tenants,
// the admin API, webhooks and usage. Without it, it runs from files.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/opendrm-org/opendrm/internal/admin"
	"github.com/opendrm-org/opendrm/internal/config"
	"github.com/opendrm-org/opendrm/internal/db"
	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/license"
	"github.com/opendrm-org/opendrm/internal/policy"
	"github.com/opendrm-org/opendrm/internal/session"
	"github.com/opendrm-org/opendrm/internal/tenant"
	"github.com/opendrm-org/opendrm/internal/token"
	"github.com/opendrm-org/opendrm/internal/usage"
)

var version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "migrate":
		err = migrate(os.Args[2:])
	case "keys":
		err = keys(os.Args[2:])
	case "token":
		err = mintToken(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("opendrm", version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "opendrm: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "opendrm:", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `opendrm: self-hosted DRM. No toll per viewer.

Commands:
  serve         run the license server (and the admin API in Postgres mode)
  migrate       apply database migrations (serve also does this)
  keys create   create a content key for a title track
  keys list     list content keys (never prints the keys themselves)
  keys import   copy keys from a file-mode keys.json into Postgres
  token         mint a test playback token
  version       print the version

Run "opendrm <command> -h" for flags.
`)
}

func loadStore(cfgPath string) (*config.Config, *keystore.FileStore, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	mk, created, err := keystore.LoadOrCreateLocalMasterKey(cfg.MasterKeyFile)
	if err != nil {
		return nil, nil, err
	}
	if created {
		fmt.Fprintf(os.Stderr, "created master key %s at %s. Back it up: without it, content keys cannot be recovered.\n", mk.ID(), cfg.MasterKeyFile)
	}
	store, err := keystore.OpenFileStore(cfg.KeysFile, mk)
	return cfg, store, err
}

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

func newLogger() *slog.Logger { return slog.New(slog.NewJSONHandler(os.Stdout, nil)) }

func httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "opendrm.json", "path to opendrm.json")
	fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	log := newLogger()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	svc := &license.Service{
		TokenLeeway:    seconds(cfg.TokenLeewaySeconds),
		CountryHeader:  cfg.CountryHeader,
		AllowedOrigins: cfg.AllowedOrigins,
		Now:            time.Now,
		Log:            log,
	}
	servers := []*http.Server{}
	mode := "file"

	defaultFairPlay, err := cfg.FairPlayCredentials()
	if err != nil {
		return err
	}
	if cfg.FairPlay != nil {
		svc.FairPlay = &fairplay.Client{URL: cfg.FairPlay.KSMURL}
		svc.FairPlayLease = seconds(cfg.FairPlay.LeaseSeconds)
		log.Info("fairplay enabled", "ksm", cfg.FairPlay.KSMURL, "default_tenant_credentials", defaultFairPlay != nil)
	}

	if cfg.DatabaseURL() == "" {
		_, store, err := loadStore(*cfgPath)
		if err != nil {
			return err
		}
		secret, err := cfg.TokenSecret()
		if err != nil {
			return err
		}
		if cfg.MultiTenant {
			return errors.New("multi_tenant needs Postgres: set " + cfg.DatabaseURLEnv)
		}
		svc.Tenants = license.Single{Tenant: &license.Tenant{
			ID:          tenant.DefaultID,
			Keys:        store,
			Policies:    cfg.PolicyMap(),
			TokenSecret: secret,
			Streams:     session.NewTracker(seconds(cfg.StreamLeaseSeconds)),
			Revoked:     session.NewRevocations(),
			FairPlay:    fairplay.Static{Credentials: defaultFairPlay},
		}}
	} else {
		mode = "postgres"
		adminToken, err := cfg.AdminToken()
		if err != nil {
			return err
		}
		app, err := openPostgres(ctx, cfg, log)
		if err != nil {
			return err
		}
		app.resolver.DefaultFairPlay = defaultFairPlay
		defer app.Close()
		svc.Tenants = app.resolver

		rec := &usage.Recorder{Pool: app.pool, Streams: app.resolver.StreamCounts, Log: log}
		svc.Usage = rec
		usageDone := make(chan struct{})
		go func() { rec.Run(ctx, time.Minute); close(usageDone) }()
		defer func() { <-usageDone }()

		if err := app.jobs.Start(ctx); err != nil {
			return err
		}
		defer func() {
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			app.jobs.Stop(c)
		}()

		st := app.license.State()
		log.Info("license", "edition", st.Edition, "phase", st.Phase, "instance", app.instanceID)
		if adminToken == "" {
			log.Info("admin API off: set " + cfg.AdminTokenEnv + " to enable it")
		} else {
			api := &admin.API{
				Pool: app.pool, Tenants: app.store, License: app.license, Outbox: app.outbox,
				Token: adminToken, Version: version, MultiTenant: cfg.MultiTenant,
				Forget: app.resolver.Forget, FilePolicies: cfg.PolicyMap(), Log: log,
			}
			servers = append(servers, httpServer(cfg.AdminListen, api.Handler()))
			log.Info("admin API listening", "addr", cfg.AdminListen)
		}
	}
	servers = append([]*http.Server{httpServer(cfg.Listen, svc.Handler())}, servers...)

	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func() { errc <- srv.ListenAndServe() }()
	}
	log.Info("opendrm listening", "addr", cfg.Listen, "version", version, "mode", mode)

	var runErr error
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		srv.Shutdown(shutdown)
	}
	return runErr
}

func migrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	cfgPath := fs.String("config", "opendrm.json", "path to opendrm.json")
	fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.DatabaseURL() == "" {
		return fmt.Errorf("set %s to a Postgres URL", cfg.DatabaseURLEnv)
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL())
	if err != nil {
		return err
	}
	defer pool.Close()
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		return err
	}
	if len(applied) == 0 {
		fmt.Println("database is up to date")
	}
	for _, m := range applied {
		fmt.Println("applied", m)
	}
	return nil
}

// cliPostgres opens Postgres mode for a CLI command, or returns nil in file mode.
func cliPostgres(cfg *config.Config) (*pgApp, error) {
	if cfg.DatabaseURL() == "" {
		return nil, nil
	}
	return openPostgres(context.Background(), cfg, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
}

// keyTarget is where the keys commands read and write: the file store, or
// one tenant's keys in Postgres.
type keyTarget struct {
	store interface {
		keystore.Store
		Generate(title, track, policy string, requiresHardware bool) (keystore.ContentKey, error)
	}
	policies map[string]policy.Policy
	close    func()
}

func openKeys(cfgPath, tenantID string) (*keyTarget, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	app, err := cliPostgres(cfg)
	if err != nil {
		return nil, err
	}
	if app == nil {
		if tenantID != tenant.DefaultID {
			return nil, errors.New("-tenant needs Postgres mode: set " + cfg.DatabaseURLEnv)
		}
		_, store, err := loadStore(cfgPath)
		if err != nil {
			return nil, err
		}
		return &keyTarget{store: store, policies: cfg.PolicyMap(), close: func() {}}, nil
	}
	ctx := context.Background()
	ks, err := app.store.Keys(ctx, tenantID)
	if err == nil {
		var pols map[string]policy.Policy
		if pols, err = app.policies(ctx, tenantID); err == nil {
			return &keyTarget{store: ks, policies: pols, close: app.Close}, nil
		}
	}
	app.Close()
	return nil, err
}

func keys(args []string) error {
	if len(args) == 0 {
		return errors.New(`usage: opendrm keys create|list|import [flags]`)
	}
	fs := flag.NewFlagSet("keys "+args[0], flag.ExitOnError)
	cfgPath := fs.String("config", "opendrm.json", "path to opendrm.json")
	tenantID := fs.String("tenant", tenant.DefaultID, "tenant whose keys to use (Postgres mode)")
	switch args[0] {
	case "create":
		title := fs.String("title", "", "title id, e.g. ip-c3 (required)")
		track := fs.String("track", "all", "which tracks this key encrypts, e.g. sd, 1080p, audio")
		pol := fs.String("policy", "", "policy name (required)")
		hw := fs.Bool("hardware", false, "only release this key to hardware-backed DRM (Widevine L1, FairPlay)")
		fs.Parse(args[1:])
		if *title == "" || *pol == "" {
			return errors.New("-title and -policy are required")
		}
		t, err := openKeys(*cfgPath, *tenantID)
		if err != nil {
			return err
		}
		defer t.close()
		if _, ok := t.policies[*pol]; !ok {
			return fmt.Errorf("tenant %s has no policy named %q", *tenantID, *pol)
		}
		ck, err := t.store.Generate(*title, *track, *pol, *hw)
		if err != nil {
			return err
		}
		fmt.Println(ck.KID.String())
		return nil
	case "list":
		fs.Parse(args[1:])
		t, err := openKeys(*cfgPath, *tenantID)
		if err != nil {
			return err
		}
		defer t.close()
		list, err := t.store.List()
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "KID\tTITLE\tTRACK\tPOLICY\tHARDWARE\tCREATED")
		for _, ck := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\n", ck.KID, ck.Title, ck.Track, ck.Policy, ck.RequiresHardware, ck.CreatedAt.Format(time.RFC3339))
		}
		return tw.Flush()
	case "import":
		from := fs.String("from", "", "file-mode keys.json to import (required); it is wrapped with the same master key")
		fs.Parse(args[1:])
		if *from == "" {
			return errors.New("-from is required")
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if cfg.DatabaseURL() == "" {
			return fmt.Errorf("keys import copies into Postgres: set %s", cfg.DatabaseURLEnv)
		}
		mk, _, err := keystore.LoadOrCreateLocalMasterKey(cfg.MasterKeyFile)
		if err != nil {
			return err
		}
		src, err := keystore.OpenFileStore(*from, mk)
		if err != nil {
			return err
		}
		list, err := src.List()
		if err != nil {
			return err
		}
		t, err := openKeys(*cfgPath, *tenantID)
		if err != nil {
			return err
		}
		defer t.close()
		var added, skipped int
		for _, ck := range list {
			if _, err := t.store.Get(ck.KID); err == nil {
				skipped++
				continue
			}
			if err := t.store.Put(ck); err != nil {
				return fmt.Errorf("import %s: %w", ck.KID, err)
			}
			added++
		}
		fmt.Printf("imported %d keys into tenant %s (%d already there)\n", added, *tenantID, skipped)
		return nil
	default:
		return fmt.Errorf("unknown keys command %q", args[0])
	}
}

type claimFlags map[string]string

func (c claimFlags) String() string { return fmt.Sprint(map[string]string(c)) }
func (c claimFlags) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("claim must be name=value, got %q", v)
	}
	c[k] = val
	return nil
}

func mintToken(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	cfgPath := fs.String("config", "opendrm.json", "path to opendrm.json (for the secret's env var name)")
	user := fs.String("user", "", "viewer id (required)")
	title := fs.String("title", "", "title id (required)")
	device := fs.String("device", "cli", "device id")
	ttl := fs.Duration("ttl", time.Minute, "token lifetime")
	tenantID := fs.String("tenant", tenant.DefaultID, "sign with this tenant's secret (Postgres mode)")
	claims := claimFlags{}
	fs.Var(claims, "claim", "extra claim name=value, repeatable (e.g. -claim plan=paid)")
	fs.Parse(args)
	if *user == "" || *title == "" {
		return errors.New("-user and -title are required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	var secret []byte
	if *tenantID == tenant.DefaultID {
		secret, err = cfg.TokenSecret()
	} else {
		secret, err = tenantSecret(cfg, *tenantID)
	}
	if err != nil {
		return err
	}
	now := time.Now()
	c := map[string]any{"sub": *user, "title": *title, "device": *device, "iat": now.Unix(), "exp": now.Add(*ttl).Unix()}
	for k, v := range claims {
		c[k] = v
	}
	tok, err := token.Sign(secret, c)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func tenantSecret(cfg *config.Config, id string) ([]byte, error) {
	app, err := cliPostgres(cfg)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, errors.New("-tenant needs Postgres mode: set " + cfg.DatabaseURLEnv)
	}
	defer app.Close()
	sec, err := app.store.Secrets(context.Background(), id)
	if err != nil {
		return nil, err
	}
	if sec.TokenSecret == nil {
		return nil, fmt.Errorf("tenant %s reads its token secret from %s", id, cfg.TokenSecretEnv)
	}
	return sec.TokenSecret, nil
}
