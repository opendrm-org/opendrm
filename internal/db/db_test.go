package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/opendrm-org/opendrm/internal/db"
	"github.com/opendrm-org/opendrm/internal/dbtest"
)

func TestMigrationsAreNumberedInOrder(t *testing.T) {
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) == 0 || migs[0].Version != 1 {
		t.Fatalf("want migrations starting at 0001, got %+v", migs)
	}
	for i, m := range migs {
		if m.Version != i+1 {
			t.Errorf("migration %s: want version %d (no gaps)", m.Name, i+1)
		}
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	pool := dbtest.New(t) // already migrated once
	ctx := context.Background()

	again, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second migrate applied %v, want nothing", again)
	}

	id, err := db.InstanceID(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "inst_") || len(id) != len("inst_")+16 {
		t.Fatalf("instance id %q", id)
	}

	var riverTables int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_name = 'river_job'").Scan(&riverTables); err != nil {
		t.Fatal(err)
	}
	if riverTables != 1 {
		t.Fatal("river_job table missing: River migrations did not run")
	}
}

func TestTenantIDFormatIsEnforced(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	for _, bad := range []string{"", "-x", "x-", "UPPER", "has space", strings.Repeat("a", 41)} {
		_, err := pool.Exec(ctx, "INSERT INTO tenants (id, name, master_key_id) VALUES ($1, 'x', 'k')", bad)
		if err == nil {
			t.Errorf("tenant id %q accepted", bad)
		}
	}
	for _, good := range []string{"a", "default", "kathaa-prod", strings.Repeat("a", 40)} {
		if _, err := pool.Exec(ctx, "INSERT INTO tenants (id, name, master_key_id) VALUES ($1, 'x', 'k')", good); err != nil {
			t.Errorf("tenant id %q rejected: %v", good, err)
		}
	}
}
