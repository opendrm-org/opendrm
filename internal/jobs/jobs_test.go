package jobs_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opendrm-org/opendrm/internal/dbtest"
	"github.com/opendrm-org/opendrm/internal/events"
	"github.com/opendrm-org/opendrm/internal/jobs"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/tenant"
)

// A tenant created through the store reaches the webhook endpoint through
// a real River client.
func TestOutboxDeliversThroughRiver(t *testing.T) {
	pool := dbtest.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var hits atomic.Int32
	done := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if events.Verify([]byte("sec"), r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"),
			r.Header.Get("webhook-signature"), b, time.Now(), time.Minute) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		done <- r.Header.Get("webhook-id")
	}))
	defer srv.Close()

	eps := []events.Endpoint{{URL: srv.URL, Secret: []byte("sec")}}
	mk, _ := keystore.NewLocalMasterKey(bytes.Repeat([]byte{1}, 32))
	ob := &events.Outbox{Endpoints: eps}
	store := &tenant.Store{Pool: pool, Master: mk, Outbox: ob}
	client, err := jobs.New(jobs.Config{Pool: pool, Store: store,
		Deliver: &events.DeliverWorker{DB: pool, Endpoints: eps, Source: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	ob.Jobs = client
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Stop(context.Background())

	if _, _, err := store.Create(ctx, tenant.CreateParams{ID: "kathaa", Name: "Kathaa"}); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-done:
		if id == "" {
			t.Fatal("no webhook-id")
		}
	case <-ctx.Done():
		t.Fatal("webhook never arrived")
	}
}
