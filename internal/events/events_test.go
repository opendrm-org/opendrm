package events_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/opendrm-org/opendrm/internal/dbtest"
	"github.com/opendrm-org/opendrm/internal/events"
)

func TestSignAndVerify(t *testing.T) {
	secret := []byte("whsec-test")
	body := []byte(`{"a":1}`)
	now := time.Unix(1_800_000_000, 0)
	sig := events.Sign(secret, "msg_1", now.Unix(), body)
	ts := "1800000000"
	if err := events.Verify(secret, "msg_1", ts, sig, body, now, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := events.Verify(secret, "msg_1", ts, "v1,old "+sig, body, now, 5*time.Minute); err != nil {
		t.Fatalf("rotation list: %v", err)
	}
	if events.Verify(secret, "msg_1", ts, sig, []byte(`{"a":2}`), now, 5*time.Minute) == nil {
		t.Fatal("changed body verified")
	}
	if events.Verify([]byte("other"), "msg_1", ts, sig, body, now, 5*time.Minute) == nil {
		t.Fatal("wrong secret verified")
	}
	if events.Verify(secret, "msg_1", ts, sig, body, now.Add(10*time.Minute), 5*time.Minute) == nil {
		t.Fatal("stale timestamp verified")
	}
}

type recorder struct{ args []river.JobArgs }

func (r *recorder) InsertTx(_ context.Context, _ pgx.Tx, a river.JobArgs, _ *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	r.args = append(r.args, a)
	return &rivertype.JobInsertResult{}, nil
}

func TestEmitListAndDeliver(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()

	var got *http.Request
	var gotBody []byte
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
	}))
	defer srv.Close()

	jobs := &recorder{}
	eps := []events.Endpoint{{URL: srv.URL, Secret: []byte("s1")}, {URL: srv.URL, Secret: []byte("s2")}}
	ob := &events.Outbox{Jobs: jobs, Endpoints: eps}

	var ev events.Event
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		ev, err = ob.Emit(ctx, tx, "kathaa", events.TenantCreated, "kathaa", map[string]string{"name": "Kathaa"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs.args) != 2 {
		t.Fatalf("enqueued %d deliveries, want one per endpoint", len(jobs.args))
	}

	// A rolled-back transaction leaves no event behind.
	pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		ob.Emit(ctx, tx, "kathaa", events.TenantSuspended, "kathaa", nil)
		return context.Canceled
	})
	list, err := events.List(ctx, pool, "kathaa", 0, 0)
	if err != nil || len(list) != 1 || list[0].EventID != ev.EventID {
		t.Fatalf("list: %+v %v", list, err)
	}
	if after, _ := events.List(ctx, pool, "", ev.ID, 10); len(after) != 0 {
		t.Fatalf("after cursor returned %d", len(after))
	}

	w := &events.DeliverWorker{DB: pool, Endpoints: eps, Source: "https://drm.example"}
	job := &river.Job[events.DeliverArgs]{JobRow: &rivertype.JobRow{}, Args: jobs.args[1].(events.DeliverArgs)}
	if err := w.Work(ctx, job); err != nil {
		t.Fatal(err)
	}
	if ct := got.Header.Get("Content-Type"); ct != "application/cloudevents+json" {
		t.Fatalf("content type %q", ct)
	}
	if err := events.Verify([]byte("s2"), got.Header.Get("webhook-id"), got.Header.Get("webhook-timestamp"),
		got.Header.Get("webhook-signature"), gotBody, time.Now(), time.Minute); err != nil {
		t.Fatalf("receiver could not verify: %v", err)
	}
	var ce events.CloudEvent
	json.Unmarshal(gotBody, &ce)
	if ce.SpecVersion != "1.0" || ce.Type != "org.opendrm.tenant.created" || ce.TenantID != "kathaa" || ce.ID != ev.EventID {
		t.Fatalf("cloud event %+v", ce)
	}

	status = http.StatusInternalServerError
	if err := w.Work(ctx, job); err == nil {
		t.Fatal("5xx should be retried")
	}
	status = http.StatusGone
	if err := w.Work(ctx, job); err == nil {
		t.Fatal("410 should cancel")
	}
	gone := &river.Job[events.DeliverArgs]{JobRow: &rivertype.JobRow{}, Args: events.DeliverArgs{EventID: ev.ID, Endpoint: 7}}
	if err := w.Work(ctx, gone); err == nil {
		t.Fatal("removed endpoint should cancel")
	}
}
