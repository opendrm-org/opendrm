package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/riverqueue/river"
)

// DeliverArgs is the River job that posts one event to one endpoint.
type DeliverArgs struct {
	EventID  int64 `json:"event_id"`
	Endpoint int   `json:"endpoint"`
}

func (DeliverArgs) Kind() string { return "opendrm_deliver_event" }

// InsertOpts gives deliveries a day of retries with River's backoff.
func (DeliverArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: river.QueueDefault, MaxAttempts: 20}
}

// DeliverWorker posts events as CloudEvents, signed the way Standard Webhooks
// does (webhook-id, webhook-timestamp, webhook-signature headers), so
// receivers can use any Standard Webhooks library to verify them.
type DeliverWorker struct {
	river.WorkerDefaults[DeliverArgs]
	DB        Querier
	Endpoints []Endpoint
	Source    string
	Client    *http.Client
	Now       func() time.Time
	Log       *slog.Logger
}

func (w *DeliverWorker) Timeout(*river.Job[DeliverArgs]) time.Duration { return 30 * time.Second }

func (w *DeliverWorker) Work(ctx context.Context, job *river.Job[DeliverArgs]) error {
	if job.Args.Endpoint < 0 || job.Args.Endpoint >= len(w.Endpoints) {
		// The endpoint was removed from the configuration since the event was written.
		return river.JobCancel(fmt.Errorf("webhook endpoint %d is no longer configured", job.Args.Endpoint))
	}
	ep := w.Endpoints[job.Args.Endpoint]
	ev, err := Get(ctx, w.DB, job.Args.EventID)
	if errors.Is(err, ErrNotFound) {
		return river.JobCancel(err)
	}
	if err != nil {
		return err
	}
	body, err := json.Marshal(ev.ToCloudEvent(w.Source))
	if err != nil {
		return river.JobCancel(err)
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	ts := now().Unix()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.URL, bytes.NewReader(body))
	if err != nil {
		return river.JobCancel(err)
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("User-Agent", "openDRM-webhooks/1")
	req.Header.Set("webhook-id", ev.EventID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", Sign(ep.Secret, ev.EventID, ts, body))

	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("deliver %s to %s: %w", ev.Type, ep.URL, err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusGone:
		return river.JobCancel(fmt.Errorf("deliver %s to %s: endpoint answered 410 Gone", ev.Type, ep.URL))
	default:
		return fmt.Errorf("deliver %s to %s: status %d", ev.Type, ep.URL, resp.StatusCode)
	}
}

// Sign returns the webhook-signature header value: "v1," followed by the
// base64 HMAC-SHA256 of "<id>.<timestamp>.<body>".
func Sign(secret []byte, id string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// Verify checks a delivery the way a receiver should: a valid signature and a
// timestamp within tolerance of now. header may hold several space-separated
// signatures (during secret rotation).
func Verify(secret []byte, id, timestamp, header string, body []byte, now time.Time, tolerance time.Duration) error {
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return errors.New("bad webhook-timestamp")
	}
	if d := now.Sub(time.Unix(ts, 0)); d > tolerance || d < -tolerance {
		return errors.New("webhook-timestamp outside tolerance")
	}
	want := Sign(secret, id, ts, body)
	for _, sig := range strings.Fields(header) {
		if hmac.Equal([]byte(sig), []byte(want)) {
			return nil
		}
	}
	return errors.New("no matching webhook signature")
}
