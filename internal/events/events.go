// Package events is openDRM's outbox.
//
// A change and the event describing it are written in one transaction
// (Emit), so an event exists if and only if the change committed. In the same
// transaction Emit enqueues one River job per webhook endpoint; the job posts
// the event as a CloudEvent and River retries it until the endpoint accepts.
// The admin API also serves the events table as a feed, which is how
// openDRM Cloud's portal follows each deployment.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// Event types. On the wire they are prefixed with "org.opendrm.".
const (
	TenantCreated   = "tenant.created"
	TenantSuspended = "tenant.suspended"
	TenantResumed   = "tenant.resumed"
	TenantDeleted   = "tenant.deleted"
	TenantRestored  = "tenant.restored"
	TenantPurged    = "tenant.purged"
	HostAdded       = "tenant.host_added"
	HostRemoved     = "tenant.host_removed"
	TokenRotated    = "tenant.token_secret_rotated"
	KeyCreated      = "key.created"
	PolicyUpdated   = "policy.updated"
	PolicyDeleted   = "policy.deleted"
	LicenseUploaded = "license_file.uploaded"
	FairPlaySet     = "fairplay.credentials_set"
	FairPlayRemoved = "fairplay.credentials_removed"
)

// TypePrefix is prepended to Type in CloudEvents.
const TypePrefix = "org.opendrm."

// Event is one row of the outbox.
type Event struct {
	ID        int64           `json:"seq"`
	EventID   string          `json:"id"`
	TenantID  string          `json:"tenant_id,omitempty"`
	Type      string          `json:"type"`
	Subject   string          `json:"subject,omitempty"`
	Data      json.RawMessage `json:"data"`
	CreatedAt time.Time       `json:"time"`
}

// Enqueuer is the part of a River client the outbox needs.
type Enqueuer interface {
	InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

// Endpoint is a webhook receiver.
type Endpoint struct {
	URL    string
	Secret []byte
}

// Outbox writes events and schedules their delivery.
type Outbox struct {
	// Jobs enqueues deliveries. Nil disables webhooks (the feed still works).
	Jobs      Enqueuer
	Endpoints []Endpoint
}

// Emit records an event inside tx. tenantID may be "" for deployment-wide events.
func (o *Outbox) Emit(ctx context.Context, tx pgx.Tx, tenantID, typ, subject string, data any) (Event, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return Event{}, err
	}
	if data == nil {
		raw = []byte("{}")
	}
	ev := Event{TenantID: tenantID, Type: typ, Subject: subject, Data: raw}
	var tenant *string
	if tenantID != "" {
		tenant = &tenantID
	}
	// Event writers take turns until commit, so seq values become visible in
	// order and a reader polling "after=<seq>" can never skip an event that
	// commits late. Event writes are admin actions, so the queue is short.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", emitLock); err != nil {
		return Event{}, fmt.Errorf("emit %s: %w", typ, err)
	}
	err = tx.QueryRow(ctx,
		`INSERT INTO events (tenant_id, type, subject, data) VALUES ($1, $2, $3, $4)
		 RETURNING id, event_id::text, created_at`,
		tenant, typ, subject, raw).Scan(&ev.ID, &ev.EventID, &ev.CreatedAt)
	if err != nil {
		return Event{}, fmt.Errorf("emit %s: %w", typ, err)
	}
	if o == nil || o.Jobs == nil {
		return ev, nil
	}
	for i := range o.Endpoints {
		if _, err := o.Jobs.InsertTx(ctx, tx, DeliverArgs{EventID: ev.ID, Endpoint: i}, nil); err != nil {
			return Event{}, fmt.Errorf("enqueue delivery of %s: %w", typ, err)
		}
	}
	return ev, nil
}

// emitLock is the advisory lock key ordering event writes ("odev").
const emitLock = 0x6f646576

// Querier is satisfied by pgxpool.Pool, pgx.Conn and pgx.Tx.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// List returns up to limit events with seq greater than after, oldest first.
// tenantID "" lists every tenant's events.
func List(ctx context.Context, q Querier, tenantID string, after int64, limit int) ([]Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := q.Query(ctx,
		`SELECT id, event_id::text, coalesce(tenant_id, ''), type, subject, data, created_at
		   FROM events
		  WHERE id > $1 AND ($2 = '' OR tenant_id = $2)
		  ORDER BY id LIMIT $3`, after, tenantID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Event, error) {
		var e Event
		err := row.Scan(&e.ID, &e.EventID, &e.TenantID, &e.Type, &e.Subject, &e.Data, &e.CreatedAt)
		return e, err
	})
}

// Get loads one event by seq.
func Get(ctx context.Context, q Querier, id int64) (Event, error) {
	var e Event
	err := q.QueryRow(ctx,
		`SELECT id, event_id::text, coalesce(tenant_id, ''), type, subject, data, created_at
		   FROM events WHERE id = $1`, id).
		Scan(&e.ID, &e.EventID, &e.TenantID, &e.Type, &e.Subject, &e.Data, &e.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

// ErrNotFound means no event has that seq.
var ErrNotFound = errors.New("event not found")

// CloudEvent is the CloudEvents 1.0 structured JSON form of an event.
type CloudEvent struct {
	SpecVersion     string          `json:"specversion"`
	ID              string          `json:"id"`
	Source          string          `json:"source"`
	Type            string          `json:"type"`
	Subject         string          `json:"subject,omitempty"`
	Time            time.Time       `json:"time"`
	DataContentType string          `json:"datacontenttype"`
	Data            json.RawMessage `json:"data"`
	// TenantID is an extension attribute.
	TenantID string `json:"tenantid,omitempty"`
	// Sequence is an extension attribute: the outbox seq, increasing per deployment.
	Sequence int64 `json:"sequence"`
}

// ToCloudEvent converts e. source identifies the deployment, e.g.
// "/opendrm/inst_3f9a12c4d5e6f708".
func (e Event) ToCloudEvent(source string) CloudEvent {
	return CloudEvent{
		SpecVersion:     "1.0",
		ID:              e.EventID,
		Source:          source,
		Type:            TypePrefix + e.Type,
		Subject:         e.Subject,
		Time:            e.CreatedAt.UTC(),
		DataContentType: "application/json",
		Data:            e.Data,
		TenantID:        e.TenantID,
		Sequence:        e.ID,
	}
}
