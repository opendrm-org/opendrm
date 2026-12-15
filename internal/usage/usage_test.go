package usage_test

import (
	"context"
	"testing"
	"time"

	"github.com/opendrm-org/opendrm/internal/dbtest"
	"github.com/opendrm-org/opendrm/internal/usage"
)

func TestRecordFlushAndRead(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 5, 23, 59, 0, 0, time.UTC)
	streams := map[string]int{"kathaa": 3}
	r := &usage.Recorder{Pool: pool, Now: func() time.Time { return now }, Streams: func() map[string]int { return streams }}

	r.Licensed("kathaa", true)
	r.Licensed("kathaa", true)
	r.Licensed("kathaa", false)
	r.Sample()
	if err := r.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	streams["kathaa"] = 1
	r.Licensed("kathaa", true)
	r.Sample()
	r.Flush(ctx)

	now = now.Add(2 * time.Minute) // next day
	r.Licensed("kathaa", false)
	r.Flush(ctx)

	days, err := usage.Days(ctx, pool, "kathaa", now.Add(-48*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(days) != 2 {
		t.Fatalf("days %+v", days)
	}
	d := days[0]
	if d.LicensesGranted != 3 || d.LicensesDenied != 1 || d.PeakStreams != 3 {
		t.Fatalf("day one %+v", d)
	}
	if days[1].LicensesDenied != 1 || days[1].LicensesGranted != 0 {
		t.Fatalf("day two %+v", days[1])
	}
}
