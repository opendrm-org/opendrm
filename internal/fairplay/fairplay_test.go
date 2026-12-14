package fairplay_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/fairplay/fairplaytest"
)

func TestValidate(t *testing.T) {
	c := fairplaytest.Credentials(t)
	info, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if info.Subject != "FairPlay Streaming: Test Operator" || !info.Has2048 || !info.HasProvisioning || info.EncryptionScheme != "cbcs" || len(info.CertificateSHA1) != 40 {
		t.Fatalf("info %+v", info)
	}

	other := fairplaytest.Credentials(t)
	cases := map[string]func(c *fairplay.Credentials){
		"no certificate":       func(c *fairplay.Credentials) { c.Certificate = nil },
		"garbage certificate":  func(c *fairplay.Credentials) { c.Certificate = []byte("nope") },
		"key from another set": func(c *fairplay.Credentials) { c.PrivateKey1024 = other.PrivateKey1024 },
		"2048 key in 1024":     func(c *fairplay.Credentials) { c.PrivateKey1024 = other.PrivateKey2048 },
		"no provisioning":      func(c *fairplay.Credentials) { c.ProvisioningData = nil },
		"bad scheme":           func(c *fairplay.Credentials) { c.EncryptionScheme = "ctr" },
		"ask with sdk5":        func(c *fairplay.Credentials) { c.ASK = bytes.Repeat([]byte{1}, 16) },
	}
	for name, mutate := range cases {
		c := fairplaytest.Credentials(t)
		mutate(c)
		if _, err := c.Validate(); !errors.Is(err, fairplay.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// SDK 4 credentials: certificate, 1024-bit key and ASk only.
	legacy := fairplaytest.Credentials(t)
	legacy.PrivateKey2048, legacy.ProvisioningData, legacy.ASK = nil, nil, bytes.Repeat([]byte{7}, 16)
	if info, err := legacy.Validate(); err != nil || !info.Legacy {
		t.Fatalf("legacy: %+v %v", info, err)
	}
}

func TestContentType(t *testing.T) {
	for track, want := range map[string]string{
		"audio": "audio", "audio-en": "audio", "sd": "sd", "480p": "sd", "720p": "hd", "1080p": "hd",
		"sd+720p": "hd", "2160p": "uhd", "UHD": "uhd", "4k": "uhd", "": "hd",
	} {
		if got := fairplay.ContentType(track); got != want {
			t.Errorf("%q: %s, want %s", track, got, want)
		}
	}
}

func TestClient(t *testing.T) {
	ksm := fairplaytest.NewKSM(t)
	ksm.AssetID = "skd://abc"
	c := fairplaytest.Credentials(t)
	cl := ksm.Client()
	ctx := context.Background()

	info, err := cl.ClientInfo(ctx, c, []byte("spc-bytes"))
	if err != nil || info.AssetID != "skd://abc" {
		t.Fatalf("client info: %+v %v", info, err)
	}
	asset := fairplay.Asset{Key: [16]byte{0xAB}, IV: [16]byte{1}, ContentType: "hd", HDCP: 0, Lease: time.Hour}
	res, err := cl.CreateCKC(ctx, c, []byte("spc-bytes"), asset)
	if err != nil || !bytes.HasPrefix(res.CKC, []byte("ckc:spc-bytes:AB000000")) {
		t.Fatalf("ckc: %q %v", res.CKC, err)
	}
	calls := ksm.Calls()
	a := calls[1].Asset
	if calls[1].Operation != "create-ckc" || a["lease-duration"] != float64(3600) || a["encryption-scheme"] != "cbcs" ||
		a["hdcp-type"] != float64(0) || !bytes.Equal(calls[1].Certificate, c.Certificate) {
		t.Fatalf("request %+v", calls[1])
	}

	ksm.Status = -42583
	_, err = cl.CreateCKC(ctx, c, []byte("spc"), asset)
	var ke *fairplay.KSMError
	if !errors.As(err, &ke) || ke.Status != -42583 {
		t.Fatalf("rejected: %v", err)
	}

	down := &fairplay.Client{URL: "http://127.0.0.1:1/fps"}
	if _, err := down.CreateCKC(ctx, c, []byte("spc"), asset); err == nil || errors.As(err, &ke) {
		t.Fatalf("unreachable: %v", err)
	}
}
