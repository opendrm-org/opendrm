package admin_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/opendrm-org/opendrm/internal/fairplay/fairplaytest"
)

func TestFairPlayCredentials(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/admin/v1/tenants", map[string]any{"id": "kathaa", "name": "Kathaa"}, 201)
	path := "/admin/v1/tenants/kathaa/fairplay"
	if errCode(e.do("GET", path, nil, 404)) != "fairplay_not_configured" {
		t.Fatal("expected fairplay_not_configured")
	}

	c := fairplaytest.Credentials(t)
	body := map[string]any{
		"certificate":       base64.StdEncoding.EncodeToString(c.Certificate),
		"private_key_1024":  string(c.PrivateKey1024),
		"private_key_2048":  string(c.PrivateKey2048),
		"provisioning_data": base64.StdEncoding.EncodeToString(c.ProvisioningData),
	}
	info := e.do("PUT", path, body, 200)
	if info["subject"] != "FairPlay Streaming: Test Operator" || info["encryption_scheme"] != "cbcs" {
		t.Fatalf("put %v", info)
	}
	got := e.do("GET", path, nil, 200)
	if got["certificate_sha1"] != info["certificate_sha1"] {
		t.Fatalf("get %v", got)
	}
	for k := range got {
		if strings.Contains(strings.ToLower(k), "private") {
			t.Fatalf("GET leaks %s", k)
		}
	}

	// Wrong key for the certificate, and bad base64.
	other := fairplaytest.Credentials(t)
	body["private_key_1024"] = string(other.PrivateKey1024)
	if errCode(e.do("PUT", path, body, 400)) != "invalid" {
		t.Fatal("mismatched key accepted")
	}
	body["certificate"] = "%%%"
	if errCode(e.do("PUT", path, body, 400)) != "invalid" {
		t.Fatal("bad base64 accepted")
	}
	e.do("PUT", "/admin/v1/tenants/nobody/fairplay", map[string]any{
		"certificate": base64.StdEncoding.EncodeToString(c.Certificate), "private_key_1024": string(c.PrivateKey1024),
		"private_key_2048": string(c.PrivateKey2048), "provisioning_data": base64.StdEncoding.EncodeToString(c.ProvisioningData),
	}, 404)

	e.do("DELETE", path, nil, 204)
	e.do("DELETE", path, nil, 404)
}
