package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opendrm-org/opendrm/internal/fairplay/fairplaytest"
)

func TestFairPlay(t *testing.T) {
	// No section: FairPlay off, no credentials.
	c, err := Load(write(t, `{"policies":[{"name":"a"}]}`))
	if err != nil || c.FairPlay != nil {
		t.Fatalf("%v %+v", err, c.FairPlay)
	}
	if cr, err := c.FairPlayCredentials(); cr != nil || err != nil {
		t.Fatalf("credentials without a section: %v %v", cr, err)
	}

	for body, want := range map[string]string{
		`{"policies":[{"name":"a"}],"fairplay":{}}`:                                                 "ksm_url",
		`{"policies":[{"name":"a"}],"fairplay":{"ksm_url":"127.0.0.1:8090"}}`:                       "ksm_url",
		`{"policies":[{"name":"a"}],"fairplay":{"ksm_url":"http://k:8080/fps","lease_seconds":10}}`: "lease_seconds",
	} {
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}

	// Credentials from files next to opendrm.json.
	path := write(t, `{"policies":[{"name":"a"}],"fairplay":{"ksm_url":"http://k:8080/fps",
		"certificate_file":"fp/cert.bin","private_key_1024_file":"fp/k1024.pem",
		"private_key_2048_file":"fp/k2048.pem","provisioning_data_file":"fp/prov.bin"}}`)
	dir := filepath.Join(filepath.Dir(path), "fp")
	os.Mkdir(dir, 0o700)
	want := fairplaytest.Credentials(t)
	for name, b := range map[string][]byte{"cert.bin": want.Certificate, "k1024.pem": want.PrivateKey1024,
		"k2048.pem": want.PrivateKey2048, "prov.bin": want.ProvisioningData} {
		os.WriteFile(filepath.Join(dir, name), b, 0o600)
	}
	c, err = Load(path)
	if err != nil || c.FairPlay.LeaseSeconds != 43200 {
		t.Fatalf("%v %+v", err, c.FairPlay)
	}
	got, err := c.FairPlayCredentials()
	if err != nil || !bytes.Equal(got.Certificate, want.Certificate) || !bytes.Equal(got.PrivateKey2048, want.PrivateKey2048) {
		t.Fatalf("credentials: %v", err)
	}

	// A key that doesn't match the certificate stops start-up.
	os.WriteFile(filepath.Join(dir, "k1024.pem"), fairplaytest.Credentials(t).PrivateKey1024, 0o600)
	if _, err := c.FairPlayCredentials(); err == nil || !strings.Contains(err.Error(), "fairplay") {
		t.Fatalf("mismatched key: %v", err)
	}
}
