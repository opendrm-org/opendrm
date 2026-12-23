// Package config loads opendrm.json.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/policy"
)

// Config is the server configuration. Secrets are never stored here: the
// token secret is read from the environment variable named by TokenSecretEnv.
type Config struct {
	Listen  string `json:"listen"`
	DataDir string `json:"data_dir"`
	// MasterKeyFile holds the hex master key. Default: <data_dir>/master.key.
	MasterKeyFile string `json:"master_key_file"`
	// KeysFile holds wrapped content keys. Default: <data_dir>/keys.json.
	KeysFile string `json:"keys_file"`
	// TokenSecretEnv names the env var holding the playback-token secret.
	TokenSecretEnv string `json:"token_secret_env"`
	// TokenLeewaySeconds absorbs clock skew. Default 5.
	TokenLeewaySeconds int `json:"token_leeway_seconds"`
	// StreamLeaseSeconds is how long a stream holds its slot without a renewal. Default 600.
	StreamLeaseSeconds int             `json:"stream_lease_seconds"`
	CountryHeader      string          `json:"country_header"`
	AllowedOrigins     []string        `json:"allowed_origins"`
	Policies           []policy.Policy `json:"policies"`

	// DatabaseURLEnv names the env var holding a Postgres URL. When it is
	// set, openDRM keeps tenants, keys and events in Postgres and serves the
	// admin API; when it is not, it runs from files with one tenant.
	// Default OPENDRM_DATABASE_URL.
	DatabaseURLEnv string `json:"database_url_env"`
	// AdminListen is where the admin API listens. Default 127.0.0.1:8081.
	AdminListen string `json:"admin_listen"`
	// AdminTokenEnv names the env var holding the admin API bearer token.
	// The admin API is off while it is unset. Default OPENDRM_ADMIN_TOKEN.
	AdminTokenEnv string `json:"admin_token_env"`
	// MultiTenant routes requests by Host to tenants. Off: every request
	// goes to the default tenant, configured by this file.
	MultiTenant bool `json:"multi_tenant"`
	// LicenseFile is an Enterprise license file. Optional.
	LicenseFile string `json:"license_file"`
	// PublicURL identifies this deployment in webhook events.
	PublicURL string    `json:"public_url"`
	Webhooks  []Webhook `json:"webhooks"`
	// FairPlay turns on FairPlay Streaming. Optional.
	FairPlay *FairPlay `json:"fairplay"`
}

// FairPlay points openDRM at an Apple FairPlay Streaming Key Server Module
// (built from Apple's FairPlay Streaming Server SDK) and, optionally, holds
// the credentials of the default tenant. Other tenants upload theirs through
// the admin API. File paths are relative to opendrm.json.
type FairPlay struct {
	// KSMURL is the KSM's operations endpoint, e.g. http://127.0.0.1:8090/fps.
	// Keep it on localhost or a private network: requests carry private keys.
	KSMURL string `json:"ksm_url"`
	// LeaseSeconds is how long a FairPlay key stays usable on a device.
	// Default 43200 (12 hours).
	LeaseSeconds int `json:"lease_seconds"`

	CertificateFile      string `json:"certificate_file"`
	PrivateKey1024File   string `json:"private_key_1024_file"`
	PrivateKey2048File   string `json:"private_key_2048_file"`
	ProvisioningDataFile string `json:"provisioning_data_file"`
	// ASKEnv names an env var holding the hex ASk of SDK 4 credentials.
	ASKEnv string `json:"ask_env"`
	// EncryptionScheme is "cbcs" (default) or "cbc-ts".
	EncryptionScheme string `json:"encryption_scheme"`
}

// Webhook is an endpoint that receives every event, signed with the secret
// in the env var SecretEnv.
type Webhook struct {
	URL       string `json:"url"`
	SecretEnv string `json:"secret_env"`
}

// Load reads path, applies defaults and validates.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(raw, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.applyDefaults(filepath.Dir(path))
	return c, c.validate()
}

func (c *Config) applyDefaults(base string) {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	if !filepath.IsAbs(c.DataDir) {
		c.DataDir = filepath.Join(base, c.DataDir)
	}
	if c.MasterKeyFile == "" {
		c.MasterKeyFile = filepath.Join(c.DataDir, "master.key")
	}
	if c.KeysFile == "" {
		c.KeysFile = filepath.Join(c.DataDir, "keys.json")
	}
	if c.TokenSecretEnv == "" {
		c.TokenSecretEnv = "OPENDRM_TOKEN_SECRET"
	}
	if c.TokenLeewaySeconds == 0 {
		c.TokenLeewaySeconds = 5
	}
	if c.StreamLeaseSeconds == 0 {
		c.StreamLeaseSeconds = 600
	}
	if c.DatabaseURLEnv == "" {
		c.DatabaseURLEnv = "OPENDRM_DATABASE_URL"
	}
	if c.AdminListen == "" {
		c.AdminListen = "127.0.0.1:8081"
	}
	if c.AdminTokenEnv == "" {
		c.AdminTokenEnv = "OPENDRM_ADMIN_TOKEN"
	}
	if c.LicenseFile != "" && !filepath.IsAbs(c.LicenseFile) {
		c.LicenseFile = filepath.Join(base, c.LicenseFile)
	}
	if fp := c.FairPlay; fp != nil {
		if fp.LeaseSeconds == 0 {
			fp.LeaseSeconds = 43200
		}
		for _, p := range []*string{&fp.CertificateFile, &fp.PrivateKey1024File, &fp.PrivateKey2048File, &fp.ProvisioningDataFile} {
			if *p != "" && !filepath.IsAbs(*p) {
				*p = filepath.Join(base, *p)
			}
		}
	}
}

func (c *Config) validate() error {
	if len(c.Policies) == 0 && !c.MultiTenant {
		return errors.New("config: define at least one policy")
	}
	if fp := c.FairPlay; fp != nil {
		u, err := url.Parse(fp.KSMURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("config: fairplay.ksm_url must be the http(s) URL of your FairPlay KSM")
		}
		if fp.LeaseSeconds < 60 {
			return errors.New("config: fairplay.lease_seconds must be at least 60")
		}
	}
	for i, w := range c.Webhooks {
		u, err := url.Parse(w.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("config: webhooks[%d].url must be an http(s) URL", i)
		}
		if w.SecretEnv == "" {
			return fmt.Errorf("config: webhooks[%d].secret_env must name an env var holding the signing secret", i)
		}
	}
	seen := map[string]bool{}
	for _, p := range c.Policies {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("config: %w", err)
		}
		if seen[p.Name] {
			return fmt.Errorf("config: policy %q defined twice", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

// PolicyMap indexes policies by name.
func (c *Config) PolicyMap() map[string]policy.Policy {
	m := make(map[string]policy.Policy, len(c.Policies))
	for _, p := range c.Policies {
		m[p.Name] = p
	}
	return m
}

// TokenSecret reads the secret from the environment.
func (c *Config) TokenSecret() ([]byte, error) {
	s := os.Getenv(c.TokenSecretEnv)
	if len(s) < 32 {
		return nil, fmt.Errorf("set %s to a random secret of at least 32 characters (try: openssl rand -hex 32)", c.TokenSecretEnv)
	}
	return []byte(s), nil
}

// DatabaseURL reads the Postgres URL from the environment ("" = file mode).
func (c *Config) DatabaseURL() string { return os.Getenv(c.DatabaseURLEnv) }

// AdminToken reads the admin API token. "" means the admin API is off.
func (c *Config) AdminToken() (string, error) {
	t := os.Getenv(c.AdminTokenEnv)
	if t != "" && len(t) < 32 {
		return "", fmt.Errorf("%s must be at least 32 characters (try: openssl rand -hex 32)", c.AdminTokenEnv)
	}
	return t, nil
}

// WebhookSecrets reads each webhook's signing key, in order. A secret in the
// Standard Webhooks form, "whsec_" followed by base64, is decoded so that
// receivers using a Standard Webhooks library verify with the same string.
// Any other value is used as raw bytes.
func (c *Config) WebhookSecrets() ([][]byte, error) {
	out := make([][]byte, len(c.Webhooks))
	for i, w := range c.Webhooks {
		key, err := webhookKey(os.Getenv(w.SecretEnv))
		if err != nil {
			return nil, fmt.Errorf("%s (the signing secret for %s): %w", w.SecretEnv, w.URL, err)
		}
		out[i] = key
	}
	return out, nil
}

func webhookKey(s string) ([]byte, error) {
	if rest, ok := strings.CutPrefix(s, "whsec_"); ok {
		key, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return nil, errors.New(`text after "whsec_" must be base64 (try: echo whsec_$(openssl rand -base64 32))`)
		}
		if len(key) < 24 {
			return nil, errors.New("must decode to at least 24 bytes")
		}
		return key, nil
	}
	if len(s) < 24 {
		return nil, errors.New("set it to at least 24 characters (try: echo whsec_$(openssl rand -base64 32))")
	}
	return []byte(s), nil
}

// FairPlayCredentials reads the default tenant's FairPlay credentials from
// the files in the fairplay section. It returns nil when none are configured.
func (c *Config) FairPlayCredentials() (*fairplay.Credentials, error) {
	fp := c.FairPlay
	if fp == nil || fp.CertificateFile == "" {
		return nil, nil
	}
	cred := &fairplay.Credentials{EncryptionScheme: fp.EncryptionScheme}
	files := []struct {
		path string
		dst  *[]byte
	}{
		{fp.CertificateFile, &cred.Certificate},
		{fp.PrivateKey1024File, &cred.PrivateKey1024},
		{fp.PrivateKey2048File, &cred.PrivateKey2048},
		{fp.ProvisioningDataFile, &cred.ProvisioningData},
	}
	for _, f := range files {
		if f.path == "" {
			continue
		}
		b, err := os.ReadFile(f.path)
		if err != nil {
			return nil, fmt.Errorf("config: fairplay: %w", err)
		}
		*f.dst = b
	}
	if fp.ASKEnv != "" {
		ask, err := hex.DecodeString(strings.TrimSpace(os.Getenv(fp.ASKEnv)))
		if err != nil {
			return nil, fmt.Errorf("config: fairplay: %s must hold the ASk as hex", fp.ASKEnv)
		}
		cred.ASK = ask
	}
	if _, err := cred.Validate(); err != nil {
		return nil, fmt.Errorf("config: fairplay: %w", err)
	}
	return cred, nil
}
