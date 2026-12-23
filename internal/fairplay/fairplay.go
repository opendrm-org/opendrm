// Package fairplay talks to an Apple FairPlay Streaming Key Server Module
// (KSM) and holds the credentials it needs.
//
// openDRM does not contain FairPlay cryptography. Apple ships it, with a
// reference HTTP server, in the FairPlay Streaming Server SDK, which each
// operator downloads from their own Apple Developer account. openDRM runs the
// authorisation (token, policy, streams), looks up the content key, and asks
// the KSM to wrap it into a CKC for the device. Credentials travel with each
// request, so one KSM serves every tenant and stores nothing.
//
// The KSM receives private keys and content keys in its requests: run it on
// localhost or a private network only, never on a public address.
package fairplay

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Credentials are one FairPlay Streaming certificate bundle and its keys:
// the contents of the fps_bundle.zip Apple issues, plus the private keys the
// operator generated for the certificate signing requests.
type Credentials struct {
	// Certificate is fps_certificate.bin. Players fetch it before their
	// first license request; it is not secret.
	Certificate []byte `json:"certificate"`
	// PrivateKey1024 and PrivateKey2048 are PEM-encoded RSA keys.
	PrivateKey1024 []byte `json:"private_key_1024"`
	PrivateKey2048 []byte `json:"private_key_2048,omitempty"`
	// ProvisioningData is provisioning_data.bin (SDK 5 and later).
	ProvisioningData []byte `json:"provisioning_data,omitempty"`
	// ASK is the 16-byte Application Secret Key of SDK 4 credentials, which
	// have no provisioning data.
	ASK []byte `json:"ask,omitempty"`
	// EncryptionScheme is how the operator's packager encrypted the HLS
	// segments: "cbcs" (fMP4, the default) or "cbc-ts" (MPEG-2 TS).
	EncryptionScheme string `json:"encryption_scheme,omitempty"`
}

// Info describes credentials without their secrets.
type Info struct {
	Subject          string    `json:"subject"`
	NotAfter         time.Time `json:"not_after"`
	CertificateSHA1  string    `json:"certificate_sha1"`
	Has2048          bool      `json:"has_2048_key"`
	HasProvisioning  bool      `json:"has_provisioning_data"`
	Legacy           bool      `json:"legacy_sdk4"`
	EncryptionScheme string    `json:"encryption_scheme"`
}

// Schemes the KSM understands.
const (
	SchemeCBCS  = "cbcs"
	SchemeCBCTS = "cbc-ts"
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("invalid FairPlay credentials")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Validate checks the credentials hang together and returns their Info. It
// does not contact Apple: a certificate that Apple revoked still validates.
func (c *Credentials) Validate() (Info, error) {
	if c.EncryptionScheme == "" {
		c.EncryptionScheme = SchemeCBCS
	}
	if c.EncryptionScheme != SchemeCBCS && c.EncryptionScheme != SchemeCBCTS {
		return Info{}, invalid("encryption_scheme must be %q or %q", SchemeCBCS, SchemeCBCTS)
	}
	cert, err := firstCertificate(c.Certificate)
	if err != nil {
		return Info{}, invalid("certificate: %v", err)
	}
	k1024, err := rsaKey(c.PrivateKey1024)
	if err != nil {
		return Info{}, invalid("private_key_1024: %v", err)
	}
	if k1024.N.BitLen() != 1024 {
		return Info{}, invalid("private_key_1024 is a %d-bit key", k1024.N.BitLen())
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.Cmp(k1024.N) != 0 {
		return Info{}, invalid("private_key_1024 does not match the certificate")
	}
	info := Info{
		Subject:          cert.Subject.CommonName,
		NotAfter:         cert.NotAfter,
		EncryptionScheme: c.EncryptionScheme,
		HasProvisioning:  len(c.ProvisioningData) > 0,
		Has2048:          len(c.PrivateKey2048) > 0,
	}
	sum := sha1.Sum(c.Certificate)
	info.CertificateSHA1 = hex.EncodeToString(sum[:])
	if info.Has2048 {
		k, err := rsaKey(c.PrivateKey2048)
		if err != nil {
			return Info{}, invalid("private_key_2048: %v", err)
		}
		if k.N.BitLen() != 2048 {
			return Info{}, invalid("private_key_2048 is a %d-bit key", k.N.BitLen())
		}
	}
	switch {
	case len(c.ASK) > 0:
		if len(c.ASK) != 16 {
			return Info{}, invalid("ask must be 16 bytes")
		}
		if info.HasProvisioning || info.Has2048 {
			return Info{}, invalid("ask is only for SDK 4 credentials, which have no provisioning data or 2048-bit key")
		}
		info.Legacy = true
	case !info.HasProvisioning || !info.Has2048:
		return Info{}, invalid("SDK 5 and later credentials need private_key_2048 and provisioning_data")
	}
	return info, nil
}

// firstCertificate parses the first DER certificate in raw. Apple's
// fps_certificate.bin may carry more data after it.
func firstCertificate(raw []byte) (*x509.Certificate, error) {
	if len(raw) == 0 {
		return nil, errors.New("missing")
	}
	var first asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &first); err != nil {
		return nil, errors.New("not a DER certificate (upload fps_certificate.bin from the bundle)")
	}
	return x509.ParseCertificate(first.FullBytes)
}

func rsaKey(raw []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("not an RSA private key")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return rk, nil
}

// Source gives a tenant's credentials. FairPlayCredentials returns
// ErrNotConfigured when the tenant has none.
type Source interface {
	FairPlayCredentials(ctx context.Context) (*Credentials, error)
}

// ErrNotConfigured means the tenant has not uploaded FairPlay credentials.
var ErrNotConfigured = errors.New("FairPlay is not set up for this service")

// Static is a Source with fixed credentials (file mode).
type Static struct{ Credentials *Credentials }

func (s Static) FairPlayCredentials(context.Context) (*Credentials, error) {
	if s.Credentials == nil {
		return nil, ErrNotConfigured
	}
	return s.Credentials, nil
}

// Asset is what the KSM needs to know about the key it wraps.
type Asset struct {
	Key [16]byte
	IV  [16]byte
	// ContentType is "audio", "sd", "hd" or "uhd".
	ContentType string
	// HDCP is -1 (none), 0 (Type 0) or 1 (Type 1).
	HDCP  int
	Lease time.Duration
}

// Result is the KSM's answer for one SPC.
type Result struct {
	CKC []byte
	// AssetID is the content identifier inside the SPC, as the player gave
	// it (for HLS, the part of the skd:// URI the app passed).
	AssetID       string
	SecurityLevel string
}

// KSMError is a non-zero status from the KSM, which means it rejected the
// SPC (corrupt, for other credentials, or from an unsupported device).
type KSMError struct{ Status int }

func (e *KSMError) Error() string {
	return fmt.Sprintf("FairPlay KSM rejected the request (status %d)", e.Status)
}

// Client calls a KSM over HTTP.
type Client struct {
	// URL of the KSM's operations endpoint, e.g. http://127.0.0.1:8090/fps.
	URL  string
	HTTP *http.Client
}

type wireCert struct {
	Certificate      string `json:"certificate"`
	PrivateKey1024   string `json:"1024-private-key"`
	PrivateKey2048   string `json:"2048-private-key,omitempty"`
	ProvisioningData string `json:"provisioning-data,omitempty"`
	ASK              string `json:"ask,omitempty"`
}

type wireAsset struct {
	ContentKey       string `json:"content-key"`
	ContentIV        string `json:"content-iv"`
	ContentType      string `json:"content-type"`
	EncryptionScheme string `json:"encryption-scheme"`
	HDCPType         int    `json:"hdcp-type"`
	LeaseDuration    int    `json:"lease-duration"`
}

type wireOp struct {
	ID           int         `json:"id"`
	SPC          string      `json:"spc"`
	AssetInfo    []wireAsset `json:"asset-info,omitempty"`
	Certificates []wireCert  `json:"certificates"`
}

type wireResult struct {
	ID            int    `json:"id"`
	Status        int    `json:"status"`
	CKC           string `json:"ckc"`
	AssetID       string `json:"asset-id"`
	SecurityLevel string `json:"security-level"`
}

func (c *Credentials) wire() wireCert {
	w := wireCert{
		Certificate:    base64.StdEncoding.EncodeToString(c.Certificate),
		PrivateKey1024: string(bytes.TrimSpace(c.PrivateKey1024)),
	}
	if len(c.PrivateKey2048) > 0 {
		w.PrivateKey2048 = string(bytes.TrimSpace(c.PrivateKey2048))
	}
	if len(c.ProvisioningData) > 0 {
		w.ProvisioningData = base64.StdEncoding.EncodeToString(c.ProvisioningData)
	}
	if len(c.ASK) > 0 {
		w.ASK = strings.ToUpper(hex.EncodeToString(c.ASK))
	}
	return w
}

// CreateCKC asks the KSM for a CKC that releases asset to the device that
// made spc.
func (cl *Client) CreateCKC(ctx context.Context, creds *Credentials, spc []byte, asset Asset) (Result, error) {
	scheme := creds.EncryptionScheme
	if scheme == "" {
		scheme = SchemeCBCS
	}
	op := wireOp{ID: 1, SPC: base64.StdEncoding.EncodeToString(spc), Certificates: []wireCert{creds.wire()},
		AssetInfo: []wireAsset{{
			ContentKey:       strings.ToUpper(hex.EncodeToString(asset.Key[:])),
			ContentIV:        strings.ToUpper(hex.EncodeToString(asset.IV[:])),
			ContentType:      asset.ContentType,
			EncryptionScheme: scheme,
			HDCPType:         asset.HDCP,
			LeaseDuration:    int(asset.Lease.Seconds()),
		}}}
	res, err := cl.call(ctx, "create-ckc", op)
	if err != nil {
		return Result{}, err
	}
	ckc, err := base64.StdEncoding.DecodeString(res.CKC)
	if err != nil || len(ckc) == 0 {
		return Result{}, errors.New("FairPlay KSM returned no CKC")
	}
	return Result{CKC: ckc, AssetID: res.AssetID, SecurityLevel: res.SecurityLevel}, nil
}

// ClientInfo reads the SPC without releasing a key, to learn which asset the
// player asked for.
func (cl *Client) ClientInfo(ctx context.Context, creds *Credentials, spc []byte) (Result, error) {
	op := wireOp{ID: 1, SPC: base64.StdEncoding.EncodeToString(spc), Certificates: []wireCert{creds.wire()}}
	res, err := cl.call(ctx, "get-client-info", op)
	if err != nil {
		return Result{}, err
	}
	return Result{AssetID: res.AssetID, SecurityLevel: res.SecurityLevel}, nil
}

func (cl *Client) call(ctx context.Context, operation string, op wireOp) (wireResult, error) {
	body, err := json.Marshal(map[string]any{"fairplay-streaming-request": map[string]any{
		"version": 1, operation: []wireOp{op}}})
	if err != nil {
		return wireResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cl.URL, bytes.NewReader(body))
	if err != nil {
		return wireResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := cl.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return wireResult{}, fmt.Errorf("FairPlay KSM unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return wireResult{}, err
	}
	var out struct {
		Response map[string][]wireResult `json:"fairplay-streaming-response"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return wireResult{}, fmt.Errorf("FairPlay KSM answered %d with something that is not JSON", resp.StatusCode)
	}
	results := out.Response[operation]
	if len(results) == 0 {
		return wireResult{}, fmt.Errorf("FairPlay KSM answered %d without a result", resp.StatusCode)
	}
	if results[0].Status != 0 {
		return wireResult{}, &KSMError{Status: results[0].Status}
	}
	return results[0], nil
}

// ContentType maps a content key's track label to the KSM's content types.
func ContentType(track string) string {
	t := strings.ToLower(track)
	switch {
	case strings.Contains(t, "audio"):
		return "audio"
	case strings.Contains(t, "uhd"), strings.Contains(t, "2160"), strings.Contains(t, "4k"):
		return "uhd"
	case t == "sd", strings.HasPrefix(t, "sd-"), strings.Contains(t, "240"), strings.Contains(t, "360"),
		strings.Contains(t, "480"), strings.Contains(t, "540"), strings.Contains(t, "576"):
		return "sd"
	default:
		return "hd"
	}
}
