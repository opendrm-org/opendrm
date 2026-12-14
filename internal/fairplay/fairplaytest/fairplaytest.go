// Package fairplaytest provides throwaway FairPlay credentials and a fake
// Key Server Module for tests. Nothing here talks to Apple.
package fairplaytest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/opendrm-org/opendrm/internal/fairplay"
)

// Credentials returns a self-signed certificate for a fresh 1024-bit key,
// a 2048-bit key and fake provisioning data. They validate, but Apple
// devices would reject them.
func Credentials(t testing.TB) *fairplay.Credentials {
	t.Helper()
	k1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	k2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "FairPlay Streaming: Test Operator"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k1024.PublicKey, k1024)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := func(k *rsa.PrivateKey) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	}
	return &fairplay.Credentials{
		Certificate:      der,
		PrivateKey1024:   pemKey(k1024),
		PrivateKey2048:   pemKey(k2048),
		ProvisioningData: []byte("provisioning-data-for-tests"),
	}
}

// Call is one request the fake KSM received.
type Call struct {
	Operation   string
	SPC         []byte
	Certificate []byte
	Asset       map[string]any
}

// KSM is a fake Key Server Module. Its CKC is "ckc:" followed by the SPC
// and the content key, so tests can see what was wrapped.
type KSM struct {
	*httptest.Server
	// Status, when non-zero, is returned instead of a CKC.
	Status int
	// AssetID is reported for every SPC.
	AssetID string

	mu    sync.Mutex
	calls []Call
}

// NewKSM starts a fake KSM; it stops when the test ends.
func NewKSM(t testing.TB) *KSM {
	k := &KSM{AssetID: "unknown"}
	k.Server = httptest.NewServer(http.HandlerFunc(k.serve))
	t.Cleanup(k.Close)
	return k
}

// Client returns a fairplay.Client for this KSM.
func (k *KSM) Client() *fairplay.Client { return &fairplay.Client{URL: k.URL + "/fps"} }

// Calls returns the requests received so far.
func (k *KSM) Calls() []Call {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]Call(nil), k.calls...)
}

func (k *KSM) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var req struct {
		R map[string]json.RawMessage `json:"fairplay-streaming-request"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	out := map[string]any{}
	for op, rawItems := range req.R {
		if op == "version" {
			continue
		}
		var items []struct {
			ID           int              `json:"id"`
			SPC          string           `json:"spc"`
			AssetInfo    []map[string]any `json:"asset-info"`
			Certificates []struct {
				Certificate string `json:"certificate"`
			} `json:"certificates"`
		}
		if err := json.Unmarshal(rawItems, &items); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		var results []map[string]any
		for _, it := range items {
			spc, _ := base64.StdEncoding.DecodeString(it.SPC)
			call := Call{Operation: op, SPC: spc}
			if len(it.Certificates) > 0 {
				call.Certificate, _ = base64.StdEncoding.DecodeString(it.Certificates[0].Certificate)
			}
			if len(it.AssetInfo) > 0 {
				call.Asset = it.AssetInfo[0]
			}
			k.mu.Lock()
			k.calls = append(k.calls, call)
			k.mu.Unlock()
			res := map[string]any{"id": it.ID, "status": k.Status, "asset-id": k.AssetID, "security-level": "main"}
			if op == "create-ckc" && k.Status == 0 {
				key, _ := call.Asset["content-key"].(string)
				res["ckc"] = base64.StdEncoding.EncodeToString(append(append([]byte("ckc:"), spc...), []byte(":"+key)...))
			}
			results = append(results, res)
		}
		out[op] = results
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"fairplay-streaming-response": out})
}
