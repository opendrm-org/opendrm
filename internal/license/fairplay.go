package license

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/keystore"
	"github.com/opendrm-org/opendrm/internal/policy"
	"github.com/opendrm-org/opendrm/internal/token"
)

// DefaultFairPlayLease is how long a FairPlay key stays usable after the
// device asked for it, when the Service sets no FairPlayLease.
const DefaultFairPlayLease = 12 * time.Hour

// fpRequest is a FairPlay license request in any of the shapes players send.
type fpRequest struct {
	spc []byte
	// kid as the request names it (a KID or an skd:// URI); may be empty.
	kid string
	// form decides the response shape.
	form fpForm
	id   int
}

type fpForm int

const (
	fpRaw   fpForm = iota // body is the SPC; answer with the raw CKC
	fpJSON                // {"spc": "..."}; answer {"ckc": "..."}
	fpApple               // Apple's sample protocol; answer in kind
	fpPost                // spc=...; answer with base64 CKC in <ckc> tags
)

// parseFairPlay accepts:
//
//   - the raw SPC bytes as the body (AVContentKeySession apps),
//   - JSON {"spc": base64, "kid" or "uri": optional},
//   - Apple's sample format {"fairplay-streaming-request": {"streaming-keys": [{"id", "uri", "spc"}]}}
//     (the Safari sample sends it as application/x-www-form-urlencoded),
//   - a form spc=base64&kid= (or assetId=, uri=).
//
// The key can also be named with ?kid= or ?uri= on the URL.
func parseFairPlay(r *http.Request) (*fpRequest, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	req := &fpRequest{}
	switch {
	case len(trimmed) == 0:
		return nil, errors.New("the request has no SPC")
	case trimmed[0] == '{':
		var j struct {
			SPC     string `json:"spc"`
			KID     string `json:"kid"`
			URI     string `json:"uri"`
			AssetID string `json:"asset_id"`
			Apple   *struct {
				Keys []struct {
					ID  int    `json:"id"`
					URI string `json:"uri"`
					SPC string `json:"spc"`
				} `json:"streaming-keys"`
			} `json:"fairplay-streaming-request"`
		}
		if err := json.Unmarshal(trimmed, &j); err != nil {
			return nil, errors.New("the request is not valid JSON")
		}
		if j.Apple != nil {
			if len(j.Apple.Keys) == 0 {
				return nil, errors.New("streaming-keys is empty")
			}
			k := j.Apple.Keys[0]
			req.form, req.id, req.kid = fpApple, k.ID, k.URI
			if req.spc, err = decodeB64(k.SPC); err != nil {
				return nil, err
			}
			break
		}
		req.form, req.kid = fpJSON, firstNonEmpty(j.KID, j.URI, j.AssetID)
		if req.spc, err = decodeB64(j.SPC); err != nil {
			return nil, err
		}
	case bytes.HasPrefix(trimmed, []byte("spc=")):
		v, err := url.ParseQuery(string(trimmed))
		if err != nil {
			return nil, errors.New("the form could not be read")
		}
		req.form, req.kid = fpPost, firstNonEmpty(v.Get("kid"), v.Get("uri"), v.Get("assetId"))
		// "+" in unescaped base64 arrives as a space.
		if req.spc, err = decodeB64(strings.ReplaceAll(v.Get("spc"), " ", "+")); err != nil {
			return nil, err
		}
	default:
		req.form, req.spc = fpRaw, body
	}
	if req.kid == "" {
		q := r.URL.Query()
		req.kid = firstNonEmpty(q.Get("kid"), q.Get("uri"))
	}
	if len(req.spc) == 0 {
		return nil, errors.New("the request has no SPC")
	}
	return req, nil
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, errors.New("spc is not base64")
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// parseAssetKID reads a KID from what a player names its key by: a KID in
// any form ParseKeyID accepts, or an skd:// URI whose host or last path
// segment is one.
func parseAssetKID(s string) (keystore.KeyID, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 6 && strings.EqualFold(s[:6], "skd://") {
		s = s[6:]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.Trim(s, "/")
	if kid, err := keystore.ParseKeyID(s); err == nil {
		return kid, nil
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return keystore.ParseKeyID(s[i+1:])
	}
	return keystore.KeyID{}, errors.New("the key could not be read from " + s)
}

func (s *Service) fairPlayLease() time.Duration {
	if s.FairPlayLease > 0 {
		return s.FairPlayLease
	}
	return DefaultFairPlayLease
}

// fairPlayCredentials loads the tenant's credentials or explains why not.
func (s *Service) fairPlayCredentials(r *http.Request, t *Tenant) (*fairplay.Credentials, *denial) {
	if s.FairPlay == nil {
		return nil, &denial{Status: http.StatusNotImplemented, Reason: policy.ReasonFairPlayUnavailable}
	}
	if t.FairPlay == nil {
		return nil, &denial{Status: http.StatusNotImplemented, Reason: policy.ReasonFairPlayUnavailable}
	}
	creds, err := t.FairPlay.FairPlayCredentials(r.Context())
	if errors.Is(err, fairplay.ErrNotConfigured) {
		return nil, &denial{Status: http.StatusNotImplemented, Reason: policy.ReasonFairPlayUnavailable}
	}
	if err != nil {
		s.Log.Error("fairplay credentials failed", "tenant", t.ID, "err", err)
		return nil, &denial{Status: http.StatusInternalServerError, Reason: "internal_error"}
	}
	return creds, nil
}

// fairPlayCertificate serves the tenant's FairPlay certificate, which players
// fetch before their first license request.
func (s *Service) fairPlayCertificate(w http.ResponseWriter, r *http.Request) {
	t, d := s.tenant(r)
	var creds *fairplay.Credentials
	if d == nil {
		creds, d = s.fairPlayCredentials(r, t)
	}
	if d != nil {
		s.deny(w, r, nil, "fairplay", d)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	w.Write(creds.Certificate)
}

// fairPlay answers an SPC with a CKC. The authorisation is the same as for
// every other system; FairPlay counts as hardware-backed, so it may receive
// hardware-only keys.
func (s *Service) fairPlay(w http.ResponseWriter, r *http.Request) {
	req, err := parseFairPlay(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"granted": false, "reason": "bad_request", "message": err.Error()})
		return
	}
	t, d := s.tenant(r)
	if d == nil {
		// Check the token before anything reaches the KSM, so anonymous
		// requests can't make it work. authorize checks it again with the key.
		if _, err := token.Verify(t.TokenSecret, bearer(r), s.Now(), s.TokenLeeway); errors.Is(err, token.ErrExpired) {
			d = &denial{Status: http.StatusUnauthorized, Reason: policy.ReasonTokenExpired}
		} else if err != nil {
			d = &denial{Status: http.StatusUnauthorized, Reason: policy.ReasonInvalidToken}
		}
	}
	var creds *fairplay.Credentials
	if d == nil {
		creds, d = s.fairPlayCredentials(r, t)
	}
	if d != nil {
		s.deny(w, r, t, "fairplay", d)
		return
	}

	// Which key: named by the request, or read from the SPC.
	if req.kid == "" {
		info, err := s.FairPlay.ClientInfo(r.Context(), creds, req.spc)
		if d := s.ksmDenial(t, err); d != nil {
			s.deny(w, r, t, "fairplay", d)
			return
		}
		req.kid = info.AssetID
	}
	kid, err := parseAssetKID(req.kid)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"granted": false, "reason": "bad_request",
			"message": "Name the content key with kid, or use skd://<key id> as the key URI."})
		return
	}

	g, d := s.authorize(r, t, []keystore.KeyID{kid}, false)
	if d != nil {
		s.deny(w, r, t, "fairplay", d)
		return
	}
	ck := g.keys[0]
	asset := fairplay.Asset{Key: ck.Key, IV: [16]byte(ck.KID), ContentType: fairplay.ContentType(ck.Track),
		HDCP: hdcpFor(ck), Lease: s.fairPlayLease()}
	res, err := s.FairPlay.CreateCKC(r.Context(), creds, req.spc, asset)
	if d := s.ksmDenial(t, err); d != nil {
		device := g.claims.Device
		if device == "" {
			device = "default"
		}
		t.Streams.Release(g.claims.Subject, device)
		s.deny(w, r, t, "fairplay", d)
		return
	}
	s.granted(r, t, "fairplay", g)
	w.Header().Set("Cache-Control", "no-store")
	ckc := base64.StdEncoding.EncodeToString(res.CKC)
	switch req.form {
	case fpJSON:
		writeJSON(w, http.StatusOK, map[string]any{"ckc": ckc})
	case fpApple:
		writeJSON(w, http.StatusOK, map[string]any{"fairplay-streaming-response": map[string]any{
			"streaming-keys": []map[string]any{{"id": req.id, "uri": req.kid, "status": 0, "ckc": ckc}}}})
	case fpPost:
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "<ckc>"+ckc+"</ckc>")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(res.CKC)
	}
}

// hdcpFor picks the output protection. Apple's KSM refuses HD without HDCP,
// so HD gets Type 0 and UHD Type 1; SD and audio get none unless the key is
// hardware-only.
func hdcpFor(ck keystore.ContentKey) int {
	switch ct := fairplay.ContentType(ck.Track); {
	case ct == "uhd":
		return 1
	case ct == "hd" || ck.RequiresHardware:
		return 0
	default:
		return -1
	}
}

func (s *Service) ksmDenial(t *Tenant, err error) *denial {
	if err == nil {
		return nil
	}
	var ke *fairplay.KSMError
	if errors.As(err, &ke) {
		return &denial{Status: http.StatusBadRequest, Reason: policy.ReasonInvalidSPC, Detail: map[string]any{"ksm_status": ke.Status}}
	}
	s.Log.Error("fairplay KSM failed", "tenant", t.ID, "err", err)
	return &denial{Status: http.StatusBadGateway, Reason: "internal_error"}
}
