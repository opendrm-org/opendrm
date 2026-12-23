package license

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/opendrm-org/opendrm/internal/fairplay"
	"github.com/opendrm-org/opendrm/internal/fairplay/fairplaytest"
	"github.com/opendrm-org/opendrm/internal/keystore"
)

func withFairPlay(t *testing.T) (*fixture, *fairplaytest.KSM, *fairplay.Credentials) {
	f := newFixture(t)
	ksm := fairplaytest.NewKSM(t)
	creds := fairplaytest.Credentials(t)
	f.svc.FairPlay = ksm.Client()
	f.svc.FairPlayLease = 2 * time.Hour
	f.tenant.FairPlay = fairplay.Static{Credentials: creds}
	return f, ksm, creds
}

func (f *fixture) fairPlay(t *testing.T, tok, query, contentType string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	req, _ := http.NewRequest("POST", f.srv.URL+"/v1/license/fairplay"+query, bytes.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, out
}

func wantCKC(t *testing.T, got []byte, spc string, key [16]byte) {
	t.Helper()
	want := "ckc:" + spc + ":" + strings.ToUpper(hex.EncodeToString(key[:]))
	if string(got) != want {
		t.Fatalf("ckc %q, want %q", got, want)
	}
}

func TestFairPlayRequestShapes(t *testing.T) {
	f, ksm, _ := withFairPlay(t)
	spc := "spc-from-device"
	b64 := base64.StdEncoding.EncodeToString([]byte(spc))
	skd := "skd://" + f.hd.KID.String()

	// Raw SPC body, key named on the URL: raw CKC back.
	status, h, body := f.fairPlay(t, f.token(t, nil), "?kid="+f.hd.KID.String(), "application/octet-stream", []byte(spc))
	if status != 200 || h.Get("Content-Type") != "application/octet-stream" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("raw: %d %v %s", status, h, body)
	}
	wantCKC(t, body, spc, f.hd.Key)

	// JSON with an skd:// URI.
	j, _ := json.Marshal(map[string]string{"spc": b64, "uri": skd})
	status, _, body = f.fairPlay(t, f.token(t, nil), "", "application/json", j)
	var jr struct{ CKC string }
	json.Unmarshal(body, &jr)
	ckc, _ := base64.StdEncoding.DecodeString(jr.CKC)
	if status != 200 {
		t.Fatalf("json: %d %s", status, body)
	}
	wantCKC(t, ckc, spc, f.hd.Key)

	// Apple's Safari sample protocol, sent as a form content type.
	a, _ := json.Marshal(map[string]any{"fairplay-streaming-request": map[string]any{"version": 1,
		"streaming-keys": []map[string]any{{"id": 7, "uri": skd, "spc": b64}}}})
	status, _, body = f.fairPlay(t, f.token(t, nil), "", "application/x-www-form-urlencoded", a)
	var ar struct {
		R struct {
			Keys []struct {
				ID  int
				CKC string
			} `json:"streaming-keys"`
		} `json:"fairplay-streaming-response"`
	}
	json.Unmarshal(body, &ar)
	if status != 200 || len(ar.R.Keys) != 1 || ar.R.Keys[0].ID != 7 {
		t.Fatalf("apple: %d %s", status, body)
	}
	ckc, _ = base64.StdEncoding.DecodeString(ar.R.Keys[0].CKC)
	wantCKC(t, ckc, spc, f.hd.Key)

	// spc= form with unescaped base64; answer in <ckc> tags.
	form := "spc=" + b64 + "&assetId=" + f.sd.KID.String()
	status, _, body = f.fairPlay(t, f.token(t, nil), "", "application/x-www-form-urlencoded", []byte(form))
	s := string(body)
	if status != 200 || !strings.HasPrefix(s, "<ckc>") || !strings.HasSuffix(s, "</ckc>") {
		t.Fatalf("form: %d %s", status, body)
	}
	ckc, _ = base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(s, "<ckc>"), "</ckc>"))
	wantCKC(t, ckc, spc, f.sd.Key)

	// No key named: openDRM reads the asset id from the SPC first.
	ksm.AssetID = skd
	status, _, body = f.fairPlay(t, f.token(t, nil), "", "", []byte(spc))
	if status != 200 {
		t.Fatalf("asset id from spc: %d %s", status, body)
	}
	wantCKC(t, body, spc, f.hd.Key)
	calls := ksm.Calls()
	if calls[len(calls)-2].Operation != "get-client-info" {
		t.Fatalf("calls %+v", calls)
	}

	// The asset info the KSM got for the hardware-only 1080p key.
	last := calls[len(calls)-1].Asset
	if last["content-type"] != "hd" || last["hdcp-type"] != float64(0) || last["lease-duration"] != float64(7200) ||
		last["content-iv"] != strings.ToUpper(hex.EncodeToString(f.hd.KID[:])) {
		t.Fatalf("asset %+v", last)
	}
}

func TestFairPlayAuthorisation(t *testing.T) {
	f, ksm, _ := withFairPlay(t)
	q := "?kid=" + f.hd.KID.String()

	// The same pipeline as every other system.
	status, _, body := f.fairPlay(t, f.token(t, map[string]any{"plan": "free"}), q, "", []byte("spc"))
	if status != 403 || !strings.Contains(string(body), "not_entitled") {
		t.Fatalf("entitlement: %d %s", status, body)
	}
	status, _, body = f.fairPlay(t, "", q, "", []byte("spc"))
	if status != 401 {
		t.Fatalf("no token: %d %s", status, body)
	}
	// Without a token, nothing reaches the KSM, even when it would be asked for the asset id.
	before := len(ksm.Calls())
	if status, _, _ = f.fairPlay(t, "", "", "", []byte("spc")); status != 401 || len(ksm.Calls()) != before {
		t.Fatalf("anonymous request reached the KSM: %d", status)
	}
	status, _, body = f.fairPlay(t, f.token(t, nil), "?kid=00000000000000000000000000000000", "", []byte("spc"))
	if status != 404 || !strings.Contains(string(body), "unknown_key") {
		t.Fatalf("unknown key: %d %s", status, body)
	}
	status, _, body = f.fairPlay(t, f.token(t, nil), "", "", nil)
	if status != 400 {
		t.Fatalf("empty: %d %s", status, body)
	}
	status, _, body = f.fairPlay(t, f.token(t, nil), "?kid=not-a-key", "", []byte("spc"))
	if status != 400 {
		t.Fatalf("bad kid: %d %s", status, body)
	}

	// A rejected SPC releases the stream slot it took.
	ksm.Status = -42583
	for i := 0; i < 3; i++ {
		status, _, body = f.fairPlay(t, f.token(t, map[string]any{"device": "ipad"}), q, "", []byte("bad"))
		if status != 400 || !strings.Contains(string(body), "invalid_spc") {
			t.Fatalf("rejected spc: %d %s", status, body)
		}
	}
	if n := len(f.tenant.Streams.Active("user_8812", f.now)); n != 0 {
		t.Fatalf("%d stream slots leaked", n)
	}
}

func TestFairPlayNotSetUp(t *testing.T) {
	f := newFixture(t)
	q := "?kid=" + f.hd.KID.String()
	status, _, body := f.fairPlay(t, f.token(t, nil), q, "", []byte("spc"))
	if status != 501 || !strings.Contains(string(body), "fairplay_unavailable") {
		t.Fatalf("no KSM: %d %s", status, body)
	}
	f.svc.FairPlay = fairplaytest.NewKSM(t).Client()
	status, _, body = f.fairPlay(t, f.token(t, nil), q, "", []byte("spc"))
	if status != 501 {
		t.Fatalf("no credentials: %d %s", status, body)
	}
	f.tenant.FairPlay = fairplay.Static{}
	if status, _, _ = f.fairPlay(t, f.token(t, nil), q, "", []byte("spc")); status != 501 {
		t.Fatalf("empty static: %d", status)
	}
}

func TestFairPlayCertificate(t *testing.T) {
	f, _, creds := withFairPlay(t)
	res, err := http.Get(f.srv.URL + "/v1/fairplay/certificate")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !bytes.Equal(got, creds.Certificate) || res.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("certificate: %d %v", res.StatusCode, res.Header)
	}
}

func TestHDCPFor(t *testing.T) {
	for _, c := range []struct {
		track string
		hw    bool
		want  int
	}{{"audio", false, -1}, {"480p", false, -1}, {"480p", true, 0}, {"720p", false, 0}, {"1080p", true, 0}, {"2160p", false, 1}} {
		if got := hdcpFor(keystore.ContentKey{Track: c.track, RequiresHardware: c.hw}); got != c.want {
			t.Errorf("%s hw=%v: %d, want %d", c.track, c.hw, got, c.want)
		}
	}
}

func TestParseAssetKID(t *testing.T) {
	want := "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	for _, in := range []string{want, "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "skd://" + want, "SKD://" + want + "?x=1",
		"skd://drm.example.com/" + want} {
		kid, err := parseAssetKID(in)
		if err != nil || kid.String() != want {
			t.Errorf("%q: %v %v", in, kid, err)
		}
	}
	if _, err := parseAssetKID("skd://twelve"); err == nil {
		t.Error("accepted skd://twelve")
	}
}
