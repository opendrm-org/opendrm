package license

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opendrm-org/opendrm/internal/fairplay"
)

// TestFairPlayAppleKSM runs openDRM against Apple's own Key Server Module
// and the sample SPCs that ship with the FairPlay Streaming Server SDK.
// Apple's SDK can't be redistributed, so the test runs only when you point
// it at a running KSM and an unpacked SDK:
//
//	OPENDRM_TEST_FPS_KSM_URL=http://127.0.0.1:8080/fps
//	OPENDRM_TEST_FPS_SDK=/path/to/FairPlay_Streaming_Server_SDK_27
func TestFairPlayAppleKSM(t *testing.T) {
	ksmURL, sdk := os.Getenv("OPENDRM_TEST_FPS_KSM_URL"), os.Getenv("OPENDRM_TEST_FPS_SDK")
	if ksmURL == "" || sdk == "" {
		t.Skip("set OPENDRM_TEST_FPS_KSM_URL and OPENDRM_TEST_FPS_SDK to test against Apple's KSM")
	}
	creds, spc := appleSample(t, filepath.Join(sdk, "Test_Inputs/iOS/spc_ios_hd_lease_2048_with_cert_inline2.json"))
	info, err := creds.Validate()
	if err != nil {
		t.Fatalf("Apple's test credentials don't validate: %v", err)
	}
	t.Logf("certificate %q, expires %s", info.Subject, info.NotAfter.Format("2006-01-02"))

	f := newFixture(t)
	f.svc.FairPlay = &fairplay.Client{URL: ksmURL}
	f.tenant.FairPlay = fairplay.Static{Credentials: creds}

	// A real SPC through openDRM's endpoint gives a real CKC.
	status, _, ckc := f.fairPlay(t, f.token(t, nil), "?kid="+f.hd.KID.String(), "application/octet-stream", spc)
	if status != 200 || len(ckc) < 100 {
		t.Fatalf("CKC: %d %q", status, ckc[:min(len(ckc), 200)])
	}
	t.Logf("CKC of %d bytes", len(ckc))

	// Apple's sample protocol, as the Safari sample player sends it.
	body, _ := json.Marshal(map[string]any{"fairplay-streaming-request": map[string]any{"version": 1,
		"streaming-keys": []map[string]any{{"id": 1, "uri": "skd://" + f.sd.KID.String(), "spc": base64.StdEncoding.EncodeToString(spc)}}}})
	status, _, out := f.fairPlay(t, f.token(t, nil), "", "application/x-www-form-urlencoded", body)
	if status != 200 || !strings.Contains(string(out), `"ckc"`) {
		t.Fatalf("sample protocol: %d %s", status, out)
	}

	// With no key named, openDRM asks the KSM which asset the SPC is for.
	// Apple's samples ask for asset "twelve", which is not a key ID.
	status, _, out = f.fairPlay(t, f.token(t, nil), "", "", spc)
	if status != 400 || !strings.Contains(string(out), "skd://") {
		t.Fatalf("asset id from SPC: %d %s", status, out)
	}

	// A corrupted SPC is refused by the KSM, and the stream slot is released.
	bad := append([]byte(nil), spc...)
	for i := 200; i < 260; i++ {
		bad[i] ^= 0xFF
	}
	status, _, out = f.fairPlay(t, f.token(t, map[string]any{"device": "ipad"}), "?kid="+f.hd.KID.String(), "", bad)
	if status != 400 || !strings.Contains(string(out), "invalid_spc") {
		t.Fatalf("corrupted SPC: %d %s", status, out)
	}
	if n := len(f.tenant.Streams.Active("user_8812", f.now)); n != 1 {
		t.Fatalf("%d live streams, want 1 (the corrupted request must not hold a slot)", n)
	}
}

func appleSample(t *testing.T, path string) (*fairplay.Credentials, []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		R struct {
			Create []struct {
				SPC   string `json:"spc"`
				Certs []struct {
					Certificate string `json:"certificate"`
					K1024       string `json:"1024-private-key"`
					K2048       string `json:"2048-private-key"`
					Prov        string `json:"provisioning-data"`
				} `json:"certificates"`
			} `json:"create-ckc"`
		} `json:"fairplay-streaming-request"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	c := in.R.Create[0]
	cert, _ := base64.StdEncoding.DecodeString(c.Certs[0].Certificate)
	prov, _ := base64.StdEncoding.DecodeString(c.Certs[0].Prov)
	spc, _ := base64.StdEncoding.DecodeString(c.SPC)
	return &fairplay.Credentials{Certificate: cert, PrivateKey1024: []byte(c.Certs[0].K1024),
		PrivateKey2048: []byte(c.Certs[0].K2048), ProvisioningData: prov}, spc
}
