package admin

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/opendrm-org/opendrm/internal/fairplay"
)

// fairPlayBody is the upload format. Binary files are base64; private keys
// are PEM text; the SDK 4 ASk is hex.
type fairPlayBody struct {
	Certificate      string `json:"certificate"`
	PrivateKey1024   string `json:"private_key_1024"`
	PrivateKey2048   string `json:"private_key_2048"`
	ProvisioningData string `json:"provisioning_data"`
	ASK              string `json:"ask"`
	EncryptionScheme string `json:"encryption_scheme"`
}

func (b fairPlayBody) credentials() (fairplay.Credentials, string) {
	c := fairplay.Credentials{
		PrivateKey1024:   []byte(b.PrivateKey1024),
		PrivateKey2048:   []byte(b.PrivateKey2048),
		EncryptionScheme: b.EncryptionScheme,
	}
	var err error
	if c.Certificate, err = base64.StdEncoding.DecodeString(strings.TrimSpace(b.Certificate)); err != nil {
		return c, "certificate must be base64 (the bytes of fps_certificate.bin)"
	}
	if b.ProvisioningData != "" {
		if c.ProvisioningData, err = base64.StdEncoding.DecodeString(strings.TrimSpace(b.ProvisioningData)); err != nil {
			return c, "provisioning_data must be base64 (the bytes of provisioning_data.bin)"
		}
	}
	if b.ASK != "" {
		if c.ASK, err = hex.DecodeString(strings.TrimSpace(b.ASK)); err != nil {
			return c, "ask must be 32 hex characters"
		}
	}
	return c, ""
}

func (a *API) getFairPlay(w http.ResponseWriter, r *http.Request) {
	info, err := a.Tenants.FairPlayInfo(r.Context(), r.PathValue("id"))
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	reply(w, http.StatusOK, info)
}

func (a *API) putFairPlay(w http.ResponseWriter, r *http.Request) {
	var b fairPlayBody
	if !decode(w, r, &b) {
		return
	}
	c, msg := b.credentials()
	if msg != "" {
		fail(w, http.StatusBadRequest, "invalid", msg)
		return
	}
	id := r.PathValue("id")
	info, err := a.Tenants.PutFairPlay(r.Context(), id, c)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	a.forget(id)
	reply(w, http.StatusOK, info)
}

func (a *API) deleteFairPlay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := a.Tenants.DeleteFairPlay(r.Context(), id)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	a.forget(id)
	w.WriteHeader(http.StatusNoContent)
}
