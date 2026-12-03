package gateway

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/guettli/podide/internal/sshca"
)

// DefaultCertTTL is how long a user certificate is valid. The tunnel also
// needs a valid API token, so revoking the token ends access before the
// certificate expires.
const DefaultCertTTL = 16 * time.Hour

type certRequest struct {
	PublicKey string `json:"publicKey"` // authorized_keys format
}

type certResponse struct {
	Certificate string `json:"certificate"` // authorized_keys format
	Principal   string `json:"principal"`
	ValidBefore int64  `json:"validBefore"` // Unix seconds
}

// signCert certifies the caller's public key for their own principal.
func (g *Gateway) signCert(w http.ResponseWriter, r *http.Request) {
	p, err := g.cfg.Auth.Authenticate(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "missing or invalid token; run podide login", "unauthenticated")
		return
	}
	var req certRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(req.PublicKey)))
	if err != nil {
		writeError(w, http.StatusBadRequest, "publicKey is not an OpenSSH public key", "")
		return
	}
	cert, err := g.cfg.CA.SignUser(pub, p.Owner, p.Name, g.cfg.CertTTL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error(), "")
		return
	}
	slog.InfoContext(r.Context(), "signed ssh certificate", "owner", p.Owner, "serial", cert.Serial, "fingerprint", ssh.FingerprintSHA256(pub))
	writeJSON(w, http.StatusOK, certResponse{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Principal:   sshca.OwnerPrincipal(p.Owner),
		ValidBefore: int64(cert.ValidBefore),
	})
}

// userCA serves the CA's public key, for workspace images and sshd setup.
func (g *Gateway) userCA(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, g.cfg.CA.PublicKey())
}
