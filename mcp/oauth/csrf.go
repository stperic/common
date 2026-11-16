package oauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

func (s *Server[B]) csrf(w http.ResponseWriter, r *http.Request) string {
	session, _ := cookieValue(r, s.opts.Browser.SessionCookie)
	if raw, err := cookieValue(r, s.opts.Browser.CSRFCookie); err == nil && s.validCSRFProof(raw, session) {
		s.cookie(w, s.opts.Browser.CSRFCookie, raw, 0)
		return raw
	}
	return s.rotateCSRF(w, session)
}

func (s *Server[B]) rotateCSRF(w http.ResponseWriter, session string) string {
	nonce := randomToken("")
	raw := nonce + "." + s.csrfSignature(session, nonce)
	s.cookie(w, s.opts.Browser.CSRFCookie, raw, 0)
	return raw
}

func (s *Server[B]) csrfSignature(session, nonce string) string {
	mac := hmac.New(sha256.New, s.csrfKey[:])
	_, _ = fmt.Fprintf(mac, "browser-csrf-v2!%d!%s!%d!%s!%d!%s", len(s.opts.Issuer), s.opts.Issuer, len(session), session, len(nonce), nonce)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server[B]) validCSRFProof(raw, session string) bool {
	nonce, signature, ok := strings.Cut(raw, ".")
	if !ok || len(nonce) < 40 || len(nonce) > 128 || len(signature) != sha256.Size*2 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(signature), []byte(s.csrfSignature(session, nonce))) == 1
}

// CheckBrowserMutation requires exact Origin and a session-bound double-submit
// proof. Form consumers must parse the bounded body first; JSON clients send
// X-CSRF-Token. Old pages cannot act under a replacement browser session, even
// if a delayed response restores their old proof cookie.
func (s *Server[B]) CheckBrowserMutation(r *http.Request) error {
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.opts.Issuer {
		return ErrCSRF
	}
	raw, err := cookieValue(r, s.opts.Browser.CSRFCookie)
	if err != nil {
		return err
	}
	proof, formProof := r.Header.Get("X-CSRF-Token"), r.PostForm.Get("csrf")
	if len(r.Header.Values("X-CSRF-Token")) > 1 || len(r.PostForm["csrf"]) > 1 || proof != "" && formProof != "" && proof != formProof {
		return ErrCSRF
	}
	if proof == "" {
		proof = formProof
	}
	session, err := cookieValue(r, s.opts.Browser.SessionCookie)
	if err != nil && !errors.Is(err, ErrUnauthenticated) {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(raw), []byte(proof)) != 1 || !s.validCSRFProof(proof, session) {
		return ErrCSRF
	}
	return nil
}

func (s *Server[B]) validCSRF(r *http.Request) bool { return s.CheckBrowserMutation(r) == nil }
