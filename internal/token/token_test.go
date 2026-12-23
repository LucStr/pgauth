package token

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/LucStr/pgauth/internal/config"
)

// TestStartRetriesSilentIssuer: an issuer that accepts the first request and never answers is asked again.
func TestStartRetriesSilentIssuer(t *testing.T) {
	previous := discoverTimeout
	discoverTimeout = 200 * time.Millisecond
	defer func() { discoverTimeout = previous }()
	for _, silent := range []string{"/.well-known/openid-configuration", "/jwks"} {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		var asked atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == silent && asked.Add(1) == 1 {
				<-r.Context().Done()
				return
			}
			if r.URL.Path == "/jwks" {
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
				return
			}
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, srv.URL, srv.URL+"/jwks")
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		v := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud", UsernameClaim: "email"})
		v.Start(ctx, slog.New(slog.DiscardHandler))
		if !v.Ready() {
			t.Errorf("%s was silent once: not ready", silent)
		}
		cancel()
		srv.CloseClientConnections()
		srv.Close()
	}
}

// TestPlainKeySetURL: keys that arrive over plain http could be anyone's.
func TestPlainKeySetURL(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"http://keys.example.com/jwks"}`, srv.URL)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	v := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud"})
	if err := v.discover(ctx); err == nil || !strings.Contains(err.Error(), "jwks_uri: http://keys.example.com must use https") {
		t.Errorf("err %v", err)
	}
}
