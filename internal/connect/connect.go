// Package connect is the connector: it gets database tokens (browser login or a token file) and
// forwards local Postgres connections to pgauth with a fresh token as the password.
package connect

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zalando/go-keyring"
)

type Options struct {
	Issuer   string
	ClientID string
	// Resource is sent as the RFC 8707 resource parameter and becomes the token's audience.
	Resource string
	Scope    string
	// AuthorizationDetails is sent as the RFC 9396 authorization_details parameter when set.
	AuthorizationDetails string
	// Server is pgauth's host:port; ServerCA is a PEM file to trust instead of the system roots.
	Server   string
	ServerCA string
	// CallbackPort is the loopback port of the login redirect; 0 picks a free one (RFC 8252).
	CallbackPort int
	// OpenBrowser opens the login URL; the URL is also logged in case it fails.
	OpenBrowser func(url string) error
	Store       TokenStore
	// StoreKey names the refresh token in Store; default: issuer, client and resource.
	StoreKey string
	// Env names the environment in log lines.
	Env string
	// Resident is set for pgauth connect, which keeps a token kept only in memory until it exits.
	Resident bool
}

// TokenStore keeps the refresh token between runs.
type TokenStore interface {
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
}

// Keychain stores tokens in the OS keychain (macOS Keychain, Secret Service on Linux).
type Keychain struct{}

func (Keychain) Get(key string) (string, error) { return keyring.Get("pgauth", key) }
func (Keychain) Set(key, value string) error    { return keyring.Set("pgauth", key, value) }
func (Keychain) Delete(key string) error {
	if err := keyring.Delete("pgauth", key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}

type Connector struct {
	opts Options
	tls  *tls.Config
	log  *slog.Logger

	mu        sync.Mutex
	disc      *discovery
	access    string
	accessExp time.Time
	// saved is the refresh token Store holds as far as this process knows. unsaved is a newer one that
	// Store refused, so this is its only copy.
	saved, unsaved string
	// known is false when Store could not be read at the login made here: saved is then not used.
	known       bool
	storeWarned bool
}

// accessMargin is how long a cached access token must still be valid; pgauth checks it only at connect.
const accessMargin = 30 * time.Second

func New(opts Options, log *slog.Logger) (*Connector, error) {
	host, _, err := net.SplitHostPort(opts.Server)
	if err != nil {
		return nil, fmt.Errorf("server %q: %w", opts.Server, err)
	}
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if opts.ServerCA != "" {
		pem, err := os.ReadFile(opts.ServerCA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", opts.ServerCA)
		}
		tlsCfg.RootCAs = pool
	}
	return &Connector{opts: opts, tls: tlsCfg, log: log}, nil
}

func (c *Connector) storeKey() string {
	if c.opts.StoreKey != "" {
		return c.opts.StoreKey
	}
	return c.opts.Issuer + " " + c.opts.ClientID + " " + c.opts.Resource
}

// Login runs the browser login now. It never uses the stored token, which stays until the new one
// replaces it.
func (c *Connector) Login(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.browserLogin(ctx)
}

// ErrRefreshUnavailable means the stored login could not be refreshed for now; a later try may work.
var ErrRefreshUnavailable = errors.New("the stored login cannot be refreshed right now")

// Token returns a database token valid for at least accessMargin, refreshing or logging in as needed.
func (c *Connector) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.access != "" && time.Until(c.accessExp) > accessMargin {
		return c.access, nil
	}
	// Another round follows when another process changed the stored token during a refresh.
	for round := 0; ; round++ {
		if round == 3 {
			return "", fmt.Errorf("%w: other processes keep changing it", ErrRefreshUnavailable)
		}
		c.observe()
		refreshToken := c.unsaved
		if refreshToken == "" && c.known {
			refreshToken = c.saved
		}
		if refreshToken == "" {
			break
		}
		var tok *tokenResponse
		err := c.discover(ctx)
		if err == nil {
			tok, err = c.refresh(ctx, c.disc, refreshToken)
		}
		if errors.Is(err, errInvalidGrant) {
			if c.observe() {
				continue
			}
			c.log.Info("the stored login is no longer valid", "env", c.opts.Env, "error", err)
			break
		}
		if err != nil {
			fix := "pgauth env login " + c.opts.Env
			if c.opts.Env == "" { // the v0.4 format
				fix = "pgauth env add <name> <host>"
			}
			return "", fmt.Errorf("%w: %w; if this persists, run `%s`", ErrRefreshUnavailable, err, fix)
		}
		if !c.observe() {
			c.keep(tok)
			return c.access, nil
		}
	}
	if err := c.browserLogin(ctx); err != nil {
		return "", err
	}
	return c.access, nil
}

// observe reads Store, which decides: another process may have logged in again, refreshed or logged
// out. A change drops this process's tokens. A keychain that cannot be read says nothing.
func (c *Connector) observe() (changed bool) {
	stored, err := c.opts.Store.Get(c.storeKey())
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return false
	}
	if stored == c.saved {
		return false
	}
	// After a login made while Store could not be read, either one may be the newer: a new login decides.
	c.known = c.known || c.access == ""
	c.access, c.saved, c.unsaved = "", stored, ""
	return true
}

// keep takes tok over; an issuer may leave the refresh token as it was. When saving fails, saved stays
// what Store held, so that a change there is still seen.
func (c *Connector) keep(tok *tokenResponse) {
	c.access, c.accessExp = tok.AccessToken, accessExpiry(tok, time.Now())
	refreshToken := cmp.Or(tok.RefreshToken, c.unsaved)
	if refreshToken == "" {
		return
	}
	if err := c.opts.Store.Set(c.storeKey(), refreshToken); err != nil {
		c.unsaved = refreshToken
		if !c.storeWarned {
			c.storeWarned = true
			msg := "no unlocked keychain; token kept in memory only and lost when this command exits; `pgauth connect` logs in itself"
			if c.opts.Resident {
				msg = "no unlocked keychain; token kept in memory only, you will log in again when pgauth connect restarts"
			}
			c.log.Warn(msg, "env", c.opts.Env, "error", err)
		}
		return
	}
	c.saved, c.unsaved, c.known = refreshToken, "", true
}

func (c *Connector) browserLogin(ctx context.Context) error {
	if err := c.discover(ctx); err != nil {
		return err
	}
	tok, err := c.login(ctx, c.disc)
	if err != nil {
		return err
	}
	// Should saving fail, the previous login in Store must not count as a change.
	stored, err := c.opts.Store.Get(c.storeKey())
	if c.known = err == nil || errors.Is(err, keyring.ErrNotFound); c.known {
		c.saved = stored
	}
	c.unsaved = ""
	if tok.RefreshToken == "" {
		// The stored token is the previous login's and would bring it back.
		if err := c.opts.Store.Delete(c.storeKey()); err == nil {
			c.saved, c.known = "", true
		} else if c.known && c.saved != "" {
			return fmt.Errorf("cannot forget the previous login: %w", err)
		} else {
			c.log.Warn("could not clear the stored login; other commands may still use it", "env", c.opts.Env, "error", err)
		}
	}
	c.keep(tok)
	return nil
}

func (c *Connector) discover(ctx context.Context) error {
	if c.disc != nil {
		return nil
	}
	d, err := discover(ctx, c.opts.Issuer)
	if err != nil {
		return err
	}
	c.disc = d
	return nil
}

// unknownLifetime is assumed for an access token whose response and claims name no expiry.
const unknownLifetime = time.Minute

// accessExpiry is from expires_in, else from the access token's exp claim, else unknownLifetime from now.
func accessExpiry(tok *tokenResponse, now time.Time) time.Time {
	if tok.ExpiresIn > 0 {
		return now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	if exp, err := expiry(tok.AccessToken); err == nil && !exp.IsZero() {
		return exp
	}
	return now.Add(unknownLifetime)
}

// Listener is one extra local address. In the environments format it names an Env, and names on
// it resolve inside that environment (for IDEs); in the v0.4 format it names an Instance.
type Listener struct {
	Listen   string `json:"listen"`
	Env      string `json:"env,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// TargetDatabase is the database pgauth is asked for: a bare name gets "<instance>/" when the
// listener names an instance, anything else passes through.
func TargetDatabase(instance, db string) string {
	if instance == "" || db == "" || strings.Contains(db, "/") {
		return db
	}
	return instance + "/" + db
}

// ServeAll listens on every listener and serves them with this Connector's one token until ctx
// ends or a listener fails.
func (c *Connector) ServeAll(ctx context.Context, listeners []Listener) error {
	lns := make([]net.Listener, 0, len(listeners))
	defer func() {
		for _, ln := range lns {
			ln.Close()
		}
	}()
	for _, l := range listeners {
		ln, err := net.Listen("tcp", l.Listen)
		if err != nil {
			return err
		}
		lns = append(lns, ln)
		host, port, _ := net.SplitHostPort(ln.Addr().String())
		db := "<instance>/<db>"
		if l.Instance != "" {
			db = "<db>"
		}
		c.log.Info("ready", "instance", l.Instance, "connect", fmt.Sprintf(`psql "host=%s port=%s dbname=%s"`, host, port, db))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(lns))
	for i, ln := range lns {
		go func() { errs <- c.Serve(ctx, ln, listeners[i].Instance) }()
	}
	err := <-errs
	cancel()
	for range len(lns) - 1 {
		<-errs
	}
	return err
}

// Serve accepts local connections on ln until ctx ends; instance is the listener's instance, if any.
func (c *Connector) Serve(ctx context.Context, ln net.Listener, instance string) error {
	up := &upstream{server: c.opts.Server, tls: c.tls, tokens: c}
	f := &forwarder{log: c.log, route: func(_ context.Context, db string) (target, error) {
		t := target{up: up, database: TargetDatabase(instance, db), label: db}
		return t, nil
	}}
	return f.serve(ctx, ln)
}
