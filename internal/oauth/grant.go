package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A GRANT is how one credential kind mints a fresh access token from the
// durable secret hush is holding for it.
//
// Everything else about a credential's runtime is the same whatever the
// grant: single-flight, persist-before-publish, proactive renewal partway
// through the lifetime, backoff on transient failure, atomic publication to
// readers, encryption at rest. That machinery lives in Manager and knows
// nothing about wire formats. A grant is the one method that does.
//
// Grants are NAMED and compiled in, not described by config. A config-driven
// grant would make hush "a daemon that will send a stored secret to whatever
// URL a file names", which is an exfiltration primitive living inside the
// program whose whole job is holding secrets. The cost of the compiled form
// is roughly sixty lines per credential kind, and there will never be many.
type Grant interface {
	// Name is the value stored as `grant` on disk and sent over the wire.
	Name() string

	// Mint exchanges the durable secret for a fresh access token. It is
	// called under the config's single-flight lock, so exactly one is in
	// progress per credential at a time.
	//
	// Errors MUST wrap ErrRefreshPermanent (the credential is dead; stop
	// the proactive loop and make the human re-login) or ErrRefreshTransient
	// (retry with backoff). Getting that classification wrong is expensive
	// in both directions: a transient failure called permanent silently
	// stops renewing a live credential, and a dead credential called
	// transient retries forever.
	Mint(ctx context.Context, doer httpDoer, cfg Config, durable string) (Tokens, error)

	// Validate checks a registration before anything is written.
	Validate(cfg Config, tok Tokens) error

	// MintsOnRegister reports whether Register may mint the first access
	// token itself when the caller supplies only the durable secret. True
	// for exchanges (the durable secret is all a human has); false where
	// the access token arrives from an authorization-code flow.
	MintsOnRegister() bool
}

var grants = map[string]Grant{}

func registerGrant(g Grant) { grants[g.Name()] = g }

// GrantNames lists the compiled-in grants, for help text and errors.
func GrantNames() []string {
	out := make([]string, 0, len(grants))
	for n := range grants {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// grantFor resolves a config's grant, defaulting to refresh_token so every
// credential written by an older hush keeps working untouched.
func grantFor(cfg Config) (Grant, error) {
	name := cfg.Grant
	if name == "" {
		name = GrantRefreshToken
	}
	g, ok := grants[name]
	if !ok {
		return nil, fmt.Errorf("%w: unknown grant %q (have %v)", ErrRefreshPermanent, name, GrantNames())
	}
	return g, nil
}

func classifyRefusal(status int, header http.Header, body []byte) error {
	if status == http.StatusOK {
		return nil
	}
	code := endpointErrorCode(body)
	if refusalTransient(status, code) {
		return &refusal{class: ErrRefreshTransient, status: status, code: code, wait: retryAfter(header, time.Now())}
	}
	return &refusal{class: ErrRefreshPermanent, status: status, code: code}
}

func refusalTransient(status int, code string) bool {
	return refusalClass(status, code) != ""
}

func refusalClass(status int, code string) string {
	if class := retryClass(status, code); class != "" {
		return class
	}
	switch {
	case status >= 300 && status < 400:
		return "redirect"
	case status >= 400 && code == "":
		return "no oauth error"
	}
	return ""
}

func retryClass(status int, code string) string {
	if status == http.StatusRequestTimeout || status == http.StatusTooEarly {
		return strconv.Itoa(status)
	}
	return busyClass(status, code)
}

func busyClass(status int, code string) string {
	switch {
	case status == http.StatusTooManyRequests:
		return "429"
	case status >= 500:
		return "5xx"
	case isBackOffCode(code):
		return code
	}
	return ""
}

func isBackOffCode(code string) bool {
	switch code {
	case "temporarily_unavailable", "slow_down", "rate_limit_error", "overloaded_error", "api_error":
		return true
	}
	return false
}

type refusal struct {
	class  error
	status int
	code   string
	wait   time.Duration
}

func (r *refusal) Error() string { return r.class.Error() }
func (r *refusal) Unwrap() error { return r.class }

func refusalOf(err error) (status int, code string) {
	var r *refusal
	if errors.As(err, &r) {
		return r.status, r.code
	}
	return 0, ""
}

func retryAfterOf(err error) time.Duration {
	var r *refusal
	if errors.As(err, &r) {
		return r.wait
	}
	return 0
}

func retryAfter(header http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(header.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		if secs <= 0 {
			return 0
		}
		if secs >= int64(retryAfterCeiling/time.Second) {
			return retryAfterCeiling
		}
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil {
		return min(max(at.Sub(now), 0), retryAfterCeiling)
	}
	return 0
}

// MintsOnRegister reports whether a named grant can mint its first access
// token from the durable secret alone, so registration need not collect an
// access token and an expiry. Unknown grants report false: the caller then
// walks the fuller registration and gets a precise error from Validate.
func MintsOnRegister(name string) bool {
	if name == "" {
		name = GrantRefreshToken
	}
	g, ok := grants[name]
	return ok && g.MintsOnRegister()
}
