package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OIDC discovery and the device authorization grant (RFC 8628).
//
// Device flow is the right shape for a command-line tool: no redirect URI,
// no localhost listener, no port to bind. The user is shown a short code and
// approves it on whatever device has a browser: which is what makes it work
// over SSH, on a headless box, or from a container, none of which an
// authorization-code redirect survives.
//
// Implemented against the stdlib rather than golang.org/x/oauth2. The grant
// is a discovery document, one POST, and a poll loop with two documented
// error codes; that is not worth a new dependency in a program whose entire
// job is holding secrets.

// Discovery is the subset of an OpenID provider metadata document we use.
type Discovery struct {
	Issuer                      string   `json:"issuer"`
	AuthorizationEndpoint       string   `json:"authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	JWKSURI                     string   `json:"jwks_uri"`
	GrantTypesSupported         []string `json:"grant_types_supported"`
	ScopesSupported             []string `json:"scopes_supported"`
}

// SupportsDeviceFlow reports whether the provider advertises the device
// grant. Presence of the endpoint is the practical signal; some providers
// omit the grant from grant_types_supported while implementing it.
func (d *Discovery) SupportsDeviceFlow() bool {
	return d.DeviceAuthorizationEndpoint != ""
}

// Discover fetches <issuer>/.well-known/openid-configuration.
//
// This is what removes the endpoint URLs from the user's hands entirely:
// naming the issuer is enough, and a provider that moves its endpoints does
// not break every stored credential.
func Discover(ctx context.Context, doer httpDoer, issuer string) (*Discovery, error) {
	base := strings.TrimRight(issuer, "/")
	u := base + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := doer.Do(req)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discover %s: HTTP %d", u, resp.StatusCode)
	}

	var d Discovery
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, fmt.Errorf("discover %s: %w", u, err)
	}
	if d.TokenEndpoint == "" {
		return nil, fmt.Errorf("discover %s: no token_endpoint in metadata", u)
	}
	// The issuer in the document is authoritative and must match what we
	// asked for: a mismatch means the document was served by someone else.
	if d.Issuer != "" && strings.TrimRight(d.Issuer, "/") != base {
		return nil, fmt.Errorf("discovery issuer %q does not match %q", d.Issuer, base)
	}
	return &d, nil
}

// DeviceAuth is the provider's response to a device authorization request.
type DeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`

	// Expires is the absolute deadline, fixed when the code was ISSUED.
	// Computing it from time.Now() on each call would silently extend the
	// window every time it was consulted, so a code could never expire.
	Expires time.Time `json:"-"`

	issued time.Time
	next   time.Time
	slowed time.Duration

	trouble string
}

// Expiry is when the device code stops being usable.
func (d *DeviceAuth) Expiry() time.Time {
	if !d.Expires.IsZero() {
		return d.Expires
	}
	if d.ExpiresIn <= 0 {
		return time.Now().Add(10 * time.Minute)
	}
	return time.Now().Add(time.Duration(d.ExpiresIn) * time.Second)
}

// PollInterval is the provider's requested gap between token polls.
func (d *DeviceAuth) PollInterval() time.Duration {
	if d.Interval <= 0 {
		return 5 * time.Second
	}
	return time.Duration(d.Interval) * time.Second
}

// RequestDeviceCode begins the device authorization grant.
func RequestDeviceCode(ctx context.Context, doer httpDoer, endpoint, clientID, scopes string) (*DeviceAuth, error) {
	form := url.Values{}
	form.Set("client_id", clientID)
	if scopes != "" {
		form.Set("scope", scopes)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := doer.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device authorization: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var e oauthError
		_ = json.NewDecoder(resp.Body).Decode(&e)
		e.Err, e.Desc = validCode(e.Err), cleanDescription(redact(e.Desc))
		if e.Err == "" {
			return nil, fmt.Errorf("device authorization: HTTP %d", resp.StatusCode)
		}
		// An unknown client_id yields a flat 400 that reads like a malformed
		// request, so say what it usually means.
		if e.Err == "invalid_client" || e.Err == "invalid_request" {
			return nil, fmt.Errorf("device authorization refused (%s: %s), "+
				"is %q registered at this issuer, with the device_code grant enabled?",
				e.Err, e.Desc, clientID)
		}
		return nil, fmt.Errorf("device authorization: %s: %s", e.Err, e.Desc)
	}

	var da DeviceAuth
	if err := json.NewDecoder(resp.Body).Decode(&da); err != nil {
		return nil, fmt.Errorf("device authorization: %w", err)
	}
	if da.DeviceCode == "" || da.UserCode == "" {
		return nil, fmt.Errorf("device authorization: provider returned no device/user code")
	}
	if da.VerificationURI == "" {
		return nil, fmt.Errorf("device authorization: provider returned no sign-in address")
	}
	da.issued = time.Now()
	// Pin the deadline now, while "now" is when the code was issued.
	if da.ExpiresIn > 0 {
		da.Expires = time.Now().Add(time.Duration(da.ExpiresIn) * time.Second)
	} else {
		da.Expires = time.Now().Add(10 * time.Minute)
	}
	return &da, nil
}

type oauthError struct {
	Err  string `json:"error"`
	Desc string `json:"error_description"`
}

const deviceLoginMost = 10 * time.Minute

func deviceWait(elapsed time.Duration) time.Duration {
	switch {
	case elapsed < time.Minute:
		return 10 * time.Second
	case elapsed < 3*time.Minute:
		return 20 * time.Second
	}
	return 30 * time.Second
}

func (d *DeviceAuth) Stops() time.Time {
	if most := d.issued.Add(deviceLoginMost); most.Before(d.Expiry()) {
		return most
	}
	return d.Expiry()
}

func (d *DeviceAuth) NextPoll() time.Time {
	if d.next.IsZero() {
		return d.after(d.issued)
	}
	return d.next
}

func (d *DeviceAuth) after(now time.Time) time.Time {
	return now.Add(max(deviceWait(now.Sub(d.issued)), d.PollInterval()) + d.slowed)
}

var ErrDeviceStopped = errors.New("oauth: not approved in time; stopped, nothing is running")

var ErrDeviceUnshowable = errors.New("oauth: the server's sign-in address or code is not plain text; it was not shown and nothing is running")

const signInAddressMost, userCodeMost = 2048, 128

func (d *DeviceAuth) plain() bool {
	within := func(s string, low rune, most int) bool {
		return len(s) <= most && !strings.ContainsFunc(s, func(r rune) bool { return r < low || r > '~' })
	}
	return within(d.VerificationURI, '!', signInAddressMost) && within(d.VerificationURIComplete, '!', signInAddressMost) && within(d.UserCode, ' ', userCodeMost)
}

type stoppedInTrouble struct{ last string }

func (e stoppedInTrouble) Error() string {
	return "oauth: stopped, nothing is running; when last asked, the token endpoint was failing: " + e.last
}

func (stoppedInTrouble) Unwrap() error { return ErrDeviceStopped }

func (d *DeviceAuth) stopped() error {
	if d.trouble == "" {
		return ErrDeviceStopped
	}
	return stoppedInTrouble{d.trouble}
}

func DeviceTrouble(err error) string {
	var e stoppedInTrouble
	if errors.As(err, &e) {
		return e.last
	}
	return ""
}

type endpointTrouble struct{ what string }

func (e endpointTrouble) Error() string {
	return fmt.Sprintf("%v: token endpoint: %s", ErrRefreshTransient, e.what)
}

func (endpointTrouble) Unwrap() error { return ErrRefreshTransient }

func troubleIn(err error) string {
	var e endpointTrouble
	switch code := grantErrCode(err); {
	case code == "authorization_pending" || code == "slow_down":
		return ""
	case code != "":
		return code
	case errors.As(err, &e):
		return e.what
	}
	return "it asked for a pause"
}

type DevicePoller struct {
	Cooldowns *Cooldowns
	Client    *http.Client
	Endpoint  string
	ClientID  string
	Waiting   func(*DeviceAuth)
	Now       func() time.Time
	Sleep     func(context.Context, time.Duration) error

	wall func() time.Time
}

func (p *DevicePoller) wallClock(now time.Time) time.Time {
	if p.wall != nil {
		return p.wall()
	}
	return wallOf(now)
}

func NewDevicePoller(c *Cooldowns, client *http.Client, endpoint, clientID string) *DevicePoller {
	return &DevicePoller{Cooldowns: c, Client: client, Endpoint: endpoint, ClientID: clientID, Now: time.Now, Sleep: sleepFor}
}

func sleepFor(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (p *DevicePoller) Start(ctx context.Context, deviceEndpoint, scopes string) (*DeviceAuth, error) {
	if err := p.Cooldowns.Check(p.Endpoint); err != nil {
		return nil, err
	}
	da, err := RequestDeviceCode(ctx, p.Client, deviceEndpoint, p.ClientID, scopes)
	if err != nil {
		return nil, err
	}
	if !da.plain() {
		return nil, ErrDeviceUnshowable
	}
	life := da.Expires.Sub(da.issued)
	da.issued = p.Now()
	da.Expires = da.issued.Add(life)
	return da, nil
}

func (p *DevicePoller) Once(ctx context.Context, da *DeviceAuth) (Tokens, error) {
	now := p.Now()
	next := da.NextPoll()
	if next.After(da.Stops()) || now.After(da.Stops()) || p.wallClock(now).After(da.Stops().Round(0)) {
		return Tokens{}, da.stopped()
	}
	if now.Before(next) {
		return Tokens{}, ErrDevicePending
	}
	tok, err := p.Cooldowns.Ask(p.Endpoint, p.Client, func(client *http.Client) (Tokens, error) {
		return exchangeDeviceCode(ctx, client, p.Endpoint, p.ClientID, da.DeviceCode)
	})
	if err == nil {
		return tok, nil
	}
	now = p.Now()
	da.next, da.trouble = da.after(now), troubleIn(err)
	switch code := grantErrCode(err); {
	case byEndpoint(err):
		if until := now.Add(p.Cooldowns.wait(p.Endpoint)); until.After(da.next) {
			da.next = until
		}
		if da.next.After(da.Stops()) {
			return Tokens{}, fmt.Errorf("%w; it would ask again after this sign-in has ended, so sign in again then", p.Cooldowns.closedError(p.Endpoint, err))
		}
	case code == "slow_down":
		da.slowed += 5 * time.Second
		da.next = da.after(now)
	case code == "expired_token":
		return Tokens{}, ErrDeviceExpired
	case code == "access_denied":
		return Tokens{}, ErrDeviceDenied
	case ctx.Err() != nil:
		return Tokens{}, ctx.Err()
	case code != "" && code != "authorization_pending" && !isBackOffCode(code):
		return Tokens{}, err
	case code == "" && !errors.Is(err, ErrRefreshTransient):
		return Tokens{}, err
	}
	return Tokens{}, ErrDevicePending
}

func WaitingLine(w io.Writer, rewrite bool, now func() time.Time) func(*DeviceAuth) {
	return waitingLine(w, rewrite, now, wallOf)
}

func waitingLine(w io.Writer, rewrite bool, now func() time.Time, wall func(time.Time) time.Time) func(*DeviceAuth) {
	show := timeLeftLine(w, rewrite, now, wall)
	return func(da *DeviceAuth) { show(da.Stops()) }
}

func wallOf(at time.Time) time.Time { return at.Round(0) }

func TimeLeftLine(w io.Writer, rewrite bool, now func() time.Time) func(stops time.Time) {
	return timeLeftLine(w, rewrite, now, wallOf)
}

func timeLeftLine(w io.Writer, rewrite bool, now func() time.Time, wall func(time.Time) time.Time) func(stops time.Time) {
	var last time.Time
	return func(stops time.Time) {
		at := now()
		if !rewrite && at.Sub(last) < time.Minute {
			return
		}
		last = at
		left := max(min(stops.Sub(at), wallOf(stops).Sub(wall(at))), 0).Round(time.Second)
		line := fmt.Sprintf("Waiting for approval: %d min %d s left, stops by itself at %s.", int(left.Minutes()), int(left.Seconds())%60, stops.Format("15:04"))
		if rewrite {
			fmt.Fprint(w, "\r\033[K"+line)
			return
		}
		fmt.Fprintln(w, line)
	}
}

func (p *DevicePoller) Wait(ctx context.Context, da *DeviceAuth) (Tokens, error) {
	for {
		if next := da.NextPoll(); !next.After(da.Stops()) {
			if err := p.Sleep(ctx, next.Sub(p.Now())); err != nil {
				return Tokens{}, err
			}
		}
		tok, err := p.Once(ctx, da)
		if !errors.Is(err, ErrDevicePending) {
			return tok, err
		}
		if p.Waiting != nil {
			p.Waiting(da)
		}
	}
}

type deviceGrantError struct{ code, desc string }

func (e *deviceGrantError) Error() string {
	if e.code == "" {
		return "the token endpoint refused with an error code that is not one"
	}
	if e.desc == "" {
		return e.code
	}
	return e.code + ": " + e.desc
}

func DeviceErrorCode(err error) string { return grantErrCode(err) }

func grantErrCode(err error) string {
	var e *deviceGrantError
	if errors.As(err, &e) {
		return e.code
	}
	return ""
}

func exchangeDeviceCode(ctx context.Context, doer httpDoer, endpoint, clientID, deviceCode string) (Tokens, error) {
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	form.Set("device_code", deviceCode)
	form.Set("client_id", clientID)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		return Tokens{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := doer.Do(req)
	if err != nil {
		return Tokens{}, endpointTrouble{"it could not be reached"}
	}
	defer resp.Body.Close()

	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		TokenType    string `json:"token_type"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	decodeErr := json.NewDecoder(resp.Body).Decode(&body)
	if body.Error == "" && (resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests) {
		return Tokens{}, endpointTrouble{fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	if decodeErr != nil {
		return Tokens{}, fmt.Errorf("token endpoint: HTTP %d: %w", resp.StatusCode, decodeErr)
	}
	if body.Error != "" {
		return Tokens{}, &deviceGrantError{code: validCode(body.Error), desc: cleanDescription(redact(body.ErrorDesc, deviceCode))}
	}
	if resp.StatusCode != http.StatusOK {
		return Tokens{}, fmt.Errorf("token endpoint: HTTP %d", resp.StatusCode)
	}
	if body.AccessToken == "" {
		return Tokens{}, fmt.Errorf("token endpoint returned no access_token")
	}

	return Tokens{
		AccessToken:  body.AccessToken,
		RefreshToken: body.RefreshToken,
		ExpiresIn:    body.ExpiresIn,
	}, nil
}

// Bounded-poll outcomes for a device code polled in short slices (a remote
// sign-in whose caller asks again until the user has approved).
var (
	ErrDevicePending = errors.New("oauth: device authorization pending")
	ErrDeviceExpired = errors.New("oauth: device code expired")
	ErrDeviceDenied  = errors.New("oauth: device authorization denied")
)
