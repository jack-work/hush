// Package client provides a library interface for external programs to encrypt
// and decrypt secrets via the running hush agent. The client never touches
// key material or config files — it's a pure socket client.
//
// Usage:
//
//	c, err := client.New()  // connects to default socket
//	if err != nil { ... }
//
//	// Decrypt
//	plain, err := c.Decrypt(map[string]string{"token": "AGE-ENC[...]"})
//
//	// Encrypt
//	enc, err := c.Encrypt(map[string]string{"token": "super-secret"})
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"time"

	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/agent"
	"github.com/jack-work/hush/internal/oauth"
	"github.com/jack-work/hush/internal/peercred"
)

// Client talks to a running hush agent over a unix socket.
type Client struct {
	sockPath string
}

// New creates a client connected to the default agent socket.
func New() (*Client, error) {
	sockPath, err := DefaultSocket()
	if err != nil {
		return nil, err
	}
	return &Client{sockPath: sockPath}, nil
}

// NewWithSocket creates a client connected to a specific socket path.
func NewWithSocket(sockPath string) *Client {
	return &Client{sockPath: sockPath}
}

// Error is returned by client calls that the agent rejected. Use errors.Is
// to compare against the ErrOAuth* sentinels.
type Error struct {
	Message string
	Code    string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s (code %s)", e.Message, e.Code)
	}
	return e.Message
}

func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok {
		return false
	}
	return t.Code != "" && e.Code == t.Code
}

// Sentinels for errors.Is. Match by error code (Message ignored).
var (
	ErrOAuthNotFound         = &Error{Code: agent.ErrCodeOAuthNotFound}
	ErrOAuthRefreshPermanent = &Error{Code: agent.ErrCodeOAuthRefreshPermanent}
	ErrOAuthRefreshTransient = &Error{Code: agent.ErrCodeOAuthRefreshTransient}
	ErrOAuthBadRequest       = &Error{Code: agent.ErrCodeOAuthBadRequest}
	ErrOAuthStopped          = &Error{Code: agent.ErrCodeOAuthStopped}
	ErrOAuthDrainUncertain   = &Error{Code: agent.ErrCodeOAuthDrainUncertain}
)

func notRunning(err error) error {
	if errors.Is(err, peercred.ErrForeign) || errors.Is(err, peercred.ErrUnknown) {
		return err
	}
	return fmt.Errorf("hush agent ain't running. wake me up first:\n\n  hush up -d")
}

// Decrypt sends encrypted values to the agent and returns plaintext values.
// Values not wrapped in AGE-ENC[...] are passed through as-is.
func (c *Client) Decrypt(values map[string]string) (map[string]string, error) {
	resp, err := c.rpc(agent.Request{Op: "decrypt", Values: values})
	if err != nil {
		return nil, notRunning(err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("agent says: %s", resp.Error)
	}
	return resp.Values, nil
}

// Encrypt sends plaintext values to the agent and returns AGE-ENC[...] wrapped
// values. Values already wrapped in AGE-ENC[...] are passed through as-is.
func (c *Client) Encrypt(values map[string]string) (map[string]string, error) {
	resp, err := c.rpc(agent.Request{Op: "encrypt", Values: values})
	if err != nil {
		return nil, notRunning(err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("agent says: %s", resp.Error)
	}
	return resp.Values, nil
}

// Status checks whether the agent is alive and returns the remaining TTL.
func (c *Client) Status() (string, error) {
	resp, err := c.rpc(agent.Request{Op: "status"})
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return "", fmt.Errorf("agent error: %s", resp.Error)
	}
	return resp.TTLRemaining, nil
}

func (c *Client) Lifetime() (idle, max string, err error) {
	resp, err := c.rpc(agent.Request{Op: "status"})
	if err != nil {
		return "", "", err
	}
	if !resp.OK {
		return "", "", fmt.Errorf("agent error: %s", resp.Error)
	}
	return resp.TTLRemaining, resp.MaxRemaining, nil
}

// Version returns the version of the running agent.
func (c *Client) Version() (string, error) {
	resp, err := c.rpc(agent.Request{Op: "version"})
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return "", fmt.Errorf("agent error: %s", resp.Error)
	}
	return resp.Version, nil
}

// Ping checks whether the agent is alive and responding.
// Grants lists the minting strategies the RUNNING agent understands.
//
// Ask before assuming: an embedded agent is spawned by its consumer and
// then outlives it, so a freshly installed binary can be talking to an
// agent from two releases ago. A missing grant here is not a bad request,
// it is a stale agent, and the cure is to restart it rather than to
// re-register anything.
func (c *Client) Grants() ([]string, error) {
	resp, err := c.rpc(agent.Request{Op: "version"})
	if err != nil {
		return nil, err
	}
	if err := checkResp(resp); err != nil {
		return nil, err
	}
	return resp.Grants, nil
}

// SupportsGrant reports whether the running agent knows a grant.
func (c *Client) SupportsGrant(name string) (bool, error) {
	grants, err := c.Grants()
	if err != nil {
		return false, err
	}
	for _, g := range grants {
		if g == name {
			return true, nil
		}
	}
	return false, nil
}

func (c *Client) Ping() error {
	_, err := c.Status()
	return err
}

// Shutdown asks the agent to stop gracefully. The agent flushes this
// reply, then closes its listener and zeros the identity. This is the
// cross-platform stop path used by `hush down` (Windows cannot SIGTERM
// a detached daemon).
func (c *Client) Shutdown() error {
	resp, err := c.rpc(agent.Request{Op: "shutdown"})
	if err != nil {
		return err
	}
	return checkResp(resp)
}

// OAuthRegisterRequest is the input to OAuthRegister.
type OAuthRegisterRequest struct {
	Name         string
	AuthorizeURL string
	TokenURL     string
	RedirectURI  string
	ClientID     string
	Scopes       string
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	// Grants that mint on register (exchanges) need only RefreshToken —
	// the durable secret — and TokenURL.
	Grant string
}

// Grant names, re-exported so consumers can name a minting strategy
// without guessing the string. A credential registered with no grant is
// refresh_token, which is what every credential written before grants
// existed already is.
const (
	GrantRefreshToken      = oauth.GrantRefreshToken
	GrantCopilot           = oauth.GrantCopilot
	GrantClientCredentials = oauth.GrantClientCredentials
	GrantEntra             = oauth.GrantEntra
)

// MetaAPIBase is the metadata key an exchange grant uses to name the API
// host its token must be spent at.
const MetaAPIBase = oauth.CopilotAPIBaseKey

// MetaScope is the metadata key carrying the scope an authorization server
// granted, which may be narrower than the scope requested.
const MetaScope = oauth.ScopeKey

// OAuthRegister installs (or replaces) an OAuth credential. The agent
// persists the encrypted tokens, kicks off proactive refresh, and exposes
// the access token via OAuthGet.
func (c *Client) OAuthRegister(req OAuthRegisterRequest) error {
	resp, err := c.rpc(agent.Request{
		Op: "oauth_register",
		OAuth: &agent.OAuthRequest{
			Name:         req.Name,
			AuthorizeURL: req.AuthorizeURL,
			TokenURL:     req.TokenURL,
			RedirectURI:  req.RedirectURI,
			ClientID:     req.ClientID,
			Scopes:       req.Scopes,
			AccessToken:  req.AccessToken,
			RefreshToken: req.RefreshToken,
			ExpiresIn:    req.ExpiresIn,
			Grant:        req.Grant,
		},
	})
	if err != nil {
		return err
	}
	return checkResp(resp)
}

// OAuthGet returns the current cached access token for the given name. It
// never blocks on refresh; if the cached token has expired, the caller is
// expected to detect the 401 from the provider and call OAuthRefresh.
func (c *Client) OAuthGet(name string) (string, error) {
	tok, _, err := c.OAuthGetFull(name)
	return tok, err
}

// OAuthGetFull returns the cached access token together with the metadata
// minted alongside it — for an exchange grant, the endpoint the token must
// be spent at. Same non-blocking contract as OAuthGet.
func (c *Client) OAuthGetFull(name string) (string, map[string]string, error) {
	resp, err := c.rpc(agent.Request{Op: "oauth_get", OAuth: &agent.OAuthRequest{Name: name}})
	if err != nil {
		return "", nil, err
	}
	if err := checkResp(resp); err != nil {
		return "", nil, err
	}
	return resp.Token, resp.Metadata, nil
}

// OAuthRefresh forces a refresh for the given name (coalescing with any
// in-flight refresh for the same config) and returns the new access token.
// Use this when the provider rejects the cached access token.
func (c *Client) OAuthRefresh(name string) (string, error) {
	tok, _, err := c.OAuthRefreshFull(name)
	return tok, err
}

// OAuthRefreshFull forces a mint and returns the new token with its metadata.
func (c *Client) OAuthRefreshFull(name string) (string, map[string]string, error) {
	resp, err := c.rpc(agent.Request{Op: "oauth_refresh", OAuth: &agent.OAuthRequest{Name: name}})
	if err != nil {
		return "", nil, err
	}
	if err := checkResp(resp); err != nil {
		return "", nil, err
	}
	return resp.Token, resp.Metadata, nil
}

// OAuthDelete removes the on-disk and in-memory state for a credential.
func (c *Client) OAuthDelete(name string) error {
	resp, err := c.rpc(agent.Request{Op: "oauth_delete", OAuth: &agent.OAuthRequest{Name: name}})
	if err != nil {
		return err
	}
	return checkResp(resp)
}

// OAuthList returns the names of all registered OAuth credentials.
func (c *Client) OAuthList() ([]string, error) {
	resp, err := c.rpc(agent.Request{Op: "oauth_list"})
	if err != nil {
		return nil, err
	}
	if err := checkResp(resp); err != nil {
		return nil, err
	}
	return resp.Names, nil
}

func checkResp(resp *agent.Response) error {
	if resp.OK {
		return nil
	}
	if resp.ErrorCode != "" {
		return &Error{Message: resp.Error, Code: resp.ErrorCode}
	}
	return errors.New(resp.Error)
}

func (c *Client) rpc(req agent.Request) (*agent.Response, error) {
	conn, err := net.DialTimeout("unix", c.sockPath, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := peercred.CheckOwn(conn, c.sockPath); err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var resp agent.Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DefaultSocket returns the default agent socket path, matching the
// runtime-dir precedence used by config: HUSH_RUNTIME_DIR, then
// XDG_RUNTIME_DIR, then the OS temp dir.
func DefaultSocket() (string, error) {
	dir, _ := config.ResolveRuntimeDir()
	if err := config.CheckRuntimeDir(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, "agent.sock"), nil
}
