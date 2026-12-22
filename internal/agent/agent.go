package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/identity"
	"github.com/jack-work/hush/internal/oauth"
	"github.com/jack-work/hush/internal/secrets"
	"github.com/jack-work/hush/internal/singleton"
	"github.com/jack-work/hush/internal/version"
)

// Agent holds the decrypted identity and manages the unix socket listener.
type Agent struct {
	id         *identity.DecryptedIdentity
	mu         sync.Mutex
	listener   net.Listener
	closing    bool
	ttl        time.Duration
	maxLife    time.Duration
	deadline   time.Time
	idleUntil  time.Time
	renewed    chan struct{}
	runtimeDir string
	stateDir   string
	oauth      *oauth.Manager
	log        *log.Logger

	// lock holds the single-instance lock for the agent's lifetime.
	// Non-nil iff this process owns the runtime directory's files.
	lock *singleton.Lock

	// activated is true when the listener was inherited from a service
	// manager rather than bound by us. The socket node then belongs to
	// the manager: we neither create nor unlink it.
	activated bool

	// bound is true once this process has created the socket node
	// itself. Only then is the node ours to remove on shutdown — a
	// startup that refused to bind must leave someone else's node
	// exactly where it found it.
	bound bool

	startupDeadline time.Duration
	drainCeiling    time.Duration
	exit            func(int)
	bind            func() (net.Listener, error)
	drain           func() error
	startOAuth      func() error
	oauthReady      chan struct{}
	oauthWait       time.Duration
}

const (
	defaultStartupDeadline = time.Minute
	defaultDrainCeiling    = 2 * time.Minute
)

// New creates an agent from an already-decrypted identity. stateDir is used
// for persistent state owned by the agent (currently: OAuth credentials).
func New(id *identity.DecryptedIdentity, ttl time.Duration, runtimeDir, stateDir string, logger *log.Logger) *Agent {
	a := &Agent{
		id:         id,
		ttl:        ttl,
		runtimeDir: runtimeDir,
		stateDir:   stateDir,
		log:        logger,
		renewed:    make(chan struct{}, 1),

		startupDeadline: defaultStartupDeadline,
		drainCeiling:    defaultDrainCeiling,
		exit:            os.Exit,
	}
	a.bind = a.bindSocket
	a.oauthReady = make(chan struct{})
	a.oauthWait = 8 * time.Second
	a.startOAuth = func() error {
		if a.oauth == nil {
			return nil
		}
		return a.oauth.Start()
	}
	a.drain = func() error {
		if a.oauth == nil {
			return nil
		}
		return a.oauth.Stop()
	}
	if rec := firstX25519Recipient(id.Identities); rec != nil {
		a.oauth = oauth.NewManager(stateDir, id.Identities, rec, logger)
	} else {
		logger.Printf("warning: no X25519 identity available; OAuth credential management disabled")
	}
	return a
}

func (a *Agent) SetMaxLifetime(d time.Duration) {
	a.maxLife = d
}

func (a *Agent) lifetime() time.Duration {
	if a.maxLife < a.ttl {
		return a.ttl
	}
	return a.maxLife
}

func (a *Agent) renew() {
	a.mu.Lock()
	until := time.Now().Add(a.ttl)
	if until.After(a.deadline) {
		until = a.deadline
	}
	a.idleUntil = until
	a.mu.Unlock()
	select {
	case a.renewed <- struct{}{}:
	default:
	}
}

func (a *Agent) expiry() (idle, hard time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.idleUntil, a.deadline
}

func (a *Agent) watchLifetime(stop <-chan struct{}) {
	for {
		idle, _ := a.expiry()
		wait := time.Until(idle)
		if wait <= 0 {
			a.log.Printf("TTL expired, shutting down")
			a.closeListener()
			return
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-a.renewed:
			t.Stop()
		case <-stop:
			t.Stop()
			return
		}
	}
}

// Run starts the agent: takes the single-instance lock, listens on the
// socket, and blocks until TTL expires or a signal is received. The
// identity is zeroed on exit.
func (a *Agent) Run() (result error) {
	defer func() {
		if err := a.shutdown(); err != nil {
			result = err
		}
	}()

	if err := config.RequirePrivateRuntimeDir(a.runtimeDir); err != nil {
		return err
	}

	if err := a.acquireLock(); err != nil {
		return err
	}
	startupWatch := time.AfterFunc(a.startupDeadline, func() {
		a.log.Printf("no listener %s after taking the lock; exiting so the lock is released", a.startupDeadline)
		a.abandon()
	})
	defer startupWatch.Stop()

	// Socket activation: if a service manager already bound our socket
	// and handed us the descriptor, adopt it. Clients that triggered the
	// start are waiting in its backlog and see one connection, not a
	// refusal followed by a retry.
	ln, err := InheritedListener()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.activated = ln != nil
	activated := a.activated
	a.mu.Unlock()

	if activated {
		a.log.Printf("adopted socket-activated listener at %s", a.sockPath())
	} else {
		ln, err = a.bind()
		if err != nil {
			return err
		}
	}

	now := time.Now()
	a.mu.Lock()
	a.deadline = now.Add(a.lifetime())
	a.idleUntil = now.Add(a.ttl)
	a.listener = ln
	closing := a.closing
	a.mu.Unlock()
	startupWatch.Stop()
	if closing {
		ln.Close()
		return nil
	}
	go a.loadOAuth()

	a.log.Printf("agent started, pid=%d, ttl=%s, max=%s, deadline=%s",
		os.Getpid(), a.ttl, a.lifetime(), a.deadline.Format(time.RFC3339))

	stopLife := make(chan struct{})
	defer close(stopLife)
	go a.watchLifetime(stopLife)

	sigCh := make(chan os.Signal, 1)
	stopSig := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer func() {
		signal.Stop(sigCh)
		close(stopSig)
	}()
	go func() {
		select {
		case sig := <-sigCh:
			a.log.Printf("received %s, shutting down", sig)
			a.closeListener()
		case <-stopSig:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if isClosedErr(err) {
				return nil
			}
			a.log.Printf("accept error: %v", err)
			continue
		}
		go a.handleConn(conn)
	}
}

func (a *Agent) loadOAuth() {
	defer close(a.oauthReady)
	slow := time.AfterFunc(a.oauthWait, func() {
		a.log.Printf("the credential store has not finished loading after %s; OAuth requests are refused until it does", a.oauthWait)
	})
	defer slow.Stop()
	if err := a.startOAuth(); err != nil {
		a.log.Printf("oauth: start failed: %v", err)
	}
}

func (a *Agent) awaitOAuth() bool {
	select {
	case <-a.oauthReady:
		return true
	case <-time.After(a.oauthWait):
		return false
	}
}

func (a *Agent) closeListener() error {
	a.mu.Lock()
	a.closing = true
	ln := a.listener
	a.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (a *Agent) isActivated() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.activated
}

func (a *Agent) isBound() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bound
}

// bindSocket is the self-bind path: no service manager handed us a
// listener, so we create the socket node ourselves. This is what
// `hush up` and `hush up -d` have always done.
func (a *Agent) bindSocket() (net.Listener, error) {
	sockPath := a.sockPath()

	// We hold the lock, so no other *agent* is alive. A node that is
	// nonetheless listening therefore belongs to something else — in
	// practice a systemd .socket unit holding it for activation.
	// Unlinking it would leave that unit bound to an orphaned inode:
	// activation would look healthy and never fire again. Refuse
	// instead, and point at the endpoint that does work.
	if socketIsListening(sockPath) {
		return nil, fmt.Errorf(
			"%s is already listening but no agent holds the lock —\n"+
				"a socket unit owns it. Start the agent through it instead:\n"+
				"  systemctl --user start hush-agent.service", sockPath)
	}

	// Nothing is listening, so any leftover node is stale (e.g. a
	// SIGKILL'd predecessor) and safe to replace.
	os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	// Take the unlink decision away from net. A UnixListener created by
	// net.Listen removes its path on Close, using the path it bound —
	// with no regard for whether that path still holds OUR node. If a
	// socket unit armed while we ran, it unlinked ours and bound its
	// own there, and our Close would delete the unit's node on the way
	// out: activation still green, every client ENOENT, forever.
	//
	// shutdown() unlinks instead, and only after checking that what sits
	// at the path is not somebody else's live listener.
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}

	if err := os.Chmod(sockPath, 0600); err != nil {
		ln.Close()
		os.Remove(sockPath)
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	a.mu.Lock()
	a.bound = true
	a.mu.Unlock()
	return ln, nil
}

func (a *Agent) handleConn(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	var req Request
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		conn.Write(errResponse("invalid request: " + err.Error()))
		return
	}

	if strings.HasPrefix(req.Op, "oauth_") && !a.awaitOAuth() {
		conn.Write(errResponse("the credential store is still starting; try again"))
		conn.Write([]byte("\n"))
		return
	}

	var resp []byte
	switch req.Op {
	case "decrypt":
		resp = a.handleDecrypt(req)
	case "encrypt":
		resp = a.handleEncrypt(req)
	case "status":
		resp = a.handleStatus()
	case "version":
		resp = a.handleVersion()
	case "oauth_register":
		resp = a.handleOAuthRegister(req)
	case "oauth_get":
		resp = a.handleOAuthGet(req)
	case "oauth_refresh":
		resp = a.handleOAuthRefresh(req)
	case "oauth_delete":
		resp = a.handleOAuthDelete(req)
	case "oauth_list":
		resp = a.handleOAuthList()
	case "shutdown":
		resp = a.handleShutdown()
	default:
		resp = errResponse(fmt.Sprintf("unknown op: %q", req.Op))
	}

	if renewsLife(req.Op) {
		a.renew()
	}

	conn.Write(resp)
	conn.Write([]byte("\n"))

	// A shutdown reply is written above before we drop the listener, so
	// the client still reads its ok. Closing the listener unblocks the
	// accept loop; Run returns and a.shutdown() zeros the identity and
	// releases the lock. This is the cross-platform stop path (Windows
	// cannot SIGTERM a detached daemon).
	if req.Op == "shutdown" {
		a.closeListener()
	}
}

func renewsLife(op string) bool {
	switch op {
	case "decrypt", "encrypt", "oauth_register", "oauth_get", "oauth_refresh", "oauth_delete", "oauth_list":
		return true
	}
	return false
}

func (a *Agent) handleDecrypt(req Request) []byte {
	out := make(map[string]string, len(req.Values))
	for k, v := range req.Values {
		if secrets.IsEncrypted(v) {
			dec, err := secrets.DecryptValue(v, a.id.Identities)
			if err != nil {
				return errResponse(fmt.Sprintf("decrypt %q: %v", k, err))
			}
			out[k] = dec
		} else {
			out[k] = v
		}
	}
	return okResponse(Response{Values: out})
}

func (a *Agent) handleEncrypt(req Request) []byte {
	recipient, err := a.recipient()
	if err != nil {
		return errResponse(err.Error())
	}

	out := make(map[string]string, len(req.Values))
	for k, v := range req.Values {
		if secrets.IsEncrypted(v) {
			// Already encrypted, pass through.
			out[k] = v
		} else {
			enc, err := secrets.EncryptValue(v, recipient)
			if err != nil {
				return errResponse(fmt.Sprintf("encrypt %q: %v", k, err))
			}
			out[k] = enc
		}
	}
	return okResponse(Response{Values: out})
}

func (a *Agent) handleOAuthRegister(req Request) []byte {
	if a.oauth == nil {
		return errResponse("oauth: no X25519 identity available")
	}
	if req.OAuth == nil {
		return errResponseCoded("oauth: missing oauth payload", ErrCodeOAuthBadRequest)
	}
	o := req.OAuth
	err := a.oauth.Register(oauth.Config{
		Name:         o.Name,
		AuthorizeURL: o.AuthorizeURL,
		TokenURL:     o.TokenURL,
		RedirectURI:  o.RedirectURI,
		ClientID:     o.ClientID,
		Scopes:       o.Scopes,
		Grant:        o.Grant,
	}, oauth.Tokens{
		AccessToken:  o.AccessToken,
		RefreshToken: o.RefreshToken,
		ExpiresIn:    o.ExpiresIn,
	})
	if err != nil {
		code := ErrCodeOAuthBadRequest
		if errors.Is(err, oauth.ErrStopped) || errors.Is(err, oauth.ErrDrainUncertain) {
			code = oauthErrCode(err)
		}
		return errResponseCoded(err.Error(), code)
	}
	return okResponse(Response{})
}

func (a *Agent) handleOAuthGet(req Request) []byte {
	if a.oauth == nil {
		return errResponse("oauth: no X25519 identity available")
	}
	if req.OAuth == nil || req.OAuth.Name == "" {
		return errResponseCoded("oauth: name required", ErrCodeOAuthBadRequest)
	}
	tok, meta, err := a.oauth.GetFull(req.OAuth.Name)
	if err != nil {
		return errResponseCoded(err.Error(), oauthErrCode(err))
	}
	return okResponse(Response{Token: tok, Metadata: meta})
}

func (a *Agent) handleOAuthRefresh(req Request) []byte {
	if a.oauth == nil {
		return errResponse("oauth: no X25519 identity available")
	}
	if req.OAuth == nil || req.OAuth.Name == "" {
		return errResponseCoded("oauth: name required", ErrCodeOAuthBadRequest)
	}
	tok, meta, err := a.oauth.RefreshFull(req.OAuth.Name)
	if err != nil {
		return errResponseCoded(err.Error(), oauthErrCode(err))
	}
	return okResponse(Response{Token: tok, Metadata: meta})
}

func (a *Agent) handleOAuthDelete(req Request) []byte {
	if a.oauth == nil {
		return errResponse("oauth: no X25519 identity available")
	}
	if req.OAuth == nil || req.OAuth.Name == "" {
		return errResponseCoded("oauth: name required", ErrCodeOAuthBadRequest)
	}
	if err := a.oauth.Delete(req.OAuth.Name); err != nil {
		return errResponseCoded(err.Error(), oauthErrCode(err))
	}
	return okResponse(Response{})
}

func (a *Agent) handleOAuthList() []byte {
	if a.oauth == nil {
		return errResponse("oauth: no X25519 identity available")
	}
	names, err := a.oauth.List()
	if err != nil {
		return errResponseCoded(err.Error(), oauthErrCode(err))
	}
	return okResponse(Response{Names: names})
}

func oauthErrCode(err error) string {
	switch {
	case errors.Is(err, oauth.ErrStopped):
		return ErrCodeOAuthStopped
	case errors.Is(err, oauth.ErrDrainUncertain):
		return ErrCodeOAuthDrainUncertain
	case errors.Is(err, oauth.ErrNotFound):
		return ErrCodeOAuthNotFound
	case errors.Is(err, oauth.ErrInvalidName):
		return ErrCodeOAuthBadRequest
	case errors.Is(err, oauth.ErrRefreshPermanent):
		return ErrCodeOAuthRefreshPermanent
	case errors.Is(err, oauth.ErrRefreshTransient):
		return ErrCodeOAuthRefreshTransient
	default:
		return ""
	}
}

// recipient derives the public key from the first X25519 identity.
func (a *Agent) recipient() (age.Recipient, error) {
	r := firstX25519Recipient(a.id.Identities)
	if r == nil {
		return nil, fmt.Errorf("no X25519 identity available for encryption")
	}
	return r, nil
}

func firstX25519Recipient(ids []age.Identity) age.Recipient {
	for _, id := range ids {
		if x, ok := id.(*age.X25519Identity); ok {
			return x.Recipient()
		}
	}
	return nil
}

func (a *Agent) handleVersion() []byte {
	return okResponse(Response{Version: version.Version, Grants: oauth.GrantNames()})
}

func (a *Agent) handleStatus() []byte {
	idle, hard := a.expiry()
	return okResponse(Response{TTLRemaining: untilNow(idle).String(), MaxRemaining: untilNow(hard).String()})
}

func untilNow(t time.Time) time.Duration {
	d := time.Until(t).Truncate(time.Second)
	if d < 0 {
		return 0
	}
	return d
}

// handleShutdown acknowledges a graceful-stop request. The actual
// listener close happens in handleConn after this reply is flushed.
func (a *Agent) handleShutdown() []byte {
	a.log.Printf("shutdown requested via RPC")
	return okResponse(Response{})
}

func (a *Agent) abandon() {
	if a.isBound() && !socketIsListening(a.sockPath()) {
		os.Remove(a.sockPath())
	}
	a.exit(1)
}

func (a *Agent) shutdown() error {
	drainWatch := time.AfterFunc(a.drainCeiling, func() {
		a.log.Printf("shutdown did not finish in %s; exiting so the lock is released", a.drainCeiling)
		a.abandon()
	})
	defer drainWatch.Stop()
	drainErr := a.drain()
	a.log.Printf("zeroing identity")
	a.id.Zero()

	// Only the lock holder owns the runtime files. A Run that failed to
	// acquire the lock must not touch the live agent's socket.
	if a.lock != nil {
		// An inherited socket node is the service manager's, not ours:
		// it re-arms on the same inode after we exit, so unlinking it
		// would break every future activation. The same restraint
		// applies to a startup that never got as far as binding.
		//
		// And a node we DID bind may no longer be the node at that path:
		// a socket unit that armed while we ran unlinked ours and bound
		// its own. Removing that one hands systemd a socket no client
		// can ever reach — activation alive, every connection ENOENT,
		// and nothing in any log to say why.
		//
		// Identity comparison (os.SameFile) looks like the answer and is
		// not: the kernel hands the replacement the inode number it just
		// freed, so the new node compares equal to the old one. Ask a
		// question inode reuse cannot forge — is anyone LISTENING there?
		// Our own listener is closed by the time shutdown runs, so a
		// listening node at our path belongs to somebody else.
		a.mu.Lock()
		bound := a.bound
		a.mu.Unlock()
		if bound {
			if socketIsListening(a.sockPath()) {
				a.log.Printf("socket at %s is now held by another listener (a socket unit armed while we ran); leaving it alone",
					a.sockPath())
			} else {
				os.Remove(a.sockPath())
			}
		}
		// Release the lock last; the PID file itself stays in place,
		// it is the lock inode (see acquireLock).
		a.lock.Release()
		a.lock = nil
	}
	if drainErr != nil {
		a.log.Printf("agent stopped with unresolved credential state")
	} else {
		a.log.Printf("agent stopped")
	}
	return drainErr
}

func (a *Agent) sockPath() string {
	return filepath.Join(a.runtimeDir, "agent.sock")
}

func (a *Agent) pidPath() string {
	return filepath.Join(a.runtimeDir, "agent.pid")
}

// acquireLock takes the single-instance lock: an exclusive flock(2) on the
// PID file, held for the agent's lifetime. Acquiring the lock *is* the
// claim: there is no window between checking for a live agent and
// becoming one. The OS releases the lock when the process exits,
// however it exits, so there is no stale state to detect or clean up.
//
// The PID file is never unlinked, by anyone: the lock attaches to the
// inode (Unix) or handle (Windows), so removing the file would let a
// second agent lock a fresh inode at the same path while the first still
// holds the old one. Its content (our pid) is informational, for
// `hush down` and humans. The platform specifics live in
// internal/singleton.
func (a *Agent) acquireLock() error {
	lock, err := singleton.Acquire(a.pidPath(), os.Getpid())
	if err != nil {
		if errors.Is(err, singleton.ErrHeld) {
			holder := "unknown pid"
			if h, herr := singleton.Holder(a.pidPath()); herr == nil {
				holder = fmt.Sprintf("pid %d", h)
			}
			return fmt.Errorf("agent already running (%s holds %s)", holder, a.pidPath())
		}
		return fmt.Errorf("acquire single-instance lock: %w", err)
	}
	a.lock = lock
	return nil
}

func isClosedErr(err error) bool {
	return strings.Contains(err.Error(), "use of closed network connection") ||
		strings.Contains(err.Error(), io.ErrClosedPipe.Error())
}
