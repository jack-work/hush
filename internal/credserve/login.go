//go:build linux

package credserve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/jack-work/hush/internal/oauth"
)

type Login struct {
	Config   *Config
	StateDir string
	Name     string
	Replace  bool
	Client   *http.Client
	ReadCode func(prompt string) (string, error)
	Out      io.Writer
	Listen   func(string, string) (net.Listener, error)
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration) error
}

func (l *Login) Run(ctx context.Context) (result error) {
	in, ok := l.Config.Instances[l.Name]
	if !ok {
		return fmt.Errorf("no instance %q in the cred config", l.Name)
	}
	if err := l.checkStateDir(); err != nil {
		return err
	}
	if err := l.checkExisting(); err != nil {
		return err
	}

	var tok oauth.Tokens
	var err error
	switch in.Kind {
	case KindRefreshToken:
		tok, err = l.pasteLogin(ctx, in)
	case KindCopilot:
		tok, err = l.copilot(ctx, in)
	default:
		if p, ok := oauth.PinnedProvider(in.Kind); ok {
			tok, err = l.pinnedLogin(ctx, in, p)
		}
	}
	if err != nil {
		return err
	}

	mgr := oauth.NewManager(l.StateDir, nil, l.Config.RecipientKey(), discardLogger())
	mgr.SetHTTPClient(l.Client)
	defer func() {
		if err := mgr.Stop(); err != nil {
			result = err
		}
	}()
	if err := mgr.Register(in.OAuthConfig(l.Name), tok); err != nil {
		return err
	}
	if err := mgr.Stop(); err != nil {
		return err
	}
	fmt.Fprintf(l.Out, "signed in %s; hush cred serve picks it up on its next request for it\n", l.Name)
	return nil
}

func (l *Login) checkStateDir() error {
	fi, err := os.Stat(l.StateDir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s belongs to uid %d: run login as that user, so the server can read what it writes", l.StateDir, st.Uid)
	}
	return nil
}

func (l *Login) checkExisting() error {
	data, err := os.ReadFile(filepath.Join(l.StateDir, "oauth", l.Name+".toml"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var mark struct {
		Relogin string `toml:"relogin_required"`
	}
	_, _ = toml.Decode(string(data), &mark)
	if mark.Relogin != "" || l.Replace {
		return nil
	}
	return fmt.Errorf("%s is signed in and not marked sign-in needed; stop hush-cred and pass --replace to sign in again", l.Name)
}

func (l *Login) pasteLogin(ctx context.Context, in Instance) (oauth.Tokens, error) {
	pkce, err := oauth.GeneratePKCE()
	if err != nil {
		return oauth.Tokens{}, err
	}
	state, err := oauth.Nonce()
	if err != nil {
		return oauth.Tokens{}, err
	}
	cooldowns := oauth.OpenCooldowns(l.StateDir, discardLogger())
	if err := cooldowns.Check(in.TokenURL); err != nil {
		return oauth.Tokens{}, err
	}
	fmt.Fprintf(l.Out, "Open this URL, sign in, and paste the code it shows:\n\n  %s\n\n", oauth.PasteAuthorizeURL(in.AuthorizeURL, in.ClientID, in.RedirectURI, in.Scopes, pkce, state))
	raw, err := l.ReadCode("code#state: ")
	if err != nil {
		return oauth.Tokens{}, err
	}
	code, err := oauth.PastedCode(raw, state)
	if err != nil {
		return oauth.Tokens{}, err
	}
	return cooldowns.Ask(in.TokenURL, l.Client, func(client *http.Client) (oauth.Tokens, error) {
		return oauth.GenericEndpoint(in.TokenURL, in.ClientID, in.RedirectURI).ExchangeCode(ctx, client, code, state, pkce.Verifier)
	})
}

var pastePrompts = map[oauth.Callback]struct{ intro, prompt string }{
	oauth.CallbackPasteCode:    {"Open this URL, sign in, and paste the code it shows:", "code#state: "},
	oauth.CallbackPasteAddress: {"Open this URL and sign in. The browser ends on a page that does not load; paste that page's address:", "address: "},
}

func (l *Login) pinnedLogin(ctx context.Context, in Instance, p oauth.Provider) (oauth.Tokens, error) {
	if err := in.validate(l.Name); err != nil {
		return oauth.Tokens{}, err
	}
	pkce, err := oauth.GeneratePKCE()
	if err != nil {
		return oauth.Tokens{}, err
	}
	state, err := oauth.Nonce()
	if err != nil {
		return oauth.Tokens{}, err
	}
	cooldowns := oauth.OpenCooldowns(l.StateDir, discardLogger())
	if err := cooldowns.Check(p.TokenURL); err != nil {
		return oauth.Tokens{}, err
	}
	var code string
	if p.Callback == oauth.CallbackLoopback {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		code, err = l.loopback(ctx, p, pkce, state)
	} else {
		code, err = l.pasted(p, pkce, state)
	}
	if err != nil {
		return oauth.Tokens{}, err
	}
	return cooldowns.Ask(p.TokenURL, l.Client, func(client *http.Client) (oauth.Tokens, error) {
		return p.Endpoint(0, in.ClientSecretFile).ExchangeCode(ctx, client, code, state, pkce.Verifier)
	})
}

func (l *Login) pasted(p oauth.Provider, pkce oauth.PKCE, state string) (string, error) {
	text := pastePrompts[p.Callback]
	fmt.Fprintf(l.Out, "%s\n\n  %s\n\n", text.intro, p.Authorize(pkce, state, 0))
	raw, err := l.ReadCode(text.prompt)
	if err != nil {
		return "", err
	}
	return p.CallbackCode(raw, state, 0)
}

func (l *Login) copilot(ctx context.Context, in Instance) (oauth.Tokens, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cooldowns := oauth.OpenCooldowns(l.StateDir, discardLogger())
	if err := cooldowns.Check(in.TokenURL); err != nil {
		return oauth.Tokens{}, err
	}
	poller := oauth.NewDevicePoller(cooldowns, l.Client, in.GitHubTokenURL, in.ClientID)
	if l.Sleep != nil {
		poller.Now, poller.Sleep = l.Now, l.Sleep
	}
	poller.Waiting = oauth.WaitingLine(l.Out, false, poller.Now)
	da, err := poller.Start(ctx, in.DeviceURL, in.Scopes)
	if err != nil {
		return oauth.Tokens{}, err
	}
	target := da.VerificationURIComplete
	if target == "" {
		target = da.VerificationURI
	}
	fmt.Fprintf(l.Out, "Open %s and enter %s\n", target, da.UserCode)
	gh, err := poller.Wait(ctx, da)
	if err != nil {
		return oauth.Tokens{}, err
	}
	return oauth.Tokens{RefreshToken: gh.AccessToken}, nil
}

func discardLogger() *log.Logger { return log.New(io.Discard, "", 0) }
