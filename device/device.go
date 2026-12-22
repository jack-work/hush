// Package device signs a person in with the OAuth device flow (RFC 8628),
// at a pace the server can bear. A program that has its own polling loop can
// drop it for this one.
//
// Requests stop at ten minutes or when the code ends. A server that says to
// wait is obeyed, and so is a wait hush already knows of: both are kept in
// hush's state directory, ~/.local/state/hush unless StateDir says otherwise.
package device

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/oauth"
)

type Login struct {
	DeviceURL string
	TokenURL  string
	ClientID  string
	Scopes    string
	StateDir  string
	Client    *http.Client
	Out       io.Writer
	Open      func(url string)
}

type Tokens struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
}

var (
	ErrDenied  = oauth.ErrDeviceDenied
	ErrExpired = oauth.ErrDeviceExpired
	ErrStopped = oauth.ErrDeviceStopped
)

type Cooling = oauth.CoolingError

func (l Login) Run(ctx context.Context) (Tokens, error) {
	if l.StateDir == "" {
		cfg, err := config.Load()
		if err != nil {
			return Tokens{}, err
		}
		l.StateDir = cfg.StateDir
	}
	if l.Client == nil {
		l.Client = &http.Client{Timeout: 30 * time.Second}
	}
	if l.Out == nil {
		l.Out = os.Stderr
	}
	poller := oauth.NewDevicePoller(oauth.OpenCooldowns(l.StateDir, log.New(l.Out, "", 0)), l.Client, l.TokenURL, l.ClientID)
	da, err := poller.Start(ctx, l.DeviceURL, l.Scopes)
	if err != nil {
		return Tokens{}, err
	}
	target := da.VerificationURIComplete
	if target == "" {
		target = da.VerificationURI
	}
	fmt.Fprintf(l.Out, "\n  Open:  %s\n  Code:  %s\n\n", target, da.UserCode)
	if l.Open != nil {
		l.Open(target)
	}
	file, ok := l.Out.(*os.File)
	terminal := ok && term.IsTerminal(int(file.Fd()))
	poller.Waiting = oauth.WaitingLine(l.Out, terminal, time.Now)
	poller.Waiting(da)
	tok, err := poller.Wait(ctx, da)
	if terminal {
		fmt.Fprintln(l.Out)
	}
	if err != nil {
		return Tokens{}, err
	}
	return Tokens{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, ExpiresIn: tok.ExpiresIn}, nil
}
