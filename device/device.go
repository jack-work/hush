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
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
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
	Check     func(Prompt) error
	Open      func(url string)
}

type Prompt struct {
	URI         string
	URIComplete string
	UserCode    string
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

	ErrUnshowable = oauth.ErrDeviceUnshowable
)

type Cooling = oauth.CoolingError

func OnHostOf(address string) func(Prompt) error {
	home, homeErr := url.Parse(address)
	return func(p Prompt) error {
		for _, raw := range []string{p.URI, p.URIComplete} {
			page, err := url.Parse(raw)
			if homeErr != nil || home.Host == "" || err != nil || raw != "" && (page.Scheme != home.Scheme || page.Host != home.Host) {
				return errors.New("device: the sign-in page is not on the provider's host; it was not shown and nothing is running")
			}
		}
		return nil
	}
}

func Code(err error) string { return oauth.DeviceErrorCode(err) }

func Trouble(err error) string { return oauth.DeviceTrouble(err) }

func Countdown(out io.Writer) (show func(stops time.Time), done func()) {
	file, ok := out.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return oauth.TimeLeftLine(out, false, time.Now), func() {}
	}
	line, open := oauth.TimeLeftLine(out, true, time.Now), false
	return func(stops time.Time) {
			line(stops)
			open = true
		}, func() {
			if open {
				fmt.Fprintln(out)
			}
			open = false
		}
}

func Clock(at time.Time) string {
	return at.Add(time.Minute - time.Nanosecond).Truncate(time.Minute).Local().Format("15:04 on Mon 2 Jan")
}

func (l Login) Run(ctx context.Context) (Tokens, error) {
	if l.StateDir == "" {
		dir, err := config.StateDir()
		if err != nil {
			return Tokens{}, err
		}
		l.StateDir = dir
	}
	if l.Client == nil {
		l.Client = &http.Client{Timeout: 30 * time.Second}
	}
	client := *l.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if l.Out == nil {
		l.Out = os.Stderr
	}
	poller := oauth.NewDevicePoller(oauth.OpenCooldowns(l.StateDir, log.New(l.Out, "", 0)), &client, l.TokenURL, l.ClientID)
	da, err := poller.Start(ctx, l.DeviceURL, l.Scopes)
	if err != nil {
		return Tokens{}, err
	}
	asked := Prompt{URI: da.VerificationURI, URIComplete: da.VerificationURIComplete, UserCode: da.UserCode}
	if l.Check != nil {
		if err := l.Check(asked); err != nil {
			return Tokens{}, err
		}
	}
	target := asked.URIComplete
	if target == "" {
		target = asked.URI
	}
	fmt.Fprintf(l.Out, "\n  Open:  %s\n  Code:  %s\n\n", target, da.UserCode)
	if l.Open != nil {
		l.Open(target)
	}
	show, done := Countdown(l.Out)
	poller.Waiting = func(da *oauth.DeviceAuth) { show(da.Stops()) }
	poller.Waiting(da)
	tok, err := poller.Wait(ctx, da)
	done()
	if err != nil {
		return Tokens{}, err
	}
	return Tokens{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, ExpiresIn: tok.ExpiresIn}, nil
}
