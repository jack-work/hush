//go:build linux

package credserve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// KindExec is a credential some other tool already holds (a CLI's token
// cache, an OS keyring): hush runs Command, which prints
// {"token": "...", "expires_at": <unix seconds>} on stdout, and serves the
// result until it is about to expire. hush keeps no state for it and never
// sees a refresh token; signing in is the tool's own business. Exit status 3
// means "sign-in needed"; any other failure is transient.
const KindExec = "exec"

const (
	defaultExecTimeout = 30 * time.Second
	maxExecTimeout     = 5 * time.Minute
	maxExecOutput      = 64 << 10
	execExitSignIn     = 3
)

var (
	errExecSignIn    = errors.New("sign-in needed")
	errExecTransient = errors.New("credential command failed")
)

func (in Instance) validateExec(name string) error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("cred config: instance %s: "+format, append([]any{name}, a...)...)
	}
	if len(in.Command) == 0 || in.Command[0] == "" {
		return fail("command is required")
	}
	if !strings.HasPrefix(in.Command[0], "/") {
		return fail("command[0] %q is not an absolute path", in.Command[0])
	}
	if in.AuthorizeURL != "" || in.TokenURL != "" || in.RedirectURI != "" || in.ClientID != "" || in.Scopes != "" || in.DeviceURL != "" || in.GitHubTokenURL != "" || in.Lease != "" {
		return fail("kind %q takes command and timeout only", KindExec)
	}
	if _, err := in.execTimeout(); err != nil {
		return fail("%v", err)
	}
	return nil
}

func (in Instance) execTimeout() (time.Duration, error) {
	if in.Timeout == "" {
		return defaultExecTimeout, nil
	}
	d, err := time.ParseDuration(in.Timeout)
	if err != nil || d <= 0 || d > maxExecTimeout {
		return 0, fmt.Errorf("timeout %q must be a duration in (0, %s]", in.Timeout, maxExecTimeout)
	}
	return d, nil
}

func (s *Server) runExec(name string) (mintedToken, error) {
	in := s.cfg.Instances[name]
	timeout, _ := in.execTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, in.Command[0], in.Command[1:]...)
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, n: maxExecOutput}
	cmd.Stderr = io.Discard // a tool's diagnostics may carry secrets: never logged
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr) && exitErr.ExitCode() == execExitSignIn:
		s.logger.Printf("cred: %s: command reports sign-in needed", name)
		return mintedToken{}, errExecSignIn
	case ctx.Err() != nil:
		s.logger.Printf("cred: %s: command timed out after %s", name, timeout)
		return mintedToken{}, errExecTransient
	case errors.As(err, &exitErr):
		s.logger.Printf("cred: %s: command failed: exit %d", name, exitErr.ExitCode())
		return mintedToken{}, errExecTransient
	case err != nil:
		s.logger.Printf("cred: %s: command did not run", name)
		return mintedToken{}, errExecTransient
	}
	var doc struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if json.Unmarshal(out.Bytes(), &doc) != nil || doc.Token == "" || doc.ExpiresAt <= 0 {
		s.logger.Printf("cred: %s: command printed no {token, expires_at}", name)
		return mintedToken{}, errExecTransient
	}
	exp := time.Unix(doc.ExpiresAt, 0)
	if exp.Sub(s.Now()) < serveFloor {
		s.logger.Printf("cred: %s: command printed a token that expires within %s", name, serveFloor)
		return mintedToken{}, errExecTransient
	}
	return mintedToken{token: doc.Token, expires: exp}, nil
}

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > l.n {
		return 0, errors.New("command output too large")
	}
	l.n -= len(p)
	return l.w.Write(p)
}
