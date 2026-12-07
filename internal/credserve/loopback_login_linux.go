package credserve

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/jack-work/hush/internal/oauth"
)

type loginCallback struct {
	code string
	err  error
}

func (l *Login) loopback(ctx context.Context, p oauth.Provider, pkce oauth.PKCE, state string) (string, error) {
	redirect, err := url.Parse(p.Redirect(0))
	if err != nil {
		return "", err
	}
	listen := l.Listen
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp", net.JoinHostPort("127.0.0.1", redirect.Port()))
	if err != nil {
		return "", fmt.Errorf("%s callback port %s unavailable", p.Label, redirect.Port())
	}
	defer ln.Close()
	results := make(chan loginCallback, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, ErrorLog: discardLogger(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet || r.URL.Path != redirect.Path || r.Host != redirect.Host {
			http.Error(w, "invalid callback", 400)
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q["state"]) != 1 || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "invalid state", 400)
			return
		}
		if q.Get("error") != "" || len(q["code"]) != 1 || q.Get("code") == "" || len(q.Get("code")) > 8192 {
			http.Error(w, "login refused", 400)
			select {
			case results <- loginCallback{err: fmt.Errorf("%s authorization refused", p.Label)}:
			default:
			}
			return
		}
		select {
		case results <- loginCallback{code: q.Get("code")}:
			fmt.Fprintln(w, "Login received. You can close this window.")
		default:
			http.Error(w, "callback already received", 409)
		}
	})}
	defer closeAfterInFlightResponses(srv)
	go srv.Serve(ln)
	fmt.Fprintf(l.Out, "Open this URL for a fresh %s login:\n\n%s\n\n", p.Label, p.Authorize(pkce, state, 0))
	var result loginCallback
	select {
	case result = <-results:
	case <-ctx.Done():
		return "", fmt.Errorf("%s login cancelled or timed out", p.Label)
	}
	return result.code, result.err
}

func closeAfterInFlightResponses(srv *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if srv.Shutdown(ctx) != nil {
		srv.Close()
	}
}
