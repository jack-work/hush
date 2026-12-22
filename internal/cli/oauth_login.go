package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jack-work/hush/client"
	"github.com/jack-work/hush/internal/oauth"
)

func init() {
	f := oauthLoginCmd.Flags()
	f.String("authorize-url", "", "OAuth authorize endpoint (required)")
	f.String("token-url", "", "OAuth token endpoint (required)")
	f.String("redirect-uri", "", "OAuth redirect URI (required)")
	f.String("client-id", "", "OAuth client ID (required)")
	f.String("scopes", "", "OAuth scopes (space-separated)")
	oauthCmd.AddCommand(oauthLoginCmd)
}

var oauthLoginCmd = &cobra.Command{
	Use:   "login <name>",
	Short: "Run the OAuth authorization-code flow and register the result",
	Long: `Drive a full PKCE-based OAuth login: generate a verifier+challenge, open
the authorize URL in a browser, prompt for the code#state the provider
shows, exchange the code at the token endpoint, and register the resulting
tokens with the hush agent. The pasted state must be this login's.

After login, the agent owns the credential and will refresh it proactively.`,
	Args: cobra.ExactArgs(1),
	RunE: runOAuthLogin,
}

func runOAuthLogin(cmd *cobra.Command, args []string) error {
	name := args[0]

	authURL, _ := cmd.Flags().GetString("authorize-url")
	tokURL, _ := cmd.Flags().GetString("token-url")
	redirURI, _ := cmd.Flags().GetString("redirect-uri")
	clientID, _ := cmd.Flags().GetString("client-id")
	scopes, _ := cmd.Flags().GetString("scopes")

	reader := bufio.NewReader(os.Stdin)
	if authURL == "" {
		authURL = promptLine(reader, "authorize_url: ")
	}
	if tokURL == "" {
		tokURL = promptLine(reader, "token_url: ")
	}
	if redirURI == "" {
		redirURI = promptLine(reader, "redirect_uri: ")
	}
	if clientID == "" {
		clientID = promptLine(reader, "client_id: ")
	}
	if scopes == "" {
		scopes = promptLine(reader, "scopes (optional): ")
	}

	if authURL == "" || tokURL == "" || redirURI == "" || clientID == "" {
		return fmt.Errorf("authorize_url, token_url, redirect_uri, and client_id are all required")
	}

	cooldowns := openCooldowns(cfg.StateDir)
	if err := cooldowns.Check(tokURL); err != nil {
		return err
	}

	c, err := connectAgent(context.Background())
	if err != nil {
		return err
	}

	login, err := readPastedLogin(reader, os.Stderr, openBrowser, authURL, clientID, redirURI, scopes)
	if err != nil {
		return err
	}

	tokens, err := cooldowns.Ask(tokURL, &http.Client{Timeout: 30 * time.Second}, func(httpc *http.Client) (oauth.Tokens, error) {
		return oauth.GenericEndpoint(tokURL, clientID, redirURI).ExchangeCode(context.Background(), httpc, login.code, login.state, login.verifier)
	})
	if err != nil {
		return fmt.Errorf("token exchange: %w", err)
	}

	if err := c.OAuthRegister(client.OAuthRegisterRequest{
		Name:         name,
		AuthorizeURL: authURL,
		TokenURL:     tokURL,
		RedirectURI:  redirURI,
		ClientID:     clientID,
		Scopes:       scopes,
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresIn:    tokens.ExpiresIn,
	}); err != nil {
		return fmt.Errorf("register with agent: %w", err)
	}

	fmt.Fprintf(os.Stderr, "Logged in. Registered %q with the hush agent (access token expires in %d seconds).\n",
		name, tokens.ExpiresIn)
	return nil
}

type pastedLogin struct {
	code, state, verifier string
}

func readPastedLogin(in *bufio.Reader, out io.Writer, open func(string), authURL, clientID, redirURI, scopes string) (pastedLogin, error) {
	pkce, err := oauth.GeneratePKCE()
	if err != nil {
		return pastedLogin{}, fmt.Errorf("generate PKCE: %w", err)
	}
	state, err := oauth.Nonce()
	if err != nil {
		return pastedLogin{}, fmt.Errorf("generate state: %w", err)
	}
	target := oauth.PasteAuthorizeURL(authURL, clientID, redirURI, scopes, pkce, state)
	fmt.Fprintf(out, "Opening browser for login...\n\n  %s\n\n", target)
	open(target)
	fmt.Fprint(out, "Paste the code#state: ")
	line, err := in.ReadString('\n')
	if err != nil {
		return pastedLogin{}, fmt.Errorf("read code: %w", err)
	}
	code, err := oauth.PastedCode(line, state)
	if err != nil {
		return pastedLogin{}, err
	}
	return pastedLogin{code: code, state: state, verifier: pkce.Verifier}, nil
}

// openBrowser makes a best effort and never fails a login: on a headless
// box there is nothing to open, and the URL has already been printed. That
// matters for the device flow, whose whole point is working where no
// browser exists.
func openBrowser(target string) {
	if runtime.GOOS == "linux" &&
		strings.TrimSpace(os.Getenv("DISPLAY")) == "" &&
		strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	_ = cmd.Start()
}
