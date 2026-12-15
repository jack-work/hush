package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

var ErrClientSecretRequired = errors.New("the Google OAuth client asks for its client secret")

var googleErrorCodes = map[string]bool{
	"invalid_grant":          true,
	"invalid_client":         true,
	"invalid_request":        true,
	"invalid_scope":          true,
	"unauthorized_client":    true,
	"unsupported_grant_type": true,
	"access_denied":          true,
}

func withClientSecret(form url.Values, path string) error {
	if path == "" {
		return nil
	}
	secret, err := ReadClientSecret(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRefreshTransient, err)
	}
	form.Set("client_secret", secret)
	return nil
}

func googleRefusal(status int, header http.Header, raw []byte) error {
	class := classifyRefusal(status, header, raw)
	if errors.Is(class, ErrRefreshTransient) {
		if busyClass(status, endpointErrorCode(raw)) == "" {
			return fmt.Errorf("%w: not answered by Google's authorization server (HTTP %d)", class, status)
		}
		return fmt.Errorf("%w: Google token service busy (HTTP %d)", class, status)
	}
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &e)
	if (e.Error == "invalid_client" || e.Error == "invalid_request") && strings.Contains(strings.ToLower(e.Description), "client_secret") {
		return fmt.Errorf("%w: %w (HTTP %d)", class, ErrClientSecretRequired, status)
	}
	if googleErrorCodes[e.Error] {
		return fmt.Errorf("%w: Google token request refused (HTTP %d, %s)", class, status, e.Error)
	}
	return fmt.Errorf("%w: Google token request refused (HTTP %d)", class, status)
}
