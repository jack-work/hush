package oauth

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
)

var (
	legacyEndpointRE = regexp.MustCompile(`^(?:(?:entra|copilot) )?token (?:endpoint|exchange) (\d{3})(?:: ([A-Za-z0-9_.\-]{1,64}))?`)
	legacyHTTPRE     = regexp.MustCompile(`^(?:ChatGPT|Anthropic|Google) token (?:request refused|service busy) \(HTTP (\d{3})(?:, ([A-Za-z0-9_.\-]{1,64}))?\)`)
	legacyNetworkRE  = regexp.MustCompile(`(?i)unreachable|dial tcp|connection (?:refused|reset)|no such host|i/o timeout|deadline exceeded`)
)

func legacyReasonFacts(reason string) (status int, code string, network bool) {
	for _, re := range []*regexp.Regexp{legacyEndpointRE, legacyHTTPRE} {
		if m := re.FindStringSubmatch(reason); m != nil {
			status, _ = strconv.Atoi(m[1])
			return status, m[2], false
		}
	}
	return 0, "", legacyNetworkRE.MatchString(reason)
}

func (p plaintextTokens) transientLatch(grant string) (class string, ok bool) {
	if p.relogin == "" {
		return "", false
	}
	status, code, network := p.reloginStatus, p.reloginCode, false
	classify := refusalClass
	if status == 0 && code == "" {
		status, code, network = legacyReasonFacts(p.relogin)
		classify = retryClass
	}
	if grant == GrantCopilot && status == http.StatusUnauthorized {
		return "", false
	}
	if class := classify(status, code); class != "" {
		return class, true
	}
	if network {
		return "network", true
	}
	return "", false
}

func (m *Manager) dropTransientLatch(cfg Config, tok plaintextTokens) (plaintextTokens, bool, error) {
	class, ok := tok.transientLatch(cfg.Grant)
	if !ok {
		return tok, false, nil
	}
	next := tok
	next.relogin, next.reloginStatus, next.reloginCode = "", 0, ""
	if err := m.saveFileKeepingMode(cfg, next); err != nil {
		return tok, false, fmt.Errorf("clear relogin latch: %w", err)
	}
	m.logger.Printf("oauth: %s: relogin latch left by a transient refusal (%s) dropped; refreshing as normal", cfg.Name, class)
	return next, true, nil
}

func (m *Manager) loadWithoutTransientLatch(cfg Config, tok plaintextTokens) (plaintextTokens, bool) {
	next, dropped, err := m.dropTransientLatch(cfg, tok)
	if err != nil {
		m.logger.Printf("oauth: %s: %v", cfg.Name, err)
		return tok, false
	}
	return next, dropped
}
