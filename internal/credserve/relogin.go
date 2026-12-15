//go:build linux

package credserve

import (
	"fmt"
	"sort"
	"strings"
)

func ReloginAdvice(c *Config) func(name string) string {
	var routes []string
	for _, name := range sortedPrincipals(c) {
		p := c.Principals[name]
		if !p.Login || p.Socket == "" {
			continue
		}
		route := p.Socket
		if len(p.Users) > 0 {
			route += " (users " + strings.Join(p.Users, ", ") + ")"
		}
		routes = append(routes, route)
	}
	return func(cred string) string {
		if _, ok := c.Instances[cred]; !ok {
			return ""
		}
		if len(routes) == 0 {
			return fmt.Sprintf("stop the minter, then run `hush cred login %s` as its user; while it runs the state lock refuses that command", cred)
		}
		return fmt.Sprintf("POST /login-start/%s then /login-complete/%s on %s; `hush cred login` is refused while the minter holds the state lock", cred, cred, strings.Join(routes, " or "))
	}
}

func sortedPrincipals(c *Config) []string {
	names := make([]string, 0, len(c.Principals))
	for name := range c.Principals {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
