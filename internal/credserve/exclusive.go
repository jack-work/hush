//go:build linux

package credserve

import (
	"fmt"
	"slices"
)

var builtinPrincipals = []string{"cred", "drop"}

func (c *Config) validateExclusive() error {
	for pname, p := range c.Principals {
		for _, cred := range slices.Concat(p.Credentials, p.RefreshCredentials) {
			if c.Instances[cred].Exclusive && slices.Contains(builtinPrincipals, pname) {
				return fmt.Errorf("cred config: principal %s: %s is exclusive and the builtin %s principal is never granted one", pname, cred, pname)
			}
		}
	}
	if c.Systemd != nil {
		for unit, grants := range c.Systemd.Units {
			for id, inst := range grants {
				if c.Instances[inst].Exclusive {
					return fmt.Errorf("cred config: systemd: unit %s: credential %s: %s is exclusive to the principals that name it, never by LoadCredential", unit, id, inst)
				}
			}
		}
	}
	return nil
}
