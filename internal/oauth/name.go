package oauth

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

var ErrInvalidName = errors.New("oauth: a credential name must be one path element")

func checkName(name string) error {
	if name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%w, not %q", ErrInvalidName, name)
	}
	return nil
}
