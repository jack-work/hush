//go:build linux

package credserve

import "github.com/jack-work/hush/internal/oauth"

func pinnedProvider(kind string) oauth.Provider {
	p, ok := oauth.PinnedProvider(kind)
	if !ok {
		panic("no pinned provider " + kind)
	}
	return p
}
