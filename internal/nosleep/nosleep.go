// Package nosleep holds an idle-sleep inhibit for long Fetchy client runs.
// Display blanking is left alone. Lid-close and an explicit Sleep still work.
package nosleep

import "sync"

// Guard holds a platform inhibit until Release. Release is idempotent and
// nil-safe. Start never fails the caller: missing helpers become a no-op.
type Guard struct {
	rel  func()
	once sync.Once
}

// Start asks the OS not to idle-sleep. Always returns a non-nil Guard.
func Start() *Guard {
	rel, ok := acquirePlatform()
	if !ok || rel == nil {
		return &Guard{}
	}
	return &Guard{rel: rel}
}

// Release drops the inhibit. Safe on nil and on a second call.
func (g *Guard) Release() {
	if g == nil {
		return
	}
	g.once.Do(func() {
		if g.rel != nil {
			g.rel()
		}
	})
}
