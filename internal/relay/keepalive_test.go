package relay_test

import (
	"testing"

	"github.com/os-info/Fetchy/internal/relay"
	"github.com/os-info/Fetchy/internal/sender"
)

// The relay must not drop an idle data connection that the sender keeps
// alive. If the sender keepalive is raised, raise spliceIdle with it; a
// lower keepalive is fine (older clients still send every 120 s).
func TestSpliceIdleCoversKeepalive(t *testing.T) {
	if relay.SpliceIdle < 3*sender.DefaultKeepalive {
		t.Fatalf("relay idle %v < 3 x sender keepalive %v", relay.SpliceIdle, sender.DefaultKeepalive)
	}
}
