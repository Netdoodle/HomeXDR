//go:build darwin

package darwin

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/api"
)

// The file sensor's status reports what the rate limit dropped, per tree.
func TestFileSensorStatusReportsDropsPerTree(t *testing.T) {
	s := newFileSensor(api.FileSensorConfig{Paths: []string{"/tmp", "/Users"}}, nil,
		platform.Env{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for range fileBurst + 10 {
		s.limiter.Allow("/private/tmp/flood")
	}
	if !s.limiter.Allow("/Library/LaunchDaemons/com.example.plist") || !s.limiter.Allow("/Users/alice/x") {
		t.Error("a temp flood hid changes elsewhere")
	}
	st := s.Status()
	if st.Name != "file" || !strings.Contains(st.Message, "temp ") {
		t.Errorf("status = %+v", st)
	}
}
