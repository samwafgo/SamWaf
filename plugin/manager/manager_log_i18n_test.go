package manager

import (
	"io"
	"os"
	"strings"
	"testing"
	"unicode"
)

func hasHanInShutdownTest(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestShutdownLogsEnglishOnly(t *testing.T) {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	pm := &PluginManager{
		stopChan: make(chan struct{}),
		plugins:  make(map[string]*PluginInstance),
	}
	shutdownErr := pm.Shutdown()
	_ = w.Close()
	os.Stdout = old
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if shutdownErr != nil {
		t.Fatalf("Shutdown returned error: %v", shutdownErr)
	}
	text := string(out)
	if hasHanInShutdownTest(text) {
		t.Fatalf("Shutdown stdout contains Han: %q", text)
	}
	if !strings.Contains(text, "[PluginManager] shutting down all plugins, total: 0") ||
		!strings.Contains(text, "[PluginManager] all plugins shut down") {
		t.Fatalf("Shutdown stdout missing expected English lines: %q", text)
	}
}
