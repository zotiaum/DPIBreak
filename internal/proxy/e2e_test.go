package proxy

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestRealHTTPSThroughProxy fetches a real site through the local proxy.
// The proxy resolves the name over DoH and fragments the TLS ClientHello on
// the way out, so a successful request proves that both parts work against a
// real server.
func TestRealHTTPSThroughProxy(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}

	srv := New(Config{
		Listen:        "127.0.0.1:0",
		FragmentParts: 4,
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer srv.Stop()

	proxyURL, err := url.Parse("http://" + srv.Addr())
	if err != nil {
		t.Fatalf("proxy url: %v", err)
	}
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through the proxy failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !strings.Contains(string(body), "Example Domain") {
		t.Fatalf("unexpected body: %q", string(body[:min(len(body), 120)]))
	}
}

// min returns the smaller of two ints.
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
