package integration

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/ClarineWomac48/traefik/pkg/middlewares/auth"
)

func TestForwardAuthIntegration(t *testing.T) {
	// Spin up Mock Auth Server (auth.local)
	var authRequestCount int
	var authMu sync.Mutex
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMu.Lock()
		authRequestCount++
		authMu.Unlock()
		w.Header().Set("X-Auth-User", "test-user")
		w.WriteHeader(http.StatusOK)
	}))
	defer authServer.Close()

	// Spin up Mock Upstream Server A (upstream-a.local)
	var upstreamAMu sync.Mutex
	var upstreamAHeaders []http.Header
	upstreamA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAMu.Lock()
		upstreamAHeaders = append(upstreamAHeaders, r.Header.Clone())
		upstreamAMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstreamA.Close()

	// Spin up Mock Upstream Server B (upstream-b.local)
	upstreamB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstreamB.Close()

	authHost := authServer.Listener.Addr().String()
	upstreamAHost := upstreamA.Listener.Addr().String()

	var authConns sync.Map
	var upstreamConns sync.Map

	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		target := addr
		switch host {
		case "auth.local":
			target = authHost
		case "upstream-a.local":
			target = upstreamAHost
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, target)
		if err == nil {
			localAddr := conn.LocalAddr().String()
			if host == "auth.local" {
				authConns.Store(localAddr, true)
			} else if host == "upstream-a.local" {
				upstreamConns.Store(localAddr, true)
			}
		}
		return conn, err
	}

	// Create the ForwardAuth middleware
	// We configure it to forward to upstream-a.local
	nextTransport := &http.Transport{
		DialContext: dialer,
	}
	nextClient := &http.Client{
		Transport: nextTransport,
	}

	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://upstream-a.local", r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for k, vv := range r.Header {
			for _, v := range vv {
				req.Header.Add(k, v)
			}
		}
		resp, err := nextClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
	})

	fa := auth.NewForwardAuth("http://auth.local", nextHandler, []string{"X-Auth-User"}, false, nil)
	// Override the client's transport with our custom dialer transport
	fa.Client = &http.Client{
		Transport: &http.Transport{
			DialContext: dialer,
		},
	}

	// Send 100 concurrent requests
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "http://example.com", nil)
			req.Header.Set("Authorization", "Bearer secret-token")
			req.Header.Set("Cookie", "session=123456")
			rw := httptest.NewRecorder()
			fa.ServeHTTP(rw, req)
		}()
	}
	wg.Wait()

	// Assertions
	authMu.Lock()
	if authRequestCount != 100 {
		t.Errorf("Expected 100 auth requests, got %d", authRequestCount)
	}
	authMu.Unlock()

	upstreamAMu.Lock()
	if len(upstreamAHeaders) != 100 {
		t.Errorf("Expected 100 requests to upstream A, got %d", len(upstreamAHeaders))
	}
	for _, hdr := range upstreamAHeaders {
		if hdr.Get("Authorization") != "" {
			t.Errorf("Leaked Authorization header to upstream A")
		}
		if hdr.Get("Cookie") != "" {
			t.Errorf("Leaked Cookie header to upstream A")
		}
		if hdr.Get("X-Auth-User") != "test-user" {
			t.Errorf("Expected X-Auth-User header to be set, got %q", hdr.Get("X-Auth-User"))
		}
	}
	upstreamAMu.Unlock()

	// Assert that no TCP connections established for auth.local are reused for upstream-a.local
	authConns.Range(func(key, value interface{}) bool {
		if _, ok := upstreamConns.Load(key); ok {
			t.Errorf("TCP connection %s was reused between auth.local and upstream-a.local", key)
		}
		return true
	})
}
