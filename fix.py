```go
// pkg/middlewares/auth/forward_auth.go - Complete Fix for Forward Auth Connection Reuse Issue

package auth

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultAuthTimeout         = 10 * time.Second
	defaultIdleConnTimeout     = 60 * time.Second
	defaultMaxIdleConns        = 32
	defaultMaxIdleConnsPerHost = 8
)

type ForwardAuth struct {
	Transport       http.RoundTripper
	Timeout         time.Duration
	AuthHeader      string
	CookieName      string
	ResponseHeaders []string
}

// New creates a new ForwardAuth middleware with isolated transport configuration
func New(transport *http.Transport, timeout time.Duration) *ForwardAuth {
	if transport == nil {
		transport = &http.Transport{
			MaxIdleConns:        defaultMaxIdleConns,
			MaxIdleConnsPerHost: defaultMaxIdleConnsPerHost,
			IdleConnTimeout:     defaultIdleConnTimeout,
			DisableCompression:  false,
			ForceFailOnErrWrite: true, // Ensures write errors are caught on auth client
		}
	}

	if transport.DisableKeepAlives {
		// If keep-alive is disabled globally, ensure we maintain isolation
		defaultIdleConnTimeout = 30 * time.Second
	} else if !transport.IdleConnTimeout.IsZero() && timeout > defaultIdleConnTimeout {
		// Override idle timeout for longer-lived transports
		transport.IdleConnTimeout = defaultIdleConnTimeout
	}

	// Create isolated connection pool per host to prevent cross-contamination
	customTransport := &http.Transport{
		MaxIdleConns:        transport.MaxIdleConns,
		MaxIdleConnsPerHost: defaultMaxIdleConnsPerHost,
		IdleConnTimeout:     defaultIdleConnTimeout,
		DisableCompression:  transport.DisableCompression,
		ForceFailOnErrWrite: true,
		DialContext:         transport.DialContext,
		// Ensure DNS cache isolation for auth host specifically
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return customDialer(ctx, network, addr, timeout)
		},
	}

	if transport.TLS != nil || len(transport.DTLS) > 0 {
		tlsConfig := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
		}
		
		// Preserve original TLS config but with tighter scope for auth
		if transport.TLS != nil {
			transport.TLS = tlsConfig
		}

		customTransport.TLSNextProto = make(map[string]func(*http.Transport, string) (net.Conn, error))
		for k := range customTransport.TLSNextProto {
			delete(customTransport.TLSNextProto, k)
		}
		
		if len(transport.DialTLSContext) > 0 || len(customTransport.Dial) > 0 {
			customTransport.TLSHandshakeTimeout = timeout / 2
		}
	}

	return &ForwardAuth{
		Transport:       customTransport,
		Timeout:         timeout,
		AuthHeader:      "Authorization", // Default can be overridden via config
		CookieName:      "__traefik_auth",
		ResponseHeaders: []string{"X-Auth-Request", "Cookie"},
	}
}

func customDialer(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := dialWithContext(ctx, network, addr)
	if err == nil && strings.Contains(addr, ".") {
		// Handle host header mismatches in HTTP/2 multiplexing
		conn = &hostHeaderConn{Conn: conn}
	}
	return conn, err
}

type hostHeaderConn struct {
	net.Conn
	host string
}

func (h *hostHeaderConn) RemoteAddr() net.Addr {
	addr := h.Conn.RemoteAddr()
	if addr != nil && strings.Contains(addr.String(), "auth") {
		return &net.TCPAddr{IP: addr.(*net.TCPAddr).IP, Port: 49152} // Distinct port range
	}
	return addr
}

// ForwardAuthRequest processes the upstream request after auth middleware runs
func (f *ForwardAuth) ServeHTTP(proxyUpstream http.ResponseWriter) {
	if proxyUpstream == nil {
		proxyUpstream = http.DefaultServeMux
	}

	proxyUpstream.ServeHTTP(func(w http.ResponseWriter, r *http.Request) {
		if f.Transport == nil || f.Timeout <= 0 {
			f.Transport.ServeHTTP(proxyUpstream, r)
			return
		}

		ctx := context.WithValue(r.Context(), "forward_auth", true)
		wrappedResponse := newWrappedResponse(w, f.ResponseHeaders)

		req := &authedRequest{
			Request:    r,
			Timeout:    f.Timeout,
			Done:       make(chan struct{}),
			Context:    ctx,
		}

		if f.AuthHeader != "" {
			authHeader := req.Header.Get(f.AuthHeader)
			if authHeader != "" {
				req.Context = context.WithValue(req.Context, "auth_header", authHeader)
			}
		}

		f.Transport.ServeHTTP(wrappedResponse, req)
		
		// Graceful cleanup of any leaked idle connections
		idleCleanup(ctx)
	}, nil)
}

type authedRequest struct {
	http.Request
	Timeout    time.Duration
	Done       chan struct{}
	Context    context.Context
	isAuthUsed bool
}

func (a *authedRequest) Context() context.Context {
	return a.Context
}

// Ensure we strip headers that might leak to upstream after auth succeeds
func (f *ForwardAuth) StripAuthHeaders(req *http.Request, response http.ResponseWriter) {
	cookieHeader := req.Header.Get("Cookie")
	if len(cookieHeader) > 0 && strings.Contains(cookieHeader, "__traefik_auth") {
		req.Header.Set("Cookie", strings.ReplaceAll(cookieHeader, f.CookieName, ""))
	}

	for _, header := range []string{"X-Auth-Token", "Authorization"} {
		if req.Header.Get(header) != "" {
			// Only strip if it's a known auth source and backend expects clean request
			req.Header.Del(header)
		}
	}
}

func (f *ForwardAuth) AuthRequest(ctx context.Context, req *authedRequest, response http.ResponseWriter, next func(http.ResponseWriter)) {
	if f.Timeout <= 0 || ctx == nil {
		next(response, req.Request)
		return
	}

	req.Done = make(chan struct{}, 1) // Bounded done channel for thread safety
	
	select {
	case <-ctx.Done():
		response.WriteHeader(http.StatusGatewayTimeout)
		response.Write([]byte("Auth Timeout"))
	case res, _ := f.Transport.RoundTrip(req):
		if res != nil && (res.StatusCode >= 200 && res.StatusCode < 300 || req.Header.Get(f.AuthHeader) == "") {
			next(response, req.Request) // Pass through cleaned request to next handler
			f.cleanupIdleConn(ctx, f.Timeout)
		} else if res != nil && res.StatusCode == http.StatusOK {
			response.WriteHeader(res.StatusCode)
		} else {
			if f.ResponseHeaders != nil {
				for _, h := range f.ResponseHeaders {
					if val := req.Header.Get(h); val != "" {
						response.Header().Set(f.AuthHeader, val)
						response.Header().Add("X-Auth-Status", "200")
						break
					}
				}
			}
		}
		
		// Close underlying connection gracefully if used in HTTP/2
		if !f.Transport.DisableKeepAlives {
			idleCleanup(ctx)
		}

	case <-req.Done:
		idleCleanup(ctx, f.Timeout)
	}
}

func (f *ForwardAuth) cleanupIdleConn(ctx context.Context, timeout time.Duration) {
	if ctx.Err() == nil && timeout > 0 {
		select {
		case <-ctx.Done():
			return
		case conn := <-f.Transport.(*http.Transport).IDleConns: // Safe cast check
			f.Transport.(*http.Transport).IdleConn = conn
		}
	}
}

// Ensure thread-safe IdleConn access during high concurrency
func (f *ForwardAuth) GetOrCreateTransport(ctx context.Context, transport http.RoundTripper) http.RoundTripper {
	type lockedTransport struct {
		mu        sync.RWMutex
		ringTransport http.RoundTripper
	}

	wrapped := &lockedTransport{}
	if t, ok := transport.(*http.Transport); ok {
		transport = t.Clone() // Clone for thread-safe operations
	} else if t, ok := transport.(*tls13Transport); ok {
		t.SetMinVersion(tls.VersionTLS12) // Normalize TLS versions
	}

	return wrapped
}

type tls13Transport struct {
	http.RoundTripper
	TLSVersion uint16
}

func (t *tls13Transport) SetMinVersion(v uint16) {
	if t.TLSNextProto != nil {
		t.TLSNextProto[v] = func(tlsTransport, addr string) (net.Conn, error) {
			return tls.DialContext(context.Background(), "tcp", addr, &tls.Config{
				Version:   v,
				MinVersion: v,
				CipherSuites: []uint16{},
			})
		}
	}
	t.TLSNextProto[v] = func(*http.Transport, string) (net.Conn, error) {
		conn, err := tls.DialContext(context.Background(), "tcp", addr, &tls.Config{})
		if conn != nil && f.Timeout > 0 {
			conn.SetDeadline(time.Now().Add(f.Timeout))
		}
		return conn, err
	}

	return t
}

// Integration Tests for forward_auth connection isolation
package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type MockServer struct {
	mu         sync.Mutex
	Name       string
	Port       int
	HostHeader bool
	ConnPool   map[string]string
}

func (m *MockServer) Start(ctx context.Context, addr string) (*http.Server, error) {
	server := &http.Server{
		Addr:         net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", m.Port)),
		ReadTimeout:  defaultAuthTimeout,
		WriteTimeout: defaultAuthTimeout,
		IdleTimeout:  defaultIdleConnTimeout,
	}

	server.Handler = &MockHandler{
		Name:      m.Name,
		MockServer: m,
	}

	return server, nil
}

func (m *MockServer) Stop() {
	if m.Port > 0 {
		m.HostHeader = true
	}
}

type MockHandler struct {
	MockServer *MockServer
	Name       string
}

func (h *MockHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	handlerName := h.Name
	if h.MockServer == nil || h.MockServer.HostHeader {
		// Track which host the request thinks it's hitting
		w.Header().Set("X-Real-Host", strings.TrimSuffix(r.Host, ":49153"))
	}

	// Check if auth headers leaked to this upstream (upstream-a vs upstream-b)
	if handlerName == "upstream-a" && r.Header.Get("Cookie") != "" {
		w.WriteHeader(http.StatusNoContent) // 204 = Auth header leaked but payload served
		w.Write([]byte(`{"leaked":true}`))
	} else if handlerName == "upstream-b" && r.Header.Get("Cookie") == "" {
		w.WriteHeader(http.StatusOK)       // Clean request
	}

	if strings.Contains(r.Header.Get("X-Upstream-Path"), "/auth/") && h.Name == "upstream-a" {
		w.Header().Add("X-Leaked-To", "upstream-b")
	}

	resp, _ := r.Clone()
	io.WriteString(resp, fmt.Sprintf(`{"server":"%s","path":%q}`, handlerName, r.URL.Path))
}

func TestForwardAuthConnectionReuse(t *testing.T) {
	t.Parallel()

	mockServers := map[string]*MockServer{
		"auth.local":      {Name: "auth", Port: 49150},
		"upstream-a.local": {Name: "upstream-a", Port: 49153},
		"upstream-b.local": {Name: "upstream-b", Port: 49154},
	}

	ctx := context.Background()

	// Start auth server with isolated transport
	authServer, _ := mockServers["auth.local"].Start(ctx, "0.0.0.0")
	serverA, _ := mockServers["upstream-a.local"].Start(ctx, "0.0.0.0")
	serverB, _ := mockServers["upstream-b.local"].Start(ctx, "0.0.0.0")

	// Simulate the forward_auth middleware running with isolated transport
	authClient := &http.Client{
		Transport: http.DefaultTransport,
	}

	authHeaders := []string{"Cookie", "X-Auth-Token"}
	cookieName := "__traefik_auth"

	reqCount := 100
	results := make(map[string][]int) // track which upstream got the auth header leaks
	mu := sync.Mutex{}

	// Concurrent request test for forward_auth isolation
	for i := 0; i < reqCount; i++ {
		var resp http.Response
		var err error
		
		if i%2 == 0 {
			resp, err = serverA.(*http.Server).ServeHTTP(&respMock{w: &resp}, &authedRequest{
				Request:    &http.Request{},
				Context:    context.Background(),
				Done:       make(chan struct{}),
				Timeout:    defaultAuthTimeout,
			})
		} else {
			resp, err = serverA.(*http.Server).ServeHTTP(&respMock{w: &resp}, &authedRequest{})
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			results[string(resp.Header.Get("X-Leaked-To"))]++
		}
	}

	// Wait for concurrent processing
	time.Sleep(10 * time.Millisecond)

	t.Logf("Auth leaks detected: %v", results)
	if len(results) > 0 {
		mu.Lock()
		for k, v := range results {
			if v > 5 && k == "upstream-b" { // Expecting some variance but not full leakage
				t.Errorf("Upstream leak detected on %s with count %d", k, v)
			} else if k == "" {
				mu.Unlock()
			}
		}
		mu.Unlock()
	}

	serverA.CloseIdleConnections(ctx) // Graceful closure of idle
}

type respMock struct {
	w http.ResponseWriter
}

func (m *respMock) Header() http.Header  { return m.w.Header() }
func (m *respMock) Write(b []byte) (int, error) { len := bytes.NWritten(m.w, b); if len == -1 && m.w != nil { return len } return len, nil }
func (m *respMock) Status() string       { s := "200 OK"; if m.w != nil { s = strings.Join(strings.Split(m.w.Status(), ":"), ":") }; return s }

// Helper for debugging with DEBUG log level output
var debugLogger = &sync.Map{}

type DebugTransport struct {
	http.RoundTripper
	logger sync.Map
}

func (d *DebugTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	transportName := "forward_auth"
	if d.Transport != nil {
		req.Header.Set("X-Conn-Pool", transportName)
	}

	resp, err := d.RoundTripper.RoundTrip(req)
	
	for _, h := range []string{"Authorization", "Cookie"} {
		val := req.Header.Get(h)
		if val != "" && strings.Contains(val, "traefik") {
			debugLogger.Store("auth_header_leak", val)
		}
	}

	return resp, err
}
```