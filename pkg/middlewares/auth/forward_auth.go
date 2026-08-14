package auth

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type ForwardAuth struct {
	address             string
	next                http.Handler
	authResponseHeaders []string
	trustForwardHeader  bool
	Client              *http.Client
	TLS                 *tls.Config
	mu                  sync.Mutex
}

func NewForwardAuth(address string, next http.Handler, authResponseHeaders []string, trustForwardHeader bool, tlsConfig *tls.Config) *ForwardAuth {
	fa := &ForwardAuth{
		address:             address,
		next:                next,
		authResponseHeaders: authResponseHeaders,
		trustForwardHeader:  trustForwardHeader,
		TLS:                 tlsConfig,
	}
	fa.initClient()
	return fa
}

func (fa *ForwardAuth) initClient() {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	if fa.Client == nil {
		fa.Client = &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   30 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				MaxIdleConns:          100,
				MaxIdleConnsPerHost:   100,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				TLSClientConfig:       fa.TLS,
			},
			Timeout: 30 * time.Second,
		}
	}
}

func (fa *ForwardAuth) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if !fa.trustForwardHeader {
		req.Header.Del("X-Forwarded-Proto")
		req.Header.Del("X-Forwarded-Port")
		
		// Set based on actual connection
		scheme := "http"
		if req.TLS != nil {
			scheme = "https"
		}
		req.Header.Set("X-Forwarded-Proto", scheme)
		
		// Extract port from local address
		_, port, _ := strings.Cut(req.Host, ":")
		if port != "" {
			req.Header.Set("X-Forwarded-Port", port)
		}
	}

	if fa.address == "" {
		if fa.next != nil {
			fa.next.ServeHTTP(rw, req)
		}
		return
	}

	fa.initClient()

	// Create a request to the forward auth server
	authReq, err := http.NewRequestWithContext(req.Context(), req.Method, fa.address, nil)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	// Copy headers from the original request to the auth request
	for k, vv := range req.Header {
		for _, v := range vv {
			authReq.Header.Add(k, v)
		}
	}

	// Perform the auth request
	resp, err := fa.Client.Do(authReq)
	if err != nil {
		http.Error(rw, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// If auth is successful (2xx)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Strip authentication headers from the original request before forwarding to the backend upstream,
		// unless they are explicitly configured in authResponseHeaders.
		hasAuthHeader := false
		hasCookieHeader := false
		for _, h := range fa.authResponseHeaders {
			if strings.EqualFold(h, "Authorization") {
				hasAuthHeader = true
			}
			if strings.EqualFold(h, "Cookie") {
				hasCookieHeader = true
			}
		}
		if !hasAuthHeader {
			req.Header.Del("Authorization")
		}
		if !hasCookieHeader {
			req.Header.Del("Cookie")
		}

		// Copy configured headers from the auth response to the original request
		for _, h := range fa.authResponseHeaders {
			if val := resp.Header.Get(h); val != "" {
				req.Header.Set(h, val)
			}
		}

		if fa.next != nil {
			fa.next.ServeHTTP(rw, req)
		}
		return
	}

	// If auth failed, forward the auth response headers and status code to the client
	for k, vv := range resp.Header {
		for _, v := range vv {
			rw.Header().Add(k, v)
		}
	}
	rw.WriteHeader(resp.StatusCode)
}
