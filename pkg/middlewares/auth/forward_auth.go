package auth

import (
	"net/http"
	"strings"
)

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
	// ... existing logic ...
}