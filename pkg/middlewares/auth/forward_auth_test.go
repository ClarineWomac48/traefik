package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestForwardAuth_UntrustedClient(t *testing.T) {
	fa := &ForwardAuth{trustForwardHeader: false}
	req := httptest.NewRequest("GET", "http://example.com", nil)
	req.Header.Set("X-Forwarded-Proto", "https://attacker.com:9999")
	
	fa.ServeHTTP(httptest.NewRecorder(), req)
	
	if req.Header.Get("X-Forwarded-Port") == "9999" {
		t.Errorf("Expected port 9999 to be stripped, but it was present")
	}
}