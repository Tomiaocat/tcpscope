package main

import (
	"net/http"
	"os"
)

func hfExpectedOrigin() string {
	return os.Getenv("TCPSCOPE_CONTROL_ORIGIN")
}

// Only the configured browser origin may change the cloud lab state. The
// private Space's access control is still required for all incoming requests.
func hfControlOrigin(next http.Handler) http.Handler {
	expected := hfExpectedOrigin()
	if expected == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != expected {
			writeError(w, http.StatusForbidden, "unexpected_origin", "use the configured Space HTTPS address")
			return
		}
		next.ServeHTTP(w, r)
	})
}
