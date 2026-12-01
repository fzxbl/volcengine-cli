package cmd

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// mcpStaticTokenMiddleware requires "Authorization: Bearer <token>" matching
// the configured static token. Mismatch or absence yields 401 and the next
// handler is not invoked.
func mcpStaticTokenMiddleware(token string) func(http.Handler) http.Handler {
	expected := []byte(token)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.SplitN(strings.TrimSpace(r.Header.Get("Authorization")), " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" ||
				subtle.ConstantTimeCompare([]byte(strings.TrimSpace(parts[1])), expected) != 1 {
				writeMCPBearerError(w, http.StatusUnauthorized, "invalid_token", "", nil)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
