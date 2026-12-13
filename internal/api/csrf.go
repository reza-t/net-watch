package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

const (
	csrfCookieName = "netwatch_csrf"
	csrfHeaderName = "X-CSRF-Token"
)

func generateCSRFToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func setCSRFCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: false, // Readable by same-origin SPA to echo in X-CSRF-Token header
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
	})
}

func (s *Server) handleCSRFToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	if c, err := r.Cookie(csrfCookieName); err == nil && len(c.Value) >= 32 {
		writeJSON(w, http.StatusOK, map[string]string{"csrf_token": c.Value})
		return
	}
	token, err := generateCSRFToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate CSRF token")
		return
	}
	setCSRFCookie(w, r, token)
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": token})
}

func (s *Server) csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		// Reject cross-site fetch metadata immediately.
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
			s.logger.Warn("rejected cross-site mutating request",
				"component", "api",
				"operation", "csrf_check",
				"method", r.Method,
				"path", r.URL.Path,
				"reason", "sec_fetch_site_cross_site",
			)
			writeError(w, http.StatusForbidden, "cross-site request blocked by CSRF policy")
			return
		}

		// If Origin header is present, require exact host match.
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				s.logger.Warn("rejected mutating request with mismatched Origin",
					"component", "api",
					"operation", "csrf_check",
					"method", r.Method,
					"path", r.URL.Path,
					"reason", "origin_mismatch",
				)
				writeError(w, http.StatusForbidden, "origin mismatch blocked by CSRF policy")
				return
			}
		}

		cookie, err := r.Cookie(csrfCookieName)
		headerToken := strings.TrimSpace(r.Header.Get(csrfHeaderName))
		if err != nil || cookie.Value == "" || headerToken == "" || len(cookie.Value) != len(headerToken) ||
			subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(headerToken)) != 1 {
			s.logger.Warn("rejected mutating request with invalid or missing CSRF token",
				"component", "api",
				"operation", "csrf_check",
				"method", r.Method,
				"path", r.URL.Path,
				"reason", "token_mismatch_or_missing",
			)
			writeError(w, http.StatusForbidden, "missing or invalid CSRF token")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// ensureCSRFCookieOnRoot ensures browser page loads receive a CSRF cookie immediately.
func ensureCSRFCookieOnRoot(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			if c, err := r.Cookie(csrfCookieName); err != nil || len(c.Value) < 32 {
				if token, genErr := generateCSRFToken(); genErr == nil {
					setCSRFCookie(w, r, token)
				} else if logger != nil {
					logger.Warn("failed to seed CSRF cookie", "component", "api", "error", genErr.Error())
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
