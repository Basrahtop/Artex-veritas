package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSessionCookie_SetsHttpOnlySameSiteAndSecure(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://artex.example/api/auth/login", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	setSessionCookie(rec, req, "jwt-sample")

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != "artex_token" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("insecure session cookie attributes: %+v", c)
	}
}

func TestExtractToken_RejectsQueryTokenByDefault(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_QUERY_TOKEN_SSE", "")
	req := httptest.NewRequest(http.MethodGet, "/api/tasks?token=leaked-jwt", nil)
	if got := extractToken(req); got != "" {
		t.Fatalf("expected ?token= query parameter to be rejected by default, got %q", got)
	}
}

func TestRequireAuth_EnforcesCSRFOnCookieMutations(t *testing.T) {
	s := &Server{jwtKey: []byte(strings.Repeat("k", 32))}
	s.setPassHash("dummy-hash")
	tok, err := s.mintToken(s.signingKey("dummy-hash"), "ARTEX", "admin")
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Cross-origin cookie POST must be blocked with 403 CSRF failure.
	badReq := httptest.NewRequest(http.MethodPost, "https://artex.example/api/tasks", nil)
	badReq.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
	badReq.Header.Set("Origin", "https://evil.example")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin cookie POST, got %d", badRec.Code)
	}

	// 2. Cookie POST without Origin/Referer or X-Requested-With must be blocked.
	bareReq := httptest.NewRequest(http.MethodPost, "https://artex.example/api/tasks", nil)
	bareReq.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
	bareRec := httptest.NewRecorder()
	h.ServeHTTP(bareRec, bareReq)
	if bareRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bare cookie POST without CSRF header/Origin, got %d", bareRec.Code)
	}

	// 3. Same-origin cookie POST succeeds.
	okReq := httptest.NewRequest(http.MethodPost, "https://artex.example/api/tasks", nil)
	okReq.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
	okReq.Header.Set("Origin", "https://artex.example")
	okReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on same-origin cookie POST, got %d (%s)", okRec.Code, okRec.Body.String())
	}

	// 4. Bearer token API POST (non-cookie) succeeds without Origin header.
	bearerReq := httptest.NewRequest(http.MethodPost, "https://artex.example/api/tasks", nil)
	bearerReq.Header.Set("Authorization", "Bearer "+tok)
	bearerRec := httptest.NewRecorder()
	h.ServeHTTP(bearerRec, bearerReq)
	if bearerRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on Bearer API POST, got %d (%s)", bearerRec.Code, bearerRec.Body.String())
	}
}
