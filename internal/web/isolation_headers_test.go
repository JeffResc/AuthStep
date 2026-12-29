package web

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/JeffResc/AuthStep/internal/auth"
)

func TestIsolationHeaders(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "authstep.example.com"}
	h, err := New(&auth.Auth{}, nil, nil, nil, nil, slog.New(slog.DiscardHandler), base)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := w.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Errorf("Cross-Origin-Opener-Policy = %q", got)
	}
	if got := w.Header().Get("Permissions-Policy"); got != permissionsPolicy {
		t.Errorf("Permissions-Policy = %q", got)
	}
}
