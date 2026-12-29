package web

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/JeffResc/AuthStep/internal/auth"
)

func TestErrorPages(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "authstep.example.com"}
	h, err := New(&auth.Auth{}, nil, nil, nil, nil, slog.New(slog.DiscardHandler), base)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		status       int
		allow        string
	}{
		{http.MethodGet, "/nope", http.StatusNotFound, ""},
		{http.MethodPost, "/nope", http.StatusNotFound, ""},
		{http.MethodGet, "/admin/limit", http.StatusMethodNotAllowed, "POST"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.status || w.Header().Get("Allow") != tc.allow {
			t.Errorf("%s %s: %d, Allow %q", tc.method, tc.path, w.Code, w.Header().Get("Allow"))
		}
		if !strings.Contains(w.Body.String(), `href="/">Back to start</a>`) {
			t.Errorf("%s %s: not the error page: %.80q", tc.method, tc.path, w.Body.String())
		}
	}

	// Routes and the mux's path-cleaning redirect still work.
	for path, status := range map[string]int{
		"/healthz": http.StatusOK, "/static/app.css": http.StatusOK, "//help/install": http.StatusTemporaryRedirect,
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.URL.Path = path
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Errorf("%s: %d, want %d", path, w.Code, status)
		}
	}
}
