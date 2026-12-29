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

func TestLayoutBasics(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "authstep.example.com"}
	h, err := New(&auth.Auth{}, nil, nil, nil, nil, slog.New(slog.DiscardHandler), base)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, want := range []string{`href="#main"`, `<main id="main"`, `name="color-scheme"`, `href="/static/favicon.svg"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("page lacks %s", want)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/static/favicon.svg", nil))
	if got := w.Header().Get("Content-Type"); w.Code != http.StatusOK || got != "image/svg+xml" {
		t.Errorf("favicon: %d, %s", w.Code, got)
	}
}
