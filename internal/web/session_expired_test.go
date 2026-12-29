package web

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/JeffResc/AuthStep/internal/auth"
)

func TestSignedOutReturnPath(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "authstep.example.com"}
	h, err := New(&auth.Auth{}, nil, nil, nil, nil, slog.New(slog.DiscardHandler), base)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path, next string }{
		{http.MethodGet, "/certs/apple?tv=1", "/certs/apple?tv=1"},
		{http.MethodPost, "/certs/apple", "/certs/apple"},
		{http.MethodPost, "/certs/c1/revoke", "/certs/c1/revoke"},
		{http.MethodPost, "/certs/c1/cancel", "/"},
		{http.MethodPost, "/certs/c1/tv", "/"},
		{http.MethodPost, "/admin/limit", "/"},
		{http.MethodPost, "/admin/users/u1/limit", "/"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		want := "/auth/login?next=" + url.QueryEscape(tc.next)
		if got := w.Header().Get("Location"); w.Code != http.StatusFound || got != want {
			t.Errorf("%s %s: %d to %q, want %q", tc.method, tc.path, w.Code, got, want)
		}
	}
}
