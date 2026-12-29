package web

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/JeffResc/AuthStep/internal/auth"
)

func TestStaticRevalidation(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "authstep.example.com"}
	h, err := New(&auth.Auth{}, nil, nil, nil, nil, slog.New(slog.DiscardHandler), base)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, etag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/static/app.css", "/static/js/newcert.js"} {
		first := get(path, "")
		etag := first.Header().Get("ETag")
		if first.Code != http.StatusOK || etag == "" || first.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("%s: %d %v", path, first.Code, first.Header())
		}
		if again := get(path, etag); again.Code != http.StatusNotModified || again.Body.Len() != 0 {
			t.Errorf("%s with its ETag: %d, %d bytes", path, again.Code, again.Body.Len())
		}
		if stale := get(path, `"old"`); stale.Code != http.StatusOK {
			t.Errorf("%s with an old ETag: %d", path, stale.Code)
		}
	}
	if w := get("/static/nope.css", ""); w.Code != http.StatusNotFound || w.Header().Get("ETag") != "" {
		t.Errorf("missing file: %d %v", w.Code, w.Header())
	}
}
