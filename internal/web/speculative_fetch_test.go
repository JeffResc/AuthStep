package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsSpeculativeFetch(t *testing.T) {
	cases := []struct {
		name   string
		header map[string]string
		want   bool
	}{
		{"plain GET", nil, false},
		{"unrelated header", map[string]string{"Accept": "*/*"}, false},
		{"sec-purpose prefetch", map[string]string{"Sec-Purpose": "prefetch"}, true},
		{"sec-purpose prefetch anonymous", map[string]string{"Sec-Purpose": "prefetch;anonymous-client-ip"}, true},
		{"purpose prefetch", map[string]string{"Purpose": "prefetch"}, true},
		{"x-purpose preview", map[string]string{"X-Purpose": "preview"}, true},
		{"x-purpose prefetch mixed case", map[string]string{"X-Purpose": "Prefetch"}, true},
		{"x-moz prefetch", map[string]string{"X-Moz": "prefetch"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/tv/ABCD-EFGH", nil)
			for k, v := range c.header {
				r.Header.Set(k, v)
			}
			if got := isSpeculativeFetch(r); got != c.want {
				t.Fatalf("isSpeculativeFetch = %v, want %v", got, c.want)
			}
		})
	}
}

// A speculative fetch must be declined before any SCEP service call, so a
// prefetch or link preview does not use up the one-time device link. The nil
// scep service would panic if the handler reached it.
func TestTVProfileDeclinesSpeculativeFetchWithoutConsuming(t *testing.T) {
	s := &Server{} // scep is nil: the guard must return before it is used.
	r := httptest.NewRequest(http.MethodGet, "/tv/ABCD-EFGH", nil)
	r.SetPathValue("code", "ABCD-EFGH")
	r.Header.Set("Sec-Purpose", "prefetch")
	w := httptest.NewRecorder()

	s.tvProfile(w, r)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusNoContent)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
}
