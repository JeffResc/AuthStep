package web

import (
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JeffResc/AuthStep/internal/certs"
	"github.com/JeffResc/AuthStep/internal/store"
)

// A refused form is shown again with the input kept and the error tied to
// the field.
func TestFormErrors(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	user := store.User{Sub: "u1", Email: "alice@example.com", Name: "Alice", LastLoginAt: time.Now()}
	if err := st.UpsertUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	s := &Server{store: st, certs: certs.New(st, nil, log), log: log, pages: map[string]*template.Template{}}
	for _, p := range []string{"apple", "admin_users", "admin_user"} {
		s.pages[p] = template.Must(template.New("").Funcs(template.FuncMap{"pathEscape": url.PathEscape}).
			ParseFS(templateFS, "templates/layout.html", "templates/guides.html", "templates/"+p+".html"))
	}

	long := strings.Repeat("x", 65)
	for _, tc := range []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request, store.User)
		form    url.Values
		want    []string
	}{
		{"device name", s.appleReserve, url.Values{"deviceName": {long}, "tv": {"1"}},
			[]string{`value="` + long + `"`, `aria-describedby="device-name-error"`, "1 to 64 printable", "Add Apple TV"}},
		{"default limit range", s.adminSetDefaultLimit, url.Values{"limit": {"5000"}},
			[]string{`value="5000"`, `aria-describedby="limit-error"`, "between 0 and 1000"}},
		{"default limit number", s.adminSetDefaultLimit, url.Values{"limit": {"1.5"}},
			[]string{`value="1.5"`, `aria-invalid="true"`, "whole number"}},
		{"user limit range", s.adminSetUserLimit, url.Values{"limit": {"-1"}},
			[]string{`value="-1"`, `aria-describedby="limit-error"`, "between 0 and 1000"}},
		{"user limit number", s.adminSetUserLimit, url.Values{"limit": {"1.5"}},
			[]string{`value="1.5"`, `aria-invalid="true"`, "whole number"}},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("sub", user.Sub)
		w := httptest.NewRecorder()
		tc.handler(w, r, user)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", tc.name, w.Code)
		}
		for _, want := range tc.want {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("%s: page lacks %q", tc.name, want)
			}
		}
	}

	w := httptest.NewRecorder()
	s.adminUsers(w, httptest.NewRequest(http.MethodGet, "/admin/users", nil), user)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "limit-error") {
		t.Errorf("fresh page: status %d, or shows an error", w.Code)
	}
}
