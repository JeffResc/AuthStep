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

// A user whose only certificate record is a pending Apple enrolment must still
// appear on the admin page with a Revoke-all control, so an admin can cancel an
// in-flight enrolment while offboarding.
func TestAdminUserShowsPendingSCEPEnrolment(t *testing.T) {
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
	cs := certs.New(st, nil, log)
	if _, err := cs.Reserve(t.Context(), user, "iPhone", "scep"); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, certs: cs, log: log, pages: map[string]*template.Template{}}
	s.pages["admin_user"] = template.Must(template.New("").Funcs(template.FuncMap{"pathEscape": url.PathEscape}).
		ParseFS(templateFS, "templates/layout.html", "templates/guides.html", "templates/admin_user.html"))

	r := httptest.NewRequest(http.MethodGet, "/admin/users/u1", nil)
	r.SetPathValue("sub", user.Sub)
	w := httptest.NewRecorder()
	s.adminUser(w, r, user)

	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if strings.Contains(body, "No certificates.") {
		t.Error("pending enrolment is hidden: page says 'No certificates.'")
	}
	if !strings.Contains(body, "/admin/users/u1/revoke-all") {
		t.Error("no Revoke-all control for a user with a pending enrolment")
	}
	if !strings.Contains(body, "iPhone") {
		t.Error("the pending enrolment's device is not listed")
	}
}
