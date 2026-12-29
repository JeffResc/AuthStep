//go:build chaos

// Package chaos runs the real authstep binary against fake dependencies and
// breaks them: it kills the process, cuts connections, delays responses and
// locks the database.
//
//	go test -tags chaos -v ./internal/chaos
//
// The steady state every experiment checks is that AuthStep and the CA agree:
// each unrevoked certificate the CA signed is an active record in AuthStep,
// so it is visible and can be revoked.
//
// Experiments that hit a known weakness call knownIssue. They are reported as
// skipped, and fail once the weakness is fixed so the call gets removed.
package chaos

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	stepjose "go.step.sm/crypto/jose"
	_ "modernc.org/sqlite"
)

var binary string

func TestMain(m *testing.M) {
	dir := must(os.MkdirTemp("", "authstep-chaos"))
	binary = filepath.Join(dir, "authstep")
	// The race detector also watches the binary while faults are injected.
	if out, err := exec.Command("go", "build", "-race", "-o", binary, "../../cmd/authstep").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build authstep: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// knownIssue skips the test if problem describes a reproduced weakness, and
// fails it if the weakness is gone.
func knownIssue(t *testing.T, id, problem string) {
	t.Helper()
	if problem == "" {
		t.Fatalf("%s no longer reproduces: replace knownIssue with a normal assertion", id)
	}
	t.Skipf("KNOWN ISSUE %s: %s", id, problem)
}

type env struct {
	t                  *testing.T
	pki                *pki
	ca                 *fakeCA
	idp                *fakeIdP
	smtp               *fakeSMTP
	addr, internalAddr string
	http               *http.Client

	cmd    *exec.Cmd
	exited chan struct{} // closed when cmd ends
	log    *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func freeAddr() string {
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

// newEnv prepares an environment without starting AuthStep.
func newEnv(t *testing.T) *env {
	t.Parallel()
	p := newPKI(t.TempDir())
	p.serverPair("internal")
	p.serverPair("signer")
	jwk := must(stepjose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0))
	jwe := must(stepjose.EncryptJWK(jwk, []byte("chaos")))
	if err := os.WriteFile(filepath.Join(p.dir, "key.jwe"), []byte(must(jwe.CompactSerialize())), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &env{
		t: t, pki: p, ca: newFakeCA(t, p), idp: newFakeIdP(t), smtp: newFakeSMTP(t),
		addr: freeAddr(), internalAddr: freeAddr(), log: &syncBuffer{},
		http: &http.Client{
			Transport:     &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	t.Cleanup(func() {
		if e.cmd != nil {
			e.kill()
		}
		out := e.log.String()
		if strings.Contains(out, "DATA RACE") {
			t.Error("the race detector fired in authstep")
		}
		if t.Failed() {
			t.Logf("authstep output:\n%s", out)
		}
	})
	return e
}

// startEnv prepares an environment and starts AuthStep.
func startEnv(t *testing.T) *env {
	e := newEnv(t)
	e.start()
	return e
}

// launch starts the process without waiting for it to serve.
func (e *env) launch() {
	e.t.Helper()
	f := func(name string) string { return filepath.Join(e.pki.dir, name) }
	e.cmd = exec.Command(binary)
	e.cmd.Env = append(os.Environ(),
		"AUTHSTEP_BASE_URL=http://localhost", "AUTHSTEP_LISTEN_ADDR="+e.addr, "AUTHSTEP_INTERNAL_LISTEN_ADDR="+e.internalAddr,
		"AUTHSTEP_DB_PATH="+f("authstep.db"),
		"AUTHSTEP_OIDC_ISSUER="+e.idp.URL, "AUTHSTEP_OIDC_CLIENT_ID=authstep", "AUTHSTEP_OIDC_CLIENT_SECRET=chaos",
		"AUTHSTEP_ISSUER_GROUP=users", "AUTHSTEP_ADMIN_GROUP=admins",
		"AUTHSTEP_CA_URL="+e.ca.URL, "AUTHSTEP_CA_ROOT="+f("root.crt"), "AUTHSTEP_CA_PROVISIONER=chaos",
		"AUTHSTEP_CA_PROVISIONER_KEY="+f("key.jwe"), "AUTHSTEP_CA_PROVISIONER_PASSWORD=chaos",
		"AUTHSTEP_INTERNAL_TLS_CERT="+f("internal.crt"), "AUTHSTEP_INTERNAL_TLS_KEY="+f("internal.key"),
		"AUTHSTEP_SCEP_URL="+e.ca.URL+"/scep/chaos",
		"AUTHSTEP_PROFILE_SIGNING_CERT="+f("signer.crt"), "AUTHSTEP_PROFILE_SIGNING_KEY="+f("signer.key"),
		"AUTHSTEP_SMTP_ADDR="+e.smtp.addr, "AUTHSTEP_SMTP_FROM=authstep@example.com",
	)
	e.cmd.Stdout, e.cmd.Stderr = e.log, e.log
	if err := e.cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	done := make(chan struct{})
	e.exited = done
	go func(cmd *exec.Cmd) { _ = cmd.Wait(); close(done) }(e.cmd)
}

func (e *env) start() {
	e.t.Helper()
	e.launch()
	if !eventually(20*time.Second, e.healthy) {
		e.t.Fatal("authstep did not become healthy")
	}
}

func (e *env) healthy() bool {
	c := &http.Client{Timeout: time.Second, Transport: e.http.Transport}
	resp, err := c.Get("http://" + e.addr + "/healthz")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// kill is a crash: SIGKILL, with no chance to clean up.
func (e *env) kill() {
	_ = e.cmd.Process.Kill()
	<-e.exited
}

func (e *env) sigterm() { _ = e.cmd.Process.Signal(syscall.SIGTERM) }

func eventually(d time.Duration, ok func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return true
		}
	}
	return ok()
}

// db opens a second connection to AuthStep's database.
func (e *env) db() *sql.DB {
	db := must(sql.Open("sqlite", "file:"+filepath.Join(e.pki.dir, "authstep.db")+"?_pragma=busy_timeout(5000)"))
	db.SetMaxOpenConns(1)
	return db
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	db := e.db()
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

// query returns the first column of every row.
func (e *env) query(q string, args ...any) []string {
	e.t.Helper()
	db := e.db()
	defer func() { _ = db.Close() }()
	rows, err := db.Query(q, args...)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// lockDB holds the write lock, as a backup or a stray sqlite3 shell can.
func (e *env) lockDB() (release func()) {
	e.t.Helper()
	db := e.db()
	conn := must(db.Conn(context.Background()))
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		e.t.Fatal(err)
	}
	return func() { _ = conn.Close(); _ = db.Close() }
}

// certStatus is the status of record id.
func (e *env) certStatus(id string) string {
	e.t.Helper()
	return strings.Join(e.query(`SELECT status FROM certificates WHERE id = ?`, id), ",")
}

// orphans returns serials that are valid at the CA but not active in
// AuthStep. Nobody can see or revoke them there.
func (e *env) orphans() []string {
	e.t.Helper()
	known := strings.Join(e.query(`SELECT serial FROM certificates WHERE status = 'active'`), " ")
	var out []string
	for _, s := range e.ca.serials() {
		if !e.ca.isRevoked(s) && !strings.Contains(known, s) {
			out = append(out, s)
		}
	}
	return out
}

func (e *env) wantConsistent() {
	e.t.Helper()
	if o := e.orphans(); len(o) != 0 {
		e.t.Fatalf("certificates valid at the CA but unknown to AuthStep: %v", o)
	}
}

type reply struct {
	status int
	header http.Header
	body   string
}

// user is a signed-in browser. AuthStep's cookies are Secure, which Go's
// cookie jar does not send over http, so they are handled by hand.
type user struct {
	e                         *env
	sub, email, session, csrf string
}

func (e *env) do(ctx context.Context, method, path, contentType, body string, h http.Header) (*reply, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://"+e.addr+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		req.Header[k] = v
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &reply{resp.StatusCode, resp.Header, string(b)}, nil
}

func cookie(r *reply, name string) string {
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// tryLogin signs in through the fake IdP and returns the callback's reply.
func (e *env) tryLogin(ctx context.Context, sub, email string, groups ...string) (*reply, error) {
	r, err := e.do(ctx, "GET", "/auth/login", "", "", nil)
	if err != nil {
		return nil, err
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		return nil, err
	}
	code := e.idp.code(map[string]any{"sub": sub, "email": email, "email_verified": true,
		"groups": append(groups, "users"), "nonce": loc.Query().Get("nonce")})
	q := url.Values{"code": {code}, "state": {loc.Query().Get("state")}}
	return e.do(ctx, "GET", "/auth/callback?"+q.Encode(), "", "",
		http.Header{"Cookie": {"__Host-authstep_login=" + cookie(r, "__Host-authstep_login")}})
}

func (e *env) login(sub string, groups ...string) *user {
	e.t.Helper()
	u := &user{e: e, sub: sub, email: sub + "@example.com"}
	r, err := e.tryLogin(context.Background(), sub, u.email, groups...)
	if err != nil {
		e.t.Fatal(err)
	}
	u.session = cookie(r, "__Host-authstep_session")
	if u.session == "" {
		e.t.Fatalf("login: %d %s", r.status, r.body)
	}
	u.csrf = strings.Join(e.query(`SELECT csrf_token FROM sessions WHERE user_sub = ?`, sub), "")
	return u
}

func (u *user) send(ctx context.Context, method, path, contentType, body string) (*reply, error) {
	return u.e.do(ctx, method, path, contentType, body,
		http.Header{"Cookie": {"__Host-authstep_session=" + u.session}, "X-Csrf-Token": {u.csrf}})
}

func (u *user) get(path string) *reply {
	u.e.t.Helper()
	r, err := u.send(context.Background(), "GET", path, "", "")
	if err != nil {
		u.e.t.Fatal(err)
	}
	return r
}

func (u *user) post(path, form string) *reply {
	u.e.t.Helper()
	r, err := u.send(context.Background(), "POST", path, "application/x-www-form-urlencoded", form)
	if err != nil {
		u.e.t.Fatal(err)
	}
	return r
}

// reserve starts a browser certificate and returns its ID.
func (u *user) reserve() (string, error) {
	r, err := u.send(context.Background(), "POST", "/api/certs", "application/json", `{"deviceName":"laptop"}`)
	if err != nil {
		return "", err
	}
	var res struct{ ID string }
	if r.status != http.StatusCreated {
		return "", fmt.Errorf("reserve: %d %s", r.status, r.body)
	}
	return res.ID, json.Unmarshal([]byte(r.body), &res)
}

func (u *user) mustReserve() string {
	u.e.t.Helper()
	id, err := u.reserve()
	if err != nil {
		u.e.t.Fatal(err)
	}
	return id
}

func csrFor(email, id string) *x509.CertificateRequest {
	return must(x509.ParseCertificateRequest(must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: email}, EmailAddresses: []string{email},
		URIs: []*url.URL{must(url.Parse("urn:authstep:device:" + id))},
	}, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))))))
}

// issue sends the CSR for reservation id.
func (u *user) issue(ctx context.Context, id string) (*reply, error) {
	body := must(json.Marshal(map[string][]byte{"csr": csrFor(u.email, id).Raw})) // []byte encodes as base64
	return u.send(ctx, "POST", "/api/certs/"+id+"/csr", "application/json", string(body))
}

func (u *user) mustIssue() string {
	u.e.t.Helper()
	id := u.mustReserve()
	r, err := u.issue(context.Background(), id)
	if err != nil {
		u.e.t.Fatal(err)
	}
	if r.status != http.StatusOK {
		u.e.t.Fatalf("issue: %d %s", r.status, r.body)
	}
	return id
}

// webhook calls AuthStep as step-ca does.
func (e *env) webhook(path string, body any) *reply {
	e.t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(e.pki.root)
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{e.ca.cert}}}}
	resp, err := c.Post("https://"+e.internalAddr+path, "application/json", bytes.NewReader(must(json.Marshal(body))))
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return &reply{resp.StatusCode, resp.Header, string(must(io.ReadAll(resp.Body)))}
}
