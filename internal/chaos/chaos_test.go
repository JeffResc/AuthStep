//go:build chaos

package chaos

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var bg = context.Background()

// ---- step-ca ----

// A CA that fails without signing must cost the user nothing but a retry.
func TestCAFailsBeforeSigning(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	for name, fault := range map[string]hook{
		"500":     status(500, `{"message":"boom"}`),
		"garbage": status(200, `<html>proxy error</html>`),
		"cut":     func(http.ResponseWriter, *http.Request, func() []byte) { panic(http.ErrAbortHandler) },
	} {
		e.ca.set(fault, nil)
		id := u.mustReserve()
		r, err := u.issue(bg, id)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.status < 500 || !strings.Contains(r.body, `"error"`) {
			t.Errorf("%s: got %d %s, want a JSON 5xx", name, r.status, r.body)
		}
		if s := e.certStatus(id); s == "active" {
			t.Errorf("%s: record is active without a certificate", name)
		}
	}
	e.ca.set(nil, nil)
	u.mustIssue()
	e.wantConsistent()
}

// The CA signs but its answer is lost. Nobody can know the serial, but the
// admin must be told.
func TestCASignResponseLost(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	e.ca.set(loseResponse, nil)
	id := u.mustReserve()
	r, err := u.issue(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	if r.status != http.StatusBadGateway {
		t.Errorf("got %d %s, want 502", r.status, r.body)
	}
	if s := e.certStatus(id); s != "issuing" {
		t.Errorf("record is %q, want issuing so that it shows as unconfirmed", s)
	}
	if n := len(e.query(`SELECT id FROM audit_log WHERE action = 'cert_unconfirmed' AND target = ?`, id)); n != 1 {
		t.Errorf("%d cert_unconfirmed audit entries, want 1", n)
	}
	// A definite refusal is not flagged.
	e.ca.set(status(403, `{"message":"no"}`), nil)
	id = u.mustReserve()
	if _, err := u.issue(bg, id); err != nil {
		t.Fatal(err)
	}
	if s := e.certStatus(id); s != "failed" {
		t.Errorf("refused record is %q, want failed", s)
	}
}

// orphanProblem describes the orphans that record id's issuance left, and
// whether the log names their serials.
func (e *env) orphanProblem(id string) string {
	e.t.Helper()
	o := e.orphans()
	if len(o) == 0 {
		return ""
	}
	return fmt.Sprintf("%d certificate(s) valid at the CA but not active in AuthStep; record is %q; serial in the log: %v",
		len(o), e.certStatus(id), strings.Contains(e.log.String(), o[0]))
}

// The browser goes away (closed tab, lost Wi-Fi) while the CA is answering.
func TestClientDisconnectsDuringIssuance(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	id := u.mustReserve()
	committed := make(chan struct{}, 1)
	e.ca.set(replyAfter(time.Second, committed), nil)
	ctx, cancel := context.WithCancel(bg)
	go func() { <-committed; cancel() }()
	if _, err := u.issue(ctx, id); err == nil {
		t.Fatal("the request was not cancelled")
	}
	// Give AuthStep time to finish if it carries on without the client.
	audited := func() bool { return len(e.query(`SELECT id FROM audit_log WHERE action = 'cert_issued'`)) == 1 }
	if !eventually(3*time.Second, audited) {
		t.Error("the issued certificate is not in the audit log")
	}
	e.wantConsistent()
}

// A CA that accepts connections and never answers.
func TestCAHangs(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	e.ca.set(func(w http.ResponseWriter, r *http.Request, _ func() []byte) { hang(w, r) }, nil)
	id := u.mustReserve()
	start := time.Now()
	r, err := u.issue(bg, id)
	took := time.Since(start).Round(time.Second)
	if took > 40*time.Second {
		t.Errorf("issuance took %s", took)
	}
	if s := e.certStatus(id); s == "active" {
		t.Error("record is active without a certificate")
	}
	problem := ""
	if err != nil {
		problem = fmt.Sprintf("after %s the browser gets %q instead of an error message", took, err)
	} else if r.status < 500 {
		t.Errorf("got %d", r.status)
	}
	if problem != "" {
		t.Error(problem)
	}
}

// The CA revokes but its answer is lost. Trying again must converge.
func TestRevokeResponseLost(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	id := u.mustIssue()
	e.ca.set(nil, loseResponse)
	if r := u.post("/certs/"+id+"/revoke", "reason=superseded"); r.status != http.StatusBadGateway {
		t.Fatalf("got %d, want 502", r.status)
	}
	if s := e.certStatus(id); s != "active" {
		t.Fatalf("record is %q before the CA confirmed, want active", s)
	}
	e.ca.set(nil, nil)
	if r := u.post("/certs/"+id+"/revoke", "reason=superseded"); r.status != http.StatusSeeOther {
		t.Fatalf("retry: %d %s", r.status, r.body)
	}
	if s := e.certStatus(id); s != "revoked" {
		t.Fatalf("record is %q, want revoked", s)
	}
}

// An admin offboards someone and closes the tab while the CA is slow.
func TestAdminDisconnectsDuringRevokeAll(t *testing.T) {
	e := startEnv(t)
	u, admin := e.login("alice"), e.login("root", "admins")
	u.mustIssue()
	u.mustIssue()

	var calls atomic.Int32
	ctx, cancel := context.WithCancel(bg)
	e.ca.set(nil, func(w http.ResponseWriter, _ *http.Request, apply func() []byte) {
		if calls.Add(1) == 2 {
			cancel()
			time.Sleep(time.Second)
		}
		_, _ = w.Write(apply())
	})
	if _, err := admin.send(ctx, "POST", "/admin/users/alice/revoke-all", "", ""); err == nil {
		t.Fatal("the request was not cancelled")
	}
	audited := func() int { return len(e.query(`SELECT id FROM audit_log WHERE action = 'cert_revoked'`)) }
	// Give AuthStep time to finish if it carries on without the client.
	eventually(4*time.Second, func() bool { return audited() == 2 })
	revoked := len(e.query(`SELECT id FROM certificates WHERE status = 'revoked'`))
	if revoked == 0 {
		t.Fatal("no certificate was revoked before the disconnect")
	}
	problem := ""
	if n := audited(); n < revoked {
		problem = fmt.Sprintf("%d certificate(s) revoked, %d revocation(s) in the audit log", revoked, n)
	}
	if problem != "" {
		t.Error(problem)
	}
}

// ---- Crashes and restarts ----

// SIGKILL under load: no acknowledged certificate may be lost, the database
// must stay intact and sessions must survive.
func TestCrashUnderLoad(t *testing.T) {
	e := startEnv(t)
	e.ca.set(func(w http.ResponseWriter, _ *http.Request, apply func() []byte) {
		body := apply()
		time.Sleep(5 * time.Millisecond)
		_, _ = w.Write(body)
	}, nil)
	const rounds, workers = 6, 8
	for round := range rounds {
		users := make([]*user, workers)
		for i := range users {
			users[i] = e.login(fmt.Sprintf("u%d-%d", round, i))
		}
		var (
			wg     sync.WaitGroup
			mu     sync.Mutex
			acked  []string
			enough = make(chan struct{})
		)
		// Each round crashes at a different point in the load.
		killAt := 3 + 5*round
		for _, u := range users {
			wg.Go(func() {
				for range 5 { // the default certificate limit
					id, err := u.reserve()
					if err != nil {
						return
					}
					r, err := u.issue(bg, id)
					if err != nil || r.status != http.StatusOK {
						return
					}
					mu.Lock()
					if acked = append(acked, id); len(acked) == killAt {
						close(enough)
					}
					mu.Unlock()
				}
			})
		}
		select {
		case <-enough:
		case <-time.After(30 * time.Second):
			t.Fatalf("round %d: only %d certificates issued", round, len(acked))
		}
		e.kill()
		wg.Wait()
		e.start()

		if got := strings.Join(e.query(`PRAGMA integrity_check`), ","); got != "ok" {
			t.Fatalf("round %d: integrity check: %s", round, got)
		}
		for _, id := range acked {
			if s := e.certStatus(id); s != "active" {
				t.Errorf("round %d: acknowledged certificate %s is %q", round, id, s)
			}
		}
		if r := users[0].get("/certs/new"); r.status != http.StatusOK {
			t.Errorf("round %d: session lost: %d", round, r.status)
		}
		// Only requests in flight at the crash may be out of step; see
		// TestCrashDuringIssuance.
		if n := len(e.orphans()); n > workers*(round+1) {
			t.Errorf("round %d: %d orphans, more than were in flight", round, n)
		}
	}
	t.Logf("%d crashes: %d certificates signed, %d orphaned in flight", rounds, len(e.ca.serials()), len(e.orphans()))
}

func TestCrashDuringIssuance(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	id := u.mustReserve()
	committed := make(chan struct{}, 1)
	e.ca.set(replyAfter(time.Minute, committed), nil)
	go func() { <-committed; e.kill() }()
	if _, err := u.issue(bg, id); err == nil {
		t.Fatal("the request survived the crash")
	}
	<-e.exited
	e.exec(`UPDATE certificates SET created_at = created_at - 2*3600`)
	e.start()

	// Nobody can know the serial now, but the certificate must not be hidden.
	if !strings.Contains(u.get("/").body, "Unconfirmed") {
		t.Error("the owner does not see the unconfirmed certificate")
	}
	admin := e.login("root", "admins")
	if !strings.Contains(admin.get("/admin/users/alice").body, "urn:authstep:device:"+id) {
		t.Error("the admin does not see the unconfirmed certificate")
	}
	if r := u.post("/admin/certs/"+id+"/close", ""); r.status != http.StatusForbidden {
		t.Errorf("the owner closed the request: %d", r.status)
	}
	if r := admin.post("/admin/certs/"+id+"/close", ""); r.status != http.StatusSeeOther {
		t.Errorf("close: %d %s", r.status, r.body)
	}
	if s := e.certStatus(id); s != "failed" {
		t.Errorf("the closed record is %q, want failed", s)
	}
	if n := len(e.query(`SELECT id FROM audit_log WHERE action = 'cert_failed' AND target = ?`, id)); n != 1 {
		t.Errorf("%d audit entries for closing it, want 1", n)
	}
}

// A rolling update sends SIGTERM. Issuance in progress must finish.
func TestSIGTERMDrains(t *testing.T) {
	e := startEnv(t)
	id, r, err := e.issueAcrossSIGTERM(4 * time.Second)
	if err != nil || r.status != http.StatusOK {
		t.Fatalf("issuance was cut off: %v %v", r, err)
	}
	if s := e.certStatus(id); s != "active" {
		t.Fatalf("record is %q", s)
	}
	e.wantConsistent()
}

func TestSIGTERMWithSlowCA(t *testing.T) {
	e := startEnv(t)
	_, r, err := e.issueAcrossSIGTERM(15 * time.Second) // under the CA client's 30s timeout
	if err != nil || r.status != http.StatusOK {
		t.Errorf("issuance was cut off: %v %v", r, err)
	}
	e.wantConsistent()
}

// issueAcrossSIGTERM sends SIGTERM once the CA has signed, and has the CA
// answer after d. It returns when the process has exited.
func (e *env) issueAcrossSIGTERM(d time.Duration) (string, *reply, error) {
	e.t.Helper()
	u := e.login("alice")
	id := u.mustReserve()
	committed := make(chan struct{}, 1)
	e.ca.set(replyAfter(d, committed), nil)
	go func() { <-committed; e.sigterm() }()
	r, err := u.issue(bg, id)
	select {
	case <-e.exited:
	case <-time.After(20 * time.Second):
		e.t.Fatal("authstep did not exit after SIGTERM")
	}
	return id, r, err
}

// ---- Apple enrolment ----

var challengeRE = regexp.MustCompile(`<key>Challenge</key>\s*<string>([^<]+)</string>`)

// appleReserve starts an Apple enrolment and returns its ID.
func (u *user) appleReserve() string {
	u.e.t.Helper()
	r := u.post("/certs/apple", url.Values{"deviceName": {"iphone"}}.Encode())
	parts := strings.Split(r.header.Get("Location"), "/")
	if r.status != http.StatusSeeOther || len(parts) < 3 {
		u.e.t.Fatalf("reserve: %d %s", r.status, r.body)
	}
	return parts[2]
}

// startEnrolment has step-ca check the challenge of a new Apple enrolment. It
// returns the enrolment's ID and the challenge webhook's body.
func (u *user) startEnrolment() (string, map[string]any) {
	u.e.t.Helper()
	id := u.appleReserve()
	m := challengeRE.FindStringSubmatch(u.get("/certs/" + id + "/apple.mobileconfig").body)
	if m == nil {
		u.e.t.Fatal("no challenge in the profile")
	}
	challenge := map[string]any{"scepChallenge": m[1], "scepTransactionID": "tx"}
	if r := u.e.webhook("/scep/challenge", challenge); !strings.Contains(r.body, `"allow":true`) {
		u.e.t.Fatalf("challenge: %d %s", r.status, r.body)
	}
	return id, challenge
}

// AuthStep crashes after the challenge, and the result arrives after the
// restart, twice.
func TestCrashBetweenChallengeAndNotify(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	id, challenge := u.startEnrolment()
	e.kill()
	e.start()
	// step-ca retries a webhook whose answer it did not get.
	if r := e.webhook("/scep/challenge", challenge); !strings.Contains(r.body, `"allow":true`) {
		t.Fatalf("retried challenge: %d %s", r.status, r.body)
	}
	leaf := e.ca.issue(csrFor(u.email, id))
	notify := map[string]any{"scepTransactionID": "tx", "x509Certificate": map[string]any{"raw": leaf.Raw}}
	for range 2 {
		if r := e.webhook("/scep/notify", notify); r.status != http.StatusOK {
			t.Fatalf("notify: %d %s", r.status, r.body)
		}
	}
	if n := len(e.query(`SELECT id FROM audit_log WHERE action = 'cert_issued'`)); n != 1 {
		t.Errorf("%d cert_issued audit entries, want 1", n)
	}
	e.wantConsistent()
}

// AuthStep is down when step-ca reports the certificate, which step-ca does
// not repeat. The device has a working certificate. An admin then offboards
// its owner.
func TestNotifyLostThenOffboard(t *testing.T) {
	e := startEnv(t)
	u, admin := e.login("alice"), e.login("root", "admins")
	id, _ := u.startEnrolment()
	e.kill()
	e.ca.issue(csrFor(u.email, id))
	e.start()
	if !strings.Contains(admin.get("/admin/users/alice").body, "/revoke-all") {
		t.Error("the user page does not offer Revoke all")
	}
	// AuthStep never learned the serial, so it cannot revoke the certificate.
	// It must say so and name the device.
	r := admin.post("/admin/users/alice/revoke-all", "")
	if r.status != http.StatusConflict || !strings.Contains(r.body, "urn:authstep:device:"+id) {
		t.Errorf("revoke-all hides the unresolved request: %d %s", r.status, r.body)
	}
}

// The profile signing pair is unreadable for a moment, as in a botched
// rotation. Once it is back, the same request must work.
func TestSigningKeyBroken(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	id := u.appleReserve()
	link := regexp.MustCompile(`/tv/[0-9A-Z]{4}-[0-9A-Z]{4}`).FindString(u.post("/certs/"+u.appleReserve()+"/tv", "").body)
	if link == "" {
		t.Fatal("no Apple TV link")
	}
	key := filepath.Join(e.pki.dir, "signer.key")
	good := must(os.ReadFile(key))
	if err := os.WriteFile(key, []byte("torn write"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := u.get("/certs/" + id + "/apple.mobileconfig"); r.status != http.StatusInternalServerError {
		t.Fatalf("got %d, want 500", r.status)
	}
	if r := u.get(link); r.status != http.StatusInternalServerError {
		t.Fatalf("Apple TV link: got %d, want 500", r.status)
	}
	if err := os.WriteFile(key, good, 0o600); err != nil {
		t.Fatal(err)
	}
	r := u.get("/certs/" + id + "/apple.mobileconfig")
	problem := ""
	if r.status != http.StatusOK {
		problem = fmt.Sprintf("the retry gets %d (already downloaded: %v) though no profile was ever served",
			r.status, strings.Contains(r.body, "already downloaded"))
	}
	if r := u.get(link); r.status != http.StatusOK {
		t.Errorf("the Apple TV link gets %d after the key is back", r.status)
	}
	if problem != "" {
		t.Error(problem)
	}
}

// ---- Database ----

// Another process holds the write lock for much less than busy_timeout. The
// request should wait for it, not fail.
func TestShortDatabaseLock(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	release := e.lockDB()
	start := time.Now()
	time.AfterFunc(2*time.Second, release)
	_, err := u.reserve()
	problem := ""
	if err != nil {
		problem = fmt.Sprintf("a 2s lock fails the request after %s, though busy_timeout is 5s (%v)",
			time.Since(start).Round(10*time.Millisecond), err)
	}
	if problem != "" {
		t.Error(problem)
	}
}

// The write lock is held past busy_timeout just as the CA answers.
func TestDatabaseLockedAfterSigning(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	id := u.mustReserve()
	var release func()
	e.ca.set(func(w http.ResponseWriter, _ *http.Request, apply func() []byte) {
		release = e.lockDB()
		_, _ = w.Write(apply())
	}, nil)
	r, err := u.issue(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	if !e.healthy() {
		t.Error("the health check failed while the database was locked")
	}
	release()
	if r.status != http.StatusInternalServerError {
		t.Errorf("got %d, want 500", r.status)
	}
	e.wantConsistent()
}

// ---- Identity provider ----

// An IdP outage must only affect new sign-ins.
func TestIdPOutageWhileRunning(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	e.idp.setFault(status5xx)
	if r, err := e.tryLogin(bg, "bob", "bob@example.com"); err != nil || r.status != http.StatusUnauthorized {
		t.Fatalf("sign-in during the outage: %v %v", r, err)
	}
	u.mustIssue()
	e.idp.setFault(nil)
	e.login("bob")
	e.wantConsistent()
}

func status5xx(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "down", http.StatusServiceUnavailable)
}

func TestIdPTokenEndpointHangs(t *testing.T) {
	e := startEnv(t)
	e.idp.setFault(hang)
	const patience = 45 * time.Second // well past the server's 30s write timeout
	ctx, cancel := context.WithTimeout(bg, patience)
	defer cancel()
	start := time.Now()
	r, err := e.tryLogin(ctx, "alice", "alice@example.com")
	problem := ""
	if err != nil {
		problem = fmt.Sprintf("the sign-in callback gives no answer in %s (%v)", time.Since(start).Round(time.Second), err)
	} else if r.status < 400 {
		t.Errorf("got %d", r.status)
	}
	if problem != "" {
		t.Error(problem)
	}
}

// A restart during an IdP outage must not take signed-in users and step-ca's
// webhooks down. Sign-in comes back with the IdP.
func TestIdPDownAtStartup(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	e.kill()
	e.idp.setFault(status5xx)
	e.start()
	u.mustIssue()
	if r, err := e.do(bg, "GET", "/auth/login", "", "", nil); err != nil || r.status != http.StatusServiceUnavailable {
		t.Errorf("sign-in during the outage: %v %v, want 503", r, err)
	}
	e.idp.setFault(nil)
	if !eventually(15*time.Second, func() bool {
		r, err := e.do(bg, "GET", "/auth/login", "", "", nil)
		return err == nil && r.status == http.StatusFound
	}) {
		t.Fatal("sign-in did not come back")
	}
	e.login("bob")
	e.wantConsistent()
}

func TestIdPHangsAtStartup(t *testing.T) {
	e := newEnv(t)
	e.idp.setFault(hang)
	e.launch()
	problem := ""
	if !eventually(40*time.Second, func() bool { return e.healthy() || hasExited(e) }) {
		problem = "after 40s authstep neither serves nor exits, and the log says: " + strings.TrimSpace(e.log.String())
	}
	if problem != "" {
		t.Error(problem)
	}
}

func hasExited(e *env) bool {
	select {
	case <-e.exited:
		return true
	default:
		return false
	}
}

// ---- Email ----

// Mail is queued while the server is down, without slowing issuance, and
// goes out when it is back.
func TestSMTPOutage(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	e.smtp.stop()
	start := time.Now()
	u.mustIssue()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("issuance took %s during an SMTP outage", d)
	}
	attempted := func() bool { return len(e.query(`SELECT id FROM outbox WHERE attempts > 0`)) == 1 }
	if !eventually(15*time.Second, attempted) {
		t.Fatal("no delivery was attempted")
	}
	e.smtp.start()
	e.exec(`UPDATE outbox SET next_attempt_at = 0`) // skip the backoff
	if !eventually(15*time.Second, func() bool { return len(e.smtp.received()) == 1 }) {
		t.Fatalf("received %q after the outage, want one email", e.smtp.received())
	}
}

// The server accepts the message and drops the connection before answering
// QUIT.
func TestSMTPConnectionCutAfterAccept(t *testing.T) {
	e := startEnv(t)
	u := e.login("alice")
	e.smtp.mu.Lock()
	e.smtp.cutQuit = true
	e.smtp.mu.Unlock()
	u.mustIssue()
	if !eventually(15*time.Second, func() bool { return len(e.query(`SELECT id FROM outbox WHERE attempts > 0`)) == 1 }) {
		t.Fatal("no delivery was attempted")
	}
	e.exec(`UPDATE outbox SET next_attempt_at = 0 WHERE next_attempt_at IS NOT NULL`) // skip the backoff
	eventually(12*time.Second, func() bool { return len(e.smtp.received()) > 1 })
	problem := ""
	if n := len(e.smtp.received()); n > 1 {
		problem = fmt.Sprintf("the server accepted the same email %d times and it is still queued", n)
	}
	if problem != "" {
		t.Error(problem)
	}
}
