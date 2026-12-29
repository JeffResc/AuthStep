//go:build chaos

package chaos

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A departing user holds a browser CSR upload open across an admin Revoke all,
// then sends the body. The offboarding barrier must stop it from completing, so
// step-ca never signs and no certificate survives offboarding.
func TestOffboardingBlocksStalledCSR(t *testing.T) {
	e := startEnv(t)
	u, admin := e.login("alice"), e.login("root", "admins")
	id := u.mustReserve()
	body := must(json.Marshal(map[string][]byte{"csr": csrFor(u.email, id).Raw}))

	c := must(net.Dial("tcp", e.addr))
	defer func() { _ = c.Close() }()
	fmt.Fprintf(c, "POST /api/certs/%s/csr HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\nCookie: __Host-authstep_session=%s\r\nX-Csrf-Token: %s\r\n\r\n",
		id, len(body), u.session, u.csrf)
	time.Sleep(300 * time.Millisecond)

	if r := admin.post("/admin/users/alice/revoke-all", ""); r.status != http.StatusSeeOther {
		t.Fatalf("revoke-all: %d %s", r.status, r.body)
	}

	_, _ = c.Write(body)
	resp := must(http.ReadResponse(bufio.NewReader(c), nil))
	defer func() { _ = resp.Body.Close() }()
	b := string(must(io.ReadAll(resp.Body)))
	if resp.StatusCode == http.StatusOK && strings.Contains(b, "BEGIN CERTIFICATE") {
		t.Fatalf("offboarding barrier bypassed: the stalled CSR returned a certificate (status %d)", resp.StatusCode)
	}
	if s := e.certStatus(id); s == "active" {
		t.Fatalf("record became active after offboarding, want it blocked (status %q)", s)
	}
	if n := len(e.ca.serials()); n != 0 {
		t.Fatalf("step-ca signed %d certificate(s) for an offboarded user; it must not sign", n)
	}
	e.wantConsistent()
}

// An Apple SCEP enrolment is already issuing (its challenge consumed) when the
// admin runs Revoke all. The barrier must make a later challenge replay fail,
// so the enrolment cannot complete into a certificate.
func TestOffboardingBlocksIssuingSCEPChallenge(t *testing.T) {
	e := startEnv(t)
	u, admin := e.login("alice"), e.login("root", "admins")
	id, challenge := u.startEnrolment()

	if r := admin.post("/admin/users/alice/revoke-all", ""); r.status != http.StatusConflict && r.status != http.StatusSeeOther {
		t.Fatalf("revoke-all: %d %s", r.status, r.body)
	}

	// step-ca retries the challenge with the same transaction id; it must now be denied.
	if r := e.webhook("/scep/challenge", challenge); strings.Contains(r.body, `"allow":true`) {
		t.Fatalf("offboarded enrolment still accepts its challenge: %d %s", r.status, r.body)
	}

	// Defense in depth: even if step-ca signed anyway, a notify must not activate
	// the record; the certificate is revoked instead.
	leaf := e.ca.issue(csrFor(u.email, id))
	if r := e.webhook("/scep/notify", map[string]any{"scepTransactionID": "tx", "x509Certificate": map[string]any{"raw": leaf.Raw}}); r.status != http.StatusOK {
		t.Fatalf("notify: %d %s", r.status, r.body)
	}
	if s := e.certStatus(id); s == "active" {
		t.Fatal("record became active after offboarding")
	}
	if !e.ca.isRevoked(leaf.SerialNumber.String()) {
		t.Fatal("a certificate issued for an offboarded enrolment was not revoked at the CA")
	}
}

// A user who is offboarded and then signs in again (re-onboarded) can issue
// certificates again: the barrier must not brick a legitimate account.
func TestReonboardClearsOffboardingBarrier(t *testing.T) {
	e := startEnv(t)
	u, admin := e.login("alice"), e.login("root", "admins")
	u.mustIssue()
	if r := admin.post("/admin/users/alice/revoke-all", ""); r.status != http.StatusSeeOther {
		t.Fatalf("revoke-all: %d %s", r.status, r.body)
	}
	// alice signs in again and issues a new certificate.
	alice := e.login("alice")
	alice.mustIssue()
}
