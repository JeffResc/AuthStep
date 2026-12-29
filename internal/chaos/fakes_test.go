//go:build chaos

package chaos

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// pki is a throwaway root that signs every certificate in one environment.
type pki struct {
	dir  string
	root *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newPKI(dir string) *pki {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "chaos root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	p := &pki{dir: dir, key: key}
	p.root = must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key))))
	writePEM(filepath.Join(dir, "root.crt"), "CERTIFICATE", p.root.Raw)
	return p
}

func writePEM(path, typ string, der []byte) {
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		panic(err)
	}
}

// serverPair writes name.crt and name.key for 127.0.0.1.
func (p *pki) serverPair(name string) tls.Certificate {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	der := must(x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: newSerial(), Subject: pkix.Name{CommonName: name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: p.root.NotBefore, NotAfter: p.root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, p.root, key.Public(), p.key))
	crt, k := filepath.Join(p.dir, name+".crt"), filepath.Join(p.dir, name+".key")
	writePEM(crt, "CERTIFICATE", der)
	writePEM(k, "PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key)))
	return must(tls.LoadX509KeyPair(crt, k))
}

func newSerial() *big.Int { return must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))) }

// fakeCA signs and revokes like step-ca. A hook replaces the handler for its
// endpoint and calls apply when (and if) step-ca commits the operation; apply
// returns the response body step-ca would send.
type fakeCA struct {
	*httptest.Server
	pki  *pki
	cert tls.Certificate // also step-ca's client certificate for webhooks

	mu       sync.Mutex
	onSign   hook
	onRevoke hook
	signed   []string        // serials, in order
	revoked  map[string]bool // by serial
}

type hook func(w http.ResponseWriter, r *http.Request, apply func() []byte)

func newFakeCA(t *testing.T, p *pki) *fakeCA {
	f := &fakeCA{pki: p, cert: p.serverPair("step-ca"), revoked: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /1.0/sign", f.sign)
	mux.HandleFunc("POST /1.0/revoke", f.revoke)
	f.Server = httptest.NewUnstartedServer(mux)
	f.TLS = &tls.Config{Certificates: []tls.Certificate{f.cert}}
	f.StartTLS()
	t.Cleanup(func() { f.CloseClientConnections(); f.Close() })
	return f
}

func (f *fakeCA) set(sign, revoke hook) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onSign, f.onRevoke = sign, revoke
}

func (f *fakeCA) serials() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.signed...)
}

func (f *fakeCA) isRevoked(serial string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked[serial]
}

func (f *fakeCA) sign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CSR string `json:"csr"`
	}
	must(0, json.NewDecoder(r.Body).Decode(&req))
	block, _ := pem.Decode([]byte(req.CSR))
	csr := must(x509.ParseCertificateRequest(block.Bytes))
	f.mu.Lock()
	h := f.onSign
	f.mu.Unlock()
	run(h, w, r, func() []byte {
		leaf := f.issue(csr)
		enc := func(c *x509.Certificate) string {
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
		return must(json.Marshal(map[string]any{"certChain": []string{enc(leaf), enc(f.pki.root)}}))
	})
}

func (f *fakeCA) issue(csr *x509.CertificateRequest) *x509.Certificate {
	leaf := must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: newSerial(), Subject: csr.Subject, EmailAddresses: csr.EmailAddresses, URIs: csr.URIs,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(365 * 24 * time.Hour),
	}, f.pki.root, csr.PublicKey, f.pki.key))))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signed = append(f.signed, leaf.SerialNumber.String())
	return leaf
}

func (f *fakeCA) revoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial string `json:"serial"`
	}
	must(0, json.NewDecoder(r.Body).Decode(&req))
	f.mu.Lock()
	h, already := f.onRevoke, f.revoked[req.Serial]
	f.mu.Unlock()
	if already {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"message":"certificate with serial number '%s' is already revoked"}`, req.Serial)
		return
	}
	run(h, w, r, func() []byte {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.revoked[req.Serial] = true
		return []byte(`{"status":"ok"}`)
	})
}

func run(h hook, w http.ResponseWriter, r *http.Request, apply func() []byte) {
	if h == nil {
		_, _ = w.Write(apply())
		return
	}
	h(w, r, apply)
}

// loseResponse commits the operation and cuts the connection.
func loseResponse(_ http.ResponseWriter, _ *http.Request, apply func() []byte) {
	apply()
	panic(http.ErrAbortHandler)
}

// replyAfter commits the operation at once, signals committed and answers
// after d.
func replyAfter(d time.Duration, committed chan<- struct{}) hook {
	return func(w http.ResponseWriter, r *http.Request, apply func() []byte) {
		body := apply()
		committed <- struct{}{}
		select {
		case <-time.After(d):
			_, _ = w.Write(body)
		case <-r.Context().Done():
		}
	}
}

func status(code int, body string) hook {
	return func(w http.ResponseWriter, _ *http.Request, _ func() []byte) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
}

// fakeIdP issues ID tokens for codes minted directly by the tests.
type fakeIdP struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]map[string]any // code to extra claims
	// fault, if set, answers every request instead.
	fault http.HandlerFunc
}

func newFakeIdP(t *testing.T) *fakeIdP {
	f := &fakeIdP{key: must(rsa.GenerateKey(rand.Reader, 2048)), codes: map[string]map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token",
			"jwks_uri": f.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", f.token)
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		fault := f.fault
		f.mu.Unlock()
		if fault != nil {
			fault(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(func() { f.CloseClientConnections(); f.Close() })
	return f
}

func (f *fakeIdP) setFault(h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fault = h
}

func (f *fakeIdP) code(claims map[string]any) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := newSerial().String()
	f.codes[c] = claims
	return c
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	extra, ok := f.codes[r.PostFormValue("code")]
	f.mu.Unlock()
	if !ok {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	claims := map[string]any{"iss": f.URL, "aud": "authstep", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	for k, v := range extra {
		claims[k] = v
	}
	sig := must(jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithHeader("kid", "k")))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer",
		"id_token": must(jwt.Signed(sig).Claims(claims).Serialize())})
}

// hang holds the request open until the caller gives up. The server only
// notices that once the body is read.
func hang(_ http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	<-r.Context().Done()
}

// fakeSMTP accepts mail on a fixed address and can be stopped and restarted.
type fakeSMTP struct {
	addr string

	mu       sync.Mutex
	ln       net.Listener
	cutQuit  bool // drop the connection instead of answering QUIT
	subjects []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	f := &fakeSMTP{addr: freeAddr()}
	f.start()
	t.Cleanup(f.stop)
	return f
}

func (f *fakeSMTP) start() {
	ln := must(net.Listen("tcp", f.addr))
	f.mu.Lock()
	f.ln = ln
	f.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
}

func (f *fakeSMTP) stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = f.ln.Close()
}

func (f *fakeSMTP) received() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.subjects...)
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	say := func(s string) { _, _ = fmt.Fprint(c, s+"\r\n") }
	say("220 chaos")
	in := bufio.NewScanner(c)
	data := false
	for in.Scan() {
		line := in.Text()
		switch {
		case data && line == ".":
			data = false
			say("250 accepted")
		case data:
			if s, ok := strings.CutPrefix(line, "Subject: "); ok {
				f.mu.Lock()
				f.subjects = append(f.subjects, s)
				f.mu.Unlock()
			}
		case line == "DATA":
			data = true
			say("354 go")
		case line == "QUIT":
			f.mu.Lock()
			cut := f.cutQuit
			f.mu.Unlock()
			if !cut {
				say("221 bye")
			}
			return
		default:
			say("250 ok")
		}
	}
}
