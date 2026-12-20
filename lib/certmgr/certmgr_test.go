package certmgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeDomain(t *testing.T) {
	good := map[string]string{
		"Example.COM":             "example.com",
		"http://example.com/a/b":  "example.com",
		"https://example.com:8443": "example.com",
		"example.com:8080":        "example.com",
		"example.com.":            "example.com",
		" a.example.com ":         "a.example.com",
	}
	for in, want := range good {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "*.example.com", "192.168.1.1", "localhost", "bad_domain.com", "-bad.com"}
	for _, in := range bad {
		if got, err := NormalizeDomain(in); err == nil {
			t.Fatalf("NormalizeDomain(%q) should fail, got %q", in, got)
		}
	}
	list, err := NormalizeDomains("a.example.com, A.example.com\nb.example.com")
	if err != nil || len(list) != 2 {
		t.Fatalf("NormalizeDomains unexpected: %v %v", list, err)
	}
}

func makeSelfSigned(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return
}

func TestManualImportAndPersistence(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	certPEM, keyPEM := makeSelfSigned(t, []string{"manual.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	c, err := m.ImportManual("my manual cert", string(certPEM), string(keyPEM))
	if err != nil {
		t.Fatalf("ImportManual failed: %v", err)
	}
	if c.Source != SourceManual || c.PrimaryDomain() != "manual.example.com" || c.ExpiresAt == 0 {
		t.Fatalf("unexpected cert: %+v", c)
	}
	if st := m.StatusOf(c, time.Now()); st != StatusValid {
		t.Fatalf("status = %s, want valid", st)
	}
	if _, _, err := m.ResolveCertFiles(c.Id); err != nil {
		t.Fatalf("resolve files: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile); err != nil {
		t.Fatalf("stored key pair invalid: %v", err)
	}
	// mismatched key should fail
	_, otherKey := makeSelfSigned(t, []string{"other.example.com"}, time.Now(), time.Now().Add(time.Hour))
	if _, err := m.ImportManual("", string(certPEM), string(otherKey)); err == nil {
		t.Fatal("mismatched key should fail")
	}
	// reload from disk
	m2 := NewManager(dir)
	got, ok := m2.GetCert(c.Id)
	if !ok || got.PrimaryDomain() != "manual.example.com" || got.CertFile != c.CertFile {
		t.Fatalf("persisted cert mismatch: %+v ok=%v", got, ok)
	}
	if err := m2.DeleteCert(c.Id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := os.Stat(c.CertFile); !os.IsNotExist(err) {
		t.Fatalf("cert file should be removed, stat err=%v", err)
	}
	if _, ok := m2.GetCert(c.Id); ok {
		t.Fatal("deleted cert still present")
	}
}

func TestHandleHTTPChallenge(t *testing.T) {
	m := NewManager(t.TempDir())
	m.tokens.Store("tok123", "tok123.keyauth")
	req := httptest.NewRequest("GET", "/.well-known/acme-challenge/tok123", nil)
	rec := httptest.NewRecorder()
	if !m.HandleHTTPChallenge(rec, req) {
		t.Fatal("expected handled=true")
	}
	if rec.Code != 200 || rec.Body.String() != "tok123.keyauth" {
		t.Fatalf("unexpected response: %d %q", rec.Code, rec.Body.String())
	}
	req2 := httptest.NewRequest("GET", "/.well-known/acme-challenge/missing", nil)
	rec2 := httptest.NewRecorder()
	if !m.HandleHTTPChallenge(rec2, req2) || rec2.Code != 404 {
		t.Fatalf("unknown token should 404, got %d", rec2.Code)
	}
	req3 := httptest.NewRequest("GET", "/index/index", nil)
	rec3 := httptest.NewRecorder()
	if m.HandleHTTPChallenge(rec3, req3) {
		t.Fatal("non-challenge path should not be handled")
	}
}

type mockACME struct {
	t         *testing.T
	m         *Manager
	srv       *httptest.Server
	mu        sync.Mutex
	registered bool
	domain    string
	token     string
	validated bool
	certPEM   []byte
	caKey     *ecdsa.PrivateKey
	caCert    *x509.Certificate
}

func newMockACME(t *testing.T, m *Manager) *mockACME {
	s := &mockACME{t: t, m: m, token: "mock-token-abc"}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock ACME CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	s.caKey, s.caCert = caKey, caCert
	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   s.srv.URL + "/nonce",
			"newAccount": s.srv.URL + "/acct",
			"newOrder":   s.srv.URL + "/order",
			"revokeCert": s.srv.URL + "/revoke",
			"keyChange":  s.srv.URL + "/keychange",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.registered {
			w.WriteHeader(http.StatusOK)
		} else {
			s.registered = true
			w.Header().Set("Location", s.srv.URL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = w.Write([]byte("{\"status\":\"valid\",\"contact\":[]}"))
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		payload := jwsPayload(r)
		var req struct {
			Identifiers []struct {
				Type  string
				Value string
			}
		}
		_ = json.Unmarshal(payload, &req)
		if len(req.Identifiers) == 0 {
			http.Error(w, "no identifiers", 400)
			return
		}
		s.mu.Lock()
		s.domain = req.Identifiers[0].Value
		s.mu.Unlock()
		w.Header().Set("Location", s.srv.URL+"/order/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":         "pending",
			"identifiers":    req.Identifiers,
			"authorizations": []string{s.srv.URL + "/authz/1"},
			"finalize":       s.srv.URL + "/finalize/1",
		})
	})
	mux.HandleFunc("/authz/1", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		s.mu.Lock()
		domain, validated := s.domain, s.validated
		s.mu.Unlock()
		status := "pending"
		if validated {
			status = "valid"
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"identifier": map[string]string{"type": "dns", "value": domain},
			"status":     status,
			"expires":    time.Now().Add(time.Hour).Format(time.RFC3339),
			"challenges": []map[string]interface{}{{
				"type":   "http-01",
				"url":    s.srv.URL + "/chal/1",
				"token":  s.token,
				"status": status,
			}},
		})
	})
	mux.HandleFunc("/chal/1", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		v, ok := m.tokens.Load(s.token)
		if !ok {
			http.Error(w, "token not served", 400)
			return
		}
		if !strings.HasPrefix(v.(string), s.token+".") {
			http.Error(w, "bad key authorization", 400)
			return
		}
		s.mu.Lock()
		s.validated = true
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"type": "http-01", "url": s.srv.URL + "/chal/1", "token": s.token, "status": "processing",
		})
	})
	mux.HandleFunc("/finalize/1", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		payload := jwsPayload(r)
		var req struct {
			CSR string
		}
		_ = json.Unmarshal(payload, &req)
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, "bad csr: "+err.Error(), 400)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, "parse csr: "+err.Error(), 400)
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: csr.DNSNames[0]},
			DNSNames:              csr.DNSNames,
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, csr.PublicKey, s.caKey)
		if err != nil {
			http.Error(w, "sign cert: "+err.Error(), 500)
			return
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		s.mu.Lock()
		s.certPEM = certPEM
		s.mu.Unlock()
		w.Header().Set("Location", s.srv.URL+"/order/1")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":         "valid",
			"identifiers":    []map[string]string{{"type": "dns", "value": csr.DNSNames[0]}},
			"authorizations": []string{s.srv.URL + "/authz/1"},
			"finalize":       s.srv.URL + "/finalize/1",
			"certificate":    s.srv.URL + "/cert/1",
		})
	})
	mux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		s.addNonce(w)
		s.mu.Lock()
		b := s.certPEM
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(b)
	})
	s.srv = httptest.NewServer(mux)
	return s
}

func (s *mockACME) addNonce(w http.ResponseWriter) {
	w.Header().Set("Replay-Nonce", "mocknonce")
}

func jwsPayload(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	var env struct {
		Payload string `json:"payload"`
	}
	_ = json.Unmarshal(b, &env)
	if env.Payload == "" {
		return nil
	}
	p, _ := base64.RawURLEncoding.DecodeString(env.Payload)
	return p
}

func TestACMEIssueWithMockServer(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	mock := newMockACME(t, m)
	defer mock.srv.Close()

	if _, err := m.SaveSettings(Settings{
		Email:                "test@example.com",
		CustomDirectoryURL:   mock.srv.URL + "/directory",
		RenewBeforeDays:      30,
		CheckIntervalMinutes: 30,
	}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	c, err := m.CreateCert([]string{"Example.COM"}, "", "", true, SourceACME)
	if err != nil {
		t.Fatalf("CreateCert: %v", err)
	}
	if _, err := m.CreateCert([]string{"example.com"}, "", "", true, SourceACME); err == nil {
		t.Fatal("duplicate domain set should be rejected")
	}
	if err := m.StartIssue(c.Id); err != nil {
		t.Fatalf("StartIssue: %v", err)
	}
	if err := m.StartIssue(c.Id); err == nil {
		t.Fatal("concurrent issue should be rejected")
	}
	deadline := time.Now().Add(10 * time.Second)
	for m.IsIssuing(c.Id) {
		if time.Now().After(deadline) {
			t.Fatal("timeout waiting for issuance")
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, ok := m.GetCert(c.Id)
	if !ok {
		t.Fatal("cert missing")
	}
	if got.ErrorMsg != "" {
		t.Fatalf("issuance failed: %s", got.ErrorMsg)
	}
	if got.RenewCount != 1 || got.ExpiresAt <= time.Now().Unix() || got.PrimaryDomain() != "example.com" {
		t.Fatalf("unexpected issued cert: %+v", got)
	}
	if _, err := tls.LoadX509KeyPair(got.CertFile, got.KeyFile); err != nil {
		t.Fatalf("issued key pair invalid: %v", err)
	}
	if st := m.StatusOf(got, time.Now()); st != StatusValid {
		t.Fatalf("status=%s want valid", st)
	}
	if _, ok := m.tokens.Load(mock.token); ok {
		t.Fatal("challenge token should be cleaned after issuance")
	}
	if !mock.validated {
		t.Fatal("mock validation did not run")
	}
	// reload from disk keeps everything
	m2 := NewManager(dir)
	got2, ok := m2.GetCert(c.Id)
	if !ok || got2.RenewCount != 1 || got2.ExpiresAt != got.ExpiresAt || got2.CertFile != got.CertFile {
		t.Fatalf("reloaded cert mismatch: %+v vs %+v", got2, got)
	}
}

func TestCheckRenewals(t *testing.T) {
	m := NewManager(t.TempDir())
	var triggered []int
	m.startIssueFn = func(id int) error {
		triggered = append(triggered, id)
		return nil
	}
	in30 := time.Now().Add(10 * 24 * time.Hour).Unix()
	far := time.Now().Add(60 * 24 * time.Hour).Unix()
	cDue, _ := m.CreateCert([]string{"due.example.com"}, "", "", true, SourceACME)
	cFar, _ := m.CreateCert([]string{"far.example.com"}, "", "", true, SourceACME)
	cOff, _ := m.CreateCert([]string{"off.example.com"}, "", "", false, SourceACME)
	m.mu.Lock()
	m.certs[cDue.Id].ExpiresAt = in30
	m.certs[cFar.Id].ExpiresAt = far
	m.certs[cOff.Id].ExpiresAt = in30
	m.mu.Unlock()

	m.CheckRenewals(time.Now())
	if len(triggered) != 1 || triggered[0] != cDue.Id {
		t.Fatalf("triggered=%v want [%d]", triggered, cDue.Id)
	}
	triggered = nil
	m.mu.Lock()
	m.retryAt[cDue.Id] = time.Now().Add(time.Hour)
	m.mu.Unlock()
	m.CheckRenewals(time.Now())
	if len(triggered) != 0 {
		t.Fatalf("retry backoff not honored: %v", triggered)
	}
}
