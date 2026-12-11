package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// tokenService is a minimal token service: it signs agent certificates.
type tokenService struct {
	t       *testing.T
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	enrolls int
	renews  int
	server  *httptest.Server
}

func newTokenService(t *testing.T) *tokenService {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	ts := &tokenService{t: t, caCert: ca, caKey: key}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/agents/enroll", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer one-time" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		ts.enrolls++
		ts.issue(w, r)
	})
	mux.HandleFunc("POST /v1/agents/renew", func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "c1" {
			http.Error(w, "certificate required", http.StatusUnauthorized)
			return
		}
		ts.renews++
		ts.issue(w, r)
	})
	ts.server = httptest.NewUnstartedServer(mux)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ts.server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	ts.server.StartTLS()
	t.Cleanup(ts.server.Close)
	return ts
}

func (ts *tokenService) issue(w http.ResponseWriter, r *http.Request) {
	var req enrollRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	block, _ := pem.Decode([]byte(req.CSR))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(100 + ts.enrolls + ts.renews)), Subject: pkix.Name{CommonName: "c1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ts.caCert, csr.PublicKey, ts.caKey)
	_ = json.NewEncoder(w).Encode(enrollResponse{
		ClusterID: "c1", TenantID: "t1",
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	})
}

func TestEnrollLoadRenew(t *testing.T) {
	ctx := context.Background()
	ts := newTokenService(t)
	roots := x509.NewCertPool()
	roots.AddCert(ts.server.Certificate())
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("one-time\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewSimpleClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "id"}})
	opts := Options{
		Client: kube, Namespace: "ns", SecretName: "id", ControlPlaneURL: ts.server.URL,
		EnrollmentTokenFile: tokenFile, RootCAs: roots, Log: logr.Discard(),
	}

	m := NewManager(opts)
	id, err := m.Ensure(ctx)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if id.ClusterID != "c1" || id.TenantID != "t1" || ts.enrolls != 1 {
		t.Fatalf("identity = %+v after %d enrolments", id, ts.enrolls)
	}
	secret, _ := kube.CoreV1().Secrets("ns").Get(ctx, "id", metav1.GetOptions{})
	firstKey := string(secret.Data[keyKey])
	if firstKey == "" || string(secret.Data[keyCluster]) != "c1" {
		t.Fatal("identity was not stored in the Secret")
	}

	// A restart loads the stored identity and does not use the token again.
	m2 := NewManager(opts)
	if _, err := m2.Ensure(ctx); err != nil {
		t.Fatalf("load: %v", err)
	}
	if ts.enrolls != 1 {
		t.Fatalf("enrolled %d times, want 1", ts.enrolls)
	}

	// Renewal authenticates with the current certificate and stores a new key.
	if err := m2.renew(ctx); err != nil {
		t.Fatalf("renew: %v", err)
	}
	secret, _ = kube.CoreV1().Secrets("ns").Get(ctx, "id", metav1.GetOptions{})
	if ts.renews != 1 || string(secret.Data[keyKey]) == firstKey {
		t.Fatal("renewal did not store a new key pair")
	}
	if string(secret.Data[keyCluster]) != "c1" || string(secret.Data[keyTenant]) != "t1" {
		t.Fatal("renewal lost the cluster or tenant ID")
	}
	// The renewed certificate works for the next renewal.
	if err := m2.renew(ctx); err != nil {
		t.Fatalf("second renew: %v", err)
	}
}

func TestEnrollRejected(t *testing.T) {
	ts := newTokenService(t)
	roots := x509.NewCertPool()
	roots.AddCert(ts.server.Certificate())
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte("wrong"), 0o600)
	kube := fake.NewSimpleClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "id"}})
	m := NewManager(Options{
		Client: kube, Namespace: "ns", SecretName: "id", ControlPlaneURL: ts.server.URL,
		EnrollmentTokenFile: tokenFile, RootCAs: roots, Log: logr.Discard(),
	})
	if _, err := m.Ensure(context.Background()); err == nil {
		t.Fatal("enrolment with a wrong token succeeded")
	}
	secret, _ := kube.CoreV1().Secrets("ns").Get(context.Background(), "id", metav1.GetOptions{})
	if len(secret.Data) != 0 {
		t.Fatal("a failed enrolment wrote to the Secret")
	}
}
