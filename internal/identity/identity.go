// Package identity enrols the agent with the control plane and keeps its
// client certificate fresh. The certificate ties the agent to one cluster ID
// and authenticates the tunnel with mutual TLS.
package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	keyCert    = "tls.crt"
	keyKey     = "tls.key"
	keyCluster = "cluster-id"
	keyTenant  = "tenant-id"

	enrollPath = "/v1/agents/enroll"
	renewPath  = "/v1/agents/renew"
	keysPath   = "/v1/agents/keys"
)

// Options configure a Manager.
type Options struct {
	// Client reads and writes the Secret that stores the identity.
	Client kubernetes.Interface
	// Namespace and SecretName locate that Secret. The Helm chart creates it
	// empty, so the agent needs no permission to create Secrets.
	Namespace  string
	SecretName string
	// ControlPlaneURL is the base URL of the token service.
	ControlPlaneURL string
	// EnrollmentTokenFile holds the one-time enrolment token.
	EnrollmentTokenFile string
	// RootCAs verifies the control plane. Nil means the system roots.
	RootCAs *x509.CertPool
	// AgentVersion is reported at enrolment.
	AgentVersion string
	Log          logr.Logger
}

// Identity is what the agent learned at enrolment.
type Identity struct {
	ClusterID string
	TenantID  string
	NotAfter  time.Time
	NotBefore time.Time
}

// Manager owns the agent's key pair and certificate.
type Manager struct {
	opts Options

	mu   sync.RWMutex
	id   Identity
	cert *tls.Certificate
}

// NewManager returns a Manager. Call Ensure before using it.
func NewManager(opts Options) *Manager {
	opts.ControlPlaneURL = strings.TrimRight(opts.ControlPlaneURL, "/")
	return &Manager{opts: opts}
}

type enrollRequest struct {
	CSR          string `json:"csr"`
	AgentVersion string `json:"agentVersion,omitempty"`
}

type enrollResponse struct {
	ClusterID   string `json:"clusterId"`
	TenantID    string `json:"tenantId"`
	Certificate string `json:"certificate"`
}

// Ensure loads the stored identity, or enrols when there is none. It returns
// once the agent holds a certificate that is still valid.
func (m *Manager) Ensure(ctx context.Context) (Identity, error) {
	secret, err := m.opts.Client.CoreV1().Secrets(m.opts.Namespace).Get(ctx, m.opts.SecretName, metav1.GetOptions{})
	if err != nil {
		return Identity{}, fmt.Errorf("read identity secret %s/%s: %w", m.opts.Namespace, m.opts.SecretName, err)
	}
	if len(secret.Data[keyCert]) > 0 && len(secret.Data[keyKey]) > 0 {
		err := m.load(secret.Data[keyCert], secret.Data[keyKey], string(secret.Data[keyCluster]), string(secret.Data[keyTenant]))
		if err == nil && time.Now().Before(m.Current().NotAfter) {
			m.opts.Log.Info("loaded agent identity", "cluster", m.id.ClusterID, "tenant", m.id.TenantID, "notAfter", m.id.NotAfter)
			return m.Current(), nil
		}
		// An expired certificate cannot renew itself. Enrol again, which needs
		// a fresh enrolment token from the console.
		m.opts.Log.Info("stored agent identity is not usable, enrolling again", "error", errString(err))
	}
	if err := m.enroll(ctx, secret); err != nil {
		return Identity{}, err
	}
	return m.Current(), nil
}

func (m *Manager) enroll(ctx context.Context, secret *corev1.Secret) error {
	raw, err := os.ReadFile(m.opts.EnrollmentTokenFile)
	if err != nil {
		return fmt.Errorf("read enrolment token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return errors.New("enrolment token is empty")
	}
	keyPEM, csrPEM, err := newKeyAndCSR("jit-agent")
	if err != nil {
		return err
	}
	var resp enrollResponse
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: m.baseTLS()}}
	if err := m.post(ctx, client, enrollPath, "Bearer "+token, enrollRequest{CSR: string(csrPEM), AgentVersion: m.opts.AgentVersion}, &resp); err != nil {
		return fmt.Errorf("enrol with the control plane: %w", err)
	}
	if resp.ClusterID == "" || resp.TenantID == "" {
		return errors.New("enrol with the control plane: the response names no cluster or tenant")
	}
	if err := m.load([]byte(resp.Certificate), keyPEM, resp.ClusterID, resp.TenantID); err != nil {
		return fmt.Errorf("enrol with the control plane: %w", err)
	}
	if err := m.store(ctx, secret, []byte(resp.Certificate), keyPEM); err != nil {
		return err
	}
	m.opts.Log.Info("enrolled", "cluster", resp.ClusterID, "tenant", resp.TenantID, "notAfter", m.Current().NotAfter)
	return nil
}

// renew asks for a new certificate for a new key, authenticating with the
// current certificate.
func (m *Manager) renew(ctx context.Context) error {
	keyPEM, csrPEM, err := newKeyAndCSR("jit-agent")
	if err != nil {
		return err
	}
	var resp enrollResponse
	if err := m.post(ctx, m.HTTPClient(), renewPath, "", enrollRequest{CSR: string(csrPEM), AgentVersion: m.opts.AgentVersion}, &resp); err != nil {
		return fmt.Errorf("renew agent certificate: %w", err)
	}
	cur := m.Current()
	// Check the new pair before replacing the stored one.
	if _, err := tls.X509KeyPair([]byte(resp.Certificate), keyPEM); err != nil {
		return fmt.Errorf("renew agent certificate: %w", err)
	}
	secret, err := m.opts.Client.CoreV1().Secrets(m.opts.Namespace).Get(ctx, m.opts.SecretName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("renew agent certificate: %w", err)
	}
	if err := m.store(ctx, secret, []byte(resp.Certificate), keyPEM, cur.ClusterID, cur.TenantID); err != nil {
		return err
	}
	if err := m.load([]byte(resp.Certificate), keyPEM, cur.ClusterID, cur.TenantID); err != nil {
		return err
	}
	m.opts.Log.Info("renewed agent certificate", "notAfter", m.Current().NotAfter)
	return nil
}

// Run renews the certificate once two thirds of its life have passed, and
// retries every minute when the control plane cannot be reached.
func (m *Manager) Run(ctx context.Context) error {
	for {
		cur := m.Current()
		renewAt := cur.NotBefore.Add(cur.NotAfter.Sub(cur.NotBefore) * 2 / 3)
		wait := time.Until(renewAt)
		if wait < 0 {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		if err := m.renew(ctx); err != nil {
			m.opts.Log.Error(err, "certificate renewal failed, retrying in one minute", "notAfter", cur.NotAfter)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Minute):
			}
		}
	}
}

func (m *Manager) store(ctx context.Context, secret *corev1.Secret, certPEM, keyPEM []byte, ids ...string) error {
	cluster, tenant := m.Current().ClusterID, m.Current().TenantID
	if len(ids) == 2 {
		cluster, tenant = ids[0], ids[1]
	}
	secret = secret.DeepCopy()
	secret.Data = map[string][]byte{
		keyCert: certPEM, keyKey: keyPEM, keyCluster: []byte(cluster), keyTenant: []byte(tenant),
	}
	if _, err := m.opts.Client.CoreV1().Secrets(m.opts.Namespace).Update(ctx, secret, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("store agent identity: %w", err)
	}
	return nil
}

func (m *Manager) load(certPEM, keyPEM []byte, cluster, tenant string) error {
	if cluster == "" || tenant == "" {
		return errors.New("identity names no cluster or tenant")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse agent certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse agent certificate: %w", err)
	}
	cert.Leaf = leaf
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cert = &cert
	m.id = Identity{ClusterID: cluster, TenantID: tenant, NotAfter: leaf.NotAfter, NotBefore: leaf.NotBefore}
	return nil
}

// Current returns the agent's identity.
func (m *Manager) Current() Identity {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.id
}

func (m *Manager) baseTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: m.opts.RootCAs}
}

// TLSConfig returns a client TLS configuration that presents the agent's
// current certificate. It picks up renewed certificates on the next handshake.
func (m *Manager) TLSConfig() *tls.Config {
	cfg := m.baseTLS()
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		m.mu.RLock()
		defer m.mu.RUnlock()
		if m.cert == nil {
			return nil, errors.New("agent has no certificate yet")
		}
		return m.cert, nil
	}
	return cfg
}

// HTTPClient returns a client that authenticates to the control plane with the
// agent's certificate.
func (m *Manager) HTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: m.TLSConfig()}}
}

// FetchKeys loads the token service's public keys.
func (m *Manager) FetchKeys(ctx context.Context) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.opts.ControlPlaneURL+keysPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.HTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s: %s", keysPath, resp.Status, snippet(body))
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parse key set: %w", err)
	}
	return &set, nil
}

func (m *Manager) post(ctx context.Context, client *http.Client, path, authorization string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.opts.ControlPlaneURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %s: %s", path, resp.Status, snippet(respBody))
	}
	return json.Unmarshal(respBody, out)
}

func newKeyAndCSR(commonName string) (keyPEM, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func errString(err error) string {
	if err == nil {
		return "certificate has expired"
	}
	return err.Error()
}
