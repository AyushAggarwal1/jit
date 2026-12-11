// devgateway is a stand-in for the AccuKnox control plane and access gateway,
// for developing and testing the agent. It is NOT the production gateway: it
// keeps its keys and enrolment tokens in plain files, writes no access log and
// exposes an admin API with no sign-in.
//
// One gateway serves many clusters. Each cluster is registered through the
// admin API, which returns the enrolment token for that cluster's agent.
//
//	devgateway init  --dir DIR --hosts localhost,gateway.example
//	devgateway serve --dir DIR --state-file STATE/clusters.json --public-url https://gateway.example
//	curl -X POST http://127.0.0.1:8444/dev/clusters -d '{"id":"prod-eu"}'
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/rancher/remotedialer"
	"k8s.io/apimachinery/pkg/util/proxy"

	"github.com/AyushAggarwal1/k8s-jit/internal/tokens"
	"github.com/AyushAggarwal1/k8s-jit/internal/tunnel"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: devgateway init|serve [flags]")
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initCmd(os.Args[2:])
	case "serve":
		err = serveCmd(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

// ---- init: create the CA, the server certificate and the signing key ----

func initCmd(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "", "directory to write keys to")
	hosts := fs.String("hosts", "localhost,127.0.0.1", "comma-separated DNS names and IPs for the server certificate")
	_ = fs.Parse(args)
	if *dir == "" {
		return errors.New("--dir is required")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "jit dev CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "jit dev gateway"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			srvTmpl.IPAddresses = append(srvTmpl.IPAddresses, ip)
		} else {
			srvTmpl.DNSNames = append(srvTmpl.DNSNames, h)
		}
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	signKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"ca.crt":      pemBlock("CERTIFICATE", caDER),
		"ca.key":      keyPEM(caKey),
		"tls.crt":     pemBlock("CERTIFICATE", srvDER),
		"tls.key":     keyPEM(srvKey),
		"signing.key": keyPEM(signKey),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(*dir, name), data, 0o600); err != nil {
			return err
		}
	}
	fmt.Println("wrote ca.crt ca.key tls.crt tls.key signing.key to", *dir)
	return nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func keyPEM(key *ecdsa.PrivateKey) []byte {
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	return pemBlock("PRIVATE KEY", der)
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s holds no PEM block", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an ECDSA key", path)
	}
	return ec, nil
}

// ---- cluster registry ----

// cluster is one registered cluster and the token its agent enrols with.
type cluster struct {
	ID              string    `json:"id"`
	Tenant          string    `json:"tenant"`
	EnrollmentToken string    `json:"enrollmentToken"`
	Created         time.Time `json:"created"`
}

// registry is the list of clusters, kept in a JSON file.
type registry struct {
	mu       sync.RWMutex
	path     string
	clusters map[string]*cluster
}

var clusterIDPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func loadRegistry(path string) (*registry, error) {
	r := &registry{path: path, clusters: map[string]*cluster{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*cluster
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, c := range list {
		r.clusters[c.ID] = c
	}
	return r, nil
}

func (r *registry) saveLocked() error {
	list := make([]*cluster, 0, len(r.clusters))
	for _, c := range r.clusters {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	raw, _ := json.MarshalIndent(list, "", "  ")
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func (r *registry) get(id string) *cluster {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.clusters[id]
}

func (r *registry) byToken(token string) *cluster {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var found *cluster
	for _, c := range r.clusters {
		if subtle.ConstantTimeCompare([]byte(c.EnrollmentToken), []byte(token)) == 1 {
			found = c
		}
	}
	return found
}

func (r *registry) list() []*cluster {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]*cluster, 0, len(r.clusters))
	for _, c := range r.clusters {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list
}

// add registers a cluster. An empty token means: make one.
func (r *registry) add(id, tenant, token string) (*cluster, error) {
	if !clusterIDPattern.MatchString(id) {
		return nil, errors.New("cluster id must be lower-case letters, digits and dashes, 63 characters at most")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.clusters[id]; exists {
		return nil, errExists
	}
	if token == "" {
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		token = hex.EncodeToString(b)
	}
	c := &cluster{ID: id, Tenant: tenant, EnrollmentToken: token, Created: time.Now().UTC()}
	r.clusters[id] = c
	if err := r.saveLocked(); err != nil {
		delete(r.clusters, id)
		return nil, err
	}
	return c, nil
}

func (r *registry) remove(id string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.clusters[id]
	if !ok {
		return false, nil
	}
	delete(r.clusters, id)
	if err := r.saveLocked(); err != nil {
		r.clusters[id] = c
		return false, err
	}
	return true, nil
}

var errExists = errors.New("a cluster with this id is already registered")

// ---- serve ----

type gateway struct {
	publicURL     string
	certTTL       time.Duration
	issuer        string
	defaultTenant string
	// defaultCluster is the cluster the un-prefixed admin routes (/dev/grants
	// and so on) act on. Set by --cluster-id.
	defaultCluster string

	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPEM    []byte
	signKey  *ecdsa.PrivateKey
	jwks     jose.JSONWebKeySet
	clusters *registry
	tunnels  *remotedialer.Server
}

const signingKeyID = "dev-1"

func serveCmd(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("dir", "", "directory written by init")
	stateFile := fs.String("state-file", "", "JSON file that lists the registered clusters (default DIR/clusters.json)")
	listen := fs.String("listen", ":8443", "TLS address for agents and kubectl")
	adminListen := fs.String("admin-listen", "127.0.0.1:8444", "plain HTTP address of the admin API; it has no sign-in")
	adminHosts := fs.String("admin-allowed-hosts", "", "extra host names the admin API and console may be reached by, comma-separated; IP addresses and localhost always work")
	seedID := fs.String("cluster-id", "", "register this cluster at startup if it is not registered yet (optional)")
	seedToken := fs.String("enrollment-token", "", "enrolment token for --cluster-id")
	g := &gateway{}
	fs.StringVar(&g.defaultTenant, "tenant-id", "dev-tenant", "tenant of clusters registered without one")
	fs.StringVar(&g.publicURL, "public-url", "https://localhost:8443", "URL agents and kubectl use to reach this gateway")
	fs.DurationVar(&g.certTTL, "agent-cert-ttl", 24*time.Hour, "lifetime of agent certificates")
	fs.StringVar(&g.issuer, "issuer", "https://jit.dev.local", "issuer of the tokens this gateway signs")
	_ = fs.Parse(args)
	if *dir == "" {
		return errors.New("--dir is required")
	}
	g.publicURL = strings.TrimRight(g.publicURL, "/")
	if *stateFile == "" {
		*stateFile = filepath.Join(*dir, "clusters.json")
	}

	var err error
	if g.caPEM, err = os.ReadFile(filepath.Join(*dir, "ca.crt")); err != nil {
		return err
	}
	block, _ := pem.Decode(g.caPEM)
	if block == nil {
		return errors.New("ca.crt holds no certificate")
	}
	if g.caCert, err = x509.ParseCertificate(block.Bytes); err != nil {
		return err
	}
	if g.caKey, err = readKey(filepath.Join(*dir, "ca.key")); err != nil {
		return err
	}
	if g.signKey, err = readKey(filepath.Join(*dir, "signing.key")); err != nil {
		return err
	}
	g.jwks = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &g.signKey.PublicKey, KeyID: signingKeyID, Algorithm: string(jose.ES256), Use: "sig"}}}

	if g.clusters, err = loadRegistry(*stateFile); err != nil {
		return err
	}
	if *seedID != "" {
		g.defaultCluster = *seedID
		if g.clusters.get(*seedID) == nil {
			if *seedToken == "" {
				return errors.New("--enrollment-token is required with a --cluster-id that is not registered yet")
			}
			if _, err := g.clusters.add(*seedID, g.defaultTenant, *seedToken); err != nil {
				return fmt.Errorf("register --cluster-id: %w", err)
			}
		}
	}

	// An agent is identified by its client certificate. The cluster ID is the
	// certificate's common name, and it must still be registered.
	g.tunnels = remotedialer.New(func(r *http.Request) (string, bool, error) {
		c := g.agentCluster(r)
		if c == nil {
			return "", false, nil
		}
		return c.ID, true, nil
	}, remotedialer.DefaultErrorWriter)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/agents/enroll", g.enroll)
	mux.HandleFunc("POST /v1/agents/renew", g.renew)
	mux.HandleFunc("GET /v1/agents/keys", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, g.jwks) })
	mux.Handle("/v1/agents/connect", g.tunnels)
	mux.HandleFunc("/clusters/{cluster}/{path...}", g.kubernetes)

	admin := http.NewServeMux()
	admin.HandleFunc("GET /{$}", g.console)
	admin.HandleFunc("GET /dev/ca.crt", g.caCertificate)
	admin.HandleFunc("GET /dev/clusters", g.devListClusters)
	admin.HandleFunc("POST /dev/clusters", g.devAddCluster)
	admin.HandleFunc("DELETE /dev/clusters/{cluster}", g.devRemoveCluster)
	admin.HandleFunc("GET /dev/clusters/{cluster}/enrollment", g.devEnrollment)
	// Every per-cluster route exists twice: under /dev/clusters/{cluster}/,
	// and without the prefix for the cluster named by --cluster-id.
	for _, prefix := range []string{"/dev/clusters/{cluster}", "/dev"} {
		admin.HandleFunc("POST "+prefix+"/grants", g.devGrant)
		admin.HandleFunc("POST "+prefix+"/grants/{id}/revoke", g.devRevoke)
		admin.HandleFunc("POST "+prefix+"/token", g.devToken)
		admin.HandleFunc("POST "+prefix+"/raw-instruction", g.devRaw)
		admin.HandleFunc("GET "+prefix+"/agent/{path...}", g.devAgentGet)
		admin.HandleFunc("GET "+prefix+"/status", g.devStatus)
	}

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(g.caCert)
	server := &http.Server{
		Addr: *listen, Handler: mux, ReadHeaderTimeout: 30 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientCAs},
	}
	go func() {
		log.Printf("admin API and console (no sign-in) on http://%s", *adminListen)
		log.Fatal((&http.Server{Addr: *adminListen, Handler: browserGuard(splitHosts(*adminHosts), admin), ReadHeaderTimeout: 30 * time.Second}).ListenAndServe())
	}()
	log.Printf("dev gateway on %s, public URL %s, %d cluster(s) registered", *listen, g.publicURL, len(g.clusters.list()))
	return server.ListenAndServeTLS(filepath.Join(*dir, "tls.crt"), filepath.Join(*dir, "tls.key"))
}

// agentCluster returns the registered cluster an agent's client certificate
// belongs to, or nil.
func (g *gateway) agentCluster(r *http.Request) *cluster {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return nil
	}
	return g.clusters.get(r.TLS.PeerCertificates[0].Subject.CommonName)
}

func (g *gateway) signer(c *cluster) *tokens.Signer {
	return tokens.NewSigner(g.signKey, jose.ES256, signingKeyID, g.issuer, c.Tenant, c.ID)
}

type enrollRequest struct {
	CSR string `json:"csr"`
}

func (g *gateway) enroll(w http.ResponseWriter, r *http.Request) {
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	var c *cluster
	if strings.HasPrefix(auth, prefix) && len(auth) > len(prefix) {
		c = g.clusters.byToken(auth[len(prefix):])
	}
	if c == nil {
		writeError(w, http.StatusUnauthorized, "enrolment token rejected")
		return
	}
	g.issue(w, r, c)
}

func (g *gateway) renew(w http.ResponseWriter, r *http.Request) {
	c := g.agentCluster(r)
	if c == nil {
		writeError(w, http.StatusUnauthorized, "a valid agent certificate of a registered cluster is required")
		return
	}
	g.issue(w, r, c)
}

func (g *gateway) issue(w http.ResponseWriter, r *http.Request, c *cluster) {
	var req enrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body")
		return
	}
	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil {
		writeError(w, http.StatusBadRequest, "csr is not PEM")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		writeError(w, http.StatusBadRequest, "csr is not valid")
		return
	}
	// The subject comes from the registry, never from the request.
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: c.ID, Organization: []string{c.Tenant}},
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(g.certTTL),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, g.caCert, csr.PublicKey, g.caKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("issued agent certificate for cluster %q, valid %s", c.ID, g.certTTL)
	writeJSON(w, 200, map[string]string{
		"clusterId": c.ID, "tenantId": c.Tenant, "certificate": string(pemBlock("CERTIFICATE", der)),
	})
}

// agentTransport reaches one cluster's agent through its tunnel.
func (g *gateway) agentTransport(clusterID string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if !g.tunnels.HasSession(clusterID) {
				return nil, fmt.Errorf("the agent of cluster %q is not connected", clusterID)
			}
			return g.tunnels.Dialer(clusterID)(ctx, "tcp", tunnel.AgentAddress)
		},
		DisableKeepAlives: true,
	}
}

// kubernetes relays a kubectl call into the tunnel of the cluster named in
// the path. The production gateway checks the token and the grant and writes
// the access log here; this one passes the call on untouched, which leaves
// every check to the agent. The agent rejects a token made for another cluster.
func (g *gateway) kubernetes(w http.ResponseWriter, r *http.Request) {
	c := g.clusters.get(r.PathValue("cluster"))
	if c == nil {
		writeError(w, http.StatusNotFound, "unknown cluster")
		return
	}
	location := &url.URL{Scheme: "http", Host: tunnel.AgentAddress, Path: "/k8s/" + r.PathValue("path"), RawQuery: r.URL.RawQuery}
	h := proxy.NewUpgradeAwareHandler(location, g.agentTransport(c.ID), false, false, responder{})
	h.ServeHTTP(w, r)
}

type responder struct{}

func (responder) Error(w http.ResponseWriter, _ *http.Request, err error) {
	writeError(w, http.StatusBadGateway, err.Error())
}

func (g *gateway) agentCall(ctx context.Context, clusterID, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+tunnel.AgentAddress+path, rd)
	if err != nil {
		return 0, nil, err
	}
	resp, err := (&http.Client{Transport: g.agentTransport(clusterID), Timeout: 90 * time.Second}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	return resp.StatusCode, out, err
}

// ---- admin API: what the access API and console would do ----

// target returns the cluster an admin request is about: the one in the path,
// or the default cluster for the routes without a cluster in the path.
func (g *gateway) target(w http.ResponseWriter, r *http.Request) *cluster {
	id := r.PathValue("cluster")
	if id == "" {
		id = g.defaultCluster
	}
	if id == "" {
		writeError(w, http.StatusBadRequest, "name the cluster: /dev/clusters/<id>/...")
		return nil
	}
	c := g.clusters.get(id)
	if c == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("cluster %q is not registered", id))
	}
	return c
}

type clusterView struct {
	ID        string    `json:"id"`
	Tenant    string    `json:"tenant"`
	Connected bool      `json:"connected"`
	Created   time.Time `json:"created"`
}

func (g *gateway) devListClusters(w http.ResponseWriter, _ *http.Request) {
	views := []clusterView{}
	for _, c := range g.clusters.list() {
		views = append(views, clusterView{ID: c.ID, Tenant: c.Tenant, Connected: g.tunnels.HasSession(c.ID), Created: c.Created})
	}
	writeJSON(w, 200, map[string]any{"clusters": views})
}

// devAddCluster registers a cluster and returns what its agent needs.
func (g *gateway) devAddCluster(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string `json:"id"`
		Tenant string `json:"tenant"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body")
		return
	}
	if req.Tenant == "" {
		req.Tenant = g.defaultTenant
	}
	c, err := g.clusters.add(req.ID, req.Tenant, "")
	switch {
	case errors.Is(err, errExists):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("registered cluster %q (tenant %q)", c.ID, c.Tenant)
	writeJSON(w, http.StatusCreated, g.enrollmentInfo(c))
}

// devEnrollment returns again what devAddCluster returned, for a cluster whose
// agent still has to be installed.
func (g *gateway) devEnrollment(w http.ResponseWriter, r *http.Request) {
	c := g.clusters.get(r.PathValue("cluster"))
	if c == nil {
		writeError(w, http.StatusNotFound, "no such cluster")
		return
	}
	writeJSON(w, 200, g.enrollmentInfo(c))
}

// enrollmentInfo is what the agent of a cluster needs to be installed.
func (g *gateway) enrollmentInfo(c *cluster) map[string]any {
	wss := "wss" + strings.TrimPrefix(g.publicURL, "https") + "/v1/agents/connect"
	return map[string]any{
		"id": c.ID, "tenant": c.Tenant, "enrollmentToken": c.EnrollmentToken,
		"helmValues": map[string]string{
			"platform.controlPlaneURL": g.publicURL,
			"platform.gatewayURL":      wss,
			"platform.tokenIssuer":     g.issuer,
			"enrollment.token":         c.EnrollmentToken,
		},
		"caBundle": string(g.caPEM),
	}
}

func (g *gateway) devRemoveCluster(w http.ResponseWriter, r *http.Request) {
	removed, err := g.clusters.remove(r.PathValue("cluster"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !removed {
		writeError(w, http.StatusNotFound, "no such cluster")
		return
	}
	// An agent that is connected stays so until its tunnel drops; it cannot
	// reconnect or renew after that.
	log.Printf("removed cluster %q", r.PathValue("cluster"))
	writeJSON(w, 200, map[string]string{"removed": r.PathValue("cluster")})
}

func (g *gateway) devStatus(w http.ResponseWriter, r *http.Request) {
	c := g.target(w, r)
	if c == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"cluster": c.ID, "tenant": c.Tenant, "connected": g.tunnels.HasSession(c.ID)})
}

type devGrantRequest struct {
	ID          string   `json:"id"`
	User        string   `json:"user"`
	Email       string   `json:"email"`
	Role        string   `json:"role"`
	Namespaces  []string `json:"namespaces"`
	ClusterWide bool     `json:"clusterWide"`
	TTL         string   `json:"ttl"`
	Revision    int64    `json:"rev"`
}

func (g *gateway) devGrant(w http.ResponseWriter, r *http.Request) {
	c := g.target(w, r)
	if c == nil {
		return
	}
	var req devGrantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body")
		return
	}
	ttl, err := time.ParseDuration(req.TTL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ttl must be a duration such as 30m")
		return
	}
	if req.ID == "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		req.ID = "g-" + hex.EncodeToString(b)
	}
	if req.Revision == 0 {
		req.Revision = 1
	}
	if req.Email == "" {
		req.Email = req.User
	}
	signer := g.signer(c)
	expiry := time.Now().Add(ttl)
	ins, err := signer.Instruction(tokens.Instruction{
		ID: req.ID, Action: tokens.ActionProvision, Revision: req.Revision,
		User: tokens.InstructionUser{ID: req.User, Email: req.Email},
		Role: req.Role, Namespaces: req.Namespaces, ClusterWide: req.ClusterWide, ExpiresAt: expiry.Unix(),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	code, body, err := g.agentCall(r.Context(), c.ID, http.MethodPost, "/agent/v1/grants?wait=30s", map[string]string{"instruction": ins})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if code != http.StatusOK {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(body)
		return
	}
	// Phase 1: the token in the kubeconfig lasts until the grant ends.
	token, err := signer.Access(req.User, req.Email, req.ID, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"grant": json.RawMessage(body), "token": token, "instruction": ins, "kubeconfig": g.kubeconfig(c, token),
	})
}

func (g *gateway) devRevoke(w http.ResponseWriter, r *http.Request) {
	c := g.target(w, r)
	if c == nil {
		return
	}
	ins, err := g.signer(c).Instruction(tokens.Instruction{ID: r.PathValue("id"), Action: tokens.ActionRevoke})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	g.relay(w, r, c, "/agent/v1/grants?wait=30s", map[string]string{"instruction": ins})
}

// devRaw sends an instruction as given, to test what the agent rejects.
func (g *gateway) devRaw(w http.ResponseWriter, r *http.Request) {
	c := g.target(w, r)
	if c == nil {
		return
	}
	var req map[string]string
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body")
		return
	}
	g.relay(w, r, c, "/agent/v1/grants", req)
}

func (g *gateway) devToken(w http.ResponseWriter, r *http.Request) {
	c := g.target(w, r)
	if c == nil {
		return
	}
	var req struct {
		User, Email, Grant, TTL string
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body")
		return
	}
	ttl, err := time.ParseDuration(req.TTL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ttl must be a duration such as 30m")
		return
	}
	token, err := g.signer(c).Access(req.User, req.Email, req.Grant, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"token": token, "kubeconfig": g.kubeconfig(c, token)})
}

func (g *gateway) devAgentGet(w http.ResponseWriter, r *http.Request) {
	c := g.target(w, r)
	if c == nil {
		return
	}
	g.relay(w, r, c, "/agent/v1/"+r.PathValue("path"), nil)
}

func (g *gateway) relay(w http.ResponseWriter, r *http.Request, c *cluster, path string, body any) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	code, out, err := g.agentCall(r.Context(), c.ID, method, path, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(out)
}

// kubeconfig points kubectl at this gateway's public URL, so the file works
// for anyone who can reach that URL.
func (g *gateway) kubeconfig(c *cluster, token string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: jit-%[1]s
clusters:
- name: %[1]s
  cluster:
    server: %[2]s/clusters/%[1]s
    certificate-authority-data: %[3]s
contexts:
- name: jit-%[1]s
  context:
    cluster: %[1]s
    user: jit-%[1]s
users:
- name: jit-%[1]s
  user:
    token: %[4]s
`, c.ID, g.publicURL, b64(g.caPEM), token)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func splitHosts(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}
