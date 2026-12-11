// The jit-agent runs in a customer cluster. It opens a tunnel to the access
// gateway, turns approved grants into a ServiceAccount and RoleBindings,
// deletes them at expiry, and forwards each user call to the API server as the
// user's ServiceAccount.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	jitv1 "github.com/AyushAggarwal1/k8s-jit/api/v1alpha1"
	"github.com/AyushAggarwal1/k8s-jit/internal/agentapi"
	"github.com/AyushAggarwal1/k8s-jit/internal/ceiling"
	"github.com/AyushAggarwal1/k8s-jit/internal/controller"
	"github.com/AyushAggarwal1/k8s-jit/internal/forwarder"
	"github.com/AyushAggarwal1/k8s-jit/internal/grants"
	"github.com/AyushAggarwal1/k8s-jit/internal/identity"
	"github.com/AyushAggarwal1/k8s-jit/internal/names"
	"github.com/AyushAggarwal1/k8s-jit/internal/tokens"
	"github.com/AyushAggarwal1/k8s-jit/internal/tunnel"
)

// version is set at build time.
var version = "dev"

type options struct {
	namespace           string
	controlPlaneURL     string
	gatewayURL          string
	platformCAFile      string
	enrollmentTokenFile string
	identitySecret      string
	tokenIssuer         string
	allowedRoles        string
	allowedNamespaces   string
	deniedNamespaces    string
	allowClusterWide    bool
	maxGrantDuration    time.Duration
	grantRetention      time.Duration
	metricsAddr         string
	probeAddr           string
	leaderElect         bool
}

func main() {
	var o options
	flag.StringVar(&o.namespace, "namespace", os.Getenv("POD_NAMESPACE"), "The agent's namespace. Grants and user ServiceAccounts live here.")
	flag.StringVar(&o.controlPlaneURL, "control-plane-url", "", "Base URL of the token service, for enrolment, certificate renewal and signing keys.")
	flag.StringVar(&o.gatewayURL, "gateway-url", "", "Tunnel endpoint of the access gateway, wss://host/v1/agents/connect.")
	flag.StringVar(&o.platformCAFile, "platform-ca-file", "", "PEM file with the CA of the control plane and gateway. Empty uses the system roots.")
	flag.StringVar(&o.enrollmentTokenFile, "enrollment-token-file", "/var/run/secrets/jit-agent/enrollment/token", "File with the one-time enrolment token.")
	flag.StringVar(&o.identitySecret, "identity-secret", "jit-agent-identity", "Secret that stores the agent's certificate.")
	flag.StringVar(&o.tokenIssuer, "token-issuer", "", "Expected issuer of user tokens and grant instructions.")
	flag.StringVar(&o.allowedRoles, "allowed-roles", "", "Comma-separated ClusterRoles that may be granted.")
	flag.StringVar(&o.allowedNamespaces, "allowed-namespaces", "", "Comma-separated namespace patterns that may be granted. Empty allows all that are not denied.")
	flag.StringVar(&o.deniedNamespaces, "denied-namespaces", "kube-system,kube-public,kube-node-lease", "Comma-separated namespace patterns that are never granted.")
	flag.BoolVar(&o.allowClusterWide, "allow-cluster-wide", false, "Allow grants that bind a role across the whole cluster.")
	flag.DurationVar(&o.maxGrantDuration, "max-grant-duration", 24*time.Hour, "Longest time until expiry a grant may have. 0 disables the limit.")
	flag.DurationVar(&o.grantRetention, "grant-retention", 24*time.Hour, "How long an ended grant stays listed in the cluster.")
	flag.StringVar(&o.metricsAddr, "metrics-bind-address", ":8080", "Address of the metrics endpoint. 0 disables it.")
	flag.StringVar(&o.probeAddr, "health-probe-bind-address", ":8081", "Address of the health probes.")
	flag.BoolVar(&o.leaderElect, "leader-elect", false, "Run the grant controller on one replica at a time. Needed with more than one replica.")
	zapOpts := zap.Options{}
	zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOpts)))
	if err := run(ctrl.SetupSignalHandler(), o); err != nil {
		ctrl.Log.Error(err, "agent stopped")
		os.Exit(1)
	}
}

func (o options) validate() error {
	var missing []string
	for name, v := range map[string]string{
		"--namespace": o.namespace, "--control-plane-url": o.controlPlaneURL, "--gateway-url": o.gatewayURL,
		"--token-issuer": o.tokenIssuer, "--allowed-roles": o.allowedRoles,
	} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("required flags are not set: %s", strings.Join(missing, ", "))
	}
	if !strings.HasPrefix(o.gatewayURL, "wss://") {
		return errors.New("--gateway-url must start with wss://")
	}
	if !strings.HasPrefix(o.controlPlaneURL, "https://") {
		return errors.New("--control-plane-url must start with https://")
	}
	if o.grantRetention < 2*tokens.MaxInstructionLifetime {
		// The stored record of a revoked grant is what refuses a replayed
		// instruction, so it must outlive every instruction.
		return fmt.Errorf("--grant-retention must be at least %s", 2*tokens.MaxInstructionLifetime)
	}
	return nil
}

func run(ctx context.Context, o options) error {
	log := ctrl.Log.WithName("agent")
	if err := o.validate(); err != nil {
		return err
	}
	limit := ceiling.Ceiling{
		AllowedRoles:      splitList(o.allowedRoles),
		AllowedNamespaces: splitList(o.allowedNamespaces),
		DeniedNamespaces:  splitList(o.deniedNamespaces),
		AgentNamespace:    o.namespace,
		AllowClusterWide:  o.allowClusterWide,
		MaxDuration:       o.maxGrantDuration,
	}

	cfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("load cluster configuration: %w", err)
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}

	var roots *x509.CertPool
	if o.platformCAFile != "" {
		pem, err := os.ReadFile(o.platformCAFile)
		if err != nil {
			return fmt.Errorf("read platform CA: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("platform CA file %s holds no certificate", o.platformCAFile)
		}
	}

	// Enrol first. Nothing else is useful without an identity.
	idm := identity.NewManager(identity.Options{
		Client: kube, Namespace: o.namespace, SecretName: o.identitySecret,
		ControlPlaneURL: o.controlPlaneURL, EnrollmentTokenFile: o.enrollmentTokenFile,
		RootCAs: roots, AgentVersion: version, Log: log.WithName("identity"),
	})
	// Until the agent is enrolled the manager is not running, so answer the
	// kubelet's probes here: alive, but not ready. Otherwise a cluster that
	// cannot reach the platform yet would restart the pod in a loop.
	stopProbes := serveWaitingProbes(o.probeAddr)
	var id identity.Identity
	for {
		if id, err = idm.Ensure(ctx); err == nil {
			break
		}
		log.Error(err, "agent has no identity yet, retrying in 15 seconds")
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(15 * time.Second):
		}
	}

	stopProbes()

	keys := tokens.NewKeySet(idm.FetchKeys)
	if err := keys.Refresh(ctx); err != nil {
		// Not fatal: the key set loads again when the first token arrives.
		log.Error(err, "could not load token signing keys at startup")
	}
	verifier := &tokens.Verifier{Keys: keys, Issuer: o.tokenIssuer, Tenant: id.TenantID, Cluster: id.ClusterID}

	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(jitv1.AddToScheme(scheme))

	// Cache only what the agent owns: grants in its namespace, and the
	// objects that carry its label.
	managed := labels.SelectorFromSet(labels.Set{names.ManagedByLabel: names.ManagedByValue})
	own := map[string]cache.Config{o.namespace: {}}
	byObject := map[client.Object]cache.ByObject{
		&jitv1.JITGrant{}:        {Namespaces: own},
		&corev1.ServiceAccount{}: {Namespaces: own, Label: managed},
		&rbacv1.RoleBinding{}:    {Label: managed},
	}
	if limit.AllowClusterWide {
		byObject[&rbacv1.ClusterRoleBinding{}] = cache.ByObject{Label: managed}
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                  scheme,
		Metrics:                 metricsserver.Options{BindAddress: o.metricsAddr},
		HealthProbeBindAddress:  o.probeAddr,
		LeaderElection:          o.leaderElect,
		LeaderElectionID:        "jit-agent.jit.accuknox.com",
		LeaderElectionNamespace: o.namespace,
		Cache:                   cache.Options{ByObject: byObject},
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(ctx, &jitv1.JITGrant{}, grants.UserIndex, grants.IndexUser); err != nil {
		return err
	}

	store := &grants.Store{Reader: mgr.GetClient(), Namespace: o.namespace}
	minter := &forwarder.Minter{Client: kube, Namespace: o.namespace}
	sessions := &forwarder.Sessions{Live: forwarder.LiveFunc(store)}
	kick := make(chan struct{}, 1)
	onChange := func(serviceAccount string) {
		if serviceAccount != "" {
			minter.Forget(serviceAccount)
		}
		select {
		case kick <- struct{}{}:
		default:
		}
	}

	if err := (&controller.Reconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Namespace: o.namespace,
		Ceiling: limit, Retention: o.grantRetention, OnChange: onChange,
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up grant controller: %w", err)
	}
	if err := mgr.Add(&controller.Sweeper{Client: mgr.GetClient(), Namespace: o.namespace, Interval: 5 * time.Minute, OnChange: onChange}); err != nil {
		return err
	}

	fwd, err := forwarder.New(cfg)
	if err != nil {
		return err
	}
	fwd.Verifier, fwd.Grants, fwd.Minter, fwd.Sessions = verifier, store, minter, sessions
	fwd.AgentNamespace, fwd.Log = o.namespace, log.WithName("forwarder")

	api := &agentapi.API{
		Client: mgr.GetClient(), Kube: kube, Verifier: verifier, Ceiling: limit,
		Namespace: o.namespace, ClusterID: id.ClusterID, Version: version, Log: log.WithName("api"),
	}

	// The gateway reaches these handlers through the tunnel only. The listener
	// is on loopback, and the tunnel client refuses every other address.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("open local listener: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/k8s/", http.StripPrefix("/k8s", fwd))
	mux.Handle("/agent/", api.Handler())
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 30 * time.Second}

	headers := http.Header{}
	headers.Set("X-JIT-Cluster-ID", id.ClusterID)
	headers.Set("X-JIT-Agent-Version", version)
	tun := &tunnel.Client{
		URL: o.gatewayURL, TLS: idm.TLSConfig(), Headers: headers,
		LocalAddress: listener.Addr().String(), Log: log.WithName("tunnel"),
	}

	metrics.Registry.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "jit_agent_tunnel_connected", Help: "1 when the tunnel to the gateway is up."},
			func() float64 {
				if tun.Connected() {
					return 1
				}
				return 0
			}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "jit_agent_calls_in_flight", Help: "User calls the agent is forwarding now."},
			func() float64 { return float64(sessions.Count()) }),
	)

	everyReplica := func(fn func(context.Context) error) manager.Runnable { return noLeader{fn} }
	for _, r := range []manager.Runnable{
		tun,
		everyReplica(idm.Run),
		everyReplica(func(ctx context.Context) error { return sessions.Run(ctx, 5*time.Second, kick) }),
		everyReplica(func(ctx context.Context) error { return refreshKeys(ctx, keys, 15*time.Minute) }),
		everyReplica(func(ctx context.Context) error {
			go func() {
				<-ctx.Done()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = server.Shutdown(shutdownCtx)
			}()
			if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}),
	} {
		if err := mgr.Add(r); err != nil {
			return err
		}
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}

	log.Info("starting", "version", version, "cluster", id.ClusterID, "tenant", id.TenantID,
		"roles", limit.AllowedRoles, "clusterWide", limit.AllowClusterWide)
	return mgr.Start(ctx)
}

// serveWaitingProbes answers /healthz with 200 and /readyz with 503 on the
// probe address. The returned function frees the address for the manager.
func serveWaitingProbes(addr string) (stop func()) {
	if addr == "" || addr == "0" {
		return func() {}
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		ctrl.Log.WithName("agent").Error(err, "could not serve probes while waiting for enrolment")
		return func() {}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("waiting for enrolment")) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not enrolled yet", http.StatusServiceUnavailable)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	return func() { _ = server.Close() }
}

// noLeader runs on every replica, leader or not.
type noLeader struct{ fn func(context.Context) error }

func (n noLeader) Start(ctx context.Context) error { return n.fn(ctx) }
func (noLeader) NeedLeaderElection() bool          { return false }

func refreshKeys(ctx context.Context, keys *tokens.KeySet, every time.Duration) error {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := keys.Refresh(ctx); err != nil {
				ctrl.Log.WithName("agent").Error(err, "could not refresh token signing keys")
			}
		}
	}
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
