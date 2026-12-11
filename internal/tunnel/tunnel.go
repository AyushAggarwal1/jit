// Package tunnel keeps the agent's outbound connection to the access gateway
// open. The gateway reaches the agent only through this connection, so the
// cluster needs no inbound access.
package tunnel

import (
	"context"
	"crypto/tls"
	"math/rand"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/gorilla/websocket"
	"github.com/rancher/remotedialer"
)

// AgentAddress is the one address the gateway dials through the tunnel. It is
// a name, not a network address: the agent maps it to its own listener.
const AgentAddress = "jit-agent:80"

// Client is the tunnel client.
type Client struct {
	// URL is the gateway's tunnel endpoint, wss://host/path.
	URL string
	// TLS presents the agent's certificate and verifies the gateway.
	TLS *tls.Config
	// Headers are sent with the connection request.
	Headers http.Header
	// LocalAddress is the agent's own listener. It is the only place a
	// connection from the tunnel can go; without this limit the tunnel would
	// be a way into the whole cluster network.
	LocalAddress string
	Log          logr.Logger

	connected atomic.Bool
}

// Connected reports whether the tunnel is up.
func (c *Client) Connected() bool { return c.connected.Load() }

// Start connects and reconnects until the context ends.
func (c *Client) Start(ctx context.Context) error {
	dialer := &websocket.Dialer{
		Proxy:            http.ProxyFromEnvironment,
		HandshakeTimeout: remotedialer.HandshakeTimeOut,
		TLSClientConfig:  c.TLS,
	}
	authorize := func(proto, address string) bool {
		ok := proto == "tcp" && address == AgentAddress
		if !ok {
			c.Log.Info("refused a tunnel connection to an address other than the agent", "proto", proto, "address", address)
		}
		return ok
	}
	local := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", c.LocalAddress)
	}
	onConnect := func(ctx context.Context, _ *remotedialer.Session) error {
		c.connected.Store(true)
		c.Log.Info("tunnel connected", "gateway", c.URL)
		<-ctx.Done()
		c.connected.Store(false)
		c.Log.Info("tunnel disconnected", "gateway", c.URL)
		return nil
	}

	const minDelay, maxDelay = time.Second, 30 * time.Second
	delay := minDelay
	for {
		started := time.Now()
		err := remotedialer.ConnectToProxyWithDialer(ctx, c.URL, c.Headers, authorize, dialer, local, onConnect)
		c.connected.Store(false)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(started) > time.Minute {
			delay = minDelay // the tunnel was up for a while; start over
		}
		// Jitter, so the agents of many clusters do not reconnect in step.
		wait := delay/2 + time.Duration(rand.Int63n(int64(delay)))
		c.Log.Info("tunnel is down, reconnecting", "in", wait.Round(time.Millisecond).String(), "error", errText(err))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		if delay *= 2; delay > maxDelay {
			delay = maxDelay
		}
	}
}

func errText(err error) string {
	if err == nil {
		return "connection closed"
	}
	return err.Error()
}

// NeedLeaderElection makes every replica keep its own tunnel.
func (c *Client) NeedLeaderElection() bool { return false }
