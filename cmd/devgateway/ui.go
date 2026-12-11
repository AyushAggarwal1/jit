package main

import (
	_ "embed"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// The console is one static page that calls the admin API from the browser.
//
//go:embed ui.html
var consoleHTML []byte

func (g *gateway) console(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// The page loads nothing from elsewhere and may not be framed.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	_, _ = w.Write(consoleHTML)
}

func (g *gateway) caCertificate(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="ca.crt"`)
	_, _ = w.Write(g.caPEM)
}

// browserGuard protects the admin API from web pages. The API has no sign-in,
// so without this any site open in a browser on the same machine could post
// to it and create grants.
//
//   - A request that carries an Origin header must come from the console
//     itself. Browsers add the header to every cross-site POST; curl does not.
//   - The Host header must be an IP address, "localhost" or a name listed in
//     allowedHosts. That stops DNS rebinding, where a hostile name is pointed
//     at 127.0.0.1 so that its pages look same-origin.
func browserGuard(allowedHosts []string, next http.Handler) http.Handler {
	hostAllowed := func(hostport string) bool {
		host := hostport
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if host == "localhost" || net.ParseIP(host) != nil {
			return true
		}
		for _, a := range allowedHosts {
			if strings.EqualFold(a, host) {
				return true
			}
		}
		return false
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host) {
			writeError(w, http.StatusForbidden, "this host name is not allowed for the admin API; see --admin-allowed-hosts")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host != r.Host {
				writeError(w, http.StatusForbidden, "cross-site requests to the admin API are refused")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
