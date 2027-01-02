package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func allowPrivateEgressEnv() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_EGRESS")), "true")
}

// isBlockedSSRFIP returns true for loopback, RFC1918 private, link-local
// (including cloud metadata 169.254.169.254), CGNAT, ULA, unspecified, and
// multicast IP addresses.
func isBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 (Carrier-Grade NAT / shared address space)
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// 0.0.0.0/8 ("this network")
		if ip4[0] == 0 {
			return true
		}
	}
	return false
}

// safeSSRFDialContext returns a net.Dialer DialContext function that resolves
// hostnames and blocks dialing loopback, private, link-local, or metadata IPs
// unless allowPrivate or ARTEX_ALLOW_PRIVATE_EGRESS=true is explicitly enabled.
func safeSSRFDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
		}
		if allowPrivate || allowPrivateEgressEnv() {
			return dialer.DialContext(ctx, network, addr)
		}
		if ip := net.ParseIP(host); ip != nil {
			if isBlockedSSRFIP(ip) {
				return nil, fmt.Errorf("blocked SSRF destination IP %s", ip.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, ipAddr := range ips {
			if isBlockedSSRFIP(ipAddr.IP) {
				return nil, fmt.Errorf("blocked SSRF destination %q resolved to private/internal IP %s", host, ipAddr.IP.String())
			}
		}
		// Dial the first validated IP directly to prevent DNS rebinding.
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
}

// normalizedOrigin returns "scheme://host:port" for http/https URLs so stored
// credentials are never sent when a caller redirects requests to another origin.
func normalizedOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return fmt.Sprintf("%s://%s:%s", scheme, host, port), nil
}

// sameOriginURL returns true when both URLs parse to the exact same
// scheme, hostname, and effective port.
func sameOriginURL(a, b string) bool {
	oa, errA := normalizedOrigin(a)
	ob, errB := normalizedOrigin(b)
	return errA == nil && errB == nil && oa == ob
}

// blockCrossOriginRedirects prevents HTTP clients carrying API keys or custom
// tool credentials from following redirects to another origin or scheme.
func blockCrossOriginRedirects(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= 5 {
		return fmt.Errorf("stopped after %d redirects", len(via))
	}
	if !sameOriginURL(via[0].URL.String(), req.URL.String()) {
		return fmt.Errorf("blocked cross-origin redirect from %s to %s", via[0].URL.Host, req.URL.Host)
	}
	return nil
}
