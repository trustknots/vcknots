package haip

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestHTTPDestinations(t *testing.T) {
	c := NewHTTPClient()
	defer c.CloseIdleConnections()
	transport, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatal("default client has no HTTP transport")
	}
	dialPublic := transport.DialContext
	for _, address := range []string{"0.0.0.0", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.169.254", "100.100.100.200", "198.18.0.1", "192.0.2.1", "192.88.99.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "::", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1", "100:0:0:1::1", "5f00::1", "2001:db8::1", "2002:7f00:1::"} {
		t.Run(address, func(t *testing.T) {
			if isPublicAddress(netip.MustParseAddr(address)) {
				t.Fatal("non-public IP was allowed")
			}
			_, err := dialPublic(t.Context(), "tcp", net.JoinHostPort(address, "443"))
			if err == nil || !strings.Contains(err.Error(), "non-public destination") {
				t.Fatalf("dial non-public address: %v", err)
			}
		})
	}
	for _, address := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !isPublicAddress(netip.MustParseAddr(address)) {
			t.Fatalf("public IP refused: %s", address)
		}
	}
	if c.Timeout <= 0 || !errors.Is(c.CheckRedirect(&http.Request{}, nil), http.ErrUseLastResponse) {
		t.Fatal("HTTP client is unbounded or follows redirects")
	}
	if _, err := dialPublic(t.Context(), "tcp", "invalid"); err == nil {
		t.Fatal("invalid destination accepted")
	}
}

func TestPublicDialerUsesInjectedResolverAndDialer(t *testing.T) {
	address := netip.MustParseAddr("1.1.1.1")
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if ctx != t.Context() || network != "ip" || host != "issuer.example" {
			t.Fatalf("unexpected lookup: %s %s", network, host)
		}
		return []netip.Addr{address}, nil
	}
	want := errors.New("dial boundary")
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		if ctx != t.Context() || network != "tcp" || target != "1.1.1.1:443" {
			t.Fatalf("unexpected dial: %s %s", network, target)
		}
		return nil, want
	}
	if _, err := publicDialer(lookup, dial)(t.Context(), "tcp", "issuer.example:443"); !errors.Is(err, want) {
		t.Fatalf("injected dial result was lost: %v", err)
	}
}
