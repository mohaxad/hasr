package discover

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // "this network"
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
}

// Blocked reports addresses a public-only scan must never connect to:
// loopback, private (RFC 1918, ULA), link-local (incl. 169.254.169.254
// metadata), CGNAT, unspecified, multicast, broadcast, 0.0.0.0/8, and the
// IPv4-mapped IPv6 forms of all of these. Unparseable counts as blocked.
func Blocked(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() { // IsGlobalUnicast is false for loopback, link-local, multicast, unspecified, broadcast
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// GuardDialer refuses, at connect time, every address Blocked lists. It
// sees the address actually dialled, so redirects and DNS rebinding are
// covered too. Every target-facing connection in public-only mode uses it.
func GuardDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if Blocked(host) {
			return fmt.Errorf("refused: %s is not a public address", host)
		}
		return nil
	}}
}
