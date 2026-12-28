// Package networkgateway owns the only outbound path available to a
// controlled Workload. Neither destination approval nor caller identity is
// delegated to a proxy client, relay, HTTP header or DNS server.
package networkgateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/Oreki0504/AgentGuard/internal/audit"
)

type destination struct {
	host string
	port uint16
}

func (d destination) address() string { return net.JoinHostPort(d.host, strconv.Itoa(int(d.port))) }

var (
	label    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	identity = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
)

// Authorities use plain ASCII DNS labels and a canonical decimal port.
// Requiring an alphabetic TLD also rules out legacy numeric IPv4 spellings.
func authority(s string, defaultPort uint16) (destination, bool) {
	host, p, explicit := strings.Cut(s, ":")
	if len(host) > 253 || len(host) == 0 {
		return destination{}, false
	}
	for i := range host {
		if host[i] >= 128 {
			return destination{}, false
		}
	}
	host = strings.ToLower(host)
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return destination{}, false
	}
	for _, part := range parts {
		if !label.MatchString(part) {
			return destination{}, false
		}
	}
	tld := parts[len(parts)-1]
	if len(tld) < 2 || tld[0] < 'a' || tld[0] > 'z' || tld == "localhost" || tld == "local" || tld == "internal" || tld == "home" || tld == "arpa" {
		return destination{}, false
	}
	port := defaultPort
	if explicit {
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil || p != strconv.FormatUint(v, 10) {
			return destination{}, false
		}
		port = uint16(v)
	}
	return destination{host, port}, port != 0
}

type Gateway struct {
	task, subject string
	allowed       map[destination]bool
	audit         audit.Sink
	lookup        func(context.Context, string) ([]netip.Addr, error)
	local         func() ([]netip.Addr, error)
	dial          func(context.Context, string, string) (net.Conn, error)
}

// BoundTo lets the trusted ingress reject a cross-task policy before launch.
func (g *Gateway) BoundTo(subject, task string) bool {
	return g != nil && subject != "" && task != "" && g.subject == subject && g.task == task
}

func New(task, subject string, targets []string, sink audit.Sink) (*Gateway, error) {
	if len(targets) == 0 || len(targets) > 64 || !identity.MatchString(task) || !identity.MatchString(subject) || audit.IsNilSink(sink) {
		return nil, errors.New("controlled networking requires a task, audit sink and 1 to 64 destinations")
	}
	m := make(map[destination]bool)
	for _, entry := range targets {
		d, ok := authority(entry, 0)
		if !ok || m[d] {
			return nil, errors.New("expected distinct DNS names with explicit ports")
		}
		m[d] = true
	}
	// Absolute DNS queries avoid adding local search suffixes. Do not accept
	// partial results when one address family failed to resolve.
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	return &Gateway{task: task, subject: subject, allowed: m, audit: sink,
		lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
			return resolver.LookupNetIP(ctx, "ip", name+".")
		},
		local: hostAddresses, dial: (&net.Dialer{}).DialContext,
	}, nil
}

func hostAddresses() ([]netip.Addr, error) {
	interfaces, err := net.InterfaceAddrs()
	if err != nil || len(interfaces) == 0 {
		return nil, errors.New("cannot inspect host interfaces")
	}
	var addresses []netip.Addr
	for _, a := range interfaces {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, err
		}
		addresses = append(addresses, p.Addr().Unmap())
	}
	return addresses, nil
}

// Deliberately conservative exclusions based on the IANA special-purpose
// registries, including transition, protocol and documentation prefixes.
// IPv6 is further restricted to the currently allocated global unicast range.
var v6Global = netip.MustParsePrefix("2000::/3")
var excluded = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, p := range strings.Fields(`0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24
		192.88.99.0/24 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4
		168.63.129.16/32 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20`) {
		prefixes = append(prefixes, netip.MustParsePrefix(p))
	}
	return prefixes
}()

func public(ip netip.Addr, local []netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !v6Global.Contains(ip) {
		return false
	}
	for _, prefix := range excluded {
		if prefix.Contains(ip) {
			return false
		}
	}
	for _, addr := range local {
		if ip == addr.Unmap() {
			return false
		}
	}
	return true
}

func (g *Gateway) resolve(ctx context.Context, d destination) (netip.Addr, string) {
	if !g.allowed[d] {
		return netip.Addr{}, "not_allowed"
	}
	answers, err := g.lookup(ctx, d.host)
	if err != nil || len(answers) == 0 || len(answers) > 64 {
		return netip.Addr{}, "dns_failed"
	}
	local, err := g.local()
	if err != nil {
		return netip.Addr{}, "host_check_failed"
	}
	for i, a := range answers {
		if a.Zone() == "" {
			a = a.Unmap()
			answers[i] = a
		}
		if !public(a, local) {
			return netip.Addr{}, "unsafe_address"
		}
	}
	// Prefer IPv4 when present. Do not retry or resolve a name at dial time.
	for _, a := range answers {
		if a.Is4() {
			return a, ""
		}
	}
	return answers[0], ""
}
