package security

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
	"net/http"
)

var (
	ErrSSRFBlocked = errors.New("destination URL targets private, loopback, or metadata addresses")
)

var privateCIDRs []*net.IPNet

func init() {
	cidrs := []string{
		"0.0.0.0/8",         // Current network (RFC 1122)
		"127.0.0.0/8",       // IPv4 Loopback
		"10.0.0.0/8",        // RFC 1918 Private
		"100.64.0.0/10",     // Carrier-Grade NAT (RFC 6598)
		"172.16.0.0/12",     // RFC 1918 Private
		"192.0.0.0/24",      // IETF Protocol Assignments (RFC 6890)
		"192.168.0.0/16",    // RFC 1918 Private
		"198.18.0.0/15",     // Network Interconnect Benchmark (RFC 2544)
		"169.254.0.0/16",    // Link-local / Cloud Metadata (AWS, GCP, Azure, Oracle)
		"224.0.0.0/4",       // Multicast
		"240.0.0.0/4",       // Reserved / Future Use
		"::1/128",           // IPv6 Loopback
		"::/128",            // IPv6 Unspecified
		"fc00::/7",          // IPv6 Unique Local
		"fe80::/10",         // IPv6 Link-local
	}

	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err == nil {
			privateCIDRs = append(privateCIDRs, ipNet)
		}
	}
}

// IsPrivateIP checks if an IP belongs to any restricted private or cloud metadata subnet
func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	for _, block := range privateCIDRs {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateDestinationURL blocks SSRF attempts targeting internal networks, localhost, or cloud metadata
func ValidateDestinationURL(rawURL string) error {
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return err
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("unsupported protocol scheme, only http/https allowed")
	}

	host := strings.ToLower(parsed.Hostname())
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		host == "metadata.google.internal" ||
		host == "instance-data" ||
		host == "metadata.azure.com" {
		return ErrSSRFBlocked
	}

	ip := net.ParseIP(host)
	if ip != nil {
		if IsPrivateIP(ip) {
			return ErrSSRFBlocked
		}
		return nil
	}

	// Resolve hostname to detect DNS rebinding or private internal addresses
	ips, err := net.LookupIP(host)
	if err == nil {
		for _, resolvedIP := range ips {
			if IsPrivateIP(resolvedIP) {
				return ErrSSRFBlocked
			}
		}
	}

	return nil
}

// NewSSRFSafeHTTPClient returns an http.Client whose dialer inspects the resolved IP at connection time,
// mitigating TOCTOU DNS-rebinding attacks on outbound webhooks.
func NewSSRFSafeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}

			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}

			for _, ip := range ips {
				if IsPrivateIP(ip) {
					return nil, ErrSSRFBlocked
				}
			}

			if len(ips) == 0 {
				return nil, errors.New("no IP addresses found for host")
			}

			// Connect to the first validated non-private IP
			targetAddr := net.JoinHostPort(ips[0].String(), port)
			return dialer.DialContext(ctx, network, targetAddr)
		},
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
}
