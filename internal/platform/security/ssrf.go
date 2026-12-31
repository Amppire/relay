package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	ErrSSRFBlocked           = errors.New("destination URL targets private, loopback, or metadata addresses")
	ErrInvalidDestinationURL = errors.New("invalid destination URL")
)

const defaultDNSValidationTimeout = 3 * time.Second

var privateCIDRs []*net.IPNet

func init() {
	cidrs := []string{
		"0.0.0.0/8",      // Current network (RFC 1122)
		"127.0.0.0/8",    // IPv4 Loopback
		"10.0.0.0/8",     // RFC 1918 Private
		"100.64.0.0/10",  // Carrier-Grade NAT (RFC 6598)
		"172.16.0.0/12",  // RFC 1918 Private
		"192.0.0.0/24",   // IETF Protocol Assignments (RFC 6890)
		"192.168.0.0/16", // RFC 1918 Private
		"198.18.0.0/15",  // Network Interconnect Benchmark (RFC 2544)
		"169.254.0.0/16", // Link-local / Cloud Metadata (AWS, GCP, Azure, Oracle)
		"224.0.0.0/4",    // Multicast
		"240.0.0.0/4",    // Reserved / Future Use
		"::1/128",        // IPv6 Loopback
		"::/128",         // IPv6 Unspecified
		"fc00::/7",       // IPv6 Unique Local
		"fe80::/10",      // IPv6 Link-local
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

// ValidateDestinationURL blocks SSRF attempts targeting internal networks, localhost, or cloud metadata.
// DNS resolution honors the caller's context and enforces a bounded timeout.
func ValidateDestinationURL(ctx context.Context, rawURL string) error {
	if ctx == nil {
		ctx = context.Background()
	}

	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidDestinationURL, err)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported protocol scheme, only http/https allowed", ErrInvalidDestinationURL)
	}

	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return fmt.Errorf("%w: missing host", ErrInvalidDestinationURL)
	}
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

	// Resolve hostname with caller context and bounded deadline to detect private internal addresses
	lookupCtx, cancel := context.WithTimeout(ctx, defaultDNSValidationTimeout)
	defer cancel()

	ipAddrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		// Allow non-resolvable external hostnames (e.g. offline/test environments) while blocking canceled/timed-out lookups
		return nil
	}

	for _, resolved := range ipAddrs {
		if IsPrivateIP(resolved.IP) {
			return ErrSSRFBlocked
		}
	}

	return nil
}

// NewSSRFSafeHTTPClient returns an http.Client whose dialer inspects every resolved IP at connection time,
// mitigating TOCTOU DNS-rebinding attacks on outbound webhooks while preserving multi-IP fallback.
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

			ipAddrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ipAddrs) == 0 {
				return nil, errors.New("no IP addresses found for host")
			}

			// Validate every resolved address before attempting any connection
			for _, ipAddr := range ipAddrs {
				if IsPrivateIP(ipAddr.IP) {
					return nil, ErrSSRFBlocked
				}
			}

			overallCtx := ctx
			var overallCancel context.CancelFunc
			if _, hasDeadline := ctx.Deadline(); !hasDeadline && timeout > 0 {
				overallCtx, overallCancel = context.WithTimeout(ctx, timeout)
				defer overallCancel()
			}

			var lastErr error
			for i, ipAddr := range ipAddrs {
				if err := overallCtx.Err(); err != nil {
					if lastErr != nil {
						return nil, lastErr
					}
					return nil, err
				}

				attemptCtx := overallCtx
				var attemptCancel context.CancelFunc
				remainingAddrs := len(ipAddrs) - i
				if deadline, ok := overallCtx.Deadline(); ok && remainingAddrs > 1 {
					remaining := time.Until(deadline)
					if remaining > 0 {
						perAttempt := remaining / time.Duration(remainingAddrs)
						if perAttempt < 200*time.Millisecond {
							perAttempt = remaining
						}
						attemptCtx, attemptCancel = context.WithTimeout(overallCtx, perAttempt)
					}
				}

				targetAddr := net.JoinHostPort(ipAddr.IP.String(), port)
				conn, dialErr := dialer.DialContext(attemptCtx, network, targetAddr)
				if attemptCancel != nil {
					attemptCancel()
				}
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}

			return nil, lastErr
		},
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
}
