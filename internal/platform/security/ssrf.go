package security

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

var (
	ErrSSRFBlocked = errors.New("destination URL targets private, loopback, or metadata addresses")
)

var privateCIDRs []*net.IPNet

func init() {
	cidrs := []string{
		"127.0.0.0/8",       // Loopback
		"10.0.0.0/8",        // RFC 1918 Private
		"172.16.0.0/12",     // RFC 1918 Private
		"192.168.0.0/16",    // RFC 1918 Private
		"169.254.0.0/16",    // Link-local / Cloud Metadata (AWS, GCP, Azure)
		"::1/128",           // IPv6 Loopback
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

// ValidateDestinationURL blocks SSRF attempts targeting internal networks or cloud metadata
func ValidateDestinationURL(rawURL string) error {
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return err
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("unsupported protocol scheme, only http/https allowed")
	}

	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return ErrSSRFBlocked
	}

	ip := net.ParseIP(host)
	if ip != nil {
		for _, block := range privateCIDRs {
			if block.Contains(ip) {
				return ErrSSRFBlocked
			}
		}
	}

	return nil
}
