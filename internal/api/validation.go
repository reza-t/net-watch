package api

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/tracker"
)

// ValidateHost validates a user-supplied hostname or IP literal.
func ValidateHost(host string) error {
	return config.ValidateHost(host)
}

// ValidatePorts validates and deduplicates a list of TCP ports (1..65535, max 128).
func ValidatePorts(ports []int) ([]int, error) {
	if len(ports) == 0 {
		return nil, errors.New("ports list must not be empty")
	}
	if len(ports) > config.MaxScanPorts {
		return nil, fmt.Errorf("too many ports (%d); maximum is %d", len(ports), config.MaxScanPorts)
	}
	seen := make(map[int]bool, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d out of valid range 1..65535", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// ValidateRuleInput validates user-submitted tracker rule fields.
func ValidateRuleInput(pattern, matchType, category string) error {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return errors.New("pattern must not be empty")
	}
	if len(p) > 253 {
		return errors.New("pattern exceeds 253 characters")
	}
	if strings.ContainsAny(p, " \t\r\n/\\") {
		return errors.New("pattern contains invalid whitespace or path separators")
	}

	switch matchType {
	case "suffix", "exact", "contains":
	default:
		return fmt.Errorf("invalid match_type %q: must be suffix, exact, or contains", matchType)
	}

	switch category {
	case tracker.CategoryAds,
		tracker.CategoryAnalytics,
		tracker.CategorySmartTVTelemetry,
		tracker.CategorySocialGraph,
		tracker.CategoryDNSBypassCanary:
	default:
		return fmt.Errorf("invalid category %q", category)
	}
	return nil
}

// SanitizeCaptureFilename extracts a safe basename and verifies supported capture extensions.
func SanitizeCaptureFilename(raw string) (string, error) {
	base := filepath.Base(strings.TrimSpace(raw))
	if base == "" || base == "." || base == "/" {
		return "", errors.New("filename is empty")
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".pcap", ".pcapng", ".cap", ".eth":
	default:
		return "", fmt.Errorf("unsupported capture file extension %q (allowed: .pcap, .pcapng, .cap, .eth)", ext)
	}

	var b strings.Builder
	for i := 0; i < len(base); i++ {
		ch := base[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String(), nil
}
