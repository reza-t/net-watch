package exposure

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/netwatch/netwatch/internal/config"
)

// IPStatus summarizes detected public IPv4 and IPv6 addresses and DS-Lite / CGNAT status.
type IPStatus struct {
	PublicIPv4 string
	IPv4Status string // "ok", "cgnat_or_private", "unavailable", "not_configured"
	IPv4Note   string

	PublicIPv6 string
	IPv6Status string // "ok", "private", "unavailable", "not_configured"
	IPv6Note   string
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// DetectPublicIPs queries configured IPv4 and IPv6 check endpoints using protocol-specific sockets.
func DetectPublicIPs(ctx context.Context, logger *slog.Logger, ipv4URLs, ipv6URLs []string, timeout time.Duration) IPStatus {
	if logger == nil {
		logger = slog.Default()
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	var status IPStatus

	if len(ipv4URLs) == 0 {
		status.IPv4Status = "not_configured"
		status.IPv4Note = "No IPv4 check URLs configured."
	} else {
		addr, errs := probeEndpoints(ctx, logger, ipv4URLs, "tcp4", timeout, true)
		if addr.IsValid() {
			status.PublicIPv4 = addr.String()
			switch {
			case cgnatPrefix.Contains(addr):
				status.IPv4Status = "cgnat_or_private"
				status.IPv4Note = "Detected RFC 6598 CGNAT address (100.64.0.0/10). Inbound IPv4 port forwarding is blocked by ISP DS-Lite/CGNAT."
			case addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast():
				status.IPv4Status = "cgnat_or_private"
				status.IPv4Note = "Detected non-public IPv4 address; direct public IPv4 reachability is unavailable."
			default:
				status.IPv4Status = "ok"
				status.IPv4Note = "Public IPv4 address detected. Note: ISPs using DS-Lite or carrier-grade NAT may share this IP across multiple subscribers."
			}
		} else {
			status.IPv4Status = "unavailable"
			status.IPv4Note = fmt.Sprintf("IPv4 lookup failed (%s).", strings.Join(errs, "; "))
		}
	}

	if len(ipv6URLs) == 0 {
		status.IPv6Status = "not_configured"
		status.IPv6Note = "No IPv6 check URLs configured."
	} else {
		addr, errs := probeEndpoints(ctx, logger, ipv6URLs, "tcp6", timeout, false)
		if addr.IsValid() {
			status.PublicIPv6 = addr.String()
			if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				status.IPv6Status = "private"
				status.IPv6Note = "Detected non-global IPv6 address."
			} else {
				status.IPv6Status = "ok"
				status.IPv6Note = "Public IPv6 address detected (hosts behind IPv6 are directly addressable unless blocked by router firewall)."
			}
		} else {
			status.IPv6Status = "unavailable"
			status.IPv6Note = fmt.Sprintf("IPv6 lookup unavailable (%s).", strings.Join(errs, "; "))
		}
	}

	if status.IPv4Status == "unavailable" && status.IPv6Status == "ok" {
		status.IPv4Note = "IPv4 endpoint unreachable while IPv6 succeeded — typical of IPv6-only or DS-Lite connections without direct IPv4."
	}

	return status
}

func probeEndpoints(ctx context.Context, logger *slog.Logger, urls []string, network string, timeout time.Duration, wantV4 bool) (netip.Addr, []string) {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}

	var errs []string
	for _, rawURL := range urls {
		safeTarget := config.RedactURL(rawURL)
		start := time.Now()
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", safeTarget, err))
			logger.Warn("invalid public IP check URL",
				"component", "exposure",
				"operation", "detect_public_ip",
				"target", safeTarget,
				"network", network,
				"error", err.Error(),
			)
			continue
		}
		req.Header.Set("User-Agent", "NetWatch/1.0")

		resp, err := client.Do(req)
		durationMs := time.Since(start).Milliseconds()
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", safeTarget, err))
			logger.Warn("public IP lookup request failed",
				"component", "exposure",
				"operation", "detect_public_ip",
				"target", safeTarget,
				"network", network,
				"duration_ms", durationMs,
				"error", err.Error(),
			)
			continue
		}

		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		cancel()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
			errs = append(errs, fmt.Sprintf("%s: %s", safeTarget, msg))
			logger.Warn("public IP lookup returned non-2xx status",
				"component", "exposure",
				"operation", "detect_public_ip",
				"target", safeTarget,
				"network", network,
				"status_code", resp.StatusCode,
				"duration_ms", durationMs,
			)
			continue
		}
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("%s: read body: %v", safeTarget, readErr))
			continue
		}

		trimmed := strings.TrimSpace(string(bodyBytes))
		addr, parseErr := netip.ParseAddr(trimmed)
		if parseErr != nil {
			errs = append(errs, fmt.Sprintf("%s: parse IP %q: %v", safeTarget, trimmed, parseErr))
			logger.Warn("public IP lookup returned non-IP response",
				"component", "exposure",
				"operation", "detect_public_ip",
				"target", safeTarget,
				"network", network,
				"duration_ms", durationMs,
				"error", parseErr.Error(),
			)
			continue
		}
		if wantV4 && !addr.Is4() {
			errs = append(errs, fmt.Sprintf("%s: expected IPv4 address, got %s", safeTarget, addr.String()))
			continue
		}
		if !wantV4 && !addr.Is6() {
			errs = append(errs, fmt.Sprintf("%s: expected IPv6 address, got %s", safeTarget, addr.String()))
			continue
		}

		return addr, nil
	}

	return netip.Addr{}, errs
}
