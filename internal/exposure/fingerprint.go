package exposure

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ServiceFingerprint holds unprivileged banner, HTTP header, and TLS metadata for an open port.
type ServiceFingerprint struct {
	ServiceName    string
	ServiceVersion string
	Banner         string
	TLSInfo        string
}

type portMeta struct {
	service     string
	riskLevel   string
	riskSummary string
}

var knownPorts = map[int]portMeta{
	21:    {"ftp", "high", "Plaintext FTP exposes credentials and files if reachable externally."},
	22:    {"ssh", "medium", "SSH remote shell exposed; enforce key-only auth and disable root password login."},
	23:    {"telnet", "critical", "Unencrypted Telnet remote login exposed; disable immediately."},
	25:    {"smtp", "medium", "SMTP mail service reachable; verify no open relay is active."},
	53:    {"dns", "high", "Public DNS port exposed; open resolvers can be abused for DDoS amplification."},
	80:    {"http", "medium", "Unencrypted HTTP web interface exposed; prefer HTTPS or VPN access."},
	110:   {"pop3", "high", "Unencrypted POP3 mail service exposed."},
	139:   {"netbios-ssn", "critical", "Windows/Samba NetBIOS file sharing exposed; block at WAN firewall immediately."},
	143:   {"imap", "high", "Unencrypted IMAP mail service exposed."},
	443:   {"https", "low", "HTTPS service exposed; verify only intended services and valid TLS certificates are reachable."},
	445:   {"microsoft-ds", "critical", "SMB file sharing exposed; high ransomware and lateral-movement risk."},
	465:   {"smtps", "medium", "Mail submission over TLS exposed."},
	548:   {"afp", "critical", "Apple Filing Protocol (NAS file sharing) exposed; keep LAN/VPN only."},
	853:   {"dns-over-tls", "low", "DNS-over-TLS service exposed; confirm access control if intentional."},
	993:   {"imaps", "low", "IMAPS mail service exposed."},
	995:   {"pop3s", "low", "POP3S mail service exposed."},
	1433:  {"mssql", "critical", "Microsoft SQL Server database port exposed to network."},
	1883:  {"mqtt", "high", "Unencrypted MQTT IoT broker exposed; attackers may read/inject smart-home topics."},
	2375:  {"docker-api", "critical", "Unencrypted Docker Engine API exposed; grants full host root control."},
	3000:  {"http-alt", "medium", "Web/admin UI (e.g. AdGuard Home / Grafana) reachable on port 3000."},
	3306:  {"mysql", "critical", "MySQL/MariaDB database port exposed; restrict to localhost or VPN."},
	3389:  {"rdp", "critical", "Remote Desktop Protocol (RDP) exposed; frequent brute-force and exploit target."},
	5000:  {"upnp-or-nas", "medium", "Port 5000 (commonly UPnP/NAS DSM or dev HTTP) reachable; verify router UPnP is off."},
	5001:  {"https-nas", "medium", "Port 5001 (commonly NAS HTTPS admin UI) reachable; restrict to VPN if not required."},
	5432:  {"postgresql", "critical", "PostgreSQL database port exposed; restrict to localhost or VPN."},
	5900:  {"vnc", "critical", "VNC remote screen sharing exposed; use SSH tunnel or VPN instead."},
	6379:  {"redis", "critical", "Redis in-memory store exposed; often unauthenticated by default."},
	8080:  {"http-proxy", "medium", "Alternate HTTP/admin proxy port exposed; verify authentication and TLS."},
	8123:  {"home-assistant", "medium", "Smart-home dashboard port (8123) reachable; require MFA and reverse-proxy TLS."},
	8443:  {"https-alt", "low", "Alternate HTTPS service exposed; verify certificate and authentication."},
	8888:  {"http-alt", "medium", "Alternate HTTP/notebook admin port exposed."},
	9000:  {"http-admin", "medium", "Admin/container UI port (e.g., Portainer/PHP-FPM) exposed."},
	27017: {"mongodb", "critical", "MongoDB database port exposed; restrict to private network."},
}

// PortKnowledge returns known service name, risk level, and risk summary for a TCP port.
func PortKnowledge(port int) (service, riskLevel, riskSummary string) {
	if meta, ok := knownPorts[port]; ok {
		return meta.service, meta.riskLevel, meta.riskSummary
	}
	return "tcp-" + strconv.Itoa(port), "medium", "Unrecognized open TCP service; confirm this port forwarding rule is intentional."
}

// FingerprintOpenPort performs a safe, bounded, unprivileged protocol inspection on an open TCP port.
func FingerprintOpenPort(ctx context.Context, host string, port int, timeout time.Duration) ServiceFingerprint {
	svcName, _, _ := PortKnowledge(port)
	fp := ServiceFingerprint{ServiceName: svcName}

	probeTimeout := timeout
	if probeTimeout <= 0 || probeTimeout > 1500*time.Millisecond {
		probeTimeout = 1500 * time.Millisecond
	}

	if isTLSPort(port) {
		fp.TLSInfo = probeTLS(ctx, host, port, probeTimeout)
		if fp.TLSInfo != "" {
			if httpVer, srvHeader := probeHTTPHead(ctx, host, port, true, probeTimeout); httpVer != "" {
				fp.ServiceVersion = srvHeader
				fp.Banner = httpVer
			}
			return fp
		}
	}

	if isHTTPPort(port) {
		if httpVer, srvHeader := probeHTTPHead(ctx, host, port, false, probeTimeout); httpVer != "" {
			fp.ServiceVersion = srvHeader
			fp.Banner = httpVer
			return fp
		}
	}

	if banner := probeBanner(ctx, host, port, probeTimeout); banner != "" {
		fp.Banner = banner
		fp.ServiceVersion = inferVersionFromBanner(port, banner)
	}
	return fp
}

func isTLSPort(port int) bool {
	switch port {
	case 443, 465, 853, 993, 995, 5001, 8443:
		return true
	}
	return false
}

func isHTTPPort(port int) bool {
	switch port {
	case 80, 3000, 5000, 8080, 8123, 8888, 9000:
		return true
	}
	return false
}

func probeTLS(ctx context.Context, host string, port int, timeout time.Duration) string {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // passive inspection of remote cert metadata on arbitrary LAN/public targets
	}
	if net.ParseIP(host) == nil {
		tlsCfg.ServerName = host
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rawConn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return ""
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return ""
	}

	st := tlsConn.ConnectionState()
	ver := tlsVersionName(st.Version)
	if len(st.PeerCertificates) == 0 {
		return ver
	}
	cert := st.PeerCertificates[0]
	subj := sanitizeASCII(cert.Subject.CommonName, 64)
	if subj == "" && len(cert.DNSNames) > 0 {
		subj = sanitizeASCII(cert.DNSNames[0], 64)
	}
	issuer := sanitizeASCII(cert.Issuer.CommonName, 64)
	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
	expiryNote := fmt.Sprintf("expires in %dd", daysLeft)
	if daysLeft < 0 {
		expiryNote = fmt.Sprintf("EXPIRED %dd ago", -daysLeft)
	}
	selfSigned := ""
	if cert.Subject.String() == cert.Issuer.String() {
		selfSigned = ", self-signed"
	}
	return fmt.Sprintf("%s | CN=%s | Issuer=%s (%s%s)", ver, subj, issuer, expiryNote, selfSigned)
}

func probeHTTPHead(ctx context.Context, host string, port int, useTLS bool, timeout time.Duration) (statusLine, serverHeader string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var conn net.Conn
	var err error
	if useTLS {
		tlsCfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // passive header inspection
		if net.ParseIP(host) == nil {
			tlsCfg.ServerName = host
		}
		rawConn, dErr := dialer.DialContext(probeCtx, "tcp", addr)
		if dErr != nil {
			return "", ""
		}
		tConn := tls.Client(rawConn, tlsCfg)
		_ = tConn.SetDeadline(time.Now().Add(timeout))
		if hErr := tConn.HandshakeContext(probeCtx); hErr != nil {
			_ = tConn.Close()
			return "", ""
		}
		conn = tConn
	} else {
		conn, err = dialer.DialContext(probeCtx, "tcp", addr)
		if err != nil {
			return "", ""
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := fmt.Sprintf("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: NetWatch/1.0\r\nConnection: close\r\n\r\n", host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return "", ""
	}

	reader := bufio.NewReaderSize(conn, 2048)
	firstLine, err := reader.ReadString('\n')
	if err != nil && firstLine == "" {
		return "", ""
	}
	firstLine = sanitizeASCII(firstLine, 96)
	if !strings.HasPrefix(firstLine, "HTTP/") {
		return "", ""
	}

	var hasHSTS, hasCSP, hasXFO, hasXCTO bool
	for i := 0; i < 24; i++ {
		line, err := reader.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || err != nil {
			break
		}
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "server:"):
			serverHeader = sanitizeASCII(strings.TrimSpace(trimmed[7:]), 80)
		case strings.HasPrefix(lower, "strict-transport-security:"):
			hasHSTS = true
		case strings.HasPrefix(lower, "content-security-policy:"):
			hasCSP = true
		case strings.HasPrefix(lower, "x-frame-options:"):
			hasXFO = true
		case strings.HasPrefix(lower, "x-content-type-options:"):
			hasXCTO = true
		}
	}

	var missing []string
	if useTLS && !hasHSTS {
		missing = append(missing, "HSTS")
	}
	if !hasCSP {
		missing = append(missing, "CSP")
	}
	if !hasXFO {
		missing = append(missing, "XFO")
	}
	if !hasXCTO {
		missing = append(missing, "XCTO")
	}
	if len(missing) > 0 {
		firstLine = sanitizeASCII(firstLine+" | missing: "+strings.Join(missing, ","), 140)
	}
	return firstLine, serverHeader
}

func probeBanner(ctx context.Context, host string, port int, timeout time.Duration) string {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return ""
	}
	return sanitizeASCII(string(buf[:n]), 160)
}

func inferVersionFromBanner(port int, banner string) string {
	if banner == "" {
		return ""
	}
	if port == 22 && strings.HasPrefix(banner, "SSH-") {
		parts := strings.SplitN(banner, " ", 2)
		return sanitizeASCII(strings.TrimPrefix(parts[0], "SSH-2.0-"), 64)
	}
	if port == 5900 && strings.HasPrefix(banner, "RFB ") {
		return sanitizeASCII(banner, 32)
	}
	return ""
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return "TLS"
	}
}

func sanitizeASCII(raw string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch >= 0x20 && ch <= 0x7e {
			b.WriteByte(ch)
		} else if ch == '\t' {
			b.WriteByte(' ')
		}
		if maxLen > 0 && b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
