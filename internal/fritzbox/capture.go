package fritzbox

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/netwatch/netwatch/internal/config"
)

const (
	defaultCaptureInterface = "1-lan"
	maxCaptureDuration      = 120 * time.Second
	minCaptureDuration      = 100 * time.Millisecond
	maxCaptureHTMLBytes     = 512 * 1024
)

// ErrCaptureInProgress is returned when a live FRITZ!Box capture is requested while another is active.
var ErrCaptureInProgress = errors.New("a FRITZ!Box packet capture is already in progress")

// CaptureInterface represents a selectable network interface on the FRITZ!Box packet capture page.
type CaptureInterface struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// CaptureResult holds the raw captured packet bytes and capture metadata.
type CaptureResult struct {
	Data            []byte
	Interface       string
	Duration        time.Duration
	BytesCaptured   int
	TruncatedBySize bool
}

var (
	captureIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,64}$`)
	htmlRowRe      = regexp.MustCompile(`(?is)<tr\b[^>]*>(.*?)</tr>`)
	htmlTagRe      = regexp.MustCompile(`(?is)<[^>]+>`)
	htmlCtrlRe     = regexp.MustCompile(`(?is)<(?:button|input)\b[^>]*>`)
	htmlValueRe    = regexp.MustCompile(`(?is)\bvalue\s*=\s*["']([^"']+)["']`)
	htmlIfaceIDRe  = regexp.MustCompile(`^[0-9]+-[a-zA-Z0-9_.:-]*$`)
)

// ValidateCaptureInterface validates a FRITZ!OS ifaceorminor identifier, defaulting empty to "1-lan".
func ValidateCaptureInterface(iface string) (string, error) {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" {
		return defaultCaptureInterface, nil
	}
	if !captureIfaceRe.MatchString(trimmed) {
		return "", errors.New("invalid capture interface identifier (allowed: letters, digits, ., _, :, -)")
	}
	return trimmed, nil
}

// DefaultCaptureInterfaces returns standard FRITZ!Box capture interface presets.
func DefaultCaptureInterfaces() []CaptureInterface {
	return []CaptureInterface{
		{ID: "1-lan", Label: "LAN Bridge (1-lan)"},
		{ID: "2-1", Label: "Internet / WAN Uplink (2-1)"},
		{ID: "2-0", Label: "WAN Routing Interface (2-0)"},
		{ID: "3-17", Label: "DSL / WAN Interface (3-17)"},
		{ID: "1-eth0", Label: "LAN Port 1 / eth0 (1-eth0)"},
	}
}

func webBaseURLCandidates(rawURL string) ([]string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" {
		return nil, errors.New("FRITZBOX_URL is not configured")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("invalid FRITZBOX_URL")
	}
	port := u.Port()
	if port == "49443" || port == "49000" {
		host := u.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if port == "49443" {
			return []string{"https://" + host, "http://" + host}, nil
		}
		return []string{"http://" + host, "https://" + host}, nil
	}
	return []string{trimmed}, nil
}

type sessionInfoXML struct {
	SID       string `xml:"SID"`
	Challenge string `xml:"Challenge"`
	BlockTime int    `xml:"BlockTime"`
}

// pbkdf2HMACSHA256 derives a key using PBKDF2-HMAC-SHA256 (RFC 2898 / 8018).
func pbkdf2HMACSHA256(password, salt []byte, iterations, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(data)
		return m.Sum(nil)
	}

	const hashLen = 32
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var dk []byte
	var blockBuf [4]byte

	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		m := hmac.New(sha256.New, password)
		m.Write(salt)
		m.Write(blockBuf[:])
		u := m.Sum(nil)

		t := make([]byte, len(u))
		copy(t, u)

		for i := 2; i <= iterations; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func solveLoginChallenge(challenge, password string) (string, error) {
	if strings.HasPrefix(challenge, "2$") {
		parts := strings.Split(challenge, "$")
		if len(parts) != 5 {
			return "", errors.New("malformed FRITZ!Box PBKDF2 challenge")
		}
		iter1, err := strconv.Atoi(parts[1])
		if err != nil || iter1 < 1 || iter1 > 1000000 {
			return "", errors.New("invalid FRITZ!Box PBKDF2 iter1")
		}
		salt1, err := hex.DecodeString(parts[2])
		if err != nil {
			return "", errors.New("invalid FRITZ!Box PBKDF2 salt1")
		}
		iter2, err := strconv.Atoi(parts[3])
		if err != nil || iter2 < 1 || iter2 > 1000000 {
			return "", errors.New("invalid FRITZ!Box PBKDF2 iter2")
		}
		salt2, err := hex.DecodeString(parts[4])
		if err != nil {
			return "", errors.New("invalid FRITZ!Box PBKDF2 salt2")
		}

		hash1 := pbkdf2HMACSHA256([]byte(password), salt1, iter1, 32)
		hash2 := pbkdf2HMACSHA256(hash1, salt2, iter2, 32)
		return parts[4] + "$" + hex.EncodeToString(hash2), nil
	}

	// Legacy v1 MD5 challenge: UTF-16LE(challenge + "-" + sanitizedPassword)
	raw := challenge + "-" + password
	var runes []rune
	for _, r := range raw {
		if r > 255 {
			runes = append(runes, '.')
		} else {
			runes = append(runes, r)
		}
	}
	u16 := utf16.Encode(runes)
	buf := make([]byte, len(u16)*2)
	for i, code := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], code)
	}
	sum := md5.Sum(buf) //nolint:gosec // FRITZ!OS v1 challenge fallback protocol requirement
	return challenge + "-" + hex.EncodeToString(sum[:]), nil
}

func (s *Service) loginSID(ctx context.Context) (string, string, error) {
	candidates, err := webBaseURLCandidates(s.cfg.URL)
	if err != nil {
		return "", "", err
	}

	var errs []string
	for _, base := range candidates {
		sid, err := s.loginSIDAtBase(ctx, base)
		if err == nil {
			return base, sid, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %s", config.RedactURL(base), err.Error()))
	}
	return "", "", fmt.Errorf("FRITZ!Box web login failed (%s)", strings.Join(errs, "; "))
}

func (s *Service) loginSIDAtBase(ctx context.Context, webBase string) (string, error) {
	loginURL := webBase + "/login_sid.lua?version=2"

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, loginURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	_ = resp.Body.Close()
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from login_sid.lua", resp.StatusCode)
	}

	var info sessionInfoXML
	if err := xml.Unmarshal(body, &info); err != nil {
		return "", fmt.Errorf("parse login_sid.lua XML: %w", err)
	}
	if info.SID != "" && info.SID != "0000000000000000" {
		return info.SID, nil
	}
	if info.BlockTime > 0 {
		return "", fmt.Errorf("FRITZ!Box login temporarily blocked (%d seconds remaining)", info.BlockTime)
	}
	if info.Challenge == "" {
		return "", errors.New("FRITZ!Box returned empty login challenge")
	}

	responseStr, err := solveLoginChallenge(info.Challenge, s.cfg.Password)
	if err != nil {
		return "", err
	}

	form := url.Values{}
	if strings.TrimSpace(s.cfg.Username) != "" {
		form.Set("username", s.cfg.Username)
	}
	form.Set("response", responseStr)

	postCtx, postCancel := context.WithTimeout(ctx, 10*time.Second)
	defer postCancel()

	postReq, err := http.NewRequestWithContext(postCtx, http.MethodPost, loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	postResp, err := s.client.Do(postReq)
	if err != nil {
		return "", err
	}
	postBody, err := io.ReadAll(io.LimitReader(postResp.Body, 128*1024))
	_ = postResp.Body.Close()
	if err != nil {
		return "", err
	}
	if postResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login POST failed (HTTP %d)", postResp.StatusCode)
	}

	var postInfo sessionInfoXML
	if err := xml.Unmarshal(postBody, &postInfo); err != nil {
		return "", fmt.Errorf("parse login response XML: %w", err)
	}
	if postInfo.BlockTime > 0 {
		return "", fmt.Errorf("FRITZ!Box authentication failed; login blocked for %d seconds (check FRITZBOX_USERNAME / FRITZBOX_PASSWORD)", postInfo.BlockTime)
	}
	if postInfo.SID == "" || postInfo.SID == "0000000000000000" {
		return "", errors.New("FRITZ!Box authentication failed (invalid SID); check FRITZBOX_USERNAME / FRITZBOX_PASSWORD")
	}
	return postInfo.SID, nil
}

func (s *Service) logoutSID(webBase, sid string) {
	if webBase == "" || sid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	logoutURL := webBase + "/login_sid.lua?version=2&logout=1&sid=" + url.QueryEscape(sid)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, logoutURL, nil)
	if err != nil {
		return
	}
	resp, err := s.client.Do(req)
	if err == nil && resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
}

// ListCaptureInterfaces queries the FRITZ!Box packet capture page to discover available interfaces.
// Returns (interfaces, discoveredFromRouter, error). When the page yields no dynamic entries, it
// returns DefaultCaptureInterfaces() with discoveredFromRouter=false.
func (s *Service) ListCaptureInterfaces(ctx context.Context) ([]CaptureInterface, bool, error) {
	if strings.TrimSpace(s.cfg.URL) == "" {
		return DefaultCaptureInterfaces(), false, errors.New("FRITZBOX_URL is not configured")
	}

	webBase, sid, err := s.loginSID(ctx)
	if err != nil {
		return nil, false, err
	}
	defer s.logoutSID(webBase, sid)

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	capURL := webBase + "/capture.lua?sid=" + url.QueryEscape(sid)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, capURL, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("fetch capture.lua: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCaptureHTMLBytes))
	_ = resp.Body.Close()
	if err != nil {
		return nil, false, fmt.Errorf("read capture.lua: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("capture.lua returned HTTP %d", resp.StatusCode)
	}

	parsed := parseCaptureInterfacesHTML(string(body))
	if len(parsed) > 0 {
		return parsed, true, nil
	}
	return DefaultCaptureInterfaces(), false, nil
}

func parseCaptureInterfacesHTML(page string) []CaptureInterface {
	seen := make(map[string]bool)
	out := make([]CaptureInterface, 0)

	add := func(id, rawLabel string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] || !htmlIfaceIDRe.MatchString(id) {
			return
		}
		seen[id] = true

		label := cleanInterfaceLabel(rawLabel, id)
		out = append(out, CaptureInterface{ID: id, Label: label})
	}

	// First scan <tr> rows so each interface ID pairs cleanly with its human-readable row label.
	for _, rowMatch := range htmlRowRe.FindAllStringSubmatch(page, -1) {
		rowHTML := rowMatch[1]
		rowText := html.UnescapeString(htmlTagRe.ReplaceAllString(rowHTML, " "))

		for _, ctrl := range htmlCtrlRe.FindAllString(rowHTML, -1) {
			lowerCtrl := strings.ToLower(ctrl)
			if strings.Contains(lowerCtrl, "stop") || strings.Contains(lowerCtrl, "beenden") {
				continue
			}
			valMatch := htmlValueRe.FindStringSubmatch(ctrl)
			if len(valMatch) < 2 {
				continue
			}
			add(valMatch[1], rowText)
		}
	}

	if len(out) > 0 {
		return out
	}

	// Fallback: scan standalone button/input tags across the document.
	for _, ctrl := range htmlCtrlRe.FindAllString(page, -1) {
		lowerCtrl := strings.ToLower(ctrl)
		if strings.Contains(lowerCtrl, "stop") || strings.Contains(lowerCtrl, "beenden") {
			continue
		}
		valMatch := htmlValueRe.FindStringSubmatch(ctrl)
		if len(valMatch) < 2 {
			continue
		}
		add(valMatch[1], "")
	}

	return out
}

func cleanInterfaceLabel(rawText, id string) string {
	fields := strings.Fields(rawText)
	kept := make([]string, 0, len(fields))
	for _, f := range fields {
		switch strings.ToLower(f) {
		case "start", "stop", "beenden", "stoppen":
			continue
		default:
			kept = append(kept, f)
		}
	}
	label := strings.TrimSpace(strings.Join(kept, " "))
	if label == "" {
		return id
	}
	if strings.Contains(label, id) {
		return label
	}
	return fmt.Sprintf("%s (%s)", label, id)
}

// CapturePackets opens a timed packet capture stream from the FRITZ!Box, stops it cleanly,
// and returns the captured bytes in memory without touching disk.
func (s *Service) CapturePackets(ctx context.Context, iface string, duration time.Duration, maxBytes int64) (*CaptureResult, error) {
	if strings.TrimSpace(s.cfg.URL) == "" {
		return nil, errors.New("FRITZBOX_URL is not configured")
	}

	safeIface, err := ValidateCaptureInterface(iface)
	if err != nil {
		return nil, err
	}
	if duration < minCaptureDuration {
		duration = minCaptureDuration
	}
	if duration > maxCaptureDuration {
		duration = maxCaptureDuration
	}
	if maxBytes <= 0 {
		return nil, errors.New("max capture size must be positive")
	}

	if !s.captureMu.TryLock() {
		return nil, ErrCaptureInProgress
	}
	defer s.captureMu.Unlock()

	start := time.Now()
	webBase, sid, err := s.loginSID(ctx)
	if err != nil {
		return nil, err
	}
	defer s.logoutSID(webBase, sid)

	streamURL := fmt.Sprintf("%s/cgi-bin/capture_notimeout?ifaceorminor=%s&snaplen=1600&capture=Start&sid=%s",
		webBase, url.QueryEscape(safeIface), url.QueryEscape(sid))

	capCtx, capCancel := context.WithTimeout(ctx, duration)
	defer capCancel()

	req, err := http.NewRequestWithContext(capCtx, http.MethodGet, streamURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.streamClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("start FRITZ!Box packet capture on %s: %w", safeIface, err)
	}

	var buf bytes.Buffer
	truncatedBySize := false

	if resp.StatusCode != http.StatusOK {
		_, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		s.stopCaptureBestEffort(webBase, safeIface, sid)
		return nil, fmt.Errorf("FRITZ!Box capture endpoint returned HTTP %d for interface %q", resp.StatusCode, safeIface)
	}

	chunk := make([]byte, 32*1024)
	var readErr error
	for {
		remaining := maxBytes - int64(buf.Len())
		if remaining <= 0 {
			truncatedBySize = true
			break
		}
		toRead := chunk
		if int64(len(toRead)) > remaining {
			toRead = chunk[:remaining]
		}
		n, rErr := resp.Body.Read(toRead)
		if n > 0 {
			buf.Write(toRead[:n])
		}
		if int64(buf.Len()) >= maxBytes {
			truncatedBySize = true
			break
		}
		if rErr != nil {
			readErr = rErr
			break
		}
	}
	_ = resp.Body.Close()
	s.stopCaptureBestEffort(webBase, safeIface, sid)

	if readErr != nil && !errors.Is(readErr, io.EOF) {
		// Timed expiry on capCtx while the parent request context is still active is the normal stop condition.
		if !(capCtx.Err() != nil && ctx.Err() == nil) {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("packet capture canceled: %w", ctx.Err())
			}
			if buf.Len() < 24 {
				return nil, fmt.Errorf("read FRITZ!Box packet stream: %w", readErr)
			}
		}
	}

	data := buf.Bytes()
	if len(data) < 24 {
		return nil, fmt.Errorf("FRITZ!Box returned too few bytes (%d) on interface %q; try generating traffic during capture or selecting another interface (e.g. 1-lan or 2-1)", len(data), safeIface)
	}
	trimmedStart := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmedStart) > 0 && trimmedStart[0] == '<' {
		return nil, fmt.Errorf("FRITZ!Box returned HTML instead of packet data for interface %q; verify FRITZBOX_USERNAME has 'FRITZ!Box Settings' permission and interface ID is valid", safeIface)
	}

	elapsed := time.Since(start)
	s.logger.Info("captured live FRITZ!Box packet stream",
		"component", "fritzbox",
		"operation", "live_capture",
		"target", config.RedactURL(webBase),
		"interface", safeIface,
		"bytes", len(data),
		"truncated_by_size", truncatedBySize,
		"duration_ms", elapsed.Milliseconds(),
	)

	return &CaptureResult{
		Data:            data,
		Interface:       safeIface,
		Duration:        elapsed,
		BytesCaptured:   len(data),
		TruncatedBySize: truncatedBySize,
	}, nil
}

func (s *Service) stopCaptureBestEffort(webBase, safeIface, sid string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	stopURL := fmt.Sprintf("%s/cgi-bin/capture_notimeout?ifaceorminor=%s&capture=Stop&sid=%s",
		webBase, url.QueryEscape(safeIface), url.QueryEscape(sid))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, stopURL, nil)
	if err != nil {
		return
	}
	resp, err := s.client.Do(req)
	if err == nil && resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
}
