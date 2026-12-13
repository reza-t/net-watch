package fritzbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/store"
)

const (
	maxPortMappings = 128
	maxHosts        = 256
)

// Status exposes sanitized FRITZ!Box connection & device info for the UI.
type Status struct {
	Configured      bool      `json:"configured"`
	Connected       bool      `json:"connected"`
	URL             string    `json:"url,omitempty"`
	ModelName       string    `json:"model_name,omitempty"`
	FirmwareVersion string    `json:"firmware_version,omitempty"`
	LastSyncAt      time.Time `json:"last_sync_at,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
}

// Service polls a FRITZ!Box router over read-only TR-064 / UPnP SOAP actions
// and can optionally run timed live packet captures via FRITZ!OS capture_notimeout.
type Service struct {
	store        *store.Store
	cfg          config.FritzBoxConfig
	client       *http.Client
	streamClient *http.Client
	logger       *slog.Logger

	syncMu    sync.Mutex
	captureMu sync.Mutex
	statusMu  sync.RWMutex
	status    Status
}

// NewService constructs a FRITZ!Box TR-064 audit service.
func NewService(st *store.Store, cfg config.FritzBoxConfig, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.TLSInsecureSkipVerify, //nolint:gosec // FRITZ!Box uses a self-signed LAN certificate on :49443
		},
	}
	return &Service{
		store:        st,
		cfg:          cfg,
		client:       &http.Client{Timeout: 10 * time.Second, Transport: tr},
		streamClient: &http.Client{Transport: tr},
		logger:       logger,
		status: Status{
			Configured: strings.TrimSpace(cfg.URL) != "",
			URL:        config.RedactURL(cfg.URL),
		},
	}
}

// Status returns the current sanitized FRITZ!Box sync status.
func (s *Service) Status() Status {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.status
}

// StartBackgroundLoop periodically polls the FRITZ!Box when FRITZBOX_URL is configured.
func (s *Service) StartBackgroundLoop(ctx context.Context) {
	if strings.TrimSpace(s.cfg.URL) == "" {
		s.logger.Info("FRITZ!Box TR-064 auditing disabled (FRITZBOX_URL not set)", "component", "fritzbox", "operation", "scheduler")
		return
	}

	if _, err := s.SyncOnce(ctx); err != nil {
		s.logger.Warn("initial FRITZ!Box TR-064 sync failed",
			"component", "fritzbox",
			"operation", "initial_sync",
			"target", config.RedactURL(s.cfg.URL),
			"error", err.Error(),
		)
	}

	ticker := time.NewTicker(s.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.SyncOnce(ctx); err != nil {
				s.logger.Warn("scheduled FRITZ!Box TR-064 sync failed",
					"component", "fritzbox",
					"operation", "scheduled_sync",
					"target", config.RedactURL(s.cfg.URL),
					"error", err.Error(),
				)
			}
		}
	}
}

// SyncOnce fetches DeviceInfo, WAN port forwarding/UPnP rules, and LAN hosts from the FRITZ!Box.
func (s *Service) SyncOnce(ctx context.Context) (*store.FritzBoxSnapshot, error) {
	if strings.TrimSpace(s.cfg.URL) == "" {
		return nil, errors.New("FRITZBOX_URL is not configured")
	}
	if !s.syncMu.TryLock() {
		return nil, errors.New("FRITZ!Box sync is already in progress")
	}
	defer s.syncMu.Unlock()

	start := time.Now()
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.URL), "/")
	safeTarget := config.RedactURL(baseURL)

	snap := store.FritzBoxSnapshot{
		SyncedAt:     time.Now().UTC(),
		PortMappings: make([]store.FritzBoxPortMapping, 0),
		Hosts:        make([]store.FritzBoxHost, 0),
		Status:       "ok",
	}

	var partialErrs []string
	anySuccess := false

	// 1. DeviceInfo:1
	if fields, err := s.soapCall(ctx, baseURL, "/upnp/control/deviceinfo", "urn:dslforum-org:service:DeviceInfo:1", "GetInfo", nil); err == nil {
		snap.ModelName = fields["NewModelName"]
		snap.FirmwareVersion = fields["NewSoftwareVersion"]
		anySuccess = true
	} else {
		partialErrs = append(partialErrs, "DeviceInfo: "+err.Error())
	}

	// 2. WAN External IP & Port Forwarding / UPnP rules
	wanEndpoints := []struct {
		path    string
		service string
	}{
		{"/upnp/control/wanipconnection1", "urn:dslforum-org:service:WANIPConnection:1"},
		{"/igdupnp/control/WANIPConn1", "urn:schemas-upnp-org:service:WANIPConnection:1"},
		{"/upnp/control/wanpppconn1", "urn:dslforum-org:service:WANPPPConnection:1"},
	}

	var wanErr error
	for _, ep := range wanEndpoints {
		if fields, err := s.soapCall(ctx, baseURL, ep.path, ep.service, "GetExternalIPAddress", nil); err == nil {
			snap.ExternalIPv4 = fields["NewExternalIPAddress"]
			anySuccess = true
			wanErr = nil

			mappings, mErr := s.fetchPortMappings(ctx, baseURL, ep.path, ep.service)
			if mErr != nil {
				partialErrs = append(partialErrs, "PortMappings: "+mErr.Error())
			} else {
				snap.PortMappings = mappings
				snap.TotalPortRules = len(mappings)
				for _, m := range mappings {
					if m.IsUPnP {
						snap.UPnPPortRules++
					}
				}
			}
			break
		} else {
			wanErr = err
		}
	}
	if wanErr != nil {
		partialErrs = append(partialErrs, "WANIPConnection: "+wanErr.Error())
	}

	// 3. LAN Hosts table
	hosts, hErr := s.fetchHosts(ctx, baseURL)
	if hErr != nil {
		partialErrs = append(partialErrs, "Hosts: "+hErr.Error())
	} else {
		anySuccess = true
		snap.Hosts = hosts
		for _, h := range hosts {
			if h.Active {
				snap.ActiveHostsCount++
			}
		}
	}

	if !anySuccess {
		errMsg := strings.Join(partialErrs, "; ")
		s.recordStatus(false, "", "", errMsg)
		s.logger.Error("FRITZ!Box TR-064 sync failed",
			"component", "fritzbox",
			"operation", "sync",
			"target", safeTarget,
			"duration_ms", time.Since(start).Milliseconds(),
			"error", errMsg,
		)
		return nil, errors.New(errMsg)
	}

	if len(partialErrs) > 0 {
		snap.Status = "partial"
		snap.ErrorMessage = strings.Join(partialErrs, "; ")
	}

	if _, err := s.store.SaveFritzBoxSnapshot(ctx, &snap); err != nil {
		return nil, fmt.Errorf("persist FRITZ!Box snapshot: %w", err)
	}

	s.recordStatus(true, snap.ModelName, snap.FirmwareVersion, snap.ErrorMessage)
	s.logger.Info("FRITZ!Box TR-064 snapshot synced",
		"component", "fritzbox",
		"operation", "sync",
		"target", safeTarget,
		"model", snap.ModelName,
		"port_rules", snap.TotalPortRules,
		"upnp_rules", snap.UPnPPortRules,
		"active_hosts", snap.ActiveHostsCount,
		"duration_ms", time.Since(start).Milliseconds(),
	)
	return &snap, nil
}

func (s *Service) fetchPortMappings(ctx context.Context, baseURL, path, service string) ([]store.FritzBoxPortMapping, error) {
	cntFields, err := s.soapCall(ctx, baseURL, path, service, "GetPortMappingNumberOfEntries", nil)
	if err != nil {
		return nil, err
	}
	count, _ := strconv.Atoi(cntFields["NewPortMappingNumberOfEntries"])
	if count > maxPortMappings {
		count = maxPortMappings
	}
	out := make([]store.FritzBoxPortMapping, 0, count)
	for i := 0; i < count; i++ {
		fields, err := s.soapCall(ctx, baseURL, path, service, "GetGenericPortMappingEntry", map[string]string{
			"NewPortMappingIndex": strconv.Itoa(i),
		})
		if err != nil {
			break
		}
		extPort, _ := strconv.Atoi(fields["NewExternalPort"])
		intPort, _ := strconv.Atoi(fields["NewInternalPort"])
		lease, _ := strconv.Atoi(fields["NewLeaseDuration"])
		enabled := fields["NewEnabled"] == "1" || strings.EqualFold(fields["NewEnabled"], "true")

		out = append(out, store.FritzBoxPortMapping{
			RemoteHost:     fields["NewRemoteHost"],
			ExternalPort:   extPort,
			Protocol:       strings.ToUpper(fields["NewProtocol"]),
			InternalPort:   intPort,
			InternalClient: fields["NewInternalClient"],
			Enabled:        enabled,
			Description:    fields["NewPortMappingDescription"],
			LeaseDuration:  lease,
			IsUPnP:         lease > 0,
		})
	}
	return out, nil
}

func (s *Service) fetchHosts(ctx context.Context, baseURL string) ([]store.FritzBoxHost, error) {
	path := "/upnp/control/hosts"
	service := "urn:dslforum-org:service:Hosts:1"
	cntFields, err := s.soapCall(ctx, baseURL, path, service, "GetHostNumberOfEntries", nil)
	if err != nil {
		return nil, err
	}
	count, _ := strconv.Atoi(cntFields["NewHostNumberOfEntries"])
	if count > maxHosts {
		count = maxHosts
	}
	out := make([]store.FritzBoxHost, 0, count)
	for i := 0; i < count; i++ {
		fields, err := s.soapCall(ctx, baseURL, path, service, "GetGenericHostEntry", map[string]string{
			"NewIndex": strconv.Itoa(i),
		})
		if err != nil {
			break
		}
		ip := strings.TrimSpace(fields["NewIPAddress"])
		if ip == "" {
			continue
		}
		active := fields["NewActive"] == "1" || strings.EqualFold(fields["NewActive"], "true")
		out = append(out, store.FritzBoxHost{
			IP:            ip,
			MAC:           strings.ToUpper(strings.TrimSpace(fields["NewMACAddress"])),
			HostName:      strings.TrimSpace(fields["NewHostName"]),
			Active:        active,
			InterfaceType: strings.TrimSpace(fields["NewInterfaceType"]),
		})
	}
	return out, nil
}

func (s *Service) soapCall(ctx context.Context, baseURL, controlPath, serviceURN, action string, args map[string]string) (map[string]string, error) {
	envelope := buildSOAPEnvelope(serviceURN, action, args)
	targetURL := baseURL + controlPath
	soapAction := serviceURN + "#" + action

	respBytes, status, err := s.doSOAPPost(ctx, targetURL, controlPath, soapAction, envelope, "")
	if err != nil {
		return nil, err
	}
	if status == http.StatusUnauthorized {
		// Retry handled inside doSOAPPost; if still 401 here, credentials failed
		return nil, errors.New("TR-064 authentication failed (HTTP 401); check FRITZBOX_USERNAME / FRITZBOX_PASSWORD")
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("TR-064 %s returned HTTP %d", action, status)
	}
	return parseSOAPFields(respBytes)
}

func (s *Service) doSOAPPost(ctx context.Context, targetURL, uriPath, soapAction string, body []byte, authHeader string) ([]byte, int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", soapAction)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if readErr != nil {
		return nil, resp.StatusCode, readErr
	}

	if resp.StatusCode == http.StatusUnauthorized && authHeader == "" && (s.cfg.Username != "" || s.cfg.Password != "") {
		wwwAuth := resp.Header.Get("WWW-Authenticate")
		if ch, ok := parseDigestChallenge(wwwAuth); ok {
			digestHdr := buildDigestAuthHeader(http.MethodPost, uriPath, s.cfg.Username, s.cfg.Password, ch, 1)
			return s.doSOAPPost(ctx, targetURL, uriPath, soapAction, body, digestHdr)
		}
		// Fallback to Basic Auth if router offered Basic instead of Digest
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(wwwAuth)), "basic") {
			req2, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(body))
			if err != nil {
				return nil, 0, err
			}
			req2.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
			req2.Header.Set("SOAPAction", soapAction)
			req2.SetBasicAuth(s.cfg.Username, s.cfg.Password)
			resp2, err := s.client.Do(req2)
			if err != nil {
				return nil, 0, err
			}
			b2, rErr2 := io.ReadAll(io.LimitReader(resp2.Body, 1<<20))
			resp2.Body.Close()
			return b2, resp2.StatusCode, rErr2
		}
	}

	return respBody, resp.StatusCode, nil
}

func buildSOAPEnvelope(serviceURN, action string, args map[string]string) []byte {
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	buf.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`)
	buf.WriteString(`<s:Body><u:`)
	buf.WriteString(action)
	buf.WriteString(` xmlns:u="`)
	_ = xml.EscapeText(&buf, []byte(serviceURN))
	buf.WriteString(`">`)
	for k, v := range args {
		buf.WriteByte('<')
		buf.WriteString(k)
		buf.WriteByte('>')
		_ = xml.EscapeText(&buf, []byte(v))
		buf.WriteString(`</`)
		buf.WriteString(k)
		buf.WriteByte('>')
	}
	buf.WriteString(`</u:`)
	buf.WriteString(action)
	buf.WriteString(`></s:Body></s:Envelope>`)
	return buf.Bytes()
}

func parseSOAPFields(raw []byte) (map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	fields := make(map[string]string)
	var currentTag string
	var inBody bool

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse SOAP XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if strings.EqualFold(t.Name.Local, "Body") {
				inBody = true
				continue
			}
			if inBody {
				currentTag = t.Name.Local
			}
		case xml.CharData:
			if inBody && currentTag != "" {
				txt := strings.TrimSpace(string(t))
				if txt != "" {
					fields[currentTag] += txt
				}
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "Body") {
				inBody = false
			}
			if t.Name.Local == currentTag {
				currentTag = ""
			}
		}
	}
	return fields, nil
}

func (s *Service) recordStatus(connected bool, model, fw, lastErr string) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status.Connected = connected
	s.status.LastSyncAt = time.Now().UTC()
	if model != "" {
		s.status.ModelName = model
	}
	if fw != "" {
		s.status.FirmwareVersion = fw
	}
	s.status.LastError = lastErr
}
