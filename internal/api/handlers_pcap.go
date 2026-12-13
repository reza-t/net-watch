package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/netwatch/netwatch/internal/fritzbox"
	"github.com/netwatch/netwatch/internal/pcap"
)

func (s *Server) handlePCAPInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}

	maxBytes := int64(s.cfg.PCAP.MaxUploadMB) * 1024 * 1024
	// Allow small multipart header overhead (+128 KiB) while enforcing strict max file size.
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+128*1024)

	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart upload: "+err.Error())
		return
	}

	var safeName string
	var data []byte
	foundFile := false

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("capture exceeds maximum upload limit of %d MB", s.cfg.PCAP.MaxUploadMB))
				return
			}
			writeError(w, http.StatusBadRequest, "failed to read multipart upload: "+err.Error())
			return
		}

		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}

		safeName, err = SanitizeCaptureFilename(part.FileName())
		if err != nil {
			_ = part.Close()
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		data, err = io.ReadAll(io.LimitReader(part, maxBytes+1))
		_ = part.Close()
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("capture exceeds maximum upload limit of %d MB", s.cfg.PCAP.MaxUploadMB))
				return
			}
			writeError(w, http.StatusBadRequest, "failed to read uploaded capture")
			return
		}
		if int64(len(data)) > maxBytes {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("capture file exceeds %d MB limit", s.cfg.PCAP.MaxUploadMB))
			return
		}
		foundFile = true
		break
	}

	if !foundFile {
		writeError(w, http.StatusBadRequest, "missing 'file' form field")
		return
	}

	localDNSIPs := s.resolveLocalDNSIPs(r.Context())

	detail, err := s.inspector.Inspect(r.Context(), safeName, data, localDNSIPs)
	if err != nil {
		s.logger.Warn("pcap inspection rejected capture",
			"component", "api",
			"operation", "pcap_inspect",
			"filename", safeName,
			"size_bytes", len(data),
			"error", err.Error(),
		)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) resolveLocalDNSIPs(ctx context.Context) map[string]bool {
	ips := make(map[string]bool)
	addHost := func(host string) {
		host = strings.TrimSpace(host)
		if host == "" {
			return
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			ips[addr.String()] = true
			return
		}
		lookupCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
		if err != nil {
			s.logger.Debug("could not resolve local DNS host for PCAP allowlist",
				"component", "api",
				"operation", "resolve_local_dns",
				"host", host,
				"error", err.Error(),
			)
			return
		}
		for _, a := range addrs {
			if addr, ok := netip.AddrFromSlice(a.IP); ok {
				ips[addr.Unmap().String()] = true
			}
		}
	}

	if host := pcap.ExtractHostIP(s.cfg.AdGuard.URL); host != "" {
		addHost(host)
	}
	if s.cfg.Exposure.GatewayHost != "" {
		addHost(s.cfg.Exposure.GatewayHost)
	}
	return ips
}

func (s *Server) handlePCAPInspections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	items, err := s.store.ListPCAPInspections(r.Context(), 20)
	if err != nil {
		s.logger.Error("failed to list pcap inspections", "component", "api", "operation", "list_pcap", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to list PCAP inspections")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"inspections":         items,
		"max_upload_mb":       s.cfg.PCAP.MaxUploadMB,
		"fritzbox_configured": s.fritzbox.Status().Configured,
	})
}

func (s *Server) handlePCAPFritzBoxInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.fritzbox.Status().Configured {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": false,
			"discovered": false,
			"interfaces": fritzbox.DefaultCaptureInterfaces(),
		})
		return
	}

	ifaces, discovered, err := s.fritzbox.ListCaptureInterfaces(r.Context())
	if err != nil {
		s.logger.Warn("could not dynamically list FRITZ!Box capture interfaces; returning presets",
			"component", "api",
			"operation", "fritzbox_capture_interfaces",
			"error", err.Error(),
		)
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": true,
			"discovered": false,
			"interfaces": fritzbox.DefaultCaptureInterfaces(),
			"warning":    err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"configured": true,
		"discovered": discovered,
		"interfaces": ifaces,
	})
}

func (s *Server) handlePCAPFritzBoxCapture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.fritzbox.Status().Configured {
		writeError(w, http.StatusBadRequest, "FRITZ!Box is not configured (set FRITZBOX_URL, FRITZBOX_USERNAME, FRITZBOX_PASSWORD)")
		return
	}

	var req struct {
		Interface       string `json:"interface"`
		DurationSeconds int    `json:"duration_seconds"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read capture request body")
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}

	safeIface, err := fritzbox.ValidateCaptureInterface(req.Interface)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DurationSeconds == 0 {
		req.DurationSeconds = 15
	}
	if req.DurationSeconds < 5 || req.DurationSeconds > 120 {
		writeError(w, http.StatusBadRequest, "duration_seconds must be between 5 and 120")
		return
	}

	maxBytes := int64(s.cfg.PCAP.MaxUploadMB) * 1024 * 1024
	capRes, err := s.fritzbox.CapturePackets(r.Context(), safeIface, time.Duration(req.DurationSeconds)*time.Second, maxBytes)
	if err != nil {
		if errors.Is(err, fritzbox.ErrCaptureInProgress) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		s.logger.Warn("FRITZ!Box live capture failed",
			"component", "api",
			"operation", "fritzbox_capture",
			"interface", safeIface,
			"duration_seconds", req.DurationSeconds,
			"error", err.Error(),
		)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	rawName := fmt.Sprintf("fritzbox-%s-%s.eth", safeIface, time.Now().UTC().Format("20060102-150405"))
	filename, err := SanitizeCaptureFilename(strings.ReplaceAll(rawName, ":", "_"))
	if err != nil {
		filename = fmt.Sprintf("fritzbox-capture-%s.eth", time.Now().UTC().Format("20060102-150405"))
	}

	localDNSIPs := s.resolveLocalDNSIPs(r.Context())
	detail, err := s.inspector.Inspect(r.Context(), filename, capRes.Data, localDNSIPs)
	if err != nil {
		s.logger.Warn("FRITZ!Box live capture failed PCAP inspection",
			"component", "api",
			"operation", "fritzbox_capture_inspect",
			"interface", safeIface,
			"bytes", capRes.BytesCaptured,
			"error", err.Error(),
		)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"inspection": detail.Inspection,
		"findings":   detail.Findings,
		"capture": map[string]any{
			"interface":         capRes.Interface,
			"duration_ms":       capRes.Duration.Milliseconds(),
			"bytes_captured":    capRes.BytesCaptured,
			"truncated_by_size": capRes.TruncatedBySize,
		},
	})
}

func (s *Server) handlePCAPInspectionByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/pcap/inspections/")
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inspection id")
		return
	}
	detail, err := s.store.GetPCAPInspectionByID(r.Context(), id)
	if err != nil {
		s.logger.Error("failed to load pcap inspection", "component", "api", "inspection_id", id, "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to load PCAP inspection")
		return
	}
	if detail == nil {
		writeError(w, http.StatusNotFound, "PCAP inspection not found")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}
