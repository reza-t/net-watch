package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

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
		"inspections":   items,
		"max_upload_mb": s.cfg.PCAP.MaxUploadMB,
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
