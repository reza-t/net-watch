package fritzbox

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/store"
)

func TestFritzBoxDigestAuthAndSync(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fb.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	var sawDigest bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			w.Header().Set("WWW-Authenticate", `Digest realm="HTTPS Box", nonce="abc123nonce", qop="auth"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(auth, "Digest ") || !strings.Contains(auth, `username="dslf-config"`) {
			http.Error(w, "bad digest", http.StatusUnauthorized)
			return
		}
		sawDigest = true

		body, _ := io.ReadAll(r.Body)
		bodyStr := string(body)
		soapAction := r.Header.Get("SOAPAction")

		var respXML string
		switch {
		case strings.Contains(soapAction, "DeviceInfo:1#GetInfo"):
			respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetInfoResponse xmlns:u="urn:dslforum-org:service:DeviceInfo:1"><NewModelName>FRITZ!Box 7590 AX</NewModelName><NewSoftwareVersion>07.81</NewSoftwareVersion></u:GetInfoResponse></s:Body></s:Envelope>`
		case strings.Contains(soapAction, "GetExternalIPAddress"):
			respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>92.209.209.208</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`
		case strings.Contains(soapAction, "GetPortMappingNumberOfEntries"):
			respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetPortMappingNumberOfEntriesResponse><NewPortMappingNumberOfEntries>2</NewPortMappingNumberOfEntries></u:GetPortMappingNumberOfEntriesResponse></s:Body></s:Envelope>`
		case strings.Contains(soapAction, "GetGenericPortMappingEntry"):
			if strings.Contains(bodyStr, "<NewPortMappingIndex>0</NewPortMappingIndex>") {
				respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse><NewExternalPort>443</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>443</NewInternalPort><NewInternalClient>192.168.178.117</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>HTTPS Reverse Proxy</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>`
			} else {
				respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse><NewExternalPort>3074</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>3074</NewInternalPort><NewInternalClient>192.168.178.88</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>UPnP Game Console</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>`
			}
		case strings.Contains(soapAction, "GetHostNumberOfEntries"):
			respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetHostNumberOfEntriesResponse><NewHostNumberOfEntries>2</NewHostNumberOfEntries></u:GetHostNumberOfEntriesResponse></s:Body></s:Envelope>`
		case strings.Contains(soapAction, "GetGenericHostEntry"):
			if strings.Contains(bodyStr, "<NewIndex>0</NewIndex>") {
				respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericHostEntryResponse><NewIPAddress>192.168.178.117</NewIPAddress><NewMACAddress>aa:bb:cc:dd:ee:01</NewMACAddress><NewHostName>RezaNAS</NewHostName><NewActive>1</NewActive><NewInterfaceType>Ethernet</NewInterfaceType></u:GetGenericHostEntryResponse></s:Body></s:Envelope>`
			} else {
				respXML = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericHostEntryResponse><NewIPAddress>192.168.178.88</NewIPAddress><NewMACAddress>aa:bb:cc:dd:ee:02</NewMACAddress><NewHostName>LivingRoomTV</NewHostName><NewActive>0</NewActive><NewInterfaceType>802.11</NewInterfaceType></u:GetGenericHostEntryResponse></s:Body></s:Envelope>`
			}
		default:
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, respXML)
	}))
	defer srv.Close()

	svc := NewService(st, config.FritzBoxConfig{
		URL:          srv.URL,
		Username:     "dslf-config",
		Password:     "super-secret-fb-pw",
		PollInterval: time.Minute,
	}, nil)

	snap, err := svc.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce() error: %v", err)
	}
	if !sawDigest {
		t.Fatal("expected HTTP Digest auth retry")
	}
	if snap.ModelName != "FRITZ!Box 7590 AX" || snap.TotalPortRules != 2 || snap.UPnPPortRules != 1 || snap.ActiveHostsCount != 1 {
		t.Fatalf("unexpected FRITZ!Box snapshot: %+v", snap)
	}
	if !snap.PortMappings[1].IsUPnP || snap.PortMappings[0].IsUPnP {
		t.Fatalf("expected second mapping IsUPnP=true and first false: %+v", snap.PortMappings)
	}
}

func TestFritzBoxAuthErrorNeverLeaksPassword(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fb-err.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Digest realm="Box", nonce="n1", qop="auth"`)
		http.Error(w, "denied", http.StatusUnauthorized)
	}))
	defer srv.Close()

	svc := NewService(st, config.FritzBoxConfig{
		URL:          srv.URL,
		Username:     "admin",
		Password:     "secret-fritz-password",
		PollInterval: time.Minute,
	}, nil)

	_, err = svc.SyncOnce(ctx)
	if err == nil {
		t.Fatal("expected error on HTTP 401")
	}
	if strings.Contains(err.Error(), "secret-fritz-password") || strings.Contains(svc.Status().LastError, "secret-fritz-password") {
		t.Fatalf("password leaked in error/status: %v", err)
	}
}
