package fritzbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/pcap"
	"github.com/netwatch/netwatch/internal/store"
)

func TestPBKDF2AndLoginChallenge(t *testing.T) {
	// RFC 6070 / test vector check for PBKDF2-HMAC-SHA256("password", "salt", 1, 32)
	dk := pbkdf2HMACSHA256([]byte("password"), []byte("salt"), 1, 32)
	wantRFC := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if got := hex.EncodeToString(dk); got != wantRFC {
		t.Fatalf("pbkdf2 vector mismatch: got %s, want %s", got, wantRFC)
	}

	// AVM FRITZ!OS v2 PBKDF2 challenge
	challengeV2 := "2$100$01020304$200$aabbccdd"
	respV2, err := solveLoginChallenge(challengeV2, "test-secret")
	if err != nil {
		t.Fatalf("solveLoginChallenge(v2) error: %v", err)
	}
	parts := strings.Split(respV2, "$")
	if len(parts) != 2 || parts[0] != "aabbccdd" || len(parts[1]) != 64 {
		t.Fatalf("unexpected v2 challenge response format: %q", respV2)
	}

	// Verify exact nested PBKDF2 derivation
	h1 := pbkdf2HMACSHA256([]byte("test-secret"), []byte{0x01, 0x02, 0x03, 0x04}, 100, 32)
	h2 := pbkdf2HMACSHA256(h1, []byte{0xaa, 0xbb, 0xcc, 0xdd}, 200, 32)
	if respV2 != "aabbccdd$"+hex.EncodeToString(h2) {
		t.Fatalf("v2 response hash mismatch: got %q", respV2)
	}

	// Legacy v1 MD5 fallback (also verifies rune > 255 -> '.')
	respV1, err := solveLoginChallenge("12345678", "pass€")
	if err != nil {
		t.Fatalf("solveLoginChallenge(v1) error: %v", err)
	}
	respV1Dot, err := solveLoginChallenge("12345678", "pass.")
	if err != nil {
		t.Fatalf("solveLoginChallenge(v1 dot) error: %v", err)
	}
	if respV1 != respV1Dot || !strings.HasPrefix(respV1, "12345678-") {
		t.Fatalf("expected UTF-16LE >255 replacement with '.': got %q vs %q", respV1, respV1Dot)
	}
}

func TestWebBaseURLCandidates(t *testing.T) {
	c1, err := webBaseURLCandidates("https://192.168.178.1:49443")
	if err != nil {
		t.Fatalf("webBaseURLCandidates(49443) error: %v", err)
	}
	if len(c1) != 2 || c1[0] != "https://192.168.178.1" || c1[1] != "http://192.168.178.1" {
		t.Fatalf("unexpected candidates for 49443: %v", c1)
	}

	c2, err := webBaseURLCandidates("http://fritz.box:49000/")
	if err != nil {
		t.Fatalf("webBaseURLCandidates(49000) error: %v", err)
	}
	if len(c2) != 2 || c2[0] != "http://fritz.box" || c2[1] != "https://fritz.box" {
		t.Fatalf("unexpected candidates for 49000: %v", c2)
	}

	c3, err := webBaseURLCandidates("http://127.0.0.1:54321")
	if err != nil {
		t.Fatalf("webBaseURLCandidates(custom port) error: %v", err)
	}
	if len(c3) != 1 || c3[0] != "http://127.0.0.1:54321" {
		t.Fatalf("expected custom port URL preserved, got %v", c3)
	}
}

func TestParseCaptureInterfacesHTML(t *testing.T) {
	sample := `
	<html><body><table>
	<tr>
		<th>Internet / WAN</th>
		<td>lan/dsl</td>
		<td><button type="submit" name="start" value="2-1">Start</button></td>
		<td><button type="submit" name="stop" value="2-1">Stop</button></td>
	</tr>
	<tr>
		<td>LAN Bridge</td>
		<td><button type="submit" value="1-lan">Start</button></td>
	</tr>
	<tr>
		<td>Schnittstelle 0</td>
		<td><input type="submit" value="3-" /></td>
	</tr>
	</table></body></html>`

	ifaces := parseCaptureInterfacesHTML(sample)
	if len(ifaces) != 3 {
		t.Fatalf("expected 3 interfaces parsed, got %d: %+v", len(ifaces), ifaces)
	}
	if ifaces[0].ID != "2-1" || !strings.Contains(ifaces[0].Label, "Internet / WAN") {
		t.Fatalf("unexpected first interface: %+v", ifaces[0])
	}
	if ifaces[1].ID != "1-lan" || !strings.Contains(ifaces[1].Label, "LAN Bridge") {
		t.Fatalf("unexpected second interface: %+v", ifaces[1])
	}
	if ifaces[2].ID != "3-" {
		t.Fatalf("unexpected third interface: %+v", ifaces[2])
	}
}

func TestLiveCaptureEndToEnd(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fb_cap.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	const (
		expectedPass = "fritz-secret-pw"
		expectedSID  = "0123456789abcdef"
		challengeV2  = "2$10$0a0b0c0d$10$1a1b1c1d"
	)

	expectedResp, err := solveLoginChallenge(challengeV2, expectedPass)
	if err != nil {
		t.Fatalf("solveLoginChallenge(): %v", err)
	}

	sampleCap := buildSampleModifiedPCAP(time.Now().UTC())

	var mu sync.Mutex
	var sawStop, sawLogout bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login_sid.lua":
			if r.URL.Query().Get("logout") == "1" {
				if r.URL.Query().Get("sid") == expectedSID {
					mu.Lock()
					sawLogout = true
					mu.Unlock()
				}
				_, _ = fmt.Fprint(w, `<SessionInfo><SID>0000000000000000</SID></SessionInfo>`)
				return
			}
			if r.Method == http.MethodGet {
				_, _ = fmt.Fprintf(w, `<SessionInfo><SID>0000000000000000</SID><Challenge>%s</Challenge><BlockTime>0</BlockTime></SessionInfo>`, challengeV2)
				return
			}
			_ = r.ParseForm()
			if r.FormValue("username") != "netwatch" || r.FormValue("response") != expectedResp {
				_, _ = fmt.Fprint(w, `<SessionInfo><SID>0000000000000000</SID><Challenge>2$10$0a0b0c0d$10$1a1b1c1d</Challenge><BlockTime>1</BlockTime></SessionInfo>`)
				return
			}
			_, _ = fmt.Fprintf(w, `<SessionInfo><SID>%s</SID><BlockTime>0</BlockTime></SessionInfo>`, expectedSID)

		case "/capture.lua":
			if r.URL.Query().Get("sid") != expectedSID {
				http.Error(w, "unauthorized", http.StatusForbidden)
				return
			}
			_, _ = fmt.Fprint(w, `<table><tr><th>Home LAN</th><td><button value="1-lan">Start</button></td></tr><tr><th>WAN Uplink</th><td><button value="2-1">Start</button></td></tr></table>`)

		case "/cgi-bin/capture_notimeout":
			q := r.URL.Query()
			if q.Get("sid") != expectedSID {
				http.Error(w, "unauthorized", http.StatusForbidden)
				return
			}
			if q.Get("capture") == "Stop" {
				mu.Lock()
				sawStop = true
				mu.Unlock()
				_, _ = fmt.Fprint(w, "stopped")
				return
			}
			if q.Get("capture") == "Start" {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(sampleCap)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				// Hold stream open until client context deadline expires.
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
				}
				return
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := NewService(st, config.FritzBoxConfig{
		URL:      srv.URL,
		Username: "netwatch",
		Password: expectedPass,
	}, nil)

	ifaces, discovered, err := svc.ListCaptureInterfaces(ctx)
	if err != nil {
		t.Fatalf("ListCaptureInterfaces() error: %v", err)
	}
	if !discovered || len(ifaces) != 2 || ifaces[0].ID != "1-lan" {
		t.Fatalf("unexpected discovered interfaces: discovered=%v %+v", discovered, ifaces)
	}

	res, err := svc.CapturePackets(ctx, "1-lan", 200*time.Millisecond, 1024*1024)
	if err != nil {
		t.Fatalf("CapturePackets() error: %v", err)
	}
	if res.Interface != "1-lan" || res.BytesCaptured != len(sampleCap) || res.TruncatedBySize {
		t.Fatalf("unexpected CaptureResult metadata: %+v", res)
	}

	parsed, err := pcap.ParseCapture(res.Data)
	if err != nil {
		t.Fatalf("ParseCapture(captured bytes) error: %v", err)
	}
	if parsed.Format != "pcap-modified" || len(parsed.Observations) != 1 || parsed.Observations[0].Hostname != "fritz-auto.example.com" {
		t.Fatalf("unexpected parsed capture observations: %+v", parsed)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawStop || !sawLogout {
		t.Fatalf("expected Stop and logout to be called (sawStop=%v sawLogout=%v)", sawStop, sawLogout)
	}

	// Ensure secret never leaks in auth failure errors
	badSvc := NewService(st, config.FritzBoxConfig{
		URL:      srv.URL,
		Username: "netwatch",
		Password: "wrong-secret-never-leak",
	}, nil)
	if _, err := badSvc.CapturePackets(ctx, "1-lan", 200*time.Millisecond, 1024*1024); err == nil {
		t.Fatal("expected auth failure with wrong password")
	} else if strings.Contains(err.Error(), "wrong-secret-never-leak") {
		t.Fatalf("password leaked into error: %v", err)
	}
}

func buildSampleModifiedPCAP(ts time.Time) []byte {
	srcIP := net.ParseIP("192.168.178.42").To4()
	dstIP := net.ParseIP("8.8.8.8").To4()

	var dns bytes.Buffer
	dns.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, lbl := range []string{"fritz-auto", "example", "com"} {
		dns.WriteByte(byte(len(lbl)))
		dns.WriteString(lbl)
	}
	dns.WriteByte(0)
	dns.Write([]byte{0x00, 0x01, 0x00, 0x01})

	udp := make([]byte, 8+dns.Len())
	binary.BigEndian.PutUint16(udp[0:2], 55000)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], dns.Bytes())

	ip := make([]byte, 20+len(udp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], srcIP)
	copy(ip[16:20], dstIP)
	copy(ip[20:], udp)

	eth := make([]byte, 14+len(ip))
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	copy(eth[14:], ip)

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0xa1b2cd34))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(2))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(4))
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(262144))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))

	_ = binary.Write(&buf, binary.LittleEndian, uint32(ts.Unix()))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(eth)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(eth)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0800))
	buf.WriteByte(0)
	buf.WriteByte(0)
	buf.Write(eth)
	return buf.Bytes()
}
