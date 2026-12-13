package pcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/store"
	"github.com/netwatch/netwatch/internal/tracker"
)

// BuildSyntheticPCAP constructs a valid little-endian .pcap containing:
// 1) Ethernet + IPv4 + UDP:53 DNS query for telemetry.example.com -> 8.8.8.8
// 2) Ethernet + 802.1Q VLAN + IPv4 + TCP:853 DoT SYN -> 1.1.1.1
// 3) Ethernet + PPPoE + IPv4 + TCP:443 TLS ClientHello SNI=dns.google -> 8.8.8.8
// 4) Ethernet + IPv4 + TCP:443 TLS ClientHello SNI=seen-in-adguard.example -> 93.184.216.34
func BuildSyntheticPCAP(ts time.Time) []byte {
	var buf bytes.Buffer
	// PCAP global header (24 bytes, LE, Ethernet link type 1)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0xa1b2c3d4))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(2))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(4))
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(65535))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(linkTypeEthernet))

	writePkt := func(pkt []byte, offsetSec uint32) {
		_ = binary.Write(&buf, binary.LittleEndian, uint32(ts.Unix())+offsetSec)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pkt)))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pkt)))
		buf.Write(pkt)
	}

	srcIP := net.ParseIP("192.168.178.42").To4()
	dnsPayload := buildDNSQuery("telemetry.example.com")
	writePkt(wrapEth(0x0800, wrapIPv4(17, srcIP, net.ParseIP("8.8.8.8").To4(), wrapUDP(55000, 53, dnsPayload))), 0)

	// Packet 2: 802.1Q VLAN + TCP:853 SYN
	tcpSYN := wrapTCP(55001, 853, 0x02, nil)
	vlanPayload := make([]byte, 4+len(wrapIPv4(6, srcIP, net.ParseIP("1.1.1.1").To4(), tcpSYN)))
	binary.BigEndian.PutUint16(vlanPayload[0:2], 10)
	binary.BigEndian.PutUint16(vlanPayload[2:4], 0x0800)
	copy(vlanPayload[4:], wrapIPv4(6, srcIP, net.ParseIP("1.1.1.1").To4(), tcpSYN))
	writePkt(wrapEth(0x8100, vlanPayload), 1)

	// Packet 3: PPPoE + TLS ClientHello SNI=dns.google
	chDoH := buildTLSClientHello("dns.google")
	ipDoH := wrapIPv4(6, srcIP, net.ParseIP("8.8.8.8").To4(), wrapTCP(55002, 443, 0x18, chDoH))
	pppoe := make([]byte, 8+len(ipDoH))
	pppoe[0] = 0x11
	pppoe[1] = 0x00
	binary.BigEndian.PutUint16(pppoe[4:6], uint16(len(ipDoH)+2))
	binary.BigEndian.PutUint16(pppoe[6:8], 0x0021)
	copy(pppoe[8:], ipDoH)
	writePkt(wrapEth(0x8864, pppoe), 2)

	// Packet 4: Plain Ethernet + TLS ClientHello SNI=seen-in-adguard.example
	chSeen := buildTLSClientHello("seen-in-adguard.example")
	writePkt(wrapEth(0x0800, wrapIPv4(6, srcIP, net.ParseIP("93.184.216.34").To4(), wrapTCP(55003, 443, 0x18, chSeen))), 3)

	return buf.Bytes()
}

func BuildSyntheticPCAPNG(ts time.Time) []byte {
	var buf bytes.Buffer
	// Section Header Block (total 28 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x0a0d0d0a))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(28))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x1a2b3c4d))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, int64(-1))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(28))

	// Interface Description Block (linkTypeRawIP101 = 101, total 20 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x00000001))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(20))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(linkTypeRawIP101))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(65535))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(20))

	// Enhanced Packet Block with IPv6 + TCP:443 TLS SNI
	src6 := net.ParseIP("2001:db8::10").To16()
	dst6 := net.ParseIP("2001:db8::99").To16()
	pkt := wrapIPv6(6, src6, dst6, wrapTCP(51234, 443, 0x18, buildTLSClientHello("ipv6-app.example.net")))
	paddedLen := (len(pkt) + 3) &^ 3
	blockLen := uint32(32 + paddedLen)

	us := uint64(ts.UnixMicro())
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x00000006))
	_ = binary.Write(&buf, binary.LittleEndian, blockLen)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // interface 0
	_ = binary.Write(&buf, binary.LittleEndian, uint32(us>>32))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(us&0xffffffff))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pkt)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pkt)))
	buf.Write(pkt)
	for i := len(pkt); i < paddedLen; i++ {
		buf.WriteByte(0)
	}
	_ = binary.Write(&buf, binary.LittleEndian, blockLen)

	return buf.Bytes()
}

func TestParseCapture_PCAPAndPCAPNG(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	res, err := ParseCapture(BuildSyntheticPCAP(now))
	if err != nil {
		t.Fatalf("ParseCapture(pcap) error: %v", err)
	}
	if res.Format != "pcap" || res.PacketCount != 4 || len(res.Observations) != 4 {
		t.Fatalf("unexpected pcap parse result: %+v", res)
	}
	if res.Observations[0].FindingType != "hardcoded_dns" || res.Observations[0].Hostname != "telemetry.example.com" {
		t.Fatalf("unexpected obs[0]: %+v", res.Observations[0])
	}
	if res.Observations[1].FindingType != "dot_853" || res.Observations[1].DstPort != 853 {
		t.Fatalf("unexpected obs[1]: %+v", res.Observations[1])
	}
	if res.Observations[2].FindingType != "tls_sni" || res.Observations[2].Hostname != "dns.google" {
		t.Fatalf("unexpected obs[2]: %+v", res.Observations[2])
	}

	ngTS := now.Add(123456 * time.Microsecond)
	ngRes, err := ParseCapture(BuildSyntheticPCAPNG(ngTS))
	if err != nil {
		t.Fatalf("ParseCapture(pcapng) error: %v", err)
	}
	if ngRes.Format != "pcapng" || ngRes.PacketCount != 1 || len(ngRes.Observations) != 1 {
		t.Fatalf("unexpected pcapng result: %+v", ngRes)
	}
	if ngRes.Observations[0].Hostname != "ipv6-app.example.net" {
		t.Fatalf("expected IPv6 SNI ipv6-app.example.net, got %+v", ngRes.Observations[0])
	}
	if !ngRes.Observations[0].Timestamp.Equal(ngTS) {
		t.Fatalf("expected exact pcapng microsecond timestamp %s, got %s", ngTS, ngRes.Observations[0].Timestamp)
	}

	// Non-DNS binary bytes on UDP/53 should produce empty Hostname rather than binary garbage
	binDNS := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		4, 0x00, 0xff, 0x01, 0x07, 0,
		0x00, 0x01, 0x00, 0x01,
	}
	if got := extractDNSQName(binDNS); got != "" {
		t.Fatalf("expected empty QNAME for binary label bytes, got %q", got)
	}

	// Malformed inputs must fail cleanly without panicking
	if _, err := ParseCapture([]byte("not-a-pcap")); err == nil {
		t.Fatal("expected error for invalid magic")
	}
	if _, err := ParseCapture([]byte{0xd4, 0xc3, 0xb2, 0xa1}); err == nil {
		t.Fatal("expected error for truncated header")
	}
}

func buildFritzBoxModifiedPCAP(ts time.Time, order binary.ByteOrder, linkType uint32, packets [][]byte) []byte {
	var buf bytes.Buffer
	// Modified PCAP global header (24 bytes)
	_ = binary.Write(&buf, order, uint32(0xa1b2cd34))
	_ = binary.Write(&buf, order, uint16(2))
	_ = binary.Write(&buf, order, uint16(4))
	_ = binary.Write(&buf, order, int32(0))
	_ = binary.Write(&buf, order, uint32(0))
	_ = binary.Write(&buf, order, uint32(262144))
	_ = binary.Write(&buf, order, linkType)

	for i, pkt := range packets {
		// 24-byte pcaprec_modified_hdr: standard 16B + ifindex(4) + protocol(2) + pkt_type(1) + pad(1)
		_ = binary.Write(&buf, order, uint32(ts.Unix())+uint32(i))
		_ = binary.Write(&buf, order, uint32(500000))
		_ = binary.Write(&buf, order, uint32(len(pkt)))
		_ = binary.Write(&buf, order, uint32(len(pkt)))
		_ = binary.Write(&buf, order, uint32(i+1))    // ifindex
		_ = binary.Write(&buf, order, uint16(0x0800)) // protocol
		buf.WriteByte(0x00)                           // pkt_type
		buf.WriteByte(0x00)                           // pad
		buf.Write(pkt)
	}
	return buf.Bytes()
}

func TestParseCapture_FritzBoxModifiedPCAP(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	srcIP := net.ParseIP("192.168.178.42").To4()

	// 1) Little-endian (0xa1b2cd34) Ethernet capture with DNS UDP:53, DoT TCP:853, TLS SNI
	ethPackets := [][]byte{
		wrapEth(0x0800, wrapIPv4(17, srcIP, net.ParseIP("8.8.8.8").To4(), wrapUDP(55000, 53, buildDNSQuery("fritz-dns.example.org")))),
		wrapEth(0x0800, wrapIPv4(6, srcIP, net.ParseIP("1.1.1.1").To4(), wrapTCP(55001, 853, 0x02, nil))),
		wrapEth(0x0800, wrapIPv4(6, srcIP, net.ParseIP("9.9.9.9").To4(), wrapTCP(55002, 443, 0x18, buildTLSClientHello("dns9.quad9.net")))),
	}
	leData := buildFritzBoxModifiedPCAP(now, binary.LittleEndian, linkTypeEthernet, ethPackets)
	res, err := ParseCapture(leData)
	if err != nil {
		t.Fatalf("ParseCapture(fritzbox LE) error: %v", err)
	}
	if res.Format != "pcap-modified" || res.PacketCount != 3 || len(res.Observations) != 3 {
		t.Fatalf("unexpected fritzbox LE parse result: %+v", res)
	}
	if res.Observations[0].FindingType != "hardcoded_dns" || res.Observations[0].Hostname != "fritz-dns.example.org" {
		t.Fatalf("unexpected obs[0]: %+v", res.Observations[0])
	}
	if res.Observations[1].FindingType != "dot_853" || res.Observations[1].DstPort != 853 {
		t.Fatalf("unexpected obs[1]: %+v", res.Observations[1])
	}
	if res.Observations[2].FindingType != "tls_sni" || res.Observations[2].Hostname != "dns9.quad9.net" {
		t.Fatalf("unexpected obs[2]: %+v", res.Observations[2])
	}
	expectedFirstTS := now.Add(500 * time.Millisecond)
	if !res.Observations[0].Timestamp.Equal(expectedFirstTS) {
		t.Fatalf("expected timestamp %s, got %s", expectedFirstTS, res.Observations[0].Timestamp)
	}

	// 2) Big-endian (0x34cdb2a1) Raw IP capture
	rawIP := wrapIPv4(6, srcIP, net.ParseIP("8.8.4.4").To4(), wrapTCP(55003, 443, 0x18, buildTLSClientHello("dns.google")))
	beData := buildFritzBoxModifiedPCAP(now, binary.BigEndian, linkTypeRawIP101, [][]byte{rawIP})
	beRes, err := ParseCapture(beData)
	if err != nil {
		t.Fatalf("ParseCapture(fritzbox BE) error: %v", err)
	}
	if beRes.Format != "pcap-modified" || beRes.PacketCount != 1 || len(beRes.Observations) != 1 {
		t.Fatalf("unexpected fritzbox BE parse result: %+v", beRes)
	}
	if beRes.Observations[0].Hostname != "dns.google" {
		t.Fatalf("expected dns.google SNI in BE capture, got %+v", beRes.Observations[0])
	}

	// 3) PPP link-layer (HDLC-framed 0xff 0x03 0x00 0x21 and compressed 0x21)
	pppHDLC := append([]byte{0xff, 0x03, 0x00, 0x21}, wrapIPv4(17, srcIP, net.ParseIP("9.9.9.9").To4(), wrapUDP(55004, 53, buildDNSQuery("ppp-hdlc.example.net")))...)
	pppCompact := append([]byte{0x21}, wrapIPv4(6, srcIP, net.ParseIP("1.1.1.1").To4(), wrapTCP(55005, 853, 0x02, nil))...)
	pppData := buildFritzBoxModifiedPCAP(now, binary.LittleEndian, linkTypePPP, [][]byte{pppHDLC, pppCompact})
	pppRes, err := ParseCapture(pppData)
	if err != nil {
		t.Fatalf("ParseCapture(PPP) error: %v", err)
	}
	if pppRes.PacketCount != 2 || len(pppRes.Observations) != 2 {
		t.Fatalf("expected 2 PPP observations, got %+v", pppRes)
	}
	if pppRes.Observations[0].Hostname != "ppp-hdlc.example.net" || pppRes.Observations[1].FindingType != "dot_853" {
		t.Fatalf("unexpected PPP observations: %+v", pppRes.Observations)
	}

	// 4) Truncated modified packet header (< 24 bytes) warns cleanly without error
	trunc := append(leData[:24:24], make([]byte, 20)...)
	truncRes, err := ParseCapture(trunc)
	if err != nil {
		t.Fatalf("ParseCapture(truncated modified pkt hdr) unexpected error: %v", err)
	}
	if truncRes.PacketCount != 0 || len(truncRes.Warnings) == 0 {
		t.Fatalf("expected warning on truncated 20-byte modified packet header, got %+v", truncRes)
	}

	// 5) End-to-end Inspector.Inspect with modified FRITZ!Box capture
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fritz.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	ins := NewInspector(st, tracker.NewCategorizer(tracker.DefaultRules()), nil)
	detail, err := ins.Inspect(ctx, "fritzbox-modified.eth", leData, map[string]bool{"192.168.178.121": true})
	if err != nil {
		t.Fatalf("Inspect(fritzbox modified) error: %v", err)
	}
	if detail.Inspection.FileFormat != "pcap-modified" || detail.Inspection.PacketCount != 3 || detail.Inspection.BypassCount != 2 {
		t.Fatalf("unexpected Inspector result for modified pcap: %+v", detail.Inspection)
	}
}

func TestInspectorCrossReferenceWithAdGuard(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "pcap.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	now := time.Now().UTC().Truncate(time.Second)
	_, err = st.InsertTrackerEvents(ctx, []store.TrackerEvent{
		{
			DedupHash: "seen-1",
			QueriedAt: now.Add(-5 * time.Minute),
			ClientIP:  "192.168.178.42",
			Domain:    "seen-in-adguard.example",
			QueryType: "A",
			Category:  "unclassified",
		},
	})
	if err != nil {
		t.Fatalf("InsertTrackerEvents(): %v", err)
	}

	ins := NewInspector(st, tracker.NewCategorizer(tracker.DefaultRules()), nil)
	detail, err := ins.Inspect(ctx, "fritzbox-wan.eth", BuildSyntheticPCAP(now), map[string]bool{"192.168.178.2": true})
	if err != nil {
		t.Fatalf("Inspect() error: %v", err)
	}
	if detail.Inspection.TotalFindings != 4 {
		t.Fatalf("expected 4 findings, got %d", detail.Inspection.TotalFindings)
	}
	// hardcoded_dns -> 8.8.8.8 (bypass), dot_853 -> 1.1.1.1 (bypass), doh_sni dns.google (bypass), seen-in-adguard.example (not bypass)
	if detail.Inspection.BypassCount != 3 {
		t.Fatalf("expected BypassCount=3, got %d (%+v)", detail.Inspection.BypassCount, detail.Findings)
	}

	for _, f := range detail.Findings {
		if f.Hostname == "seen-in-adguard.example" {
			if !f.SeenInAdGuard || f.BypassSuspected {
				t.Fatalf("seen-in-adguard.example should be marked seen and not suspected bypass: %+v", f)
			}
		}
		if f.Hostname == "dns.google" {
			if f.FindingType != "doh_sni" || !f.BypassSuspected {
				t.Fatalf("dns.google should be promoted to doh_sni bypass: %+v", f)
			}
		}
	}
}

func wrapEth(etherType uint16, payload []byte) []byte {
	pkt := make([]byte, 14+len(payload))
	binary.BigEndian.PutUint16(pkt[12:14], etherType)
	copy(pkt[14:], payload)
	return pkt
}

func wrapIPv4(proto uint8, src, dst []byte, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = proto
	copy(pkt[12:16], src)
	copy(pkt[16:20], dst)
	copy(pkt[20:], payload)
	return pkt
}

func wrapIPv6(nextHdr uint8, src, dst []byte, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = nextHdr
	pkt[7] = 64
	copy(pkt[8:24], src)
	copy(pkt[24:40], dst)
	copy(pkt[40:], payload)
	return pkt
}

func wrapUDP(srcPort, dstPort uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(pkt[0:2], srcPort)
	binary.BigEndian.PutUint16(pkt[2:4], dstPort)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(pkt)))
	copy(pkt[8:], payload)
	return pkt
}

func wrapTCP(srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(pkt[0:2], srcPort)
	binary.BigEndian.PutUint16(pkt[2:4], dstPort)
	pkt[12] = 0x50 // 20-byte header
	pkt[13] = flags
	copy(pkt[20:], payload)
	return pkt
}

func buildDNSQuery(domain string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01}) // QTYPE=A, QCLASS=IN
	return buf.Bytes()
}

func buildTLSClientHello(sni string) []byte {
	// server_name extension (0x0000)
	sniBytes := []byte(sni)
	var ext bytes.Buffer
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)+5))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)+3))
	ext.WriteByte(0x00) // host_name
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)))
	ext.Write(sniBytes)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0)              // session id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher suites
	body.Write([]byte{0x01, 0x00}) // compression methods
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hsLen := body.Len()
	hs.WriteByte(byte(hsLen >> 16))
	hs.WriteByte(byte(hsLen >> 8))
	hs.WriteByte(byte(hsLen))
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(0x16)            // Handshake
	rec.Write([]byte{0x03, 0x01})  // TLS 1.0 record version
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}
