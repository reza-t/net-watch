package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	maxPackets        = 250000
	maxPacketBytes    = 262144
	linkTypeNull      = 0
	linkTypeEthernet  = 1
	linkTypePPP       = 9
	linkTypeRawIP12   = 12
	linkTypePPPSerial = 50
	linkTypeRawIP101  = 101
	linkTypeLoop      = 108
	linkTypeLinuxSLL  = 113
	linkTypeSLL2      = 276
)

// PacketObservation represents metadata extracted from a single packet without retaining raw payloads.
type PacketObservation struct {
	Timestamp   time.Time
	SrcIP       string
	DstIP       string
	DstPort     int
	Protocol    string // "UDP" or "TCP"
	Hostname    string // DNS QNAME or TLS SNI
	FindingType string // "hardcoded_dns", "dot_853", "tls_sni"
}

// ParseResult holds capture metadata and extracted packet observations.
type ParseResult struct {
	Format       string
	PacketCount  int
	CaptureStart time.Time
	CaptureEnd   time.Time
	Warnings     []string
	Observations []PacketObservation
}

// ParseCapture parses a .pcap or .pcapng byte buffer in pure Go and extracts DNS/DoT/TLS-SNI metadata.
func ParseCapture(data []byte) (*ParseResult, error) {
	if len(data) < 24 {
		return nil, errors.New("capture file is too small to contain a valid pcap or pcapng header")
	}

	magicLE := binary.LittleEndian.Uint32(data[0:4])
	switch magicLE {
	case 0xa1b2c3d4:
		return parseClassicPCAP(data, binary.LittleEndian, false, 16, "pcap")
	case 0xd4c3b2a1:
		return parseClassicPCAP(data, binary.BigEndian, false, 16, "pcap")
	case 0xa1b23c4d:
		return parseClassicPCAP(data, binary.LittleEndian, true, 16, "pcap")
	case 0x4d3cb2a1:
		return parseClassicPCAP(data, binary.BigEndian, true, 16, "pcap")
	case 0xa1b2cd34:
		// AVM FRITZ!Box / Alexey Kuznetsov modified libpcap (LE): 24-byte per-packet header.
		return parseClassicPCAP(data, binary.LittleEndian, false, 24, "pcap-modified")
	case 0x34cdb2a1:
		// AVM FRITZ!Box / Alexey Kuznetsov modified libpcap (BE): 24-byte per-packet header.
		return parseClassicPCAP(data, binary.BigEndian, false, 24, "pcap-modified")
	case 0x0a0d0d0a:
		return parsePCAPNG(data)
	default:
		return nil, fmt.Errorf("unrecognized capture file magic 0x%08x (expected .pcap, FRITZ!Box modified .pcap/.eth, or .pcapng)", magicLE)
	}
}

func parseClassicPCAP(data []byte, order binary.ByteOrder, nano bool, pktHdrLen int, format string) (*ParseResult, error) {
	if len(data) < 24 {
		return nil, errors.New("truncated pcap global header")
	}
	linkType := order.Uint32(data[20:24]) & 0x0fffffff

	res := &ParseResult{
		Format: format,
	}
	if !isSupportedLinkType(linkType) {
		res.Warnings = append(res.Warnings, fmt.Sprintf("unsupported capture link-layer type %d; no packets decoded", linkType))
	}

	offset := 24
	for offset < len(data) {
		if len(data)-offset < pktHdrLen {
			res.Warnings = append(res.Warnings, "capture ended with truncated packet header")
			break
		}
		if res.PacketCount >= maxPackets {
			res.Warnings = append(res.Warnings, fmt.Sprintf("reached packet analysis cap (%d packets)", maxPackets))
			break
		}

		tsSec := order.Uint32(data[offset : offset+4])
		tsSub := order.Uint32(data[offset+4 : offset+8])
		inclLen := int(order.Uint32(data[offset+8 : offset+12]))
		offset += pktHdrLen

		if inclLen < 0 || inclLen > maxPacketBytes {
			res.Warnings = append(res.Warnings, fmt.Sprintf("invalid packet length %d; stopped parsing", inclLen))
			break
		}
		if len(data)-offset < inclLen {
			res.Warnings = append(res.Warnings, "capture ended mid-packet (truncated packet body)")
			break
		}

		pkt := data[offset : offset+inclLen]
		offset += inclLen

		var ts time.Time
		if tsSec > 0 {
			nsec := int64(tsSub)
			if !nano {
				nsec *= 1000
			}
			ts = time.Unix(int64(tsSec), nsec).UTC()
			res.recordTimestamp(ts)
		}
		res.PacketCount++

		if obs, ok := inspectPacket(pkt, linkType, ts); ok {
			res.Observations = append(res.Observations, obs)
		}
	}

	return res, nil
}

func parsePCAPNG(data []byte) (*ParseResult, error) {
	type ifaceInfo struct {
		linkType uint32
		tsResol  uint8
	}

	res := &ParseResult{
		Format: "pcapng",
	}

	var order binary.ByteOrder = binary.LittleEndian
	var ifaces []ifaceInfo
	offset := 0

	for offset < len(data) {
		if len(data)-offset < 12 {
			res.Warnings = append(res.Warnings, "pcapng ended with truncated block header")
			break
		}

		// Peek SHB magic (0x0a0d0d0a is palindromic)
		blockType := order.Uint32(data[offset : offset+4])
		if blockType == 0x0a0d0d0a {
			if len(data)-offset < 28 {
				return nil, errors.New("truncated pcapng section header block")
			}
			byteOrderMagic := binary.LittleEndian.Uint32(data[offset+8 : offset+12])
			switch byteOrderMagic {
			case 0x1a2b3c4d:
				order = binary.LittleEndian
			case 0x4d3c2b1a:
				order = binary.BigEndian
			default:
				return nil, fmt.Errorf("invalid pcapng byte-order magic 0x%08x", byteOrderMagic)
			}
			ifaces = nil
		}

		blockType = order.Uint32(data[offset : offset+4])
		blockLen := int(order.Uint32(data[offset+4 : offset+8]))
		if blockLen < 12 || blockLen%4 != 0 || len(data)-offset < blockLen {
			res.Warnings = append(res.Warnings, "encountered malformed or truncated pcapng block; stopped parsing")
			break
		}

		// Verify trailing block length matches leading block length when within bounds.
		trailingLen := int(order.Uint32(data[offset+blockLen-4 : offset+blockLen]))
		if trailingLen != blockLen {
			res.Warnings = append(res.Warnings, "pcapng block length mismatch; stopped parsing")
			break
		}

		body := data[offset+8 : offset+blockLen-4]
		offset += blockLen

		switch blockType {
		case 0x00000001: // Interface Description Block
			if len(body) < 8 {
				continue
			}
			lt := uint32(order.Uint16(body[0:2]))
			tsResol := uint8(6) // default 10^-6 s (microseconds)
			if len(body) > 8 {
				tsResol = parseIDBTsResol(body[8:], order, tsResol)
			}
			ifaces = append(ifaces, ifaceInfo{linkType: lt, tsResol: tsResol})

		case 0x00000006: // Enhanced Packet Block
			if res.PacketCount >= maxPackets {
				res.Warnings = append(res.Warnings, fmt.Sprintf("reached packet analysis cap (%d packets)", maxPackets))
				return res, nil
			}
			if len(body) < 20 {
				continue
			}
			ifaceID := int(order.Uint32(body[0:4]))
			tsHigh := uint64(order.Uint32(body[4:8]))
			tsLow := uint64(order.Uint32(body[8:12]))
			capLen := int(order.Uint32(body[12:16]))
			if capLen < 0 || capLen > maxPacketBytes || len(body)-20 < capLen {
				continue
			}
			if ifaceID < 0 || ifaceID >= len(ifaces) {
				continue
			}
			iface := ifaces[ifaceID]
			pkt := body[20 : 20+capLen]

			rawTicks := (tsHigh << 32) | tsLow
			var ts time.Time
			if rawTicks > 0 {
				ts = decodePCAPNGTimestamp(rawTicks, iface.tsResol)
				res.recordTimestamp(ts)
			}
			res.PacketCount++

			if obs, ok := inspectPacket(pkt, iface.linkType, ts); ok {
				res.Observations = append(res.Observations, obs)
			}

		case 0x00000003: // Simple Packet Block
			if res.PacketCount >= maxPackets {
				res.Warnings = append(res.Warnings, fmt.Sprintf("reached packet analysis cap (%d packets)", maxPackets))
				return res, nil
			}
			if len(body) < 4 || len(ifaces) == 0 {
				continue
			}
			pkt := body[4:]
			if len(pkt) > maxPacketBytes {
				pkt = pkt[:maxPacketBytes]
			}
			res.PacketCount++
			if obs, ok := inspectPacket(pkt, ifaces[0].linkType, time.Time{}); ok {
				res.Observations = append(res.Observations, obs)
			}
		}
	}

	return res, nil
}

func parseIDBTsResol(opts []byte, order binary.ByteOrder, fallback uint8) uint8 {
	i := 0
	for i+4 <= len(opts) {
		code := order.Uint16(opts[i : i+2])
		optLen := int(order.Uint16(opts[i+2 : i+4]))
		i += 4
		if code == 0 {
			break
		}
		if i+optLen > len(opts) {
			break
		}
		if code == 9 && optLen >= 1 {
			return opts[i]
		}
		padded := (optLen + 3) &^ 3
		i += padded
	}
	return fallback
}

func decodePCAPNGTimestamp(rawTicks uint64, tsResol uint8) time.Time {
	if tsResol&0x80 == 0 {
		exp := tsResol
		if exp <= 9 {
			var ticksPerSec uint64 = 1
			for k := uint8(0); k < exp; k++ {
				ticksPerSec *= 10
			}
			sec := rawTicks / ticksPerSec
			rem := rawTicks % ticksPerSec
			nsMult := uint64(1_000_000_000) / ticksPerSec
			return time.Unix(int64(sec), int64(rem*nsMult)).UTC()
		}
		// Sub-nanosecond decimal resolution (exp > 9)
		var div uint64 = 1
		for k := uint8(9); k < exp && k < 18; k++ {
			div *= 10
		}
		totalNs := rawTicks / div
		return time.Unix(int64(totalNs/1_000_000_000), int64(totalNs%1_000_000_000)).UTC()
	}

	// Binary resolution 2^-exp seconds
	exp := tsResol & 0x7f
	if exp < 64 {
		sec := rawTicks >> exp
		mask := (uint64(1) << exp) - 1
		frac := rawTicks & mask
		nsec := (frac * 1_000_000_000) >> exp
		return time.Unix(int64(sec), int64(nsec)).UTC()
	}
	return time.Time{}
}

func (r *ParseResult) recordTimestamp(ts time.Time) {
	if ts.IsZero() {
		return
	}
	if r.CaptureStart.IsZero() || ts.Before(r.CaptureStart) {
		r.CaptureStart = ts
	}
	if r.CaptureEnd.IsZero() || ts.After(r.CaptureEnd) {
		r.CaptureEnd = ts
	}
}

func inspectPacket(pkt []byte, linkType uint32, ts time.Time) (PacketObservation, bool) {
	l3Payload, ipVersion := extractNetworkLayer(pkt, linkType)
	if len(l3Payload) == 0 {
		return PacketObservation{}, false
	}

	var srcIP, dstIP string
	var protoNum uint8
	var l4Payload []byte

	switch ipVersion {
	case 4:
		if len(l3Payload) < 20 {
			return PacketObservation{}, false
		}
		ver := l3Payload[0] >> 4
		ihl := int(l3Payload[0]&0x0f) * 4
		if ver != 4 || ihl < 20 || len(l3Payload) < ihl {
			return PacketObservation{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(l3Payload[2:4]))
		if totalLen >= ihl && totalLen <= len(l3Payload) {
			l3Payload = l3Payload[:totalLen]
		}
		protoNum = l3Payload[9]
		sAddr, _ := netip.AddrFromSlice(l3Payload[12:16])
		dAddr, _ := netip.AddrFromSlice(l3Payload[16:20])
		srcIP = sAddr.String()
		dstIP = dAddr.String()
		l4Payload = l3Payload[ihl:]

	case 6:
		if len(l3Payload) < 40 || (l3Payload[0]>>4) != 6 {
			return PacketObservation{}, false
		}
		payloadLen := int(binary.BigEndian.Uint16(l3Payload[4:6]))
		if 40+payloadLen <= len(l3Payload) {
			l3Payload = l3Payload[:40+payloadLen]
		}
		sAddr, _ := netip.AddrFromSlice(l3Payload[8:24])
		dAddr, _ := netip.AddrFromSlice(l3Payload[24:40])
		srcIP = sAddr.String()
		dstIP = dAddr.String()
		nextHdr := l3Payload[6]
		rest := l3Payload[40:]
		var ok bool
		protoNum, l4Payload, ok = walkIPv6Extensions(nextHdr, rest)
		if !ok {
			return PacketObservation{}, false
		}

	default:
		return PacketObservation{}, false
	}

	switch protoNum {
	case 17: // UDP
		if len(l4Payload) < 8 {
			return PacketObservation{}, false
		}
		dstPort := int(binary.BigEndian.Uint16(l4Payload[2:4]))
		app := l4Payload[8:]
		if dstPort == 53 {
			qname := extractDNSQName(app)
			return PacketObservation{
				Timestamp:   ts,
				SrcIP:       srcIP,
				DstIP:       dstIP,
				DstPort:     53,
				Protocol:    "UDP",
				Hostname:    qname,
				FindingType: "hardcoded_dns",
			}, true
		}
		if dstPort == 853 {
			return PacketObservation{
				Timestamp:   ts,
				SrcIP:       srcIP,
				DstIP:       dstIP,
				DstPort:     853,
				Protocol:    "UDP",
				FindingType: "dot_853",
			}, true
		}

	case 6: // TCP
		if len(l4Payload) < 20 {
			return PacketObservation{}, false
		}
		dstPort := int(binary.BigEndian.Uint16(l4Payload[2:4]))
		dataOffset := int(l4Payload[12]>>4) * 4
		if dataOffset < 20 || dataOffset > len(l4Payload) {
			return PacketObservation{}, false
		}
		app := l4Payload[dataOffset:]
		if dstPort == 53 {
			qname := ""
			if len(app) > 2 {
				tcpDNSLen := int(binary.BigEndian.Uint16(app[0:2]))
				if tcpDNSLen > 0 && 2+tcpDNSLen <= len(app) {
					qname = extractDNSQName(app[2 : 2+tcpDNSLen])
				} else {
					qname = extractDNSQName(app[2:])
				}
			}
			// Only emit TCP/53 finding if it carries a DNS payload or SYN flag is set.
			flags := l4Payload[13]
			if qname != "" || (flags&0x02) != 0 {
				return PacketObservation{
					Timestamp:   ts,
					SrcIP:       srcIP,
					DstIP:       dstIP,
					DstPort:     53,
					Protocol:    "TCP",
					Hostname:    qname,
					FindingType: "hardcoded_dns",
				}, true
			}
			return PacketObservation{}, false
		}
		if dstPort == 853 {
			flags := l4Payload[13]
			sni := extractTLSSNI(app)
			if sni != "" || (flags&0x02) != 0 {
				return PacketObservation{
					Timestamp:   ts,
					SrcIP:       srcIP,
					DstIP:       dstIP,
					DstPort:     853,
					Protocol:    "TCP",
					Hostname:    sni,
					FindingType: "dot_853",
				}, true
			}
			return PacketObservation{}, false
		}
		if len(app) > 5 {
			if sni := extractTLSSNI(app); sni != "" {
				return PacketObservation{
					Timestamp:   ts,
					SrcIP:       srcIP,
					DstIP:       dstIP,
					DstPort:     dstPort,
					Protocol:    "TCP",
					Hostname:    sni,
					FindingType: "tls_sni",
				}, true
			}
		}
	}

	return PacketObservation{}, false
}

func isSupportedLinkType(linkType uint32) bool {
	switch linkType {
	case linkTypeNull, linkTypeEthernet, linkTypePPP, linkTypeRawIP12, linkTypePPPSerial, linkTypeRawIP101, linkTypeLoop, linkTypeLinuxSLL, linkTypeSLL2:
		return true
	default:
		return false
	}
}

func extractNetworkLayer(pkt []byte, linkType uint32) ([]byte, int) {
	switch linkType {
	case linkTypeEthernet:
		if len(pkt) < 14 {
			return nil, 0
		}
		etherType := binary.BigEndian.Uint16(pkt[12:14])
		off := 14
		// Peel up to 2 802.1Q / 802.1ad VLAN tags
		for i := 0; i < 2 && (etherType == 0x8100 || etherType == 0x88a8); i++ {
			if len(pkt) < off+4 {
				return nil, 0
			}
			etherType = binary.BigEndian.Uint16(pkt[off+2 : off+4])
			off += 4
		}
		return unwrapEtherType(pkt[off:], etherType)

	case linkTypePPP, linkTypePPPSerial:
		off := 0
		if len(pkt) >= 2 && pkt[0] == 0xff && pkt[1] == 0x03 {
			off = 2
		}
		if len(pkt) <= off {
			return nil, 0
		}
		if pkt[off]&0x01 == 1 {
			switch pkt[off] {
			case 0x21:
				return pkt[off+1:], 4
			case 0x57:
				return pkt[off+1:], 6
			}
			return nil, 0
		}
		if len(pkt) < off+2 {
			return nil, 0
		}
		proto := binary.BigEndian.Uint16(pkt[off : off+2])
		switch proto {
		case 0x0021:
			return pkt[off+2:], 4
		case 0x0057:
			return pkt[off+2:], 6
		}
		return nil, 0

	case linkTypeNull, linkTypeLoop:
		if len(pkt) < 4 {
			return nil, 0
		}
		fam := binary.LittleEndian.Uint32(pkt[0:4])
		if fam == 2 {
			return pkt[4:], 4
		}
		if fam == 24 || fam == 28 || fam == 30 {
			return pkt[4:], 6
		}
		// Fallback check big-endian
		famBE := binary.BigEndian.Uint32(pkt[0:4])
		if famBE == 2 {
			return pkt[4:], 4
		}
		return nil, 0

	case linkTypeRawIP12, linkTypeRawIP101:
		if len(pkt) < 1 {
			return nil, 0
		}
		ver := pkt[0] >> 4
		if ver == 4 || ver == 6 {
			return pkt, int(ver)
		}
		return nil, 0

	case linkTypeLinuxSLL:
		if len(pkt) < 16 {
			return nil, 0
		}
		etherType := binary.BigEndian.Uint16(pkt[14:16])
		return unwrapEtherType(pkt[16:], etherType)

	case linkTypeSLL2:
		if len(pkt) < 20 {
			return nil, 0
		}
		etherType := binary.BigEndian.Uint16(pkt[0:2])
		return unwrapEtherType(pkt[20:], etherType)

	default:
		return nil, 0
	}
}

func unwrapEtherType(payload []byte, etherType uint16) ([]byte, int) {
	switch etherType {
	case 0x0800:
		return payload, 4
	case 0x86dd:
		return payload, 6
	case 0x8864: // PPPoE Session (common on FRITZ!Box DSL/WAN captures)
		if len(payload) < 8 {
			return nil, 0
		}
		pppProto := binary.BigEndian.Uint16(payload[6:8])
		switch pppProto {
		case 0x0021:
			return payload[8:], 4
		case 0x0057:
			return payload[8:], 6
		}
	}
	return nil, 0
}

func walkIPv6Extensions(nextHdr uint8, data []byte) (uint8, []byte, bool) {
	for i := 0; i < 8; i++ {
		switch nextHdr {
		case 6, 17:
			return nextHdr, data, true
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(data) < 2 {
				return 0, nil, false
			}
			extLen := (int(data[1]) + 1) * 8
			if extLen > len(data) {
				return 0, nil, false
			}
			nextHdr = data[0]
			data = data[extLen:]
		case 44: // Fragment header (fixed 8 bytes)
			if len(data) < 8 {
				return 0, nil, false
			}
			nextHdr = data[0]
			data = data[8:]
		default:
			return nextHdr, data, true
		}
	}
	return 0, nil, false
}

// extractDNSQName safely extracts the first QNAME from a DNS message payload.
func extractDNSQName(msg []byte) string {
	if len(msg) < 13 {
		return ""
	}
	// Only inspect DNS queries (QR bit == 0) with >= 1 question
	if (msg[2] & 0x80) != 0 {
		return ""
	}
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return ""
	}

	idx := 12
	var labels []string
	jumps := 0
	for idx < len(msg) && jumps < 10 {
		l := int(msg[idx])
		if l == 0 {
			break
		}
		if (l & 0xc0) == 0xc0 {
			if idx+1 >= len(msg) {
				return ""
			}
			ptr := int(binary.BigEndian.Uint16(msg[idx:idx+2]) & 0x3fff)
			if ptr >= len(msg) || ptr < 12 {
				return ""
			}
			idx = ptr
			jumps++
			continue
		}
		if (l & 0xc0) != 0 {
			return ""
		}
		idx++
		if idx+l > len(msg) || len(labels) > 64 {
			return ""
		}
		lblBytes := msg[idx : idx+l]
		if !isValidHostnameLabel(lblBytes) {
			return ""
		}
		labels = append(labels, strings.ToLower(string(lblBytes)))
		idx += l
	}
	joined := strings.Join(labels, ".")
	if len(joined) > 253 {
		return ""
	}
	return joined
}

func isValidHostnameLabel(b []byte) bool {
	if len(b) == 0 || len(b) > 63 {
		return false
	}
	for _, ch := range b {
		isOK := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
		if !isOK {
			return false
		}
	}
	return true
}

func isValidHostnameString(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isOK := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_'
		if !isOK {
			return false
		}
	}
	return true
}

// extractTLSSNI parses a TLS ClientHello record to extract the SNI server_name hostname.
func extractTLSSNI(payload []byte) string {
	// TLS Record Header (5 bytes): ContentType=0x16 (Handshake), Version, Length
	if len(payload) < 5+4+2+32+1 {
		return ""
	}
	if payload[0] != 0x16 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen < 4 || 5+recLen > len(payload) {
		// Allow truncated TCP segment if buffer has enough handshake bytes
		recLen = len(payload) - 5
	}
	hs := payload[5 : 5+recLen]
	if len(hs) < 4 || hs[0] != 0x01 { // HandshakeType == ClientHello
		return ""
	}

	pos := 4
	if pos+2+32+1 > len(hs) {
		return ""
	}
	pos += 2 + 32 // legacy_version + random

	// Session ID
	sessLen := int(hs[pos])
	pos++
	if pos+sessLen+2 > len(hs) {
		return ""
	}
	pos += sessLen

	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+csLen+1 > len(hs) {
		return ""
	}
	pos += csLen

	// Compression methods
	compLen := int(hs[pos])
	pos++
	if pos+compLen+2 > len(hs) {
		return ""
	}
	pos += compLen

	// Extensions length
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(hs) {
		extEnd = len(hs)
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 { // server_name extension
			extData := hs[pos : pos+extLen]
			if len(extData) < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+listLen > len(extData) {
				listLen = len(extData) - 2
			}
			p := 2
			for p+3 <= 2+listLen {
				nameType := extData[p]
				nameLen := int(binary.BigEndian.Uint16(extData[p+1 : p+3]))
				p += 3
				if p+nameLen > 2+listLen {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 {
					sni := strings.ToLower(strings.TrimSuffix(string(extData[p:p+nameLen]), "."))
					if !isValidHostnameString(sni) {
						return ""
					}
					return sni
				}
				p += nameLen
			}
			return ""
		}
		pos += extLen
	}
	return ""
}
