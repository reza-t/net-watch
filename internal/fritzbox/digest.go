package fritzbox

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

type digestChallenge struct {
	Realm     string
	Nonce     string
	Qop       string
	Opaque    string
	Algorithm string
}

func parseDigestChallenge(header string) (digestChallenge, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Digest ") {
		return digestChallenge{}, false
	}
	params := parseAuthParams(trimmed[7:])
	ch := digestChallenge{
		Realm:     params["realm"],
		Nonce:     params["nonce"],
		Qop:       params["qop"],
		Opaque:    params["opaque"],
		Algorithm: params["algorithm"],
	}
	if ch.Realm == "" || ch.Nonce == "" {
		return digestChallenge{}, false
	}
	return ch, true
}

func buildDigestAuthHeader(method, uri, username, password string, ch digestChallenge, nc int) string {
	ha1 := md5Hex(username + ":" + ch.Realm + ":" + password)
	if strings.EqualFold(ch.Algorithm, "MD5-sess") {
		cnonce := randomHex8()
		ha1 = md5Hex(ha1 + ":" + ch.Nonce + ":" + cnonce)
		return formatDigestHeader(method, uri, username, ha1, ch, nc, cnonce)
	}
	return formatDigestHeader(method, uri, username, ha1, ch, nc, randomHex8())
}

func formatDigestHeader(method, uri, username, ha1 string, ch digestChallenge, nc int, cnonce string) string {
	ha2 := md5Hex(method + ":" + uri)
	ncStr := fmt.Sprintf("%08x", nc)

	var resp string
	qop := selectQop(ch.Qop)
	if qop != "" {
		resp = md5Hex(ha1 + ":" + ch.Nonce + ":" + ncStr + ":" + cnonce + ":" + qop + ":" + ha2)
	} else {
		resp = md5Hex(ha1 + ":" + ch.Nonce + ":" + ha2)
	}

	parts := []string{
		fmt.Sprintf(`username="%s"`, escapeQuoted(username)),
		fmt.Sprintf(`realm="%s"`, escapeQuoted(ch.Realm)),
		fmt.Sprintf(`nonce="%s"`, escapeQuoted(ch.Nonce)),
		fmt.Sprintf(`uri="%s"`, escapeQuoted(uri)),
		fmt.Sprintf(`response="%s"`, resp),
	}
	if qop != "" {
		parts = append(parts,
			fmt.Sprintf(`qop=%s`, qop),
			fmt.Sprintf(`nc=%s`, ncStr),
			fmt.Sprintf(`cnonce="%s"`, cnonce),
		)
	}
	if ch.Opaque != "" {
		parts = append(parts, fmt.Sprintf(`opaque="%s"`, escapeQuoted(ch.Opaque)))
	}
	return "Digest " + strings.Join(parts, ", ")
}

func selectQop(raw string) string {
	for _, item := range strings.Split(raw, ",") {
		if strings.TrimSpace(strings.ToLower(item)) == "auth" {
			return "auth"
		}
	}
	return ""
}

func parseAuthParams(s string) map[string]string {
	out := make(map[string]string)
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == ',') {
			i++
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq <= 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(s[i : i+eq]))
		i += eq + 1
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			var val strings.Builder
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					val.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				val.WriteByte(s[i])
				i++
			}
			out[key] = val.String()
		} else {
			comma := strings.IndexByte(s[i:], ',')
			if comma < 0 {
				out[key] = strings.TrimSpace(s[i:])
				break
			}
			out[key] = strings.TrimSpace(s[i : i+comma])
			i += comma + 1
		}
	}
	return out
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // RFC 2617 HTTP Digest Auth required by FRITZ!OS TR-064
	return hex.EncodeToString(sum[:])
}

func randomHex8() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func escapeQuoted(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
}
