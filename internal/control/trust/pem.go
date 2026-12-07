package trust

import (
	"errors"
	"strings"
)

var errInvalidPEM = errors.New("invalid PEM")

// knownSections are the PEM labels rustls-pki-types decodes. A section with
// another label is skipped without decoding its body.
var knownSections = map[string]bool{
	"CERTIFICATE":         true,
	"PUBLIC KEY":          true,
	"RSA PRIVATE KEY":     true,
	"PRIVATE KEY":         true,
	"EC PRIVATE KEY":      true,
	"X509 CRL":            true,
	"CERTIFICATE REQUEST": true,
	"ECHCONFIG":           true,
}

// PEMCertificates returns the DER of every CERTIFICATE section of bundle. It
// follows rustls_pemfile::certs (rustls-pki-types 1.15 pem::read): lines end
// at '\n' or '\r', a BEGIN line must start the line, and any malformed section
// fails the whole bundle.
func PEMCertificates(bundle string) ([][]byte, error) {
	var certificates [][]byte
	var label string
	inSection := false
	var body strings.Builder
	for rest := bundle; ; {
		if rest == "" {
			if inSection {
				return nil, errInvalidPEM
			}
			return certificates, nil
		}
		line := rest
		if i := strings.IndexAny(rest, "\n\r"); i >= 0 {
			line = rest[:i+1]
		}
		rest = rest[len(line):]

		if strings.HasPrefix(line, "-----BEGIN ") {
			trailer, pos := 0, len(line)
		scan:
			for i := len(line) - 1; i >= 0; i-- {
				switch line[i] {
				case '-':
					trailer++
					pos = i
				case '\n', '\r', ' ':
				default:
					break scan
				}
			}
			if trailer != 5 {
				return nil, errInvalidPEM
			}
			label, inSection = line[len("-----BEGIN "):pos], true
			continue
		}
		if inSection && isEnd(line, label) {
			if knownSections[label] {
				der, err := decodeBase64(body.String())
				if err != nil {
					return nil, errInvalidPEM
				}
				if label == "CERTIFICATE" {
					certificates = append(certificates, der)
				}
			}
			inSection = false
			body.Reset()
			continue
		}
		if inSection {
			body.WriteString(line)
		}
	}
}

func isEnd(line, label string) bool {
	rest, ok := strings.CutPrefix(line, "-----END ")
	if !ok {
		return false
	}
	rest, ok = strings.CutPrefix(rest, label)
	return ok && strings.HasPrefix(rest, "-----")
}

// decodeBase64 follows the rustls-pki-types base64 decoder: ASCII whitespace
// is skipped, padding is optional, and unused trailing bits are not checked.
func decodeBase64(input string) ([]byte, error) {
	const shiftInitial = 7 * 6
	out := make([]byte, 0, (len(input)+3)/4*3)
	var buffer uint64
	used, shift, padMask := 0, shiftInitial, 0
	for i := 0; i < len(input); i++ {
		b := input[i]
		var item uint64
		pad := 0
		switch {
		case 'A' <= b && b <= 'Z':
			item = uint64(b - 'A')
		case 'a' <= b && b <= 'z':
			item = uint64(b-'a') + 26
		case '0' <= b && b <= '9':
			item = uint64(b-'0') + 52
		case b == '+':
			item = 62
		case b == '/':
			item = 63
		case b == '=':
			pad = 1
		case b == ' ' || '\t' <= b && b <= '\r':
			continue
		default:
			return nil, errInvalidPEM
		}
		if used == 8 {
			if padMask != 0 {
				return nil, errInvalidPEM
			}
			out = append(out, byte(buffer>>40), byte(buffer>>32), byte(buffer>>24), byte(buffer>>16), byte(buffer>>8), byte(buffer))
			buffer, used, padMask, shift = 0, 0, 0, shiftInitial
		}
		buffer |= item << shift
		shift -= 6
		padMask |= pad << used
		used++
	}
	if used > 4 {
		if padMask&0b1111 != 0 {
			return nil, errInvalidPEM
		}
		out = append(out, byte(buffer>>40), byte(buffer>>32), byte(buffer>>24))
		buffer <<= 24
		padMask >>= 4
		used -= 4
	}
	switch {
	case used == 0 && padMask == 0:
	case used == 4 && padMask == 0:
		out = append(out, byte(buffer>>40), byte(buffer>>32), byte(buffer>>24))
	case used == 4 && padMask == 0b1000, used == 3 && padMask == 0:
		out = append(out, byte(buffer>>40), byte(buffer>>32))
	case used == 4 && padMask == 0b1100, used == 2 && padMask == 0:
		out = append(out, byte(buffer>>40))
	default:
		return nil, errInvalidPEM
	}
	return out, nil
}
