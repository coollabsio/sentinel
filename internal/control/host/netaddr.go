package host

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// parseIPv4 accepts the dotted-quad form that Rust's Ipv4Addr::from_str
// accepts: four decimal octets without leading zeros.
func parseIPv4(s string) (uint32, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() || strings.Contains(s, ":") {
		return 0, false
	}
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

// ParseIPv4 parses a dotted-quad IPv4 address like Rust's Ipv4Addr.
func ParseIPv4(s string) (netip.Addr, bool) {
	v, ok := parseIPv4(s)
	if !ok {
		return netip.Addr{}, false
	}
	return ipv4FromUint(v), true
}

func ipv4FromUint(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// parsePrefix parses a decimal like Rust's u32::from_str (an optional "+",
// then digits).
func parsePrefix(s string) (uint32, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" || strings.ContainsAny(s, "+-") {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}

// IPv4InCIDR reports whether address is inside cidr ("a.b.c.d/n").
func IPv4InCIDR(address, cidr string) bool {
	addr, ok := parseIPv4(address)
	if !ok {
		return false
	}
	network, prefixText, found := strings.Cut(cidr, "/")
	if !found {
		return false
	}
	net, ok := parseIPv4(network)
	if !ok {
		return false
	}
	prefix, ok := parsePrefix(prefixText)
	if !ok || prefix > 32 {
		return false
	}
	var mask uint32
	if prefix != 0 {
		mask = ^uint32(0) << (32 - prefix)
	}
	return addr&mask == net&mask
}

// IPv4Network is cidr with the host bits cleared, or "" and false when cidr
// is not an IPv4 CIDR.
func IPv4Network(cidr string) (string, bool) {
	address, prefixText, found := strings.Cut(cidr, "/")
	if !found {
		return "", false
	}
	addr, ok := parseIPv4(address)
	if !ok {
		return "", false
	}
	prefix, ok := parsePrefix(prefixText)
	if !ok || prefix > 32 {
		return "", false
	}
	var mask uint32
	if prefix != 0 {
		mask = ^uint32(0) << (32 - prefix)
	}
	return fmt.Sprintf("%s/%d", ipv4FromUint(addr&mask), prefix), true
}

// ValidDiscoveryLabel reports whether value is a DNS label of ASCII letters,
// digits and "-", 1 to 63 long, not starting or ending with "-".
func ValidDiscoveryLabel(value string) bool {
	if value == "" || len(value) > 63 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !isASCIIAlphanumeric(c) && c != '-' {
			return false
		}
	}
	return true
}

// ValidStackServiceName is a discovery label that may also hold "_", not
// first or last, as Compose service names do.
func ValidStackServiceName(value string) bool {
	return ValidDiscoveryLabel(strings.ReplaceAll(value, "_", "-"))
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
