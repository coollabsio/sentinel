package net

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/control/host"
)

// packet is a packet as a table sees it.
type packet struct {
	iifname, oifname, saddr, daddr, protocol string
	dport                                    uint32
	established                              bool
	// dnat is `ct status dnat`: an earlier prerouting or output chain
	// translated it.
	dnat bool
	// localDaddr is `fib daddr type local`: the destination is an address of
	// this Node.
	localDaddr bool
	// skuid is `meta skuid`: the uid of the local process that sent it.
	skuid *uint32
}

// evaluateChain evaluates one chain of the rendered `table inet` against a
// packet, for the subset of nft syntax renderFirewall emits.
func evaluateChain(t *testing.T, rendered, chain string, workloadCIDRs []string, p packet) string {
	t.Helper()
	inet, _, _ := strings.Cut(rendered, "table bridge")
	return evaluateTableChain(t, inet, chain, workloadCIDRs, p)
}

// evaluateNATChain evaluates one chain of the rendered NAT table. It returns
// the verdict, such as "dnat to 100.64.0.5:22", or "accept" when nothing
// translates the packet.
func evaluateNATChain(t *testing.T, rendered, chain string, workloadCIDRs []string, p packet) string {
	t.Helper()
	_, nat, found := strings.Cut(rendered, "table ip coolify_cluster_nat {")
	if !found {
		t.Fatal("the NAT table must be rendered")
	}
	return evaluateTableChain(t, nat, chain, workloadCIDRs, p)
}

func evaluateTableChain(t *testing.T, table, chain string, workloadCIDRs []string, p packet) string {
	t.Helper()
	_, rest, found := strings.Cut(table, "chain "+chain+" {")
	if !found {
		t.Fatalf("chain %s is missing", chain)
	}
	body, _, found := strings.Cut(rest, "}\n")
	if !found {
		t.Fatalf("chain %s has no end", chain)
	}
	inSet := func(value, address string) bool {
		switch {
		case value == "@workload_networks":
			return inAnyCIDR(address, workloadCIDRs)
		case strings.Contains(value, "/"):
			return host.IPv4InCIDR(address, value)
		}
		return value == address
	}
	for _, statement := range strings.Split(body, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" || strings.HasPrefix(statement, "type ") || strings.HasPrefix(statement, "policy ") {
			continue
		}
		tokens := strings.Fields(statement)
		token := func(i int) string {
			if i < len(tokens) {
				return tokens[i]
			}
			return ""
		}
		index, matched, verdict := 0, true, ""
		for index < len(tokens) && matched {
			negated := token(index+2) == "!="
			valueAt := index + 2
			if negated {
				valueAt = index + 3
			}
			address := func() string {
				if tokens[index+1] == "saddr" {
					return p.saddr
				}
				return p.daddr
			}
			switch current := tokens[index]; {
			case current == "ct" && token(index+1) == "status":
				matched = p.dnat
				index += 3
			case current == "ct":
				matched = p.established
				index += 3
			case current == "meta":
				if tokens[index+1] != "skuid" {
					t.Fatalf("unsupported meta in %s", statement)
				}
				low, high, _ := strings.Cut(tokens[index+2], "-")
				lo, _ := strconv.ParseUint(low, 10, 32)
				hi, _ := strconv.ParseUint(high, 10, 32)
				matched = p.skuid != nil && uint64(*p.skuid) >= lo && uint64(*p.skuid) <= hi
				index += 3
			case current == "fib":
				if !slices.Equal(tokens[index+1:index+4], []string{"daddr", "type", "local"}) {
					t.Fatalf("unsupported fib in %s", statement)
				}
				matched = p.localDaddr
				index += 4
			case current == "iifname" || current == "oifname":
				ifaceNegated := tokens[index+1] == "!="
				valueIndex := index + 1
				if ifaceNegated {
					valueIndex = index + 2
				}
				value := strings.Trim(tokens[valueIndex], `"`)
				iface := p.oifname
				if current == "iifname" {
					iface = p.iifname
				}
				matched = (value == iface) != ifaceNegated
				index = valueIndex + 1
			case current == "ip" && token(valueAt) == "{":
				addr := address()
				end := valueAt + slices.Index(tokens[valueAt:], "}")
				matched = slices.ContainsFunc(tokens[valueAt+1:end], func(value string) bool {
					return inSet(strings.TrimRight(value, ","), addr)
				}) != negated
				index = end + 1
			case current == "ip" && tokens[index+1] == "protocol":
				matched = p.protocol == tokens[index+2]
				index += 3
			case current == "ip":
				matched = inSet(tokens[valueAt], address()) != negated
				index = valueAt + 1
			case current == "tcp" || current == "udp":
				port, _ := strconv.ParseUint(tokens[index+2], 10, 32)
				matched = p.protocol == current && tokens[index+1] == "dport" && uint32(port) == p.dport
				index += 3
			case current == "accept" || current == "drop" || current == "masquerade":
				verdict = current
				index++
			case current == "dnat":
				if tokens[index+1] != "to" {
					t.Fatalf("unsupported dnat in %s", statement)
				}
				verdict = fmt.Sprintf("dnat to %s", tokens[index+2])
				index += 3
			default:
				t.Fatalf("unsupported nft token %s in %s", current, statement)
			}
		}
		if matched && verdict != "" {
			return verdict
		}
	}
	return "accept"
}
