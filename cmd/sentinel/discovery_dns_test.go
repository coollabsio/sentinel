package main

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
)

func query(name string) []byte { return queryWithType(name, 1) }

func queryWithType(name string, recordType uint16) []byte {
	packet := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimRight(name, "."), ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0)
	packet = binary.BigEndian.AppendUint16(packet, recordType)
	return append(packet, 0, 1)
}

func mustParse(t *testing.T, packet []byte) question {
	t.Helper()
	q, err := parseQuestion(packet, "coolify.internal", nil)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestParsesOnlyNamespaceQualifiedInternalNames(t *testing.T) {
	q := mustParse(t, query("web.default.coolify.internal."))
	if want := (dnsName{kind: nameWorkload, workload: "web", namespace: "default"}); q.name != want {
		t.Fatalf("got %+v", q.name)
	}
	if _, err := parseQuestion(query("web.default.example.com."), "coolify.internal", nil); err == nil {
		t.Fatal("a name outside the zone parsed")
	}
}

func TestParsesStackServiceNamesWithUnderscores(t *testing.T) {
	q := mustParse(t, query("Rallly_DB.shop.coolify.internal."))
	if want := (dnsName{kind: nameWorkload, workload: "rallly_db", namespace: "shop"}); q.name != want {
		t.Fatalf("got %+v", q.name)
	}
	for _, name := range []string{
		"rallly_db.default.coolify.internal.",
		"rallly_db.nodes.coolify.internal.",
		"rallly_db.cluster.coolify.internal.",
		"_db.shop.coolify.internal.",
		"db_.shop.coolify.internal.",
		"db.sh_op.coolify.internal.",
	} {
		if got := mustParse(t, query(name)).name; got.kind != nameMissing {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestParsesIpv4PtrQueries(t *testing.T) {
	q := mustParse(t, queryWithType("2.0.240.10.in-addr.arpa.", 12))
	if want := (dnsName{kind: nameAddress, address: netip.MustParseAddr("10.240.0.2")}); q.name != want {
		t.Fatalf("got %+v", q.name)
	}
}

func TestParsesLikeTheRustImplementation(t *testing.T) {
	address := func(s string) dnsName { return dnsName{kind: nameAddress, address: netip.MustParseAddr(s)} }
	for _, c := range []struct {
		name string
		want dnsName
	}{
		{"+2.0.240.10.in-addr.arpa.", address("10.240.0.2")},
		{"002.0.240.10.in-addr.arpa.", address("10.240.0.2")},
		{"+.0.240.10.in-addr.arpa.", dnsName{kind: nameMissing}},
		{"-0.0.240.10.in-addr.arpa.", dnsName{kind: nameMissing}},
		{"256.0.240.10.in-addr.arpa.", dnsName{kind: nameMissing}},
		{"in-addr.arpa.", dnsName{kind: nameEmpty}},
		{"WEB.Default.COOLIFY.internal.", dnsName{kind: nameWorkload, workload: "web", namespace: "default"}},
		{"-web.default.coolify.internal.", dnsName{kind: nameMissing}},
	} {
		q, err := parseQuestion(queryWithType(c.name, 1), "Coolify.Internal..", nil)
		if err != nil || q.name != c.want {
			t.Errorf("%s: got %+v, %v", c.name, q.name, err)
		}
	}
	reverse := []string{"240.10.in-addr.arpa"}
	if _, err := parseQuestion(queryWithType("2.0.241.10.in-addr.arpa.", 12), "coolify.internal", reverse); err == nil {
		t.Error("a name outside the reverse zones parsed")
	}
	if _, err := parseQuestion(queryWithType("2.0.240.10.in-addr.arpa.", 12), "coolify.internal", []string{}); err == nil {
		t.Error("an empty reverse zones file still accepted a reverse name")
	}
	if _, err := parseQuestion(queryWithType("2.0.240.10.in-addr.arpa.", 12), "coolify.internal", reverse); err != nil {
		t.Error(err)
	}
	invalid := map[string][]byte{
		"short":      query("a")[:16],
		"two qd":     append([]byte{0x12, 0x34, 1, 0, 0, 2}, query("web.default.coolify.internal")[6:]...),
		"class CH":   append(query("web.default.coolify.internal")[:len(query("web.default.coolify.internal"))-1], 3),
		"pointer":    append(append([]byte{}, query("a.b")[:12]...), 0xc0, 0x0c, 0, 1, 0, 1),
		"truncated":  query("web.default.coolify.internal")[:20],
		"bad utf8":   append(append([]byte{}, query("a")[:12]...), 1, 0xff, 0, 0, 1, 0, 1),
		"no fields":  append(append([]byte{}, query("a")[:12]...), 1, 'a', 0, 0, 1),
		"label > 63": append(append([]byte{}, query("a")[:12]...), 64, 'a', 0, 0, 1, 0, 1),
	}
	for name, packet := range invalid {
		if _, err := parseQuestion(packet, "coolify.internal", nil); err == nil {
			t.Errorf("%s parsed", name)
		}
	}
}

func TestAnswersEveryNameOfItsZonesWithoutAForward(t *testing.T) {
	answer := func(name string, recordType uint16) [2]byte {
		response := answerRequest(queryWithType(name, recordType), "coolify.internal", "/nonexistent", maxDNSPacket)
		if response == nil {
			t.Fatalf("%s: a name of the zone is forwarded", name)
		}
		if !bytes.Equal(response[6:8], []byte{0, 0}) {
			t.Fatalf("%s: answers %v", name, response[6:8])
		}
		return [2]byte{response[2], response[3]}
	}
	noRecords, nxdomain := [2]byte{0x85, 0x80}, [2]byte{0x85, 0x83}
	for _, c := range []struct {
		name       string
		recordType uint16
		want       [2]byte
	}{
		{"coolify.internal.", 1, noRecords},
		{"web.coolify.internal.", 1, noRecords},
		{"web.default.coolify.internal.", 12, noRecords},
		{"a.web.default.coolify.internal.", 1, nxdomain},
		{"web_1.default.coolify.internal.", 1, nxdomain},
		{"2.0.240.10.in-addr.arpa.", 1, noRecords},
		{"240.10.in-addr.arpa.", 12, noRecords},
		{"x.2.0.240.10.in-addr.arpa.", 12, nxdomain},
		{"300.0.240.10.in-addr.arpa.", 12, nxdomain},
	} {
		if got := answer(c.name, c.recordType); got != c.want {
			t.Errorf("%s type %d: got %x, want %x", c.name, c.recordType, got, c.want)
		}
	}
}

func TestBuildsAnAuthoritativeAResponseForEachEndpoint(t *testing.T) {
	packet := query("web.default.coolify.internal.")
	response := buildResponse(packet, mustParse(t, packet), []netip.Addr{
		netip.MustParseAddr("10.240.0.2"), netip.MustParseAddr("10.240.0.3"),
	})
	if !bytes.Equal(response[0:2], []byte{0x12, 0x34}) || !bytes.Equal(response[6:8], []byte{0, 2}) ||
		!bytes.Equal(response[len(response)-4:], []byte{10, 240, 0, 3}) {
		t.Fatalf("got %x", response)
	}
	want := append(append([]byte{0x12, 0x34, 0x85, 0x80, 0, 1, 0, 2, 0, 0, 0, 0}, packet[12:]...),
		0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 10, 240, 0, 2,
		0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 10, 240, 0, 3)
	if !bytes.Equal(response, want) {
		t.Fatalf("got  %x\nwant %x", response, want)
	}
}

func TestBuildsAnEmptyAuthoritativeResponseForAaaaQueries(t *testing.T) {
	packet := queryWithType("web.default.coolify.internal.", 28)
	response := buildResponse(packet, mustParse(t, packet), nil)
	if !bytes.Equal(response[2:4], []byte{0x85, 0x80}) || !bytes.Equal(response[6:8], []byte{0, 0}) {
		t.Fatalf("got %x", response)
	}
}

func TestBuildsAnAuthoritativePtrResponseForEachWorkload(t *testing.T) {
	packet := queryWithType("2.0.240.10.in-addr.arpa.", 12)
	response := buildPTRResponse(packet, mustParse(t, packet),
		[]string{"api.default.coolify.internal", "web.default.coolify.internal"}, maxDNSPacket)
	if !bytes.Equal(response[2:4], []byte{0x85, 0x80}) || !bytes.Equal(response[6:8], []byte{0, 2}) ||
		!bytes.Contains(response, []byte("web")) {
		t.Fatalf("got %x", response)
	}
}

func TestPtrResponsesStayWithinTheDnsUdpPacketLimit(t *testing.T) {
	packet := queryWithType("2.0.240.10.in-addr.arpa.", 12)
	q := mustParse(t, packet)
	var names []string
	for index := range 64 {
		names = append(names, fmt.Sprintf("workload-%02d-%s.default.coolify.internal", index, strings.Repeat("x", 45)))
	}
	response := buildPTRResponse(packet, q, names, maxDNSPacket)
	if len(response) > maxDNSPacket || response[2]&0x02 != 0x02 || !bytes.Equal(response[6:8], []byte{0, 0}) {
		t.Fatalf("udp: len %d, header %x", len(response), response[:12])
	}
	tcp := buildPTRResponse(packet, q, names, 0xffff)
	if tcp[2]&0x02 != 0 || !bytes.Equal(tcp[6:8], []byte{0, 64}) {
		t.Fatalf("tcp: header %x", tcp[:12])
	}
}

func TestParsesTheUpstreamNameserver(t *testing.T) {
	bind := netip.MustParseAddr("10.240.0.2")
	for resolv, want := range map[string]string{
		"nameserver 10.240.0.2\nnameserver 0.0.0.0\nnameserver 1.1.1.1\n": "1.1.1.1:53",
		"# nameserver 9.9.9.9\nnameserver\tfe80::1%eth0\nnameserver ::1":  "[::1]:53",
		"nameserver 010.0.0.1\nsearch x":                                  "",
	} {
		got, ok := parseUpstream(resolv, bind)
		if (want == "") == ok || (ok && got.String() != want) {
			t.Errorf("%q: got %v %v, want %q", resolv, got, ok, want)
		}
	}
}

// database is a Corrosion schema with two Nodes, api on two containers,
// a stale name of an older revision, and inactive endpoints.
func database(t *testing.T) *sql.DB {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec(corrosion.Schema() + `
		INSERT INTO workload_endpoints VALUES
			('worker-1', 'nodes', '10.240.0.1', '10.240.0.1', 'running', 'healthy', 1, unixepoch() + 60),
			('uuid-api', 'default', '10.240.0.1', '10.241.0.2', 'running', 'healthy', 1, unixepoch() + 60),
			('uuid-api', 'default', '10.240.0.2', '10.241.1.2', 'running', 'unknown', 1, unixepoch() + 60),
			('uuid-api', 'default', '10.240.0.2', '10.241.1.3', 'running', 'unhealthy', 1, unixepoch() + 60),
			('uuid-api', 'default', '10.240.0.2', '10.241.1.4', 'running', 'healthy', 1, unixepoch() - 1),
			('uuid-web', 'default', '10.240.0.1', '10.241.0.3', 'removing', 'healthy', 1, unixepoch() + 60);
		INSERT INTO workload_names VALUES
			('default', 'api', 'uuid-api', 4, 1),
			('default', 'web', 'uuid-web', 4, 1),
			('default', 'old-api', 'uuid-api', 3, 1),
			('shop', 'api', 'uuid-api', 4, 1),
			('shop', 'web', 'uuid-web', 4, 1),
			('shop', 'old-db', 'uuid-api', 3, 1),
			('shop', 'api_db', 'uuid-api', 4, 1);`)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func rows(t *testing.T, db *sql.DB, query string, params ...any) []string {
	t.Helper()
	result, err := db.Query(query, params...)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Close()
	values := []string{}
	for result.Next() {
		var value string
		if err := result.Scan(&value); err != nil {
			t.Fatal(err)
		}
		values = append(values, value)
	}
	return values
}

func TestEndpointLookupResolvesNamesThroughTheCurrentNameTable(t *testing.T) {
	db := database(t)
	lookup := func(name, namespace string) []string {
		return rows(t, db, endpointLookupSQL(namespace), name, namespace)
	}
	// Only running, healthy or unknown, unexpired endpoints answer.
	expect(t, lookup("api", "default"), "10.241.0.2", "10.241.1.2")
	expect(t, lookup("web", "default"))
	// A name of an older revision no longer resolves, and a workload ID is
	// not a name.
	expect(t, lookup("old-api", "default"))
	expect(t, lookup("uuid-api", "default"))
	expect(t, lookup("worker-1", "nodes"), "10.240.0.1")
}

func TestEndpointLookupResolvesStackNamesToTheDefaultEndpoints(t *testing.T) {
	db := database(t)
	lookup := func(name, namespace string) []string {
		return rows(t, db, endpointLookupSQL(namespace), name, namespace)
	}
	expect(t, lookup("api", "shop"), "10.241.0.2", "10.241.1.2")
	expect(t, lookup("api", "default"), lookup("api", "shop")...)
	expect(t, lookup("api_db", "shop"), "10.241.0.2", "10.241.1.2")
	expect(t, lookup("web", "shop"))
	expect(t, lookup("old-db", "shop"))
	expect(t, lookup("api", "other"))
	// A stack name is never a Node or cluster service row.
	expect(t, lookup("worker-1", "shop"))
}

func TestReverseLookupReturnsCurrentNamesForAnAddress(t *testing.T) {
	db := database(t)
	lookup := func(address string) []string { return rows(t, db, reverseLookupSQL(), address, address) }
	// Stack names do not change the PTR answer.
	expect(t, lookup("10.241.0.2"), "api.default")
	expect(t, lookup("10.240.0.1"), "worker-1.nodes")
	expect(t, lookup("10.241.1.3"))
	expect(t, lookup("10.241.0.3"))
	// A rename applies without touching the endpoint.
	if _, err := db.Exec("UPDATE workload_names SET name = 'backend' WHERE name = 'api'"); err != nil {
		t.Fatal(err)
	}
	expect(t, lookup("10.241.0.2"), "backend.default")
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, append([]string{}, want...)) {
		t.Errorf("got %v, want %v", got, want)
	}
}
