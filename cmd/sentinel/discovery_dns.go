package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	maxDNSPacket = 1232
	// dnsTTLSeconds is shorter than the endpoint drain (7 s), so a client
	// that caches an answer stops using a container before it stops.
	dnsTTLSeconds = 5
	// resolvConf is the host resolver configuration. With systemd-resolved
	// its first nameserver is the stub 127.0.0.53, otherwise the upstream.
	resolvConf = "/etc/resolv.conf"
	// corrosionQueryTimeout keeps a hung Corrosion query from holding a
	// request.
	corrosionQueryTimeout = 2 * time.Second
	corrosionBinary       = "/usr/local/bin/corrosion"
	// maxTCPConnections bounds the goroutines that slow TCP clients hold.
	maxTCPConnections = 32
	// maxUDPRequests bounds the goroutines that slow UDP lookups and
	// forwards hold. A request over the limit is dropped and resent.
	maxUDPRequests = 64
	// reverseZonesFile holds the reverse zones that systemd-resolved routes
	// to this server, one per line, next to the Corrosion configuration.
	reverseZonesFile = "coolify-reverse-zones"
	// nodeNamespace and clusterNamespace hold endpoint rows of their own.
	// A name in any other namespace, "default" or a stack name, resolves
	// through workload_names to the workload endpoints in "default".
	nodeNamespace    = "nodes"
	clusterNamespace = "cluster"
)

// readReverseZones reads the reverse zones of this server. It returns nil
// without the file: then every name under in-addr.arpa counts as a name of
// this server.
func readReverseZones(corrosionConfig string) []string {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(corrosionConfig), reverseZonesFile))
	if err != nil || !utf8.Valid(data) {
		return nil
	}
	zones := []string{}
	for _, line := range lines(string(data)) {
		if zone := asciiLower(strings.TrimSpace(line)); zone != "" {
			zones = append(zones, zone)
		}
	}
	return zones
}

// lines splits like Rust str::lines: on "\n", dropping one "\r" before it
// and a final empty line.
func lines(text string) []string {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil
	}
	result := strings.Split(text, "\n")
	for i, line := range result {
		result[i] = strings.TrimSuffix(line, "\r")
	}
	return result
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = lowerASCII(c)
	}
	return string(b)
}

type nameKind int

const (
	nameWorkload nameKind = iota
	nameAddress
	// nameEmpty has no records, but a name below it can have records.
	nameEmpty
	nameMissing
)

// dnsName is a name that this server answers itself. systemd-resolved
// routes the internal zone and the cluster reverse zones here, so a
// forward of such a name would come back as a new query.
type dnsName struct {
	kind                nameKind
	workload, namespace string
	address             netip.Addr
}

type question struct {
	name       dnsName
	recordType uint16
	end        int
}

func validLabel(value string) bool {
	if value == "" || len(value) > 63 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// validWorkloadLabel allows "_" inside a stack service name, as Compose
// service names do, but not in default, nodes and cluster.
func validWorkloadLabel(workload, namespace string) bool {
	return validLabel(workload) ||
		(namespace != "default" && namespace != nodeNamespace && namespace != clusterNamespace &&
			validLabel(strings.ReplaceAll(workload, "_", "-")))
}

func hasLabelSuffix(labels, suffix []string) bool {
	return len(suffix) <= len(labels) && slices.Equal(labels[len(labels)-len(suffix):], suffix)
}

// parseOctet parses like Rust u8::from_str, which takes one leading "+".
func parseOctet(label string) (byte, bool) {
	value, err := strconv.ParseUint(strings.TrimPrefix(label, "+"), 10, 8)
	return byte(value), err == nil
}

func parseQuestion(packet []byte, zone string, reverseZones []string) (question, error) {
	if len(packet) < 17 || binary.BigEndian.Uint16(packet[4:6]) != 1 {
		return question{}, errors.New("invalid DNS question count")
	}
	offset := 12
	var labels []string
	for {
		if offset >= len(packet) {
			return question{}, errors.New("truncated DNS name")
		}
		length := int(packet[offset])
		offset++
		if length == 0 {
			break
		}
		if length > 63 || length&0xc0 != 0 {
			return question{}, errors.New("invalid DNS label")
		}
		if offset+length > len(packet) {
			return question{}, errors.New("truncated DNS label")
		}
		label := packet[offset : offset+length]
		if !utf8.Valid(label) {
			return question{}, errors.New("invalid DNS label")
		}
		labels = append(labels, asciiLower(string(label)))
		offset += length
	}
	end := offset + 4
	if end > len(packet) {
		return question{}, errors.New("truncated DNS question")
	}
	recordType := binary.BigEndian.Uint16(packet[offset : offset+2])
	if binary.BigEndian.Uint16(packet[offset+2:end]) != 1 {
		return question{}, errors.New("unsupported DNS question")
	}
	zoneLabels := strings.Split(asciiLower(strings.TrimRight(zone, ".")), ".")

	var name dnsName
	switch {
	case hasLabelSuffix(labels, []string{"in-addr", "arpa"}):
		if reverseZones != nil && !slices.ContainsFunc(reverseZones, func(zone string) bool {
			return hasLabelSuffix(labels, strings.Split(zone, "."))
		}) {
			return question{}, errors.New("name is outside the cluster reverse zones")
		}
		octets := labels[:len(labels)-2]
		switch {
		case len(octets) < 4:
			name = dnsName{kind: nameEmpty}
		case len(octets) == 4:
			var address [4]byte
			ok := true
			for i, label := range octets {
				var valid bool
				address[3-i], valid = parseOctet(label)
				ok = ok && valid
			}
			if ok {
				name = dnsName{kind: nameAddress, address: netip.AddrFrom4(address)}
			} else {
				name = dnsName{kind: nameMissing}
			}
		default:
			name = dnsName{kind: nameMissing}
		}
	case hasLabelSuffix(labels, zoneLabels):
		rest := labels[:len(labels)-len(zoneLabels)]
		switch {
		case len(rest) == 0:
			name = dnsName{kind: nameEmpty}
		case len(rest) == 1 && validLabel(rest[0]):
			name = dnsName{kind: nameEmpty}
		case len(rest) == 2 && validLabel(rest[1]) && validWorkloadLabel(rest[0], rest[1]):
			name = dnsName{kind: nameWorkload, workload: rest[0], namespace: rest[1]}
		default:
			name = dnsName{kind: nameMissing}
		}
	default:
		return question{}, errors.New("name is outside the internal discovery zone")
	}
	return question{name: name, recordType: recordType, end: end}, nil
}

// header starts a response: the request ID, flags, one question, the
// answer count, and the question copied from the request.
func header(packet []byte, q question, flags [2]byte, answers int) []byte {
	response := make([]byte, 0, q.end+answers*16)
	response = append(response, packet[0:2]...)
	response = append(response, flags[:]...)
	response = append(response, 0, 1)
	response = binary.BigEndian.AppendUint16(response, uint16(answers))
	response = append(response, 0, 0, 0, 0)
	return append(response, packet[12:q.end]...)
}

var (
	flagsAnswer    = [2]byte{0x85, 0x80}
	flagsNXDomain  = [2]byte{0x85, 0x83}
	flagsTruncated = [2]byte{0x87, 0x80}
	answerTypeA    = []byte{0xc0, 0x0c, 0, 1, 0, 1}
	answerTypePTR  = []byte{0xc0, 0x0c, 0, 12, 0, 1}
	recordTypeA    = uint16(1)
	recordTypePTR  = uint16(12)
)

// buildEmptyResponse is an authoritative response without records:
// NXDOMAIN, or NOERROR for a name that exists.
func buildEmptyResponse(packet []byte, q question, nameExists bool) []byte {
	if nameExists {
		return header(packet, q, flagsAnswer, 0)
	}
	return header(packet, q, flagsNXDomain, 0)
}

func buildResponse(packet []byte, q question, endpoints []netip.Addr) []byte {
	if q.recordType != recordTypeA {
		endpoints = nil
	}
	flags := flagsAnswer
	if len(endpoints) == 0 && q.recordType == recordTypeA {
		flags = flagsNXDomain
	}
	response := header(packet, q, flags, len(endpoints))
	for _, endpoint := range endpoints {
		response = append(response, answerTypeA...)
		response = binary.BigEndian.AppendUint32(response, dnsTTLSeconds)
		response = append(response, 0, 4)
		address := endpoint.As4()
		response = append(response, address[:]...)
	}
	return response
}

func encodeDNSName(name string) ([]byte, bool) {
	var encoded []byte
	for _, label := range strings.Split(strings.TrimRight(name, "."), ".") {
		if !validLabel(label) {
			return nil, false
		}
		encoded = append(encoded, byte(len(label)))
		encoded = append(encoded, label...)
	}
	return append(encoded, 0), true
}

// buildPTRResponse answers with every name, or sets the truncation flag
// with no answers when they do not fit in maxPacket.
func buildPTRResponse(packet []byte, q question, names []string, maxPacket int) []byte {
	var encoded [][]byte
	size := q.end
	for _, name := range names {
		if e, ok := encodeDNSName(name); ok {
			encoded = append(encoded, e)
			size += len(e) + 12
		}
	}
	flags := flagsAnswer
	switch {
	case size > maxPacket:
		encoded, flags = nil, flagsTruncated
	case len(encoded) == 0:
		flags = flagsNXDomain
	}
	response := header(packet, q, flags, len(encoded))
	for _, name := range encoded {
		response = append(response, answerTypePTR...)
		response = binary.BigEndian.AppendUint32(response, dnsTTLSeconds)
		response = binary.BigEndian.AppendUint16(response, uint16(len(name)))
		response = append(response, name...)
	}
	return response
}

func endpointLookupSQL(namespace string) string {
	if namespace == nodeNamespace || namespace == clusterNamespace {
		return "SELECT container_ip FROM workload_endpoints WHERE workload_id = ? AND namespace = ? AND state = 'running' AND health IN ('healthy', 'unknown') AND expires_at > unixepoch() ORDER BY container_ip"
	}
	return "SELECT e.container_ip FROM workload_names n JOIN workload_endpoints e ON e.namespace = 'default' AND e.workload_id = n.workload_id WHERE n.name = ? AND n.namespace = ? AND n.revision = (SELECT MAX(revision) FROM workload_names) AND e.state = 'running' AND e.health IN ('healthy', 'unknown') AND e.expires_at > unixepoch() ORDER BY e.container_ip"
}

// reverseLookupSQL takes the address twice: for Node rows and for workload
// rows.
func reverseLookupSQL() string {
	return "SELECT workload_id || '.' || namespace AS fqdn FROM workload_endpoints WHERE container_ip = ? AND namespace = 'nodes' AND state = 'running' AND health IN ('healthy', 'unknown') AND expires_at > unixepoch() UNION SELECT n.name || '.' || n.namespace FROM workload_endpoints e JOIN workload_names n ON n.namespace = e.namespace AND n.workload_id = e.workload_id WHERE e.container_ip = ? AND e.namespace != 'nodes' AND n.revision = (SELECT MAX(revision) FROM workload_names) AND e.state = 'running' AND e.health IN ('healthy', 'unknown') AND e.expires_at > unixepoch() ORDER BY fqdn"
}

// corrosionQuery runs one query through the Corrosion CLI and returns its
// output lines. failure is the error for a query that ran and failed.
func corrosionQuery(corrosionConfig, sql string, params []string, failure string) ([]string, error) {
	args := []string{"query", "--config", corrosionConfig}
	for _, param := range params {
		args = append(args, "--param", param)
	}
	cmd := exec.Command(corrosionBinary, append(args, sql)...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		return nil, errors.New("Corrosion is unavailable.")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(corrosionQueryTimeout)
	defer timer.Stop()
	var err error
	select {
	case err = <-done:
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-done
		return nil, errors.New("Corrosion did not answer in time.")
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return nil, errors.New(failure)
	}
	if err != nil {
		return nil, errors.New("Corrosion is unavailable.")
	}
	if !utf8.Valid(stdout.Bytes()) {
		return nil, errors.New("Corrosion returned invalid data.")
	}
	var result []string
	for _, line := range lines(stdout.String()) {
		if line = strings.TrimSpace(line); line != "" {
			result = append(result, line)
		}
	}
	return result, nil
}

func lookupEndpoints(corrosionConfig, workload, namespace string) ([]netip.Addr, error) {
	rows, err := corrosionQuery(corrosionConfig, endpointLookupSQL(namespace), []string{workload, namespace},
		"Corrosion could not query discovery endpoints.")
	if err != nil {
		return nil, err
	}
	endpoints := make([]netip.Addr, 0, len(rows))
	for _, row := range rows {
		address, err := netip.ParseAddr(row)
		if err != nil || !address.Is4() {
			return nil, errors.New("Corrosion returned an invalid endpoint address.")
		}
		endpoints = append(endpoints, address)
	}
	slices.SortFunc(endpoints, netip.Addr.Compare)
	endpoints = slices.Compact(endpoints)
	return endpoints[:min(len(endpoints), 64)], nil
}

func lookupNames(corrosionConfig string, address netip.Addr, zone string) ([]string, error) {
	rows, err := corrosionQuery(corrosionConfig, reverseLookupSQL(), []string{address.String(), address.String()},
		"Corrosion could not query reverse discovery endpoints.")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, row := range rows {
		workload, namespace, ok := strings.Cut(row, ".")
		if ok && validLabel(workload) && validLabel(namespace) {
			names = append(names, workload+"."+namespace+"."+zone)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// answerRequest answers a name of this server's zones. It returns nil for
// any other request, which is then forwarded.
func answerRequest(request []byte, zone, corrosionConfig string, maxPacket int) []byte {
	q, err := parseQuestion(request, zone, readReverseZones(corrosionConfig))
	if err != nil {
		return nil
	}
	switch {
	case q.name.kind == nameWorkload && q.recordType == recordTypeA:
		endpoints, _ := lookupEndpoints(corrosionConfig, q.name.workload, q.name.namespace)
		return buildResponse(request, q, endpoints)
	case q.name.kind == nameAddress && q.recordType == recordTypePTR:
		names, _ := lookupNames(corrosionConfig, q.name.address, zone)
		return buildPTRResponse(request, q, names, maxPacket)
	case q.name.kind == nameMissing:
		return buildEmptyResponse(request, q, false)
	}
	return buildEmptyResponse(request, q, true)
}

// upstream is the first nameserver of the host that is not this server,
// read for each forward so a changed upstream applies at once.
func upstream(bind netip.Addr) (netip.AddrPort, bool) {
	data, err := os.ReadFile(resolvConf)
	if err != nil || !utf8.Valid(data) {
		return netip.AddrPort{}, false
	}
	return parseUpstream(string(data), bind)
}

func parseUpstream(resolv string, bind netip.Addr) (netip.AddrPort, bool) {
	for _, line := range lines(resolv) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		address, err := netip.ParseAddr(fields[1])
		if err != nil || address.Zone() != "" {
			continue
		}
		if address != bind && !address.IsUnspecified() {
			return netip.AddrPortFrom(address, 53), true
		}
	}
	return netip.AddrPort{}, false
}

func sameID(response, request []byte) bool {
	return len(response) >= 2 && len(request) >= 2 && bytes.Equal(response[:2], request[:2])
}

func forwardUDP(request []byte, bind netip.Addr) []byte {
	address, ok := upstream(bind)
	if !ok {
		return nil
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(address))
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(request); err != nil {
		return nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	response := make([]byte, maxDNSPacket)
	n, err := conn.Read(response)
	if err != nil || !sameID(response[:n], request) {
		return nil
	}
	return response[:n]
}

func forwardTCP(request []byte, bind netip.Addr) []byte {
	address, ok := upstream(bind)
	if !ok {
		return nil
	}
	conn, err := net.DialTimeout("tcp", address.String(), 5*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(request)))); err != nil {
		return nil
	}
	if _, err := conn.Write(request); err != nil {
		return nil
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil
	}
	size := binary.BigEndian.Uint16(length[:])
	if size == 0 {
		return nil
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(conn, response); err != nil || !sameID(response, request) {
		return nil
	}
	return response
}

func serveTCP(listener *net.TCPListener, zone, corrosionConfig string, bind netip.Addr) {
	var active atomic.Int64
	for {
		conn, err := listener.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		if active.Add(1) > maxTCPConnections {
			active.Add(-1)
			conn.Close()
			continue
		}
		go func() {
			defer active.Add(-1)
			serveTCPConnection(conn, zone, corrosionConfig, bind)
		}()
	}
}

func serveTCPConnection(conn *net.TCPConn, zone, corrosionConfig string, bind netip.Addr) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return
	}
	size := int(binary.BigEndian.Uint16(length[:]))
	if size == 0 || size > maxDNSPacket {
		return
	}
	request := make([]byte, size)
	if _, err := io.ReadFull(conn, request); err != nil {
		return
	}
	response := answerRequest(request, zone, corrosionConfig, 0xffff)
	if response == nil {
		response = forwardTCP(request, bind)
	}
	if response == nil {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(response))))
	_, _ = conn.Write(response)
}

// runDiscoveryDNS serves the discovery zone on UDP and TCP port 53 of bind
// until a receive fails.
func runDiscoveryDNS(bind netip.AddrPort, zone, corrosionConfig string) error {
	if !bind.Addr().Is4() || bind.Addr().IsUnspecified() || bind.Port() != 53 {
		return errors.New("The discovery DNS bind address must be a specific IPv4 address on port 53.")
	}
	zone = asciiLower(strings.TrimRight(zone, "."))
	if zone == "" {
		return errors.New("The discovery DNS zone is invalid.")
	}
	tcp, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(bind))
	if err != nil {
		return errors.New("Discovery DNS TCP bind failed: " + ioError(err).Error())
	}
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return errors.New("Discovery DNS bind failed: " + ioError(err).Error())
	}
	go serveTCP(tcp, zone, corrosionConfig, bind.Addr())

	var active atomic.Int64
	packet := make([]byte, maxDNSPacket)
	for {
		n, source, err := udp.ReadFromUDPAddrPort(packet)
		if err != nil {
			return errors.New("Discovery DNS receive failed: " + ioError(err).Error())
		}
		if active.Add(1) > maxUDPRequests {
			active.Add(-1)
			continue
		}
		request := bytes.Clone(packet[:n])
		// A slow lookup or forward must not delay the other requests.
		go func() {
			defer active.Add(-1)
			response := answerRequest(request, zone, corrosionConfig, maxDNSPacket)
			if response == nil {
				response = forwardUDP(request, bind.Addr())
			}
			if response != nil {
				_, _ = udp.WriteToUDPAddrPort(response, source)
			}
		}()
	}
}
