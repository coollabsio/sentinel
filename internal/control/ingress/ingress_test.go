package ingress

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/protocol/controlv1"
)

func route(hostname, workloadID string, port uint32) *controlv1.IngressRoute {
	return &controlv1.IngressRoute{Host: hostname, WorkloadId: workloadID, Namespace: "default", Port: port}
}

func request(revision uint64, routes ...*controlv1.IngressRoute) *controlv1.IngressReconcileRequest {
	return &controlv1.IngressReconcileRequest{Enabled: true, CaddyVersion: CaddyVersion, Revision: revision, Routes: routes}
}

func name(label, workloadID string) *controlv1.WorkloadName {
	return &controlv1.WorkloadName{Name: label, WorkloadId: workloadID, Namespace: "default"}
}

func named(revision uint64, names ...*controlv1.WorkloadName) *controlv1.IngressReconcileRequest {
	r := request(revision)
	r.Names = names
	return r
}

func endpoint(workloadID, owner, ip string) liveEndpoint {
	return liveEndpoint{workloadID: workloadID, namespace: "default", ownerNodeIP: owner, containerIP: netip.MustParseAddr(ip)}
}

func stored(hostname, workloadID string, port uint32) storedRoute {
	return storedRouteOf(route(hostname, workloadID, port))
}

func some(revision uint64) *uint64 { return &revision }

func decode(t *testing.T, data []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, data)
	}
	return v
}

func config(t *testing.T, routes []storedRoute, endpoints []liveEndpoint) any {
	t.Helper()
	return decode(t, renderCaddyConfig(routes, endpoints, "10.240.0.2", nil, nil))
}

// at walks v by object keys and array indexes, like serde_json's Index. A
// missing step is nil.
func at(v any, path ...any) any {
	for _, step := range path {
		switch key := step.(type) {
		case string:
			object, _ := v.(map[string]any)
			v = object[key]
		case int:
			array, _ := v.([]any)
			if key >= len(array) {
				return nil
			}
			v = array[key]
		}
	}
	return v
}

// jsonOf decodes a JSON literal for comparisons.
func jsonOf(t *testing.T, literal string) any {
	t.Helper()
	return decode(t, []byte(literal))
}

func equalJSON(t *testing.T, got any, want string) {
	t.Helper()
	if expected := jsonOf(t, want); !reflect.DeepEqual(got, expected) {
		gotText, _ := json.Marshal(got)
		t.Fatalf("got %s, want %s", gotText, want)
	}
}

func statementJSON(t *testing.T, statement corrosion.Statement) any {
	t.Helper()
	encoded, err := json.Marshal([]any{statement.SQL, statement.Params})
	if err != nil {
		t.Fatal(err)
	}
	return decode(t, encoded)
}

func TestHostsMustBeLowercaseDottedHostnames(t *testing.T) {
	for _, h := range []string{
		"app.example.com", "a.b", "xn--bcher-kva.example", "my-app.example.com", "1.example.com",
		strings.Repeat("a", 63) + ".com",
	} {
		if !validIngressHost(h) {
			t.Errorf("%s should be valid", h)
		}
	}
	for _, h := range []string{
		"", "localhost", "App.example.com", "*.example.com", "app.example.com.", ".example.com",
		"app..example.com", "-app.example.com", "app-.example.com", "app_1.example.com",
		"app.example.com:80", "10.0.0.1", "::1", "fe80::1", "1.2.3", "999.1.1.1",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat(strings.Repeat("a", 60)+".", 5) + "com",
	} {
		if validIngressHost(h) {
			t.Errorf("%s should be invalid", h)
		}
	}
	if validIngressHost(strings.Repeat("a.", 127)) {
		t.Error("a trailing dot must be invalid")
	}
	longest := strings.Repeat(strings.Repeat("a", 62)+".", 4) + "ab"
	if len(longest) != 254 {
		t.Fatalf("length %d", len(longest))
	}
	if validIngressHost(longest) || !validIngressHost(longest[1:]) {
		t.Error("the length limit is 253")
	}
}

func TestValidationRejectsBadRoutesVersionsAndSizes(t *testing.T) {
	if err := validateRequest(request(1, route("app.example.com", "web", 3000))); err != nil {
		t.Fatal(err)
	}
	if err := validateRequest(request(1)); err != nil {
		t.Fatal(err)
	}
	invalid := []struct {
		name    string
		request *controlv1.IngressReconcileRequest
	}{
		{"revision zero", request(0)},
		{"revision too large", request(math.MaxUint64)},
		{"IP host", request(1, route("192.168.1.10", "web", 3000))},
		{"duplicate host and path", request(1, route("app.example.com", "web", 3000), route("app.example.com", "api", 4000))},
		{"workload label", request(1, route("app.example.com", "web.app", 3000))},
		{"empty workload", request(1, route("app.example.com", "", 3000))},
		{"port zero", request(1, route("app.example.com", "web", 0))},
		{"port too large", request(1, route("app.example.com", "web", 65_536))},
	}
	for _, c := range invalid {
		if validateRequest(c.request) == nil {
			t.Errorf("%s must fail", c.name)
		}
	}

	badNamespace := request(1, route("app.example.com", "web", 3000))
	badNamespace.Routes[0].Namespace = "Default!"
	if validateRequest(badNamespace) == nil {
		t.Error("an invalid namespace must fail")
	}
	// Node endpoints are WireGuard addresses and must never be proxied to.
	badNamespace.Routes[0].Namespace = "nodes"
	if validateRequest(badNamespace) == nil {
		t.Error("the nodes namespace must fail")
	}

	var tooMany []*controlv1.IngressRoute
	for index := 0; index <= maxRoutes; index++ {
		tooMany = append(tooMany, route(fmt.Sprintf("app-%d.example.com", index), "web", 80))
	}
	if err := validateRequest(request(1, tooMany[:maxRoutes]...)); err != nil {
		t.Fatal(err)
	}
	if validateRequest(request(1, tooMany...)) == nil {
		t.Error("too many routes must fail")
	}

	wrongVersion := request(1)
	wrongVersion.CaddyVersion = "v2.10.0"
	if err := validateRequest(wrongVersion); err == nil || !strings.Contains(err.Error(), CaddyVersion) {
		t.Errorf("wrong version: %v", err)
	}
	wrongVersion.CaddyVersion = ""
	if validateRequest(wrongVersion) == nil {
		t.Error("an empty version must fail while enabling")
	}
	// Disabling accepts the pinned or an empty version, with any revision.
	wrongVersion.Enabled = false
	wrongVersion.Revision = 0
	if err := validateRequest(wrongVersion); err != nil {
		t.Fatal(err)
	}
	wrongVersion.CaddyVersion = "v2.10.0"
	if validateRequest(wrongVersion) == nil {
		t.Error("a wrong version must fail while disabling")
	}
}

func TestTransactionUpsertsSortedRoutesThenDeletesOlderRevisions(t *testing.T) {
	transaction, err := routeTransaction(request(7, route("b.example.com", "api", 4000), route("a.example.com", "web", 3000)), 1_700_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(transaction) != 4 {
		t.Fatalf("%d statements", len(transaction))
	}
	for _, statement := range transaction[:2] {
		if statement.SQL != "INSERT INTO ingress_http_routes (host, path, workload_id, namespace, port, redirect_host, http_only, allow_http, temporary_redirect, noindex, strip_path, revision, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (host, path) DO UPDATE SET workload_id = excluded.workload_id, namespace = excluded.namespace, port = excluded.port, redirect_host = excluded.redirect_host, http_only = excluded.http_only, allow_http = excluded.allow_http, temporary_redirect = excluded.temporary_redirect, noindex = excluded.noindex, strip_path = excluded.strip_path, revision = excluded.revision, updated_at = excluded.updated_at WHERE excluded.revision >= ingress_http_routes.revision" {
			t.Fatalf("SQL %s", statement.SQL)
		}
	}
	equalJSON(t, at(statementJSON(t, transaction[0]), 1), `["a.example.com","","web","default",3000,"",0,0,0,0,0,7,1700000000]`)
	equalJSON(t, at(statementJSON(t, transaction[1]), 1), `["b.example.com","","api","default",4000,"",0,0,0,0,0,7,1700000000]`)
	equalJSON(t, statementJSON(t, transaction[2]), `["DELETE FROM ingress_http_routes WHERE revision < ?",[7]]`)
	// Routes without options write no option rows.
	equalJSON(t, statementJSON(t, transaction[3]), `["DELETE FROM ingress_route_options WHERE revision < ?",[7]]`)

	// An empty route set clears every older route.
	empty, err := routeTransaction(request(8), 1)
	if err != nil || len(empty) != 2 {
		t.Fatalf("%v %v", empty, err)
	}
	equalJSON(t, statementJSON(t, empty[0]), `["DELETE FROM ingress_http_routes WHERE revision < ?",[8]]`)
	equalJSON(t, statementJSON(t, empty[1]), `["DELETE FROM ingress_route_options WHERE revision < ?",[8]]`)
}

func protected(hostname string) *controlv1.IngressRoute {
	r := route(hostname, "web", 3000)
	r.BasicAuthUsername = "admin"
	r.BasicAuthPasswordHash = "$2y$10$" + strings.Repeat("a", 53)
	r.AllowedIps = []string{"203.0.113.0/24"}
	r.ResponseHeaders = []*controlv1.IngressHeader{{Name: "X-Frame-Options", Value: "DENY"}}
	r.Compress = true
	return r
}

func TestRouteOptionsAreStoredWithTheRouteRevision(t *testing.T) {
	transaction, err := routeTransaction(request(9, route("b.example.com", "api", 4000), protected("a.example.com")), 5)
	if err != nil {
		t.Fatal(err)
	}
	var options []corrosion.Statement
	for _, statement := range transaction {
		if strings.HasPrefix(statement.SQL, "INSERT INTO ingress_route_options") {
			options = append(options, statement)
		}
	}
	if len(options) != 1 {
		t.Fatalf("%d option rows", len(options))
	}
	want := optionsOf(protected("a.example.com")).stored()
	if options[0].Params[0] != "a.example.com" || options[0].Params[2] != want || options[0].Params[3] != int64(9) {
		t.Fatalf("option row %v", options[0].Params)
	}

	// A stored row with options parses back to the same route.
	row := corrosion.Row{"a.example.com", "", "web", "default", json.Number("3000"), "", json.Number("0"), json.Number("0"),
		json.Number("0"), json.Number("0"), json.Number("0"), json.Number("9"), want}
	parsed, err := parseStoredRoutes([]corrosion.Row{row})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.routes, []storedRoute{storedRouteOf(protected("a.example.com"))}) {
		t.Fatalf("parsed %+v", parsed.routes)
	}
	// The same revision with changed options is a conflict, not a silent skip.
	changed := protected("a.example.com")
	changed.AllowedIps = []string{"198.51.100.0/24"}
	if _, err := planRouteWrite(parsed, request(9, changed), 1); err == nil {
		t.Fatal("changed options at the same revision must conflict")
	}
}

func TestRouteOptionsAreValidatedAndRefusedOnRedirects(t *testing.T) {
	if err := validateRoutes(request(1, protected("a.example.com"))); err != nil {
		t.Fatal(err)
	}
	invalid := protected("a.example.com")
	invalid.RequestHeaders = []*controlv1.IngressHeader{{Name: "Host", Value: "b.example.com"}}
	if validateRoutes(request(1, invalid)) == nil {
		t.Fatal("a Host header must fail")
	}
	redirect := &controlv1.IngressRoute{Host: "www.a.example.com", RedirectHost: "a.example.com", Compress: true}
	if err := validateRoutes(request(1, redirect)); err == nil || err.Error() != "An ingress redirect route cannot have proxy options." {
		t.Fatalf("redirect: %v", err)
	}
	stickyRedirect := &controlv1.IngressRoute{
		Host: "www.a.example.com", RedirectHost: "a.example.com",
		StickySessionCookieName: "lb", StickySessionSecret: "0123456789abcdef",
	}
	if err := validateRoutes(request(1, stickyRedirect)); err == nil || err.Error() != "An ingress redirect route cannot have proxy options." {
		t.Fatalf("sticky redirect: %v", err)
	}
	badSticky := route("a.example.com", "web", 3000)
	badSticky.StickySessionCookieName = "Bad Name"
	badSticky.StickySessionSecret = "0123456789abcdef"
	if validateRoutes(request(1, badSticky)) == nil {
		t.Fatal("an invalid sticky session cookie name must fail")
	}
}

func TestMaintenanceIsRefusedOnRedirects(t *testing.T) {
	for _, redirect := range []*controlv1.IngressRoute{
		{Host: "www.a.example.com", RedirectHost: "a.example.com", Maintenance: true},
		{Host: "www.a.example.com", RedirectHost: "a.example.com", Maintenance: true, MaintenancePage: "<p>x</p>"},
	} {
		if err := validateRoutes(request(1, redirect)); err == nil || err.Error() != "An ingress redirect route cannot have proxy options." {
			t.Fatalf("maintenance redirect: %v", err)
		}
	}
	pageOnly := route("a.example.com", "web", 3000)
	pageOnly.MaintenancePage = "<p>x</p>"
	if err := validateRoutes(request(1, pageOnly)); err == nil || err.Error() != "The maintenance page of an ingress route needs maintenance." {
		t.Fatalf("page without maintenance: %v", err)
	}
}

func TestMaintenanceRouteAnswers503WithThePageInsteadOfProxying(t *testing.T) {
	plain := route("app.example.com", "web", 3000)
	plain.Maintenance = true
	plain.Compress = true
	plain.BasicAuthUsername = "admin"
	plain.BasicAuthPasswordHash = "$2y$10$" + strings.Repeat("a", 53)
	plain.AllowedIps = []string{"203.0.113.0/24"}
	stopped := route("stopped.example.com", "gone", 3000)
	stopped.Maintenance = true
	stopped.MaintenancePage = "<h1>Back soon</h1>"
	config := decode(t, renderCaddyConfig(
		[]storedRoute{storedRouteOf(plain), storedRouteOf(stopped)},
		[]liveEndpoint{endpoint("web", "10.240.0.2", "100.64.0.10")}, "10.240.0.2", nil, nil))
	routes := at(config, "apps", "http", "servers", "ingress", "routes")
	handle := at(routes, 0, "handle")
	if got := handlerNames(t, handle); !reflect.DeepEqual(got, []string{"subroute", "authentication", "encode", "static_response"}) {
		t.Fatalf("handlers %v", got)
	}
	response := at(handle, 3)
	equalJSON(t, at(response, "status_code"), `503`)
	equalJSON(t, at(response, "headers"), `{"Cache-Control":["no-store"],"Content-Type":["text/html; charset=utf-8"],"Retry-After":["300"]}`)
	if at(response, "body") != escapePlaceholders(maintenancePage) || !strings.Contains(maintenancePage, "We are doing some maintenance") {
		t.Fatalf("body %.80q", at(response, "body"))
	}
	// No upstream: the maintenance page, not the 503 error.
	stoppedHandle := at(routes, 1, "handle")
	if got := handlerNames(t, stoppedHandle); !reflect.DeepEqual(got, []string{"static_response"}) {
		t.Fatalf("handlers %v", got)
	}
	equalJSON(t, at(stoppedHandle, 0, "body"), `"<h1>Back soon</h1>"`)
}

func handlerNames(t *testing.T, handle any) []string {
	t.Helper()
	var names []string
	for _, handler := range handle.([]any) {
		names = append(names, at(handler, "handler").(string))
	}
	return names
}

func TestRendersRouteOptionsBeforeTheProxyAndFailsClosed(t *testing.T) {
	r := storedRouteOf(protected("a.example.com"))
	r.path = "/api"
	r.stripPath = true
	r.noindex = true
	endpoints := []liveEndpoint{endpoint("web", "10.240.0.2", "100.64.0.5")}
	handle := at(config(t, []storedRoute{r}, endpoints), "apps", "http", "servers", "ingress", "routes", 0, "handle")
	want := []string{"subroute", "authentication", "headers", "headers", "encode", "rewrite", "reverse_proxy"}
	if got := handlerNames(t, handle); !reflect.DeepEqual(got, want) {
		t.Fatalf("handlers %v", got)
	}

	// Changed stored options are not served without their protection.
	r.options = `{"allowed_ips":["0.0.0.0/0"],"unknown":1}`
	handle = at(config(t, []storedRoute{r}, endpoints), "apps", "http", "servers", "ingress", "routes", 0, "handle")
	if len(handle.([]any)) != 1 || at(handle, 0, "status_code") != float64(503) {
		t.Fatalf("handle %v", handle)
	}
}

func TestRouteWritesRejectStaleRevisionsAndAreIdempotent(t *testing.T) {
	routes := []*controlv1.IngressRoute{route("a.example.com", "web", 3000), route("b.example.com", "api", 4000)}
	current := storedRoutes{
		revision:      some(5),
		routes:        []storedRoute{stored("b.example.com", "api", 4000), stored("a.example.com", "web", 3000)},
		namesRevision: some(5),
	}
	// Nothing stored yet: write.
	if transaction, err := planRouteWrite(storedRoutes{}, request(1, routes...), 10); err != nil || transaction == nil {
		t.Fatalf("%v %v", transaction, err)
	}
	// A newer revision: write.
	if transaction, err := planRouteWrite(current, request(6), 10); err != nil || transaction == nil {
		t.Fatalf("%v %v", transaction, err)
	}
	// The same revision and routes, in any order: no write.
	reversed := []*controlv1.IngressRoute{routes[1], routes[0]}
	if transaction, err := planRouteWrite(current, request(5, reversed...), 10); err != nil || transaction != nil {
		t.Fatalf("%v %v", transaction, err)
	}
	// The same revision with other routes conflicts.
	if _, err := planRouteWrite(current, request(5, route("a.example.com", "web", 3001)), 10); err == nil || !strings.Contains(err.Error(), "different ingress routes") {
		t.Fatalf("conflict: %v", err)
	}
	// A route of the same revision that replicates column by column is read
	// again until it is complete.
	partial := current
	partial.routes = []storedRoute{stored("a.example.com", "web", 3001)}
	partialReads := 0
	partial.reread = func() (storedRoutes, error) {
		partialReads++
		return current, nil
	}
	if transaction, err := planRouteWrite(partial, request(5, routes...), 10); err != nil || transaction != nil || partialReads == 0 {
		t.Fatalf("partial routes: %v %v reads=%d", transaction, err, partialReads)
	}
	// A conflicting route that stays after the retry limit still fails with
	// the same message after the time for the replication.
	conflict := current
	conflict.routes = []storedRoute{stored("a.example.com", "web", 3001), stored("b.example.com", "api", 4000)}
	conflictReads := 0
	conflict.reread = func() (storedRoutes, error) {
		conflictReads++
		return conflict, nil
	}
	if _, err := planRouteWrite(conflict, request(5, routes...), 10); err == nil || !strings.Contains(err.Error(), "different ingress routes") || conflictReads == 0 {
		t.Fatalf("real route conflict: %v reads=%d", err, conflictReads)
	}
	// An older revision is a stale writer.
	if _, err := planRouteWrite(current, request(4, routes...), 10); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale: %v", err)
	}
}

func TestNamesAreValidatedLikeRoutes(t *testing.T) {
	if err := validateRequest(named(1, name("api", "uuid-api"))); err != nil {
		t.Fatal(err)
	}
	// Revision 0 may only disable Caddy, without tables.
	disable := named(0)
	disable.Enabled = false
	if err := validateRequest(disable); err != nil {
		t.Fatal(err)
	}
	disable.Names = []*controlv1.WorkloadName{name("api", "uuid-api")}
	if validateRequest(disable) == nil {
		t.Fatal("names at revision 0 must fail")
	}

	invalid := []struct {
		label string
		names []*controlv1.WorkloadName
	}{
		{"name label", []*controlv1.WorkloadName{name("api.v1", "uuid-api")}},
		{"empty name", []*controlv1.WorkloadName{name("", "uuid-api")}},
		{"workload label", []*controlv1.WorkloadName{name("api", "uuid_api")}},
		{"duplicate names", []*controlv1.WorkloadName{name("api", "uuid-api"), name("api", "uuid-web")}},
	}
	for _, c := range invalid {
		if validateRequest(named(1, c.names...)) == nil {
			t.Errorf("%s must fail", c.label)
		}
	}
	// Node names are endpoint rows of their own, never mapped names.
	node := named(1, name("worker-1", "uuid-api"))
	node.Names[0].Namespace = "nodes"
	if validateRequest(node) == nil {
		t.Error("a name in the nodes namespace must fail")
	}
	// Two names may point at one workload.
	if err := validateRequest(named(1, name("api", "uuid-api"), name("backend", "uuid-api"))); err != nil {
		t.Fatal(err)
	}

	// A stack service name may hold `_` inside; default names may not.
	for _, c := range []struct {
		namespace, service string
		accepted           bool
	}{
		{"shop", "rallly_db", true}, {"shop", "a_b_c", true}, {"shop", "_db", false}, {"shop", "db_", false},
		{"shop", "db_-x", true}, {"shop", "db.x", false}, {"default", "rallly_db", false},
		{"cluster", "rallly_db", false}, {"nodes", "rallly_db", false}, {"sh_op", "db", false},
	} {
		n := name(c.service, "uuid-api")
		n.Namespace = c.namespace
		if got := validateRequest(named(1, n)) == nil; got != c.accepted {
			t.Errorf("%s.%s accepted = %v", c.service, c.namespace, got)
		}
	}

	var tooMany []*controlv1.WorkloadName
	for index := 0; index <= maxNames; index++ {
		tooMany = append(tooMany, name(fmt.Sprintf("app-%d", index), "uuid-api"))
	}
	if err := validateRequest(named(1, tooMany[:maxNames]...)); err != nil {
		t.Fatal(err)
	}
	if validateRequest(named(1, tooMany...)) == nil {
		t.Error("too many names must fail")
	}
}

func TestNameWritesAreRevisionedIndependentlyOfRoutes(t *testing.T) {
	req := request(5, route("a.example.com", "uuid-web", 3000))
	req.Names = []*controlv1.WorkloadName{name("web", "uuid-web"), name("api", "uuid-api")}
	routesOnly := storedRoutes{revision: some(5), routes: []storedRoute{stored("a.example.com", "uuid-web", 3000)}}

	// The routes are current, so only the names are written: sorted, then
	// older revisions are deleted.
	transaction, err := planRouteWrite(routesOnly, req, 10)
	if err != nil || len(transaction) != 3 {
		t.Fatalf("%v %v", transaction, err)
	}
	equalJSON(t, statementJSON(t, transaction[0]), `["INSERT INTO workload_names (namespace, name, workload_id, revision, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (namespace, name) DO UPDATE SET workload_id = excluded.workload_id, revision = excluded.revision, updated_at = excluded.updated_at WHERE excluded.revision >= workload_names.revision",["default","api","uuid-api",5,10]]`)
	equalJSON(t, at(statementJSON(t, transaction[1]), 1), `["default","web","uuid-web",5,10]`)
	equalJSON(t, statementJSON(t, transaction[2]), `["DELETE FROM workload_names WHERE revision < ?",[5]]`)

	// Both tables current: nothing to write.
	current := routesOnly
	current.namesRevision = some(5)
	current.names = []storedName{storedNameOf(req.Names[1]), storedNameOf(req.Names[0])}
	if transaction, err := planRouteWrite(current, req, 10); err != nil || transaction != nil {
		t.Fatalf("%v %v", transaction, err)
	}
	// Part of the names of the same revision (replication in progress):
	// write them.
	partial := current
	partial.names = current.names[:1]
	if transaction, err := planRouteWrite(partial, req, 10); err != nil || transaction == nil {
		t.Fatalf("%v %v", transaction, err)
	}
	// A name row of the same revision that replicates column by column is
	// read again until it is complete.
	partialRow := current
	partialRow.names = []storedName{{namespace: "default", name: "web", workloadID: ""}, storedNameOf(req.Names[1])}
	partialReads := 0
	partialRow.reread = func() (storedRoutes, error) {
		partialReads++
		return current, nil
	}
	if transaction, err := planRouteWrite(partialRow, req, 10); err != nil || transaction != nil || partialReads == 0 {
		t.Fatalf("partial name row: %v %v reads=%d", transaction, err, partialReads)
	}
	// A rename at the same revision conflicts; an older revision is stale.
	renamed := proto.Clone(req).(*controlv1.IngressReconcileRequest)
	renamed.Names[0].Name = "frontend"
	if _, err := planRouteWrite(current, renamed, 10); err == nil || !strings.Contains(err.Error(), "different internal names") {
		t.Fatalf("rename: %v", err)
	}
	// A conflicting name that stays after the retry limit still fails with
	// the same message after the time for the replication.
	conflict := current
	conflict.names = []storedName{storedNameOf(req.Names[1]), {namespace: "default", name: "web", workloadID: "uuid-old"}}
	conflictReads := 0
	conflict.reread = func() (storedRoutes, error) {
		conflictReads++
		return conflict, nil
	}
	if _, err := planRouteWrite(conflict, req, 10); err == nil || !strings.Contains(err.Error(), "different internal names") || conflictReads == 0 {
		t.Fatalf("real name conflict: %v reads=%d", err, conflictReads)
	}
	stale := current
	stale.namesRevision = some(6)
	if _, err := planRouteWrite(stale, req, 10); err == nil || !strings.Contains(err.Error(), "internal names are stale") {
		t.Fatalf("stale: %v", err)
	}

	var parsed storedRoutes
	if err := parseStoredNames([]corrosion.Row{
		{"default", "api", "uuid-api", json.Number("4")},
		{"default", "web", "uuid-web", json.Number("4")},
	}, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.namesRevision == nil || *parsed.namesRevision != 4 || parsed.names[1] != storedNameOf(name("web", "uuid-web")) {
		t.Fatalf("parsed %+v", parsed)
	}
	if parseStoredNames([]corrosion.Row{{"default"}}, &parsed) == nil {
		t.Fatal("a short row must fail")
	}
}

func TestQueryEventsParseRowsAndRejectErrorsOrTruncation(t *testing.T) {
	output := `{"columns":["host","path","workload_id","namespace","port","redirect_host","http_only","allow_http","temporary_redirect","noindex","strip_path","revision"]}
{"row":[1,["a.example.com","","web","default",3000,"",0,0,0,0,0,7,""]]}
{"row":[2,["b.example.com","","api","default",4000,"",0,0,0,0,0,7,""]]}
{"eoq":{"time":0.001}}
`
	rows, err := corrosion.ParseQueryEvents([]byte(output))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseStoredRoutes(rows)
	if err != nil {
		t.Fatal(err)
	}
	if *parsed.revision != 7 || !reflect.DeepEqual(parsed.routes, []storedRoute{stored("a.example.com", "web", 3000), stored("b.example.com", "api", 4000)}) {
		t.Fatalf("parsed %+v", parsed)
	}

	empty, err := corrosion.ParseQueryEvents([]byte("{\"columns\":[]}\n{\"eoq\":{\"time\":0.0}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := parseStoredRoutes(empty); err != nil || !reflect.DeepEqual(parsed, storedRoutes{}) {
		t.Fatalf("%+v %v", parsed, err)
	}

	if _, err := corrosion.ParseQueryEvents([]byte("{\"columns\":[]}\n{\"row\":[1,[\"a\"]]}\n")); err == nil {
		t.Error("a stream without its end must fail")
	}
	if _, err := corrosion.ParseQueryEvents([]byte("{\"error\":\"no such table: ingress_http_routes\"}\n")); err == nil || !strings.Contains(err.Error(), "no such table") {
		t.Errorf("error event: %v", err)
	}
	if _, err := corrosion.ParseQueryEvents([]byte("not json")); err == nil {
		t.Error("invalid JSON must fail")
	}
	if _, err := parseStoredRoutes([]corrosion.Row{{"a.example.com", json.Number("1")}}); err == nil {
		t.Error("a short row must fail")
	}
}

func TestLiveEndpointsSkipNodeRowsAndHostLocalAddresses(t *testing.T) {
	rows := []corrosion.Row{
		{"web", "default", "10.240.0.2", "100.64.0.5"},
		{"worker-1", "nodes", "10.240.0.2", "10.240.0.2"},
		{"web", "default", "10.240.0.3", "127.0.0.1"},
		{"web", "default", "10.240.0.3", "169.254.1.1"},
		{"web", "default", "10.240.0.3", "not-an-ip"},
		{"web.bad", "default", "10.240.0.3", "100.64.1.5"},
		{"web", "default"},
	}
	if got := parseLiveEndpoints(rows); !reflect.DeepEqual(got, []liveEndpoint{endpoint("web", "10.240.0.2", "100.64.0.5")}) {
		t.Fatalf("endpoints %+v", got)
	}
}

func TestEndpointQuerySelectsOnlyLiveRunningWorkloads(t *testing.T) {
	for _, part := range []string{"state = 'running'", "health NOT IN ('unhealthy', 'starting')", "expires_at > unixepoch()", "namespace != 'nodes'"} {
		if !strings.Contains(endpointsQuerySQL, part) {
			t.Errorf("missing %s", part)
		}
	}
	if !strings.Contains(routesQuerySQL, "WHERE r.revision = (SELECT MAX(revision) FROM ingress_http_routes)") {
		t.Error("the routes query must read the newest revision")
	}
}

func TestASingleUpstreamHasNoPassiveHealthCheck(t *testing.T) {
	rendered := config(t, []storedRoute{stored("app.example.com", "web", 3000)}, []liveEndpoint{endpoint("web", "10.240.0.2", "100.64.0.8")})
	proxy := at(rendered, "apps", "http", "servers", "ingress", "routes", 0, "handle", 0)
	equalJSON(t, at(proxy, "upstreams"), `[{"dial":"100.64.0.8:3000"}]`)
	// Caddy dials it again until try_duration, for example while its
	// container restarts.
	if _, ok := proxy.(map[string]any)["health_checks"]; ok {
		t.Fatal("a single upstream must not have a health check")
	}
}

func TestRendersLocalUpstreamsFirstWithPassiveHealthAndRoundRobin(t *testing.T) {
	rendered := config(t, []storedRoute{stored("app.example.com", "web", 3000)}, []liveEndpoint{
		endpoint("web", "10.240.0.4", "100.64.2.9"),
		endpoint("web", "10.240.0.3", "100.64.1.7"),
		endpoint("web", "10.240.0.2", "100.64.0.8"),
		endpoint("web", "10.240.0.2", "100.64.0.10"),
		endpoint("web", "10.240.0.3", "100.64.1.7"),
		endpoint("api", "10.240.0.2", "100.64.0.11"),
	})
	server := at(rendered, "apps", "http", "servers", "ingress")
	equalJSON(t, at(server, "listen"), `[":80"]`)
	equalJSON(t, at(server, "automatic_https"), `{"disable":true}`)
	routes := at(server, "routes").([]any)
	if len(routes) != 2 {
		t.Fatalf("%d routes", len(routes))
	}
	equalJSON(t, at(routes[0], "match"), `[{"host":["app.example.com"]}]`)
	equalJSON(t, at(routes[0], "terminal"), `true`)
	proxy := at(routes[0], "handle", 0)
	equalJSON(t, at(proxy, "handler"), `"reverse_proxy"`)
	equalJSON(t, at(proxy, "upstreams"), `[{"dial":"100.64.0.8:3000"},{"dial":"100.64.0.10:3000"},{"dial":"100.64.1.7:3000"},{"dial":"100.64.2.9:3000"}]`)
	equalJSON(t, at(proxy, "load_balancing"), `{"selection_policy":{"policy":"round_robin"},"try_duration":"5s","try_interval":"250ms"}`)
	equalJSON(t, at(proxy, "health_checks"), `{"passive":{"fail_duration":"5s","max_fails":1}}`)
	equalJSON(t, at(proxy, "transport"), `{"protocol":"http","dial_timeout":"1s"}`)
	// The client Host header is passed through: no header rewrite.
	if _, ok := proxy.(map[string]any)["headers"]; ok {
		t.Fatal("the proxy must not rewrite headers")
	}
	if strings.Contains(string(renderCaddyConfig(nil, nil, "", nil, nil)), "Host") {
		t.Fatal("the empty configuration must not mention Host")
	}
}

func TestARouteWithoutUpstreamsShowsThe503PageAndUnknownHostsThe404Page(t *testing.T) {
	certificate := loadedCertificate{host: "app.example.com", certificateFile: "/c.crt", keyFile: "/c.key", fingerprint: "fp"}
	// HTTP is allowed, so both servers serve the route.
	app := stored("app.example.com", "web", 3000)
	app.allowHTTP = true
	rendered := decode(t, renderCaddyConfig([]storedRoute{app}, []liveEndpoint{endpoint("api", "10.240.0.2", "100.64.0.5")}, "10.240.0.2", nil, []loadedCertificate{certificate}))
	for _, name := range []string{"ingress", "ingress_tls"} {
		server := at(rendered, "apps", "http", "servers", name)
		routes := at(server, "routes").([]any)
		equalJSON(t, at(routes[len(routes)-2], "handle"), `[{"handler":"error","status_code":503}]`)
		fallback := routes[len(routes)-1]
		if _, ok := fallback.(map[string]any)["match"]; ok {
			t.Fatal("the fallback must match everything")
		}
		equalJSON(t, at(fallback, "handle"), `[{"handler":"error","status_code":404}]`)
		errorRoutes := at(server, "errors", "routes").([]any)
		for index, want := range []struct {
			expression string
			status     float64
			heading    string
		}{
			{"{http.error.status_code} == 404", 404, "<h1>There is no site at this address</h1>"},
			{"{http.error.status_code} in [502, 503, 504]", 503, "<h1>This site is not available at the moment</h1>"},
		} {
			route := errorRoutes[index]
			page := at(route, "handle", 0)
			if at(route, "match", 0, "expression") != want.expression || at(page, "status_code") != want.status {
				t.Fatalf("%s error route %d: %v", name, index, route)
			}
			equalJSON(t, at(page, "headers"), `{"Cache-Control":["no-store"],"Content-Type":["text/html; charset=utf-8"]}`)
			body := at(page, "body").(string)
			if !strings.Contains(body, want.heading) || !strings.Contains(body, "location.hostname") {
				t.Fatalf("%s error page %d does not show the heading and the host", name, index)
			}
		}
	}
}

func TestRenderingIsDeterministicAndKeepsTheAdminSocket(t *testing.T) {
	routes := []storedRoute{stored("b.example.com", "api", 4000), stored("a.example.com", "web", 3000)}
	endpoints := []liveEndpoint{
		endpoint("web", "10.240.0.3", "100.64.1.7"),
		endpoint("api", "10.240.0.2", "100.64.0.5"),
		endpoint("web", "10.240.0.2", "100.64.0.6"),
	}
	shuffledRoutes := []storedRoute{routes[1], routes[0]}
	shuffledEndpoints := []liveEndpoint{endpoints[1], endpoints[2], endpoints[0]}

	first := renderCaddyConfig(routes, endpoints, "10.240.0.2", nil, nil)
	if string(first) != string(renderCaddyConfig(shuffledRoutes, shuffledEndpoints, "10.240.0.2", nil, nil)) {
		t.Fatal("rendering depends on input order")
	}
	rendered := decode(t, first)
	var hosts []string
	for _, r := range at(rendered, "apps", "http", "servers", "ingress", "routes").([]any) {
		if h, ok := at(r, "match", 0, "host", 0).(string); ok {
			hosts = append(hosts, h)
		}
	}
	if !reflect.DeepEqual(hosts, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("hosts %v", hosts)
	}
	equalJSON(t, at(rendered, "admin"), `{"listen":"unix//run/coolify-ingress/admin.sock","config":{"persist":false}}`)

	bootstrap := decode(t, bootstrapConfig())
	if !reflect.DeepEqual(at(bootstrap, "admin"), at(rendered, "admin")) {
		t.Fatal("the bootstrap configuration must keep the admin socket")
	}
	if n := len(at(bootstrap, "apps", "http", "servers", "ingress", "routes").([]any)); n != 1 {
		t.Fatalf("%d bootstrap routes", n)
	}
}

func TestConfigIsWrittenOnlyWhenChangedAndLoadedUntilAccepted(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, configFile)
	var state renderState
	first := renderCaddyConfig([]storedRoute{stored("a.example.com", "web", 80)}, nil, "", nil, nil)

	// Caddy is down: the file is written and the load stays pending.
	outcome, err := applyConfig(root, first, &state, func([]byte) (bool, error) { return false, nil })
	if err != nil || outcome != (renderOutcome{written: true, loaded: false}) {
		t.Fatalf("%+v %v", outcome, err)
	}
	if contents, _ := os.ReadFile(path); string(contents) != string(first) {
		t.Fatal("the configuration was not written")
	}
	info, _ := os.Stat(path)
	modified := info.ModTime()

	// Caddy rejects it: the file stays, the error surfaces.
	if _, err := applyConfig(root, first, &state, func([]byte) (bool, error) { return false, fmt.Errorf("rejected") }); err == nil {
		t.Fatal("a rejected load must fail")
	}
	// Caddy is back: the same file is loaded once, without a rewrite.
	outcome, err = applyConfig(root, first, &state, func(config []byte) (bool, error) {
		if string(config) != string(first) {
			t.Fatal("another configuration was loaded")
		}
		return true, nil
	})
	if err != nil || outcome != (renderOutcome{written: false, loaded: true}) {
		t.Fatalf("%+v %v", outcome, err)
	}
	outcome, err = applyConfig(root, first, &state, func([]byte) (bool, error) { panic("no reload expected") })
	if err != nil || outcome != (renderOutcome{written: false, loaded: true}) {
		t.Fatalf("%+v %v", outcome, err)
	}
	if info, _ := os.Stat(path); !info.ModTime().Equal(modified) {
		t.Fatal("an unchanged configuration was rewritten")
	}

	// A changed configuration is written and loaded.
	second := renderCaddyConfig([]storedRoute{stored("b.example.com", "web", 80)}, nil, "", nil, nil)
	outcome, err = applyConfig(root, second, &state, func([]byte) (bool, error) { return true, nil })
	if err != nil || outcome != (renderOutcome{written: true, loaded: true}) {
		t.Fatalf("%+v %v", outcome, err)
	}
	if contents, _ := os.ReadFile(path); string(contents) != string(second) {
		t.Fatal("the changed configuration was not written")
	}
}

func TestRenderingIsSkippedUntilIngressIsEnabled(t *testing.T) {
	ingress := newIngress(t.TempDir())
	var state renderState
	noLoad := func([]byte) (bool, error) { t.Fatal("no load expected"); return false, nil }
	if outcome, err := ingress.renderOnce(&state, noLoad); err != nil || outcome.skipped != "ingress is not enabled on this Node" {
		t.Fatalf("%+v %v", outcome, err)
	}
	if err := host.AtomicWrite(stateFile(ingress.root), []byte("enabled\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if outcome, err := ingress.renderOnce(&state, noLoad); err != nil || outcome.skipped != "this Node is not in a cluster" {
		t.Fatalf("%+v %v", outcome, err)
	}
	if exists(filepath.Join(ingress.root, configFile)) {
		t.Fatal("no configuration may be written")
	}
}

func TestIngressUnitRunsCaddyHardenedWithOnlyTheBindCapability(t *testing.T) {
	unit := UnitText()
	unitSection, serviceSection, found := strings.Cut(unit, "[Service]")
	if !found || !strings.Contains(unitSection, "StartLimitIntervalSec=0\n") {
		t.Fatal("the unit section must disable the start limit")
	}
	if !strings.Contains(serviceSection, "ExecStart=/usr/local/bin/caddy run --config /etc/coolify-ingress/caddy.json\n") {
		t.Fatal("ExecStart")
	}
	for _, line := range []string{
		"User=coolify-ingress", "Group=coolify-ingress", "AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "NoNewPrivileges=true", "PrivateTmp=true",
		"ProtectSystem=strict", "ProtectHome=true", "RuntimeDirectory=coolify-ingress",
		"StateDirectory=coolify-ingress", "Restart=always", "RestartSec=2s",
	} {
		if !strings.Contains(serviceSection, line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
	if !strings.HasSuffix(unit, "[Install]\nWantedBy=multi-user.target\n") || strings.Contains(unit, "--adapter") {
		t.Fatal("install section")
	}
	if host.IngressUnit != "coolify-ingress.service" {
		t.Fatal("unit name")
	}
}

func TestCaddyDownloadsArePinnedPerArchitecture(t *testing.T) {
	url, checksum, err := caddyDownload("x86_64\n")
	if err != nil || url != "https://github.com/caddyserver/caddy/releases/download/v2.11.7/caddy_2.11.7_linux_amd64.tar.gz" || checksum != caddySHA512LinuxAmd64 {
		t.Fatalf("%s %s %v", url, checksum, err)
	}
	url, checksum, err = caddyDownload("aarch64")
	if err != nil || !strings.HasSuffix(url, "/caddy_2.11.7_linux_arm64.tar.gz") || checksum != caddySHA512LinuxArm64 {
		t.Fatalf("%s %s %v", url, checksum, err)
	}
	if _, _, err := caddyDownload("riscv64"); err == nil {
		t.Fatal("riscv64 must be unsupported")
	}
	for _, checksum := range []string{caddySHA512LinuxAmd64, caddySHA512LinuxArm64} {
		if len(checksum) != 128 || strings.Trim(checksum, "0123456789abcdef") != "" {
			t.Fatalf("checksum %s", checksum)
		}
	}
	path := filepath.Join(t.TempDir(), "archive")
	if err := os.WriteFile(path, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if sum, err := host.Sha512File(path); err != nil || sum != "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" {
		t.Fatalf("%s %v", sum, err)
	}
}

func clusterRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for file, contents := range map[string]string{corrosion.OwnerFile: "10.240.0.2\n", corrosion.NodeNameFile: "worker-1\n"} {
		if err := host.AtomicWrite(filepath.Join(root, file), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestEnablingRequiresAClusterAndDisablingCleansUpIdempotently(t *testing.T) {
	outside := newIngress(t.TempDir())
	if _, err := outside.reconcile(request(1)); err == nil || !strings.Contains(err.Error(), "not in a cluster") {
		t.Fatalf("outside: %v", err)
	}
	if outside.Enabled() {
		t.Fatal("ingress must stay disabled outside a cluster")
	}

	root := clusterRoot(t)
	ingress := newIngress(root)
	enable := request(3, route("app.example.com", "web", 3000))
	result, err := ingress.reconcile(enable)
	if err != nil {
		t.Fatal(err)
	}
	want := &controlv1.IngressReconcileResult{Enabled: true, CaddyVersion: CaddyVersion, Revision: 3, RouteCount: 1}
	if !proto.Equal(result, want) {
		t.Fatalf("result %v", result)
	}
	if !ingress.Enabled() {
		t.Fatal("ingress must be enabled")
	}
	if contents, _ := os.ReadFile(filepath.Join(root, host.IngressUnitFile)); string(contents) != UnitText() {
		t.Fatal("unit file")
	}
	// The unprivileged Caddy user must reach its configuration: no root-only
	// directory such as /etc/coolify on the path.
	if strings.HasPrefix(configFile, "etc/coolify/") {
		t.Fatal("the configuration must be outside /etc/coolify")
	}
	if m := mode(t, filepath.Join(root, configDir)); m != 0o755 {
		t.Fatalf("directory mode %o", m)
	}
	if m := mode(t, filepath.Join(root, configFile)); m != 0o644 {
		t.Fatalf("file mode %o", m)
	}
	if contents, _ := os.ReadFile(filepath.Join(root, configFile)); string(contents) != string(bootstrapConfig()) {
		t.Fatal("the bootstrap configuration was not written")
	}
	if schema, _ := os.ReadFile(filepath.Join(root, "etc/corrosion/schemas/coolify.sql")); !strings.Contains(string(schema), "CREATE TABLE IF NOT EXISTS ingress_http_routes") {
		t.Fatal("the Corrosion schema was not installed")
	}

	// A rendered configuration survives a repeated enable.
	if err := os.WriteFile(filepath.Join(root, configFile), []byte("{\"rendered\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if again, err := ingress.reconcile(enable); err != nil || !proto.Equal(again, result) {
		t.Fatalf("%v %v", again, err)
	}
	if contents, _ := os.ReadFile(filepath.Join(root, configFile)); string(contents) != "{\"rendered\":true}\n" {
		t.Fatal("a repeated enable replaced the rendered configuration")
	}

	// A Node that is not an ingress Node gets the same tables.
	disable := proto.Clone(enable).(*controlv1.IngressReconcileRequest)
	disable.Enabled = false
	disable.Names = []*controlv1.WorkloadName{name("web", "web")}
	for range 2 {
		result, err := ingress.reconcile(disable)
		want := &controlv1.IngressReconcileResult{CaddyVersion: CaddyVersion, Revision: 3, RouteCount: 1, NameCount: 1}
		if err != nil || !proto.Equal(result, want) {
			t.Fatalf("%v %v", result, err)
		}
		if ingress.Enabled() || exists(filepath.Join(root, host.IngressUnitFile)) || exists(filepath.Join(root, configFile)) || exists(filepath.Join(root, configDir)) {
			t.Fatal("disabling must remove the ingress files")
		}
	}
	// Cluster identity and the Corrosion schema are untouched.
	if !exists(filepath.Join(root, corrosion.OwnerFile)) || !exists(filepath.Join(root, "etc/corrosion/schemas/coolify.sql")) {
		t.Fatal("disabling must keep the cluster files")
	}
}
