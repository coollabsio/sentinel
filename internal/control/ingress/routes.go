package ingress

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/protocol/controlv1"
)

const (
	maxRoutes = 10_000
	maxNames  = 10_000
	// nodeNamespace holds Node WireGuard addresses, never workloads.
	nodeNamespace = "nodes"

	// routeConflictRetryInterval and routeConflictRetryLimit bound how long
	// a row of the requested revision may still be replicating before a
	// different stored row is a conflict.
	routeConflictRetryInterval = 100 * time.Millisecond
	routeConflictRetryLimit    = 2 * time.Second

	routesQuerySQL = "SELECT r.host, r.path, r.workload_id, r.namespace, r.port, r.redirect_host, r.http_only, r.allow_http, r.temporary_redirect, r.noindex, r.strip_path, r.revision, COALESCE(o.options, '') FROM ingress_http_routes r LEFT JOIN ingress_route_options o ON o.host = r.host AND o.path = r.path AND o.revision = r.revision WHERE r.revision = (SELECT MAX(revision) FROM ingress_http_routes) ORDER BY r.host, r.path"
	namesQuerySQL  = "SELECT namespace, name, workload_id, revision FROM workload_names WHERE revision = (SELECT MAX(revision) FROM workload_names) ORDER BY namespace, name"
	// endpointsQuerySQL selects the live workload endpoints that may get
	// ingress traffic.
	endpointsQuerySQL = "SELECT workload_id, namespace, owner_node_ip, container_ip FROM workload_endpoints WHERE namespace != 'nodes' AND state = 'running' AND health NOT IN ('unhealthy', 'starting') AND expires_at > unixepoch() ORDER BY namespace, workload_id, owner_node_ip, container_ip"

	routeUpsertSQL   = "INSERT INTO ingress_http_routes (host, path, workload_id, namespace, port, redirect_host, http_only, allow_http, temporary_redirect, noindex, strip_path, revision, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (host, path) DO UPDATE SET workload_id = excluded.workload_id, namespace = excluded.namespace, port = excluded.port, redirect_host = excluded.redirect_host, http_only = excluded.http_only, allow_http = excluded.allow_http, temporary_redirect = excluded.temporary_redirect, noindex = excluded.noindex, strip_path = excluded.strip_path, revision = excluded.revision, updated_at = excluded.updated_at WHERE excluded.revision >= ingress_http_routes.revision"
	optionsUpsertSQL = "INSERT INTO ingress_route_options (host, path, options, revision, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (host, path) DO UPDATE SET options = excluded.options, revision = excluded.revision, updated_at = excluded.updated_at WHERE excluded.revision >= ingress_route_options.revision"
	nameUpsertSQL    = "INSERT INTO workload_names (namespace, name, workload_id, revision, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (namespace, name) DO UPDATE SET workload_id = excluded.workload_id, revision = excluded.revision, updated_at = excluded.updated_at WHERE excluded.revision >= workload_names.revision"
)

// validIngressHost accepts a lowercase RFC 1123 hostname with at least two
// labels. IP addresses, wildcards and a trailing dot are rejected.
func validIngressHost(hostname string) bool {
	if hostname == "" || len(hostname) > 253 || !strings.Contains(hostname, ".") || strings.HasSuffix(hostname, ".") {
		return false
	}
	if _, ok := parseIP(hostname); ok {
		return false
	}
	labels := strings.Split(hostname, ".")
	// An all-numeric top-level label is an IP address in disguise (RFC 3696).
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// validRoutePath accepts empty, or `/segment...` without a trailing slash.
// `*` is a wildcard in Caddy path matchers, so it is rejected with
// whitespace and control bytes.
func validRoutePath(path string) bool {
	if path == "" {
		return true
	}
	if len(path) > 255 || !strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return false
	}
	for i := 0; i < len(path); i++ {
		if c := path[i]; c < 0x21 || c > 0x7e || c == '?' || c == '#' || c == '*' {
			return false
		}
	}
	return true
}

// validateRoutes checks the routes, names and revision. The Caddy version is
// checked by validateRequest, so that a version mismatch gets its own error.
func validateRoutes(request *controlv1.IngressReconcileRequest) error {
	// Revision 0 only disables Caddy: it carries no tables to write.
	hasTables := request.GetEnabled() || len(request.GetRoutes()) > 0 || len(request.GetNames()) > 0
	if request.GetRevision() > math.MaxInt64 || (hasTables && request.GetRevision() == 0) {
		return errors.New("The ingress revision is invalid.")
	}
	if len(request.GetRoutes()) > maxRoutes {
		return fmt.Errorf("At most %d ingress routes are allowed.", maxRoutes)
	}
	hosts := map[string][]*controlv1.IngressRoute{}
	for _, route := range request.GetRoutes() {
		if !validIngressHost(route.GetHost()) {
			return errors.New("An ingress route host is invalid.")
		}
		if !validRoutePath(route.GetPath()) {
			return errors.New("An ingress route path is invalid.")
		}
		options := optionsOf(route)
		if err := options.validate(); err != nil {
			return err
		}
		if route.GetRedirectHost() != "" && !options.isEmpty() {
			return errors.New("An ingress redirect route cannot have proxy options.")
		}
		if route.GetRedirectHost() == "" {
			if !host.ValidDiscoveryLabel(route.GetWorkloadId()) || !host.ValidDiscoveryLabel(route.GetNamespace()) ||
				route.GetNamespace() == nodeNamespace {
				return errors.New("An ingress route workload is invalid.")
			}
			if route.GetPort() == 0 || route.GetPort() > 65_535 {
				return errors.New("An ingress route port is invalid.")
			}
		} else if !validIngressHost(route.GetRedirectHost()) || route.GetRedirectHost() == route.GetHost() ||
			route.GetPath() != "" || route.GetWorkloadId() != "" || route.GetNamespace() != "" || route.GetPort() != 0 {
			return errors.New("An ingress redirect route is invalid.")
		}
		hosts[route.GetHost()] = append(hosts[route.GetHost()], route)
	}
	// The order of the hosts decides which error a request with several
	// errors gets.
	for _, name := range slices.Sorted(maps.Keys(hosts)) {
		routes := hosts[name]
		flags := func(r *controlv1.IngressRoute) [3]bool {
			return [3]bool{r.GetHttpOnly(), r.GetAllowHttp(), r.GetTemporaryRedirect()}
		}
		paths := map[string]bool{}
		for _, route := range routes {
			if flags(route) != flags(routes[0]) {
				return errors.New("All ingress routes of a host must use the same HTTP settings.")
			}
		}
		for _, route := range routes {
			if len(routes) > 1 && route.GetRedirectHost() != "" {
				return errors.New("An ingress redirect route must be the only route of its host.")
			}
		}
		for _, route := range routes {
			if paths[route.GetPath()] {
				return errors.New("Ingress route hosts and paths must be unique.")
			}
			paths[route.GetPath()] = true
		}
	}
	if len(request.GetNames()) > maxNames {
		return fmt.Errorf("At most %d internal names are allowed.", maxNames)
	}
	names := map[[2]string]bool{}
	for _, name := range request.GetNames() {
		stackNamespace := !slices.Contains([]string{"default", "nodes", "cluster"}, name.GetNamespace())
		validName := host.ValidDiscoveryLabel(name.GetName()) || (stackNamespace && host.ValidStackServiceName(name.GetName()))
		if !validName || !host.ValidDiscoveryLabel(name.GetWorkloadId()) || !host.ValidDiscoveryLabel(name.GetNamespace()) ||
			name.GetNamespace() == nodeNamespace {
			return errors.New("An internal name is invalid.")
		}
		key := [2]string{name.GetNamespace(), name.GetName()}
		if names[key] {
			return errors.New("Internal names must be unique.")
		}
		names[key] = true
	}
	return nil
}

func validateRequest(request *controlv1.IngressReconcileRequest) error {
	if err := validateRoutes(request); err != nil {
		return err
	}
	if err := validateTLSRequest(request); err != nil {
		return err
	}
	if err := validateTrustedForwards(request); err != nil {
		return err
	}
	// Disabling must keep working after a Sentinel upgrade changed the pin.
	versionAccepted := request.GetCaddyVersion() == CaddyVersion || (!request.GetEnabled() && request.GetCaddyVersion() == "")
	if !versionAccepted {
		return fmt.Errorf("Ingress must use the tested Caddy version %s.", CaddyVersion)
	}
	return nil
}

// storedRoute is one ingress_http_routes row, without bookkeeping columns.
type storedRoute struct {
	host              string
	path              string
	workloadID        string
	namespace         string
	port              uint32
	redirectHost      string
	httpOnly          bool
	allowHTTP         bool
	temporaryRedirect bool
	noindex           bool
	stripPath         bool
	// options is empty or canonical JSON; see routeOptions.stored.
	options string
}

func storedRouteOf(route *controlv1.IngressRoute) storedRoute {
	return storedRoute{
		host:              route.GetHost(),
		path:              route.GetPath(),
		workloadID:        route.GetWorkloadId(),
		namespace:         route.GetNamespace(),
		port:              route.GetPort(),
		redirectHost:      route.GetRedirectHost(),
		httpOnly:          route.GetHttpOnly(),
		allowHTTP:         route.GetAllowHttp(),
		temporaryRedirect: route.GetTemporaryRedirect(),
		noindex:           route.GetNoindex(),
		stripPath:         route.GetStripPath(),
		options:           optionsOf(route).stored(),
	}
}

// storedName is one workload_names row, without bookkeeping columns.
type storedName struct {
	namespace  string
	name       string
	workloadID string
}

func storedNameOf(name *controlv1.WorkloadName) storedName {
	return storedName{namespace: name.GetNamespace(), name: name.GetName(), workloadID: name.GetWorkloadId()}
}

// storedRoutes are the routes and names at the highest stored revision of
// each table. A nil revision means the table is empty. reread reads both
// tables again after a conflict, because a row of one revision replicates
// column by column.
type storedRoutes struct {
	revision      *uint64
	routes        []storedRoute
	namesRevision *uint64
	names         []storedName
	reread        func() (storedRoutes, error)
}

// routeConflictError is a stored row of the same revision that the request
// does not have. It may be only partly replicated, so planRouteWrite
// reads the tables again before it refuses the request.
type routeConflictError struct {
	revision uint64
	table    string
}

func (e *routeConflictError) Error() string {
	return fmt.Sprintf("Revision %d is already stored with different %s.", e.revision, e.table)
}

// tableNeedsWrite reports whether a table must be written to reach
// revision. An older request is a stale writer and fails; the same revision
// must carry the same rows.
func tableNeedsWrite[T comparable](table string, storedRevision *uint64, stored, requested []T, revision uint64) (bool, error) {
	if storedRevision == nil {
		return true, nil
	}
	if *storedRevision > revision {
		return false, fmt.Errorf("The %s are stale: revision %d is older than the stored revision %d.", table, revision, *storedRevision)
	}
	if *storedRevision < revision {
		return true, nil
	}
	wanted := make(map[T]int, len(requested))
	for _, row := range requested {
		wanted[row]++
	}
	have := make(map[T]int, len(stored))
	for _, row := range stored {
		have[row]++
	}
	if len(stored) == len(requested) && mapsEqual(have, wanted) {
		return false, nil
	}
	// Rows of one revision replicate one by one, so a Node that just joined
	// can hold only part of them. Writing the missing rows is safe; a stored
	// row that the request does not have is a real conflict.
	for row := range have {
		if wanted[row] == 0 {
			return false, &routeConflictError{revision: revision, table: table}
		}
	}
	return true, nil
}

func mapsEqual[T comparable](a, b map[T]int) bool {
	if len(a) != len(b) {
		return false
	}
	for key, count := range a {
		if b[key] != count {
			return false
		}
	}
	return true
}

// planRouteWrite decides how to bring the route and name tables in
// Corrosion to the requested revision. A nil transaction means Corrosion
// already holds exactly this revision.
//
// A stored row of the requested revision can be partly replicated: its
// revision arrived, but another column still has its old value. The tables
// are read again for a short time before such a row is a conflict.
func planRouteWrite(stored storedRoutes, request *controlv1.IngressReconcileRequest, now int64) ([]corrosion.Statement, error) {
	for stop := time.Now().Add(routeConflictRetryLimit); ; {
		transaction, err := planRouteWriteOnce(stored, request, now)
		var conflict *routeConflictError
		if !errors.As(err, &conflict) || stored.reread == nil || !time.Now().Before(stop) {
			return transaction, err
		}
		time.Sleep(routeConflictRetryInterval)
		reread := stored.reread
		if stored, err = reread(); err != nil {
			return nil, err
		}
		if stored.reread == nil {
			stored.reread = reread
		}
	}
}

func planRouteWriteOnce(stored storedRoutes, request *controlv1.IngressReconcileRequest, now int64) ([]corrosion.Statement, error) {
	var requestedRoutes []storedRoute
	for _, route := range request.GetRoutes() {
		requestedRoutes = append(requestedRoutes, storedRouteOf(route))
	}
	writeRoutes, err := tableNeedsWrite("ingress routes", stored.revision, stored.routes, requestedRoutes, request.GetRevision())
	if err != nil {
		return nil, err
	}
	var requestedNames []storedName
	for _, name := range request.GetNames() {
		requestedNames = append(requestedNames, storedNameOf(name))
	}
	writeNames, err := tableNeedsWrite("internal names", stored.namesRevision, stored.names, requestedNames, request.GetRevision())
	if err != nil {
		return nil, err
	}
	var transaction []corrosion.Statement
	if writeRoutes {
		statements, err := routeTransaction(request, now)
		if err != nil {
			return nil, err
		}
		transaction = append(transaction, statements...)
	}
	if writeNames {
		statements, err := nameTransaction(request, now)
		if err != nil {
			return nil, err
		}
		transaction = append(transaction, statements...)
	}
	return transaction, nil
}

func sortedRoutes(request *controlv1.IngressReconcileRequest) []*controlv1.IngressRoute {
	routes := slices.Clone(request.GetRoutes())
	slices.SortStableFunc(routes, func(a, b *controlv1.IngressRoute) int {
		return cmp.Or(strings.Compare(a.GetHost(), b.GetHost()), strings.Compare(a.GetPath(), b.GetPath()))
	})
	return routes
}

func boolInt(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

// nameTransaction upserts every name at the request revision, then deletes
// names of older revisions, like routeTransaction.
func nameTransaction(request *controlv1.IngressReconcileRequest, now int64) ([]corrosion.Statement, error) {
	if err := validateRoutes(request); err != nil {
		return nil, err
	}
	revision := int64(request.GetRevision())
	names := slices.Clone(request.GetNames())
	slices.SortStableFunc(names, func(a, b *controlv1.WorkloadName) int {
		return cmp.Or(strings.Compare(a.GetNamespace(), b.GetNamespace()), strings.Compare(a.GetName(), b.GetName()))
	})
	transaction := make([]corrosion.Statement, 0, len(names)+1)
	for _, name := range names {
		transaction = append(transaction, corrosion.Statement{
			SQL:    nameUpsertSQL,
			Params: []any{name.GetNamespace(), name.GetName(), name.GetWorkloadId(), revision, now},
		})
	}
	return append(transaction, corrosion.Statement{
		SQL:    "DELETE FROM workload_names WHERE revision < ?",
		Params: []any{revision},
	}), nil
}

// routeTransaction upserts every route at the request revision, then
// deletes routes of older revisions, in one Corrosion transaction. The
// upsert never moves a row back to an older revision, so a concurrent stale
// writer cannot undo a newer one.
func routeTransaction(request *controlv1.IngressReconcileRequest, now int64) ([]corrosion.Statement, error) {
	if err := validateRoutes(request); err != nil {
		return nil, err
	}
	revision := int64(request.GetRevision())
	routes := sortedRoutes(request)
	transaction := make([]corrosion.Statement, 0, len(routes)+2)
	for _, route := range routes {
		transaction = append(transaction, corrosion.Statement{
			SQL: routeUpsertSQL,
			Params: []any{
				route.GetHost(), route.GetPath(), route.GetWorkloadId(), route.GetNamespace(), route.GetPort(),
				route.GetRedirectHost(), boolInt(route.GetHttpOnly()), boolInt(route.GetAllowHttp()),
				boolInt(route.GetTemporaryRedirect()), boolInt(route.GetNoindex()), boolInt(route.GetStripPath()),
				revision, now,
			},
		})
	}
	// Only a route with options has a row, so an older Sentinel never gets a
	// change of this table while no route uses an option.
	for _, route := range routes {
		options := optionsOf(route).stored()
		if options == "" {
			continue
		}
		transaction = append(transaction, corrosion.Statement{
			SQL:    optionsUpsertSQL,
			Params: []any{route.GetHost(), route.GetPath(), options, revision, now},
		})
	}
	return append(transaction,
		corrosion.Statement{SQL: "DELETE FROM ingress_http_routes WHERE revision < ?", Params: []any{revision}},
		corrosion.Statement{SQL: "DELETE FROM ingress_route_options WHERE revision < ?", Params: []any{revision}},
	), nil
}

var errInvalidRoute = errors.New("Corrosion returned an invalid ingress route.")

func parseStoredRoutes(rows []corrosion.Row) (storedRoutes, error) {
	var stored storedRoutes
	for _, row := range rows {
		flag := func(index int) (bool, bool) {
			value, ok := row.U64(index)
			return value != 0, ok
		}
		route := storedRoute{}
		var ok [11]bool
		route.host, ok[0] = row.Str(0)
		route.path, ok[1] = row.Str(1)
		route.workloadID, ok[2] = row.Str(2)
		route.namespace, ok[3] = row.Str(3)
		route.redirectHost, ok[4] = row.Str(5)
		route.httpOnly, ok[5] = flag(6)
		route.allowHTTP, ok[6] = flag(7)
		route.temporaryRedirect, ok[7] = flag(8)
		route.noindex, ok[8] = flag(9)
		route.stripPath, ok[9] = flag(10)
		ok[10] = true
		for _, present := range ok {
			if !present {
				return storedRoutes{}, errInvalidRoute
			}
		}
		port, hasPort := row.U64(4)
		if !hasPort || port > math.MaxUint32 {
			return storedRoutes{}, errInvalidRoute
		}
		route.port = uint32(port)
		revision, hasRevision := row.U64(11)
		if !hasRevision {
			return storedRoutes{}, errInvalidRoute
		}
		options, hasOptions := row.Str(12)
		if !hasOptions {
			return storedRoutes{}, errInvalidRoute
		}
		route.options = options
		stored.revision = maxRevision(stored.revision, revision)
		stored.routes = append(stored.routes, route)
	}
	return stored, nil
}

func maxRevision(known *uint64, revision uint64) *uint64 {
	if known != nil && *known > revision {
		return known
	}
	return &revision
}

func parseStoredNames(rows []corrosion.Row, stored *storedRoutes) error {
	invalid := errors.New("Corrosion returned an invalid internal name.")
	for _, row := range rows {
		namespace, ok1 := row.Str(0)
		name, ok2 := row.Str(1)
		workloadID, ok3 := row.Str(2)
		if !ok1 || !ok2 || !ok3 {
			return invalid
		}
		revision, ok := row.U64(3)
		if !ok {
			return invalid
		}
		stored.namesRevision = maxRevision(stored.namesRevision, revision)
		stored.names = append(stored.names, storedName{namespace: namespace, name: name, workloadID: workloadID})
	}
	return nil
}

func readStoredRoutes(ownerNodeIP string) (storedRoutes, error) {
	stored, err := queryStoredRoutes(ownerNodeIP)
	if err != nil {
		return storedRoutes{}, err
	}
	stored.reread = func() (storedRoutes, error) {
		return readStoredRoutes(ownerNodeIP)
	}
	return stored, nil
}

func queryStoredRoutes(ownerNodeIP string) (storedRoutes, error) {
	rows, err := corrosion.Query(ownerNodeIP, routesQuerySQL)
	if err != nil {
		return storedRoutes{}, err
	}
	stored, err := parseStoredRoutes(rows)
	if err != nil {
		return storedRoutes{}, err
	}
	rows, err = corrosion.Query(ownerNodeIP, namesQuerySQL)
	if err != nil {
		return storedRoutes{}, err
	}
	if err := parseStoredNames(rows, &stored); err != nil {
		return storedRoutes{}, err
	}
	return stored, nil
}

// liveEndpoint is a live workload endpoint that may receive ingress traffic.
type liveEndpoint struct {
	workloadID  string
	namespace   string
	ownerNodeIP string
	containerIP netip.Addr
}

// parseLiveEndpoints keeps only well-formed rows whose address can be a
// workload. Loopback and other host-local addresses are never proxied to.
func parseLiveEndpoints(rows []corrosion.Row) []liveEndpoint {
	var endpoints []liveEndpoint
	broadcast := netip.AddrFrom4([4]byte{255, 255, 255, 255})
	for _, row := range rows {
		workloadID, ok := row.Str(0)
		if !ok || !host.ValidDiscoveryLabel(workloadID) {
			continue
		}
		namespace, ok := row.Str(1)
		if !ok || !host.ValidDiscoveryLabel(namespace) || namespace == nodeNamespace {
			continue
		}
		ownerText, ok := row.Str(2)
		if !ok {
			continue
		}
		owner, ok := host.ParseIPv4(ownerText)
		if !ok {
			continue
		}
		containerText, ok := row.Str(3)
		if !ok {
			continue
		}
		container, ok := host.ParseIPv4(containerText)
		if !ok || container.IsUnspecified() || container.IsLoopback() || container.IsLinkLocalUnicast() ||
			container.IsMulticast() || container == broadcast {
			continue
		}
		endpoints = append(endpoints, liveEndpoint{
			workloadID:  workloadID,
			namespace:   namespace,
			ownerNodeIP: owner.String(),
			containerIP: container,
		})
	}
	return endpoints
}
