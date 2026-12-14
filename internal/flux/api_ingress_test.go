package flux

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const ingressPath = "/v1/commands/ingress.reconcile"

func TestIngressReconcileRouteForwardsRoutesAndNamesAndReturnsTheIngressState(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityIngressReconcile)
	responses := api.postAsync(ingressPath, object{
		"server_id": "server-1", "command_id": "ingress-7", "enabled": true, "caddy_version": "v2.11.7", "revision": 7,
		"routes": []object{
			{"host": "app.example.com", "workload_id": "web", "namespace": "default", "port": 3000},
			{"host": "api.example.com", "workload_id": "api", "namespace": "default", "port": 8080},
		},
		"names": []object{{"name": "frontend", "workload_id": "web", "namespace": "default"}},
	})

	command := receiveCommand(t, outbound, responses)
	want := &v1.IngressReconcileRequest{
		Enabled: true, CaddyVersion: "v2.11.7", Revision: 7,
		Routes: []*v1.IngressRoute{
			{Host: "app.example.com", WorkloadId: "web", Namespace: "default", Port: 3000},
			{Host: "api.example.com", WorkloadId: "api", Namespace: "default", Port: 8080},
		},
		Names: []*v1.WorkloadName{{Name: "frontend", WorkloadId: "web", Namespace: "default"}},
	}
	if command.CommandId != "ingress-7" || command.CommandType != protocol.CapabilityIngressReconcile ||
		!proto.Equal(command.GetIngressReconcile(), want) {
		t.Fatalf("unexpected command %v", command)
	}
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_IngressReconcile{IngressReconcile: &v1.IngressReconcileResult{
		Enabled: true, CaddyVersion: "v2.11.7", Active: true, Revision: 7, RouteCount: 2, NameCount: 1,
	}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{
		"command_id": "ingress-7", "observed_at_unix_ms": 1700000000500, "enabled": true,
		"caddy_version": "v2.11.7", "active": true, "revision": 7, "route_count": 2,
		"name_count": 1, "tls_enabled": false
	}`)
}

func TestIngressReconcileRouteRequiresAuthAValidRequestAndTheCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-1", "connection-1", protocol.CapabilitySystemPing)
	body := func(serverID, commandID string) object {
		return object{"server_id": serverID, "command_id": commandID, "enabled": false}
	}
	api.assertStatuses(ingressPath, []statusCase{
		{"wrong", body("server-1", "ingress-1"), http.StatusUnauthorized},
		{internalSecret, body("server-1", "bad id!"), http.StatusUnprocessableEntity},
		{internalSecret, object{"server_id": "server-1", "command_id": "ingress-1"}, http.StatusUnprocessableEntity},
		{internalSecret, body("offline", "ingress-1"), http.StatusNotFound},
		{internalSecret, body("server-1", "ingress-1"), http.StatusConflict},
	})
}

func TestIngressReconcileRouteSendsRouteOptionsOnlyToASentinelWithTheCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-old", "connection-1", protocol.CapabilityIngressReconcile)
	outbound := api.connect("server-1", "connection-2", protocol.CapabilityIngressReconcile, protocol.CapabilityIngressRouteOptions)
	body := func(serverID string, options object) object {
		route := object{"host": "app.example.com", "workload_id": "web", "namespace": "default", "port": 3000}
		for key, value := range options {
			route[key] = value
		}
		return object{
			"server_id": serverID, "command_id": "ingress-8", "enabled": true,
			"caddy_version": "v2.11.7", "revision": 8, "routes": []object{route},
		}
	}
	// An older Sentinel would serve the route without its protection.
	var cases []statusCase
	for key, value := range map[string]any{
		"basic_auth_username": "admin",
		"allowed_ips":         []string{"203.0.113.0/24"},
		"request_headers":     []object{{"name": "X-A", "value": "1"}},
		"response_headers":    []object{{"name": "X-A", "value": "1"}},
		"compress":            true,
	} {
		cases = append(cases, statusCase{internalSecret, body("server-old", object{key: value}), http.StatusConflict})
	}
	api.assertStatuses(ingressPath, cases)

	responses := api.postAsync(ingressPath, body("server-1", object{
		"basic_auth_username":      "admin",
		"basic_auth_password_hash": "hash",
		"allowed_ips":              []string{"203.0.113.0/24"},
		"response_headers":         []object{{"name": "X-Frame-Options", "value": "DENY"}},
		"compress":                 true,
	}))
	route := receiveCommand(t, outbound, responses).GetIngressReconcile().GetRoutes()[0]
	if route.BasicAuthUsername != "admin" || route.BasicAuthPasswordHash != "hash" || !route.Compress {
		t.Fatalf("unexpected route %v", route)
	}
	assertStrings(t, route.AllowedIps, "203.0.113.0/24")
	assertProtoSlice(t, route.ResponseHeaders, []*v1.IngressHeader{{Name: "X-Frame-Options", Value: "DENY"}})
}

func TestIngressReconcileRouteSendsStickySessionsOnlyToASentinelWithTheCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-old", "connection-1", protocol.CapabilityIngressReconcile, protocol.CapabilityIngressRouteOptions)
	outbound := api.connect("server-1", "connection-2", protocol.CapabilityIngressReconcile, protocol.CapabilityIngressStickySessions)
	body := func(serverID string) object {
		route := object{
			"host": "app.example.com", "workload_id": "web", "namespace": "default", "port": 3000,
			"sticky_session_cookie_name": "coolify_sticky", "sticky_session_max_age_seconds": 3600,
			"sticky_session_secret": "0123456789abcdef0123456789abcdef",
		}
		return object{
			"server_id": serverID, "command_id": "ingress-9", "enabled": true,
			"caddy_version": "v2.11.7", "revision": 9, "routes": []object{route},
		}
	}
	// An older Sentinel would serve round robin.
	api.assertStatuses(ingressPath, []statusCase{{internalSecret, body("server-old"), http.StatusConflict}})

	responses := api.postAsync(ingressPath, body("server-1"))
	route := receiveCommand(t, outbound, responses).GetIngressReconcile().GetRoutes()[0]
	if route.StickySessionCookieName != "coolify_sticky" || route.StickySessionMaxAgeSeconds != 3600 ||
		route.StickySessionSecret != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected route %v", route)
	}
}

func TestIngressReconcileRouteSendsMaintenanceOnlyToASentinelWithTheCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-old", "connection-1", protocol.CapabilityIngressReconcile, protocol.CapabilityIngressStickySessions)
	outbound := api.connect("server-1", "connection-2", protocol.CapabilityIngressReconcile, protocol.CapabilityIngressMaintenance)
	// Ten pages of 256 KiB fit the body limit of ingress.reconcile.
	page := "<p>{http.request.header.Cookie}</p>" + strings.Repeat("a", 262144-35)
	body := func(serverID string) object {
		routes := []object{}
		for i := range 10 {
			routes = append(routes, object{
				"host": fmt.Sprintf("app%d.example.com", i), "workload_id": "web", "namespace": "default", "port": 3000,
				"maintenance": true, "maintenance_page": page,
			})
		}
		return object{
			"server_id": serverID, "command_id": "ingress-9", "enabled": true,
			"caddy_version": "v2.11.7", "revision": 9, "routes": routes,
		}
	}
	// An older Sentinel would serve the workload.
	api.assertStatuses(ingressPath, []statusCase{{internalSecret, body("server-old"), http.StatusConflict}})

	responses := api.postAsync(ingressPath, body("server-1"))
	routes := receiveCommand(t, outbound, responses).GetIngressReconcile().GetRoutes()
	if len(routes) != 10 || !routes[9].Maintenance || routes[9].MaintenancePage != page {
		t.Fatalf("unexpected routes %d", len(routes))
	}
}
