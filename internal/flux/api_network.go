package flux

import (
	"context"
	"encoding/base64"
	"net/http"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

type wireguardKeyRequest struct {
	ServerID  string `json:"server_id"`
	CommandID string `json:"command_id"`
	Interface string `json:"interface"`
}

func wireguardKeyEnsure(ctx context.Context, a *internalAPI, header http.Header, request *wireguardKeyRequest) (any, error) {
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityWireguardKeyEnsure,
		&v1.Command{Payload: &v1.Command_WireguardKeyEnsure{WireguardKeyEnsure: &v1.WireguardKeyEnsureRequest{
			Interface: request.Interface,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetWireguardKeyEnsure()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"public_key":          value.PublicKey,
	}, nil
}

type wireguardInspectRequest struct {
	ServerID         string `json:"server_id"`
	CommandID        string `json:"command_id"`
	Interface        string `json:"interface"`
	ExpectedRevision uint64 `json:"expected_revision,default"`
	ExpectedHash     string `json:"expected_hash,default"`
}

func wireguardPeers(peers []*v1.WireguardPeerState) []map[string]any {
	result := make([]map[string]any, 0, len(peers))
	for _, peer := range peers {
		result = append(result, map[string]any{
			"public_key":                    peer.PublicKey,
			"endpoint":                      peer.Endpoint,
			"allowed_ips":                   nonNil(peer.AllowedIps),
			"latest_handshake_unix_seconds": peer.LatestHandshakeUnixSeconds,
		})
	}
	return result
}

func wireguardInspect(ctx context.Context, a *internalAPI, header http.Header, request *wireguardInspectRequest) (any, error) {
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityWireguardInspect,
		&v1.Command{Payload: &v1.Command_WireguardInspect{WireguardInspect: &v1.WireguardInspectRequest{
			Interface:        request.Interface,
			ExpectedRevision: request.ExpectedRevision,
			ExpectedHash:     request.ExpectedHash,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetWireguardInspect()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"interface":           value.Interface,
		"public_key":          value.PublicKey,
		"listen_port":         value.ListenPort,
		"applied_revision":    value.AppliedRevision,
		"configuration_hash":  value.ConfigurationHash,
		"drifted":             value.Drifted,
		"peers":               wireguardPeers(value.Peers),
	}, nil
}

type wireguardPeerRequest struct {
	PublicKey                  string   `json:"public_key"`
	Endpoint                   string   `json:"endpoint"`
	AllowedIPs                 []string `json:"allowed_ips"`
	PersistentKeepaliveSeconds uint32   `json:"persistent_keepalive_seconds,default"`
}

func (p *wireguardPeerRequest) setDefaults() { p.PersistentKeepaliveSeconds = 25 }

type wireguardReconcileRequest struct {
	ServerID      string                 `json:"server_id"`
	CommandID     string                 `json:"command_id"`
	Interface     string                 `json:"interface"`
	Address       string                 `json:"address"`
	ListenPort    uint32                 `json:"listen_port"`
	Revision      uint64                 `json:"revision"`
	Peers         []wireguardPeerRequest `json:"peers"`
	FluxProbeHost string                 `json:"flux_probe_host,default"`
}

func wireguardReconcile(ctx context.Context, a *internalAPI, header http.Header, request *wireguardReconcileRequest) (any, error) {
	peers := make([]*v1.WireguardPeer, 0, len(request.Peers))
	for _, peer := range request.Peers {
		peers = append(peers, &v1.WireguardPeer{
			PublicKey:                  peer.PublicKey,
			Endpoint:                   peer.Endpoint,
			AllowedIps:                 peer.AllowedIPs,
			PersistentKeepaliveSeconds: peer.PersistentKeepaliveSeconds,
		})
	}
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityWireguardReconcile,
		&v1.Command{Payload: &v1.Command_WireguardReconcile{WireguardReconcile: &v1.WireguardReconcileRequest{
			Interface:     request.Interface,
			Address:       request.Address,
			ListenPort:    request.ListenPort,
			Revision:      request.Revision,
			Peers:         peers,
			FluxProbeHost: request.FluxProbeHost,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetWireguardReconcile()
	if value == nil || value.State == nil {
		return nil, errInvalidSentinelResponse
	}
	network := value.State
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"changed":             value.Changed,
		"rollback_cancelled":  value.RollbackCancelled,
		"public_key":          network.PublicKey,
		"listen_port":         network.ListenPort,
		"applied_revision":    network.AppliedRevision,
		"configuration_hash":  network.ConfigurationHash,
		"drifted":             network.Drifted,
		"peers":               wireguardPeers(network.Peers),
	}, nil
}

type firewallInspectRequest struct {
	ServerID         string `json:"server_id"`
	CommandID        string `json:"command_id"`
	ExpectedRevision uint64 `json:"expected_revision,default"`
	ExpectedHash     string `json:"expected_hash,default"`
}

func firewallInspect(ctx context.Context, a *internalAPI, header http.Header, request *firewallInspectRequest) (any, error) {
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityFirewallInspect,
		&v1.Command{Payload: &v1.Command_FirewallInspect{FirewallInspect: &v1.FirewallInspectRequest{
			ExpectedRevision: request.ExpectedRevision,
			ExpectedHash:     request.ExpectedHash,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetFirewallInspect()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return firewallState(request.CommandID, result.ObservedAtUnixMs, value), nil
}

func firewallState(commandID string, observedAtUnixMs int64, value *v1.FirewallInspectResult) map[string]any {
	return map[string]any{
		"command_id":          commandID,
		"observed_at_unix_ms": observedAtUnixMs,
		"applied_revision":    value.AppliedRevision,
		"configuration_hash":  value.ConfigurationHash,
		"drifted":             value.Drifted,
		"table":               value.Table,
		"ingress_enforced":    value.IngressEnforced,
	}
}

type firewallRuleRequest struct {
	SourceIP      string `json:"source_ip"`
	DestinationIP string `json:"destination_ip"`
	Protocol      string `json:"protocol"`
	Port          uint32 `json:"port"`
}

type firewallIngressRuleRequest struct {
	DestinationIP string `json:"destination_ip"`
	Protocol      string `json:"protocol"`
	Port          uint32 `json:"port"`
}

type firewallStackRuleRequest struct {
	SourceIP      string `json:"source_ip"`
	DestinationIP string `json:"destination_ip"`
}

type firewallPublishedPortRequest struct {
	Protocol      string   `json:"protocol"`
	HostPort      uint32   `json:"host_port"`
	DestinationIP string   `json:"destination_ip"`
	ContainerPort uint32   `json:"container_port"`
	SourceCIDRs   []string `json:"source_cidrs,default"`
}

type firewallReconcileRequest struct {
	ServerID            string                         `json:"server_id"`
	CommandID           string                         `json:"command_id"`
	Revision            uint64                         `json:"revision"`
	WireguardPort       uint32                         `json:"wireguard_port"`
	ClusterCIDR         string                         `json:"cluster_cidr"`
	LocalNodeIP         string                         `json:"local_node_ip"`
	WireguardInterface  string                         `json:"wireguard_interface"`
	Rules               []firewallRuleRequest          `json:"rules,default"`
	FluxProbeHost       string                         `json:"flux_probe_host,default"`
	WorkloadCIDRs       []string                       `json:"workload_cidrs,default"`
	IngressRules        []firewallIngressRuleRequest   `json:"ingress_rules,default"`
	StackRules          []firewallStackRuleRequest     `json:"stack_rules,default"`
	PublishedPorts      []firewallPublishedPortRequest `json:"published_ports,default"`
	IngressProcessRules []firewallIngressRuleRequest   `json:"ingress_process_rules,default"`
	OutboundBlockedIPs  []string                       `json:"outbound_blocked_ips,default"`
}

func firewallReconcile(ctx context.Context, a *internalAPI, header http.Header, request *firewallReconcileRequest) (any, error) {
	payload := &v1.FirewallReconcileRequest{
		Revision:           request.Revision,
		WireguardPort:      request.WireguardPort,
		ClusterCidr:        request.ClusterCIDR,
		LocalNodeIp:        request.LocalNodeIP,
		WireguardInterface: request.WireguardInterface,
		FluxProbeHost:      request.FluxProbeHost,
		WorkloadCidrs:      request.WorkloadCIDRs,
		OutboundBlockedIps: request.OutboundBlockedIPs,
	}
	for _, rule := range request.Rules {
		payload.Rules = append(payload.Rules, &v1.FirewallRule{
			SourceIp:      rule.SourceIP,
			DestinationIp: rule.DestinationIP,
			Protocol:      rule.Protocol,
			Port:          rule.Port,
		})
	}
	for _, rule := range request.IngressRules {
		payload.IngressRules = append(payload.IngressRules, &v1.FirewallIngressRule{
			DestinationIp: rule.DestinationIP,
			Protocol:      rule.Protocol,
			Port:          rule.Port,
		})
	}
	for _, rule := range request.StackRules {
		payload.StackRules = append(payload.StackRules, &v1.FirewallStackRule{
			SourceIp:      rule.SourceIP,
			DestinationIp: rule.DestinationIP,
		})
	}
	for _, port := range request.PublishedPorts {
		payload.PublishedPorts = append(payload.PublishedPorts, &v1.FirewallPublishedPort{
			Protocol:      port.Protocol,
			HostPort:      port.HostPort,
			DestinationIp: port.DestinationIP,
			ContainerPort: port.ContainerPort,
			SourceCidrs:   port.SourceCIDRs,
		})
	}
	for _, rule := range request.IngressProcessRules {
		payload.IngressProcessRules = append(payload.IngressProcessRules, &v1.FirewallIngressRule{
			DestinationIp: rule.DestinationIP,
			Protocol:      rule.Protocol,
			Port:          rule.Port,
		})
	}
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityFirewallReconcile,
		&v1.Command{Payload: &v1.Command_FirewallReconcile{FirewallReconcile: payload}})
	if err != nil {
		return nil, err
	}
	value := result.GetFirewallReconcile()
	if value == nil || value.State == nil {
		return nil, errInvalidSentinelResponse
	}
	response := firewallState(request.CommandID, result.ObservedAtUnixMs, value.State)
	response["changed"] = value.Changed
	response["rollback_cancelled"] = value.RollbackCancelled
	return response, nil
}

type corrosionInspectRequest struct {
	ServerID  string `json:"server_id"`
	CommandID string `json:"command_id"`
}

func corrosionState(commandID string, observedAtUnixMs int64, value *v1.CorrosionInspectResult) map[string]any {
	return map[string]any{
		"command_id":                    commandID,
		"observed_at_unix_ms":           observedAtUnixMs,
		"version":                       value.Version,
		"member_state":                  value.MemberState,
		"endpoint_count":                value.EndpointCount,
		"last_convergence_unix_seconds": value.LastConvergenceUnixSeconds,
		"alive_member_count":            value.AliveMemberCount,
	}
}

func corrosionInspect(ctx context.Context, a *internalAPI, header http.Header, request *corrosionInspectRequest) (any, error) {
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityCorrosionInspect,
		&v1.Command{Payload: &v1.Command_CorrosionInspect{CorrosionInspect: &v1.CorrosionInspectRequest{}}})
	if err != nil {
		return nil, err
	}
	value := result.GetCorrosionInspect()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return corrosionState(request.CommandID, result.ObservedAtUnixMs, value), nil
}

type corrosionReconcileRequest struct {
	ServerID    string   `json:"server_id"`
	CommandID   string   `json:"command_id"`
	Version     string   `json:"version"`
	ClusterID   string   `json:"cluster_id"`
	BindAddress string   `json:"bind_address"`
	Peers       []string `json:"peers,default"`
	NodeDNSName string   `json:"node_dns_name"`
}

func corrosionReconcile(ctx context.Context, a *internalAPI, header http.Header, request *corrosionReconcileRequest) (any, error) {
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityCorrosionReconcile,
		&v1.Command{Payload: &v1.Command_CorrosionReconcile{CorrosionReconcile: &v1.CorrosionReconcileRequest{
			Version:     request.Version,
			ClusterId:   request.ClusterID,
			BindAddress: request.BindAddress,
			Peers:       request.Peers,
			NodeDnsName: request.NodeDNSName,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetCorrosionReconcile()
	if value == nil || value.State == nil {
		return nil, errInvalidSentinelResponse
	}
	response := corrosionState(request.CommandID, result.ObservedAtUnixMs, value.State)
	response["changed"] = value.Changed
	return response, nil
}

type workloadNameRequest struct {
	Name       string `json:"name"`
	WorkloadID string `json:"workload_id"`
	Namespace  string `json:"namespace"`
}

type ingressHeaderRequest struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ingressReconcileBodyLimit fits the maintenance pages of many routes (at
// most 256 KiB each) and stays below the gRPC message limit of 16 MiB.
const ingressReconcileBodyLimit = 15 * 1024 * 1024

type ingressRouteRequest struct {
	Host                  string                 `json:"host"`
	WorkloadID            string                 `json:"workload_id,default"`
	Namespace             string                 `json:"namespace,default"`
	Port                  uint32                 `json:"port,default"`
	Path                  string                 `json:"path,default"`
	RedirectHost          string                 `json:"redirect_host,default"`
	HTTPOnly              bool                   `json:"http_only,default"`
	AllowHTTP             bool                   `json:"allow_http,default"`
	TemporaryRedirect     bool                   `json:"temporary_redirect,default"`
	Noindex               bool                   `json:"noindex,default"`
	StripPath             bool                   `json:"strip_path,default"`
	BasicAuthUsername     string                 `json:"basic_auth_username,default"`
	BasicAuthPasswordHash string                 `json:"basic_auth_password_hash,default"`
	AllowedIPs            []string               `json:"allowed_ips,default"`
	RequestHeaders        []ingressHeaderRequest `json:"request_headers,default"`
	ResponseHeaders       []ingressHeaderRequest `json:"response_headers,default"`
	Compress              bool                   `json:"compress,default"`
	StickyCookieName      string                 `json:"sticky_session_cookie_name,default"`
	StickyMaxAgeSeconds   uint32                 `json:"sticky_session_max_age_seconds,default"`
	StickySecret          string                 `json:"sticky_session_secret,default"`
	Maintenance           bool                   `json:"maintenance,default"`
	MaintenancePage       string                 `json:"maintenance_page,default"`
}

func (r *ingressRouteRequest) hasOptions() bool {
	return r.BasicAuthUsername != "" ||
		r.BasicAuthPasswordHash != "" ||
		len(r.AllowedIPs) > 0 ||
		len(r.RequestHeaders) > 0 ||
		len(r.ResponseHeaders) > 0 ||
		r.Compress
}

func (r *ingressRouteRequest) hasStickySession() bool {
	return r.StickyCookieName != "" || r.StickyMaxAgeSeconds != 0 || r.StickySecret != ""
}

func (r *ingressRouteRequest) hasMaintenance() bool {
	return r.Maintenance || r.MaintenancePage != ""
}

func ingressHeaders(headers []ingressHeaderRequest) []*v1.IngressHeader {
	var result []*v1.IngressHeader
	for _, header := range headers {
		result = append(result, &v1.IngressHeader{Name: header.Name, Value: header.Value})
	}
	return result
}

type ingressReconcileRequest struct {
	ServerID     string                `json:"server_id"`
	CommandID    string                `json:"command_id"`
	Enabled      bool                  `json:"enabled"`
	CaddyVersion string                `json:"caddy_version,default"`
	Revision     uint64                `json:"revision,default"`
	Routes       []ingressRouteRequest `json:"routes,default"`
	Names        []workloadNameRequest `json:"names,default"`
	TLSEnabled   bool                  `json:"tls_enabled,default"`
	// Base64 of the 32-byte cluster TLS key; empty without HTTPS.
	TLSKey string `json:"tls_key,default"`
	// Base64 of the earlier 32-byte cluster TLS key during a key rotation;
	// empty otherwise.
	TLSPreviousKey   string   `json:"tls_previous_key,default"`
	TLSIssuer        bool     `json:"tls_issuer,default"`
	ACMEDirectoryURL string   `json:"acme_directory_url,default"`
	IngressPublicIPs []string `json:"ingress_public_ips,default"`
	ACMECAPEM        string   `json:"acme_ca_pem,default"`
	// The public addresses of v4 servers that forward moved domains to the
	// cluster (decision 0041 of Coolify).
	TrustedForwardIPs []string `json:"trusted_forward_ips,default"`
}

// ingressReconcile forwards the HTTP ingress state, route table and internal
// names to one Node. Sentinel validates them and the pinned Caddy version.
func ingressReconcile(ctx context.Context, a *internalAPI, header http.Header, request *ingressReconcileRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	tlsKey, err := decodeBase64Strict(base64.StdEncoding, request.TLSKey)
	if err != nil {
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid TLS key")
	}
	tlsPreviousKey, err := decodeBase64Strict(base64.StdEncoding, request.TLSPreviousKey)
	if err != nil {
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid previous TLS key")
	}
	// An older Sentinel ignores the options and would serve the route without
	// its basic auth or IP allow list. It also ignores the previous TLS key and
	// would stop serving every certificate that only that key opens, it
	// ignores a sticky session and serves round robin, and it ignores
	// maintenance and serves the workload.
	var needed []string
	for _, route := range request.Routes {
		if route.hasOptions() {
			needed = append(needed, protocol.CapabilityIngressRouteOptions)
			break
		}
	}
	for _, route := range request.Routes {
		if route.hasStickySession() {
			needed = append(needed, protocol.CapabilityIngressStickySessions)
			break
		}
	}
	for _, route := range request.Routes {
		if route.hasMaintenance() {
			needed = append(needed, protocol.CapabilityIngressMaintenance)
			break
		}
	}
	if len(tlsPreviousKey) > 0 {
		needed = append(needed, protocol.CapabilityIngressTLSRotation)
	}
	if len(request.TrustedForwardIPs) > 0 {
		needed = append(needed, protocol.CapabilityIngressTrustedForwards)
	}
	if err := a.requireCapabilities(request.ServerID, needed); err != nil {
		return nil, err
	}
	payload := &v1.IngressReconcileRequest{
		Enabled:           request.Enabled,
		CaddyVersion:      request.CaddyVersion,
		Revision:          request.Revision,
		TlsEnabled:        request.TLSEnabled,
		TlsKey:            tlsKey,
		TlsPreviousKey:    tlsPreviousKey,
		TlsIssuer:         request.TLSIssuer,
		AcmeDirectoryUrl:  request.ACMEDirectoryURL,
		IngressPublicIps:  request.IngressPublicIPs,
		AcmeCaPem:         request.ACMECAPEM,
		TrustedForwardIps: request.TrustedForwardIPs,
	}
	for _, route := range request.Routes {
		payload.Routes = append(payload.Routes, &v1.IngressRoute{
			Host:                       route.Host,
			WorkloadId:                 route.WorkloadID,
			Namespace:                  route.Namespace,
			Port:                       route.Port,
			Path:                       route.Path,
			RedirectHost:               route.RedirectHost,
			HttpOnly:                   route.HTTPOnly,
			AllowHttp:                  route.AllowHTTP,
			TemporaryRedirect:          route.TemporaryRedirect,
			Noindex:                    route.Noindex,
			StripPath:                  route.StripPath,
			BasicAuthUsername:          route.BasicAuthUsername,
			BasicAuthPasswordHash:      route.BasicAuthPasswordHash,
			AllowedIps:                 route.AllowedIPs,
			RequestHeaders:             ingressHeaders(route.RequestHeaders),
			ResponseHeaders:            ingressHeaders(route.ResponseHeaders),
			Compress:                   route.Compress,
			StickySessionCookieName:    route.StickyCookieName,
			StickySessionMaxAgeSeconds: route.StickyMaxAgeSeconds,
			StickySessionSecret:        route.StickySecret,
			Maintenance:                route.Maintenance,
			MaintenancePage:            route.MaintenancePage,
		})
	}
	for _, name := range request.Names {
		payload.Names = append(payload.Names, &v1.WorkloadName{
			Name:       name.Name,
			WorkloadId: name.WorkloadID,
			Namespace:  name.Namespace,
		})
	}
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityIngressReconcile,
		&v1.Command{Payload: &v1.Command_IngressReconcile{IngressReconcile: payload}})
	if err != nil {
		return nil, err
	}
	value := result.GetIngressReconcile()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"enabled":             value.Enabled,
		"caddy_version":       value.CaddyVersion,
		"active":              value.Active,
		"revision":            value.Revision,
		"route_count":         value.RouteCount,
		"name_count":          value.NameCount,
		"tls_enabled":         value.TlsEnabled,
	}, nil
}

type ingressCertificateImportRequest struct {
	ServerID       string `json:"server_id"`
	CommandID      string `json:"command_id"`
	Host           string `json:"host"`
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
}

// ingressCertificateImport sends a certificate that another proxy obtained
// to the certificate issuer of a cluster. Sentinel verifies and stores it.
func ingressCertificateImport(ctx context.Context, a *internalAPI, header http.Header, request *ingressCertificateImportRequest) (any, error) {
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityIngressCertificateImport,
		&v1.Command{Payload: &v1.Command_IngressCertificateImport{IngressCertificateImport: &v1.IngressCertificateImportRequest{
			Host:           request.Host,
			CertificatePem: request.CertificatePEM,
			PrivateKeyPem:  request.PrivateKeyPEM,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetIngressCertificateImport()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"imported":            value.Imported,
		"not_after_unix":      value.NotAfterUnix,
	}, nil
}
