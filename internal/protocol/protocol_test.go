package protocol

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func roundTrip[M proto.Message](t *testing.T, message M, decoded M) {
	t.Helper()
	encoded, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(message, decoded) {
		t.Fatalf("round trip changed the message:\n%v\n%v", message, decoded)
	}
}

func TestNetworkCapabilitiesAreTypedAndVersioned(t *testing.T) {
	capabilities := NetworkCapabilities[:]
	if len(capabilities) != 21 {
		t.Fatalf("len = %d", len(capabilities))
	}
	for capability, want := range map[string]string{
		CapabilityPublishedPortsLocal:      "network.published_ports.local.v1",
		CapabilityFirewallPublishedPorts:   "network.firewall.published_ports.v1",
		CapabilityFirewallIngressProcess:   "network.firewall.ingress_process.v1",
		CapabilityFirewallOutbound:         "network.firewall.outbound.v1",
		CapabilityIngressReconcile:         "ingress.reconcile.v1",
		CapabilityIngressTLS:               "ingress.tls.v1",
		CapabilityIngressTLSRotation:       "ingress.tls_rotation.v1",
		CapabilityIngressRoutesV2:          "ingress.routes.v2",
		CapabilityIngressRouteOptions:      "ingress.route_options.v1",
		CapabilityIngressStickySessions:    "ingress.sticky_sessions.v1",
		CapabilityIngressMaintenance:       "ingress.maintenance.v1",
		CapabilityIngressCertificateImport: "ingress.certificate.import.v1",
		CapabilityIngressTrustedForwards:   "ingress.trusted_forwards.v1",
	} {
		if capability != want {
			t.Errorf("%q != %q", capability, want)
		}
		if !slices.Contains(capabilities, capability) {
			t.Errorf("missing %q", capability)
		}
	}
	if slices.Contains(capabilities, "discovery.corrosion.endpoints.reconcile.v1") {
		t.Error("the removed endpoint reconcile capability is listed")
	}
	for _, capability := range capabilities {
		if !strings.HasSuffix(capability, ".v1") && !strings.HasSuffix(capability, ".v2") {
			t.Errorf("unversioned %q", capability)
		}
	}

	command := &v1.Command{
		CommandId:       "network-1",
		CommandType:     CapabilityWireguardReconcile,
		PayloadVersion:  1,
		CreatedAtUnixMs: 1,
		Payload: &v1.Command_WireguardReconcile{WireguardReconcile: &v1.WireguardReconcileRequest{
			Interface:  "coolify0",
			Address:    "10.240.0.2/32",
			ListenPort: 51820,
			Revision:   2,
			Peers: []*v1.WireguardPeer{{
				PublicKey:                  "public",
				Endpoint:                   "192.0.2.2:51820",
				AllowedIps:                 []string{"10.240.0.3/32"},
				PersistentKeepaliveSeconds: 25,
			}},
			FluxProbeHost: "10.240.0.1",
		}},
		ExpiresAtUnixMs: 2,
	}
	if command.GetWireguardReconcile() == nil {
		t.Fatal("expected a WireGuard reconcile payload")
	}

	firewall := &v1.FirewallReconcileRequest{
		Revision:           2,
		WireguardPort:      51820,
		ClusterCidr:        "10.240.0.0/24",
		LocalNodeIp:        "10.240.0.2",
		WireguardInterface: "coolify0",
		FluxProbeHost:      "10.240.0.1",
		WorkloadCidrs:      []string{"100.64.0.0/24"},
	}
	if firewall.FluxProbeHost != "10.240.0.1" {
		t.Fatal(firewall.FluxProbeHost)
	}

	corrosion := &v1.CorrosionReconcileRequest{
		Version:     "v1.0.0",
		ClusterId:   "cluster-one",
		BindAddress: "10.240.0.2",
		NodeDnsName: "worker-1",
	}
	decoded := &v1.CorrosionReconcileRequest{}
	roundTrip(t, corrosion, decoded)
	if decoded.NodeDnsName != "worker-1" {
		t.Fatal(decoded.NodeDnsName)
	}
}

func TestPublishesVersionOneAndInitialCapabilities(t *testing.T) {
	if ProtocolMin != 1 || ProtocolMax != 1 {
		t.Fatalf("protocol %d..%d", ProtocolMin, ProtocolMax)
	}
	for capability, want := range map[string]string{
		CapabilitySystemPing:        "system.ping.v1",
		CapabilitySystemInfo:        "system.info.v1",
		CapabilityContainerList:     "container.list.v1",
		CapabilityWorkloadDeploy:    "workload.deploy.v1",
		CapabilityWorkloadResources: "workload.resources.v1",
		CapabilityWorkloadLifecycle: "workload.lifecycle.v1",
		CapabilityLogsRead:          "logs.read.v1",
	} {
		if capability != want {
			t.Errorf("%q != %q", capability, want)
		}
	}
}

func TestLogsReadCommandAndResultRoundTrip(t *testing.T) {
	roundTrip(t, &v1.Command{
		CommandId:       "logs-1",
		CommandType:     CapabilityLogsRead,
		PayloadVersion:  1,
		CreatedAtUnixMs: 1,
		Payload: &v1.Command_LogsRead{LogsRead: &v1.LogsReadRequest{
			Source: v1.LogSource_LOG_SOURCE_CORROSION,
			Limit:  200,
		}},
		ExpiresAtUnixMs: 2,
	}, &v1.Command{})
	roundTrip(t, &v1.CommandResult{
		EventId:          "logs-1:result",
		CommandId:        "logs-1",
		Status:           v1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
		ObservedAtUnixMs: 3,
		Payload: &v1.CommandResult_LogsRead{LogsRead: &v1.LogsReadResult{
			Source: v1.LogSource_LOG_SOURCE_SENTINEL,
			Events: []*v1.LogEvent{{
				TimestampUnixMs: 1_700_000_000_000,
				Level:           "info",
				Component:       "control::connection",
				Message:         "Sentinel connected to Flux",
				Fields:          map[string]string{"transport": "Tls"},
			}},
			Truncated: true,
		}},
	}, &v1.CommandResult{})
}

func TestContainerLogsCommandAndResultRoundTrip(t *testing.T) {
	if CapabilityContainerLogs != "container.logs.v1" {
		t.Fatal(CapabilityContainerLogs)
	}
	since := int64(1_700_000_000)
	roundTrip(t, &v1.Command{
		CommandId:       "container-logs-1",
		CommandType:     CapabilityContainerLogs,
		PayloadVersion:  1,
		CreatedAtUnixMs: 1,
		Payload: &v1.Command_ContainerLogs{ContainerLogs: &v1.ContainerLogsRequest{
			Name:             "coolify-app",
			Lines:            100,
			SinceUnixSeconds: &since,
		}},
		ExpiresAtUnixMs: 2,
	}, &v1.Command{})
	roundTrip(t, &v1.CommandResult{
		EventId:          "container-logs-1:result",
		CommandId:        "container-logs-1",
		Status:           v1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
		ObservedAtUnixMs: 3,
		Payload: &v1.CommandResult_ContainerLogs{ContainerLogs: &v1.ContainerLogsResult{
			Name:      "coolify-app",
			Logs:      "2026-10-06T10:00:00.123456789Z ready\n",
			Truncated: true,
		}},
	}, &v1.CommandResult{})
}

func TestValidatesContainerNames(t *testing.T) {
	for _, name := range []string{"a", "coolify-app_1.web", "0abc", strings.Repeat("a", 128)} {
		if !ValidContainerName(name) {
			t.Errorf("%q should be valid", name)
		}
	}
	for _, name := range []string{
		"", ".hidden", "..", "-flag", "_x", "has space", "semi;colon", "slash/name",
		"dollar$x", strings.Repeat("a", 129), "café",
	} {
		if ValidContainerName(name) {
			t.Errorf("%q should be invalid", name)
		}
	}
}

func TestSelectsTheHighestOverlappingProtocol(t *testing.T) {
	for _, c := range []struct {
		local, remote [2]uint32
		want          uint32
		ok            bool
	}{
		{[2]uint32{1, 3}, [2]uint32{2, 4}, 3, true},
		{[2]uint32{1, 1}, [2]uint32{1, 1}, 1, true},
		{[2]uint32{1, 1}, [2]uint32{2, 2}, 0, false},
	} {
		got, ok := SelectProtocol(c.local[0], c.local[1], c.remote[0], c.remote[1])
		if got != c.want || ok != c.ok {
			t.Errorf("%v %v: got %d %v", c.local, c.remote, got, ok)
		}
	}
}

func TestRejectsInvalidProtocolRanges(t *testing.T) {
	for _, c := range [][4]uint32{{0, 1, 1, 1}, {1, 0, 1, 1}, {2, 1, 1, 2}, {1, 2, 2, 1}} {
		if _, ok := SelectProtocol(c[0], c[1], c[2], c[3]); ok {
			t.Errorf("%v should not select a protocol", c)
		}
	}
}

func TestIntersectsCapabilitiesInSupportedOrderWithoutDuplicates(t *testing.T) {
	granted := []string{
		CapabilitySystemInfo, CapabilityContainerList, CapabilityWorkloadDeploy,
		CapabilitySystemPing, CapabilitySystemPing,
	}
	advertised := []string{
		CapabilitySystemPing, CapabilitySystemInfo, CapabilityContainerList, CapabilityWorkloadDeploy,
	}
	supported := []string{
		CapabilitySystemPing, CapabilitySystemPing, CapabilitySystemInfo,
		CapabilityContainerList, CapabilityWorkloadDeploy, "future.unsupported.v1",
	}
	got := IntersectCapabilities(granted, advertised, supported)
	want := []string{CapabilitySystemPing, CapabilitySystemInfo, CapabilityContainerList, CapabilityWorkloadDeploy}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if empty := IntersectCapabilities(nil, nil, supported); empty == nil || len(empty) != 0 {
		t.Fatalf("an empty intersection must be an empty, non-nil list: %#v", empty)
	}
}

func TestHelloRoundTripsAndIgnoresUnknownFields(t *testing.T) {
	hello := &v1.Hello{
		ServerId:           "server-uuid",
		SentinelVersion:    "1.0.1",
		ProtocolMin:        1,
		ProtocolMax:        1,
		Capabilities:       []string{CapabilitySystemPing},
		BootId:             "boot-id",
		TrustBundleVersion: 7,
	}
	encoded, err := proto.Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
	// Unknown field 99, wire type 0, value 1.
	encoded = append(encoded, 0x98, 0x06, 0x01)

	decoded := &v1.Hello{}
	if err := proto.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	decoded.ProtoReflect().SetUnknown(nil)
	if !proto.Equal(decoded, hello) {
		t.Fatalf("got %v", decoded)
	}
}

func TestGeneratesGrpcClientAndServerTypes(t *testing.T) {
	var client v1.AgentClient = v1.NewAgentClient(nil)
	var _ v1.AgentServer = v1.UnimplementedAgentServer{}
	if !strings.Contains(fmt.Sprintf("%T", client), "agentClient") {
		t.Fatalf("%T", client)
	}
	if v1.Agent_ServiceDesc.ServiceName != "coolify.sentinel.control.v1.Agent" {
		t.Fatal(v1.Agent_ServiceDesc.ServiceName)
	}
}

func TestTrustBundleUpdateCommandAndResultRoundTrip(t *testing.T) {
	if CapabilityTrustBundleUpdate != "trust.bundle.update.v1" {
		t.Fatal(CapabilityTrustBundleUpdate)
	}
	roundTrip(t, &v1.Command{
		CommandId:       "trust-1",
		CommandType:     CapabilityTrustBundleUpdate,
		PayloadVersion:  1,
		CreatedAtUnixMs: 1,
		Payload: &v1.Command_TrustBundleUpdate{TrustBundleUpdate: &v1.TrustBundleUpdateRequest{
			Version:   2,
			BundlePem: "-----BEGIN CERTIFICATE-----\n",
		}},
		ExpiresAtUnixMs: 2,
	}, &v1.Command{})
	roundTrip(t, &v1.CommandResult{
		EventId:          "trust-1:result",
		CommandId:        "trust-1",
		Status:           v1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
		ObservedAtUnixMs: 3,
		Payload: &v1.CommandResult_TrustBundleUpdate{TrustBundleUpdate: &v1.TrustBundleUpdateResult{
			InstalledVersion: 2,
			Changed:          true,
		}},
	}, &v1.CommandResult{})
}

func TestIngressReconcileCommandAndResultRoundTrip(t *testing.T) {
	roundTrip(t, &v1.Command{
		CommandId:       "ingress-1",
		CommandType:     CapabilityIngressReconcile,
		PayloadVersion:  1,
		CreatedAtUnixMs: 1,
		Payload: &v1.Command_IngressReconcile{IngressReconcile: &v1.IngressReconcileRequest{
			Enabled:      true,
			CaddyVersion: "v2.11.7",
			Revision:     4,
			Routes: []*v1.IngressRoute{{
				Host: "app.example.com", WorkloadId: "web", Namespace: "default", Port: 3000,
			}},
			Names: []*v1.WorkloadName{{Name: "web", WorkloadId: "uuid-web", Namespace: "default"}},
		}},
		ExpiresAtUnixMs: 2,
	}, &v1.Command{})
	roundTrip(t, &v1.CommandResult{
		EventId:          "ingress-1:result",
		CommandId:        "ingress-1",
		Status:           v1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
		ObservedAtUnixMs: 3,
		Payload: &v1.CommandResult_IngressReconcile{IngressReconcile: &v1.IngressReconcileResult{
			Enabled: true, CaddyVersion: "v2.11.7", Active: true, Revision: 4, RouteCount: 1, NameCount: 1,
		}},
	}, &v1.CommandResult{})
}

func TestRedactHidesSecretsAtAnyDepth(t *testing.T) {
	command := &v1.Command{
		CommandId: "deploy-1",
		Payload: &v1.Command_WorkloadDeploy{WorkloadDeploy: &v1.WorkloadDeployRequest{
			Name:             "coolify-app",
			RegistryPassword: "registry-XSECRETX",
			Environment:      []*v1.WorkloadEnvironmentVariable{{Key: "DB_URL", Value: "postgres://XSECRETX"}},
			Secrets:          []*v1.WorkloadSecret{{Key: "token", Value: "token-XSECRETX"}},
			Files:            []*v1.WorkloadFile{{Path: "/etc/nginx.conf", Content: []byte("listen 80;")}},
		}},
	}
	build := &v1.ImageBuildRequest{
		BuildId:           "build-1",
		GitHttpsToken:     "git-XSECRETX",
		BuildSecrets:      map[string]string{"NPM_TOKEN": "npm-XSECRETX"},
		BuildArgs:         map[string]string{"VERSION": "arg-value"},
		DockerfileContent: "FROM scratch",
	}
	route := &v1.IngressReconcileRequest{Routes: []*v1.IngressRoute{{
		Host:                  "app.example.com",
		BasicAuthPasswordHash: "$2y$XSECRETX",
		RequestHeaders:        []*v1.IngressHeader{{Name: "Authorization", Value: "Bearer header-XSECRETX"}},
	}}}
	for _, message := range []proto.Message{
		command, build, route,
		&v1.ImageServeRequest{Secret: "serve-XSECRETX"},
		&v1.ImageFetchRequest{Secret: "fetch-XSECRETX"},
		&v1.VolumeBackupRequest{PartUrls: []*v1.VolumeBackupPartUrl{{PartNumber: 1, Url: "https://s3/part?sig=url-XSECRETX"}}},
		&v1.DatabaseRestoreRequest{Url: "https://s3/dump?sig=url-XSECRETX"},
		&v1.VolumeRestoreRequest{Url: "https://s3/vol?sig=url-XSECRETX"},
		&v1.DatabaseImportInspectResult{SizeBytes: 9, Head: []byte("XSECRETX\n")},
	} {
		printed := fmt.Sprint(Redact(message))
		for _, secret := range []string{"XSECRETX", "listen", "arg-value", "FROM"} {
			if strings.Contains(printed, secret) {
				t.Errorf("%T leaks %q: %s", message, secret, printed)
			}
		}
		if !strings.Contains(printed, redacted) {
			t.Errorf("%T: nothing redacted: %s", message, printed)
		}
	}
	if command.GetWorkloadDeploy().RegistryPassword != "registry-XSECRETX" {
		t.Fatal("Redact changed the original message")
	}
	printed := fmt.Sprint(Redact(command))
	for _, kept := range []string{"coolify-app", "DB_URL", "token", "/etc/nginx.conf"} {
		if !strings.Contains(printed, kept) {
			t.Errorf("Redact dropped %q: %s", kept, printed)
		}
	}
}

func TestRedactedFieldsExist(t *testing.T) {
	for message, fields := range redactedFields {
		descriptor, err := protoregistryFind(message)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range fields {
			if descriptor.Fields().ByName(field) == nil {
				t.Errorf("%s has no field %s", message, field)
			}
		}
	}
}

func protoregistryFind(name protoreflect.FullName) (protoreflect.MessageDescriptor, error) {
	messageType, err := protoregistry.GlobalTypes.FindMessageByName(name)
	if err != nil {
		return nil, err
	}
	return messageType.Descriptor(), nil
}
